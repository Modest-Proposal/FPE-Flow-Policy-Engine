// SPDX-License-Identifier: GPL-2.0-or-later
/* Regression tests for conntrack.c resilience (#331):
 *  1. Delayed-reply sequence resync on lookup()
 *  2. Bounded timeout (EAGAIN, not EPROTO) after stale reply
 *  3. CTA_STATUS-less IPCT_DESTROY NAT inference (IPv4/IPv6)
 *  4. Built-in CONFIG_NF_CONNTRACK=y BTF capability detection
 */
#define _DEFAULT_SOURCE
#include "../src/conntrack.c"

#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int fake_fd = -1;
static uint32_t fake_portid = 0x12345;
static uint32_t last_sent_seq;

int __wrap_mnl_socket_get_fd(const struct mnl_socket *nl)
{
    (void)nl;
    return fake_fd;
}

unsigned int __wrap_mnl_socket_get_portid(const struct mnl_socket *nl)
{
    (void)nl;
    return fake_portid;
}

ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t siz)
{
    (void)nl;
    const struct nlmsghdr *hdr = buf;
    assert(siz >= sizeof(*hdr));
    last_sent_seq = hdr->nlmsg_seq;
    return (ssize_t)siz;
}

ssize_t __wrap_mnl_socket_recvfrom(const struct mnl_socket *nl, void *buf, size_t siz)
{
    (void)nl;
    return recv(fake_fd, buf, siz, 0);
}

static struct nlmsghdr *init_ct_msg(void *buf, uint16_t type, uint32_t seq, uint32_t pid, int family)
{
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | type;
    nlh->nlmsg_flags = 0;
    nlh->nlmsg_seq = seq;
    nlh->nlmsg_pid = pid;
    struct nfgenmsg *gen = mnl_nlmsg_put_extra_header(nlh, sizeof(*gen));
    gen->nfgen_family = (uint8_t)family;
    gen->version = NFNETLINK_V0;
    gen->res_id = 0;
    return nlh;
}

static void put_tuple(struct nlmsghdr *nlh, uint16_t attr, const struct flow_tuple *t)
{
    struct nlattr *nest = mnl_attr_nest_start(nlh, attr);
    struct nlattr *ip = mnl_attr_nest_start(nlh, CTA_TUPLE_IP);
    if (t->family == AF_INET) {
        mnl_attr_put(nlh, CTA_IP_V4_SRC, 4, t->src);
        mnl_attr_put(nlh, CTA_IP_V4_DST, 4, t->dst);
    } else {
        mnl_attr_put(nlh, CTA_IP_V6_SRC, 16, t->src);
        mnl_attr_put(nlh, CTA_IP_V6_DST, 16, t->dst);
    }
    mnl_attr_nest_end(nlh, ip);
    struct nlattr *proto = mnl_attr_nest_start(nlh, CTA_TUPLE_PROTO);
    mnl_attr_put_u8(nlh, CTA_PROTO_NUM, t->protocol);
    mnl_attr_put_u16(nlh, CTA_PROTO_SRC_PORT, htons(t->src_port));
    mnl_attr_put_u16(nlh, CTA_PROTO_DST_PORT, htons(t->dst_port));
    mnl_attr_nest_end(nlh, proto);
    mnl_attr_nest_end(nlh, nest);
}

static struct flow_tuple mk_v4(const char *src, const char *dst, uint16_t sp, uint16_t dp, uint8_t proto)
{
    struct flow_tuple t = { .family = AF_INET, .protocol = proto, .src_port = sp, .dst_port = dp };
    assert(inet_pton(AF_INET, src, t.src) == 1);
    assert(inet_pton(AF_INET, dst, t.dst) == 1);
    return t;
}

static struct flow_tuple mk_v6(const char *src, const char *dst, uint16_t sp, uint16_t dp, uint8_t proto)
{
    struct flow_tuple t = { .family = AF_INET6, .protocol = proto, .src_port = sp, .dst_port = dp };
    assert(inet_pton(AF_INET6, src, t.src) == 1);
    assert(inet_pton(AF_INET6, dst, t.dst) == 1);
    return t;
}

static size_t build_ct_reply(void *buf, uint16_t msg_type, uint32_t seq, uint32_t pid,
                             const struct flow_tuple *orig, const struct flow_tuple *repl,
                             uint32_t id, bool with_status, uint32_t status)
{
    struct nlmsghdr *nlh = init_ct_msg(buf, msg_type, seq, pid, orig->family);
    put_tuple(nlh, CTA_TUPLE_ORIG, orig);
    put_tuple(nlh, CTA_TUPLE_REPLY, repl);
    mnl_attr_put_u32(nlh, CTA_ID, htonl(id));
    if (with_status)
        mnl_attr_put_u32(nlh, CTA_STATUS, htonl(status));
    return nlh->nlmsg_len;
}

static void test_timeout_resync(void)
{
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    fake_fd = pair[0];
    struct timeval tv = { .tv_usec = 250000 };
    assert(setsockopt(fake_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);

    struct conntrack tracker = { .sequence = 10, .zone = 0 };
    struct flow_tuple orig = mk_v4("192.0.2.10", "198.51.100.1", 40001, 443, IPPROTO_TCP);
    struct flow_tuple repl = mk_v4("198.51.100.1", "203.0.113.5", 443, 55001, IPPROTO_TCP);

    _Alignas(struct nlmsghdr) char pkt[1024];
    /* Pre-queue 2 stale replies (wrong seq, wrong pid) ahead of seq=11. */
    size_t len = build_ct_reply(pkt, IPCTNL_MSG_CT_NEW, 9, fake_portid, &orig, &repl, 1, true, IPS_CONFIRMED);
    assert(send(pair[1], pkt, len, 0) == (ssize_t)len);
    len = build_ct_reply(pkt, IPCTNL_MSG_CT_NEW, 11, fake_portid + 7, &orig, &repl, 2, true, IPS_CONFIRMED);
    assert(send(pair[1], pkt, len, 0) == (ssize_t)len);
    len = build_ct_reply(pkt, IPCTNL_MSG_CT_NEW, 11, fake_portid, &orig, &repl, 42, true, IPS_CONFIRMED | IPS_SRC_NAT);
    assert(send(pair[1], pkt, len, 0) == (ssize_t)len);

    struct conntrack_result ct = {0};
    assert(conntrack_find(&tracker, &orig, &ct) == 1);
    assert(last_sent_seq == 11 && ct.id == 42 && ct.source_nat && !ct.destination_nat && ct.confirmed);

    /* Stale reply with no matching follow-up must return EAGAIN (not EPROTO). */
    len = build_ct_reply(pkt, IPCTNL_MSG_CT_NEW, 11, fake_portid, &orig, &repl, 99, true, IPS_CONFIRMED);
    assert(send(pair[1], pkt, len, 0) == (ssize_t)len);
    uint64_t t0 = ct_mono_ns();
    errno = 0;
    assert(conntrack_find(&tracker, &orig, &ct) == -1);
    assert(errno == EAGAIN);
    uint64_t elapsed_ms = (ct_mono_ns() - t0) / 1000000ULL;
    assert(elapsed_ms >= 200 && elapsed_ms < 1000);

    close(pair[0]);
    close(pair[1]);
    fake_fd = -1;
}

static void test_destroy_nat_inference(void)
{
    struct conntrack tracker = { .watch_zone = 0 };
    _Alignas(struct nlmsghdr) char pkt[1024];

    struct {
        const char *label;
        struct flow_tuple orig, repl;
        bool snat, dnat;
    } cases[] = {
        { "v4 untranslated",
          mk_v4("192.0.2.10", "198.51.100.1", 40001, 80, IPPROTO_TCP),
          mk_v4("198.51.100.1", "192.0.2.10", 80, 40001, IPPROTO_TCP), false, false },
        { "v4 snat addr",
          mk_v4("192.0.2.10", "198.51.100.1", 40001, 80, IPPROTO_TCP),
          mk_v4("198.51.100.1", "203.0.113.5", 80, 40001, IPPROTO_TCP), true, false },
        { "v4 snat port",
          mk_v4("192.0.2.10", "198.51.100.1", 40001, 80, IPPROTO_TCP),
          mk_v4("198.51.100.1", "192.0.2.10", 80, 55001, IPPROTO_TCP), true, false },
        { "v4 dnat",
          mk_v4("198.51.100.1", "203.0.113.5", 50000, 8443, IPPROTO_TCP),
          mk_v4("192.0.2.20", "198.51.100.1", 443, 50000, IPPROTO_TCP), false, true },
        { "v4 double nat",
          mk_v4("192.0.2.10", "203.0.113.5", 40001, 8443, IPPROTO_TCP),
          mk_v4("192.0.2.20", "203.0.113.5", 443, 55001, IPPROTO_TCP), true, true },
        { "v6 untranslated",
          mk_v6("2001:db8:1::10", "2001:db8:2::1", 40001, 443, IPPROTO_UDP),
          mk_v6("2001:db8:2::1", "2001:db8:1::10", 443, 40001, IPPROTO_UDP), false, false },
        { "v6 snat",
          mk_v6("fd00::10", "2001:db8:2::1", 40001, 443, IPPROTO_UDP),
          mk_v6("2001:db8:2::1", "2001:db8:9::5", 443, 55001, IPPROTO_UDP), true, false },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        size_t len = build_ct_reply(pkt, IPCTNL_MSG_CT_DELETE, 1, 0,
                                    &cases[i].orig, &cases[i].repl, (uint32_t)(100 + i), false, 0);
        assert(len > 0);
        struct conntrack_result ct = {0};
        assert(parse_entry((const struct nlmsghdr *)pkt, &tracker, true, &ct) == 1);
        assert(ct.source_nat == cases[i].snat && ct.destination_nat == cases[i].dnat);
    }
}

static void write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    close(fd);
}

static void test_btf_builtin_detection(void)
{
    char tmpl[] = "/tmp/fpe-btf-test-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char btf_mod[256], sys_mod[256], sys_init[256], proc_max[256];
    snprintf(btf_mod, sizeof(btf_mod), "%s/btf_nf_conntrack", dir);
    snprintf(sys_mod, sizeof(sys_mod), "%s/sys_nf_conntrack", dir);
    snprintf(sys_init, sizeof(sys_init), "%s/sys_nf_conntrack/initstate", dir);
    snprintf(proc_max, sizeof(proc_max), "%s/nf_conntrack_max", dir);

    /* 1. Stock no-BTF kernel */
    assert(!btf_conntrack_check(false, btf_mod, sys_mod, sys_init, proc_max));

    /* 2. Built-in CONFIG_NF_CONNTRACK=y (vmlinux BTF, no module BTF, no initstate) */
    assert(mkdir(sys_mod, 0700) == 0);
    assert(btf_conntrack_check(true, btf_mod, sys_mod, sys_init, proc_max));

    /* 3. Modular without module BTF (initstate exists) -> false */
    write_file(sys_init, "live\n");
    assert(!btf_conntrack_check(true, btf_mod, sys_mod, sys_init, proc_max));

    /* 4. Modular with module BTF -> true */
    write_file(btf_mod, "x");
    assert(btf_conntrack_check(true, btf_mod, sys_mod, sys_init, proc_max));

    /* 5. Built-in without /sys/module dir, detected via proc_max */
    unlink(btf_mod);
    unlink(sys_init);
    rmdir(sys_mod);
    write_file(proc_max, "65536\n");
    assert(btf_conntrack_check(true, btf_mod, sys_mod, sys_init, proc_max));
    assert(!btf_conntrack_check(false, btf_mod, sys_mod, sys_init, proc_max));

    unlink(proc_max);
    rmdir(dir);
}

int main(void)
{
    test_timeout_resync();
    test_destroy_nat_inference();
    test_btf_builtin_detection();
    puts("conntrack_resilience: timeout resync, CTA_STATUS-less NAT inference, and built-in BTF ok");
    return 0;
}
