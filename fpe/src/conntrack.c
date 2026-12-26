// SPDX-License-Identifier: GPL-2.0-or-later
#define _DEFAULT_SOURCE
#include "conntrack_request.h"

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

struct conntrack {
    struct mnl_socket *handle, *watch;
    uint32_t sequence;
    uint16_t zone, watch_zone;
    int (*destroyed)(void *, const struct conntrack_result *);
    void *watch_context;
#ifdef FPE_NATIVE_DPI
    bool birth_evidence, timestamp_evidence;
#endif
};

static struct mnl_socket *open_socket(void)
{
    struct mnl_socket *socket = mnl_socket_open2(NETLINK_NETFILTER, SOCK_CLOEXEC);
    if (socket && mnl_socket_bind(socket, 0, MNL_SOCKET_AUTOPID) < 0) {
        int error = errno;
        mnl_socket_close(socket);
        errno = error;
        return NULL;
    }
    return socket;
}

struct conntrack *conntrack_open(uint16_t zone)
{
    struct conntrack *tracker = calloc(1, sizeof(*tracker));
    if (!tracker)
        return NULL;
    tracker->zone = zone;
    tracker->handle = open_socket();
    struct timeval timeout = { .tv_usec = 250000 };
    if (!tracker->handle ||
        setsockopt(mnl_socket_get_fd(tracker->handle), SOL_SOCKET, SO_RCVTIMEO,
                   &timeout, sizeof(timeout)) < 0) {
        int error = errno;
        conntrack_close(tracker);
        errno = error;
        return NULL;
    }
    return tracker;
}

#ifdef FPE_NATIVE_DPI
static const char timestamp_path[] = "/proc/sys/net/netfilter/nf_conntrack_timestamp";
static const char accounting_path[] = "/proc/sys/net/netfilter/nf_conntrack_acct";

enum conntrack_state conntrack_sysctl_state(const char *path)
{
    FILE *file = fopen(path, "r");
    if (!file)
        return ct_unavailable;
    int value = fgetc(file);
    int end = fgetc(file);
    bool valid = (end == EOF || (end == '\n' && fgetc(file) == EOF)) && !ferror(file);
    fclose(file);
    if (!valid || (value != '0' && value != '1'))
        return ct_unavailable;
    return value == '1' ? ct_enabled : ct_disabled;
}

const char *conntrack_state_name(enum conntrack_state state)
{
    return state == ct_enabled ? "enabled" : state == ct_disabled ? "disabled" : "unavailable";
}

/* Presence only. Never scan the symbol table or infer verifier acceptance. */
static bool readable_data(const char *path)
{
    FILE *file = fopen(path, "r");
    if (!file)
        return false;
    bool present = fgetc(file) != EOF;
    fclose(file);
    return present;
}

static bool btf_conntrack_check(bool btf_vmlinux, const char *btf_mod,
                                const char *sys_mod, const char *sys_initstate,
                                const char *proc_max)
{
    if (readable_data(btf_mod))
        return true;
    return btf_vmlinux &&
           (access(sys_mod, F_OK) == 0 || readable_data(proc_max)) &&
           access(sys_initstate, F_OK) != 0;
}

struct conntrack_capabilities conntrack_capabilities_read(void)
{
    bool btf_vmlinux = readable_data("/sys/kernel/btf/vmlinux");
    return (struct conntrack_capabilities) {
        .conntrack_timestamp_state = conntrack_sysctl_state(timestamp_path),
        .conntrack_acct_state = conntrack_sysctl_state(accounting_path),
        .btf_vmlinux = btf_vmlinux,
        .btf_nf_conntrack = btf_conntrack_check(btf_vmlinux, "/sys/kernel/btf/nf_conntrack",
                                                "/sys/module/nf_conntrack",
                                                "/sys/module/nf_conntrack/initstate",
                                                "/proc/sys/net/netfilter/nf_conntrack_max"),
        .kallsyms_available = readable_data("/proc/kallsyms"),
    };
}

void conntrack_collect_timestamp(struct conntrack *tracker)
{
    tracker->timestamp_evidence = true;
}

void conntrack_collect_birth_evidence(struct conntrack *tracker)
{
    conntrack_collect_timestamp(tracker);
    tracker->birth_evidence = true;
}
#endif

void conntrack_close(struct conntrack *tracker)
{
    if (!tracker)
        return;
    if (tracker->handle)
        mnl_socket_close(tracker->handle);
    if (tracker->watch)
        mnl_socket_close(tracker->watch);
    free(tracker);
}

static int invalid_message(void)
{
    errno = EPROTO;
    return -1;
}

/* libmnl stops iterating at a damaged attribute. Reject any leftover bytes
 * instead of interpreting a truncated zone or identity as an absent field. */
struct attributes {
    const struct nlattr **items;
    unsigned int max;
    int remaining;
};

static int collect(const struct nlattr *attr, void *data)
{
    struct attributes *attrs = data;
    unsigned int type = mnl_attr_get_type(attr);
    attrs->remaining -= MNL_ALIGN(mnl_attr_get_len(attr));
    if (type <= attrs->max)
        attrs->items[type] = attr;
    return MNL_CB_OK;
}

static bool nested(const struct nlattr *attr, const struct nlattr **items, unsigned int max)
{
    if (!attr || mnl_attr_validate(attr, MNL_TYPE_NESTED) < 0)
        return false;
    struct attributes attrs = { items, max, mnl_attr_get_payload_len(attr) };
    return mnl_attr_parse_nested(attr, collect, &attrs) >= 0 && !attrs.remaining;
}

static bool valid(const struct nlattr *attr, enum mnl_attr_data_type type)
{
    return attr && mnl_attr_validate(attr, type) == 0;
}

/* Ignore unrelated protocols on the shared DESTROY group. */
static int parse_tuple(const struct nlattr *attr, int family, struct flow_tuple *tuple)
{
    const struct nlattr *parts[CTA_TUPLE_MAX + 1] = {0};
    const struct nlattr *ip[CTA_IP_MAX + 1] = {0}, *proto[CTA_PROTO_MAX + 1] = {0};
    if (!nested(attr, parts, CTA_TUPLE_MAX) ||
        !nested(parts[CTA_TUPLE_PROTO], proto, CTA_PROTO_MAX) ||
        !valid(proto[CTA_PROTO_NUM], MNL_TYPE_U8))
        return invalid_message();
    tuple->protocol = mnl_attr_get_u8(proto[CTA_PROTO_NUM]);
    if (tuple->protocol != IPPROTO_TCP && tuple->protocol != IPPROTO_UDP)
        return 0;
    if (!nested(parts[CTA_TUPLE_IP], ip, CTA_IP_MAX) ||
        !valid(proto[CTA_PROTO_SRC_PORT], MNL_TYPE_U16) ||
        !valid(proto[CTA_PROTO_DST_PORT], MNL_TYPE_U16))
        return invalid_message();
    bool v4 = family == AF_INET;
    const struct nlattr *src = ip[v4 ? CTA_IP_V4_SRC : CTA_IP_V6_SRC];
    const struct nlattr *dst = ip[v4 ? CTA_IP_V4_DST : CTA_IP_V6_DST];
    size_t size = v4 ? 4 : 16;
    if (!src || !dst || mnl_attr_validate2(src, MNL_TYPE_BINARY, size) < 0 ||
        mnl_attr_validate2(dst, MNL_TYPE_BINARY, size) < 0)
        return invalid_message();
    tuple->family = family;
    memcpy(tuple->src, mnl_attr_get_payload(src), size);
    memcpy(tuple->dst, mnl_attr_get_payload(dst), size);
    tuple->src_port = ntohs(mnl_attr_get_u16(proto[CTA_PROTO_SRC_PORT]));
    tuple->dst_port = ntohs(mnl_attr_get_u16(proto[CTA_PROTO_DST_PORT]));
    return 1;
}

#ifdef FPE_NATIVE_DPI
static int counters(const struct nlattr *attr, uint64_t *packets, uint64_t *bytes)
{
    const struct nlattr *a[CTA_COUNTERS_MAX + 1] = {0};
    if (!attr)
        return 0;
    if (!nested(attr, a, CTA_COUNTERS_MAX))
        return invalid_message();
    if (a[CTA_COUNTERS_BYTES]) {
        if (!valid(a[CTA_COUNTERS_BYTES], MNL_TYPE_U64))
            return invalid_message();
        if (bytes)
            *bytes = be64toh(mnl_attr_get_u64(a[CTA_COUNTERS_BYTES]));
    }
    if (!a[CTA_COUNTERS_PACKETS])
        return 0;
    if (!valid(a[CTA_COUNTERS_PACKETS], MNL_TYPE_U64))
        return invalid_message();
    *packets = be64toh(mnl_attr_get_u64(a[CTA_COUNTERS_PACKETS]));
    return !bytes || a[CTA_COUNTERS_BYTES];
}
#endif

static int parse_entry(const struct nlmsghdr *msg, struct conntrack *tracker, bool destroy,
                       struct conntrack_result *ct)
{
    if (mnl_nlmsg_get_payload_len(msg) < sizeof(struct nfgenmsg))
        return invalid_message();
    const struct nfgenmsg *gen = mnl_nlmsg_get_payload(msg);
    int family = gen->nfgen_family;
    if (family != AF_INET && family != AF_INET6)
        return 0;
    const struct nlattr *a[CTA_MAX + 1] = {0};
    struct attributes attrs = { a, CTA_MAX, mnl_nlmsg_get_payload_len(msg) - sizeof(*gen) };
    if (mnl_attr_parse(msg, sizeof(*gen), collect, &attrs) < 0 || attrs.remaining ||
        (a[CTA_ZONE] && !valid(a[CTA_ZONE], MNL_TYPE_U16)))
        return invalid_message();
    uint16_t zone = a[CTA_ZONE] ? ntohs(mnl_attr_get_u16(a[CTA_ZONE])) : 0;
    if (zone != (destroy ? tracker->watch_zone : tracker->zone))
        return 0;
    int rc = parse_tuple(a[CTA_TUPLE_ORIG], family, &ct->original);
    if (rc <= 0)
        return rc;
    if (!valid(a[CTA_ID], MNL_TYPE_U32) ||
        ((!destroy || a[CTA_STATUS]) && !valid(a[CTA_STATUS], MNL_TYPE_U32)) ||
        (a[CTA_MARK] && !valid(a[CTA_MARK], MNL_TYPE_U32)))
        return invalid_message();
    if ((!destroy || a[CTA_TUPLE_REPLY]) &&
        (parse_tuple(a[CTA_TUPLE_REPLY], family, &ct->response) != 1 ||
         ct->response.protocol != ct->original.protocol))
        return invalid_message();
    uint32_t status = a[CTA_STATUS] ? ntohl(mnl_attr_get_u32(a[CTA_STATUS])) : 0;
    ct->id = ntohl(mnl_attr_get_u32(a[CTA_ID]));
    ct->mark = a[CTA_MARK] ? ntohl(mnl_attr_get_u32(a[CTA_MARK])) : 0;
    if (destroy && !a[CTA_STATUS] && a[CTA_TUPLE_REPLY]) {
        /* Linux ctnetlink omits CTA_STATUS on IPCT_DESTROY; infer NAT from tuples. */
        size_t addr_len = family == AF_INET6 ? 16 : 4;
        ct->source_nat = ct->response.dst_port != ct->original.src_port ||
                         memcmp(ct->response.dst, ct->original.src, addr_len) != 0;
        ct->destination_nat = ct->response.src_port != ct->original.dst_port ||
                              memcmp(ct->response.src, ct->original.dst, addr_len) != 0;
    } else {
        ct->source_nat = (status & IPS_SRC_NAT) != 0;
        ct->destination_nat = (status & IPS_DST_NAT) != 0;
    }
#ifdef FPE_NATIVE_DPI
    ct->confirmed = (status & (IPS_CONFIRMED | IPS_DYING)) == IPS_CONFIRMED;
    if (tracker->timestamp_evidence && a[CTA_TIMESTAMP]) {
        const struct nlattr *ts[CTA_TIMESTAMP_MAX + 1] = {0};
        if (!nested(a[CTA_TIMESTAMP], ts, CTA_TIMESTAMP_MAX))
            return invalid_message();
        if (ts[CTA_TIMESTAMP_START]) {
            if (!valid(ts[CTA_TIMESTAMP_START], MNL_TYPE_U64))
                return invalid_message();
            ct->started_ns = be64toh(mnl_attr_get_u64(ts[CTA_TIMESTAMP_START]));
        }
    }
    if (tracker->birth_evidence && !destroy) {
        int orig = counters(a[CTA_COUNTERS_ORIG], &ct->original_packets, &ct->original_bytes);
        int reply = counters(a[CTA_COUNTERS_REPLY], &ct->reply_packets, NULL);
        if (orig < 0 || reply < 0)
            return -1;
        ct->account_valid = orig && reply;
    }
#endif
    return 1;
}

int conntrack_watch(struct conntrack *tracker, uint16_t zone,
                    int (*destroyed)(void *, const struct conntrack_result *), void *context)
{
    struct mnl_socket *watch = open_socket();
    if (!watch)
        return -1;
    int rcvbuf = 2 * 1024 * 1024;
    int watch_fd = mnl_socket_get_fd(watch);
    if (setsockopt(watch_fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) < 0)
        (void)setsockopt(watch_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    int group = NFNLGRP_CONNTRACK_DESTROY;
    if (mnl_socket_setsockopt(watch, NETLINK_ADD_MEMBERSHIP, &group, sizeof(group)) < 0 ||
        fcntl(watch_fd, F_SETFL, O_NONBLOCK) < 0) {
        int error = errno;
        mnl_socket_close(watch);
        errno = error;
        return -1;
    }
    if (tracker->watch)
        mnl_socket_close(tracker->watch);
    tracker->watch = watch;
    tracker->watch_zone = zone;
    tracker->destroyed = destroyed;
    tracker->watch_context = context;
    return 0;
}

int conntrack_watch_fd(const struct conntrack *tracker)
{
    return tracker && tracker->watch ? mnl_socket_get_fd(tracker->watch) : -1;
}

int conntrack_drain(struct conntrack *tracker)
{
    if (!tracker || !tracker->watch)
        return 0;
    _Alignas(struct nlmsghdr) char buf[8192];
    for (;;) {
        int len = mnl_socket_recvfrom(tracker->watch, buf, sizeof(buf));
        if (len < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return 0;
            /* ENOBUFS means lost lifecycle events. Fail closed. */
            return -1;
        }
        if (!len)
            return invalid_message();
        for (struct nlmsghdr *msg = (void *)buf; mnl_nlmsg_ok(msg, len); msg = mnl_nlmsg_next(msg, &len)) {
            if (msg->nlmsg_type == NLMSG_OVERRUN) {
                errno = ENOBUFS;
                return -1;
            }
            if (msg->nlmsg_type != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE))
                continue;
            struct conntrack_result ct = {0};
            int rc = parse_entry(msg, tracker, true, &ct);
            if (rc < 0 || (rc && tracker->destroyed(tracker->watch_context, &ct) < 0))
                return -1;
        }
        if (len)
            return invalid_message();
    }
}

static bool matches(const struct flow_tuple *tuple, const struct flow_tuple *query)
{
    size_t size = query->family == AF_INET ? 4 : 16;
    return tuple->family == query->family && tuple->protocol == query->protocol &&
        tuple->src_port == query->src_port && tuple->dst_port == query->dst_port &&
        !memcmp(tuple->src, query->src, size) && !memcmp(tuple->dst, query->dst, size);
}

static uint64_t ct_mono_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int lookup(struct conntrack *tracker, const struct flow_tuple *tuple,
                  struct conntrack_result *result)
{
    _Alignas(struct nlmsghdr) char buf[8192];
    if (!++tracker->sequence)
        ++tracker->sequence;
    struct nlmsghdr *msg = ct_request(buf, IPCTNL_MSG_CT_GET, tracker->sequence, tuple, tracker->zone);
    ssize_t sent;
    do {
        sent = mnl_socket_sendto(tracker->handle, msg, msg->nlmsg_len);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0)
        return -1;
    const uint32_t portid = mnl_socket_get_portid(tracker->handle);
    const int fd = mnl_socket_get_fd(tracker->handle);
    uint64_t deadline_ns = 0;
    int len;
    for (;;) {
        if (deadline_ns) {
            uint64_t now_ns = ct_mono_ns();
            if (!now_ns || now_ns >= deadline_ns) {
                errno = EAGAIN;
                return -1;
            }
            uint64_t rem_ns = deadline_ns - now_ns;
            int rem_ms = (int)((rem_ns + 999999ULL) / 1000000ULL);
            if (rem_ms < 1)
                rem_ms = 1;
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            int ready = poll(&pfd, 1, rem_ms);
            if (ready < 0) {
                if (errno == EINTR)
                    continue;
                return -1;
            }
            if (ready == 0) {
                errno = EAGAIN;
                return -1;
            }
        }
        do {
            len = mnl_socket_recvfrom(tracker->handle, buf, sizeof(buf));
        } while (len < 0 && errno == EINTR);
        if (len < 0)
            return -1;
        msg = (struct nlmsghdr *)buf;
        if (!mnl_nlmsg_ok(msg, len))
            return invalid_message();
        if (msg->nlmsg_seq != tracker->sequence || msg->nlmsg_pid != portid) {
            if (!deadline_ns) {
                uint64_t now_ns = ct_mono_ns();
                if (!now_ns)
                    return invalid_message();
                deadline_ns = now_ns + 250000000ULL;
            }
            continue;
        }
        break;
    }
    if (msg->nlmsg_type == NLMSG_ERROR) {
        if (mnl_cb_run(buf, len, tracker->sequence, msg->nlmsg_pid, NULL, NULL) < 0)
            return errno == ENOENT ? 0 : -1;
        return invalid_message();
    }
    struct conntrack_result ct = {0};
    if (msg->nlmsg_type != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW) ||
        parse_entry(msg, tracker, false, &ct) != 1)
        return invalid_message();
    if (!matches(&ct.original, tuple)) {
        if (!matches(&ct.response, tuple))
            return invalid_message();
        ct.reply = true;
    }
    *result = ct;
    return 1;
}

int conntrack_find(struct conntrack *tracker, const struct flow_tuple *tuple,
                   struct conntrack_result *result)
{
    int status = lookup(tracker, tuple, result);
    bool reversed = status == 0;
    if (reversed) {
        /* On the LAN, a NATed reply can appear as the reverse of the original tuple. */
        struct flow_tuple reverse = *tuple;
        memcpy(reverse.src, tuple->dst, sizeof(reverse.src));
        memcpy(reverse.dst, tuple->src, sizeof(reverse.dst));
        reverse.src_port = tuple->dst_port;
        reverse.dst_port = tuple->src_port;
        status = lookup(tracker, &reverse, result);
    }
    if (status == 1)
        result->reversed = reversed;
    return status;
}
