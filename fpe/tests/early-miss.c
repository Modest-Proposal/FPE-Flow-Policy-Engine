/* Bounded BPF_PROG_TEST_RUN comparison. Run under unshare --net.
 * Only the production WAN classifier loads. No hooks or real packets. */
#include "early_policy.h"
#include <arpa/inet.h>
#include <assert.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <string.h>

enum { repeats = 20000, rounds = 7 };
struct marker {
    struct bpf_object *obj;
    int prog, counters, active;
};

static struct marker load(const char *path)
{
    struct bpf_object *obj = bpf_object__open_file(path, NULL);
    assert(obj);
    struct bpf_program *wan = bpf_object__find_program_by_name(obj, "fpe_mark_wan"), *prog;
    assert(wan);
    bpf_object__for_each_program(prog, obj)
        assert(!bpf_program__set_autoload(prog, prog == wan));
    assert(!bpf_object__load(obj));
    int fd = bpf_program__fd(wan);
    struct bpf_prog_info info = {0};
    __u32 size = sizeof(info);
    assert(!bpf_prog_get_info_by_fd(fd, &info, &size));
    printf("%s verified=%u translated_bytes=%u\n", path, info.verified_insns, info.xlated_prog_len);
    return (struct marker){obj, fd, bpf_object__find_map_fd_by_name(obj, "counters"),
                           bpf_object__find_map_fd_by_name(obj, "early_active")};
}

static void publish(struct marker *m, unsigned family)
{
    struct early_table table = { .count = 1 };
    table.rules[0] = (struct early_rule){ .family = family, .protocol = IPPROTO_UDP,
                                          .local_prefix = family == 6 ? 128 : 32,
        .action = { .dscp = 26, .expires_ns = UINT64_MAX } };
    assert(inet_pton(family == 4 ? AF_INET : AF_INET6, family == 4 ? "192.0.2.2" : "2001:db8:1::2",
                     table.rules[0].local) == 1);
    table.replies[family == 6] = 1U << IPPROTO_UDP;
    assert(!early_publish(m->active, &table));
}

static __u64 misses(int fd)
{
    int n = libbpf_num_possible_cpus();
    assert(n > 0);
    __u64 values[n], sum = 0;
    __u32 key = fpe_unmatched;
    assert(!bpf_map_lookup_elem(fd, &key, values));
    for (int i = 0; i < n; ++i)
        sum += values[i];
    return sum;
}

static unsigned measure(struct marker *m, const unsigned char *data, unsigned length)
{
    struct bpf_test_run_opts opts = { .sz = sizeof(opts), .data_in = data, .data_size_in = length,
                                      .repeat = repeats };
    __u64 before = misses(m->counters);
    assert(!bpf_prog_test_run_opts(m->prog, &opts));
    assert(opts.retval == (__u32)-1 && misses(m->counters) == before + repeats);
    return opts.duration;
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    struct marker stock = load(argv[1]), early = load(argv[2]);
    /* Synthetic Ethernet/IP/UDP headers, no payload. Parser and kfunc use
     * only the tuple. Test-run does not deliver these frames to the stack. */
    for (int family = 4; family <= 6; family += 2) {
        unsigned char data[62] = {0}, *ip = data + 14;
        unsigned len = family == 4 ? 42 : 62;
        if (family == 4) {
            data[12] = 8;
            ip[0] = 0x45; ip[3] = 28; ip[9] = IPPROTO_UDP;
            inet_pton(AF_INET, "198.18.0.2", ip + 12);
            inet_pton(AF_INET, "198.18.0.1", ip + 16);
        } else {
            data[12] = 0x86; data[13] = 0xdd;
            ip[0] = 0x60; ip[5] = 8; ip[6] = IPPROTO_UDP;
            inet_pton(AF_INET6, "2001:db8:2::2", ip + 8);
            inet_pton(AF_INET6, "2001:db8:1::2", ip + 24);
        }
        __be16 ports[] = { htons(49002), htons(49001), htons(8) };
        memcpy(data + len - 8, ports, sizeof(ports));
        printf("IPv%d ns/run stock gated lookup\n", family);
        for (int round = -1; round < rounds; round++) {
            unsigned ns[3];
            for (int i = 0; i < 3; i++) {
                int which = (i + round + 3) % 3;
                if (which)
                    publish(&early, which == 1 ? 10 - family : family);
                ns[which] = measure(which ? &early : &stock, data, len);
            }
            if (round >= 0)
                printf("%u %u %u\n", ns[0], ns[1], ns[2]);
        }
    }
    bpf_object__close(early.obj);
    bpf_object__close(stock.obj);
}
