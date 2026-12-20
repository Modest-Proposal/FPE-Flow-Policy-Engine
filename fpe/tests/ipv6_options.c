/* Linux host-side parser test, using the classifier's libbpf headers. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

static void *(*test_bpf_map_lookup_elem)(void *, const void *);
static __u64 (*test_bpf_ktime_get_ns)(void);
static long (*test_bpf_skb_store_bytes)(struct __sk_buff *, __u32, const void *, __u32, __u64);
static long (*test_bpf_skb_load_bytes)(const void *, __u32, void *, __u32);

#define bpf_map_lookup_elem test_bpf_map_lookup_elem
#define bpf_ktime_get_ns test_bpf_ktime_get_ns
#define bpf_skb_store_bytes test_bpf_skb_store_bytes
#define bpf_skb_load_bytes test_bpf_skb_load_bytes

#include "../bpf/mark.bpf.c"

static __u8 packet[14 + 40 + 64];
static __u64 counts[fpe_counter_count];
static struct decision verdict;
static bool have_verdict;
static bool reject_write;
static unsigned clock_reads;

static void *lookup(void *map, const void *key)
{
    if (map == &counters)
        return &counts[*(const __u32 *)key];
    return have_verdict ? &verdict : NULL;
}

static __u64 current_time(void)
{
    ++clock_reads;
    return 10;
}

static long store_bytes(struct __sk_buff *skb, __u32 offset, const void *data, __u32 length, __u64 flags)
{
    assert(offset <= skb->len && length <= skb->len - offset);
    assert(flags == BPF_F_RECOMPUTE_CSUM);
    if (reject_write)
        return -1;
    memcpy(packet + offset, data, length);
    return 0;
}

static long load_bytes(const void *context, __u32 offset, void *output, __u32 length)
{
    const struct __sk_buff *skb = context;

    if (offset > skb->len || length > skb->len - offset)
        return -1;
    memcpy(output, packet + offset, length);
    return 0;
}

static int parse(const __u8 *options, size_t count, __u8 protocol, __u8 length_field,
                 __u16 payload_length, __u32 trim)
{
    struct __sk_buff skb = { .len = 54 + count * 8 + 20 - trim };
    struct flow_key key = {};
    __u8 header[40] = {};
    __u32 network_offset = 0;

    memset(packet, 0, sizeof(packet));
    packet[12] = 0x86;
    packet[13] = 0xdd;
    packet[14] = 0x60;
    packet[18] = payload_length >> 8;
    packet[19] = payload_length;
    packet[20] = count ? options[0] : protocol;
    for (size_t i = 0; i < count; ++i) {
        packet[54 + i * 8] = i + 1 < count ? options[i + 1] : protocol;
        packet[55 + i * 8] = length_field;
    }
    packet[54 + 8 * count + 1] = 53;
    packet[54 + 8 * count + 3] = 80;

    int result = parse_packet(&skb, &key, &network_offset, header);
    if (!result) {
        const __u8 ports[] = {0, 53, 0, 80};
        assert(key.family == 6 && key.protocol == protocol && network_offset == 14);
        assert(!memcmp(key.ports, ports, sizeof(ports)));
    }
    return result;
}

int main(void)
{
    const __u8 destination[] = {IPPROTO_DSTOPTS};
    const __u8 hop_and_destination[] = {IPPROTO_HOPOPTS, IPPROTO_DSTOPTS};
    const __u8 misplaced_hop[] = {IPPROTO_DSTOPTS, IPPROTO_HOPOPTS};
    const __u8 limit[] = {IPPROTO_DSTOPTS, IPPROTO_DSTOPTS, IPPROTO_DSTOPTS,
                          IPPROTO_DSTOPTS, IPPROTO_DSTOPTS};
    const __u8 fragment[] = {IPPROTO_FRAGMENT};
    const __u8 routing[] = {IPPROTO_ROUTING};

    bpf_skb_load_bytes = load_bytes;
    /* Empty linear head forces helper reads, including stacked VLAN and IPv4 options. */
    const __u8 tagged[] = { [12] = 0x88, 0xa8, 0, 1, 0x81, 0, 0, 2, 8, 0,
                            0x46, 0, 0, 32, [31] = IPPROTO_UDP, [46] = 0, 53, 0, 80, 0, 8, 0, 0 };
    memcpy(packet, tagged, sizeof(tagged));
    struct __sk_buff vlan = { .len = sizeof(tagged) };
    struct flow_key key = {};
    __u8 header[12];
    __u32 offset;
    assert(!parse_packet(&vlan, &key, &offset, header));
    assert(offset == 22 && key.family == 4 && key.ports[1] == 53 && key.ports[3] == 80);
    packet[28] = 0x20;
    assert(parse_packet(&vlan, &key, &offset, header));

    assert(!parse(NULL, 0, IPPROTO_UDP, 0, 20, 0));
    assert(!parse(destination, 1, IPPROTO_UDP, 0, 28, 0));
    assert(!parse(hop_and_destination, 2, IPPROTO_TCP, 0, 36, 0));
    assert(!parse(limit, 4, IPPROTO_UDP, 0, 52, 0));
    assert(parse(limit, 5, IPPROTO_UDP, 0, 60, 0));
    assert(parse(misplaced_hop, 2, IPPROTO_UDP, 0, 36, 0));
    assert(parse(destination, 1, IPPROTO_UDP, 3, 28, 0));
    assert(parse(destination, 1, IPPROTO_UDP, 0, 11, 0));
    assert(parse(destination, 1, IPPROTO_UDP, 0, 28, 1));
    assert(parse(fragment, 1, IPPROTO_UDP, 0, 28, 0));
    assert(parse(routing, 1, IPPROTO_UDP, 0, 28, 0));

    bpf_map_lookup_elem = lookup;
    bpf_ktime_get_ns = current_time;
    bpf_skb_store_bytes = store_bytes;
    struct __sk_buff skb = { .len = 74 };
    assert(!parse(NULL, 0, IPPROTO_UDP, 0, 20, 0));
    packet[20] = IPPROTO_ICMPV6;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_parser_skip] == 1);
    packet[20] = IPPROTO_UDP;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_unmatched] == 1);
    have_verdict = true;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_expired] == 1);
    verdict.expires_ns = 20;
    verdict.observe = 1;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_observed] == 1);
    verdict.observe = 0;
    verdict.dscp = 26;
    verdict.preserve = 1;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_preserved] == 1);
    verdict.preserve = 0;
    reject_write = true;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_write_error] == 1);
    assert(packet[14] == 0x60 && packet[15] == 0);
    reject_write = false;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_marked] == 1);
    assert(clock_reads > 0);
    clock_reads = 0;
    verdict.expires_ns = ~0ULL;
    assert(mark_packet(&skb, 0) == TC_ACT_UNSPEC && counts[fpe_unchanged] == 1);
    assert(clock_reads == 0);
}
