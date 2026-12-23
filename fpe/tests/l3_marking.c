/* Host-side test for #294 L3 raw-IP WAN marking (fpe_mark_wan_l3 / fpe_wash_wan_l3). */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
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

static __u8 packet[128];
static __u64 counts[fpe_counter_count];
static struct decision verdict;
static struct flow_key last_key;
static bool have_verdict;
static unsigned writes;

static void *lookup(void *map, const void *key)
{
    if (map == &counters)
        return &counts[*(const __u32 *)key];
    if (map == &early_active)
        return NULL;
    assert(map == &decisions);
    last_key = *(const struct flow_key *)key;
    return have_verdict ? &verdict : NULL;
}

static __u64 current_time(void)
{
    return 100;
}

static long store_bytes(struct __sk_buff *skb, __u32 offset, const void *data, __u32 length, __u64 flags)
{
    assert(offset <= skb->len && length <= skb->len - offset);
    assert(flags == BPF_F_RECOMPUTE_CSUM);
    ++writes;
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

static __u16 ipv4_checksum(const __u8 *hdr, size_t len)
{
    __u32 sum = 0;
    for (size_t i = 0; i < len; i += 2)
        sum += ((__u32)hdr[i] << 8) | hdr[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (__u16)~sum;
}

static void reset_state(void)
{
    memset(packet, 0, sizeof(packet));
    memset(counts, 0, sizeof(counts));
    memset(&verdict, 0, sizeof(verdict));
    memset(&last_key, 0, sizeof(last_key));
    have_verdict = false;
    writes = 0;
}

static void build_raw_ipv4(__u8 proto, __u8 dscp, __u8 ecn)
{
    /* Raw IPv4 at offset 0 (no 14-byte Ethernet header), 20-byte IP + 8-byte L4 */
    packet[0] = 0x45;
    packet[1] = (dscp << 2) | (ecn & 3);
    packet[2] = 0;
    packet[3] = 28;
    packet[8] = 64;
    packet[9] = proto;
    packet[12] = 198; packet[13] = 51; packet[14] = 100; packet[15] = 10;
    packet[16] = 192; packet[17] = 0;  packet[18] = 2;   packet[19] = 2;
    __u16 csum = ipv4_checksum(packet, 20);
    packet[10] = csum >> 8;
    packet[11] = csum & 0xff;
    /* sport=443, dport=51234 */
    packet[20] = 0x01; packet[21] = 0xbb;
    packet[22] = 0xc8; packet[23] = 0x22;
}

static void build_raw_ipv6(__u8 proto, __u8 dscp, __u8 ecn)
{
    /* Raw IPv6 at offset 0, 40-byte IP + 8-byte L4 */
    packet[0] = 0x60 | (dscp >> 2);
    packet[1] = (dscp << 6) | ((ecn & 3) << 4);
    packet[4] = 0;
    packet[5] = 8;
    packet[6] = proto;
    packet[7] = 64;
    packet[8] = 0x20; packet[9] = 0x01; packet[10] = 0x0d; packet[11] = 0xb8; packet[23] = 1;
    packet[24] = 0x20; packet[25] = 0x01; packet[26] = 0x0d; packet[27] = 0xb8; packet[39] = 2;
    /* sport=443, dport=51234 */
    packet[40] = 0x01; packet[41] = 0xbb;
    packet[42] = 0xc8; packet[43] = 0x22;
}

int main(void)
{
    test_bpf_map_lookup_elem = lookup;
    test_bpf_ktime_get_ns = current_time;
    test_bpf_skb_store_bytes = store_bytes;
    test_bpf_skb_load_bytes = load_bytes;

    /* 1. Raw L3 IPv4 UDP download mark (ECN=3 preserved, checksum valid, TC_ACT_UNSPEC, mark untouched) */
    reset_state();
    build_raw_ipv4(IPPROTO_UDP, 8, 3);
    have_verdict = true;
    verdict.dscp = 26;
    verdict.expires_ns = ~0ULL;
    struct __sk_buff skb = { .len = 28, .mark = 0x1234 };
    assert(fpe_mark_wan_l3(&skb) == TC_ACT_UNSPEC);
    assert(skb.mark == 0x1234);
    assert(last_key.ifindex == FPE_WAN_SCOPE);
    assert(last_key.family == 4 && last_key.protocol == IPPROTO_UDP);
    assert((packet[1] >> 2) == 26 && (packet[1] & 3) == 3);
    assert(ipv4_checksum(packet, 20) == 0);
    assert(counts[fpe_marked] == 1 && writes == 1);

    /* 2. Raw L3 IPv6 TCP download mark (ECN=2 preserved) */
    reset_state();
    build_raw_ipv6(IPPROTO_TCP, 0, 2);
    have_verdict = true;
    verdict.dscp = 46;
    verdict.expires_ns = ~0ULL;
    skb.len = 48;
    skb.mark = 0x5678;
    assert(fpe_mark_wan_l3(&skb) == TC_ACT_UNSPEC);
    assert(skb.mark == 0x5678);
    assert(last_key.ifindex == FPE_WAN_SCOPE);
    assert(last_key.family == 6 && last_key.protocol == IPPROTO_TCP);
    __u16 tc = ((__u16)packet[0] << 8) | packet[1];
    assert(((tc >> 6) & 63) == 46 && ((tc >> 4) & 3) == 2);
    assert(counts[fpe_marked] == 1 && writes == 1);

    /* 3. Strict wash on unmatched raw L3 IPv4 packet clears DSCP to CS0 while preserving ECN */
    reset_state();
    build_raw_ipv4(IPPROTO_TCP, 34, 1);
    have_verdict = false;
    skb.len = 28;
    assert(fpe_wash_wan_l3(&skb) == TC_ACT_UNSPEC);
    assert((packet[1] >> 2) == 0 && (packet[1] & 3) == 1);
    assert(ipv4_checksum(packet, 20) == 0);
    assert(counts[fpe_unmatched] == 1 && counts[fpe_washed] == 1 && writes == 1);

    /* 4. Non-IPv4/IPv6 raw L3 payload hits parser skip cleanly */
    reset_state();
    packet[0] = 0x35;
    skb.len = 28;
    assert(fpe_mark_wan_l3(&skb) == TC_ACT_UNSPEC);
    assert(counts[fpe_parser_skip] == 1 && writes == 0);

    /* 5. Ethernet hook (fpe_mark_wan) still skips raw L3 packets without Ethernet header */
    reset_state();
    build_raw_ipv4(IPPROTO_UDP, 8, 0);
    skb.len = 28;
    assert(fpe_mark_wan(&skb) == TC_ACT_UNSPEC);
    assert(counts[fpe_parser_skip] == 1 && writes == 0);

    puts("L3 raw-IP WAN marking and strict wash tests passed (IPv4/IPv6, ECN, checksum, parser skip).");
    return 0;
}
