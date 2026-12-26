// SPDX-License-Identifier: GPL-2.0-or-later
/* Host-side unit tests for stock mark.bpf.c + early_policy.c A2 fixes (#331). */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "../src/early_policy.h"
#include "../src/policy.h"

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
static __u64 now_ns = 1000;
static struct decision stored_verdict;
static bool have_verdict;
static struct early_table table_data;
static bool have_table;
static unsigned writes;

static void *lookup(void *map, const void *key)
{
    if (map == &counters)
        return &counts[*(const __u32 *)key];
    if (map == &decisions)
        return have_verdict ? &stored_verdict : NULL;
    if (map == &early_active)
        return have_table ? (void *)&table_data : NULL;
    if (map == &table_data)
        return &table_data;
    return NULL;
}

static __u64 current_time(void) { return now_ns; }

static long store_bytes(struct __sk_buff *skb, __u32 offset, const void *data, __u32 length, __u64 flags)
{
    assert(offset <= skb->len && length <= skb->len - offset);
    assert(flags == BPF_F_RECOMPUTE_CSUM);
    writes++;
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

static void reset(void)
{
    memset(packet, 0, sizeof(packet));
    memset(counts, 0, sizeof(counts));
    memset(&stored_verdict, 0, sizeof(stored_verdict));
    memset(&table_data, 0, sizeof(table_data));
    have_verdict = false;
    have_table = false;
    writes = 0;
    now_ns = 1000;
}

static void build_eth_udp4(__u8 dscp, const __u8 mac[6])
{
    if (mac)
        memcpy(packet + 6, mac, 6);
    packet[12] = 0x08; packet[13] = 0x00;
    __u8 *ip = packet + 14;
    ip[0] = 0x45;
    ip[1] = (__u8)(dscp << 2);
    ip[2] = 0; ip[3] = 28;
    ip[8] = 64; ip[9] = IPPROTO_UDP;
    ip[12] = 192; ip[13] = 0; ip[14] = 2; ip[15] = 10;
    ip[16] = 198; ip[17] = 51; ip[18] = 100; ip[19] = 1;
    ip[20] = 0xc3; ip[21] = 0x50; /* 50000 */
    ip[22] = 0x01; ip[23] = 0xbb; /* 443 */
}

static void build_raw_udp4(__u8 dscp)
{
    packet[0] = 0x45;
    packet[1] = (__u8)(dscp << 2);
    packet[2] = 0; packet[3] = 28;
    packet[8] = 64; packet[9] = IPPROTO_UDP;
    packet[12] = 192; packet[13] = 0; packet[14] = 2; packet[15] = 10;
    packet[16] = 198; packet[17] = 51; packet[18] = 100; packet[19] = 1;
    packet[20] = 0xc3; packet[21] = 0x50;
    packet[22] = 0x01; packet[23] = 0xbb;
}

static void test_expired_falls_through_to_early(void)
{
    reset();
    static const __u8 mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x10 };
    build_eth_udp4(0, mac);

    /* Expired decisions entry (expires_ns=500 <= now_ns=1000) must NOT shadow early rule (dscp=26). */
    have_verdict = true;
    stored_verdict.expires_ns = 500;
    stored_verdict.dscp = 8;

    have_table = true;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].protocol = IPPROTO_UDP;
    table_data.rules[0].local[0] = 192; table_data.rules[0].local[1] = 0;
    table_data.rules[0].local[2] = 2;   table_data.rules[0].local[3] = 10;
    table_data.rules[0].local_prefix = 32;
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 26 };

    struct __sk_buff skb = { .len = 42 };
    assert(fpe_mark_lan(&skb) == TC_ACT_UNSPEC);
    assert((packet[15] >> 2) == 26 && counts[fpe_marked] == 1 && counts[fpe_expired] == 0);

    /* When no early rule matches, expired entry still counts fpe_expired (and washes under strict_wash). */
    reset();
    build_eth_udp4(34, mac);
    have_verdict = true;
    stored_verdict.expires_ns = 500;
    stored_verdict.dscp = 8;
    have_table = false;
    assert(fpe_wash_lan(&skb) == TC_ACT_UNSPEC);
    assert((packet[15] >> 2) == 0 && counts[fpe_expired] == 1 && counts[fpe_washed] == 1);
}

static void test_l3_legacy_and_lan_skip_mac_rules(void)
{
    /* Legacy fpe_mark_l3 marks raw IPv4 using decisions. */
    reset();
    build_raw_udp4(0);
    have_verdict = true;
    stored_verdict.expires_ns = ~0ULL;
    stored_verdict.dscp = 46;
    struct __sk_buff skb = { .len = 28, .ifindex = 7 };
    assert(fpe_mark_l3(&skb) == TC_ACT_UNSPEC);
    assert((packet[1] >> 2) == 46 && counts[fpe_marked] == 1);

    /* fpe_mark_lan_l3 skips MAC-based early rules (r->device=1) and matches IP-based ones. */
    reset();
    build_raw_udp4(0);
    have_table = true;
    table_data.devices = 1;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].device = 1;
    table_data.rules[0].mac[0] = 0x45; /* would collide with IP byte 0 if read as L2 */
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 46 };
    assert(fpe_mark_lan_l3(&skb) == TC_ACT_UNSPEC);
    assert((packet[1] >> 2) == 0 && counts[fpe_unmatched] == 1 && writes == 0);

    reset();
    build_raw_udp4(0);
    have_table = true;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].local[0] = 192; table_data.rules[0].local[1] = 0;
    table_data.rules[0].local[2] = 2;   table_data.rules[0].local[3] = 10;
    table_data.rules[0].local_prefix = 32;
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 26 };
    assert(fpe_mark_lan_l3(&skb) == TC_ACT_UNSPEC);
    assert((packet[1] >> 2) == 26 && counts[fpe_marked] == 1);
}

static void test_early_compile_observe_under_mirror(void)
{
    char path[] = "/tmp/fpe-early-obs.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const char doc[] =
        "{\"version\":2,\"rules\":["
        "{\"name\":\"Observe host\",\"priority\":10,\"match\":\"all\",\"dscp\":null,"
        "\"when\":[{\"path\":\"/local_ip\",\"op\":\"eq\",\"value\":\"192.0.2.10\"}]}]}";
    assert(write(fd, doc, sizeof(doc) - 1) == (ssize_t)(sizeof(doc) - 1));
    close(fd);

    struct policy policy = {0};
    assert(policy_load(&policy, path) == 0);
    unlink(path);

    /* With both strict_wash=false and dscp_mirror=false, observe rule is omitted. */
    struct early_table table = {0};
    policy.strict_wash = false;
    policy.dscp_mirror = false;
    assert(early_compile(&policy, NULL, &table) == 0);
    assert(table.count == 0);

    /* With dscp_mirror=true and strict_wash=false, observe rule IS compiled. */
    policy.dscp_mirror = true;
    assert(early_compile(&policy, NULL, &table) == 0);
    assert(table.count == 1 && table.rules[0].action.observe == 1);

    policy_close(&policy);
}

int main(void)
{
    test_bpf_map_lookup_elem = lookup;
    test_bpf_ktime_get_ns = current_time;
    test_bpf_skb_store_bytes = store_bytes;
    test_bpf_skb_load_bytes = load_bytes;

    test_expired_falls_through_to_early();
    test_l3_legacy_and_lan_skip_mac_rules();
    test_early_compile_observe_under_mirror();
    puts("bpf_a2_logic: expired fallback, L3 legacy/LAN, and observe-under-mirror ok");
    return 0;
}
