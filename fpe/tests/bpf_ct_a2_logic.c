// SPDX-License-Identifier: GPL-2.0-or-later
/* Host-side unit tests for enhanced mark_ct.bpf.c / ct_lookup.h A2 fixes (#331):
 *  1. IPS_EXPECTED accepted across lookup_original, lookup_original6, ct_resolve, ct_validate
 *  2. IPS_DYING and IPS_TEMPLATE still rejected
 *  3. Expired decisions entry falls through to early_decision without ct_validate()
 *  4. LAN-ingress early_decision guards against confirmed inbound reply/DNAT
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#undef __ksym
#define __ksym

struct nf_conn;
struct bpf_ct_opts;

static void *(*test_bpf_map_lookup_elem)(void *, const void *);
static long (*test_bpf_map_update_elem)(void *, const void *, const void *, __u64);
static long (*test_bpf_map_delete_elem)(void *, const void *);
static __u64 (*test_bpf_ktime_get_ns)(void);
static long (*test_bpf_skb_store_bytes)(struct __sk_buff *, __u32, const void *, __u32, __u64);
static long (*test_bpf_skb_load_bytes)(const void *, __u32, void *, __u32);
static struct nf_conn *ct_lookup_mock(struct __sk_buff *, struct bpf_sock_tuple *, __u32, struct bpf_ct_opts *, __u32);
static void ct_release_mock(struct nf_conn *);

#define bpf_map_lookup_elem test_bpf_map_lookup_elem
#define bpf_map_update_elem test_bpf_map_update_elem
#define bpf_map_delete_elem test_bpf_map_delete_elem
#define bpf_ktime_get_ns test_bpf_ktime_get_ns
#define bpf_skb_store_bytes test_bpf_skb_store_bytes
#define bpf_skb_load_bytes test_bpf_skb_load_bytes
#define bpf_skb_ct_lookup ct_lookup_mock
#define bpf_ct_release ct_release_mock

#include "../bpf/mark_ct.bpf.c"

static __u8 packet[128];
static __u64 counts[fpe_counter_count];
static __u64 now_ns = 1000;
static struct ct_decision cached;
static bool have_cached;
static struct early_table table_data;
static bool have_table;
static struct ct_scratch_buf scratch_buf;
static struct nf_conn mock_ct;
static bool have_ct;
static __u8 mock_dir;
static int mock_ct_err = -ENOENT;
static unsigned ct_lookups, ct_releases, writes;

static void *lookup(void *map, const void *key)
{
    if (map == &counters)
        return &counts[*(const __u32 *)key];
    if (map == &decisions)
        return have_cached ? &cached : NULL;
    if (map == &ct_scratch)
        return &scratch_buf;
    if (map == &early_active)
        return have_table ? (void *)&table_data : NULL;
    if (map == &table_data)
        return &table_data;
    return NULL;
}

static long update_elem(void *map, const void *key, const void *val, __u64 flags)
{
    (void)map; (void)key; (void)val; (void)flags;
    return 0;
}

static long delete_elem(void *map, const void *key)
{
    (void)map; (void)key;
    return 0;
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

static struct nf_conn *ct_lookup_mock(struct __sk_buff *skb, struct bpf_sock_tuple *tuple,
                                      __u32 tuple_size, struct bpf_ct_opts *opts, __u32 opts_size)
{
    (void)skb; (void)tuple; (void)tuple_size; (void)opts_size;
    ct_lookups++;
    if (!have_ct) {
        opts->error = mock_ct_err;
        return NULL;
    }
    opts->dir = mock_dir;
    return &mock_ct;
}

static void ct_release_mock(struct nf_conn *ct)
{
    assert(ct == &mock_ct);
    ct_releases++;
}

static void reset(void)
{
    memset(packet, 0, sizeof(packet));
    memset(counts, 0, sizeof(counts));
    memset(&cached, 0, sizeof(cached));
    memset(&table_data, 0, sizeof(table_data));
    memset(&scratch_buf, 0, sizeof(scratch_buf));
    memset(&mock_ct, 0, sizeof(mock_ct));
    have_cached = false;
    have_table = false;
    have_ct = false;
    mock_dir = 0;
    mock_ct_err = -ENOENT;
    ct_lookups = ct_releases = writes = 0;
    now_ns = 1000;
}

static void setup_v4_snat_ct(unsigned long status)
{
    /* Orig: 192.0.2.10:50000 -> 198.51.100.1:5060; Reply: 198.51.100.1:5060 -> 203.0.113.5:55000 */
    __u8 orig_s[4] = {192, 0, 2, 10}, orig_d[4] = {198, 51, 100, 1}, wan_ip[4] = {203, 0, 113, 5};
    mock_ct.status = status;
    memcpy(&mock_ct.tuplehash[0].tuple.src.u3.ip, orig_s, 4);
    memcpy(&mock_ct.tuplehash[0].tuple.dst.u3.ip, orig_d, 4);
    mock_ct.tuplehash[0].tuple.src.u.all = __builtin_bswap16(50000);
    mock_ct.tuplehash[0].tuple.dst.u.all = __builtin_bswap16(5060);
    memcpy(&mock_ct.tuplehash[1].tuple.src.u3.ip, orig_d, 4);
    memcpy(&mock_ct.tuplehash[1].tuple.dst.u3.ip, wan_ip, 4);
    mock_ct.tuplehash[1].tuple.src.u.all = __builtin_bswap16(5060);
    mock_ct.tuplehash[1].tuple.dst.u.all = __builtin_bswap16(55000);
    have_ct = true;
}

static void setup_v6_routed_ct(unsigned long status)
{
    __u8 orig_s[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10};
    __u8 orig_d[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1};
    mock_ct.status = status;
    memcpy(mock_ct.tuplehash[0].tuple.src.u3.ip6, orig_s, 16);
    memcpy(mock_ct.tuplehash[0].tuple.dst.u3.ip6, orig_d, 16);
    mock_ct.tuplehash[0].tuple.src.u.all = __builtin_bswap16(50000);
    mock_ct.tuplehash[0].tuple.dst.u.all = __builtin_bswap16(5060);
    memcpy(mock_ct.tuplehash[1].tuple.src.u3.ip6, orig_d, 16);
    memcpy(mock_ct.tuplehash[1].tuple.dst.u3.ip6, orig_s, 16);
    mock_ct.tuplehash[1].tuple.src.u.all = __builtin_bswap16(5060);
    mock_ct.tuplehash[1].tuple.dst.u.all = __builtin_bswap16(50000);
    have_ct = true;
}

static void build_eth_udp4(__u8 src0, __u8 src1, __u8 src2, __u8 src3, __u16 sp,
                           __u8 dst0, __u8 dst1, __u8 dst2, __u8 dst3, __u16 dp)
{
    packet[12] = 0x08; packet[13] = 0x00;
    __u8 *ip = packet + 14;
    ip[0] = 0x45; ip[2] = 0; ip[3] = 28; ip[8] = 64; ip[9] = IPPROTO_UDP;
    ip[12] = src0; ip[13] = src1; ip[14] = src2; ip[15] = src3;
    ip[16] = dst0; ip[17] = dst1; ip[18] = dst2; ip[19] = dst3;
    ip[20] = (__u8)(sp >> 8); ip[21] = (__u8)sp;
    ip[22] = (__u8)(dp >> 8); ip[23] = (__u8)dp;
}

static void test_ips_expected(void)
{
    struct flow_key wire = { .ifindex = FPE_WAN_SCOPE, .family = 4, .protocol = IPPROTO_UDP };
    __u8 ws[4] = {198, 51, 100, 1}, wd[4] = {203, 0, 113, 5};
    memcpy(wire.source, ws, 4);
    memcpy(wire.destination, wd, 4);
    __u16 p[2] = { __builtin_bswap16(5060), __builtin_bswap16(55000) };
    memcpy(wire.ports, p, 4);
    struct flow_key orig = {0};

    /* 1. lookup_original accepts IPS_EXPECTED, rejects IPS_DYING and IPS_TEMPLATE. */
    reset();
    setup_v4_snat_ct(IPS_CONFIRMED | IPS_SRC_NAT | IPS_EXPECTED);
    mock_dir = 1;
    assert(lookup_original(NULL, &wire, &orig) == ct_original);
    mock_ct.status = IPS_CONFIRMED | IPS_SRC_NAT | IPS_DYING;
    assert(lookup_original(NULL, &wire, &orig) == ct_rejected);
    mock_ct.status = IPS_CONFIRMED | IPS_SRC_NAT | IPS_TEMPLATE;
    assert(lookup_original(NULL, &wire, &orig) == ct_rejected);

    /* 2. lookup_original6 accepts IPS_EXPECTED, rejects IPS_DYING and IPS_TEMPLATE. */
    reset();
    setup_v6_routed_ct(IPS_CONFIRMED | IPS_EXPECTED);
    mock_dir = 1;
    struct flow_key wire6 = { .ifindex = FPE_WAN_SCOPE, .family = 6, .protocol = IPPROTO_UDP };
    __u8 orig_s[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10};
    __u8 orig_d[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1};
    __u16 p6[2] = { __builtin_bswap16(5060), __builtin_bswap16(50000) };
    memcpy(wire6.source, orig_d, 16);
    memcpy(wire6.destination, orig_s, 16);
    memcpy(wire6.ports, p6, 4);
    assert(lookup_original6(NULL, &wire6, &orig) == ct_original);
    mock_ct.status = IPS_CONFIRMED | IPS_DYING;
    assert(lookup_original6(NULL, &wire6, &orig) == ct_rejected);
    mock_ct.status = IPS_CONFIRMED | IPS_TEMPLATE;
    assert(lookup_original6(NULL, &wire6, &orig) == ct_rejected);

    /* 3. ct_resolve accepts IPS_EXPECTED. */
    reset();
    setup_v4_snat_ct(IPS_CONFIRMED | IPS_SRC_NAT | IPS_EXPECTED);
    mock_dir = 1;
    struct ct_resolved res = {0};
    assert(ct_resolve(NULL, FPE_WAN_SCOPE, &wire, &orig, &res) == ct_state_live);
    assert(res.early_eligible == 1);
    mock_ct.status = IPS_CONFIRMED | IPS_SRC_NAT | IPS_DYING;
    assert(ct_resolve(NULL, FPE_WAN_SCOPE, &wire, &orig, &res) == ct_state_dying);
    mock_ct.status = IPS_CONFIRMED | IPS_SRC_NAT | IPS_TEMPLATE;
    assert(ct_resolve(NULL, FPE_WAN_SCOPE, &wire, &orig, &res) == ct_state_rejected);

    /* 4. ct_validate accepts IPS_EXPECTED and does NOT retire publication. */
    reset();
    setup_v4_snat_ct(IPS_CONFIRMED | IPS_SRC_NAT | IPS_EXPECTED);
    mock_dir = 1;
    struct ct_binding binding = { .reply = 1, .nat = 1, .port = __builtin_bswap16(50000) };
    __u8 client_ip[4] = {192, 0, 2, 10};
    memcpy(&binding.address[0], client_ip, 4);
    assert(ct_validate(NULL, &wire, &binding) == ct_live);
    mock_ct.status = IPS_CONFIRMED | IPS_SRC_NAT | IPS_DYING;
    assert(ct_validate(NULL, &wire, &binding) == ct_obsolete);
    assert(ct_lookups == ct_releases);
}

static void test_expired_skips_ct_validate_and_falls_back(void)
{
    reset();
    build_eth_udp4(192, 0, 2, 10, 50000, 198, 51, 100, 1, 5060);
    have_cached = true;
    cached.publication = 1;
    cached.action.expires_ns = 500; /* expired (now=1000) */
    cached.action.dscp = 8;
    have_table = true;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].protocol = IPPROTO_UDP;
    table_data.rules[0].local[0] = 192; table_data.rules[0].local[1] = 0;
    table_data.rules[0].local[2] = 2;   table_data.rules[0].local[3] = 10;
    table_data.rules[0].local_prefix = 32;
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 46 };

    /* ct_state_no_entry (new packet): early_decision runs once (1 lookup from LAN guard, 0 from ct_validate). */
    have_ct = false;
    struct __sk_buff skb = { .len = 42 };
    assert(fpe_mark_lan(&skb) == TC_ACT_UNSPEC);
    assert(cached.publication == 1);
    assert((packet[15] >> 2) == 46 && counts[fpe_marked] == 1 && counts[fpe_expired] == 0);
    assert(ct_lookups == 1 && ct_releases == 0);
}

static void test_lan_early_inbound_guard(void)
{
    struct __sk_buff skb = { .len = 42 };

    /* 1. ct_state_no_entry -> allowed (Packet #1 from LAN client). */
    reset();
    build_eth_udp4(192, 0, 2, 10, 50000, 198, 51, 100, 1, 5060);
    have_table = true;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].local[0] = 192; table_data.rules[0].local[1] = 0;
    table_data.rules[0].local[2] = 2;   table_data.rules[0].local[3] = 10;
    table_data.rules[0].local_prefix = 32;
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 26 };
    have_ct = false;
    assert(fpe_mark_lan(&skb) == TC_ACT_UNSPEC);
    assert((packet[15] >> 2) == 26 && writes == 1);

    /* 2. Confirmed LAN original SNAT (dir=0, nat=1) -> allowed. */
    reset();
    build_eth_udp4(192, 0, 2, 10, 50000, 198, 51, 100, 1, 5060);
    have_table = true;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].local[0] = 192; table_data.rules[0].local[1] = 0;
    table_data.rules[0].local[2] = 2;   table_data.rules[0].local[3] = 10;
    table_data.rules[0].local_prefix = 32;
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 26 };
    setup_v4_snat_ct(IPS_CONFIRMED | IPS_SRC_NAT);
    mock_dir = 0;
    assert(fpe_mark_lan(&skb) == TC_ACT_UNSPEC);
    assert((packet[15] >> 2) == 26 && writes == 1);

    /* 3. Confirmed inbound DNAT (nat=2) -> blocked. */
    reset();
    build_eth_udp4(192, 0, 2, 10, 50000, 198, 51, 100, 1, 5060);
    have_table = true;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].local[0] = 192; table_data.rules[0].local[1] = 0;
    table_data.rules[0].local[2] = 2;   table_data.rules[0].local[3] = 10;
    table_data.rules[0].local_prefix = 32;
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 26 };
    setup_v4_snat_ct(IPS_CONFIRMED | IPS_DST_NAT);
    mock_dir = 0;
    assert(fpe_mark_lan(&skb) == TC_ACT_UNSPEC);
    assert((packet[15] >> 2) == 0 && writes == 0);

    /* 4. Confirmed inbound reply (dir=1, nat=0) -> blocked. */
    reset();
    build_eth_udp4(192, 0, 2, 10, 50000, 198, 51, 100, 1, 5060);
    have_table = true;
    table_data.count = 1;
    table_data.rules[0].family = 4;
    table_data.rules[0].local[0] = 192; table_data.rules[0].local[1] = 0;
    table_data.rules[0].local[2] = 2;   table_data.rules[0].local[3] = 10;
    table_data.rules[0].local_prefix = 32;
    table_data.rules[0].action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = 26 };
    setup_v4_snat_ct(IPS_CONFIRMED);
    mock_dir = 1;
    assert(fpe_mark_lan(&skb) == TC_ACT_UNSPEC);
    assert((packet[15] >> 2) == 0 && writes == 0);
}

int main(void)
{
    test_bpf_map_lookup_elem = lookup;
    test_bpf_map_update_elem = update_elem;
    test_bpf_map_delete_elem = delete_elem;
    test_bpf_ktime_get_ns = current_time;
    test_bpf_skb_store_bytes = store_bytes;
    test_bpf_skb_load_bytes = load_bytes;

    test_ips_expected();
    test_expired_skips_ct_validate_and_falls_back();
    test_lan_early_inbound_guard();
    puts("bpf_ct_a2_logic: IPS_EXPECTED, expired fallback, and LAN inbound guard ok");
    return 0;
}
