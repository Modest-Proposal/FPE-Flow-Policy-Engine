// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_CT_LOOKUP_H
#define FPE_CT_LOOKUP_H

#include <linux/bpf.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <bpf/bpf_helpers.h>
#include "mark.h"

/* Only the members used by the proof. CO-RE resolves the kernel offsets. */
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
union nf_inet_addr { __be32 ip, ip6[4]; };
union nf_conntrack_man_proto { __be16 all; };
struct nf_conntrack_man {
    union nf_inet_addr u3;
    union nf_conntrack_man_proto u;
};
struct nf_conntrack_tuple {
    struct nf_conntrack_man src;
    struct {
        union nf_inet_addr u3;
        union { __be16 all; } u;
    } dst;
};
struct nf_conntrack_tuple_hash { struct nf_conntrack_tuple tuple; };
struct nf_conn {
    struct nf_conntrack_tuple_hash tuplehash[2];
    unsigned long status;
};
#pragma clang attribute pop

/* The 12-byte API resolves only the default conntrack zone. */
struct bpf_ct_opts {
    __s32 netns_id, error;
    __u8 l4proto, dir, reserved[2];
};
_Static_assert(sizeof(struct bpf_ct_opts) == 12, "default-zone lookup ABI");

extern struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *, struct bpf_sock_tuple *,
                                        __u32, struct bpf_ct_opts *, __u32) __ksym;
extern void bpf_ct_release(struct nf_conn *) __ksym;

enum ct_lookup_result { ct_no_entry, ct_rejected, ct_original };

/* Routed IPv6. Validate the live reply before reversing the wire key.
 * Require the original endpoints to agree as well (no NAT66 inference). */
static __always_inline enum ct_lookup_result lookup_original6(
    struct __sk_buff *skb, const struct flow_key *wire, struct flow_key *original)
{
    struct bpf_sock_tuple tuple = {};
    __builtin_memcpy(tuple.ipv6.saddr, wire->source, 16);
    __builtin_memcpy(tuple.ipv6.daddr, wire->destination, 16);
    __builtin_memcpy(&tuple.ipv6.sport, wire->ports, 2);
    __builtin_memcpy(&tuple.ipv6.dport, wire->ports + 2, 2);
    struct bpf_ct_opts opts = { .netns_id = -1, .l4proto = wire->protocol };
    struct nf_conn *ct = bpf_skb_ct_lookup(skb, &tuple, sizeof(tuple.ipv6), &opts, sizeof(opts));
    if (!ct)
        return ct_no_entry;

    enum ct_lookup_result result = ct_rejected;
    const struct nf_conntrack_tuple *reply = &ct->tuplehash[1].tuple;
    const struct nf_conntrack_tuple *request = &ct->tuplehash[0].tuple;
    if (opts.dir != 1 ||
        (ct->status & (IPS_CONFIRMED | IPS_DYING | IPS_TEMPLATE | IPS_EXPECTED)) != IPS_CONFIRMED ||
        reply->src.u.all != tuple.ipv6.sport || reply->dst.u.all != tuple.ipv6.dport ||
        request->src.u.all != tuple.ipv6.dport || request->dst.u.all != tuple.ipv6.sport)
        goto release;
#pragma unroll
    for (int i = 0; i < 4; ++i) {
        if (reply->src.u3.ip6[i] != tuple.ipv6.saddr[i] || reply->dst.u3.ip6[i] != tuple.ipv6.daddr[i] ||
            request->src.u3.ip6[i] != tuple.ipv6.daddr[i] || request->dst.u3.ip6[i] != tuple.ipv6.saddr[i])
            goto release;
    }
    __builtin_memcpy(original->source, tuple.ipv6.daddr, 16);
    __builtin_memcpy(original->destination, tuple.ipv6.saddr, 16);
    __builtin_memcpy(original->ports, &tuple.ipv6.dport, 2);
    __builtin_memcpy(original->ports + 2, &tuple.ipv6.sport, 2);
    result = ct_original;
release:
    bpf_ct_release(ct);
    return result;
}

static __always_inline enum ct_lookup_result lookup_original(
    struct __sk_buff *skb, const struct flow_key *wire, struct flow_key *original)
{
    struct bpf_sock_tuple tuple = {};
    __builtin_memcpy(&tuple.ipv4.saddr, wire->source, sizeof(tuple.ipv4.saddr));
    __builtin_memcpy(&tuple.ipv4.daddr, wire->destination, sizeof(tuple.ipv4.daddr));
    __builtin_memcpy(&tuple.ipv4.sport, wire->ports, sizeof(tuple.ipv4.sport));
    __builtin_memcpy(&tuple.ipv4.dport, wire->ports + 2, sizeof(tuple.ipv4.dport));
    struct bpf_ct_opts opts = { .netns_id = -1, .l4proto = wire->protocol };
    struct nf_conn *ct = bpf_skb_ct_lookup(skb, &tuple, sizeof(tuple.ipv4), &opts, sizeof(opts));
    if (!ct)
        return ct_no_entry;

    enum ct_lookup_result result = ct_rejected;
    unsigned long status = ct->status;
    if (opts.dir == 1 &&
        (status & (IPS_CONFIRMED | IPS_NAT_MASK | IPS_DYING | IPS_TEMPLATE | IPS_EXPECTED)) ==
            (IPS_CONFIRMED | IPS_SRC_NAT)) {
        const struct nf_conntrack_tuple *reply = &ct->tuplehash[1].tuple;
        if (reply->src.u3.ip == tuple.ipv4.saddr && reply->dst.u3.ip == tuple.ipv4.daddr &&
            reply->src.u.all == tuple.ipv4.sport && reply->dst.u.all == tuple.ipv4.dport) {
            const struct nf_conntrack_tuple *request = &ct->tuplehash[0].tuple;
            __be32 source = request->src.u3.ip, destination = request->dst.u3.ip;
            __be16 sport = request->src.u.all, dport = request->dst.u.all;
            if (destination == tuple.ipv4.saddr && dport == tuple.ipv4.sport) {
                __builtin_memcpy(original->source, &source, sizeof(source));
                __builtin_memcpy(original->destination, &destination, sizeof(destination));
                __builtin_memcpy(original->ports, &sport, sizeof(sport));
                __builtin_memcpy(original->ports + 2, &dport, sizeof(dport));
                result = ct_original;
            }
        }
    }
    bpf_ct_release(ct);
    return result;
}

/* Verify that a cached live decision still maps to a confirmed, non-dying
 * conntrack entry before applying it, closing the DESTROY-to-reuse race (#13). */
static __always_inline int ct_decision_alive(struct __sk_buff *skb, const struct flow_key *wire)
{
    struct bpf_sock_tuple tuple = {};
    struct bpf_ct_opts opts = { .netns_id = -1, .l4proto = wire->protocol };
    struct nf_conn *ct;
    if (wire->family == 6) {
        __builtin_memcpy(tuple.ipv6.saddr, wire->source, 16);
        __builtin_memcpy(tuple.ipv6.daddr, wire->destination, 16);
        __builtin_memcpy(&tuple.ipv6.sport, wire->ports, 2);
        __builtin_memcpy(&tuple.ipv6.dport, wire->ports + 2, 2);
        ct = bpf_skb_ct_lookup(skb, &tuple, sizeof(tuple.ipv6), &opts, sizeof(opts));
    } else {
        __builtin_memcpy(&tuple.ipv4.saddr, wire->source, sizeof(tuple.ipv4.saddr));
        __builtin_memcpy(&tuple.ipv4.daddr, wire->destination, sizeof(tuple.ipv4.daddr));
        __builtin_memcpy(&tuple.ipv4.sport, wire->ports, sizeof(tuple.ipv4.sport));
        __builtin_memcpy(&tuple.ipv4.dport, wire->ports + 2, sizeof(tuple.ipv4.dport));
        ct = bpf_skb_ct_lookup(skb, &tuple, sizeof(tuple.ipv4), &opts, sizeof(opts));
    }
    if (!ct)
        return 0;
    unsigned long status = ct->status;
    bpf_ct_release(ct);
    return (status & (IPS_CONFIRMED | IPS_DYING | IPS_TEMPLATE | IPS_EXPECTED)) == IPS_CONFIRMED;
}

#endif
