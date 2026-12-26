// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_CT_LOOKUP_H
#define FPE_CT_LOOKUP_H

#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <bpf/bpf_helpers.h>
#include "mark.h"

/* Only the members used by the proof. CO-RE resolves the kernel offsets. */
#if defined(__clang__) && defined(__bpf__)
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
#endif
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
#if defined(__clang__) && defined(__bpf__)
#pragma clang attribute pop
#endif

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
        (ct->status & (IPS_CONFIRMED | IPS_DYING | IPS_TEMPLATE)) != IPS_CONFIRMED ||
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
        (status & (IPS_CONFIRMED | IPS_NAT_MASK | IPS_DYING | IPS_TEMPLATE)) ==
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

enum ct_verdict { ct_uncertain, ct_live, ct_obsolete };
enum ct_state {
    ct_state_unlooked = 0,
    ct_state_no_entry,
    ct_state_uncertain,
    ct_state_rejected,
    ct_state_dying,
    ct_state_live,
};

struct ct_resolved {
    struct ct_binding binding;
    __u8 dir;
    __u8 early_eligible;
    __u8 pad[2];
};

static __always_inline int mirror_binding_mismatch(
    const struct ct_binding *a, const struct ct_binding *b)
{
    if (a->port != b->port || a->reply != b->reply || a->nat != b->nat)
        return 1;
    return (a->address[0] ^ b->address[0]) | (a->address[1] ^ b->address[1]) |
           (a->address[2] ^ b->address[2]) | (a->address[3] ^ b->address[3]);
}

/* Single conntrack lookup shared by WAN early marking and DSCP mirroring (#303, #307).
 * Produces the canonical original-direction mirror_marks key and a scope-invariant binding. */
static __always_inline enum ct_state ct_resolve(
    struct __sk_buff *skb, __u32 scope, const struct flow_key *wire,
    struct flow_key *orig_key, struct ct_resolved *out)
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
        return opts.error == -ENOENT ? ct_state_no_entry : ct_state_uncertain;

    __builtin_memset(orig_key, 0, sizeof(*orig_key));
    __builtin_memset(out, 0, sizeof(*out));
    const struct nf_conntrack_tuple *request = &ct->tuplehash[0].tuple;
    const struct nf_conntrack_tuple *reply = &ct->tuplehash[1].tuple;
    unsigned long status = ct->status;

    orig_key->ifindex = FPE_LAN_SCOPE;
    orig_key->family = wire->family;
    orig_key->protocol = wire->protocol;
    if (wire->family == 6) {
#pragma unroll
        for (int i = 0; i < 4; ++i) {
            __be32 s = request->src.u3.ip6[i];
            __be32 d = request->dst.u3.ip6[i];
            __builtin_memcpy(orig_key->source + i * 4, &s, 4);
            __builtin_memcpy(orig_key->destination + i * 4, &d, 4);
        }
    } else {
        __be32 s = request->src.u3.ip;
        __be32 d = request->dst.u3.ip;
        __builtin_memcpy(orig_key->source, &s, 4);
        __builtin_memcpy(orig_key->destination, &d, 4);
    }
    __be16 sp = request->src.u.all;
    __be16 dp = request->dst.u.all;
    __builtin_memcpy(orig_key->ports, &sp, 2);
    __builtin_memcpy(orig_key->ports + 2, &dp, 2);

    enum ct_state state = ct_state_rejected;
    if (status & IPS_DYING) {
        state = ct_state_dying;
        goto release;
    }
    if ((status & (IPS_CONFIRMED | IPS_TEMPLATE)) != IPS_CONFIRMED ||
        (status & IPS_NAT_MASK) == IPS_NAT_MASK)
        goto release;

    __u8 nat = (status & IPS_SRC_NAT) ? 1 : (status & IPS_DST_NAT) ? 2 : 0;
    if (nat && (nat == 1) != ((scope == FPE_WAN_SCOPE) == (opts.dir != 0)))
        goto release;
    out->binding.nat = nat;
    /* Canonical orig_wan bit: identical from both LAN and WAN views of this ct. */
    out->binding.reply = opts.dir ? (scope == FPE_LAN_SCOPE) : (scope == FPE_WAN_SCOPE);
    if (nat == 1) {
        if (wire->family == 6) {
#pragma unroll
            for (int i = 0; i < 4; ++i)
                out->binding.address[i] = reply->dst.u3.ip6[i];
        } else {
            out->binding.address[0] = reply->dst.u3.ip;
        }
        out->binding.port = reply->dst.u.all;
    } else if (nat == 2) {
        if (wire->family == 6) {
#pragma unroll
            for (int i = 0; i < 4; ++i)
                out->binding.address[i] = reply->src.u3.ip6[i];
        } else {
            out->binding.address[0] = reply->src.u3.ip;
        }
        out->binding.port = reply->src.u.all;
    }
    out->dir = opts.dir;
    if (scope == FPE_WAN_SCOPE && opts.dir == 1) {
        if (wire->family == 6) {
            if (!nat &&
                reply->src.u.all == tuple.ipv6.sport && reply->dst.u.all == tuple.ipv6.dport &&
                request->src.u.all == tuple.ipv6.dport && request->dst.u.all == tuple.ipv6.sport) {
                int match = 1;
#pragma unroll
                for (int i = 0; i < 4; ++i) {
                    if (reply->src.u3.ip6[i] != tuple.ipv6.saddr[i] ||
                        reply->dst.u3.ip6[i] != tuple.ipv6.daddr[i] ||
                        request->src.u3.ip6[i] != tuple.ipv6.daddr[i] ||
                        request->dst.u3.ip6[i] != tuple.ipv6.saddr[i])
                        match = 0;
                }
                out->early_eligible = (__u8)match;
            }
        } else {
            if (nat == 1 &&
                reply->src.u3.ip == tuple.ipv4.saddr && reply->dst.u3.ip == tuple.ipv4.daddr &&
                reply->src.u.all == tuple.ipv4.sport && reply->dst.u.all == tuple.ipv4.dport &&
                request->dst.u3.ip == tuple.ipv4.saddr && request->dst.u.all == tuple.ipv4.sport)
                out->early_eligible = 1;
        }
    }
    state = ct_state_live;
release:
    bpf_ct_release(ct);
    return state;
}

/* A translated key alone cannot identify a LAN client. Check the other
 * endpoint using the same reference already acquired for a live hit. */
static __always_inline enum ct_verdict ct_validate(struct __sk_buff *skb,
    const struct flow_key *wire, const struct ct_binding *cached)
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
        return opts.error == -ENOENT ? ct_obsolete : ct_uncertain;

    unsigned long status = ct->status;
    enum ct_verdict result = ct_obsolete;
    if ((status & (IPS_CONFIRMED | IPS_DYING | IPS_TEMPLATE)) != IPS_CONFIRMED ||
        opts.dir != cached->reply)
        goto release;
    if (!cached->nat) {
        if (!(status & IPS_NAT_MASK))
            result = ct_live;
        goto release;
    }
    const int wan = wire->ifindex == FPE_WAN_SCOPE;
    if ((status & IPS_NAT_MASK) != (wan == opts.dir ? IPS_SRC_NAT : IPS_DST_NAT))
        goto release;
    const struct nf_conntrack_tuple *other = opts.dir ?
        &ct->tuplehash[0].tuple : &ct->tuplehash[1].tuple;
    if ((wan ? other->src.u.all : other->dst.u.all) != cached->port)
        goto release;
#pragma unroll
    for (int i = 0; i < 4; ++i) {
        if (i && wire->family == 4)
            break;
        if ((wan ? other->src.u3.ip6[i] : other->dst.u3.ip6[i]) != cached->address[i])
            goto release;
    }
    result = ct_live;
release:
    bpf_ct_release(ct);
    return result;
}

#endif
