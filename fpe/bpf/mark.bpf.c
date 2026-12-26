// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include "mark.h"

static __always_inline const __u8 *linear_bytes(struct __sk_buff *skb, __u32 offset, __u32 len)
{
    const __u8 *src = (const __u8 *)(long)skb->data + offset;
    return src + len <= (const __u8 *)(long)skb->data_end ? src : 0;
}

static __always_inline int read_packet(struct __sk_buff *skb, __u32 offset, __u8 *dst, __u32 len)
{
    const __u8 *src = linear_bytes(skb, offset, len);
    if (!src)
        return bpf_skb_load_bytes(skb, offset, dst, len);
    __builtin_memcpy(dst, src, len);
    return 0;
}

/* Parse in place when possible. Only the bytes needed for rewrite leave the parser. */
static __always_inline const __u8 *ip_header(struct __sk_buff *skb, __u32 offset, __u8 *buf, __u32 len)
{
    const __u8 *src = linear_bytes(skb, offset, len);
    if (src)
        return src;
    return bpf_skb_load_bytes(skb, offset, buf, len) ? 0 : buf;
}

static __always_inline __u16 read_be16(const __u8 *bytes)
{
    return ((__u16)bytes[0] << 8) | bytes[1];
}

static __always_inline __u32 read_be32(const __u8 *bytes)
{
    return ((__u32)bytes[0] << 24) | ((__u32)bytes[1] << 16) |
           ((__u32)bytes[2] << 8) | bytes[3];
}

static __always_inline int cidr_match(const __u8 *net, const __u8 *ip, __u8 prefix)
{
    if (!prefix)
        return 1;
    for (int w = 0; w < 4; w++) {
        __u32 bit = (__u32)w * 32u;
        if (bit >= prefix)
            break;
        __u32 rem = prefix - bit;
        __u32 mask = rem >= 32u ? 0xffffffffu : (0xffffffffu << (32u - rem));
        if ((read_be32(net + w * 4) ^ read_be32(ip + w * 4)) & mask)
            return 0;
    }
    return 1;
}

#ifndef FPE_EXPERIMENT_STATIC
#include "early.h"
#endif

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct flow_key);
#ifdef FPE_MARK_CT
    __type(value, struct ct_decision);
#else
    __type(value, struct decision);
#endif
} decisions SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, fpe_counter_count);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

#ifdef FPE_MARK_CT
struct ct_scratch_buf {
    struct flow_key key;
    struct ct_resolved ct;
    struct mirror_entry entry;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ct_scratch_buf);
} ct_scratch SEC(".maps");
#endif

#ifndef FPE_EXPERIMENT_STATIC
struct generation {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(struct early_table));
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 1);
    __type(key, __u32);
    __array(values, struct generation);
} early_active SEC(".maps");

static __always_inline int mac_mismatch(const __u8 *a, const __u8 *b)
{
    return (a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) |
           (a[3] ^ b[3]) | (a[4] ^ b[4]) | (a[5] ^ b[5]);
}

static __always_inline const struct decision *early_decision(
    struct __sk_buff *skb, __u32 scope, const struct flow_key *wire, _Bool l3
#ifdef FPE_MARK_CT
    , _Bool dscp_mirror, struct ct_scratch_buf **scratch_out, enum ct_state *ct_state_out
#endif
)
{
#ifdef FPE_MARK_CT
    if (scope != FPE_LAN_SCOPE && scope != FPE_WAN_SCOPE)
        return 0;
#else
    if (scope != FPE_LAN_SCOPE)
        return 0;
#endif
    __u32 zero = 0;
    void *active = bpf_map_lookup_elem(&early_active, &zero);
    if (!active)
        return 0;
    const struct early_table *table = bpf_map_lookup_elem(active, &zero);
    if (!table || !table->count)
        return 0;

    const struct flow_key *key = wire;
    __u8 mac[6] = {};
#ifdef FPE_MARK_CT
    if (scope == FPE_WAN_SCOPE) {
        if (!(table->replies[wire->family == 6] & (1U << wire->protocol)))
            return 0;
        struct ct_scratch_buf *scratch = bpf_map_lookup_elem(&ct_scratch, &zero);
        if (!scratch)
            return 0;
        if (dscp_mirror) {
            enum ct_state state = ct_resolve(skb, scope, wire, &scratch->key, &scratch->ct);
            *scratch_out = scratch;
            *ct_state_out = state;
            if (state != ct_state_live || !scratch->ct.early_eligible)
                return 0;
        } else {
            __builtin_memset(&scratch->key, 0, sizeof(scratch->key));
            enum ct_lookup_result result = wire->family == 6 ?
                lookup_original6(skb, wire, &scratch->key) :
                lookup_original(skb, wire, &scratch->key);
            if (result != ct_original)
                return 0;
        }
        key = &scratch->key;
    } else {
        struct ct_scratch_buf *scratch = bpf_map_lookup_elem(&ct_scratch, &zero);
        if (!scratch)
            return 0;
        enum ct_state state = ct_resolve(skb, scope, wire, &scratch->key, &scratch->ct);
        if (dscp_mirror) {
            *scratch_out = scratch;
            *ct_state_out = state;
        }
        if (state != ct_state_no_entry &&
            (state != ct_state_live || scratch->ct.dir != 0 || scratch->ct.binding.nat == 2))
            return 0;
        if (!l3 && table->devices && read_packet(skb, 6, mac, sizeof(mac)))
            return 0;
    }
#else
    if (!l3 && table->devices && read_packet(skb, 6, mac, sizeof(mac)))
        return 0;
#endif
    __u16 sport = read_be16(key->ports);
    __u16 dport = read_be16(key->ports + 2);
    for (int i = 0; i < early_limit; i++) {
        if ((__u32)i >= table->count)
            break;
        const struct early_rule *r = &table->rules[i];
        if (r->family != wire->family || (r->protocol && r->protocol != wire->protocol) ||
            (r->local_port_min && (sport < r->local_port_min || sport > r->local_port_max)) ||
            (r->peer_port_min && (dport < r->peer_port_min || dport > r->peer_port_max)))
            continue;
        if (!cidr_match(r->local, key->source, r->local_prefix) ||
            !cidr_match(r->peer, key->destination, r->peer_prefix))
            continue;
        if (r->device && (scope != FPE_LAN_SCOPE || l3 || mac_mismatch(mac, r->mac)))
            continue;
        return &r->action;
    }
    return 0;
}
#endif

static __always_inline void count(__u32 index)
{
    __u64 *value = bpf_map_lookup_elem(&counters, &index);

    if (value)
        ++*value;
}

static __always_inline int skip_ipv6_options(struct __sk_buff *skb, __u8 *protocol,
                                             __u32 *transport, __u32 remaining)
{
    /* Bound work at ingress. Routing and fragment headers stay unsupported. */
    for (int i = 0; i < 4; ++i) {
        if (*protocol != IPPROTO_HOPOPTS && *protocol != IPPROTO_DSTOPTS)
            break;
        if (*protocol == IPPROTO_HOPOPTS && i != 0)
            return -1;

        __u8 options[2];
        if (remaining < 8 ||
            read_packet(skb, *transport, options, sizeof(options)))
            return -1;
        __u32 length = ((__u32)options[1] + 1) * 8;
        if (length > remaining)
            return -1;

        *protocol = options[0];
        *transport += length;
        remaining -= length;
    }
    return remaining >= sizeof(((struct flow_key *)0)->ports) ? 0 : -1;
}

static __always_inline int parse_packet(struct __sk_buff *skb, struct flow_key *key,
                                         __u32 *network_offset, __u8 *rewrite_bytes, _Bool l3)
{
    __u8 scratch[40];
    __u32 offset;
    __u32 transport;
    __u16 type;

    if (l3) {
        __u8 ver;
        offset = 0;
        if (read_packet(skb, 0, &ver, 1))
            return -1;
        type = (ver >> 4) == 4 ? 0x0800 : (ver >> 4) == 6 ? 0x86dd : 0;
    } else {
        __u8 ethernet_type[2];
        offset = 14;
        if (read_packet(skb, 12, ethernet_type, sizeof(ethernet_type)))
            return -1;
        type = read_be16(ethernet_type);
        for (int i = 0; i < 2; ++i) {
            if (type != 0x8100 && type != 0x88a8)
                break;
            if (read_packet(skb, offset + 2, ethernet_type, sizeof(ethernet_type)))
                return -1;
            type = read_be16(ethernet_type);
            offset += 4;
        }
    }
    if (type == 0x0800) {
        const __u8 *header = ip_header(skb, offset, scratch, 20);
        if (!header)
            return -1;
        __u32 header_len = (header[0] & 0x0f) * 4;
        if ((header[0] >> 4) != 4 || header_len < 20 ||
            read_be16(header + 2) < header_len + sizeof(key->ports) ||
            (read_be16(header + 6) & 0x3fff))
            return -1;
        __builtin_memcpy(rewrite_bytes, header, 12);
        key->family = 4;
        key->protocol = header[9];
        __builtin_memcpy(key->source, header + 12, 4);
        __builtin_memcpy(key->destination, header + 16, 4);
        transport = offset + header_len;
    } else if (type == 0x86dd) {
        const __u8 *header = ip_header(skb, offset, scratch, 40);
        if (!header || (header[0] >> 4) != 6)
            return -1;
        __builtin_memcpy(rewrite_bytes, header, 2);
        key->family = 6;
        key->protocol = header[6];
        __builtin_memcpy(key->source, header + 8, 16);
        __builtin_memcpy(key->destination, header + 24, 16);
        transport = offset + 40;
        __u32 payload_length = read_be16(header + 4);
        if (transport > skb->len || payload_length > skb->len - transport ||
            skip_ipv6_options(skb, &key->protocol, &transport, payload_length))
            return -1;
    } else {
        return -1;
    }
    if (key->protocol != IPPROTO_TCP && key->protocol != IPPROTO_UDP)
        return -1;
    *network_offset = offset;
    return read_packet(skb, transport, key->ports, sizeof(key->ports));
}

static __always_inline long rewrite(struct __sk_buff *skb, __u32 offset,
                                    const struct flow_key *key, __u8 *header, __u8 dscp)
{
    if (key->family == 4) {
        __u16 previous = read_be16(header);
        header[1] = (dscp << 2) | (header[1] & 3);
        __u16 replacement = read_be16(header);
        if (previous == replacement)
            return 1;

        /* RFC 1624 incremental IPv4 checksum. Commit the header in one write. */
        __u32 sum = (__u16)~read_be16(header + 10) +
                    (__u16)~previous + replacement;
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        __u16 checksum = ~sum;
        header[10] = checksum >> 8;
        header[11] = checksum;
        return bpf_skb_store_bytes(skb, offset, header, 12, BPF_F_RECOMPUTE_CSUM);
    }
    __u16 previous = read_be16(header);
    header[0] = (header[0] & 0xf0) | (dscp >> 2);
    header[1] = (header[1] & 0x3f) | (dscp << 6);
    if (previous == read_be16(header))
        return 1;
    return bpf_skb_store_bytes(skb, offset, header, 2, BPF_F_RECOMPUTE_CSUM);
}

static __always_inline void wash_packet(struct __sk_buff *skb, __u32 offset,
                                        const struct flow_key *key, __u8 *header)
{
    __u8 current = key->family == 4 ? header[1] >> 2 : (read_be16(header) >> 6) & 63;
    if (current)
        count(rewrite(skb, offset, key, header, 0) < 0 ? fpe_write_error : fpe_washed);
}

#ifdef FPE_MARK_CT
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct flow_key);
    __type(value, struct mirror_entry);
} mirror_marks SEC(".maps");

static __always_inline int mirror_packet(struct __sk_buff *skb, __u32 offset, __u32 scope,
                                         const struct flow_key *wire, __u8 *header, __u64 now,
                                         struct ct_scratch_buf *scratch, enum ct_state state)
{
    if (scope != FPE_WAN_SCOPE && scope != FPE_LAN_SCOPE)
        return 0;
    if (!scratch) {
        __u32 zero = 0;
        scratch = bpf_map_lookup_elem(&ct_scratch, &zero);
        if (!scratch)
            return 0;
    }
    if (state == ct_state_unlooked)
        state = ct_resolve(skb, scope, wire, &scratch->key, &scratch->ct);
    if (state == ct_state_dying) {
        bpf_map_delete_elem(&mirror_marks, &scratch->key);
        return 0;
    }
    if (state == ct_state_no_entry) {
        __builtin_memset(&scratch->key, 0, sizeof(scratch->key));
        scratch->key.ifindex = FPE_LAN_SCOPE;
        scratch->key.family = wire->family;
        scratch->key.protocol = wire->protocol;
        __builtin_memcpy(scratch->key.source, wire->source, 16);
        __builtin_memcpy(scratch->key.destination, wire->destination, 16);
        __builtin_memcpy(scratch->key.ports, wire->ports, 4);
        if (bpf_map_lookup_elem(&mirror_marks, &scratch->key))
            bpf_map_delete_elem(&mirror_marks, &scratch->key);
        return 0;
    }
    if (state != ct_state_live)
        return 0;

    if (!now)
        now = bpf_ktime_get_ns();
    __u8 current = wire->family == 4 ? header[1] >> 2 : (read_be16(header) >> 6) & 63;
    __u8 current_wan = scope == FPE_WAN_SCOPE ? 1 : 0;
    const struct mirror_entry *latched = bpf_map_lookup_elem(&mirror_marks, &scratch->key);
    _Bool live_latch = latched && latched->expires_ns > now &&
                       latched->dscp > 0 && latched->dscp <= 63 &&
                       !mirror_binding_mismatch(&latched->binding, &scratch->ct.binding);
    if (current) {
        /* First-seen confirmed nonzero direction owns source_wan; opposite-side nonzero
         * is preserved without flipping source_wan. */
        if (!live_latch || latched->source_wan == current_wan) {
            __builtin_memset(&scratch->entry, 0, sizeof(scratch->entry));
            scratch->entry.expires_ns = now + 60ULL * 1000000000ULL;
            scratch->entry.binding = scratch->ct.binding;
            scratch->entry.dscp = current;
            scratch->entry.source_wan = current_wan;
            bpf_map_update_elem(&mirror_marks, &scratch->key, &scratch->entry, BPF_ANY);
        }
        return 0;
    }
    if (latched && !live_latch) {
        bpf_map_delete_elem(&mirror_marks, &scratch->key);
        return 0;
    }
    if (live_latch && latched->source_wan != current_wan) {
        long rc = rewrite(skb, offset, wire, header, latched->dscp);
        count(rc < 0 ? fpe_write_error : rc ? fpe_unchanged : fpe_mirrored);
        return 1;
    }
    return 0;
}
#endif

#ifdef FPE_MARK_CT
static __always_inline void retire_key(const struct flow_key *key, __u64 serial)
{
    struct ct_decision *other = bpf_map_lookup_elem(&decisions, key);
    if (other)
        __sync_val_compare_and_swap(&other->publication, serial, 0);
}

/* Only on observed loss of identity. Never delete by tuple: userspace may
 * already have installed a new owner or deliberate grace on the other key. */
static __always_inline void retire_pair(struct ct_decision *cached,
    const struct flow_key *wire, __u64 serial)
{
    struct flow_key other = { .family = wire->family, .protocol = wire->protocol,
                              .ifindex = ~wire->ifindex };
    if (wire->ifindex == FPE_LAN_SCOPE) {
        __builtin_memcpy(other.source, wire->destination, 16);
        __builtin_memcpy(other.destination, cached->binding.address, 16);
        __builtin_memcpy(other.ports, wire->ports + 2, 2);
        __builtin_memcpy(other.ports + 2, &cached->binding.port, 2);
    } else {
        __builtin_memcpy(other.source, cached->binding.address, 16);
        __builtin_memcpy(other.destination, wire->source, 16);
        __builtin_memcpy(other.ports, &cached->binding.port, 2);
        __builtin_memcpy(other.ports + 2, wire->ports, 2);
    }
    if (__sync_val_compare_and_swap(&cached->publication, serial, 0) != serial)
        return;
    retire_key(&other, serial);
    if (!cached->binding.nat) {
        /* Untranslated connections also have both opposite-scope aliases. */
        other.ifindex = wire->ifindex;
        retire_key(&other, serial);
        other = *wire;
        other.ifindex = ~wire->ifindex;
        retire_key(&other, serial);
    }
}
#endif

/* Literal arguments specialize each entry point before the verifier sees it. */
static __always_inline int mark_packet(struct __sk_buff *skb, __u32 scope,
                                       _Bool strict_wash, _Bool dscp_mirror, _Bool l3)
{
    struct flow_key key = { .ifindex = scope };
    __u8 header[12];
    __u32 offset;

    if (parse_packet(skb, &key, &offset, header, l3)) {
        count(fpe_parser_skip);
        return TC_ACT_UNSPEC;
    }

#ifdef FPE_MARK_CT
    struct ct_decision *cached = bpf_map_lookup_elem(&decisions, &key);
    const struct decision *entry = cached ? &cached->action : 0;
    __u64 serial = cached ? cached->publication : 0;
    if (!serial)
        entry = 0;
    __u64 now = 0;
    _Bool expired = 0;
    if (entry && entry->expires_ns != ~0ULL) {
        now = bpf_ktime_get_ns();
        expired = entry->expires_ns <= now;
        if (expired)
            entry = 0;
    }
    if (entry && !entry->grace) {
        enum ct_verdict state = ct_validate(skb, &key, &cached->binding);
        if (state == ct_obsolete)
            retire_pair(cached, &key, serial);
        if (state != ct_live)
            entry = 0;
    }
    struct ct_scratch_buf *scratch = 0;
    enum ct_state ct_state = ct_state_unlooked;
    /* Compiled early actions are static and have no lease. */
    if (!entry)
        entry = early_decision(skb, scope, &key, l3, dscp_mirror, &scratch, &ct_state);
#else
    const struct decision *entry = bpf_map_lookup_elem(&decisions, &key);
    const _Bool expired = entry && entry->expires_ns != ~0ULL && entry->expires_ns <= bpf_ktime_get_ns();
    if (expired)
        entry = 0;
#ifdef FPE_EXPERIMENT_STATIC
    if (!entry)
        entry = static_decision(&key);
#else
    if (!entry)
        entry = early_decision(skb, scope, &key, l3);
#endif
#endif
    if (!entry) {
        if (strict_wash) {
            count(expired ? fpe_expired : fpe_unmatched);
            wash_packet(skb, offset, &key, header);
        } else {
#ifdef FPE_MARK_CT
            if (dscp_mirror && mirror_packet(skb, offset, scope, &key, header, now, scratch, ct_state))
                return TC_ACT_UNSPEC;
#else
            (void)dscp_mirror;
#endif
            count(expired ? fpe_expired : fpe_unmatched);
        }
    } else if (entry->observe) {
        count(fpe_observed);
    } else if (entry->dscp <= 63) {
        __u8 current = key.family == 4 ? header[1] >> 2 : (read_be16(header) >> 6) & 63;
        if (entry->preserve & (1ULL << current)) {
            count(fpe_preserved);
            return TC_ACT_UNSPEC;
        }
        long result = rewrite(skb, offset, &key, header, entry->dscp);
        count(result < 0 ? fpe_write_error : result ? fpe_unchanged :
              entry->mirrored ? fpe_mirrored : fpe_marked);
    }
    /* Continue to any later TC filter, including the existing IFB redirect. */
    return TC_ACT_UNSPEC;
}

SEC("classifier")
int fpe_mark(struct __sk_buff *skb)
{
    return mark_packet(skb, skb->ifindex, 0, 0, 0);
}

SEC("classifier")
int fpe_mark_lan(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_LAN_SCOPE, 0, 0, 0);
}

SEC("classifier")
int fpe_mark_lan_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_LAN_SCOPE, 0, 0, 1);
}

SEC("classifier")
int fpe_mark_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, skb->ifindex, 0, 0, 1);
}

SEC("classifier")
int fpe_mark_wan(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_WAN_SCOPE, 0, 0, 0);
}

SEC("classifier")
int fpe_mark_wan_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_WAN_SCOPE, 0, 0, 1);
}

SEC("classifier")
int fpe_wash(struct __sk_buff *skb)
{
    return mark_packet(skb, skb->ifindex, 1, 0, 0);
}

SEC("classifier")
int fpe_wash_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, skb->ifindex, 1, 0, 1);
}

SEC("classifier")
int fpe_wash_lan(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_LAN_SCOPE, 1, 0, 0);
}

SEC("classifier")
int fpe_wash_lan_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_LAN_SCOPE, 1, 0, 1);
}

SEC("classifier")
int fpe_wash_wan(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_WAN_SCOPE, 1, 0, 0);
}

SEC("classifier")
int fpe_wash_wan_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_WAN_SCOPE, 1, 0, 1);
}

#ifdef FPE_MARK_CT
SEC("classifier")
int fpe_mirror_lan(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_LAN_SCOPE, 0, 1, 0);
}

SEC("classifier")
int fpe_mirror_lan_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_LAN_SCOPE, 0, 1, 1);
}

SEC("classifier")
int fpe_mirror_wan(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_WAN_SCOPE, 0, 1, 0);
}

SEC("classifier")
int fpe_mirror_wan_l3(struct __sk_buff *skb)
{
    return mark_packet(skb, FPE_WAN_SCOPE, 0, 1, 1);
}
#endif

char fpe_license[] SEC("license") = "GPL";
