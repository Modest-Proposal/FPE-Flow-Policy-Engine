// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_CONNTRACK_H
#define FPE_CONNTRACK_H

#include <stdbool.h>
#include <stdint.h>
#ifdef FPE_NATIVE_DPI
#include <string.h>
#endif

struct flow_tuple {
    int family;
    uint8_t protocol;
    uint8_t src[16], dst[16];
    uint16_t src_port, dst_port;
};

struct conntrack;
struct conntrack_result {
    struct flow_tuple original, response;
    bool reply;
    bool reversed;
    bool source_nat;
    bool destination_nat;
    uint32_t id;
    uint32_t mark;
#ifdef FPE_NATIVE_DPI
    uint64_t started_ns, original_packets, original_bytes, reply_packets;
    bool account_valid, confirmed;
#endif
};

struct conntrack *conntrack_open(uint16_t zone);
#ifdef FPE_NATIVE_DPI
struct conntrack_identity {
    struct flow_tuple original, response;
    uint64_t started_ns;
    uint32_t id;
};
static inline bool conntrack_tuples_equal(const struct flow_tuple *a, const struct flow_tuple *b)
{
    return a->family == b->family && a->protocol == b->protocol &&
        a->src_port == b->src_port && a->dst_port == b->dst_port &&
        !memcmp(a->src, b->src, sizeof(a->src)) && !memcmp(a->dst, b->dst, sizeof(a->dst));
}

static inline struct conntrack_identity conntrack_identity_of(const struct conntrack_result *ct)
{
    return (struct conntrack_identity) {
        .original = ct->original, .response = ct->response, .started_ns = ct->started_ns, .id = ct->id,
    };
}

static inline bool conntrack_identities_equal(const struct conntrack_identity *a, const struct conntrack_identity *b)
{
    return a->id == b->id && a->started_ns == b->started_ns &&
        conntrack_tuples_equal(&a->original, &b->original) &&
        conntrack_tuples_equal(&a->response, &b->response);
}

static inline bool conntrack_identity_matches(const struct conntrack_identity *identity, const struct conntrack_result *ct)
{
    return identity->id == ct->id && identity->started_ns == ct->started_ns &&
        conntrack_tuples_equal(&identity->original, &ct->original) &&
        conntrack_tuples_equal(&identity->response, &ct->response);
}

enum conntrack_state { ct_unavailable, ct_disabled, ct_enabled };
struct conntrack_capabilities {
    enum conntrack_state conntrack_timestamp_state, conntrack_acct_state;
    bool btf_vmlinux, btf_nf_conntrack, kallsyms_available;
};

enum conntrack_state conntrack_sysctl_state(const char *path);
const char *conntrack_state_name(enum conntrack_state state);
struct conntrack_capabilities conntrack_capabilities_read(void);
void conntrack_collect_timestamp(struct conntrack *tracker);
void conntrack_collect_birth_evidence(struct conntrack *tracker);
#endif
void conntrack_close(struct conntrack *tracker);

/* Return 1 for a match, 0 for a miss or -1 with errno for a failed query. */
int conntrack_find(struct conntrack *tracker, const struct flow_tuple *tuple,
                   struct conntrack_result *result);
int conntrack_watch(struct conntrack *tracker, uint16_t zone,
                    int (*destroyed)(void *, const struct conntrack_result *), void *context);
int conntrack_watch_fd(const struct conntrack *tracker);
int conntrack_drain(struct conntrack *tracker);

#endif
