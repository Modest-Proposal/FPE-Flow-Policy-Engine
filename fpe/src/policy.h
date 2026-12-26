// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_POLICY_H
#define FPE_POLICY_H

#include "flowpolicy/fields.h"
#include <stdbool.h>
#include <stdint.h>

struct json_object;
struct policy_plan;
enum { max_rules = 64 };
enum { default_retain_seconds = 15, max_retain_seconds = 3600 };
enum retention_mode { retention_default, retention_off, retention_on };

struct rule {
    const char *name;
    unsigned int dscp;
    bool observe, retain;
    enum retention_mode retention_mode;
    unsigned int retain_seconds;
    uint64_t preserve;
};

struct policy_verdict {
    bool mark, retain;
    unsigned int dscp, retain_seconds;
    uint64_t preserve;
};

static inline struct policy_verdict policy_verdict_for(const struct rule *rule)
{
    if (!rule)
        return (struct policy_verdict) {0};
    return (struct policy_verdict) {
        .mark = !rule->observe, .dscp = rule->dscp, .preserve = rule->preserve,
        .retain = rule->retain, .retain_seconds = rule->retain_seconds,
    };
}

struct policy {
    struct json_object *document, *extended;
    struct policy_plan *compiled;
#ifdef FPE_TEST_ORDERED
    bool ordered;
#endif
    bool retention, legacy_retention, strict_wash, dscp_mirror;
    int rule_count;
    struct rule rules[max_rules];
};

int policy_load(struct policy *policy, const char *path);
bool policy_parse_cidr(const char *text, int *family_out, uint8_t addr_out[16], uint8_t *prefix_out);
#ifdef FPE_TEST_ORDERED
int policy_load_test_ordered(struct policy *policy, const char *path);
#endif
void policy_configure_retention(struct policy *policy, bool enabled, unsigned int default_seconds);
enum policy_match_status { policy_match_error = -1, policy_match_resolved = 0, policy_match_unresolved };
/* A resolved result with no rule is a definitive no-match for partial matching. */
int policy_match_lazy(const struct policy *policy,
                      policy_read_value *read_field,
                      policy_read_value *read_pointer,
                      void *context, bool require_conclusive, const struct rule **rule);
int policy_preceding_false_lazy(const struct policy *policy, int limit,
                                policy_read_value *read_field,
                                policy_read_value *read_pointer,
                                void *context);
void policy_close(struct policy *policy);

#endif
