// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_POLICY_H
#define FPE_POLICY_H

#include "flowpolicy/fields.h"
#include <stdbool.h>
#include <stdint.h>

struct json_object;
struct policy_plan;
enum { max_rules = 64, max_conditions = 512 };
enum { default_retain_seconds = 15, max_retain_seconds = 3600 };
enum retention_mode { retention_default, retention_off, retention_on };
enum condition_type { application_is, category_is, application_contains, category_contains, all_of, any_of, negate };

struct condition {
    enum condition_type type;
    int child, next;
    const char *value;
};

struct rule {
    const char *name;
    unsigned int dscp;
    int match;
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
    int rule_count, condition_count;
    struct rule rules[max_rules];
    struct condition conditions[max_conditions];
};

int policy_load(struct policy *policy, const char *path);
bool policy_parse_cidr(const char *text, int *family_out, uint8_t addr_out[16], uint8_t *prefix_out);
#ifdef FPE_TEST_ORDERED
int policy_load_test_ordered(struct policy *policy, const char *path);
#endif
void policy_configure_retention(struct policy *policy, bool enabled, unsigned int default_seconds);
const struct rule *policy_match(const struct policy *policy, const char *application,
                                const char *category, struct json_object *flow);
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
