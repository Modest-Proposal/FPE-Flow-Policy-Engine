// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FLOWDSCP_POLICY_H
#define FLOWDSCP_POLICY_H
#include "fields.h"
#include <json-c/json.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef struct json_object Json;
bool policy_parse_cidr(const char *text, int *family_out, uint8_t addr_out[16], uint8_t *prefix_out);
enum { POLICY_LIMIT = 48 * 1024, INPUT_LIMIT = 2 * 1024 * 1024 };
enum { FPE_MAX_RETAIN_SECONDS = 3600 };
Json *policy_parse_json(const char *s, size_t n, size_t limit);
Json *policy_load(const char *s, size_t n);
int policy_winner(Json *rules, Json *flow);
struct policy_plan;
/* A plan borrows the validated policy JSON, which must outlive it. */
struct policy_plan *policy_compile(Json *rules);
int policy_compiled_winner(const struct policy_plan *plan, Json *flow);
enum { policy_winner_none = -1, policy_winner_error = -2, policy_winner_unresolved = -3 };
/* Both readers return borrowed JSON and distinguish present (1), missing (0), and error (-1).
 * Readers can also report policy_value_unavailable. In that case, the
 * lazy matcher stops at the first unresolved rule to preserve priority.
 * The optional pointer reader can decline a path with policy_pointer_fallback.
 * A NULL key requests the full view. Nonnegative results identify a rule. */
int policy_compiled_winner_lazy(const struct policy_plan *plan,
                               policy_read_value *read_field,
                               policy_read_value *read_pointer,
                               void *context, bool require_conclusive);
int policy_compiled_preceding_false_lazy(const struct policy_plan *plan, unsigned int limit,
                                         policy_read_value *read_field,
                                         policy_read_value *read_pointer,
                                         void *context);
Json *policy_inspect(Json *rules, size_t index, Json *flow);
Json *policy_evaluate(Json *rules, Json *flow);
/* Replay-only: the daemon continues to load v2 through policy_load(). */
Json *policy_load_ordered_preview(const char *s, size_t n);
void policy_migrate_ordered_preview(Json *v2);
Json *policy_evaluate_ordered_preview(Json *rules, Json *flow);
#endif
