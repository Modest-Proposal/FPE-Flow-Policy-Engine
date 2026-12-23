// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_PARALLEL_H
#define FPE_NATIVE_PARALLEL_H

#include "enforce.h"
#include "native_workers.h"
#include "policy.h"

struct native_parallel;
struct native_query;
struct native_flow_key;
struct native_evidence;
struct json_object;
typedef int (*native_parallel_apply)(void *, const struct conntrack_result *,
                                     enum enforcement_event, const struct rule *, uint8_t);

int native_parallel_check(const char *selector);
struct native_parallel *native_parallel_start(const char *device, const char *selector,
    unsigned count, unsigned capacity, unsigned blocks, unsigned ring_retire_ms, uint16_t zone,
    bool wan, bool standard_conntrack, const struct native_dpi_config *config,
    const struct policy *policy, struct conntrack *tracker, struct enforcer *enforcer, bool queries,
    unsigned recent_limit, unsigned recent_ttl, struct native_placement *placement,
    const uint8_t *capture_mac, struct enforcer_handoff *handoff, bool header_rules,
    const struct early_table *early_table, struct native_evidence *evidence);
int native_parallel_step(struct native_parallel *parallel, native_parallel_apply apply, void *context, struct native_query *query, bool sampling);
bool native_parallel_recent_enabled(const struct native_parallel *parallel);
bool native_parallel_recent_oom(const struct native_parallel *parallel);
int native_parallel_page(struct native_parallel *parallel, bool start, struct json_object *rows);
int native_parallel_page_feed(struct native_parallel *parallel, bool start, bool recent, bool projection,
                              struct json_object *rows);
int native_parallel_page_collect(struct native_parallel *parallel, struct json_object *rows);
int native_parallel_detail(struct native_parallel *parallel, unsigned owner, const struct native_flow_key *key);
int native_parallel_detail_feed(struct native_parallel *parallel, unsigned owner, const struct native_flow_key *key, bool recent);
int native_parallel_detail_collect(struct native_parallel *parallel, struct json_object *rows, unsigned owner);
void native_parallel_request_sample(struct native_parallel *parallel);
bool native_parallel_samples_ready(const struct native_parallel *parallel);
struct json_object *native_parallel_health(struct native_parallel *parallel);
int native_parallel_stop(struct native_parallel *parallel, native_parallel_apply flush, void *context);
void native_parallel_close(struct native_parallel *parallel);

#endif
