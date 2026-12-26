// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_ENFORCE_H
#define FPE_ENFORCE_H

#include "conntrack.h"
#include "tc_backend.h"

#include <time.h>

enum {
    default_flow_limit = 8192, max_flow_limit = 65536,
    default_mark_ttl = 300, max_mark_ttl = 3600, tc_max_mark_ttl = 30,
    tc_maintenance_interval_ms = 250,
    enforcement_capacity = -2, enforcement_preserved = 3, enforcement_inherited = 4
};

struct enforcer;
struct json_object;
struct mark_cache_stats {
    unsigned int active, peak, limit, provisional;
    unsigned long expired, nft_errors;
};
struct enforcer *enforcer_open_tc(const char *object, const char *wan, const struct tc_interfaces *interfaces,
                                  const char *download,
                                  unsigned int capacity, unsigned int ttl, bool require_all);
bool enforcer_ready(const struct enforcer *enforcer);
struct json_object *enforcer_tc_metrics(const struct enforcer *enforcer, bool detailed);
int enforcer_renew_tc(struct enforcer *enforcer, struct conntrack *tracker, struct timespec now);
int enforcer_connection_destroyed(struct enforcer *enforcer,
                                  const struct conntrack_result *notice);
struct enforcer_handoff {
    const char *path, *signature;
};
struct json_object *enforcer_restart_context(struct json_object *policy_document, struct json_object *native,
                                             int argc, char **argv);
/* Call with the writer lock held and the DESTROY watcher attached. */
int enforcer_resume_tc(struct enforcer *enforcer, struct conntrack *tracker, struct enforcer_handoff *handoff);
int enforcer_save_tc(struct enforcer *enforcer, const char *path, const char *context);
int enforcer_restore_tc(struct enforcer *enforcer, struct conntrack *tracker,
                        const char *path, const char *context);
void enforcer_sweep(struct enforcer *enforcer);
struct mark_cache_stats enforcer_stats(const struct enforcer *enforcer);
int enforcer_close(struct enforcer *enforcer);

enum enforcement_event {
    classification, activity, finished, new_flow,
    classification_unresolved, classification_observe,
    classification_mirror, classification_mirror_fallback
};

/* Returns an enforcement outcome, 2 for refresh, 1 for install/withdraw, or 0 for no change. */
int enforcer_apply(struct enforcer *enforcer, const struct conntrack_result *connection,
                   enum enforcement_event event, bool match, unsigned int dscp,
                   uint64_t preserve, bool retain, unsigned int retain_seconds);

#endif
