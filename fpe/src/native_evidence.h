// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_EVIDENCE_H
#define FPE_NATIVE_EVIDENCE_H

#include "native_dpi.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

enum native_evidence_eval {
    evidence_eval_none = 0,
    evidence_eval_matched,
    evidence_eval_observe,
    evidence_eval_unmatched,
    evidence_eval_unresolved,
    evidence_eval_unchanged,
};

struct native_evidence {
    /* 0 = idle; >0 = active session generation token (single atomic state). */
    atomic_uint_least64_t active_gen;
};

int native_evidence_check(const char *directory);
struct native_evidence *native_evidence_prepare(const char *directory);
int native_evidence_start(struct native_evidence *evidence);
struct native_evidence *native_evidence_open(const char *directory);
void native_evidence_close(struct native_evidence *evidence);

static inline uint64_t native_evidence_active_gen(const struct native_evidence *evidence)
{
    return evidence ? atomic_load_explicit(&evidence->active_gen, memory_order_acquire) : 0;
}

void native_evidence_emit_flow(struct native_evidence *evidence, uint64_t session_gen,
                               unsigned worker, uint64_t epoch, uint64_t flow_id,
                               const struct native_dpi_event *event,
                               enum native_identity_state identity,
                               enum native_retire_reason retire_reason,
                               const uint8_t observed_dscp[2],
                               enum native_evidence_eval evaluation, const char *rule,
                               int requested_dscp, bool submitted, uint64_t submission);

void native_evidence_emit_enforcement(struct native_evidence *evidence, uint64_t session_gen,
                                      unsigned worker, uint64_t epoch, uint64_t submission,
                                      const char *rule, int requested_dscp, const char *outcome);

#endif
