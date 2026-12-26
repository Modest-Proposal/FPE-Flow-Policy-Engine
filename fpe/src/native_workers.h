// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_WORKERS_H
#define FPE_NATIVE_WORKERS_H

#include "native_dpi.h"
#include "native_placement.h"
#include "native_ring.h"

enum {
    native_ring_max_blocks = 256,
    native_ring_retire_min_ms = 2,
    native_ring_retire_max_ms = 20,
    native_ring_recovery_poll_ms = 20,
    native_ring_quiet_guard_ms = 40,
    native_ring_clock_guard_ms = 50,
};

struct native_worker_callbacks {
    int (*before_threads)(void);
    native_dpi_admit admit;
    native_dpi_notify notify;
    const struct early_table *early_table;
    bool retain_mac, standard_conntrack, header_rules, dscp_mirror;
    /* Optional observation. The frame is only valid during the callback. */
    void (*frame)(void *, const uint8_t *, size_t, uint16_t vlan, int inspected);
    void *context;
    int control_fd;
    int (*control)(void *, struct native_dpi *);
    void (*recovered)(void *);
    unsigned long (*decisions)(void *);
    int query_fd;
    void (*query)(void *, struct native_dpi *);
    unsigned recent_limit, recent_ttl;
    const atomic_uint_least64_t *lifecycle_gen;
    native_dpi_lifecycle_cb lifecycle;
    void *lifecycle_context;
    int *stop_fd_out;
};

struct native_worker_stats {
    unsigned flow_limit, ring_blocks;
    struct native_dpi_intake intake;
    unsigned long seen, unprocessed, truncated, capacity_skips, recovery_discards;
    unsigned long decisions;
    uint64_t packets, drops, freezes;
    int64_t sampled_at;
    bool capture_available;
};

struct native_worker_report {
    struct native_worker_stats workers[native_worker_max];
    uint64_t dns_insertions, dns_hits;
};

struct native_workers;
/* One shared nDPI cache set and independent owners. Ring blocks and
 * flow slots are totals, divided across fixed members. Callbacks run concurrently. */
struct native_workers *native_workers_start(const char *device, const char *selector,
    unsigned count, unsigned flows, unsigned blocks, unsigned ring_retire_ms,
    const struct native_dpi_config *config, const struct native_worker_callbacks *callbacks,
    struct native_placement *placement);
int native_workers_check_selector(const char *selector);
int native_workers_failure_fd(const struct native_workers *group);
bool native_workers_recent_oom(const struct native_workers *group);
/* Request a one-shot owner sample without blocking, check readiness, and consume it. */
void native_workers_request_sample(struct native_workers *group);
bool native_workers_samples_ready(const struct native_workers *group);
bool native_workers_sample(struct native_workers *group, unsigned worker, struct native_worker_stats *sample);
int native_workers_stop(struct native_workers *group, struct native_worker_report *report);
/* Wait for readable/HUP stop_fd or a worker failure, then join all owners and
 * collect their statistics. Call exactly once or release with native_workers_close(). */
int native_workers_wait(struct native_workers *group, int stop_fd, struct native_worker_report *report);
void native_workers_close(struct native_workers *group);

#endif
