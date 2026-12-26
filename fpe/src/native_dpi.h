// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_DPI_H
#define FPE_NATIVE_DPI_H

#include "conntrack.h"
#include <stdatomic.h>
#include <stddef.h>

enum native_dpi_kind { dpi_detected, dpi_revision, dpi_guessed, dpi_unknown, dpi_end, dpi_idle, dpi_mirror };
static inline const char *native_dpi_kind_name(enum native_dpi_kind kind)
{
    static const char *const names[] = {
        [dpi_detected] = "detected", [dpi_revision] = "detection-update",
        [dpi_guessed] = "guessed", [dpi_unknown] = "not-detected",
        [dpi_end] = "end", [dpi_idle] = "idle", [dpi_mirror] = "mirrored"
    };
    return names[kind];
}

enum native_dpi_text { dpi_protocol_id, dpi_confidence_name, dpi_stream_content };
enum { native_dpi_text_bytes = 64, native_mac_bytes = 6, native_dscp_unavailable = 0xff };
static inline bool native_dpi_evaluates(enum native_dpi_kind kind, const char *protocol)
{
    return kind == dpi_unknown ||
        ((kind == dpi_detected || kind == dpi_revision) && protocol && *protocol);
}

struct native_flow_decision {
    const char *rule;
    int requested_dscp, result;
    bool evaluated, unresolved, mirrored;
    uint64_t submission;
};

static inline const uint8_t *native_lan_mac(const uint8_t *ethernet, bool first_is_reply)
{
    return ethernet + (first_is_reply ? 0 : native_mac_bytes);
}

struct native_dpi_binding;

enum native_retire_reason {
    native_retire_none = 0,
    native_retire_destroy,
    native_retire_closed,
    native_retire_idle,
};
const char *native_retire_reason_name(enum native_retire_reason reason);
enum native_identity_state { native_identity_unattempted, native_identity_pending,
    native_identity_unavailable, native_identity_confirmed };

struct native_dpi_event {
    enum native_dpi_kind kind;
    struct flow_tuple tuple;
    unsigned reader, vlan;
    uint32_t connection_id;
    uint64_t flow_id;
    uint64_t evidence_gen;
    uint64_t first, packets[2], bytes[2];
    uint8_t observed_dscp[2];
    uint8_t mirror_dscp;
    bool mirror_from_reply;
    bool observed_dscp_lifetime;
    enum native_identity_state identity_state;
    const char *protocol, *application, *category, *hostname;
    /* Observed DPI label when policy intentionally withholds guessed labels (#188). */
    const char *observed_protocol, *observed_application, *observed_category, *observed_hostname;
    unsigned observed_confidence;
    unsigned master_id, app_id, category_id, confidence;
    uint8_t media_types;
    const uint8_t *device_mac; /* Borrowed first-frame LAN MAC after admission. */
    bool has_label;
    const char *(*format)(const struct native_dpi_event *, enum native_dpi_text, char *, size_t);
    /* Available to live consumers only while the query interface is enabled. */
    struct native_flow_decision *decision;
    /* Borrowed by the live callback only. Stored and accessed by this owner. */
    struct native_dpi_binding *binding;
};

struct native_dpi;
struct native_dpi_option {
    const char *protocol, *name, *value;
};
enum { native_dpi_max_options = 128 };
struct native_dpi_config {
    size_t count;
    struct native_dpi_option options[native_dpi_max_options];
};
const char *native_dpi_revision(void);
int native_dpi_check_config(const struct native_dpi_config *config);
/* In live mode (admit != NULL), evaluating events (detected, revision, unknown, or an eligible terminal guess)
 * invoke notify; positive retires a stale flow and negative stops the source.
 * Offline mode (native_dpi_open*) also emits guessed, end and idle events. */
typedef int (*native_dpi_notify)(void *context, const struct native_dpi_event *event);
/* One owner serially drives packet and finish. Event strings are valid during the callback. */
struct native_dpi *native_dpi_open(unsigned readers, native_dpi_notify notify, void *context);
struct native_dpi *native_dpi_open_configured(unsigned readers, const struct native_dpi_config *config,
                                             native_dpi_notify notify, void *context);
/* A pending admission must corroborate the first packet. A later observed
 * packet makes that evidence ambiguous if CT was born at or after it. */
enum { native_dpi_birth_window_us = 200000, native_dpi_pending_poll_ms = 50, native_dpi_pending_limit = 64 };
struct native_dpi_pending {
    uint64_t captured_usec, next_packet_usec;
    unsigned int ip_bytes;
};
enum native_dpi_admission { dpi_reject, dpi_wait, dpi_bind, dpi_error };
bool native_dpi_birth_matches(const struct conntrack_result *ct, const struct native_dpi_pending *pending);
struct native_dpi_binding {
    struct conntrack_identity identity;
    bool bound, first_is_reply, lan_device;
    struct flow_tuple policy_tuple;
    unsigned last_verdict; /* Owner-local matcher winner or sentinel. */
};
typedef enum native_dpi_admission (*native_dpi_admit)(void *context, const struct flow_tuple *tuple,
    uint64_t captured_usec, const struct native_dpi_pending *pending, struct native_dpi_binding *binding);
struct native_dpi_intake {
    unsigned pending;
    unsigned long retained, committed, rejected, expired;
};
struct native_dpi_intake native_dpi_intake_stats(const struct native_dpi *engine);
struct native_dpi *native_dpi_open_live(unsigned limit, const struct native_dpi_config *config,
                                       native_dpi_admit admit,
                                       native_dpi_notify notify, void *context);
struct ndpi_global_context;
/* Initialize all owners serially, run them independently, and join them
 * before closing their modules and then freeing the borrowed global context. */
struct native_dpi *native_dpi_open_live_shared(unsigned limit, const struct native_dpi_config *config,
    native_dpi_admit admit, native_dpi_notify notify, void *context, struct ndpi_global_context *shared, unsigned pending_limit);
/* A stripped outer VLAN is supplied separately. An in-band inner tag takes precedence. */
int native_dpi_live_frame(struct native_dpi *engine, const uint8_t *ethernet, size_t length,
                          uint16_t vlan, uint64_t captured_usec, uint64_t monotonic_usec);
int native_dpi_live_packet(struct native_dpi *engine, const uint8_t *ethernet, size_t length,
                           uint64_t captured_usec, uint64_t monotonic_usec);
int native_dpi_tick(struct native_dpi *engine, uint64_t usec, bool may_bind);
void native_dpi_forget_identity(struct native_dpi *engine, const struct conntrack_identity *connection);
void native_dpi_forget_identity_at(struct native_dpi *engine, const struct conntrack_identity *connection,
                                   uint64_t monotonic_usec, uint64_t wall_usec);
void native_dpi_forget(struct native_dpi *engine, const struct conntrack_result *connection);
void native_dpi_reset(struct native_dpi *engine);
unsigned long native_dpi_capacity_skips(const struct native_dpi *engine);
typedef void (*native_dpi_lifecycle_cb)(void *context, uint64_t session_gen,
                                        const struct native_dpi_event *event,
                                        enum native_retire_reason retire_reason);
void native_dpi_set_lifecycle_observer(struct native_dpi *engine,
                                       const atomic_uint_least64_t *active_gen,
                                       native_dpi_lifecycle_cb callback, void *context);

struct native_flow_summary {
    uint64_t id, last_seen, ended_us, connection_started_ns;
    struct native_dpi_event event;
    unsigned label_kind; /* enum native_dpi_kind plus one, zero when absent */
    enum native_identity_state identity;
    bool first_is_reply, inspection_complete;
    enum native_retire_reason retire_reason;
    uint8_t observed_dscp[2]; /* Latest 6-bit DSCP per observed direction, or native_dscp_unavailable. */
    const struct native_flow_decision *decision;
    unsigned submitted_winner; /* Zero before submission, one for no match. */
};
/* A visitor may leave an unread row at the cursor when its reply is full. */
enum { native_flow_page_full = 1 };
typedef int (*native_flow_visitor)(void *context, const struct native_flow_summary *flow);
struct native_flow_key {
    struct flow_tuple tuple;
    uint64_t id;
    uint16_t vlan;
};
/* Owner-local lookup. Returns 1 for a match, 0 for a retired lifetime, -1 on projection error. */
int native_dpi_selected(struct native_dpi *engine, const struct native_flow_key *key,
                        native_flow_visitor visitor, void *context);
/* Owner-local bounded recent lookup. Returns 1 for a match, 0 if absent/expired, -1 on error. */
int native_dpi_recent_selected(struct native_dpi *engine, const struct native_flow_key *key,
                               uint64_t now_monotonic_usec, native_flow_visitor visitor, void *context);
/* Set only at startup, before the owner processes any frame. */
struct early_table;
void native_dpi_standard_conntrack(struct native_dpi *engine);
void native_dpi_enable_header_rules(struct native_dpi *engine);
void native_dpi_enable_dscp_mirror(struct native_dpi *engine);
void native_dpi_set_early_table(struct native_dpi *engine, const struct early_table *table);
void native_dpi_retain_mac(struct native_dpi *engine);
void native_dpi_enable_queries(struct native_dpi *engine);
enum { native_recent_max_flows = 512, native_recent_max_ttl = 3600 };
int native_dpi_enable_recent(struct native_dpi *engine, unsigned limit, unsigned ttl_seconds);
bool native_dpi_recent_enabled(const struct native_dpi *engine);
size_t native_dpi_recent_entry_size(void);
/* One bounded walk per owner. A new walk excludes lifetimes created afterward.
 * Returns 1 for continuation, 0 at end, -1 on projection error, native_page_stale on ring overwrite.
 * Only the owner calls this, and the visitor must not mutate the table. */
int native_dpi_page(struct native_dpi *engine, bool start,
                    native_flow_visitor visitor, void *context);
enum { native_flow_page_rows = 16, native_page_stale = -2 };
/* A zero limit samples the high water and checks for a row without advancing. */
int native_dpi_page_limit(struct native_dpi *engine, bool start, unsigned limit,
                         native_flow_visitor visitor, void *context);
int native_dpi_recent_page(struct native_dpi *engine, bool start,
                           native_flow_visitor visitor, void *context);
int native_dpi_recent_page_limit(struct native_dpi *engine, bool start, unsigned limit,
                                 uint64_t now_monotonic_usec, native_flow_visitor visitor, void *context);
void native_dpi_cancel_page(struct native_dpi *engine);
int native_dpi_packet(struct native_dpi *engine, const uint8_t *ethernet, size_t length, uint64_t usec);
int native_dpi_finish(struct native_dpi *engine);
void native_dpi_close(struct native_dpi *engine);

#endif
