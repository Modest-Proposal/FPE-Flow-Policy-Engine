// SPDX-License-Identifier: GPL-2.0-or-later
/* Native DPI flow owner shared by the offline proof and opt-in FPE source. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "native_dpi.h"
#include "../bpf/early.h"
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include <ndpi_api.h>

enum { MAX_READERS = 4, MAX_FLOWS = 512 };
#define USEC UINT64_C(1000000)

struct endpoint {
    uint8_t address[16];
    uint16_t port;
};

struct packet {
    struct endpoint src, dst;
    uint8_t family, transport;
    uint16_t vlan, length, payload;
    uint8_t ip_protocol;
    bool ended;
    const uint8_t *l3;
};

struct label {
    uint16_t master, app;
    uint32_t category, confidence;
    char hostname[512];
    uint8_t media_types;
    bool has_hostname;
};

struct flow {
    struct packet identity;
    uint64_t first, last, packets[2], bytes[2];
    struct ndpi_flow_struct *dpi;
    ndpi_protocol protocol;
    struct label emitted, frozen;
    bool present, confirmed, reported, ended;
    struct native_dpi_binding binding;
    uint64_t query_id, last_seen;
    unsigned label_kind;
    uint8_t observed_dscp[2];
    uint8_t mirrored_dscp;
    bool mirrored_from_reply;
    uint32_t observed_dscp_gen[2];
    struct native_flow_decision decision;
    uint8_t ethernet[2 * native_mac_bytes]; /* Keep both addresses until the first bind. */
    bool ethernet_present;
    bool pending, stale, retiring, fresh;
    uint64_t captured_usec, next_probe;
    struct flow *hash_next, *previous, *next;
    struct flow *query_previous, *query_next;
};

/* Compact terminal snapshot owned by one DPI owner. Policy rule names and
 * submitted_winner indices remain valid because fped loads one immutable policy
 * per process lifetime and reloads via full process restart. */
struct recent_flow {
    struct packet identity;
    uint64_t first, last_seen, ended_us, ended_mono_us;
    uint64_t packets[2], bytes[2];
    uint64_t query_id, recent_seq, connection_started_ns;
    uint32_t connection_id;
    struct label emitted;
    unsigned label_kind;
    uint8_t observed_dscp[2];
    uint32_t observed_dscp_gen[2];
    struct native_flow_decision decision;
    unsigned submitted_winner;
    uint8_t ethernet[native_mac_bytes];
    bool ethernet_present, first_is_reply, inspection_complete;
    enum native_retire_reason retire_reason;
};

/* Only unconfirmed tuples use these preallocated slots. Never retain a
 * pointer into a released capture block or charge a slot to flow_limit. */
struct waiting {
    struct flow flow;
    struct waiting *next;
    uint8_t data[UINT16_MAX];
};

struct reader {
    struct ndpi_detection_module_struct *dpi;
    uint64_t clock, scan;
    struct flow *flows;
};

enum live_queue { live_udp, live_tcp, live_closed, live_pending, live_queue_count };
enum {
    pending_probe_budget = 8,
    miss_window_us = 20000, miss_budget = 8,
    /* Give the capture ring one full packet timeout to expose another candidate. */
    pending_first_probe_us = native_dpi_birth_window_us + native_dpi_pending_poll_ms * 1000,
    pending_lifetime_us = 400000
};
struct expiry_queue {
    struct flow *first, *last;
};

struct native_dpi {
    struct ndpi_global_context *global;
    struct reader readers[MAX_READERS];
    unsigned reader_count;
    uint64_t now;
    native_dpi_notify notify;
    void *context;
    const atomic_uint_least64_t *lifecycle_gen;
    native_dpi_lifecycle_cb lifecycle_cb;
    void *lifecycle_context;
    bool failed, finished, owns_global;
    native_dpi_admit admit;
    struct flow **index;
    struct expiry_queue queues[live_queue_count];
    unsigned buckets, active, limit;
    struct waiting *waiting, *available;
    uint64_t miss_window;
    unsigned misses;
    struct cooldown {
        struct endpoint src, dst;
        int family;
        uint16_t vlan;
        uint8_t protocol;
        uint64_t until;
    } cooldown[256];
    unsigned long capacity_skips;
    struct native_dpi_intake intake;
    const struct early_table *early_table;
    bool queries_enabled, retain_mac, standard_conntrack, header_rules, dscp_mirror;
    uint32_t hash_seed;
    /* Creation order is independent of both hash chains and expiry order. */
    uint64_t query_id, query_high_water;
    struct flow *query_head, *query_tail, *query_cursor;
    struct recent_flow *recent;
    unsigned recent_limit, recent_count, recent_head;
    uint64_t recent_seq, recent_ttl_us, recent_cursor_seq, recent_high_water;
    bool recent_walking;
};

static uint64_t clock_usec(clockid_t clock_id) {
    struct timespec now;
    if (clock_gettime(clock_id, &now) != 0)
        return 0;
    return (uint64_t)now.tv_sec * USEC + (uint64_t)now.tv_nsec / 1000;
}

const char *native_retire_reason_name(enum native_retire_reason reason) {
    switch (reason) {
    case native_retire_destroy: return "destroy";
    case native_retire_closed: return "closed";
    case native_retire_idle: return "idle";
    default: return NULL;
    }
}

size_t native_dpi_recent_entry_size(void) {
    return sizeof(struct recent_flow);
}

static uint16_t be16(const uint8_t *data) {
    return (uint16_t)((data[0] << 8) | data[1]);
}

static bool parse_packet(const uint8_t *data, size_t size, uint16_t vlan, struct packet *p) {
    if (size < 14)
        return false;
    size_t offset = 14;
    uint16_t type = be16(data + 12);
    p->vlan = vlan;
    for (unsigned depth = 0; depth < 2 && (type == 0x8100 || type == 0x88a8); depth++) {
        if (size - offset < 4)
            return false;
        p->vlan = be16(data + offset) & 0xfff;
        type = be16(data + offset + 2);
        offset += 4;
    }
    if (type != 0x0800 && type != 0x86dd)
        return false;
    size_t length = size - offset;
    p->family = type == 0x0800 ? 4 : 6;
    if (length <= (p->family == 4 ? 20 : 40) || length > UINT16_MAX)
        return false;
    p->l3 = data + offset;
    p->length = (uint16_t)length;
    p->ip_protocol = p->l3[p->family == 4 ? 9 : 6];
    const uint8_t *l4;
    uint16_t l4len;
    if (ndpi_detection_get_l4(p->l3, p->length, &l4, &l4len, &p->transport,
                              p->family == 4 ? NDPI_DETECTION_ONLY_IPV4 : NDPI_DETECTION_ONLY_IPV6))
        return false;
    memcpy(p->src.address, p->l3 + (p->family == 4 ? 12 : 8), p->family == 4 ? 4 : 16);
    memcpy(p->dst.address, p->l3 + (p->family == 4 ? 16 : 24), p->family == 4 ? 4 : 16);
    uint16_t header = 0;
    if (p->transport == IPPROTO_TCP || p->transport == IPPROTO_UDP) {
        header = p->transport == IPPROTO_TCP ? 20 : 8;
        if (l4len < header)
            return false;
        p->src.port = be16(l4);
        p->dst.port = be16(l4 + 2);
        if (p->transport == IPPROTO_TCP) {
            header = (uint16_t)((l4[12] >> 4) * 4);
            p->ended = (l4[13] & 0x05) != 0;
        }
    }
    p->payload = l4len > header ? l4len - header : 0;
    return true;
}

/* Mirror the baseline's reader partition on little-endian OpenWrt. */
static uint64_t little_endian(const uint8_t *address, unsigned size) {
    uint64_t value = 0;
    for (unsigned i = 0; i < size; i++)
        value |= (uint64_t)address[i] << (8 * i);
    return value;
}

static unsigned bucket(const struct packet *p, unsigned readers) {
    unsigned width = p->family == 4 ? 4 : 8;
    uint64_t src = little_endian(p->src.address, width);
    uint64_t dst = little_endian(p->dst.address, width);
    uint64_t src_tail = p->family == 4 ? 0 : little_endian(p->src.address + 8, 8);
    uint64_t dst_tail = p->family == 4 ? 0 : little_endian(p->dst.address + 8, 8);
    bool source_first = src < dst || (src == dst && src_tail <= dst_tail);
    uint64_t endpoint = source_first ? src + src_tail : dst + dst_tail;
    uint16_t port = p->src.port > p->dst.port ? p->src.port : p->dst.port;
    return (unsigned)((UINT64_C(0x03dd018b) + endpoint + p->ip_protocol + port + p->vlan) % readers);
}

static bool same_endpoint(const struct endpoint *a, const struct endpoint *b) {
    return a->port == b->port && memcmp(a->address, b->address, sizeof(a->address)) == 0;
}

static struct flow_tuple packet_tuple(const struct packet *p) {
    struct flow_tuple tuple = {
        .family = p->family == 4 ? AF_INET : AF_INET6, .protocol = p->transport,
        .src_port = p->src.port, .dst_port = p->dst.port,
    };
    memcpy(tuple.src, p->src.address, sizeof(tuple.src));
    memcpy(tuple.dst, p->dst.address, sizeof(tuple.dst));
    return tuple;
}

static uint32_t endpoint_hash(uint32_t seed, const struct endpoint *endpoint) {
    uint32_t hash = (UINT32_C(2166136261) ^ seed) * UINT32_C(16777619);
    hash = (hash ^ endpoint->port) * UINT32_C(16777619);
    for (size_t i = 0; i < sizeof(endpoint->address); ++i)
        hash = (hash ^ endpoint->address[i]) * UINT32_C(16777619);
    return hash;
}

static struct flow **live_bucket(struct native_dpi *engine, const struct packet *packet) {
    uint32_t hash = endpoint_hash(engine->hash_seed, &packet->src) +
                    endpoint_hash(engine->hash_seed, &packet->dst);
    hash ^= packet->transport; /* CT destruction probes across VLANs. */
    hash ^= hash >> 16;
    return &engine->index[hash & (engine->buckets - 1)];
}

static struct flow **lookup_live(struct native_dpi *engine, const struct packet *packet,
                                 unsigned *direction) {
    struct flow **entry = live_bucket(engine, packet);
    for (; *entry; entry = &(*entry)->hash_next) {
        const struct packet *key = &(*entry)->identity;
        if (packet->family != key->family || packet->vlan != key->vlan ||
            packet->transport != key->transport)
            continue;
        if (same_endpoint(&packet->src, &key->src) && same_endpoint(&packet->dst, &key->dst))
            break;
        if (same_endpoint(&packet->src, &key->dst) && same_endpoint(&packet->dst, &key->src)) {
            *direction = 1;
            break;
        }
    }
    return entry;
}

static struct expiry_queue *live_queue_for(struct native_dpi *engine, const struct flow *flow) {
    return &engine->queues[flow->pending ? live_pending : flow->ended ? live_closed :
        flow->identity.transport == IPPROTO_TCP ? live_tcp : live_udp];
}

static void unlink_live(struct native_dpi *engine, struct flow *flow) {
    struct expiry_queue *queue = live_queue_for(engine, flow);
    if (flow->previous)
        flow->previous->next = flow->next;
    else
        queue->first = flow->next;
    if (flow->next)
        flow->next->previous = flow->previous;
    else
        queue->last = flow->previous;
}

static void append_live(struct native_dpi *engine, struct flow *flow) {
    struct expiry_queue *queue = live_queue_for(engine, flow);
    flow->previous = queue->last;
    flow->next = NULL;
    if (queue->last)
        queue->last->next = flow;
    else
        queue->first = flow;
    queue->last = flow;
}

static void record_recent(struct native_dpi *engine, const struct flow *flow,
                          enum native_retire_reason reason, uint64_t monotonic_usec, uint64_t wall_usec) {
    if (!engine->recent || engine->failed || !flow->binding.bound || flow->pending || flow->stale)
        return;
    unsigned slot;
    if (engine->recent_count < engine->recent_limit) {
        slot = (engine->recent_head + engine->recent_count) % engine->recent_limit;
        engine->recent_count++;
    } else {
        slot = engine->recent_head;
        engine->recent_head = (engine->recent_head + 1) % engine->recent_limit;
    }
    struct recent_flow *dst = &engine->recent[slot];
    dst->identity = flow->identity;
    dst->identity.l3 = NULL;
    dst->first = flow->first;
    dst->last_seen = flow->last_seen;
    dst->ended_mono_us = monotonic_usec ? monotonic_usec : clock_usec(CLOCK_MONOTONIC);
    dst->ended_us = wall_usec ? wall_usec : clock_usec(CLOCK_REALTIME);
    dst->packets[0] = flow->packets[0];
    dst->packets[1] = flow->packets[1];
    dst->bytes[0] = flow->bytes[0];
    dst->bytes[1] = flow->bytes[1];
    dst->query_id = flow->query_id;
    dst->recent_seq = ++engine->recent_seq;
    dst->connection_started_ns = flow->binding.identity.started_ns;
    dst->connection_id = flow->binding.identity.id;
    dst->label_kind = flow->label_kind;
    if (flow->label_kind)
        dst->emitted = flow->emitted;
    else
        dst->emitted.has_hostname = false;
    dst->observed_dscp[0] = flow->observed_dscp[0];
    dst->observed_dscp[1] = flow->observed_dscp[1];
    dst->decision = flow->decision;
    dst->submitted_winner = flow->binding.last_verdict;
    dst->ethernet_present = flow->ethernet_present;
    if (flow->ethernet_present)
        memcpy(dst->ethernet, flow->ethernet, native_mac_bytes);
    dst->first_is_reply = flow->binding.first_is_reply;
    /* flow->reported tracks actual inspection completion, distinct from report_terminal freeing dpi. */
    dst->inspection_complete = flow->reported;
    dst->retire_reason = reason;
}

static void free_live(struct native_dpi *engine, struct flow **entry) {
    struct flow *flow = *entry;
    unlink_live(engine, flow);
    *entry = flow->hash_next;
    if (engine->queries_enabled) {
        if (engine->query_cursor == flow)
            engine->query_cursor = flow->query_next;
        if (flow->query_previous)
            flow->query_previous->query_next = flow->query_next;
        else
            engine->query_head = flow->query_next;
        if (flow->query_next)
            flow->query_next->query_previous = flow->query_previous;
        else
            engine->query_tail = flow->query_previous;
    }
    if (flow->pending) {
        engine->intake.pending--;
        struct waiting *slot = (struct waiting *)flow;
        slot->next = engine->available;
        engine->available = slot;
        return;
    }
    if (flow->dpi)
        ndpi_free_flow(flow->dpi);
    free(flow);
    engine->active--;
}

static struct flow *find_flow(struct reader *r, const struct packet *p, unsigned *direction) {
    struct flow *empty = NULL;
    for (size_t i = 0; i < MAX_FLOWS; i++) {
        struct flow *f = &r->flows[i];
        if (!f->present) {
            if (!empty) empty = f;
            continue;
        }
        const struct packet *k = &f->identity;
        if (p->family != k->family || p->transport != k->transport || p->vlan != k->vlan)
            continue;
        if (same_endpoint(&p->src, &k->src) && same_endpoint(&p->dst, &k->dst))
            return f;
        if (same_endpoint(&p->src, &k->dst) && same_endpoint(&p->dst, &k->src)) {
            *direction = 1;
            return f;
        }
    }
    if (!empty)
        return NULL;
    *empty = (struct flow){ .identity = *p, .first = r->clock, .present = true };
    empty->identity.l3 = NULL;
    empty->dpi = ndpi_flow_malloc(sizeof(*empty->dpi));
    if (!empty->dpi) {
        empty->present = false;
        return NULL;
    }
    memset(empty->dpi, 0, sizeof(*empty->dpi));
    return empty;
}

static void label_flow(struct label *label, const struct flow *f, ndpi_protocol protocol,
                       const char *hostname, bool media) {
    memset(label, 0, sizeof(*label));
    label->master = protocol.proto.master_protocol;
    label->app = protocol.proto.app_protocol;
    label->category = protocol.category;
    label->confidence = f->dpi->core.confidence;
    label->has_hostname = hostname != NULL;
    if (hostname) {
        size_t len = strnlen(hostname, sizeof(label->hostname) - 1);
        memcpy(label->hostname, hostname, len);
        label->hostname[len] = '\0';
    }
    if (media)
        label->media_types = f->dpi->metadata.flow_multimedia_types;
}

static const char *format_label(const struct native_dpi_event *event, enum native_dpi_text field,
                                char *buffer, size_t size)
{
    if (field == dpi_protocol_id) {
        ndpi_master_app_protocol ids = { .master_protocol = event->master_id, .app_protocol = event->app_id };
        return ndpi_protocol2id(ids, buffer, size);
    }
    if (field == dpi_confidence_name)
        return event->confidence == NDPI_CONFIDENCE_UNKNOWN ? NULL : ndpi_confidence_get_name(event->confidence);
    return event->media_types == ndpi_multimedia_unknown_flow ? NULL :
        ndpi_multimedia_flowtype2str(buffer, size, event->media_types);
}

static void project_label(const struct reader *reader, const struct label *label,
                          struct native_dpi_event *event, char *protocol, size_t protocol_size)
{
    ndpi_master_app_protocol ids = { .master_protocol = label->master, .app_protocol = label->app };
    event->protocol = ndpi_protocol2name(reader->dpi, ids, protocol, protocol_size);
    event->application = ndpi_get_proto_name(reader->dpi, label->app);
    event->category = ndpi_category_get_name(reader->dpi, label->category);
    event->hostname = label->has_hostname ? label->hostname : NULL;
}

static void label_details(const struct label *label, struct native_dpi_event *event)
{
    event->has_label = true;
    event->master_id = label->master;
    event->app_id = label->app;
    event->category_id = label->category;
    event->confidence = label->confidence;
    event->media_types = label->media_types;
    event->format = format_label;
}

static uint64_t lifecycle_active_gen(const struct native_dpi *engine)
{
    return (engine->lifecycle_cb && engine->lifecycle_gen) ?
           atomic_load_explicit(engine->lifecycle_gen, memory_order_acquire) : 0;
}

static enum native_identity_state flow_identity_state_of(const struct flow *flow)
{
    return flow->binding.bound ? native_identity_confirmed :
           flow->pending ? native_identity_pending :
           native_identity_unattempted;
}

static uint8_t flow_observed_dscp(const struct native_dpi *engine, const struct flow *flow,
                                  unsigned direction, uint64_t ev_gen)
{
    if (engine->queries_enabled)
        return flow->observed_dscp[direction];
    return (ev_gen && flow->observed_dscp_gen[direction] == (uint32_t)ev_gen) ?
           flow->observed_dscp[direction] : native_dscp_unavailable;
}

static struct native_dpi_event flow_event_for(const struct native_dpi *engine, const struct flow *flow,
                                              uint64_t ev_gen)
{
    const struct packet *packet = &flow->identity;
    return (struct native_dpi_event) {
        .vlan = packet->vlan, .first = flow->first, .tuple = packet_tuple(packet),
        .connection_id = flow->binding.identity.id,
        .flow_id = flow->query_id,
        .evidence_gen = ev_gen,
        .observed_dscp = {
            flow_observed_dscp(engine, flow, 0, ev_gen),
            flow_observed_dscp(engine, flow, 1, ev_gen),
        },
        .observed_dscp_lifetime = engine->queries_enabled,
        .mirror_dscp = flow->mirrored_dscp,
        .mirror_from_reply = flow->mirrored_from_reply,
        .identity_state = flow_identity_state_of(flow),
        .device_mac = flow->ethernet_present && flow->binding.bound ? flow->ethernet : NULL,
        .packets = { flow->packets[0], flow->packets[1] },
        .bytes = { flow->bytes[0], flow->bytes[1] },
    };
}

static struct native_dpi_event flow_event(const struct flow *flow)
{
    const struct packet *packet = &flow->identity;
    return (struct native_dpi_event) {
        .vlan = packet->vlan, .first = flow->first, .tuple = packet_tuple(packet),
        .connection_id = flow->binding.identity.id,
        .flow_id = flow->query_id,
        .observed_dscp = { flow->observed_dscp[0], flow->observed_dscp[1] },
        .mirror_dscp = flow->mirrored_dscp,
        .mirror_from_reply = flow->mirrored_from_reply,
        .identity_state = flow_identity_state_of(flow),
        .device_mac = flow->ethernet_present && flow->binding.bound ? flow->ethernet : NULL,
        .packets = { flow->packets[0], flow->packets[1] },
        .bytes = { flow->bytes[0], flow->bytes[1] },
    };
}

static void notify_lifecycle_gen(struct native_dpi *engine, const struct reader *r, struct flow *f,
                                 enum native_dpi_kind kind, const struct label *label,
                                 enum native_retire_reason retire_reason, uint64_t ev_gen)
{
    if (!ev_gen || !engine->lifecycle_cb)
        return;
    if (!f->query_id)
        f->query_id = ++engine->query_id;
    struct native_dpi_event event = flow_event_for(engine, f, ev_gen);
    event.kind = kind;
    event.reader = (unsigned)(r - engine->readers);
    event.binding = engine->admit ? &f->binding : NULL;
    char protocol[128];
    if (label && (label->master || label->app || label->category || label->has_hostname)) {
        project_label(r, label, &event, protocol, sizeof(protocol));
        label_details(label, &event);
    }
    engine->lifecycle_cb(engine->lifecycle_context, ev_gen, &event, retire_reason);
}

static void notify_lifecycle(struct native_dpi *engine, const struct reader *r, struct flow *f,
                             enum native_dpi_kind kind, const struct label *label,
                             enum native_retire_reason retire_reason)
{
    uint64_t ev_gen = lifecycle_active_gen(engine);
    if (ev_gen)
        notify_lifecycle_gen(engine, r, f, kind, label, retire_reason, ev_gen);
}

static void deliver(struct native_dpi *engine, const struct reader *r, struct flow *f,
                    enum native_dpi_kind kind, const struct label *label, uint64_t ev_gen) {
    if (ev_gen && !f->query_id)
        f->query_id = ++engine->query_id;
    struct native_dpi_event event = flow_event_for(engine, f, ev_gen);
    event.kind = kind;
    event.reader = (unsigned)(r - engine->readers);
    event.binding = engine->admit ? &f->binding : NULL;
    if (engine->queries_enabled)
        event.decision = &f->decision;
    char protocol[128];
    char observed_protocol[128];
    if (label && (!engine->admit || kind != dpi_guessed)) {
        project_label(r, label, &event, protocol, sizeof(protocol));
        label_details(label, &event);
    } else if (label && kind == dpi_guessed && ev_gen) {
        /* Preserve policy-withheld guessed labels (#188) while exposing observed label to evidence. */
        struct native_dpi_event obs = {0};
        project_label(r, label, &obs, observed_protocol, sizeof(observed_protocol));
        event.observed_protocol = obs.protocol;
        event.observed_application = obs.application;
        event.observed_category = obs.category;
        event.observed_hostname = obs.hostname;
        event.observed_confidence = label->confidence;
    }
    int result = engine->notify(engine->context, &event);
    engine->failed = engine->admit ? result < 0 : result != 0;
    f->stale = result > 0;
}

static void finish_binding(struct flow *f)
{
    f->binding.bound = true;
    if (!f->ethernet_present)
        return;
    if (!f->binding.lan_device)
        memset(f->ethernet, 0, native_mac_bytes);
    else if (!f->binding.first_is_reply)
        memcpy(f->ethernet, f->ethernet + native_mac_bytes, native_mac_bytes);
    memset(f->ethernet + native_mac_bytes, 0, native_mac_bytes);
    f->ethernet_present = f->binding.lan_device;
}

static void emit(struct native_dpi *engine, const struct reader *r, struct flow *f,
                 enum native_dpi_kind kind, const struct label *label) {
    if (engine->failed || f->stale)
        return;
    const uint64_t ev_gen = lifecycle_active_gen(engine);
    if ((engine->queries_enabled || ev_gen) && label && kind <= dpi_unknown &&
        (!f->confirmed || kind <= dpi_revision)) {
        f->label_kind = (unsigned)kind + 1;
        if (kind == dpi_guessed || kind == dpi_unknown || ev_gen)
            f->emitted = *label;
    }
    const bool header_event = kind == dpi_guessed && engine->header_rules && !f->confirmed && !f->retiring;
    const bool evaluates = label && (kind == dpi_detected || kind == dpi_revision || kind == dpi_unknown || header_event);
    if (engine->admit && !evaluates) {
        if (ev_gen)
            notify_lifecycle_gen(engine, r, f, kind, label, native_retire_none, ev_gen);
        return;
    }
    /* Admission already validated this identity on the first inspection.
     * Recheck later verdicts, even on kernels without birth timestamps. */
    if (engine->standard_conntrack && evaluates && !f->fresh) {
        struct flow_tuple tuple = packet_tuple(&f->identity);
        enum native_dpi_admission result = engine->admit(engine->context, &tuple, f->first, NULL, &f->binding);
        if (result != dpi_bind) {
            engine->failed = result == dpi_error;
            f->stale = true;
            return;
        }
    }
    deliver(engine, r, f, kind, label, ev_gen);
}

static void report_guess(struct native_dpi *engine, struct reader *r, struct flow *f) {
    ndpi_protocol guess = ndpi_detection_giveup(r->dpi, f->dpi);
    struct label label;
    label_flow(&label, f, guess, ndpi_get_flow_info(f->dpi, &guess), true);
    emit(engine, r, f, f->dpi->core.protocol_was_guessed ? dpi_guessed : dpi_unknown, &label);
    if (!ndpi_is_protocol_detected(f->protocol))
        f->protocol = guess;
}

static void inspect(struct native_dpi *engine, struct reader *r, struct flow *f, const struct packet *p) {
    f->protocol = ndpi_detection_process_packet(r->dpi, f->dpi, p->l3, p->length, r->clock / 1000, NULL);
    bool classified = f->protocol.state == NDPI_STATE_CLASSIFIED;
    bool detected = ndpi_is_protocol_detected(f->protocol);
    bool guessed = f->dpi->core.protocol_was_guessed != 0;
    if (f->confirmed || (detected && !guessed)) {
        struct label label;
        label_flow(&label, f, f->protocol, ndpi_get_flow_info(f->dpi, &f->protocol), true);
        if (!f->confirmed || memcmp(&label, &f->emitted, sizeof(label)) != 0) {
            emit(engine, r, f, f->confirmed ? dpi_revision : dpi_detected, &label);
            f->emitted = label;
            f->confirmed = true;
        }
    }

    /* The library owns its numeric cap, the zero limit and monitoring. */
    if (classified && (!detected || guessed))
        report_guess(engine, r, f);
    if (classified) {
        label_flow(&f->frozen, f, f->protocol, f->dpi->core.host_server_name, false);
        f->reported = true;
        ndpi_free_flow(f->dpi);
        f->dpi = NULL;
    }
}

static uint64_t idle_limit(const struct flow *f) {
    if (f->ended) return 120 * USEC;
    switch (f->identity.transport) {
        case IPPROTO_TCP: return 7440 * USEC;
        case IPPROTO_UDP: return 180 * USEC;
        case IPPROTO_ICMP:
        case IPPROTO_ICMPV6: return 120 * USEC;
        default: return 600 * USEC;
    }
}

static void report_terminal(struct native_dpi *engine, struct reader *r, struct flow *f) {
    f->retiring = true;
    struct label current;
    const struct label *label = f->reported ? &f->frozen : NULL;
    if (f->dpi) {
        if (!f->confirmed)
            report_guess(engine, r, f);
        else if (!engine->admit) {
            label_flow(&current, f, f->protocol, NULL, false);
            label = &current;
        }
        ndpi_free_flow(f->dpi);
        f->dpi = NULL;
    }
    if (!engine->admit)
        emit(engine, r, f, f->ended ? dpi_end : dpi_idle, label);
}

static void expire(struct native_dpi *engine, struct reader *r, uint64_t packet_time, bool eof) {
    if (!eof && packet_time - r->scan < 10 * USEC)
        return;
    r->scan = packet_time;
    for (size_t i = 0; i < MAX_FLOWS; i++) {
        struct flow *f = &r->flows[i];
        if (engine->failed || !f->present || (!eof && r->clock - f->last < idle_limit(f)))
            continue;
        report_terminal(engine, r, f);
        f->present = false;
    }
}

static const struct native_dpi_option replay_options[] = {
    {NULL, "fpc", "enable"},
    {NULL, "dpi.guess_on_giveup", "0x3"},
    {NULL, "packets_limit_per_flow", "32"},
    {"tls", "application_blocks_tracking", "enable"},
    {"tls", "certificate_expiration_threshold", "5"},
};

static int show_option(struct ndpi_detection_module_struct *dpi,
                       const struct native_dpi_option *option, const char *prefix)
{
    const char *protocol = option->protocol ? option->protocol : "global";
    char value[256];
    if (!ndpi_get_config(dpi, option->protocol, option->name, value, sizeof(value))) {
        fprintf(stderr, "nDPI cannot read back %s.%s\n", protocol, option->name);
        return -1;
    }
    fprintf(stderr, "%s%s.%s=%s\n", prefix, protocol, option->name, value);
    return 0;
}

static int apply_options(struct ndpi_detection_module_struct *dpi,
                         const struct native_dpi_option *options, size_t count, const char *source)
{
    for (size_t i = 0; i < count; ++i) {
        const struct native_dpi_option *option = &options[i];
        const char *protocol = option->protocol ? option->protocol : "global";
        /* Includes can skip malformed records before returning success. */
        if (!strcmp(option->name, "filename.config")) {
            fputs("nDPI filename.config includes are unsupported in native profiles\n", stderr);
            return -1;
        }
        ndpi_cfg_error status = ndpi_set_config(dpi, option->protocol, option->name, option->value);
        if (status != NDPI_CFG_OK) {
            fprintf(stderr, "nDPI rejected %s.%s=%s (status %d)\n",
                    protocol, option->name, option->value, status);
            return -1;
        }
        if (source)
            fprintf(stderr, "%s.%s.%s=%s\n", source, protocol, option->name, option->value);
    }
    return 0;
}

static const struct native_dpi_option parallel_defaults[] = {
    {NULL, "lru.ookla.scope", "1"}, {NULL, "lru.signal.scope", "1"},
    {NULL, "lru.bittorrent.scope", "1"}, {NULL, "lru.stun.scope", "1"},
    {NULL, "lru.tls_cert.scope", "1"}, {NULL, "lru.mining.scope", "1"},
    {NULL, "lru.msteams.scope", "1"}, {NULL, "lru.fpc_dns.scope", "1"},
};

static int configure(struct ndpi_detection_module_struct *dpi, const struct native_dpi_config *config,
                     bool replay, bool parallel, bool log_settings)
{
    const size_t probe_count = sizeof(replay_options) / sizeof(*replay_options);
    const struct native_dpi_option tls_tracking = {"tls", "application_blocks_tracking", "enable"};
    if (log_settings) {
        fprintf(stderr, "ndpi.profile=%s\n", replay ? "historical-replay" : config ? "explicit" : "native-defaults");
        for (size_t i = 0; i < probe_count; ++i)
            if (show_option(dpi, &replay_options[i], "upstream."))
                return -1;
    }
    /* Keep the native baseline's post-handshake inspection overridable.
     * The certificate risk threshold follows upstream in native mode. */
    if (apply_options(dpi, replay ? replay_options : &tls_tracking, replay ? probe_count : 1,
                      log_settings ? "preset" : NULL) ||
        (parallel && apply_options(dpi, parallel_defaults,
            sizeof(parallel_defaults) / sizeof(*parallel_defaults), NULL)) ||
        (config && apply_options(dpi, config->options, config->count, log_settings ? "configured" : NULL)))
        return -1;
    if (ndpi_finalize_initialization(dpi) != 0) {
        fputs("nDPI initialization rejected the settings\n", stderr);
        return -1;
    }
    if (log_settings) {
        for (size_t i = 0; i < probe_count; ++i)
            if (show_option(dpi, &replay_options[i], ""))
                return -1;
        for (size_t i = 0; config && i < config->count; ++i)
            if (show_option(dpi, &config->options[i], "effective."))
                return -1;
    }
    return 0;
}

static struct native_dpi *open_dpi(unsigned readers, const struct native_dpi_config *config,
                                 native_dpi_notify notify, void *context, bool offline,
                                 struct ndpi_global_context *shared) {
    if (readers != 1 && readers != MAX_READERS)
        return NULL;
    struct native_dpi *engine = calloc(1, sizeof(*engine));
    if (!engine)
        return NULL;
    engine->notify = notify;
    engine->context = context;
    engine->reader_count = readers;
    engine->owns_global = !shared;
    uint32_t seed = 0;
    if (getrandom(&seed, sizeof(seed), GRND_NONBLOCK) != sizeof(seed)) {
        struct timespec ts = {0};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        seed = (uint32_t)(ts.tv_nsec ^ (uintptr_t)engine ^ (uint32_t)ts.tv_sec);
    }
    engine->hash_seed = seed;
    engine->global = shared ? shared : ndpi_global_init();
    if (!engine->global) {
        free(engine);
        return NULL;
    }
    if (!shared)
        fprintf(stderr, "nDPI revision=%s api=%u logical_readers=%u\n",
                ndpi_revision(), ndpi_get_api_version(), readers);
    for (unsigned i = 0; i < readers; i++) {
        struct reader *r = &engine->readers[i];
        if (offline)
            r->flows = calloc(MAX_FLOWS, sizeof(*r->flows));
        r->dpi = ndpi_init_detection_module(engine->global, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);
        if ((offline && !r->flows) || !r->dpi || configure(r->dpi, config, offline && !config, shared != NULL, !shared && i == 0)) {
            native_dpi_close(engine);
            return NULL;
        }
    }
    return engine;
}

const char *native_dpi_revision(void)
{
    return ndpi_revision();
}

int native_dpi_check_config(const struct native_dpi_config *config) {
    struct native_dpi *engine = open_dpi(1, config, NULL, NULL, false, NULL);
    if (!engine)
        return -1;
    native_dpi_close(engine);
    return 0;
}

struct native_dpi *native_dpi_open_configured(unsigned readers, const struct native_dpi_config *config,
                                             native_dpi_notify notify, void *context) {
    return notify ? open_dpi(readers, config, notify, context, true, NULL) : NULL;
}

struct native_dpi *native_dpi_open(unsigned readers, native_dpi_notify notify, void *context) {
    return native_dpi_open_configured(readers, NULL, notify, context);
}

struct native_dpi *native_dpi_open_live_shared(unsigned limit, const struct native_dpi_config *config,
    native_dpi_admit admit, native_dpi_notify notify, void *context, struct ndpi_global_context *shared, unsigned pending_limit) {
    if (!limit || limit > 65536 || !admit || !notify)
        return NULL;
    struct native_dpi *engine = open_dpi(1, config, notify, context, false, shared);
    if (!engine)
        return NULL;
    unsigned buckets = 1;
    while (buckets < limit)
        buckets <<= 1;
    engine->index = calloc(buckets, sizeof(*engine->index));
    if (!engine->index) {
        native_dpi_close(engine);
        return NULL;
    }
    engine->admit = admit;
    engine->buckets = buckets;
    engine->limit = limit;
    if (pending_limit) {
        engine->waiting = calloc(pending_limit, sizeof(*engine->waiting));
        if (!engine->waiting) {
            native_dpi_close(engine);
            return NULL;
        }
        for (unsigned i = 0; i < pending_limit; ++i) {
            engine->waiting[i].next = engine->available;
            engine->available = &engine->waiting[i];
        }
    }
    return engine;
}

struct native_dpi *native_dpi_open_live(unsigned limit, const struct native_dpi_config *config,
                                       native_dpi_admit admit, native_dpi_notify notify, void *context) {
    return native_dpi_open_live_shared(limit, config, admit, notify, context, NULL, native_dpi_pending_limit);
}

struct native_dpi_intake native_dpi_intake_stats(const struct native_dpi *engine) {
    return engine->intake;
}

bool native_dpi_birth_matches(const struct conntrack_result *ct, const struct native_dpi_pending *pending)
{
    const uint64_t birth = ct->started_ns / 1000;
    return ct->account_valid && !ct->reply && !ct->reversed && ct->original_packets == 1 &&
        !ct->reply_packets && ct->original_bytes == pending->ip_bytes &&
        birth >= pending->captured_usec && birth - pending->captured_usec <= native_dpi_birth_window_us &&
        (!pending->next_packet_usec || birth < pending->next_packet_usec);
}

static enum native_dpi_admission bind_pending(struct native_dpi *engine, struct flow *flow,
                                               uint64_t next_packet_usec) {
    struct flow_tuple tuple = packet_tuple(&flow->identity);
    const struct native_dpi_pending pending = {
        .captured_usec = flow->captured_usec, .next_packet_usec = next_packet_usec,
        .ip_bytes = flow->identity.family == 4 ? be16(flow->identity.l3 + 2) : 40U + be16(flow->identity.l3 + 4),
    };
    return engine->admit(engine->context, &tuple, pending.captured_usec, &pending, &flow->binding);
}

static bool cidr_match_bytes(const uint8_t *rule_ip, const uint8_t *pkt_ip, uint8_t prefix)
{
    if (!prefix)
        return true;
    unsigned full = prefix / 8u;
    if (full && memcmp(rule_ip, pkt_ip, full) != 0)
        return false;
    unsigned rem = prefix % 8u;
    if (rem) {
        uint8_t mask = (uint8_t)(0xffu << (8u - rem));
        if ((rule_ip[full] & mask) != (pkt_ip[full] & mask))
            return false;
    }
    return true;
}

static bool early_bypass_matches(const struct native_dpi *engine, const struct flow *flow)
{
    const struct early_table *table = engine->early_table;
    if (!table || !table->count)
        return false;
    const struct flow_tuple *t = &flow->binding.policy_tuple;
    const uint8_t family = t->family == AF_INET ? 4 : (t->family == AF_INET6 ? 6 : 0);
    if (!family)
        return false;
    for (uint32_t i = 0; i < table->count && i < early_limit; ++i) {
        const struct early_rule *r = &table->rules[i];
        if (r->action.observe || r->family != family)
            continue;
        if (r->protocol && r->protocol != t->protocol)
            continue;
        if (r->local_port_min && (t->src_port < r->local_port_min || t->src_port > r->local_port_max))
            continue;
        if (r->peer_port_min && (t->dst_port < r->peer_port_min || t->dst_port > r->peer_port_max))
            continue;
        if (!cidr_match_bytes(r->local, t->src, r->local_prefix) ||
            !cidr_match_bytes(r->peer, t->dst, r->peer_prefix))
            continue;
        if (r->device && (!flow->ethernet_present || !flow->binding.lan_device ||
                          memcmp(flow->ethernet, r->mac, native_mac_bytes) != 0))
            continue;
        return true;
    }
    return false;
}

static void emit_early_bypass(struct native_dpi *engine, const struct reader *r, struct flow *f)
{
    if (engine->failed || f->stale)
        return;
    const uint64_t ev_gen = lifecycle_active_gen(engine);
    if (engine->queries_enabled || ev_gen)
        f->label_kind = (unsigned)dpi_unknown + 1;
    f->confirmed = true;
    f->reported = true;
    if (engine->admit)
        deliver(engine, r, f, dpi_unknown, NULL, ev_gen);
}

static bool start_inspection(const struct native_dpi *engine, struct flow *flow, bool *bypassed)
{
    flow->fresh = true;
    finish_binding(flow);
    if (early_bypass_matches(engine, flow)) {
        flow->dpi = NULL;
        *bypassed = true;
        return true;
    }
    flow->dpi = ndpi_flow_malloc(sizeof(*flow->dpi));
    if (!flow->dpi)
        return false;
    memset(flow->dpi, 0, sizeof(*flow->dpi));
    *bypassed = false;
    return true;
}

static uint8_t l3_dscp(const struct packet *packet)
{
    return packet->family == 4 ? (uint8_t)(packet->l3[1] >> 2) :
        (uint8_t)((((packet->l3[0] & 0x0f) << 4) | (packet->l3[1] >> 4)) >> 2);
}

static bool record_mirror_dscp(const struct native_dpi *engine, struct flow *flow,
                               unsigned direction, uint8_t pkt_dscp)
{
    if (!engine->dscp_mirror || !flow->binding.bound || flow->pending ||
        pkt_dscp == 0 || pkt_dscp > 63)
        return false;
    const bool pkt_is_reply = (direction != 0) ^ flow->binding.first_is_reply;
    if (flow->mirrored_dscp == 0) {
        flow->mirrored_dscp = pkt_dscp;
        flow->mirrored_from_reply = pkt_is_reply;
        return true;
    }
    if (pkt_is_reply == flow->mirrored_from_reply && pkt_dscp != flow->mirrored_dscp) {
        flow->mirrored_dscp = pkt_dscp;
        return true;
    }
    return false;
}

static void deliver_mirror(struct native_dpi *engine, const struct reader *reader,
                           struct flow *flow, uint64_t ev_gen)
{
    if (engine->failed || flow->stale || !engine->dscp_mirror || !flow->binding.bound ||
        flow->pending || flow->binding.last_verdict > 1 || flow->mirrored_dscp == 0)
        return;
    if (engine->standard_conntrack && !flow->fresh) {
        struct flow_tuple tuple = packet_tuple(&flow->identity);
        enum native_dpi_admission result = engine->admit(engine->context, &tuple, flow->first, NULL, &flow->binding);
        if (result != dpi_bind) {
            engine->failed = result == dpi_error;
            flow->stale = true;
            return;
        }
    }
    deliver(engine, reader, flow, dpi_mirror, NULL, ev_gen);
}

/* Move a confirmed candidate out of the fixed pool before inspecting its
 * first frame. Keep the browser cursor and flow identifier stable. */
static int publish_pending(struct native_dpi *engine, struct flow **entry, uint64_t now)
{
    struct flow *old = *entry;
    struct flow *flow = malloc(sizeof(*flow));
    if (!flow)
        return -1;
    *flow = *old;
    bool bypassed = false;
    if (!start_inspection(engine, flow, &bypassed)) {
        free(flow);
        return -1;
    }
    unlink_live(engine, old);
    *entry = flow;
    if (engine->queries_enabled) {
        if (engine->query_cursor == old)
            engine->query_cursor = flow;
        if (flow->query_previous)
            flow->query_previous->query_next = flow;
        else
            engine->query_head = flow;
        if (flow->query_next)
            flow->query_next->query_previous = flow;
        else
            engine->query_tail = flow;
    }
    flow->last = now;
    flow->pending = false;
    engine->intake.pending--;
    engine->active++;
    append_live(engine, flow);
    const uint64_t ev_gen = lifecycle_active_gen(engine);
    const unsigned prev_verdict = flow->binding.last_verdict;
    const bool mirror_updated = flow->identity.l3 &&
        record_mirror_dscp(engine, flow, 0, l3_dscp(&flow->identity));
    if (bypassed)
        emit_early_bypass(engine, &engine->readers[0], flow);
    else
        inspect(engine, &engine->readers[0], flow, &flow->identity);
    if (mirror_updated && flow->binding.last_verdict <= 1 &&
        !(prev_verdict == 0 && flow->binding.last_verdict == 1))
        deliver_mirror(engine, &engine->readers[0], flow, ev_gen);
    flow->identity.l3 = NULL;
    flow->fresh = false;
    struct waiting *slot = (struct waiting *)old;
    slot->next = engine->available;
    engine->available = slot;
    if (flow->stale)
        engine->intake.rejected++;
    else
        engine->intake.committed++;
    return engine->failed ? -1 : 0;
}

int native_dpi_live_frame(struct native_dpi *engine, const uint8_t *data, size_t length,
                          uint16_t vlan, uint64_t time, uint64_t monotonic) {
    if (engine->failed || !engine->admit)
        return -1;
    struct packet packet = {0};
    if (!parse_packet(data, length, vlan, &packet) ||
        (packet.transport != IPPROTO_TCP && packet.transport != IPPROTO_UDP))
        return 0;
    struct reader *reader = &engine->readers[0];
    if (time > reader->clock)
        reader->clock = time;
    unsigned direction = 0;
    bool bypassed = false;
    struct flow **entry = lookup_live(engine, &packet, &direction);
    struct flow *flow = *entry;
    bool retry = flow && flow->pending;
    if (retry) {
        /* Timestamp evidence can bind the saved frame before a later one.
         * Standard mode must never replay it onto a possible replacement. */
        enum native_dpi_admission result = dpi_reject;
        if (!engine->standard_conntrack && monotonic - flow->last < pending_lifetime_us &&
            time > flow->captured_usec)
            result = bind_pending(engine, flow, time);
        if (result == dpi_error)
            return -1;
        if (result == dpi_bind && engine->active < engine->limit) {
            if (publish_pending(engine, entry, monotonic))
                return -1;
            flow = *entry;
        } else {
            engine->intake.rejected++;
            free_live(engine, entry);
            flow = NULL;
            direction = 0;
        }
    }
    if (flow && flow->stale) {
        free_live(engine, entry);
        flow = NULL;
        direction = 0;
    }
    if (flow) {
        unlink_live(engine, flow);
    } else {
        if (engine->active == engine->limit) {
            engine->capacity_skips++;
            return 0;
        }
        struct flow_tuple tuple = packet_tuple(&packet);
        struct native_dpi_binding binding = {0};
        if (monotonic - engine->miss_window >= miss_window_us) {
            engine->miss_window = monotonic;
            engine->misses = 0;
        }
        /* Bound rotating misses once the waiting pool is saturated. A
         * pending tuple still gets its second packet or reply checked. */
        if (!retry && !engine->available && engine->misses >= miss_budget)
            return 0;
        uint32_t key = endpoint_hash(engine->hash_seed, &packet.src) ^
                       (endpoint_hash(engine->hash_seed, &packet.dst) * 31U);
        struct cooldown *gate = &engine->cooldown[(key ^ (key >> 16)) & 255];
        bool repeat = gate->until && monotonic < gate->until + pending_lifetime_us &&
            gate->family == tuple.family && gate->vlan == packet.vlan &&
            gate->protocol == tuple.protocol && same_endpoint(&gate->src, &packet.src) &&
            same_endpoint(&gate->dst, &packet.dst);
        if (!retry && repeat && monotonic < gate->until)
            return 0;
        enum native_dpi_admission admitted = engine->admit(engine->context, &tuple, time, NULL, &binding);
        if (admitted == dpi_error)
            return -1;
        if (admitted != dpi_bind) {
            engine->misses++;
            /* Give packet two one immediate chance. Further misses for the
             * same direction cool down; a reply has its own directional key. */
            *gate = (struct cooldown){ packet.src, packet.dst, tuple.family, packet.vlan,
                                      tuple.protocol, monotonic + (repeat ? miss_window_us : 0) };
            if (admitted != dpi_wait || repeat || !engine->available)
                return 0;
            unsigned ip_bytes = packet.family == 4 ? be16(packet.l3 + 2) : 40U + be16(packet.l3 + 4);
            if (ip_bytes > packet.length)
                return 0;
            struct waiting *slot = engine->available;
            engine->available = slot->next;
            flow = &slot->flow;
            *flow = (struct flow){ .identity = packet, .pending = true, .captured_usec = time,
                                    .next_probe = monotonic + pending_first_probe_us };
            memcpy(slot->data, packet.l3, packet.length);
            flow->identity.l3 = slot->data;
            engine->intake.retained++;
            engine->intake.pending++;
        } else {
            flow = calloc(1, sizeof(*flow));
            if (!flow)
                return -1;
            flow->identity = packet;
            flow->identity.l3 = NULL;
            flow->binding = binding;
            if (engine->retain_mac && binding.lan_device) {
                memcpy(flow->ethernet, data, sizeof(flow->ethernet));
                flow->ethernet_present = true;
            }
            if (!start_inspection(engine, flow, &bypassed)) {
                free(flow);
                return -1;
            }
            engine->active++;
        }
        flow->first = time;
        if (engine->retain_mac && flow->pending) {
            memcpy(flow->ethernet, data, sizeof(flow->ethernet));
            flow->ethernet_present = true;
        }
        *entry = flow;
        flow->observed_dscp[0] = flow->observed_dscp[1] = native_dscp_unavailable;
        if (engine->queries_enabled) {
            flow->query_id = ++engine->query_id;
            flow->query_previous = engine->query_tail;
            if (engine->query_tail)
                engine->query_tail->query_next = flow;
            else
                engine->query_head = flow;
            engine->query_tail = flow;
        }
    }
    const uint64_t ev_gen = lifecycle_active_gen(engine);
    uint8_t pkt_dscp = native_dscp_unavailable;
    if (engine->queries_enabled || ev_gen || engine->dscp_mirror)
        pkt_dscp = l3_dscp(&packet);
    if (engine->queries_enabled || ev_gen) {
        if (!flow->query_id)
            flow->query_id = ++engine->query_id;
        if (engine->queries_enabled && time > flow->last_seen)
            flow->last_seen = time;
        flow->observed_dscp[direction] = pkt_dscp;
        if (ev_gen)
            flow->observed_dscp_gen[direction] = (uint32_t)ev_gen;
    }
    flow->last = monotonic;
    flow->packets[direction]++;
    flow->bytes[direction] += packet.payload;
    flow->ended |= packet.ended;
    append_live(engine, flow);
    if (!engine->failed) {
        const unsigned prev_verdict = flow->binding.last_verdict;
        const bool mirror_updated = record_mirror_dscp(engine, flow, direction, pkt_dscp);
        if (flow->dpi)
            inspect(engine, reader, flow, &packet);
        else if (bypassed)
            emit_early_bypass(engine, reader, flow);
        if (mirror_updated && flow->binding.last_verdict <= 1 &&
            !(prev_verdict == 0 && flow->binding.last_verdict == 1))
            deliver_mirror(engine, reader, flow, ev_gen);
    }
    flow->fresh = false;
    if (flow->stale)
        free_live(engine, entry);
    return engine->failed ? -1 : 1;
}

int native_dpi_live_packet(struct native_dpi *engine, const uint8_t *data, size_t length,
                           uint64_t time, uint64_t monotonic) {
    return native_dpi_live_frame(engine, data, length, UINT16_MAX, time, monotonic);
}

int native_dpi_tick(struct native_dpi *engine, uint64_t time, bool may_bind) {
    if (!engine->admit)
        return -1;
    struct reader *reader = &engine->readers[0];
    for (unsigned i = 0; i < live_pending && !engine->failed; ++i) {
        struct flow *flow;
        while (!engine->failed && (flow = engine->queues[i].first) &&
               time >= flow->last && time - flow->last >= idle_limit(flow)) {
            unsigned direction = 0;
            struct flow **entry = lookup_live(engine, &flow->identity, &direction);
            report_terminal(engine, reader, flow);
            const enum native_retire_reason reason = flow->ended ? native_retire_closed : native_retire_idle;
            notify_lifecycle(engine, reader, flow, reason == native_retire_idle ? dpi_idle : dpi_end,
                             &flow->emitted, reason);
            record_recent(engine, flow, reason, time, 0);
            free_live(engine, entry);
        }
    }
    struct flow *flow;
    for (unsigned n = 0; n < pending_probe_budget && !engine->failed &&
         (flow = engine->queues[live_pending].first) && flow->next_probe <= time; ++n) {
        unsigned direction = 0;
        struct flow **entry = lookup_live(engine, &flow->identity, &direction);
        if (time - flow->last >= pending_lifetime_us || engine->active >= engine->limit) {
            engine->intake.expired++;
            free_live(engine, entry);
        } else if (!may_bind) {
            break;
        } else {
            enum native_dpi_admission admission = bind_pending(engine, flow, 0);
            switch (admission) {
            case dpi_error:
                return -1;
            case dpi_bind:
                if (publish_pending(engine, entry, time))
                    return -1;
                if ((*entry)->stale)
                    free_live(engine, entry);
                break;
            case dpi_wait:
                engine->intake.expired++;
                free_live(engine, entry);
                break;
            case dpi_reject:
                engine->intake.rejected++;
                free_live(engine, entry);
                break;
            }
        }
    }
    return engine->failed ? -1 : 0;
}

static bool same_lifetime(const struct native_dpi *engine, const struct flow *flow,
                          const struct conntrack_identity *notice)
{
    if (engine->standard_conntrack)
        return !flow->binding.bound || conntrack_identities_equal(&flow->binding.identity, notice);
    if (flow->pending) {
        if (engine->owns_global)
            return true;
        const uint64_t birth = notice->started_ns / 1000;
        return birth >= flow->captured_usec && birth - flow->captured_usec <= native_dpi_birth_window_us;
    }
    return flow->binding.identity.id == notice->id &&
        (!flow->binding.identity.started_ns || flow->binding.identity.started_ns == notice->started_ns);
}

void native_dpi_forget_identity_at(struct native_dpi *engine, const struct conntrack_identity *connection,
                                   uint64_t monotonic_usec, uint64_t wall_usec) {
    const struct flow_tuple *tuples[] = { &connection->original, &connection->response };
    struct packet original = {0};
    for (size_t i = 0; i < sizeof(tuples) / sizeof(*tuples); ++i) {
        const struct flow_tuple *tuple = tuples[i];
        if (!tuple->family)
            continue;
        struct packet key = {
            .family = tuple->family == AF_INET ? 4 : 6, .transport = tuple->protocol,
            .vlan = UINT16_MAX, .src.port = tuple->src_port, .dst.port = tuple->dst_port,
        };
        memcpy(key.src.address, tuple->src, sizeof(key.src.address));
        memcpy(key.dst.address, tuple->dst, sizeof(key.dst.address));
        if (!i)
            original = key;
        else if (original.family == key.family && original.transport == key.transport &&
            ((same_endpoint(&original.src, &key.src) && same_endpoint(&original.dst, &key.dst)) ||
             (same_endpoint(&original.src, &key.dst) && same_endpoint(&original.dst, &key.src))))
            continue;
        struct flow **entry = live_bucket(engine, &key);
        while (*entry) {
            const struct packet *packet = &(*entry)->identity;
            if (same_lifetime(engine, *entry, connection) &&
                packet->family == key.family && packet->transport == key.transport &&
                ((same_endpoint(&packet->src, &key.src) && same_endpoint(&packet->dst, &key.dst)) ||
                 (same_endpoint(&packet->src, &key.dst) && same_endpoint(&packet->dst, &key.src)))) {
                if ((*entry)->pending) {
                    engine->intake.rejected++;
                } else {
                    notify_lifecycle(engine, &engine->readers[0], *entry, dpi_end,
                                     &(*entry)->emitted, native_retire_destroy);
                    record_recent(engine, *entry, native_retire_destroy, monotonic_usec, wall_usec);
                }
                free_live(engine, entry);
            } else {
                entry = &(*entry)->hash_next;
            }
        }
    }
}

void native_dpi_forget_identity(struct native_dpi *engine, const struct conntrack_identity *connection) {
    native_dpi_forget_identity_at(engine, connection, 0, 0);
}

void native_dpi_forget(struct native_dpi *engine, const struct conntrack_result *connection) {
    const struct conntrack_identity identity = conntrack_identity_of(connection);
    native_dpi_forget_identity(engine, &identity);
}

void native_dpi_reset(struct native_dpi *engine) {
    if (!engine || !engine->index)
        return;
    for (unsigned i = 0; i < engine->buckets; ++i) {
        while (engine->index[i]) {
            if (engine->index[i]->pending)
                engine->intake.rejected++;
            free_live(engine, &engine->index[i]);
        }
    }
    memset(engine->cooldown, 0, sizeof(engine->cooldown));
    engine->misses = 0;
    native_dpi_cancel_page(engine);
}

unsigned long native_dpi_capacity_skips(const struct native_dpi *engine) {
    return engine->capacity_skips;
}

void native_dpi_standard_conntrack(struct native_dpi *engine) {
    engine->standard_conntrack = true;
}

void native_dpi_enable_header_rules(struct native_dpi *engine)
{
    engine->header_rules = true;
}

void native_dpi_enable_dscp_mirror(struct native_dpi *engine)
{
    engine->dscp_mirror = true;
}

void native_dpi_set_early_table(struct native_dpi *engine, const struct early_table *table)
{
    engine->early_table = table;
}

void native_dpi_retain_mac(struct native_dpi *engine) {
    engine->retain_mac = true;
}

void native_dpi_enable_queries(struct native_dpi *engine) {
    engine->queries_enabled = true;
}

void native_dpi_set_lifecycle_observer(struct native_dpi *engine,
                                       const atomic_uint_least64_t *active_gen,
                                       native_dpi_lifecycle_cb callback, void *context) {
    if (!engine)
        return;
    engine->lifecycle_gen = active_gen;
    engine->lifecycle_cb = callback;
    engine->lifecycle_context = context;
}

int native_dpi_enable_recent(struct native_dpi *engine, unsigned limit, unsigned ttl_seconds) {
    if (!engine || !engine->queries_enabled || limit > native_recent_max_flows ||
        ttl_seconds > native_recent_max_ttl)
        return -1;
    free(engine->recent);
    engine->recent = NULL;
    engine->recent_limit = 0;
    engine->recent_count = 0;
    engine->recent_head = 0;
    engine->recent_ttl_us = (uint64_t)ttl_seconds * USEC;
    engine->recent_walking = false;
    if (!limit)
        return 0;
    engine->recent = calloc(limit, sizeof(*engine->recent));
    if (!engine->recent)
        return -1;
    engine->recent_limit = limit;
    return 0;
}

bool native_dpi_recent_enabled(const struct native_dpi *engine) {
    return engine && engine->recent != NULL && engine->recent_limit > 0;
}

void native_dpi_cancel_page(struct native_dpi *engine) {
    engine->query_cursor = NULL;
    engine->recent_walking = false;
}

int native_dpi_page(struct native_dpi *engine, bool start,
                    native_flow_visitor visitor, void *context) {
    return native_dpi_page_limit(engine, start, native_flow_page_rows, visitor, context);
}

static int project_flow(struct native_dpi *engine, const struct flow *flow, bool detail,
                        native_flow_visitor visitor, void *context)
{
    char protocol[128];
    struct native_flow_summary summary = {
        .id = flow->query_id, .last_seen = flow->last_seen,
        .connection_started_ns = flow->binding.identity.started_ns,
        .event = flow_event(flow), .label_kind = flow->label_kind,
        .identity = flow->binding.bound ? native_identity_confirmed : flow->pending ? native_identity_pending :
                     native_identity_unattempted,
        .first_is_reply = flow->binding.first_is_reply,
        .inspection_complete = !flow->pending && flow->dpi == NULL,
        .observed_dscp = { flow->observed_dscp[0], flow->observed_dscp[1] },
        .decision = &flow->decision,
        .submitted_winner = flow->binding.last_verdict,
    };
    if (flow->label_kind) {
        project_label(&engine->readers[0], &flow->emitted, &summary.event, protocol, sizeof(protocol));
        if (detail)
            label_details(&flow->emitted, &summary.event);
    }
    return visitor(context, &summary);
}

int native_dpi_selected(struct native_dpi *engine, const struct native_flow_key *key,
                        native_flow_visitor visitor, void *context)
{
    const struct flow_tuple *tuple = &key->tuple;
    struct packet packet = {
        .family = tuple->family == AF_INET ? 4 : 6, .transport = tuple->protocol,
        .vlan = key->vlan, .src.port = tuple->src_port, .dst.port = tuple->dst_port,
    };
    memcpy(packet.src.address, tuple->src, sizeof(packet.src.address));
    memcpy(packet.dst.address, tuple->dst, sizeof(packet.dst.address));
    unsigned direction = 0;
    const struct flow *flow = *lookup_live(engine, &packet, &direction);
    if (!flow || direction || flow->query_id != key->id || flow->stale || flow->retiring)
        return 0;
    return project_flow(engine, flow, true, visitor, context) ? -1 : 1;
}

static bool recent_expired(const struct native_dpi *engine, const struct recent_flow *entry,
                           uint64_t now_mono) {
    return engine->recent_ttl_us && now_mono >= entry->ended_mono_us &&
        now_mono - entry->ended_mono_us > engine->recent_ttl_us;
}

static int project_recent(struct native_dpi *engine, const struct recent_flow *entry, bool detail,
                          native_flow_visitor visitor, void *context) {
    char protocol[128];
    const struct packet *packet = &entry->identity;
    struct native_flow_summary summary = {
        .id = entry->query_id, .last_seen = entry->last_seen, .ended_us = entry->ended_us,
        .connection_started_ns = entry->connection_started_ns,
        .event = {
            .vlan = packet->vlan, .first = entry->first, .tuple = packet_tuple(packet),
            .connection_id = entry->connection_id,
            .device_mac = entry->ethernet_present ? entry->ethernet : NULL,
            .packets = { entry->packets[0], entry->packets[1] },
            .bytes = { entry->bytes[0], entry->bytes[1] },
        },
        .label_kind = entry->label_kind,
        .identity = native_identity_confirmed, .first_is_reply = entry->first_is_reply,
        .inspection_complete = entry->inspection_complete,
        .retire_reason = entry->retire_reason,
        .observed_dscp = { entry->observed_dscp[0], entry->observed_dscp[1] },
        .decision = &entry->decision,
        .submitted_winner = entry->submitted_winner,
    };
    if (entry->label_kind) {
        project_label(&engine->readers[0], &entry->emitted, &summary.event, protocol, sizeof(protocol));
        if (detail)
            label_details(&entry->emitted, &summary.event);
    }
    return visitor(context, &summary);
}

int native_dpi_recent_selected(struct native_dpi *engine, const struct native_flow_key *key,
                               uint64_t now_monotonic_usec, native_flow_visitor visitor, void *context) {
    if (!engine->recent || !engine->recent_count)
        return 0;
    const uint64_t now = now_monotonic_usec ? now_monotonic_usec : clock_usec(CLOCK_MONOTONIC);
    const struct flow_tuple *tuple = &key->tuple;
    struct packet packet = {
        .family = tuple->family == AF_INET ? 4 : 6, .transport = tuple->protocol,
        .vlan = key->vlan, .src.port = tuple->src_port, .dst.port = tuple->dst_port,
    };
    memcpy(packet.src.address, tuple->src, sizeof(packet.src.address));
    memcpy(packet.dst.address, tuple->dst, sizeof(packet.dst.address));
    for (unsigned i = 0; i < engine->recent_count; ++i) {
        const unsigned slot = (engine->recent_head + i) % engine->recent_limit;
        const struct recent_flow *entry = &engine->recent[slot];
        if (entry->query_id != key->id || recent_expired(engine, entry, now))
            continue;
        const struct packet *k = &entry->identity;
        if (packet.family == k->family && packet.transport == k->transport && packet.vlan == k->vlan &&
            same_endpoint(&packet.src, &k->src) && same_endpoint(&packet.dst, &k->dst))
            return project_recent(engine, entry, true, visitor, context) ? -1 : 1;
    }
    return 0;
}

int native_dpi_recent_page(struct native_dpi *engine, bool start,
                           native_flow_visitor visitor, void *context) {
    return native_dpi_recent_page_limit(engine, start, native_flow_page_rows, 0, visitor, context);
}

int native_dpi_recent_page_limit(struct native_dpi *engine, bool start, unsigned limit,
                                 uint64_t now_monotonic_usec, native_flow_visitor visitor, void *context) {
    if (!engine->recent) {
        engine->recent_walking = false;
        return 0;
    }
    const uint64_t now = now_monotonic_usec ? now_monotonic_usec : clock_usec(CLOCK_MONOTONIC);
    const uint64_t oldest_seq = engine->recent_count ?
        engine->recent_seq - engine->recent_count + 1 : engine->recent_seq + 1;
    if (start) {
        engine->recent_high_water = engine->recent_seq;
        if (!engine->recent_count) {
            engine->recent_walking = false;
            return 0;
        }
        engine->recent_cursor_seq = oldest_seq;
        engine->recent_walking = true;
    } else {
        if (!engine->recent_walking || engine->recent_cursor_seq < oldest_seq) {
            engine->recent_walking = false;
            return native_page_stale;
        }
    }
    unsigned rows = 0;
    while (rows < limit && engine->recent_cursor_seq <= engine->recent_high_water) {
        const unsigned slot = (engine->recent_head +
            (unsigned)(engine->recent_cursor_seq - oldest_seq)) % engine->recent_limit;
        const struct recent_flow *entry = &engine->recent[slot];
        if (!recent_expired(engine, entry, now)) {
            const int result = project_recent(engine, entry, false, visitor, context);
            if (result == native_flow_page_full)
                return 1;
            if (result) {
                engine->recent_walking = false;
                return -1;
            }
            rows++;
        }
        engine->recent_cursor_seq++;
    }
    while (engine->recent_cursor_seq <= engine->recent_high_water) {
        const unsigned slot = (engine->recent_head +
            (unsigned)(engine->recent_cursor_seq - oldest_seq)) % engine->recent_limit;
        if (!recent_expired(engine, &engine->recent[slot], now))
            return 1;
        engine->recent_cursor_seq++;
    }
    engine->recent_walking = false;
    return 0;
}

int native_dpi_page_limit(struct native_dpi *engine, bool start, unsigned limit,
                         native_flow_visitor visitor, void *context) {
    if (start) {
        engine->query_cursor = engine->query_head;
        engine->query_high_water = engine->query_id;
    }
    for (unsigned rows = 0; rows < limit; ++rows) {
        const struct flow *flow = engine->query_cursor;
        if (!flow || flow->query_id > engine->query_high_water)
            break;
        const int result = project_flow(engine, flow, false, visitor, context);
        if (result == native_flow_page_full)
            return 1;
        if (result) {
            native_dpi_cancel_page(engine);
            return -1;
        }
        engine->query_cursor = flow->query_next;
    }
    if (engine->query_cursor && engine->query_cursor->query_id <= engine->query_high_water)
        return 1;
    native_dpi_cancel_page(engine);
    return 0;
}

int native_dpi_packet(struct native_dpi *engine, const uint8_t *data, size_t length, uint64_t time) {
    if (engine->failed || engine->finished || engine->admit)
        return -1;
    if (time > engine->now)
        engine->now = time;
    for (unsigned i = 0; i < engine->reader_count; i++) {
        struct reader *r = &engine->readers[i];
        if (!r->clock)
            r->clock = time;
        expire(engine, r, engine->now, false);
    }
    if (engine->failed)
        return -1;
    struct packet packet = {0};
    if (!parse_packet(data, length, UINT16_MAX, &packet))
        return 0;
    struct reader *r = &engine->readers[bucket(&packet, engine->reader_count)];
    if (time > r->clock)
        r->clock = time;
    unsigned direction = 0;
    struct flow *f = find_flow(r, &packet, &direction);
    if (!f) {
        engine->failed = true;
        return -1;
    }
    f->last = r->clock;
    f->packets[direction]++;
    f->bytes[direction] += packet.payload;
    f->ended |= packet.ended;
    if (f->dpi)
        inspect(engine, r, f, &packet);
    return engine->failed ? -1 : 1;
}

int native_dpi_finish(struct native_dpi *engine) {
    if (engine->admit)
        return -1;
    if (!engine->finished)
        for (unsigned i = 0; i < engine->reader_count; i++)
            expire(engine, &engine->readers[i], engine->now, true);
    engine->finished = true;
    return engine->failed ? -1 : 0;
}

void native_dpi_close(struct native_dpi *engine) {
    if (!engine)
        return;
    for (unsigned i = 0; i < engine->buckets; ++i)
        while (engine->index[i])
            free_live(engine, &engine->index[i]);
    free(engine->waiting);
    free(engine->index);
    free(engine->recent);
    for (unsigned i = 0; i < engine->reader_count; i++) {
        struct reader *r = &engine->readers[i];
        for (size_t k = 0; r->flows && k < MAX_FLOWS; k++)
            if (r->flows[k].dpi)
                ndpi_free_flow(r->flows[k].dpi);
        free(r->flows);
        if (r->dpi)
            ndpi_exit_detection_module(r->dpi);
    }
    if (engine->owns_global)
        ndpi_global_deinit(engine->global);
    free(engine);
}
