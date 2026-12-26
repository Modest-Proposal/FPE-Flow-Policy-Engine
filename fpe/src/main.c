// SPDX-License-Identifier: GPL-2.0-or-later
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "build_version.h"
#include "ownership.h"
#include "conntrack.h"
#include "early_policy.h"
#include "enforce.h"
#include "policy.h"
#include "native_replay.h"
#include "native_evidence.h"
#include "native_policy.h"
#include "native_placement.h"
#include "native_profile.h"
#include "native_query.h"
#include "native_runtime.h"
#ifdef FPE_NATIVE_PARALLEL
#include "native_parallel.h"
#endif
#include "native_ring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { status_min_interval_ms = 250, status_sample_timeout_ms = 250 };
static volatile sig_atomic_t stopping;
static volatile sig_atomic_t status_requested;

struct counters {
    unsigned long classifications;
    unsigned long ct_miss, ct_error;
    unsigned long inherited, installed, enforce_errors, capacity_skips;
};

static void stop(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static void request_status(int signal_number)
{
    (void)signal_number;
    status_requested = 1;
}

static const char *text_field(struct json_object *object, const char *key)
{
    struct json_object *value;
    if (!json_object_object_get_ex(object, key, &value) ||
        !json_object_is_type(value, json_type_string))
        return NULL;
    const char *text = json_object_get_string(value);
    return strlen(text) == (size_t)json_object_get_string_len(value) ? text : NULL;
}

static int port_field(struct json_object *object, const char *key)
{
    struct json_object *value;
    if (!json_object_object_get_ex(object, key, &value) ||
        !json_object_is_type(value, json_type_int))
        return -1;
    int64_t port = json_object_get_int64(value);
    return port >= 0 && port <= 65535 ? (int)port : -1;
}

struct flow_endpoints {
    const struct flow_tuple *key;
    const struct flow_tuple *inside;
    bool forwarded_in;
};

static struct flow_endpoints flow_endpoints(const struct flow_tuple *tuple,
                                            const struct conntrack_result *connection, bool wan_capture)
{
    const struct flow_tuple *key = connection ? &connection->original : tuple;
    bool forwarded_in = wan_capture && connection && connection->destination_nat && !connection->source_nat;
    return (struct flow_endpoints) { key, forwarded_in ? &connection->response : key, forwarded_in };
}

static void flow_fields(struct json_object *view, struct json_object *event, const char *application, const char *category,
                        const char *protocol, const struct flow_endpoints *endpoints,
                        const struct conntrack_result *connection, bool wan_capture)
{
    const struct flow_tuple *key = endpoints->key, *inside = endpoints->inside;
    const bool forwarded_in = endpoints->forwarded_in;
    const bool source_is_peer = connection && ((connection->reversed != connection->reply) != forwarded_in);
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    inet_ntop(key->family, inside->src, src, sizeof(src));
    inet_ntop(key->family, forwarded_in ? key->src : key->dst, dst, sizeof(dst));
    struct json_object *dpi = json_object_object_get(event, "ndpi");
    struct json_object *host = json_object_object_get(dpi, "hostname");
    if (application && *application) {
        json_object_object_add(view, "app_name", json_object_new_string(application));
        json_object_object_add(view, "app", json_object_new_string(application));
    }
    if (category && *category) json_object_object_add(view, "category", json_object_new_string(category));
    if (protocol && *protocol)
        json_object_object_add(view, "detected_protocol_name", json_object_new_string(protocol));
    if (!host) host = json_object_object_get(dpi, "host_server_name");
    if (host) json_object_object_add(view, "host", json_object_get(host));
    struct json_object *mac = json_object_object_get(event,
        source_is_peer ? "dst_mac" : "src_mac");
    if (mac && !wan_capture) json_object_object_add(view, "device", json_object_get(mac));
    json_object_object_add(view, "local_ip", json_object_new_string(src));
    json_object_object_add(view, "other_ip", json_object_new_string(dst));
    json_object_object_add(view, "local_port", json_object_new_int(inside->src_port));
    json_object_object_add(view, "other_port", json_object_new_int(forwarded_in ? key->src_port : key->dst_port));
    json_object_object_add(view, "ip_protocol", json_object_new_int(key->protocol));
    json_object_object_add(view, "ip_family", json_object_new_int(key->family == AF_INET6 ? 6 : 4));
    const char *kind = text_field(event, "flow_event_name");
    json_object_object_add(view, "interface", json_object_get(json_object_object_get(event, "source")));
    json_object_object_add(view, "classification", json_object_new_string(kind));
    json_object_object_add(view, "dpi_complete", json_object_new_boolean(strcmp(kind, "not-detected") != 0));
    json_object_object_add(view, "detection_guessed", json_object_new_boolean(false));
    json_object_object_add(view, "detection_updated", json_object_new_boolean(
        !strcmp(kind, "detection-update")));
    struct json_object *up = json_object_object_get(event, source_is_peer ?
        "flow_dst_tot_l4_payload_len" : "flow_src_tot_l4_payload_len");
    struct json_object *down = json_object_object_get(event, source_is_peer ?
        "flow_src_tot_l4_payload_len" : "flow_dst_tot_l4_payload_len");
    if (up) json_object_object_add(view, "upload", json_object_get(up));
    if (down) json_object_object_add(view, "download", json_object_get(down));
    if (up && down)
        json_object_object_add(view, "lifetime_bytes",
            json_object_new_uint64(json_object_get_uint64(up) + json_object_get_uint64(down)));
    if (connection) {
        const bool valid = connection->mark & 0x80;
        json_object_object_add(view, "ct_mark", json_object_new_uint64(connection->mark));
        json_object_object_add(view, "mark_status", json_object_new_string(valid ? "valid" : "unmarked"));
        if (valid) json_object_object_add(view, "stored_dscp", json_object_new_int(connection->mark & 63));
    }
}

struct flow_view {
    struct json_object *event, *dpi, *full, *app, *local_port, *other_port;
    const char *application, *category, *protocol;
    struct flow_endpoints endpoints;
    const struct conntrack_result *connection;
    bool wan_capture;
};

static struct json_object *full_flow_view(struct flow_view *flow)
{
    if (flow->full)
        return flow->full;
    struct json_object *view = json_object_new_object();
    if (view) {
        json_object_object_foreach(flow->event, name, value)
            json_object_object_add(view, name, json_object_get(value));
        json_object_object_add(view, "event", json_object_get(flow->event));
        flow_fields(view, flow->event, flow->application, flow->category, flow->protocol,
                    &flow->endpoints, flow->connection, flow->wan_capture);
    }
    return flow->full = view;
}

static int read_flow_field(void *context, const char *key, struct json_object **value)
{
    struct flow_view *flow = context;
    if (!key) {
        *value = full_flow_view(flow);
        return *value ? 1 : -1;
    }
    if (flow->full)
        return json_object_object_get_ex(flow->full, key, value);

    if (!strcmp(key, "app_name") || !strcmp(key, "app")) {
        if (!flow->application || !*flow->application)
            return json_object_object_get_ex(flow->event, key, value);
        if (!flow->app)
            flow->app = json_object_new_string(flow->application);
        *value = flow->app;
        return *value ? 1 : -1;
    }
    if (!strcmp(key, "category") || !strcmp(key, "detected_protocol_name")) {
        bool category = !strcmp(key, "category");
        const char *text = category ? flow->category : flow->protocol;
        if (!text || !*text)
            return json_object_object_get_ex(flow->event, key, value);
        return json_object_object_get_ex(flow->dpi, category ? "category" : "proto", value);
    }
    if (!strcmp(key, "local_port") || !strcmp(key, "other_port")) {
        bool local = !strcmp(key, "local_port");
        struct json_object **port = local ? &flow->local_port : &flow->other_port;
        const struct flow_endpoints *endpoints = &flow->endpoints;
        if (!*port)
            *port = json_object_new_int(local ? endpoints->inside->src_port :
                endpoints->forwarded_in ? endpoints->key->src_port : endpoints->key->dst_port);
        *value = *port;
        return *value ? 1 : -1;
    }
    struct json_object *view = full_flow_view(flow);
    return view ? json_object_object_get_ex(view, key, value) : -1;
}

static bool read_flow_tuple(struct json_object *event, const char *src, const char *dst,
                            struct flow_tuple *tuple)
{
    const char *transport = text_field(event, "l4_proto");
    int src_port = port_field(event, "src_port");
    int dst_port = port_field(event, "dst_port");
    *tuple = (struct flow_tuple) { .family = src && strchr(src, ':') ? AF_INET6 : AF_INET };
    if (!transport || (strcmp(transport, "tcp") && strcmp(transport, "udp")) ||
        !src || !dst || src_port < 0 || dst_port < 0 ||
        inet_pton(tuple->family, src, tuple->src) != 1 ||
        inet_pton(tuple->family, dst, tuple->dst) != 1)
        return false;
    tuple->protocol = !strcmp(transport, "tcp") ? IPPROTO_TCP : IPPROTO_UDP;
    tuple->src_port = (uint16_t)src_port;
    tuple->dst_port = (uint16_t)dst_port;
    return true;
}

static const char *application_suffix(const char *protocol)
{
    const char *separator = protocol ? strrchr(protocol, '.') : NULL;
    return separator ? separator + 1 : protocol;
}

static void flow_view_close(struct flow_view *flow)
{
    json_object_put(flow->full);
    json_object_put(flow->app);
    json_object_put(flow->local_port);
    json_object_put(flow->other_port);
}

#ifdef FPE_NATIVE_DPI
int stock_replay_event(const struct policy *policy, struct json_object *event)
{
    const char *kind = text_field(event, "flow_event_name");
    if (!kind)
        return 0;
    struct native_dpi_event record = {0};
    while (strcmp(kind, native_dpi_kind_name(record.kind))) {
        if (record.kind == dpi_idle)
            return 0;
        record.kind++;
    }
    if (!read_flow_tuple(event, text_field(event, "src_ip"), text_field(event, "dst_ip"),
                         &record.tuple))
        return 0;
    struct json_object *vlan = json_object_object_get(event, "vlan_id");
    record.vlan = vlan ? json_object_get_uint64(vlan) : UINT16_MAX;
    record.first = json_object_get_uint64(json_object_object_get(event, "flow_first_seen"));
    record.reader = json_object_get_uint64(json_object_object_get(event, "thread_id"));
    record.packets[0] = json_object_get_uint64(json_object_object_get(event, "flow_src_packets_processed"));
    record.packets[1] = json_object_get_uint64(json_object_object_get(event, "flow_dst_packets_processed"));
    record.bytes[0] = json_object_get_uint64(json_object_object_get(event, "flow_src_tot_l4_payload_len"));
    record.bytes[1] = json_object_get_uint64(json_object_object_get(event, "flow_dst_tot_l4_payload_len"));
    struct json_object *dpi = json_object_object_get(event, "ndpi");
    const char *protocol = text_field(dpi, "proto");
    bool evaluate = native_dpi_evaluates(record.kind, protocol);
    const struct rule *rule = NULL;
    if (evaluate) {
        struct flow_view flow = {
            .event = event, .dpi = dpi, .protocol = protocol,
            .category = text_field(dpi, "category"), .application = application_suffix(protocol),
            .endpoints = flow_endpoints(&record.tuple, NULL, false),
        };
        int status = policy_match_lazy(policy, read_flow_field, NULL, &flow, false, &rule);
        flow_view_close(&flow);
        if (status < 0)
            return -1;
    }
    return native_replay_trace(policy, &record, evaluate, rule);
}
#endif

static int find_connection(struct conntrack *tracker, const struct flow_tuple *tuple,
                           struct conntrack_result *connection, struct counters *counts)
{
    if (!tracker)
        return 0;
    int found = conntrack_find(tracker, tuple, connection);
    if (found == 0) {
        ++counts->ct_miss;
    } else if (found < 0 && counts->ct_error++ == 0) {
        perror("Conntrack query");
    }
    return found;
}

static const char *submit_verdict(struct enforcer *enforcer, const struct conntrack_result *connection,
                                  enum enforcement_event event, const struct rule *rule,
                                  uint8_t mirror_dscp, bool mirror_from_reply,
                                  struct counters *counts, int *outcome)
{
    const bool is_mirror = event == classification_mirror || event == classification_mirror_fallback;
    struct policy_verdict verdict = policy_verdict_for(rule);
    if (is_mirror) {
        verdict.mark = true;
        verdict.dscp = (mirror_dscp & 63u) | (mirror_from_reply ? tc_mirror_reply_flag : 0);
        verdict.preserve = ~UINT64_C(1);
        verdict.retain = false;
    } else if (rule && rule->observe && event == classification)
        event = classification_observe;
    int result = enforcer_apply(enforcer, connection, event,
        verdict.mark, verdict.dscp, verdict.preserve, verdict.retain, verdict.retain_seconds);
    if (outcome)
        *outcome = result;
    switch (result) {
    case enforcement_inherited:
        ++counts->inherited;
        break;
    case enforcement_preserved:
        return "preserve";
    case enforcement_capacity:
        if (++counts->capacity_skips == 1)
            fputs("FPE mark cache at capacity\n", stderr);
        return "capacity";
    case 2:
        return "refreshed";
    case 1:
        if (!rule && !is_mirror)
            break;
        ++counts->installed;
        return "installed";
    case 0:
        if (rule || is_mirror)
            return "unchanged";
        break;
    default:
        if (++counts->enforce_errors == 1)
            fputs("Enforcement transaction failed\n", stderr);
        return "enforcement_error";
    }
    return "no_conntrack";
}

struct reader {
    struct conntrack *tracker;
    const char *failure;
    time_t next_health;
    const char *status;
    const char *matcher;
    uint64_t pid_start_ticks;
    bool status_initialized;
    bool status_pending;
    bool status_sampling;
    uint64_t next_status_ms;
    uint64_t sample_deadline_ms;
    const struct native_dpi *native_input;
    const struct native_query *native_query;
    struct native_ring *native_capture;
    uint64_t received, drops;
#ifdef FPE_NATIVE_PARALLEL
    struct native_parallel *native_parallel;
#endif
    struct stat native_status;
    unsigned parallel_workers;
    const char *native_runtime_status;
};

static bool backend_healthy(struct reader *reader, struct enforcer *enforcer)
{
    if (conntrack_watch_fd(reader->tracker) < 0)
        return true;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return false;
    if (now.tv_sec >= reader->next_health) {
        reader->next_health = now.tv_sec + 1;
        if (!enforcer_ready(enforcer)) {
            reader->failure = "FPE TC BPF interface changed; restart required";
            return false;
        }
    }
    if (enforcer_renew_tc(enforcer, reader->tracker, now)) {
        perror("FPE TC BPF conntrack renewal");
        reader->failure = "FPE TC BPF could not verify active connections; detaching";
        return false;
    }
    return true;
}

#ifdef FPE_NATIVE_DPI
static struct json_object *native_health(struct reader *reader)
{
    struct json_object *health = NULL;
#ifdef FPE_NATIVE_PARALLEL
    if (reader->native_parallel)
        health = native_parallel_health(reader->native_parallel);
#endif
    if (reader->native_capture) {
        health = json_object_new_object();
        struct json_object *aggregate = json_object_new_object();
        if (!health || !aggregate) {
            json_object_put(health);
            json_object_put(aggregate);
            return NULL;
        }
        json_object_object_add(health, "aggregate", aggregate);
        json_object_object_add(aggregate, "capacity_skips",
            json_object_new_uint64(native_dpi_capacity_skips(reader->native_input)));
        /* Preserve single-owner performance report keys across upgrades. */
        if (!native_ring_stats(reader->native_capture->fd, &reader->received, &reader->drops, NULL)) {
            json_object_object_add(aggregate, "pcap_received", json_object_new_uint64(reader->received));
            json_object_object_add(aggregate, "pcap_drops", json_object_new_uint64(reader->drops));
        }
    }
    if (health && reader->native_query)
        json_object_object_add(health, "query", native_query_health(reader->native_query));
    return health;
}
#endif

static uint64_t read_self_start_ticks(void)
{
    FILE *file = fopen("/proc/self/stat", "r");
    if (!file)
        return 0;
    char buf[1024];
    size_t n = fread(buf, 1, sizeof(buf) - 1, file);
    fclose(file);
    buf[n] = '\0';
    const char *rparen = strrchr(buf, ')');
    if (!rparen || rparen[1] != ' ')
        return 0;
    const char *cursor = rparen + 2;
    /* Field 3 starts at cursor; field 22 (starttime) is 19 space-separated fields later. */
    for (int field = 3; field < 22; ++field) {
        cursor = strchr(cursor, ' ');
        if (!cursor)
            return 0;
        while (*cursor == ' ')
            ++cursor;
    }
    char *end = NULL;
    unsigned long long ticks = strtoull(cursor, &end, 10);
    return end && end != cursor && (*end == ' ' || *end == '\n' || *end == '\0') ? (uint64_t)ticks : 0;
}

static bool write_status_file(struct reader *reader, struct enforcer *enforcer,
                              const struct counters *counts, bool detailed)
{
    if (!reader->pid_start_ticks)
        reader->pid_start_ticks = read_self_start_ticks();
    if (!reader->pid_start_ticks)
        return false;
    char path[512];
    int length = snprintf(path, sizeof(path), "%s.next.XXXXXX", reader->status);
    if (length <= 0 || (size_t)length >= sizeof(path))
        return false;
    int fd = mkstemp(path);
    if (fd < 0)
        return false;
    if (fchmod(fd, 0640) != 0) {
        close(fd);
        unlink(path);
        return false;
    }
    struct mark_cache_stats stats = enforcer_stats(enforcer);
    int written = dprintf(fd, "{\"updated\":%lld,\"pid\":%ld,\"pid_start_ticks\":%llu,"
        "\"status_protocol\":2,\"detailed_trigger\":\"sigusr1\",\"detailed\":%s,"
        "\"policy_matcher\":\"%s\","
        "\"active\":%u,\"peak\":%u,\"limit\":%u,\"provisional\":%u,"
        "\"expired\":%lu,\"nft_errors\":%lu,\"capacity_skips\":%lu,"
        "\"conntrack_misses\":%lu,\"conntrack_errors\":%lu,\"installs\":%lu,\"inherited\":%lu,\"write_errors\":%lu",
        (long long)time(NULL), (long)getpid(), (unsigned long long)reader->pid_start_ticks,
        detailed ? "true" : "false",
        reader->matcher, stats.active, stats.peak, stats.limit, stats.provisional, stats.expired,
        stats.nft_errors, counts->capacity_skips, counts->ct_miss, counts->ct_error,
        counts->installed, counts->inherited, counts->enforce_errors);
#ifdef FPE_NATIVE_DPI
    if (written >= 0 && reader->parallel_workers)
        written = dprintf(fd, ",\"native_workers\":%u", reader->parallel_workers);
    if (written >= 0 && reader->native_runtime_status)
        written = dprintf(fd, ",\"native_runtime\":%s", reader->native_runtime_status);
    if (written >= 0 && reader->native_input) {
        struct native_dpi_intake intake = native_dpi_intake_stats(reader->native_input);
        written = dprintf(fd, ",\"native_intake\":{\"pending\":%u,\"retained\":%lu,"
            "\"committed\":%lu,\"rejected\":%lu,\"expired\":%lu}",
            intake.pending, intake.retained, intake.committed, intake.rejected, intake.expired);
    }
    if (detailed && written >= 0 && (reader->native_input || reader->parallel_workers)) {
        struct json_object *health = native_health(reader);
        if (health)
            written = dprintf(fd, ",\"native_health\":%s",
                json_object_to_json_string_ext(health, JSON_C_TO_STRING_PLAIN));
        json_object_put(health);
    }
#endif
    struct json_object *tc = enforcer_tc_metrics(enforcer, detailed);
    if (written >= 0)
        written = dprintf(fd, "%s%s}\n", tc ? ",\"tc_bpf\":" : "",
                          tc ? json_object_to_json_string_ext(tc, JSON_C_TO_STRING_PLAIN) : "");
    json_object_put(tc);
#ifdef FPE_NATIVE_DPI
    struct stat status = {0};
    if ((reader->native_input || reader->parallel_workers) && written >= 0 && fstat(fd, &status))
        written = -1;
#endif
    int closed = close(fd);
    if (written < 0 || closed || rename(path, reader->status)) {
        unlink(path);
        return false;
    }
#ifdef FPE_NATIVE_DPI
    if (reader->native_input || reader->parallel_workers)
        reader->native_status = status;
#endif
    return true;
}

static void write_status(struct reader *reader, struct enforcer *enforcer, const struct counters *counts)
{
    if (!reader->status) {
        status_requested = 0;
        return;
    }
    if (reader->status_initialized && !status_requested &&
        !reader->status_pending && !reader->status_sampling)
        return;
    struct timespec clock;
    if (clock_gettime(CLOCK_MONOTONIC, &clock))
        return;
    const uint64_t now_ms = (uint64_t)clock.tv_sec * 1000 + (uint64_t)(clock.tv_nsec / 1000000);
    if (!reader->status_initialized) {
        if (now_ms < reader->next_status_ms)
            return;
        if (write_status_file(reader, enforcer, counts, false))
            reader->status_initialized = true;
        else
            reader->next_status_ms = now_ms + 1000;
        return;
    }
    if (status_requested) {
        status_requested = 0;
        reader->status_pending = true;
    }
#ifdef FPE_NATIVE_PARALLEL
    if (reader->status_sampling) {
        if (native_parallel_samples_ready(reader->native_parallel) || now_ms >= reader->sample_deadline_ms) {
            reader->status_sampling = false;
            reader->next_status_ms = now_ms + status_min_interval_ms;
            write_status_file(reader, enforcer, counts, true);
        }
        return;
    }
#endif
    if (!reader->status_pending || now_ms < reader->next_status_ms)
        return;
    reader->status_pending = false;
#ifdef FPE_NATIVE_PARALLEL
    if (reader->native_parallel) {
        native_parallel_request_sample(reader->native_parallel);
        reader->status_sampling = true;
        reader->sample_deadline_ms = now_ms + status_sample_timeout_ms;
        return;
    }
#endif
    reader->next_status_ms = now_ms + status_min_interval_ms;
    write_status_file(reader, enforcer, counts, true);
}

#ifdef FPE_NATIVE_DPI
struct live_capture {
    struct native_dpi *dpi;
    struct native_query *query;
    struct native_evidence *evidence;
    struct enforcer *enforcer;
    struct conntrack *tracker;
    const struct policy *policy;
    const struct early_table *early_bypass;
    struct counters *counts;
    const char *device;
    const uint8_t *capture_mac;
    struct json_object *applied;
    struct conntrack_capabilities capabilities;
    bool wan, standard_conntrack, header_rules, early_active;
    uint64_t submissions;
    struct conntrack_result decision_connection;
};

static const char *native_conntrack_name(const struct live_capture *live)
{
    return live->standard_conntrack ? "standard" : "timestamp";
}

/* Comparison identifier for the parsed document, not a cryptographic hash or
 * a claim that differently ordered JSON is semantically different. */
static struct json_object *document_id(struct json_object *document)
{
    if (!document)
        return NULL;
    const char *text = json_object_to_json_string_ext(document, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
    if (!text)
        return NULL;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (const unsigned char *byte = (const unsigned char *)text; *byte; ++byte)
        hash = (hash ^ *byte) * UINT64_C(1099511628211);
    char id[32];
    snprintf(id, sizeof(id), "fnv1a64:%016" PRIx64, hash);
    return json_object_new_string(id);
}

static struct json_object *applied_runtime(const struct live_capture *live, const struct native_profile *profile,
                                            const char *wan, unsigned zone, unsigned mark_ttl,
                                            bool retention_enabled, unsigned retention_seconds)
{
    struct json_object *data = json_object_new_object();
    if (!data)
        return NULL;
    json_object_object_add(data, "fpe_build_version",
                           *FPE_BUILD_VERSION ? json_object_new_string(FPE_BUILD_VERSION) : NULL);
    json_object_object_add(data, "fpe_source_revision",
                           *FPE_SOURCE_REVISION ? json_object_new_string(FPE_SOURCE_REVISION) : NULL);
    json_object_object_add(data, "libndpi_revision", json_object_new_string(native_dpi_revision()));
    json_object_object_add(data, "libndpi_commit",
                           *FPE_NDPI_COMMIT ? json_object_new_string(FPE_NDPI_COMMIT) : NULL);
    json_object_object_add(data, "capture_interface", json_object_new_string(live->device));
    json_object_object_add(data, "capture_side", json_object_new_string(live->wan ? "wan" : "lan"));
    json_object_object_add(data, "wan_interface", json_object_new_string(wan));
    json_object_object_add(data, "backend", json_object_new_string("tc-bpf"));
    json_object_object_add(data, "conntrack_zone", json_object_new_int(zone));
    json_object_object_add(data, "mark_ttl_seconds", json_object_new_int(mark_ttl));
    json_object_object_add(data, "strict_wash", json_object_new_boolean(live->policy->strict_wash));
    json_object_object_add(data, "dscp_mirror", json_object_new_boolean(live->policy->dscp_mirror));
    json_object_object_add(data, "retention_default", json_object_new_boolean(retention_enabled));
    json_object_object_add(data, "retention_seconds", json_object_new_int(retention_seconds));
    json_object_object_add(data, "policy_rule_count", json_object_new_int(live->policy->rule_count));
    json_object_object_add(data, "policy_id", document_id(live->policy->document));
    json_object_object_add(data, "profile_source",
                           json_object_new_string(profile->document ? "override_document" : "library_defaults"));
    json_object_object_add(data, "profile_id", document_id(profile->document));
    json_object_object_add(data, "profile_override_count", json_object_new_int64(profile->config.count));
    return data;
}

static enum native_dpi_admission live_admit(void *context, const struct flow_tuple *tuple,
    uint64_t captured_usec, const struct native_dpi_pending *pending, struct native_dpi_binding *binding)
{
    struct live_capture *live = context;
    struct conntrack_result connection;
    int found = find_connection(live->tracker, tuple, &connection, live->counts);
    if (found < 0)
        return dpi_reject;
    if (!found || !connection.confirmed)
        return binding->bound ? dpi_reject : dpi_wait;
    if ((connection.source_nat && connection.destination_nat) ||
        !native_policy_matches_wire(tuple, &connection, live->wan))
        return dpi_reject;
    if (binding->bound) {
        if (!conntrack_identity_matches(&binding->identity, &connection))
            return dpi_reject;
        if (live->standard_conntrack)
            live->decision_connection = connection;
        return dpi_bind;
    }
    if (live->standard_conntrack) {
        live->decision_connection = connection;
    } else {
        if (!connection.started_ns)
            return dpi_reject;
        if (!pending && connection.started_ns / 1000 >= captured_usec)
            return dpi_wait;
        if (pending && !native_dpi_birth_matches(&connection, pending))
            return dpi_reject;
    }
    *binding = (struct native_dpi_binding) {
        .identity = conntrack_identity_of(&connection), .first_is_reply = connection.reply != connection.reversed,
        .lan_device = live->capture_mac && native_policy_lan_device(&connection, live->wan),
        .policy_tuple = native_policy_tuple(tuple, &connection, live->wan),
    };
    if (!live->standard_conntrack && live->policy->legacy_retention)
        submit_verdict(live->enforcer, &connection, new_flow, NULL, 0, false, live->counts, NULL);
    return dpi_bind;
}

static void live_lifecycle(void *context, uint64_t session_gen, const struct native_dpi_event *event,
                           enum native_retire_reason retire_reason)
{
    struct live_capture *live = context;
    native_evidence_emit_flow(live->evidence, session_gen, 0, 0, event->flow_id, event,
                              event->identity_state, retire_reason, event->observed_dscp,
                              evidence_eval_none, NULL, -1, false, 0);
}

static int live_event(void *context, const struct native_dpi_event *event)
{
    struct live_capture *live = context;
    if (event->kind == dpi_mirror) {
        if (!live->policy->dscp_mirror || !event->mirror_dscp || event->binding->last_verdict > 1)
            return 0;
        struct conntrack_result connection;
        if (live->standard_conntrack) {
            connection = live->decision_connection;
        } else if (find_connection(live->tracker, &event->tuple, &connection, live->counts) != 1 ||
                   !connection.confirmed || !conntrack_identity_matches(&event->binding->identity, &connection)) {
            return 1;
        }
        int outcome = 0;
        submit_verdict(live->enforcer, &connection, classification_mirror, NULL,
                       event->mirror_dscp, event->mirror_from_reply, live->counts, &outcome);
        struct native_flow_decision *decision = event->decision;
        if (decision) {
            *decision = (struct native_flow_decision) {
                .evaluated = true, .mirrored = true,
                .requested_dscp = (int)event->mirror_dscp, .result = outcome,
            };
        }
        return 0;
    }
    if (event->kind != dpi_guessed && !native_dpi_evaluates(event->kind, event->protocol))
        return 0;
    const struct native_flow input = {
        .tuple = event->binding->policy_tuple, .wan_capture = live->wan,
        .event = event, .capture_interface = live->device, .capture_mac = live->capture_mac,
    };
    const struct rule *rule = NULL;
    const int match = native_policy_match(live->policy, &input, NULL, NULL, &rule, NULL);
    if (match == policy_match_error)
        return -1;
    const bool unresolved = match == policy_match_unresolved;
    const int req_dscp = rule && !rule->observe ? (int)rule->dscp : -1;
    const char *rule_name = rule ? rule->name : NULL;
    struct conntrack_result connection;
    if (live->standard_conntrack) {
        connection = live->decision_connection;
    } else if (!unresolved &&
               (find_connection(live->tracker, &event->tuple, &connection, live->counts) != 1 ||
                !connection.confirmed || !conntrack_identity_matches(&event->binding->identity, &connection))) {
        return 1;
    }
    ++live->counts->classifications;
    struct native_flow_decision *decision = event->decision;
    if (decision) {
        *decision = (struct native_flow_decision) {
            .rule = rule_name, .evaluated = true, .unresolved = unresolved,
            .requested_dscp = req_dscp,
        };
    }
    const uint64_t ev_gen = event->evidence_gen;
    if (unresolved) {
        if (ev_gen)
            native_evidence_emit_flow(live->evidence, ev_gen, 0, 0, event->flow_id, event,
                                      event->identity_state, native_retire_none,
                                      event->observed_dscp, evidence_eval_unresolved,
                                      rule_name, req_dscp, false, 0);
        return 0;
    }
    const bool mirror_fallback = !rule && live->policy->dscp_mirror && event->mirror_dscp > 0;
    const int final_dscp = mirror_fallback ? (int)event->mirror_dscp : req_dscp;
    const uint64_t submission = ev_gen ? ++live->submissions : 0;
    if (ev_gen) {
        enum native_evidence_eval ev_kind = rule ? (rule->observe ? evidence_eval_observe : evidence_eval_matched)
                                                 : evidence_eval_unmatched;
        native_evidence_emit_flow(live->evidence, ev_gen, 0, 0, event->flow_id, event,
                                  event->identity_state, native_retire_none,
                                  event->observed_dscp, ev_kind, rule_name, final_dscp, true, submission);
    }
    const bool unknown = event->kind == dpi_unknown && !rule;
    const enum enforcement_event verdict = mirror_fallback
        ? (unknown ? classification_mirror : classification_mirror_fallback)
        : (unknown ? classification_unresolved : classification);
    int outcome = 0;
    submit_verdict(live->enforcer, &connection, verdict, rule,
                   mirror_fallback ? event->mirror_dscp : 0,
                   mirror_fallback && event->mirror_from_reply, live->counts, &outcome);
    if (!(event->kind == dpi_unknown && !rule))
        event->binding->last_verdict = rule ? (unsigned)(rule - live->policy->rules) + 2 : 1;
    if (decision) {
        if (mirror_fallback) {
            decision->mirrored = true;
            decision->requested_dscp = (int)event->mirror_dscp;
        }
        decision->result = outcome;
    }
    if (ev_gen && submission)
        native_evidence_emit_enforcement(live->evidence, ev_gen, 0, 0, submission, rule_name, final_dscp,
                                         native_query_outcome(outcome, final_dscp));
    return 0;
}

static int live_destroyed(void *context, const struct conntrack_result *connection)
{
    struct live_capture *live = context;
    native_dpi_forget(live->dpi, connection);
    return enforcer_connection_destroyed(live->enforcer, connection);
}

static void remove_native_status(const struct reader *reader)
{
    struct stat status;
    if (reader->status && reader->native_status.st_ino && !lstat(reader->status, &status) &&
        status.st_dev == reader->native_status.st_dev && status.st_ino == reader->native_status.st_ino)
        unlink(reader->status);
}

#ifdef FPE_NATIVE_PARALLEL
static int apply_parallel(void *context, const struct conntrack_result *connection,
                          enum enforcement_event event, const struct rule *rule,
                          uint8_t mirror_dscp, bool mirror_from_reply)
{
    struct live_capture *live = context;
    int outcome = 0;
    submit_verdict(live->enforcer, connection, event, rule, mirror_dscp, mirror_from_reply, live->counts, &outcome);
    return outcome;
}

static int run_parallel(struct live_capture *live, const char *device, const char *selector,
                        unsigned workers, unsigned capacity, unsigned blocks, unsigned ring_retire_ms,
                        uint16_t zone, const struct native_dpi_config *config, const char *flow_socket,
                        unsigned recent_flows, unsigned recent_ttl, const char *recent_fallback,
                        struct native_placement *placement, struct enforcer_handoff *handoff)
{
    if (!live->standard_conntrack)
        conntrack_collect_birth_evidence(live->tracker);
    struct native_query *query = flow_socket ?
        native_query_open(flow_socket, device, live->wan ? "wan" : "lan", NULL) : NULL;
    if (flow_socket && !query)
        return EXIT_FAILURE;
    struct native_parallel *parallel = native_parallel_start(device, selector, workers, capacity, blocks,
        ring_retire_ms, zone, live->wan, live->standard_conntrack, config, live->policy, live->tracker,
        live->enforcer, flow_socket != NULL, recent_flows, recent_ttl, placement, live->capture_mac,
        handoff, live->header_rules, live->early_bypass, live->evidence);
    if (!parallel) {
        perror("Start native parallel capture");
        native_query_close(query);
        return EXIT_FAILURE;
    }
    if (native_parallel_recent_oom(parallel)) {
        recent_flows = 0;
        recent_fallback = "low_memory_oom";
    }
    struct reader reader = {
        .tracker = live->tracker, .status = getenv("FPE_STATUS_FILE"), .parallel_workers = workers,
        .native_parallel = parallel,
        .matcher = live->policy->compiled ? "compiled" : "interpreted",
    };
    if (query)
        native_query_set_parallel(query, parallel);
    if (native_evidence_start(live->evidence)) {
        native_query_close(query);
        native_parallel_close(parallel);
        return EXIT_FAILURE;
    }
    reader.native_query = query;
    struct json_object *runtime = reader.status ? native_placement_status(placement, capacity, blocks, ring_retire_ms) : NULL;
    if (runtime) {
        json_object_object_add(runtime, "applied", json_object_get(live->applied));
        json_object_object_add(runtime, "query_enabled", json_object_new_boolean(flow_socket != NULL));
        native_conntrack_status(runtime, &live->capabilities, native_conntrack_name(live));
        json_object_object_add(runtime, "marking_mode", json_object_new_string(live->early_active ? "early" : "stock"));
        json_object_object_add(runtime, "recent_flows", json_object_new_int64(flow_socket ? recent_flows : 0));
        json_object_object_add(runtime, "recent_ttl", json_object_new_int64(recent_ttl));
        if (flow_socket && recent_fallback)
            json_object_object_add(runtime, "recent_fallback", json_object_new_string(recent_fallback));
        json_object_object_add(runtime, "evidence_enabled", json_object_new_boolean(live->evidence != NULL));
    }
    reader.native_runtime_status = runtime ? json_object_to_json_string_ext(runtime, JSON_C_TO_STRING_PLAIN) : NULL;
    fprintf(stderr, "Native FPE ready on %s (%s), %u workers, conntrack %s\n",
            device, live->wan ? "wan" : "lan", workers, native_conntrack_name(live));
    bool failed = false;
    while (!stopping) {
        if (!backend_healthy(&reader, live->enforcer)) {
            fprintf(stderr, "%s\n", reader.failure ? reader.failure : "Native writer maintenance failed");
            failed = true;
            break;
        }
        enforcer_sweep(live->enforcer);
        write_status(&reader, live->enforcer, live->counts);
        if (native_parallel_step(parallel, apply_parallel, live, query,
                                 reader.status_sampling || reader.status_pending)) {
            perror("Native parallel lifecycle stopped");
            failed = true;
            break;
        }
    }
    json_object_put(runtime);
    native_query_close(query);
    if (native_parallel_stop(parallel, !failed && handoff->signature ? apply_parallel : NULL, live))
        failed = true;
    native_parallel_close(parallel);
    remove_native_status(&reader);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
#endif

static int read_live(struct native_ring *capture, struct live_capture *live,
                     struct native_placement *placement, unsigned capacity,
                     unsigned recent_flows, unsigned recent_ttl, const char *recent_fallback)
{
    struct reader reader = {
        .tracker = live->tracker,
        .native_input = live->dpi,
        .native_capture = capture,
        .native_query = live->query,
        .status = getenv("FPE_STATUS_FILE"),
        .matcher = live->policy->compiled ? "compiled" : "interpreted",
    };
    struct json_object *runtime = reader.status ? native_placement_status(placement, capacity, 0, 0) : NULL;
    if (runtime) {
        json_object_object_add(runtime, "applied", json_object_get(live->applied));
        json_object_object_add(runtime, "query_enabled", json_object_new_boolean(live->query != NULL));
        native_conntrack_status(runtime, &live->capabilities, native_conntrack_name(live));
        json_object_object_add(runtime, "marking_mode", json_object_new_string(live->early_active ? "early" : "stock"));
        json_object_object_add(runtime, "recent_flows", json_object_new_int64(live->query ? recent_flows : 0));
        json_object_object_add(runtime, "recent_ttl", json_object_new_int64(recent_ttl));
        if (live->query && recent_fallback)
            json_object_object_add(runtime, "recent_fallback", json_object_new_string(recent_fallback));
        json_object_object_add(runtime, "evidence_enabled", json_object_new_boolean(live->evidence != NULL));
    }
    reader.native_runtime_status = runtime ? json_object_to_json_string_ext(runtime, JSON_C_TO_STRING_PLAIN) : NULL;
    struct pollfd fd[] = {
        { .fd = capture->fd, .events = POLLIN },
        { .fd = conntrack_watch_fd(live->tracker), .events = POLLIN },
        { .fd = -1, .events = POLLIN },
    };
    const char *failure = NULL;
    unsigned remaining = 0, offset = 0;
    while (!stopping) {
        write_status(&reader, live->enforcer, live->counts);
        int timeout = native_dpi_intake_stats(live->dpi).pending ?
                      native_dpi_pending_poll_ms : tc_maintenance_interval_ms;
        fd[2].fd = native_query_fd(live->query);
        int ready = poll(fd, live->query ? 3 : 2, remaining ? 0 : timeout);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0 || (fd[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            failure = "Native capture poll failed";
            break;
        }
        if ((fd[1].revents & (POLLERR | POLLHUP | POLLNVAL)) ||
            (fd[1].revents && conntrack_drain(live->tracker))) {
            failure = "Native capture lost conntrack lifecycle events";
            break;
        }
        struct timespec now;
        if (!backend_healthy(&reader, live->enforcer) || clock_gettime(CLOCK_MONOTONIC, &now)) {
            failure = reader.failure ? reader.failure : "Native capture maintenance failed";
            break;
        }
        uint64_t monotonic = (uint64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
        enforcer_sweep(live->enforcer);
        /* Keep ownership across polls when a block exceeds the batch budget. */
        if (remaining || native_ring_ready(capture)) {
            const struct tpacket_block_desc *block = native_ring_current(capture);
            if (!remaining) {
                remaining = block->hdr.bh1.num_pkts;
                offset = block->hdr.bh1.offset_to_first_pkt;
            }
            for (unsigned i = 0; i < 64 && remaining && !stopping; ++i) {
                const struct tpacket3_hdr *packet = native_ring_packet(block, offset, remaining > 1);
                if (!packet) {
                    failure = "Invalid native capture block";
                    break;
                }
                const uint8_t *data = (const uint8_t *)packet + packet->tp_mac;
                if (native_dpi_live_frame(live->dpi, data, packet->tp_snaplen, native_ring_vlan(packet),
                                          native_ring_usec(packet), monotonic) < 0) {
                    failure = "Native DPI packet processing failed";
                    break;
                }
                offset += packet->tp_next_offset;
                --remaining;
            }
            if (failure)
                break;
            if (!remaining)
                native_ring_release(capture);
        }
        /* Account for later captured packets before attempting a quiet bind. */
        if (native_dpi_tick(live->dpi, monotonic, !remaining && !native_ring_ready(capture))) {
            failure = "Native DPI pending admission or expiry failed";
            break;
        }
        if (live->query)
            native_query_service(live->query, fd[2].revents);
    }
    json_object_put(runtime);
    remove_native_status(&reader);
    if (failure)
        fprintf(stderr, "%s\n", failure);
    fprintf(stderr, "native_dpi classifications=%lu capacity_skips=%lu enforcement_errors=%lu\n",
            live->counts->classifications, native_dpi_capacity_skips(live->dpi),
            live->counts->enforce_errors);
    return failure ? EXIT_FAILURE : EXIT_SUCCESS;
}
#endif

static struct json_object *restart_context(const struct policy *policy, const struct native_profile *profile,
                                          const char *capture, const char *wan, const char *download,
                                          const struct tc_interfaces *interfaces, bool retention,
                                          unsigned retention_seconds, int argc, char **argv)
{
    const char *devices[2 * tc_interface_limit + 3] = { capture, wan, download };
    unsigned count = 3;
    for (unsigned i = 0; i < interfaces->upload_count; ++i)
        devices[count++] = interfaces->upload[i];
    for (unsigned i = 0; i < interfaces->wan_count; ++i)
        devices[count++] = interfaces->wan[i];
    struct json_object *settings = json_object_new_array();
    if (!settings)
        return NULL;
    json_object_array_add(settings, json_object_get(profile->document));
    json_object_array_add(settings, json_object_new_boolean(retention));
    if (retention_seconds != default_retain_seconds)
        json_object_array_add(settings, json_object_new_int64(retention_seconds));
    /* Keep the pre-wash handoff signature when the option is off. */
    if (interfaces->strict_wash)
        json_object_array_add(settings, json_object_new_boolean(true));
    if (interfaces->dscp_mirror && !interfaces->strict_wash)
        json_object_array_add(settings, json_object_new_string("dscp_mirror"));
    for (unsigned i = 0; i < count; ++i) {
        unsigned index = devices[i] ? if_nametoindex(devices[i]) : 0;
        if (devices[i] && !index) {
            json_object_put(settings);
            return NULL;
        }
        json_object_array_add(settings, json_object_new_int64(index));
    }
    struct json_object *context = enforcer_restart_context(policy->document, settings, argc, argv);
    json_object_put(settings);
    return context;
}

static int print_version(void)
{
    const char *ver = FPE_BUILD_VERSION;
    const char *rev = FPE_SOURCE_REVISION;
    const char *ndpi = FPE_NDPI_COMMIT;
    printf("fped %s (rev %.12s, libnDPI %.12s)\n",
           *ver ? ver : "dev",
           *rev ? rev : "unknown",
           *ndpi ? ndpi : "unknown");
    return EXIT_SUCCESS;
}

static int usage(const char *program, int status)
{
    fprintf(status == EXIT_SUCCESS ? stdout : stderr,
            "Usage: %s --native-capture DEVICE --native-capture-side lan|wan --policy FILE [--user NAME]\n"
            "       [--tc-strict-wash] (clear unregistered DSCP before shaping)\n"
            "       [--tc-dscp-mirror] (mirror external DSCP onto opposite CS0 packets)\n"
            "       [--tc-early-object PATH] (optional IPv4/IPv6 header marking with stock fallback)\n"
            "       --conntrack-zone 0-65535 --wan-interface NAME --tc-bpf-object PATH\n"
            "       [--tc-upload-interface NAME ...] [--tc-wan-interface NAME ... | --tc-download-interface NAME]\n"
            "       [--flow-limit 1-65536] [--mark-ttl 1-3600]\n"
            "       [--native-profile FILE] [--native-flow-socket PATH]\n"
            "       [--native-evidence-dir DIR]\n"
            "       [--native-recent-flows 0-512] [--native-recent-ttl 0-3600]\n"
            "       [--native-workers 1] [--native-writer-cpus CPU-LIST]\n"
            "       [--native-conntrack-mode timestamp|standard] (default: timestamp)\n"
            "       Add --check-native to validate the native command without changing hooks or runtime files.\n"
            "       %s --check-policy FILE\n"
            "       %s --check-native-profile [FILE]\n"
            "       %s --version\n", program, program, program, program);
#ifdef FPE_NATIVE_PARALLEL
    fprintf(status == EXIT_SUCCESS ? stdout : stderr,
            "       [--native-workers 2-8 --native-fanout-object FILE [--native-ring-blocks TOTAL] [--native-ring-retire-ms 2-20]]\n"
            "       [--native-worker-cpus 'LIST;LIST;...'] (use inherit for an unpinned worker)\n");
#endif
    return status;
}

int main(int argc, char **argv)
{
    if (argc > 1 && (!strcmp(argv[1], "--native-replay") || !strcmp(argv[1], "--stock-replay")))
        return native_replay_main(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--check-native-profile"))
        return native_profile_check(argc, argv);
    const char *capture_name = NULL, *capture_side = NULL, *native_profile_path = NULL,
               *native_flow_socket = NULL, *native_evidence_dir = NULL;
    const char *user = NULL;
    bool check_native = false;
    const char *conntrack_mode = NULL;
    const char *writer_cpus = NULL;
    unsigned workers = 0, recent_flows = 0, recent_ttl = 300;
    bool has_recent_flows = false, has_recent_ttl = false;
    const char *recent_fallback = getenv("FPE_RECENT_FALLBACK");
    if (recent_fallback && strcmp(recent_fallback, "low_memory_capped") &&
        strcmp(recent_fallback, "low_memory_disabled"))
        recent_fallback = NULL;
    enum { capture_option = 256, capture_side_option, native_profile_option, native_flow_socket_option,
           native_evidence_dir_option, recent_flows_option, recent_ttl_option, check_native_option,
           worker_count_option, fanout_option, ring_blocks_option, ring_retire_ms_option,
           worker_cpus_option, writer_cpus_option, conntrack_mode_option, early_option, wash_option, mirror_option, user_option };
#ifdef FPE_NATIVE_PARALLEL
    const char *fanout = NULL, *worker_cpus = NULL;
    unsigned ring_blocks = 0, ring_retire_ms = 0;
#endif
    struct policy policy = { 0 };
    const char *policy_path = NULL, *check_path = NULL;
    int zone = -1;
    unsigned int flow_limit = default_flow_limit, mark_ttl = default_mark_ttl;
    bool has_limits = false;
    const char *wan = NULL, *bpf_object = NULL, *tc_download = NULL;
    struct tc_interfaces interfaces = { 0 };
    const char *early_object = NULL;
    static const struct option options[] = {
        { "native-capture", required_argument, NULL, capture_option },
        { "user", required_argument, NULL, user_option },
        { "check-native", no_argument, NULL, check_native_option },
        { "native-conntrack-mode", required_argument, NULL, conntrack_mode_option },
        { "native-capture-side", required_argument, NULL, capture_side_option },
        { "native-profile", required_argument, NULL, native_profile_option },
        { "native-flow-socket", required_argument, NULL, native_flow_socket_option },
        { "native-evidence-dir", required_argument, NULL, native_evidence_dir_option },
        { "native-recent-flows", required_argument, NULL, recent_flows_option },
        { "native-recent-ttl", required_argument, NULL, recent_ttl_option },
        { "native-workers", required_argument, NULL, worker_count_option },
        { "native-writer-cpus", required_argument, NULL, writer_cpus_option },
#ifdef FPE_NATIVE_PARALLEL
        { "native-worker-cpus", required_argument, NULL, worker_cpus_option },
        { "native-fanout-object", required_argument, NULL, fanout_option },
        { "native-ring-blocks", required_argument, NULL, ring_blocks_option },
        { "native-ring-retire-ms", required_argument, NULL, ring_retire_ms_option },
#endif
        { "conntrack-zone", required_argument, NULL, 'z' },
        { "wan-interface", required_argument, NULL, 'w' },
        { "tc-strict-wash", no_argument, NULL, wash_option },
        { "tc-dscp-mirror", no_argument, NULL, mirror_option },
        { "tc-early-object", required_argument, NULL, early_option },
        { "tc-bpf-object", required_argument, NULL, 'B' },
        { "tc-upload-interface", required_argument, NULL, 'U' },
        { "tc-download-interface", required_argument, NULL, 'I' },
        { "tc-wan-interface", required_argument, NULL, 'J' },
        { "flow-limit", required_argument, NULL, 'L' },
        { "mark-ttl", required_argument, NULL, 'T' },
        { "policy", required_argument, NULL, 'p' },
        { "check-policy", required_argument, NULL, 'C' },
        { "version", no_argument, NULL, 'V' },
        { "help", no_argument, NULL, 'h' },
        { 0 }
    };
    int option;
    while ((option = getopt_long(argc, argv, "z:w:B:U:I:J:L:T:p:C:Vh", options, NULL)) != -1) {
        switch (option) {
        case conntrack_mode_option:
            if (conntrack_mode || (strcmp(optarg, "standard") && strcmp(optarg, "timestamp")))
                return usage(argv[0], EXIT_FAILURE);
            conntrack_mode = optarg;
            break;
        case user_option:
            if (user || !*optarg)
                return usage(argv[0], EXIT_FAILURE);
            user = optarg;
            break;
        case check_native_option:
            check_native = true;
            break;
        case capture_option:
            capture_name = optarg;
            break;
        case capture_side_option:
            capture_side = optarg;
            break;
        case native_profile_option:
            if (native_profile_path)
                return usage(argv[0], EXIT_FAILURE);
            native_profile_path = optarg;
            break;
        case native_flow_socket_option:
            if (native_flow_socket)
                return usage(argv[0], EXIT_FAILURE);
            native_flow_socket = optarg;
            break;
        case native_evidence_dir_option:
            if (native_evidence_dir || !*optarg)
                return usage(argv[0], EXIT_FAILURE);
            native_evidence_dir = optarg;
            break;
        case recent_flows_option:
        case recent_ttl_option: {
            if ((option == recent_flows_option ? has_recent_flows : has_recent_ttl) ||
                !*optarg || optarg[strspn(optarg, "0123456789")])
                return usage(argv[0], EXIT_FAILURE);
            unsigned long value = strtoul(optarg, NULL, 10);
            if (value > (option == recent_flows_option ? native_recent_max_flows : native_recent_max_ttl))
                return usage(argv[0], EXIT_FAILURE);
            if (option == recent_flows_option) {
                recent_flows = (unsigned)value;
                has_recent_flows = true;
            } else {
                recent_ttl = (unsigned)value;
                has_recent_ttl = true;
            }
            break;
        }
        case writer_cpus_option:
            if (writer_cpus)
                return usage(argv[0], EXIT_FAILURE);
            writer_cpus = optarg;
            break;
        case worker_count_option:
            if (workers || strlen(optarg) != 1 || *optarg < '1' || *optarg > '0' + native_worker_max)
                return usage(argv[0], EXIT_FAILURE);
            workers = (unsigned)(*optarg - '0');
#ifndef FPE_NATIVE_PARALLEL
            if (workers > 1) {
                fputs("This build only supports one native worker.\n", stderr);
                return EXIT_FAILURE;
            }
#endif
            break;
#ifdef FPE_NATIVE_PARALLEL
        case worker_cpus_option:
            if (worker_cpus)
                return usage(argv[0], EXIT_FAILURE);
            worker_cpus = optarg;
            break;
        case fanout_option:
            fanout = optarg;
            break;
        case ring_blocks_option: {
            if (ring_blocks || !*optarg || optarg[strspn(optarg, "0123456789")])
                return usage(argv[0], EXIT_FAILURE);
            unsigned long value = strtoul(optarg, NULL, 10);
            if (!value || value > native_ring_max_blocks)
                return usage(argv[0], EXIT_FAILURE);
            ring_blocks = (unsigned)value;
            break;
        }
        case ring_retire_ms_option: {
            if (ring_retire_ms || !*optarg || optarg[strspn(optarg, "0123456789")])
                return usage(argv[0], EXIT_FAILURE);
            unsigned long value = strtoul(optarg, NULL, 10);
            if (value < native_ring_retire_min_ms || value > native_ring_retire_max_ms)
                return usage(argv[0], EXIT_FAILURE);
            ring_retire_ms = (unsigned)value;
            break;
        }
#endif
        case 'z': {
            if (!*optarg || optarg[strspn(optarg, "0123456789")])
                return usage(argv[0], EXIT_FAILURE);
            unsigned long value = strtoul(optarg, NULL, 10);
            if (value > 65535UL)
                return usage(argv[0], EXIT_FAILURE);
            zone = (int)value;
            break;
        }
        case wash_option:
            interfaces.strict_wash = true;
            break;
        case mirror_option:
            interfaces.dscp_mirror = true;
            break;
        case early_option:
            if (early_object || !*optarg)
                return usage(argv[0], EXIT_FAILURE);
            early_object = optarg;
            break;
        case 'B':
            bpf_object = optarg;
            break;
        case 'I':
            tc_download = optarg;
            break;
        case 'U':
            if (!*optarg || interfaces.upload_count == tc_interface_limit)
                return usage(argv[0], EXIT_FAILURE);
            interfaces.upload[interfaces.upload_count++] = optarg;
            break;
        case 'J':
            if (!*optarg || interfaces.wan_count == tc_interface_limit)
                return usage(argv[0], EXIT_FAILURE);
            interfaces.wan[interfaces.wan_count++] = optarg;
            break;
        case 'L':
        case 'T': {
            if (!*optarg || optarg[strspn(optarg, "0123456789")])
                return usage(argv[0], EXIT_FAILURE);
            unsigned long value = strtoul(optarg, NULL, 10);
            if (!value || value > (option == 'L' ? max_flow_limit : max_mark_ttl))
                return usage(argv[0], EXIT_FAILURE);
            if (option == 'L')
                flow_limit = (unsigned int)value;
            else
                mark_ttl = (unsigned int)value;
            has_limits = true;
            break;
        }
        case 'p':
            policy_path = optarg;
            break;
        case 'C':
            check_path = optarg;
            break;
        case 'w':
            wan = optarg;
            break;
        case 'V':
            return print_version();
        case 'h':
            return usage(argv[0], EXIT_SUCCESS);
        default:
            return usage(argv[0], EXIT_FAILURE);
        }
    }
    const char *tc_upload = interfaces.upload[0];
    bool explicit_hooks = interfaces.wan_count || interfaces.upload_count > 1;
    if (check_path) {
        if (capture_name || capture_side || native_profile_path || native_flow_socket ||
            native_evidence_dir || has_recent_flows || has_recent_ttl || check_native || workers || writer_cpus ||
            conntrack_mode || policy_path || wan || zone >= 0 || has_limits || bpf_object || early_object || interfaces.strict_wash || interfaces.dscp_mirror ||
            tc_upload || tc_download || explicit_hooks || optind != argc
#ifdef FPE_NATIVE_PARALLEL
            || fanout || ring_blocks || ring_retire_ms || worker_cpus
#endif
        )
            return usage(argv[0], EXIT_FAILURE);
        int status = policy_load(&policy, check_path);
        if (!status && !policy.extended) {
            fputs("FPE requires a version 2 policy.\n", stderr);
            status = -1;
        }
        if (!status) {
            const char *unsupported = native_policy_check_paths(&policy, NULL, NULL);
            if (unsupported) {
                fprintf(stderr, "Native capture does not supply policy selector %s\n", unsupported);
                status = -1;
            }
        }
        if (!status)
            printf("Valid policy (%d rules)\n", policy.rule_count);
        policy_close(&policy);
        return status ? EXIT_FAILURE : EXIT_SUCCESS;
    }
    if (!capture_name || !*capture_name || !capture_side ||
        (strcmp(capture_side, "lan") && strcmp(capture_side, "wan")) ||
        !bpf_object || !*bpf_object || !policy_path || !wan || zone < 0 ||
        (recent_flows && !native_flow_socket) || optind != argc ||
        (explicit_hooks && (!tc_upload || tc_download)) ||
        (tc_download && (!*tc_download || !strcmp(tc_download, wan))) ||
        (tc_upload && (!*tc_upload || !strcmp(tc_upload, wan) ||
                       (tc_download && !strcmp(tc_upload, tc_download))))) {
        fputs("Native capture requires an explicit lan or wan side, TC BPF, conntrack zone and an extended policy.\n", stderr);
        return usage(argv[0], EXIT_FAILURE);
    }
#ifdef FPE_NATIVE_PARALLEL
    if ((workers > 1 && (!fanout || !*fanout || flow_limit < workers ||
         (ring_blocks && ring_blocks < workers))) ||
        (workers <= 1 && (fanout || ring_blocks || ring_retire_ms || worker_cpus))) {
        fputs("Parallel capture requires an explicit worker count and fanout object. "
              "Flow and ring limits must cover all workers.\n", stderr);
        return EXIT_FAILURE;
    }
#endif
    if (policy_load(&policy, policy_path)) {
        policy_close(&policy);
        return EXIT_FAILURE;
    }
    policy.strict_wash = interfaces.strict_wash;
    policy.dscp_mirror = interfaces.dscp_mirror && !interfaces.strict_wash;
    const char *retention = getenv("FPE_RETENTION");
    const bool retention_enabled = !retention || strcmp(retention, "0");
    const char *retention_secs_env = getenv("FPE_RETENTION_SECONDS");
    unsigned int retention_seconds = default_retain_seconds;
    if (retention_secs_env && *retention_secs_env) {
        if (retention_secs_env[strspn(retention_secs_env, "0123456789")]) {
            fputs("Invalid FPE_RETENTION_SECONDS (expected 1-3600).\n", stderr);
            policy_close(&policy);
            return EXIT_FAILURE;
        }
        unsigned long parsed = strtoul(retention_secs_env, NULL, 10);
        if (parsed < 1 || parsed > max_retain_seconds) {
            fputs("Invalid FPE_RETENTION_SECONDS (expected 1-3600).\n", stderr);
            policy_close(&policy);
            return EXIT_FAILURE;
        }
        retention_seconds = (unsigned int)parsed;
    }
    policy_configure_retention(&policy, retention_enabled, retention_seconds);

    bool device_required = false, header_rules = false;
    const char *unsupported = policy.extended ? native_policy_check_paths(&policy, &device_required, &header_rules) : NULL;
    if (unsupported)
        fprintf(stderr, "Native capture does not supply policy selector %s\n", unsupported);
    if (!policy.extended)
        fputs("Native capture requires a version 2 policy.\n", stderr);
    const bool legacy_learning = getenv("FPE_LEARNING_DIR") != NULL;
    if (legacy_learning)
        fputs("Native capture requires FPE_LEARNING_DIR to be unset.\n", stderr);
    if (!policy.extended || unsupported || legacy_learning) {
        policy_close(&policy);
        return EXIT_FAILURE;
    }

    int owner = -1, result = EXIT_FAILURE;
    struct counters counts = {0};
    struct conntrack *tracker = NULL;
    struct enforcer *enforcer = NULL;
    struct enforcer_handoff handoff = {0};
    struct json_object *handoff_context = NULL;
    struct native_profile dpi_profile = {0};
    struct native_placement *placement = NULL;
    uint8_t capture_mac[native_mac_bytes];
    struct live_capture live = {
        .policy = &policy, .counts = &counts, .device = capture_name,
        .wan = !strcmp(capture_side, "wan"),
        .header_rules = header_rules,
        .capabilities = conntrack_capabilities_read(),
        .standard_conntrack = conntrack_mode && !strcmp(conntrack_mode, "standard"),
    };
    struct native_ring capture = { .fd = -1 };
    const struct conntrack_capabilities *caps = &live.capabilities;
    if (!live.standard_conntrack && (caps->conntrack_timestamp_state != ct_enabled ||
                                      caps->conntrack_acct_state != ct_enabled)) {
        fprintf(stderr, "Timestamp conntrack mode needs conntrack timestamps and accounting in this namespace "
                "(timestamp=%s, accounting=%s). Select --native-conntrack-mode standard for stock kernels.\n",
                conntrack_state_name(caps->conntrack_timestamp_state),
                conntrack_state_name(caps->conntrack_acct_state));
        goto done;
    }
    if (device_required && !live.wan)
        live.capture_mac = capture_mac;
    if (native_runtime_user(user) ||
        (native_profile_path && native_profile_load(&dpi_profile, native_profile_path) < 0) ||
        native_check_capture(capture_name, device_required && !live.wan ? capture_mac : NULL) ||
        native_check_status(getenv("FPE_STATUS_FILE")) ||
        (native_flow_socket && native_query_check(native_flow_socket)) ||
        (native_evidence_dir && native_evidence_check(native_evidence_dir))
#ifdef FPE_NATIVE_PARALLEL
        || (workers > 1 && native_parallel_check(fanout))
#endif
    )
        goto done;
    placement = native_placement_open(workers ? workers : 1,
#ifdef FPE_NATIVE_PARALLEL
                                      worker_cpus,
#else
                                      NULL,
#endif
                                      writer_cpus);
    if (!placement) {
        perror("Native CPU placement preflight");
        goto done;
    }
    struct tc_early early = {
        .object = early_object, .policy = &policy, .caps = &live.capabilities,
        .capture_mac = live.capture_mac, .zone = (unsigned)zone, .lan_capture = !live.wan,
    };
    interfaces.early = &early;
    if (check_native) {
        if (tc_backend_check(bpf_object, wan, &interfaces, tc_download) ||
            native_dpi_check_config(dpi_profile.document ? &dpi_profile.config : NULL))
            goto done;
        tracker = conntrack_open((uint16_t)zone);
        if (!tracker) {
            perror("Native preflight conntrack");
            goto done;
        }
        printf("Native FPE configuration valid (conntrack %s); kernel attachment is checked at startup\n",
               native_conntrack_name(&live));
        result = EXIT_SUCCESS;
        goto done;
    }
    struct sigaction action = { .sa_handler = stop };
    struct sigaction status_action = { .sa_handler = request_status };
    if (sigemptyset(&action.sa_mask) || sigemptyset(&status_action.sa_mask) ||
        sigaction(SIGTERM, &action, NULL) || sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGUSR1, &status_action, NULL)) {
        perror("Install signal handlers");
        goto done;
    }
    if ((owner = writer_lock()) < 0)
        goto done;
    if (user && getenv("FPE_STATUS_FILE")) {
        int directory = native_runtime_directory(getenv("FPE_STATUS_FILE"), true);
        if (directory < 0) {
            perror("Prepare private status directory");
            goto done;
        }
        close(directory);
    }
    const char *state_path = getenv("FPE_RESTART_STATE");
    if (state_path && *state_path) {
        int directory = native_runtime_directory(state_path, true);
        if (directory < 0) {
            fputs("FPE TC restart state requires a private runtime directory\n", stderr);
        } else {
            close(directory);
            handoff.path = state_path;
            handoff_context = restart_context(&policy, &dpi_profile, capture_name, wan, tc_download,
                                               &interfaces, retention_enabled, retention_seconds, argc, argv);
            if (handoff_context)
                handoff.signature = json_object_to_json_string_ext(handoff_context, JSON_C_TO_STRING_PLAIN);
        }
    }
    if (native_placement_writer(placement)) {
        perror("Apply native writer CPU affinity");
        goto done;
    }
    struct early_table early_bypass = {0};
    if (!early_compile(&policy, live.capture_mac, &early_bypass) && early_bypass.count)
        live.early_bypass = &early_bypass;
    if (workers <= 1) {
        live.dpi = native_dpi_open_live(flow_limit, dpi_profile.document ? &dpi_profile.config : NULL,
                                        live_admit, live_event, &live);
        if (!live.dpi) {
            fputs("Cannot initialize native DPI capture\n", stderr);
            goto done;
        }
        if (live.standard_conntrack)
            native_dpi_standard_conntrack(live.dpi);
        if (live.header_rules)
            native_dpi_enable_header_rules(live.dpi);
        if (policy.dscp_mirror)
            native_dpi_enable_dscp_mirror(live.dpi);
        if (live.capture_mac)
            native_dpi_retain_mac(live.dpi);
        if (live.early_bypass)
            native_dpi_set_early_table(live.dpi, live.early_bypass);
        unsigned ifindex = if_nametoindex(capture_name);
        if (!ifindex || native_ring_open(&capture, ifindex, 16, native_ring_retire_default_ms, false)) {
            fprintf(stderr, "Native capture requires a selectable Ethernet device (%s): %s\n",
                    capture_name, strerror(errno));
            goto done;
        }
        if (native_flow_socket) {
            live.query = native_query_open(native_flow_socket, capture_name, capture_side, live.dpi);
            if (!live.query)
                goto done;
            if (recent_flows && native_dpi_enable_recent(live.dpi, recent_flows, recent_ttl)) {
                fprintf(stderr, "Warning: disabling Recent Flows (requested %u): memory allocation failed\n", recent_flows);
                recent_flows = 0;
                recent_fallback = "low_memory_oom";
            }
        }
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    tracker = conntrack_open((uint16_t)zone);
    if (!tracker) {
        perror("Open conntrack");
        goto done;
    }
    if (handoff.signature)
        conntrack_collect_timestamp(tracker);
    if (capture.fd >= 0) {
        if (!live.standard_conntrack)
            conntrack_collect_birth_evidence(tracker);
        live.tracker = tracker;
        if (conntrack_watch(tracker, (uint16_t)zone, live_destroyed, &live)) {
            perror("FPE TC BPF conntrack lifecycle monitor");
            goto done;
        }
    }
    if (native_evidence_dir) {
        live.evidence = native_evidence_prepare(native_evidence_dir);
        if (!live.evidence) {
            perror("Open native evidence directory");
            goto done;
        }
        if (live.dpi)
            native_dpi_set_lifecycle_observer(live.dpi, &live.evidence->active_gen, live_lifecycle, &live);
    }
    if (stopping) {
        result = EXIT_SUCCESS;
        goto done;
    }
    bool require_all = interfaces.wan_count <= 1 && interfaces.upload_count <= 1;
    enforcer = enforcer_open_tc(bpf_object, wan, &interfaces, tc_download, flow_limit, mark_ttl, require_all);
    if (!enforcer)
        goto done;
    live.early_active = early.active;
    if (getenv("FPE_STATUS_FILE"))
        live.applied = applied_runtime(&live, &dpi_profile, wan, (unsigned)zone, mark_ttl,
                                       retention_enabled, retention_seconds);
#ifdef FPE_NATIVE_PARALLEL
    if (workers > 1) {
        live.enforcer = enforcer;
        live.tracker = tracker;
        result = run_parallel(&live, capture_name, fanout, workers, flow_limit, ring_blocks ? ring_blocks : 16,
                              ring_retire_ms ? ring_retire_ms : native_ring_retire_default_ms,
                              (uint16_t)zone, dpi_profile.document ? &dpi_profile.config : NULL, native_flow_socket,
                              recent_flows, recent_ttl, recent_fallback, placement, &handoff);
        goto done;
    }
#endif
    live.enforcer = enforcer;
    if (enforcer_resume_tc(enforcer, tracker, &handoff)) {
        perror("FPE TC restart state lifecycle monitor");
        goto done;
    }
    if (native_runtime_drop() || native_evidence_start(live.evidence))
        goto done;
    fprintf(stderr, "Native FPE ready on %s (%s), conntrack %s\n",
            capture_name, capture_side, native_conntrack_name(&live));
    result = read_live(&capture, &live, placement, flow_limit, recent_flows, recent_ttl, recent_fallback);
    if (result == EXIT_SUCCESS && handoff.signature && conntrack_drain(tracker)) {
        perror("FPE could not reconcile pending lifecycle events for TC restart state");
        result = EXIT_FAILURE;
    }
done:
    if (result == EXIT_SUCCESS && stopping && enforcer && handoff.signature &&
        enforcer_save_tc(enforcer, handoff.path, handoff.signature))
        perror("FPE could not save TC restart state");
    json_object_put(handoff_context);
    json_object_put(live.applied);
    if (enforcer_close(enforcer))
        result = EXIT_FAILURE;
    conntrack_close(tracker);
    native_evidence_close(live.evidence);
    native_query_close(live.query);
    native_dpi_close(live.dpi);
    native_profile_close(&dpi_profile);
    native_placement_close(placement);
    native_ring_close(&capture);
    policy_close(&policy);
    if (owner >= 0)
        close(owner);
    return result;
}
