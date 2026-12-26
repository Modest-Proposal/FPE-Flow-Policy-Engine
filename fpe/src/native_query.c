// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE

#include "native_query.h"
#include "native_dpi.h"
#include "native_runtime.h"
#include "enforce.h"
#ifdef FPE_NATIVE_PARALLEL
#include "native_parallel.h"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

enum { max_request = 224, client_usec = 500000, cursor_usec = 5000000, page_usec = 500000 };

enum { socket_path_limit = sizeof(((struct sockaddr_un *)0)->sun_path) };
struct native_query {
    int listener, client, directory;
    uint64_t client_deadline, cursor_deadline, cursor_serial;
    uint64_t requests, pages, errors, page_timeouts, send_failures;
    struct native_dpi *dpi;
#ifdef FPE_NATIVE_PARALLEL
    struct native_parallel *parallel;
    struct json_object *rows;
    int detail_owner;
#endif
    const char *device, *side;
    const char *name;
    char owner[socket_path_limit + sizeof(".owner")];
    struct stat bound, recorded;
    char instance[33], token[64];
    bool cursor_recent, cursor_projection;
};

static bool same_file(const struct stat *a, const struct stat *b)
{
    return a->st_ino && a->st_ino == b->st_ino && a->st_dev == b->st_dev;
}

static void remove_owned(int dir, const char *name, const struct stat *owned)
{
    struct stat info;
    if (!fstatat(dir, name, &info, AT_SYMLINK_NOFOLLOW) && same_file(owned, &info))
        unlinkat(dir, name, 0);
}

static int owner_record(char *record, size_t size, const struct stat *bound)
{
    return snprintf(record, size, "fpe-native-query-v1 %ju %ju\n",
                    (uintmax_t)bound->st_dev, (uintmax_t)bound->st_ino);
}

static int check_endpoint(int dir, const char *name, const char *owner, bool prepare)
{
    struct stat bound, info;
    bool present = !fstatat(dir, name, &bound, AT_SYMLINK_NOFOLLOW);
    if (!present && errno != ENOENT)
        return -1;
    mode_t smode = bound.st_mode & 0777;
    if (present && (!S_ISSOCK(bound.st_mode) || !native_runtime_owner(bound.st_uid) ||
                    (smode != 0600 && smode != 0660)))
        goto conflict;

    int fd = openat(dir, owner, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT && !present)
            return 0;
        goto conflict;
    }
    char record[96], expected[96];
    ssize_t size = -1;
    if (!fstat(fd, &info) && S_ISREG(info.st_mode) && native_runtime_owner(info.st_uid) &&
        (info.st_mode & 0777) == 0600 && info.st_nlink == 1)
        size = read(fd, record, sizeof(record) - 1);
    close(fd);
    if (size <= 0)
        goto conflict;
    record[size] = 0;
    if (present) {
        const int length = owner_record(expected, sizeof(expected), &bound);
        if (size != length || memcmp(record, expected, length))
            goto conflict;
    } else {
        uintmax_t device, inode;
        int end = 0;
        if (sscanf(record, "fpe-native-query-v1 %ju %ju%*1[\n]%n", &device, &inode, &end) != 2 ||
            end != size)
            goto conflict;
    }
    if (prepare) {
        if (present && unlinkat(dir, name, 0))
            return -1;
        if (unlinkat(dir, owner, 0))
            return -1;
    }
    return 0;
conflict:
    errno = EEXIST;
    return -1;
}

static int query_directory(const char *path, char *owner, size_t size, bool prepare)
{
    const char *name = strrchr(path, '/');
    if (!name || strlen(path) >= socket_path_limit) {
        errno = EINVAL;
        return -1;
    }
    snprintf(owner, size, "%s.owner", ++name);
    int dir = native_runtime_directory(path, prepare);
    if (dir < 0)
        return dir;
    if ((!prepare || !flock(dir, LOCK_EX | LOCK_NB)) &&
        !check_endpoint(dir, name, owner, prepare))
        return dir;
    int error = errno;
    close(dir);
    errno = error;
    return -1;
}

int native_query_check(const char *path)
{
    char owner[socket_path_limit + sizeof(".owner")];
    int dir = query_directory(path, owner, sizeof(owner), false);
    if (dir < 0 && dir != -2) {
        fprintf(stderr, "Invalid or unowned native flow socket %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (dir >= 0)
        close(dir);
    return 0;
}

static void close_client(struct native_query *query)
{
    if (query->client >= 0)
        close(query->client);
    query->client = -1;
}

void native_query_close(struct native_query *query)
{
    if (!query)
        return;
    if (query->dpi && query->token[0])
        native_dpi_cancel_page(query->dpi);
#ifdef FPE_NATIVE_PARALLEL
    json_object_put(query->rows);
#endif
    close_client(query);
    if (query->listener >= 0)
        close(query->listener);
    if (query->directory >= 0) {
        remove_owned(query->directory, query->name, &query->bound);
        remove_owned(query->directory, query->owner, &query->recorded);
        close(query->directory);
    }
    free(query);
}

static struct native_query *open_query(const char *path, const char *device, const char *side,
                                       struct native_dpi *dpi)
{
    struct native_query *query = calloc(1, sizeof(*query));
    if (!query)
        return NULL;
    query->listener = query->client = -1;
    query->dpi = dpi;
    query->device = device;
    query->side = side;
    query->directory = query_directory(path, query->owner, sizeof(query->owner), true);
    if (query->directory < 0)
        goto error;
    query->name = strrchr(path, '/') + 1;

    unsigned char nonce[16];
    if (getrandom(nonce, sizeof(nonce), GRND_NONBLOCK) != sizeof(nonce))
        goto error;
    for (size_t i = 0; i < sizeof(nonce); ++i)
        snprintf(query->instance + 2 * i, 3, "%02x", nonce[i]);

    query->listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (query->listener < 0)
        goto error;
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    if (strlen(path) >= sizeof(address.sun_path)) {
        errno = ENAMETOOLONG;
        goto error;
    }
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    mode_t mask = umask(0117);
    int status = bind(query->listener, (const struct sockaddr *)&address, sizeof(address));
    int bind_error = errno;
    umask(mask);
    if (status < 0) {
        errno = bind_error;
        goto error;
    }
    if (fstatat(query->directory, query->name, &query->bound, AT_SYMLINK_NOFOLLOW))
        goto error;
    int socket_path = openat(query->directory, query->name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (socket_path < 0)
        goto error;
    int changed = native_runtime_chown_socket(socket_path, &query->bound);
    close(socket_path);
    if (changed)
        goto error;
    int fd = openat(query->directory, query->owner, O_WRONLY | O_CLOEXEC | O_EXCL | O_CREAT, 0600);
    if (fd < 0)
        goto error;
    char record[96];
    const int length = owner_record(record, sizeof(record), &query->bound);
    bool saved = !fstat(fd, &query->recorded) && write(fd, record, length) == length &&
                 !native_runtime_chown(fd);
    if (close(fd) || !saved || listen(query->listener, 4))
        goto error;
    if (dpi)
        native_dpi_enable_queries(dpi);
    return query;
error:
    fprintf(stderr, "Open native flow socket %s: %s\n", path, strerror(errno));
    native_query_close(query);
    return NULL;
}

struct native_query *native_query_open(const char *path, const char *device, const char *side,
                                       struct native_dpi *dpi)
{
    return open_query(path, device, side, dpi);
}

#ifdef FPE_NATIVE_PARALLEL
bool native_query_waiting(const struct native_query *query)
{
    return query && query->rows;
}

void native_query_set_parallel(struct native_query *query, struct native_parallel *parallel)
{
    query->parallel = parallel;
}
#endif

static uint64_t monotonic_usec(void)
{
    struct timespec clock;
    if (clock_gettime(CLOCK_MONOTONIC, &clock))
        return 0;
    return (uint64_t)clock.tv_sec * 1000000 + clock.tv_nsec / 1000;
}

int native_query_timeout(const struct native_query *query, int maximum)
{
    if (!query || query->client < 0)
        return maximum;
    const uint64_t now = monotonic_usec();
    if (!now || now >= query->client_deadline)
        return 0;
    const uint64_t remaining = (query->client_deadline - now + 999) / 1000;
    return remaining < (uint64_t)maximum ? (int)remaining : maximum;
}

int native_query_fd(const struct native_query *query)
{
    if (!query)
        return -1;
    return query->client < 0 ? query->listener : query->client;
}

static void add_string(struct json_object *object, const char *key, const char *value)
{
    json_object_object_add(object, key, value ? json_object_new_string(value) : NULL);
}

static void add_number(struct json_object *object, const char *key, uint64_t value)
{
    json_object_object_add(object, key, json_object_new_uint64(value));
}

const char *native_query_outcome(int result, int requested_dscp)
{
    switch (result) {
    case 0: return "unchanged";
    case 1: return requested_dscp < 0 ? "withdrawn" : "applied";
    case 2: return "refreshed";
    case enforcement_preserved: return "preserved";
    case enforcement_capacity: return "capacity";
    case native_writer_stale: return "stale";
    default: return "unavailable";
    }
}

struct json_object *native_query_health(const struct native_query *query)
{
    if (!query)
        return NULL;
    struct json_object *status = json_object_new_object();
    if (status) {
        add_number(status, "requests", query->requests);
        add_number(status, "pages", query->pages);
        add_number(status, "errors", query->errors);
        add_number(status, "page_timeouts", query->page_timeouts);
        add_number(status, "send_failures", query->send_failures);
    }
    return status;
}

static struct json_object *decision_object(const struct native_flow_decision *decision)
{
    struct json_object *object = decision->evaluated ? json_object_new_object() : NULL;
    if (object) {
        add_string(object, "rule", decision->rule);
        add_string(object, "action", decision->unresolved ? "unresolved" :
                   decision->mirrored && !decision->rule ? "mirror" :
                   decision->requested_dscp >= 0 ? "mark" :
                   decision->rule ? "observe" : "no_match");
        json_object_object_add(object, "requested_dscp", decision->requested_dscp < 0 ? NULL :
                               json_object_new_int(decision->requested_dscp));
    }
    return object;
}

/* Projection v1. Keep these positional columns in sync with the LuCI decoder.
 * This is the list data only. Inspector metadata continues through get. */
int native_query_project(struct native_projection *projection, const struct native_flow_summary *flow,
                         int worker, const struct native_flow_decision *submitted)
{
    const struct native_dpi_event *event = &flow->event;
    const struct flow_tuple *tuple = &event->tuple;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN], id[32], birth[24];
    if (!inet_ntop(tuple->family, tuple->src, src, sizeof(src)) ||
        !inet_ntop(tuple->family, tuple->dst, dst, sizeof(dst)))
        return -1;
    if (worker < 0)
        snprintf(id, sizeof(id), "%" PRIu64, flow->id);
    else
        snprintf(id, sizeof(id), "%d:%" PRIu64, worker, flow->id);
    const bool confirmed = flow->identity == native_identity_confirmed;
    if (confirmed && flow->connection_started_ns)
        snprintf(birth, sizeof(birth), "%" PRIu64, flow->connection_started_ns);

    struct json_object *row = json_object_new_array_ext(27);
    if (!row)
        return -1;
    struct json_object *decision = submitted->unresolved ? NULL : decision_object(submitted);
    if (worker < 0 && decision)
        add_string(decision, "enforcement", native_query_outcome(submitted->result, submitted->requested_dscp));
    struct json_object *evaluation = worker >= 0 ? decision_object(flow->decision) : NULL;
#define ADD(value) json_object_array_add(row, (value))
#define NUMBER(value) ADD(json_object_new_uint64(value))
#define STRING(value) ADD((value) ? json_object_new_string(value) : NULL)
    ADD(json_object_new_string(id));
    ADD(json_object_new_string(src));
    ADD(json_object_new_string(dst));
    NUMBER(tuple->src_port);
    NUMBER(tuple->dst_port);
    NUMBER(tuple->protocol);
    NUMBER(tuple->family == AF_INET6 ? 6 : 4);
    ADD(event->vlan == UINT16_MAX ? NULL : json_object_new_int(event->vlan));
    NUMBER(event->first);
    NUMBER(flow->last_seen);
    ADD(confirmed ? json_object_new_uint64(event->connection_id) : NULL);
    ADD(confirmed ? json_object_new_boolean(flow->first_is_reply) : NULL);
    ADD(json_object_new_string(flow->label_kind ?
        native_dpi_kind_name((enum native_dpi_kind)(flow->label_kind - 1)) : "inspecting"));
    ADD(json_object_new_boolean(flow->inspection_complete));
    STRING(event->application);
    STRING(event->protocol);
    STRING(event->category);
    STRING(event->hostname);
    NUMBER(event->bytes[0]);
    NUMBER(event->bytes[1]);
    NUMBER(event->packets[0]);
    NUMBER(event->packets[1]);
    ADD(flow->observed_dscp[0] == native_dscp_unavailable ? NULL : json_object_new_int(flow->observed_dscp[0]));
    ADD(flow->observed_dscp[1] == native_dscp_unavailable ? NULL : json_object_new_int(flow->observed_dscp[1]));
    ADD(decision);
    if (worker >= 0 || flow->retire_reason != native_retire_none) {
        ADD(evaluation);
        ADD(confirmed && flow->connection_started_ns && worker >= 0 ? json_object_new_string(birth) : NULL);
    }
    if (flow->retire_reason != native_retire_none) {
        NUMBER(flow->ended_us);
        STRING(native_retire_reason_name(flow->retire_reason));
    }
#undef STRING
#undef NUMBER
#undef ADD

    size_t length = 0;
    const char *encoded = json_object_to_json_string_length(row, JSON_C_TO_STRING_PLAIN, &length);
    if (!encoded || length + 65 > native_projection_bytes) {
        json_object_put(row);
        return -1;
    }
    /* Reserve space for array separators and for writer outcomes attached by the coordinator. */
    if (projection->bytes + length + 65 > native_projection_bytes) {
        json_object_put(row);
        return native_flow_page_full;
    }
    if (json_object_array_add(projection->rows, row) < 0) {
        json_object_put(row);
        return -1;
    }
    projection->bytes += length + 65;
    return 0;
}

static int append_projection(void *context, const struct native_flow_summary *flow)
{
    return native_query_project(context, flow, -1, flow->decision);
}

int native_query_append(struct json_object *rows, const struct native_flow_summary *flow, int worker,
                        const struct native_flow_decision *submitted, bool detail)
{
    const struct native_dpi_event *event = &flow->event;
    const struct flow_tuple *tuple = &event->tuple;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN], id[32];
    if (!inet_ntop(tuple->family, tuple->src, src, sizeof(src)) ||
        !inet_ntop(tuple->family, tuple->dst, dst, sizeof(dst)))
        return -1;
    if (worker < 0)
        snprintf(id, sizeof(id), "%" PRIu64, flow->id);
    else
        snprintf(id, sizeof(id), "%d:%" PRIu64, worker, flow->id);
    struct json_object *row = json_object_new_object();
    if (!row)
        return -1;

    add_string(row, "id", id);
    add_string(row, "source_ip", src);
    add_string(row, "destination_ip", dst);
    add_number(row, "source_port", tuple->src_port);
    add_number(row, "destination_port", tuple->dst_port);
    add_number(row, "ip_protocol", tuple->protocol);
    add_number(row, "ip_family", tuple->family == AF_INET6 ? 6 : 4);
    json_object_object_add(row, "vlan", event->vlan == UINT16_MAX ? NULL : json_object_new_int(event->vlan));
    add_number(row, "first_seen_us", event->first);
    add_number(row, "last_seen_us", flow->last_seen);
    if (flow->retire_reason != native_retire_none) {
        add_number(row, "ended_us", flow->ended_us);
        add_string(row, "retire_reason", native_retire_reason_name(flow->retire_reason));
    }
    static const char *const identities[] = {
        [native_identity_unattempted] = "unattempted", [native_identity_pending] = "pending",
        [native_identity_unavailable] = "unavailable", [native_identity_confirmed] = "confirmed",
    };
    const bool confirmed = flow->identity == native_identity_confirmed;
    add_string(row, "identity", identities[flow->identity]);
    json_object_object_add(row, "conntrack_id", confirmed ?
                           json_object_new_uint64(event->connection_id) : NULL);
    add_string(row, "first_direction", confirmed ? (flow->first_is_reply ? "reply" : "original") : NULL);
    add_string(row, "classification", flow->label_kind ?
               native_dpi_kind_name((enum native_dpi_kind)(flow->label_kind - 1)) : "inspecting");
    json_object_object_add(row, "inspection_complete", json_object_new_boolean(flow->inspection_complete));
    add_string(row, "application", event->application);
    add_string(row, "protocol", event->protocol);
    add_string(row, "category", event->category);
    add_string(row, "hostname", event->hostname);
    add_number(row, "forward_payload_bytes", event->bytes[0]);
    add_number(row, "reverse_payload_bytes", event->bytes[1]);
    add_number(row, "forward_packets", event->packets[0]);
    add_number(row, "reverse_packets", event->packets[1]);
    json_object_object_add(row, "forward_dscp", flow->observed_dscp[0] == native_dscp_unavailable ?
                           NULL : json_object_new_int(flow->observed_dscp[0]));
    json_object_object_add(row, "reverse_dscp", flow->observed_dscp[1] == native_dscp_unavailable ?
                           NULL : json_object_new_int(flow->observed_dscp[1]));

    if (detail && event->format) {
        char buffer[128];
        add_string(row, "protocol_id", event->format(event, dpi_protocol_id, buffer, sizeof(buffer)));
        add_string(row, "confidence", event->format(event, dpi_confidence_name, buffer, sizeof(buffer)));
        add_string(row, "media", event->format(event, dpi_stream_content, buffer, sizeof(buffer)));
    }
    if (detail && confirmed && event->device_mac) {
        const uint8_t *mac = event->device_mac;
        char buffer[18];
        snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        add_string(row, "lan_mac", buffer);
    }

    struct json_object *object = submitted->unresolved ? NULL : decision_object(submitted);
    if (worker >= 0) {
        add_number(row, "worker", (unsigned)worker);
        char birth[24];
        const bool has_birth = confirmed && flow->connection_started_ns;
        if (has_birth)
            snprintf(birth, sizeof(birth), "%" PRIu64, flow->connection_started_ns);
        add_string(row, "conntrack_started_ns", has_birth ? birth : NULL);
        json_object_object_add(row, "evaluation", decision_object(flow->decision));
    } else if (object) {
        add_string(object, "enforcement", native_query_outcome(submitted->result, submitted->requested_dscp));
    } else if (detail && submitted->unresolved) {
        json_object_object_add(row, "evaluation", decision_object(submitted));
    }
    json_object_object_add(row, "decision", object);
    if (json_object_array_add(rows, row) < 0) {
        json_object_put(row);
        return -1;
    }
    return 0;
}

static int append_flow(void *context, const struct native_flow_summary *flow)
{
    return native_query_append(context, flow, -1, flow->decision, false);
}

static int append_detail(void *context, const struct native_flow_summary *flow)
{
    return native_query_append(context, flow, -1, flow->decision, true);
}

static void cancel_walk(struct native_query *query)
{
    query->token[0] = '\0';
    if (query->dpi)
        native_dpi_cancel_page(query->dpi);
}

static void reply(struct native_query *query, struct json_object *rows, int more, const char *error, bool detail)
{
    bool failed = error || more < 0;
    struct json_object *response = json_object_new_object();
    if (!response) {
        query->errors++;
        json_object_put(rows);
        if (!detail)
            cancel_walk(query);
        return;
    }
    if (failed) {
        json_object_put(rows);
        if (!detail && more < 0)
            cancel_walk(query);
        add_string(response, "error", error ? error : more == native_page_stale ? "stale_cursor" : "unavailable");
    } else {
        if (detail) {
            json_object_object_add(response, "flow", json_object_get(json_object_array_get_idx(rows, 0)));
            json_object_put(rows);
        } else {
            if (more)
                snprintf(query->token, sizeof(query->token), "%s-%" PRIu64,
                         query->instance, ++query->cursor_serial);
            json_object_object_add(response, "flows", rows);
            if (query->cursor_projection)
                add_number(response, "projection", 1);
            add_string(response, "cursor", more ? query->token : NULL);
        }
        add_string(response, "instance", query->instance);
        add_string(response, "device", query->device);
        add_string(response, "capture_side", query->side);
    }
    add_number(response, "version", 1);
    size_t length = 0;
    const char *body = json_object_to_json_string_length(response, JSON_C_TO_STRING_PLAIN, &length);
    if (length > native_query_bytes) {
        failed = true;
        if (!detail)
            cancel_walk(query);
        body = "{\"version\":1,\"error\":\"response_too_large\"}";
        length = strlen(body);
    }
    if (!body || send(query->client, body, length, MSG_DONTWAIT | MSG_NOSIGNAL) != (ssize_t)length) {
        query->send_failures++;
        failed = true;
        if (!detail)
            cancel_walk(query);
    }
    if (failed)
        query->errors++;
    else if (!detail)
        query->pages++;
    json_object_put(response);
}

static bool decimal(const char *token, uint64_t max, uint64_t *value)
{
    if (!token || !*token || token[strspn(token, "0123456789")])
        return false;
    errno = 0;
    *value = strtoull(token, NULL, 10);
    return !errno && *value <= max;
}

static bool detail_key(char *request, struct native_flow_key *key, const char **instance, int *owner)
{
    *instance = strsep(&request, " ");
    if (strlen(*instance) != 32 || strspn(*instance, "0123456789abcdef") != 32)
        return false;
    const char *id = strsep(&request, " ");
    if (!id)
        return false;
    *owner = -1;
    if (*id >= '0' && *id <= '7' && id[1] == ':') {
        *owner = *id - '0';
        id += 2;
    }
    if (!decimal(id, UINT64_MAX, &key->id) || *id == '0')
        return false;
    const char *src = strsep(&request, " "), *dst = strsep(&request, " ");
    if (!src || !dst)
        return false;
    key->tuple.family = strchr(src, ':') ? AF_INET6 : AF_INET;
    if (inet_pton(key->tuple.family, src, key->tuple.src) != 1 ||
        inet_pton(key->tuple.family, dst, key->tuple.dst) != 1)
        return false;
    uint64_t number;
    if (!decimal(strsep(&request, " "), UINT16_MAX, &number))
        return false;
    key->tuple.src_port = number;
    if (!decimal(strsep(&request, " "), UINT16_MAX, &number))
        return false;
    key->tuple.dst_port = number;
    if (!decimal(strsep(&request, " "), UINT8_MAX, &number) ||
        (number != IPPROTO_TCP && number != IPPROTO_UDP) || !request)
        return false;
    key->tuple.protocol = number;
    if (!strcmp(request, "-"))
        key->vlan = UINT16_MAX;
    else if (decimal(request, 4095, &number))
        key->vlan = number;
    else
        return false;
    return true;
}

static bool recent_enabled(const struct native_query *query)
{
#ifdef FPE_NATIVE_PARALLEL
    if (query->parallel)
        return native_parallel_recent_enabled(query->parallel);
#endif
    return native_dpi_recent_enabled(query->dpi);
}

static bool serve_detail(struct native_query *query, char *request, uint64_t now, bool recent)
{
    if (recent && !recent_enabled(query)) {
        reply(query, NULL, 0, "disabled", true);
        return false;
    }
    struct native_flow_key key = {0};
    const char *instance;
    int owner;
    if (!detail_key(request, &key, &instance, &owner)) {
        reply(query, NULL, 0, "bad_request", true);
        return false;
    }
    if (strcmp(instance, query->instance)) {
        reply(query, NULL, 0, "stale_instance", true);
        return false;
    }
    struct json_object *rows = json_object_new_array();
    int found = -1;
    if (rows) {
        found = 0;
        if (query->dpi)
            found = owner < 0 ? (recent ?
                native_dpi_recent_selected(query->dpi, &key, 0, append_detail, rows) :
                native_dpi_selected(query->dpi, &key, append_detail, rows)) : 0;
#ifdef FPE_NATIVE_PARALLEL
        else if (owner >= 0) {
            found = native_parallel_detail_feed(query->parallel, owner, &key, recent);
            if (found == native_page_wait) {
                query->rows = rows;
                query->detail_owner = owner;
                query->client_deadline = now + page_usec;
                return true;
            }
        }
#else
        (void)now;
#endif
    }
    reply(query, rows, found, found == 0 ? "flow_gone" : NULL, true);
    return false;
}

static bool serve_request(struct native_query *query, char *request, uint64_t now)
{
    if (!strncmp(request, "get ", 4))
        return serve_detail(query, request + 4, now, false);
    if (!strncmp(request, "get_recent ", 11))
        return serve_detail(query, request + 11, now, true);
    const bool project_active = !strcmp(request, "project");
    const bool project_recent = !strcmp(request, "project_recent");
    const bool start_active = project_active || !strcmp(request, "list");
    const bool start_recent = project_recent || !strcmp(request, "list_recent");
    const bool start = start_active || start_recent;
    if (query->token[0] && now >= query->cursor_deadline)
        cancel_walk(query);
    if (!start) {
        const char *error = strncmp(request, "next ", 5) ? "bad_request" :
            !query->token[0] || strcmp(request + 5, query->token) ? "stale_cursor" : NULL;
        if (error) {
            reply(query, NULL, 0, error, false);
            return false;
        }
    }
    const bool recent = start ? start_recent : query->cursor_recent;
    if (recent && !recent_enabled(query)) {
        reply(query, NULL, 0, "disabled", false);
        return false;
    }

    query->token[0] = '\0';
    if (start) {
        query->cursor_deadline = now + cursor_usec;
        query->cursor_recent = recent;
        query->cursor_projection = project_active || project_recent;
    }
    struct json_object *rows = json_object_new_array();
    int more = -1;
    if (rows) {
#ifdef FPE_NATIVE_PARALLEL
        if (query->parallel) {
            more = native_parallel_page_feed(query->parallel, start, recent, query->cursor_projection, rows);
            if (more == native_page_wait) {
                query->rows = rows;
                query->detail_owner = -1;
                query->client_deadline = now + page_usec;
                if (query->client_deadline > query->cursor_deadline)
                    query->client_deadline = query->cursor_deadline;
                return true;
            }
        } else
#endif
        if (query->cursor_projection) {
            struct native_projection projected = { .rows = rows };
            more = recent ?
                native_dpi_recent_page_limit(query->dpi, start, native_projection_rows, 0, append_projection, &projected) :
                native_dpi_page_limit(query->dpi, start, native_projection_rows, append_projection, &projected);
        } else
            more = recent ? native_dpi_recent_page(query->dpi, start, append_flow, rows) :
                native_dpi_page(query->dpi, start, append_flow, rows);
    }
    reply(query, rows, more, NULL, false);
    return false;
}

static bool peer_authorized(int fd)
{
    struct ucred peer;
    socklen_t length = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) || length != sizeof(peer))
        return false;
    if (peer.uid == 0 || peer.uid == geteuid())
        return true;
    const gid_t egid = getegid();
    if (!egid)
        return false;
    if (peer.gid == egid)
        return true;
#ifdef SO_PEERGROUPS
    gid_t stack_groups[64];
    socklen_t gsize = sizeof(stack_groups);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, stack_groups, &gsize) == 0) {
        const size_t count = gsize / sizeof(gid_t);
        for (size_t i = 0; i < count; ++i)
            if (stack_groups[i] == egid)
                return true;
    } else if (errno == ERANGE && gsize > sizeof(stack_groups) && gsize <= 1024 * sizeof(gid_t)) {
        gid_t *dyn = malloc(gsize);
        if (dyn) {
            bool ok = false;
            if (getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, dyn, &gsize) == 0) {
                const size_t count = gsize / sizeof(gid_t);
                for (size_t i = 0; i < count; ++i)
                    if (dyn[i] == egid) {
                        ok = true;
                        break;
                    }
            }
            free(dyn);
            if (ok)
                return true;
        }
    }
#endif
    return false;
}

void native_query_service_page(struct native_query *query, short events, bool page_ready)
{
    if (!query || (query->client < 0 && !(events & POLLIN)))
        return;
    const uint64_t now = monotonic_usec();
    if (!now) {
        close_client(query);
        return;
    }
#ifdef FPE_NATIVE_PARALLEL
    if (query->rows) {
        const bool detail = query->detail_owner >= 0;
        int more = -1;
        if (now >= query->client_deadline && !detail)
            query->page_timeouts++;
        if (!(events & (POLLHUP | POLLERR | POLLNVAL)) && now < query->client_deadline) {
            if (!page_ready)
                return;
            more = detail ? native_parallel_detail_collect(query->parallel, query->rows, query->detail_owner) :
                native_parallel_page_collect(query->parallel, query->rows);
            if (more == native_page_wait)
                return;
        }
        reply(query, query->rows, more, detail && more == 0 ? "flow_gone" : NULL, detail);
        query->rows = NULL;
        close_client(query);
        return;
    }
#else
    (void)page_ready;
#endif
    if (query->client < 0) {
        query->client = accept4(query->listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (query->client < 0)
            return;
        if (!peer_authorized(query->client)) {
            close_client(query);
            return;
        }
        query->client_deadline = now + client_usec;
    }
    if (now >= query->client_deadline) {
        close_client(query);
        return;
    }
    char request[max_request + 1];
    ssize_t size = recv(query->client, request, max_request, MSG_DONTWAIT | MSG_TRUNC);
    if (size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return;
    if (size > 0) {
        query->requests++;
        if (size > max_request || memchr(request, 0, (size_t)size))
            request[0] = '\0';
        else
            request[size] = '\0';
        if (serve_request(query, request, now))
            return;
    }
    close_client(query);
}

void native_query_service(struct native_query *query, short events)
{
    native_query_service_page(query, events, false);
}
