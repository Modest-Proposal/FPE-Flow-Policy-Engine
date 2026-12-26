// SPDX-License-Identifier: GPL-2.0-or-later
#define _POSIX_C_SOURCE 200809L

#include "enforce.h"
#include "native_runtime.h"
#include "tc_backend.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { ns_per_second = 1000000000, ns_per_ms = 1000000, tc_renewal_budget_ms = 25 };

struct slot {
    struct flow_tuple tuple;
    struct conntrack_result connection;
    uint32_t id;
    unsigned int dscp;
    uint64_t expires_ns;
    bool inherited, grace, restored;
    uint64_t preserve;
    struct slot *bucket_next, *older, *newer;
    struct slot *grace_previous, *grace_next;
};

enum { retained_buckets = 1024 };
struct retained_mark {
    struct flow_tuple endpoint;
    uint32_t id;
    unsigned int dscp;
    uint64_t until_ns;
    uint64_t preserve;
    bool conflict;
};

struct enforcer {
    struct tc_backend *tc;
    bool strict_wash, dscp_mirror;
    size_t capacity, active, peak, provisional;
    unsigned int ttl;
    unsigned long expired, write_errors;
    uint64_t next_tc_renew_ns;
    struct slot *first, *last;
    struct slot *first_grace, *last_grace;
    struct retained_mark retained[retained_buckets];
    struct retained_mark retained_exact[retained_buckets];
    struct slot *buckets[];
};

struct enforcer *enforcer_open_tc(const char *object, const char *wan, const struct tc_interfaces *interfaces,
                                  const char *download,
                                  unsigned int capacity, unsigned int ttl, bool require_all)
{
    struct enforcer *e = calloc(1, sizeof(*e) + capacity * sizeof(e->buckets[0]));
    if (!e)
        return NULL;
    e->strict_wash = interfaces && interfaces->strict_wash;
    e->dscp_mirror = interfaces && interfaces->dscp_mirror && !e->strict_wash;
    e->tc = tc_backend_open(object, wan, interfaces, download, capacity, require_all);
    if (!e->tc) {
        perror("FPE TC BPF startup");
        free(e);
        return NULL;
    }
    e->capacity = capacity;
    e->ttl = ttl > tc_max_mark_ttl ? tc_max_mark_ttl : ttl;
    return e;
}

bool enforcer_ready(const struct enforcer *e)
{
    return !e || !e->tc || tc_backend_ready(e->tc);
}

struct json_object *enforcer_tc_metrics(const struct enforcer *e, bool detailed)
{
    return e && e->tc ? tc_backend_metrics(e->tc, detailed) : NULL;
}

static bool same_tuple(const struct flow_tuple *a, const struct flow_tuple *b)
{
    return a->family == b->family && a->protocol == b->protocol &&
           a->src_port == b->src_port && a->dst_port == b->dst_port &&
           !memcmp(a->src, b->src, sizeof(a->src)) &&
           !memcmp(a->dst, b->dst, sizeof(a->dst));
}

static struct slot **find_slot(struct enforcer *e, const struct flow_tuple *tuple)
{
    uint32_t hash = (uint32_t)tuple->family * 31 + tuple->protocol;
    hash = (hash ^ tuple->src_port) * 16777619u;
    hash = (hash ^ tuple->dst_port) * 16777619u;
    for (size_t i = 0; i < sizeof(tuple->src); ++i) {
        hash = (hash ^ tuple->src[i]) * 16777619u;
        hash = (hash ^ tuple->dst[i]) * 16777619u;
    }
    struct slot **entry = &e->buckets[hash % e->capacity];
    while (*entry && !same_tuple(tuple, &(*entry)->tuple))
        entry = &(*entry)->bucket_next;
    return entry;
}

static void unlink_expiry(struct enforcer *e, struct slot *slot)
{
    if (slot->older)
        slot->older->newer = slot->newer;
    else
        e->first = slot->newer;
    if (slot->newer)
        slot->newer->older = slot->older;
    else
        e->last = slot->older;
}

static uint64_t monotonic_ns(struct timespec time)
{
    return (uint64_t)time.tv_sec * ns_per_second + time.tv_nsec;
}

static void append_expiry(struct enforcer *e, struct slot *slot, uint64_t expires_ns)
{
    slot->expires_ns = expires_ns;
    struct slot *older = e->last;
    while (older && older->expires_ns > expires_ns)
        older = older->older;
    slot->older = older;
    slot->newer = older ? older->newer : e->first;
    if (older)
        older->newer = slot;
    else
        e->first = slot;
    if (slot->newer)
        slot->newer->older = slot;
    else
        e->last = slot;
}

static void unlink_grace(struct enforcer *e, struct slot *slot)
{
    if (!slot->grace)
        return;
    if (slot->grace_previous)
        slot->grace_previous->grace_next = slot->grace_next;
    else
        e->first_grace = slot->grace_next;
    if (slot->grace_next)
        slot->grace_next->grace_previous = slot->grace_previous;
    else
        e->last_grace = slot->grace_previous;
    slot->grace_previous = slot->grace_next = NULL;
    slot->grace = false;
    --e->provisional;
}

static void remove_slot(struct enforcer *e, struct slot **entry)
{
    struct slot *slot = *entry;
    *entry = slot->bucket_next;
    unlink_expiry(e, slot);
    unlink_grace(e, slot);
    free(slot);
    --e->active;
}

static int withdraw_slot(struct enforcer *e, const struct slot *slot)
{
    if (slot->grace)
        return tc_backend_retain(e->tc, &slot->connection, 0);
    return tc_backend_write(e->tc, &slot->connection, 0, 0, 0);
}

static void sweep(struct enforcer *e, uint64_t now_ns)
{
    while (e->first && e->first->expires_ns <= now_ns) {
        if (e->tc && withdraw_slot(e, e->first))
            ++e->write_errors;
        remove_slot(e, find_slot(e, &e->first->tuple));
        ++e->expired;
    }
}

void enforcer_sweep(struct enforcer *e)
{
    struct timespec now;
    if (e && e->first && !clock_gettime(CLOCK_MONOTONIC, &now))
        sweep(e, monotonic_ns(now));
}

/* Local, one-shot handoff. The format is scoped to this daemon ABI and boot. */
struct restart_verdict {
    struct flow_tuple original, response;
    uint64_t expires_ns, preserve, started_ns;
    uint32_t id;
    uint8_t dscp, nat;
};

struct json_object *enforcer_restart_context(struct json_object *policy_document, struct json_object *native,
                                             int argc, char **argv)
{
    struct stat namespace;
    char boot_id[64];
    FILE *boot = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (!boot)
        return NULL;
    bool read_boot = fgets(boot_id, sizeof(boot_id), boot) != NULL;
    fclose(boot);
    if (!read_boot || stat("/proc/self/ns/net", &namespace))
        return NULL;
    struct json_object *context = json_object_new_array();
    if (!context)
        return NULL;
    json_object_array_add(context, json_object_new_string("fpe-native-tc-handoff-v2"));
    json_object_array_add(context, json_object_new_string(boot_id));
    json_object_array_add(context, json_object_new_uint64(namespace.st_ino));
    json_object_array_add(context, json_object_new_uint64(sizeof(struct restart_verdict)));
#ifdef FPE_SOURCE_REVISION
    json_object_array_add(context, json_object_new_string(FPE_SOURCE_REVISION));
#else
    json_object_array_add(context, json_object_new_string(""));
#endif
    json_object_array_add(context, json_object_get(native));
    for (int i = 1; i < argc; ++i)
        json_object_array_add(context, json_object_new_string(argv[i]));
    if (policy_document)
        json_object_array_add(context, json_object_get(policy_document));
    return context;
}

static uint8_t nat_flags(const struct conntrack_result *connection)
{
    return connection->source_nat | (connection->destination_nat << 1);
}

int enforcer_save_tc(struct enforcer *e, const char *path, const char *context)
{
    char pending[4096];
    int len = snprintf(pending, sizeof(pending), "%s.XXXXXX", path);
    if (len < 0 || (size_t)len >= sizeof(pending))
        return -1;
    int fd = mkstemp(pending);
    if (fd < 0)
        return -1;
    FILE *file = fdopen(fd, "wb");
    if (!file) {
        close(fd);
        unlink(pending);
        return -1;
    }
    enforcer_sweep(e);
    size_t context_size = strlen(context) + 1;
    bool ok = fwrite(context, 1, context_size, file) == context_size;
    size_t missing_timestamp = 0;
    for (const struct slot *slot = e->first; ok && slot; slot = slot->newer) {
        if (slot->inherited || !slot->connection.confirmed)
            continue;
        /* A replacement can reuse the same tuple and kernel conntrack ID. */
        if (!slot->connection.started_ns) {
            ++missing_timestamp;
            continue;
        }
        struct restart_verdict saved;
        memset(&saved, 0, sizeof(saved));
        saved.original = slot->tuple;
        saved.response = slot->connection.response;
        saved.expires_ns = slot->expires_ns;
        saved.preserve = slot->preserve;
        saved.started_ns = slot->connection.started_ns;
        saved.id = slot->id;
        saved.dscp = slot->dscp;
        saved.nat = nat_flags(&slot->connection);
        ok = fwrite(&saved, sizeof(saved), 1, file) == 1;
    }
    int closed = fclose(file);
    if (ok && !closed && !rename(pending, path)) {
        if (missing_timestamp)
            fprintf(stderr, "FPE omitted %zu TC verdicts without a conntrack birth timestamp\n", missing_timestamp);
        return 0;
    }
    unlink(pending);
    return -1;
}

int enforcer_restore_tc(struct enforcer *e, struct conntrack *tracker,
                        const char *path, const char *context)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode) || !native_runtime_owner(info.st_uid) ||
        info.st_nlink != 1 || (info.st_mode & 077) || unlink(path)) {
        close(fd);
        return -1;
    }
    size_t context_size = context ? strlen(context) + 1 : 0;
    if (!context_size || info.st_size < (off_t)context_size ||
        (info.st_size - (off_t)context_size) % sizeof(struct restart_verdict) ||
        (info.st_size - (off_t)context_size) / sizeof(struct restart_verdict) > e->capacity) {
        close(fd);
        return 0;
    }
    FILE *file = fdopen(fd, "rb");
    if (!file) {
        close(fd);
        return -1;
    }
    char *saved_context = malloc(context_size);
    bool matches = saved_context && fread(saved_context, 1, context_size, file) == context_size &&
        !memcmp(saved_context, context, context_size);
    free(saved_context);
    int restored = 0;
    struct restart_verdict saved;
    struct timespec clock;
    while (matches && fread(&saved, sizeof(saved), 1, file) == 1) {
        const bool valid_saved_dscp = saved.dscp <= 63 ||
            ((e->strict_wash || e->dscp_mirror) && saved.dscp == tc_observe) ||
            (e->dscp_mirror && (saved.dscp & tc_mirror_flag) && (saved.dscp & 63u) > 0);
        if (!saved.started_ns || !valid_saved_dscp ||
            (saved.original.family != AF_INET && saved.original.family != AF_INET6) ||
            (saved.original.protocol != IPPROTO_TCP && saved.original.protocol != IPPROTO_UDP) ||
            clock_gettime(CLOCK_MONOTONIC, &clock) || saved.expires_ns <= monotonic_ns(clock) ||
            saved.expires_ns - monotonic_ns(clock) > (uint64_t)e->ttl * ns_per_second)
            continue;
        struct conntrack_result current;
        if (conntrack_find(tracker, &saved.original, &current) != 1 || !current.confirmed ||
            current.id != saved.id || current.started_ns != saved.started_ns ||
            !same_tuple(&current.original, &saved.original) ||
            !same_tuple(&current.response, &saved.response) || nat_flags(&current) != saved.nat ||
            clock_gettime(CLOCK_MONOTONIC, &clock) || saved.expires_ns <= monotonic_ns(clock))
            continue;
        struct slot **entry = find_slot(e, &saved.original);
        if (*entry)
            continue;
        struct slot *slot = calloc(1, sizeof(*slot));
        if (!slot)
            break;
        if (tc_backend_write(e->tc, &current, saved.expires_ns, saved.dscp, saved.preserve)) {
            free(slot);
            ++e->write_errors;
            continue;
        }
        *slot = (struct slot) {
            .tuple = saved.original, .connection = current, .id = saved.id,
            .dscp = saved.dscp, .preserve = saved.preserve, .restored = true,
        };
        *entry = slot;
        append_expiry(e, slot, saved.expires_ns);
        ++restored;
        if (++e->active > e->peak)
            e->peak = e->active;
    }
    fclose(file);
    return restored;
}

int enforcer_resume_tc(struct enforcer *e, struct conntrack *tracker, struct enforcer_handoff *handoff)
{
    if (!handoff->path)
        return 0;
    int restored = enforcer_restore_tc(e, tracker, handoff->path, handoff->signature);
    if (restored < 0) {
        fputs("FPE could not consume TC restart state\n", stderr);
        /* Leave an unsafe pathname untouched, including at shutdown. */
        handoff->signature = NULL;
    } else if (restored) {
        fprintf(stderr, "FPE restored %d confirmed TC verdicts\n", restored);
    }
    return conntrack_drain(tracker);
}

int enforcer_renew_tc(struct enforcer *e, struct conntrack *tracker, struct timespec now)
{
    const uint64_t start_ns = monotonic_ns(now);
    if (!e || !e->tc || !e->first || start_ns < e->next_tc_renew_ns)
        return 0;
    e->next_tc_renew_ns = start_ns + tc_maintenance_interval_ms * ns_per_ms;
    const uint64_t lease_ns = (uint64_t)e->ttl * ns_per_second;
    const uint64_t renew_before = start_ns + lease_ns / 2;
    const uint64_t budget_until = start_ns + tc_renewal_budget_ms * ns_per_ms;
    sweep(e, start_ns);
    uint64_t now_ns = start_ns;
    for (struct slot *slot = e->first, *next;
         slot && slot->expires_ns <= renew_before && now_ns < budget_until; slot = next) {
        next = slot->newer;
        if (slot->inherited)
            continue;
        struct conntrack_result current;
        int found = conntrack_find(tracker, &slot->tuple, &current);
        if (found < 0)
            return -1;
        if (clock_gettime(CLOCK_MONOTONIC, &now))
            return -1;
        now_ns = monotonic_ns(now);
        if (!found || !current.confirmed || current.id != slot->id || !same_tuple(&current.original, &slot->tuple) ||
            !same_tuple(&current.response, &slot->connection.response) ||
            current.source_nat != slot->connection.source_nat ||
            current.destination_nat != slot->connection.destination_nat ||
#ifdef FPE_NATIVE_DPI
            (slot->connection.started_ns && current.started_ns != slot->connection.started_ns) ||
#endif
            slot->expires_ns <= now_ns) {
            if (withdraw_slot(e, slot))
                return -1;
            remove_slot(e, find_slot(e, &slot->tuple));
            ++e->expired;
            continue;
        }
        uint64_t expires_ns = now_ns + lease_ns;
        if (tc_backend_write(e->tc, &slot->connection, expires_ns, slot->dscp, slot->preserve))
            return -1;
        unlink_expiry(e, slot);
        append_expiry(e, slot, expires_ns);
    }
    return 0;
}

static struct retained_mark *retained_slot(struct retained_mark *marks,
                                           const struct flow_tuple *endpoint)
{
    uint32_t hash = (uint32_t)endpoint->family * 31 + endpoint->protocol;
    hash = (hash ^ endpoint->src_port) * 16777619u;
    hash = (hash ^ endpoint->dst_port) * 16777619u;
    for (size_t i = 0; i < sizeof(endpoint->src); i++) {
        hash = (hash ^ endpoint->src[i]) * 16777619u;
        hash = (hash ^ endpoint->dst[i]) * 16777619u;
    }
    return &marks[hash % retained_buckets];
}

static void remember_mark(struct retained_mark *seed, const struct flow_tuple *endpoint,
                          const struct conntrack_result *connection, unsigned int dscp,
                          uint64_t preserve, uint64_t now_ns, unsigned int ttl)
{
    bool conflict = seed->until_ns > now_ns && same_tuple(&seed->endpoint, endpoint) &&
        (seed->conflict || (seed->id != connection->id && seed->dscp != dscp));
    *seed = (struct retained_mark) {
        .endpoint = *endpoint, .id = connection->id, .dscp = dscp,
        .until_ns = now_ns + (uint64_t)ttl * ns_per_second,
        .preserve = preserve, .conflict = conflict,
    };
}

static bool can_inherit(const struct retained_mark *seed, const struct flow_tuple *endpoint,
                        uint32_t id, uint64_t now_ns)
{
    return seed->until_ns > now_ns && seed->id != id && !seed->conflict &&
           same_tuple(&seed->endpoint, endpoint);
}

int enforcer_connection_destroyed(struct enforcer *e, const struct conntrack_result *notice)
{
    const struct flow_tuple *tuple = &notice->original;
    struct slot **entry = find_slot(e, tuple);
    struct slot *slot = *entry;
    if (!slot || slot->id != notice->id || slot->grace ||
        (notice->response.family && slot->connection.response.family &&
         !same_tuple(&slot->connection.response, &notice->response))) {
        if (e->dscp_mirror && e->tc)
            tc_backend_forget_mirror(e->tc, notice);
        return 0;
    }
#ifdef FPE_NATIVE_DPI
    if (slot->connection.started_ns && notice->started_ns && slot->connection.started_ns != notice->started_ns) {
        if (e->dscp_mirror && e->tc)
            tc_backend_forget_mirror(e->tc, notice);
        return 0;
    }
#endif

    struct retained_mark *seed = retained_slot(e->retained_exact, tuple);
    const bool owns_seed = seed->id == notice->id && same_tuple(&seed->endpoint, tuple);
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return -1;
    const uint64_t now_ns = monotonic_ns(now);
    if (e->tc && !slot->inherited && owns_seed && !seed->conflict &&
        slot->expires_ns > now_ns && seed->until_ns > now_ns) {
        int retained = tc_backend_retain(e->tc, &slot->connection, seed->until_ns);
        if (retained > 0) {
            unlink_expiry(e, slot);
            append_expiry(e, slot, seed->until_ns);
            slot->inherited = slot->grace = true;
            slot->grace_previous = e->last_grace;
            if (e->last_grace)
                e->last_grace->grace_next = slot;
            else
                e->first_grace = slot;
            e->last_grace = slot;
            ++e->provisional;
            return 0;
        }
        remove_slot(e, entry);
        if (retained < 0)
            ++e->write_errors;
        return retained;
    }
    const struct conntrack_result connection = slot->connection;
    return enforcer_apply(e, &connection, finished, false, 0, 0, false, 0);
}

int enforcer_apply(struct enforcer *e, const struct conntrack_result *connection,
                   enum enforcement_event event, bool match, unsigned int dscp,
                   uint64_t preserve, bool retain, unsigned int retain_seconds)
{
    struct timespec timestamp;
    if (clock_gettime(CLOCK_MONOTONIC, &timestamp))
        return -1;
    const uint64_t now_ns = monotonic_ns(timestamp);
    sweep(e, now_ns);
    const struct flow_tuple *tuple = &connection->original;
    struct slot **entry = find_slot(e, tuple);
    struct slot *slot = *entry;
    const bool same_flow = slot && slot->id == connection->id &&
        same_tuple(&slot->connection.response, &connection->response) &&
        nat_flags(&slot->connection) == nat_flags(connection)
#ifdef FPE_NATIVE_DPI
        && (!slot->connection.started_ns || slot->connection.started_ns == connection->started_ns)
#endif
        ;
    /* Observe is a live exemption in strict-wash or mirror mode. Never inherit it. */
    if (event == classification_observe) {
        event = classification;
        match = e->strict_wash || e->dscp_mirror;
        dscp = tc_observe;
        retain = false;
    }
    if (event == classification_mirror || event == classification_mirror_fallback) {
        /* Passive mirror observations never override explicit rules; conclusive
         * mirror fallback after a definitive no-match replaces them (#306). */
        const unsigned int raw_dscp = dscp & 63u;
        if (!e->dscp_mirror || !raw_dscp || (dscp & ~(63u | (unsigned int)tc_mirror_reply_flag)))
            return 0;
        if (event == classification_mirror && same_flow && !(slot->dscp & tc_mirror_flag))
            return enforcement_preserved;
        event = classification;
        match = true;
        dscp = raw_dscp | (dscp & (unsigned int)tc_mirror_reply_flag) | tc_mirror_flag;
        preserve = ~UINT64_C(1);
        retain = false;
    }
    if (event == classification_unresolved) {
        /* Midstream inspection after restart supplied no new verdict. */
        if (same_flow && slot->restored)
            return 0;
        event = classification;
    }
    const bool reconnect = event == new_flow;
    if (reconnect ? same_flow || (slot && slot->grace) : event != classification && !same_flow)
        return 0;

    struct flow_tuple endpoint = *tuple;
    endpoint.src_port = 0;
    struct retained_mark *legacy = NULL, *exact = NULL;
    if (reconnect || event == classification) {
        legacy = retained_slot(e->retained, &endpoint);
        exact = retained_slot(e->retained_exact, tuple);
    }
    struct retained_mark *seed = NULL;
    const struct flow_tuple *seed_key = retain_seconds ? tuple : &endpoint;
    bool inherited = false;
    unsigned int ttl = e->ttl;
    if (reconnect) {
        if (!can_inherit(legacy, &endpoint, connection->id, now_ns))
            return 0;
        seed = legacy;
        match = inherited = true;
        dscp = seed->dscp;
        preserve = seed->preserve;
        ttl = (unsigned int)((seed->until_ns - now_ns + ns_per_second - 1) / ns_per_second);
        if (ttl > e->ttl)
            ttl = e->ttl;
    }
    if (event == classification && retain)
        seed = retain_seconds ? exact : legacy;
    if (event == classification) {
        if ((!match || seed != exact || exact->id != connection->id) &&
            same_tuple(&exact->endpoint, tuple))
            exact->until_ns = 0;
        if ((!match || seed != legacy) && legacy->id == connection->id &&
            same_tuple(&legacy->endpoint, &endpoint))
            legacy->until_ns = 0;
    }
    if (event == activity) {
        if (slot->inherited) return 0;
        match = true;
        dscp = slot->dscp;
        preserve = slot->preserve;
    }
    const bool refresh = same_flow && match && slot->dscp == dscp &&
                         slot->preserve == preserve && !slot->inherited;
    if (seed && event == classification && match && refresh) {
        remember_mark(seed, seed_key, connection, dscp, preserve, now_ns,
                      retain_seconds ? retain_seconds : e->ttl);
    }
    const uint64_t refresh_due = now_ns + (uint64_t)e->ttl * ns_per_second / 2;
    if (refresh && slot->expires_ns > refresh_due) {
        if (event == classification)
            slot->restored = false;
        return 0;
    }
    if (!slot && !match)
        return 0;
    if (!slot && e->active >= e->capacity) {
        struct slot *oldest = e->first_grace;
        if (inherited || !oldest)
            return enforcement_capacity;
        if (withdraw_slot(e, oldest)) {
            ++e->write_errors;
            return -1;
        }
        remove_slot(e, find_slot(e, &oldest->tuple));
        entry = find_slot(e, tuple);
    }

    struct slot *new_slot = !slot && match ? calloc(1, sizeof(*new_slot)) : NULL;
    if (!slot && match && !new_slot)
        return -1;
    uint64_t expires_ns = now_ns + (uint64_t)ttl * ns_per_second;
    if (inherited && expires_ns > seed->until_ns)
        expires_ns = seed->until_ns;
    int write_result;
    bool withdrew = false;
    const bool replace_grace = slot && slot->grace && match && slot->id != connection->id;
    if (slot && (!same_flow || !match) && !replace_grace) {
        write_result = withdraw_slot(e, slot);
        withdrew = (write_result == 0);
    } else {
        write_result = 0;
    }
    if (!write_result && match)
        write_result = tc_backend_write(e->tc, connection, expires_ns, dscp, preserve);
    if (replace_grace) {
        const int saved_errno = errno;
        const int removed = withdraw_slot(e, slot);
        if (write_result)
            errno = saved_errno;
        else if (removed) {
            const int remove_errno = errno;
            (void)tc_backend_write(e->tc, connection, 0, 0, 0);
            errno = remove_errno;
            write_result = removed;
        }
    }
    if (write_result) {
        ++e->write_errors;
        if (!(e->write_errors & (e->write_errors - 1)))
            fprintf(stderr, "FPE verdict write: %s\n", strerror(errno));
        free(new_slot);
        if (slot && withdrew)
            remove_slot(e, entry);
        return -1;
    }
    if (!match) {
        remove_slot(e, entry);
        return 1;
    }

    if (slot) {
        unlink_grace(e, slot);
        unlink_expiry(e, slot);
    } else {
        slot = *entry = new_slot;
        slot->tuple = *tuple;
        if (++e->active > e->peak)
            e->peak = e->active;
    }
    slot->id = connection->id;
    slot->connection = *connection;
    slot->dscp = dscp;
    slot->preserve = preserve;
    slot->inherited = inherited;
    slot->restored = false;
    if (seed && event == classification) {
        remember_mark(seed, seed_key, connection, dscp, preserve, now_ns,
                      retain_seconds ? retain_seconds : e->ttl);
    }
    append_expiry(e, slot, expires_ns);
    return inherited ? enforcement_inherited : refresh ? 2 : 1;
}

struct mark_cache_stats enforcer_stats(const struct enforcer *e)
{
    return (struct mark_cache_stats) {
        e->active, e->peak, e->capacity, e->provisional, e->expired, e->write_errors
    };
}

int enforcer_close(struct enforcer *e)
{
    if (!e)
        return 0;
    tc_backend_close(e->tc);
    while (e->first)
        remove_slot(e, find_slot(e, &e->first->tuple));
    free(e);
    return 0;
}
