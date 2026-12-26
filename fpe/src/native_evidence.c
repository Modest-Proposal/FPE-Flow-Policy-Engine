// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE

#include "native_evidence.h"
#include "native_runtime.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    evidence_ring_capacity = 1024,
    evidence_drain_batch = 64,
    evidence_footer_reserve = 320,
    evidence_resume_reserve = 512,
    evidence_min_free_kb = 16384,
    evidence_mem_check_interval_s = 30,
    evidence_max_cap_bytes = 64 * 1024 * 1024,
    evidence_min_cap_bytes = 4096,
    evidence_max_json_bytes = 4096,
    evidence_max_segment = 1000000,
    evidence_name_bytes = 64,
    evidence_host_bytes = 128,
    evidence_rule_bytes = 96,
    evidence_outcome_bytes = 24,
};

enum evidence_mode { evidence_mode_reduced = 0, evidence_mode_detailed = 1 };
enum evidence_record_kind { evidence_rec_flow = 0, evidence_rec_enforcement = 1 };

struct evidence_record {
    enum evidence_record_kind kind;
    uint64_t session_gen;
    int64_t mono_sec;
    unsigned worker;
    uint64_t epoch;
    uint64_t flow_id;
    uint64_t submission;
    enum native_dpi_kind phase;
    enum native_identity_state identity;
    enum native_retire_reason retire_reason;
    enum native_evidence_eval evaluation;
    struct flow_tuple tuple;
    uint16_t vlan;
    unsigned confidence;
    uint64_t packets[2];
    uint64_t bytes[2];
    uint8_t observed_dscp[2];
    bool observed_dscp_lifetime;
    int requested_dscp;
    bool submitted;
    bool truncated;
    char protocol[evidence_name_bytes];
    char application[evidence_name_bytes];
    char category[evidence_name_bytes];
    char hostname[evidence_host_bytes];
    char rule[evidence_rule_bytes];
    char outcome[evidence_outcome_bytes];
};

struct evidence_impl {
    struct native_evidence pub;
    int dirfd;
    int inotify_fd;
    int watch_fd;
    int wake_fd;
    int shutdown_fd;
    pthread_mutex_t lock;
    pthread_t thread;
    bool thread_started;

    /* Per-session state owned by evidence_thread; ring/counters protected by lock while active. */
    struct evidence_record *ring;
    unsigned ring_capacity;
    unsigned ring_head;
    unsigned ring_tail;
    unsigned ring_count;
    bool ring_active;
    uint64_t session_gen;
    uint64_t next_gen;
    uint64_t dropped_full;
    uint64_t dropped_late;
    struct {
        atomic_uint_least64_t gen;
        atomic_uint_least64_t count;
    } contended[4];

    bool session_open;
    char session_id[33];
    char last_session_id[33];
    unsigned segment;
    unsigned last_handled_segment;
    int64_t last_attempt;
    int64_t last_failed_attempt;
    enum evidence_mode mode;
    int64_t started_mono;
    int64_t duration_s;
    int64_t expires_mono;
    int64_t next_mem_check;
    int64_t last_status;
    bool has_expires;
    uint64_t raw_cap_bytes;
    uint64_t cap_bytes;
    uint64_t records;
    uint64_t bytes;
    uint64_t truncated_records;
    uint64_t prior_dropped_queue;
    uint64_t prior_discarded_queued;
    bool has_completed;
    unsigned completed_segment;
    uint64_t completed_bytes;
    uint64_t completed_records;
    uint64_t completed_dq;
    uint64_t completed_disc;
    uint64_t completed_trunc;
    char completed_reason[24];
    int log_fd;
};

static int64_t mono_seconds(void)
{
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC, &ts) == 0 ? (int64_t)ts.tv_sec : 0;
}

static bool copy_text(char *dst, size_t size, const char *src)
{
    if (!size)
        return false;
    if (!src || !*src) {
        dst[0] = '\0';
        return false;
    }
    size_t len = strlen(src);
    bool trunc = len >= size;
    size_t n = trunc ? size - 1 : len;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return trunc;
}

static bool valid_session_id(const char *id)
{
    if (!id || strlen(id) != 32)
        return false;
    for (unsigned i = 0; i < 32; ++i) {
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f')))
            return false;
    }
    return true;
}

static long memory_available_kb(void)
{
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f)
        return -1;
    char line[128];
    long kb = -1;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "MemAvailable: %ld kB", &kb) == 1)
            break;
    }
    fclose(f);
    return kb;
}

static bool write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        off += (size_t)n;
    }
    return true;
}

/* Open a private regular file safely: no symlinks, no FIFO blocking, owner UID, no hardlinks, not group/world writable. */
static struct json_object *read_json_safe(int dirfd, const char *name)
{
    int fd = openat(dirfd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_uid != geteuid() && (st.st_uid != 0 || strcmp(name, "request.json"))) ||
        (st.st_mode & 0022) != 0 || st.st_nlink != 1 || st.st_size < 0 ||
        st.st_size > evidence_max_json_bytes) {
        close(fd);
        return NULL;
    }
    char buf[evidence_max_json_bytes + 2];
    size_t total = 0;
    while (total < evidence_max_json_bytes + 1) {
        ssize_t n = read(fd, buf + total, (evidence_max_json_bytes + 1) - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return NULL;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);
    if (total == 0 || total > evidence_max_json_bytes)
        return NULL;
    buf[total] = '\0';
    struct json_object *obj = json_tokener_parse(buf);
    if (!obj || !json_object_is_type(obj, json_type_object)) {
        json_object_put(obj);
        return NULL;
    }
    return obj;
}

static bool write_json_atomic(int dirfd, const char *name, struct json_object *obj)
{
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%s.next", name);
    const char *text = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN);
    if (!text)
        return false;
    unlinkat(dirfd, tmp, 0);
    int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    bool ok = write_all(fd, text, strlen(text)) && write_all(fd, "\n", 1);
    if (close(fd) != 0)
        ok = false;
    if (ok && renameat(dirfd, tmp, dirfd, name) == 0)
        return true;
    unlinkat(dirfd, tmp, 0);
    return false;
}

static const char *mode_name(enum evidence_mode mode)
{
    return mode == evidence_mode_detailed ? "detailed" : "reduced";
}

static const char *identity_name(enum native_identity_state state)
{
    switch (state) {
    case native_identity_unattempted: return "unattempted";
    case native_identity_pending: return "pending";
    case native_identity_unavailable: return "unavailable";
    case native_identity_confirmed: return "confirmed";
    default: return "unknown";
    }
}

static const char *eval_name(enum native_evidence_eval eval)
{
    switch (eval) {
    case evidence_eval_none: return "not_evaluated";
    case evidence_eval_matched: return "matched";
    case evidence_eval_observe: return "observe";
    case evidence_eval_unmatched: return "unmatched";
    case evidence_eval_unresolved: return "unresolved";
    case evidence_eval_unchanged: return "unchanged";
    default: return "not_evaluated";
    }
}

static const char *transport_name(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_TCP: return "tcp";
    case IPPROTO_UDP: return "udp";
    case IPPROTO_ICMP: return "icmp";
    case IPPROTO_ICMPV6: return "icmpv6";
    case IPPROTO_SCTP: return "sctp";
    default: return "other";
    }
}

static void add_str_or_null(struct json_object *obj, const char *key, const char *val)
{
    json_object_object_add(obj, key, (val && *val) ? json_object_new_string(val) : NULL);
}

static void add_dscp_or_null(struct json_object *obj, const char *key, uint8_t dscp)
{
    json_object_object_add(obj, key, dscp <= 63 ? json_object_new_int(dscp) : NULL);
}

static bool write_status_json(struct evidence_impl *ev, const char *state, const char *reason,
                              uint64_t dropped_queue, uint64_t discarded_queued, int64_t now,
                              const char *resume_block_notice)
{
    struct json_object *obj = json_object_new_object();
    if (!obj)
        return false;
    json_object_object_add(obj, "id", json_object_new_string(ev->session_id));
    json_object_object_add(obj, "source", json_object_new_string("native"));
    json_object_object_add(obj, "mode", json_object_new_string(mode_name(ev->mode)));
    json_object_object_add(obj, "scope", json_object_new_string("all"));
    json_object_object_add(obj, "state", json_object_new_string(state));
    if (reason)
        json_object_object_add(obj, "reason", json_object_new_string(reason));
    if (resume_block_notice) {
        json_object_object_add(obj, "resume_blocked", json_object_new_boolean(true));
        json_object_object_add(obj, "resume_error", json_object_new_string(resume_block_notice));
    }
    json_object_object_add(obj, "segment", json_object_new_int((int)ev->segment));
    if (ev->last_attempt > 0)
        json_object_object_add(obj, "last_attempt", json_object_new_int64(ev->last_attempt));
    json_object_object_add(obj, "started", json_object_new_int64(ev->started_mono));
    json_object_object_add(obj, "updated", json_object_new_int64(now));
    json_object_object_add(obj, "duration_seconds",
                           ev->has_expires ? json_object_new_int64(ev->duration_s) : NULL);
    if (ev->has_expires)
        json_object_object_add(obj, "expires", json_object_new_int64(ev->expires_mono));
    json_object_object_add(obj, "cap_bytes", json_object_new_uint64(ev->raw_cap_bytes));
    json_object_object_add(obj, "records", json_object_new_uint64(ev->records));
    json_object_object_add(obj, "bytes", json_object_new_uint64(ev->bytes));
    json_object_object_add(obj, "dropped", json_object_new_uint64(dropped_queue + discarded_queued));
    json_object_object_add(obj, "dropped_queue", json_object_new_uint64(dropped_queue));
    json_object_object_add(obj, "discarded_queued", json_object_new_uint64(discarded_queued));
    json_object_object_add(obj, "truncated_records", json_object_new_uint64(ev->truncated_records));
    if (ev->has_completed && strcmp(state, "finished") != 0) {
        struct json_object *cp = json_object_new_object();
        if (cp) {
            json_object_object_add(cp, "segment", json_object_new_int((int)ev->completed_segment));
            json_object_object_add(cp, "bytes", json_object_new_uint64(ev->completed_bytes));
            json_object_object_add(cp, "records", json_object_new_uint64(ev->completed_records));
            json_object_object_add(cp, "reason", json_object_new_string(ev->completed_reason));
            json_object_object_add(cp, "dropped_queue", json_object_new_uint64(ev->completed_dq));
            json_object_object_add(cp, "discarded_queued", json_object_new_uint64(ev->completed_disc));
            json_object_object_add(cp, "truncated_records", json_object_new_uint64(ev->completed_trunc));
            json_object_object_add(obj, "completed", cp);
        }
    }
    bool ok = write_json_atomic(ev->dirfd, "status.json", obj);
    json_object_put(obj);
    return ok;
}

static bool write_resume_error_status(struct evidence_impl *ev, struct json_object *prev_status,
                                      unsigned failed_segment, int64_t attempt, const char *err_msg)
{
    if (!prev_status || !err_msg)
        return false;
    json_object_object_add(prev_status, "failed_resume_segment", json_object_new_int((int)failed_segment));
    if (attempt > 0) {
        json_object_object_add(prev_status, "last_attempt", json_object_new_int64(attempt));
        json_object_object_add(prev_status, "failed_resume_attempt", json_object_new_int64(attempt));
    }
    json_object_object_add(prev_status, "resume_error", json_object_new_string(err_msg));
    return write_json_atomic(ev->dirfd, "status.json", prev_status);
}

static bool write_interrupted_rollback_status(struct evidence_impl *ev, struct json_object *prev_status,
                                              int64_t attempt, const char *err_msg)
{
    if (!prev_status)
        return false;
    json_object_object_add(prev_status, "state", json_object_new_string("interrupted"));
    json_object_object_add(prev_status, "reason", json_object_new_string("write-error"));
    if (attempt > 0)
        json_object_object_add(prev_status, "last_attempt", json_object_new_int64(attempt));
    if (err_msg)
        json_object_object_add(prev_status, "resume_error", json_object_new_string(err_msg));
    return write_json_atomic(ev->dirfd, "status.json", prev_status);
}

static struct json_object *serialize_record(const struct evidence_impl *ev,
                                            const struct evidence_record *r)
{
    struct json_object *obj = json_object_new_object();
    if (!obj)
        return NULL;
    int64_t rel = r->mono_sec >= ev->started_mono ? r->mono_sec - ev->started_mono : 0;
    if (r->kind == evidence_rec_enforcement) {
        json_object_object_add(obj, "type", json_object_new_string("enforcement"));
        json_object_object_add(obj, "segment", json_object_new_int((int)ev->segment));
        json_object_object_add(obj, "seconds", json_object_new_int64(rel));
        json_object_object_add(obj, "worker", json_object_new_int((int)r->worker));
        json_object_object_add(obj, "epoch", json_object_new_uint64(r->epoch));
        json_object_object_add(obj, "submission", json_object_new_uint64(r->submission));
        add_str_or_null(obj, "rule", r->rule);
        json_object_object_add(obj, "requested_dscp",
                               r->requested_dscp >= 0 ? json_object_new_int(r->requested_dscp) : NULL);
        add_str_or_null(obj, "outcome", r->outcome);
        if (r->truncated)
            json_object_object_add(obj, "truncated", json_object_new_boolean(true));
        return obj;
    }

    json_object_object_add(obj, "type", json_object_new_string("flow"));
    json_object_object_add(obj, "segment", json_object_new_int((int)ev->segment));
    json_object_object_add(obj, "seconds", json_object_new_int64(rel));
    json_object_object_add(obj, "worker", json_object_new_int((int)r->worker));
    json_object_object_add(obj, "epoch", json_object_new_uint64(r->epoch));
    json_object_object_add(obj, "flow_id", json_object_new_uint64(r->flow_id));
    json_object_object_add(obj, "phase", json_object_new_string(native_dpi_kind_name(r->phase)));
    add_str_or_null(obj, "retire_reason",
                    r->retire_reason ? native_retire_reason_name(r->retire_reason) : NULL);
    json_object_object_add(obj, "family",
                           json_object_new_string(r->tuple.family == AF_INET6 ? "ip6" : "ip4"));
    json_object_object_add(obj, "transport", json_object_new_string(transport_name(r->tuple.protocol)));
    json_object_object_add(obj, "source_port", json_object_new_int(r->tuple.src_port));
    json_object_object_add(obj, "destination_port", json_object_new_int(r->tuple.dst_port));
    add_str_or_null(obj, "protocol", r->protocol);
    add_str_or_null(obj, "application", r->application);
    add_str_or_null(obj, "category", r->category);
    json_object_object_add(obj, "first_dir_packets", json_object_new_uint64(r->packets[0]));
    json_object_object_add(obj, "reverse_dir_packets", json_object_new_uint64(r->packets[1]));
    json_object_object_add(obj, "first_dir_bytes", json_object_new_uint64(r->bytes[0]));
    json_object_object_add(obj, "reverse_dir_bytes", json_object_new_uint64(r->bytes[1]));
    add_dscp_or_null(obj, "first_dir_observed_dscp", r->observed_dscp[0]);
    add_dscp_or_null(obj, "reverse_dir_observed_dscp", r->observed_dscp[1]);
    json_object_object_add(obj, "observed_dscp_scope",
                           json_object_new_string(r->observed_dscp_lifetime ? "flow_lifetime" : "session"));
    json_object_object_add(obj, "identity", json_object_new_string(identity_name(r->identity)));
    json_object_object_add(obj, "evaluation", json_object_new_string(eval_name(r->evaluation)));
    add_str_or_null(obj, "rule", r->rule);
    json_object_object_add(obj, "requested_dscp",
                           r->requested_dscp >= 0 ? json_object_new_int(r->requested_dscp) : NULL);
    json_object_object_add(obj, "submitted", json_object_new_boolean(r->submitted));
    json_object_object_add(obj, "submission",
                           r->submitted ? json_object_new_uint64(r->submission) : NULL);
    if (r->truncated)
        json_object_object_add(obj, "truncated", json_object_new_boolean(true));

    if (ev->mode == evidence_mode_detailed) {
        char src_ip[INET6_ADDRSTRLEN] = {0}, dst_ip[INET6_ADDRSTRLEN] = {0};
        if (inet_ntop(r->tuple.family, r->tuple.src, src_ip, sizeof(src_ip)))
            json_object_object_add(obj, "src_ip", json_object_new_string(src_ip));
        if (inet_ntop(r->tuple.family, r->tuple.dst, dst_ip, sizeof(dst_ip)))
            json_object_object_add(obj, "dst_ip", json_object_new_string(dst_ip));
        json_object_object_add(obj, "vlan",
                               r->vlan == UINT16_MAX ? NULL : json_object_new_int(r->vlan));
        add_str_or_null(obj, "hostname", r->hostname);
        json_object_object_add(obj, "confidence", json_object_new_int((int)r->confidence));
    }
    return obj;
}

static void wake_fd_signal(int fd)
{
    uint64_t one = 1;
    while (write(fd, &one, sizeof(one)) < 0 && errno == EINTR)
        ;
}

static void drain_eventfd(int fd)
{
    uint64_t val;
    while (read(fd, &val, sizeof(val)) > 0)
        ;
}

static bool existing_capture_present(int dirfd)
{
    struct stat st;
    if (fstatat(dirfd, "events.jsonl", &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
        return true;
    if (fstatat(dirfd, "status.json", &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
        return true;
    return false;
}

static bool allowed_request_key(const char *key)
{
    return !strcmp(key, "id") || !strcmp(key, "active") || !strcmp(key, "mode") ||
           !strcmp(key, "mib") || !strcmp(key, "max_bytes") ||
           !strcmp(key, "duration_seconds") || !strcmp(key, "ring_capacity") ||
           !strcmp(key, "resume") || !strcmp(key, "segment") || !strcmp(key, "attempt");
}

static bool strict_request_keys(struct json_object *req)
{
    json_object_object_foreach(req, key, val) {
        (void)val;
        if (!allowed_request_key(key))
            return false;
    }
    return true;
}

static void start_session(struct evidence_impl *ev, struct json_object *req)
{
    if (ev->session_open || existing_capture_present(ev->dirfd) || !strict_request_keys(req))
        return;
    struct json_object *id_o = NULL, *mode_o = NULL, *mib_o = NULL, *maxb_o = NULL,
                       *dur_o = NULL, *rcap_o = NULL, *seg_o = NULL;
    if (json_object_object_get_ex(req, "segment", &seg_o)) {
        if (!json_object_is_type(seg_o, json_type_int) || json_object_get_int64(seg_o) != 0)
            return;
    }
    if (!json_object_object_get_ex(req, "id", &id_o) || !json_object_is_type(id_o, json_type_string))
        return;
    const char *id = json_object_get_string(id_o);
    const char *mode_s = "reduced";
    if (json_object_object_get_ex(req, "mode", &mode_o)) {
        if (!json_object_is_type(mode_o, json_type_string))
            return;
        mode_s = json_object_get_string(mode_o);
    }
    if (!valid_session_id(id) || strcmp(id, ev->last_session_id) == 0 ||
        (strcmp(mode_s, "reduced") && strcmp(mode_s, "detailed")))
        return;

    bool has_mib = json_object_object_get_ex(req, "mib", &mib_o);
    bool has_maxb = json_object_object_get_ex(req, "max_bytes", &maxb_o);
    if (has_mib == has_maxb)
        return;
    uint64_t cap = 0;
    long req_mib = 16;
    if (has_maxb) {
        if (!json_object_is_type(maxb_o, json_type_int))
            return;
        int64_t mb = json_object_get_int64(maxb_o);
        if (mb < evidence_min_cap_bytes || mb > evidence_max_cap_bytes)
            return;
        cap = (uint64_t)mb;
        req_mib = (long)((cap + 1048575) / 1048576);
    } else {
        if (!json_object_is_type(mib_o, json_type_int))
            return;
        int64_t mib = json_object_get_int64(mib_o);
        if (mib != 8 && mib != 16 && mib != 32 && mib != 64)
            return;
        cap = (uint64_t)mib * 1024ULL * 1024ULL;
        req_mib = (long)mib;
    }

    long avail_kb = memory_available_kb();
    if (avail_kb >= 0 && avail_kb < (req_mib + 16) * 1024L)
        return;

    int64_t duration_s = 0;
    bool has_duration = false;
    if (json_object_object_get_ex(req, "duration_seconds", &dur_o)) {
        if (!json_object_is_type(dur_o, json_type_int))
            return;
        duration_s = json_object_get_int64(dur_o);
        if (duration_s < 0 || duration_s > 86400)
            return;
        has_duration = duration_s > 0;
    }

    unsigned rcap = evidence_ring_capacity;
    if (json_object_object_get_ex(req, "ring_capacity", &rcap_o)) {
        if (!json_object_is_type(rcap_o, json_type_int))
            return;
        int64_t r = json_object_get_int64(rcap_o);
        if (r < 2 || r > evidence_ring_capacity)
            return;
        rcap = (unsigned)r;
    }

    struct evidence_record *ring = calloc(rcap, sizeof(*ring));
    if (!ring)
        return;

    unlinkat(ev->dirfd, "events.jsonl.next", 0);
    int fd = openat(ev->dirfd, "events.jsonl.next", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        free(ring);
        return;
    }

    struct json_object *hdr = json_object_new_object();
    if (!hdr) {
        close(fd);
        unlinkat(ev->dirfd, "events.jsonl.next", 0);
        free(ring);
        return;
    }
    json_object_object_add(hdr, "type", json_object_new_string("capture"));
    json_object_object_add(hdr, "version", json_object_new_int(2));
    json_object_object_add(hdr, "source", json_object_new_string("native"));
    json_object_object_add(hdr, "session", json_object_new_string(id));
    json_object_object_add(hdr, "mode", json_object_new_string(mode_s));
    json_object_object_add(hdr, "direction_basis", json_object_new_string("first_observed"));
    json_object_object_add(hdr, "cap_bytes", json_object_new_uint64(cap));
    json_object_object_add(hdr, "duration_seconds",
                           has_duration ? json_object_new_int64(duration_s) : NULL);
    const char *ht = json_object_to_json_string_ext(hdr, JSON_C_TO_STRING_PLAIN);
    /* Atomic no-overwrite publication: linkat fails with EEXIST if events.jsonl already exists. */
    bool ok = ht && write_all(fd, ht, strlen(ht)) && write_all(fd, "\n", 1) &&
              linkat(ev->dirfd, "events.jsonl.next", ev->dirfd, "events.jsonl", 0) == 0;
    unlinkat(ev->dirfd, "events.jsonl.next", 0);
    uint64_t hdr_bytes = ht ? strlen(ht) + 1 : 0;
    json_object_put(hdr);
    if (!ok) {
        close(fd);
        free(ring);
        return;
    }

    int64_t now = mono_seconds();
    uint64_t gen = ++ev->next_gen;

    pthread_mutex_lock(&ev->lock);
    ev->ring = ring;
    ev->ring_capacity = rcap;
    ev->ring_head = ev->ring_tail = ev->ring_count = 0;
    ev->session_gen = gen;
    ev->dropped_full = 0;
    ev->dropped_late = 0;
    atomic_store_explicit(&ev->contended[gen & 3].count, 0, memory_order_relaxed);
    atomic_store_explicit(&ev->contended[gen & 3].gen, gen, memory_order_release);
    ev->ring_active = true;
    pthread_mutex_unlock(&ev->lock);

    copy_text(ev->session_id, sizeof(ev->session_id), id);
    copy_text(ev->last_session_id, sizeof(ev->last_session_id), id);
    ev->segment = 0;
    ev->last_handled_segment = 0;
    ev->last_attempt = 0;
    ev->last_failed_attempt = 0;
    ev->mode = strcmp(mode_s, "detailed") == 0 ? evidence_mode_detailed : evidence_mode_reduced;
    ev->started_mono = now;
    ev->has_expires = has_duration;
    ev->duration_s = has_duration ? duration_s : 0;
    ev->expires_mono = has_duration ? now + duration_s : 0;
    ev->next_mem_check = now + evidence_mem_check_interval_s;
    ev->last_status = now;
    ev->raw_cap_bytes = cap;
    ev->cap_bytes = cap > evidence_footer_reserve ? cap - evidence_footer_reserve : evidence_footer_reserve;
    ev->records = 0;
    ev->bytes = hdr_bytes;
    ev->truncated_records = 0;
    ev->prior_dropped_queue = 0;
    ev->prior_discarded_queued = 0;
    ev->has_completed = false;
    ev->log_fd = fd;
    ev->session_open = true;

    if (!write_status_json(ev, "recording", NULL, 0, 0, now, NULL)) {
        pthread_mutex_lock(&ev->lock);
        ev->ring_active = false;
        free(ev->ring);
        ev->ring = NULL;
        ev->ring_capacity = ev->ring_head = ev->ring_tail = ev->ring_count = 0;
        pthread_mutex_unlock(&ev->lock);
        close(ev->log_fd);
        ev->log_fd = -1;
        ev->session_open = false;
        unlinkat(ev->dirfd, "events.jsonl", 0);
        return;
    }
    atomic_store_explicit(&ev->pub.active_gen, gen, memory_order_release);
}

static bool read_exact_at(int fd, uint64_t offset, char *buf, size_t len)
{
    if (lseek(fd, (off_t)offset, SEEK_SET) != (off_t)offset)
        return false;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        got += (size_t)n;
    }
    return true;
}

static bool validate_existing_log(int fd, uint64_t prev_bytes, const char *id, const char *prev_mode,
                                  const char *prev_reason, uint64_t prev_records, unsigned prev_segment,
                                  uint64_t raw_cap, int64_t duration_s)
{
    /* Validate line 1 (capture header). */
    size_t head_len = prev_bytes < 1024 ? (size_t)prev_bytes : 1024;
    char head_buf[1025];
    if (head_len == 0 || !read_exact_at(fd, 0, head_buf, head_len))
        return false;
    head_buf[head_len] = '\0';
    char *nl = memchr(head_buf, '\n', head_len);
    if (!nl)
        return false;
    *nl = '\0';
    struct json_object *hdr = json_tokener_parse(head_buf);
    if (!hdr || !json_object_is_type(hdr, json_type_object)) {
        json_object_put(hdr);
        return false;
    }
    struct json_object *o = NULL;
    bool hdr_ok =
        json_object_object_get_ex(hdr, "type", &o) && json_object_is_type(o, json_type_string) &&
        strcmp(json_object_get_string(o), "capture") == 0 &&
        json_object_object_get_ex(hdr, "version", &o) && json_object_is_type(o, json_type_int) &&
        json_object_get_int(o) == 2 &&
        json_object_object_get_ex(hdr, "source", &o) && json_object_is_type(o, json_type_string) &&
        strcmp(json_object_get_string(o), "native") == 0 &&
        json_object_object_get_ex(hdr, "session", &o) && json_object_is_type(o, json_type_string) &&
        strcmp(json_object_get_string(o), id) == 0 &&
        json_object_object_get_ex(hdr, "mode", &o) && json_object_is_type(o, json_type_string) &&
        strcmp(json_object_get_string(o), prev_mode) == 0;
    if (hdr_ok && json_object_object_get_ex(hdr, "cap_bytes", &o)) {
        if (!json_object_is_type(o, json_type_int) || json_object_get_uint64(o) != raw_cap)
            hdr_ok = false;
    }
    if (hdr_ok && json_object_object_get_ex(hdr, "duration_seconds", &o) && o != NULL) {
        if (!json_object_is_type(o, json_type_int) || json_object_get_int64(o) != duration_s)
            hdr_ok = false;
    }
    json_object_put(hdr);
    if (!hdr_ok)
        return false;

    /* Validate final line (end footer). */
    size_t tail_len = prev_bytes < 1024 ? (size_t)prev_bytes : 1024;
    uint64_t tail_off = prev_bytes - tail_len;
    char tail_buf[1025];
    if (!read_exact_at(fd, tail_off, tail_buf, tail_len))
        return false;
    tail_buf[tail_len] = '\0';
    if (tail_len < 2 || tail_buf[tail_len - 1] != '\n')
        return false;
    tail_buf[tail_len - 1] = '\0';
    char *last_nl = strrchr(tail_buf, '\n');
    const char *footer_line = last_nl ? last_nl + 1 : tail_buf;
    struct json_object *ftr = json_tokener_parse(footer_line);
    if (!ftr || !json_object_is_type(ftr, json_type_object)) {
        json_object_put(ftr);
        return false;
    }
    bool ftr_ok =
        json_object_object_get_ex(ftr, "type", &o) && json_object_is_type(o, json_type_string) &&
        strcmp(json_object_get_string(o), "end") == 0 &&
        json_object_object_get_ex(ftr, "reason", &o) && json_object_is_type(o, json_type_string) &&
        strcmp(json_object_get_string(o), prev_reason) == 0 &&
        json_object_object_get_ex(ftr, "records", &o) && json_object_is_type(o, json_type_int) &&
        json_object_get_uint64(o) == prev_records;
    if (ftr_ok && json_object_object_get_ex(ftr, "segment", &o)) {
        if (!json_object_is_type(o, json_type_int) || json_object_get_int64(o) != (int64_t)prev_segment)
            ftr_ok = false;
    }
    json_object_put(ftr);
    return ftr_ok;
}

static void resume_session(struct evidence_impl *ev, struct json_object *req)
{
    if (ev->session_open || !strict_request_keys(req))
        return;
    struct json_object *id_o = NULL, *seg_o = NULL, *rcap_o = NULL, *att_o = NULL;
    if (!json_object_object_get_ex(req, "id", &id_o) || !json_object_is_type(id_o, json_type_string) ||
        !json_object_object_get_ex(req, "segment", &seg_o) || !json_object_is_type(seg_o, json_type_int))
        return;
    const char *id = json_object_get_string(id_o);
    int64_t req_seg_i = json_object_get_int64(seg_o);
    if (!valid_session_id(id) || req_seg_i < 1 || req_seg_i > evidence_max_segment)
        return;
    unsigned req_seg = (unsigned)req_seg_i;

    int64_t req_attempt = 0;
    if (json_object_object_get_ex(req, "attempt", &att_o)) {
        if (!json_object_is_type(att_o, json_type_int))
            return;
        req_attempt = json_object_get_int64(att_o);
        if (req_attempt < 1)
            return;
    }

    /* Prevent re-processing an already-handled segment or the exact same failed attempt on duplicate inotify events.
     * A new attempt (> 0 and != last_failed_attempt) for the same target segment is allowed to retry. */
    if (strcmp(id, ev->last_session_id) == 0) {
        if (req_seg <= ev->last_handled_segment)
            return;
        if (req_attempt > 0 && req_attempt == ev->last_failed_attempt)
            return;
        if (req_attempt == 0 && ev->last_failed_attempt == -((int64_t)req_seg))
            return;
    }

    struct json_object *prev = read_json_safe(ev->dirfd, "status.json");
    if (!prev)
        return;
    struct json_object *o = NULL;
    const char *prev_id = (json_object_object_get_ex(prev, "id", &o) && json_object_is_type(o, json_type_string)) ?
                          json_object_get_string(o) : NULL;
    if (!prev_id || strcmp(prev_id, id) != 0) {
        json_object_put(prev);
        return;
    }
    if (req_attempt > 0 && json_object_object_get_ex(prev, "last_attempt", &o) &&
        json_object_is_type(o, json_type_int) && req_attempt <= json_object_get_int64(o)) {
        json_object_put(prev);
        return;
    }

    /* Record continuity before updating last_session_id so restarted daemons report "restarted". */
    bool same_process = strcmp(ev->last_session_id, id) == 0;
    copy_text(ev->last_session_id, sizeof(ev->last_session_id), id);
    ev->last_failed_attempt = req_attempt > 0 ? req_attempt : -((int64_t)req_seg);

    const char *prev_state = (json_object_object_get_ex(prev, "state", &o) && json_object_is_type(o, json_type_string)) ?
                             json_object_get_string(o) : NULL;
    const char *prev_reason = (json_object_object_get_ex(prev, "reason", &o) && json_object_is_type(o, json_type_string)) ?
                              json_object_get_string(o) : NULL;
    const char *prev_mode = (json_object_object_get_ex(prev, "mode", &o) && json_object_is_type(o, json_type_string)) ?
                            json_object_get_string(o) : NULL;
    bool resume_blocked = json_object_object_get_ex(prev, "resume_blocked", &o) &&
                          json_object_is_type(o, json_type_boolean) &&
                          json_object_get_boolean(o);
    if (!prev_state || strcmp(prev_state, "finished") != 0 || resume_blocked ||
        !prev_reason || (strcmp(prev_reason, "stopped") != 0 && strcmp(prev_reason, "duration") != 0) ||
        !prev_mode || (strcmp(prev_mode, "reduced") != 0 && strcmp(prev_mode, "detailed") != 0)) {
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "This capture cannot be resumed; the saved file is still available.");
        json_object_put(prev);
        return;
    }

    int64_t prev_seg_i = 0;
    if (json_object_object_get_ex(prev, "segment", &o)) {
        if (!json_object_is_type(o, json_type_int)) {
            write_resume_error_status(ev, prev, req_seg, req_attempt,
                                      "Saved capture segment metadata is invalid.");
            json_object_put(prev);
            return;
        }
        prev_seg_i = json_object_get_int64(o);
    }
    if (prev_seg_i < 0 || (uint64_t)req_seg != (uint64_t)prev_seg_i + 1) {
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "Stale or out-of-order resume segment; refresh capture status.");
        json_object_put(prev);
        return;
    }
    unsigned prev_seg = (unsigned)prev_seg_i;

    if (!json_object_object_get_ex(prev, "bytes", &o) || !json_object_is_type(o, json_type_int)) {
        write_resume_error_status(ev, prev, req_seg, req_attempt, "Saved capture byte count is missing.");
        json_object_put(prev);
        return;
    }
    int64_t prev_bytes_i = json_object_get_int64(o);
    if (prev_bytes_i <= 0 || prev_bytes_i > evidence_max_cap_bytes) {
        write_resume_error_status(ev, prev, req_seg, req_attempt, "Saved capture size is out of bounds.");
        json_object_put(prev);
        return;
    }
    uint64_t prev_bytes = (uint64_t)prev_bytes_i;

    if (!json_object_object_get_ex(prev, "cap_bytes", &o) || !json_object_is_type(o, json_type_int)) {
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "Saved capture RAM limit metadata is missing.");
        json_object_put(prev);
        return;
    }
    int64_t raw_cap_i = json_object_get_int64(o);
    if (raw_cap_i < evidence_min_cap_bytes || raw_cap_i > evidence_max_cap_bytes) {
        write_resume_error_status(ev, prev, req_seg, req_attempt, "Saved capture RAM limit is out of bounds.");
        json_object_put(prev);
        return;
    }
    uint64_t raw_cap = (uint64_t)raw_cap_i;
    uint64_t effective_cap = raw_cap > evidence_footer_reserve ? raw_cap - evidence_footer_reserve : evidence_footer_reserve;
    if (prev_bytes + evidence_resume_reserve >= effective_cap) {
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "No RAM capacity remains within the original capture limit.");
        json_object_put(prev);
        return;
    }

    uint64_t remaining_bytes = raw_cap - prev_bytes;
    long rem_mib = (long)((remaining_bytes + 1048575ULL) / 1048576ULL);
    long avail_kb = memory_available_kb();
    if (avail_kb >= 0 && avail_kb < (rem_mib + 16L) * 1024L) {
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "Router RAM is too low to resume; the saved capture is still available.");
        json_object_put(prev);
        return;
    }

    uint64_t prev_records = (json_object_object_get_ex(prev, "records", &o) && json_object_is_type(o, json_type_int)) ?
                            json_object_get_uint64(o) : 0;
    uint64_t prev_dq = (json_object_object_get_ex(prev, "dropped_queue", &o) && json_object_is_type(o, json_type_int)) ?
                       json_object_get_uint64(o) : 0;
    uint64_t prev_disc = (json_object_object_get_ex(prev, "discarded_queued", &o) && json_object_is_type(o, json_type_int)) ?
                         json_object_get_uint64(o) : 0;
    uint64_t prev_trunc = (json_object_object_get_ex(prev, "truncated_records", &o) && json_object_is_type(o, json_type_int)) ?
                          json_object_get_uint64(o) : 0;
    int64_t prev_started = (json_object_object_get_ex(prev, "started", &o) && json_object_is_type(o, json_type_int)) ?
                           json_object_get_int64(o) : mono_seconds();
    int64_t prev_updated = (json_object_object_get_ex(prev, "updated", &o) && json_object_is_type(o, json_type_int)) ?
                           json_object_get_int64(o) : prev_started;
    int64_t duration_s = 0;
    bool has_duration = false;
    if (json_object_object_get_ex(prev, "duration_seconds", &o) && o != NULL) {
        if (!json_object_is_type(o, json_type_int)) {
            write_resume_error_status(ev, prev, req_seg, req_attempt,
                                      "Saved capture duration metadata is invalid.");
            json_object_put(prev);
            return;
        }
        duration_s = json_object_get_int64(o);
        if (duration_s < 0 || duration_s > 86400) {
            write_resume_error_status(ev, prev, req_seg, req_attempt,
                                      "Saved capture duration is out of bounds.");
            json_object_put(prev);
            return;
        }
        has_duration = duration_s > 0;
    }

    unsigned rcap = evidence_ring_capacity;
    if (json_object_object_get_ex(req, "ring_capacity", &rcap_o)) {
        if (!json_object_is_type(rcap_o, json_type_int)) {
            write_resume_error_status(ev, prev, req_seg, req_attempt,
                                      "Invalid ring capacity in resume request.");
            json_object_put(prev);
            return;
        }
        int64_t r = json_object_get_int64(rcap_o);
        if (r < 2 || r > evidence_ring_capacity) {
            write_resume_error_status(ev, prev, req_seg, req_attempt,
                                      "Invalid ring capacity in resume request.");
            json_object_put(prev);
            return;
        }
        rcap = (unsigned)r;
    }

    int fd = openat(ev->dirfd, "events.jsonl", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "Could not open saved capture file to resume.");
        json_object_put(prev);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0022) != 0 || st.st_nlink != 1 || (uint64_t)st.st_size != prev_bytes ||
        !validate_existing_log(fd, prev_bytes, id, prev_mode, prev_reason, prev_records, prev_seg,
                               raw_cap, duration_s)) {
        close(fd);
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "Saved capture failed header/footer verification; file left intact.");
        json_object_put(prev);
        return;
    }

    struct evidence_record *ring = calloc(rcap, sizeof(*ring));
    if (!ring) {
        close(fd);
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "Could not allocate capture ring; the saved capture is still available.");
        json_object_put(prev);
        return;
    }

    int64_t now = mono_seconds();
    int64_t rel = now >= prev_started ? now - prev_started : 0;
    int64_t gap = now >= prev_updated ? now - prev_updated : 0;
    struct json_object *marker = json_object_new_object();
    if (!marker) {
        free(ring);
        close(fd);
        write_resume_error_status(ev, prev, req_seg, req_attempt,
                                  "Could not prepare resume marker; the saved capture is still available.");
        json_object_put(prev);
        return;
    }
    json_object_object_add(marker, "type", json_object_new_string("resume"));
    json_object_object_add(marker, "segment", json_object_new_int((int)req_seg));
    json_object_object_add(marker, "seconds", json_object_new_int64(rel));
    json_object_object_add(marker, "gap_seconds", json_object_new_int64(gap));
    json_object_object_add(marker, "previous_reason", json_object_new_string(prev_reason));
    json_object_object_add(marker, "continuity",
                           json_object_new_string(same_process ? "same_process" : "restarted"));
    json_object_object_add(marker, "duration_seconds",
                           has_duration ? json_object_new_int64(duration_s) : NULL);
    const char *mt = json_object_to_json_string_ext(marker, JSON_C_TO_STRING_PLAIN);
    size_t mlen = mt ? strlen(mt) + 1 : 0;
    bool appended = mt && prev_bytes + mlen <= effective_cap &&
                    lseek(fd, (off_t)prev_bytes, SEEK_SET) == (off_t)prev_bytes &&
                    write_all(fd, mt, mlen - 1) && write_all(fd, "\n", 1);
    json_object_put(marker);
    if (!appended) {
        /* Roll back any partial write; only advertise finished prefix if ftruncate succeeds. */
        bool rolled_back = ftruncate(fd, (off_t)prev_bytes) == 0;
        close(fd);
        free(ring);
        if (rolled_back)
            write_resume_error_status(ev, prev, req_seg, req_attempt,
                                      "Could not append resume marker; the saved capture is still available.");
        else
            write_interrupted_rollback_status(ev, prev, req_attempt,
                                              "Resume append failed and prefix rollback could not be verified.");
        json_object_put(prev);
        return;
    }

    uint64_t gen = ++ev->next_gen;
    copy_text(ev->session_id, sizeof(ev->session_id), id);
    ev->segment = req_seg;
    ev->last_attempt = req_attempt;
    ev->mode = strcmp(prev_mode, "detailed") == 0 ? evidence_mode_detailed : evidence_mode_reduced;
    ev->started_mono = prev_started;
    ev->has_expires = has_duration;
    ev->duration_s = has_duration ? duration_s : 0;
    ev->expires_mono = has_duration ? now + duration_s : 0;
    ev->next_mem_check = now + evidence_mem_check_interval_s;
    ev->last_status = now;
    ev->raw_cap_bytes = raw_cap;
    ev->cap_bytes = effective_cap;
    ev->records = prev_records;
    ev->bytes = prev_bytes + mlen;
    ev->truncated_records = prev_trunc;
    ev->prior_dropped_queue = prev_dq;
    ev->prior_discarded_queued = prev_disc;
    ev->has_completed = true;
    ev->completed_segment = prev_seg;
    ev->completed_bytes = prev_bytes;
    ev->completed_records = prev_records;
    ev->completed_dq = prev_dq;
    ev->completed_disc = prev_disc;
    ev->completed_trunc = prev_trunc;
    copy_text(ev->completed_reason, sizeof(ev->completed_reason), prev_reason);

    /* Publish recording status BEFORE exposing active_gen; roll back file if status publication fails. */
    if (!write_status_json(ev, "recording", NULL, ev->prior_dropped_queue, ev->prior_discarded_queued, now, NULL)) {
        bool rolled_back = ftruncate(fd, (off_t)prev_bytes) == 0;
        close(fd);
        free(ring);
        if (rolled_back)
            write_resume_error_status(ev, prev, req_seg, req_attempt,
                                      "Could not publish resumed status; the saved capture is still available.");
        else
            write_interrupted_rollback_status(ev, prev, req_attempt,
                                              "Status publication failed after append and prefix rollback failed.");
        json_object_put(prev);
        return;
    }

    pthread_mutex_lock(&ev->lock);
    ev->ring = ring;
    ev->ring_capacity = rcap;
    ev->ring_head = ev->ring_tail = ev->ring_count = 0;
    ev->session_gen = gen;
    ev->dropped_full = 0;
    ev->dropped_late = 0;
    atomic_store_explicit(&ev->contended[gen & 3].count, 0, memory_order_relaxed);
    atomic_store_explicit(&ev->contended[gen & 3].gen, gen, memory_order_release);
    ev->ring_active = true;
    pthread_mutex_unlock(&ev->lock);

    ev->last_handled_segment = req_seg;
    ev->last_failed_attempt = 0;
    ev->log_fd = fd;
    ev->session_open = true;

    json_object_put(prev);
    atomic_store_explicit(&ev->pub.active_gen, gen, memory_order_release);
}

static const char *write_batch(struct evidence_impl *ev, const struct evidence_record *batch, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        if (batch[i].session_gen != ev->session_gen)
            continue;
        struct json_object *obj = serialize_record(ev, &batch[i]);
        if (!obj)
            return "write-error";
        const char *text = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN);
        size_t len = text ? strlen(text) + 1 : 0;
        if (!text || ev->bytes + len > ev->cap_bytes) {
            json_object_put(obj);
            return text ? "size-limit" : "write-error";
        }
        bool ok = write_all(ev->log_fd, text, len - 1) && write_all(ev->log_fd, "\n", 1);
        json_object_put(obj);
        if (!ok)
            return "write-error";
        ev->bytes += len;
        ev->records++;
        if (batch[i].truncated)
            ev->truncated_records++;
    }
    return NULL;
}

static unsigned pop_batch(struct evidence_impl *ev, struct evidence_record *batch, unsigned limit)
{
    unsigned count = 0;
    pthread_mutex_lock(&ev->lock);
    while (count < limit && ev->ring_count > 0) {
        batch[count++] = ev->ring[ev->ring_head];
        ev->ring_head = (ev->ring_head + 1) % ev->ring_capacity;
        ev->ring_count--;
    }
    pthread_mutex_unlock(&ev->lock);
    return count;
}

static void finish_session(struct evidence_impl *ev, const char *reason, uint64_t extra_discarded)
{
    if (!ev->session_open)
        return;

    /* Stop producers immediately with a single atomic generation clear + lock fence. */
    atomic_store_explicit(&ev->pub.active_gen, 0, memory_order_release);
    pthread_mutex_lock(&ev->lock);
    ev->ring_active = false;
    pthread_mutex_unlock(&ev->lock);

    /* Bounded final drain only for normal stop/shutdown (never exceeds ring_capacity). */
    bool allow_drain = strcmp(reason, "stopped") == 0 || strcmp(reason, "shutdown") == 0;
    uint64_t discarded = extra_discarded;
    if (allow_drain) {
        struct evidence_record batch[evidence_drain_batch];
        unsigned remaining_budget = ev->ring_capacity;
        while (remaining_budget > 0) {
            unsigned want = remaining_budget < evidence_drain_batch ? remaining_budget : evidence_drain_batch;
            unsigned n = pop_batch(ev, batch, want);
            if (!n)
                break;
            remaining_budget -= n;
            const char *err_reason = NULL;
            for (unsigned i = 0; i < n; ++i) {
                err_reason = write_batch(ev, &batch[i], 1);
                if (err_reason) {
                    discarded += (uint64_t)(n - i);
                    reason = err_reason;
                    break;
                }
            }
            if (err_reason)
                break;
        }
    }

    pthread_mutex_lock(&ev->lock);
    discarded += ev->ring_count;
    uint64_t slot_contended =
        atomic_load_explicit(&ev->contended[ev->session_gen & 3].gen, memory_order_acquire) == ev->session_gen ?
        atomic_load_explicit(&ev->contended[ev->session_gen & 3].count, memory_order_relaxed) : 0;
    uint64_t dropped_queue = ev->prior_dropped_queue + ev->dropped_full + ev->dropped_late + slot_contended;
    uint64_t total_discarded = ev->prior_discarded_queued + discarded;
    free(ev->ring);
    ev->ring = NULL;
    ev->ring_capacity = ev->ring_head = ev->ring_tail = ev->ring_count = 0;
    pthread_mutex_unlock(&ev->lock);

    bool completed = strcmp(reason, "write-error") != 0;
    if (completed) {
        struct json_object *footer = json_object_new_object();
        if (footer) {
            json_object_object_add(footer, "type", json_object_new_string("end"));
            json_object_object_add(footer, "segment", json_object_new_int((int)ev->segment));
            json_object_object_add(footer, "reason", json_object_new_string(reason));
            json_object_object_add(footer, "records", json_object_new_uint64(ev->records));
            json_object_object_add(footer, "dropped", json_object_new_uint64(dropped_queue + total_discarded));
            json_object_object_add(footer, "dropped_queue", json_object_new_uint64(dropped_queue));
            json_object_object_add(footer, "discarded_queued", json_object_new_uint64(total_discarded));
            json_object_object_add(footer, "truncated_records", json_object_new_uint64(ev->truncated_records));
            json_object_object_add(footer, "accounting", json_object_new_string("best_effort_at_session_boundary"));
            const char *ft = json_object_to_json_string_ext(footer, JSON_C_TO_STRING_PLAIN);
            if (ft && write_all(ev->log_fd, ft, strlen(ft)) && write_all(ev->log_fd, "\n", 1))
                ev->bytes += strlen(ft) + 1;
            else
                completed = false;
            json_object_put(footer);
        } else {
            completed = false;
        }
    }
    bool restored_prefix = false;
    if (!completed && ev->has_completed) {
        if (ftruncate(ev->log_fd, (off_t)ev->completed_bytes) == 0) {
            ev->segment = ev->completed_segment;
            ev->bytes = ev->completed_bytes;
            ev->records = ev->completed_records;
            ev->truncated_records = ev->completed_trunc;
            dropped_queue = ev->completed_dq;
            total_discarded = ev->completed_disc;
            restored_prefix = true;
        }
    }
    if (close(ev->log_fd) != 0) {
        completed = false;
        restored_prefix = false;
    }
    ev->log_fd = -1;
    ev->session_open = false;

    if (completed) {
        ev->has_completed = false;
        write_status_json(ev, "finished", reason, dropped_queue, total_discarded, mono_seconds(), NULL);
    } else if (restored_prefix) {
        ev->has_completed = false;
        write_status_json(ev, "finished", ev->completed_reason, dropped_queue, total_discarded, mono_seconds(),
                          "Resumed segment hit a write error; restored the previously completed capture (download-only).");
    } else {
        write_status_json(ev, "interrupted", "write-error", dropped_queue, total_discarded, mono_seconds(), NULL);
    }
}

static bool drain_inotify_for_request(int ifd)
{
    char buf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
    bool request_changed = false;
    for (;;) {
        ssize_t n = read(ifd, buf, sizeof(buf));
        if (n <= 0)
            break;
        size_t off = 0;
        while (off < (size_t)n) {
            const struct inotify_event *ie = (const struct inotify_event *)(buf + off);
            if ((ie->mask & IN_Q_OVERFLOW) || (ie->len > 0 && strcmp(ie->name, "request.json") == 0))
                request_changed = true;
            off += sizeof(*ie) + ie->len;
        }
    }
    return request_changed;
}

static void acknowledge_inactive_request(struct evidence_impl *ev, struct json_object *req)
{
    struct json_object *id_o = NULL, *att_o = NULL;
    if (!json_object_object_get_ex(req, "id", &id_o) || !json_object_is_type(id_o, json_type_string) ||
        !json_object_object_get_ex(req, "attempt", &att_o) || !json_object_is_type(att_o, json_type_int))
        return;
    const char *id = json_object_get_string(id_o);
    int64_t attempt = json_object_get_int64(att_o);
    if (!valid_session_id(id) || attempt < 1)
        return;
    struct json_object *prev = read_json_safe(ev->dirfd, "status.json");
    if (!prev)
        return;
    struct json_object *o = NULL;
    const char *prev_id = (json_object_object_get_ex(prev, "id", &o) && json_object_is_type(o, json_type_string)) ?
                          json_object_get_string(o) : NULL;
    const char *prev_state = (json_object_object_get_ex(prev, "state", &o) && json_object_is_type(o, json_type_string)) ?
                             json_object_get_string(o) : NULL;
    int64_t prev_att = (json_object_object_get_ex(prev, "last_attempt", &o) && json_object_is_type(o, json_type_int)) ?
                       json_object_get_int64(o) : 0;
    if (prev_id && strcmp(prev_id, id) == 0 && prev_state && strcmp(prev_state, "finished") == 0 &&
        attempt > prev_att) {
        json_object_object_add(prev, "last_attempt", json_object_new_int64(attempt));
        json_object_object_del(prev, "resume_error");
        json_object_object_del(prev, "failed_resume_segment");
        json_object_object_del(prev, "failed_resume_attempt");
        write_json_atomic(ev->dirfd, "status.json", prev);
    }
    json_object_put(prev);
}

static void handle_request_event(struct evidence_impl *ev)
{
    struct json_object *req = read_json_safe(ev->dirfd, "request.json");
    if (ev->session_open) {
        bool should_stop = !req;
        if (req) {
            struct json_object *id_o = NULL, *act_o = NULL, *seg_o = NULL, *att_o = NULL;
            const char *id = (json_object_object_get_ex(req, "id", &id_o) &&
                              json_object_is_type(id_o, json_type_string)) ? json_object_get_string(id_o) : NULL;
            bool act = json_object_object_get_ex(req, "active", &act_o) &&
                       json_object_is_type(act_o, json_type_boolean) && json_object_get_boolean(act_o);
            bool has_seg = json_object_object_get_ex(req, "segment", &seg_o);
            /* Segment 0 accepts omitted segment for compatibility; resumed segments (> 0) require explicit match. */
            bool seg_matches = has_seg
                ? (json_object_is_type(seg_o, json_type_int) &&
                   json_object_get_int64(seg_o) == (int64_t)ev->segment)
                : (ev->segment == 0);
            /* Only a matching-session, matching-segment inactive request stops the active writer.
             * Stale segment-mismatched controls are ignored rather than stopping the live segment. */
            if (id && strcmp(id, ev->session_id) == 0 && !act && seg_matches) {
                if (json_object_object_get_ex(req, "attempt", &att_o) && json_object_is_type(att_o, json_type_int)) {
                    int64_t a = json_object_get_int64(att_o);
                    if (a > ev->last_attempt)
                        ev->last_attempt = a;
                }
                should_stop = true;
            }
        }
        if (should_stop)
            finish_session(ev, "stopped", 0);
    } else if (req) {
        struct json_object *act_o = NULL, *res_o = NULL;
        bool has_act = json_object_object_get_ex(req, "active", &act_o) &&
                       json_object_is_type(act_o, json_type_boolean);
        if (has_act && json_object_get_boolean(act_o)) {
            bool is_resume = json_object_object_get_ex(req, "resume", &res_o) &&
                             json_object_is_type(res_o, json_type_boolean) &&
                             json_object_get_boolean(res_o);
            if (is_resume)
                resume_session(ev, req);
            else
                start_session(ev, req);
        } else if (has_act && !json_object_get_boolean(act_o)) {
            /* Authoritatively acknowledge cancellation of a pending resume that never opened. */
            acknowledge_inactive_request(ev, req);
        }
    }
    json_object_put(req);
}

static void *evidence_thread_main(void *arg)
{
    struct evidence_impl *ev = arg;
    struct evidence_record batch[evidence_drain_batch];

    for (;;) {
        struct pollfd pfds[3] = {
            { .fd = ev->shutdown_fd, .events = POLLIN },
            { .fd = ev->inotify_fd, .events = POLLIN },
            { .fd = ev->session_open ? ev->wake_fd : -1, .events = POLLIN },
        };
        /* Sleep indefinitely when idle (zero wakeups, zero CPU, zero ring allocated). */
        int timeout = ev->session_open ? 1000 : -1;
        int ready = poll(pfds, 3, timeout);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            if (ev->session_open)
                finish_session(ev, "io-error", 0);
            break;
        }
        if (pfds[0].revents & POLLIN) {
            drain_eventfd(ev->shutdown_fd);
            if (ev->session_open)
                finish_session(ev, "shutdown", 0);
            break;
        }
        if (pfds[1].revents & POLLIN) {
            if (drain_inotify_for_request(ev->inotify_fd))
                handle_request_event(ev);
        }
        if (!ev->session_open)
            continue;
        if (pfds[2].revents & POLLIN)
            drain_eventfd(ev->wake_fd);

        /* Drain at most one bounded batch per outer iteration so stop/duration/memory checks are never starved. */
        unsigned n = pop_batch(ev, batch, evidence_drain_batch);
        if (n > 0) {
            const char *err_reason = NULL;
            for (unsigned i = 0; i < n; ++i) {
                err_reason = write_batch(ev, &batch[i], 1);
                if (err_reason) {
                    finish_session(ev, err_reason, (uint64_t)(n - i));
                    break;
                }
            }
            if (!ev->session_open)
                continue;
            /* If more records are waiting in ring, re-signal wake_fd so next iteration continues after checks. */
            pthread_mutex_lock(&ev->lock);
            bool more = ev->ring_count > 0;
            pthread_mutex_unlock(&ev->lock);
            if (more)
                wake_fd_signal(ev->wake_fd);
        }

        int64_t now = mono_seconds();
        if (ev->has_expires && now >= ev->expires_mono) {
            finish_session(ev, "duration", 0);
            continue;
        }
        if (now >= ev->next_mem_check) {
            ev->next_mem_check = now + evidence_mem_check_interval_s;
            long kb = memory_available_kb();
            if (kb >= 0 && kb < evidence_min_free_kb) {
                finish_session(ev, "low-memory", 0);
                continue;
            }
        }
        if (now > ev->last_status) {
            ev->last_status = now;
            pthread_mutex_lock(&ev->lock);
            uint64_t sc =
                atomic_load_explicit(&ev->contended[ev->session_gen & 3].gen, memory_order_acquire) == ev->session_gen ?
                atomic_load_explicit(&ev->contended[ev->session_gen & 3].count, memory_order_relaxed) : 0;
            uint64_t dq = ev->prior_dropped_queue + ev->dropped_full + ev->dropped_late + sc;
            pthread_mutex_unlock(&ev->lock);
            write_status_json(ev, "recording", NULL, dq, ev->prior_discarded_queued, now, NULL);
        }
    }
    return NULL;
}

static bool try_restore_completed_prefix(int dirfd, struct json_object *st,
                                         const char *id, const char *mode, int64_t raw_cap_i, int64_t dur_i,
                                         const char *cp_reason, int64_t cp_bytes, uint64_t cp_records,
                                         int64_t cp_seg, uint64_t cp_dq, uint64_t cp_disc, uint64_t cp_trunc,
                                         const char *notice)
{
    if (!id || !mode || !cp_reason || cp_bytes <= 0 || cp_seg < 0 || raw_cap_i <= 0)
        return false;
    int fd = openat(dirfd, "events.jsonl", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat fst;
    bool ok = fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode) && fst.st_uid == geteuid() &&
              (fst.st_mode & 0022) == 0 && fst.st_nlink == 1 &&
              (uint64_t)fst.st_size >= (uint64_t)cp_bytes &&
              validate_existing_log(fd, (uint64_t)cp_bytes, id, mode, cp_reason, cp_records,
                                    (unsigned)cp_seg, (uint64_t)raw_cap_i, dur_i) &&
              ((uint64_t)fst.st_size == (uint64_t)cp_bytes || ftruncate(fd, (off_t)cp_bytes) == 0);
    close(fd);
    if (!ok)
        return false;
    json_object_object_add(st, "state", json_object_new_string("finished"));
    json_object_object_add(st, "reason", json_object_new_string(cp_reason));
    json_object_object_add(st, "segment", json_object_new_int((int)cp_seg));
    json_object_object_add(st, "bytes", json_object_new_int64(cp_bytes));
    json_object_object_add(st, "records", json_object_new_uint64(cp_records));
    json_object_object_add(st, "dropped", json_object_new_uint64(cp_dq + cp_disc));
    json_object_object_add(st, "dropped_queue", json_object_new_uint64(cp_dq));
    json_object_object_add(st, "discarded_queued", json_object_new_uint64(cp_disc));
    json_object_object_add(st, "truncated_records", json_object_new_uint64(cp_trunc));
    json_object_object_del(st, "completed");
    if (notice)
        json_object_object_add(st, "resume_error", json_object_new_string(notice));
    return write_json_atomic(dirfd, "status.json", st);
}

static void mark_stale_recording_interrupted(int dirfd)
{
    struct json_object *st = read_json_safe(dirfd, "status.json");
    if (!st)
        return;
    struct json_object *o = NULL;
    const char *state = (json_object_object_get_ex(st, "state", &o) &&
                         json_object_is_type(o, json_type_string)) ?
                        json_object_get_string(o) : NULL;
    const char *id = (json_object_object_get_ex(st, "id", &o) && json_object_is_type(o, json_type_string)) ?
                     json_object_get_string(o) : NULL;
    const char *mode = (json_object_object_get_ex(st, "mode", &o) && json_object_is_type(o, json_type_string)) ?
                       json_object_get_string(o) : NULL;
    int64_t raw_cap_i = (json_object_object_get_ex(st, "cap_bytes", &o) && json_object_is_type(o, json_type_int)) ?
                        json_object_get_int64(o) : 0;
    int64_t dur_i = (json_object_object_get_ex(st, "duration_seconds", &o) && o != NULL &&
                     json_object_is_type(o, json_type_int)) ? json_object_get_int64(o) : 0;

    if (state && strcmp(state, "recording") == 0) {
        struct json_object *cp = NULL;
        bool recovered = false;
        if (json_object_object_get_ex(st, "completed", &cp) && json_object_is_type(cp, json_type_object)) {
            const char *cp_reason = (json_object_object_get_ex(cp, "reason", &o) && json_object_is_type(o, json_type_string)) ?
                                    json_object_get_string(o) : NULL;
            int64_t cp_bytes = (json_object_object_get_ex(cp, "bytes", &o) && json_object_is_type(o, json_type_int)) ?
                               json_object_get_int64(o) : -1;
            uint64_t cp_records = (json_object_object_get_ex(cp, "records", &o) && json_object_is_type(o, json_type_int)) ?
                                  json_object_get_uint64(o) : 0;
            int64_t cp_seg = (json_object_object_get_ex(cp, "segment", &o) && json_object_is_type(o, json_type_int)) ?
                             json_object_get_int64(o) : -1;
            uint64_t cp_dq = (json_object_object_get_ex(cp, "dropped_queue", &o) && json_object_is_type(o, json_type_int)) ?
                             json_object_get_uint64(o) : 0;
            uint64_t cp_disc = (json_object_object_get_ex(cp, "discarded_queued", &o) && json_object_is_type(o, json_type_int)) ?
                               json_object_get_uint64(o) : 0;
            uint64_t cp_trunc = (json_object_object_get_ex(cp, "truncated_records", &o) && json_object_is_type(o, json_type_int)) ?
                                json_object_get_uint64(o) : 0;
            recovered = try_restore_completed_prefix(
                dirfd, st, id, mode, raw_cap_i, dur_i, cp_reason, cp_bytes, cp_records, cp_seg,
                cp_dq, cp_disc, cp_trunc,
                "Resumed segment was interrupted; restored the previously completed capture.");
        }
        if (recovered) {
            unlinkat(dirfd, "request.json", 0);
        } else {
            json_object_object_add(st, "state", json_object_new_string("interrupted"));
            json_object_object_add(st, "reason", json_object_new_string("interrupted"));
            write_json_atomic(dirfd, "status.json", st);
        }
    } else if (state && strcmp(state, "finished") == 0) {
        /* Recover a validated completed prefix if a prior crash occurred between resume-marker append
         * and status.json publication, and clear any stale pre-restart pending request.json. */
        const char *reason = (json_object_object_get_ex(st, "reason", &o) && json_object_is_type(o, json_type_string)) ?
                             json_object_get_string(o) : NULL;
        int64_t prev_bytes_i = (json_object_object_get_ex(st, "bytes", &o) && json_object_is_type(o, json_type_int)) ?
                               json_object_get_int64(o) : -1;
        uint64_t prev_records = (json_object_object_get_ex(st, "records", &o) && json_object_is_type(o, json_type_int)) ?
                                json_object_get_uint64(o) : 0;
        int64_t prev_seg_i = (json_object_object_get_ex(st, "segment", &o) && json_object_is_type(o, json_type_int)) ?
                             json_object_get_int64(o) : 0;
        uint64_t prev_dq = (json_object_object_get_ex(st, "dropped_queue", &o) && json_object_is_type(o, json_type_int)) ?
                           json_object_get_uint64(o) : 0;
        uint64_t prev_disc = (json_object_object_get_ex(st, "discarded_queued", &o) && json_object_is_type(o, json_type_int)) ?
                             json_object_get_uint64(o) : 0;
        uint64_t prev_trunc = (json_object_object_get_ex(st, "truncated_records", &o) && json_object_is_type(o, json_type_int)) ?
                              json_object_get_uint64(o) : 0;
        if (id && mode && reason && prev_bytes_i > 0 && prev_seg_i >= 0) {
            struct stat fst;
            if (fstatat(dirfd, "events.jsonl", &fst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(fst.st_mode)) {
                if ((uint64_t)fst.st_size > (uint64_t)prev_bytes_i) {
                    if (!try_restore_completed_prefix(
                            dirfd, st, id, mode, raw_cap_i, dur_i, reason, prev_bytes_i,
                            prev_records, prev_seg_i, prev_dq, prev_disc, prev_trunc, NULL)) {
                        json_object_object_add(st, "state", json_object_new_string("interrupted"));
                        json_object_object_add(st, "reason", json_object_new_string("write-error"));
                        write_json_atomic(dirfd, "status.json", st);
                    }
                }
            }
            /* Clear any stale pre-restart pending request so the completed capture is cleanly downloadable. */
            unlinkat(dirfd, "request.json", 0);
        }
    }
    json_object_put(st);
}

static int open_evidence_directory(const char *directory, bool prepare)
{
    if (!directory || directory[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    const char *slash = strrchr(directory, '/');
    if (!slash || !slash[1] || !strcmp(slash + 1, ".") || !strcmp(slash + 1, "..")) {
        errno = EINVAL;
        return -1;
    }
    const char *leaf = slash + 1;
    size_t plen = slash == directory ? 1 : (size_t)(slash - directory);
    char *parent_path = strndup(directory, plen);
    if (!parent_path)
        return -1;

    int pfd = native_runtime_directory(directory, prepare);
    if (pfd == -2) {
        free(parent_path);
        return -2; /* Parent runtime dir absent but creatable under safe ancestor; no preflight side effects. */
    }
    if (pfd < 0 && errno == EACCES) {
        /* Allow an existing safe shared parent (e.g., /tmp 1777 or /run 0755 owned by root/euid),
         * while still rejecting symlinks (O_NOFOLLOW) and unsafe group/world-writable non-sticky parents. */
        int saved = errno;
        struct stat lst;
        if (lstat(parent_path, &lst) == 0) {
            int fd = open(parent_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                struct stat pst;
                if (fstat(fd, &pst) == 0 && S_ISDIR(pst.st_mode) &&
                    (pst.st_uid == 0 || pst.st_uid == geteuid()) &&
                    (!(pst.st_mode & 022) || (pst.st_mode & S_ISVTX))) {
                    pfd = fd;
                } else {
                    close(fd);
                    errno = EACCES;
                }
            }
        } else {
            errno = saved;
        }
    }
    if (pfd < 0) {
        int err = errno;
        free(parent_path);
        errno = err;
        return -1;
    }

    if (prepare && mkdirat(pfd, leaf, 0700) != 0 && errno != EEXIST) {
        int err = errno;
        close(pfd);
        free(parent_path);
        errno = err;
        return -1;
    }

    int dirfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (!prepare && dirfd < 0 && errno == ENOENT) {
        if (access(parent_path, W_OK | X_OK) == 0) {
            close(pfd);
            free(parent_path);
            return -2;
        }
    }
    int open_err = errno;
    close(pfd);
    free(parent_path);
    if (dirfd < 0) {
        errno = open_err;
        return -1;
    }

    struct stat st;
    if (fstat(dirfd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        !native_runtime_owner(st.st_uid) || (st.st_mode & 0777) != 0700) {
        close(dirfd);
        errno = EPERM;
        return -1;
    }
    if (prepare && native_runtime_switching() && st.st_uid == 0) {
        /* Migrate only known, private legacy files in a root-owned directory. */
        const char *names[] = { "status.json", "events.jsonl", "request.json" };
        for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            int fd = openat(dirfd, names[i], O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0 && errno == ENOENT)
                continue;
            struct stat file;
            bool safe = fd >= 0 && !fstat(fd, &file) && S_ISREG(file.st_mode) &&
                file.st_nlink == 1 && !file.st_uid && !(file.st_mode & 022) && !native_runtime_chown(fd);
            if (fd >= 0)
                close(fd);
            if (!safe) {
                close(dirfd);
                return -1;
            }
        }
        if (native_runtime_chown(dirfd)) {
            close(dirfd);
            return -1;
        }
    }
    return dirfd;
}

int native_evidence_check(const char *directory)
{
    int fd = open_evidence_directory(directory, false);
    if (fd < 0 && fd != -2) {
        int err = errno;
        fprintf(stderr, "Invalid or unsafe native evidence directory %s: %s\n",
                directory ? directory : "(null)", strerror(err));
        errno = err;
        return -1;
    }
    if (fd >= 0)
        close(fd);
    return 0;
}

struct native_evidence *native_evidence_prepare(const char *directory)
{
    int dirfd = open_evidence_directory(directory, true);
    if (dirfd < 0) {
        int err = errno;
        fprintf(stderr, "Cannot open native evidence directory %s: %s\n",
                directory ? directory : "(null)", strerror(err));
        errno = err;
        return NULL;
    }
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) {
        close(dirfd);
        return NULL;
    }
    /* Watch the exact validated dirfd inode via /proc/self/fd to avoid path/fd TOCTOU. */
    char fdpath[64];
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", dirfd);
    int wfd = inotify_add_watch(ifd, fdpath, IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE | IN_ONLYDIR);
    if (wfd < 0) {
        close(ifd);
        close(dirfd);
        return NULL;
    }
    int wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int shut = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wake < 0 || shut < 0) {
        if (wake >= 0) close(wake);
        if (shut >= 0) close(shut);
        close(ifd);
        close(dirfd);
        return NULL;
    }
    struct evidence_impl *ev = calloc(1, sizeof(*ev));
    if (!ev) {
        close(shut);
        close(wake);
        close(ifd);
        close(dirfd);
        return NULL;
    }
    ev->dirfd = dirfd;
    ev->inotify_fd = ifd;
    ev->watch_fd = wfd;
    ev->wake_fd = wake;
    ev->shutdown_fd = shut;
    ev->log_fd = -1;
    pthread_mutex_init(&ev->lock, NULL);
    atomic_init(&ev->pub.active_gen, 0);
    for (unsigned i = 0; i < 4; ++i) {
        atomic_init(&ev->contended[i].gen, 0);
        atomic_init(&ev->contended[i].count, 0);
    }

    return &ev->pub;
}

int native_evidence_start(struct native_evidence *evidence)
{
    if (!evidence)
        return 0;
    struct evidence_impl *ev = (struct evidence_impl *)evidence;
    mark_stale_recording_interrupted(ev->dirfd);
    sigset_t thread_signals, saved_mask;
    sigemptyset(&thread_signals);
    sigaddset(&thread_signals, SIGINT);
    sigaddset(&thread_signals, SIGTERM);
    sigaddset(&thread_signals, SIGUSR1);
    int mask_rc = pthread_sigmask(SIG_BLOCK, &thread_signals, &saved_mask);
    if (mask_rc) {
        errno = mask_rc;
        return -1;
    }
    int rc = pthread_create(&ev->thread, NULL, evidence_thread_main, ev);
    pthread_sigmask(SIG_SETMASK, &saved_mask, NULL);
    if (rc) {
        errno = rc;
        return -1;
    }
    ev->thread_started = true;
    return 0;
}

struct native_evidence *native_evidence_open(const char *directory)
{
    struct native_evidence *ev = native_evidence_prepare(directory);
    if (native_evidence_start(ev)) {
        native_evidence_close(ev);
        return NULL;
    }
    return ev;
}

void native_evidence_close(struct native_evidence *evidence)
{
    if (!evidence)
        return;
    struct evidence_impl *ev = (struct evidence_impl *)evidence;
    atomic_store_explicit(&ev->pub.active_gen, 0, memory_order_release);
    if (ev->thread_started) {
        wake_fd_signal(ev->shutdown_fd);
        pthread_join(ev->thread, NULL);
        ev->thread_started = false;
    }
    free(ev->ring);
    if (ev->log_fd >= 0)
        close(ev->log_fd);
    pthread_mutex_destroy(&ev->lock);
    close(ev->shutdown_fd);
    close(ev->wake_fd);
    close(ev->inotify_fd);
    close(ev->dirfd);
    free(ev);
}

static void enqueue_nonblocking(struct evidence_impl *ev, const struct evidence_record *rec)
{
    bool locked = false;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        if (pthread_mutex_trylock(&ev->lock) == 0) {
            locked = true;
            break;
        }
    }
    if (!locked) {
        unsigned slot = (unsigned)(rec->session_gen & 3);
        if (atomic_load_explicit(&ev->pub.active_gen, memory_order_acquire) == rec->session_gen &&
            atomic_load_explicit(&ev->contended[slot].gen, memory_order_acquire) == rec->session_gen)
            atomic_fetch_add_explicit(&ev->contended[slot].count, 1, memory_order_relaxed);
        return;
    }
    if (ev->session_gen != rec->session_gen) {
        /* Stale generation: do not contaminate next session's ring or counters. */
        pthread_mutex_unlock(&ev->lock);
        return;
    }
    if (!ev->ring || !ev->ring_active) {
        ev->dropped_late++;
        pthread_mutex_unlock(&ev->lock);
        return;
    }
    if (ev->ring_count >= ev->ring_capacity) {
        ev->dropped_full++;
        pthread_mutex_unlock(&ev->lock);
        return;
    }
    bool was_empty = ev->ring_count == 0;
    ev->ring[ev->ring_tail] = *rec;
    ev->ring_tail = (ev->ring_tail + 1) % ev->ring_capacity;
    ev->ring_count++;
    pthread_mutex_unlock(&ev->lock);
    if (was_empty)
        wake_fd_signal(ev->wake_fd);
}

void native_evidence_emit_flow(struct native_evidence *evidence, uint64_t session_gen,
                               unsigned worker, uint64_t epoch, uint64_t flow_id,
                               const struct native_dpi_event *event,
                               enum native_identity_state identity,
                               enum native_retire_reason retire_reason,
                               const uint8_t observed_dscp[2],
                               enum native_evidence_eval evaluation, const char *rule,
                               int requested_dscp, bool submitted, uint64_t submission)
{
    if (!evidence || !session_gen || !event || native_evidence_active_gen(evidence) != session_gen)
        return;
    struct evidence_impl *ev = (struct evidence_impl *)evidence;
    struct evidence_record rec = {0};
    rec.kind = evidence_rec_flow;
    rec.session_gen = session_gen;
    rec.mono_sec = mono_seconds();
    rec.worker = worker;
    rec.epoch = epoch;
    rec.flow_id = flow_id;
    rec.phase = event->kind;
    rec.identity = identity;
    rec.retire_reason = retire_reason;
    rec.evaluation = evaluation;
    rec.tuple = event->tuple;
    rec.vlan = (uint16_t)event->vlan;
    rec.confidence = event->has_label ? event->confidence : event->observed_confidence;
    rec.packets[0] = event->packets[0];
    rec.packets[1] = event->packets[1];
    rec.bytes[0] = event->bytes[0];
    rec.bytes[1] = event->bytes[1];
    rec.observed_dscp[0] = observed_dscp ? observed_dscp[0] : native_dscp_unavailable;
    rec.observed_dscp[1] = observed_dscp ? observed_dscp[1] : native_dscp_unavailable;
    rec.observed_dscp_lifetime = event->observed_dscp_lifetime;
    rec.requested_dscp = requested_dscp;
    rec.submitted = submitted;
    rec.submission = submission;
    const char *proto = event->protocol ? event->protocol : event->observed_protocol;
    const char *app = event->application ? event->application : event->observed_application;
    const char *cat = event->category ? event->category : event->observed_category;
    const char *host = event->hostname ? event->hostname : event->observed_hostname;
    bool trunc = false;
    trunc |= copy_text(rec.protocol, sizeof(rec.protocol), proto);
    trunc |= copy_text(rec.application, sizeof(rec.application), app);
    trunc |= copy_text(rec.category, sizeof(rec.category), cat);
    trunc |= copy_text(rec.hostname, sizeof(rec.hostname), host);
    trunc |= copy_text(rec.rule, sizeof(rec.rule), rule);
    rec.truncated = trunc;
    enqueue_nonblocking(ev, &rec);
}

void native_evidence_emit_enforcement(struct native_evidence *evidence, uint64_t session_gen,
                                      unsigned worker, uint64_t epoch, uint64_t submission,
                                      const char *rule, int requested_dscp, const char *outcome)
{
    if (!evidence || !session_gen || !submission || native_evidence_active_gen(evidence) != session_gen)
        return;
    struct evidence_impl *ev = (struct evidence_impl *)evidence;
    struct evidence_record rec = {0};
    rec.kind = evidence_rec_enforcement;
    rec.session_gen = session_gen;
    rec.mono_sec = mono_seconds();
    rec.worker = worker;
    rec.epoch = epoch;
    rec.submission = submission;
    rec.requested_dscp = requested_dscp;
    bool trunc = false;
    trunc |= copy_text(rec.rule, sizeof(rec.rule), rule);
    trunc |= copy_text(rec.outcome, sizeof(rec.outcome), outcome);
    rec.truncated = trunc;
    enqueue_nonblocking(ev, &rec);
}
