// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE

#include "native_parallel.h"
#include "flow_owner.h"
#include "native_evidence.h"
#include "native_runtime.h"
#include "native_policy.h"
#include "native_query.h"

#include <errno.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
    event_batch = 64,
    command_drain_limit = 512,
    command_channel_bytes = 524288,
    publish_timeout_ms = 25,
    publish_cooldown_ms = 250,
    destroy_queue_capacity = 1024,
    ring_timeout_ms = tc_maintenance_interval_ms,
    recent_results = 32,
};

struct native_command {
    struct conntrack_identity identity;
    unsigned winner; /* Zero is no match, otherwise the immutable policy index plus one. */
    enum enforcement_event event;
    uint8_t mirror_dscp;
    bool mirror_from_reply;
    unsigned owner;
    uint64_t submission;
    uint64_t epoch;
    uint64_t evidence_gen;
};

struct query_request {
    uint64_t serial;
    unsigned limit;
    bool start;
    bool detail;
    bool recent;
    bool projection;
    struct native_flow_key key;
};

struct query_reply {
    uint64_t serial;
    uint64_t submissions[native_projection_rows];
    int more;
};

struct writer_result {
    uint64_t submission;
    int outcome;
};

struct destroy_queue {
    pthread_mutex_t lock;
    bool lock_ready;
    struct conntrack_identity *entries;
    unsigned capacity, head, tail, count;
    bool signaled, overflowed;
    uint64_t epoch;
    unsigned long overflows;
    int wake_fd;
};

struct parallel_owner {
    struct native_parallel *parallel;
    struct conntrack *tracker;
    struct destroy_queue destroys;
    int query[2];
    unsigned index;
    uint64_t submissions, worker_epoch, pending_epoch, writer_epoch;
    unsigned long changed;
    uint64_t publish_cooldown_until_ns;
    atomic_ulong dropped_commands;
};

struct native_parallel {
    struct native_workers *workers;
    struct conntrack *tracker;
    struct enforcer *enforcer;
    struct native_evidence *evidence;
    const struct policy *policy;
    const char *device;
    const uint8_t *capture_mac;
    unsigned count, recent_limit, recent_ttl;
    bool wan, standard_conntrack, watch_failed, recent_oom;
    int commands[2], replies[2], worker_stop_fd;
    unsigned query_owner;
    bool query_start, query_recent, query_projection;
    uint64_t query_serial, processed[native_worker_max];
    struct writer_result (*results)[recent_results];
    unsigned long stale, destroy_routes, split_destroys;
    struct parallel_owner owners[native_worker_max];
};

static int packet_channel(int fds[2], int capacity)
{
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds))
        return -1;
    return setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity));
}

static int send_record(int fd, const void *record, size_t size)
{
    ssize_t sent;
    do {
        sent = send(fd, record, size, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    return sent == (ssize_t)size ? 0 : -1;
}

static int receive_record(int fd, void *record, size_t size)
{
    ssize_t received;
    do {
        received = recv(fd, record, size, MSG_TRUNC);
    } while (received < 0 && errno == EINTR);
    if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return 0;
    if (received != (ssize_t)size) {
        if (received >= 0)
            errno = EPROTO;
        return -1;
    }
    return 1;
}

static int destroy_queue_init(struct destroy_queue *queue, unsigned capacity)
{
    memset(queue, 0, sizeof(*queue));
    queue->wake_fd = -1;
    if (!capacity) {
        errno = EINVAL;
        return -1;
    }
    queue->entries = calloc(capacity, sizeof(*queue->entries));
    if (!queue->entries)
        return -1;
    int rc = pthread_mutex_init(&queue->lock, NULL);
    if (rc) {
        free(queue->entries);
        queue->entries = NULL;
        errno = rc;
        return -1;
    }
    queue->lock_ready = true;
    queue->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (queue->wake_fd < 0) {
        int saved = errno;
        pthread_mutex_destroy(&queue->lock);
        queue->lock_ready = false;
        free(queue->entries);
        queue->entries = NULL;
        errno = saved;
        return -1;
    }
    queue->capacity = capacity;
    return 0;
}

static void destroy_queue_close(struct destroy_queue *queue)
{
    if (queue->wake_fd >= 0) {
        close(queue->wake_fd);
        queue->wake_fd = -1;
    }
    if (queue->lock_ready) {
        pthread_mutex_destroy(&queue->lock);
        queue->lock_ready = false;
    }
    free(queue->entries);
    queue->entries = NULL;
}

static int signal_destroy_queue(struct destroy_queue *queue)
{
    if (queue->signaled)
        return 0;
    const uint64_t one = 1;
    ssize_t wrote;
    do {
        wrote = write(queue->wake_fd, &one, sizeof(one));
    } while (wrote < 0 && errno == EINTR);
    if (wrote < 0 && errno != EAGAIN)
        return -1;
    queue->signaled = true;
    return 0;
}

static int enqueue_destroy(struct parallel_owner *owner, const struct conntrack_identity *identity)
{
    struct destroy_queue *queue = &owner->destroys;
    pthread_mutex_lock(&queue->lock);
    if (!queue->overflowed) {
        if (queue->count < queue->capacity) {
            queue->entries[queue->tail] = *identity;
            queue->tail = (queue->tail + 1) % queue->capacity;
            queue->count++;
        } else {
            queue->head = queue->tail = queue->count = 0;
            queue->overflowed = true;
            queue->epoch++;
            queue->overflows++;
            owner->writer_epoch = queue->epoch;
        }
    }
    int rc = signal_destroy_queue(queue);
    pthread_mutex_unlock(&queue->lock);
    return rc;
}

static uint64_t mono_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int publish(struct parallel_owner *owner, const struct native_dpi_binding *binding, enum enforcement_event event,
                   unsigned winner, uint8_t mirror_dscp, bool mirror_from_reply, uint64_t submission, uint64_t evidence_gen)
{
    const struct native_command command = {
        .identity = binding->identity, .winner = winner, .event = event,
        .mirror_dscp = mirror_dscp, .mirror_from_reply = mirror_from_reply,
        .owner = owner->index, .submission = submission, .epoch = owner->worker_epoch,
        .evidence_gen = evidence_gen,
    };
    if (!send_record(owner->parallel->commands[1], &command, sizeof(command))) {
        owner->publish_cooldown_until_ns = 0;
        return 0;
    }
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
        perror("Native verdict channel");
        return -1;
    }
    const uint64_t start_ns = mono_ns();
    if (!start_ns)
        goto drop;
    if (owner->publish_cooldown_until_ns && start_ns < owner->publish_cooldown_until_ns)
        goto drop;
    const uint64_t deadline_ns = start_ns + (uint64_t)publish_timeout_ms * 1000000ULL;
    bool timed_out = false;
    for (;;) {
        const uint64_t now_ns = mono_ns();
        if (!now_ns)
            break;
        if (now_ns >= deadline_ns) {
            timed_out = true;
            break;
        }
        uint64_t rem_ns = deadline_ns - now_ns;
        int rem_ms = (int)((rem_ns + 999999ULL) / 1000000ULL);
        if (rem_ms < 1)
            rem_ms = 1;
        struct pollfd waits[2] = {
            { .fd = owner->parallel->commands[1], .events = POLLOUT },
            { .fd = owner->parallel->worker_stop_fd, .events = POLLIN },
        };
        nfds_t nfds = waits[1].fd >= 0 ? 2 : 1;
        int ready = poll(waits, nfds, rem_ms);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("Native verdict channel poll");
            return -1;
        }
        if (ready == 0) {
            timed_out = true;
            break;
        }
        if (nfds == 2 && waits[1].revents)
            break;
        if (waits[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            errno = EPIPE;
            perror("Native verdict channel");
            return -1;
        }
        if (!send_record(owner->parallel->commands[1], &command, sizeof(command))) {
            owner->publish_cooldown_until_ns = 0;
            return 0;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            perror("Native verdict channel");
            return -1;
        }
    }
    if (timed_out) {
        const uint64_t now_ns = mono_ns();
        if (now_ns)
            owner->publish_cooldown_until_ns = now_ns + (uint64_t)publish_cooldown_ms * 1000000ULL;
    }
drop:
    if (atomic_fetch_add_explicit(&owner->dropped_commands, 1, memory_order_relaxed) == 0)
        fprintf(stderr, "Native worker %u verdict channel saturated; dropping overflow verdicts\n",
                owner->index);
    return 1;
}

static enum native_dpi_admission admit(void *data, const struct flow_tuple *tuple,
    uint64_t captured_usec, const struct native_dpi_pending *pending, struct native_dpi_binding *binding)
{
    struct parallel_owner *owner = data;
    struct native_parallel *parallel = owner->parallel;
    struct conntrack_result ct;
    int found = conntrack_find(owner->tracker, tuple, &ct);
    if (found == 0)
        return binding->bound ? dpi_reject : dpi_wait;
    if (found < 0) {
        perror("Native worker conntrack lookup");
        return dpi_error;
    }
    if (!ct.confirmed)
        return binding->bound ? dpi_reject : dpi_wait;
    if ((ct.source_nat && ct.destination_nat) ||
        !native_policy_matches_wire(tuple, &ct, parallel->wan))
        return dpi_reject;
    if (binding->bound)
        return conntrack_identity_matches(&binding->identity, &ct) ? dpi_bind : dpi_reject;
    if (!parallel->standard_conntrack) {
        if (!ct.started_ns)
            return dpi_reject;
        /* A retired block may contain a packet captured before this entry. */
        if (!pending && ct.started_ns / 1000 >= captured_usec)
            return dpi_wait;
        if (pending && !native_dpi_birth_matches(&ct, pending))
            return dpi_reject;
    }

    *binding = (struct native_dpi_binding) {
        .identity = conntrack_identity_of(&ct), .first_is_reply = ct.reply != ct.reversed,
        .lan_device = parallel->capture_mac && native_policy_lan_device(&ct, parallel->wan),
        .policy_tuple = native_policy_tuple(tuple, &ct, parallel->wan),
    };
    if (!parallel->standard_conntrack && parallel->policy->legacy_retention &&
        publish(owner, binding, new_flow, 0, 0, false, 0, 0) < 0)
        return dpi_error;
    return dpi_bind;
}

static bool same_verdict(const struct rule *left, const struct rule *right, bool observe_exempt)
{
    if (observe_exempt && (left && left->observe) != (right && right->observe))
        return false;
    const struct policy_verdict a = policy_verdict_for(left), b = policy_verdict_for(right);
    return a.mark == b.mark && (!a.mark || (a.dscp == b.dscp && a.preserve == b.preserve &&
        a.retain == b.retain && a.retain_seconds == b.retain_seconds));
}

static const struct rule *selected(const struct policy *policy, unsigned winner)
{
    return winner ? &policy->rules[winner - 1] : NULL;
}

static unsigned long owner_decisions(void *data)
{
    const struct parallel_owner *owner = data;
    return owner->changed;
}

static void observe_lifecycle(void *data, uint64_t session_gen, const struct native_dpi_event *event,
                              enum native_retire_reason retire_reason)
{
    struct parallel_owner *owner = data;
    native_evidence_emit_flow(owner->parallel->evidence, session_gen, owner->index, owner->worker_epoch,
                              event->flow_id, event, event->identity_state, retire_reason,
                              event->observed_dscp, evidence_eval_none, NULL, -1, false, 0);
}

static int classify(void *data, const struct native_dpi_event *event)
{
    struct parallel_owner *owner = data;
    struct native_evidence *evidence = owner->parallel->evidence;
    const struct policy *policy = owner->parallel->policy;
    struct native_dpi_binding *binding = event->binding;
    if (event->kind == dpi_mirror) {
        if (!policy->dscp_mirror || !event->mirror_dscp || binding->last_verdict > 1)
            return 0;
        struct native_flow_decision *decision = event->decision;
        const uint64_t ev_gen = event->evidence_gen;
        const uint64_t submission = (decision || ev_gen) ? owner->submissions + 1 : 0;
        int pub = publish(owner, binding, classification_mirror, 0, event->mirror_dscp, event->mirror_from_reply, submission, ev_gen);
        if (pub < 0)
            return -1;
        if (pub > 0)
            return 0;
        if (submission)
            owner->submissions = submission;
        if (decision) {
            decision->evaluated = true;
            decision->unresolved = false;
            decision->mirrored = true;
            decision->rule = NULL;
            decision->requested_dscp = (int)event->mirror_dscp;
            decision->submission = submission;
        }
        owner->changed++;
        return 0;
    }
    if (event->kind != dpi_guessed && !native_dpi_evaluates(event->kind, event->protocol))
        return 0;
    const struct native_flow input = {
        .tuple = binding->policy_tuple, .event = event, .wan_capture = owner->parallel->wan,
        .capture_interface = owner->parallel->device, .capture_mac = owner->parallel->capture_mac,
    };
    const struct rule *rule = NULL;
    const int match = native_policy_match(policy, &input, NULL, NULL, &rule, NULL);
    if (match == policy_match_error)
        return -1;
    /* Zero is also a legitimate no-match result. Store the first result
     * offset by one so it can withdraw a provisional inherited verdict. */
    unsigned winner = rule ? (unsigned)(rule - policy->rules) + 1 : 0;
    const bool unresolved = match == policy_match_unresolved;
    const int req_dscp = rule && !rule->observe ? (int)rule->dscp : -1;
    const char *rule_name = rule ? rule->name : NULL;
    const uint64_t ev_gen = event->evidence_gen;
    struct native_flow_decision *decision = event->decision;
    if (unresolved) {
        if (decision) {
            decision->evaluated = true;
            decision->unresolved = true;
            decision->mirrored = false;
            decision->rule = rule_name;
            decision->requested_dscp = req_dscp;
        }
        if (ev_gen)
            native_evidence_emit_flow(evidence, ev_gen, owner->index, owner->worker_epoch, event->flow_id,
                                      event, event->identity_state, native_retire_none,
                                      event->observed_dscp, evidence_eval_unresolved, rule_name,
                                      req_dscp, false, 0);
        return 0;
    }
    /* DPI only emits a revision when its label changes. A timed retention
     * deadline can change even when the packet marking verdict stays the same. */
    const bool refresh_retention = event->kind == dpi_revision &&
        rule && !rule->observe && rule->retain && rule->retain_seconds;
    if (binding->last_verdict && same_verdict(selected(policy, binding->last_verdict - 1), rule,
                                              policy->strict_wash || policy->dscp_mirror) &&
        !refresh_retention) {
        if (decision) {
            const bool mirrored = !rule && policy->dscp_mirror && event->mirror_dscp > 0;
            decision->evaluated = true;
            decision->unresolved = false;
            decision->mirrored = mirrored;
            decision->rule = rule_name;
            decision->requested_dscp = mirrored ? (int)event->mirror_dscp : req_dscp;
        }
        if (ev_gen)
            native_evidence_emit_flow(evidence, ev_gen, owner->index, owner->worker_epoch, event->flow_id,
                                      event, event->identity_state, native_retire_none,
                                      event->observed_dscp, evidence_eval_unchanged, rule_name,
                                      req_dscp, false, 0);
        return 0;
    }
    const uint64_t submission = (decision || ev_gen) ? owner->submissions + 1 : 0;
    const bool unknown = event->kind == dpi_unknown && !rule;
    const bool mirror_fallback = !rule && policy->dscp_mirror && event->mirror_dscp > 0;
    const int final_dscp = mirror_fallback ? (int)event->mirror_dscp : req_dscp;
    int pub = publish(owner, binding,
                      mirror_fallback ? (unknown ? classification_mirror : classification_mirror_fallback)
                                      : (unknown ? classification_unresolved : classification),
                      winner, mirror_fallback ? event->mirror_dscp : 0,
                      mirror_fallback && event->mirror_from_reply, submission, ev_gen);
    if (pub < 0)
        return -1;
    if (ev_gen) {
        enum native_evidence_eval ev_kind = rule ? (rule->observe ? evidence_eval_observe : evidence_eval_matched)
                                                 : evidence_eval_unmatched;
        native_evidence_emit_flow(evidence, ev_gen, owner->index, owner->worker_epoch, event->flow_id,
                                  event, event->identity_state, native_retire_none,
                                  event->observed_dscp, ev_kind, rule_name, final_dscp,
                                  pub == 0, pub == 0 ? submission : 0);
    }
    if (pub > 0)
        return 0;
    if (submission)
        owner->submissions = submission;
    if (decision) {
        decision->evaluated = true;
        decision->unresolved = false;
        decision->mirrored = mirror_fallback;
        decision->rule = rule_name;
        decision->requested_dscp = final_dscp;
        decision->submission = submission;
    }
    /* A later definitive no-match must still be able to withdraw a restored mark. */
    if (!unknown)
        binding->last_verdict = winner + 1;
    owner->changed++;
    return 0;
}

static unsigned route(const struct native_parallel *parallel, const struct flow_tuple *tuple)
{
    return owner_pair(tuple->src, tuple->dst, tuple->family == AF_INET6) % parallel->count;
}

static int destroyed(void *data, const struct conntrack_result *notice)
{
    struct native_parallel *parallel = data;
    if (enforcer_connection_destroyed(parallel->enforcer, notice) < 0) {
        parallel->watch_failed = true;
        return -1;
    }
    const struct conntrack_identity identity = conntrack_identity_of(notice);
    const unsigned original = route(parallel, &identity.original);
    const unsigned reply = identity.response.family ? route(parallel, &identity.response) : original;
    if (enqueue_destroy(&parallel->owners[original], &identity) ||
        (reply != original && enqueue_destroy(&parallel->owners[reply], &identity))) {
        perror("Native DESTROY channel");
        parallel->watch_failed = true;
        return -1;
    }
    parallel->destroy_routes++;
    parallel->split_destroys += reply != original;
    return 0;
}

static int handle_destroy(void *data, struct native_dpi *dpi)
{
    struct parallel_owner *owner = data;
    struct destroy_queue *queue = &owner->destroys;
    struct conntrack_identity batch[event_batch];
    unsigned drained = 0;
    bool cleared = false;
    for (;;) {
        pthread_mutex_lock(&queue->lock);
        if (!cleared) {
            uint64_t value = 0;
            ssize_t got;
            do {
                got = read(queue->wake_fd, &value, sizeof(value));
            } while (got < 0 && errno == EINTR);
            if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                int saved = errno;
                pthread_mutex_unlock(&queue->lock);
                errno = saved;
                return -1;
            }
            cleared = true;
        }
        if (queue->overflowed) {
            const uint64_t next_epoch = queue->epoch;
            queue->overflowed = false;
            queue->signaled = false;
            pthread_mutex_unlock(&queue->lock);
            native_dpi_reset(dpi);
            owner->pending_epoch = next_epoch;
            return 1;
        }
        unsigned take = queue->count;
        if (take > event_batch)
            take = event_batch;
        if (take > queue->capacity - drained)
            take = queue->capacity - drained;
        for (unsigned i = 0; i < take; ++i) {
            batch[i] = queue->entries[queue->head];
            queue->head = (queue->head + 1) % queue->capacity;
        }
        queue->count -= take;
        const bool more = queue->count != 0;
        const bool capped = drained + take >= queue->capacity;
        if (!more) {
            queue->signaled = false;
        } else if (capped) {
            queue->signaled = false;
            if (signal_destroy_queue(queue)) {
                int saved = errno;
                pthread_mutex_unlock(&queue->lock);
                errno = saved;
                return -1;
            }
        }
        pthread_mutex_unlock(&queue->lock);
        for (unsigned i = 0; i < take; ++i)
            native_dpi_forget_identity(dpi, &batch[i]);
        drained += take;
        if (!more || capped)
            break;
    }
    return 0;
}

static void handle_recovered(void *data)
{
    struct parallel_owner *owner = data;
    owner->worker_epoch = owner->pending_epoch;
}

struct query_page {
    struct parallel_owner *owner;
    struct json_object *rows;
    struct query_reply reply;
    bool detail, projection;
    struct native_projection projected;
};

static int project_row(void *context, const struct native_flow_summary *flow)
{
    struct query_page *page = context;
    const unsigned submitted = flow->submitted_winner;
    const struct rule *rule = submitted ? selected(page->owner->parallel->policy, submitted - 1) : NULL;
    const bool mirrored = submitted <= 1 && flow->decision->mirrored;
    const struct native_flow_decision decision = {
        .evaluated = submitted != 0 || mirrored, .mirrored = mirrored,
        .rule = rule ? rule->name : NULL,
        .requested_dscp = mirrored ? flow->decision->requested_dscp :
                          (rule && !rule->observe ? (int)rule->dscp : -1),
    };
    page->reply.submissions[json_object_array_length(page->rows)] = flow->decision->submission;
    if (page->projection)
        return native_query_project(&page->projected, flow, (int)page->owner->index, &decision);
    return native_query_append(page->rows, flow, (int)page->owner->index, &decision, page->detail);
}

static void handle_query(void *context, struct native_dpi *dpi)
{
    struct parallel_owner *owner = context;
    struct query_request request;
    if (receive_record(owner->query[0], &request, sizeof(request)) != 1)
        return;

    struct query_page page = {
        .owner = owner, .rows = json_object_new_array(), .reply = { .serial = request.serial, .more = -1 },
        .detail = request.detail, .projection = request.projection,
    };
    page.projected.rows = page.rows;
    if (page.rows) {
        if (request.recent)
            page.reply.more = request.detail ?
                native_dpi_recent_selected(dpi, &request.key, 0, project_row, &page) :
                native_dpi_recent_page_limit(dpi, request.start, request.limit, 0, project_row, &page);
        else
            page.reply.more = request.detail ?
                native_dpi_selected(dpi, &request.key, project_row, &page) :
                native_dpi_page_limit(dpi, request.start, request.limit, project_row, &page);
    }
    size_t length = 0;
    const char *data = page.reply.more >= 0 ?
        json_object_to_json_string_length(page.rows, JSON_C_TO_STRING_PLAIN, &length) : NULL;
    if (page.reply.more >= 0 && (!data || length > native_query_bytes)) {
        page.reply.more = -1;
        length = 0;
    }
    struct iovec parts[] = {
        { .iov_base = &page.reply, .iov_len = sizeof(page.reply) },
        { .iov_base = (void *)data, .iov_len = length },
    };
    struct msghdr message = { .msg_iov = parts, .msg_iovlen = 2 };
    /* A full result socket only affects queries. Capture keeps draining. */
    (void)sendmsg(owner->parallel->replies[1], &message, MSG_NOSIGNAL | MSG_DONTWAIT);
    json_object_put(page.rows);
}

static int request_page(struct native_parallel *parallel, struct json_object *rows)
{
    const struct query_request request = {
        .serial = ++parallel->query_serial, .start = parallel->query_start, .recent = parallel->query_recent,
        .projection = parallel->query_projection,
        .limit = (parallel->query_projection ? native_projection_rows : native_flow_page_rows) -
                 json_object_array_length(rows),
    };
    const int fd = parallel->owners[parallel->query_owner].query[1];
    return send_record(fd, &request, sizeof(request)) ? -1 : native_page_wait;
}

bool native_parallel_recent_enabled(const struct native_parallel *parallel)
{
    return parallel && parallel->recent_limit > 0;
}

bool native_parallel_recent_oom(const struct native_parallel *parallel)
{
    return parallel && parallel->recent_oom;
}

int native_parallel_page_feed(struct native_parallel *parallel, bool start, bool recent, bool projection,
                              struct json_object *rows)
{
    if (start) {
        parallel->query_owner = 0;
        parallel->query_start = true;
        parallel->query_recent = recent;
        parallel->query_projection = projection;
    }
    return request_page(parallel, rows);
}

int native_parallel_detail_feed(struct native_parallel *parallel, unsigned owner,
                                const struct native_flow_key *key, bool recent)
{
    if (owner >= parallel->count)
        return 0;
    const struct query_request request = {
        .serial = ++parallel->query_serial, .detail = true, .recent = recent, .key = *key,
    };
    return send_record(parallel->owners[owner].query[1], &request, sizeof(request)) ? -1 : native_page_wait;
}

int native_parallel_detail(struct native_parallel *parallel, unsigned owner, const struct native_flow_key *key)
{
    return native_parallel_detail_feed(parallel, owner, key, false);
}

static const char *writer_outcome(const struct native_parallel *parallel, unsigned owner,
                                  uint64_t submission, int dscp, bool detail)
{
    if (!submission)
        return "unavailable";
    if (submission > parallel->processed[owner])
        return "pending";
    const struct writer_result *record = &parallel->results[owner][submission % recent_results];
    if (record->submission != submission || (!detail && record->outcome == native_writer_stale))
        return "unavailable";
    return native_query_outcome(record->outcome, dscp);
}

static int collect_rows(struct native_parallel *parallel, struct json_object *rows,
                        unsigned owner, size_t limit, bool detail, bool projection)
{
    struct query_reply reply;
    char body[native_query_bytes + 1];
    struct iovec parts[] = {
        { .iov_base = &reply, .iov_len = sizeof(reply) },
        { .iov_base = body, .iov_len = native_query_bytes },
    };
    struct msghdr message = { .msg_iov = parts, .msg_iovlen = 2 };
    ssize_t received = recvmsg(parallel->replies[0], &message, MSG_TRUNC | MSG_DONTWAIT);
    if (received < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? native_page_wait : -1;
    if (received < (ssize_t)sizeof(reply) || (message.msg_flags & MSG_TRUNC))
        return -1;
    if (reply.serial != parallel->query_serial)
        return native_page_wait;
    if (reply.more == native_page_stale)
        return native_page_stale;
    if (reply.more < 0)
        return -1;

    body[received - sizeof(reply)] = '\0';
    struct json_object *page = json_tokener_parse(body);
    if (!json_object_is_type(page, json_type_array)) {
        json_object_put(page);
        return -1;
    }
    const size_t count = json_object_array_length(page);
    if (count > limit) {
        json_object_put(page);
        return -1;
    }
    for (size_t i = 0; i < count; ++i) {
        struct json_object *row = json_object_array_get_idx(page, i);
        struct json_object *decision = projection ? json_object_array_get_idx(row, native_projection_decision) :
            json_object_object_get(row, "decision");
        if (decision) {
            struct json_object *dscp = json_object_object_get(decision, "requested_dscp");
            const char *outcome = writer_outcome(parallel, owner, reply.submissions[i],
                                                  dscp ? json_object_get_int(dscp) : -1, detail);
            json_object_object_add(decision, "enforcement", json_object_new_string(outcome));
        }
        json_object_get(row);
        if (json_object_array_add(rows, row) < 0) {
            json_object_put(row);
            json_object_put(page);
            return -1;
        }
    }
    json_object_put(page);
    return reply.more;
}

int native_parallel_detail_collect(struct native_parallel *parallel, struct json_object *rows, unsigned owner)
{
    return collect_rows(parallel, rows, owner, 1, true, false);
}

int native_parallel_page_collect(struct native_parallel *parallel, struct json_object *rows)
{
    const bool projection = parallel->query_projection;
    int more = collect_rows(parallel, rows, parallel->query_owner,
                            (projection ? native_projection_rows : native_flow_page_rows) -
                            json_object_array_length(rows), false, projection);
    if (more < 0 || more == native_page_wait)
        return more;
    parallel->query_start = !more;
    if (more)
        return more;
    if (++parallel->query_owner == parallel->count)
        return 0;
    /* Keep each projected datagram within one owner's reply budget. */
    if (projection && json_object_array_length(rows)) {
        parallel->query_start = true;
        return 1;
    }
    return request_page(parallel, rows);
}

int native_parallel_check(const char *selector)
{
    if (native_workers_check_selector(selector)) {
        perror("Native fanout selector");
        return -1;
    }
    return 0;
}

void native_parallel_close(struct native_parallel *parallel)
{
    if (!parallel)
        return;
    native_workers_close(parallel->workers);
    for (unsigned i = 0; i < parallel->count; ++i) {
        struct parallel_owner *owner = &parallel->owners[i];
        conntrack_close(owner->tracker);
        destroy_queue_close(&owner->destroys);
        for (unsigned j = 0; j < 2; ++j) {
            if (owner->query[j] >= 0)
                close(owner->query[j]);
        }
    }
    for (unsigned i = 0; i < 2; ++i) {
        if (parallel->commands[i] >= 0)
            close(parallel->commands[i]);
        if (parallel->replies[i] >= 0)
            close(parallel->replies[i]);
    }
    free(parallel->results);
    free(parallel);
}

struct native_parallel *native_parallel_start(const char *device, const char *selector,
    unsigned count, unsigned capacity, unsigned blocks, unsigned ring_retire_ms, uint16_t zone,
    bool wan, bool standard_conntrack, const struct native_dpi_config *config,
    const struct policy *policy, struct conntrack *tracker, struct enforcer *enforcer, bool queries,
    unsigned recent_limit, unsigned recent_ttl, struct native_placement *placement,
    const uint8_t *capture_mac, struct enforcer_handoff *handoff, bool header_rules,
    const struct early_table *early_table, struct native_evidence *evidence)
{
    if (recent_limit > native_recent_max_flows || recent_ttl > native_recent_max_ttl ||
        (recent_limit && !queries)) {
        errno = EINVAL;
        return NULL;
    }
    struct native_parallel *parallel = calloc(1, sizeof(*parallel));
    if (!parallel)
        return NULL;
    parallel->count = count;
    parallel->recent_limit = queries ? recent_limit : 0;
    parallel->recent_ttl = recent_ttl;
    parallel->policy = policy;
    parallel->device = device;
    parallel->capture_mac = capture_mac;
    parallel->tracker = tracker;
    parallel->enforcer = enforcer;
    parallel->evidence = evidence;
    parallel->wan = wan;
    parallel->standard_conntrack = standard_conntrack;
    parallel->commands[0] = parallel->commands[1] = -1;
    parallel->replies[0] = parallel->replies[1] = -1;
    parallel->worker_stop_fd = -1;
    for (unsigned i = 0; i < count; ++i) {
        parallel->owners[i].destroys.wake_fd = -1;
        parallel->owners[i].query[0] = parallel->owners[i].query[1] = -1;
        atomic_init(&parallel->owners[i].dropped_commands, 0);
    }
    if (queries) {
        parallel->results = calloc(count, sizeof(*parallel->results));
        if (!parallel->results || packet_channel(parallel->replies, 2 * native_query_bytes))
            goto error;
    }
    if (packet_channel(parallel->commands, command_channel_bytes) || conntrack_watch(tracker, zone, destroyed, parallel))
        goto error;
    struct native_worker_callbacks callbacks[native_worker_max] = {0};
    for (unsigned i = 0; i < count; ++i) {
        struct parallel_owner *owner = &parallel->owners[i];
        owner->parallel = parallel;
        owner->index = i;
        owner->tracker = conntrack_open(zone);
        if (!owner->tracker || destroy_queue_init(&owner->destroys, destroy_queue_capacity) ||
            (queries && packet_channel(owner->query, 32768)))
            goto error;
        if (!standard_conntrack)
            conntrack_collect_birth_evidence(owner->tracker);
        else if (handoff->signature)
            conntrack_collect_timestamp(owner->tracker);
        callbacks[i] = (struct native_worker_callbacks) {
            .before_threads = native_runtime_drop,
            .admit = admit, .notify = classify, .early_table = early_table,
            .context = owner, .retain_mac = capture_mac != NULL,
            .standard_conntrack = standard_conntrack, .header_rules = header_rules,
            .dscp_mirror = policy->dscp_mirror,
            .control_fd = owner->destroys.wake_fd, .control = handle_destroy,
            .recovered = handle_recovered, .decisions = owner_decisions,
            .query_fd = owner->query[0], .query = queries ? handle_query : NULL,
            .recent_limit = queries && recent_limit ? native_worker_share(recent_limit, count, i) : 0,
            .recent_ttl = recent_ttl,
            .lifecycle_gen = evidence ? &evidence->active_gen : NULL,
            .lifecycle = evidence ? observe_lifecycle : NULL,
            .lifecycle_context = owner,
            .stop_fd_out = &parallel->worker_stop_fd,
        };
    }
    if (enforcer_resume_tc(enforcer, tracker, handoff) || parallel->watch_failed)
        goto error;
    parallel->workers = native_workers_start(device, selector, count, capacity, blocks, ring_retire_ms,
                                             config, callbacks, placement);
    if (parallel->workers) {
        if (native_workers_recent_oom(parallel->workers)) {
            parallel->recent_limit = 0;
            parallel->recent_oom = true;
        }
        return parallel;
    }
error:;
    int saved = errno;
    native_parallel_close(parallel);
    errno = saved;
    return NULL;
}

static int drain_commands(struct native_parallel *parallel, native_parallel_apply apply, void *context)
{
    for (unsigned i = 0; i < command_drain_limit; ++i) {
        struct native_command command;
        int got = receive_record(parallel->commands[0], &command, sizeof(command));
        if (got <= 0)
            return got;
        if (command.owner >= parallel->count) {
            parallel->stale++;
            continue;
        }
        int outcome = native_writer_stale;
        if (command.epoch != parallel->owners[command.owner].writer_epoch) {
            parallel->stale++;
        } else {
            struct conntrack_result ct;
            const int found = conntrack_find(parallel->tracker, &command.identity.original, &ct);
            if (found < 0)
                return -1;
            if (!found || !ct.confirmed || !conntrack_identity_matches(&command.identity, &ct)) {
                parallel->stale++;
            } else {
                outcome = apply(context, &ct, command.event, selected(parallel->policy, command.winner),
                                command.mirror_dscp, command.mirror_from_reply);
            }
        }
        if (command.submission) {
            parallel->processed[command.owner] = command.submission;
            if (parallel->results) {
                parallel->results[command.owner][command.submission % recent_results] =
                    (struct writer_result) { .submission = command.submission, .outcome = outcome };
            }
            if (command.evidence_gen &&
                command.evidence_gen == native_evidence_active_gen(parallel->evidence)) {
                const struct rule *rule = selected(parallel->policy, command.winner);
                const int req_dscp = (command.event == classification_mirror ||
                                      command.event == classification_mirror_fallback) ? (int)command.mirror_dscp :
                                     (rule && !rule->observe ? (int)rule->dscp : -1);
                native_evidence_emit_enforcement(parallel->evidence, command.evidence_gen,
                                                 command.owner, command.epoch, command.submission,
                                                 rule ? rule->name : NULL, req_dscp,
                                                 native_query_outcome(outcome, req_dscp));
            }
        }
    }
    return 0;
}

int native_parallel_step(struct native_parallel *parallel, native_parallel_apply apply, void *context,
                         struct native_query *query, bool sampling)
{
    struct pollfd waits[] = {
        {.fd = conntrack_watch_fd(parallel->tracker), .events = POLLIN},
        {.fd = parallel->commands[0], .events = POLLIN},
        {.fd = native_workers_failure_fd(parallel->workers), .events = POLLIN},
        {.fd = native_query_fd(query), .events = native_query_waiting(query) ? 0 : POLLIN},
        {.fd = native_query_waiting(query) ? parallel->replies[0] : -1, .events = POLLIN},
    };
    int base_timeout = sampling ? 25 : ring_timeout_ms;
    int ready = poll(waits, sizeof(waits) / sizeof(waits[0]), native_query_timeout(query, base_timeout));
    if (ready < 0)
        return errno == EINTR ? 0 : -1;
    if (waits[2].revents || (waits[0].revents & ~POLLIN) || (waits[1].revents & ~POLLIN)) {
        errno = EIO;
        return -1;
    }
    if (waits[0].revents && (conntrack_drain(parallel->tracker) || parallel->watch_failed)) {
        if (parallel->watch_failed)
            errno = EIO;
        return -1;
    }
    if (waits[1].revents && drain_commands(parallel, apply, context))
        return -1;
    native_query_service_page(query, waits[3].revents, waits[4].revents != 0);
    return 0;
}

static void counter(struct json_object *object, const char *key, uint64_t value)
{
    json_object_object_add(object, key, json_object_new_uint64(value));
}

static void worker_counters(struct json_object *object, const struct native_worker_stats *stats)
{
    counter(object, "frames", stats->seen);
    counter(object, "unprocessed", stats->unprocessed);
    counter(object, "truncated", stats->truncated);
    counter(object, "capacity_skips", stats->capacity_skips);
    counter(object, "recovery_discards", stats->recovery_discards);
    counter(object, "decisions", stats->decisions);
    counter(object, "pending", stats->intake.pending);
    counter(object, "retained", stats->intake.retained);
    counter(object, "committed", stats->intake.committed);
    counter(object, "rejected", stats->intake.rejected);
    counter(object, "expired", stats->intake.expired);
    if (stats->sampled_at > 0)
        json_object_object_add(object, "sampled_at", json_object_new_int64(stats->sampled_at));
    if (stats->capture_available) {
        counter(object, "ring_packets", stats->packets);
        counter(object, "ring_drops", stats->drops);
        counter(object, "ring_freezes", stats->freezes);
    }
}

static void accumulate(struct native_worker_stats *total, const struct native_worker_stats *sample)
{
    total->seen += sample->seen;
    total->unprocessed += sample->unprocessed;
    total->truncated += sample->truncated;
    total->capacity_skips += sample->capacity_skips;
    total->recovery_discards += sample->recovery_discards;
    total->decisions += sample->decisions;
    total->intake.pending += sample->intake.pending;
    total->intake.retained += sample->intake.retained;
    total->intake.committed += sample->intake.committed;
    total->intake.rejected += sample->intake.rejected;
    total->intake.expired += sample->intake.expired;
    total->capture_available &= sample->capture_available;
    total->packets += sample->packets;
    total->drops += sample->drops;
    total->freezes += sample->freezes;
}

void native_parallel_request_sample(struct native_parallel *parallel)
{
    native_workers_request_sample(parallel->workers);
}

bool native_parallel_samples_ready(const struct native_parallel *parallel)
{
    return native_workers_samples_ready(parallel->workers);
}

struct json_object *native_parallel_health(struct native_parallel *parallel)
{
    struct json_object *health = json_object_new_object();
    struct json_object *owners = json_object_new_array();
    struct json_object *writer = json_object_new_object();
    if (!health || !owners || !writer) {
        json_object_put(health);
        json_object_put(owners);
        json_object_put(writer);
        return NULL;
    }
    json_object_object_add(health, "owners", owners);
    json_object_object_add(health, "writer", writer);
    counter(writer, "stale", parallel->stale);
    counter(writer, "destroyed", parallel->destroy_routes);
    counter(writer, "split_destinations", parallel->split_destroys);

    struct native_worker_stats total = { .capture_available = true };
    unsigned sampled = 0;
    uint64_t overflows = 0;
    uint64_t verdict_drops = 0;
    for (unsigned i = 0; i < parallel->count; i++) {
        struct destroy_queue *queue = &parallel->owners[i].destroys;
        struct native_worker_stats stats;
        bool available = native_workers_sample(parallel->workers, i, &stats);
        overflows += queue->overflows; /* Only the writer increments this. */
        const uint64_t owner_verdict_drops = atomic_load_explicit(&parallel->owners[i].dropped_commands,
                                                                  memory_order_relaxed);
        verdict_drops += owner_verdict_drops;
        if (available) {
            sampled++;
            accumulate(&total, &stats);
        }
        struct json_object *owner = json_object_new_object();
        if (!owner) {
            json_object_put(health);
            return NULL;
        }
        json_object_array_add(owners, owner);
        counter(owner, "worker", i);
        counter(owner, "destroy_overflows", queue->overflows);
        counter(owner, "destroy_capacity", queue->capacity);
        counter(owner, "verdict_drops", owner_verdict_drops);
        if (!pthread_mutex_trylock(&queue->lock)) {
            unsigned queued = queue->count;
            pthread_mutex_unlock(&queue->lock);
            counter(owner, "destroy_queued", queued);
        }
        if (available)
            worker_counters(owner, &stats);
    }
    counter(writer, "destroy_overflows", overflows);
    counter(writer, "verdict_drops", verdict_drops);
    counter(health, "sampled_workers", sampled);
    json_object_object_add(health, "sample_complete", json_object_new_boolean(sampled == parallel->count));
    if (sampled == parallel->count) {
        struct json_object *aggregate = json_object_new_object();
        if (aggregate) {
            worker_counters(aggregate, &total);
            json_object_object_add(health, "aggregate", aggregate);
        }
    }
    return health;
}

static int flush_writer(struct native_parallel *parallel, native_parallel_apply apply, void *context)
{
    if (conntrack_drain(parallel->tracker) || parallel->watch_failed)
        return -1;
    /* With the workers joined, the verdict queue has no remaining producers. */
    struct pollfd pending = { .fd = parallel->commands[0], .events = POLLIN };
    int ready;
    while ((ready = poll(&pending, 1, 0)) > 0) {
        if (pending.revents != POLLIN || drain_commands(parallel, apply, context))
            return -1;
    }
    return ready < 0 || conntrack_drain(parallel->tracker) || parallel->watch_failed ? -1 : 0;
}

int native_parallel_stop(struct native_parallel *parallel, native_parallel_apply flush, void *context)
{
    struct native_worker_report report = {0};
    int result = native_workers_stop(parallel->workers, &report);
    if (!result && flush && flush_writer(parallel, flush, context)) {
        fputs("FPE could not reconcile pending events for TC restart state\n", stderr);
        result = -1;
    }
    unsigned long overflows = 0;
    for (unsigned i = 0; i < parallel->count; ++i) {
        const struct native_worker_stats *stats = &report.workers[i];
        overflows += parallel->owners[i].destroys.overflows;
        fprintf(stderr, "Native worker %u decisions=%lu slots=%u blocks=%u frames=%lu drops=%" PRIu64 " freezes=%" PRIu64 " "
                "recovery_discards=%lu capacity_skips=%lu verdict_drops=%lu pending_committed=%lu pending_rejected=%lu pending_expired=%lu\n",
                i, parallel->owners[i].changed, stats->flow_limit, stats->ring_blocks, stats->seen,
                stats->drops, stats->freezes, stats->recovery_discards, stats->capacity_skips,
                atomic_load_explicit(&parallel->owners[i].dropped_commands, memory_order_relaxed),
                stats->intake.committed, stats->intake.rejected, stats->intake.expired);
    }
    fprintf(stderr, "Native writer stale=%lu destroyed=%lu split_destinations=%lu destroy_overflows=%lu\n",
            parallel->stale, parallel->destroy_routes, parallel->split_destroys, overflows);
    return result;
}
