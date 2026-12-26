// SPDX-License-Identifier: GPL-2.0-or-later
/* Regression tests for native_parallel.c resilience: double-NAT, non-fatal drain, burst, EAGAIN. */
#include "../src/native_parallel.c"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

struct conntrack {
    struct conntrack_result flow;
};

static int apply_calls;
static int apply_return_first;

bool native_workers_sample(struct native_workers *group, unsigned worker, struct native_worker_stats *sample)
{
    (void)group; (void)worker; (void)sample;
    return false;
}

bool native_dpi_birth_matches(const struct conntrack_result *ct, const struct native_dpi_pending *pending)
{
    (void)ct; (void)pending;
    return true;
}

int conntrack_find(struct conntrack *tracker, const struct flow_tuple *tuple,
                   struct conntrack_result *result)
{
    if (conntrack_tuples_equal(tuple, &tracker->flow.original)) {
        *result = tracker->flow;
        return 1;
    }
    return 0;
}

static int apply_cb(void *context, const struct conntrack_result *connection,
                    enum enforcement_event event, const struct rule *rule,
                    uint8_t mirror_dscp, bool mirror_from_reply)
{
    (void)context; (void)connection; (void)event; (void)rule;
    (void)mirror_dscp; (void)mirror_from_reply;
    apply_calls++;
    if (apply_calls == 1 && apply_return_first != 0)
        return apply_return_first;
    return 1;
}

struct drain_ctx {
    int fd;
    unsigned delay_ms;
    unsigned drained;
};

static void *delayed_drainer(void *arg)
{
    struct drain_ctx *d = arg;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)d->delay_ms * 1000000L };
    nanosleep(&ts, NULL);
    struct native_command cmd;
    while (receive_record(d->fd, &cmd, sizeof(cmd)) == 1)
        d->drained++;
    return NULL;
}

static unsigned fill_channel(struct parallel_owner *owner, const struct native_dpi_binding *binding)
{
    struct native_command cmd = {
        .identity = binding->identity, .owner = owner->index, .epoch = owner->worker_epoch,
    };
    unsigned count = 0;
    while (!send_record(owner->parallel->commands[1], &cmd, sizeof(cmd)))
        count++;
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    return count;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

int main(void)
{
    char path[] = "/tmp/fpe-pr-policy.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const char document[] =
        "{\"version\":2,\"rules\":["
        "{\"name\":\"HTTP AF31\",\"priority\":1,\"match\":\"all\",\"dscp\":26,"
        "\"when\":[{\"path\":\"/app\",\"op\":\"eq\",\"value\":\"HTTP\"}]}]}";
    assert(write(fd, document, sizeof(document) - 1) == (ssize_t)(sizeof(document) - 1));
    close(fd);

    struct policy policy = {0};
    assert(policy_load(&policy, path) == 0);
    unlink(path);

    policy.dscp_mirror = true;

    struct conntrack tracker = {
        .flow = {
            .id = 77, .started_ns = 1000, .confirmed = true,
            .original = { .family = AF_INET, .protocol = IPPROTO_TCP,
                          .src = {192, 0, 2, 10}, .dst = {198, 51, 100, 1},
                          .src_port = 40001, .dst_port = 80 },
            .response = { .family = AF_INET, .protocol = IPPROTO_TCP,
                          .src = {198, 51, 100, 1}, .dst = {192, 0, 2, 10},
                          .src_port = 80, .dst_port = 40001 },
        },
    };
    struct writer_result results[1][recent_results];
    memset(results, 0, sizeof(results));
    struct native_parallel parallel = {
        .tracker = &tracker, .policy = &policy, .count = 1, .results = results,
        .commands = { -1, -1 }, .replies = { -1, -1 }, .worker_stop_fd = -1,
    };
    parallel.owners[0].parallel = &parallel;
    parallel.owners[0].tracker = &tracker;
    parallel.owners[0].index = 0;
    parallel.owners[0].destroys.wake_fd = -1;
    assert(destroy_queue_init(&parallel.owners[0].destroys, 8) == 0);
    atomic_init(&parallel.owners[0].dropped_commands, 0);

    /* 1. Double-NAT rejected in admit(). */
    tracker.flow.source_nat = true;
    tracker.flow.destination_nat = true;
    struct native_dpi_binding binding = {0};
    assert(admit(&parallel.owners[0], &tracker.flow.original, 2000, NULL, &binding) == dpi_reject);
    tracker.flow.source_nat = false;
    tracker.flow.destination_nat = false;
    assert(admit(&parallel.owners[0], &tracker.flow.original, 2000, NULL, &binding) == dpi_bind);
    binding.bound = true;

    /* 2. drain_commands() must NOT abort when apply() returns -1. */
    assert(packet_channel(parallel.commands, command_channel_bytes) == 0);
    apply_calls = 0;
    apply_return_first = -1;
    assert(publish(&parallel.owners[0], &binding, classification, 1, 0, false, 1, 0) == 0);
    assert(publish(&parallel.owners[0], &binding, classification, 1, 0, false, 2, 0) == 0);
    assert(drain_commands(&parallel, apply_cb, NULL) == 0);
    assert(apply_calls == 2 && parallel.processed[0] == 2);
    assert(!strcmp(writer_outcome(&parallel, 0, 1, 26, true), "unavailable"));
    assert(!strcmp(writer_outcome(&parallel, 0, 2, 26, true), "applied"));

    /* 3. Burst of 120 commands fits in enlarged channel and drains in one call. */
    apply_calls = 0;
    apply_return_first = 0;
    for (uint64_t s = 1; s <= 120; ++s)
        assert(publish(&parallel.owners[0], &binding, classification, 1, 0, false, s, 0) == 0);
    assert(drain_commands(&parallel, apply_cb, NULL) == 0);
    assert(apply_calls == 120 && parallel.processed[0] == 120);
    close(parallel.commands[0]);
    close(parallel.commands[1]);

    /* 4. EAGAIN backpressure & drop behavior on a small socketpair. */
    assert(packet_channel(parallel.commands, 4096) == 0);
    parallel.worker_stop_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    assert(parallel.worker_stop_fd >= 0);

    /* 4a. Recovers via POLLOUT when drained after 8 ms (well below 25 ms timeout). */
    unsigned prefilled = fill_channel(&parallel.owners[0], &binding);
    assert(prefilled > 0);
    struct drain_ctx dctx = { .fd = parallel.commands[0], .delay_ms = 8, .drained = 0 };
    pthread_t drainer;
    assert(pthread_create(&drainer, NULL, delayed_drainer, &dctx) == 0);
    assert(publish(&parallel.owners[0], &binding, classification, 1, 0, false, 200, 0) == 0);
    assert(pthread_join(drainer, NULL) == 0);
    assert(atomic_load(&parallel.owners[0].dropped_commands) == 0);
    assert(parallel.owners[0].publish_cooldown_until_ns == 0);
    /* Drain anything remaining from 4a. */
    struct native_command tmp;
    while (receive_record(parallel.commands[0], &tmp, sizeof(tmp)) == 1)
        ;

    /* 4b. Signaled worker_stop_fd causes immediate drop without waiting full timeout. */
    (void)fill_channel(&parallel.owners[0], &binding);
    const uint64_t one = 1;
    assert(write(parallel.worker_stop_fd, &one, sizeof(one)) == (ssize_t)sizeof(one));
    uint64_t t0 = mono_ms();
    assert(publish(&parallel.owners[0], &binding, classification, 1, 0, false, 201, 0) == 1);
    uint64_t elapsed = mono_ms() - t0;
    assert(elapsed < 50);
    assert(atomic_load(&parallel.owners[0].dropped_commands) == 1);

    /* Clear stop eventfd and verify 4c: Finding 3 (no half-mutated decision/submission) & Finding 1 (cooldown). */
    uint64_t cleared = 0;
    assert(read(parallel.worker_stop_fd, &cleared, sizeof(cleared)) == (ssize_t)sizeof(cleared));
    parallel.owners[0].submissions = 5;
    binding.last_verdict = 0;
    parallel.owners[0].changed = 0;

    /* dpi_mirror drop must leave decision, submissions, and changed untouched. */
    struct native_flow_decision mirror_decision = {0};
    struct native_dpi_event mirror_ev = {
        .kind = dpi_mirror, .tuple = tracker.flow.original,
        .mirror_dscp = 8, .mirror_from_reply = false,
        .binding = &binding, .decision = &mirror_decision,
    };
    assert(classify(&parallel.owners[0], &mirror_ev) == 0);
    assert(!mirror_decision.evaluated && !mirror_decision.mirrored && mirror_decision.submission == 0);
    assert(parallel.owners[0].submissions == 5 && parallel.owners[0].changed == 0);
    assert(atomic_load(&parallel.owners[0].dropped_commands) == 2);
    assert(parallel.owners[0].publish_cooldown_until_ns != 0);

    /* dpi_detected drop during cooldown must fast-drop and leave decision/submissions/verdict untouched. */
    struct native_flow_decision decision = {0};
    struct native_dpi_event ev = {
        .kind = dpi_detected, .tuple = tracker.flow.original,
        .protocol = "HTTP", .application = "HTTP",
        .binding = &binding, .decision = &decision,
    };
    assert(classify(&parallel.owners[0], &ev) == 0);
    assert(!decision.evaluated && decision.rule == NULL && !decision.mirrored && decision.submission == 0);
    assert(parallel.owners[0].submissions == 5 && binding.last_verdict == 0 && parallel.owners[0].changed == 0);
    assert(atomic_load(&parallel.owners[0].dropped_commands) == 3);

    /* 10 consecutive saturated publish() calls must fast-drop within < 25 ms due to cooldown. */
    uint64_t burst_t0 = mono_ms();
    for (int i = 0; i < 10; ++i)
        assert(publish(&parallel.owners[0], &binding, classification, 1, 0, false, (uint64_t)(300 + i), 0) == 1);
    uint64_t burst_elapsed = mono_ms() - burst_t0;
    assert(burst_elapsed < 25);
    assert(atomic_load(&parallel.owners[0].dropped_commands) == 13);

    /* Finding 2: native_parallel_health() reports verdict_drops on writer and owner. */
    struct json_object *health = native_parallel_health(&parallel);
    assert(health != NULL);
    struct json_object *writer_obj = json_object_object_get(health, "writer");
    struct json_object *owners_arr = json_object_object_get(health, "owners");
    struct json_object *owner0 = json_object_array_get_idx(owners_arr, 0);
    assert(json_object_get_uint64(json_object_object_get(writer_obj, "verdict_drops")) == 13);
    assert(json_object_get_uint64(json_object_object_get(owner0, "verdict_drops")) == 13);
    json_object_put(health);

    /* Drain and confirm retry clears cooldown and populates decision/submissions cleanly. */
    while (receive_record(parallel.commands[0], &tmp, sizeof(tmp)) == 1)
        ;
    assert(classify(&parallel.owners[0], &ev) == 0);
    assert(parallel.owners[0].publish_cooldown_until_ns == 0);
    assert(decision.evaluated && decision.rule && !strcmp(decision.rule, "HTTP AF31") &&
           decision.requested_dscp == 26 && !decision.mirrored && decision.submission == 6);
    assert(parallel.owners[0].submissions == 6 && binding.last_verdict == 2 && parallel.owners[0].changed == 1);

    destroy_queue_close(&parallel.owners[0].destroys);
    close(parallel.worker_stop_fd);
    close(parallel.commands[0]);
    close(parallel.commands[1]);
    policy_close(&policy);
    puts("parallel_resilience: double-NAT, non-fatal drain, burst, cooldown, health, and drop-atomicity ok");
    return 0;
}
