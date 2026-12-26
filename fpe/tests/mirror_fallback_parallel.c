// SPDX-License-Identifier: GPL-2.0-or-later
/* Direct #306 classification-revision test for parallel-worker native_parallel.c. */
#include "../src/native_parallel.c"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct conntrack {
    struct conntrack_result flow;
};

struct tc_backend {
    uint32_t id;
    unsigned int dscp;
    uint64_t expires_ns, preserve;
    unsigned int writes;
};

static struct tc_backend backend;

struct tc_backend *tc_backend_open(const char *object, const char *wan,
                                   const struct tc_interfaces *interfaces, const char *download,
                                   unsigned int capacity, bool require_all)
{
    (void)object; (void)wan; (void)interfaces; (void)download; (void)capacity; (void)require_all;
    backend = (struct tc_backend){0};
    return &backend;
}

void tc_backend_close(struct tc_backend *tc) { (void)tc; }

int tc_backend_write(struct tc_backend *tc, const struct conntrack_result *flow,
                     uint64_t expires_ns, unsigned int dscp, uint64_t preserve)
{
    tc->id = expires_ns ? flow->id : 0;
    tc->dscp = dscp;
    tc->expires_ns = expires_ns;
    tc->preserve = preserve;
    ++tc->writes;
    return 0;
}

int tc_backend_retain(struct tc_backend *tc, const struct conntrack_result *flow, uint64_t expires_ns)
{
    if (!expires_ns)
        return tc_backend_write(tc, flow, 0, 0, 0);
    tc->expires_ns = expires_ns;
    return 1;
}

void tc_backend_forget_mirror(struct tc_backend *tc, const struct conntrack_result *flow)
{
    (void)tc; (void)flow;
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
    struct enforcer *enforcer = context;
    const bool is_mirror = event == classification_mirror || event == classification_mirror_fallback;
    struct policy_verdict verdict = policy_verdict_for(rule);
    if (is_mirror) {
        verdict.mark = true;
        verdict.dscp = (mirror_dscp & 63u) | (mirror_from_reply ? tc_mirror_reply_flag : 0);
        verdict.preserve = ~UINT64_C(1);
        verdict.retain = false;
    } else if (rule && rule->observe && event == classification) {
        event = classification_observe;
    }
    return enforcer_apply(enforcer, connection, event, verdict.mark, verdict.dscp,
                          verdict.preserve, verdict.retain, verdict.retain_seconds);
}

int main(void)
{
    char path[] = "/tmp/fpe-mfp-policy.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const char document[] =
        "{\"version\":2,\"rules\":["
        "{\"name\":\"HTTP AF31\",\"priority\":1,\"match\":\"all\",\"dscp\":26,"
        "\"retain\":true,\"retain_seconds\":30,\"when\":[{\"path\":\"/app\",\"op\":\"eq\",\"value\":\"HTTP\"}]}]}";
    assert(write(fd, document, sizeof(document) - 1) == (ssize_t)(sizeof(document) - 1));
    close(fd);

    struct policy policy = {0};
    assert(policy_load(&policy, path) == 0);
    unlink(path);
    policy.dscp_mirror = true;

    struct tc_interfaces interfaces = { .dscp_mirror = true };
    struct enforcer *enforcer = enforcer_open_tc(NULL, NULL, &interfaces, NULL, 8, 30, false);
    assert(enforcer);

    struct conntrack tracker = {
        .flow = {
            .id = 42, .started_ns = 1000, .confirmed = true,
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
        .tracker = &tracker, .enforcer = enforcer, .policy = &policy,
        .count = 1, .results = results,
        .commands = { -1, -1 }, .replies = { -1, -1 }, .worker_stop_fd = -1,
    };
    assert(packet_channel(parallel.commands, 32768) == 0);
    parallel.owners[0].parallel = &parallel;
    parallel.owners[0].index = 0;

    struct native_flow_decision decision = {0};
    struct native_dpi_binding binding = {
        .bound = true,
        .identity = conntrack_identity_of(&tracker.flow),
        .policy_tuple = tracker.flow.original,
    };

    /* 1. Passive dpi_mirror CS1 (8) from original side. */
    struct native_dpi_event ev = {
        .kind = dpi_mirror, .tuple = tracker.flow.original,
        .mirror_dscp = 8, .mirror_from_reply = false,
        .binding = &binding, .decision = &decision,
    };
    assert(classify(&parallel.owners[0], &ev) == 0);
    assert(drain_commands(&parallel, apply_cb, enforcer) == 0);
    assert(backend.id == 42 && backend.dscp == (8u | tc_mirror_flag) && backend.preserve == ~UINT64_C(1));
    assert(decision.evaluated && decision.mirrored && decision.requested_dscp == 8);
    assert(!strcmp(writer_outcome(&parallel, 0, decision.submission, decision.requested_dscp, true), "applied"));

    /* 2. dpi_detected HTTP -> explicit AF31 (26) with 30s retention. */
    ev.kind = dpi_detected;
    ev.protocol = "HTTP";
    ev.application = "HTTP";
    assert(classify(&parallel.owners[0], &ev) == 0);
    assert(drain_commands(&parallel, apply_cb, enforcer) == 0);
    assert(backend.id == 42 && backend.dscp == 26 && backend.preserve == 0);
    assert(binding.last_verdict == 2);
    assert(decision.evaluated && !decision.mirrored && decision.requested_dscp == 26 &&
           decision.rule && !strcmp(decision.rule, "HTTP AF31"));
    assert(!strcmp(writer_outcome(&parallel, 0, decision.submission, decision.requested_dscp, true), "applied"));

    /* 3. Passive dpi_mirror CS1 (8) must preserve active explicit AF31. */
    const unsigned int writes_before = backend.writes;
    ev.kind = dpi_mirror;
    assert(classify(&parallel.owners[0], &ev) == 0);
    assert(drain_commands(&parallel, apply_cb, enforcer) == 0);
    assert(backend.dscp == 26 && backend.writes == writes_before);

    /* 4. Conclusive dpi_revision (TLS, no match) -> fallback CS1 (8) from reply side
     * emits classification_mirror_fallback, replaces explicit AF31, clears retention. */
    ev.kind = dpi_revision;
    ev.protocol = "TLS";
    ev.application = "TLS";
    ev.mirror_dscp = 8;
    ev.mirror_from_reply = true;
    assert(classify(&parallel.owners[0], &ev) == 0);
    assert(drain_commands(&parallel, apply_cb, enforcer) == 0);
    assert(backend.id == 42 && backend.dscp == (8u | tc_mirror_reply_flag | tc_mirror_flag) &&
           backend.preserve == ~UINT64_C(1));
    assert(binding.last_verdict == 1);
    assert(decision.evaluated && !decision.rule && decision.mirrored && decision.requested_dscp == 8);
    assert(!strcmp(writer_outcome(&parallel, 0, decision.submission, decision.requested_dscp, true), "applied"));

    /* Superseded retention seed must be gone on DESTROY. */
    assert(enforcer_connection_destroyed(enforcer, &tracker.flow) == 1);
    assert(!backend.expires_ns && enforcer_stats(enforcer).provisional == 0);

    close(parallel.commands[0]);
    close(parallel.commands[1]);
    assert(enforcer_close(enforcer) == 0);
    policy_close(&policy);
    puts("mirror_fallback (parallel-worker): ok");
    return 0;
}
