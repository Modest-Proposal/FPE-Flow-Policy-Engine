// SPDX-License-Identifier: GPL-2.0-or-later
/* Direct #306 classification-revision test for single-worker main.c live_event(). */
#define main fpe_fixture_daemon_main
#include "../src/main.c"
#undef main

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

int main(void)
{
    char path[] = "/tmp/fpe-mf-policy.XXXXXX";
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
    struct counters counts = {0};
    struct live_capture live = {
        .tracker = &tracker, .policy = &policy, .enforcer = enforcer, .counts = &counts,
    };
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
    assert(live_event(&live, &ev) == 0);
    assert(backend.id == 42 && backend.dscp == (8u | tc_mirror_flag) && backend.preserve == ~UINT64_C(1));
    assert(decision.evaluated && decision.mirrored && decision.requested_dscp == 8);
    assert(!strcmp(native_query_outcome(decision.result, decision.requested_dscp), "applied"));

    /* 2. dpi_detected HTTP -> explicit AF31 (26) with 30s retention. */
    ev.kind = dpi_detected;
    ev.protocol = "HTTP";
    ev.application = "HTTP";
    assert(live_event(&live, &ev) == 0);
    assert(backend.id == 42 && backend.dscp == 26 && backend.preserve == 0);
    assert(binding.last_verdict == 2);
    assert(decision.evaluated && !decision.mirrored && decision.requested_dscp == 26 &&
           decision.rule && !strcmp(decision.rule, "HTTP AF31"));
    assert(!strcmp(native_query_outcome(decision.result, decision.requested_dscp), "applied"));

    /* 3. Passive dpi_mirror CS1 (8) must preserve active explicit AF31. */
    const unsigned int writes_before = backend.writes;
    ev.kind = dpi_mirror;
    assert(live_event(&live, &ev) == 0);
    assert(backend.dscp == 26 && backend.writes == writes_before);

    /* 4. Conclusive dpi_revision (TLS, no match) -> fallback CS1 (8) from reply side
     * withdraws explicit AF31, sets tc_mirror_reply_flag, reports applied, clears retention. */
    ev.kind = dpi_revision;
    ev.protocol = "TLS";
    ev.application = "TLS";
    ev.mirror_dscp = 8;
    ev.mirror_from_reply = true;
    assert(live_event(&live, &ev) == 0);
    assert(backend.id == 42 && backend.dscp == (8u | tc_mirror_reply_flag | tc_mirror_flag) &&
           backend.preserve == ~UINT64_C(1));
    assert(binding.last_verdict == 1);
    assert(decision.evaluated && !decision.rule && decision.mirrored && decision.requested_dscp == 8);
    assert(!strcmp(native_query_outcome(decision.result, decision.requested_dscp), "applied"));

    /* Superseded retention seed must be gone on DESTROY. */
    assert(enforcer_connection_destroyed(enforcer, &tracker.flow) == 1);
    assert(!backend.expires_ns && enforcer_stats(enforcer).provisional == 0);

    assert(enforcer_close(enforcer) == 0);
    policy_close(&policy);
    puts("mirror_fallback (single-worker): ok");
    return 0;
}
