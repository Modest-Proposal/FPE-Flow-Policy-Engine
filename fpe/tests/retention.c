/* Link with src/enforce.c, --wrap=clock_gettime and --gc-sections. */
#define _POSIX_C_SOURCE 200809L

#include "../src/enforce.h"

#include <assert.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define SECOND UINT64_C(1000000000)

struct tc_backend { uint32_t id; unsigned int dscp; uint64_t deadline; uint64_t preserve; };
static struct tc_backend map;
static struct conntrack_result live;
static unsigned int lookups, writes, retains, forgets;
static time_t seconds = 100;

int __wrap_clock_gettime(clockid_t clock, struct timespec *now)
{
    assert(clock == CLOCK_MONOTONIC);
    *now = (struct timespec) { .tv_sec = seconds };
    return 0;
}

struct tc_backend *tc_backend_open(const char *object, const char *wan,
                                   const struct tc_interfaces *interfaces,
                                   const char *download, unsigned int capacity, bool require_all)
{
    (void)object; (void)wan; (void)interfaces; (void)download; (void)capacity; (void)require_all;
    return &map;
}

void tc_backend_close(struct tc_backend *backend) { (void)backend; }

int tc_backend_write(struct tc_backend *backend, const struct conntrack_result *ct,
                     uint64_t expires, unsigned int dscp, uint64_t preserve)
{
    ++writes;
    if (expires || backend->id == ct->id)
        *backend = (struct tc_backend) { expires ? ct->id : 0, dscp, expires, preserve };
    return 0;
}

int tc_backend_retain(struct tc_backend *backend, const struct conntrack_result *ct,
                      uint64_t expires)
{
    if (!expires)
        return tc_backend_write(backend, ct, 0, 0, 0);
    ++retains;
    if (backend->id != ct->id)
        return 0;
    backend->deadline = expires;
    return 1;
}

void tc_backend_forget_mirror(struct tc_backend *backend, const struct conntrack_result *ct)
{
    (void)backend; (void)ct;
    ++forgets;
}

int conntrack_find(struct conntrack *tracker, const struct flow_tuple *tuple,
                   struct conntrack_result *result)
{
    (void)tracker; (void)tuple;
    ++lookups;
    *result = live;
    return live.id != 0;
}

static struct conntrack_result connection(uint32_t id, uint16_t port)
{
    return (struct conntrack_result) {
        .id = id,
        .original = { .family = AF_INET, .protocol = IPPROTO_UDP, .src_port = port, .dst_port = 443 },
    };
}

static int classify(struct enforcer *e, unsigned int dscp, unsigned int duration)
{
    return enforcer_apply(e, &live, classification, true, dscp, 0, duration != 0, duration);
}

static int new_connection(struct enforcer *e)
{
    return enforcer_apply(e, &live, new_flow, false, 0, 0, false, 0);
}

int main(void)
{
    struct enforcer *e = enforcer_open_tc(NULL, NULL, NULL, NULL, 1, 30, false);
    assert(e);
    live = connection(1, 45000);
    assert(classify(e, 26, 0) == 1);
    assert(map.id == live.id && map.dscp == 26 && writes == 1);
    assert(!classify(e, 26, 0) && writes == 1);
    assert(enforcer_connection_destroyed(e, &live) == 1 && !map.id && writes == 2);

    assert(classify(e, 26, 30) == 1);
    const struct conntrack_result previous = live;
    seconds = 107;
    assert(!enforcer_connection_destroyed(e, &previous));
    assert(map.id == 1 && map.dscp == 26 && map.deadline == 130 * SECOND);
    assert(enforcer_stats(e).provisional == 1);
    assert(!enforcer_connection_destroyed(e, &previous));
    assert(!enforcer_renew_tc(e, NULL, (struct timespec) { .tv_sec = 125 }) && !lookups);
    live.id = 2;
    seconds = 126;
    assert(!new_connection(e));
    assert(classify(e, 32, 0) == 1);
    assert(!enforcer_connection_destroyed(e, &previous));
    assert(map.id == 2 && map.dscp == 32 && map.deadline == 156 * SECOND);
    assert(!enforcer_stats(e).provisional);
    seconds = 130;
    enforcer_sweep(e);
    assert(map.id == 2);

    assert(classify(e, 26, 75) == 1);
    seconds = 140;
    assert(!enforcer_connection_destroyed(e, &live));
    assert(map.deadline == 205 * SECOND);
    /* A reused numeric conntrack ID can still replace a provisional verdict. */
    assert(classify(e, 0, 10) == 1 && map.id == 2 && !map.dscp);
    assert(!enforcer_connection_destroyed(e, &live));
    live.id = 3;
    assert(enforcer_apply(e, &live, classification, false, 0, 0, false, 0) == 1 && !map.id);

    assert(classify(e, 26, 2) == 1);
    assert(!enforcer_connection_destroyed(e, &live));
    seconds = 142;
    enforcer_sweep(e);
    assert(!map.id && !enforcer_stats(e).provisional);

    assert(classify(e, 26, 30) == 1);
    assert(!enforcer_connection_destroyed(e, &live));
    live = connection(4, 45001);
    assert(!new_connection(e));
    assert(classify(e, 32, 0) == 1);
    assert(map.id == 4 && !enforcer_stats(e).provisional);

    assert(retains > 0);
    assert(enforcer_apply(e, &live, classification_observe, false, 0, 0, false, 0) == 1 && !map.id);
    assert(!enforcer_close(e));

    struct tc_interfaces interfaces = { .strict_wash = true };
    e = enforcer_open_tc(NULL, NULL, &interfaces, NULL, 1, 30, false);
    assert(e);
    assert(classify(e, 26, 30) == 1);
    assert(enforcer_apply(e, &live, classification_observe, false, 0, 0, false, 0) == 1);
    assert(map.id == live.id && map.dscp == tc_observe);
    assert(enforcer_connection_destroyed(e, &live) == 1 && !map.id && !enforcer_stats(e).provisional);
    assert(!enforcer_close(e));

    /* #303 / #306: mirror scoping, passive preservation, fallback withdrawal, and handoff. */
    struct tc_interfaces mirror_ifaces = { .dscp_mirror = true };
    e = enforcer_open_tc(NULL, NULL, &mirror_ifaces, NULL, 1, 30, false);
    assert(e);
    live = connection(10, 45010);
    live.confirmed = true;
    live.started_ns = 1000;
    live.response = (struct flow_tuple) {
        .family = AF_INET, .protocol = IPPROTO_UDP, .src_port = 443, .dst_port = 45010,
    };
    /* Passive mirror CS1 (8) from original side installs mirrored CS1. */
    assert(enforcer_apply(e, &live, classification_mirror, true, 8, ~UINT64_C(1), false, 0) == 1);
    assert(map.id == 10 && map.dscp == (8u | tc_mirror_flag) && map.preserve == ~UINT64_C(1));
    /* Explicit AF31 (26) with timed retention replaces mirror. */
    assert(classify(e, 26, 30) == 1);
    assert(map.id == 10 && map.dscp == 26);
    /* Passive mirror observation must preserve active explicit AF31. */
    assert(enforcer_apply(e, &live, classification_mirror, true, 8, ~UINT64_C(1), false, 0) == enforcement_preserved);
    assert(map.dscp == 26);
    /* classification_unresolved withdraws a non-restored live mark (restored marks stay protected below). */
    assert(enforcer_apply(e, &live, classification_unresolved, false, 0, 0, false, 0) == 1);
    assert(!map.id);
    assert(classify(e, 26, 30) == 1);
    /* Conclusive mirror fallback after definitive no-match replaces explicit AF31 and clears retention. */
    assert(enforcer_apply(e, &live, classification_mirror_fallback, true,
                          8u | tc_mirror_reply_flag, ~UINT64_C(1), false, 0) == 1);
    assert(map.id == 10 && map.dscp == (8u | tc_mirror_reply_flag | tc_mirror_flag));
    assert(enforcer_connection_destroyed(e, &live) == 1 && !map.id && !enforcer_stats(e).provisional);

    /* Observe is protected from passive mirror, replaced by conclusive mirror fallback. */
    assert(enforcer_apply(e, &live, classification_observe, false, 0, 0, false, 0) == 1);
    assert(map.dscp == tc_observe);
    assert(enforcer_apply(e, &live, classification_mirror, true, 8, ~UINT64_C(1), false, 0) == enforcement_preserved);
    assert(map.dscp == tc_observe);
    assert(enforcer_apply(e, &live, classification_mirror_fallback, true, 8, ~UINT64_C(1), false, 0) == 1);
    assert(map.dscp == (8u | tc_mirror_flag));

    /* Save/restore preserves tc_mirror_reply_flag across clean restart handoff. */
    char handoff[] = "/tmp/fpe-ret-handoff.XXXXXX";
    int hfd = mkstemp(handoff);
    assert(hfd >= 0);
    close(hfd);
    assert(enforcer_save_tc(e, handoff, "ctx-mirror") == 0);
    assert(!enforcer_close(e));

    map = (struct tc_backend){0};
    e = enforcer_open_tc(NULL, NULL, &mirror_ifaces, NULL, 1, 30, false);
    assert(e);
    assert(enforcer_restore_tc(e, NULL, handoff, "ctx-mirror") == 1);
    assert(map.id == 10 && map.dscp == (8u | tc_mirror_flag));
    /* Restored explicit AF31 stays protected from classification_unresolved and passive mirror. */
    assert(enforcer_apply(e, &live, classification, true, 26, 0, false, 0) == 1);
    assert(enforcer_save_tc(e, handoff, "ctx-mirror") == 0);
    assert(!enforcer_close(e));
    map = (struct tc_backend){0};
    e = enforcer_open_tc(NULL, NULL, &mirror_ifaces, NULL, 1, 30, false);
    assert(e);
    assert(enforcer_restore_tc(e, NULL, handoff, "ctx-mirror") == 1);
    assert(map.dscp == 26);
    assert(enforcer_apply(e, &live, classification_unresolved, false, 0, 0, false, 0) == 0);
    assert(enforcer_apply(e, &live, classification_mirror, true, 8, ~UINT64_C(1), false, 0) == enforcement_preserved);
    assert(map.dscp == 26);
    /* Missing/mismatched slot on DESTROY calls tc_backend_forget_mirror when dscp_mirror is enabled. */
    struct conntrack_result ghost = connection(99, 45099);
    forgets = 0;
    assert(enforcer_connection_destroyed(e, &ghost) == 0 && forgets == 1);
    assert(!enforcer_close(e));

    /* Delayed DESTROY with slab-reused ct->id (standard mode, started_ns == 0)
     * but mismatched response tuple must NOT kill the live SNAT slot. */
    struct conntrack_result snat_live = connection(10, 45010);
    snat_live.source_nat = true;
    snat_live.response.family = AF_INET;
    snat_live.response.protocol = IPPROTO_TCP;
    snat_live.response.src_port = 443;
    snat_live.response.dst_port = 55001;
    struct conntrack_result stale_destroy = snat_live;
    stale_destroy.response.dst_port = 55000;
    map = (struct tc_backend){0};
    e = enforcer_open_tc(NULL, NULL, &mirror_ifaces, NULL, 1, 30, false);
    assert(e);
    assert(enforcer_apply(e, &snat_live, classification, true, 26, 0, false, 0) == 1);
    assert(map.id == 10 && map.dscp == 26);
    forgets = 0;
    assert(enforcer_connection_destroyed(e, &stale_destroy) == 0);
    assert(forgets == 1 && map.id == 10 && map.dscp == 26);
    assert(!enforcer_close(e));

    /* Reply-direction mirrored DSCP survives save/restore intact. */
    e = enforcer_open_tc(NULL, NULL, &mirror_ifaces, NULL, 1, 30, false);
    assert(e);
    assert(enforcer_apply(e, &live, classification_mirror, true,
                          26u | tc_mirror_reply_flag, ~UINT64_C(1), false, 0) == 1);
    assert(enforcer_save_tc(e, handoff, "ctx-mirror-reply") == 0);
    assert(!enforcer_close(e));
    map = (struct tc_backend){0};
    e = enforcer_open_tc(NULL, NULL, &mirror_ifaces, NULL, 1, 30, false);
    assert(e);
    assert(enforcer_restore_tc(e, NULL, handoff, "ctx-mirror-reply") == 1);
    assert(map.dscp == (26u | tc_mirror_reply_flag | tc_mirror_flag));
    assert(!enforcer_close(e));
    unlink(handoff);
}
