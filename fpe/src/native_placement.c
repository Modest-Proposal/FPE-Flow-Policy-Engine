// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE

#include "native_placement.h"
#include "conntrack.h"
#include "native_dpi.h"
#include "native_workers.h"

#include <errno.h>
#include <json-c/json.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

struct cpu_role {
    cpu_set_t *requested, *effective;
    pid_t tid;
};

struct native_placement {
    unsigned count;
    size_t bytes;
    cpu_set_t *inherited;
    char *worker_lists;
    struct cpu_role writer, workers[native_worker_max];
};

static int read_inherited(struct native_placement *placement)
{
    /* An undersized kernel mask returns EINVAL. Grow it instead of
     * dropping CPU numbers beyond the libc's fixed cpu_set_t size. */
    for (unsigned size = CPU_SETSIZE; size <= 1048576; size *= 2) {
        const size_t bytes = CPU_ALLOC_SIZE(size);
        cpu_set_t *mask = calloc(1, bytes);
        if (!mask)
            return -1;
        if (!sched_getaffinity(0, bytes, mask)) {
            placement->bytes = bytes;
            placement->inherited = mask;
            return 0;
        }
        const int saved = errno;
        free(mask);
        errno = saved;
        if (saved != EINVAL)
            return -1;
    }
    errno = EOVERFLOW;
    return -1;
}

static const char *cpu_number(const char *text, size_t limit, unsigned *cpu)
{
    if (*text < '0' || *text > '9')
        return NULL;
    char *end;
    errno = 0;
    unsigned long number = strtoul(text, &end, 10);
    if (errno || number >= limit)
        return NULL;
    *cpu = (unsigned)number;
    return end;
}

static int configure_role(struct native_placement *placement, struct cpu_role *role, const char *list)
{
    const size_t bytes = placement->bytes;
    role->effective = calloc(1, bytes);
    if (!role->effective)
        return -1;
    if (!list || !strcmp(list, "inherit"))
        return 0;
    role->requested = calloc(1, bytes);
    if (!role->requested)
        return -1;

    const char *part = list;
    for (;;) {
        unsigned first, last;
        part = cpu_number(part, bytes * 8, &first);
        if (!part)
            break;
        last = first;
        if (*part == '-') {
            part = cpu_number(part + 1, bytes * 8, &last);
            if (!part || last < first)
                break;
        }
        for (unsigned cpu = first; cpu <= last; ++cpu) {
            if (!CPU_ISSET_S(cpu, bytes, placement->inherited)) {
                errno = ERANGE;
                return -1;
            }
            CPU_SET_S(cpu, bytes, role->requested);
        }
        if (!*part)
            return 0;
        if (*part++ != ',')
            break;
    }
    errno = EINVAL;
    return -1;
}

void native_placement_close(struct native_placement *placement)
{
    if (!placement)
        return;
    for (unsigned i = 0; i < placement->count; ++i) {
        free(placement->workers[i].requested);
        free(placement->workers[i].effective);
    }
    free(placement->writer.requested);
    free(placement->writer.effective);
    free(placement->worker_lists);
    free(placement->inherited);
    free(placement);
}

struct native_placement *native_placement_open(unsigned count, const char *workers, const char *writer)
{
    if (!count || count > native_worker_max || (count == 1 && workers)) {
        errno = EINVAL;
        return NULL;
    }
    struct native_placement *placement = calloc(1, sizeof(*placement));
    if (!placement)
        return NULL;
    placement->count = count;
    if (read_inherited(placement))
        goto error;
    if (configure_role(placement, &placement->writer, writer)) {
        fprintf(stderr, "Invalid or unavailable native writer CPU list: %s\n", writer ? writer : "inherit");
        goto error;
    }
    if (count == 1)
        return placement;
    if (workers) {
        placement->worker_lists = strdup(workers);
        if (!placement->worker_lists)
            goto error;
    }
    char *part = placement->worker_lists;
    for (unsigned i = 0; i < count; ++i) {
        char *list = workers && part ? strsep(&part, ";") : NULL;
        if (workers && (!list || (i + 1 == count && part))) {
            fputs("Supply exactly one CPU list or inherit per native worker\n", stderr);
            errno = EINVAL;
            goto error;
        }
        if (configure_role(placement, &placement->workers[i], list)) {
            fprintf(stderr, "Invalid or unavailable CPU list for native worker %u: %s\n",
                    i, list ? list : "inherit");
            goto error;
        }
    }
    return placement;
error:;
    const int saved = errno;
    native_placement_close(placement);
    errno = saved;
    return NULL;
}

static int apply_role(const struct native_placement *placement, struct cpu_role *role,
                      pthread_t thread, bool restore_inherited)
{
    const cpu_set_t *expected = role->requested ? role->requested : placement->inherited;
    int error = 0;
    if (role->requested || restore_inherited)
        error = pthread_setaffinity_np(thread, placement->bytes, expected);
    if (!error)
        error = pthread_getaffinity_np(thread, placement->bytes, role->effective);
    if (error || !CPU_EQUAL_S(placement->bytes, expected, role->effective)) {
        errno = error ? error : ERANGE;
        return -1;
    }
    return 0;
}

int native_placement_writer(struct native_placement *placement)
{
    placement->writer.tid = gettid();
    return apply_role(placement, &placement->writer, pthread_self(), false);
}

int native_placement_worker(struct native_placement *placement, unsigned index, pthread_t thread, pid_t tid)
{
    if (placement)
        placement->workers[index].tid = tid;
    /* Worker threads initially inherit the main thread's possibly pinned
     * writer mask. The default owner mask is the original process mask. */
    return placement ? apply_role(placement, &placement->workers[index], thread,
                                  placement->writer.requested != NULL) : 0;
}

static struct json_object *mask_status(size_t bytes, const cpu_set_t *mask)
{
    if (!mask)
        return NULL;
    char *text = NULL;
    size_t size = 0;
    FILE *list = open_memstream(&text, &size);
    if (!list)
        return NULL;
    const char *separator = "";
    for (unsigned cpu = 0; cpu < bytes * 8; ++cpu) {
        if (!CPU_ISSET_S(cpu, bytes, mask))
            continue;
        const unsigned first = cpu;
        while (cpu + 1 < bytes * 8 && CPU_ISSET_S(cpu + 1, bytes, mask))
            ++cpu;
        fprintf(list, "%s%u", separator, first);
        if (cpu > first)
            fprintf(list, "-%u", cpu);
        separator = ",";
    }
    const int failed = ferror(list);
    const int closed = fclose(list);
    struct json_object *value = failed || closed ? NULL : json_object_new_string(text);
    free(text);
    return value;
}

static struct json_object *role_status(const struct native_placement *placement,
                                       const struct cpu_role *role)
{
    struct json_object *object = json_object_new_object();
    if (!object)
        return NULL;
    json_object_object_add(object, "tid", json_object_new_int(role->tid));
    json_object_object_add(object, "configured_cpus", mask_status(placement->bytes, role->requested));
    json_object_object_add(object, "effective_cpus", mask_status(placement->bytes, role->effective));
    return object;
}

static void add_budgets(struct json_object *object, unsigned flows, unsigned blocks, unsigned pending)
{
    json_object_object_add(object, "flow_slots", json_object_new_int(flows));
    json_object_object_add(object, "ring_blocks", json_object_new_int(blocks));
    json_object_object_add(object, "pending_slots", json_object_new_int(pending));
}

static const char *ring_retire_timer_provenance(const char *release)
{
    unsigned major = 0, minor = 0;
    if (!release || sscanf(release, "%u.%u", &major, &minor) != 2)
        return "unknown";
    return (major > 6 || (major == 6 && minor >= 18)) ? "hrtimer_expected" : "jiffies_expected";
}

void native_conntrack_status(struct json_object *status, const struct conntrack_capabilities *caps,
                             const char *mode)
{
    json_object_object_add(status, "conntrack_mode", json_object_new_string(mode));
    json_object_object_add(status, "conntrack_effective_mode", json_object_new_string(mode));
    json_object_object_add(status, "conntrack_timestamp_state",
                           json_object_new_string(conntrack_state_name(caps->conntrack_timestamp_state)));
    json_object_object_add(status, "conntrack_acct_state",
                           json_object_new_string(conntrack_state_name(caps->conntrack_acct_state)));
    json_object_object_add(status, "btf_vmlinux", json_object_new_boolean(caps->btf_vmlinux));
    json_object_object_add(status, "btf_nf_conntrack", json_object_new_boolean(caps->btf_nf_conntrack));
    json_object_object_add(status, "kallsyms_available", json_object_new_boolean(caps->kallsyms_available));
}

struct json_object *native_placement_status(const struct native_placement *placement,
                                            unsigned flows, unsigned blocks,
                                            unsigned ring_retire_ms)
{
    const unsigned count = placement->count;
    struct utsname uts;
    const bool has_uts = uname(&uts) == 0;
    struct json_object *status = json_object_new_object(), *owners = json_object_new_array();
    if (!status || !owners) {
        json_object_put(status);
        json_object_put(owners);
        return NULL;
    }
    add_budgets(status, flows, blocks, native_dpi_pending_limit);
    json_object_object_add(status, "ring_block_bytes",
                           blocks ? json_object_new_int(native_ring_block_bytes) : NULL);
    json_object_object_add(status, "ring_retire_ms",
                           blocks ? json_object_new_int(ring_retire_ms) : NULL);
    json_object_object_add(status, "ring_quiet_guard_ms",
                           blocks ? json_object_new_int(native_ring_quiet_guard_ms) : NULL);
    json_object_object_add(status, "ring_recovery_poll_ms",
                           blocks ? json_object_new_int(native_ring_recovery_poll_ms) : NULL);
    json_object_object_add(status, "ring_clock_guard_ms",
                           blocks ? json_object_new_int(native_ring_clock_guard_ms) : NULL);
    json_object_object_add(status, "kernel_release",
                           has_uts ? json_object_new_string(uts.release) : NULL);
    json_object_object_add(status, "ring_retire_timer",
                           blocks ? json_object_new_string(ring_retire_timer_provenance(has_uts ? uts.release : NULL)) : NULL);
    json_object_object_add(status, "configured_workers", json_object_new_int(count));
    json_object_object_add(status, "effective_workers", json_object_new_int(count));
    json_object_object_add(status, "writer", role_status(placement, &placement->writer));
    for (unsigned i = 0; i < count; ++i) {
        struct json_object *owner = role_status(placement, count == 1 ? &placement->writer : &placement->workers[i]);
        if (!owner) {
            json_object_put(owners);
            json_object_put(status);
            return NULL;
        }
        json_object_object_add(owner, "worker", json_object_new_int(i));
        add_budgets(owner, native_worker_share(flows, count, i), native_worker_share(blocks, count, i),
                    native_worker_share(native_dpi_pending_limit, count, i));
        json_object_array_add(owners, owner);
    }
    json_object_object_add(status, "owners", owners);
    return status;
}
