// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include "build_version.h"
#include "native_placement.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

enum { min_seconds = 5, max_seconds = 300, endpoint_ms = 1000, max_json = 32768 };
typedef struct json_object json;

struct cpu {
    uint64_t start, user, system;
    int64_t read_ns;
};

struct owner {
    pid_t tid;
    struct cpu cpu;
};

struct endpoint {
    json *status;
    struct cpu process, writer;
    struct owner owners[native_worker_max];
    size_t count;
    int64_t requested_ns, observed_ns, finished_ns;
    int rss_kib;
};

struct target {
    const char *status_path;
    pid_t pid;
    int pidfd;
    uint64_t start;
};

static int64_t mono_ns(void)
{
    struct timespec t;
    return clock_gettime(CLOCK_MONOTONIC, &t) ? -1 :
           (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static json *field(json *object, const char *key)
{
    return json_object_object_get(object, key);
}

static uint64_t number(json *object, const char *key)
{
    json *value = field(object, key);
    return json_object_is_type(value, json_type_int) && json_object_get_int64(value) >= 0 ?
           json_object_get_uint64(value) : 0;
}

static bool is_text(json *object, const char *key, const char *expected)
{
    json *value = field(object, key);
    return json_object_is_type(value, json_type_string) && !strcmp(json_object_get_string(value), expected);
}

static void put_number(json *object, const char *key, int64_t value)
{
    json_object_object_add(object, key, json_object_new_int64(value));
}

static void put_text(json *object, const char *key, const char *text)
{
    json_object_object_add(object, key, json_object_new_string(text));
}

static bool status_owner(int dir, const char *name, uid_t uid)
{
    if (uid == geteuid())
        return true;
    if (dir != AT_FDCWD)
        return false;
    const char *env_user = getenv("FPE_SERVICE_USER");
    if (env_user && *env_user) {
        struct passwd *service = getpwnam(env_user);
        if (service && service->pw_uid && service->pw_uid == uid)
            return true;
    }
    const char *slash = strrchr(name, '/');
    if (name[0] != '/' || !slash || slash == name)
        return false;
    char *parent = strndup(name, (size_t)(slash - name));
    if (!parent)
        return false;
    struct stat pstat;
    bool ok = lstat(parent, &pstat) == 0 && S_ISDIR(pstat.st_mode) &&
        ((pstat.st_mode & 0777) == 0700 || (pstat.st_mode & 0777) == 0750) &&
        pstat.st_uid == uid;
    free(parent);
    return ok;
}

static json *read_json(int dir, const char *name, struct stat *revision)
{
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat info;
    if (fd < 0)
        return NULL;
    json *value = NULL;
    if (!fstat(fd, &info) && S_ISREG(info.st_mode) && status_owner(dir, name, info.st_uid) &&
        !(info.st_mode & 0027) && info.st_nlink == 1 && info.st_size > 0 && info.st_size <= max_json) {
        value = json_object_from_fd(fd);
        if (value && revision)
            *revision = info;
    }
    close(fd);
    return value;
}

static bool publish(int dir, const char *name, const char *temporary, json *value)
{
    unlinkat(dir, temporary, 0);
    int fd = openat(dir, temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    bool written = json_object_to_fd(fd, value, JSON_C_TO_STRING_PLAIN) == 0;
    int closed = close(fd);
    if (written && !closed && !renameat(dir, temporary, dir, name))
        return true;
    unlinkat(dir, temporary, 0);
    return false;
}

static struct cpu task_stat(pid_t pid, pid_t tid, const char *comm)
{
    char path[64], raw[4096];
    if (tid)
        snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", pid, tid);
    else
        snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *input = fopen(path, "re");
    if (!input)
        return (struct cpu){0};
    char *open = fgets(raw, sizeof(raw), input) ? strchr(raw, '(') : NULL;
    char *end = open ? strrchr(open, ')') : NULL;
    fclose(input);
    if (!end || end[1] != ' ' || end[2] == 'Z' || end[2] == 'X')
        return (struct cpu){0};
    *end = '\0';
    if (comm && strcmp(open + 1, comm))
        return (struct cpu){0};
    struct cpu cpu = { .read_ns = mono_ns() };
    char *save;
    char *token = strtok_r(end + 2, " ", &save);
    for (int i = 3; token && i <= 22; ++i, token = strtok_r(NULL, " ", &save)) {
        if (i == 14)
            cpu.user = strtoull(token, NULL, 10);
        if (i == 15)
            cpu.system = strtoull(token, NULL, 10);
        if (i == 22)
            cpu.start = strtoull(token, NULL, 10);
    }
    return cpu;
}

static int rss_kib(pid_t pid)
{
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *input = fopen(path, "re");
    if (!input)
        return -1;
    int value = -1;
    while (fgets(line, sizeof(line), input) && sscanf(line, "VmRSS: %d kB", &value) != 1)
        ;
    fclose(input);
    return value;
}

static bool ready_status(json *status)
{
    return number(status, "status_protocol") == 2 && is_text(status, "detailed_trigger", "sigusr1") &&
           number(status, "pid") > 0 && number(status, "pid") <= INT_MAX &&
           number(status, "pid_start_ticks") &&
           number(field(field(status, "native_runtime"), "writer"), "tid") == number(status, "pid");
}

static bool same_target(json *status, const struct target *target)
{
    return ready_status(status) && number(status, "pid") == (uint64_t)target->pid &&
           number(status, "pid_start_ticks") == target->start;
}

static int send_pidfd(int fd, int sig)
{
    return syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0);
}

static bool read_roles(struct endpoint *sample, pid_t pid)
{
    json *runtime = field(sample->status, "native_runtime");
    json *owners = field(runtime, "owners");
    if (!json_object_is_type(owners, json_type_array) ||
        number(field(runtime, "writer"), "tid") != (uint64_t)pid)
        return false;
    sample->count = json_object_array_length(owners);
    if (!sample->count || sample->count > native_worker_max ||
        number(runtime, "effective_workers") != sample->count)
        return false;
    sample->writer = task_stat(pid, pid, NULL);
    for (size_t i = 0; i < sample->count; ++i) {
        json *entry = json_object_array_get_idx(owners, i);
        uint64_t tid = number(entry, "tid");
        if (!tid || tid > INT_MAX || !json_object_is_type(field(entry, "worker"), json_type_int) ||
            number(entry, "worker") != i || (tid == (uint64_t)pid) != (sample->count == 1))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (sample->owners[j].tid == (pid_t)tid)
                return false;
        sample->owners[i].tid = (pid_t)tid;
        sample->owners[i].cpu = sample->count == 1 ? sample->writer : task_stat(pid, (pid_t)tid, NULL);
    }
    return true;
}

static bool changed(const struct stat *before, const struct stat *after)
{
    return before->st_dev != after->st_dev || before->st_ino != after->st_ino ||
           before->st_mtim.tv_sec != after->st_mtim.tv_sec || before->st_mtim.tv_nsec != after->st_mtim.tv_nsec;
}

static bool sample_endpoint(const struct target *target, struct endpoint *sample)
{
    struct stat baseline, details;
    json *prior = read_json(AT_FDCWD, target->status_path, &baseline);
    bool verified = same_target(prior, target);
    json_object_put(prior);
    if (!verified || task_stat(target->pid, 0, "fped").start != target->start)
        return false;
    sample->requested_ns = mono_ns();
    if (sample->requested_ns < 0 || send_pidfd(target->pidfd, SIGUSR1))
        return false;
    const int64_t deadline = sample->requested_ns + endpoint_ms * INT64_C(1000000);
    struct pollfd exited = { .fd = target->pidfd, .events = POLLIN };
    for (int64_t now = mono_ns(); now >= 0 && now < deadline; now = mono_ns()) {
        json *status = read_json(AT_FDCWD, target->status_path, &details);
        verified = same_target(status, target);
        json *detailed = field(status, "detailed");
        if (verified && changed(&baseline, &details) &&
            json_object_is_type(detailed, json_type_boolean) && json_object_get_boolean(detailed)) {
            sample->status = status;
            break;
        }
        json_object_put(status);
        if (!verified || poll(&exited, 1, 10) != 0)
            return false;
    }
    if (!sample->status)
        return false;
    sample->observed_ns = mono_ns();
    sample->process = task_stat(target->pid, 0, "fped");
    if (sample->process.start != target->start || !read_roles(sample, target->pid))
        return false;
    sample->rss_kib = rss_kib(target->pid);
    sample->finished_ns = mono_ns();
    return poll(&exited, 1, 0) == 0 && task_stat(target->pid, 0, "fped").start == target->start;
}

static json *cpu_delta(const struct cpu *first, const struct cpu *last)
{
    if (!first->start || first->start != last->start || first->user > last->user ||
        first->system > last->system || first->read_ns >= last->read_ns)
        return NULL;
    json *data = json_object_new_object();
    json_object_object_add(data, "user_ticks", json_object_new_uint64(last->user - first->user));
    json_object_object_add(data, "system_ticks", json_object_new_uint64(last->system - first->system));
    put_number(data, "elapsed_ns", last->read_ns - first->read_ns);
    return data;
}

static json *counter_delta(json *first, json *last, const char *const *keys)
{
    json *result = json_object_new_object();
    for (const char *const *name = keys; *name; ++name) {
        json *a = field(first, *name), *b = field(last, *name);
        bool valid = json_object_is_type(a, json_type_int) && json_object_is_type(b, json_type_int) &&
                     json_object_get_int64(a) >= 0 && json_object_get_int64(b) >= 0 &&
                     json_object_get_uint64(b) >= json_object_get_uint64(a);
        json_object_object_add(result, *name,
            valid ? json_object_new_uint64(json_object_get_uint64(b) - json_object_get_uint64(a)) : NULL);
    }
    return result;
}

static const char *const capture_keys[] = {
    "frames", "unprocessed", "truncated", "capacity_skips", "recovery_discards", "decisions",
    "retained", "committed", "rejected", "expired", "ring_packets", "ring_drops", "ring_freezes",
    "pcap_received", "pcap_drops", NULL
};
static const char *const writer_keys[] = { "stale", "destroyed", "split_destinations", "destroy_overflows", "verdict_drops", NULL };
static const char *const lifecycle_keys[] = { "destroy_overflows", "verdict_drops", NULL };
static const char *const intake_keys[] = { "retained", "committed", "rejected", "expired", NULL };
static const char *const query_keys[] = { "requests", "pages", "errors", "page_timeouts", "send_failures", NULL };
static const char *const enforcement_keys[] = {
    "installs", "inherited", "expired", "conntrack_misses", "conntrack_errors", "capacity_skips", "write_errors", NULL
};
static const char *const tc_keys[] = {
    "rewritten", "unchanged", "preserved", "map_misses", "expired", "observed", "parser_skips", "rewrite_failures", NULL
};

static json *owner_sample(json *health, size_t index)
{
    json *owners = field(health, "owners");
    if (!json_object_is_type(owners, json_type_array))
        return NULL;
    json *owner = json_object_array_get_idx(owners, index);
    return json_object_is_type(field(owner, "worker"), json_type_int) &&
           number(owner, "worker") == index ? owner : NULL;
}

static json *endpoint_info(const struct endpoint *sample)
{
    json *data = json_object_new_object();
    put_number(data, "request_monotonic_ns", sample->requested_ns);
    put_number(data, "status_seen_monotonic_ns", sample->observed_ns);
    put_number(data, "proc_finished_monotonic_ns", sample->finished_ns);
    json_object_object_add(data, "rss_kib", sample->rss_kib < 0 ? NULL : json_object_new_int(sample->rss_kib));
    json *health = field(sample->status, "native_health");
    bool complete = sample->count > 1 ? json_object_get_boolean(field(health, "sample_complete")) :
                    json_object_is_type(field(health, "aggregate"), json_type_object);
    json_object_object_add(data, "capture_sample_complete", json_object_new_boolean(complete));
    return data;
}

static json *make_report(const struct endpoint *first, const struct endpoint *last)
{
    json *process = cpu_delta(&first->process, &last->process);
    if (!process || first->count != last->count) {
        json_object_put(process);
        return NULL;
    }
    json *report = json_object_new_object(), *cpu = json_object_new_object(),
         *owners = json_object_new_array(), *counters = json_object_new_object();
    json_object_object_add(report, "cpu", cpu);
    json_object_object_add(report, "counter_deltas", counters);
    put_number(cpu, "ticks_per_second", sysconf(_SC_CLK_TCK));
    json_object_object_add(cpu, "process", process);
    json_object_object_add(cpu, "writer", cpu_delta(&first->writer, &last->writer));
    json_object_object_add(report, "start_endpoint", endpoint_info(first));
    json_object_object_add(report, "end_endpoint", endpoint_info(last));
    json_object_object_add(report, "owners", owners);
    json *a = field(first->status, "native_health"), *b = field(last->status, "native_health");
    json_object_object_add(counters, "capture", counter_delta(field(a, "aggregate"), field(b, "aggregate"), capture_keys));
    if (first->count == 1)
        json_object_object_add(counters, "intake", counter_delta(field(first->status, "native_intake"),
                                                                field(last->status, "native_intake"), intake_keys));
    json_object_object_add(counters, "writer", counter_delta(field(a, "writer"), field(b, "writer"), writer_keys));
    json_object_object_add(counters, "query", counter_delta(field(a, "query"), field(b, "query"), query_keys));
    json_object_object_add(counters, "enforcement", counter_delta(first->status, last->status, enforcement_keys));
    json_object_object_add(counters, "tc_buffers", counter_delta(field(field(first->status, "tc_bpf"), "packets"),
                                                               field(field(last->status, "tc_bpf"), "packets"), tc_keys));
    for (size_t i = 0; i < first->count; ++i) {
        json *owner = json_object_new_object();
        json_object_array_add(owners, owner);
        put_number(owner, "worker", i);
        const struct owner *x = &first->owners[i], *y = &last->owners[i];
        bool same = x->tid == y->tid && x->cpu.start && x->cpu.start == y->cpu.start;
        if (same)
            put_number(owner, "tid", y->tid);
        json_object_object_add(owner, "cpu", same && first->count > 1 ? cpu_delta(&x->cpu, &y->cpu) : NULL);
        json_object_object_add(owner, "shares_writer_cpu", json_object_new_boolean(first->count == 1));
        json *before = owner_sample(a, i), *after = owner_sample(b, i);
        json_object_object_add(owner, "capture", same && first->count > 1 ?
                               counter_delta(before, after, capture_keys) : NULL);
        json_object_object_add(owner, "lifecycle", same && first->count > 1 ?
                               counter_delta(before, after, lifecycle_keys) : NULL);
        json_object_object_add(owner, "destroy_queue_depth_end",
                               same ? json_object_get(field(after, "destroy_queued")) : NULL);
    }
    return report;
}

static bool valid_id(const char *id)
{
    if (strlen(id) != 36)
        return false;
    for (size_t i = 0; i < 36; ++i) {
        bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? id[i] != '-' : !strchr("0123456789abcdef", id[i]))
            return false;
    }
    return true;
}

static int private_directory(const char *path, bool create)
{
    if (path[0] != '/' || (create && mkdir(path, 0700) && errno != EEXIST))
        return -1;
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat info;
    if (dir >= 0 && (fstat(dir, &info) || info.st_uid != geteuid() || (info.st_mode & 0077))) {
        close(dir);
        return -1;
    }
    return dir;
}

static int stop_capture(int dir, const char *id)
{
    json *state = read_json(dir, "state.json", NULL);
    uint64_t value = number(state, "helper_pid");
    int result = EXIT_FAILURE;
    if (is_text(state, "status", "recording") && is_text(state, "id", id) && value > 0 && value <= INT_MAX) {
        pid_t pid = (pid_t)value;
        int pidfd = syscall(SYS_pidfd_open, pid, 0);
        uint64_t start = number(state, "helper_start_ticks");
        if (pidfd >= 0 && start && task_stat(pid, 0, "fpe-performance").start == start &&
            !send_pidfd(pidfd, SIGUSR1))
            result = EXIT_SUCCESS;
        if (pidfd >= 0)
            close(pidfd);
    }
    json_object_put(state);
    return result;
}

static json *capture_state(const char *id, int seconds, int64_t started, int64_t wall_start)
{
    json *state = json_object_new_object();
    put_text(state, "id", id);
    put_text(state, "mode", "aggregate");
    put_number(state, "helper_pid", getpid());
    json_object_object_add(state, "helper_start_ticks", json_object_new_uint64(task_stat(getpid(), 0, NULL).start));
    put_number(state, "started_monotonic_ns", started);
    put_number(state, "started_at", wall_start);
    put_number(state, "duration_seconds", seconds);
    put_text(state, "status", "recording");
    return state;
}

static json *installed_versions(const char *input, json **sources_out)
{
    static const char *const names[] = { "fpe", "luci-app-fpe", NULL };
    json *source = input && strlen(input) <= 1024 ? json_tokener_parse(input) : NULL;
    json *src_map = field(source, "_sources");
    json *versions = json_object_new_object();
    json *sources = json_object_new_object();
    for (const char *const *name = names; *name; ++name) {
        json *version = field(source, *name);
        bool valid = json_object_is_type(version, json_type_string) &&
                     json_object_get_string_len(version) > 0 && json_object_get_string_len(version) <= 128;
        json_object_object_add(versions, *name, valid ? json_object_get(version) : NULL);
        json *origin = valid ? field(src_map, *name) : NULL;
        const char *origin_s = json_object_is_type(origin, json_type_string) ? json_object_get_string(origin) : NULL;
        bool valid_origin = origin_s && (!strcmp(origin_s, "apk_installed") || !strcmp(origin_s, "init_script_fallback"));
        json_object_object_add(sources, *name, valid_origin ? json_object_new_string(origin_s) : NULL);
    }
    json_object_put(source);
    if (sources_out)
        *sources_out = sources;
    else
        json_object_put(sources);
    return versions;
}

static void add_report_provenance(json *report, const struct endpoint *first, const struct endpoint *last,
                                  const char *versions)
{
    json *provenance = json_object_new_object(), *unavailable = json_object_new_object();
    json *version_sources = NULL;
    json_object_object_add(report, "provenance", provenance);
    json_object_object_add(report, "unavailable", unavailable);
    json_object_object_add(provenance, "helper_build_version",
                           *FPE_BUILD_VERSION ? json_object_new_string(FPE_BUILD_VERSION) : NULL);
    json_object_object_add(provenance, "helper_source_revision",
                           *FPE_SOURCE_REVISION ? json_object_new_string(FPE_SOURCE_REVISION) : NULL);
    json_object_object_add(provenance, "installed_versions_at_start", installed_versions(versions, &version_sources));
    json_object_object_add(provenance, "installed_version_sources_at_start", version_sources);
    json_object_object_add(provenance, "policy_matcher", json_object_get(field(last->status, "policy_matcher")));
    json_object_object_add(provenance, "status_protocol", json_object_get(field(last->status, "status_protocol")));
    json_object_object_add(provenance, "tc_hooks_start", json_object_get(field(field(first->status, "tc_bpf"), "hooks")));
    json_object_object_add(provenance, "tc_hooks_end", json_object_get(field(field(last->status, "tc_bpf"), "hooks")));
    if (!*FPE_SOURCE_REVISION)
        put_text(unavailable, "source_revision", "Package build version does not uniquely identify the FPE source commit unless FPE_SOURCE_REVISION is stamped at build time.");
    put_text(unavailable, "shaper_configuration", "Installed package version does not identify the active qdisc or settings.");
    put_text(unavailable, "native_stage_cpu", "Thread CPU combines capture, DPI, policy, conntrack, writer and native query work where roles share a thread.");
    put_text(unavailable, "evidence_cpu", "Evidence recording CPU is not separately attributed.");
    put_text(unavailable, "evidence_activity", "An evidence enable flag, when present, does not identify recording activity.");
    put_text(unavailable, "kernel_packet_path_cpu", "TC BPF, CAKE, forwarding and softirq CPU are not independently measured.");
    put_text(unavailable, "luci_rpc_browser_cpu", "The capture observes the native daemon and its threads.");
    put_text(unavailable, "queue_high_water", "Available queue depths are endpoint samples.");
    put_text(unavailable, "capture_overhead", "Status endpoint timing shows collection skew, not observer CPU cost.");
}

/* The child owns the directory lock until terminal publication. Start returns
 * only after the baseline and recording state are ready. */
static int record(int dir, const char *path, const char *id, int seconds, int ready_fd,
                  const char *versions)
{
    int result = EXIT_FAILURE;
    struct endpoint first = {0}, last = {0};
    json *state = NULL, *report = NULL;
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);
    sigaddset(&signals, SIGTERM);
    int stop = sigprocmask(SIG_BLOCK, &signals, NULL) == 0 ? signalfd(-1, &signals, SFD_CLOEXEC) : -1;
    json *startup = read_json(AT_FDCWD, path, NULL);
    struct target target = { .status_path = path, .pidfd = -1 };
    if (!ready_status(startup) || stop < 0)
        goto done;
    target.pid = (pid_t)number(startup, "pid");
    target.start = number(startup, "pid_start_ticks");
    target.pidfd = syscall(SYS_pidfd_open, target.pid, 0);
    if (target.pidfd < 0 || !sample_endpoint(&target, &first))
        goto done;

    int64_t started = mono_ns();
    if (started < 0)
        goto done;
    state = capture_state(id, seconds, started, time(NULL));
    if (!publish(dir, "state.json", "state.next", state))
        goto done;
    if (write(ready_fd, "1", 1) != 1)
        goto interrupted;
    close(ready_fd);
    ready_fd = -1;
    struct pollfd waiting[] = {
        { .fd = target.pidfd, .events = POLLIN }, { .fd = stop, .events = POLLIN }
    };
    const int64_t deadline = started + seconds * INT64_C(1000000000);
    int wake;
    do {
        const int64_t now = mono_ns();
        if (now < 0)
            goto interrupted;
        const int64_t remaining = deadline - now;
        wake = poll(waiting, 2, remaining > 0 ? (int)((remaining + 999999) / 1000000) : 0);
    } while (wake < 0 && errno == EINTR);
    if (wake < 0 || waiting[0].revents)
        goto interrupted;
    const char *completion = wake ? "stopped" : "timeout";
    if (wake) {
        struct signalfd_siginfo info;
        if (read(stop, &info, sizeof(info)) != sizeof(info) || info.ssi_signo != SIGUSR1)
            goto interrupted;
    }
    if (!sample_endpoint(&target, &last) || !(report = make_report(&first, &last)))
        goto interrupted;

    put_number(report, "schema_version", 2);
    put_text(report, "id", id);
    put_text(report, "mode", "aggregate");
    put_text(report, "completion", completion);
    put_number(report, "requested_seconds", seconds);
    put_number(report, "started_at", json_object_get_int64(field(state, "started_at")));
    put_number(report, "writer_tid", target.pid);
    json_object_object_add(report, "runtime", json_object_get(field(last.status, "native_runtime")));
    add_report_provenance(report, &first, &last, versions);
    if (!publish(dir, "report.json", "report.next", report))
        goto interrupted;
    put_text(state, "completion", completion);
    put_text(state, "status", "finished");
    result = publish(dir, "state.json", "state.next", state) ? EXIT_SUCCESS : EXIT_FAILURE;
    goto done;

interrupted:
    put_text(state, "status", "interrupted");
    publish(dir, "state.json", "state.next", state);

done:
    json_object_put(report);
    json_object_put(state);
    json_object_put(startup);
    json_object_put(last.status);
    json_object_put(first.status);
    if (target.pidfd >= 0)
        close(target.pidfd);
    if (stop >= 0)
        close(stop);
    if (ready_fd >= 0)
        close(ready_fd);
    return result;
}

static int start_capture(int dir, const char *path, const char *id, int seconds, const char *versions)
{
    if (flock(dir, LOCK_EX | LOCK_NB))
        return EXIT_FAILURE;
    int ready[2];
    if (pipe2(ready, O_CLOEXEC))
        return EXIT_FAILURE;
    pid_t child = fork();
    if (child < 0)
        return EXIT_FAILURE;
    if (!child) {
        close(ready[0]);
        int quiet = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (setsid() < 0 || quiet < 0 || dup2(quiet, 0) < 0 || dup2(quiet, 1) < 0 || dup2(quiet, 2) < 0)
            _exit(EXIT_FAILURE);
        if (quiet > 2)
            close(quiet);
        _exit(record(dir, path, id, seconds, ready[1], versions));
    }
    close(ready[1]);
    char reply;
    int result = read(ready[0], &reply, 1) == 1 && reply == '1' ? EXIT_SUCCESS : EXIT_FAILURE;
    close(ready[0]);
    return result;
}

int main(int argc, char **argv)
{
    bool start = (argc == 6 || argc == 7) && !strcmp(argv[1], "start");
    bool stop = argc == 4 && !strcmp(argv[1], "stop");
    if ((!start && !stop) || !valid_id(argv[3])) {
        fputs("Usage: fpe-performance start DIRECTORY ID STATUS SECONDS [INSTALLED_VERSIONS_JSON] | stop DIRECTORY ID\n", stderr);
        return EXIT_FAILURE;
    }
    int seconds = 0;
    if (start) {
        char *end;
        long value = strtol(argv[5], &end, 10);
        if (*end || value < min_seconds || value > max_seconds || argv[4][0] != '/')
            return EXIT_FAILURE;
        seconds = (int)value;
    }
    int dir = private_directory(argv[2], start);
    if (dir < 0)
        return EXIT_FAILURE;
    int result = start ? start_capture(dir, argv[4], argv[3], seconds, argc == 7 ? argv[6] : NULL) : stop_capture(dir, argv[3]);
    close(dir);
    return result;
}
