// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE

#include "native_workers.h"

#include <bpf/libbpf.h>
#include <errno.h>
#include <ndpi_api.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct worker {
    int stop;
    pthread_t thread;
    sem_t *startup;
    pid_t tid;
    bool started;
    int error;
    struct native_ring ring;
    struct native_worker_stats stats, sample;
    uint64_t local_sample_gen;
    atomic_uint_least64_t sample_request_gen;
    atomic_uint_least64_t sample_done_gen;
    struct native_dpi *dpi;
    struct native_worker_callbacks callbacks;
};

struct native_workers {
    struct ndpi_global_context *global;
    int stop;
    unsigned count;
    bool recent_oom;
    uint64_t sample_gen;
    struct worker owners[native_worker_max];
};

enum {
    /* Keep pending/recovery poll cadence and quiet/clock guards decoupled from
     * user-requested TPACKET_V3 block retirement timeouts (2-20 ms). */
    recovery_poll_ms = native_ring_recovery_poll_ms,
    quiet_guard_ms = native_ring_quiet_guard_ms,
    clock_skew_guard_us = native_ring_clock_guard_ms * 1000,
};

static uint64_t clock_usec(clockid_t id, bool *ok)
{
    struct timespec ts;
    if (clock_gettime(id, &ts)) {
        *ok = false;
        return 0;
    }
    *ok = true;
    return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static int drain_block(struct worker *owner, uint64_t monotonic, bool has_cutoff, uint64_t cutoff_real)
{
    const struct tpacket_block_desc *block = native_ring_current(&owner->ring);
    unsigned offset = block->hdr.bh1.offset_to_first_pkt;
    const unsigned count = block->hdr.bh1.num_pkts;
    for (unsigned i = 0; i < count; ++i) {
        const struct tpacket3_hdr *packet = native_ring_packet(block, offset, i + 1 < count);
        if (!packet)
            return -1;
        const uint8_t *data = (const uint8_t *)packet + packet->tp_mac;
        const uint16_t vlan = native_ring_vlan(packet);
        const uint64_t captured = native_ring_usec(packet);
        if (has_cutoff && captured <= cutoff_real) {
            owner->stats.recovery_discards++;
        } else {
            const int inspected = native_dpi_live_frame(owner->dpi, data, packet->tp_snaplen, vlan,
                                                        captured, monotonic);
            if (inspected < 0)
                return -1;
            owner->stats.seen++;
            owner->stats.unprocessed += !inspected;
            owner->stats.truncated += packet->tp_snaplen < packet->tp_len;
            if (owner->callbacks.frame)
                owner->callbacks.frame(owner->callbacks.context, data, packet->tp_snaplen, vlan, inspected);
        }
        offset += packet->tp_next_offset;
    }
    native_ring_release(&owner->ring);
    return 0;
}

static void discard_current_block(struct worker *owner)
{
    owner->stats.recovery_discards += native_ring_current(&owner->ring)->hdr.bh1.num_pkts;
    native_ring_release(&owner->ring);
}

static void discard_ready_blocks(struct worker *owner)
{
    for (unsigned n = 0; n < owner->stats.ring_blocks && native_ring_ready(&owner->ring); ++n)
        discard_current_block(owner);
}

static void wake_all(int fd)
{
    const uint64_t one = 1;
    while (write(fd, &one, sizeof(one)) < 0 && errno == EINTR)
        ;
}

static int collect_stats(struct worker *owner)
{
    int rc = native_ring_stats(owner->ring.fd, &owner->stats.packets, &owner->stats.drops, &owner->stats.freezes);
    int saved = errno;
    owner->stats.capture_available = !rc;
    owner->stats.capacity_skips = native_dpi_capacity_skips(owner->dpi);
    owner->stats.intake = native_dpi_intake_stats(owner->dpi);
    if (owner->callbacks.decisions)
        owner->stats.decisions = owner->callbacks.decisions(owner->callbacks.context);
    errno = saved;
    return rc;
}

static void publish_sample(struct worker *owner)
{
    /* Acquire the writer's generation request before updating the snapshot storage. */
    const uint64_t requested = atomic_load_explicit(&owner->sample_request_gen, memory_order_acquire);
    if (requested == owner->local_sample_gen)
        return;
    collect_stats(owner);
    owner->stats.sampled_at = (int64_t)time(NULL);
    owner->sample = owner->stats;
    owner->local_sample_gen = requested;
    atomic_store_explicit(&owner->sample_done_gen, requested, memory_order_release);
}

void native_workers_request_sample(struct native_workers *group)
{
    const uint64_t gen = ++group->sample_gen;
    for (unsigned i = 0; i < group->count; ++i)
        atomic_store_explicit(&group->owners[i].sample_request_gen, gen, memory_order_release);
}

bool native_workers_samples_ready(const struct native_workers *group)
{
    if (!group->sample_gen)
        return false;
    for (unsigned i = 0; i < group->count; ++i) {
        if (atomic_load_explicit(&group->owners[i].sample_done_gen, memory_order_acquire) != group->sample_gen)
            return false;
    }
    return true;
}

bool native_workers_sample(struct native_workers *group, unsigned worker, struct native_worker_stats *sample)
{
    if (!group->sample_gen)
        return false;
    struct worker *owner = &group->owners[worker];
    if (atomic_load_explicit(&owner->sample_done_gen, memory_order_acquire) != group->sample_gen)
        return false;
    *sample = owner->sample;
    return true;
}

static void *run_worker(void *context)
{
    struct worker *owner = context;
    owner->tid = gettid();
    sem_post(owner->startup);
    struct pollfd waits[] = {
        { .fd = owner->ring.fd, .events = POLLIN }, { .fd = owner->stop, .events = POLLIN },
        { .fd = owner->callbacks.control ? owner->callbacks.control_fd : -1, .events = POLLIN },
        { .fd = owner->callbacks.query ? owner->callbacks.query_fd : -1, .events = POLLIN },
    };
    uint64_t last_block = 0, quiet_deadline = 0;
    bool recovering = false, guard_active = false;
    unsigned recovery_block = 0, guarded_block = 0;
    uint64_t recovery_start_mono = 0, recovery_cutoff_real = 0;
    uint64_t guard_start_mono = 0, guard_cutoff_real = 0;
    for (;;) {
        const bool pending = !recovering && native_dpi_intake_stats(owner->dpi).pending != 0;
        int timeout = native_ring_ready(&owner->ring) ? 0 : (recovering || pending) ? recovery_poll_ms : native_dpi_pending_poll_ms;
        if (timeout && pending && owner->callbacks.query) {
            bool ok = false;
            const uint64_t now = clock_usec(CLOCK_MONOTONIC, &ok);
            if (!ok)
                break;
            if (!quiet_deadline)
                quiet_deadline = now + recovery_poll_ms * 1000;
            timeout = now < quiet_deadline ? (int)((quiet_deadline - now + 999) / 1000) : 0;
        } else {
            quiet_deadline = 0;
        }
        const int ready = poll(waits, 4, timeout);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0 || (waits[0].revents & (POLLERR | POLLHUP | POLLNVAL)))
            break;
        if (waits[1].revents)
            return NULL;
        bool ok = false;
        const uint64_t monotonic = clock_usec(CLOCK_MONOTONIC, &ok);
        if (!ok)
            break;
        if (waits[2].revents) {
            if (!(waits[2].revents & POLLIN))
                break;
            int control_status = owner->callbacks.control(owner->callbacks.context, owner->dpi);
            if (control_status < 0)
                break;
            if (control_status > 0) {
                /* Discard already-retired USER blocks, then fence the single
                 * in-progress KERNEL block before advancing the worker epoch. */
                discard_ready_blocks(owner);
                recovering = true;
                guard_active = false;
                recovery_block = owner->ring.block;
                recovery_start_mono = monotonic;
                recovery_cutoff_real = clock_usec(CLOCK_REALTIME, &ok);
                if (!ok)
                    break;
            }
        }
        if (recovering) {
            if (native_ring_ready(&owner->ring)) {
                /* The in-progress KERNEL block from before reset just retired;
                 * discard it completely so no pre-reset frame can enter DPI. */
                discard_current_block(owner);
                recovering = false;
                guard_active = false;
                if (owner->callbacks.recovered)
                    owner->callbacks.recovered(owner->callbacks.context);
            } else if (monotonic - recovery_start_mono >= quiet_guard_ms * 1000U) {
                /* No block retired within quiet_guard_ms; block was empty at
                 * reset. Resume and keep a one-shot cutoff guard on this block. */
                recovering = false;
                guard_active = true;
                guarded_block = recovery_block;
                guard_start_mono = recovery_start_mono;
                guard_cutoff_real = recovery_cutoff_real;
                if (owner->callbacks.recovered)
                    owner->callbacks.recovered(owner->callbacks.context);
            }
        }
        if (!recovering && native_ring_ready(&owner->ring)) {
            last_block = monotonic;
            if (guard_active && owner->ring.block == guarded_block) {
                guard_active = false;
                const uint64_t real_now = clock_usec(CLOCK_REALTIME, &ok);
                if (!ok)
                    break;
                const uint64_t mono_elapsed = monotonic - guard_start_mono;
                const bool clock_discontinuity = real_now < guard_cutoff_real ||
                    (real_now - guard_cutoff_real) + clock_skew_guard_us < mono_elapsed;
                if (clock_discontinuity) {
                    discard_current_block(owner);
                } else if (drain_block(owner, monotonic, true, guard_cutoff_real)) {
                    break;
                }
            } else if (drain_block(owner, monotonic, false, 0)) {
                break;
            }
        }
        /* A query wake neither supplies nor restarts the capture quiet wait. */
        const bool query_only = ready == 1 && waits[3].revents;
        const bool quiet_elapsed = !ready || (query_only && quiet_deadline && monotonic >= quiet_deadline);
        if (!query_only || quiet_elapsed)
            quiet_deadline = 0;
        /* A kernel-owned next block may already contain later packets. Give
         * the retirement timer time to publish it, then require CT evidence. */
        const bool quiet = !recovering && quiet_elapsed && !native_ring_ready(&owner->ring) &&
            monotonic - last_block >= quiet_guard_ms * 1000U;
        if (!recovering && native_dpi_tick(owner->dpi, monotonic, quiet))
            break;
        if (waits[3].revents & POLLIN)
            owner->callbacks.query(owner->callbacks.context, owner->dpi);
        publish_sample(owner);
    }
    owner->error = EIO;
    wake_all(owner->stop);
    return NULL;
}

static void join_workers(struct native_workers *group)
{
    if (group->stop >= 0)
        wake_all(group->stop);
    for (unsigned i = 0; i < group->count; ++i) {
        struct worker *owner = &group->owners[i];
        if (owner->started) {
            pthread_join(owner->thread, NULL);
            owner->started = false;
        }
    }
}

void native_workers_close(struct native_workers *group)
{
    if (!group)
        return;
    join_workers(group);
    for (unsigned i = 0; i < group->count; ++i) {
        struct worker *owner = &group->owners[i];
        native_ring_close(&owner->ring);
        native_dpi_close(owner->dpi);
    }
    if (group->stop >= 0)
        close(group->stop);
    ndpi_global_deinit(group->global);
    free(group);
}

int native_workers_check_selector(const char *selector)
{
    struct bpf_object *object = bpf_object__open_file(selector, NULL);
    if (!object)
        return -1;
    struct bpf_program *program = bpf_object__find_program_by_name(object, "fpe_pair");
    bool valid = program && bpf_program__type(program) == BPF_PROG_TYPE_SOCKET_FILTER;
    bpf_object__close(object);
    if (!valid) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

int native_workers_failure_fd(const struct native_workers *group)
{
    return group->stop;
}

bool native_workers_recent_oom(const struct native_workers *group)
{
    return group && group->recent_oom;
}

struct native_workers *native_workers_start(const char *device, const char *selector,
    unsigned count, unsigned flows, unsigned blocks, unsigned ring_retire_ms,
    const struct native_dpi_config *config, const struct native_worker_callbacks *callbacks,
    struct native_placement *placement)
{
    if (!ring_retire_ms)
        ring_retire_ms = native_ring_retire_default_ms;
    if (!count || count > native_worker_max || flows < count || flows > 65536 ||
        blocks < count || blocks > native_ring_max_blocks ||
        ring_retire_ms < native_ring_retire_min_ms || ring_retire_ms > native_ring_retire_max_ms ||
        !callbacks) {
        errno = EINVAL;
        return NULL;
    }
    unsigned ifindex = if_nametoindex(device);
    if (!ifindex)
        return NULL;
    struct native_workers *group = calloc(1, sizeof(*group));
    if (!group)
        return NULL;
    group->count = count;
    for (unsigned i = 0; i < count; ++i)
        group->owners[i].ring.fd = -1;
    group->stop = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (group->stop < 0)
        goto error;
    group->global = ndpi_global_init();
    if (!group->global) {
        errno = ENOTSUP;
        goto error;
    }
    for (unsigned i = 0; i < count; ++i) {
        struct worker *owner = &group->owners[i];
        atomic_init(&owner->sample_request_gen, 0);
        atomic_init(&owner->sample_done_gen, 0);
        owner->stop = group->stop;
        owner->callbacks = callbacks[i];
        owner->stats.flow_limit = native_worker_share(flows, count, i);
        owner->stats.ring_blocks = native_worker_share(blocks, count, i);
        owner->dpi = native_dpi_open_live_shared(owner->stats.flow_limit, config,
            callbacks[i].admit, callbacks[i].notify, callbacks[i].context, group->global,
            native_worker_share(native_dpi_pending_limit, count, i));
        if (!owner->dpi) {
            errno = EINVAL;
            goto error;
        }
        if (owner->callbacks.standard_conntrack)
            native_dpi_standard_conntrack(owner->dpi);
        if (owner->callbacks.header_rules)
            native_dpi_enable_header_rules(owner->dpi);
        if (owner->callbacks.dscp_mirror)
            native_dpi_enable_dscp_mirror(owner->dpi);
        if (owner->callbacks.early_table)
            native_dpi_set_early_table(owner->dpi, owner->callbacks.early_table);
        if (owner->callbacks.lifecycle)
            native_dpi_set_lifecycle_observer(owner->dpi, owner->callbacks.lifecycle_gen,
                                              owner->callbacks.lifecycle, owner->callbacks.lifecycle_context);
        if (owner->callbacks.query) {
            native_dpi_enable_queries(owner->dpi);
            if (owner->callbacks.recent_limit && !group->recent_oom &&
                native_dpi_enable_recent(owner->dpi, owner->callbacks.recent_limit, owner->callbacks.recent_ttl)) {
                group->recent_oom = true;
                for (unsigned j = 0; j < i; ++j)
                    native_dpi_enable_recent(group->owners[j].dpi, 0, 0);
                fprintf(stderr, "Native Recent Flows disabled: insufficient memory for %u-flow buffer on worker %u; continuing with Active Flows only\n",
                        owner->callbacks.recent_limit, i);
            }
        }
        if (owner->callbacks.retain_mac)
            native_dpi_retain_mac(owner->dpi);
        if (native_ring_open(&owner->ring, ifindex, owner->stats.ring_blocks, ring_retire_ms, true))
            goto error;
    }

    struct bpf_object *object = bpf_object__open_file(selector, NULL);
    if (!object)
        goto error;
    struct bpf_program *program = bpf_object__find_program_by_name(object, "fpe_pair");
    int result = program ? bpf_object__load(object) : -EINVAL;
    if (result) {
        bpf_object__close(object);
        errno = -result;
        goto error;
    }
    /* The kernel assigns the id and caps group membership to these owners. */
    struct fanout_args args = {
        .type_flags = PACKET_FANOUT_EBPF | PACKET_FANOUT_FLAG_UNIQUEID, .max_num_members = count,
    };
    const int first = group->owners[0].ring.fd, filter = bpf_program__fd(program);
    unsigned membership;
    socklen_t len = sizeof(membership);
    const int joined = setsockopt(first, SOL_PACKET, PACKET_FANOUT, &args, sizeof(args)) ||
                       getsockopt(first, SOL_PACKET, PACKET_FANOUT, &membership, &len) ||
                       setsockopt(first, SOL_PACKET, PACKET_FANOUT_DATA, &filter, sizeof(filter));
    const int join_error = errno;
    bpf_object__close(object);
    if (joined) {
        errno = join_error;
        goto error;
    }
    args.id = membership & 0xffff;
    args.type_flags = PACKET_FANOUT_EBPF;
    for (unsigned i = 1; i < count; ++i)
        if (setsockopt(group->owners[i].ring.fd, SOL_PACKET, PACKET_FANOUT, &args, sizeof(args)))
            goto error;

    for (unsigned i = 0; i < count; ++i)
        if (callbacks[i].stop_fd_out)
            *callbacks[i].stop_fd_out = group->stop;
    sigset_t worker_signals, saved_mask;
    sigemptyset(&worker_signals);
    sigaddset(&worker_signals, SIGINT);
    sigaddset(&worker_signals, SIGTERM);
    sigaddset(&worker_signals, SIGUSR1);
    int mask_rc = pthread_sigmask(SIG_BLOCK, &worker_signals, &saved_mask);
    if (mask_rc) {
        errno = mask_rc;
        goto error;
    }
    if (callbacks[0].before_threads && callbacks[0].before_threads()) {
        int saved = errno;
        pthread_sigmask(SIG_SETMASK, &saved_mask, NULL);
        errno = saved;
        goto error;
    }
    sem_t startup;
    if (sem_init(&startup, 0, 0)) {
        int startup_error = errno;
        pthread_sigmask(SIG_SETMASK, &saved_mask, NULL);
        errno = startup_error;
        goto error;
    }
    for (unsigned i = 0; i < count; ++i) {
        struct worker *owner = &group->owners[i];
        owner->startup = &startup;
        int rc = pthread_create(&owner->thread, NULL, run_worker, owner);
        if (rc) {
            sem_destroy(&startup);
            pthread_sigmask(SIG_SETMASK, &saved_mask, NULL);
            errno = rc;
            goto error;
        }
        owner->started = true;
        int waited;
        do {
            waited = sem_wait(&startup);
        } while (waited && errno == EINTR);
        if (waited || native_placement_worker(placement, i, owner->thread, owner->tid)) {
            int affinity_error = errno;
            sem_destroy(&startup);
            pthread_sigmask(SIG_SETMASK, &saved_mask, NULL);
            fprintf(stderr, "Cannot apply native worker %u CPU affinity: %s\n", i, strerror(affinity_error));
            errno = affinity_error;
            goto error;
        }
    }
    sem_destroy(&startup);
    mask_rc = pthread_sigmask(SIG_SETMASK, &saved_mask, NULL);
    if (mask_rc) {
        errno = mask_rc;
        goto error;
    }
    /* Drop during assembly. All member indices are final before any frame
     * can enter a ring, and every owner is joined before removing any member. */
    const int detach = 0;
    for (unsigned i = 0; i < count; ++i)
        if (setsockopt(group->owners[i].ring.fd, SOL_SOCKET, SO_DETACH_FILTER, &detach, sizeof(detach)))
            goto error;
    return group;

error:;
    int error = errno;
    native_workers_close(group);
    errno = error;
    return NULL;
}

int native_workers_wait(struct native_workers *group, int stop_fd, struct native_worker_report *report)
{
    struct pollfd waits[] = {
        { .fd = stop_fd, .events = POLLIN }, { .fd = group->stop, .events = POLLIN },
    };
    int result;
    do {
        result = poll(waits, 2, -1);
    } while (result < 0 && errno == EINTR);
    int error = result < 0 ? errno : (waits[0].revents & POLLNVAL) ? EBADF : 0;
    int stopped = native_workers_stop(group, report);
    if (error) {
        errno = error;
        return -1;
    }
    return stopped;
}

int native_workers_stop(struct native_workers *group, struct native_worker_report *report)
{
    int error = 0;
    join_workers(group);
    for (unsigned i = 0; i < group->count; ++i)
        if (native_ring_pause(group->owners[i].ring.fd) && !error)
            error = errno;
    for (unsigned i = 0; i < group->count; ++i) {
        struct worker *owner = &group->owners[i];
        if (collect_stats(owner) && !error)
            error = errno;
        report->workers[i] = owner->stats;
        if (!error)
            error = owner->error;
    }
    struct ndpi_lru_cache_stats dns = {0};
    ndpi_get_lru_cache_stats(group->global, NULL, NDPI_LRUCACHE_FPC_DNS, &dns);
    report->dns_insertions = dns.n_insert;
    report->dns_hits = dns.n_found;
    if (!error)
        return 0;
    errno = error;
    return -1;
}
