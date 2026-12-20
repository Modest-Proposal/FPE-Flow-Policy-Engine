// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_PLACEMENT_H
#define FPE_NATIVE_PLACEMENT_H

#include <pthread.h>
#include <sys/types.h>

enum { native_worker_max = 8 };

struct native_placement;
struct json_object;
struct conntrack_capabilities;
void native_conntrack_status(struct json_object *status, const struct conntrack_capabilities *caps,
                             const char *mode);

/* Null lists inherit the process mask. Worker lists are separated by semicolons. */
struct native_placement *native_placement_open(unsigned count, const char *workers, const char *writer);
int native_placement_writer(struct native_placement *placement);
int native_placement_worker(struct native_placement *placement, unsigned index, pthread_t thread, pid_t tid);
struct json_object *native_placement_status(const struct native_placement *placement,
                                            unsigned flows, unsigned blocks,
                                            unsigned ring_retire_ms);
void native_placement_close(struct native_placement *placement);

static inline unsigned native_worker_share(unsigned total, unsigned count, unsigned index)
{
    return total / count + (index < total % count);
}

#endif
