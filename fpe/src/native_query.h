// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_QUERY_H
#define FPE_NATIVE_QUERY_H

#include <stdbool.h>
#include <stddef.h>

struct json_object;
struct native_dpi;
struct native_parallel;
struct native_flow_summary;
struct native_flow_decision;
enum { native_query_bytes = 65536, native_projection_rows = 64, native_page_wait = 2 };
/* Compact list records cap their encoded bytes below the JSON envelope limit. */
enum { native_projection_bytes = 56000, native_projection_decision = 24 };
struct native_projection {
    struct json_object *rows;
    size_t bytes;
};
struct native_query;
int native_query_check(const char *path);
struct native_query *native_query_open(const char *path, const char *device, const char *side,
                                       struct native_dpi *dpi);
struct native_query *native_query_open_parallel(const char *path, const char *device, const char *side,
                                                struct native_parallel *parallel);
int native_query_append(struct json_object *rows, const struct native_flow_summary *flow, int worker,
                        const struct native_flow_decision *submitted, bool detail);
int native_query_project(struct native_projection *projection, const struct native_flow_summary *flow,
                         int worker, const struct native_flow_decision *submitted);
enum { native_writer_stale = -100 };
const char *native_query_outcome(int result, int requested_dscp);
struct json_object *native_query_health(const struct native_query *query);
bool native_query_waiting(const struct native_query *query);
int native_query_timeout(const struct native_query *query, int maximum);
void native_query_close(struct native_query *query);
int native_query_fd(const struct native_query *query);
void native_query_service(struct native_query *query, short events);
void native_query_service_page(struct native_query *query, short events, bool page_ready);

#endif
