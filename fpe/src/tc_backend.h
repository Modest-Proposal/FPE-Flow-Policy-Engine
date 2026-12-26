// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_TC_BACKEND_H
#define FPE_TC_BACKEND_H

#include "conntrack.h"

/* Private lease values outside the six-bit DSCP range. Never written to a packet.
 * tc_mirror_reply_flag shares bit 64 with tc_observe and is valid only with tc_mirror_flag. */
enum { tc_interface_limit = 8, tc_observe = 64, tc_mirror_reply_flag = 64, tc_mirror_flag = 128 };
struct policy;
struct tc_early {
    const char *object;
    const struct policy *policy;
    const struct conntrack_capabilities *caps;
    const unsigned char *capture_mac;
    unsigned zone;
    bool lan_capture, active;
};

struct tc_interfaces {
    struct tc_early *early;
    bool strict_wash, dscp_mirror;
    const char *upload[tc_interface_limit];
    const char *wan[tc_interface_limit];
    unsigned int upload_count, wan_count;
};

struct tc_backend;
struct json_object;
struct json_object *tc_backend_metrics(const struct tc_backend *backend, bool detailed);
int tc_backend_check(const char *object, const char *wan, const struct tc_interfaces *interfaces,
                     const char *download);
struct tc_backend *tc_backend_open(const char *object, const char *wan, const struct tc_interfaces *interfaces,
                                   const char *download,
                                   unsigned int capacity, bool require_all);
int tc_backend_publish(struct tc_backend *backend, const struct policy *policy,
                       const unsigned char *capture_mac);
void tc_backend_close(struct tc_backend *backend);
bool tc_backend_ready(struct tc_backend *backend);
int tc_backend_write(struct tc_backend *backend, const struct conntrack_result *connection,
                     uint64_t expires_ns, unsigned int dscp, uint64_t preserve);
/* Retain eligible keys at DESTROY. A zero deadline withdraws only those
 * keys from an already retained slot. Return 1 if retained, 0 if none, -1 on error. */
int tc_backend_retain(struct tc_backend *backend, const struct conntrack_result *connection,
                      uint64_t expires_ns);
void tc_backend_forget_mirror(struct tc_backend *backend, const struct conntrack_result *connection);

#endif
