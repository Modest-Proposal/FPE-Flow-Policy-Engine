// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_POLICY_H
#define FPE_NATIVE_POLICY_H

#include "conntrack.h"
#include "native_dpi.h"
#include "policy.h"

struct native_flow {
    struct flow_tuple tuple;
    const struct conntrack_result *connection;
    bool wan_capture;
    const struct native_dpi_event *event;
    const char *capture_interface;
    const uint8_t *capture_mac;
    const char *protocol, *category, *hostname, *server_name, *raw_host;
    bool raw_host_present;
};

/* Policy endpoint projection shared by direct and owner-local matching. */
bool native_policy_matches_wire(const struct flow_tuple *tuple, const struct conntrack_result *ct, bool wan);
struct flow_tuple native_policy_tuple(const struct flow_tuple *observed,
                                      const struct conntrack_result *ct, bool wan_capture);

/* Validate selectors and identify the need for LAN MAC evidence or terminal header matching. */
const char *native_policy_check_paths(const struct policy *policy, bool *device_required, bool *header_rules);
/* Call after the owner verifies conntrack confirmation. */
bool native_policy_lan_device(const struct conntrack_result *ct, bool wan_capture);

struct native_match_counts {
    unsigned boxed_scalars, formatted_addresses, full_views;
};

/* All inputs and the fallback's optional legacy view are borrowed for this call.
 * Unknown fields need a fallback. An unavailable view is an evaluation error. */
int native_policy_match(const struct policy *policy, const struct native_flow *input,
                        struct json_object *(*fallback)(void *), void *fallback_context,
                        const struct rule **rule, struct native_match_counts *counts);

#endif
