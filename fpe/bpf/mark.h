// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_TC_MARK_H
#define FPE_TC_MARK_H

#include <linux/types.h>

/* Linux interface indices are positive signed integers. */
#define FPE_LAN_SCOPE 0U
#define FPE_WAN_SCOPE 0xffffffffU

enum fpe_packet_counter {
    fpe_unmatched, fpe_expired, fpe_observed, fpe_marked, fpe_unchanged,
    fpe_write_error, fpe_parser_skip, fpe_preserved, fpe_washed, fpe_mirrored,
    fpe_counter_count
};

struct flow_key {
    __u32 ifindex;
    __u8 family, protocol;
    __u8 ports[4];
    __u8 source[16], destination[16], padding[2];
};

struct decision {
    __u64 expires_ns;
    __u64 preserve;
    __u32 connection_id;
    __u8 dscp, observe, grace, mirrored;
};

struct mirror_entry {
    __u64 expires_ns;
    __u8 dscp;
    __u8 padding[7];
};

#endif
