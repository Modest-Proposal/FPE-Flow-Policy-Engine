// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_EARLY_H
#define FPE_EARLY_H

#include "mark.h"

enum { early_limit = 16 };
struct early_rule {
    struct decision action;
    __u8 local[16], peer[16];
    __u16 local_port_min, local_port_max, peer_port_min, peer_port_max;
    __u8 family, protocol, local_prefix, peer_prefix, mac[6], device;
};

struct early_table {
    __u32 count, devices, replies[2]; /* TCP/UDP masks for IPv4 and IPv6 */
    struct early_rule rules[early_limit];
};
#endif
