// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/in.h>
#include "ct_lookup.h"

/* Extend stock LAN-upload early marking with WAN confirmed-reply conntrack lookup. */
#define FPE_MARK_CT
#include "mark.bpf.c"
