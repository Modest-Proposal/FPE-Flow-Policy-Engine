// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_EARLY_POLICY_H
#define FPE_EARLY_POLICY_H
#include "../bpf/early.h"

struct policy;
int early_compile(const struct policy *policy, const unsigned char *capture_mac, struct early_table *table);
int early_publish(int outer, const struct early_table *table);
#endif
