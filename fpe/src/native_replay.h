// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_REPLAY_H
#define FPE_NATIVE_REPLAY_H

#include "native_dpi.h"
#include "policy.h"

int native_replay_main(int argc, char **argv);
int stock_replay_event(const struct policy *policy, struct json_object *event);
int native_replay_trace(const struct policy *policy, const struct native_dpi_event *event,
                        bool evaluated, const struct rule *rule);

#endif
