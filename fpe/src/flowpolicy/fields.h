// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_POLICY_FIELDS_H
#define FPE_POLICY_FIELDS_H

struct json_object;

/* Readers return borrowed JSON: 1 present, 0 missing, -1 error.
 * Unavailable fields differ from missing fields, including for exists tests.
 * An exact pointer reader may decline a path in favor of the full view. */
typedef int policy_read_value(void *context, const char *selector, struct json_object **value);
enum { policy_pointer_fallback = -2, policy_value_unavailable = 2 };

#endif
