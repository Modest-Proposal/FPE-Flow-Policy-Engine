// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_PROFILE_H
#define FPE_NATIVE_PROFILE_H

#include "native_dpi.h"

struct json_object;
struct native_profile {
    struct json_object *document;
    struct native_dpi_config config;
};

int native_profile_load(struct native_profile *profile, const char *path);
void native_profile_close(struct native_profile *profile);
int native_profile_check(int argc, char **argv);

#endif
