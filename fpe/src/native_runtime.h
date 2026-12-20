// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_RUNTIME_H
#define FPE_NATIVE_RUNTIME_H

#include <stdbool.h>
#include <stdint.h>

/* The preflight variants do not create directories or configure the kernel. */
/* When requested, return the capture interface's own Ethernet address. */
int native_check_capture(const char *device, uint8_t *mac);
int native_check_status(const char *path);
int native_runtime_directory(const char *path, bool prepare);

#endif
