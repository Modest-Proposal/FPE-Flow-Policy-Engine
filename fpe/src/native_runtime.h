// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_RUNTIME_H
#define FPE_NATIVE_RUNTIME_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

int native_runtime_user(const char *name);
bool native_runtime_owner(uid_t uid);
bool native_runtime_switching(void);
int native_runtime_chown(int fd);
struct stat;
int native_runtime_chown_socket(int fd, const struct stat *bound);
int native_runtime_drop(void);

/* The preflight variants do not create directories or configure the kernel. */
/* When requested, return the capture interface's own Ethernet address. */
int native_check_capture(const char *device, uint8_t *mac);
int native_check_status(const char *path);
int native_runtime_directory(const char *path, bool prepare);

#endif
