// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE

#include "native_runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <linux/capability.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef CAP_BPF
#define CAP_BPF 39
#endif

static bool effective(const struct __user_cap_data_struct *data, unsigned int cap)
{
    return data[cap / 32].effective & (1U << (cap % 32));
}

int native_check_capture(const char *device, uint8_t *mac)
{
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] = {0};
    if (syscall(SYS_capget, &header, data) ||
        !effective(data, CAP_NET_RAW) || !effective(data, CAP_NET_ADMIN) ||
        (!effective(data, CAP_BPF) && !effective(data, CAP_SYS_ADMIN))) {
        fputs("Native capture needs effective CAP_NET_RAW, CAP_NET_ADMIN and CAP_BPF (or CAP_SYS_ADMIN for BPF)\n", stderr);
        return -1;
    }
    struct ifreq request = {0};
    if (strlen(device) >= sizeof(request.ifr_name)) {
        fprintf(stderr, "Invalid native capture interface name: %s\n", device);
        return -1;
    }
    strcpy(request.ifr_name, device);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    bool ethernet = fd >= 0 && ioctl(fd, SIOCGIFHWADDR, &request) == 0 &&
                    request.ifr_hwaddr.sa_family == ARPHRD_ETHER;
    if (fd >= 0)
        close(fd);
    if (!ethernet)
        fprintf(stderr, "Native capture requires an existing Ethernet interface: %s\n", device);
    if (ethernet && mac)
        memcpy(mac, request.ifr_hwaddr.sa_data, ETH_ALEN);
    return ethernet ? 0 : -1;
}

static char *parent(const char *path)
{
    const char *slash = strrchr(path, '/');
    if (path[0] != '/' || !slash || !slash[1] ||
        !strcmp(slash + 1, ".") || !strcmp(slash + 1, "..")) {
        errno = EINVAL;
        return NULL;
    }
    return slash == path ? strdup("/") : strndup(path, (size_t)(slash - path));
}

static int open_private(const char *directory)
{
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat info;
    if (!fstat(fd, &info) && info.st_uid == geteuid() && (info.st_mode & 0777) == 0700)
        return fd;
    close(fd);
    errno = EACCES;
    return -1;
}

static bool safe_parent(const char *directory)
{
    struct stat info;
    return !stat(directory, &info) && S_ISDIR(info.st_mode) &&
        (info.st_uid == 0 || info.st_uid == geteuid()) &&
        (!(info.st_mode & 022) || (info.st_mode & S_ISVTX));
}

int native_runtime_directory(const char *path, bool prepare)
{
    char *directory = parent(path);
    if (!directory)
        return -1;
    char *ancestor = parent(directory);
    int fd = -1;
    if (!ancestor || !safe_parent(ancestor)) {
        errno = EACCES;
    } else {
        fd = open_private(directory);
        if (fd < 0 && errno == ENOENT && !access(ancestor, W_OK | X_OK)) {
            if (prepare && (!mkdir(directory, 0700) || errno == EEXIST))
                fd = open_private(directory);
            else if (!prepare)
                fd = -2; /* Creatable, with no filesystem changes during preflight. */
        }
    }
    free(ancestor);
    free(directory);
    return fd;
}

static bool existing_status(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT;
    struct stat info;
    bool valid = !fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
                 (info.st_mode & 077) == 0 && info.st_nlink == 1 && info.st_size <= 8192;
    struct json_object *document = valid ? json_object_from_fd(fd) : NULL;
    close(fd);
    valid = json_object_is_type(json_object_object_get(document, "updated"), json_type_int) &&
        json_object_is_type(json_object_object_get(document, "policy_matcher"), json_type_string);
    json_object_put(document);
    return valid;
}

int native_check_status(const char *path)
{
    if (!path)
        return 0;
    char *directory = parent(path);
    bool valid = directory && strlen(path) + sizeof(".next.XXXXXX") <= 512 &&
        safe_parent(directory) && !access(directory, W_OK | X_OK) && existing_status(path);
    free(directory);
    if (!valid)
        fprintf(stderr, "Invalid or unowned native FPE_STATUS_FILE: %s\n", path);
    return valid ? 0 : -1;
}
