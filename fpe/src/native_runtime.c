// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE

#include "native_runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/prctl.h>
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

/* Resolved once before opening runtime files. No account lookup on the packet path. */
static uid_t service_uid;
static gid_t service_gid;

int native_runtime_user(const char *name)
{
    if (!name)
        return 0;
    struct passwd *pw = getpwnam(name);
    if (!pw || !pw->pw_uid || !pw->pw_gid) {
        fprintf(stderr, "Expected a non-root FPE service account: %s\n", name);
        return -1;
    }
    service_uid = pw->pw_uid;
    service_gid = pw->pw_gid;
    return 0;
}

bool native_runtime_owner(uid_t uid)
{
    return uid == geteuid() || (service_uid && uid == service_uid);
}

bool native_runtime_switching(void)
{
    return service_uid != 0;
}

int native_runtime_chown(int fd)
{
    return service_uid ? fchown(fd, service_uid, service_gid) : 0;
}

int native_runtime_chown_socket(int fd, const struct stat *bound)
{
    struct stat st;
    if (!service_uid)
        return 0;
    if (fstat(fd, &st) || !S_ISSOCK(st.st_mode) || st.st_nlink != 1 ||
        st.st_dev != bound->st_dev || st.st_ino != bound->st_ino)
        return -1;
    return fchownat(fd, "", service_uid, service_gid, AT_EMPTY_PATH);
}

/* Called once, before creating any threads. Both capability sets and
 * no_new_privs are per-thread and must be inherited by every worker. */
int native_runtime_drop(void)
{
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3] = {0};
    if (syscall(SYS_capget, &header, caps) || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L))
        goto fail;
    /* Bounding set changes require CAP_SETPCAP, before changing uid.
     * A file-capability launch without it cannot regain caps on exec under NNP. */
    if (effective(caps, CAP_SETPCAP)) {
        for (int cap = 0; ; cap++) {
            int present = prctl(PR_CAPBSET_READ, cap, 0L, 0L, 0L);
            if (present < 0 && errno == EINVAL)
                break;
            if (present < 0 || (present && cap != CAP_BPF && cap != CAP_NET_ADMIN &&
                                prctl(PR_CAPBSET_DROP, cap, 0L, 0L, 0L)))
                goto fail;
        }
    } else if (service_uid) {
        errno = EPERM;
        goto fail;
    }
    if (service_uid && (prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) || setgroups(0, NULL) ||
                        setresgid(service_gid, service_gid, service_gid) ||
                        setresuid(service_uid, service_uid, service_uid) ||
                        prctl(PR_SET_KEEPCAPS, 0L, 0L, 0L, 0L)))
        goto fail;
    for (unsigned i = 0; i < _LINUX_CAPABILITY_U32S_3; i++) {
        uint64_t keep = (UINT64_C(1) << CAP_NET_ADMIN) | (UINT64_C(1) << CAP_BPF);
        caps[i].permitted &= (uint32_t)(keep >> (32 * i));
        caps[i].effective = caps[i].permitted;
        caps[i].inheritable = 0;
    }
    if (!syscall(SYS_capset, &header, caps))
        return 0;
fail:
    perror("Drop FPE runtime privileges");
    return -1;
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
    snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", device);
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
    if (!fstat(fd, &info) && native_runtime_owner(info.st_uid)) {
        mode_t mode = info.st_mode & 0777;
        if (mode == 0700 || mode == 0750)
            return fd;
    }
    close(fd);
    errno = EACCES;
    return -1;
}

static bool safe_parent(const char *directory)
{
    struct stat info;
    return !stat(directory, &info) && S_ISDIR(info.st_mode) &&
        (info.st_uid == 0 || native_runtime_owner(info.st_uid)) &&
        (!(info.st_mode & 022) || (info.st_mode & S_ISVTX));
}

int native_runtime_directory(const char *path, bool prepare)
{
    char *directory = parent(path);
    if (!directory)
        return -1;
    char *ancestor = parent(directory);
    int fd = -1;
    bool created = false;
    if (!ancestor || !safe_parent(ancestor)) {
        errno = EACCES;
    } else {
        fd = open_private(directory);
        if (fd < 0 && errno == ENOENT && !access(ancestor, W_OK | X_OK)) {
            if (prepare) {
                if (!mkdir(directory, 0700)) {
                    created = true;
                    fd = open_private(directory);
                } else if (errno == EEXIST) {
                    fd = open_private(directory);
                }
            } else {
                fd = -2; /* Creatable, with no filesystem changes during preflight. */
            }
        }
    }
    if (fd >= 0 && prepare && service_uid) {
        struct stat st;
        if (fstat(fd, &st) || (st.st_uid != service_uid &&
            (!(created || !strcmp(strrchr(directory, '/') + 1, "fpe-native")) || native_runtime_chown(fd)))) {
            close(fd);
            fd = -1;
            errno = EACCES;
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
    bool valid = !fstat(fd, &info) && S_ISREG(info.st_mode) && native_runtime_owner(info.st_uid) &&
                 (info.st_mode & 027) == 0 && info.st_nlink == 1 && info.st_size <= 32768;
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
    if (strlen(path) + sizeof(".next.XXXXXX") > 512) {
        fprintf(stderr, "Invalid or unowned native FPE_STATUS_FILE: %s\n", path);
        return -1;
    }
    if (service_uid) {
        int dir = native_runtime_directory(path, false);
        if (dir == -2)
            return 0;
        if (dir < 0)
            return -1;
        close(dir);
    }
    char *directory = parent(path);
    bool valid = directory && strlen(path) + sizeof(".next.XXXXXX") <= 512 &&
        safe_parent(directory) && !access(directory, W_OK | X_OK) && existing_status(path);
    free(directory);
    if (!valid)
        fprintf(stderr, "Invalid or unowned native FPE_STATUS_FILE: %s\n", path);
    return valid ? 0 : -1;
}
