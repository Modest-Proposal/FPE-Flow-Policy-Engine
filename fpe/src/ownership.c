// SPDX-License-Identifier: GPL-2.0-or-later
#define _POSIX_C_SOURCE 200809L

#include "ownership.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int try_fs_lock(void)
{
    struct stat ns;
    if (stat("/proc/self/ns/net", &ns) != 0)
        return -2;
    const char *dirs[] = { "/run", "/var/run" };
    const char *chosen = NULL;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        struct stat st;
        if (stat(dirs[i], &st) == 0 && S_ISDIR(st.st_mode) &&
            st.st_uid == 0 && !(st.st_mode & 022)) {
            chosen = dirs[i];
            break;
        }
    }
    if (!chosen)
        return -2;
    char path[128];
    int n = snprintf(path, sizeof(path), "%s/fpe-writer-%ju-%ju.lock",
                     chosen, (uintmax_t)ns.st_dev, (uintmax_t)ns.st_ino);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return -2;
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -2;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid()) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) == 0)
        return fd;
    if (errno == EWOULDBLOCK || errno == EAGAIN) {
        fputs("Another FPE writer owns this network namespace\n", stderr);
        close(fd);
        return -1;
    }
    perror("Acquire FPE writer lock");
    close(fd);
    return -1;
}

int writer_lock(void)
{
    int fs_fd = try_fs_lock();
    if (fs_fd >= 0 || fs_fd == -1)
        return fs_fd;
    /* Fallback for restricted containers without a usable /run or /var/run. */
    const struct sockaddr_un address = {
        .sun_family = AF_UNIX, .sun_path = "\0fpe-writer-v1",
    };
    const socklen_t size = offsetof(struct sockaddr_un, sun_path) + sizeof("\0fpe-writer-v1") - 1;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("Open FPE writer lock");
        return -1;
    }
    if (!bind(fd, (const struct sockaddr *)&address, size))
        return fd;
    if (errno == EADDRINUSE)
        fputs("Another FPE writer owns this network namespace\n", stderr);
    else
        perror("Acquire FPE writer lock");
    close(fd);
    return -1;
}
