// SPDX-License-Identifier: GPL-2.0-or-later
#define _POSIX_C_SOURCE 200809L

#include "ownership.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int writer_lock(void)
{
    /* Linux scopes abstract UNIX addresses to the network namespace and
     * releases them on exit, including across independent mount namespaces. */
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
