// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include "native_ring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <net/ethernet.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

int native_ring_pause(int fd)
{
    struct sock_filter code = BPF_STMT(BPF_RET | BPF_K, 0);
    const struct sock_fprog filter = { .len = 1, .filter = &code };
    return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter));
}

/* Start with protocol zero so no traffic enters before the device bind.
 * Fanout owners additionally stay paused until the entire group is ready. */
int native_ring_open(struct native_ring *ring, unsigned ifindex, unsigned blocks,
                     unsigned retire_ms, bool paused)
{
    ring->fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (ring->fd < 0 || (paused && native_ring_pause(ring->fd)))
        return -1;
    ring->blocks = blocks;
    size_t bytes = (size_t)blocks * native_ring_block_bytes;
    const int version = TPACKET_V3;
    const struct tpacket_req3 request = {
        .tp_block_size = native_ring_block_bytes, .tp_block_nr = blocks,
        .tp_frame_size = 2048, .tp_frame_nr = bytes / 2048, .tp_retire_blk_tov = retire_ms,
    };
    if (setsockopt(ring->fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) ||
        setsockopt(ring->fd, SOL_PACKET, PACKET_RX_RING, &request, sizeof(request)))
        return -1;
    void *base = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, ring->fd, 0);
    if (base == MAP_FAILED)
        return -1;
    ring->base = base;
    const struct sockaddr_ll address = {
        .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = (int)ifindex,
    };
    if (bind(ring->fd, (const struct sockaddr *)&address, sizeof(address)))
        return -1;
    /* AF_PACKET can succeed at bind but queue ENETDOWN on the socket. */
    int error = 0;
    socklen_t length = sizeof(error);
    if (getsockopt(ring->fd, SOL_SOCKET, SO_ERROR, &error, &length))
        return -1;
    if (error) {
        errno = error;
        return -1;
    }
    return 0;
}

int native_ring_stats(int fd, uint64_t *packets, uint64_t *drops, uint64_t *freezes)
{
    /* PACKET_STATISTICS resets on read. Publish cumulative counts. */
    struct tpacket_stats_v3 kernel;
    socklen_t length = sizeof(kernel);
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &kernel, &length))
        return -1;
    *packets += kernel.tp_packets;
    *drops += kernel.tp_drops;
    if (freezes)
        *freezes += kernel.tp_freeze_q_cnt;
    return 0;
}

void native_ring_close(struct native_ring *ring)
{
    if (ring->base)
        munmap(ring->base, (size_t)ring->blocks * native_ring_block_bytes);
    if (ring->fd >= 0)
        close(ring->fd);
}
