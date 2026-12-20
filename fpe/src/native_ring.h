// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_NATIVE_RING_H
#define FPE_NATIVE_RING_H

#include <linux/if_packet.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

enum {
    native_ring_block_bytes = 131072,
    native_ring_retire_default_ms = 20,
};

struct native_ring {
    int fd;
    unsigned char *base;
    unsigned blocks, block;
};

int native_ring_open(struct native_ring *ring, unsigned ifindex, unsigned blocks,
                     unsigned retire_ms, bool paused);
int native_ring_pause(int fd);
int native_ring_stats(int fd, uint64_t *packets, uint64_t *drops, uint64_t *freezes);
void native_ring_close(struct native_ring *ring);

static inline struct tpacket_block_desc *native_ring_current(const struct native_ring *ring)
{
    return (void *)(ring->base + ring->block * native_ring_block_bytes);
}

static inline bool native_ring_ready(const struct native_ring *ring)
{
    return __atomic_load_n(&native_ring_current(ring)->hdr.bh1.block_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER;
}

static inline void native_ring_release(struct native_ring *ring)
{
    __atomic_store_n(&native_ring_current(ring)->hdr.bh1.block_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
    ring->block = (ring->block + 1) % ring->blocks;
}

/* The frame is borrowed until the owner returns this block to the kernel. */
static inline const struct tpacket3_hdr *native_ring_packet(const struct tpacket_block_desc *block,
                                                            unsigned offset, bool more)
{
    unsigned size = block->hdr.bh1.blk_len;
    if (size > native_ring_block_bytes || offset < sizeof(*block) ||
        offset % _Alignof(struct tpacket3_hdr) || offset > size || size - offset < sizeof(struct tpacket3_hdr))
        return NULL;
    const struct tpacket3_hdr *packet = (const void *)((const uint8_t *)block + offset);
    if (packet->tp_mac < sizeof(*packet) || packet->tp_mac > size - offset ||
        packet->tp_snaplen > size - offset - packet->tp_mac || packet->tp_snaplen > packet->tp_len ||
        (more && (packet->tp_next_offset < packet->tp_mac + packet->tp_snaplen ||
                  packet->tp_next_offset > size - offset)))
        return NULL;
    return packet;
}

static inline uint16_t native_ring_vlan(const struct tpacket3_hdr *packet)
{
    return packet->tp_status & TP_STATUS_VLAN_VALID ? packet->hv1.tp_vlan_tci & 0xfff : UINT16_MAX;
}

static inline uint64_t native_ring_usec(const struct tpacket3_hdr *packet)
{
    return (uint64_t)packet->tp_sec * 1000000 + packet->tp_nsec / 1000;
}
#endif
