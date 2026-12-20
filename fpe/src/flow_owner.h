// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_FLOW_OWNER_H
#define FPE_FLOW_OWNER_H

/* Shared by the socket selector and userspace DESTROY routing. */
static inline __attribute__((always_inline)) unsigned int owner_mix(unsigned int value)
{
    value ^= value >> 16;
    value *= 0x7feb352dU;
    value ^= value >> 15;
    value *= 0x846ca68bU;
    return value ^ (value >> 16);
}

static inline __attribute__((always_inline)) unsigned int owner_address(const unsigned char *address)
{
    return (unsigned int)address[0] << 24 | (unsigned int)address[1] << 16 |
           (unsigned int)address[2] << 8 | address[3];
}

static inline __attribute__((always_inline)) unsigned int owner_endpoint(const unsigned char *address, int ipv6)
{
    if (!ipv6)
        return owner_mix(owner_address(address) ^ 4);
    unsigned int hash = owner_mix(6 ^ owner_address(address));
    hash = owner_mix(hash ^ owner_address(address + 4));
    hash = owner_mix(hash ^ owner_address(address + 8));
    return owner_mix(hash ^ owner_address(address + 12));
}

static inline __attribute__((always_inline)) unsigned int owner_pair(const unsigned char *source,
    const unsigned char *destination, int ipv6)
{
    const unsigned int a = owner_endpoint(source, ipv6), b = owner_endpoint(destination, ipv6);
    return owner_mix((a + b) ^ owner_mix(a ^ b));
}

#endif
