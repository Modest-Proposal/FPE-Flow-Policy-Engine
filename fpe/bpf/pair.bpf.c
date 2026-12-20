// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "../src/flow_owner.h"

SEC("socket")
int fpe_pair(struct __sk_buff *skb)
{
    __be16 protocol;
    if (bpf_skb_load_bytes_relative(skb, 12, &protocol, sizeof(protocol), BPF_HDR_START_MAC))
        return 0;

    __u32 offset = ETH_HLEN;
#pragma unroll
    for (int i = 0; i < 4; ++i) {
        if (protocol != bpf_htons(ETH_P_8021Q) && protocol != bpf_htons(ETH_P_8021AD))
            break;
        if (bpf_skb_load_bytes_relative(skb, offset + 2, &protocol, sizeof(protocol), BPF_HDR_START_MAC))
            return 0;
        offset += 4;
    }

    /* Ports, fragment offsets and IPv6 extension headers do not enter the hash. */
    if (protocol == bpf_htons(ETH_P_IP)) {
        unsigned char pair[8];
        if (!bpf_skb_load_bytes_relative(skb, offset + 12, pair, sizeof(pair), BPF_HDR_START_MAC))
            return owner_pair(pair, pair + 4, 0);
    } else if (protocol == bpf_htons(ETH_P_IPV6)) {
        unsigned char pair[32];
        if (!bpf_skb_load_bytes_relative(skb, offset + 8, pair, sizeof(pair), BPF_HDR_START_MAC))
            return owner_pair(pair, pair + 16, 1);
    }
    /* Zero selects a worker. It does not drop the frame. */
    return 0;
}
