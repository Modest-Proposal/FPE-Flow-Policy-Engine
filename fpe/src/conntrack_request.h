// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_CONNTRACK_REQUEST_H
#define FPE_CONNTRACK_REQUEST_H

#include "conntrack.h"
#include <arpa/inet.h>
#include <libmnl/libmnl.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>

/* Fixed layout, fits in 128 bytes including both IPv6 addresses and zone. */
static inline struct nlmsghdr *ct_request(void *buf, unsigned int command, uint32_t seq,
                                         const struct flow_tuple *tuple, uint16_t zone)
{
    struct nlmsghdr *msg = mnl_nlmsg_put_header(buf);
    msg->nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | command;
    msg->nlmsg_flags = NLM_F_REQUEST;
    msg->nlmsg_seq = seq;
    struct nfgenmsg *gen = mnl_nlmsg_put_extra_header(msg, sizeof(*gen));
    gen->nfgen_family = tuple->family;
    gen->version = NFNETLINK_V0;
    struct nlattr *orig = mnl_attr_nest_start(msg, CTA_TUPLE_ORIG);
    struct nlattr *ip = mnl_attr_nest_start(msg, CTA_TUPLE_IP);
    bool v4 = tuple->family == AF_INET;
    mnl_attr_put(msg, v4 ? CTA_IP_V4_SRC : CTA_IP_V6_SRC, v4 ? 4 : 16, tuple->src);
    mnl_attr_put(msg, v4 ? CTA_IP_V4_DST : CTA_IP_V6_DST, v4 ? 4 : 16, tuple->dst);
    mnl_attr_nest_end(msg, ip);
    struct nlattr *proto = mnl_attr_nest_start(msg, CTA_TUPLE_PROTO);
    mnl_attr_put_u8(msg, CTA_PROTO_NUM, tuple->protocol);
    mnl_attr_put_u16(msg, CTA_PROTO_SRC_PORT, htons(tuple->src_port));
    mnl_attr_put_u16(msg, CTA_PROTO_DST_PORT, htons(tuple->dst_port));
    mnl_attr_nest_end(msg, proto);
    mnl_attr_nest_end(msg, orig);
    if (zone)
        mnl_attr_put_u16(msg, CTA_ZONE, htons(zone));
    return msg;
}
#endif
