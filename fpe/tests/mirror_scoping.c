// SPDX-License-Identifier: GPL-2.0-or-later
/* Offline unit test for #303 mirror direction latching and waiting-pool Packet #1 capture. */
#include "../src/native_dpi.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct ctx {
    bool admit_wait;
    bool first_is_reply;
    uint32_t next_id;
    unsigned mirror_events;
    unsigned dpi_events;
    uint8_t last_mirror_dscp;
    bool last_mirror_from_reply;
    unsigned last_verdict_set;
    enum native_dpi_kind last_kind;
};

static enum native_dpi_admission test_admit(void *data, const struct flow_tuple *tuple,
    uint64_t captured_usec, const struct native_dpi_pending *pending, struct native_dpi_binding *binding)
{
    (void)captured_usec; (void)pending;
    struct ctx *c = data;
    if (c->admit_wait)
        return dpi_wait;
    *binding = (struct native_dpi_binding) {
        .identity = { .id = c->next_id++, .started_ns = 1000, .original = *tuple, .response = *tuple },
        .first_is_reply = c->first_is_reply,
    };
    return dpi_bind;
}

static int test_notify(void *data, const struct native_dpi_event *event)
{
    struct ctx *c = data;
    c->last_kind = event->kind;
    if (event->kind == dpi_mirror) {
        c->mirror_events++;
        c->last_mirror_dscp = event->mirror_dscp;
        c->last_mirror_from_reply = event->mirror_from_reply;
    } else {
        c->dpi_events++;
        if (c->last_verdict_set)
            event->binding->last_verdict = c->last_verdict_set;
    }
    return 0;
}

static size_t build_udp4_payload(uint8_t *buf, const char *src, const char *dst,
                                 uint16_t sport, uint16_t dport, uint8_t dscp,
                                 const uint8_t *payload, size_t plen)
{
    memset(buf, 0, 14 + 20 + 8 + plen);
    buf[12] = 0x08; buf[13] = 0x00;
    uint8_t *ip = buf + 14;
    ip[0] = 0x45;
    ip[1] = (uint8_t)(dscp << 2);
    uint16_t iplen = (uint16_t)(20 + 8 + plen);
    ip[2] = (uint8_t)(iplen >> 8); ip[3] = (uint8_t)iplen;
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    assert(inet_pton(AF_INET, src, ip + 12) == 1);
    assert(inet_pton(AF_INET, dst, ip + 16) == 1);
    uint8_t *udp = ip + 20;
    uint16_t udplen = (uint16_t)(8 + plen);
    udp[0] = (uint8_t)(sport >> 8); udp[1] = (uint8_t)sport;
    udp[2] = (uint8_t)(dport >> 8); udp[3] = (uint8_t)dport;
    udp[4] = (uint8_t)(udplen >> 8); udp[5] = (uint8_t)udplen;
    memcpy(udp + 8, payload, plen);
    return 14 + 20 + 8 + plen;
}

static size_t build_udp4(uint8_t *buf, const char *src, const char *dst,
                         uint16_t sport, uint16_t dport, uint8_t dscp)
{
    static const uint8_t payload[8] = "fpe-test";
    return build_udp4_payload(buf, src, dst, sport, dport, dscp, payload, sizeof(payload));
}

int main(void)
{
    /* Case 1: first_is_reply=false (original direction seen first). */
    struct ctx c = { .next_id = 1, .first_is_reply = false };
    struct native_dpi *dpi = native_dpi_open_live(64, NULL, test_admit, test_notify, &c);
    assert(dpi);
    native_dpi_enable_dscp_mirror(dpi);

    uint8_t pkt[128];
    size_t len = build_udp4(pkt, "192.0.2.2", "198.18.0.2", 41000, 50000, 26); /* AF31 */
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 1000000, 1000000) == 1);
    assert(c.mirror_events == 1 && c.last_mirror_dscp == 26 && !c.last_mirror_from_reply);

    /* Opposite-direction nonzero DSCP (CS4=32) must NOT flip source direction or latched value. */
    len = build_udp4(pkt, "198.18.0.2", "192.0.2.2", 50000, 41000, 32);
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 1001000, 1001000) == 1);
    assert(c.mirror_events == 1 && c.last_mirror_dscp == 26 && !c.last_mirror_from_reply);

    /* Same-direction CS0 must NOT trigger a new mirror event. */
    len = build_udp4(pkt, "192.0.2.2", "198.18.0.2", 41000, 50000, 0);
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 1002000, 1002000) == 1);
    assert(c.mirror_events == 1);

    /* Same-direction nonzero update (CS4=32) updates latched value while preserving direction. */
    len = build_udp4(pkt, "192.0.2.2", "198.18.0.2", 41000, 50000, 32);
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 1003000, 1003000) == 1);
    assert(c.mirror_events == 2 && c.last_mirror_dscp == 32 && !c.last_mirror_from_reply);

    /* Case 2: waiting-pool Packet #1 DSCP latching on publish_pending() with first_is_reply=true. */
    c.admit_wait = true;
    c.first_is_reply = true;
    c.mirror_events = 0;
    len = build_udp4(pkt, "198.18.0.2", "192.0.2.2", 50001, 41001, 26); /* Packet #1 carries AF31 */
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 2000000, 2000000) == 1);
    assert(c.mirror_events == 0); /* Still pending; no premature mirror. */

    /* Now conntrack confirms and publish_pending() runs with Packet #1's buffered L3 DSCP. */
    c.admit_wait = false;
    assert(native_dpi_tick(dpi, 2000000 + 300000, true) == 0);
    assert(c.mirror_events == 1 && c.last_mirror_dscp == 26 && c.last_mirror_from_reply);

    /* Opposite direction (original, direction=1) with CS4=32 does not flip source direction. */
    len = build_udp4(pkt, "192.0.2.2", "198.18.0.2", 41001, 50001, 32);
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 2301000, 2301000) == 1);
    assert(c.mirror_events == 1 && c.last_mirror_dscp == 26 && c.last_mirror_from_reply);

    /* Case 3: When DPI emits a definitive verdict setting last_verdict=2 (explicit rule),
     * passive dpi_mirror must NOT fire on that packet or subsequent packets. */
    static const uint8_t dns_query[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x01, 0x00, 0x01,
    };
    c.admit_wait = false;
    c.first_is_reply = false;
    c.mirror_events = 0;
    c.dpi_events = 0;
    c.last_verdict_set = 2;
    len = build_udp4_payload(pkt, "192.0.2.2", "198.18.0.2", 41002, 53, 8,
                             dns_query, sizeof(dns_query));
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 3000000, 3000000) == 1);
    assert(c.dpi_events >= 1 && c.mirror_events == 0);
    /* Subsequent nonzero DSCP on same direction still emits 0 passive dpi_mirror events. */
    len = build_udp4_payload(pkt, "192.0.2.2", "198.18.0.2", 41002, 53, 32,
                             dns_query, sizeof(dns_query));
    assert(native_dpi_live_frame(dpi, pkt, len, UINT16_MAX, 3001000, 3001000) == 1);
    assert(c.mirror_events == 0);

    native_dpi_close(dpi);
    puts("mirror_scoping: ok");
    return 0;
}
