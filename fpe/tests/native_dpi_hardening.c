// SPDX-License-Identifier: GPL-2.0-or-later
/* Regression tests for native_dpi.c hardening: >=512B Host/SNI truncation & seeded hashing. */
#include "../src/native_dpi.c"

#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct test_ctx {
    uint32_t next_id;
    unsigned events;
    unsigned long_hosts;
    size_t max_host_len;
    bool saw_host;
};

static enum native_dpi_admission test_admit(void *data, const struct flow_tuple *tuple,
                                            uint64_t captured_usec,
                                            const struct native_dpi_pending *pending,
                                            struct native_dpi_binding *binding)
{
    (void)captured_usec; (void)pending;
    struct test_ctx *c = data;
    *binding = (struct native_dpi_binding) {
        .identity = { .id = c->next_id++, .started_ns = 1000, .original = *tuple, .response = *tuple },
        .policy_tuple = *tuple,
    };
    return dpi_bind;
}

static int test_notify(void *data, const struct native_dpi_event *event)
{
    struct test_ctx *c = data;
    c->events++;
    if (event->hostname) {
        size_t len = strlen(event->hostname);
        c->saw_host = true;
        if (len > c->max_host_len)
            c->max_host_len = len;
        assert(len <= 511);
        if (len == 511)
            c->long_hosts++;
    }
    return 0;
}

static void build_long_domain(char *out, size_t out_size, size_t target_len)
{
    assert(target_len + 1 <= out_size);
    size_t pos = 0;
    unsigned label_idx = 0;
    while (pos + 12 < target_len) {
        size_t rem = target_len - pos - 12; /* room for ".example.com" */
        size_t chunk = rem > 60 ? 60 : rem;
        if (chunk == 0)
            break;
        if (pos > 0) {
            out[pos++] = '.';
            if (chunk > 1)
                chunk--;
        }
        char ch = (char)('a' + (label_idx++ % 26));
        memset(out + pos, ch, chunk);
        pos += chunk;
    }
    memcpy(out + pos, ".example.com", 12);
    out[pos + 12] = '\0';
}

static size_t build_tcp4_frame(uint8_t *buf, size_t cap,
                               const char *src, const char *dst,
                               uint16_t sport, uint16_t dport,
                               uint32_t seq, uint32_t ack, uint8_t flags,
                               const uint8_t *payload, size_t plen)
{
    size_t total = 14 + 20 + 20 + plen;
    assert(total <= cap);
    memset(buf, 0, total);
    buf[0] = 0x02; buf[5] = 0x09;
    buf[6] = 0x02; buf[11] = 0x05;
    buf[12] = 0x08; buf[13] = 0x00;

    uint8_t *ip = buf + 14;
    ip[0] = 0x45;
    uint16_t iplen = (uint16_t)(20 + 20 + plen);
    ip[2] = (uint8_t)(iplen >> 8); ip[3] = (uint8_t)iplen;
    ip[8] = 64;
    ip[9] = IPPROTO_TCP;
    assert(inet_pton(AF_INET, src, ip + 12) == 1);
    assert(inet_pton(AF_INET, dst, ip + 16) == 1);

    uint8_t *tcp = ip + 20;
    tcp[0] = (uint8_t)(sport >> 8); tcp[1] = (uint8_t)sport;
    tcp[2] = (uint8_t)(dport >> 8); tcp[3] = (uint8_t)dport;
    tcp[4] = (uint8_t)(seq >> 24); tcp[5] = (uint8_t)(seq >> 16);
    tcp[6] = (uint8_t)(seq >> 8);  tcp[7] = (uint8_t)seq;
    tcp[8] = (uint8_t)(ack >> 24); tcp[9] = (uint8_t)(ack >> 16);
    tcp[10] = (uint8_t)(ack >> 8); tcp[11] = (uint8_t)ack;
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14] = 0xff; tcp[15] = 0xff;
    if (plen)
        memcpy(tcp + 20, payload, plen);
    return total;
}

static void send_tcp_handshake(struct native_dpi *dpi, bool offline,
                               const char *src, const char *dst,
                               uint16_t sport, uint16_t dport, uint64_t *t)
{
    uint8_t frame[128];
    size_t len = build_tcp4_frame(frame, sizeof(frame), src, dst, sport, dport, 1, 0, 0x02, NULL, 0);
    assert((offline ? native_dpi_packet(dpi, frame, len, *t)
                    : native_dpi_live_frame(dpi, frame, len, UINT16_MAX, *t, *t)) == 1);
    *t += 1000;
    len = build_tcp4_frame(frame, sizeof(frame), dst, src, dport, sport, 1, 2, 0x12, NULL, 0);
    assert((offline ? native_dpi_packet(dpi, frame, len, *t)
                    : native_dpi_live_frame(dpi, frame, len, UINT16_MAX, *t, *t)) == 1);
    *t += 1000;
    len = build_tcp4_frame(frame, sizeof(frame), src, dst, sport, dport, 2, 2, 0x10, NULL, 0);
    assert((offline ? native_dpi_packet(dpi, frame, len, *t)
                    : native_dpi_live_frame(dpi, frame, len, UINT16_MAX, *t, *t)) == 1);
    *t += 1000;
}

static size_t build_tls_client_hello(uint8_t *out, size_t cap, const char *sni)
{
    size_t name_len = strlen(sni);
    size_t sni_list_len = 1 + 2 + name_len;
    size_t sni_ext_len = 2 + sni_list_len;
    size_t exts_len = 4 + sni_ext_len;
    /* version(2) + random(32) + sid_len(1) + ciphers_len(2) + cipher(2) + comp_len(1) + comp(1) + exts_len(2) + exts */
    size_t body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
    size_t hs_len = 4 + body_len;
    size_t rec_len = 5 + hs_len;
    assert(rec_len <= cap);
    memset(out, 0, rec_len);
    size_t p = 0;
    out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
    out[p++] = (uint8_t)(hs_len >> 8); out[p++] = (uint8_t)hs_len;
    out[p++] = 0x01;
    out[p++] = (uint8_t)(body_len >> 16); out[p++] = (uint8_t)(body_len >> 8); out[p++] = (uint8_t)body_len;
    out[p++] = 0x03; out[p++] = 0x03;
    for (size_t i = 0; i < 32; ++i)
        out[p++] = (uint8_t)(i + 1);
    out[p++] = 0x00; /* session id length */
    out[p++] = 0x00; out[p++] = 0x02; /* cipher suites length */
    out[p++] = 0x13; out[p++] = 0x01; /* TLS_AES_128_GCM_SHA256 */
    out[p++] = 0x01; out[p++] = 0x00; /* compression methods */
    out[p++] = (uint8_t)(exts_len >> 8); out[p++] = (uint8_t)exts_len;
    out[p++] = 0x00; out[p++] = 0x00; /* SNI extension type */
    out[p++] = (uint8_t)(sni_ext_len >> 8); out[p++] = (uint8_t)sni_ext_len;
    out[p++] = (uint8_t)(sni_list_len >> 8); out[p++] = (uint8_t)sni_list_len;
    out[p++] = 0x00; /* host_name */
    out[p++] = (uint8_t)(name_len >> 8); out[p++] = (uint8_t)name_len;
    memcpy(out + p, sni, name_len);
    p += name_len;
    assert(p == rec_len);
    return rec_len;
}

static void test_label_flow_truncation(void)
{
    struct ndpi_flow_struct fake_dpi;
    memset(&fake_dpi, 0, sizeof(fake_dpi));
    fake_dpi.core.confidence = NDPI_CONFIDENCE_DPI;
    struct flow f = { .dpi = &fake_dpi };

    char huge[701];
    memset(huge, 'x', 700);
    huge[700] = '\0';

    ndpi_protocol proto = {0};
    struct label label;
    label_flow(&label, &f, proto, huge, false);
    assert(label.has_hostname);
    assert(label.hostname[511] == '\0');
    assert(strlen(label.hostname) == 511);
    assert(memcmp(label.hostname, huge, 511) == 0);
}

static void test_long_http_and_tls(bool offline)
{
    char host[640];
    build_long_domain(host, sizeof(host), 560);
    assert(strlen(host) >= 560);

    char http_req[800];
    int http_len = snprintf(http_req, sizeof(http_req),
                            "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: fpe-test\r\n\r\n", host);
    assert(http_len > 0 && (size_t)http_len < sizeof(http_req));

    uint8_t tls_ch[800];
    size_t tls_len = build_tls_client_hello(tls_ch, sizeof(tls_ch), host);

    struct test_ctx ctx = { .next_id = 1 };
    struct native_dpi *dpi = offline
        ? native_dpi_open(1, test_notify, &ctx)
        : native_dpi_open_live(64, NULL, test_admit, test_notify, &ctx);
    assert(dpi);

    uint64_t t = 1000000;
    uint8_t frame[1500];

    /* 1. >=560-byte HTTP Host */
    send_tcp_handshake(dpi, offline, "192.0.2.10", "198.51.100.1", 40100, 80, &t);
    size_t len = build_tcp4_frame(frame, sizeof(frame), "192.0.2.10", "198.51.100.1",
                                  40100, 80, 2, 2, 0x18, (const uint8_t *)http_req, (size_t)http_len);
    assert((offline ? native_dpi_packet(dpi, frame, len, t)
                    : native_dpi_live_frame(dpi, frame, len, UINT16_MAX, t, t)) == 1);
    assert(!dpi->failed);
    t += 1000;

    /* 2. >=560-byte TLS SNI */
    send_tcp_handshake(dpi, offline, "192.0.2.10", "198.51.100.2", 40101, 443, &t);
    len = build_tcp4_frame(frame, sizeof(frame), "192.0.2.10", "198.51.100.2",
                           40101, 443, 2, 2, 0x18, tls_ch, tls_len);
    assert((offline ? native_dpi_packet(dpi, frame, len, t)
                    : native_dpi_live_frame(dpi, frame, len, UINT16_MAX, t, t)) == 1);
    assert(!dpi->failed);
    t += 1000;

    /* 3. Subsequent normal frame still processes cleanly without engine failure. */
    send_tcp_handshake(dpi, offline, "192.0.2.10", "198.51.100.3", 40102, 80, &t);
    const char *ok_req = "GET / HTTP/1.1\r\nHost: ok.example\r\n\r\n";
    len = build_tcp4_frame(frame, sizeof(frame), "192.0.2.10", "198.51.100.3",
                           40102, 80, 2, 2, 0x18, (const uint8_t *)ok_req, strlen(ok_req));
    assert((offline ? native_dpi_packet(dpi, frame, len, t)
                    : native_dpi_live_frame(dpi, frame, len, UINT16_MAX, t, t)) == 1);
    assert(!dpi->failed);
    if (offline)
        assert(native_dpi_finish(dpi) == 0);
    assert(ctx.saw_host && ctx.max_host_len > 0 && ctx.max_host_len <= 511);

    native_dpi_close(dpi);
}

static void test_seeded_hash(void)
{
    struct test_ctx ctx = { .next_id = 1 };
    struct native_dpi *engines[4];
    uint32_t seeds[4];
    bool any_nonzero = false, any_diff = false;
    for (int i = 0; i < 4; ++i) {
        engines[i] = native_dpi_open_live(64, NULL, test_admit, test_notify, &ctx);
        assert(engines[i]);
        seeds[i] = engines[i]->hash_seed;
        if (seeds[i] != 0)
            any_nonzero = true;
        if (i > 0 && seeds[i] != seeds[0])
            any_diff = true;
    }
    assert(any_nonzero && any_diff);

    struct packet fwd = { .family = 4, .transport = IPPROTO_TCP, .src = { .port = 40001 }, .dst = { .port = 443 } };
    struct packet rev = { .family = 4, .transport = IPPROTO_TCP, .src = { .port = 443 }, .dst = { .port = 40001 } };
    assert(inet_pton(AF_INET, "192.0.2.10", fwd.src.address) == 1);
    assert(inet_pton(AF_INET, "198.51.100.1", fwd.dst.address) == 1);
    rev.src.port = fwd.dst.port;
    rev.dst.port = fwd.src.port;
    memcpy(rev.src.address, fwd.dst.address, 4);
    memcpy(rev.dst.address, fwd.src.address, 4);

    for (int i = 0; i < 4; ++i) {
        assert(live_bucket(engines[i], &fwd) == live_bucket(engines[i], &rev));
        native_dpi_close(engines[i]);
    }
}

int main(void)
{
    test_label_flow_truncation();
    test_long_http_and_tls(false);
    test_long_http_and_tls(true);
    test_seeded_hash();
    puts("native_dpi_hardening: >=512B Host/SNI truncation & seeded hash ok");
    return 0;
}
