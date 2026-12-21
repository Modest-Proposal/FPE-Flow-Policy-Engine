// SPDX-License-Identifier: GPL-2.0-or-later
/* Link with fped's core .o files (native_dpi, early_policy, policy, flowpolicy, native_policy, conntrack)
 * and -Wl,--wrap=ndpi_flow_malloc,--wrap=ndpi_detection_process_packet */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "early_policy.h"
#include "native_dpi.h"
#include "native_policy.h"
#include "policy.h"

#include <arpa/inet.h>
#include <assert.h>
#include <ndpi_api.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned allocations, inspections, verdicts, lifecycle_events;
static const struct policy *active_policy;
static const uint8_t capture_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
static const uint8_t device_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x55 };
static const uint8_t other_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x22 };

static bool admit_confirmed = true;
static bool admit_lan_device = true;
static bool admit_first_is_reply = false;
static uint32_t admit_conn_id = 100;
static const char *last_matched_rule;
static int last_matched_dscp = -1;

void *__real_ndpi_flow_malloc(size_t size);
void *__wrap_ndpi_flow_malloc(size_t size)
{
    allocations++;
    return __real_ndpi_flow_malloc(size);
}

extern __typeof__(ndpi_detection_process_packet) __real_ndpi_detection_process_packet;
ndpi_protocol __wrap_ndpi_detection_process_packet(struct ndpi_detection_module_struct *dpi,
    struct ndpi_flow_struct *flow, const unsigned char *packet, unsigned short length,
    uint64_t time, struct ndpi_flow_input_info *input)
{
    inspections++;
    return __real_ndpi_detection_process_packet(dpi, flow, packet, length, time, input);
}

static enum native_dpi_admission admit_cb(void *data, const struct flow_tuple *tuple, uint64_t time,
    const struct native_dpi_pending *pending, struct native_dpi_binding *binding)
{
    (void)data;
    (void)time;
    (void)pending;
    if (!admit_confirmed)
        return dpi_wait;
    struct flow_tuple policy_tuple = *tuple;
    if (admit_first_is_reply) {
        uint8_t tmp[16];
        memcpy(tmp, policy_tuple.src, 16);
        memcpy(policy_tuple.src, policy_tuple.dst, 16);
        memcpy(policy_tuple.dst, tmp, 16);
        uint16_t p = policy_tuple.src_port;
        policy_tuple.src_port = policy_tuple.dst_port;
        policy_tuple.dst_port = p;
    }
    *binding = (struct native_dpi_binding){
        .identity.id = admit_conn_id,
        .first_is_reply = admit_first_is_reply,
        .lan_device = admit_lan_device,
        .policy_tuple = policy_tuple,
    };
    return dpi_bind;
}

static int notify_cb(void *data, const struct native_dpi_event *event)
{
    (void)data;
    verdicts++;
    const struct native_flow input = {
        .tuple = event->binding->policy_tuple,
        .wan_capture = false,
        .event = event,
        .capture_interface = "br-lan",
        .capture_mac = capture_mac,
    };
    const struct rule *rule = NULL;
    int m = native_policy_match(active_policy, &input, NULL, NULL, &rule, NULL);
    assert(m == policy_match_resolved);
    last_matched_rule = rule ? rule->name : NULL;
    last_matched_dscp = rule ? (int)rule->dscp : -1;
    if (event->decision) {
        event->decision->rule = last_matched_rule;
        event->decision->requested_dscp = last_matched_dscp;
        event->decision->evaluated = true;
    }
    return 0;
}

static void lifecycle_cb(void *data, uint64_t session_gen, const struct native_dpi_event *event,
                         enum native_retire_reason retire_reason)
{
    (void)data;
    (void)session_gen;
    (void)event;
    (void)retire_reason;
    lifecycle_events++;
}

struct page_check {
    unsigned count, complete_count;
    bool saw_complete;
    unsigned last_label_kind;
    uint64_t last_packets0;
    const char *last_rule;
};

static int visit_flow(void *data, const struct native_flow_summary *flow)
{
    struct page_check *chk = data;
    chk->count++;
    if (flow->inspection_complete)
        chk->complete_count++;
    chk->saw_complete = flow->inspection_complete;
    chk->last_label_kind = flow->label_kind;
    chk->last_packets0 = flow->event.packets[0];
    chk->last_rule = flow->decision ? flow->decision->rule : NULL;
    return 0;
}

static size_t build_ipv4_udp(uint8_t *buf, const uint8_t dst_mac[6], const uint8_t src_mac[6],
                             const uint8_t src_ip[4], const uint8_t dst_ip[4],
                             uint16_t sport, uint16_t dport)
{
    static const uint8_t dns_payload[] = {
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
    };
    uint16_t udplen = (uint16_t)(8 + sizeof(dns_payload));
    uint16_t iplen = (uint16_t)(20 + udplen);
    memset(buf, 0, 14 + iplen);
    memcpy(buf, dst_mac, 6);
    memcpy(buf + 6, src_mac, 6);
    buf[12] = 0x08; buf[13] = 0x00;
    buf[14] = 0x45;
    buf[16] = (uint8_t)(iplen >> 8); buf[17] = (uint8_t)iplen;
    buf[22] = 64; buf[23] = IPPROTO_UDP;
    memcpy(buf + 26, src_ip, 4);
    memcpy(buf + 30, dst_ip, 4);
    buf[34] = (uint8_t)(sport >> 8); buf[35] = (uint8_t)sport;
    buf[36] = (uint8_t)(dport >> 8); buf[37] = (uint8_t)dport;
    buf[38] = (uint8_t)(udplen >> 8); buf[39] = (uint8_t)udplen;
    memcpy(buf + 42, dns_payload, sizeof(dns_payload));
    return 14 + iplen;
}

static size_t build_ipv6_udp(uint8_t *buf, const uint8_t dst_mac[6], const uint8_t src_mac[6],
                             const uint8_t src_ip[16], const uint8_t dst_ip[16],
                             uint16_t sport, uint16_t dport)
{
    static const uint8_t payload[] = { 'h', 'e', 'l', 'l', 'o', 'v', '6', '!' };
    uint16_t udplen = (uint16_t)(8 + sizeof(payload));
    memset(buf, 0, 14 + 40 + udplen);
    memcpy(buf, dst_mac, 6);
    memcpy(buf + 6, src_mac, 6);
    buf[12] = 0x86; buf[13] = 0xdd;
    buf[14] = 0x60;
    buf[18] = (uint8_t)(udplen >> 8); buf[19] = (uint8_t)udplen;
    buf[20] = IPPROTO_UDP; buf[21] = 64;
    memcpy(buf + 22, src_ip, 16);
    memcpy(buf + 38, dst_ip, 16);
    buf[54] = (uint8_t)(sport >> 8); buf[55] = (uint8_t)sport;
    buf[56] = (uint8_t)(dport >> 8); buf[57] = (uint8_t)dport;
    buf[58] = (uint8_t)(udplen >> 8); buf[59] = (uint8_t)udplen;
    memcpy(buf + 62, payload, sizeof(payload));
    return 14 + 40 + udplen;
}

static struct policy load_policy_str(const char *json)
{
    char path[] = "/tmp/fpe-bypass-policy-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    size_t len = strlen(json);
    assert(write(fd, json, len) == (ssize_t)len);
    close(fd);
    struct policy p = {0};
    assert(policy_load(&p, path) == 0);
    unlink(path);
    return p;
}

static void test_ip_cidr_and_shadowed(void)
{
    const char *policy_json =
        "{"
        "\"version\": 2,"
        "\"rules\": ["
        "  {\"name\": \"nas-v4-bulk\", \"match\": \"all\", \"when\": ["
        "    {\"path\": \"/ip_family\", \"op\": \"eq\", \"value\": 4},"
        "    {\"path\": \"/local_ip\", \"op\": \"cidr\", \"value\": \"192.0.2.0/24\"},"
        "    {\"path\": \"/other_port\", \"op\": \"ge\", \"value\": 5000},"
        "    {\"path\": \"/other_port\", \"op\": \"le\", \"value\": 5999},"
        "    {\"path\": \"/ip_protocol\", \"op\": \"eq\", \"value\": 17}"
        "  ], \"dscp\": 8},"
        "  {\"name\": \"nas-v6-bulk\", \"match\": \"all\", \"when\": ["
        "    {\"path\": \"/local_ip\", \"op\": \"cidr\", \"value\": \"2001:db8:1::/64\"},"
        "    {\"path\": \"/other_port\", \"op\": \"ge\", \"value\": 6000},"
        "    {\"path\": \"/other_port\", \"op\": \"le\", \"value\": 6999}"
        "  ], \"dscp\": 8},"
        "  {\"name\": \"dns-dpi\", \"match\": \"all\", \"when\": ["
        "    {\"path\": \"/ndpi/proto\", \"op\": \"eq\", \"value\": \"DNS\"}"
        "  ], \"dscp\": 46},"
        "  {\"name\": \"shadowed-static\", \"match\": \"all\", \"when\": ["
        "    {\"path\": \"/local_ip\", \"op\": \"eq\", \"value\": \"198.51.100.77\"}"
        "  ], \"dscp\": 8}"
        "]"
        "}";

    struct policy pol = load_policy_str(policy_json);
    active_policy = &pol;

    struct early_table table = {0};
    assert(early_compile(&pol, capture_mac, &table) == 0);
    /* Expect: nas-v4-bulk (1) + nas-v6-bulk (1) = 2. shadowed-static MUST be excluded. */
    assert(table.count == 2);

    struct native_dpi *dpi = native_dpi_open_live(64, NULL, admit_cb, notify_cb, NULL);
    assert(dpi);
    native_dpi_enable_header_rules(dpi);
    native_dpi_enable_queries(dpi);
    assert(native_dpi_enable_recent(dpi, 16, 60) == 0);
    native_dpi_set_early_table(dpi, &table);
    atomic_uint_least64_t ev_gen = 1;
    lifecycle_events = 0;
    native_dpi_set_lifecycle_observer(dpi, &ev_gen, lifecycle_cb, NULL);

    uint8_t buf[128];
    const uint8_t v4_local[4] = { 192, 0, 2, 42 };
    const uint8_t v4_peer[4] = { 203, 0, 113, 9 };

    /* 1. IPv4 CIDR + port-range: immediate bind + 3 packets -> 0 libnDPI allocs/inspections */
    size_t len = build_ipv4_udp(buf, capture_mac, other_mac, v4_local, v4_peer, 40001, 5500);
    admit_confirmed = true; admit_lan_device = true; admit_first_is_reply = false; admit_conn_id = 101;
    allocations = inspections = verdicts = 0; last_matched_rule = NULL; last_matched_dscp = -1;
    for (uint64_t i = 1; i <= 3; ++i)
        assert(native_dpi_live_packet(dpi, buf, len, i * 1000, i * 1000) == 1);
    assert(allocations == 0 && inspections == 0 && verdicts == 1);
    assert(last_matched_rule && !strcmp(last_matched_rule, "nas-v4-bulk") && last_matched_dscp == 8);

    struct page_check chk = {0};
    assert(native_dpi_page(dpi, true, visit_flow, &chk) == 0);
    assert(chk.count == 1 && chk.saw_complete && chk.last_label_kind == (unsigned)dpi_unknown + 1);
    assert(chk.last_packets0 == 3 && chk.last_rule && !strcmp(chk.last_rule, "nas-v4-bulk"));

    /* 2. Pending-to-confirmed path for IPv4 CIDR + port-range -> 0 libnDPI allocs/inspections */
    len = build_ipv4_udp(buf, capture_mac, other_mac, v4_local, v4_peer, 40002, 5501);
    admit_confirmed = false; admit_conn_id = 102;
    allocations = inspections = verdicts = 0; last_matched_rule = NULL;
    assert(native_dpi_live_packet(dpi, buf, len, 10000, 10000) == 1);
    assert(allocations == 0 && inspections == 0 && verdicts == 0);
    admit_confirmed = true;
    assert(native_dpi_live_packet(dpi, buf, len, 20000, 20000) == 1);
    assert(allocations == 0 && inspections == 0 && verdicts == 1);
    assert(last_matched_rule && !strcmp(last_matched_rule, "nas-v4-bulk"));

    /* 3. IPv6 CIDR + port-range -> 0 libnDPI allocs/inspections */
    uint8_t v6_local[16], v6_peer[16];
    assert(inet_pton(AF_INET6, "2001:db8:1::99", v6_local) == 1);
    assert(inet_pton(AF_INET6, "2001:db8:2::1", v6_peer) == 1);
    len = build_ipv6_udp(buf, capture_mac, other_mac, v6_local, v6_peer, 41000, 6500);
    admit_confirmed = true; admit_lan_device = true; admit_first_is_reply = false; admit_conn_id = 103;
    allocations = inspections = verdicts = 0; last_matched_rule = NULL;
    assert(native_dpi_live_packet(dpi, buf, len, 30000, 30000) == 1);
    assert(allocations == 0 && inspections == 0 && verdicts == 1);
    assert(last_matched_rule && !strcmp(last_matched_rule, "nas-v6-bulk") && last_matched_dscp == 8);

    /* 4. Shadowed static rule (198.51.100.77 below dns-dpi) -> MUST run full libnDPI */
    const uint8_t v4_shadowed[4] = { 198, 51, 100, 77 };
    len = build_ipv4_udp(buf, capture_mac, other_mac, v4_shadowed, v4_peer, 43000, 53);
    admit_confirmed = true; admit_lan_device = true; admit_first_is_reply = false; admit_conn_id = 104;
    allocations = inspections = verdicts = 0; last_matched_rule = NULL;
    assert(native_dpi_live_packet(dpi, buf, len, 40000, 40000) == 1);
    assert(allocations == 1 && inspections == 1 && verdicts == 1);
    assert(last_matched_rule && !strcmp(last_matched_rule, "dns-dpi") && last_matched_dscp == 46);

    /* Expire flows and verify Recent Flows + lifecycle observer recorded bypassed flows cleanly */
    assert(native_dpi_tick(dpi, 300ULL * 1000000ULL, false) == 0);
    assert(lifecycle_events >= 4);
    struct page_check recent_chk = {0};
    assert(native_dpi_recent_page_limit(dpi, true, 16, 305ULL * 1000000ULL, visit_flow, &recent_chk) == 0);
    assert(recent_chk.count == 4 && recent_chk.complete_count == 3);

    native_dpi_close(dpi);
    policy_close(&pol);
}

static void test_device_mac(void)
{
    const char *policy_json =
        "{"
        "\"version\": 2,"
        "\"rules\": ["
        "  {\"name\": \"device-mac-bulk\", \"match\": \"all\", \"when\": ["
        "    {\"path\": \"/device\", \"op\": \"eq\", \"value\": \"02:00:00:00:00:55\"}"
        "  ], \"dscp\": 8},"
        "  {\"name\": \"dns-dpi\", \"match\": \"all\", \"when\": ["
        "    {\"path\": \"/ndpi/proto\", \"op\": \"eq\", \"value\": \"DNS\"}"
        "  ], \"dscp\": 46}"
        "]"
        "}";

    struct policy pol = load_policy_str(policy_json);
    active_policy = &pol;

    struct early_table table = {0};
    assert(early_compile(&pol, capture_mac, &table) == 0);
    /* Expect v4 + v6 entries for device-mac-bulk */
    assert(table.count == 2 && table.devices == 1);

    struct native_dpi *dpi = native_dpi_open_live(64, NULL, admit_cb, notify_cb, NULL);
    assert(dpi);
    native_dpi_enable_header_rules(dpi);
    native_dpi_retain_mac(dpi);
    native_dpi_enable_queries(dpi);
    native_dpi_set_early_table(dpi, &table);

    uint8_t buf[128];
    const uint8_t v4_dev[4] = { 10, 0, 0, 55 };
    const uint8_t v4_peer[4] = { 203, 0, 113, 9 };

    /* Upload first (src_mac = device_mac, first_is_reply = false) -> 0 libnDPI */
    size_t len = build_ipv4_udp(buf, capture_mac, device_mac, v4_dev, v4_peer, 42000, 443);
    admit_confirmed = true; admit_lan_device = true; admit_first_is_reply = false; admit_conn_id = 201;
    allocations = inspections = verdicts = 0; last_matched_rule = NULL;
    assert(native_dpi_live_packet(dpi, buf, len, 10000, 10000) == 1);
    assert(allocations == 0 && inspections == 0 && verdicts == 1);
    assert(last_matched_rule && !strcmp(last_matched_rule, "device-mac-bulk") && last_matched_dscp == 8);

    /* Reply first (dst_mac = device_mac, first_is_reply = true) -> 0 libnDPI */
    len = build_ipv4_udp(buf, device_mac, capture_mac, v4_peer, v4_dev, 443, 42001);
    admit_confirmed = true; admit_lan_device = true; admit_first_is_reply = true; admit_conn_id = 202;
    allocations = inspections = verdicts = 0; last_matched_rule = NULL;
    assert(native_dpi_live_packet(dpi, buf, len, 20000, 20000) == 1);
    assert(allocations == 0 && inspections == 0 && verdicts == 1);
    assert(last_matched_rule && !strcmp(last_matched_rule, "device-mac-bulk") && last_matched_dscp == 8);

    /* Same MAC but lan_device=false (inbound DNAT) -> MUST NOT bypass, runs full libnDPI */
    len = build_ipv4_udp(buf, capture_mac, device_mac, v4_dev, v4_peer, 42002, 53);
    admit_confirmed = true; admit_lan_device = false; admit_first_is_reply = false; admit_conn_id = 203;
    allocations = inspections = verdicts = 0; last_matched_rule = NULL;
    assert(native_dpi_live_packet(dpi, buf, len, 30000, 30000) == 1);
    assert(allocations == 1 && inspections == 1 && verdicts == 1);
    assert(last_matched_rule && !strcmp(last_matched_rule, "dns-dpi") && last_matched_dscp == 46);

    native_dpi_close(dpi);
    policy_close(&pol);
}

int main(void)
{
    test_ip_cidr_and_shadowed();
    test_device_mac();
    puts("Early DPI bypass verified: IPv4/IPv6 CIDR+port-range, pending, device MAC (orig+reply), DNAT guard, shadowed DPI, Live/Recent Flows.");
    return 0;
}
