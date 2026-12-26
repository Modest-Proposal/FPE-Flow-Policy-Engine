// SPDX-License-Identifier: GPL-2.0-or-later
/* Focused C unit checks for #274:
 *  1. VLAN tag parsing depth cap (0, 1, 2 stacked tags accepted; 3 rejected)
 *  2. native_check_status() 32 KiB file size cap (16 KiB & 32 KiB accepted; 32 KiB + 1 rejected)
 */
#define _POSIX_C_SOURCE 200809L
#include "../src/native_dpi.h"
#include "../src/native_runtime.h"

#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int admitted_count;

static enum native_dpi_admission admit_cb(void *context, const struct flow_tuple *tuple,
                                          uint64_t captured_usec,
                                          const struct native_dpi_pending *pending,
                                          struct native_dpi_binding *binding)
{
    (void)context;
    (void)captured_usec;
    (void)pending;
    admitted_count++;
    memset(binding, 0, sizeof(*binding));
    binding->bound = true;
    binding->identity.id = (uint32_t)admitted_count;
    binding->policy_tuple = *tuple;
    return dpi_bind;
}

static int notify_cb(void *context, const struct native_dpi_event *event)
{
    (void)context;
    (void)event;
    return 0;
}

static size_t build_udp_frame(uint8_t *buf, unsigned vlan_tags)
{
    memset(buf, 0, 128);
    buf[0] = 0x02; buf[5] = 0x01;
    buf[6] = 0x02; buf[11] = 0x02;
    size_t off = 12;
    for (unsigned i = 0; i < vlan_tags; i++) {
        uint16_t tpid = (i == 0 && vlan_tags >= 2) ? 0x88a8 : 0x8100;
        buf[off++] = (uint8_t)(tpid >> 8);
        buf[off++] = (uint8_t)(tpid & 0xff);
        uint16_t tci = (uint16_t)(100 + i);
        buf[off++] = (uint8_t)(tci >> 8);
        buf[off++] = (uint8_t)(tci & 0xff);
    }
    buf[off++] = 0x08;
    buf[off++] = 0x00;
    uint8_t *ip = buf + off;
    ip[0] = 0x45;
    ip[2] = 0; ip[3] = 32;
    ip[8] = 64;
    ip[9] = 17;
    ip[12] = 192; ip[13] = 0; ip[14] = 2; ip[15] = 10;
    ip[16] = 198; ip[17] = 51; ip[18] = 100; ip[19] = (uint8_t)(20 + vlan_tags);
    uint8_t *udp = ip + 20;
    uint16_t sport = htons((uint16_t)(40000 + vlan_tags));
    uint16_t dport = htons(5353);
    uint16_t ulen = htons(12);
    memcpy(udp + 0, &sport, 2);
    memcpy(udp + 2, &dport, 2);
    memcpy(udp + 4, &ulen, 2);
    memcpy(udp + 8, "test", 4);
    return off + 32;
}

static void write_status_file(const char *path, size_t target_size)
{
    const char *prefix = "{\"updated\":1797800000,\"policy_matcher\":\"compiled\",\"pad\":\"";
    const char *suffix = "\"}\n";
    size_t overhead = strlen(prefix) + strlen(suffix);
    assert(target_size >= overhead);
    size_t pad = target_size - overhead;

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(write(fd, prefix, strlen(prefix)) == (ssize_t)strlen(prefix));
    char chunk[1024];
    memset(chunk, 'a', sizeof(chunk));
    while (pad > 0) {
        size_t n = pad < sizeof(chunk) ? pad : sizeof(chunk);
        assert(write(fd, chunk, n) == (ssize_t)n);
        pad -= n;
    }
    assert(write(fd, suffix, strlen(suffix)) == (ssize_t)strlen(suffix));
    close(fd);
    struct stat st;
    assert(stat(path, &st) == 0 && (size_t)st.st_size == target_size);
}

int main(void)
{
    /* 1. VLAN depth cap check */
    struct native_dpi *dpi = native_dpi_open_live(32, NULL, admit_cb, notify_cb, NULL);
    assert(dpi != NULL);

    uint8_t frame[128];
    for (unsigned tags = 0; tags <= 2; tags++) {
        int before = admitted_count;
        size_t len = build_udp_frame(frame, tags);
        assert(native_dpi_live_frame(dpi, frame, len, 0, 1000000ULL + tags, 1000000ULL + tags) >= 0);
        assert(admitted_count == before + 1);
    }
    /* 3 stacked VLAN tags must be rejected by parse_packet() before admission */
    {
        int before = admitted_count;
        size_t len = build_udp_frame(frame, 3);
        assert(native_dpi_live_frame(dpi, frame, len, 0, 2000000ULL, 2000000ULL) == 0);
        assert(admitted_count == before);
    }
    native_dpi_close(dpi);

    /* 2. 32 KiB status preflight check */
    char dir_tmpl[] = "/tmp/fpe-status-test-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);
    assert(chmod(dir, 0700) == 0);

    char path[256];
    snprintf(path, sizeof(path), "%s/status.json", dir);

    write_status_file(path, 16384);
    assert(native_check_status(path) == 0);

    write_status_file(path, 32768);
    assert(native_check_status(path) == 0);

    write_status_file(path, 32769);
    assert(native_check_status(path) == -1);

    /* Group-readable 0640 allowed for fpe-web privilege separation; 0644/0660 rejected. */
    write_status_file(path, 16384);
    assert(chmod(path, 0640) == 0);
    assert(native_check_status(path) == 0);
    assert(chmod(path, 0644) == 0);
    assert(native_check_status(path) == -1);
    assert(chmod(path, 0660) == 0);
    assert(native_check_status(path) == -1);
    assert(chmod(path, 0600) == 0);

    /* Runtime dir allows 0700 and 0750; rejects 0755 and 0770. */
    assert(chmod(dir, 0750) == 0);
    int dfd = native_runtime_directory(path, false);
    assert(dfd >= 0);
    close(dfd);
    assert(chmod(dir, 0755) == 0);
    assert(native_runtime_directory(path, false) < 0);
    assert(chmod(dir, 0770) == 0);
    assert(native_runtime_directory(path, false) < 0);
    assert(chmod(dir, 0700) == 0);

    unlink(path);
    rmdir(dir);

    puts("hardening_checks: VLAN depth cap (<=2), 32 KiB status preflight, and 0640/0750 checks passed.");
    return 0;
}
