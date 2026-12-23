// SPDX-License-Identifier: GPL-2.0-or-later
/* Offline observation only. This entry point never opens an enforcement backend. */
#include "native_replay.h"
#include "native_policy.h"
#include "native_profile.h"

#include <arpa/inet.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { max_records = 65536, frame_prefix = 5, max_frame = 99999 };

int native_replay_trace(const struct policy *policy, const struct native_dpi_event *event,
                        bool evaluated, const struct rule *rule)
{
    const struct flow_tuple *tuple = &event->tuple;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    if (!inet_ntop(tuple->family, tuple->src, src, sizeof(src)) ||
        !inet_ntop(tuple->family, tuple->dst, dst, sizeof(dst)))
        return -1;

    struct policy_verdict verdict = policy_verdict_for(rule);
    const char *outcome = !evaluated ? "not_evaluated" : !rule ? "no_match" :
        verdict.mark ? "mark" : "observe";
    struct json_object *record = json_object_new_object();
    if (!record)
        return -1;
#define NUMBER(key, value) json_object_object_add(record, key, json_object_new_uint64(value))
#define STRING(key, value) json_object_object_add(record, key, json_object_new_string(value))
    STRING("kind", native_dpi_kind_name(event->kind));
    NUMBER("family", tuple->family == AF_INET6 ? 6 : 4);
    NUMBER("transport", tuple->protocol);
    NUMBER("vlan", event->vlan);
    STRING("src", src);
    STRING("dst", dst);
    NUMBER("sport", tuple->src_port);
    NUMBER("dport", tuple->dst_port);
    NUMBER("first", event->first);
    NUMBER("reader", event->reader);
    NUMBER("src_packets", event->packets[0]);
    NUMBER("dst_packets", event->packets[1]);
    NUMBER("src_bytes", event->bytes[0]);
    NUMBER("dst_bytes", event->bytes[1]);
    STRING("outcome", outcome);
    if (rule) {
        STRING("rule", rule->name);
        NUMBER("rule_order", rule - policy->rules + 1);
    }
    if (verdict.mark)
        NUMBER("dscp", verdict.dscp);
    NUMBER("preserve", verdict.preserve);
    NUMBER("retain_seconds", verdict.retain_seconds);
    json_object_object_add(record, "retain", json_object_new_boolean(verdict.retain));
#undef NUMBER
#undef STRING
    int status = puts(json_object_to_json_string_ext(record, JSON_C_TO_STRING_PLAIN));
    json_object_put(record);
    return status < 0 ? -1 : 0;
}

static int on_native_event(void *context, const struct native_dpi_event *event)
{
    const struct policy *policy = context;
    if (event->tuple.protocol != IPPROTO_TCP && event->tuple.protocol != IPPROTO_UDP)
        return 0;
    bool evaluate = native_dpi_evaluates(event->kind, event->protocol);
    const struct rule *rule = NULL;
    if (evaluate) {
        const struct native_flow input = {
            .tuple = event->tuple, .event = event,
        };
        if (native_policy_match(policy, &input, NULL, NULL, &rule, NULL) < 0)
            return -1;
    }
    return native_replay_trace(policy, event, evaluate, rule);
}

/* Classic PCAP stores all header fields in the writer's byte order. */
static uint32_t read_word(const uint8_t *p, bool little)
{
    if (little)
        return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
    return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

static int replay_packets(const char *path, unsigned readers, struct policy *policy,
                          const struct native_dpi_config *config)
{
    FILE *capture = fopen(path, "rb");
    if (!capture) {
        perror(path);
        return -1;
    }
    int status = -1;
    struct native_dpi *dpi = NULL;
    uint8_t header[24], record[16], data[65568];
    if (fread(header, 1, sizeof(header), capture) != sizeof(header))
        goto invalid;
    uint32_t magic = read_word(header, false);
    bool little = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1;
    magic = read_word(header, little);
    bool nanos = magic == 0xa1b23c4d;
    uint32_t snaplen = read_word(header + 16, little);
    if ((magic != 0xa1b2c3d4 && !nanos) || !snaplen ||
        memcmp(header + 4, little ? "\2\0\4\0" : "\0\2\0\4", 4))
        goto invalid;
    if (read_word(header + 20, little) != 1) {
        fputs("Native replay requires Ethernet capture records\n", stderr);
        goto done;
    }
    dpi = native_dpi_open_configured(readers, config, on_native_event, policy);
    if (!dpi)
        goto done;
    unsigned captured = 0, processed = 0;
    for (;;) {
        size_t n = fread(record, 1, sizeof(record), capture);
        if (!n && feof(capture) && !ferror(capture))
            break;
        if (n != sizeof(record) || ++captured > max_records)
            goto invalid;
        uint32_t fraction = read_word(record + 4, little);
        uint32_t length = read_word(record + 8, little);
        if (fraction >= (nanos ? 1000000000U : 1000000U) ||
            length > sizeof(data) || length > snaplen || length > read_word(record + 12, little) ||
            fread(data, 1, length, capture) != length)
            goto invalid;
        uint64_t usec = (uint64_t)read_word(record, little) * 1000000 + (nanos ? fraction / 1000 : fraction);
        int result = native_dpi_packet(dpi, data, length, usec);
        if (result < 0)
            goto done;
        processed += result;
    }
    if (native_dpi_finish(dpi) == 0) {
        fprintf(stderr, "captured=%u processed=%u skipped=%u\n", captured, processed, captured - processed);
        status = 0;
    }
    goto done;
invalid:
    fputs("Invalid or truncated classic PCAP file\n", stderr);
done:
    native_dpi_close(dpi);
    fclose(capture);
    return status;
}

static int replay_frames(const char *path, const struct policy *policy)
{
    FILE *input = fopen(path, "rb");
    if (!input) {
        perror(path);
        return -1;
    }
    struct json_tokener *parser = json_tokener_new();
    char *payload = malloc(max_frame);
    int status = -1;
    unsigned frames = 0;
    if (!parser || !payload)
        goto done;
    json_tokener_set_flags(parser, JSON_TOKENER_STRICT);
    char prefix[frame_prefix];
    size_t got;
    while ((got = fread(prefix, 1, sizeof(prefix), input))) {
        if (got != sizeof(prefix) || ++frames > max_records)
            goto done;
        size_t length = 0;
        for (size_t i = 0; i < sizeof(prefix); i++) {
            if (prefix[i] < '0' || prefix[i] > '9')
                goto done;
            length = length * 10 + (prefix[i] - '0');
        }
        if (!length || length > max_frame || fread(payload, 1, length, input) != length)
            goto done;
        json_tokener_reset(parser);
        struct json_object *event = json_tokener_parse_ex(parser, payload, (int)length);
        bool valid = payload[length - 1] == '\n' && json_object_is_type(event, json_type_object) &&
            json_tokener_get_error(parser) == json_tokener_success &&
            json_tokener_get_parse_end(parser) == length;
        int result = valid ? stock_replay_event(policy, event) : -1;
        json_object_put(event);
        if (result < 0)
            goto done;
    }
    if (!ferror(input)) {
        fprintf(stderr, "frames=%u\n", frames);
        status = 0;
    }
done:
    free(payload);
    if (parser)
        json_tokener_free(parser);
    fclose(input);
    return status;
}

int native_replay_main(int argc, char **argv)
{
    const bool direct = !strcmp(argv[1], "--native-replay");
    unsigned readers = 0;
    const char *profile_path = NULL;
    if (argc < 5 || strcmp(argv[3], "--policy") || (!direct && argc != 5))
        goto usage;
    for (int i = 5; i < argc; i += 2) {
        if (i + 1 == argc)
            goto usage;
        if (!strcmp(argv[i], "--native-readers") && !readers &&
            (!strcmp(argv[i + 1], "1") || !strcmp(argv[i + 1], "4"))) {
            readers = (unsigned)(argv[i + 1][0] - '0');
        } else if (!strcmp(argv[i], "--native-profile") && !profile_path) {
            profile_path = argv[i + 1];
        } else {
            goto usage;
        }
    }

    struct native_profile profile = {0};
    struct policy policy = {0};
    int result = 2;
    if (profile_path && native_profile_load(&profile, profile_path) < 0)
        goto done;
    if (policy_load(&policy, argv[4]) < 0)
        goto done;
    if (!policy.extended) {
        fputs("Offline replay requires an extended FPE policy\n", stderr);
        goto done;
    }
    const char *unsupported = direct ? native_policy_check_paths(&policy, NULL, NULL) : NULL;
    if (unsupported) {
        fprintf(stderr, "Native replay does not supply policy selector %s\n", unsupported);
        goto done;
    }
    const char *retention = getenv("FPE_RETENTION");
    const char *retention_secs_env = getenv("FPE_RETENTION_SECONDS");
    unsigned int retention_seconds = default_retain_seconds;
    if (retention_secs_env && *retention_secs_env) {
        if (retention_secs_env[strspn(retention_secs_env, "0123456789")]) {
            fputs("Invalid FPE_RETENTION_SECONDS (expected 1-3600)\n", stderr);
            goto done;
        }
        unsigned long parsed = strtoul(retention_secs_env, NULL, 10);
        if (parsed < 1 || parsed > max_retain_seconds) {
            fputs("Invalid FPE_RETENTION_SECONDS (expected 1-3600)\n", stderr);
            goto done;
        }
        retention_seconds = (unsigned int)parsed;
    }
    policy_configure_retention(&policy, !retention || strcmp(retention, "0"), retention_seconds);

    result = direct ? replay_packets(argv[2], readers ? readers : 1, &policy,
                                     profile.document ? &profile.config : NULL)
                    : replay_frames(argv[2], &policy);
    if (result < 0 || fflush(stdout) == EOF) {
        fputs("Offline replay failed; discard any partial trace\n", stderr);
        result = 1;
    }
done:
    native_profile_close(&profile);
    policy_close(&policy);
    return result;
usage:
    fputs("Usage: fped --native-replay PCAP --policy FILE [--native-readers 1|4] [--native-profile FILE]\n"
          "       fped --stock-replay FRAMES --policy FILE\n", stderr);
    return 2;
}
