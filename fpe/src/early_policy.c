// SPDX-License-Identifier: GPL-2.0-or-later
#include "early_policy.h"
#include "policy.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <json-c/json.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int known(void *fields, const char *name, struct json_object **value)
{
    return name && json_object_object_get_ex(fields, name, value) ? 1 : policy_value_unavailable;
}

static int pointer(void *fields, const char *path, struct json_object **value)
{
    return known(fields, path[0] == '/' ? path + 1 : NULL, value);
}

static bool exact_ip(const char *text, unsigned family, __u8 out[16])
{
    int af = family == 4 ? AF_INET : AF_INET6;
    char canonical[INET6_ADDRSTRLEN];
    /* The native matcher compares inet_ntop strings. Do not promote an
     * alternative spelling that the normal string comparison would reject. */
    return text && inet_pton(af, text, out) == 1 && memcmp(out, (__u8[16]){0}, 16) &&
        inet_ntop(af, out, canonical, sizeof(canonical)) && !strcmp(text, canonical);
}

static void mask_cidr_bytes(__u8 bytes[16], __u8 prefix)
{
    unsigned full = prefix / 8u;
    unsigned rem = prefix % 8u;
    if (full < 16u && rem) {
        bytes[full] &= (__u8)(0xffu << (8u - rem));
        full++;
    }
    if (full < 16u)
        memset(bytes + full, 0, 16u - full);
}

static bool cidr_ip(const char *text, unsigned family, __u8 out[16], __u8 *prefix_out)
{
    int fam = 0;
    __u8 prefix = 0;
    __u8 bytes[16] = {0};
    if (!policy_parse_cidr(text, &fam, bytes, &prefix) || (unsigned)fam != family)
        return false;
    __u8 max_prefix = family == 4 ? 32u : 128u;
    mask_cidr_bytes(bytes, prefix);
    if (prefix == max_prefix && !memcmp(bytes, (__u8[16]){0}, 16))
        return false;
    memcpy(out, bytes, 16);
    *prefix_out = prefix;
    return true;
}

/* Intersect a positive port test (eq/ge/le/gt/lt) into [lo, hi] within 1..65535. */
static bool apply_port_bound(const char *op, struct json_object *v, int64_t *lo, int64_t *hi)
{
    if (!json_object_is_type(v, json_type_int))
        return false;
    int64_t n = json_object_get_int64(v);
    if (n < 1 || n > 65535)
        return false;
    int64_t min = 1, max = 65535;
    if (!strcmp(op, "eq")) {
        min = max = n;
    } else if (!strcmp(op, "ge")) {
        min = n;
    } else if (!strcmp(op, "gt")) {
        min = n + 1;
    } else if (!strcmp(op, "le")) {
        max = n;
    } else if (!strcmp(op, "lt")) {
        max = n - 1;
    } else {
        return false;
    }
    if (min > *lo)
        *lo = min;
    if (max < *hi)
        *hi = max;
    return *lo >= 1 && *hi <= 65535 && *lo <= *hi;
}

/* Seed a candidate from exact non-port tests. Missing dimensions are wildcards
 * in TC and UNKNOWN in the matcher. Never infer a device from an address. */
static bool dimension(struct early_rule *r, const char *key, struct json_object *v,
                      const unsigned char *capture_mac)
{
    const char *text = json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
    if (text && strlen(text) != (size_t)json_object_get_string_len(v))
        return false;
    if (!strcmp(key, "local_ip")) {
        if (!exact_ip(text, r->family, r->local))
            return false;
        r->local_prefix = r->family == 4 ? 32 : 128;
        return true;
    }
    if (!strcmp(key, "other_ip")) {
        if (!exact_ip(text, r->family, r->peer))
            return false;
        r->peer_prefix = r->family == 4 ? 32 : 128;
        return true;
    }
    if (!strcmp(key, "device")) {
        if (!capture_mac || !text || strlen(text) != 17)
            return false;
        for (unsigned i = 0; i < 6; i++) {
            unsigned byte;
            if (sscanf(text + 3 * i, "%2x", &byte) != 1)
                return false;
            r->mac[i] = byte;
        }
        char canonical[18];
        snprintf(canonical, sizeof(canonical), "%02x:%02x:%02x:%02x:%02x:%02x",
                 r->mac[0], r->mac[1], r->mac[2], r->mac[3], r->mac[4], r->mac[5]);
        r->device = 1;
        return !strcmp(text, canonical) && !(r->mac[0] & 1) &&
            memcmp(r->mac, (unsigned char[6]){0}, 6) && memcmp(r->mac, capture_mac, 6);
    }
    if (!json_object_is_type(v, json_type_int))
        return false;
    int64_t number = json_object_get_int64(v);
    if (!strcmp(key, "ip_protocol")) {
        if (number != IPPROTO_TCP && number != IPPROTO_UDP)
            return false;
        r->protocol = number;
    } else if (!strcmp(key, "ip_family"))
        return number == r->family;
    else
        return false;
    return true;
}

static int candidate(const struct policy *policy, int index, const unsigned char *mac,
                     struct early_rule *row, struct json_object *fields)
{
    struct json_object *rule = json_object_array_get_idx(policy->extended, index);
    struct json_object *tests = json_object_object_get(rule, "when");
    const char *match = json_object_get_string(json_object_object_get(rule, "match"));
    if ((match && strcmp(match, "all")) ||
        (policy->rules[index].observe && !policy->strict_wash && !policy->dscp_mirror) ||
        !json_object_is_type(tests, json_type_array))
        return 0;
    int64_t lmin = 1, lmax = 65535, pmin = 1, pmax = 65535;
    bool has_lport = false, has_pport = false;
    bool seen_local = false, seen_peer = false, has_ranged_ip = false;
    __u8 max_prefix = row->family == 4 ? 32 : 128;
    for (size_t i = 0; i < json_object_array_length(tests); i++) {
        struct json_object *test = json_object_array_get_idx(tests, i);
        const char *path = json_object_get_string(json_object_object_get(test, "path"));
        const char *op = json_object_get_string(json_object_object_get(test, "op"));
        struct json_object *v = json_object_object_get(test, "value");
        const char *join = json_object_get_string(json_object_object_get(test, "join"));
        if ((join && strcmp(join, "and")) || !path || *path != '/' || !op ||
            json_object_get_boolean(json_object_object_get(test, "negate")))
            return 0;
        const char *key = path + 1;
        if (!strcmp(key, "local_port")) {
            if (!apply_port_bound(op, v, &lmin, &lmax))
                return 0;
            has_lport = true;
            continue;
        }
        if (!strcmp(key, "other_port")) {
            if (!apply_port_bound(op, v, &pmin, &pmax))
                return 0;
            has_pport = true;
            continue;
        }
        if (!strcmp(op, "cidr") && (!strcmp(key, "local_ip") || !strcmp(key, "other_ip"))) {
            bool is_local = !strcmp(key, "local_ip");
            if ((is_local ? seen_local : seen_peer) || json_object_object_get(fields, key))
                return 0;
            const char *text = json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
            if (!text || strlen(text) != (size_t)json_object_get_string_len(v))
                return 0;
            __u8 *dst = is_local ? row->local : row->peer;
            __u8 *dst_prefix = is_local ? &row->local_prefix : &row->peer_prefix;
            if (!cidr_ip(text, row->family, dst, dst_prefix))
                return 0;
            if (is_local)
                seen_local = true;
            else
                seen_peer = true;
            if (*dst_prefix == max_prefix) {
                char canonical[INET6_ADDRSTRLEN];
                if (!inet_ntop(row->family == 4 ? AF_INET : AF_INET6, dst, canonical, sizeof(canonical)))
                    return 0;
                struct json_object *ip_str = json_object_new_string(canonical);
                if (!ip_str || json_object_object_add(fields, key, ip_str)) {
                    json_object_put(ip_str);
                    return -1;
                }
            } else {
                has_ranged_ip = true;
            }
            continue;
        }
        if (strcmp(op, "eq") || json_object_object_get(fields, key) ||
            (!strcmp(key, "local_ip") && seen_local) || (!strcmp(key, "other_ip") && seen_peer) ||
            !dimension(row, key, v, mac))
            return 0;
        if (!strcmp(key, "local_ip"))
            seen_local = true;
        else if (!strcmp(key, "other_ip"))
            seen_peer = true;
        if (json_object_object_add(fields, key, json_object_get(v))) {
            json_object_put(v);
            return -1;
        }
    }
    if (!row->local_prefix && !row->device)
        return 0;
    if (has_lport) {
        row->local_port_min = (uint16_t)lmin;
        row->local_port_max = (uint16_t)lmax;
        if (lmin == lmax) {
            struct json_object *port = json_object_new_int64(lmin);
            if (!port || json_object_object_add(fields, "local_port", port)) {
                json_object_put(port);
                return -1;
            }
        }
    }
    if (has_pport) {
        row->peer_port_min = (uint16_t)pmin;
        row->peer_port_max = (uint16_t)pmax;
        if (pmin == pmax) {
            struct json_object *port = json_object_new_int64(pmin);
            if (!port || json_object_object_add(fields, "other_port", port)) {
                json_object_put(port);
                return -1;
            }
        }
    }
    if (!json_object_object_get(fields, "ip_family")) {
        struct json_object *family = json_object_new_int(row->family);
        if (!family || json_object_object_add(fields, "ip_family", family)) {
            json_object_put(family);
            return -1;
        }
    }
    const struct rule *winner = NULL;
    if (has_ranged_ip || row->local_port_min != row->local_port_max || row->peer_port_min != row->peer_port_max) {
        /* Soundness (#188): non-host CIDR or ranged port(s) remain UNKNOWN in fields;
         * every preceding rule must evaluate definitively false so no covered flow can be shadowed. */
        int result = policy_preceding_false_lazy(policy, index, known, pointer, fields);
        if (result == policy_match_error)
            return -1;
        if (result != policy_match_resolved)
            return 0;
        winner = &policy->rules[index];
    } else {
        int result = policy_match_lazy(policy, known, pointer, fields, true, &winner);
        if (result == policy_match_error)
            return -1;
        if (result != policy_match_resolved || winner != &policy->rules[index])
            return 0;
    }
    row->action = (struct decision){ .expires_ns = UINT64_MAX, .dscp = winner->dscp,
                                    .observe = winner->observe, .preserve = winner->preserve };
    return 1;
}

int early_compile(const struct policy *policy, const unsigned char *capture_mac, struct early_table *table)
{
    *table = (struct early_table){0};
    if (!policy->compiled)
        return 0;
    for (int i = 0; i < policy->rule_count; ++i) {
        /* MAC-only policies may resolve differently for each family. */
        for (unsigned f = 0; f < 2; f++) {
            struct early_rule row = { .family = f ? 6 : 4 };
            struct json_object *fields = json_object_new_object();
            if (!fields)
                return -1;
            int result = candidate(policy, i, capture_mac, &row, fields);
            json_object_put(fields);
            if (result < 0)
                return -1;
            if (!result)
                continue;
            if (table->count >= early_limit) {
                errno = E2BIG;
                return -1;
            }
            table->rules[table->count++] = row;
            if (row.device)
                table->devices = 1;
            else
                table->replies[f] |= row.protocol ? 1U << row.protocol : (1U << IPPROTO_TCP) | (1U << IPPROTO_UDP);
        }
    }
    return 0;
}

/* One outer update publishes the entire frozen generation. Readers retain
 * their original inner map until the BPF invocation completes. */
int early_publish(int outer, const struct early_table *table)
{
    const __u32 zero = 0;
    struct bpf_map_create_opts opts = { .sz = sizeof(opts), .map_flags = BPF_F_RDONLY_PROG };
    int fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "early_rules", sizeof(zero), sizeof(*table), 1, &opts);
    if (fd < 0)
        return -1;
    int result = bpf_map_update_elem(fd, &zero, table, BPF_ANY);
    if (!result)
        result = bpf_map_freeze(fd);
    if (!result)
        result = bpf_map_update_elem(outer, &zero, &fd, BPF_ANY);
    close(fd);
    return result;
}
