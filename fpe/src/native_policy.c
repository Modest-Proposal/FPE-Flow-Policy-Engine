// SPDX-License-Identifier: GPL-2.0-or-later
/* Common native field adapter for the existing lazy matcher. */
#include "native_policy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <json-c/json.h>
#include <string.h>

enum native_key {
    app_name, app, category, protocol, host, local_port, other_port,
    local_ip, other_ip, ip_family, ip_protocol, classification, dpi_complete,
    detection_guessed, detection_updated, device, interface, flat_count,
    raw_proto = flat_count, raw_category, raw_hostname, raw_proto_id, raw_category_id,
    raw_content, raw_confidence, confidence_member, key_count
};

static const char *const keys[flat_count] = {
    "app_name", "app", "category", "detected_protocol_name", "host",
    "local_port", "other_port", "local_ip", "other_ip", "ip_family", "ip_protocol",
    "classification", "dpi_complete", "detection_guessed", "detection_updated", "device", "interface"
};

static enum native_key nested_key(const char *path, unsigned *confidence_id)
{
    if (!strncmp(path, "/event/", 7))
        path += 6;
    if (strncmp(path, "/ndpi/", 6))
        return key_count;
    const char *key = path + 6;
    static const char *const nested[] = {
        "proto", "category", "hostname", "proto_id", "category_id", "stream_content", "confidence"
    };
    for (enum native_key field = raw_proto; field < confidence_member; field++)
        if (!strcmp(nested[field - raw_proto], key))
            return field;
    if (strncmp(key, "confidence/", 11))
        return key_count;
    const char *id = key + 11;
    if (!*id || (*id == '0' && id[1]) || id[strspn(id, "0123456789")])
        return key_count;
    errno = 0;
    const unsigned long number = strtoul(id, NULL, 10);
    if (errno || number > UINT32_MAX)
        return key_count;
    *confidence_id = (unsigned)number;
    return confidence_member;
}

static const char *unsupported_test(struct json_object *tests, bool *device_required, bool *header_rules)
{
    for (size_t i = 0; i < json_object_array_length(tests); i++) {
        struct json_object *test = json_object_array_get_idx(tests, i);
        struct json_object *group = json_object_object_get(test, "group");
        if (group) {
            const char *unsupported = unsupported_test(group, device_required, header_rules);
            if (unsupported)
                return unsupported;
            continue;
        }
        const char *path = json_object_get_string(json_object_object_get(test, "path"));
        size_t field = 0;
        while (field < flat_count && strcmp(keys[field], path + 1))
            field++;
        if (field == device && device_required)
            *device_required = true;
        if (header_rules && ((field >= local_port && field <= ip_protocol) ||
                             field == device || field == interface))
            *header_rules = true;
        unsigned confidence_id;
        if (field == flat_count && nested_key(path, &confidence_id) == key_count)
            return path;
    }
    return NULL;
}

const char *native_policy_check_paths(const struct policy *policy, bool *device_required, bool *header_rules)
{
    if (device_required)
        *device_required = false;
    if (header_rules)
        *header_rules = false;
    struct json_object *rules = policy->extended;
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        struct json_object *rule = json_object_array_get_idx(rules, i);
        const char *path = unsupported_test(json_object_object_get(rule, "when"), device_required, header_rules);
        if (path)
            return path;
    }
    return NULL;
}

struct native_view {
    const struct native_flow *input;
    struct json_object *(*fallback)(void *);
    void *fallback_context;
    struct json_object *full, *boxed[key_count];
    struct flow_tuple endpoints;
    bool projected, headers_only;
    struct native_match_counts counts;
};

static int from_fallback(struct native_view *view, const char *key, struct json_object **value,
                         bool required)
{
    if (!view->full && view->fallback) {
        view->counts.full_views++;
        view->full = view->fallback(view->fallback_context);
        if (!view->full)
            return -1;
    }
    if (!view->full)
        return required ? -1 : 0;
    if (!key) {
        *value = view->full;
        return 1;
    }
    return json_object_object_get_ex(view->full, key, value);
}

bool native_policy_matches_wire(const struct flow_tuple *tuple, const struct conntrack_result *ct, bool wan)
{
    const struct flow_tuple *wire = (wan ? ct->source_nat : ct->destination_nat) ?
                                    &ct->response : &ct->original;
    struct flow_tuple reverse = *wire;
    memcpy(reverse.src, wire->dst, sizeof(reverse.src));
    memcpy(reverse.dst, wire->src, sizeof(reverse.dst));
    reverse.src_port = wire->dst_port;
    reverse.dst_port = wire->src_port;
    return conntrack_tuples_equal(tuple, wire) || conntrack_tuples_equal(tuple, &reverse);
}

struct flow_tuple native_policy_tuple(const struct flow_tuple *observed,
                                      const struct conntrack_result *ct, bool wan_capture)
{
    if (!ct)
        return *observed;
    struct flow_tuple tuple = ct->original;
    if (wan_capture && ct->destination_nat && !ct->source_nat) {
        memcpy(tuple.dst, tuple.src, sizeof(tuple.dst));
        memcpy(tuple.src, ct->response.src, sizeof(tuple.src));
        tuple.dst_port = tuple.src_port;
        tuple.src_port = ct->response.src_port;
    }
    return tuple;
}

static int store_value(struct native_view *view, enum native_key field,
                       struct json_object *value, struct json_object **result)
{
    if (!value)
        return -1;
    view->boxed[field] = *result = value;
    view->counts.boxed_scalars++;
    return 1;
}

static int store_text(struct native_view *view, enum native_key field,
                      const char *text, struct json_object **result)
{
    return text ? store_value(view, field, json_object_new_string(text), result) : 0;
}

static int read_confidence(struct native_view *view, enum native_key field, unsigned confidence_id,
                           struct json_object **result)
{
    const struct native_dpi_event *event = view->input->event;
    if (!event->confidence || (field == confidence_member && confidence_id != event->confidence))
        return 0;
    if (view->boxed[field]) {
        *result = view->boxed[field];
        return 1;
    }
    struct json_object *name = view->boxed[confidence_member];
    if (!name) {
        char text[native_dpi_text_bytes];
        if (!event->format)
            return -1;
        int found = store_text(view, confidence_member,
                               event->format(event, dpi_confidence_name, text, sizeof(text)), &name);
        if (found != 1)
            return found;
    }
    if (field == confidence_member) {
        *result = name;
        return 1;
    }
    struct json_object *confidence = json_object_new_object();
    if (!confidence)
        return -1;
    char key[16];
    snprintf(key, sizeof(key), "%u", event->confidence);
    json_object_get(name);
    if (json_object_object_add(confidence, key, name) < 0) {
        json_object_put(name);
        json_object_put(confidence);
        return -1;
    }
    return store_value(view, field, confidence, result);
}

static int native_field(void *context, const char *key, struct json_object **result);

static int native_pointer(void *context, const char *path, struct json_object **result)
{
    struct native_view *view = context;
    unsigned confidence_id = 0;
    const enum native_key field = nested_key(path, &confidence_id);
    const struct native_dpi_event *event = view->input->event;
    if (field == key_count || !event || view->full)
        return policy_pointer_fallback;
    if (view->headers_only)
        return policy_value_unavailable;
    if (!event->has_label)
        return 0;
    if (field == raw_confidence || field == confidence_member)
        return read_confidence(view, field, confidence_id, result);
    if (field == raw_proto && event->protocol && *event->protocol &&
        strlen(event->protocol) < native_dpi_text_bytes)
        return native_field(context, "detected_protocol_name", result);
    if (field == raw_category && event->category && *event->category)
        return native_field(context, "category", result);
    if (field == raw_hostname)
        return event->hostname ? native_field(context, "host", result) : 0;
    if (view->boxed[field]) {
        *result = view->boxed[field];
        return 1;
    }
    switch (field) {
    case raw_proto:
        if (!event->protocol)
            return 0;
        /* The stock nDPI serializer uses a 64-byte protocol name buffer. */
        return *event->protocol ?
            store_value(view, field, json_object_new_string_len(event->protocol,
                        native_dpi_text_bytes - 1), result) : store_text(view, field, "", result);
    case raw_category:
        return store_text(view, field, event->category, result);
    case raw_category_id:
        return store_value(view, field, json_object_new_uint64(event->category_id), result);
    case raw_proto_id:
    case raw_content: {
        if (field == raw_content && !event->media_types)
            return 0;
        char buffer[native_dpi_text_bytes];
        if (!event->format)
            return -1;
        const enum native_dpi_text text = field == raw_proto_id ? dpi_protocol_id : dpi_stream_content;
        return store_text(view, field, event->format(event, text, buffer, sizeof(buffer)), result);
    }
    default:
        return -1;
    }
}

bool native_policy_lan_device(const struct conntrack_result *ct, bool wan_capture)
{
    /* Stock's LAN local endpoint is the conntrack original source. For
     * inbound DNAT that endpoint is the peer even on the LAN capture. */
    return ct && !wan_capture && !ct->destination_nat;
}

static const uint8_t *local_mac(const struct native_flow *flow)
{
    const struct native_dpi_event *event = flow->event;
    if (!event || !event->device_mac || !flow->capture_mac || flow->wan_capture ||
        (flow->connection && !native_policy_lan_device(flow->connection, false)))
        return NULL;
    const uint8_t *mac = event->device_mac;
    static const uint8_t zero[native_mac_bytes] = {0};
    if ((mac[0] & 1U) || !memcmp(mac, zero, sizeof(zero)) ||
        !memcmp(mac, flow->capture_mac, native_mac_bytes))
        return NULL;
    return mac;
}

static int read_device(struct native_view *view, struct json_object **result)
{
    const uint8_t *mac = local_mac(view->input);
    if (!mac)
        return view->headers_only ? policy_value_unavailable : from_fallback(view, "device", result, false);
    static const char digits[] = "0123456789abcdef";
    char text[native_mac_bytes * 3];
    for (unsigned i = 0; i < native_mac_bytes; ++i) {
        text[i * 3] = digits[mac[i] >> 4];
        text[i * 3 + 1] = digits[mac[i] & 15];
        text[i * 3 + 2] = ':';
    }
    text[sizeof(text) - 1] = '\0';
    return store_text(view, device, text, result);
}

static int native_field(void *context, const char *key, struct json_object **result)
{
    struct native_view *view = context;
    if (!key || view->full)
        return from_fallback(view, key, result, true);
    enum native_key field = 0;
    while (field < flat_count && strcmp(keys[field], key))
        field++;
    if (field == flat_count)
        return from_fallback(view, key, result, true);
    if (view->headers_only && (field < local_port ||
        (field >= classification && field <= detection_updated)))
        return policy_value_unavailable;
    if (view->boxed[field]) {
        *result = view->boxed[field];
        return 1;
    }

    const struct native_flow *flow = view->input;
    const struct native_dpi_event *event = flow->event;
    const char *detected = event ? event->protocol : flow->protocol;
    const char *text = NULL;
    char address[INET6_ADDRSTRLEN];
    if (field == app || field == app_name) {
        if (detected) {
            const char *separator = strrchr(detected, '.');
            text = separator ? separator + 1 : detected;
        }
        if (!text || !*text)
            return from_fallback(view, key, result, false);
    } else if (field == category || field == protocol) {
        text = field == category ? (event ? event->category : flow->category) : detected;
        if (!text || !*text)
            return from_fallback(view, key, result, false);
    } else if (field == host) {
        text = event ? event->hostname : flow->hostname ? flow->hostname : flow->server_name;
        if (!text) {
            if (!flow->raw_host_present)
                return from_fallback(view, key, result, false);
            text = flow->raw_host;
            if (!text) {
                *result = NULL; /* Explicit null is present to the existing matcher. */
                return 1;
            }
        }
    } else if (field == device) {
        return read_device(view, result);
    } else if (field == interface) {
        return flow->capture_interface ? store_text(view, field, flow->capture_interface, result) :
            from_fallback(view, key, result, false);
    } else if (field >= classification) {
        if (!event)
            return from_fallback(view, key, result, false);
        if (field == classification)
            return store_text(view, field, native_dpi_kind_name(event->kind), result);
        /* Guessed labels are excluded from this policy view. */
        const bool value = (field == dpi_complete && event->kind <= dpi_revision) ||
                           (field == detection_updated && event->kind == dpi_revision);
        return store_value(view, field, json_object_new_boolean(value), result);
    } else {
        if (!view->projected) {
            view->endpoints = native_policy_tuple(&flow->tuple, flow->connection, flow->wan_capture);
            view->projected = true;
        }
        const struct flow_tuple tuple = view->endpoints;
        if (tuple.family != AF_INET && tuple.family != AF_INET6)
            return -1;
        if (field == local_ip || field == other_ip) {
            if (!inet_ntop(tuple.family, field == local_ip ? tuple.src : tuple.dst, address, sizeof(address)))
                return -1;
            text = address;
            view->counts.formatted_addresses++;
        } else {
            int value = tuple.protocol;
            if (field == ip_family)
                value = tuple.family == AF_INET6 ? 6 : 4;
            else if (field == local_port)
                value = tuple.src_port;
            else if (field == other_port)
                value = tuple.dst_port;
            return store_value(view, field, json_object_new_int(value), result);
        }
    }
    return store_text(view, field, text, result);
}

int native_policy_match(const struct policy *policy, const struct native_flow *input,
                        struct json_object *(*fallback)(void *), void *fallback_context,
                        const struct rule **rule, struct native_match_counts *counts)
{
    struct native_view view = {
        .input = input, .fallback = fallback, .fallback_context = fallback_context,
        .headers_only = input->event && input->event->kind == dpi_guessed,
    };
    int status = policy_match_lazy(policy, native_field, native_pointer, &view, view.headers_only, rule);
    for (enum native_key field = 0; field < key_count; field++)
        json_object_put(view.boxed[field]);
    if (counts)
        *counts = view.counts;
    return status;
}
