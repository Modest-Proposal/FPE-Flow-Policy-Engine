// SPDX-License-Identifier: GPL-2.0-or-later
#define _POSIX_C_SOURCE 200809L
#include "tc_backend.h"

#include <errno.h>

#ifdef FPE_TC_BPF
#include "early_policy.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <json-c/json.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Linux UAPI IDs, also usable when building against headers older than TCX. */
enum { tcx_ingress = 46, tcx_egress = 47, max_keys = 4 };

struct ingress_hook {
    char name[IF_NAMESIZE];
    unsigned int index, master;
    int link, error;
    bool lan, l3;
};

struct tc_backend {
    struct bpf_object *object;
    struct bpf_program *legacy, *legacy_l3, *lan_marker, *lan_l3_marker, *wan_marker, *wan_l3_marker;
    const char *early_reason;
    int generation;
    uint64_t publication;
    unsigned early_count;
    bool strict_wash, dscp_mirror;
    int uplink, downlink, map, packet_map, mirror_map;
    unsigned int wan_index, upload_index, download_index;
    bool upload_ingress, download_egress, upload_l3, download_l3;
    int lan_program, lan_l3_program, wan_program, wan_l3_program;
    unsigned int hook_count, upload_count, lan_domain;
    struct ingress_hook hooks[2 * tc_interface_limit];
    char wan[IF_NAMESIZE], upload[IF_NAMESIZE], download[IF_NAMESIZE];
};

static bool is_l3_device(const char *name)
{
    char path[128], buf[32];
    int len = snprintf(path, sizeof(path), "/sys/class/net/%s/type", name);
    if (len <= 0 || (size_t)len >= sizeof(path))
        return false;
    FILE *f = fopen(path, "r");
    if (!f)
        return false;
    bool ok = fgets(buf, sizeof(buf), f) != NULL;
    fclose(f);
    if (!ok)
        return false;
    char *end = NULL;
    unsigned long value = strtoul(buf, &end, 10);
    if (!end || end == buf || (*end != '\n' && *end != '\0'))
        return false;
    /* ARPHRD_PPP (512), ARPHRD_RAWIP (519), and ARPHRD_NONE (65534) carry raw IP at offset 0. */
    return value == 512UL || value == 519UL || value == 65534UL;
}

static unsigned int bridge_master_index(const char *name)
{
    char path[128], buf[32];
    int len = snprintf(path, sizeof(path), "/sys/class/net/%s/master/bridge", name);
    if (len <= 0 || (size_t)len >= sizeof(path) || access(path, F_OK) != 0)
        return 0;
    len = snprintf(path, sizeof(path), "/sys/class/net/%s/master/ifindex", name);
    if (len <= 0 || (size_t)len >= sizeof(path))
        return 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    bool ok = fgets(buf, sizeof(buf), f) != NULL;
    fclose(f);
    if (!ok)
        return 0;
    char *end = NULL;
    unsigned long value = strtoul(buf, &end, 10);
    if (!end || end == buf || (*end != '\n' && *end != '\0') || !value || value > 0xffffffffUL)
        return 0;
    return (unsigned int)value;
}

static int hook_domain_error(const struct tc_backend *backend, unsigned int idx,
                             unsigned int index, unsigned int master)
{
    for (unsigned int j = 0; j < backend->hook_count; ++j) {
        if (j == idx)
            continue;
        const struct ingress_hook *other = &backend->hooks[j];
        if (!other->index)
            continue;
        if ((master && other->index == master) || (other->master && other->master == index))
            return EINVAL;
    }
    if (backend->hooks[idx].lan && backend->upload_count > 1) {
        if (!master || (backend->lan_domain && master != backend->lan_domain))
            return EXDEV;
    }
    return 0;
}

static bool add_ingress(struct tc_backend *backend, const char *name, bool lan)
{
    if (!*name || strlen(name) >= IF_NAMESIZE)
        return false;
    for (unsigned int i = 0; i < backend->hook_count; ++i)
        if (!strcmp(backend->hooks[i].name, name))
            return false;
    struct ingress_hook *hook = &backend->hooks[backend->hook_count++];
    snprintf(hook->name, sizeof(hook->name), "%s", name);
    hook->lan = lan;
    hook->link = -1;
    return true;
}

static void sync_ingress(struct tc_backend *backend)
{
    for (unsigned int i = 0; i < backend->hook_count; ++i) {
        struct ingress_hook *hook = &backend->hooks[i];
        unsigned int index = if_nametoindex(hook->name);
        unsigned int master = index ? bridge_master_index(hook->name) : 0;
        bool l3 = index ? is_l3_device(hook->name) : false;
        bool changed = index != hook->index;
        bool domain_changed = hook->lan && backend->upload_count > 1 && master != hook->master;
        bool type_changed = l3 != hook->l3;
        if ((changed || domain_changed || type_changed) && hook->link >= 0) {
            close(hook->link);
            hook->link = -1;
            fprintf(stderr, "FPE TC BPF detached from %s (%s)\n", hook->name,
                    changed ? "device changed" : (domain_changed ? "attachment domain changed" : "link type changed"));
        }
        hook->index = index;
        hook->master = master;
        hook->l3 = l3;
        if (!index)
            hook->error = 0;
    }
    if (backend->upload_count > 1 && backend->lan_domain) {
        bool lan_attached = false;
        for (unsigned int i = 0; i < backend->hook_count; ++i) {
            if (backend->hooks[i].lan && backend->hooks[i].link >= 0) {
                lan_attached = true;
                break;
            }
        }
        if (!lan_attached)
            backend->lan_domain = 0;
    }
    for (unsigned int i = 0; i < backend->hook_count; ++i) {
        struct ingress_hook *hook = &backend->hooks[i];
        if (!hook->index)
            continue;
        if (hook->lan && backend->upload_count > 1 && !backend->lan_domain && hook->master)
            backend->lan_domain = hook->master;
        int dom_err = hook_domain_error(backend, i, hook->index, hook->master);
        if (dom_err) {
            if (hook->link >= 0) {
                close(hook->link);
                hook->link = -1;
            }
            if (hook->error != dom_err)
                fprintf(stderr, "FPE TC BPF refused to attach %s: %s\n", hook->name,
                        dom_err == EXDEV ? "upload interfaces do not share a bridge attachment domain"
                                         : "nested bridge and member port");
            hook->error = dom_err;
            continue;
        }
        if (hook->link >= 0)
            continue;
        int prog = hook->lan
            ? (hook->l3 && backend->lan_l3_program >= 0 ? backend->lan_l3_program : backend->lan_program)
            : (hook->l3 && backend->wan_l3_program >= 0 ? backend->wan_l3_program : backend->wan_program);
        hook->link = bpf_link_create(prog, (int)hook->index, (enum bpf_attach_type)tcx_ingress, NULL);
        if (hook->link >= 0) {
            hook->error = 0;
            fprintf(stderr, "FPE TC BPF attached: %s %s ingress%s\n",
                    hook->lan ? "upload" : "download", hook->name, hook->l3 ? " (L3)" : "");
        } else {
            int error = errno ? errno : EIO;
            if (hook->error != error)
                fprintf(stderr, "FPE TC BPF could not attach to %s: %s\n", hook->name, strerror(error));
            hook->error = error;
        }
    }
}

static bool configure_hooks(struct tc_backend *backend, const char *wan,
                            const struct tc_interfaces *interfaces, const char *download,
                            bool require_all)
{
    const char *upload = interfaces->upload[0];
    backend->upload_count = interfaces->upload_count;
    if (interfaces->wan_count || interfaces->upload_count > 1) {
        for (unsigned int i = 0; i < interfaces->upload_count; ++i)
            if (!add_ingress(backend, interfaces->upload[i], true))
                return false;
        if (!interfaces->wan_count && !add_ingress(backend, wan, false))
            return false;
        for (unsigned int i = 0; i < interfaces->wan_count; ++i)
            if (!add_ingress(backend, interfaces->wan[i], false))
                return false;
        unsigned int lan_present = 0, wan_present = 0;
        for (unsigned int i = 0; i < backend->hook_count; ++i) {
            backend->hooks[i].index = if_nametoindex(backend->hooks[i].name);
            backend->hooks[i].master = backend->hooks[i].index ? bridge_master_index(backend->hooks[i].name) : 0;
            if (backend->hooks[i].index) {
                if (backend->hooks[i].lan)
                    ++lan_present;
                else
                    ++wan_present;
            }
            if (require_all && !backend->hooks[i].index)
                return false;
            if (backend->hooks[i].lan && backend->upload_count > 1 && !backend->lan_domain && backend->hooks[i].master)
                backend->lan_domain = backend->hooks[i].master;
        }
        if (!lan_present || !wan_present)
            return false;
        for (unsigned int i = 0; i < backend->hook_count; ++i) {
            if (!backend->hooks[i].index)
                continue;
            int dom_err = hook_domain_error(backend, i, backend->hooks[i].index, backend->hooks[i].master);
            if (dom_err) {
                fprintf(stderr, "FPE TC BPF: %s (%s)\n", backend->hooks[i].name,
                        dom_err == EXDEV ? "multiple upload interfaces must belong to the same bridge domain"
                                         : "cannot attach both a bridge and its member port");
                errno = dom_err;
                return false;
            }
        }
        backend->upload_index = FPE_LAN_SCOPE;
        backend->download_index = FPE_WAN_SCOPE;
        backend->upload_ingress = true;
    } else {
        backend->wan_index = if_nametoindex(wan);
        backend->upload_index = upload ? if_nametoindex(upload) : backend->wan_index;
        backend->upload_ingress = upload != NULL;
        backend->download_egress = download != NULL;
        backend->download_index = download ? if_nametoindex(download) : backend->wan_index;
        if (!backend->wan_index || !backend->upload_index || !backend->download_index)
            return false;
        snprintf(backend->wan, sizeof(backend->wan), "%s", wan);
        snprintf(backend->upload, sizeof(backend->upload), "%s", upload ? upload : wan);
        snprintf(backend->download, sizeof(backend->download), "%s", download ? download : wan);
        backend->upload_l3 = is_l3_device(backend->upload);
        backend->download_l3 = is_l3_device(backend->download);
    }
    return true;
}

/* Select the compiled variant before load, leaving no packet-time mode check. */
static struct bpf_program *select_marker(struct tc_backend *backend, const char *normal,
                                         const char *mirror, const char *strict, bool needed)
{
    struct bpf_program *plain = bpf_object__find_program_by_name(backend->object, normal);
    struct bpf_program *mir = mirror ? bpf_object__find_program_by_name(backend->object, mirror) : NULL;
    struct bpf_program *wash = bpf_object__find_program_by_name(backend->object, strict);
    const bool use_wash = backend->strict_wash;
    const bool use_mirror = !use_wash && backend->dscp_mirror && mir != NULL;
    if (plain)
        bpf_program__set_autoload(plain, needed && !use_wash && !use_mirror);
    if (mir)
        bpf_program__set_autoload(mir, needed && use_mirror);
    if (wash)
        bpf_program__set_autoload(wash, needed && use_wash);
    return use_wash ? wash : (use_mirror ? mir : plain);
}

static struct bpf_map *inspect_object(struct tc_backend *backend, const char *path, bool enhanced)
{
    backend->object = bpf_object__open_file(path, NULL);
    long error = libbpf_get_error(backend->object);
    if (!backend->object || error) {
        backend->object = NULL;
        errno = error ? (int)-error : (errno ? errno : EINVAL);
        return NULL;
    }
    backend->legacy = select_marker(backend, "fpe_mark", NULL, "fpe_wash", !backend->hook_count);
    backend->legacy_l3 = select_marker(backend, "fpe_mark_l3", NULL, "fpe_wash_l3", !backend->hook_count);
    backend->lan_marker = select_marker(backend, "fpe_mark_lan", "fpe_mirror_lan", "fpe_wash_lan", backend->hook_count);
    backend->lan_l3_marker = select_marker(backend, "fpe_mark_lan_l3", "fpe_mirror_lan_l3", "fpe_wash_lan_l3", backend->hook_count);
    backend->wan_marker = select_marker(backend, "fpe_mark_wan", "fpe_mirror_wan", "fpe_wash_wan", backend->hook_count);
    backend->wan_l3_marker = select_marker(backend, "fpe_mark_wan_l3", "fpe_mirror_wan_l3", "fpe_wash_wan_l3", backend->hook_count);
    struct bpf_map *map = bpf_object__find_map_by_name(backend->object, "decisions");
    if (!map || (backend->hook_count
                     ? (!backend->lan_marker || !backend->lan_l3_marker || !backend->wan_marker || !backend->wan_l3_marker)
                     : (!backend->legacy || !backend->legacy_l3)) ||
        bpf_map__key_size(map) != sizeof(struct flow_key) ||
        bpf_map__value_size(map) != (enhanced ? sizeof(struct ct_decision) : sizeof(struct decision))) {
        errno = EINVAL;
        return NULL;
    }
    return map;
}

static const char *early_gate(const struct tc_backend *backend, const struct tc_early *early)
{
    if (!early || !early->object)
        return "disabled";
    if (!backend->hook_count || early->zone || !early->lan_capture)
        return "unsupported_topology";
    if (!early->caps->btf_vmlinux || !early->caps->btf_nf_conntrack || !early->caps->kallsyms_available)
        return "missing_capability";
    return NULL;
}

int tc_backend_check(const char *path, const char *wan, const struct tc_interfaces *interfaces,
                     const char *download)
{
    struct tc_backend backend = {
        .strict_wash = interfaces->strict_wash,
        .dscp_mirror = interfaces->dscp_mirror && !interfaces->strict_wash,
    };
    bool require_all = interfaces->wan_count <= 1 && interfaces->upload_count <= 1;
    if (!configure_hooks(&backend, wan, interfaces, download, require_all)) {
        fputs("Invalid or missing native TC BPF interface assignment\n", stderr);
        return -1;
    }
    /* OpenWrt checks a replacement before stopping the current writer. */
    const struct tc_early *early = interfaces->early;
    if (!early_gate(&backend, early)) {
        struct early_table table;
        if (early_compile(early->policy, early->capture_mac, &table)) {
            fprintf(stderr, "Cannot compile early IPv4/IPv6 generation (limit %d rules counting each family separately)\n", early_limit);
            return -1;
        }
    }
    struct bpf_map *map = inspect_object(&backend, path, false);
    if (!map)
        perror(path);
    bpf_object__close(backend.object);
    return map ? 0 : -1;
}

static int load_marker(struct tc_backend *backend, const char *path, unsigned capacity, bool enhanced)
{
    struct bpf_map *map = inspect_object(backend, path, enhanced);
    if (!map)
        return -1;
    int result = bpf_map__set_max_entries(map, capacity * max_keys);
    if (!result && enhanced && !backend->dscp_mirror) {
        struct bpf_map *mirror = bpf_object__find_map_by_name(backend->object, "mirror_marks");
        if (mirror)
            result = bpf_map__set_autocreate(mirror, false);
    }
    if (!result)
        result = bpf_object__load(backend->object);
    if (result) {
        errno = -result;
        return -1;
    }
    backend->map = bpf_map__fd(map);
    return 0;
}

static int publish(struct tc_backend *backend, const struct early_table *table)
{
    if (backend->generation < 0 || early_publish(backend->generation, table))
        return -1;
    backend->early_count = table->count;
    return 0;
}

int tc_backend_publish(struct tc_backend *backend, const struct policy *policy,
                       const unsigned char *capture_mac)
{
    struct early_table table;
    if (early_compile(policy, capture_mac, &table))
        return -1;
    return publish(backend, &table);
}

/* No link exists until the selected object and initial generation are ready. */
static const char *try_early(struct tc_backend *backend, struct tc_early *early, unsigned capacity)
{
    const char *reason = early_gate(backend, early);
    if (reason)
        return reason;
    struct early_table table;
    if (early_compile(early->policy, early->capture_mac, &table))
        return "compile_failed";
    if (!table.count && !backend->dscp_mirror)
        return "no_eligible_rules";
    if (load_marker(backend, early->object, capacity, true))
        return "load_failed";
    backend->generation = bpf_object__find_map_fd_by_name(backend->object, "early_active");
    if (table.count && publish(backend, &table))
        return "publication_failed";
    return NULL;
}

struct tc_backend *tc_backend_open(const char *object, const char *wan, const struct tc_interfaces *interfaces,
                                   const char *download, unsigned int capacity, bool require_all)
{
    struct tc_backend *backend = calloc(1, sizeof(*backend));
    if (!backend)
        return NULL;
    backend->uplink = backend->downlink = -1;
    backend->packet_map = backend->mirror_map = -1;
    backend->strict_wash = interfaces->strict_wash;
    backend->dscp_mirror = interfaces->dscp_mirror && !interfaces->strict_wash;

    int result;
    if (!configure_hooks(backend, wan, interfaces, download, require_all))
        goto invalid;
    backend->generation = -1;
    backend->early_reason = try_early(backend, interfaces->early, capacity);
    if (interfaces->early)
        interfaces->early->active = !backend->early_reason;
    if (!backend->early_reason && backend->dscp_mirror)
        backend->mirror_map = bpf_object__find_map_fd_by_name(backend->object, "mirror_marks");
    if (backend->early_reason) {
        if (interfaces->early && interfaces->early->object)
            fprintf(stderr, "FPE using stock TC marker (%s)\n", backend->early_reason);
        bpf_object__close(backend->object);
        backend->object = NULL;
        backend->generation = -1;
        if (load_marker(backend, object, capacity, false))
            goto fail;
        const struct tc_early *early = interfaces->early;
        if (early && early->policy && backend->hook_count && !early->zone && early->lan_capture) {
            backend->generation = bpf_object__find_map_fd_by_name(backend->object, "early_active");
            struct early_table table;
            if (backend->generation >= 0 && !early_compile(early->policy, early->capture_mac, &table) && table.count) {
                if (publish(backend, &table)) {
                    fprintf(stderr, "FPE stock LAN early marking unavailable; continuing with decisions map only\n");
                    backend->generation = -1;
                }
            }
        }
    }
    struct bpf_map *packets = bpf_object__find_map_by_name(backend->object, "counters");
    if (packets && bpf_map__type(packets) == BPF_MAP_TYPE_PERCPU_ARRAY &&
        bpf_map__key_size(packets) == sizeof(uint32_t) &&
        bpf_map__value_size(packets) == sizeof(uint64_t) &&
        bpf_map__max_entries(packets) == fpe_counter_count)
        backend->packet_map = bpf_map__fd(packets);
    if (backend->hook_count) {
        backend->lan_program = bpf_program__fd(backend->lan_marker);
        backend->lan_l3_program = backend->lan_l3_marker ? bpf_program__fd(backend->lan_l3_marker) : -1;
        backend->wan_program = bpf_program__fd(backend->wan_marker);
        backend->wan_l3_program = backend->wan_l3_marker ? bpf_program__fd(backend->wan_l3_marker) : -1;
        sync_ingress(backend);
        unsigned int lan_attached = 0, wan_attached = 0;
        int first_error = 0;
        for (unsigned int i = 0; i < backend->hook_count; ++i) {
            if (backend->hooks[i].link >= 0) {
                if (backend->hooks[i].lan)
                    ++lan_attached;
                else
                    ++wan_attached;
            } else {
                if (!first_error)
                    first_error = backend->hooks[i].error ? backend->hooks[i].error : ENODEV;
                if (require_all) {
                    errno = first_error;
                    goto fail;
                }
            }
        }
        if (!lan_attached || !wan_attached) {
            errno = first_error ? first_error : ENODEV;
            goto fail;
        }
        return backend;
    }
    int up_fd = bpf_program__fd(backend->upload_l3 && backend->legacy_l3 ? backend->legacy_l3 : backend->legacy);
    enum bpf_attach_type up_hook = (enum bpf_attach_type)(backend->upload_ingress ? tcx_ingress : tcx_egress);
    backend->uplink = bpf_link_create(up_fd, (int)backend->upload_index, up_hook, NULL);
    if (backend->uplink < 0)
        goto fail;
    int down_fd = bpf_program__fd(backend->download_l3 && backend->legacy_l3 ? backend->legacy_l3 : backend->legacy);
    enum bpf_attach_type down_hook = (enum bpf_attach_type)(backend->download_egress ? tcx_egress : tcx_ingress);
    backend->downlink = bpf_link_create(down_fd, (int)backend->download_index, down_hook, NULL);
    if (backend->downlink < 0)
        goto fail;
    fprintf(stderr, "FPE TC BPF attached: upload %s %s%s, download %s %s%s\n",
            backend->upload, backend->upload_ingress ? "ingress" : "egress", backend->upload_l3 ? " (L3)" : "",
            backend->download, backend->download_egress ? "egress" : "ingress", backend->download_l3 ? " (L3)" : "");
    return backend;

invalid:
    errno = EINVAL;
fail:
    result = errno ? errno : EINVAL;
    tc_backend_close(backend);
    errno = result;
    return NULL;
}

void tc_backend_close(struct tc_backend *backend)
{
    if (!backend)
        return;
    if (backend->uplink >= 0)
        close(backend->uplink);
    if (backend->downlink >= 0)
        close(backend->downlink);
    for (unsigned int i = 0; i < backend->hook_count; ++i)
        if (backend->hooks[i].link >= 0)
            close(backend->hooks[i].link);
    bpf_object__close(backend->object);
    free(backend);
}

bool tc_backend_ready(struct tc_backend *backend)
{
    if (backend->hook_count) {
        sync_ingress(backend);
        return true;
    }
    return if_nametoindex(backend->wan) == backend->wan_index &&
           if_nametoindex(backend->upload) == backend->upload_index &&
           if_nametoindex(backend->download) == backend->download_index &&
           is_l3_device(backend->upload) == backend->upload_l3 &&
           is_l3_device(backend->download) == backend->download_l3;
}

static bool report_hook(struct json_object *hooks, const char *device, bool upload, bool ingress,
                        unsigned int index, int link, int error)
{
    const bool attached = index && link >= 0;
    struct json_object *hook = json_object_new_object();
    json_object_object_add(hook, "device", json_object_new_string(device));
    json_object_object_add(hook, "direction", json_object_new_string(upload ? "upload" : "download"));
    json_object_object_add(hook, "hook", json_object_new_string(ingress ? "ingress" : "egress"));
    json_object_object_add(hook, "state",
                           json_object_new_string(attached ? "attached" : index ? "failed" : "missing"));
    if (error)
        json_object_object_add(hook, "error", json_object_new_string(strerror(error)));
    json_object_array_add(hooks, hook);
    return attached;
}

static struct json_object *packet_metrics(int map)
{
    static const char *const names[fpe_counter_count] = {
        [fpe_unmatched] = "map_misses", [fpe_expired] = "expired",
        [fpe_observed] = "observed", [fpe_marked] = "rewritten",
        [fpe_unchanged] = "unchanged", [fpe_write_error] = "rewrite_failures",
        [fpe_parser_skip] = "parser_skips", [fpe_preserved] = "preserved", [fpe_washed] = "washed",
        [fpe_mirrored] = "mirrored",
    };
    if (map < 0)
        return NULL;
    int cpus = libbpf_num_possible_cpus();
    uint64_t *values = cpus > 0 ? calloc((size_t)cpus, sizeof(*values)) : NULL;
    if (!values)
        return NULL;
    struct json_object *packets = json_object_new_object();
    for (uint32_t key = 0; key < fpe_counter_count; ++key) {
        if (bpf_map_lookup_elem(map, &key, values)) {
            json_object_put(packets);
            packets = NULL;
            break;
        }
        uint64_t sum = 0;
        for (int cpu = 0; cpu < cpus; ++cpu)
            sum += values[cpu];
        json_object_object_add(packets, names[key], json_object_new_uint64(sum));
    }
    free(values);
    return packets;
}

struct json_object *tc_backend_metrics(const struct tc_backend *backend, bool detailed)
{
    struct json_object *metrics = json_object_new_object();
    struct json_object *hooks = json_object_new_array();
    unsigned int attached = 0;
    if (backend->hook_count) {
        for (unsigned int i = 0; i < backend->hook_count; ++i) {
            const struct ingress_hook *hook = &backend->hooks[i];
            attached += report_hook(hooks, hook->name, hook->lan, true, hook->index, hook->link, hook->error);
        }
    } else {
        attached += report_hook(hooks, backend->upload, true, backend->upload_ingress,
                                backend->upload_index, backend->uplink, 0);
        attached += report_hook(hooks, backend->download, false, !backend->download_egress,
                                backend->download_index, backend->downlink, 0);
    }
    json_object_object_add(metrics, "marking_mode", json_object_new_string(backend->early_reason ? "stock" : "early"));
    json_object_object_add(metrics, "strict_wash", json_object_new_boolean(backend->strict_wash));
    json_object_object_add(metrics, "dscp_mirror", json_object_new_boolean(backend->dscp_mirror));
    json_object_object_add(metrics, "early_rules", json_object_new_int(backend->early_count));
    if (backend->early_reason)
        json_object_object_add(metrics, "early_reason", json_object_new_string(backend->early_reason));
    json_object_object_add(metrics, "hooks", hooks);
    json_object_object_add(metrics, "attached", json_object_new_int(attached));
    json_object_object_add(metrics, "requested", json_object_new_int(json_object_array_length(hooks)));
    if (detailed)
        json_object_object_add(metrics, "packets", packet_metrics(backend->packet_map));
    return metrics;
}

static struct flow_key key_for(const struct flow_tuple *tuple, unsigned int index, bool reverse)
{
    struct flow_key key = {
        .ifindex = index, .family = tuple->family == AF_INET6 ? 6 : 4, .protocol = tuple->protocol
    };
    uint16_t ports[2] = {htons(reverse ? tuple->dst_port : tuple->src_port),
                         htons(reverse ? tuple->src_port : tuple->dst_port)};
    memcpy(key.ports, ports, sizeof(ports));
    memcpy(key.source, reverse ? tuple->dst : tuple->src, sizeof(key.source));
    memcpy(key.destination, reverse ? tuple->src : tuple->dst, sizeof(key.destination));
    return key;
}

static unsigned int wire_keys(const struct tc_backend *backend, const struct conntrack_result *ct,
                              struct flow_key *keys)
{
    if (ct->source_nat && ct->destination_nat)
        return 0; /* Double NAT needs WAN-side direction information. */
    if (ct->destination_nat) {
        keys[0] = key_for(backend->upload_ingress ? &ct->response : &ct->original,
                          backend->upload_index, !backend->upload_ingress);
        keys[1] = key_for(&ct->original, backend->download_index, false);
        return 2;
    }
    keys[0] = key_for(backend->upload_ingress ? &ct->original : &ct->response,
                      backend->upload_index, !backend->upload_ingress);
    keys[1] = key_for(&ct->response, backend->download_index, false);
    if (ct->source_nat || backend->upload_index == backend->download_index)
        return 2;
    /* An untranslated connection may be initiated from either side. */
    keys[2] = key_for(&ct->response, backend->upload_index, false);
    keys[3] = key_for(&ct->response, backend->download_index, true);
    return 4;
}

/* wire_keys emits LAN/WAN pairs. For DNAT and the second untranslated
 * pair, the LAN packet is the reply instead of the original. */
static struct ct_binding binding_for(const struct conntrack_result *ct,
                                     const struct flow_key *keys, unsigned i)
{
    const struct flow_key *other = &keys[i ^ 1];
    bool wan = keys[i].ifindex == FPE_WAN_SCOPE;
    struct ct_binding binding = {
        .reply = wan != (ct->destination_nat || i >= 2),
        .nat = ct->source_nat || ct->destination_nat
    };
    memcpy(binding.address, wan ? other->source : other->destination, sizeof(binding.address));
    memcpy(&binding.port, other->ports + (wan ? 0 : 2), sizeof(binding.port));
    return binding;
}

static int owned_decision(struct tc_backend *backend, const struct conntrack_result *ct,
                          const struct flow_key *keys, unsigned i, struct ct_decision *previous)
{
    if (bpf_map_lookup_elem(backend->map, &keys[i], previous))
        return errno == ENOENT ? 0 : -1;
    if (previous->action.connection_id != ct->id)
        return 0;
    if (!backend->early_reason) {
        struct ct_binding binding = binding_for(ct, keys, i);
        if (memcmp(&previous->binding, &binding, sizeof(binding)))
            return 0;
    }
    return 1;
}

static int remove_decision(struct tc_backend *backend, const struct conntrack_result *ct,
                           const struct flow_key *keys, unsigned i)
{
    struct ct_decision previous;
    int owned = owned_decision(backend, ct, keys, i, &previous);
    if (owned <= 0)
        return owned;
    return bpf_map_delete_elem(backend->map, &keys[i]) && errno != ENOENT ? -1 : 0;
}

static bool key_is_reply(const struct conntrack_result *ct, unsigned int i)
{
    return ct->destination_nat ? i == 0 : (i == 1 || i == 2);
}

static void clear_mirror_mark(struct tc_backend *backend, const struct conntrack_result *ct,
                              bool match_binding)
{
    if (!backend || backend->mirror_map < 0 || !ct || !ct->original.family ||
        (ct->source_nat && ct->destination_nat))
        return;
    struct flow_key mkey = key_for(&ct->original, FPE_LAN_SCOPE, false);
    if (!match_binding) {
        (void)bpf_map_delete_elem(backend->mirror_map, &mkey);
        return;
    }
    struct mirror_entry existing;
    if (bpf_map_lookup_elem(backend->mirror_map, &mkey, &existing))
        return;
    uint8_t nat = ct->source_nat ? 1 : (ct->destination_nat ? 2 : 0);
    if (existing.binding.nat != nat)
        return;
    if (nat) {
        size_t addr_len = ct->original.family == AF_INET6 ? 16 : 4;
        const uint8_t *addr = nat == 1 ? ct->response.dst : ct->response.src;
        uint16_t port = htons(nat == 1 ? ct->response.dst_port : ct->response.src_port);
        if (existing.binding.port != port || memcmp(existing.binding.address, addr, addr_len))
            return;
    }
    (void)bpf_map_delete_elem(backend->mirror_map, &mkey);
}

void tc_backend_forget_mirror(struct tc_backend *backend, const struct conntrack_result *ct)
{
    clear_mirror_mark(backend, ct, true);
}

int tc_backend_write(struct tc_backend *backend, const struct conntrack_result *ct,
                     uint64_t expires_ns, unsigned int dscp, uint64_t preserve)
{
    struct flow_key keys[max_keys];
    unsigned int count = wire_keys(backend, ct, keys);
    if (!count) {
        errno = EOPNOTSUPP;
        return -1;
    }
    const bool mirrored = (dscp & tc_mirror_flag) != 0;
    const bool mirror_from_reply = mirrored && (dscp & tc_mirror_reply_flag) != 0;
    const unsigned int raw_dscp = mirrored ? (dscp & 63u) : dscp;
    /* Stock maps copy only the action prefix. One serial per enhanced
     * publication pairs the keys even when a numeric conntrack ID repeats. */
    struct ct_decision decision = { .action = {
        .expires_ns = expires_ns, .connection_id = ct->id, .observe = raw_dscp == tc_observe,
        .dscp = raw_dscp == tc_observe ? 0 : raw_dscp, .mirrored = mirrored
    }};
    if (expires_ns && !backend->early_reason)
        decision.publication = ++backend->publication;
    for (unsigned int i = 0; i < count; ++i) {
        if (decision.publication)
            decision.binding = binding_for(ct, keys, i);
        /* Enhanced mirrors need both keys under one publication so an observed
         * CT gap on the source also retires the opposite action. Preserve every
         * source codepoint. Stock has no CT validation and needs no source key. */
        const bool source = mirrored && key_is_reply(ct, i) == mirror_from_reply;
        decision.action.preserve = source ? UINT64_MAX : preserve;
        const bool install = expires_ns && (!source || decision.publication);
        int rc = install ? bpf_map_update_elem(backend->map, &keys[i], &decision, BPF_ANY)
                         : remove_decision(backend, ct, keys, i);
        if (!rc)
            continue;
        int error = errno;
        /* Fail open instead of leaving half of a verdict installed. */
        for (unsigned int j = 0; j < count; ++j)
            (void)remove_decision(backend, ct, keys, j);
        errno = error;
        return -1;
    }
    clear_mirror_mark(backend, ct, !expires_ns);
    return 0;
}

int tc_backend_retain(struct tc_backend *backend, const struct conntrack_result *ct,
                      uint64_t expires_ns)
{
    struct flow_key keys[max_keys];
    unsigned int count = wire_keys(backend, ct, keys);
    clear_mirror_mark(backend, ct, true);
    /* After NAT teardown only the original LAN ingress key of SNAT still
     * identifies the original client. A translated port can be reassigned. */
    unsigned int keep = ct->destination_nat ? 0 :
        ct->source_nat ? (unsigned int)backend->upload_ingress : count;
    /* At grace expiry or supersession, DESTROY already removed the other
     * keys. In particular, a translated WAN tuple may now belong to a peer. */
    if (!expires_ns) {
        count = keep;
        keep = 0;
    }
    int retained = 0;
    uint64_t publication = keep && !backend->early_reason ? ++backend->publication : 0;
    for (unsigned int i = 0; i < count; ++i) {
        struct ct_decision previous;
        int owned = owned_decision(backend, ct, keys, i, &previous);
        if (owned < 0)
            goto fail;
        if (!owned)
            continue;
        if (i < keep) {
            previous.action.expires_ns = expires_ns;
            previous.action.grace = 1;
            /* A late DESTROY can still authorize deliberate retention after
             * the live publication has been retired on the packet path. */
            if (!backend->early_reason)
                previous.publication = publication;
            if (bpf_map_update_elem(backend->map, &keys[i], &previous, BPF_EXIST))
                goto fail;
            retained = 1;
        } else if (bpf_map_delete_elem(backend->map, &keys[i]) && errno != ENOENT) {
            goto fail;
        }
    }
    return retained;

fail:;
    int error = errno;
    for (unsigned int i = 0; i < count; ++i)
        (void)remove_decision(backend, ct, keys, i);
    errno = error;
    return -1;
}

#else
struct json_object *tc_backend_metrics(const struct tc_backend *backend, bool detailed)
{
    (void)backend;
    (void)detailed;
    return 0;
}
int tc_backend_check(const char *object, const char *wan, const struct tc_interfaces *interfaces,
                     const char *download)
{
    (void)object; (void)wan; (void)interfaces; (void)download;
    errno = ENOTSUP;
    return -1;
}

struct tc_backend *tc_backend_open(const char *object, const char *wan, const struct tc_interfaces *interfaces,
                                   const char *download,
                                   unsigned int capacity, bool require_all)
{
    (void)object; (void)wan; (void)interfaces; (void)download; (void)capacity; (void)require_all;
    errno = ENOTSUP;
    return 0;
}
int tc_backend_publish(struct tc_backend *backend, const struct policy *policy,
                       const unsigned char *capture_mac)
{
    (void)backend; (void)policy; (void)capture_mac;
    errno = ENOTSUP;
    return -1;
}
void tc_backend_close(struct tc_backend *backend) { (void)backend; }
bool tc_backend_ready(struct tc_backend *backend) { (void)backend; return false; }
int tc_backend_write(struct tc_backend *backend, const struct conntrack_result *ct,
                     uint64_t expires_ns, unsigned int dscp, uint64_t preserve)
{
    (void)backend; (void)ct; (void)expires_ns; (void)dscp; (void)preserve;
    errno = ENOTSUP;
    return -1;
}
int tc_backend_retain(struct tc_backend *backend, const struct conntrack_result *ct,
                      uint64_t expires_ns)
{
    (void)backend; (void)ct; (void)expires_ns;
    errno = ENOTSUP;
    return -1;
}
void tc_backend_forget_mirror(struct tc_backend *backend, const struct conntrack_result *ct)
{
    (void)backend; (void)ct;
}
#endif
