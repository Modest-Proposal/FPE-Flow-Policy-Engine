// SPDX-License-Identifier: Apache-2.0
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { store } from '/usr/share/ucode/fpe/evidence.uc';
import { nativeStore } from '/usr/share/ucode/fpe/native-evidence.uc';
import { nativePage, nativeDetail } from '/usr/share/ucode/fpe/native-flows.uc';
import { snapshot as queueStats } from '/usr/share/ucode/fpe/queue-stats.uc';
import { controls } from '/usr/share/ucode/fpe/performance.uc';

import { interfaceName, nativeProfilePath, nativeProfileReadback, prepareNativeProfile, readNativeProfile } from '/usr/share/ucode/fpe/ndpi-profile.uc';

const policyFile = '/etc/fpe/policy.json';
const services = ['fpe'];
const legacyEvidence = store('/var/run/fpe-live/evidence');
const nativeEvidence = nativeStore('/var/run/fpe-native/evidence');
const signatures = {
    flows: { feed: '', watch: true, native_cursor: '', native_projection: true }, policy: {}, settings: {}, metrics: {}, versions: {}, queue_stats: {},
    inspect_flow: { feed: '', native_key: {} }, vendors: { macs: [] },
    evidence_status: {}, evidence_control: { action: '', id: '', mode: '', device: '', minutes: 0, mib: 0, source: '', segment: 0 },
    evidence_chunk: { id: '', offset: 0, segment: 0, source: '' },
    performance_status: {}, performance_control: { action: '', mode: '', seconds: 0, id: '' },
    performance_report: { id: '' },
    layout_defaults: {}, save_layout_default: { page: '', layout: '' },
    save_policy: { policy: '', revision: '' },
    save_settings: { component: '', values: {} },
    service: { name: '', action: '' }
};

const layoutDirectory = '/etc/fpe/luci-defaults';
const layoutPages = ['live', 'rules', 'device', 'review', 'settings', 'help'];
const layoutLimit = 16384;

function layoutDefaults() {
    const pages = {};
    for (let page in layoutPages) {
        const data = fs.readfile(layoutDirectory + '/' + page + '.json', layoutLimit + 1);
        if (!data || length(data) > layoutLimit)
            continue;
        try {
            const layout = json(data);
            if (type(layout) == 'object')
                pages[page] = layout;
        } catch (e) {}
    }
    return { pages };
}

function saveLayoutDefault(args) {
    if (index(layoutPages, args.page) < 0 || type(args.layout) != 'string' ||
        !length(args.layout) || length(args.layout) > layoutLimit)
        return { error: 'Invalid page or layout. Layouts support up to 16 KiB.' };

    let layout;
    try { layout = json(args.layout); } catch (e) {}
    if (type(layout) != 'object')
        return { error: 'Expected a JSON object for the page layout.' };

    fs.mkdir('/etc/fpe', 0700);
    fs.mkdir(layoutDirectory, 0700);
    const path = layoutDirectory + '/' + args.page + '.json';
    const pending = path + '.next';
    if (fs.writefile(pending, args.layout) != length(args.layout) ||
        !fs.rename(pending, path)) {
        fs.unlink(pending);
        return { error: 'Could not save page defaults on the router.' };
    }
    return { layout };
}

function run(command) {
    return system(['/bin/sh', '-c', 'exec "$@" >/dev/null 2>&1', 'fpe-rpc', ...command], 20000) === 0;
}

function init(name, action) {
    return run(['/etc/init.d/' + name, action]);
}

function serviceState(name) {
    const installed = !!fs.access('/etc/init.d/' + name, 'x');
    return { installed, running: installed && init(name, 'running'), boot: installed && init(name, 'enabled') };
}

function statPolicy() {
    const uci = cursor();
    const selected = uci.get('fpe', 'main', 'policy') || '';
    const inline = !selected && (uci.get('fpe', 'main', 'application') || uci.get('fpe', 'main', 'category'));
    return { external: (!!selected && selected != policyFile) || !!inline,
        available: !!fs.stat(policyFile), path: selected };
}

function getPolicy() {
    const state = statPolicy();
    if (state.external)
        return { error: 'FPE uses a custom policy path or inline rule. Move that policy to /etc/fpe/policy.json to manage it here.' };
    const current = state.available ? fs.readfile(policyFile, 65537) : '{"rules":[]}';
    if (current == null || length(current) > 65536)
        return { error: 'Could not read the saved policy.' };
    return { policy: current, revision: current };
}

function savePolicy(args) {
    const current = getPolicy();
    if (current.error)
        return current;
    if (args.revision !== current.revision)
        return { error: 'The router policy changed. Reload Rules before saving.' };
    if (type(args.policy) != 'string' || !length(args.policy) || length(args.policy) > 65536)
        return { error: 'The policy must be between 1 and 65536 bytes.' };

    fs.mkdir('/etc/fpe', 0700);
    const pending = policyFile + '.next';
    if (fs.writefile(pending, args.policy) != length(args.policy) ||
        !run(['/usr/sbin/fped', '--check-policy', pending])) {
        fs.unlink(pending);
        return { error: 'FPE rejected the policy. Check for duplicate names, empty conditions or excessive nesting.' };
    }
    const previous = json(current.policy), next = json(args.policy);
    const hasPriority = document => length(document.rules) && document.rules[0].priority != null;
    const backup = policyFile + '.pre-priority';
    if (!hasPriority(previous) && hasPriority(next) && !fs.stat(backup) &&
        fs.writefile(backup, current.policy) != length(current.policy)) {
        fs.unlink(pending);
        fs.unlink(backup);
        return { error: 'Could not back up the policy before adding priorities.' };
    }
    if (!fs.rename(pending, policyFile)) {
        fs.unlink(pending);
        return { error: 'Could not save the policy.' };
    }

    const uci = cursor();
    if (!uci.get('fpe', 'main', 'policy') &&
        (!uci.set('fpe', 'main', 'policy', policyFile) || !uci.commit('fpe')))
        return { error: 'Policy saved, but FPE could not select it.' };
    const update = serviceState('fpe').running;
    return { revision: args.policy, applied: update && init('fpe', 'reload'), running: update };
}

const defaults = {
    fpe: { enabled: '0', wan: '', zone: '0', flow_limit: '8192', mark_ttl: '300', retention: '1', retention_seconds: '15' }
};
const numericLimits = {
    zone: [0, 65535], flow_limit: [1, 65536], mark_ttl: [1, 3600], retention_seconds: [1, 3600]
};

function interfaceList(value) {
    return type(value) == 'array' ? value : value ? [value] : [];
}

function tcDevice(name) {
    return type(name) == 'string' && match(name, /^[a-zA-Z0-9_.-]{1,15}$/) &&
        name != '.' && name != '..';
}

function tcDeviceType(name) {
    return trim(fs.readfile('/sys/class/net/' + name + '/type', 16) ?? '');
}

function markingInterfaces(uci, config) {
    const groups = { lan: {}, wan: {} }, roles = { lan: 'lan', wan: 'wan', wan6: 'wan' };
    const describe = (device, network) => {
        const master = fs.readlink('/sys/class/net/' + device + '/master');
        return { name: device, network, master: master ? pop(split(master, '/')) : '' };
    };
    const add = (role, device, network) => {
        if (!tcDevice(device))
            return;
        const kind = tcDeviceType(device);
        const allowed = role == 'wan' ? (!kind || kind == '1' || kind == '512' || kind == '65534') : (!kind || kind == '1');
        if (allowed)
            groups[role][device] ??= describe(device, network);
    };

    uci.foreach('firewall', 'zone', zone => {
        const role = zone.name == 'lan' ? 'lan' :
            (match(zone.name ?? '', /^wan/) || zone.masq == '1' ? 'wan' : '');
        if (role)
            for (let name in interfaceList(zone.network))
                roles[name] = role;
    });
    const pipe = fs.popen('ubus call network.interface dump 2>/dev/null', 'r');
    let interfaces = [];
    if (pipe) {
        const raw = pipe.read('all');
        if (pipe.close() == 0 && raw) {
            try { interfaces = json(raw).interface ?? []; } catch (e) {}
        }
    }
    for (let iface in interfaces) {
        const role = roles[iface.interface] ||
            (filter(iface.route ?? [], route => route.mask == 0 &&
                (route.target == '0.0.0.0' || route.target == '::'))[0] ? 'wan' : '');
        if (role)
            add(role, iface.l3_device ?? iface.device, iface.interface);
    }
    for (let name, role in roles)
        add(role, uci.get('network', name, 'device'), name);
    if (!config.tc_download)
        add('wan', config.wan, 'wan');
    for (let device in config.tc_upload)
        add('lan', device, '');
    for (let device in config.tc_wan)
        add('wan', device, '');
    for (let role in ['lan', 'wan']) {
        for (let device, item in groups[role]) {
            const members = fs.lsdir('/sys/class/net/' + device + '/brif') ?? [];
            for (let member in members)
                add(role, member, item.network);
        }
    }
    for (let device in keys(groups.wan)) {
        // Saved upload ports override inferred routes, but never an explicit WAN.
        if (groups.lan[device] && index(config.tc_upload, device) >= 0 &&
            index(config.tc_wan, device) < 0 && device != config.wan)
            delete groups.wan[device];
        else
            delete groups.lan[device];
    }
    const unassigned = [];
    for (let device in sort(fs.lsdir('/sys/class/net') ?? [])) {
        if (!tcDevice(device) || groups.lan[device] || groups.wan[device])
            continue;
        const kind = tcDeviceType(device);
        if (kind == '1')
            push(unassigned, describe(device, ''));
        else if (kind == '512' || kind == '65534')
            groups.wan[device] = describe(device, '');
    }
    return { lan: map(keys(groups.lan), key => groups.lan[key]), wan: map(keys(groups.wan), key => groups.wan[key]), unassigned };
}

function suggestedInterfaces(marking) {
    if (!marking)
        return { lan: [], wan: [] };
    const presentTop = items => filter(items ?? [], item => !item.master && !!fs.stat('/sys/class/net/' + item.name));
    const lanTop = presentTop(marking.lan);
    const lanBridge = filter(lanTop, item => !!fs.stat('/sys/class/net/' + item.name + '/bridge'))[0];
    const lan = lanBridge ? [lanBridge.name] : (length(lanTop) ? [lanTop[0].name] : []);
    const wanPresent = filter(presentTop(marking.wan), item => index(lan, item.name) < 0);
    const namedWan = filter(wanPresent, item => !!item.network);
    const wanPool = length(namedWan) ? namedWan : wanPresent;
    const pppNetworks = {};
    for (let item in wanPool)
        if (item.network && tcDeviceType(item.name) == '512')
            pppNetworks[item.network] = true;
    const wanFiltered = filter(wanPool, item => !(item.network && pppNetworks[item.network] && tcDeviceType(item.name) != '512'));
    const wan = slice(map(wanFiltered, item => item.name), 0, 8);
    return { lan, wan };
}

function captureInterfaces(uci, selected) {
    // Reuse network discovery, without borrowing saved writer roles or writer attachment limits.
    const options = markingInterfaces(uci, { tc_upload: [], tc_wan: [], tc_download: 'capture' });
    for (let role in ['lan', 'wan', 'unassigned'])
        options[role] = map(filter(options[role], device => {
            const kind = tcDeviceType(device.name);
            return !kind || kind == '1';
        }), device => ({ ...device,
            present: !!fs.stat('/sys/class/net/' + device.name),
            bridge: !!fs.stat('/sys/class/net/' + device.name + '/bridge') }));
    const lanBridge = filter(options.lan, device => device.bridge && device.present)[0]?.name;
    return { options, selected, defaultDevice: lanBridge || 'br-lan',
        selectedPresent: interfaceName(selected) && !!fs.stat('/sys/class/net/' + selected) };
}

function componentVersions() {
    const packages = ['fpe', 'luci-app-fpe'];
    const versions = {};
    const sources = {};
    const installed = fs.open('/lib/apk/db/installed', 'r');
    if (installed) {
        let name = '', version = '';
        while (true) {
            const line = installed.read('line');
            const field = trim(line ?? '');
            if (!field) {
                if (version && index(packages, name) >= 0) {
                    versions[name] = replace(version, /-r1$/, '');
                    sources[name] = 'apk_installed';
                }
                name = '';
                version = '';
                if (!line)
                    break;
            } else if (substr(field, 0, 2) == 'P:') {
                name = substr(field, 2);
            } else if (substr(field, 0, 2) == 'V:') {
                version = substr(field, 2);
            }
        }
        installed.close();
    }
    return { versions, sources };
}

const nativeStatus = '/var/run/fpe-native/enforcement.json';
const legacyStatus = '/var/run/fpe-enforcement.json';
function statusPath() {
    return fs.lstat(nativeStatus) || !fs.lstat(legacyStatus) ? nativeStatus : legacyStatus;
}

function isDemandDrivenStatus(status) {
    return type(status) == 'object' && status.status_protocol === 2 && status.detailed_trigger == 'sigusr1';
}

function procStartTicks(pid) {
    if (type(pid) != 'int' || pid <= 0)
        return null;
    const raw = fs.readfile('/proc/' + pid + '/stat', 1024);
    if (!raw)
        return null;
    const lparen = index(raw, '('), rparen = rindex(raw, ')');
    if (lparen < 0 || rparen <= lparen || substr(raw, lparen + 1, rparen - lparen - 1) != 'fped')
        return null;
    const fields = split(trim(substr(raw, rparen + 2)), / +/);
    if (length(fields) <= 19 || fields[0] == 'Z' || fields[0] == 'X' || !match(fields[19], /^[0-9]+$/))
        return null;
    const ticks = int(fields[19], 10);
    return ticks > 0 ? ticks : null;
}

function liveFpedIdentity(status) {
    if (!isDemandDrivenStatus(status) || type(status.pid) != 'int' || status.pid <= 0 ||
        type(status.pid_start_ticks) != 'int' || status.pid_start_ticks <= 0)
        return false;
    return procStartTicks(status.pid) === status.pid_start_ticks;
}

function sameFpedIdentity(a, b) {
    return isDemandDrivenStatus(a) && isDemandDrivenStatus(b) &&
        a.pid === b.pid && a.pid_start_ticks === b.pid_start_ticks;
}

function parseStatusFile() {
    // Allow the appended per-owner counters for all eight native workers.
    const limit = 32768;
    const path = statusPath();
    if (fs.lstat(path)?.type != 'file')
        return null;
    const data = fs.readfile(path, limit + 1);
    if (data && length(data) <= limit) {
        try {
            const status = json(data);
            if (type(status) == 'object')
                return status;
        } catch (e) {}
    }
    return null;
}

function readStatus() {
    const status = parseStatusFile();
    const now = time();
    if (!status || type(status.updated) != 'int')
        return { available: false };
    if (isDemandDrivenStatus(status))
        return liveFpedIdentity(status) ? { available: true, status } : { available: false };
    return status.updated <= now && status.updated >= now - 8 ? { available: true, status } : { available: false };
}

function readMetrics() {
    const status = parseStatusFile();
    let now = time();
    if (!status || type(status.updated) != 'int')
        return { available: false };
    if (!isDemandDrivenStatus(status))
        return status.updated <= now && status.updated >= now - 8 ? { available: true, status } : { available: false };
    if (!liveFpedIdentity(status))
        return { available: false };
    if (status.detailed === true && status.updated <= now && status.updated >= now - 1)
        return { available: true, status };

    const before = status.updated;
    const wasDetailed = status.detailed === true;
    const beforeStat = fs.stat(statusPath());
    let refreshed = null;
    if (system(['/bin/sh', '-c', 'kill -USR1 "$1" 2>/dev/null', 'fpe-rpc', '' + status.pid], 2000) === 0) {
        for (let attempt = 0; attempt < 16; attempt++) {
            sleep(25);
            const next = parseStatusFile();
            const nextStat = fs.stat(statusPath());
            if (next && sameFpedIdentity(status, next) && next.detailed === true &&
                type(next.updated) == 'int' &&
                (next.updated != before || !wasDetailed ||
                 (beforeStat && nextStat && nextStat.inode != beforeStat.inode))) {
                refreshed = next;
                break;
            }
        }
        now = time();
    }
    if (refreshed && refreshed.updated <= now && refreshed.updated >= now - 8 && liveFpedIdentity(refreshed))
        return { available: true, status: refreshed };
    return { available: false };
}

const nativeDefaults = {
    dpi_source: 'native', native_capture: '', native_capture_side: 'lan',
    native_conntrack_mode: '', early_marking: '0', strict_wash: '0', dscp_mirror: '1', native_workers: '1', native_ring_blocks: '', native_ring_retire_ms: '',
    native_worker_cpus: '', native_writer_cpus: '',
    native_flow_query: '0', native_evidence: '0', native_recent_flows: '256', native_recent_ttl: '300', live_source: 'native'
};
const nativeSocket = '/var/run/fpe-native/flows.sock';
const runtimeLock = '/var/run/fpe-runtime-settings.lock';

function effectiveRingRetireMs(value) {
    return (value == null || value == '') ? '20' : sprintf('%d', int(value, 10));
}

function sysctlState(path) {
    const value = trim(fs.readfile(path, 16) ?? '');
    return value === '1' ? 'enabled' : value === '0' ? 'disabled' : 'unavailable';
}

// Current namespace settings are also needed when the service is stopped.
function conntrackSettings() {
    const timestamp = sysctlState('/proc/sys/net/netfilter/nf_conntrack_timestamp');
    const acct = sysctlState('/proc/sys/net/netfilter/nf_conntrack_acct');
    return {
        conntrack_timestamp_state: timestamp, conntrack_acct_state: acct,
        timestamp_supported: timestamp == 'enabled' && acct == 'enabled'
    };
}

function legacyConfigWarnings(uci) {
    const issues = [];
    const source = uci.get('fpe', 'main', 'dpi_source');
    const backend = uci.get('fpe', 'main', 'backend');
    const wanOwner = uci.get('fpe', 'main', 'wan_owner');
    if (source && source != 'native')
        push(issues, 'Legacy dpi_source "' + source + '" is retired; native libnDPI is required.');
    if (backend && backend != 'tc-bpf')
        push(issues, 'Legacy backend "' + backend + '" is retired; TC BPF enforcement is required.');
    if (wanOwner)
        push(issues, 'Legacy nftables wan_owner mark setting is retired and must be cleared.');
    return issues;
}

function runtimeSettings(uci, state, backend) {
    const configured = {};
    for (let key, fallback in nativeDefaults)
        configured[key] = uci.get('fpe', 'main', key) ?? fallback;
    const supported = state.installed && init('fpe', 'native_runtime_supported');
    const single = supported && init('fpe', 'native_single_supported');
    const parallel = single && init('fpe', 'native_parallel_supported');
    const evidence_supported = single && init('fpe', 'native_evidence_supported');
    const profile = uci.get('fpe', 'main', 'native_profile') || '';
    const metrics = state.running ? readStatus() : { available: false };
    const effective = metrics.available ? (metrics.status?.native_runtime ?? null) : null;
    const tc = metrics.available ? (metrics.status?.tc_bpf ?? null) : null;
    const marking = (effective || tc) ? {
        mode: effective?.marking_mode ?? tc?.marking_mode ?? null,
        early_reason: tc?.early_reason ?? null,
        strict_wash: tc?.strict_wash ?? effective?.applied?.strict_wash ?? null,
        dscp_mirror: tc?.dscp_mirror ?? effective?.applied?.dscp_mirror ?? null,
        early_rules: tc?.early_rules ?? null
    } : null;
    const running_source = !state.running ? 'stopped' :
        !metrics.available ? 'unknown' : effective ? 'native' : 'legacy';
    return { configured, supported, single, parallel, evidence_supported, backend,
        profile, profile_state: nativeProfileReadback(profile, single),
        running_source, ...conntrackSettings(),
        socket: nativeSocket,
        legacy_config: legacyConfigWarnings(uci),
        capture_interfaces: supported ? captureInterfaces(uci, configured.native_capture) : null,
        effective, marking };
}

function systemReadiness(uci) {
    let flow_offloading = false;
    let flow_offloading_hw = false;
    uci.foreach('firewall', 'defaults', s => {
        if (s.flow_offloading == '1')
            flow_offloading = true;
        if (s.flow_offloading_hw == '1')
            flow_offloading_hw = true;
    });
    const q = queueStats();
    const cake_checked = type(q) == 'object' && !q.error && type(q.queues) == 'array';
    const cake_wash_devices = [];
    if (cake_checked) {
        for (let item in q.queues)
            if (item.wash === true && item.device)
                push(cake_wash_devices, item.device);
    }
    const cake_present = cake_checked && (length(q.queues) > 0 || (type(q.cake_mq) == 'array' && length(q.cake_mq) > 0));
    return {
        flow_offloading,
        flow_offloading_hw,
        cake_checked,
        cake_present,
        cake_wash: length(cake_wash_devices) > 0,
        cake_wash_devices
    };
}

function getSettings() {
    const uci = cursor(), config = {}, state = {};
    for (let name, options in defaults) {
        config[name] = {};
        for (let key, fallback in options)
            config[name][key] = uci.get(name, 'main', key) ?? fallback;
    }
    for (let name in services)
        state[name] = serviceState(name);
    state.fpe.limits = state.fpe.installed && init('fpe', 'limits_supported');
    config.fpe.backend = uci.get('fpe', 'main', 'backend') ?? 'tc-bpf';
    state.fpe.tc_interfaces = state.fpe.installed && init('fpe', 'tc_interfaces_supported');
    if (state.fpe.tc_interfaces) {
        config.fpe.tc_upload = interfaceList(uci.get('fpe', 'main', 'tc_upload'));
        config.fpe.tc_wan = interfaceList(uci.get('fpe', 'main', 'tc_wan'));
        config.fpe.tc_download = uci.get('fpe', 'main', 'tc_download') ?? '';
        config.fpe.marking_interfaces = markingInterfaces(uci, config.fpe);
        config.fpe.suggested_interfaces = suggestedInterfaces(config.fpe.marking_interfaces);
    }
    state.fpe.runtime = runtimeSettings(uci, state.fpe, config.fpe.backend);
    // Reuse capture discovery. This placeholder never changes a saved selection.
    const wan = state.fpe.runtime.capture_interfaces?.options.wan ?? [];
    const present = filter(wan, item => item.present);
    config.fpe.wan_hint = length(present) == 1 ? present[0].name : '';
    return { config, state, policy: statPolicy(), readiness: systemReadiness(uci) };
}

function numberInRange(value, min, max) {
    return type(value) == 'string' && match(value, /^[0-9]{1,5}$/) && int(value, 10) >= min && int(value, 10) <= max;
}

function runtimeReady(source, oldPid, query) {
    for (let attempt = 0; attempt < 50; attempt++) {
        const status = readStatus().status;
        if (status?.pid && status.pid != oldPid && !!status.native_runtime == (source == 'native') &&
            (!query || fs.stat(nativeSocket)?.type == 'socket') && init('fpe', 'running'))
            return true;
        sleep(100);
    }
    return false;
}

function applyRuntimeCandidate(values) {
    const uci = cursor(), previous = {}, changes = {};
    for (let key, value in values) {
        const saved = uci.get('fpe', 'main', key);
        // The capture side must be explicit in UCI. The Settings default is only a suggested selection.
        const fallback = key == 'native_capture_side' ? null : nativeDefaults[key];
        const same = key == 'native_ring_retire_ms' ?
            effectiveRingRetireMs(saved) == effectiveRingRetireMs(value) :
            sprintf('%J', saved ?? fallback) == sprintf('%J', value);
        if (!same) {
            previous[key] = saved;
            changes[key] = value;
        }
    }
    if (!length(keys(changes)))
        return { ok: true, unchanged: true };
    const previousSource = uci.get('fpe', 'main', 'dpi_source') ?? 'native';
    const source = changes.dpi_source ?? previousSource;
    if (source != 'native')
        return { error: 'Distributor DPI mode has been retired. Native libnDPI is required.' };
    const active = init('fpe', 'running');
    const enabled = (changes.enabled ?? uci.get('fpe', 'main', 'enabled')) == '1';
    const previousQuery = uci.get('fpe', 'main', 'native_flow_query') == '1';
    const query = (changes.native_flow_query ?? (previousQuery ? '1' : '0')) == '1';

    const runtimeChanges = filter(keys(changes), key => key != 'live_source');
    if (length(runtimeChanges) && changes.enabled != '0') {
        const overrides = map(filter(runtimeChanges, key => key != 'enabled'), key =>
            key + '=' + (type(changes[key]) == 'array' ? join(' ', changes[key]) : changes[key]));
        if (!run(['/etc/init.d/fpe', 'check_runtime', ...overrides]))
            return { error: 'FPE preflight rejected these settings. Check the capture interface, policy, marking interfaces and CPU or ring settings.' };
    }

    const oldPid = readStatus().status?.pid;
    const write = (config, entries) => {
        for (let key, value in entries) {
            if (!(value == null ? config.delete('fpe', 'main', key) : config.set('fpe', 'main', key, value)))
                return false;
        }
        return config.commit('fpe');
    };
    if (!write(uci, changes))
        return { error: 'Could not commit FPE settings.' };
    if (!active || !length(runtimeChanges))
        return { ok: true };
    const applied = init('fpe', enabled ? 'reload' : 'stop') &&
        (enabled ? runtimeReady(source, oldPid, source == 'native' && query) : !init('fpe', 'running'));
    if (applied)
        return { ok: true };

    const rollbackPid = readStatus().status?.pid ?? oldPid;
    if (!write(cursor(), previous))
        return { error: 'FPE did not activate. Restoring the previous settings failed. Check the FPE configuration and system log.' };
    if (!init('fpe', 'restart') ||
        !runtimeReady(previousSource, rollbackPid, previousSource == 'native' && previousQuery))
        return { error: 'Previous FPE settings were restored, but the service could not be verified. Check the system log before starting FPE.' };
    return { error: 'FPE did not activate with these settings. The previous settings and running service were restored.' };
}

function applyRuntimeSettings(values) {
    if (!init('fpe', 'native_runtime_supported'))
        return { error: 'Install the FPE runtime settings adapter first.' };
    if (!fs.mkdir(runtimeLock, 0700))
        return { error: 'Another FPE settings change is in progress. Try again shortly.' };
    let result;
    try {
        result = applyRuntimeCandidate(values);
    } catch (e) {
        result = { error: 'FPE could not finish the settings update. Check the configuration and system log.' };
    }
    fs.rmdir(runtimeLock);
    return result;
}

function validCpuList(value, allowSemicolon, maxLen) {
    if (type(value) != 'string' || length(value) > maxLen)
        return false;
    if (value == '')
        return true;
    const parts = allowSemicolon ? split(value, ';') : [value];
    for (let raw in parts) {
        const part = trim(raw);
        if (part != '' && part != 'inherit' && !match(part, /^[0-9, -]+$/))
            return false;
    }
    return true;
}

function saveNativeRuntime(v) {
    if (type(v) != 'object' || length(filter(keys(v), key => !(key in nativeDefaults))))
        return { error: 'Invalid FPE runtime settings.' };
    if (v.dpi_source != null && v.dpi_source != 'native')
        return { error: 'Distributor DPI mode has been retired. Native libnDPI is required.' };
    if (v.live_source != null && v.live_source != 'native')
        return { error: 'The legacy Live Flows collector has been retired. Native Live Flows queries are used directly.' };
    v.dpi_source = 'native';
    v.live_source = 'native';

    const backend = cursor().get('fpe', 'main', 'backend') ?? 'tc-bpf';
    if (backend != 'tc-bpf' || !init('fpe', 'native_single_supported'))
        return { error: 'Native DPI requires TC BPF enforcement and an installed FPE build with native capture.' };
    if (!interfaceName(v.native_capture) || index(['lan', 'wan'], v.native_capture_side) < 0 ||
        (v.native_conntrack_mode != null && index(['', 'standard', 'timestamp'], v.native_conntrack_mode) < 0) ||
        (v.strict_wash != null && index(['0', '1'], v.strict_wash) < 0) ||
        (v.dscp_mirror != null && index(['0', '1'], v.dscp_mirror) < 0) ||
        (v.early_marking != null && index(['0', '1'], v.early_marking) < 0) ||
        !numberInRange(v.native_workers, 1, 8) || !match(v.native_workers, /^[1-8]$/) ||
        index(['0', '1'], v.native_flow_query) < 0 ||
        (v.native_evidence != null && index(['0', '1'], v.native_evidence) < 0) ||
        (v.native_recent_flows != null && !numberInRange(v.native_recent_flows, 0, 512)) ||
        (v.native_recent_ttl != null && !numberInRange(v.native_recent_ttl, 0, 3600)) ||
        !validCpuList(v.native_writer_cpus, false, 512))
        return { error: 'Check the capture interface, capture side, conntrack mode, early marking, strict wash, worker count, writer CPU list and Live Flows settings.' };
    if (v.native_recent_flows != null)
        v.native_recent_flows = sprintf('%d', int(v.native_recent_flows, 10));
    if (v.native_recent_ttl != null)
        v.native_recent_ttl = sprintf('%d', int(v.native_recent_ttl, 10));
    if (v.native_conntrack_mode == 'timestamp') {
        const caps = conntrackSettings();
        if (!caps.timestamp_supported)
            return { error: sprintf('Timestamp conntrack mode requires both settings enabled (timestamp=%s, accounting=%s). Select Standard for stock kernels.',
                caps.conntrack_timestamp_state, caps.conntrack_acct_state) };
    }
    if (v.native_workers == '1') {
        delete v.native_ring_blocks;
        delete v.native_ring_retire_ms;
        delete v.native_worker_cpus;
    } else if (!init('fpe', 'native_parallel_supported') ||
        (v.native_ring_blocks != '' && !numberInRange(v.native_ring_blocks, 1, 256)) ||
        (v.native_ring_retire_ms != null && v.native_ring_retire_ms != '' && !numberInRange(v.native_ring_retire_ms, 2, 20)) ||
        !validCpuList(v.native_worker_cpus, true, 4096)) {
        return { error: 'Parallel DPI requires an installed fanout selector and a valid ring budget, retirement timeout (2–20 ms) and worker CPU list.' };
    } else if (v.native_ring_retire_ms != null && v.native_ring_retire_ms != '') {
        v.native_ring_retire_ms = sprintf('%d', int(v.native_ring_retire_ms, 10));
    }
    return applyRuntimeSettings(v);
}

function applyNativeProfileCandidate(v) {
    if (type(v) != 'object' || type(v.profile_revision) != 'string' || type(v.changes) != 'object')
        return { error: 'Reload Settings before applying native profile changes.' };
    if (!init('fpe', 'native_single_supported'))
        return { error: 'This FPE build does not support native libnDPI profiles.' };
    if ('advanced' in v.changes && v.acknowledged !== true)
        return { error: 'Acknowledge the effect on native DPI rules and diagnostics before saving advanced settings.' };

    const uci = cursor();
    const savedPath = uci.get('fpe', 'main', 'native_profile') || '';
    if (savedPath && savedPath != nativeProfilePath)
        return { error: 'Native DPI uses an externally managed profile. Edit that file directly.' };
    if (!savedPath && fs.stat(nativeProfilePath))
        return { error: 'An unselected file already exists at /etc/fpe/native-profile.json. Remove, move, or select it in UCI before saving managed native settings.' };
    if (savedPath == nativeProfilePath && !fs.stat(nativeProfilePath))
        return { error: 'The configured native profile /etc/fpe/native-profile.json is missing. Restore it or clear native_profile in UCI before saving.' };
    const hadFile = savedPath == nativeProfilePath;
    const current = hadFile ? readNativeProfile(nativeProfilePath) : { data: '', options: [], values: {} };
    if (!current)
        return { error: 'Could not read the current native DPI profile.' };
    if (v.profile_revision !== current.data)
        return { error: 'The native DPI profile changed. Reload Settings before saving.' };

    const next = prepareNativeProfile(current, v.changes);
    if (!next)
        return { error: 'Check the native libnDPI inspection settings.' };
    if (next.data == current.data && (next.empty ? !savedPath : savedPath == nativeProfilePath))
        return { ok: true, unchanged: true };

    fs.mkdir('/etc/fpe', 0700);
    const pending = nativeProfilePath + '.next';
    if (!next.empty) {
        if (fs.writefile(pending, next.data) != length(next.data) ||
            !run(['/usr/sbin/fped', '--check-native-profile', pending])) {
            fs.unlink(pending);
            return { error: 'FPE rejected the native libnDPI profile. Check option values and limits.' };
        }
    }

    const active = init('fpe', 'running');
    const source = uci.get('fpe', 'main', 'dpi_source') ?? 'native';
    const enabled = uci.get('fpe', 'main', 'enabled') == '1';
    const query = uci.get('fpe', 'main', 'native_flow_query') == '1';
    if (source == 'native' && enabled) {
        const candidatePath = next.empty ? '' : pending;
        if (!run(['/etc/init.d/fpe', 'check_runtime', 'native_profile=' + candidatePath])) {
            fs.unlink(pending);
            return { error: 'FPE preflight rejected the native libnDPI profile.' };
        }
    }

    const backup = nativeProfilePath + '.prev';
    if (hadFile && fs.writefile(backup, current.data) != length(current.data)) {
        fs.unlink(pending);
        fs.unlink(backup);
        return { error: 'Could not back up the current native DPI profile.' };
    }
    const swapped = next.empty ? (!hadFile || fs.unlink(nativeProfilePath)) : fs.rename(pending, nativeProfilePath);
    if (!swapped) {
        fs.unlink(pending);
        fs.unlink(backup);
        return { error: 'Could not write the native DPI profile.' };
    }
    const targetPath = next.empty ? null : nativeProfilePath;
    const savedUci = (targetPath == null ? uci.delete('fpe', 'main', 'native_profile') :
        uci.set('fpe', 'main', 'native_profile', targetPath)) && uci.commit('fpe');
    if (!savedUci) {
        const restored = hadFile ? fs.rename(backup, nativeProfilePath) :
            (!fs.stat(nativeProfilePath) || fs.unlink(nativeProfilePath));
        return { error: restored ? 'Could not commit the native DPI profile setting. The previous profile file was restored.' :
            'Could not commit the native DPI profile setting, and restoring the previous profile file failed. Check /etc/fpe/native-profile.json.' };
    }

    if (!active || source != 'native' || !enabled) {
        fs.unlink(backup);
        return { ok: true };
    }
    const liveMetrics = readStatus();
    if (!liveMetrics.available || !liveMetrics.status?.native_runtime) {
        fs.unlink(backup);
        return { ok: true, reload_skipped: true, warning: !liveMetrics.available ?
            'Native profile saved, but the running FPE source could not be verified from fresh status. Reload FPE manually to apply.' :
            'Native profile saved, but FPE is currently running the distributor source. Reload FPE manually when ready to switch to native.' };
    }
    const oldPid = liveMetrics.status?.pid;
    if (init('fpe', 'reload') && runtimeReady('native', oldPid, query)) {
        fs.unlink(backup);
        return { ok: true };
    }

    const rollbackPid = readStatus().status?.pid ?? oldPid;
    const restoredFile = hadFile ? fs.rename(backup, nativeProfilePath) : (!fs.stat(nativeProfilePath) || fs.unlink(nativeProfilePath));
    const rollbackUci = cursor();
    const restoredUci = (savedPath ? rollbackUci.set('fpe', 'main', 'native_profile', savedPath) :
        rollbackUci.delete('fpe', 'main', 'native_profile')) && rollbackUci.commit('fpe');
    if (!restoredFile || !restoredUci)
        return { error: 'Native FPE did not activate. Restoring the previous native profile failed. Check the system log.' };
    if (!init('fpe', 'restart') || !runtimeReady('native', rollbackPid, query))
        return { error: 'The previous native profile was restored, but FPE could not be verified. Check the system log.' };
    return { error: 'Native FPE did not activate with this profile. The previous profile and running service were restored.' };
}

function saveNativeProfile(v) {
    if (!init('fpe', 'native_runtime_supported'))
        return { error: 'Install the FPE runtime settings adapter first.' };
    if (!fs.mkdir(runtimeLock, 0700))
        return { error: 'Another FPE settings change is in progress. Try again shortly.' };
    let reply;
    try {
        reply = applyNativeProfileCandidate(v);
    } catch (e) {
        reply = { error: 'FPE could not finish updating the native profile. Check the configuration and system log.' };
    }
    fs.rmdir(runtimeLock);
    return reply;
}

function saveSettings(args) {
    const name = args.component, v = args.values;
    if (name == 'native-runtime')
        return saveNativeRuntime(v);
    if (name == 'native-profile')
        return saveNativeProfile(v);
    if (name == 'ndpid' || name == 'fpe-live')
        return { error: 'Legacy nDPId and collector settings have been retired. Use native FPE settings instead.' };
    if (name != 'fpe' || !serviceState('fpe').installed || type(v) != 'object')
        return { error: 'This settings component is unavailable.' };
    if (v.enabled != '0' && v.enabled != '1')
        return { error: 'Invalid service setting.' };
    if (v.retention != null && v.retention != '0' && v.retention != '1')
        return { error: 'Invalid follow-up inheritance setting.' };
    const wan = ((v.wan == null || v.wan == '') && type(v.tc_wan) == 'array' && length(v.tc_wan) > 0) ? v.tc_wan[0] : v.wan;
    if ((!interfaceName(wan) && (wan != '' || v.enabled == '1')) || !numberInRange(v.zone, 0, 65535))
        return { error: 'Check the WAN interface and conntrack zone.' };
    const uci = cursor();
    const backend = uci.get('fpe', 'main', 'backend') ?? 'tc-bpf';
    if (backend != 'tc-bpf')
        return { error: 'Legacy backend "' + backend + '" is retired. Set backend to tc-bpf in /etc/config/fpe.' };
    let saveHooks = false;
    if (v.tc_upload != null || v.tc_wan != null) {
        if (!init('fpe', 'tc_interfaces_supported') || uci.get('fpe', 'main', 'tc_download'))
            return { error: 'The current FPE build does not support interface selection.' };
        if (type(v.tc_upload) != 'array' || type(v.tc_wan) != 'array' ||
            !length(v.tc_upload) || !length(v.tc_wan) || length(v.tc_upload) > 8 || length(v.tc_wan) > 8)
            return { error: 'Select one to eight LAN interfaces and one to eight WAN interfaces.' };
        const available = markingInterfaces(uci, {
            wan, tc_upload: interfaceList(uci.get('fpe', 'main', 'tc_upload')),
            tc_wan: interfaceList(uci.get('fpe', 'main', 'tc_wan'))
        });
        const selected = [...v.tc_upload, ...v.tc_wan], seen = {};
        for (let role in ['lan', 'wan']) {
            for (let device in (role == 'lan' ? v.tc_upload : v.tc_wan)) {
                const item = filter([...available[role], ...available.unassigned], option => option.name == device)[0];
                if (!item || seen[device] || (role == 'lan' && device == wan))
                    return { error: 'Choose distinct interfaces for LAN and WAN marking.' };
                if (item.master && index(selected, item.master) >= 0)
                    return { error: 'Select a bridge or its ports to avoid marking the same packet twice.' };
                seen[device] = true;
            }
        }
        saveHooks = true;
    }
    const supported = filter(keys(defaults.fpe), key => {
        if (key == 'flow_limit' || key == 'mark_ttl')
            return init('fpe', 'limits_supported');
        if (key == 'retention')
            return v.retention != null;
        if (key == 'retention_seconds')
            return v.retention_seconds != null;
        return true;
    });
    for (let option in supported) {
        const limits = numericLimits[option];
        if (limits && !numberInRange(v[option], limits[0], limits[1]))
            return { error: 'Setting out of range: ' + option };
    }
    const candidate = { dpi_source: 'native' };
    for (let key in supported)
        candidate[key] = key == 'wan' ? wan : (numericLimits[key] ? sprintf('%d', int(v[key], 10)) : v[key]);
    if (saveHooks) {
        candidate.tc_upload = v.tc_upload;
        candidate.tc_wan = v.tc_wan;
        if (!uci.get('fpe', 'main', 'native_capture')) {
            candidate.native_capture = v.tc_upload[0];
            if (!uci.get('fpe', 'main', 'native_capture_side'))
                candidate.native_capture_side = 'lan';
        }
    }
    return applyRuntimeSettings(candidate);
}

function service(args) {
    const name = args.name, action = args.action;
    if (index(services, name) < 0 || index(['start', 'stop', 'restart', 'enable', 'disable'], action) < 0 ||
        !serviceState(name).installed)
        return { error: 'Invalid service action.' };
    if ((action == 'start' || action == 'restart') && cursor().get(name, 'main', 'enabled') != '1')
        return { error: 'Allow the service in Settings before starting it.' };
    return init(name, action) ? { ok: true } : { error: 'The service action failed. Check the system log.' };
}

function vendors(args) {
    const wanted = {};
    for (let mac in (slice(args.macs ?? [], 0, 256))) {
        if (type(mac) != 'string' || !match(mac, /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i))
            continue;
        const addr = lc(replace(mac, /:/g, ''));
        if (int(substr(addr, 0, 2), 16) & 3)
            continue;
        for (let size in [6, 7, 9]) wanted[substr(addr, 0, size)] = true;
    }
    const matches = {};
    const database = length(keys(wanted)) ? fs.readfile('/usr/share/arp-scan/ieee-oui.txt', 4194305) : null;
    if (!database || length(database) > 4194304)
        return { prefixes: matches };
    for (let line in split(database, '\n')) {
        const tab = index(line, '\t');
        if (tab != 6 && tab != 7 && tab != 9)
            continue;
        const prefix = lc(substr(line, 0, tab));
        if (wanted[prefix])
            matches[prefix] = substr(trim(substr(line, tab + 1)), 0, 160);
    }
    return { prefixes: matches };
}

function readFlows(args) {
    if (args.watch === false)
        return { source: 'native' };
    const feed = args.feed == 'recent' ? 'recent' : 'active';
    const reply = { source: 'native', ...nativePage(nativeSocket, args.native_cursor ?? '', feed, args.native_projection === true) };
    if (feed == 'recent' && (args.native_cursor ?? '') == '') {
        const rt = readStatus().status?.native_runtime;
        if (rt?.recent_fallback) {
            reply.recent_fallback = rt.recent_fallback;
            if (rt.recent_flows != null)
                reply.recent_flows = rt.recent_flows;
        }
    }
    return reply;
}

function inspectFlow(args) {
    if (args.native_key == null)
        return { source: 'native', state: 'unsupported' };
    const feed = args.feed == 'recent' ? 'recent' : 'active';
    return { source: 'native', ...nativeDetail(nativeSocket, args.native_key, feed) };
}

function fpedConfirmedStopped() {
    if (!fs.stat('/etc/init.d/fpe'))
        return false;
    // Require exact procd exit code 1 (not running), not exec/timeout failure, plus /proc verification.
    if (system(['/bin/sh', '-c', 'exec /etc/init.d/fpe running >/dev/null 2>&1'], 5000) !== 1)
        return false;
    if (readStatus().available)
        return false;
    const entries = fs.lsdir('/proc');
    if (!entries)
        return false;
    for (let entry in entries) {
        if (!match(entry, /^[0-9]+$/))
            continue;
        const comm = trim(fs.readfile('/proc/' + entry + '/comm', 32) ?? '');
        if (comm == 'fped')
            return false;
    }
    return true;
}

function nativeEvidenceCapability() {
    const supported = init('fpe', 'native_evidence_supported');
    const configured_enabled = (cursor().get('fpe', 'main', 'native_evidence') ?? '0') == '1';
    const running = init('fpe', 'running');
    const metrics = running ? readStatus() : { available: false };
    const effective_enabled = !!(metrics.available && metrics.status?.native_runtime?.evidence_enabled === true);
    const active_capable = supported && running && effective_enabled;
    const confirmed_stopped = running ? false : fpedConfirmedStopped();
    return { supported, configured_enabled, running, effective_enabled, active_capable, confirmed_stopped };
}

function evidenceStatus() {
    const now = clock(true)[0];
    const cap = nativeEvidenceCapability();
    const nativeState = nativeEvidence.status(now, cap);
    const legacyState = legacyEvidence.status(now);
    return { ...nativeState, ...cap, legacy: legacyState };
}

function controlEvidence(args) {
    const now = clock(true)[0];
    if (args.source == 'legacy') {
        if (args.action != 'delete')
            return { error: 'Legacy evidence captures are read-only; only download and delete are supported.' };
        return legacyEvidence.command(args, now);
    }
    const cap = nativeEvidenceCapability();
    return nativeEvidence.command(args, now, cap);
}

function chunkEvidence(args) {
    if (args.source == 'legacy')
        return legacyEvidence.chunk(args, clock(true)[0]);
    return nativeEvidence.chunk(args);
}

const performance = controls(() => readStatus().status, statusPath(), run, componentVersions);

const methods = { performance_status: performance.status, performance_control: performance.control,
    performance_report: performance.report, flows: readFlows, policy: getPolicy, settings: getSettings, metrics: readMetrics, versions: componentVersions, queue_stats: queueStats,
    evidence_status: evidenceStatus, evidence_control: controlEvidence,
    evidence_chunk: chunkEvidence,
    layout_defaults: layoutDefaults, save_layout_default: saveLayoutDefault,
    inspect_flow: inspectFlow, vendors,
    save_policy: savePolicy, save_settings: saveSettings, service };
if (ARGV[0] == 'list')
    printf('%J\n', signatures);
else if (ARGV[0] == 'call' && ARGV[1] in methods) {
    let response;
    try {
        const request = json(fs.stdin.read('all') || '{}');
        response = sprintf('%J\n', methods[ARGV[1]](request));
    } catch (e) {
        response = sprintf('%J\n', { error: 'FPE could not complete the request.' });
    }
    print(response);
}
