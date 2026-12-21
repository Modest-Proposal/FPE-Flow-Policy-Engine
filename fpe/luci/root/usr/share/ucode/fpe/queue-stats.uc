// SPDX-License-Identifier: Apache-2.0
'use strict';

import * as fs from 'fs';

const tc = '/sbin/tc';
const statsLimit = 128 * 1024, filterLimit = 32 * 1024, queueLimit = 16, redirectLimit = 4;
const tcTimeoutMs = 1000;
const tinFields = ['sent_bytes', 'sent_packets', 'drops', 'ecn_mark', 'backlog_bytes',
    'avg_delay_us', 'peak_delay_us', 'base_delay_us', 'target_us', 'threshold_rate'];

function safeDevice(name) {
    return type(name) == 'string' && match(name, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$/);
}

function tcJSON(argv, limit) {
    const dir = fs.mkdtemp('/tmp/fpe-tc-XXXXXX');
    if (!dir)
        return null;
    const out = dir + '/out';
    let data = null;
    let ok = false;
    try {
        ok = system(['/bin/sh', '-c', 'out=$1; shift; exec "$@" >"$out" 2>/dev/null', 'fpe-tc', out, tc, ...argv], tcTimeoutMs) === 0;
        if (ok) {
            const file = fs.open(out, 'r');
            if (file) {
                data = file.read(limit + 1);
                file.close();
            }
        }
    } catch (e) {
        ok = false;
    }
    fs.unlink(out);
    fs.rmdir(dir);
    if (!ok || !data || length(data) > limit)
        return null;
    try {
        const parsed = json(data);
        return type(parsed) == 'array' ? parsed : null;
    } catch (e) { return null; }
}

function number(value) {
    return type(value) == 'int' && value >= 0 && value <= 9007199254740991 ? value : null;
}

function queueIdentity(qdisc) {
    return {
        device: qdisc.dev, ifindex: int(trim(fs.readfile('/sys/class/net/' + qdisc.dev + '/ifindex', 16) ?? '')) || null,
        kind: qdisc.kind, handle: qdisc.handle, parent: qdisc.parent ?? 'root'
    };
}

function redirectSources(qdiscs, queues, read) {
    const sources = {}, edges = {}, candidates = {};
    let partial = false;
    for (let queue in queues)
        edges[queue.dev] = true;
    for (let q in qdiscs)
        if ((q.kind == 'ingress' || q.kind == 'clsact') && safeDevice(q.dev))
            candidates[q.dev] = true;
    const devices = sort(keys(candidates));
    for (let device in slice(devices, 0, redirectLimit)) {
        const filters = read(device);
        if (filters == null) {
            partial = true;
            continue;
        }
        for (let filter in filters) {
            for (let action in filter.options?.actions ?? []) {
                const target = action.to_dev;
                if (action.kind != 'mirred' || action.mirred_action != 'redirect' ||
                    action.direction != 'egress' || !safeDevice(target) || target == device || !edges[target])
                    continue;
                sources[target] ??= {};
                sources[target][device] = true;
            }
        }
    }
    return { sources, partial: partial || length(devices) > redirectLimit };
}

export function summarize(qdiscs, read, sampled) {
    const valid = filter(qdiscs, q => type(q) == 'object' && safeDevice(q.dev));
    const mq = {};
    for (let q in valid)
        if (q.kind == 'cake_mq')
            mq[q.dev] = true;
    const cake = filter(valid, q => q.kind == 'cake' && !mq[q.dev]);
    const selected = slice(cake, 0, queueLimit);
    const redirects = length(selected) ? redirectSources(valid, selected, read) : { sources: {}, partial: false };
    const queues = [];
    for (let q in selected) {
        const mode = q.options?.diffserv;
        const item = {
            ...queueIdentity(q), mode: type(mode) == 'string' ? mode : null,
            ingress_from: sort(keys(redirects.sources[q.dev] ?? {})),
            bytes: number(q.bytes), packets: number(q.packets), drops: number(q.drops), backlog: number(q.backlog),
            tins: []
        };
        if (type(q.tins) == 'array' && length(q.tins) <= 8) {
            for (let tin in q.tins) {
                const values = {};
                for (let key in tinFields)
                    values[key] = number(tin?.[key]);
                push(item.tins, values);
            }
        }
        push(queues, item);
    }
    const others = {};
    for (let q in valid)
        if (type(q.kind) == 'string' && q.kind != 'cake' && q.kind != 'ingress' && q.kind != 'clsact' && q.kind != 'noqueue')
            others[q.kind] = true;
    return { sampled, queues, cake_mq: sort(keys(mq)), other_qdiscs: sort(keys(others)),
        topology_partial: redirects.partial, queues_truncated: length(cake) > queueLimit };
};

export function snapshot() {
    if (!fs.access(tc, 'x'))
        return { error: 'Traffic-control JSON statistics are unavailable.' };
    const qdiscs = tcJSON(['-s', '-j', 'qdisc', 'show'], statsLimit);
    if (qdiscs == null)
        return { error: 'Traffic-control statistics failed, timed out or exceeded the snapshot limit.' };
    const now = clock(true);
    const result = summarize(qdiscs, device => safeDevice(device) ? tcJSON(['-j', 'filter', 'show', 'dev', device, 'ingress'], filterLimit) : null,
                             now[0] + now[1] / 1000000000);
    result.history_available = !!fs.access('/usr/share/luci/menu.d/luci-app-statistics.json', 'r');
    return result;
};
