// SPDX-License-Identifier: Apache-2.0
'use strict';

import * as fs from 'fs';

const legacyRoot = '/var/run/fpe-performance';
const nativeRoot = '/var/run/fpe-native-performance';
const helper = '/usr/sbin/fpe-performance';
const minSeconds = 5, maxSeconds = 300;
const validID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function read(root, name) {
    const path = root + '/' + name + '.json';
    const info = fs.lstat(path);
    if (info?.type != 'file' || info.size > 32768)
        return null;
    const data = fs.readfile(path, 32769);
    if (!data || length(data) > 32768)
        return null;
    try { return json(data); } catch (e) { return null; }
}

function part(root, name, request) {
    const value = read(root, name);
    return value?.id == request.id ? value : null;
}

function helperAlive(state) {
    const pid = state?.helper_pid;
    if (type(pid) != 'int' || pid <= 0 || !state.helper_start_ticks)
        return false;
    const raw = fs.readfile('/proc/' + pid + '/stat', 1024);
    const end = rindex(raw ?? '', ')');
    if (end < 0 || substr(raw, 0, end + 1) != pid + ' (fpe-performance)')
        return false;
    const fields = split(trim(substr(raw, end + 2)), / +/);
    return fields[0] != 'Z' && fields[0] != 'X' && int(fields[19]) === state.helper_start_ticks;
}

function historical(root, id) {
    const request = read(root, 'request');
    if (!request || request.id !== id)
        return null;
    const fpe = part(root, 'fpe', request), live = part(root, 'live', request), rpc = part(root, 'rpc', request);
    const end = request.stop || request.deadline;
    return {
        schema_version: 1, id: request.id, started_at: request.started_at,
        mode: request.mode, requested_seconds: request.deadline - request.started,
        requested_elapsed_seconds: max(0, min(clock(true)[0], end) - request.started),
        status: fpe && fpe.reason != 'interrupted' ? 'finished' : 'interrupted',
        completion: fpe?.reason ?? 'interrupted', ...(request.metadata ?? {}),
        fpe: fpe?.fpe ?? null, process_cpu: fpe?.processes ?? null,
        clock_ticks_per_second: fpe?.clock_ticks_per_second ?? null,
        live_flows: live?.report ?? null, rpc: rpc?.methods ?? {},
        unavailable: ['kernel_program_time', 'broker_queue_delay', 'ndpid_dissection_breakdown', 'browser_time']
    };
}

export function controls(observe, statusPath, run, componentVersions) {
    function compatible() {
        const observed = observe();
        return observed?.native_runtime?.writer?.tid === observed?.pid &&
            type(observed?.pid) == 'int' && !!fs.access(helper, 'x');
    }

    function status() {
        const now = clock(true);
        const active = read(nativeRoot, 'state');
        const elapsed = active ? max(0, min(active.duration_seconds,
            int((now[0] * 1000000000 + now[1] - active.started_monotonic_ns) / 1000000000))) : 0;
        let state = active?.status ?? 'idle';
        if (state == 'recording')
            state = !helperAlive(active) ? 'interrupted' : elapsed >= active.duration_seconds ? 'finishing' : 'recording';
        const saved = state == 'recording' || state == 'finishing' ? null : read(nativeRoot, 'report');
        const previous = read(legacyRoot, 'request');
        return {
            status: state, available: state == 'recording' || state == 'finishing' || compatible(),
            id: active?.id, elapsed_seconds: elapsed, duration_seconds: active?.duration_seconds,
            report_id: saved?.schema_version == 2 ? saved.id : null, historical_id: previous?.id
        };
    }

    function control(args) {
        if (args.action == 'stop') {
            if (type(args.id) != 'string' || !match(args.id, validID))
                return { error: 'Invalid performance capture identifier.' };
            return run([helper, 'stop', nativeRoot, args.id]) ? { ok: true } :
                { error: 'That performance capture is no longer recording.' };
        }
        if (args.action != 'start' || type(args.seconds) != 'int' ||
            args.seconds < minSeconds || args.seconds > maxSeconds)
            return { error: 'Choose a capture duration from 5 to 300 seconds.' };
        if (!compatible())
            return { error: 'Start a compatible FPE service before capturing performance.' };
        const id = trim(fs.readfile('/proc/sys/kernel/random/uuid', 64) ?? '');
        const comp = componentVersions();
        const versions = sprintf('%J', { ...comp.versions, _sources: comp.sources });
        if (!match(id, validID) || !run([helper, 'start', nativeRoot, id, statusPath, '' + args.seconds, versions]))
            return { error: 'Could not start the capture. A capture may already be running or native diagnostics may be unavailable.' };
        return { ok: true, id };
    }

    function report(args) {
        if (type(args.id) != 'string' || !match(args.id, validID))
            return { error: 'Invalid performance capture identifier.' };
        const value = read(nativeRoot, 'report');
        if (value?.schema_version == 2 && value.id === args.id)
            return { report: value };
        const saved = historical(legacyRoot, args.id);
        return saved ? { report: saved } : { error: 'That performance report is unavailable.' };
    }

    return { status, control, report };
};
