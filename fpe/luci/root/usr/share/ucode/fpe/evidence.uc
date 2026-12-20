// SPDX-License-Identifier: Apache-2.0
'use strict';

import * as fs from 'fs';

const chunkSize = 48 * 1024;
// Preserve the original resumable field in legacy status responses.
const footerReserve = 256;

function readJSON(path) {
    const data = fs.readfile(path, 4096);
    try { return data ? json(data) : null; } catch (e) { return null; }
}

function validId(id) {
    return type(id) == 'string' && !!match(id, /^[a-f0-9]{32}$/);
}

export function store(directory) {
    const control = directory + '/request.json';
    const progress = directory + '/status.json';
    const log = directory + '/events.jsonl';

    function resumable(result, request) {
        return result?.state == 'finished' && result.reason != 'size-limit' &&
            result.bytes + footerReserve < request.mib * 1024 * 1024 - footerReserve;
    }

    function status(now) {
        const request = readJSON(control);
        const result = readJSON(progress);
        if (!request)
            return { state: 'idle' };
        const same = result?.id == request.id && (result.segment ?? 0) == (request.segment ?? 0);
        if (same && result.state != 'recording')
            return { ...result, resumable: resumable(result, request) };
        if (same && now - result.updated <= 5)
            return { ...result, remaining: request.expires ? max(0, request.expires - now) : null };
        if (!same && now - request.requested <= 5)
            return { id: request.id, mode: request.mode, state: 'starting' };
        return { id: request.id, mode: request.mode, state: 'interrupted' };
    }

    function command(args, now) {
        if (!validId(args.id))
            return { error: 'Invalid capture identifier.' };
        const current = status(now);
        if (current.id != args.id)
            return { error: 'The capture changed. Refresh its status.' };
        if (args.action == 'delete' && index(['starting', 'recording'], current.state) < 0) {
            for (let path in [log, log + '.next', progress, control])
                if (fs.stat(path) && !fs.unlink(path))
                    return { error: 'Could not delete the capture.' };
            return { ok: true };
        }
        return { error: 'That action is unavailable for the current capture.' };
    }

    function chunk(args, now) {
        const result = status(now);
        const offset = args.offset;
        if (result.state != 'finished' || args.id != result.id || (args.segment ?? 0) != (result.segment ?? 0) ||
            type(offset) != 'int' ||
            offset < 0 || offset >= result.bytes || offset % chunkSize)
            return { error: 'The completed capture is unavailable.' };
        const file = fs.open(log, 'r');
        if (!file)
            return { error: 'Could not open the completed capture.' };
        let header;
        try { header = json(file.read('line')); } catch (e) {}
        if (header?.session != result.id || file.seek(offset) == null) {
            file.close();
            return { error: 'The capture changed during download.' };
        }
        const count = min(chunkSize, result.bytes - offset);
        const data = file.read(count);
        file.close();
        if (data == null || length(data) != count)
            return { error: 'The capture was shorter than expected.' };
        return { data: b64enc(data), next: offset + count, done: offset + count == result.bytes };
    }

    return { status, command, chunk };
};
