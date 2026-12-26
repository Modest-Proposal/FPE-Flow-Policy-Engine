// SPDX-License-Identifier: Apache-2.0
'use strict';

import * as fs from 'fs';

const budgets = [8, 16, 32, 64];
const chunkSize = 48 * 1024;
const footerReserve = 320;
const resumeReserve = 512;

function sameRegularFile(a, b) {
    return a?.type == 'file' && b?.type == 'file' &&
        a.dev?.major == b.dev?.major && a.dev?.minor == b.dev?.minor &&
        a.inode == b.inode;
}

function readJSON(path) {
    const lst = fs.lstat(path);
    if (lst?.type != 'file')
        return null;
    const file = fs.open(path, 'r');
    if (!file)
        return null;
    const fst = fs.stat('/proc/self/fd/' + file.fileno());
    if (!sameRegularFile(lst, fst)) {
        file.close();
        return null;
    }
    const data = file.read(4096);
    file.close();
    try { return data ? json(data) : null; } catch (e) { return null; }
}

function writeJSONPrivate(path, value) {
    const tmp = path + '.next';
    const data = sprintf('%J\n', value);
    fs.unlink(tmp);
    // The private 0700 directory limits access to root and the service UID.
    // Publish a root-owned request readable by the dropped worker even under umask 077.
    const file = fs.open(tmp, 'wx', 0644);
    if (!file)
        return false;
    const wrote = file.write(data) == length(data);
    const chmodOk = wrote && fs.chmod('/proc/self/fd/' + file.fileno(), 0644);
    const closed = file.close();
    if (wrote && chmodOk && closed && fs.rename(tmp, path))
        return true;
    fs.unlink(tmp);
    return false;
}

function validId(id) {
    return type(id) == 'string' && !!match(id, /^[a-f0-9]{32}$/);
}

function memoryAvailable() {
    const memory = match(fs.readfile('/proc/meminfo', 4096) || '', /\nMemAvailable:[ \t]+(\d+) kB/);
    return memory ? int(memory[1], 10) : null;
}

export function nativeStore(directory, lockDir) {
    const control = directory + '/request.json';
    const progress = directory + '/status.json';
    const log = directory + '/events.jsonl';
    const lock = lockDir || '/var/run/fpe-native-evidence.lock';

    // The daemon owns this directory after startup. Never follow a
    // substituted directory when operating on controls as root.
    function unsafeDirectory() {
        const info = fs.lstat(directory);
        return info && info.type != 'directory';
    }

    function withLock(fn) {
        if (unsafeDirectory())
            return { error: 'Unsafe native evidence directory.' };
        const existing = fs.lstat(lock);
        if (existing?.type == 'directory')
            fs.rmdir(lock);
        else if (existing && existing.type != 'file')
            return { error: 'Unsafe native evidence lock file.' };
        const lockFile = fs.open(lock, 'a', 0600);
        if (!lockFile)
            return { error: 'Could not open native evidence lock.' };
        if (!lockFile.lock('xn')) {
            lockFile.close();
            return { error: 'Another evidence control operation is in progress. Try again shortly.' };
        }
        let res;
        try {
            res = fn();
        } catch (e) {
            res = { error: 'Could not complete the native evidence operation.' };
        }
        lockFile.close();
        return res;
    }

    function canResume(result, activeCapable) {
        return activeCapable &&
            result && type(result) == 'object' &&
            result.state == 'finished' &&
            result.resume_blocked !== true &&
            (result.reason == 'stopped' || result.reason == 'duration') &&
            type(result.cap_bytes) == 'int' && type(result.bytes) == 'int' &&
            result.bytes + resumeReserve < result.cap_bytes - footerReserve;
    }

    function pendingResume(request, result) {
        if (!request || type(request) != 'object' || request.active !== true || request.resume !== true ||
            !validId(request.id) || type(request.segment) != 'int' || request.segment < 1)
            return false;
        if (!result || type(result) != 'object' || result.state != 'finished' || result.id != request.id)
            return false;
        const prevSeg = type(result.segment) == 'int' ? result.segment : 0;
        if (request.segment != prevSeg + 1)
            return false;
        if (type(request.attempt) == 'int') {
            if (type(result.failed_resume_attempt) == 'int' && result.failed_resume_attempt == request.attempt)
                return false;
            if (type(result.last_attempt) == 'int' && result.last_attempt >= request.attempt)
                return false;
            return true;
        }
        if (type(result.failed_resume_segment) == 'int' && result.failed_resume_segment == request.segment)
            return false;
        return true;
    }

    function pendingCancel(request, result) {
        if (!request || type(request) != 'object' || request.active !== false || !validId(request.id))
            return false;
        if (!result || type(result) != 'object' || result.state != 'finished' || result.id != request.id)
            return false;
        const prevSeg = type(result.segment) == 'int' ? result.segment : 0;
        if (type(request.segment) != 'int' || request.segment <= prevSeg)
            return false;
        if (type(request.attempt) == 'int' && type(result.last_attempt) == 'int' &&
            result.last_attempt >= request.attempt)
            return false;
        return true;
    }

    function verifiedFinishedSize(result) {
        if (!result || type(result.bytes) != 'int' || result.bytes <= 0)
            return false;
        const st = fs.lstat(log);
        return !!(st && st.type == 'file' && st.size == result.bytes);
    }

    function nextAttempt(request, result) {
        const ra = type(request?.attempt) == 'int' ? request.attempt : 0;
        const sa = type(result?.last_attempt) == 'int' ? result.last_attempt : 0;
        return (ra > sa ? ra : sa) + 1;
    }

    function status(now, rt) {
        if (unsafeDirectory())
            return { state: 'unavailable', source: 'native' };
        const activeCapable = !!(rt && rt.active_capable === true);
        const confirmedStopped = !!(rt && rt.confirmed_stopped === true);
        const result = readJSON(progress);
        const request = readJSON(control);
        if (result && type(result) == 'object') {
            if (result.state == 'finished') {
                if (pendingResume(request, result)) {
                    if (confirmedStopped) {
                        /* Writer stopped before acknowledging pending resume: do NOT contradict chunk()
                         * by advertising finished/downloadable while request.json is still pending. */
                        return { ...result, state: 'interrupted', reason: 'resume-pending', source: 'native',
                            resumable: false, authoritative: false, inferred: false,
                            deletable: true, stoppable: false,
                            resume_error: 'FPE stopped before acknowledging the pending resume. Start FPE to recover the completed capture, or delete it.' };
                    }
                    const st = fs.lstat(control);
                    const delta = st ? time() - st.mtime : 99;
                    const age = delta < 0 ? -delta : delta;
                    if (activeCapable && age <= 5)
                        return { ...result, state: 'starting', segment: request.segment,
                            source: 'native', resumable: false, authoritative: false,
                            inferred: false, deletable: false, stoppable: true };
                    return { ...result, state: 'interrupted', segment: request.segment,
                        source: 'native', resumable: false, authoritative: false,
                        inferred: true, deletable: false, stoppable: true };
                }
                if (pendingCancel(request, result)) {
                    if (confirmedStopped) {
                        return { ...result, state: 'interrupted', reason: 'resume-pending', source: 'native',
                            resumable: false, authoritative: false, inferred: false,
                            deletable: true, stoppable: false,
                            resume_error: 'FPE stopped before acknowledging cancellation. Start FPE to recover the completed capture, or delete it.' };
                    }
                    return { ...result, state: 'stopping', segment: request.segment,
                        source: 'native', resumable: false, authoritative: false,
                        inferred: true, deletable: false, stoppable: false };
                }
                if (!verifiedFinishedSize(result))
                    return { ...result, state: 'interrupted', reason: 'write-error', source: 'native',
                        resumable: false, authoritative: false, inferred: !confirmedStopped,
                        deletable: confirmedStopped, stoppable: false };
                return { ...result, source: 'native', resumable: canResume(result, activeCapable),
                    authoritative: true, inferred: false, deletable: true, stoppable: false };
            }
            if (result.state == 'interrupted')
                return { ...result, source: 'native', resumable: false, authoritative: true,
                    inferred: false, deletable: true, stoppable: false };
            if (result.state == 'recording') {
                if (confirmedStopped) {
                    const hasCheckpoint = !!(result.completed && type(result.completed) == 'object');
                    return { ...result, state: 'interrupted', source: 'native', resumable: false,
                        authoritative: false, inferred: false, deletable: true, stoppable: false,
                        resume_error: hasCheckpoint ?
                            'Resumed capture was interrupted while FPE stopped. Start FPE to recover the previously completed capture, or delete it.' :
                            result.resume_error };
                }
                if (activeCapable && (type(result.updated) != 'int' || now - result.updated <= 8))
                    return {
                        ...result,
                        source: 'native',
                        resumable: false,
                        authoritative: false,
                        inferred: false,
                        deletable: false,
                        stoppable: true,
                        remaining: type(result.expires) == 'int' ? max(0, result.expires - now) : null
                    };
                /* Stale heartbeat or uncertain runtime capability while service is not confirmed stopped:
                 * writer may still hold events.jsonl open. Allow Stop, forbid Delete (fail closed). */
                return { ...result, state: 'interrupted', source: 'native', resumable: false,
                    authoritative: false, inferred: true, deletable: false, stoppable: true };
            }
        }
        if (request && type(request) == 'object' && request.active === true && validId(request.id)) {
            if (confirmedStopped)
                return { id: request.id, mode: request.mode || 'reduced', state: 'interrupted',
                    source: 'native', resumable: false, authoritative: false, inferred: false,
                    deletable: true, stoppable: false };
            const st = fs.lstat(control);
            const delta = st ? time() - st.mtime : 99;
            const age = delta < 0 ? -delta : delta;
            if (activeCapable && age <= 5)
                return { id: request.id, mode: request.mode || 'reduced', state: 'starting',
                    source: 'native', resumable: false, authoritative: false, inferred: false,
                    deletable: false, stoppable: true };
            return { id: request.id, mode: request.mode || 'reduced', state: 'interrupted',
                source: 'native', resumable: false, authoritative: false, inferred: true,
                deletable: false, stoppable: true };
        }
        if (request && type(request) == 'object' && request.active === false && validId(request.id)) {
            if (confirmedStopped)
                return { id: request.id, state: 'interrupted', source: 'native', resumable: false,
                    authoritative: false, inferred: false, deletable: true, stoppable: false };
            return { id: request.id, state: 'stopping', source: 'native', resumable: false,
                authoritative: false, inferred: true, deletable: false, stoppable: false };
        }
        if (fs.lstat(log) || fs.lstat(progress))
            return { id: '', state: 'interrupted', source: 'native', resumable: false,
                authoritative: false, inferred: !confirmedStopped, deletable: confirmedStopped,
                stoppable: false };
        return { state: 'idle', source: 'native', resumable: false, authoritative: false,
            inferred: false, deletable: false, stoppable: false };
    }

    function command(args, now, rt) {
        return withLock(() => {
            const activeCapable = !!(rt && rt.active_capable === true);
            const current = status(now, rt);
            if (args.action == 'start') {
                if (!activeCapable)
                    return { error: 'Native evidence recording is not active in the running FPE service. Enable it in Settings first.' };
                if (!validId(args.id))
                    return { error: 'Invalid capture identifier.' };
                if (current.state != 'idle' || fs.lstat(log) || fs.lstat(progress))
                    return { error: 'Stop and delete the existing capture before starting another.' };
                if (args.device != null && args.device != '')
                    return { error: 'Device-specific recording is deferred for native evidence captures.' };
                if (index(['reduced', 'detailed'], args.mode) < 0 || type(args.minutes) != 'int' ||
                    (args.minutes != 0 && (args.minutes < 5 || args.minutes > 1440)) ||
                    index(budgets, args.mib) < 0)
                    return { error: 'Choose reduced or detailed mode, a duration from 5 minutes to 24 hours or until stopped, and a RAM limit.' };
                const available = memoryAvailable();
                if (available != null && available < (args.mib + 16) * 1024)
                    return { error: 'There is too little free RAM for this capture limit.' };
                const req = { id: args.id, active: true, mode: args.mode, mib: args.mib };
                if (args.minutes > 0)
                    req.duration_seconds = args.minutes * 60;
                return writeJSONPrivate(control, req) ? { ok: true } : { error: 'Could not start the native capture.' };
            }
            if (args.action == 'resume') {
                if (!activeCapable)
                    return { error: 'Native evidence recording is not active in the running FPE service. Enable it in Settings first.' };
                if (!validId(args.id) || current.id != args.id || current.state != 'finished')
                    return { error: 'The capture changed or is not finished. Refresh its status before resuming.' };
                const curSeg = type(current.segment) == 'int' ? current.segment : 0;
                const reqSeg = args.segment ?? 0;
                if (type(reqSeg) != 'int' || reqSeg != curSeg)
                    return { error: 'The capture moved to another segment. Refresh its status before resuming.' };
                if (!current.resumable)
                    return { error: 'This capture cannot be resumed (RAM limit reached or capture did not finish cleanly).' };
                const remainingBytes = current.cap_bytes - current.bytes;
                const remMib = int((remainingBytes + 1048575) / 1048576);
                const available = memoryAvailable();
                if (available != null && available < (remMib + 16) * 1024)
                    return { error: 'There is too little free RAM to resume this capture.' };
                const attempt = nextAttempt(readJSON(control), readJSON(progress));
                return writeJSONPrivate(control, { id: args.id, active: true, resume: true,
                    segment: curSeg + 1, attempt }) ?
                    { ok: true } : { error: 'Could not resume the native capture.' };
            }
            if (args.action == 'stop') {
                if (!validId(args.id) || current.id != args.id || !current.stoppable)
                    return { error: 'No matching active capture to stop.' };
                const curSeg = type(current.segment) == 'int' ? current.segment : 0;
                const reqSeg = args.segment ?? 0;
                if (type(reqSeg) != 'int' || reqSeg != curSeg)
                    return { error: 'The capture moved to another segment. Refresh its status before stopping.' };
                const stopReq = { id: args.id, active: false };
                if (curSeg > 0) {
                    stopReq.segment = curSeg;
                    stopReq.attempt = nextAttempt(readJSON(control), readJSON(progress));
                }
                return writeJSONPrivate(control, stopReq) ?
                    { ok: true } : { error: 'Could not stop the native capture.' };
            }
            if (args.action == 'delete') {
                if (!current.deletable)
                    return { error: 'Cannot delete while the native writer may still be active or starting. Stop the capture and wait for it to finish, or stop FPE first.' };
                if (current.id && (!validId(args.id) || current.id != args.id))
                    return { error: 'The capture changed. Refresh its status before deleting.' };
                const curSeg = type(current.segment) == 'int' ? current.segment : 0;
                if (current.id && (args.segment ?? 0) != curSeg)
                    return { error: 'The capture moved to another segment. Refresh its status before deleting.' };
                // Remove request.json first so a stale active request can never re-trigger after status/log removal.
                for (let path in [control, control + '.next', progress, progress + '.next', log, log + '.next'])
                    if (fs.lstat(path) && !fs.unlink(path))
                        return { error: 'Could not delete the native capture.' };
                return { ok: true };
            }
            return { error: 'That action is unavailable for the current capture.' };
        });
    }

    function chunk(args) {
        if (unsafeDirectory())
            return { error: 'Unsafe native evidence directory.' };
        /* Read authoritative completed status directly without daemon capability discovery. */
        const result = readJSON(progress);
        const request = readJSON(control);
        const offset = args.offset;
        const resultSeg = type(result?.segment) == 'int' ? result.segment : 0;
        const reqSeg = args.segment ?? 0;
        if (!result || type(result) != 'object' || result.state != 'finished' ||
            pendingResume(request, result) || pendingCancel(request, result) ||
            !validId(args.id) || args.id != result.id ||
            type(reqSeg) != 'int' || reqSeg != resultSeg ||
            type(result.bytes) != 'int' || result.bytes <= 0 ||
            type(offset) != 'int' || offset < 0 || offset >= result.bytes || offset % chunkSize)
            return { error: 'The completed capture is unavailable.' };
        const st = fs.lstat(log);
        if (st?.type != 'file' || st.size != result.bytes)
            return { error: 'The capture size no longer matches its completed status.' };
        const file = fs.open(log, 'r');
        if (!file)
            return { error: 'Could not open the completed capture.' };
        const fst = fs.stat('/proc/self/fd/' + file.fileno());
        if (!sameRegularFile(st, fst) || fst.size != result.bytes) {
            file.close();
            return { error: 'The capture changed during download.' };
        }
        let header;
        try { header = json(file.read('line')); } catch (e) {}
        if (header?.type != 'capture' || header?.session != result.id || file.seek(offset) == null) {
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
