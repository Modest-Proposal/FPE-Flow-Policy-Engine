'use strict';

import * as fs from 'fs';
import { nativeStore } from '/usr/share/ucode/fpe/native-evidence.uc';

const dir = ARGV[0] || '/tmp/fpe-native-evidence-test';
const lock = dir + '.lock';
fs.mkdir(dir, 0700);
const st = nativeStore(dir, lock);
const id1 = '11111111111111111111111111111111';
const id2 = '22222222222222222222222222222222';
const rtActive = { active_capable: true, running: true, confirmed_stopped: false };
const rtStopped = { active_capable: false, running: false, confirmed_stopped: true };
const rtUnconfirmedStopped = { active_capable: false, running: false, confirmed_stopped: false };
const rtRunningUncertain = { active_capable: false, running: true, confirmed_stopped: false };
const rtUnknown = null;

function assert(cond, msg) {
    if (!cond) {
        warn('FAIL: ' + msg + '\n');
        exit(1);
    }
}

assert(st.status(100, rtStopped).state == 'idle', 'initial idle');
assert(st.command({ action: 'start', id: id1, mode: 'reduced', minutes: 15, mib: 8 }, 100, rtStopped).error, 'reject when not active_capable');
assert(st.command({ action: 'resume', id: id1 }, 100, rtActive).error, 'reject resume when idle');
assert(st.command({ action: 'start', id: id1, mode: 'reduced', device: '192.168.1.5', minutes: 15, mib: 8 }, 100, rtActive).error, 'reject device');
assert(st.command({ action: 'start', id: id1, mode: 'raw', minutes: 15, mib: 8 }, 100, rtActive).error, 'reject raw mode');
assert(st.command({ action: 'start', id: id1, mode: 'reduced', minutes: 15, mib: 8 }, 100, rtActive).ok, 'start reduced');

const req = json(fs.readfile(dir + '/request.json'));
assert(req.id == id1 && req.active === true && req.mode == 'reduced' && req.mib == 8 && req.duration_seconds == 900, 'exact native request shape');
assert(!('requested' in req) && !('expires' in req) && !('device' in req) && !('segment' in req), 'no legacy keys in request.json');
assert(st.status(101, rtActive).state == 'starting', 'starting state');
assert(st.command({ action: 'start', id: id2, mode: 'detailed', minutes: 0, mib: 16 }, 101, rtActive).error, 'reject duplicate start');
assert(st.command({ action: 'delete', id: id1 }, 101, rtActive).error, 'reject delete while starting');
// Pending start with uncertain/unknown capability must fail closed on delete, while still allowing stop
const pendUncertain = st.status(101, rtRunningUncertain);
assert(pendUncertain.inferred === true && pendUncertain.deletable === false && pendUncertain.stoppable === true, 'pending start uncertain fails closed');
assert(st.command({ action: 'delete', id: id1 }, 101, rtRunningUncertain).error, 'reject delete during pending start with uncertain capability');
assert(st.command({ action: 'delete', id: id1 }, 101, rtUnknown).error, 'reject delete during pending start with unknown capability');
assert(st.command({ action: 'stop', id: id2 }, 101, rtActive).error, 'reject stale stop');
assert(st.command({ action: 'stop', id: id1 }, 101, rtRunningUncertain).ok, 'stop allowed on pending start even when capability uncertain');
const reqStop = json(fs.readfile(dir + '/request.json'));
assert(reqStop.id == id1 && reqStop.active === false && length(keys(reqStop)) == 2, 'exact stop request shape');
// Pending Stop before core writes status/log must NOT expose idle or allow a new Start
const pendStop = st.status(102, rtActive);
assert(pendStop.state == 'stopping' && pendStop.inferred === true && pendStop.deletable === false && pendStop.stoppable === false, 'pending stop stays unresolved');
assert(st.command({ action: 'start', id: id2, mode: 'reduced', minutes: 15, mib: 8 }, 102, rtActive).error, 'reject new start during pending stop');
assert(st.command({ action: 'delete', id: id1 }, 102, rtUnconfirmedStopped).error, 'reject delete during pending stop when termination unconfirmed');
assert(st.status(102, rtStopped).deletable === true, 'confirmed stopped allows recovery of pending stop');

// Stale heartbeat on live recording writer: inferred interrupted, NOT deletable, STILL stoppable
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'recording', updated: 100, records: 3, bytes: 200, dropped: 0 }));
const staleLive = st.status(120, rtActive);
assert(staleLive.state == 'interrupted' && staleLive.inferred === true && staleLive.deletable === false && staleLive.stoppable === true, 'stale heartbeat inferred not deletable');
assert(st.command({ action: 'delete', id: id1 }, 120, rtActive).error, 'reject delete on stale heartbeat while running');
assert(st.command({ action: 'delete', id: id1 }, 120, rtUnconfirmedStopped).error, 'reject delete when running=false lacks positive termination proof');
assert(st.command({ action: 'delete', id: id1 }, 120, rtUnknown).error, 'reject delete on stale heartbeat when runtime unknown');
assert(st.command({ action: 'stop', id: id1 }, 120, rtActive).ok, 'stop still works on stale heartbeat');
// Once service is positively confirmed stopped, crashed recording IS deletable
const staleStopped = st.status(120, rtStopped);
assert(staleStopped.state == 'interrupted' && staleStopped.inferred === false && staleStopped.deletable === true, 'confirmed stopped allows delete');

// Old r51 native capture lacking cap_bytes: explicitly download-only (resumable: false)
const r51Log = sprintf('%J\n%J\n',
    { type: 'capture', version: 2, source: 'native', session: id1, mode: 'reduced' },
    { type: 'end', reason: 'stopped', records: 0, dropped: 0 });
fs.writefile(dir + '/events.jsonl', r51Log);
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'stopped', segment: 0,
      records: 0, bytes: length(r51Log), dropped: 0 }));
const r51St = st.status(124, rtActive);
assert(r51St.state == 'finished' && r51St.authoritative === true && r51St.resumable === false && r51St.deletable === true, 'r51 capture without cap_bytes is download-only');
assert(st.command({ action: 'resume', id: id1, segment: 0 }, 124, rtActive).error, 'reject resume on r51 capture lacking cap_bytes');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).done === true, 'r51 capture still downloadable');

// Authoritative finished capture: chunk download needs NO runtime capability discovery
const logData = sprintf('%J\n%J\n',
    { type: 'capture', version: 2, source: 'native', session: id1, mode: 'reduced', cap_bytes: 8 * 1024 * 1024 },
    { type: 'end', segment: 0, reason: 'stopped', records: 0, dropped: 0 });
fs.writefile(dir + '/events.jsonl', logData);
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'stopped', segment: 0,
      cap_bytes: 8 * 1024 * 1024, duration_seconds: 900, records: 0, bytes: length(logData), dropped: 0 }));
const finSt = st.status(125, rtStopped);
assert(finSt.state == 'finished' && finSt.authoritative === true && finSt.deletable === true && finSt.resumable === false, 'authoritative finished state (stopped daemon not resumable)');
const finActive = st.status(125, rtActive);
assert(finActive.resumable === true, 'finished stopped capture with headroom is resumable when active');
const blk = st.chunk({ id: id1, offset: 0, segment: 0 });
assert(blk.done === true && b64dec(blk.data) == logData, 'chunk download works without capability args');
assert(st.chunk({ id: id2, offset: 0, segment: 0 }).error, 'reject wrong id chunk');
assert(st.chunk({ id: id1, offset: 1, segment: 0 }).error, 'reject unaligned offset chunk');
assert(st.chunk({ id: id1, offset: 0, segment: 1 }).error, 'reject future segment chunk');

// Write-error-restored prefix (resume_blocked: true) is explicitly download-only while preserving completed data
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'stopped', segment: 0,
      cap_bytes: 8 * 1024 * 1024, duration_seconds: 900, records: 0, bytes: length(logData), dropped: 0,
      resume_blocked: true, resume_error: 'Resumed segment hit a write error; restored the previously completed capture (download-only).' }));
const wbSt = st.status(125, rtActive);
assert(wbSt.state == 'finished' && wbSt.authoritative === true && wbSt.resumable === false && wbSt.deletable === true, 'write-error-restored prefix is download-only');
assert(st.command({ action: 'resume', id: id1, segment: 0 }, 125, rtActive).error, 'reject resume when resume_blocked');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).done === true, 'completed data remains downloadable when resume_blocked');

// Non-resumable reasons (size-limit, low-memory) must reject resume
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'size-limit', segment: 0,
      cap_bytes: 8 * 1024 * 1024, records: 0, bytes: length(logData), dropped: 0 }));
assert(st.status(125, rtActive).resumable === false, 'size-limit not resumable');
assert(st.command({ action: 'resume', id: id1, segment: 0 }, 125, rtActive).error, 'reject resume on size-limit');

// Restore resumable duration-finished status and test Resume -> failed -> retry (new attempt) -> cancel -> ack
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'duration', segment: 0,
      cap_bytes: 8 * 1024 * 1024, duration_seconds: 900, records: 0, bytes: length(logData), dropped: 0 }));
assert(st.status(125, rtActive).resumable === true, 'duration-finished capture with headroom is resumable');
assert(st.command({ action: 'resume', id: id2, segment: 0 }, 125, rtActive).error, 'reject resume with stale id');
assert(st.command({ action: 'resume', id: id1, segment: 1 }, 125, rtActive).error, 'reject resume with wrong segment');
assert(st.command({ action: 'resume', id: id1, segment: 0 }, 125, rtActive).ok, 'resume attempt 1 accepted');
const reqRes1 = json(fs.readfile(dir + '/request.json'));
assert(reqRes1.id == id1 && reqRes1.active === true && reqRes1.resume === true && reqRes1.segment == 1 && reqRes1.attempt == 1, 'exact resume attempt 1 shape');
const pendRes = st.status(125, rtActive);
assert(pendRes.state == 'starting' && pendRes.segment == 1 && pendRes.resumable === false && pendRes.deletable === false && pendRes.stoppable === true, 'pending resume transitions to starting');
assert(st.command({ action: 'resume', id: id1, segment: 0 }, 125, rtActive).error, 'reject duplicate resume while pending');
assert(st.command({ action: 'delete', id: id1, segment: 0 }, 125, rtActive).error, 'reject delete while resume pending');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).error, 'reject chunk download while resume pending');

// Failed resume attempt 1 published by writer keeps segment 0 finished and downloadable
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'duration', segment: 0,
      cap_bytes: 8 * 1024 * 1024, duration_seconds: 900, records: 0, bytes: length(logData), dropped: 0,
      last_attempt: 1, failed_resume_segment: 1, failed_resume_attempt: 1, resume_error: 'Transient low RAM' }));
const failSt = st.status(126, rtActive);
assert(failSt.state == 'finished' && failSt.segment == 0 && failSt.resumable === true && failSt.resume_error == 'Transient low RAM', 'failed resume preserves finished state');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).done === true, 'segment 0 still downloadable after failed resume');

// Retry resume on same segment 1 gets attempt 2 and MUST transition to starting (not stay finished!)
assert(st.command({ action: 'resume', id: id1, segment: 0 }, 126, rtActive).ok, 'retry resume attempt 2 accepted');
const reqRes2 = json(fs.readfile(dir + '/request.json'));
assert(reqRes2.segment == 1 && reqRes2.attempt == 2, 'retry increments attempt');
const pendRetry = st.status(126, rtActive);
assert(pendRetry.state == 'starting' && pendRetry.segment == 1 && pendRetry.deletable === false, 'retry transitions to starting');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).error, 'chunk blocked during retry');

// Stop while Resume is pending: stale segment-0 stop rejected; segment-1 stop keeps state stopping until writer acks
assert(st.command({ action: 'stop', id: id1, segment: 0 }, 126, rtActive).error, 'reject stale segment-0 stop during segment-1 pending resume');
assert(st.command({ action: 'stop', id: id1, segment: 1 }, 126, rtActive).ok, 'stop pending segment-1 resume accepted');
const reqCancel = json(fs.readfile(dir + '/request.json'));
assert(reqCancel.active === false && reqCancel.segment == 1 && reqCancel.attempt == 3, 'cancel preserves unresolved segment and attempt');
const pendCancelSt = st.status(126, rtActive);
assert(pendCancelSt.state == 'stopping' && pendCancelSt.inferred === true && pendCancelSt.deletable === false && pendCancelSt.resumable === false, 'pending cancel stays stopping until writer ack');
assert(st.command({ action: 'delete', id: id1, segment: 0 }, 126, rtActive).error, 'delete blocked during pending cancel');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).error, 'download blocked during pending cancel');
// Confirmed stopped while pendingCancel is still unacknowledged: status() and chunk() MUST agree (neither claims finished downloadable!)
const stoppedCancelSt = st.status(126, rtStopped);
assert(stoppedCancelSt.state == 'interrupted' && stoppedCancelSt.reason == 'resume-pending' && stoppedCancelSt.deletable === true && stoppedCancelSt.resume_error, 'confirmedStopped pendingCancel agrees with chunk rejection');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).error, 'chunk still rejects unacknowledged pendingCancel');
// Writer acknowledges cancellation on segment 0 (before-writer-read path)
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'duration', segment: 0,
      cap_bytes: 8 * 1024 * 1024, duration_seconds: 900, records: 0, bytes: length(logData), dropped: 0,
      last_attempt: 3 }));
const ackCancelSt = st.status(127, rtActive);
assert(ackCancelSt.state == 'finished' && ackCancelSt.segment == 0 && ackCancelSt.resumable === true && ackCancelSt.deletable === true, 'writer cancel ack restores finished state');

// Interrupted publication (file grew beyond status.bytes): NEVER claim finished downloadable even if confirmedStopped
fs.writefile(dir + '/events.jsonl', logData + '{"type":"resume","segment":1}\n');
const mismatchStopped = st.status(127, rtStopped);
assert(mismatchStopped.state == 'interrupted' && mismatchStopped.reason == 'write-error' && mismatchStopped.deletable === true && mismatchStopped.resumable === false, 'size mismatch never advertises finished downloadable');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).error, 'chunk rejects mismatched file size');

// Segment 1 completed: stale segment 0 stop/resume/delete/download all rejected, segment 1 succeeds
const seg1Data = logData + sprintf('%J\n%J\n',
    { type: 'resume', segment: 1, seconds: 5, gap_seconds: 2, previous_reason: 'duration', continuity: 'same_process' },
    { type: 'end', segment: 1, reason: 'stopped', records: 0, dropped: 0 });
fs.writefile(dir + '/events.jsonl', seg1Data);
fs.writefile(dir + '/status.json', sprintf('%J\n',
    { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'stopped', segment: 1,
      cap_bytes: 8 * 1024 * 1024, duration_seconds: 900, records: 0, bytes: length(seg1Data), dropped: 0, last_attempt: 4 }));
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).error, 'reject stale segment 0 download after segment 1 finished');
assert(st.chunk({ id: id1, offset: 0, segment: 1 }).done === true, 'segment 1 download succeeds');
assert(st.command({ action: 'resume', id: id1, segment: 0 }, 127, rtActive).error, 'reject stale segment 0 resume on segment 1');
assert(st.command({ action: 'delete', id: id1, segment: 0 }, 127, rtActive).error, 'reject stale segment 0 delete on segment 1');
assert(st.command({ action: 'delete', id: id1 }, 127, rtActive).error, 'reject omitted-segment delete on segment 1');
assert(st.command({ action: 'delete', id: id2, segment: 1 }, 127, rtStopped).error, 'reject wrong id delete');
assert(st.command({ action: 'delete', id: id1, segment: 1 }, 127, rtActive).ok, 'delete authoritative finished segment 1');
assert(!fs.stat(dir + '/request.json') && !fs.stat(dir + '/status.json') && !fs.stat(dir + '/events.jsonl'), 'all files removed');
assert(st.status(128, rtActive).state == 'idle', 'back to idle');

// Batch B (#332): request.json must be mode 0644 even under umask 077.
assert(st.command({ action: 'start', id: id1, mode: 'reduced', minutes: 15, mib: 8 }, 130, rtActive).ok, 'start under umask 077');
const reqStat = fs.lstat(dir + '/request.json');
assert(reqStat && reqStat.type == 'file' && reqStat.perm?.group_read === true && reqStat.perm?.other_read === true,
    'request.json must remain group/world readable (0644) under umask 077');

// Batch B (#332): flock contention, legacy mkdir-lock recovery, and symlink guards.
const blocker = fs.open(lock, 'a', 0600);
assert(blocker && blocker.lock('xn') === true, 'test acquires flock');
const contended = st.command({ action: 'stop', id: id1 }, 131, rtActive);
assert(contended.error && index(contended.error, 'in progress') >= 0, 'command reports flock contention');
blocker.close();
assert(st.command({ action: 'stop', id: id1 }, 132, rtActive).ok, 'stop succeeds after flock released');

// Legacy directory lock recovery
fs.unlink(lock);
assert(fs.mkdir(lock, 0700), 'create legacy mkdir lock');
assert(st.command({ action: 'delete', id: id1 }, 133, rtStopped).ok, 'withLock removes legacy dir lock and runs delete');
assert(fs.lstat(lock)?.type == 'file', 'lock is now regular flock file');

// Symlink lock rejected cleanly
fs.unlink(lock);
assert(fs.symlink(dir + '/nonexistent', lock), 'create symlink lock');
const symLock = st.command({ action: 'start', id: id1, mode: 'reduced', minutes: 15, mib: 8 }, 134, rtActive);
assert(symLock.error && index(symLock.error, 'Unsafe') >= 0, 'symlink lock rejected');
fs.unlink(lock);

// Symlink request/status/events rejected cleanly by readJSON() and chunk()
fs.writefile(dir + '/real.json', sprintf('%J\n', { id: id1, source: 'native', mode: 'reduced', state: 'finished', reason: 'stopped', segment: 0, cap_bytes: 8 * 1024 * 1024, duration_seconds: 900, records: 0, bytes: length(logData), dropped: 0 }));
fs.writefile(dir + '/real.log', logData);
fs.symlink(dir + '/real.json', dir + '/status.json');
fs.symlink(dir + '/real.log', dir + '/events.jsonl');
assert(st.status(135, rtActive).state == 'interrupted', 'symlink status/log never treated as authoritative finished');
assert(st.chunk({ id: id1, offset: 0, segment: 0 }).error, 'chunk rejects symlink log');
fs.unlink(dir + '/status.json');
fs.unlink(dir + '/events.jsonl');
fs.unlink(dir + '/real.json');
fs.unlink(dir + '/real.log');
fs.unlink(lock);
print('UCODE_NATIVE_STORE_OK\n');
