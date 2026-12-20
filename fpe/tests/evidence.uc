'use strict';

// Run as ucode fpe/tests/evidence.uc <empty-test-directory>.
import * as fs from 'fs';
import { store } from '../luci/root/usr/share/ucode/fpe/evidence.uc';

const dir = ARGV[0];
const evidence = store(dir);
const id = '11111111111111111111111111111111';
const log = dir + '/events.jsonl';
const request = dir + '/request.json';
const progress = dir + '/status.json';
const data = sprintf('%J\n', { session: id }) + sprintf('%050000d\n', 1);

assert(evidence.status(100).state == 'idle');
fs.writefile(request, sprintf('%J', { id, requested: 100, expires: 400, mib: 8 }));
assert(evidence.status(100).state == 'starting');
fs.writefile(progress, sprintf('%J', { id, state: 'recording', updated: 101 }));
assert(evidence.status(102).remaining == 298);
assert(evidence.command({ action: 'delete', id }, 102).error);
assert(evidence.status(110).state == 'interrupted');

fs.writefile(log, data);
fs.writefile(progress, sprintf('%J', { id, state: 'finished', bytes: length(data) }));
assert(evidence.status(110).resumable);
for (let action in ['start', 'resume', 'stop'])
    assert(evidence.command({ action, id }, 110).error);
assert(evidence.chunk({ id, segment: 1, offset: 0 }, 110).error);
assert(evidence.chunk({ id, offset: 1 }, 110).error);
const first = evidence.chunk({ id, offset: 0 }, 110);
assert(!first.done && first.next == 48 * 1024);
const last = evidence.chunk({ id, offset: first.next }, 110);
assert(last.done && b64dec(first.data) + b64dec(last.data) == data);
assert(evidence.command({ action: 'delete', id }, 110).ok);
assert(!fs.stat(log) && !fs.stat(progress) && !fs.stat(request));
assert(evidence.status(110).state == 'idle');
