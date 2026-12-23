// SPDX-License-Identifier: Apache-2.0
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.resolve(__dirname, '../luci/root/www/luci-static/resources');

function loadLuciModule(relPath, deps = {}) {
	const src = fs.readFileSync(path.join(root, relPath), 'utf8');
	const requires = [];
	const body = src.replace(/'require\s+([^']+)'\s*;/g, (_, spec) => {
		const parts = spec.trim().split(/\s+as\s+/);
		const mod = parts[0].trim();
		const alias = (parts[1] || mod.split('.').pop()).trim();
		requires.push({ mod, alias });
		return '';
	});
	const allDeps = { baseclass: { extend: obj => obj }, ...deps };
	const argNames = requires.map(r => r.alias);
	const argValues = requires.map(r => {
		if (r.mod in allDeps) return allDeps[r.mod];
		throw new Error('Missing mock dependency: ' + r.mod);
	});
	const fn = vm.runInNewContext(`(function(${argNames.join(',')}) {\n${body}\n})`, {
		URL, URLSearchParams, Map, Set, Object, Array, Number, BigInt, String, Boolean, Math, JSON, Date, Promise, Error, RegExp, parseInt, isNaN, isFinite,
		performance: { now: () => Date.now() },
		_: s => s
	});
	return fn(...argValues);
}

async function main() {
	const cake = loadLuciModule('fpe/cake.js');
	const policy = loadLuciModule('fpe/policy.js');
	const flowrules = loadLuciModule('fpe/flowrules.js', { 'fpe.policy': policy });
	const ruleaudit = loadLuciModule('fpe/ruleaudit.js', { 'fpe.flowrules': flowrules });

	// Build 120 synthetic flows: 10 Voice (EF=46), 20 Video (CS4=32), 60 Best Effort (CS0=0), 30 Bulk (CS1=8)
	// First 100 are BE/Bulk/Video, last 10 are Voice -> tests cross-page tin filtering & counts!
	const activeRows = [];
	const pushFlow = (id, dscp, lastSeenUs) => activeRows.push({
		id: '0:' + id,
		worker: 0,
		source_ip: '192.0.2.42',
		destination_ip: '198.51.100.' + ((id % 200) + 1),
		source_port: 40000 + id,
		destination_port: 443,
		ip_protocol: 6,
		ip_family: 4,
		vlan: null,
		first_seen_us: lastSeenUs - 5000000,
		last_seen_us: lastSeenUs,
		forward_payload_bytes: 1000,
		reverse_payload_bytes: 2000,
		forward_dscp: dscp,
		reverse_dscp: dscp,
		inspection_complete: true,
		classification: 'detected',
		application: 'TLS',
		category: 'Web',
		protocol: 'TLS',
		hostname: 'example.test'
	});
	let id = 1;
	for (let i = 0; i < 60; i++) pushFlow(id++, 0, 2000000000 - id * 1000);
	for (let i = 0; i < 30; i++) pushFlow(id++, 8, 2000000000 - id * 1000);
	for (let i = 0; i < 20; i++) pushFlow(id++, 26, 2000000000 - id * 1000);
	for (let i = 0; i < 9; i++) pushFlow(id++, 46, 2000000000 - id * 1000);
	// One Voice flow marked via FPE decision while observed DSCP is still CS0 (tests decision parity with flowEffectiveDscp)
	pushFlow(id++, 0, 2000000000 - id * 1000);
	activeRows[activeRows.length - 1].decision = { action: 'mark', requested_dscp: 46, enforcement: 'applied' };

	const rpcMock = {
		declare({ object, method }) {
			if (object === 'network.interface.lan' && method === 'status') {
				return async () => ({ 'ipv4-address': [{ address: '192.0.2.1', mask: 24 }] });
			}
			if (object === 'luci-rpc' && method === 'getHostHints') {
				return async () => ({ '02:00:00:00:00:42': { name: 'workstation', ipaddrs: ['192.0.2.42'] } });
			}
			if (object === 'luci.fpe' && method === 'vendors') {
				return async () => ({ prefixes: {} });
			}
			if (object === 'luci.fpe' && method === 'flows') {
				return async (feed, cursor) => {
					if (feed === 'recent') {
						return { source: 'native', state: 'disabled' };
					}
					const inst = '0123456789abcdef0123456789abcdef';
					const start = cursor ? Number(cursor.split('-')[1]) : 0;
					const chunk = activeRows.slice(start, start + 16);
					const next = start + 16 < activeRows.length ? inst + '-' + (start + 16) : null;
					return {
						source: 'native',
						state: 'ready',
						page: {
							version: 1,
							instance: inst,
							capture_side: 'lan',
							device: 'br-lan',
							flows: chunk,
							cursor: next
						}
					};
				};
			}
			return async () => ({});
		}
	};

	const provider = loadLuciModule('fpe/provider.js', {
		rpc: rpcMock,
		'fpe.cake': cake,
		'fpe.flowrules': flowrules
	});

	// 1. deviceChoices() passes LAN prefixes and returns non-empty devices
	const devices = await provider.deviceChoices();
	assert.strictEqual(Object.keys(devices).length, 1, 'deviceChoices() must orient LAN flows and populate devices');
	assert.strictEqual(devices['02:00:00:00:00:42'], 'workstation');

	// 2. sampleReviewFlows() & ruleaudit handle native_state='disabled' (flows===undefined) and fall back to active
	const sample = await provider.sampleReviewFlows(256, 0);
	assert.strictEqual(sample.recent_disabled, true);
	assert.strictEqual(sample.sampled_feed, 'active');
	assert(Array.isArray(sample.flows) && sample.flows.length === 120);
	const auditRes = ruleaudit.analyze([], sample.flows);
	assert.strictEqual(auditRes.eligible, 120);

	// 3. Tin-chip counts and tin filtering match full filtered dataset across pages (limit=100)
	const prefixes = await provider.lanPrefixes();
	const allPage = await provider.queryFlows(100, 0, { feed: 'active', prefixes, sort: 'last_seen', direction: 'desc' });
	assert.deepStrictEqual({ ...allPage.tin_counts }, { all: 120, voice: 10, video: 20, 'best-effort': 60, bulk: 30 });
	assert.strictEqual(allPage.total, 120);
	assert.strictEqual(allPage.flows.length, 100);
	// All 10 Voice flows are at the tail (indices 110..119), outside page 1 of unfiltered results!
	const voicePage = await provider.queryFlows(100, 0, { feed: 'active', prefixes, tin: 'voice', sort: 'last_seen', direction: 'desc' });
	assert.deepStrictEqual({ ...voicePage.tin_counts }, { all: 120, voice: 10, video: 20, 'best-effort': 60, bulk: 30 });
	assert.strictEqual(voicePage.total, 10);
	assert.strictEqual(voicePage.flows.length, 10);
	assert.strictEqual(voicePage.truncated, false);

	// 4. Display options column grouping regex puts lifetime, first, seen in Counters and time
	const liveSrc = fs.readFileSync(path.join(root, 'view/fpe/liveflows.js'), 'utf8');
	const m = liveSrc.match(/var group=\/([^/]+)\/\.test\(field\)\?'QoS':\s*\/([^/]+)\/\.test\(field\)\?'DPI evidence':\s*\/([^/]+)\/\.test\(field\)\?'Counters and time':'Connection';/);
	assert(m, 'Column grouping regex must be present in liveflows.js');
	const qosRe = new RegExp(m[1]), dpiRe = new RegExp(m[2]), cntRe = new RegExp(m[3]);
	const groupOf = f => qosRe.test(f) ? 'QoS' : dpiRe.test(f) ? 'DPI evidence' : cntRe.test(f) ? 'Counters and time' : 'Connection';
	for (const f of ['traffic', 'lifetime', 'first', 'seen'])
		assert.strictEqual(groupOf(f), 'Counters and time', `${f} must group under Counters and time`);
	assert.strictEqual(groupOf('dscp'), 'QoS');
	assert.strictEqual(groupOf('device'), 'Connection');
	assert.strictEqual(groupOf('application'), 'DPI evidence');

	// 4b. Bottom pagination controls must be initialized before initial redraw() in liveflows.js
	const initBottomIdx = liveSrc.indexOf("var previousBottom = button('Previous')");
	const firstRedrawAfterInit = liveSrc.indexOf('redraw();', liveSrc.indexOf('controlsByField'));
	assert(initBottomIdx > 0 && firstRedrawAfterInit > initBottomIdx,
		'previousBottom/nextBottom/pageLabelBottom must be initialized before initial redraw()');

	// 5. No internal #83 references in settings.js and consistent CSS cache-buster (?v=N, N >= 38)
	const settingsSrc = fs.readFileSync(path.join(root, 'view/fpe/settings.js'), 'utf8');
	assert(!settingsSrc.includes('#83'), 'settings.js must not reference internal #83 trial');
	const cssVerMatch = liveSrc.match(/fpe\.css',\s*'\?v=(\d+)'/);
	assert(cssVerMatch && Number(cssVerMatch[1]) >= 38, 'CSS cache-buster must be >= ?v=38');
	assert(settingsSrc.includes(`'?v=${cssVerMatch[1]}'`), 'settings.js CSS cache-buster must match liveflows.js');

	console.log('LuCI #284 polish & P1 bug-fix unit checks passed (deviceChoices, Recent disabled fallback, full-dataset tin filtering/counts, column grouping, hygiene).');
}

main().catch(err => {
	console.error(err);
	process.exit(1);
});
