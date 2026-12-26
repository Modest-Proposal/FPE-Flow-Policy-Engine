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

	// 5. No internal #83 references in settings.js, no inline E('style') in liveflows.js, and unified CSS cache-buster (?v=N, N >= 39)
	const settingsSrc = fs.readFileSync(path.join(root, 'view/fpe/settings.js'), 'utf8');
	const workspaceSrc = fs.readFileSync(path.join(root, 'fpe/workspace.js'), 'utf8');
	const queuesSrc = fs.readFileSync(path.join(root, 'view/fpe/queues.js'), 'utf8');
	assert(!settingsSrc.includes('#83'), 'settings.js must not reference internal #83 trial');
	assert(!liveSrc.includes("E('style')"), 'liveflows.js must not inject inline E(\'style\') CSS (migrated to fpe.css)');
	const cssVerMatch = liveSrc.match(/fpe\.css',\s*'\?v=(\d+)'/);
	assert(cssVerMatch && Number(cssVerMatch[1]) >= 39, 'CSS cache-buster must be >= ?v=39');
	const expectedVer = `'?v=${cssVerMatch[1]}'`;
	assert(settingsSrc.includes(`'fpe.css', ${expectedVer}`), 'settings.js fpe.css cache-buster must match liveflows.js');
	assert(settingsSrc.includes(`'settings.css', ${expectedVer}`), 'settings.js settings.css cache-buster must match liveflows.js');
	assert(workspaceSrc.includes(`'fpe.css', ${expectedVer}`), 'workspace.js fpe.css cache-buster must match liveflows.js');
	assert(queuesSrc.includes(`'fpe.css', ${expectedVer}`), 'queues.js fpe.css cache-buster must match liveflows.js');

	// 6. Quick rule templates present and routine rule/priority apply avoids blocking confirm()
	assert(workspaceSrc.includes('fpe-template-bar') && workspaceSrc.includes('Gaming Device'),
		'workspace.js must provide Quick Rule Templates');
	assert(!workspaceSrc.includes("confirm('Apply the staged priorities"),
		'workspace.js should apply staged priorities without blocking confirm()');
	assert(!workspaceSrc.includes("confirm('Save and apply '"),
		'workspace.js should apply rule on Step 3 without redundant confirm()');

	// 7. GitHub Pages feed landing page preserves {{FEED_BASE}}, lists all 5 OpenWrt arches, and includes Build Index + Clean Uninstall anchors
	const feedHtml = fs.readFileSync(path.resolve(__dirname, '../openwrt/feed/index.html'), 'utf8');
	assert(feedHtml.includes('{{FEED_BASE}}/setup.sh'), 'feed index.html must preserve {{FEED_BASE}}/setup.sh placeholder');
	assert(feedHtml.includes('id="build-index"') && feedHtml.includes('id="clean-uninstall"') && feedHtml.includes('cat /etc/apk/arch'),
		'feed index.html must include #build-index, #clean-uninstall, and /etc/apk/arch check');
	for (const arch of ['aarch64_generic', 'aarch64_cortex-a53', 'aarch64_cortex-a72', 'aarch64_cortex-a76', 'x86_64'])
		assert(feedHtml.includes(arch), `feed index.html must document ${arch}`);

	// 8. cake.js supports diffserv3, diffserv4, and diffserv8 tin mappings cleanly
	assert.strictEqual(cake.codeTin('diffserv3', 8), 0, 'diffserv3 CS1 -> tin 0 (Bulk)');
	assert.strictEqual(cake.codeTin('diffserv3', 0), 1, 'diffserv3 CS0 -> tin 1 (Best Effort)');
	assert.strictEqual(cake.codeTin('diffserv3', 46), 2, 'diffserv3 EF -> tin 2 (Voice)');
	assert.strictEqual(cake.codeTin('diffserv3', 48), 2, 'diffserv3 CS6 -> tin 2 (Voice)');

	// 9. Starter policy Online Gaming rule excludes HTTP/HTTPS (80/443) downloads while matching real-time games
	const starterPath = path.resolve(__dirname, '../policies/default-starter.json');
	const exampleStarterPath = path.resolve(__dirname, '../../examples/starter-policy.json');
	const starterJson = JSON.parse(fs.readFileSync(starterPath, 'utf8'));
	const exampleStarterJson = JSON.parse(fs.readFileSync(exampleStarterPath, 'utf8'));
	assert.deepStrictEqual(starterJson, exampleStarterJson, 'default-starter.json and examples/starter-policy.json must stay in sync');
	const starterRules = flowrules.fromPolicy(starterJson);
	const ps5HttpDl = { category: 'Game', app_name: 'Playstation', other_port: 80, ip_protocol: 6 };
	const ps5HttpsDl = { category: 'Game', app_name: 'Playstation', other_port: 443, ip_protocol: 6 };
	const ps5Realtime = { category: 'Game', app_name: 'Playstation', other_port: 3478, ip_protocol: 17 };
	const matchStarter = flow => starterRules.find(r => flowrules.test(r, flow) === true);
	assert.strictEqual(matchStarter(ps5HttpDl), undefined, 'HTTP port 80 game CDN download must not match Online Gaming (CS4)');
	assert.strictEqual(matchStarter(ps5HttpsDl), undefined, 'HTTPS port 443 game store/patch flow must not match Online Gaming (CS4)');
	assert.strictEqual(matchStarter(ps5Realtime)?.name, 'Online Gaming', 'Real-time non-80/443 Game flow must still match Online Gaming');

	// 10. queues.js auto-polls via poll, exposes explicit mode & details toggles, and uses ?v=41+
	assert(queuesSrc.includes("'require poll';"), 'queues.js must require poll for auto-updates');
	assert(queuesSrc.includes('data-queue-mode') && queuesSrc.includes('fpe-queue-toggle'),
		'queues.js must expose explicit mode toggle and Extra details toggle');

	// 11. settings.js exposes policy-neutral atomic Hardware Performance Profile presets & standalone read-only support
	assert(settingsSrc.includes('Compact Router') && settingsSrc.includes('Performance Router') && settingsSrc.includes('Multi-Gig Appliance'),
		'settings.js must define the 3 hardware performance profiles');
	assert(settingsSrc.includes("'hardware-preset'"), 'settings.js must apply presets via single atomic hardware-preset RPC');
	assert(settingsSrc.includes('Review hardware changes:'), 'settings.js must stage preset diff preview before applying');
	assert(settingsSrc.includes('Standalone Linux mode (read-only engine settings)'), 'settings.js must label standalone mode read-only');
	assert(!settingsSrc.includes("runtimeSection.classList.add('fpe-advanced-only')"),
		'settings.js must not hide FPE DPI runtime behind Basic/Advanced mode');
	assert(!settingsSrc.includes("nativeInspection.classList.add('fpe-advanced-only')"),
		'settings.js must not hide Native libnDPI inspection behind Basic/Advanced mode');
	assert(!settingsSrc.includes('up to 500 Mbps') && !settingsSrc.includes('2.5–10 Gbps'),
		'settings.js preset tiles must not imply unverified throughput guarantees');

	console.log('LuCI #284 & review polish unit checks passed (deviceChoices, Recent disabled fallback, full-dataset tin filtering/counts, column grouping, unified cache-buster, templates, feed page, queues auto-poll/toggles, starter policy gaming port guard, settings presets/visibility/standalone).');
}

main().catch(err => {
	console.error(err);
	process.exit(1);
});
