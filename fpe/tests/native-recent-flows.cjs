'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const resources = path.resolve(__dirname, '../luci/root/www/luci-static/resources');
const providerSrc = fs.readFileSync(path.join(resources, 'fpe/provider.js'), 'utf8');
const liveflowsSrc = fs.readFileSync(path.join(resources, 'view/fpe/liveflows.js'), 'utf8');
const settingsSrc = fs.readFileSync(path.join(resources, 'view/fpe/settings.js'), 'utf8');

const recentPage = {
	version: 1, instance: '0123456789abcdef0123456789abcdef', device: 'br-lan', capture_side: 'lan', cursor: null,
	flows: [
		{ id: '0:10', worker: 0, source_ip: '192.168.1.10', destination_ip: '198.51.100.2', source_port: 50010, destination_port: 443,
			ip_protocol: 6, ip_family: 4, vlan: null, first_seen_us: 1000000, last_seen_us: 2000000, ended_us: 2500000,
			retire_reason: 'destroy', identity: 'confirmed', conntrack_id: 21, first_direction: 'original',
			classification: 'detected', inspection_complete: false, application: 'TLS', protocol: 'TLS', category: 'Web',
			hostname: 'example.com', forward_payload_bytes: 1200, reverse_payload_bytes: 3400, forward_packets: 5, reverse_packets: 8,
			forward_dscp: 0, reverse_dscp: 46, evaluation: { rule: 'r1', action: 'mark', requested_dscp: 34 },
			decision: { rule: 'r1', action: 'mark', requested_dscp: 34, enforcement: 'unavailable' } },
		{ id: '1:11', worker: 1, source_ip: '192.168.1.10', destination_ip: '198.51.100.3', source_port: 50011, destination_port: 53,
			ip_protocol: 17, ip_family: 4, vlan: null, first_seen_us: 1000000, last_seen_us: 3000000, ended_us: 3500000,
			retire_reason: 'idle', identity: 'confirmed', conntrack_id: 22, first_direction: 'original',
			classification: 'guessed', inspection_complete: false, application: 'DNS', protocol: 'DNS', category: 'Network',
			hostname: null, forward_payload_bytes: 80, reverse_payload_bytes: 120, forward_packets: 1, reverse_packets: 1,
			forward_dscp: 26, reverse_dscp: 26, decision: null }
	]
};

const activePage = {
	version: 1, instance: '0123456789abcdef0123456789abcdef', device: 'br-lan', capture_side: 'lan', cursor: null,
	flows: [
		{ id: '0:12', worker: 0, source_ip: '192.168.1.10', destination_ip: '198.51.100.4', source_port: 50012, destination_port: 443,
			ip_protocol: 6, ip_family: 4, vlan: null, first_seen_us: 1000000, last_seen_us: 4000000,
			identity: 'confirmed', conntrack_id: 23, first_direction: 'original',
			classification: 'detected', inspection_complete: true, application: 'TLS', protocol: 'TLS', category: 'Web',
			hostname: null, forward_payload_bytes: 500, reverse_payload_bytes: 1500, forward_packets: 4, reverse_packets: 6,
			forward_dscp: 0, reverse_dscp: 0, decision: null }
	]
};

let recentState = 'disabled';
let recentFallback = null;
let recentFlowsCap = null;
const detailCalls = [];
const rpc = {
	declare: ({ method }) => async (...args) => {
		if (method === 'flows') {
			const feed = typeof args[0] === 'boolean' ? args[1] : args[0];
			if (feed === 'recent') {
				const extra = recentFallback ? { recent_fallback: recentFallback, ...(recentFlowsCap != null ? { recent_flows: recentFlowsCap } : {}) } : {};
				return recentState === 'ready' ? { source: 'native', state: 'ready', page: recentPage, ...extra } :
					{ source: 'native', state: recentState, ...extra };
			}
			return { source: 'native', state: 'ready', page: activePage };
		}
		if (method === 'inspect_flow') {
			detailCalls.push({ key: args[0], feed: args[1] });
			const pool = args[1] === 'recent' ? recentPage.flows : activePage.flows;
			const found = pool.find(row => row.id === args[0].id);
			return found ? { state: 'ready', flow: found } : { state: 'flow_gone' };
		}
		return {};
	}
};

const provider = new Function('baseclass', 'rpc', 'flowrules', 'cake', 'L', providerSrc)(
	{ extend: o => o }, rpc, { decision: () => ({}) }, { codeTin: () => 1 }, { url: (...a) => a.join('/') }
);

async function verify() {
	// 1. Disabled state returned cleanly, including low-memory fallback propagation.
	recentFallback = 'low_memory_disabled';
	recentFlowsCap = 0;
	const disabled = await provider.queryFlows(50, 0, { feed: 'recent', prefixes: '192.168.1.0/24' });
	assert.equal(disabled.source, 'native');
	assert.equal(disabled.native_state, 'disabled');
	assert.equal(disabled.recent_fallback, 'low_memory_disabled');
	assert.equal(disabled.recent_flows, 0);

	// 2. Enabled recent feed returns terminal snapshots with no live rates and capped fallback.
	recentState = 'ready';
	recentFallback = 'low_memory_capped';
	recentFlowsCap = 64;
	const recent = await provider.queryFlows(50, 0, { feed: 'recent', prefixes: '192.168.1.0/24' });
	assert.equal(recent.recent_fallback, 'low_memory_capped');
	assert.equal(recent.recent_flows, 64);
	assert.equal(recent.source, 'native');
	assert.equal(recent.native_state, 'ready');
	assert.equal(recent.flows.length, 2);
	const byId = Object.fromEntries(recent.flows.map(f => [f.conntrack_id, f]));
	assert.equal(byId[21].retired, true);
	assert.equal(byId[21].retire_reason, 'destroy');
	assert.equal(byId[21].ended_at, 2500);
	assert.equal(byId[21].dpi_complete, false);
	assert.equal(byId[21].upload, 1200);
	assert.equal(byId[21].download, 3400);
	assert.equal(byId[21].upload_dscp, 0);
	assert.equal(byId[21].download_dscp, 46);
	assert.equal(byId[21].payload_rate_state, 'retired');
	assert.equal(byId[21].forward_payload_rate, undefined);
	assert.equal(byId[21].upload_payload_rate, undefined);
	assert.equal(byId[22].retire_reason, 'idle');

	// 3. Selected detail routes recent vs active feeds accurately.
	const recentDetail = await provider.nativeDetail(byId[21]);
	assert.equal(recentDetail.state, 'ready');
	assert.equal(recentDetail.flow.retire_reason, 'destroy');
	const active = await provider.queryFlows(50, 0, { feed: 'active', prefixes: '192.168.1.0/24' });
	assert.equal(active.flows.length, 1);
	assert.equal(active.flows[0].retired, false);
	assert.equal(active.flows[0].payload_rate_state, 'insufficient');
	const activeDetail = await provider.nativeDetail(active.flows[0]);
	assert.equal(activeDetail.state, 'ready');
	assert.deepEqual(detailCalls.map(c => c.feed), ['recent', 'active']);

	// 4. UI copy distinguishes disabled/unsupported, retirement reasons, and retired legacy fpe-live live_ttl.
	assert(liveflowsSrc.includes("disabled:'Native Recent Flows retention is disabled."));
	assert(liveflowsSrc.includes("destroy:'Conntrack destroyed'"));
	assert(liveflowsSrc.includes("closed:'Observation retired (closed)'"));
	assert(liveflowsSrc.includes("idle:'Observation retired (idle)'"));
	assert(liveflowsSrc.includes('if (f.retired) {'));
	assert(liveflowsSrc.includes('low_memory_disabled'));
	assert(liveflowsSrc.includes('low_memory_capped'));
	assert(liveflowsSrc.includes('low_memory_oom'));
	assert(settingsSrc.includes('native_recent_flows'));
	assert(settingsSrc.includes('native_recent_ttl'));
	assert(settingsSrc.includes('low_memory_disabled'));
	assert(settingsSrc.includes('low_memory_capped'));
	assert(settingsSrc.includes('low_memory_oom'));
	assert(!settingsSrc.includes("live_ttl: [_('Recent Flows retention (seconds)')"));

	console.log('Native Recent Flows provider/UI fixture passed: disabled vs ready, terminal counters/DSCP without live rates, recent vs active detail, labels & Settings.');
}

verify().catch(err => {
	console.error(err);
	process.exit(1);
});
