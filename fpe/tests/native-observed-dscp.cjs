'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const resources = path.resolve(__dirname, '../luci/root/www/luci-static/resources');
const providerSrc = fs.readFileSync(path.join(resources, 'fpe/provider.js'), 'utf8');
const cakeSrc = fs.readFileSync(path.join(resources, 'fpe/cake.js'), 'utf8');
const liveflowsSrc = fs.readFileSync(path.join(resources, 'view/fpe/liveflows.js'), 'utf8');

const page = {
	version: 1, instance: '0123456789abcdef0123456789abcdef', device: 'br-lan', capture_side: 'lan', cursor: null,
	flows: [
		// Asymmetric CS0 (upload) / EF (download) without FPE submission.
		{ id: '0:1', worker: 0, source_ip: '192.168.1.10', destination_ip: '198.51.100.2', source_port: 50001, destination_port: 443,
			ip_protocol: 6, ip_family: 4, vlan: null, first_seen_us: 1000000, last_seen_us: 2000000, identity: 'confirmed', conntrack_id: 11,
			first_direction: 'original', classification: 'detected', inspection_complete: true, application: 'TLS', protocol: 'TLS', category: 'Web',
			hostname: 'example.com', forward_payload_bytes: 100, reverse_payload_bytes: 200, forward_packets: 2, reverse_packets: 3,
			forward_dscp: 0, reverse_dscp: 46, decision: null },
		// Symmetric AF31 (must only increment AF31 count once).
		{ id: '0:2', worker: 0, source_ip: '192.168.1.10', destination_ip: '198.51.100.3', source_port: 50002, destination_port: 53,
			ip_protocol: 17, ip_family: 4, vlan: null, first_seen_us: 1000000, last_seen_us: 3000000, identity: 'confirmed', conntrack_id: 12,
			first_direction: 'original', classification: 'detected', inspection_complete: true, application: 'DNS', protocol: 'DNS', category: 'Network',
			hostname: null, forward_payload_bytes: 50, reverse_payload_bytes: 50, forward_packets: 1, reverse_packets: 1,
			forward_dscp: 26, reverse_dscp: 26, decision: { rule: 'r1', action: 'mark', requested_dscp: 26, enforcement: 'applied' } },
		// Older-engine row missing forward_dscp / reverse_dscp keys entirely (must stay null, never CS0).
		{ id: '0:3', worker: 0, source_ip: '192.168.1.10', destination_ip: '198.51.100.4', source_port: 50003, destination_port: 80,
			ip_protocol: 6, ip_family: 4, vlan: null, first_seen_us: 1000000, last_seen_us: 4000000, identity: 'confirmed', conntrack_id: 13,
			first_direction: 'original', classification: 'detected', inspection_complete: true, application: 'HTTP', protocol: 'HTTP', category: 'Web',
			hostname: null, forward_payload_bytes: 10, reverse_payload_bytes: 20, forward_packets: 1, reverse_packets: 1,
			decision: null }
	]
};

const detailById = {
	'0:1': { ...page.flows[0], forward_dscp: 0, reverse_dscp: null },
	'0:3': { ...page.flows[2] } // omitted forward_dscp / reverse_dscp (older engine)
};

const rpc = {
	declare: ({ method }) => async (arg) => {
		if (method === 'flows') return { source: 'native', state: 'ready', page };
		if (method === 'inspect_flow') return { state: 'ready', flow: detailById[arg.id] };
		return {};
	}
};
const cake = new Function('baseclass', cakeSrc)({ extend: o => o });
const provider = new Function('baseclass', 'rpc', 'flowrules', 'cake', 'L', providerSrc)(
	{ extend: o => o }, rpc, { decision: () => ({}) }, cake, { url: (...a) => a.join('/') }
);

async function verify() {
	const all = await provider.queryFlows(50, 0, { feed: 'active', prefixes: '192.168.1.0/24', sort: 'stored_dscp', direction: 'desc' });
	assert.equal(all.flows.length, 3);

	// Asymmetric CS0/EF flow increments BOTH 0 and 46; symmetric AF31 increments 26 once; older-engine missing keys add none.
	assert.deepEqual(all.summary_all.dscp_counts, { 0: 1, 26: 1, 46: 1 });

	const byId = Object.fromEntries(all.flows.map(f => [f.conntrack_id, f]));
	assert.equal(byId[11].upload_dscp, 0);
	assert.equal(byId[11].download_dscp, 46);
	assert.equal(byId[11].stored_dscp, null);
	assert.equal(byId[11].interface, 'br-lan');
	assert.equal(byId[11].capture_side, 'lan');

	// Older-engine missing keys remain null (not CS0).
	assert.equal(byId[13].forward_dscp, null);
	assert.equal(byId[13].reverse_dscp, null);
	assert.equal(byId[13].upload_dscp, null);
	assert.equal(byId[13].download_dscp, null);
	assert.equal(byId[13].observed_dscp, null);

	// Either-direction filter finds CS0 (upload) and EF (download) on flow 11, and excludes older-engine null flow 13.
	const cs0 = await provider.queryFlows(50, 0, { feed: 'active', prefixes: '192.168.1.0/24', dscp: '0' });
	assert.deepEqual(cs0.flows.map(f => f.conntrack_id), [11]);
	const ef = await provider.queryFlows(50, 0, { feed: 'active', prefixes: '192.168.1.0/24', dscp: '46' });
	assert.deepEqual(ef.flows.map(f => f.conntrack_id), [11]);

	// Invoke nativeDetail() through provider for both current-engine (CS0 + null) and older-engine (omitted keys).
	const detailCurrent = await provider.nativeDetail(byId[11]);
	assert.equal(detailCurrent.state, 'ready');
	assert.equal(detailCurrent.flow.forward_dscp, 0);
	assert.equal(detailCurrent.flow.reverse_dscp, null);

	const detailLegacy = await provider.nativeDetail(byId[13]);
	assert.equal(detailLegacy.state, 'ready');
	assert.equal(Object.hasOwn(detailLegacy.flow, 'forward_dscp'), false);
	assert.equal(Object.hasOwn(detailLegacy.flow, 'reverse_dscp'), false);

    const identityBlock = liveflowsSrc.match(/function conntrackIdentity[\s\S]*?\n}/);
    assert(identityBlock);
    const formatIdentity = new Function(identityBlock[0] + '; return conntrackIdentity;')();
    for (const [identity, text] of Object.entries({
        unattempted: 'Identification not attempted',
        pending: 'Pending admission',
        unavailable: 'Identity unavailable',
        unconfirmed: 'Unconfirmed',
        confirmed: 'Confirmed · 11'
    })) {
        detailById['0:1'].identity = identity;
        detailById['0:1'].conntrack_id = identity === 'confirmed' ? 11 : null;
        const detail = await provider.nativeDetail(byId[11]);
        assert.equal(formatIdentity(detail.flow, true), text);
    }

    const badge = new Function(liveflowsSrc.match(/function externalDSCP[\s\S]*?\n}/)[0] + '; return externalDSCP;')();
    assert.equal(badge(byId[11]), true);
    assert.equal(badge({upload_dscp: 8}), true);
    assert.equal(badge({upload_dscp: 0, download_dscp: null}), false);
    for (const action of ['mark', 'observe'])
        assert.equal(badge({download_dscp: 46, decision: {action}}), false);

    const decisionBlock = liveflowsSrc.match(/function nativeDecision[\s\S]*?\n}/);
    assert(decisionBlock);
    const formatDecision = new Function(decisionBlock[0] + '; return nativeDecision;')();
    detailById['0:1'].evaluation = { action: 'unresolved' };
    detailById['0:1'].decision = null;
    const unresolved = (await provider.nativeDetail(byId[11])).flow;
    assert.equal(formatDecision(unresolved.evaluation), 'Unresolved policy evaluation');
    assert.equal(formatDecision(unresolved.decision), 'No submission yet');
    detailById['0:1'].evaluation = { action: 'no_match' };
    detailById['0:1'].decision = { action: 'no_match', enforcement: 'withdrawn' };
    const definitive = (await provider.nativeDetail(byId[11])).flow;
    assert.equal(formatDecision(definitive.evaluation), 'No match');
    assert.equal(definitive.decision.enforcement, 'withdrawn');

	// Extract and execute the exact parseObserved / fmtObserved logic from liveflows.js against both detail replies.
	const parseBlock = liveflowsSrc.match(/const parseObserved = key => \{[\s\S]*?const fmtObserved = [\s\S]*?;/);
	assert(parseBlock, 'liveflows.js must define parseObserved and fmtObserved');
	const evalInspectorFormat = (latest, flow) => new Function('latest', 'flow', 'afDSCPName',
		parseBlock[0] + '\nreturn { up: fmtObserved(upDscp), down: fmtObserved(downDscp) };'
	)(latest, flow, v => v === 0 ? 'CS0 (0)' : v === 46 ? 'EF (46)' : 'DSCP ' + v);

	assert.deepEqual(evalInspectorFormat(detailCurrent.flow, byId[11]), { up: 'CS0 (0)', down: 'No packet observed' });
	assert.deepEqual(evalInspectorFormat(detailLegacy.flow, byId[13]), { up: 'Unavailable', down: 'Unavailable' });
	assert.deepEqual(evalInspectorFormat({ ...detailCurrent.flow, forward_dscp: 99, reverse_dscp: -1 }, byId[11]),
		{ up: 'Unavailable', down: 'Unavailable' });

	// Verify Live Flows UI labels: Observed (not Stored) in native stats, flow-local metadata in Inspector, sort label.
	assert.match(liveflowsSrc, /'Observed '\+afDSCPName\(Number\(r\[0\]\)\)/);
	assert.match(liveflowsSrc, /Observed packet DSCP \(latest\)/);
	assert.match(liveflowsSrc, /Observed DSCP \(upload \/ forward\)/);
	assert.match(liveflowsSrc, /flow\.interface \|\| data\.capture_device/);
	assert.match(liveflowsSrc, /flow\.capture_side \|\| data\.capture_side/);

	console.log('Native observed DSCP provider/Inspector fixture passed: asymmetric CS0/EF counts & filter, nativeDetail CS0/null/omitted/invalid formatting, stats & Inspector labels.');
}

async function verifyRates() {
	let wall = 10000, clock = 1000, requests = 0;
	let replies = [];
	const rateRpc = {declare: ({method}) => async () => {
		if (method !== 'flows') return {};
		requests++;
		const [delay,reply] = replies.shift();
		clock += delay;
		if (reply instanceof Error) throw reply;
		return reply;
	}};
	const rates = new Function('baseclass','rpc','flowrules','cake','L','Date','performance',providerSrc)(
		{extend:o=>o},rateRpc,{}, cake, {}, {now:()=>wall}, {now:()=>clock}
	);
	const ready = (flows, headers = {}) => ({source:'native',state:'ready',page:{...page,flows,...headers}});
	const list = query => rates.queryFlows(50,0,{feed:'active',prefixes:'192.168.1.0/24,2001:db8:1::/64',...query});
	const read = async (queued, elapsed = 3000) => {
		replies = queued;
		wall += elapsed;
		clock += elapsed;
		const result = await list();
		assert.equal(replies.length,0);
		return result;
	};
	const rowA = page.flows[0];
	const rowB = {...page.flows[1], id:'7:1', worker:7, ip_family:6,
		source_ip:'2001:db8:2::20',destination_ip:'2001:db8:1::10',forward_dscp:46,reverse_dscp:0};
	const cursor = page.instance+'-1';
	const byId = (result,row) => result.flows.find(flow=>flow.digest.endsWith(':'+row.id));
	const first = await read([[100,ready([rowA],{cursor})],[300,ready([rowB])]],0);
	assert.equal(byId(first,rowA).payload_rate_state,'insufficient');
	assert.equal(byId(first,rowA).upload_payload_rate,undefined);
	assert.equal(byId(first,rowB).payload_sample_ms - byId(first,rowA).payload_sample_ms,300);

	const a = {...rowA,forward_payload_bytes:6100,reverse_payload_bytes:1700};
	const b = {...rowB,forward_payload_bytes:8050,reverse_payload_bytes:2050};
	// The two pages have different delivery times. The packet timestamp is unchanged.
	const next = await read([[200,ready([a],{cursor})],[1300,ready([b])]],2500);
	assert.equal(byId(next,a).payload_interval_ms,3000);
	assert.equal(byId(next,b).payload_interval_ms,4000);
	assert.deepEqual([byId(next,a).upload_payload_rate,byId(next,a).download_payload_rate],[2000,500]);
	assert.deepEqual([byId(next,b).upload_payload_rate,byId(next,b).download_payload_rate],[500,2000]);
	assert.equal(byId(next,b).upload_dscp,0);
	assert.equal(byId(next,b).download_dscp,46);
	assert.equal(byId(next,a).dpi_complete,true);
	assert.equal(byId(next,a).last_seen,byId(first,rowA).last_seen);
	const sampledAt = byId(next,a).payload_sample_ms;
	clock += 1000;
	wall += 1000;
	const cached = await list({dscp:'0'});
	assert.equal(requests,4);
	assert.equal(byId(cached,a).payload_sample_ms,sampledAt);
	assert.equal(byId(cached,a).upload_payload_rate,2000);

	const idle = await read([[0,ready([a,b])]]);
	assert.equal(byId(idle,a).upload_payload_rate,0);
	assert.equal(byId(idle,a).download_payload_rate,0);
	const reused = {...b,id:'7:2',forward_payload_bytes:12,reverse_payload_bytes:0};
	const reset = {...a,forward_payload_bytes:1};
	const changed = await read([[0,ready([reset,reused])]]);
	assert.equal(byId(changed,reset).payload_rate_state,'reset');
	assert.equal(byId(changed,reused).payload_rate_state,'insufficient');
	const missing = {...reset,reverse_payload_bytes:null};
	assert.equal(byId(await read([[0,ready([missing])]]),missing).payload_rate_state,'unavailable');
	assert.equal(byId(await read([[0,ready([reset])]]),reset).payload_rate_state,'insufficient');
	assert.equal(byId(await read([[0,ready([reset])]],76000),reset).payload_rate_state,'stale');
	assert.equal(byId(await read([[0,ready([reset])]]),reset).upload_payload_rate,0);

	const restarted = {instance:'a'.repeat(32)};
	assert.equal(byId(await read([[0,ready([reset],restarted)]]),reset).payload_rate_state,'insufficient');
	const wan = {...restarted,device:'eth1',capture_side:'wan'};
	assert.equal(byId(await read([[0,ready([reset],wan)]]),reset).payload_rate_state,'insufficient');
	const ambiguous = byId(await read([[0,ready([a],wan)]]),a);
	assert.equal(ambiguous.upload_payload_rate,null);
	assert.equal(ambiguous.forward_payload_rate,6099/3);
	assert.equal(ambiguous.forward_dscp,0);
	assert.equal(ambiguous.reverse_dscp,46);
	const failedWalk = await read([[0,ready([a],{...wan,cursor:wan.instance+'-1'})],
		[0,{source:'native',state:'stale_cursor'}]]);
	assert.equal(failedWalk.native_state,'stale_cursor');
	const resumed = byId(await read([[0,ready([a],wan)]]),a);
	assert.equal(resumed.payload_rate_state,'ready');
	assert.equal(resumed.forward_payload_rate,0);
	await assert.rejects(read([[0,new Error('Unavailable')]]),/Unavailable/);
	const afterReject = byId(await read([[0,ready([reset],wan)]]),reset);
	assert.equal(afterReject.payload_rate_state,'reset');
	const legacy = await read([[0,{}]]);
	assert.equal(legacy.source,'native');
	assert.equal(legacy.native_state,'invalid_reply');
	assert.equal(byId(await read([[0,ready([a],wan)]]),a).payload_rate_state,'insufficient');
	console.log('Native payload sample fixture passed: per-page timing, cache reuse, idle zero, invalid/reset counters, lifetime and source boundaries.');
}

verify().then(verifyRates).catch(err => { console.error(err); process.exit(1); });
