'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const resources = path.resolve(__dirname, '../luci/root/www/luci-static/resources/fpe');
const providerSource = fs.readFileSync(path.join(resources, 'provider.js'), 'utf8');
const rulesSource = fs.readFileSync(path.join(resources, 'flowrules.js'), 'utf8');
const cakeSource = fs.readFileSync(path.join(resources, 'cake.js'), 'utf8');
const baseclass = { extend: value => value };
const rules = new Function('baseclass', rulesSource)(baseclass);
const cake = new Function('baseclass', cakeSource)(baseclass);
const birth = '0123456789abcdef0123456789abcdef';
const lan = '192.0.2.10';

const fixture = Array.from({length: 1200}, (_, i) => [
    (i < 530 ? '0:' + (i + 1) : '1:' + (i - 529)), i % 3 ? lan : '198.51.100.1',
    i % 3 ? '198.51.100.1' : lan, i % 3 ? 5000 + i : 443, i % 3 ? 443 : 5000 + i,
    6, 4, null, 10e6, (20 + (i % 22)) * 1e6, i + 1, i % 3 === 0, 'detected', true,
    i % 13 === 0 ? null : 'HTTPS', 'TLS.HTTPS', 'Web', i === 1195 ? 'MATCH.example' : 'test.example',
    250 + i % 7, 700, 2, 4, i % 11 ? 0 : null, i % 17 ? 46 : null,
    null, null, null
]);
// Give each owner a high-ranked candidate and put the global extremes outside
// the first 768 lifetimes. A byte-total tie has a stable owner and lifetime.
fixture[500][18] = 10000;
fixture[1195][18] = 20000;
fixture[1196][18] = 0;
fixture[1194][9] = 60e6;

let flows = fixture, instance = birth, clock = 1000, wall = 10000;
let requests = 0, bytes = 0, offset = 0, rejectContinuation, wrongInstance, rejectFirst;
let protocol = 'projected';
const starts = [];
const detailCalls = [];
const rpc = {declare: ({method,params}) => async (...args) => {
    if (method === 'getHostHints')
        return {'02:00:00:00:00:01':{name:'Fixture DSCP host',ipaddrs:[lan]}};
    if (method === 'inspect_flow') {
        detailCalls.push(args[0]);
        return {state:args[0].instance === instance ? 'flow_gone' : 'stale_instance'};
    }
    if (method !== 'flows') return {};
    assert.deepEqual(params, ['feed','native_cursor','native_projection']);
    clock += 3;
    requests++;
    const continuation = Boolean(args[1]);
    if (continuation) {
        assert.equal(args[2], protocol==='projected');
        if (rejectContinuation) return {source:'native',state:'timeout'};
    } else {
        starts.push(args[2]);
        if (rejectFirst) throw Error('RPC unreachable');
        if (protocol==='legacy' && args[2]) return {source:'native',state:'unsupported'};
        if (protocol==='collector') return {connected:true};
        offset = 0;
    }
    const projected = protocol==='projected' && (continuation || args[2]);
    const rows = projected ? flows.slice(offset, offset += 64) : [{
        id:'0:1',worker:0,source_ip:lan,destination_ip:'198.51.100.1',source_port:5001,
        destination_port:443,ip_family:4,ip_protocol:6,last_seen_us:20e6,first_seen_us:10e6,
        forward_payload_bytes:50,reverse_payload_bytes:100
    }];
    const page = { version:1, ...(projected?{projection:1}:{}),
        instance: wrongInstance && continuation ? 'c'.repeat(32) : instance,
        device:'lan0', capture_side:'lan', cursor:projected && offset<flows.length ? instance+'-'+offset : null, flows:rows };
    bytes += Buffer.byteLength(JSON.stringify(page));
    return { source:'native', state:'ready', page };
}};
const provider = new Function('baseclass','rpc','flowrules','cake','L','Date','performance',providerSource)(
    baseclass, rpc, rules, cake, {}, {now:()=>wall}, {now:()=>clock}
);
const refresh = () => { wall += 3000; clock += 3000; };
const query = (limit, start, filters={}, rule=null, mode='reuse') =>
    provider.queryFlows(limit,start,{prefixes:'192.0.2.0/24',...filters},rule,mode);
const ids = page => page.flows.map(flow=>flow.digest.split(':').slice(1).join(':'));
const ref = (key, ascend, rows=fixture) => [...rows].sort((a,b)=>{
    const x=key(a), y=key(b);
    return (x==null||y==null ? Number(x==null)-Number(y==null) :
        (typeof x==='number' ? x-y : x.localeCompare(y)) * (ascend ? 1 : -1)) || b[9]-a[9];
}).map(row=>row[0]);

async function verify() {
    const first = await query(25,0,{sort:'traffic'});
    assert.equal(first.total,1200);
    assert.deepEqual(ids(first),ref(r=>r[18]+r[19],false).slice(0,25));
    assert.equal(ids(first)[0],fixture[1195][0]);
    assert.equal(ids(first)[1],fixture[500][0]);
    assert.equal(requests,19);
    console.log(`Projection fixture: ${requests} RPC replies, ${bytes} encoded page bytes, 1,200 eligible rows.`);
    assert.equal(first.facets.devices['02:00:00:00:00:01'],'Fixture DSCP host');
    assert.equal(first.summary_all.total,1200);

    // Deep next/previous and filtering reuse the same completed population,
    // even once the ordinary coalescing timer has elapsed.
    refresh();
    const deep = await query(100,900,{sort:'traffic',direction:'asc'});
    const reference = ref(r=>r[18]+r[19],true);
    assert.deepEqual(ids(deep),reference.slice(900,1000));
    assert.equal(ids(await query(100,0,{sort:'traffic',direction:'asc'}))[0],fixture[1196][0]);
    assert.deepEqual(ids(await query(100,800,{sort:'traffic',direction:'asc'})),reference.slice(800,900));
    assert.equal(requests,19);
    assert.equal(ids(await query(25,0,{sort:'last_seen'}))[0],fixture[1194][0]);
    assert.deepEqual(ids(await query(25,0,{sort:'app_name',direction:'desc'})),ref(r=>r[14],false).slice(0,25));
    const strict = await query(25,0,{search:'match.example',device:'02:00:00:00:00:01',scope:'offlan',port:'443',
        port_side:'peer',dscp:'46'}, {match:'all',when:[{path:'/host',op:'ieq',value:'match.example'}]});
    assert.deepEqual(ids(strict),[fixture[1195][0]]);
    assert.deepEqual([strict.flows[0].upload_dscp,strict.flows[0].download_dscp],[0,46]);

    // Only the chosen lifetime receives a detail request. A reused tuple on
    // another instance never substitutes for this selection.
    const selected = first.flows[0];
    assert.equal((await provider.nativeDetail(selected)).state,'flow_gone');
    assert.equal(detailCalls[0].id,fixture[1195][0]);
    assert.equal(detailCalls[0].source_port,fixture[1195][3]);
    assert.equal(selected.payload_rate_state,'insufficient');
    flows = fixture.map(row=>row.map((value,index)=>index===18 ? value+3000 : value));
    const live = await query(25,0,{sort:'traffic'},null,'live');
    const liveRow = live.flows[0];
    assert.equal(liveRow.payload_rate_state,'ready');

    refresh();
    rejectContinuation = true;
    const beforeFailure = requests;
    const stale = await query(25,0,{sort:'traffic'},null,'live');
    assert.equal(requests,beforeFailure+2);
    assert.equal(stale.native_state,'stale');
    assert.equal(stale.stale_reason,'timeout');
    assert.equal(stale.agent_connected,false);
    assert.equal(stale.generated_at,live.generated_at);
    assert.deepEqual(stale.flows,live.flows);
    const afterTimeout = requests;
    const next = await query(25,25,{sort:'traffic'});
    assert.equal(next.native_state,'stale');
    assert.deepEqual(ids(next),ref(r=>r[18]+r[19],false).slice(25,50));
    assert.deepEqual(ids(await query(25,0,{sort:'traffic'})),ids(stale));
    assert.deepEqual(ids(await query(100,900,{sort:'traffic',direction:'asc'})),reference.slice(900,1000));
    const filtered = await query(25,0,{search:'MATCH.example'});
    assert.equal(filtered.total,1);
    assert.equal(filtered.native_state,'stale');
    assert.deepEqual(filtered.flows,[liveRow]);
    assert.equal((await query(25,0,{search:'nothing matches'})).total,0);
    assert.equal(requests,afterTimeout);

    rejectContinuation = false;
    rejectFirst = true;
    const rejected = await query(25,0,{sort:'traffic'},null,'refresh');
    assert.equal(rejected.stale_reason,'unavailable');
    assert.deepEqual(rejected.flows,live.flows);
    rejectFirst = false;
    flows = flows.map(row=>row.map((value,index)=>index===18 ? value+6000 : value));
    const recovered = await query(25,0,{sort:'traffic'},null,'refresh');
    const recoveredRow = recovered.flows[0];
    assert.equal(recovered.native_state,'ready');
    assert.equal(recovered.stale_reason,undefined);
    assert.equal(recoveredRow.payload_rate_state,'ready');
    assert.equal(recoveredRow.payload_interval_ms,recoveredRow.payload_sample_ms-liveRow.payload_sample_ms);
    assert.equal(recoveredRow.forward_payload_rate,6000*1000/recoveredRow.payload_interval_ms);

    // A well-formed page with a new instance invalidates old data even if the
    // continuation fails before the new population is complete.
    instance = 'b'.repeat(32);
    rejectContinuation = true;
    const restarted = await query(25,0,{sort:'traffic'},null,'refresh');
    assert.equal(restarted.native_state,'timeout');
    assert.equal(restarted.flows,undefined);
    rejectContinuation = false;
    assert.equal((await query(25,0,{sort:'traffic'},null,'refresh')).flows[0].payload_rate_state,'insufficient');
    wrongInstance = true;
    const mismatched = await query(25,0,{},null,'refresh');
    assert.equal(mismatched.native_state,'stale_cursor');
    assert.equal(mismatched.flows,undefined);
    wrongInstance = false;

    // New LuCI against an older engine. A normal poll remembers the legacy
    // protocol, while manual Refresh probes again even inside the cache TTL.
    protocol = 'legacy';
    await query(25,0,{},null,'refresh');
    assert.deepEqual(starts.slice(-2),[true,false]);
    refresh();
    await query(25,0,{},null,'live');
    assert.equal(starts.at(-1),false);
    protocol = 'projected';
    instance = 'd'.repeat(32);
    assert.equal((await query(25,0,{},null,'refresh')).total,1200);
    assert.equal(starts.at(-1),true);
    assert.equal((await provider.nativeDetail(selected)).state,'stale_instance');

    protocol = 'collector';
    assert.equal((await query(25,0,{},null,'refresh')).native_state,'invalid_reply');
    protocol = 'projected';
    rejectContinuation = true;
    const switched = await query(25,0,{},null,'refresh');
    assert.equal(switched.native_state,'timeout');
    assert.equal(switched.flows,undefined);

}

verify().catch(error=>{ console.error(error); process.exitCode=1; });
