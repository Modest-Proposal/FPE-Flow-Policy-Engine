// Run with node fpe/tests/ruleaudit.cjs.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '../luci/root/www/luci-static/resources/fpe');
function load(name, imports = {}) {
    const bindings = {baseclass:{extend: value=>value}, ...imports};
    const source = fs.readFileSync(path.join(root, name+'.js'),'utf8');
    return new Function(...Object.keys(bindings), source)(...Object.values(bindings));
}

const flowrules = load('flowrules',{policy:load('policy')});
const audit = load('ruleaudit',{flowrules});
const video = {path:'/app_name',op:'eq',value:'Video'};
const host = {path:'/host',op:'eq',value:'video.example'};
const make = (name,priority,when,dscp)=>({name,priority,match:'all',when,dscp});
const policy = [
    make('Narrow rule',50,[video,host],8),
    make('Video',100,[video],26),
    {...make('Copy',150,[video],26),tags:['archive']},
    make('By host',200,[host],46),
    make('Compatible',250,[host],26),
    make('Risk rule',300,[video,{path:'/risk',op:'eq',value:3}],46)
];
const flow = {classification:'detected',app_name:'Video',host:'video.example'};
const {pairs,eligible,missing} = audit.analyze(policy,[flow]);
const pair = (first,second)=>pairs.find(entry=>entry.first.name===first && entry.second.name===second);
assert.equal(pair('Narrow rule','Video').kind,'exception');
assert.equal(pair('Video','Copy').kind,'duplicate');
assert.equal(pair('Video','Compatible').kind,'compatible');
assert.equal(pair('Video','By host').kind,'conflict');
assert.equal(pair('Video','By host').examples[0].winner.winner,'Narrow rule');
assert.equal(pair('Video','Risk rule').kind,'incomplete');
assert.equal(eligible,1);
assert.equal(missing,1);
assert.deepEqual(audit.analyze(policy,[]).pairs.map(entry=>entry.kind),['duplicate']);

assert.deepEqual(flowrules.parseTags(' Video, archive, VIDEO '),['video','archive']);
assert.throws(()=>flowrules.parseTags('bad tag'));
assert.throws(()=>flowrules.parseTags('a,b,c,d,e,f,g,h,i'));
assert.deepEqual(flowrules.fromPolicy(flowrules.toPolicy(policy)),policy);
assert.deepEqual(flowrules.decision(policy,flow),
    flowrules.decision(policy.map(rule=>({...rule,tags:['unrelated']})),flow));

// Issue #239: earlyStatus() read-only eligibility and shadowing cues.
const earlyPolicy = [
    make('Static exact', 10, [{path:'/local_ip',op:'eq',value:'192.0.2.2'},{path:'/ip_protocol',op:'eq',value:17},{path:'/other_port',op:'eq',value:49002}], 26),
    make('Static range', 20, [{path:'/local_ip',op:'eq',value:'192.0.2.3'},{path:'/ip_protocol',op:'eq',value:17},{path:'/local_port',op:'ge',value:1024},{path:'/local_port',op:'le',value:65535}], 32),
    make('Observe static', 25, [{path:'/local_ip',op:'eq',value:'192.0.2.4'}], null),
    make('Empty range', 28, [{path:'/local_ip',op:'eq',value:'192.0.2.5'},{path:'/local_port',op:'ge',value:5000},{path:'/local_port',op:'le',value:4000}], 26),
    make('Overlap range', 29, [{path:'/local_ip',op:'eq',value:'192.0.2.2'},{path:'/ip_protocol',op:'eq',value:17},{path:'/other_port',op:'ge',value:49000},{path:'/other_port',op:'le',value:49010}], 32),
    make('DPI rule', 30, [video], 26),
    make('Shadowed static', 40, [{path:'/device',op:'eq',value:'02:00:00:00:00:02'},{path:'/ip_protocol',op:'eq',value:17},{path:'/other_port',op:'gt',value:1023}], 32),
];
assert.equal(flowrules.earlyStatus(earlyPolicy, 0), 'eligible');
assert.equal(flowrules.earlyStatus(earlyPolicy, 1), 'eligible');
assert.equal(flowrules.earlyStatus(earlyPolicy, 2), null);
assert.equal(flowrules.earlyStatus(earlyPolicy, 3), null);
assert.equal(flowrules.earlyStatus(earlyPolicy, 4), 'shadowed');
assert.equal(flowrules.earlyStatus(earlyPolicy, 5), null);
assert.equal(flowrules.earlyStatus(earlyPolicy, 6), 'shadowed');

// Issue #241: cidr operator validation, IPv4/IPv6 matching, family mismatch and earlyStatus().
assert.ok(flowrules.parseCidr('192.168.1.0/24'));
assert.ok(flowrules.parseCidr('0.0.0.0/0'));
assert.ok(flowrules.parseCidr('192.168.1.10/32'));
assert.ok(flowrules.parseCidr('2001:db8::/32'));
assert.ok(flowrules.parseCidr('::/0'));
assert.ok(flowrules.parseCidr('::1/128'));
for (const bad of ['192.168.1.0/33', '2001:db8::/129', '192.168.1.0/08', '192.168.1.0',
    '999.1.1.1/24', '192.168.1/24', '192.168.1.0/-1', '2001:db8:::1/64', 'not-an-ip/24', ''])
    assert.equal(flowrules.parseCidr(bad), null, `expected invalid CIDR: ${bad}`);

const cidrV4 = make('LAN v4', 10, [{path:'/local_ip',op:'cidr',value:'192.168.1.0/24'}], 26);
const cidrV6 = make('LAN v6', 20, [{path:'/local_ip',op:'cidr',value:'2001:db8:1::/48'}], 26);
assert.equal(flowrules.test(cidrV4, {local_ip:'192.168.1.42'}), true);
assert.equal(flowrules.test(cidrV4, {local_ip:'192.168.2.42'}), false);
assert.equal(flowrules.test(cidrV4, {local_ip:'2001:db8:1::42'}), false);
assert.equal(flowrules.test(cidrV4, {local_ip:12345}), null);
assert.equal(flowrules.test(cidrV6, {local_ip:'2001:db8:1:abcd::5'}), true);
assert.equal(flowrules.test(cidrV6, {local_ip:'2001:db8:2::5'}), false);
assert.equal(flowrules.test(cidrV6, {local_ip:'192.168.1.42'}), false);

const cidrEarly = [
    make('CIDR v4', 10, [{path:'/local_ip',op:'cidr',value:'192.0.2.0/24'},{path:'/ip_family',op:'eq',value:4},{path:'/ip_protocol',op:'eq',value:17}], 26),
    make('CIDR v6', 20, [{path:'/local_ip',op:'cidr',value:'2001:db8:1::/64'},{path:'/ip_family',op:'eq',value:6},{path:'/ip_protocol',op:'eq',value:17}], 26),
    make('Slash0 device', 30, [{path:'/local_ip',op:'cidr',value:'0.0.0.0/0'},{path:'/device',op:'eq',value:'02:00:00:00:00:02'},{path:'/ip_protocol',op:'eq',value:6}], 26),
    make('Exact v4', 40, [{path:'/local_ip',op:'eq',value:'198.51.100.5'},{path:'/ip_protocol',op:'eq',value:6}], 32),
    make('Shadowed CIDR', 50, [{path:'/local_ip',op:'cidr',value:'198.51.100.0/24'},{path:'/ip_protocol',op:'eq',value:6}], 26),
    make('Slash0 lone', 60, [{path:'/local_ip',op:'cidr',value:'0.0.0.0/0'}], 26),
];
assert.equal(flowrules.earlyStatus(cidrEarly, 0), 'eligible');
assert.equal(flowrules.earlyStatus(cidrEarly, 1), 'eligible');
assert.equal(flowrules.earlyStatus(cidrEarly, 2), 'eligible');
assert.equal(flowrules.earlyStatus(cidrEarly, 3), 'shadowed');
assert.equal(flowrules.earlyStatus(cidrEarly, 4), 'shadowed');
assert.equal(flowrules.earlyStatus(cidrEarly, 5), null);
assert.equal(flowrules.earlyStatus([cidrEarly[3], cidrEarly[4]], 0), 'eligible');
assert.equal(flowrules.earlyStatus([cidrEarly[3], cidrEarly[4]], 1), 'shadowed');

// Batch C (#333): glob / dns_glob UNKNOWN parity (policy.c:290-363) and label-by-label matching.
for (const op of ['glob', 'dns_glob']) {
    const rulePos = make('Glob pos', 10, [{path:'/host',op,value:'*.example.com'}], 26);
    const ruleNeg = make('Glob neg', 10, [{path:'/host',op,value:'*.example.com',negate:true}], 26);
    for (const badVal of [null, 123, {}, 'a'.repeat(8193), 'é'.repeat(4097)]) {
        assert.equal(flowrules.test(rulePos, {host: badVal}), null, `${op} pos on ${typeof badVal}`);
        assert.equal(flowrules.test(ruleNeg, {host: badVal}), null, `${op} neg on ${typeof badVal}`);
    }
}
const dnsRule = make('DNS glob', 10, [{path:'/host',op:'dns_glob',value:'*.example.com'}], 26);
const dnsNegRule = make('DNS glob neg', 10, [{path:'/host',op:'dns_glob',value:'*.example.com',join:'not'}], 26);
assert.equal(flowrules.test(dnsRule, {host:''}), null);
assert.equal(flowrules.test(dnsNegRule, {host:''}), null);
for (const okHost of ['a.example.com', 'A.EXAMPLE.COM', 'a.example.com.'])
    assert.equal(flowrules.test(dnsRule, {host:okHost}), true, `expected dns_glob match: ${okHost}`);
for (const noHost of ['.example.com', 'a..example.com', 'example.com', 'a.b.example.com', 'a.example.com..'])
    assert.equal(flowrules.test(dnsRule, {host:noHost}), false, `expected dns_glob reject: ${noHost}`);
assert.equal(flowrules.test(make('Glob empty star', 10, [{path:'/host',op:'glob',value:'*'}], 26), {host:''}), true);
assert.equal(flowrules.test(make('Glob empty foo', 10, [{path:'/host',op:'glob',value:'foo'}], 26), {host:''}), false);

// Batch C (#333): IPv6 dotted-quad validation and RFC 5952 canonicalization in earlyStatus().
for (const badV6 of ['192.0.2.1::/128', 'fe80:192.0.2.1::1/128', '1:2:3:4:5:6::192.0.2.1/128'])
    assert.equal(flowrules.parseCidr(badV6), null, `expected invalid IPv6 CIDR: ${badV6}`);
for (const okV6 of ['::ffff:192.0.2.1/128', '0:0:0:0:0:ffff:192.0.2.1/128'])
    assert.ok(flowrules.parseCidr(okV6), `expected valid IPv6 CIDR: ${okV6}`);
for (const nonCanon of ['2001:0db8::1', '2001:DB8::1', '2001:db8:0:0::1', '::0:1', '2001:db8:0:0:1::1', '::ffff:c000:0201']) {
    const r = make('V6 eq', 10, [{path:'/local_ip',op:'eq',value:nonCanon},{path:'/ip_protocol',op:'eq',value:17}], 26);
    assert.equal(flowrules.earlyStatus([r], 0), null, `expected non-canonical IPv6 eq rejected: ${nonCanon}`);
}
for (const canon of ['2001:db8::1', '2001:db8:0:1:1:1:1:1', '2001:db8::1:0:0:1', '::ffff:192.0.2.1']) {
    const r = make('V6 eq', 10, [{path:'/local_ip',op:'eq',value:canon},{path:'/ip_protocol',op:'eq',value:17}], 26);
    assert.equal(flowrules.earlyStatus([r], 0), 'eligible', `expected canonical IPv6 eq eligible: ${canon}`);
}
const shadowV6 = [
    make('Canonical eq', 10, [{path:'/local_ip',op:'eq',value:'2001:db8::1'},{path:'/ip_protocol',op:'eq',value:17}], 26),
    make('Non-canon /128', 20, [{path:'/local_ip',op:'cidr',value:'2001:0db8::1/128'},{path:'/ip_protocol',op:'eq',value:17}], 32)
];
assert.equal(flowrules.earlyStatus(shadowV6, 0), 'eligible');
assert.equal(flowrules.earlyStatus(shadowV6, 1), 'shadowed');

console.log('Rule-pair analysis, earlyStatus cues, CIDR checks, glob/dns_glob parity, IPv6 RFC 5952 and tag policy round-trip checks passed.');
