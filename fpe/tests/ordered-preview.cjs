// Run with node fpe/tests/ordered-preview.cjs.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const directory = path.join(__dirname, '../luci/root/www/luci-static/resources/fpe');
const baseclass = {extend: value=>value};
const source = name=>fs.readFileSync(path.join(directory,name+'.js'),'utf8');
const policy = new Function('baseclass',source('policy'))(baseclass);
const rules = new Function('baseclass','policy',source('flowrules'))(baseclass,policy);

const video = {path:'/app_name',op:'eq',value:'Video'};
const make = (name,priority,dscp)=>({name,priority,match:'all',when:[video],dscp});
const cs0 = make('CS0',10,0);
const later = make('Fallback',20,26);
const stop = make('Stop',5,null);
const flow = {classification:'detected',app_name:'Video',mark_status:'unmarked'};
const check = (policy, sample, outcome, effectiveDscp)=>{
    const preview = rules.previewOrdered([...policy].reverse(),sample);
    assert.deepEqual(preview.marking,outcome);
    assert.deepEqual(rules.decision(policy,sample),outcome);
    assert.equal(preview.effectiveDscp,effectiveDscp);
    return preview;
};

const marked = check([cs0,later],flow,{winner:'CS0',action:'would_mark',dscp:0},0);
assert.deepEqual(marked.matches.map(r=>[r.name,r.actions[0].result]),
    [['CS0','would_mark'],['Fallback','superseded']]);
check([stop,cs0,later],flow,{winner:'Stop',action:'observe',dscp:null},null);
check([{...cs0,preserve:'nonzero'},later],{...flow,mark_status:'valid',stored_dscp:46},
    {winner:'CS0',action:'preserve',dscp:0},46);
check([{...cs0,preserve:[0]},later],{...flow,mark_status:'valid',stored_dscp:0},
    {winner:'CS0',action:'preserve',dscp:0},0);
check([{...cs0,preserve:'nonzero'},later],{...flow,mark_status:'valid',stored_dscp:0},
    {winner:'CS0',action:'would_mark',dscp:0},0);
check([{...cs0,preserve:'nonzero'},later],{...flow,mark_status:'valid'},
    {winner:'CS0',action:'unknown_current_class',dscp:0},null);
assert.equal(rules.previewOrdered([cs0],{...flow,classification:'new'}).available,false);
assert.equal(rules.previewOrdered([cs0],{...flow,app_name:undefined}).unknown,1);

const composed = rules.previewOrdered([later,stop,cs0],flow,rule=>({
    Stop:[{type:'stop'},{type:'tag',value:'specific'}],
    CS0:[{type:'mark',dscp:0},{type:'count'},{type:'count'},{type:'tag',value:'specific'}],
    Fallback:[{type:'mark',dscp:26},{type:'tag',value:'video'},{type:'count'}]
})[rule.name]);
assert.equal(composed.marking.winner,'Stop');
assert.deepEqual(composed.tags,['specific','video']);
assert.deepEqual(composed.counts,['CS0','Fallback']);
assert.deepEqual(composed.matches[1].actions.map(a=>a.result),['superseded','included','duplicate','duplicate']);
assert.equal(rules.previewOrdered([{...cs0,enabled:false},later],flow).marking.winner,'Fallback');
console.log('Ordered preview verified legacy parity, CS0, terminal stop and preserve, and proposed Tag and Count composition.');

if (process.argv[2]) {
    const {spawnSync} = require('node:child_process');
    const work = fs.mkdtempSync(path.join(require('node:os').tmpdir(),'fpe-preview-'));
    function replay(mode, entries, sample, invalidate = false) {
        const document = path.join(work,'policy.json'), record = path.join(work,'flow.json');
        fs.writeFileSync(document,JSON.stringify(entries));
        const args = [mode,document];
        if (sample) {
            fs.writeFileSync(record,JSON.stringify(sample));
            args.push(record);
        }
        const result=spawnSync(process.argv[2],args,{encoding:'utf8'});
        if (invalidate) {
            assert.equal(result.status,2,result.stderr || result.error);
            return;
        }
        assert.equal(result.status,0,result.stderr || result.error);
        return JSON.parse(result.stdout);
    }
    try {
        const inputs={version:2,rules:[later,{...cs0,preserve:[0,46],retain:true,retain_seconds:30,tags:['policy-label']},stop]};
        const migrated=replay('migrate',inputs);
        assert.equal(migrated.version,3);
        assert.deepEqual(migrated.rules.map(rule=>rule.name),['Stop','CS0','Fallback']);
        assert.deepEqual(migrated.rules[1].actions,[{type:'mark',dscp:0,preserve:[0,46],retain:true,retain_seconds:30}]);
        assert.deepEqual(migrated.rules[1].tags,['policy-label']);
        assert.deepEqual(replay('migrate',inputs),migrated);
        replay('legacy',migrated,flow,true);
        const noPriority={version:2,rules:[later,cs0].map(({priority,...rule})=>rule)};
        const converted=replay('migrate',noPriority);
        assert.deepEqual(converted.rules.map(rule=>[rule.name,rule.priority]),[['Fallback',100],['CS0',200]]);
        assert.equal(replay('ordered',converted,flow).marking.winner,'Fallback');
        const fromV1=rules.toPolicy(rules.fromPolicy({rules:[
            {name:'Legacy video',dscp:0,match:{application:'Video'}},
            {name:'Legacy unknown',dscp:26,match:{not:{category:'Ads'}}}
        ]}));
        for (const v2 of [inputs,{...inputs,rules:inputs.rules.slice(0,2)},noPriority,fromV1]) {
            const v3=replay('migrate',v2);
            for (const sample of [flow,{...flow,mark_status:'valid',stored_dscp:0},
                {...flow,mark_status:'valid',stored_dscp:46},{...flow,mark_status:'valid'},
                {...flow,app_name:undefined}]) {
                const legacy=replay('legacy',v2,sample);
                const preview=replay('ordered',v3,sample);
                assert.deepEqual(preview.marking,{winner:legacy.winner,action:legacy.action,dscp:legacy.dscp});
                assert.deepEqual(preview,rules.previewOrdered(v3.rules,sample,rule=>rule.actions));
            }
        }
        migrated.rules[0].actions.push({type:'tag',value:'video'});
        migrated.rules[1].actions.push({type:'tag',value:'video'},{type:'count'},{type:'count'});
        migrated.rules[2].actions.push({type:'tag',value:'extra'},{type:'count'});
        const first=replay('ordered',migrated,flow);
        assert.deepEqual(first,rules.previewOrdered(migrated.rules,flow,rule=>rule.actions));
        assert.deepEqual(first.tags,['video','extra']);
        assert.deepEqual(first.counts,['rule-002','rule-003']);
        assert.equal(first.marking.winner,'Stop');
        migrated.rules[1].name='Renamed CS0';
        assert.deepEqual(replay('ordered',migrated,flow).counts,first.counts);
        migrated.rules[1].priority=30;
        assert.deepEqual(replay('ordered',migrated,flow).counts,[...first.counts].reverse());
        migrated.rules[1].priority=10;
        migrated.rules[0].enabled=false;
        assert.equal(replay('ordered',migrated,flow).marking.winner,'Renamed CS0');
        migrated.rules[2].priority=migrated.rules[1].priority;
        replay('ordered',migrated,flow,true);
        migrated.rules[2].priority=20;
        migrated.rules[2].id=migrated.rules[1].id;
        replay('ordered',migrated,flow,true);
        migrated.rules[2].id='rule-003';
        migrated.rules[1].actions.push({type:'stop'});
        replay('ordered',migrated,flow,true);
        const pending=replay('ordered',converted,{...flow,classification:'new'});
        assert.deepEqual(pending,rules.previewOrdered(converted.rules,{...flow,classification:'new'},rule=>rule.actions));
        assert.equal(pending.available,false);
        console.log('Native replay and LuCI agree on migrated and composed actions. The legacy parser rejects v3.');
    } finally {
        fs.rmSync(work,{recursive:true,force:true});
    }
}
