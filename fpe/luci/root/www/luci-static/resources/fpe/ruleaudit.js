// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require fpe.flowrules as flowrules';

const kinds = {
	duplicate:'Duplicate rule', compatible:'Compatible overlap', exception:'Narrower rule has priority',
	conflict:'Competing outcomes', incomplete:'Insufficient evidence'
};

function actionKey(rule) {
	const preserve = Array.isArray(rule.preserve) ? [...new Set(rule.preserve)].sort((a,b)=>a-b) : rule.preserve;
	return JSON.stringify([rule.dscp,preserve?.length ? preserve : null,rule.retain ?? null,rule.retain_seconds ?? null]);
}

function outcomeKey(decision) {
	return decision.action==='would_mark' ? 'mark '+decision.dscp : decision.action;
}

function outcomeLabel(decision) {
	return {would_mark:'Mark DSCP '+decision.dscp,observe:'Observe only',preserve:'Preserve current DSCP',
		unknown_current_class:'Current DSCP unknown'}[decision.action];
}

function analyze(rules, flows) {
	const ordered=[...rules].sort((a,b)=>a.priority-b.priority);
	const shapes=ordered.map(flowrules.conditionShape);
	const actions=ordered.map(actionKey);
	const pairs=ordered.map((first,i)=>ordered.slice(i+1).map((second,offset)=>{
		const j=i+offset+1;
		const a=shapes[i].length===1 ? JSON.parse(shapes[i][0]) : [];
		const b=shapes[j].length===1 ? JSON.parse(shapes[j][0]) : [];
		const narrower=a.length>b.length && b.length && a.every(test=>typeof test==='string') &&
			b.every(test=>a.includes(test));
		return {first,second,narrower,duplicate:actions[i]===actions[j] &&
			JSON.stringify(shapes[i])===JSON.stringify(shapes[j]),compatible:0,competing:0,incomplete:0,
			examples:[]};
	}));
	let eligible=0, missing=0;
	for (const flow of flows) {
		if (!['detected','detection-update','not-detected'].includes(flow.classification)) continue;
		eligible++;
		const states=ordered.map(rule=>flowrules.test(rule,flow));
		const unknown=states.flatMap((state,index)=>state===null ? [index] : []);
		if (unknown.length) missing++;
		const matched=states.flatMap((state,index)=>state===true ? [index] : []);
		if (!matched.length) continue;
		const outcomes=matched.map(index=>flowrules.decision([ordered[index]],flow));
		for (const [position,i] of matched.entries()) {
			for (const j of unknown) pairs[Math.min(i,j)][Math.abs(i-j)-1].incomplete++;
			for (let after=position+1;after<matched.length;after++) {
				const pair=pairs[i][matched[after]-i-1];
				const left=outcomes[position],right=outcomes[after];
				const kind=left.action==='unknown_current_class' || right.action==='unknown_current_class' ? 'incomplete' :
					outcomeKey(left)===outcomeKey(right) ? 'compatible' : 'competing';
				pair[kind]++;
				if (pair.examples.length<3 && !pair.examples.some(example=>example.kind===kind))
					pair.examples.push({flow,kind,left,right,winner:outcomes[0]});
			}
		}
	}
	const results=pairs.flat().filter(pair=>pair.duplicate || pair.competing || pair.compatible || pair.incomplete);
	for (const pair of results)
		pair.kind=pair.duplicate ? 'duplicate' : pair.competing ? (pair.narrower ? 'exception' : 'conflict') :
			pair.compatible ? 'compatible' : 'incomplete';
	const rank=['conflict','duplicate','exception','incomplete','compatible'];
	return {eligible,missing,pairs:results.sort((a,b)=>rank.indexOf(a.kind)-rank.indexOf(b.kind))};
}

function view(readRules, queryFlows, inspect) {
	const panel=E('section',{class:'fpe-section',hidden:true});
	const search=E('input',{type:'search',placeholder:'Rule name or priority','aria-label':'Search conflicts'});
	const kind=E('select',{'aria-label':'Conflict type'},[E('option',{value:''},'All conflict types'),
		...Object.entries(kinds).map(([key,label])=>E('option',{value:key},label))]);
	const status=E('p',{role:'status'});
	const rows=E('div');
	const range=E('span',{role:'status'});
	const button=(label,click)=>E('button',{type:'button',class:'cbi-button',click},label);
	let result=[],page=0,request=0;
	const previous=button('Previous pairs',()=>{page--;render();});
	const next=button('Next pairs',()=>{page++;render();});
	const controls=E('div',{class:'fpe-tools'},[previous,range,next]);
	const title=rule=>rule.priority+' · '+rule.name;
	function render() {
		const term=search.value.trim().toLowerCase();
		const filtered=result.filter(pair=>(!kind.value || pair.kind===kind.value) &&
			[title(pair.first),title(pair.second)].some(text=>text.toLowerCase().includes(term)));
		const size=12;
		const start=page*size;
		previous.disabled=page===0;next.disabled=start+size>=filtered.length;
		range.textContent=filtered.length ? (start+1)+'–'+Math.min(start+size,filtered.length)+' of '+filtered.length : '0 pairs';
		controls.hidden=!filtered.length;
		rows.replaceChildren(...filtered.slice(start,start+size).map(pair=>{
			const examples=pair.examples.map(({flow,left,right,winner})=>E('li',{},[
				E('strong',{},[flow.device_name || flow.device,flow.app_name,flow.host || flow.other_ip].filter(Boolean).join(' · ') || 'Flow sample'),
				E('div',{},outcomeLabel(left)+' / '+outcomeLabel(right)+' · First match in the full policy: '+winner.winner),
				button('Inspect sample',()=>inspect(flow))
			]));
			return E('details',{class:'fpe-card'},[
				E('summary',{},kinds[pair.kind]+' · '+title(pair.first)+' / '+title(pair.second)),
				E('p',{},'Earlier in this pair: '+pair.first.name+'. '+pair.compatible+' compatible · '+pair.competing+
					' competing · '+pair.incomplete+' incomplete samples'),
				...(examples.length?[E('ul',{},examples)]:[])
			]);
		}));
	}
	search.oninput=kind.onchange=()=>{page=0;render();};
	async function refresh() {
		const id=++request;
		const policy=readRules();
		panel.hidden=false;
		result=[];page=0;render();
		status.textContent='Reviewing recent flows…';
		let sample,error;
		try { sample=await queryFlows(); } catch { error='Recent flow evidence is unavailable.'; }
		if (id!==request) return;
		const flows=Array.isArray(sample?.flows) ? sample.flows : [];
		const review=analyze(policy,flows);
		result=review.pairs;
		const times=flows.map(flow=>flow.last_seen).filter(time=>Number.isFinite(time) && time>0);
		const format=time=>new Date(time).toLocaleString();
		const window=times.length ? ' · Last seen '+format(Math.min(...times))+' – '+format(Math.max(...times)) : '';
		const feedNote=sample?.recent_disabled ? 'Recent Flows is disabled; sampling active flows instead' : '';
		const availability=error ?? (!review.eligible || !sample?.agent_connected ? 'Flow evidence is incomplete.' : '');
		status.textContent=[feedNote, review.eligible+' of '+flows.length+' sampled flows eligible'+window,
			review.missing ? review.missing+' eligible flows had missing rule fields' : '',
			result.length ? result.length+' rule pairs' : 'No rule pairs found in this review',availability].filter(Boolean).join('. ');
		render();
	}
	function invalidate() {
		request++;
		if (!panel.hidden) {
			result=[];page=0;render();
			status.textContent='The saved policy changed. Refresh to review the current rules.';
		}
	}
	panel.append(E('h3',{},'Saved rule conflicts'),E('div',{class:'fpe-tools'},[search,kind,button('Refresh conflicts',refresh)]),
		status,rows,controls);
	return {panel,refresh,invalidate};
}

return baseclass.extend({analyze,view});
