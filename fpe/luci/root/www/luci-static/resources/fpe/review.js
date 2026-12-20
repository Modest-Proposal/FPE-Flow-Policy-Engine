// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require poll';
'require fpe.provider as provider';
'require fpe.flowrules as flowrules';
'require fpe.preferences as preferences';

function button(label, action) {
	const node = E('button',{type:'button',class:'cbi-button'},label);
	node.addEventListener('click',action);
	return node;
}

function trace(nodes, checks, describe) {
	return E('ol',{},nodes.map((node,i)=>{
		const check = checks[i];
		const state = check.state === 1 ? 'Matched' : check.state === 0 ? 'Failed' : 'Awaiting evidence';
		const children = [E('strong',{},state+' · '),document.createTextNode(describe(node,i))];
		if (node.group) children.push(trace(node.group,check.children,describe));
		return E('li',{},children);
	}));
}

function matchedLeaves(nodes, checks) {
	return nodes.some((node,i)=>node.group ? matchedLeaves(node.group,checks[i].children) : checks[i].state === 1);
}

function create(onSample, describe) {
	const status = E('p',{role:'status'});
	const heading = E('h3',{},'Live rule review');
	const list = E('div');
	const search = E('input',{type:'search',placeholder:'Filter connections by device, application, host or IP','aria-label':'Filter reviewed flows'});
	const filter = E('select',{'aria-label':'Match results'},[
		E('option',{value:'all'},'Full and partial matches'),
		E('option',{value:'full'},'Full matches'),
		E('option',{value:'partial'},'Partial matches'),
		E('option',{value:'every'},'All sampled flows')
	]);
	const previous = button('Previous flows',()=>{ offset=Math.max(0,offset-24); resetPage(); });
	const next = button('Next flows',()=>{ offset+=24; resetPage(); });
	const refreshButton = button('Refresh review',()=>refresh());
	const stored = preferences.read('review');
	const live = E('input',{type:'checkbox'});
	live.checked = stored.autoRefresh !== false;
	search.value = typeof stored.search === 'string' ? stored.search : '';
	filter.value = ['all','full','partial','every'].includes(stored.matches) ? stored.matches : 'all';
	const close = button('Close review',()=>{
		selection=null;changed++;panel.style.display='none';
		preferences.save('review',{rule:''});
	});
	const fields = E('div',{style:'display:flex;gap:.6rem;flex-wrap:wrap'},[
		search, filter, E('label',{},[live,' Auto-refresh']), refreshButton, previous, next, close
	]);
	const panel = E('section',{class:'cbi-section',style:'display:none'},[heading,fields,preferences.defaults('review'),status,list]);
	let selection, offset=0, pending=false, changed=0, needed=false, cache=[], openRows=new Set();
	let sourceStatus='';
	function render() {
		const items = cache.filter(entry=>{
			if (filter.value==='full') return entry.result.state===1;
			if (filter.value==='partial') return entry.partial;
			return filter.value==='every' || entry.result.state===1 || entry.partial;
		});
		const full=cache.filter(e=>e.result.state===1).length, partial=cache.filter(e=>e.partial).length;
		status.textContent = sourceStatus + ' · '+full+' full, '+partial+' partial on this page.';
		list.replaceChildren(...items.map(({flow,result,partial,key,rule})=>{
			const title = result.state===1 ? 'Full match' : partial ? 'Partial match' : 'No match';
			const identity = [flow.device_name || flow.device,flow.app_name || flow.app,flow.host || flow.other_ip]
				.filter(Boolean).join(' · ');
			const row = E('details',{style:'margin:.4rem 0'},[
				E('summary',{},title+' · '+identity),
				...(result.winner && result.winner!==rule.name ? [E('p',{},'Higher priority rule wins: '+result.winner)] : []),
				...(result.state===1 ? [E('p',{},'Stored DSCP '+(flow.stored_dscp ?? 'unavailable')+
					' · Rule target '+(rule.dscp ?? 'observe only'))] : []),
				trace(rule.when,result.checks,(node,i)=>describe(node,i,rule)),
				button('Preview this connection',()=>{if(selection)selection.autoPick=false;onSample(flow,result);})
			]);
			row.open=openRows.has(key);
			row.ontoggle=()=>{ if(row.open) openRows.add(key); else openRows.delete(key); };
			return row;
		}));
		if (!items.length) list.append(E('p',{},'No results with this match filter on the current page.'));
	}
	function resetPage() {
		changed++; cache=[]; list.replaceChildren(); openRows.clear();
		status.textContent='Loading connections…'; refresh();
	}
	search.oninput=()=>preferences.save('review',{search:search.value});
	search.onchange=()=>{offset=0;resetPage();};
	filter.onchange=()=>{
		preferences.save('review',{matches:filter.value});render();
	};
	live.onchange=()=>preferences.save('review',{autoRefresh:live.checked});
	async function refresh() {
		if (!selection || !panel.isConnected) return;
		if (pending) {needed=true;return;}
		pending=true;
		const sequence=changed, current=selection;
		try {
			const page=await provider.reviewFlows(offset,search.value.trim());
			if (sequence!==changed) return;
			if (page?.native_state==='unsupported') {
				cache=[];
				list.replaceChildren();
				previous.disabled=next.disabled=true;
				status.textContent='Retained flow review is unavailable with Native DPI.';
				return;
			}
			if (!page?.agent_connected || !Array.isArray(page.flows)) throw Error('DPI feed is disconnected.');
			const index=current.rules.findIndex(r=>r.name===current.name);
			if(index<0) throw Error('Select a saved rule to review.');
			const rule=current.rules[index];
			cache=page.flows.map(flow=>{
				const result={...flowrules.inspect(rule,flow),...provider.decision(flow)};
				return {flow,result,rule,key:flow.digest,partial:result.state!==1&&matchedLeaves(rule.when,result.checks)};
			});
			const keys=new Set(cache.map(r=>r.key));
			openRows=new Set([...openRows].filter(k=>keys.has(k)));
			offset=page.offset;
			previous.disabled=offset===0; next.disabled=!page.truncated;
			sourceStatus='Retained flows '+(page.flows.length?offset+1:0)+'–'+(offset+page.flows.length)+' of '+page.total+
				(rows.length!==page.flows.length?' · '+(page.flows.length-rows.length)+' rows skipped for numeric precision':'');
			render();
			if(current.autoPick) {
				const match=cache.find(e=>e.result.state===1);
				if(match){current.autoPick=false;onSample(match.flow,match.result);}
			}
		} catch(error) {if (sequence===changed) status.textContent=error.message;}
		finally {
			pending=false;
			if(needed) {needed=false;refresh();}
		}
	}
	function open(name,rules,scroll=true) {
		selection={name,rules,autoPick:true}; offset=0; panel.style.display='';
		heading.textContent='Live rule review · '+name;
		preferences.save('review',{rule:name});
		if (scroll) panel.scrollIntoView({block:'start'});
		resetPage();
		if (!panel.isConnected) requestAnimationFrame(refresh);
	}
	function update(rules) {
		if(!selection) return;
		if(rules.some(r=>r.name===selection.name)){selection={...selection,rules};resetPage();}
		else {selection=null;changed++;panel.style.display='none';preferences.save('review',{rule:''});}
	}
	poll.add(()=>{ if(live.checked && panel.getClientRects().length && document.visibilityState==='visible') return refresh(); },8);
	return {panel,open,update};
}
return baseclass.extend({create});
