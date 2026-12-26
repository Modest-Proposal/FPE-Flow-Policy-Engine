// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require fpe.catalog as catalog';
'require fpe.provider as provider';
'require fpe.review as review';
'require fpe.preferences as preferences';
'require fpe.flowrules as flowrules';
'require fpe.components as components';
'require fpe.organizer as organizer';
'require fpe.ruleaudit as ruleaudit';
'require fpe.reorder as reorder';
'require fpe.cake as cake';

const RULE_TIN_PILLS = [
	{ label: 'Bulk', pill: 'fpe-pill-bulk' },
	{ label: 'Best Effort', pill: 'fpe-pill-best-effort' },
	{ label: 'Video', pill: 'fpe-pill-video' },
	{ label: 'Voice', pill: 'fpe-pill-voice' }
];

const STARTER_POLICY = {
	version: 2,
	rules: [
		{ name: 'Network Control', priority: 10, dscp: 48, match: 'any', when: [
			{ path: '/detected_protocol_name', op: 'ieq', value: 'DNS' },
			{ path: '/detected_protocol_name', op: 'ieq', value: 'DoH_DoT' },
			{ path: '/detected_protocol_name', op: 'ieq', value: 'NTP' },
			{ path: '/detected_protocol_name', op: 'ieq', value: 'DHCP' },
			{ path: '/detected_protocol_name', op: 'ieq', value: 'DHCPV6' }
		] },
		{ name: 'Voice & VoIP', priority: 20, dscp: 46, match: 'any', when: [
			{ path: '/category', op: 'ieq', value: 'VoIP' }
		] },
		{ name: 'Online Gaming', priority: 30, dscp: 32, match: 'all', when: [
			{ path: '/category', op: 'ieq', value: 'Game' },
			{ path: '/app_name', op: 'ieq', value: 'Steam', negate: true },
			{ path: '/other_port', op: 'eq', value: 80, negate: true },
			{ path: '/other_port', op: 'eq', value: 443, negate: true }
		] },
		{ name: 'Video Conferencing', priority: 40, dscp: 34, match: 'any', when: [
			{ path: '/app_name', op: 'ieq', value: 'Zoom' },
			{ path: '/app_name', op: 'ieq', value: 'Teams' },
			{ path: '/app_name', op: 'ieq', value: 'GoogleMeet' },
			{ path: '/app_name', op: 'ieq', value: 'Webex' }
		] },
		{ name: 'Streaming & Media', priority: 50, dscp: 26, match: 'any', when: [
			{ path: '/category', op: 'ieq', value: 'Video' },
			{ path: '/category', op: 'ieq', value: 'Streaming' },
			{ path: '/category', op: 'ieq', value: 'Media' },
			{ path: '/category', op: 'ieq', value: 'Music' }
		] },
		{ name: 'Bulk & Background', priority: 60, dscp: 8, match: 'any', when: [
			{ path: '/category', op: 'ieq', value: 'Download' },
			{ path: '/category', op: 'ieq', value: 'FileSharing' },
			{ path: '/category', op: 'ieq', value: 'DataTransfer' },
			{ path: '/category', op: 'ieq', value: 'SoftwareUpdate' }
		] }
	]
};

function dscpTinPill(dscp) {
	if (dscp == null)
		return element('span', 'Observe only', { class: 'fpe-pill fpe-pill-bulk' });
	const idx = cake.codeTin('diffserv4', dscp);
	const meta = RULE_TIN_PILLS[idx != null ? idx : 1] || RULE_TIN_PILLS[1];
	const entry = catalog.entries[dscp];
	const shortName = entry?.name ? entry.name + ' (' + dscp + ')' : 'DSCP ' + dscp;
	return element('span', meta.label + ' · ' + shortName, {
		class: 'fpe-pill ' + meta.pill,
		title: entry?.label || shortName
	});
}

const operators = {eq: 'Equals (typed value)', ieq: 'Equals (case insensitive)', contains: 'Contains (case insensitive)', glob: 'Text wildcard (*)',
	dns_glob: 'Hostname wildcard (* within one label)', cidr: 'In subnet (CIDR)', ge: 'At least', gt: 'Greater than',
	le: 'At most', lt: 'Less than', exists: 'Field is present'};

function element(tag, label, attrs) {
	const e = E(tag, attrs || {});
	e.textContent = label;
	return e;
}
function button(label, fn) {
	const b = element('button', label, {type: 'button', class: 'cbi-button'});
	b.addEventListener('click', fn);
	return b;
}
function select(entries) {
	return E('select', {class: 'cbi-input-select'}, entries.map(([v, label]) => element('option', label, {value:v})));
}
function setMarkingAction(action, value) {
	action.querySelector('option[data-existing-dscp]')?.remove();
	if (typeof value !== 'string') value = '';
	const entry = catalog.entries[Number(value)];
	if (entry && String(entry.code) === value && !catalog.standardEntries.includes(entry))
		action.append(element('option', _('Existing custom value · %s').format(catalog.codeHint(entry)),
			{value, 'data-existing-dscp':''}));
	action.value = value;
}
function walk(value, path, fields) {
	if (path && value !== undefined) fields.set(path, value);
	if (value && typeof value === 'object')
		for (const [key, child] of Object.entries(value))
			walk(child, path + '/' + key.replace(/~/g, '~0').replace(/\//g, '~1'), fields);
}
function validNumber(v) {
	if (typeof v === 'number' && (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v))))
		throw Error('This browser cannot represent this number exactly. Replay the original JSON with the CLI.');
	return v;
}
function stringify(v) {
	return JSON.stringify(v, (k, n) => validNumber(n));
}
const sampleKey = 'fpe-flowdscp-selected-snapshot';
const joinOptions = [['and','AND'],['or','OR'],['not','AND NOT'],['or_not','OR NOT']];
function ruleUrl(tab = 'rules') {
	if (tab === 'settings') return provider.url('settings');
	return provider.url('rules')+'#'+tab;
}
function openDevice(flow) {
	sessionStorage.setItem(sampleKey, JSON.stringify(flow));
	window.location.assign(flow.device ? provider.deviceUrl(flow.device) : ruleUrl('device'));
}
function startRule(flow) {
	sessionStorage.setItem(sampleKey, JSON.stringify(flow));
	sessionStorage.setItem('flowdscp-start-draft','1');
	window.location.assign(ruleUrl());
}
function navigation(current, local = false, focusUrl) {
	const nav = E('nav', {'aria-label': 'FPE navigation', class: 'fpe-nav'});
	const links = E('div', {class: 'fpe-nav-links'});
	const items = [
		['live', 'Live Flows', () => provider.liveUrl(), false],
		['rules', 'Rules', () => local ? '#rules' : ruleUrl('rules'), false],
		['queues', 'Queues', () => L.url('admin', 'status', 'fpe-queues'), false],
		['settings', 'Settings', () => ruleUrl('settings'), false],
		['device', 'Device focus', () => focusUrl || (local ? '#device' : ruleUrl('device')), true],
		['help', 'DSCP help', () => local ? '#help' : ruleUrl('help'), true]
	];
	for (const [key, title, hrefFor, advancedOnly] of items) {
		const isCurrent = key === current;
		const link = E('a', {
			class: 'cbi-button' + (advancedOnly ? ' fpe-advanced-only' : ''),
			href: hrefFor(),
			'data-flow-page': key
		}, [components.icon(key), E('span', {}, title)]);
		link.setAttribute('aria-current', isCurrent ? 'page' : 'false');
		link.classList.toggle('cbi-button-action', isCurrent);
		links.append(link);
	}

	const basicBtn = E('button', {type: 'button', 'data-fpe-set-mode': 'basic'}, 'Basic');
	const advBtn = E('button', {type: 'button', 'data-fpe-set-mode': 'advanced'}, 'Advanced');
	const modeGroup = E('div', {class: 'fpe-segmented', role: 'group', 'aria-label': 'Interface mode'}, [basicBtn, advBtn]);
	const themeIcon = E('span', {class: 'fpe-theme-icon'});
	const themeLabel = E('span', {});
	const themeBtn = E('button', {type: 'button', class: 'fpe-theme-btn', 'aria-label': 'Toggle light or dark theme'}, [themeIcon, themeLabel]);

	function syncControls() {
		const mode = preferences.getMode ? preferences.getMode() : 'basic';
		const theme = preferences.getTheme ? preferences.getTheme() : 'light';
		basicBtn.setAttribute('aria-pressed', String(mode !== 'advanced'));
		advBtn.setAttribute('aria-pressed', String(mode === 'advanced'));
		themeBtn.setAttribute('aria-pressed', String(theme === 'dark'));
		themeIcon.replaceChildren(components.icon(theme === 'dark' ? 'sun' : 'moon'));
		themeLabel.textContent = theme === 'dark' ? 'Light' : 'Dark';
	}
	basicBtn.addEventListener('click', () => { preferences.setMode?.('basic'); syncControls(); });
	advBtn.addEventListener('click', () => { preferences.setMode?.('advanced'); syncControls(); });
	themeBtn.addEventListener('click', () => {
		const next = (preferences.getTheme?.() === 'dark') ? 'light' : 'dark';
		preferences.setTheme?.(next);
		syncControls();
	});
	window.addEventListener('fpe-ui-state-change', syncControls);
	syncControls();

	const controls = E('div', {class: 'fpe-nav-controls'}, [modeGroup, themeBtn]);
	nav.append(links, controls, components.versions());
	return nav;
}
function workspace() {
	let flow = null;
	try { flow = JSON.parse(sessionStorage.getItem(sampleKey)); } catch {}
	const view = E('div',{class:'cbi-map fpe-ui'});
	preferences.applyUiState?.(view);
	const draft = sessionStorage.getItem('flowdscp-start-draft');
	sessionStorage.removeItem('flowdscp-start-draft');
	build(view,flow,draft);
	return view;
}
let savedPolicy={rules:[],revision:null,error:''};

async function loadRules() {
	try {
		const data=await provider.readPolicy();
		savedPolicy={rules:data.rules,revision:data.revision,error:''};
	} catch (error) {
		savedPolicy={rules:[],revision:null,error:error.message};
	}
	return savedPolicy.rules;
}
function readRules() { return savedPolicy.rules; }
function compose(flow, options = {}) {
	const mount=E('div',{class:'cbi-section fpe-composer'});
	build(mount,flow,!!flow,{...options,inline:true});
	return mount;
}
function build(view, flow, draft, options = {}) {
	const filterOnly = typeof options.filter === 'function';
	let rules = [], editing = -1, conditions = [], page = 0, baseRevision, saving = false, editingCondition;
	let editingSource, draftTrigger, newRuleButton, draftActive = false, step = 0, reviewRequest = 0;
	const draftKey = options.inline ? 'fpe-inline-rule-draft' : 'fpe-rules-draft';
	const fields = new Map();
	const known = Object.keys(provider.fields).map(key => '/'+key);
	const deviceInput = E('input',{type:'text',placeholder:'MAC, IP, or device name'});
	deviceInput.value = preferences.read('device').identifier || flow?.device || '';
	const editor = E('section',{class:'cbi-section'});
	const devicePage = E('section',{class:'cbi-section'});
	const help = catalog.reference();
	const pages = {rules:editor,device:devicePage,help};
	const formBox = options.inline ? E('details',{class:'fpe-card fpe-section'}) : preferences.rememberSection('rules','editor',E('details',{class:'fpe-card fpe-section'}));
	const name = E('input', {type:'text', maxlength:128, placeholder:'Console downloads'});
	const tags = E('input',{type:'text',maxlength:270,placeholder:'media, living-room'});
	const savedTag = select([]);
	const action=select([['','Choose an action'],['observe','Observe only'],...catalog.standardEntries.map(e=>[String(e.code),catalog.codeHint(e)])]);
	const retain=select([['default','Use global setting'],['on','Always inherit'],['off','Never inherit']]);
	const retainSeconds=E('input',{type:'number',min:1,max:3600,step:1,placeholder:'Existing policy window'});
	const preserve=E('input',{type:'text',placeholder:'nonzero or 26, 46'});
	action.onchange=()=>{
		const marking = action.value!=='' && action.value!=='observe';
		retain.disabled=preserve.disabled=!marking;
		retainSeconds.disabled=!marking || retain.value!=='on';
	};
	retain.onchange=action.onchange;
	const path = E('input', {type:'text', placeholder:'/host'});
	const picker = select([]);
	const fieldSearch = E('input',{type:'search',placeholder:'Application, TLS, risk, port…'});
	const targets = new Map();
	let fieldGroups = [];
	const join = select(joinOptions);
	const destination = select([['','Whole rule']]);
	const op = select(Object.entries(operators));
	const value = E('textarea', {rows:2});
	const valueType = select([['text','Text'],['json','JSON']]);
	const valueTypeLabel=E('label',{class:'fpe-advanced-only'},[element('div','Value type'),valueType]);
	valueType.setAttribute('aria-label','Value type');
	const valueHelp=element('small','');
	valueHelp.className='fpe-annotation';
	const appChoices=E('div',{class:'fpe-tools',hidden:true});
	const appSearch=E('input',{type:'search','aria-label':'Search applications',placeholder:'Search detected applications'});
	const appResults=E('div',{class:'fpe-tools'});
	const appStatus=E('small',{role:'status'});
	const catalogLink=element('a','Supported nDPI protocols',{href:'https://www.ntop.org/guides/nDPI/protocols.html',target:'_blank',rel:'noopener noreferrer'});
	appChoices.append(appSearch,appResults,appStatus,catalogLink);
	let appNames, appRequest;
	const current = element('small','');
	const conditionList = E('ol');
	const conditionOrderHelp=element('small','Each AND, OR or NOT connector moves with its condition or group.',{class:'fpe-annotation'});
	const ruleList = E('ol',{class:'fpe-policy-list'});
	const conditionDrag=reorder.drag(), ruleDrag=reorder.drag();
	const conditionRows=new Map(), ruleRows=new Map();
	const priorities = new Map();
	let priorityReviewRequest=0;
	const organization = !options.inline ? organizer.widget(stageOrganization) : null;
	const audit = options.inline ? null : ruleaudit.view(()=>rules,
		()=>provider.sampleReviewFlows(256,0),inspectSample);
	const conflictBox = E('section',{class:'fpe-card fpe-section',hidden:true});
	const priorityPlan = E('div');
	const conflictResult = E('div',{role:'status'});
	const priorityStatus = E('p',{role:'status',hidden:true});
	const priority = E('input',{type:'number',min:1,max:999999,step:1});
	const result = element('pre','', {role:'status', style:'white-space:pre-wrap;overflow-wrap:anywhere'});
	const form = E('div', {style:'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,16rem),1fr));gap:1em;margin:1em 0'});
	const label = (title, input) => { input.setAttribute('aria-label',title); return E('label', {}, [element('div',title),input]); };
	const cakeRef = catalog.reference(true);
	const actions = E('div',{class:'fpe-fields'},[label('Rule name',name),label('Action / DSCP class',action),
		label('Rule tags (comma separated)',tags),label('Add a saved tag',savedTag),
		label('DSCP inheritance on reconnect',retain),label('Inheritance window (seconds)',retainSeconds),
		label('Protected DSCP',preserve)]);
	if (!filterOnly) actions.prepend(label('Rule priority',priority));
	const pathField = label('Field path (JSON Pointer)',path);
	pathField.classList.add('fpe-advanced-only');
	form.append(label('Find a field',fieldSearch), label('Field',picker), pathField);
	form.append(label('Match condition',join), label('Comparison',op), label('Value',value),valueTypeLabel,valueHelp,appChoices,
		label('Add to',destination), current);
	const addButton=button('Add condition',guard(addCondition));
	const cancelCondition=button('Cancel condition edit',()=>{
		editingCondition=null; path.value=''; picker.value=''; sourceValue(); renderConditions(); persistDraft();
	});
	cancelCondition.hidden=true;
	const draftInputs={name,action,priority,tags,retain,retainSeconds,preserve,join,op,value,valueType,path,fieldSearch,destination};
	savedTag.onchange=()=>{
		if (!savedTag.value) return;
		tags.value=[tags.value.trim(),savedTag.value].filter(Boolean).join(', ');
		savedTag.value='';persistDraft();
	};
	function persistDraft() {
		if (!draftActive || filterOnly) return;
		const target = editingCondition && [...targets].find(([,list])=>list===editingCondition.list);
		try {
			sessionStorage.setItem(draftKey,JSON.stringify({source:editingSource,conditions,step,open:formBox.open,
				inputs:Object.fromEntries(Object.entries(draftInputs).map(([key,input])=>[key,input.value])),
				conditionEdit:target && {target:target[0],index:editingCondition.i}}));
		} catch {}
	}
	action.value='';action.onchange();
	const reset = () => {
		draftActive=false; editingSource=null;
		if (newRuleButton) newRuleButton.textContent='New rule';
		if (!filterOnly) try { sessionStorage.removeItem(draftKey); } catch {}
		editing = -1; conditions = []; name.value = ''; tags.value=''; setMarkingAction(action, ''); priority.value = nextPriority();
		retain.value='default'; retainSeconds.value='15'; action.onchange(); preserve.value=''; join.value = 'and';
		path.value = ''; fieldSearch.value = ''; renderPicker(); picker.value = ''; op.value = 'eq'; value.value = ''; current.textContent = ''; value.disabled = false;
		editingCondition=null; addButton.textContent='Add condition';
		valueType.value='text'; updateValueHelp();
		renderConditions();
		if (!filterOnly) showStep(0);
	};
	function restoreDraft() {
		if (filterOnly) return false;
		let saved;
		try { saved=JSON.parse(sessionStorage.getItem(draftKey)); } catch {}
		if (!Array.isArray(saved?.conditions) || !saved.inputs) return false;
		editingSource=saved.source;
		editing=rules.findIndex(rule=>rule.name===editingSource?.name);
		conditions=saved.conditions;
		for (const [key,input] of Object.entries(draftInputs))
			if (key!=='destination' && key!=='action' && typeof saved.inputs[key]==='string') input.value=saved.inputs[key];
		setMarkingAction(action, saved.inputs.action);
		renderConditions();
		const editList=targets.get(saved.conditionEdit?.target);
		if (editList?.[saved.conditionEdit?.index]) editingCondition={list:editList,i:saved.conditionEdit.index};
		action.onchange(); updateValueHelp(); renderPicker();
		if (editingCondition) {
			cancelCondition.hidden=false;
			addButton.textContent='Update condition';
		}
		if (targets.has(saved.inputs.destination)) destination.value=saved.inputs.destination;
		formBox.open=saved.open!==false;
		showStep(saved.step>0 ? 1 : 0);
		draftActive=true;
		if (newRuleButton) newRuleButton.textContent='Continue draft';
		return true;
	}
	function renderConditions() {
		const selected = destination.value;
		conditionRows.clear();
		targets.clear();
		targets.set('', conditions);
		const groups = [['','Whole rule']];
		function collect(list, prefix) {
			list.forEach((node,i)=>{
				if (!node.group) return;
				const id = [...prefix,i+1];
				const key = id.join('.');
				targets.set(key,node.group);
				groups.push([key,'Group '+key]);
				collect(node.group,id);
			});
		}
		collect(conditions,[]);
		destination.replaceChildren(...groups.map(([v,label])=>element('option',label,{value:v})));
		destination.value = targets.has(selected) ? selected : '';
		function rows(list,depth=0) {
			const entries=list.map((node,i)=>{
				const connector = select(joinOptions);
				connector.value = node.join || 'and';
				connector.setAttribute('aria-label','Connector for '+(node.group?'group '+(i+1):node.path));
				connector.onchange = ()=>{node.join=connector.value;persistDraft();};
				const remove = button(node.group?'Remove group':'Remove condition',()=>{
					list.splice(i,1);destination.value='';
					editingCondition=null;renderConditions();persistDraft();
				});
				const text = node.group ? 'Group '+(i+1) : describeCondition({...node,join:'and'},0,{match:'all'});
				const item={list,node};
				const earlier=stepButton('↑','Move '+text+' earlier',()=>moveCondition(item,list,i-1),i===0);
				const later=stepButton('↓','Move '+text+' later',()=>moveCondition(item,list,i+2),i===list.length-1);
				const moveTo=select([['-','Move to…'],...groups.filter(([id])=>{
					const target=targets.get(id);
					return target!==list && canMoveCondition(node,target,id ? id.split('.').length : 0);
				})]);
				moveTo.setAttribute('aria-label','Move '+text+' to another group');
				moveTo.onchange=()=>{
					if (moveTo.value==='-') return;
					const target=targets.get(moveTo.value);
					moveCondition(item,target,target.length);
				};
				const row=E('div',{class:'fpe-reorder-row',tabindex:'-1'},[
					conditionDrag.handle(item,text),connector,element('span',text),earlier,later,
					...(moveTo.options.length>1?[moveTo]:[]),remove,
					...(node.group ? [] : [button('Edit condition',()=>{
						editingCondition={list,i};
						fieldSearch.value=''; renderPicker();
						picker.value=node.path; path.value=node.path; op.value=node.op; join.value=node.join||'and';
						sourceValue();
						valueType.value=typeof node.value==='string'?'text':'json';
						value.value=formatValue(node.value);
						updateValueHelp();
						addButton.textContent='Update condition';
						cancelCondition.hidden=false; persistDraft();
					})])]);
				conditionRows.set(node,row);
				conditionDrag.target(row,source=>source.node!==node && canMoveCondition(source.node,list,depth),
					(source,edge)=>moveCondition(source,list,i+(edge==='after'?1:0)));
				return E('li',{},[row,...(node.group ? [E('ol',{},rows(node.group,depth+1))] : [])]);
			});
			if (depth) entries.push(E('li',{class:'fpe-condition-drop'},[
				conditionDrag.target(E('div',{class:'fpe-rule-drop-target'},'Drop into this group'),
					source=>canMoveCondition(source.node,list,depth),source=>moveCondition(source,list,list.length),true)
			]));
			return entries;
		}
		conditionList.replaceChildren(...rows(conditions));
		conditionOrderHelp.hidden=!conditions.length;
		cancelCondition.hidden=!editingCondition;
		addButton.textContent=editingCondition?'Update condition':'Add condition';
	}
	function canMoveCondition(node,target,depth) {
		const contains=list=>list===target || list.some(child=>child.group && contains(child.group));
		const height=item=>item.group ? 1+Math.max(0,...item.group.map(height)) : 0;
		return !(node.group && contains(node.group)) && depth+height(node)<=15;
	}
	function moveCondition(source,target,position) {
		const edited=editingCondition?.list[editingCondition.i];
		const selectedList=targets.get(destination.value);
		if (!reorder.move(source.list,source.list.indexOf(source.node),target,position)) return;
		if (edited) {
			if (edited===source.node) editingCondition.list=target;
			editingCondition.i=editingCondition.list.indexOf(edited);
		}
		renderConditions();
		destination.value=[...targets].find(([,list])=>list===selectedList)?.[0] ?? '';
		if (!filterOnly) beginDraft();
		conditionRows.get(source.node)?.focus();
		result.textContent='Condition order updated in the draft.';
	}
	function stepButton(symbol,title,run,disabled) {
		const control=button(symbol,run);
		control.title=title;
		control.setAttribute('aria-label',title);
		control.disabled=disabled;
		return control;
	}
	function nodeCount() {
		const count=list=>list.reduce((n,c)=>n+1+(c.group?count(c.group):0),0);
		return count(conditions);
	}
	function addGroup() {
		if (nodeCount()>=32) throw Error('A rule supports up to 32 conditions and groups.');
		const parent = destination.value;
		const target = targets.get(parent);
		if (parent && parent.split('.').length >= 15) throw Error('Groups can be nested up to 15 levels.');
		target.push({join:join.value,group:[]});
		renderConditions();
		destination.value = (parent ? parent+'.' : '') + target.length;
		if (!filterOnly) beginDraft();
	}
	function appField() {
		return ['/app_name','/app'].includes(path.value) && ['eq','ieq','contains'].includes(op.value) &&
			(op.value!=='eq' || valueType.value==='text');
	}
	function renderAppResults() {
		const query=appSearch.value.trim().toLowerCase();
		const matches=(appNames||[]).filter(name=>name.toLowerCase().includes(query));
		appResults.replaceChildren(...matches.slice(0,10).map(name=>button(name,()=>{
			value.value=name;
			persistDraft();
			value.focus();
		})));
		appStatus.textContent=!appNames?'Loading observed applications…':
			matches.length>10 ? 'Showing 10 of '+matches.length+' matches. Refine the search.' :
			matches.length ? '' : 'No observed application matches. You can enter a name manually.';
	}
	function browseApplications() {
		if (appRequest) return;
		appRequest=provider.applicationSuggestions().then(names=>{appNames=names;},()=>{appNames=[];})
			.finally(()=>{appRequest=null;renderAppResults();});
		renderAppResults();
	}
	appSearch.oninput=()=>{ if (!appNames) browseApplications(); else renderAppResults(); };
	appSearch.onfocus=browseApplications;
	value.oninput=()=>{
		if (!appField()) return;
		appSearch.value=value.value;
		if (!appNames) browseApplications();
		else renderAppResults();
	};
	function updateValueHelp() {
		const kind=op.value;
		value.disabled=kind==='exists';
		valueTypeLabel.hidden=kind!=='eq';
		appChoices.hidden=!appField();
		valueHelp.textContent=kind==='exists'?'This check only needs a field.':
			kind==='glob'||kind==='dns_glob'?'Use * as a wildcard and a separate line for each alternative.':
			kind==='contains'?'Matches literal text anywhere in the field, ignoring case. Enter text without quotation marks.':
			kind==='cidr'?'Enter an IPv4 or IPv6 subnet in CIDR notation (e.g. 192.168.1.0/24 or 2001:db8::/32) for /local_ip or /other_ip.':
			kind==='ieq'||(kind==='eq'&&valueType.value==='text')?
				'Enter text as shown, with no surrounding quotation marks. Quotation marks here are literal characters.':
			kind==='eq'?'Use JSON for numbers, true, false, null, arrays, or objects. In JSON, quotation marks delimit a string.':
				'Enter a numeric threshold.';
	}
	function formatValue(v) {
		if (op.value==='exists' || v===undefined) return '';
		if (['glob','dns_glob'].includes(op.value)) return [].concat(v).join('\n');
		return typeof v==='string' && (op.value!=='eq'||valueType.value==='text') ? v : JSON.stringify(v);
	}
	function sourceValue() {
		const v=fields.get(path.value);
		const content=typeof v==='string'?v:JSON.stringify(v);
		current.textContent = !path.value ? '' : fields.has(path.value) ?
			'Selected flow value: ' + content.slice(0,300) + (content.length > 300 ? '…' : '') :
			flow ? 'Field absent in this flow.' : '';
		valueType.value=typeof v==='string'||(v===undefined&&!['/ip_protocol','/ip_family','/local_port','/other_port','/stored_dscp','/policy_dscp','/ct_mark','/upload','/download','/lifetime_bytes','/dpi_complete','/detection_guessed'].includes(path.value))?'text':'json';
		value.value=formatValue(v);
		appSearch.value='';
		updateValueHelp();
		if (appField()) browseApplications();
	}
	valueType.onchange=updateValueHelp;
	picker.addEventListener('change', () => {
		path.value = picker.value;
		op.value = filterOnly && path.value === '/host' ? 'dns_glob' : 'eq';
		sourceValue();
	});
	path.addEventListener('change', sourceValue);
	op.addEventListener('change', sourceValue);
	function addCondition() {
		const p = path.value.trim(), kind = op.value;
		if (!p.startsWith('/') || /~(?![01])/.test(p)) throw Error('Choose a field or enter its JSON Pointer path.');
		const c = {path:p,op:kind,join:join.value};
		if (kind !== 'exists') {
			if (kind === 'glob' || kind === 'dns_glob') {
				const patterns = value.value.split(/\r?\n/).filter(Boolean);
				if (!patterns.length) throw Error('Enter a wildcard pattern. Use separate lines for alternatives.');
				c.value = patterns.length === 1 ? patterns[0] : patterns;
			} else if (kind === 'contains') {
				if (!value.value.trim() || value.value.includes('\0') ||
					new TextEncoder().encode(value.value).length > 1024)
					throw Error('Enter nonblank text up to 1024 bytes.');
				c.value = value.value;
			} else if (kind === 'cidr') {
				if (p !== '/local_ip' && p !== '/other_ip')
					throw Error('In subnet (CIDR) applies to /local_ip or /other_ip.');
				const trimmed = value.value.trim();
				if (!flowrules.parseCidr(trimmed))
					throw Error('Enter a valid IPv4 or IPv6 CIDR subnet (e.g. 192.168.1.0/24 or 2001:db8::/32).');
				c.value = trimmed;
			} else {
				if (!value.value.length) throw Error('Enter a comparison value.');
				if (kind==='ieq'||(kind==='eq'&&valueType.value==='text')) c.value=value.value;
				else {
					try { c.value=JSON.parse(value.value); }
					catch { throw Error(kind==='eq'?'Enter valid JSON or choose Text as the value type.':'Enter a numeric threshold.'); }
				}
				stringify(c.value);
				if (!['eq','ieq'].includes(kind) && typeof c.value !== 'number') throw Error('Enter a numeric threshold.');
			}
		}
		if (editingCondition) {
			editingCondition.list[editingCondition.i]=c;
			editingCondition=null;addButton.textContent='Add condition';
		} else {
			if (nodeCount() >= 32) throw Error('A rule supports up to 32 conditions and groups.');
			targets.get(destination.value).push(c);
		}
		renderConditions(); persistDraft(); result.textContent = '';
	}
	function normalizeWhen(list, defaultMatch) {
		return list.map(({negate, group, ...c})=>({
			...c,
			...(Array.isArray(group) ? {group:normalizeWhen(group,'all')} : {}),
			join:c.join || (defaultMatch==='any' ? (negate ? 'or_not' : 'or') : (negate ? 'not' : 'and'))
		}));
	}
	function edit(i, trigger) {
		const r = rules[i];
		if (draftActive) {
			if (editingSource?.name===r.name && editingSource.rule===JSON.stringify(r)) {
				draftTrigger=trigger; formBox.open=true; showStep(step,true); return;
			}
			if (!confirm('Replace the current rule draft?')) return;
		}
		reset();editing = i; name.value = r.name; priority.value=r.priority; setMarkingAction(action, r.dscp==null ? 'observe' : String(r.dscp));
		tags.value=(r.tags ?? []).join(', ');
		editingSource={name:r.name,rule:JSON.stringify(r)}; draftTrigger=trigger; beginDraft();
		retain.value=r.retain===true ? 'on' : r.retain===false ? 'off' : 'default';
		retainSeconds.value=r.retain_seconds ?? (r.retain===true ? '' : '15');
		action.onchange(); preserve.value=Array.isArray(r.preserve)?r.preserve.join(', '):r.preserve||'';
		formBox.open = true;
		conditions = normalizeWhen(structuredClone(r.when), r.match);
		renderConditions(); persistDraft(); result.textContent = 'Editing ' + r.name;
		showStep(0,true);
	}
	const filter = E('input',{type:'search',placeholder:'Filter by class, rule, application or category','aria-label':'Filter rules'});
	const range = element('span','');
	const previous = button('Previous',()=>{page--;renderRules();}), next = button('Next',()=>{page++;renderRules();});
	const classFilter = select([['*','All DSCP classes'],['','Observe only'],...catalog.entries.map(e=>[String(e.code),e.label])]);
	classFilter.setAttribute('aria-label','Filter DSCP class');
	const rulePrefs = preferences.read('rules');
	const tagPicker=select([]), tagFilterMode=select([['any','Any selected tag'],['all','All selected tags']]);
	tagPicker.setAttribute('aria-label','Add tag filter');
	tagFilterMode.setAttribute('aria-label','Tag filter match mode');
	tagFilterMode.value=rulePrefs.tagMode==='all'?'all':'any';
	let selectedTags=Array.isArray(rulePrefs.tags) ? rulePrefs.tags.filter(tag=>typeof tag==='string') : [];
	const tagChips=E('div',{class:'fpe-tools'});
	const tagControls=E('div',{class:'fpe-tools'},[tagPicker,tagFilterMode,tagChips]);
	filter.value = typeof rulePrefs.search === 'string' ? rulePrefs.search : '';
	classFilter.value = typeof rulePrefs.dscp === 'string' ? rulePrefs.dscp : '*';
	if (classFilter.selectedIndex < 0) classFilter.value = '*';
	const updateRuleFilters = () => {
		preferences.save('rules',{search:filter.value,dscp:classFilter.value,tags:selectedTags,tagMode:tagFilterMode.value});
		page=0;renderRules();
	};
	filter.oninput = classFilter.onchange = tagFilterMode.onchange = updateRuleFilters;
	tagPicker.onchange=()=>{
		if (tagPicker.value) selectedTags=[...selectedTags,tagPicker.value];
		updateRuleFilters();
	};
	const resetRuleFilters = button('Reset rule filters',()=>{
		filter.value='';classFilter.value='*';selectedTags=[];tagFilterMode.value='any';updateRuleFilters();
	});
	function renderTagChoices() {
		const vocabulary=[...new Set(rules.flatMap(rule=>rule.tags ?? []))].sort();
		const fill=(input,title,values)=>{
			input.replaceChildren(element('option',title,{value:''}),...values.map(tag=>element('option',tag,{value:tag})));
			input.disabled=!values.length;
		};
		selectedTags=[...new Set(selectedTags.filter(tag=>vocabulary.includes(tag)))];
		fill(savedTag,'Choose a tag',vocabulary);
		fill(tagPicker,'Filter by tag',vocabulary.filter(tag=>!selectedTags.includes(tag)));
		tagControls.hidden=!vocabulary.length;
		tagChips.replaceChildren(...selectedTags.map(tag=>{
			const chip=button(tag+' ×',()=>{selectedTags=selectedTags.filter(value=>value!==tag);updateRuleFilters();});
			chip.setAttribute('aria-label','Remove tag filter '+tag);
			return chip;
		}));
	}
	const shortFields = {
		'/app_name':'App', '/app':'App', '/category':'Category', '/detected_protocol_name':'Detected',
		'/host':'Host', '/device':'Device', '/device_name':'Device', '/local_ip':'Local IP',
		'/other_ip':'Peer IP', '/local_port':'Local port', '/other_port':'Peer port',
		'/ip_protocol':'Protocol', '/ip_family':'IP family', '/interface':'Interface',
		'/ndpi/proto':'nDPI proto', '/ndpi/category':'nDPI category', '/ndpi/hostname':'nDPI host'
	};
	const shortOps = {
		eq:'=', ne:'≠', gt:'>', ge:'≥', lt:'<', le:'≤', in:'in', contains:'contains',
		prefix:'starts with', suffix:'ends with', cidr:'in CIDR', exists:'exists',
		string_eq:'=', string_ne:'≠'
	};
	function describeCondition(c, i, rule) {
		const code = c.join || (rule.match === 'any' ? (c.negate?'or_not':'or') : (c.negate?'not':'and'));
		const joinText = i ? {and:'AND ',or:'OR ',not:'AND NOT ',or_not:'OR NOT '}[code] : (code.endsWith('not')?'NOT ':'');
		if(c.group) return joinText+'('+c.group.map((item,k)=>describeCondition(item,k,{match:'all'})).join(' ')+')';
		const fieldLabel = shortFields[c.path] || c.path;
		const opLabel = shortOps[c.op] || operators[c.op] || c.op;
		return joinText+fieldLabel+' '+opLabel+('value' in c?' '+(typeof c.value==='string'?c.value:JSON.stringify(c.value)):'');
	}
	function renderRules(focusRule, focusPriority=false) {
		renderTagChoices();
		starterBox.hidden = rules.length > 0;
		ruleRows.clear();
		const order=priorities.size ? stagedRules() : rules;
		const byName=new Map(rules.map((r,i)=>[r.name,i]));
		const search=filter.value.toLowerCase().trim();
		const rows = order.map((r,j)=>({r,j,i:byName.get(r.name)})).filter(({r,i})=>
			(classFilter.value==='*' || String(r.dscp ?? '')===classFilter.value) &&
			(!selectedTags.length || (tagFilterMode.value==='all' ? selectedTags.every(tag=>r.tags?.includes(tag)) :
				selectedTags.some(tag=>r.tags?.includes(tag)))) &&
			JSON.stringify(rules[i]).toLowerCase().includes(search));
		const focused=focusRule ? rows.findIndex(({r})=>r.name===focusRule) : -1;
		if (focused>=0) page=Math.floor(focused/8);
		page=Math.max(0,Math.min(page,Math.ceil(rows.length/8)-1));
		previous.disabled=page===0; next.disabled=(page+1)*8>=rows.length;
		range.textContent=rows.length ? (page*8+1)+'–'+Math.min(rows.length,(page+1)*8)+' of '+rows.length : '0 rules';
		ruleList.replaceChildren(...rows.slice(page*8,page*8+8).map(({r,i,j})=>{
			const earlyCue = flowrules.earlyStatus(order,j);
			const stagedVal = priorities.get(r.name);
			const effectivePrio = stagedVal ?? rules[i].priority;
			const prioBadge = element('span', '#' + effectivePrio, {
				class: 'fpe-rule-prio-badge fpe-modern-only' + (stagedVal != null ? ' fpe-rule-prio-staged' : ''),
				title: stagedVal != null ? 'Staged priority (saved ' + rules[i].priority + ')' : 'Rule priority'
			});
			const prioField = priorityInput(rules[i]);
			prioField.classList.add('fpe-advanced-only');
			const heading=E('div',{class:'fpe-reorder-row',tabindex:'-1'},[
				ruleDrag.handle(r.name,r.name),
				prioBadge,
				prioField,
				element('strong',r.name,{class:'fpe-rule-title'}),
				dscpTinPill(r.dscp),
				...(earlyCue==='eligible'?[element('span','Early-eligible',{class:'fpe-pill fpe-pill-early',
					title:'Eligible for packet-1 early marking (stock LAN uploads; enhanced also marks confirmed WAN replies).'})]:
					earlyCue==='shadowed'?[element('span','Early shadowed',{class:'fpe-pill fpe-pill-shadowed',
						title:'Static/header rule shape is early-eligible, but an earlier rule above it can match or requires DPI before packet-1 promotion.'})]:[]),
				E('span',{class:'fpe-rule-step-btns'},[
					stepButton('↑','Move '+r.name+' earlier',guard(()=>moveRule(r.name,order[j-1]?.name,false)),j===0),
					stepButton('↓','Move '+r.name+' later',guard(()=>moveRule(r.name,order[j+1]?.name,true)),j===order.length-1)
				])
			]);
			ruleRows.set(r.name,heading);
			const reviewBtn = button('Review live matches',()=>{setSample(null);reviewer.open(r.name,rules);});
			reviewBtn.classList.add('fpe-advanced-only');
			const condChips = E('div',{class:'fpe-rule-conditions'},
				r.when.map((c,k)=>element('span',describeCondition(c,k,r),{class:'fpe-cond-chip'})));
			const row=E('li',{style:'margin-bottom:.8em'},[heading,
				...(r.tags?.length?[element('small',r.tags.join(' · '),{class:'fpe-annotation'})]:[]),
				condChips,
				E('div',{class:'fpe-rule-actions'},[
					button('Edit', event => edit(i,event.currentTarget)),
					element('a','View matching flows',{class:'cbi-button',href:provider.liveUrl()+'?rule='+encodeURIComponent(r.name)}),
					reviewBtn,
					button('Delete',guard(async()=>{
						if (confirm('Delete '+r.name+' from the router policy?')) await applyRules(rules.filter((_,j)=>j!==i));
					}))
				])
			]);
			return ruleDrag.target(row,source=>source!==r.name,
				(source,edge)=>void guard(()=>moveRule(source,r.name,edge==='after'))());
		}));
		const row=ruleRows.get(focusRule);
		(focusPriority ? row?.querySelector('.fpe-priority input') : row)?.focus();
	}
	function nextPriority() {
		return reorder.nextPriority(rules.map(r=>priorities.get(r.name) ?? r.priority));
	}
	function validatePriorities(list) {
		const values=list.map(r=>r.priority);
		if (values.some(p=>!Number.isInteger(p)||p<1||p>999999))
			throw Error('Enter priorities from 1 to 999999.');
		if (new Set(values).size!==values.length)
			throw Error('Each saved rule needs a unique priority.');
	}
	function priorityInput(rule) {
		const staged=priorities.get(rule.name);
		const field=E('input',{type:'number',min:1,max:999999,step:1,value:staged ?? rule.priority,
			'aria-label':'Priority for '+rule.name});
		field.onblur=()=>commitPriority(rule,field,false);
		field.onkeydown=event=>{
			if (event.key==='Enter') {
				event.preventDefault();
				commitPriority(rule,field,true);
			} else if (event.key==='Escape') {
				event.preventDefault();
				field.value=priorities.get(rule.name) ?? rule.priority;
				setPriorityStatus('');
			}
		};
		return E('label',{class:'fpe-priority'},[document.createTextNode('Priority '),field,
			...(staged==null?[]:[element('small','Saved '+rule.priority,{class:'fpe-annotation'})])]);
	}
	function commitPriority(rule,field,keepFocus) {
		const previous=priorities.get(rule.name) ?? rule.priority;
		const entered=field.valueAsNumber;
		if (entered===previous) return;
		try {
			stagedRules(rule.name,entered);
		} catch(error) {
			field.value=previous;
			setPriorityStatus(rule.name+' · '+error.message+' Kept priority '+previous+'.');
			return;
		}
		if (entered===rule.priority) priorities.delete(rule.name);
		else priorities.set(rule.name,entered);
		setPriorityStatus(priorityChanges());
		if (keepFocus) renderRules(rule.name,true);
		else requestAnimationFrame(()=>{
			const focused=document.activeElement;
			const controls='input, button, a';
			const target=[...ruleRows].find(([,row])=>row.parentElement.contains(focused));
			const control=target ? Array.from(target[1].parentElement.querySelectorAll(controls)).indexOf(focused) : -1;
			renderRules();
			if (control>=0) {
				const heading=ruleRows.get(target[0]);
				const replacement=heading?.parentElement.querySelectorAll(controls)[control];
				(replacement && !replacement.disabled ? replacement : heading)?.focus();
			}
		});
	}
	function stagedRules(editedName, entered) {
		const next=rules.map(r=>({...r,priority:r.name===editedName ? entered : priorities.get(r.name) ?? r.priority}));
		validatePriorities(next);
		return next.sort((a,b)=>a.priority-b.priority);
	}
	function setPriorityStatus(message) {
		priorityStatus.textContent=message;
		priorityStatus.hidden=!message;
	}
	function priorityChanges() {
		updatePriorityControls();
		if (!priorities.size) {
			hidePriorityReview();
			return 'The proposed order matches the saved priorities.';
		}
		previewConflicts();
		return priorities.size+(priorities.size===1?' priority change':' priority changes')+
			' staged. Review the preview below, then choose Apply priorities to save.';
	}
	function stageOrganization(order) {
		if (priorities.size && !confirm('Replace the current staged priorities with this order?'))
			return 'Kept your existing staged priorities.';
		return stageOrder(order);
	}
	function stageOrder(order, slots=rules.map(rule=>rule.priority), focusRule) {
		const byName = new Map(rules.map(rule=>[rule.name,rule.priority]));
		if (order.length!==rules.length || slots.length!==rules.length ||
			new Set(order).size!==rules.length || order.some(name=>!byName.has(name)))
			throw Error('Rule order changed. Reload the saved rules before reordering.');
		validatePriorities(order.map((name,index)=>({name,priority:slots[index]})));
		priorities.clear();
		order.forEach((name,index)=>{
			if (byName.get(name)!==slots[index]) priorities.set(name,slots[index]);
		});
		renderRules(focusRule);
		const message=priorityChanges();
		setPriorityStatus(message);
		return message;
	}
	function moveRule(source,target,after) {
		const moved=reorder.movePriorities(stagedRules(),source,target,after);
		if (moved) stageOrder(moved.order,moved.slots,source);
	}
	const applyPriority = button('Apply priorities',guard(async()=>{
		if (!priorities.size) return;
		const next=stagedRules();
		await applyRules(next);
	}));
	const discardPriority=button('Discard staged priorities',()=>{
		clearPriorities();renderRules();setPriorityStatus('Staged priorities discarded.');
	});
	function hidePriorityReview() {
		priorityReviewRequest++;
		conflictBox.hidden=true;
	}
	function updatePriorityControls() {
		applyPriority.disabled=discardPriority.disabled=!priorities.size;
	}
	function clearPriorities() {
		priorities.clear();updatePriorityControls();hidePriorityReview();setPriorityStatus('');
	}
	updatePriorityControls();
	async function previewConflicts() {
		const request=++priorityReviewRequest;
		conflictBox.hidden=false;
		priorityPlan.replaceChildren();
		conflictResult.textContent='Reviewing recent flows…';
		try {
			const next=stagedRules();
			if (priorities.size) {
				const original = new Map(rules.map(rule=>[rule.name,rule.priority]));
				priorityPlan.append(element('h4','Proposed priority changes'),E('ul',{},next.filter(rule=>priorities.has(rule.name))
					.map(rule=>element('li',rule.name+' · '+original.get(rule.name)+' → '+rule.priority))));
			}
			await reviewOutcomes(rules,next,conflictResult,()=>request===priorityReviewRequest);
		} catch(error) { conflictResult.textContent=error.message; }
	}
	function inspectSample(flow) {
		try { sessionStorage.setItem('fpe-inspect-sample',JSON.stringify(flow)); } catch {}
		location.assign(provider.liveUrl());
	}
	async function reviewOutcomes(previousRules, next, output, current = ()=>true) {
		try {
			const sample=await provider.sampleReviewFlows(256,0);
			if (!current()) return;
			const flows=Array.isArray(sample?.flows) ? sample.flows : [];
			if (!sample?.agent_connected && !flows.length) throw Error('Flow evidence is unavailable.');
			let changed=0, overlap=0, conflicts=0, unknown=0;
			const examples=[];
			for (const flow of flows) {
				const states=next.map(rule=>[rule,flowrules.test(rule,flow)]);
				const matching=states.filter(([,state])=>state===true).map(([rule])=>rule);
				if (states.some(([,state])=>state===null)) unknown++;
				const before=flowrules.decision(previousRules,flow), after=flowrules.decision(next,flow);
				const effects=matching.map(rule=>flowrules.decision([rule],flow)).filter(effect=>effect.winner);
				const differs=new Set(effects.map(effect=>effect.action+':'+effect.dscp)).size>1;
				const changedOutcome=before.winner!==after.winner||before.dscp!==after.dscp||before.action!==after.action;
				if (effects.length>1) overlap++;
				if (differs) conflicts++;
				if (changedOutcome) changed++;
				if ((differs||changedOutcome) && examples.length<12) {
					const identity=[flow.device_name||flow.device,flow.app_name||'Unknown',flow.host||flow.other_ip].filter(Boolean).join(' · ');
					const inspect=button('Inspect sample',()=>inspectSample(flow));
					const outcome=value=>value.winner ? value.winner+(value.dscp==null?'':' (DSCP '+value.dscp+')') : 'No rule';
					examples.push(E('li',{},[element('strong',identity),element('div',outcome(before)+' → '+outcome(after)),
						element('div','Also considered: '+matching.map(rule=>rule.name).join(', ')),inspect]));
				}
			}
			const feedLabel = sample?.sampled_feed === 'active' ? 'active flows' : 'retained flows';
			const note = sample?.recent_disabled ? [element('p','Recent Flows is disabled; sampling active flows instead.',{class:'fpe-annotation'})] : [];
			output.replaceChildren(...note,
				element('p',flows.length+' of '+(sample?.total ?? flows.length)+' '+feedLabel+' sampled · '+
					conflicts+' conflicting outcomes · '+(overlap-conflicts)+' compatible overlaps · '+unknown+' flows with missing evidence · '+changed+' changed outcomes'),
				...(examples.length?[E('ol',{},examples)]:[]));
		} catch(error) { if (current()) output.textContent=error.message; }
	}
	conflictBox.append(element('h3','Conflict review'),priorityPlan,conflictResult);
	async function applyRules(next, renamed, finishingDraft = false) {
		if (!baseRevision) throw Error('Reload the saved router rules before applying changes.');
		if (saving) return;
		saving=true;
		try {
			const saved=await provider.writePolicy(next,baseRevision);
			rules=await loadRules();baseRevision=savedPolicy.revision;
			audit?.invalidate();
			if (savedPolicy.error) throw Error('Policy was applied. Reload to verify the updated list.');
			clearPriorities();
			if (finishingDraft || !draftActive) {
				reset();formBox.open=false;
			} else {
				editing=rules.findIndex(rule=>rule.name===editingSource?.name);
				if (step===2) showStep(1);
				persistDraft();
			}
			if (options.inline) {
				options.onSaved?.();
			} else {
				organization?.update(rules,renamed);
				renderRules();reviewer.update(rules);
			}
			const activated = saved.activated ?? saved.applied;
			result.textContent = activated ? 'Rules saved and applied on the router.' :
				saved.activation_error ? 'Rules saved on disk, but live activation failed: ' + saved.activation_error :
				saved.running ? 'Rules saved. FPE could not reload.' : 'Rules saved. FPE is stopped.';
		} finally { saving=false; }
	}
	function editedRule() {
		if (!action.value) throw Error('Choose an action or DSCP class.');
		const r = {name:name.value.trim() || 'Draft rule',priority:Number(priority.value),match:'all',when:conditions.slice(),dscp:action.value==='observe'?null:Number(action.value)};
		const ruleTags=flowrules.parseTags(tags.value);
		if (ruleTags.length) r.tags=ruleTags;
		if (r.dscp==null) return r;
		if (retain.value==='off') r.retain=false;
		if (retain.value==='on') {
			r.retain=true;
			if (retainSeconds.value || rules[editing]?.retain !== true || rules[editing]?.retain_seconds != null) {
				const seconds = retainSeconds.valueAsNumber;
				if (!Number.isInteger(seconds) || seconds < 1 || seconds > 3600)
					throw Error('Enter an inheritance window from 1 to 3600 seconds.');
				r.retain_seconds=seconds;
			}
		}
		if (preserve.value.trim()==='nonzero') r.preserve='nonzero';
		else if (preserve.value.trim()) {
			const codes=preserve.value.split(',').map(code=>code.trim());
			if (!codes.every(code=>/^\d{1,2}$/.test(code)&&Number(code)<=63))
				throw Error('Enter nonzero or comma-separated DSCP codepoints from 0 to 63.');
			r.preserve=codes.map(Number);
		}
		return r;
	}
	function validateConditions() {
		if (editingCondition) throw Error('Update or cancel the condition you are editing.');
		if (!conditions.length) throw Error('Add at least one condition.');
		const empty=list=>list.some(c=>c.group&&(!c.group.length||empty(c.group)));
		if (empty(conditions)) throw Error('Add conditions to empty groups or remove them.');
	}
	function candidate() {
		validateConditions();
		if (editingSource && JSON.stringify(rules[editing])!==editingSource.rule)
			throw Error('This rule changed on the router. Return to the rules list and reopen it before applying.');
		if (!name.value.trim()) throw Error('Name the rule.');
		if (rules.some((r,i) => i !== editing && r.name === name.value.trim())) throw Error('Choose a unique rule name.');
		const r = editedRule();
		validatePriorities([...rules.filter((_,i)=>i!==editing),r]);
		if (editing < 0 && rules.length >= 64) throw Error('The policy supports up to 64 rules.');
		const next=rules.slice();
		if (editing<0) next.push(r); else next[editing]=r;
		return {rule:r,next:next.sort((a,b)=>a.priority-b.priority)};
	}
	async function saveRule() {
		if (filterOnly) {
			validateConditions(); options.filter({name:'Live filter',match:'all',when:conditions.slice(),dscp:null});return;
		}
		const {rule:r,next}=candidate();
		await applyRules(next, editing>=0 && rules[editing].name!==r.name ? {old:rules[editing].name,new:r.name} : null,true);
	}

	function guard(fn) { return async () => { try { await fn(); } catch(e) { result.textContent = e.message; } }; }
	async function preview() {
		if (!flow) throw Error('Select a flow from Device or Live Flows to preview it.');
		if (conditions.length) {
			const r = editedRule();
			const match = flowrules.inspect(r,flow);
			if (match.state !== 1) {
				result.textContent = match.state === -1 ?
					'Draft needs fields that are absent from this snapshot.' : 'Draft does not match this flow.';
				return;
			}
			const d = flowrules.decision([r],flow);
			result.textContent = d.winner ? 'Draft matches · '+d.action.replaceAll('_',' ')+
				(d.dscp==null?'':' · '+catalog.entries[d.dscp].label) :
				'Draft conditions match. This snapshot is waiting for an nDPI detection result.';
			return;
		}
		const d=provider.decision(flow);
		const lines=[d.winner ? d.winner+' · '+d.action+(d.dscp==null?'':' · '+catalog.entries[d.dscp].label) : 'No matching rule.'];
		for (const rule of rules)
			if (flowrules.test(rule,flow)===true) lines.push(rule.name+' matched its conditions.');
		lines.push('Stored DSCP on this connection: '+(flow.stored_dscp??'unavailable'));
		result.textContent=lines.join('\n');
	}
	function downloadPolicy(exported, filename) {
		const url=URL.createObjectURL(new Blob([JSON.stringify(flowrules.toPolicy(exported),null,2)],{type:'application/json'}));
		const a=E('a',{href:url,download:filename});a.click();
		setTimeout(()=>URL.revokeObjectURL(url),1000);
	}
	const upload = E('input',{type:'file',accept:'.json,application/json'});
	upload.addEventListener('change', guard(async () => {
		const file = upload.files[0];
		if (!file) return;
		if (file.size > 49152) throw Error('The policy exceeds the 48 KiB preview limit.');
		const policy = JSON.parse(await file.text(), (k,v) => validNumber(v));
		const next=flowrules.fromPolicy(policy);
		flowrules.toPolicy(next);
		if (confirm('Replace all saved router rules with this policy and apply it?')) await applyRules(next);
	}));
	rules=readRules();baseRevision=savedPolicy.revision;
	const liveState = element('p','');
	async function enforcementState() {
		try {
			const state=await provider.getMetrics();
			const tc = state.status?.tc_bpf;
			const coverage = tc && tc.attached < tc.requested ?
				'TC BPF coverage incomplete ('+tc.attached+'/'+tc.requested+' hooks)' : 'Enforcement active';
			liveState.textContent=state.available ? coverage+' · '+state.status.active+' stored decisions · '+
				state.status.conntrack_misses+' conntrack misses · '+state.status.write_errors+' controller write errors' :
				'Enforcement stopped or status unavailable.';
		} catch { liveState.textContent='Enforcement status unavailable.'; }
	}
	const previewButton = button('Preview selected flow',guard(preview)), sample = element('p','');
	function renderPicker(autoSelect = false) {
		const selected = picker.value || path.value;
		const words = fieldSearch.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
		const groups = fieldGroups.map(([group,paths])=>[group,paths.filter(p=>{
			const searchable = (group+' '+p+' '+(provider.fields[p.slice(1)]||'')).toLowerCase();
			return words.every(word=>searchable.includes(word));
		})]).filter(([,nodes])=>nodes.length);
		const totalMatches = groups.reduce((n,[,nodes])=>n+nodes.length, 0);
		const placeholder = !words.length ? 'Choose a field' :
			totalMatches ? totalMatches + (totalMatches===1 ? ' matching field' : ' matching fields') : 'No matching fields';
		picker.replaceChildren(element('option',placeholder,{value:''}),...groups
			.map(([group,nodes])=>E('optgroup',{label:group},nodes.map(p=>element('option',
				(provider.fields[p.slice(1)] || p)+(fields.has(p) && fields.get(p)!=null ? ' ✓' : ''),{value:p})))));
		if ([...picker.options].some(option=>option.value===selected)) {
			picker.value=selected;
		} else if (autoSelect && totalMatches) {
			picker.value = groups[0][1][0];
			path.value = picker.value;
			op.value = filterOnly && path.value === '/host' ? 'dns_glob' : 'eq';
			sourceValue();
		}
	}
	fieldSearch.addEventListener('input', () => renderPicker(true));
	function setSample(f) {
		flow=f; result.textContent=''; fields.clear();
		const fieldData = f ? {...f,event:null,ndpi:null} : null;
		walk(fieldData,'',fields);
		if (f?.ndpi) walk(f.ndpi,'/ndpi',fields);
		if (f?.event) walk(f.event,'/event',fields);
		const categories={
			'Application and DPI':['app_name','category','detected_protocol_name','host','classification','dpi_complete'],
			'Observed endpoints':['src_ip','dst_ip','src_port','dst_port','l4_proto','src_mac','dst_mac','source','flow_id','flow_event_name'],
			'Local and peer endpoints':['local_ip','other_ip','local_port','other_port','interface','ip_protocol','ip_family'],
			'QoS and counters':['stored_dscp','ct_mark','mark_status','upload','download','lifetime_bytes']
		};
		if (filterOnly) categories['Display metadata']=['device','device_name','scope','policy_dscp','last_seen','ended_at'];
		const keys=new Set([...known,...fields.keys(),'/ndpi/proto','/ndpi/category','/ndpi/hostname']);
		fieldGroups=Object.entries(categories).map(([group,items])=>[group,items.map(key=>'/'+key).filter(key=>keys.has(key))]);
		fieldGroups.push(['nDPI metadata',[...keys].filter(p=>p.startsWith('/ndpi/')).sort()],
			['Original nDPId event',[...keys].filter(p=>p.startsWith('/event/') && !p.startsWith('/event/ndpi')).sort()]);
		renderPicker();
		previewButton.disabled=!flow;
		sample.textContent=flow ? 'Selected flow · '+[flow.device_name || flow.device, flow.app_name,flow.host || flow.other_ip].filter(Boolean).join(' · ') : 'Select a connection in Live Flows to preview a rule.';
	}
	const deviceStatus=element('p','',{role:'status'});
	const deviceChoices=select([['','Choose a detected device']]);
	const liveLink=element('a','Open device flows',{class:'cbi-button cbi-button-action'});
	let choicesLoaded=false;
	deviceChoices.onchange=()=>{
		if (!deviceChoices.value) return;
		deviceInput.value=deviceChoices.value;
		preferences.save('device',{identifier:deviceInput.value});deviceLink();
	};
	function deviceIdentifier() {
		const id=deviceInput.value.trim();
		if (!id) throw Error('Enter a device MAC, IP, or name.');
		if (/^[a-f0-9]{2}([:-][a-f0-9]{2}){5}$/i.test(id))
			return {path:'/device',op:'eq',value:id.toLowerCase().replace(/-/g,':')};
		if (id.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(id)) {
			const ip = new URL('http://'+(id.includes(':')?'['+id+']':id)).hostname.replace(/^\[|\]$/g,'');
			return {path:'/local_ip',op:'eq',value:ip};
		}
		return {path:'/device_name',op:'eq',value:id};
	}
	function deviceLink() {
		const id=deviceInput.value.trim();
		if (!id) {liveLink.hidden=true;return;}
		const target=deviceIdentifier();
		const exact=flow?.device===id || deviceChoices.value===id || target.path==='/device';
		liveLink.href=provider.deviceUrl(exact && target.path==='/device' ? target.value : id,exact);
		liveLink.hidden=false;
	}
	deviceInput.oninput=()=>{
		deviceChoices.value=deviceInput.value;deviceStatus.textContent='';
		preferences.save('device',{identifier:deviceInput.value});
		try {deviceLink();} catch {liveLink.hidden=true;}
	};
	deviceInput.addEventListener('keydown',event=>{
		if (event.key==='Enter' && !liveLink.hidden) {event.preventDefault();liveLink.click();}
	});
	async function loadDeviceChoices() {
		if (choicesLoaded) return;
		choicesLoaded=true;
		try {
			const devices=Object.entries(await provider.deviceChoices())
				.sort(([,a],[,b])=>String(a).localeCompare(String(b)));
			deviceChoices.append(...devices.map(([id,label])=>element('option',label && label!==id?label+' · '+id:id,{value:id})));
			deviceChoices.value=deviceInput.value;
		} catch {deviceStatus.textContent='Live device list unavailable. You can still enter a device ID.';choicesLoaded=false;}
	}
	const pageHeading = element('h2','Rules');
	const tabTitles = { rules:'Rules', device:'Device Focus', help:'DSCP Help' };
	const nav = navigation('rules',true);
	function show() {
		const tab=location.hash.slice(1);
		const active=Object.hasOwn(pages,tab)?tab:'rules';
		pageHeading.textContent = tabTitles[active] || 'Rules';
		for(const [key,node] of Object.entries(pages)) node.style.display=active===key?'':'none';
		for(const link of nav.querySelectorAll('a')) {
			const on=link.dataset.flowPage===active;
			link.setAttribute('aria-current',on?'page':'false');
			link.classList.toggle('cbi-button-action',on);
		}
		if(active==='device'){try {deviceLink();} catch {liveLink.hidden=true;} loadDeviceChoices();}
	}
	
	devicePage.classList.add('fpe-card');
	help.classList.add('fpe-card');
	devicePage.append(element('h3','Choose a device'),preferences.defaults('device'),
		E('div',{style:'display:flex;align-items:end;gap:.6rem;flex-wrap:wrap'},[
			label('Detected device',deviceChoices),label('Device MAC, IP or name',deviceInput),liveLink
		]),deviceStatus);
	function stage(field, snapshot) {
		stringify(field.value);
		if (nodeCount() >= 32) throw Error('A rule supports up to 32 conditions and groups.');
		setSample(snapshot);
		conditions.push({ path:field.path, op:'eq', value:structuredClone(field.value), join:'and' });
		renderConditions();
		if (!filterOnly) { beginDraft(); showStep(0); persistDraft(); }
	}
	const titles=['Conditions','Action and priority','Review and apply'];
	const stepStatus=element('p','',{role:'status'});
	const stepHeadings=titles.map(title=>element('h3',title,{tabindex:'-1'}));
	const policyPlan=E('div');
	const draftOutcomes=E('div',{role:'status'});
	function showMatchedActions(next) {
		const preview=flowrules.previewOrdered(next,flow);
		const dscp=code=>catalog.entries[code].label;
		const actionText=action=>({
			would_mark:action.dscp==null?'': 'Mark '+dscp(action.dscp),
			observe:'Stop marking (Observe only)',
			preserve:preview.effectiveDscp==null?'Preserve current class':'Preserve '+dscp(preview.effectiveDscp),
			unknown_current_class:'Current DSCP unavailable',
			superseded:(action.dscp==null ? 'Stop marking' : 'Mark '+dscp(action.dscp))+' superseded by '+preview.marking.winner
		})[action.result];
		policyPlan.append(element('h4','Matched actions for the selected flow'));
		if (!preview.available) {
			policyPlan.append(element('p','Waiting for a classification event.'));
			return;
		}
		if (!preview.matches.length) policyPlan.append(element('p','No matching rules in this snapshot.'));
		else policyPlan.append(E('ol',{},preview.matches.map(entry=>element('li',
			entry.priority+' · '+entry.name+' · '+entry.actions.map(actionText).join(', ')))));
		if (preview.unknown) policyPlan.append(element('p',preview.unknown+' rules need fields missing from this snapshot.'));
	}
	const backStep=button('Back',()=>showStep(step-1,true));
	const nextStep=button('Next',guard(()=>{
		if (step===0) validateConditions();
		if (step===1) {
			const {rule,next}=candidate();
			const labelRule=entry=>entry.priority+' · '+entry.name+' · '+
				(entry.dscp==null?'Observe only':catalog.entries[entry.dscp].label);
			const outcome=verdict=>verdict.winner ? verdict.winner+' · '+
				(verdict.dscp==null ? verdict.action.replaceAll('_',' ') : catalog.entries[verdict.dscp].label) : 'No matching rule';
			policyPlan.replaceChildren(element('h4','Proposed evaluation order'),E('ol',{class:'fpe-eval-order'},next.map(entry=>
				E('li',{},[element(entry===rule?'strong':'span',labelRule(entry))]))));
			if (rule.tags?.length) policyPlan.append(element('p','Rule tags · '+rule.tags.join(' · ')));
			const duplicates=ruleaudit.analyze(next,[]).pairs.filter(pair=>pair.first===rule || pair.second===rule);
			if (duplicates.length) policyPlan.append(element('p','This draft duplicates '+duplicates.map(pair=>
				(pair.first===rule ? pair.second : pair.first).name).join(', ')+'.'));
			if (flow) {
				policyPlan.append(element('p',sample.textContent),element('p','Selected outcome · '+
					outcome(flowrules.decision(rules,flow))+' → '+outcome(flowrules.decision(next,flow))));
				showMatchedActions(next);
			}
			const request=++reviewRequest;
			draftOutcomes.textContent='Reviewing recent flows…';
			void reviewOutcomes(rules,next,draftOutcomes,()=>request===reviewRequest);
		}
		showStep(step+1,true);
	}));
	nextStep.classList.add('cbi-button-action');
	const applyDraft=button('Apply rule',guard(saveRule));
	applyDraft.classList.add('cbi-button-action');
	const templateDefs = [
		{ label: 'Prioritize App (Video/CS4)', name: 'Priority App', dscp: '32', field: '/app_name', op: 'ieq', hint: 'Enter an application name (or pick one below), then click Add condition.' },
		{ label: 'Gaming Device (Video/CS4)', name: 'Gaming Device', dscp: '32', field: '/local_ip', op: 'eq', hint: 'Enter your gaming device LAN IP (e.g. 192.168.1.50) and click Add condition. Early-eligible!' },
		{ label: 'Bulk / NAS Subnet (Bulk/CS1)', name: 'Bulk / NAS Traffic', dscp: '8', field: '/local_ip', op: 'cidr', hint: 'Enter a LAN IP or subnet in CIDR form (e.g. 192.168.1.200/32) and click Add condition. Bypasses DPI!' },
		{ label: 'Priority UDP Ports (Video/CS4)', name: 'Priority UDP Ports', dscp: '32', field: '/other_port', op: 'ge', seed: [{ path: '/ip_protocol', op: 'eq', value: 17, join: 'and' }], hint: 'UDP protocol added. Enter the starting port (then optionally add an upper bound with <=) and click Add condition.' }
	];
	const templateBar = filterOnly ? null : E('div', { class: 'fpe-template-bar', role: 'group', 'aria-label': 'Quick rule templates' }, [
		element('span', 'Quick templates:', { class: 'fpe-template-label' }),
		...templateDefs.map(tpl => button(tpl.label, () => {
			if (editing >= 0) return;
			name.value = tpl.name;
			setMarkingAction(action, tpl.dscp);
			action.onchange();
			if (tpl.seed) {
				conditions = structuredClone(tpl.seed);
				renderConditions();
			}
			picker.value = tpl.field;
			path.value = tpl.field;
			op.value = tpl.op;
			sourceValue();
			beginDraft();
			result.textContent = tpl.hint;
			value.focus();
		}))
	]);
	const conditionControls=E('div',{class:'fpe-tools'},[addButton,button('Add group',guard(addGroup)),cancelCondition]);
	const stepPanels=[E('section',{class:'fpe-section'},[stepHeadings[0],...(templateBar ? [templateBar] : []),form,conditionControls,conditionOrderHelp,conditionList]),
		E('section',{class:'fpe-section'},[stepHeadings[1],actions,cakeRef]),
		E('section',{class:'fpe-section'},[stepHeadings[2],policyPlan,element('h4','Conflicts and sampled outcomes'),draftOutcomes])];
	const wizardStepItems = titles.map((title, idx) => E('li', { class: 'fpe-wizard-step', 'data-step-state': idx === 0 ? 'active' : 'pending' }, [
		element('span', String(idx + 1), { class: 'fpe-wizard-num' }),
		element('span', title)
	]));
	const wizardStepBar = E('ol', { class: 'fpe-wizard-steps fpe-modern-only', 'aria-hidden': 'true' }, wizardStepItems);
	function showStep(index, focus=false) {
		if (step===2 && index!==2) reviewRequest++;
		step=index;
		if (templateBar) templateBar.hidden = editing >= 0;
		stepPanels.forEach((panel,i)=>{panel.hidden=i!==step;});
		wizardStepItems.forEach((item,i)=>item.setAttribute('data-step-state', i<step ? 'done' : i===step ? 'active' : 'pending'));
		stepStatus.textContent='Step '+(step+1)+' of '+titles.length;
		backStep.hidden=step===0; nextStep.hidden=step===2; applyDraft.hidden=step!==2;
		if (focus) { result.textContent='';stepHeadings[step].focus(); }
		persistDraft();
	}
	function beginDraft() {
		if (!draftActive) {
			if (!priority.value) priority.value=nextPriority();
			draftActive=true;
		}
		if (newRuleButton) newRuleButton.textContent='Continue draft';
		formBox.open=true;
		persistDraft();
	}
	function mountWizard(summary) {
		formBox.append(element('summary',summary),wizardStepBar,stepStatus,...stepPanels,E('div',{class:'fpe-tools'},[backStep,nextStep,applyDraft,
			button(options.inline?'Return to flow':'Return to rules list',()=>{
				formBox.open=false;
				(draftTrigger?.isConnected ? draftTrigger : newRuleButton ?? formBox.querySelector('summary')).focus();
				persistDraft();
			}),button('Discard draft',()=>{if (confirm('Discard this rule draft?')) {reset();formBox.open=false;}})]));
		formBox.addEventListener('toggle',persistDraft);
		for (const event of ['input','change']) formBox.addEventListener(event,()=>{beginDraft();});
		showStep(0);
	}
	if (options.inline) {
		if (filterOnly) formBox.append(element('summary','Filter expression'),stepPanels[0],
			button('Apply filter',guard(saveRule)),button('Reset editor',reset));
		else mountWizard('Rule draft');
		view.append(formBox,result);
		renderTagChoices();
		setSample(flow);
		if (filterOnly && Array.isArray(options.expression?.when)) {
			conditions=normalizeWhen(structuredClone(options.expression.when),options.expression.match||'all');
			renderConditions();
		} else if (!restoreDraft()) reset();
		if (!filterOnly) beginDraft();
		options.onEditor?.(stage);
		formBox.open=true;
		return;
	}
	mountWizard('Rule editor');
	const reviewer=review.create((f,match)=>{
		setSample(f);sessionStorage.setItem(sampleKey,JSON.stringify(f));
		if (match.winner) {
			const winner=rules.find(r=>r.name===match.winner);
			result.textContent=match.winner+' · '+match.action+(winner?.dscp==null?'':' (DSCP '+winner.dscp+')')+
				'\nStored DSCP on this connection: '+(f.stored_dscp ?? 'unavailable');
		}
	},describeCondition);
	newRuleButton=button('New rule',event=>{
		draftTrigger=event.currentTarget;
		if (!draftActive) reset();
		beginDraft();showStep(step,true);
	});
	newRuleButton.classList.add('cbi-button-action','fpe-rule-new-btn');
	const rulesDefaults = preferences.defaults('rules');
	rulesDefaults.classList.add('fpe-advanced-only');
	if (organization?.panel) organization.panel.classList.add('fpe-advanced-only');
	const conflictsBtn = button('Conflicts',audit.refresh);
	conflictsBtn.classList.add('fpe-advanced-only');
	const reviewStagedBtn = button('Review staged priorities',previewConflicts);
	reviewStagedBtn.classList.add('fpe-advanced-only');
	audit.panel.classList.add('fpe-advanced-only');
	reviewer.panel.classList.add('fpe-advanced-only');
	const loadStarterRuleset = guard(async () => {
		const starter = flowrules.fromPolicy(structuredClone(STARTER_POLICY));
		if (!rules.length) {
			flowrules.toPolicy(starter);
			if (confirm('Load and apply the starter ruleset (6 rules) on the router?'))
				await applyRules(starter);
			return;
		}
		const existingNames = new Set(rules.map(r => r.name));
		const usedPriorities = rules.map(r => r.priority);
		const missing = [];
		for (const rule of starter) {
			if (existingNames.has(rule.name)) continue;
			const prio = usedPriorities.includes(rule.priority)
				? reorder.nextPriority(usedPriorities)
				: rule.priority;
			usedPriorities.push(prio);
			missing.push({...rule, priority: prio});
		}
		if (!missing.length) {
			result.textContent = 'All starter rules are already present in the saved policy.';
			return;
		}
		if (rules.length + missing.length > 64)
			throw Error('Adding ' + missing.length + ' starter rules would exceed the 64-rule policy limit.');
		const merged = [...rules, ...missing].sort((a, b) => a.priority - b.priority);
		flowrules.toPolicy(merged);
		const label = missing.length === 1 ? '1 missing starter rule' : missing.length + ' missing starter rules';
		if (confirm('Add ' + label + ' to the saved router policy without modifying existing rules?'))
			await applyRules(merged);
	});
	const loadStarterBtn = button('Load starter ruleset', loadStarterRuleset);
	loadStarterBtn.classList.add('cbi-button-action');
	const starterBox = E('section', {class: 'fpe-card fpe-section', hidden: true}, [
		element('h4', 'Starter ruleset'),
		element('p', 'No rules are saved yet. Load the 6-rule starter policy (Network Control, Voice & VoIP, Online Gaming, Video Conferencing, Streaming & Media, and Bulk & Background) or create a custom rule.', {class: 'fpe-annotation'}),
		E('div', {class: 'fpe-tools'}, [loadStarterBtn])
	]);
	const ruleToolbar = E('div',{class:'fpe-basic-toolbar'},[filter,classFilter,resetRuleFilters,newRuleButton]);
	const rulePager = E('div',{class:'fpe-tools'},[previous,range,next,applyPriority,discardPriority,conflictsBtn,reviewStagedBtn]);
	const policyTools = E('section',{class:'fpe-card fpe-section fpe-advanced-only'},[
		element('h4','Policy management & status'),
		sample,liveState,
		E('div',{class:'fpe-tools'},[
			previewButton,
			button('Reload saved rules',guard(async()=>{
				rules=await loadRules();baseRevision=savedPolicy.revision;
				audit.invalidate();
				organization?.update(rules);
				editing=rules.findIndex(rule=>rule.name===editingSource?.name);
				if (step===2) showStep(1);
				clearPriorities();renderRules();reviewer.update(rules);
				result.textContent=savedPolicy.error;
				await enforcementState();
			})),
			button('Refresh enforcement status',enforcementState),
			button('Add missing starter rules',loadStarterRuleset),
			button('Export saved rules',()=>downloadPolicy(rules,'fpe-policy.json')),
			E('label',{class:'fpe-import-field'},[element('span','Import and replace policy'),upload])
		])
	]);
	editor.append(element('h3','Rules saved on the router'),rulesDefaults,
		E('p',{class:'fpe-annotation'},['Lower priority numbers run first. Drag handles or use ↑/↓ buttons to reorder',
			E('span',{class:'fpe-basic-only'},', or switch to Advanced mode for inline priority numbers and conflict audits'),'.']),
		...(organization?[organization.panel]:[]),
		ruleToolbar,tagControls,starterBox,ruleList,rulePager,priorityStatus,audit.panel,conflictBox,
		formBox,result,policyTools,reviewer.panel);
	view.append(E('link',{rel:'stylesheet',href:L.resource('fpe', 'fpe.css', '?v=42')}),pageHeading,nav,editor,devicePage,help);
	organization?.update(rules);
	setSample(flow);renderConditions();renderRules();show();enforcementState();
	result.textContent=savedPolicy.error;
	if (!restoreDraft()) reset();
	if (draft && flow) beginDraft();
	const reviewedRule = preferences.read('review').rule;
	if (reviewedRule && rules.some(rule=>rule.name===reviewedRule))
		reviewer.open(reviewedRule,rules,false);
	window.addEventListener('hashchange',show);
}
// Keep older cached Live Flows views able to open the current workspace.
function panel(flow) { return button('Open FPE device focus',()=>openDevice(flow)); }
return baseclass.extend({workspace,openDevice,startRule,navigation,ruleUrl,panel,compose,readRules,loadRules});
