// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require fpe.cake as cake';
'require fpe.preferences as preferences';

// Registry names from IANA. Service examples follow RFC 4594, LE and NQB.
const assigned = {
	0:['CS0','Best effort / standard service'], 1:['LE','Lower effort / background downloads'],
	8:['CS1','Legacy low-priority data'],16:['CS2','Operations and management'],
	24:['CS3','Broadcast video'],32:['CS4','Real-time interactive traffic'],
	40:['CS5','Signaling'],44:['VOICE-ADMIT','Capacity-admitted voice'],
	45:['NQB','Non-queue-building traffic'],46:['EF','Expedited forwarding / low-delay voice'],
	48:['CS6','Network control'],56:['CS7','Reserved for network control']
};
const uses = ['High-throughput data','Low-latency data','Multimedia streaming','Multimedia conferencing'];
for (let group=1; group<=4; group++)
	for (let drop=1; drop<=3; drop++)
		assigned[8*group+2*drop] = ['AF'+group+drop, uses[group-1]+' / '+['low','medium','high'][drop-1]+' drop precedence'];
const entries = Array.from({length:64}, (_,code) => {
	const [name,use] = assigned[code] || (code%4 === 3 ? ['EXP/LU','Experimental or local use'] : ['Unassigned','No standardized service class']);
	return {code,name,use,label:code+' · '+name+' — '+use};
});
const standardEntries = entries.filter(entry => Object.hasOwn(assigned, entry.code));
function codeHint(entry) {
	return [entry.label, ...['diffserv4', 'diffserv8'].map(mode =>
		mode + ' ' + cake.tinLabel(mode, cake.codeTin(mode, entry.code)))].join(' · ');
}
function reference(compact = false) {
	const stored = compact ? {} : preferences.read('help');
	const search = E('input',{type:'search',placeholder:_('Search DSCP classes'),'aria-label':_('Search DSCP classes')});
	search.value = stored.search || '';
	const binary = E('input',{type:'checkbox'});
	binary.checked = !compact && stored.binary !== false;
	const convention = E('input',{type:'checkbox'});
	convention.checked = !compact && stored.convention !== false;
	const table = E('table',{class:'table'});
	function render() {
		const columns = [
			[_('DSCP'), row => row.code, true],
			[_('Binary'), row => row.code.toString(2).padStart(6,'0'), binary.checked],
			[_('Class'), row => row.name, true],
			[_('Conventional use'), row => row.use, convention.checked],
			...['diffserv4','diffserv8'].map(mode => [mode, row => cake.tinLabel(mode, cake.codeTin(mode, row.code)), true])
		].filter(column => column[2]);
		const query = search.value.trim().toLowerCase();
		const rows = entries.filter(row => [row.code,row.name,row.use].some(value=>String(value).toLowerCase().includes(query)));
		table.replaceChildren(E('thead',{},E('tr',{},columns.map(([name])=>E('th',{},name)))),
			E('tbody',{},rows.map(row=>E('tr',{},columns.map(([,value])=>E('td',{},String(value(row))))))));
	}
	const changed = ()=>{
		if (!compact) preferences.save('help',{search:search.value,binary:binary.checked,convention:convention.checked});
		render();
	};
	search.addEventListener('input',changed);
	for (const entry of [binary,convention]) entry.addEventListener('change',changed);
	const content = E('section',{},[
		compact ? null : E('h3',{},_('DSCP reference')),
		E('p',{},_('These are CAKE’s expected tins for the six-bit DSCP value, in zero-based statistics order. The codes in parentheses match LuCI Statistics. Downstream classifiers, DSCP restore or wash, queue overrides and other modes can change treatment. AF drop precedence does not imply separate CAKE tins. Tin thresholds are not hard bandwidth limits.')),
		E('p',{},[E('a',{href:'https://www.iana.org/assignments/dscp-registry/'},'IANA codepoints'),' · ',
			E('a',{href:'https://www.rfc-editor.org/rfc/rfc4594'},'Service conventions (RFC 4594)')]),
		E('div',{style:'display:flex;align-items:center;gap:.6rem;flex-wrap:wrap'},[
			search,E('label',{},[binary,_(' Show binary')]),E('label',{},[convention,_(' Show conventional use')])
		]),
		compact ? null : preferences.defaults('help'), E('div',{style:'overflow-x:auto'},table)
	]);
	if (!compact) {
		render();
		return content;
	}
	const details = E('details',{},[E('summary',{},_('CAKE tin reference (all 64 codepoints)')), content]);
	const opened = () => {
		if (details.open) {
			render();
			details.removeEventListener('toggle', opened);
		}
	};
	details.addEventListener('toggle', opened);
	return details;
}
return baseclass.extend({entries,standardEntries,reference,codeHint});
