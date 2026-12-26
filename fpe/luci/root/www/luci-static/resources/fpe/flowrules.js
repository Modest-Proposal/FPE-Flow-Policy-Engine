// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require fpe.policy as policy';

const sameText = (a, b) => typeof a === 'string' && typeof b === 'string' ?
	a.toLowerCase() === b.toLowerCase() : a === b;

function fromNode(node) {
	const [kind, value] = Object.entries(node)[0];
	if (kind === 'all' || kind === 'any')
		return {group:value.map((child,i)=>({...fromNode(child), join:i && kind==='any' ? 'or' : 'and'}))};
	if (kind === 'not')
		return {group:[{...fromNode(value),join:'not'}]};
	const contains = kind.endsWith('_contains');
	const field = contains ? kind.slice(0,-9) : kind;
	if (field !== 'application' && field !== 'category')
		throw Error('Unsupported saved FPE condition: '+kind);
	return {path:field==='application'?'/app_name':'/category',op:contains?'contains':'ieq',value};
}

function fromPolicy(document) {
	if (!Array.isArray(document.rules)) throw Error('Expected a router policy with a rules array.');
	if (document.version===2) return document.rules.map((rule,index)=>({...rule,priority:rule.priority ?? (index+1)*10}))
		.sort((a,b)=>a.priority-b.priority);
	return document.rules.map((rule,index)=>({name:rule.name,priority:(index+1)*10,dscp:rule.dscp,match:'all',when:[{...fromNode(rule.match),join:'and'}]}));
}

function connector(node, defaultMatch) {
	return node.join || (defaultMatch==='any' ? (node.negate?'or_not':'or') : (node.negate?'not':'and'));
}

function groups(nodes, defaultMatch, leaf, collect, negate) {
	const parts = [[]];
	for (const [i,node] of nodes.entries()) {
		const join=connector(node,defaultMatch);
		if (i && (join==='or' || join==='or_not')) parts.push([]);
		const condensed=node.group ? groups(node.group,'all',leaf,collect,negate) : leaf(node);
		parts.at(-1).push(join==='not'||join==='or_not' ? negate(condensed) : condensed);
	}
	return collect('any',parts.map(part=>collect('all',part)));
}

function toPolicy(rules) {
	if (!Array.isArray(rules) || rules.length>64)
		throw Error('Expected up to 64 policy rules.');
	return {version:2,rules:[...rules].sort((a,b)=>(a.priority??0)-(b.priority??0))};
}

function parseTags(text) {
	const tags=[...new Set(text.split(',').map(tag=>tag.trim().toLowerCase()).filter(Boolean))];
	if (tags.length>8 || tags.some(tag=>!/^[a-z0-9_-]{1,32}$/.test(tag)))
		throw Error('Use up to eight comma-separated tags. Each can contain up to 32 letters, digits, hyphens or underscores.');
	return tags;
}

function conditionShape(rule) {
	const canonical = value => {
		if (Array.isArray(value)) return value.map(canonical);
		if (value && typeof value==='object') return Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])]));
		return value;
	};
	return groups(rule.when,rule.match,
		node=>JSON.stringify([node.path,node.op,canonical(node.value)]),
		(kind,parts)=>[...new Set(parts.map(part=>kind==='any'?JSON.stringify(part):part))].sort(),
		item=>JSON.stringify(['not',item]));
}

function equal(a,b) {
	if (a===b) return true;
	if (!a || !b || typeof a!=='object' || typeof b!=='object' || Array.isArray(a)!==Array.isArray(b))
		return false;
	const keys=Object.keys(a);
	return keys.length===Object.keys(b).length && keys.every(key=>Object.hasOwn(b,key)&&equal(a[key],b[key]));
}

function valueAt(flow,path) {
	return path.slice(1).split('/').reduce((value, key)=>{
		const name=key.replace(/~1/g,'/').replace(/~0/g,'~');
		return value && typeof value==='object' && Object.hasOwn(value,name) ? value[name] : undefined;
	},flow);
}

function globMatch(pattern,actual) {
	let i=0, j=0, star=-1, retry=0;
	const p=foldAscii(pattern), s=foldAscii(actual);
	while (j<s.length) {
		if (i<p.length && p[i]==='*') { star=i++; retry=j; }
		else if (i<p.length && p[i]===s[j]) { i++; j++; }
		else if (star!==-1) { i=star+1; j=++retry; }
		else return false;
	}
	while (i<p.length && p[i]==='*') i++;
	return i===p.length;
}

function dnsGlobMatch(pattern,host) {
	let pi=0, hi=0;
	for (;;) {
		const pd=pattern.indexOf('.',pi);
		const hd=host.indexOf('.',hi);
		const pe=pd===-1 ? pattern.length : pd;
		const he=hd===-1 ? host.length : hd;
		if (pe===pi || he===hi || !globMatch(pattern.slice(pi,pe),host.slice(hi,he)))
			return false;
		pi=pd===-1 ? pattern.length : pd+1;
		hi=hd===-1 ? host.length : hd+1;
		if (pi===pattern.length || hi===host.length)
			return pi===pattern.length && hi===host.length;
	}
}

function wildcard(actual,pattern,hostname) {
	if (typeof actual!=='string' || typeof pattern!=='string') return false;
	return hostname ? dnsGlobMatch(pattern,actual) : globMatch(pattern,actual);
}

const foldAscii = value => value.replace(/[A-Z]/g, char=>char.toLowerCase());

function parseIpv4(text) {
	if (typeof text !== 'string') return null;
	const parts = text.split('.');
	if (parts.length !== 4) return null;
	const out = new Uint8Array(4);
	for (let i = 0; i < 4; i++) {
		if (!/^(0|[1-9][0-9]{0,2})$/.test(parts[i])) return null;
		const n = Number(parts[i]);
		if (n > 255) return null;
		out[i] = n;
	}
	return out;
}

function formatIpv4(bytes) {
	return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
}

function formatIpv6(bytes) {
	const words = [];
	for (let i = 0; i < 8; i++)
		words.push((bytes[i * 2] << 8) | bytes[i * 2 + 1]);
	if (words[0] === 0 && words[1] === 0 && words[2] === 0 &&
		words[3] === 0 && words[4] === 0 && words[5] === 0xffff)
		return '::ffff:' + formatIpv4(bytes.subarray(12));
	let bestStart = -1, bestLen = 1, curStart = -1, curLen = 0;
	for (let i = 0; i < 8; i++) {
		if (words[i] === 0) {
			if (curStart === -1) { curStart = i; curLen = 1; }
			else curLen++;
			if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
		} else {
			curStart = -1; curLen = 0;
		}
	}
	if (bestStart === -1)
		return words.map(w => w.toString(16)).join(':');
	const left = words.slice(0, bestStart).map(w => w.toString(16)).join(':');
	const right = words.slice(bestStart + bestLen).map(w => w.toString(16)).join(':');
	return left + '::' + right;
}

function parseIpv6(text) {
	if (typeof text !== 'string' || !text.includes(':')) return null;
	const halves = text.split('::');
	if (halves.length > 2) return null;
	const parseSide = (side, allowV4) => {
		if (!side) return [];
		const parts = side.split(':');
		const groups = [];
		for (let i = 0; i < parts.length; i++) {
			const part = parts[i];
			if (allowV4 && i === parts.length - 1 && part.includes('.')) {
				const v4 = parseIpv4(part);
				if (!v4) return null;
				groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
			} else if (/^[0-9a-fA-F]{1,4}$/.test(part)) {
				groups.push(parseInt(part, 16));
			} else return null;
		}
		return groups;
	};
	const left = parseSide(halves[0], halves.length === 1);
	const right = halves.length === 2 ? parseSide(halves[1], true) : [];
	if (!left || !right) return null;
	const total = left.length + right.length;
	if (halves.length === 1 ? total !== 8 : total >= 8) return null;
	const words = halves.length === 1 ? left : [...left, ...Array(8 - total).fill(0), ...right];
	const out = new Uint8Array(16);
	for (let i = 0; i < 8; i++) {
		out[i * 2] = words[i] >> 8;
		out[i * 2 + 1] = words[i] & 0xff;
	}
	return out;
}

function parseCidr(text) {
	if (typeof text !== 'string') return null;
	const slash = text.indexOf('/');
	if (slash <= 0 || text.indexOf('/', slash + 1) !== -1) return null;
	const addr = text.slice(0, slash), plen = text.slice(slash + 1);
	if (!/^(0|[1-9][0-9]{0,2})$/.test(plen)) return null;
	const prefix = Number(plen);
	const family = addr.includes(':') ? 6 : 4;
	const maxPrefix = family === 6 ? 128 : 32;
	if (prefix > maxPrefix) return null;
	const bytes = family === 6 ? parseIpv6(addr) : parseIpv4(addr);
	if (!bytes) return null;
	return {family, bytes, prefix, addr};
}

function matchCidr(actual, cidrText) {
	if (typeof actual !== 'string') return null;
	const cidr = parseCidr(cidrText);
	if (!cidr) return null;
	const ip = cidr.family === 6 ? parseIpv6(actual) : parseIpv4(actual);
	if (!ip) return false;
	const full = cidr.prefix >> 3, rem = cidr.prefix & 7;
	for (let i = 0; i < full; i++)
		if (cidr.bytes[i] !== ip[i]) return false;
	if (rem) {
		const mask = (0xff << (8 - rem)) & 0xff;
		if (((cidr.bytes[full] ^ ip[full]) & mask) !== 0) return false;
	}
	return true;
}

function compare(node,flow) {
	const v=valueAt(flow,node.path);
	if (node.op==='exists') return v!==undefined;
	if (v===undefined) return null;
	if (v===null && node.value!=null && ['not','or_not'].includes(connector(node,'all'))) return null;
	if (node.op==='eq') return equal(v,node.value);
	if (node.op==='ieq') return typeof v==='string' ? sameText(v,node.value) : null;
	if (node.op==='contains') return typeof v==='string' ?
		foldAscii(v).includes(foldAscii(node.value)) : null;
	if (node.op==='cidr') return matchCidr(v,node.value);
	if (node.op==='glob' || node.op==='dns_glob') {
		if (typeof v!=='string' || v.length>8192 ||
			(v.length>2048 && new TextEncoder().encode(v).length>8192) ||
			(node.op==='dns_glob' && v===''))
			return null;
		return [].concat(node.value).some(pattern=>wildcard(v,pattern,node.op==='dns_glob'));
	}
	if (typeof v!=='number') return null;
	switch(node.op) {
	case 'gt': return v>node.value;
	case 'ge': return v>=node.value;
	case 'lt': return v<node.value;
	case 'le': return v<=node.value;
	default: return null;
	}
}

function collectTruth(kind,items) {
	const outcome=kind==='any';
	return items.includes(outcome) ? outcome : items.includes(null) ? null : !outcome;
}
function test(rule,flow) {
	return groups(rule.when,rule.match,node=>compare(node,flow),collectTruth,value=>value===null?null:!value);
}
function inspect(rule,flow) {
	function checks(nodes, fallback) {
		return nodes.map(node=>{
			const children=node.group?checks(node.group,'all'):undefined;
			const r=node.group?test({match:'all',when:node.group},flow):compare(node,flow);
			const inverse=['not','or_not'].includes(connector(node,fallback));
			return {children,state:r===null?-1:Number(inverse?!r:r)};
		});
	}
	const state=test(rule,flow);
	return {state:state===null?-1:Number(state),checks:checks(rule.when,rule.match)};
}

function eligible(flow, version2) {
	return ['detected','detection-update'].includes(flow.classification) ||
		(version2 && flow.classification==='not-detected');
}

function markingAction(rule,flow) {
	let action='would_mark';
	if (rule.dscp==null) action='observe';
	else if (rule.preserve==='nonzero'||rule.preserve?.length) {
		if (flow.mark_status==='valid' && Number.isInteger(flow.stored_dscp) && flow.stored_dscp>=0 && flow.stored_dscp<=63) {
			if (rule.preserve==='nonzero' ? flow.stored_dscp!==0 : rule.preserve.includes(flow.stored_dscp))
				action='preserve';
		} else if (flow.mark_status!=='unmarked') action='unknown_current_class';
	}
	return {winner:rule.name,action,dscp:rule.dscp};
}

function decision(nativeRules,flow) {
	const version2=nativeRules.some(rule=>Array.isArray(rule.when));
	if (!eligible(flow,version2)) return {winner:null,action:'no_match'};
	const rule=version2 ? nativeRules.find(rule=>test(rule,flow)===true) :
		policy.first(nativeRules,{application:flow.app_name,category:flow.category,classification:flow.classification});
	return rule ? markingAction(rule,flow) : {winner:null,action:'no_match'};
}

// Existing policy rules supply one marking action. Only preview fixtures pass proposed action lists.
function previewOrdered(rules,flow,actionsFor=rule=>[
	rule.dscp==null ? {type:'stop'} : {type:'mark',dscp:rule.dscp,preserve:rule.preserve}
]) {
	const available=eligible(flow,true);
	const matches=[], tags=new Set(), counts=new Set();
	let marking=null, unknown=0;
	for (const rule of available ? [...rules].sort((a,b)=>a.priority-b.priority) : []) {
		if (rule.enabled===false) continue;
		const matched=test(rule,flow);
		if (matched===null) unknown++;
		if (matched!==true) continue;
		const actions=[];
		for (const spec of actionsFor(rule)) {
			if (spec.type==='tag' || spec.type==='count') {
				const values=spec.type==='tag' ? tags : counts;
				const value=spec.type==='tag' ? spec.value : rule.id ?? rule.name;
				actions.push({type:spec.type,value,result:values.has(value)?'duplicate':'included'});
				values.add(value);
			} else if (spec.type==='mark' || spec.type==='stop') {
				const requested=markingAction({...spec,name:rule.name,dscp:spec.type==='stop'?null:spec.dscp},flow);
				const result=marking ? 'superseded' : requested.action;
				marking ??= requested;
				actions.push({type:spec.type,dscp:requested.dscp,result});
			}
		}
		matches.push({name:rule.name,priority:rule.priority,actions});
	}
	return {available,unknown,matches,tags:[...tags],counts:[...counts],
		marking:marking ?? {winner:null,action:'no_match',dscp:null},
		effectiveDscp:marking?.action==='would_mark' ? marking.dscp : marking?.action==='preserve' ? flow.stored_dscp : null};
}

function earlyStatus(rules, index) {
	const rule = rules[index];
	if (!rule || rule.dscp == null || rule.match === 'any' || !Array.isArray(rule.when) || !rule.when.length)
		return null;
	const exact = {}, ports = {local_port: [1, 65535, false], other_port: [1, 65535, false]};
	const seenIp = new Set();
	let hasLocal = false, ipFamilyHint = null;
	for (const node of rule.when) {
		if (!node || node.group || node.negate || (node.join && node.join !== 'and') ||
			typeof node.path !== 'string' || !node.path.startsWith('/'))
			return null;
		const key = node.path.slice(1), v = node.value;
		if (key === 'local_port' || key === 'other_port') {
			if (!Number.isInteger(v) || v < 1 || v > 65535) return null;
			const b = ports[key];
			if (node.op === 'eq') { b[0] = Math.max(b[0], v); b[1] = Math.min(b[1], v); }
			else if (node.op === 'ge') b[0] = Math.max(b[0], v);
			else if (node.op === 'gt') b[0] = Math.max(b[0], v + 1);
			else if (node.op === 'le') b[1] = Math.min(b[1], v);
			else if (node.op === 'lt') b[1] = Math.min(b[1], v - 1);
			else return null;
			if (b[0] < 1 || b[1] > 65535 || b[0] > b[1]) return null;
			b[2] = true;
			continue;
		}
		if (node.op === 'cidr' && (key === 'local_ip' || key === 'other_ip')) {
			if (seenIp.has(key)) return null;
			const cidr = parseCidr(v);
			if (!cidr) return null;
			if (ipFamilyHint && ipFamilyHint !== cidr.family) return null;
			ipFamilyHint = cidr.family;
			seenIp.add(key);
			const maxPrefix = cidr.family === 6 ? 128 : 32;
			if (cidr.prefix === maxPrefix) {
				if (!cidr.bytes.some(b => b !== 0)) return null;
				exact[key] = cidr.family === 6 ? formatIpv6(cidr.bytes) : formatIpv4(cidr.bytes);
				if (key === 'local_ip') hasLocal = true;
			} else if (key === 'local_ip' && cidr.prefix > 0) {
				hasLocal = true;
			}
			continue;
		}
		if (node.op !== 'eq' || Object.hasOwn(exact, key) || seenIp.has(key)) return null;
		if (key === 'local_ip' || key === 'other_ip') {
			if (typeof v !== 'string' || !v || v === '0.0.0.0' || v === '::') return null;
			const fam = v.includes(':') ? 6 : 4;
			const bytes = fam === 6 ? parseIpv6(v) : parseIpv4(v);
			if (!bytes || !bytes.some(b => b !== 0)) return null;
			const canonical = fam === 6 ? formatIpv6(bytes) : formatIpv4(bytes);
			if (v !== canonical) return null;
			if (ipFamilyHint && ipFamilyHint !== fam) return null;
			ipFamilyHint = fam;
			seenIp.add(key);
			if (key === 'local_ip') hasLocal = true;
		} else if (key === 'device') {
			if (typeof v !== 'string' || !/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(v) ||
				v === '00:00:00:00:00:00' || (parseInt(v.slice(0, 2), 16) & 1)) return null;
		} else if (key === 'ip_protocol') {
			if (v !== 6 && v !== 17) return null;
		} else if (key === 'ip_family') {
			if (v !== 4 && v !== 6) return null;
		} else return null;
		exact[key] = v;
	}
	if (!hasLocal && !Object.hasOwn(exact, 'device')) return null;
	if (exact.ip_family && ipFamilyHint && exact.ip_family !== ipFamilyHint) return null;
	for (const [key, [lo, hi, used]] of Object.entries(ports))
		if (used && lo === hi) exact[key] = lo;
	const families = exact.ip_family ? [exact.ip_family] : ipFamilyHint ? [ipFamilyHint] : [4, 6];
	const clear = families.some(f => {
		const sample = {...exact, ip_family: f};
		for (let i = 0; i < index; i++)
			if (test(rules[i], sample) !== false) return false;
		return true;
	});
	return clear ? 'eligible' : 'shadowed';
}

return baseclass.extend({fromPolicy,toPolicy,parseTags,parseCidr,conditionShape,test,inspect,decision,previewOrdered,earlyStatus});
