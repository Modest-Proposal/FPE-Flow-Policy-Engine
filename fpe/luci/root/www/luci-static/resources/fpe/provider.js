// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require rpc';
'require fpe.cake as cake';
'require fpe.flowrules as flowrules';

const getHostHints=rpc.declare({object:'luci-rpc',method:'getHostHints'});
const lanStatus=rpc.declare({object:'network.interface.lan',method:'status'});
const getNativePage=rpc.declare({object:'luci.fpe',method:'flows',
	params:['feed','native_cursor','native_projection'],nobatch:true,reject:true});
const lookupVendors=rpc.declare({object:'luci.fpe',method:'vendors',params:['macs'],nobatch:true});
const getNativeDetail=rpc.declare({object:'luci.fpe',method:'inspect_flow',params:['native_key','feed']});
const getPolicy=rpc.declare({object:'luci.fpe',method:'policy'});
const savePolicy=rpc.declare({object:'luci.fpe',method:'save_policy',params:['policy','revision']});
const getMetrics=rpc.declare({object:'luci.fpe',method:'metrics'});

const fields = {
	src_ip:'Observed source IP',dst_ip:'Observed destination IP',src_port:'Observed source port',
	dst_port:'Observed destination port',l4_proto:'Observed transport',source:'Capture source',
	flow_event_name:'nDPId event type',flow_id:'nDPId flow ID',src_mac:'Observed source MAC',dst_mac:'Observed destination MAC',

	device:'Device identifier',device_name:'Device name',local_ip:'Local IP',other_ip:'Peer IP',
	app:'Application',app_name:'Application',category:'Category',detected_protocol_name:'Detected protocol',
	host:'DPI hostname', ip_protocol:'IP protocol number',ip_family:'IP version',local_port:'Local port',
	other_port:'Peer port',stored_dscp:'Stored DSCP',policy_dscp:'Policy DSCP',mark_status:'Mark status',
	observed_dscp:'Observed packet DSCP',upload_dscp:'Observed upload DSCP',download_dscp:'Observed download DSCP',
	forward_dscp:'Observed forward DSCP',reverse_dscp:'Observed reverse DSCP',
	ct_mark:'Conntrack mark', lifetime_bytes:'Transferred bytes',classification:'DPI state',
	detection_guessed:'Guessed detection',dpi_complete:'DPI complete',scope:'Traffic scope',
	upload:'Uploaded bytes',download:'Downloaded bytes',interface:'Capture interface'
};
const scopes = { local:'LAN-local',offlan:'Off-LAN',special:'Special / multicast',unknown:'Undetermined' };
let hosts;
const snapshots = {active:{}, recent:{}};
let nativeRules=[];

function url(page) { return L.url('admin','network','fpe',...(page?[page]:[])); }
function liveUrl(device, exact=true) {
	return url('')+(device?'?'+(exact?'device':'search')+'='+encodeURIComponent(device):'');
}
function deviceUrl(device, exact=true) {
	return liveUrl(device,exact)+(device?'&focus=1':'?focus=1');
}

function address(text) {
	if (!text) return '';
	try {
		return text.includes(':') ? new URL('http://['+text+']').hostname.slice(1,-1) : text;
	} catch { return text; }
}
function numberIP(text) {
	const ip=address(text);
	if (!ip.includes(':')) {
		const octets=ip.split('.');
		if(octets.length!==4 || octets.some(part=>!/^\d{1,3}$/.test(part)||Number(part)>255)) return null;
		return {width:32,value:octets.reduce((value,part)=>(value<<8n)|BigInt(part),0n)};
	}
	const halves=ip.split('::');
	const left=halves[0]?halves[0].split(':'):[];
	const right=halves[1]?halves[1].split(':'):[];
	if (left.length+right.length>8) return null;
	const words=halves.length===2?left.concat(Array(8-left.length-right.length).fill('0'),right):left;
	if (words.length!==8 || words.some(word=>!/^[a-f0-9]{1,4}$/i.test(word))) return null;
	return {width:128,value:words.reduce((value,word)=>(value<<16n)|BigInt('0x'+word),0n)};
}
function lens(spec) {
	return spec.split(',').flatMap(item=>{
		const [ip,bits]=item.trim().split('/');
		const entry=numberIP(ip);
		const prefix=Number(bits);
		if (!entry || !/^\d+$/.test(bits) || prefix>entry.width) return [];
		const shift=BigInt(entry.width-prefix);
		return [{width:entry.width,shift,network:entry.value>>shift}];
	});
}
function within(ip,prefixes) {
	return ip && prefixes.some(net=>net.width===ip.width && (ip.value>>net.shift)===net.network);
}
function foreign(ip) {
	return /^ff/i.test(ip) || /^(22[4-9]|23[0-9])\./.test(ip) || ip==='255.255.255.255';
}
function netScope(source,peer,local,remote,known) {
	if(foreign(source)||foreign(peer)) return 'special';
	if(local&&remote) return 'local';
	if(known&&(local||remote)) return 'offlan';
	return 'unknown';
}
function hostIndex(hints, prefixes) {
	const index={};
	for(const [mac,entry] of Object.entries(hints||{})) {
		for(const ip of [...(entry.ipaddrs||[]),...(entry.ip6addrs||[])]) {
			const id=mac.toLowerCase(), raw=id.replaceAll(':','');
			const local=!!(parseInt(raw.slice(0,2),16)&2);
			const vendor=local ? undefined : [9,7,6].map(length=>prefixes[raw.slice(0,length)]).find(Boolean);
			index[address(ip)]={id,name:entry.name||id,vendor,local};
		}
	}
	return index;
}

function validNativeId(row) {
	if (typeof row?.id !== 'string') return false;
	if (row.worker === undefined) return /^\d+$/.test(row.id);
	// The native runtime has at most eight owners. A worker-local ID starts at one.
	const parallel = /^([0-7]):[1-9]\d{0,19}$/.exec(row.id);
	return parallel !== null && row.worker === Number(parallel[1]);
}

// Allow the 60 s refresh setting plus scheduling and page delivery time.
const nativeRateMaxGap = 75000;
function validPayloadCounters(row) {
	return Number.isSafeInteger(row.forward_payload_bytes) && row.forward_payload_bytes >= 0 &&
		Number.isSafeInteger(row.reverse_payload_bytes) && row.reverse_payload_bytes >= 0;
}
function nativeSample(row, sampledAt, previous) {
	if (!validPayloadCounters(row)) return {state:'unavailable'};
	if (!previous) return {state:'insufficient'};
	const [forwardBytes,reverseBytes,previousAt] = previous;
	const interval = sampledAt - previousAt;
	if (interval <= 0 || interval > nativeRateMaxGap) return {state:'stale'};
	const forward = row.forward_payload_bytes - forwardBytes;
	const reverse = row.reverse_payload_bytes - reverseBytes;
	if (forward < 0 || reverse < 0) return {state:'reset'};
	return {state:'ready',interval,forwardRate:forward*1000/interval,reverseRate:reverse*1000/interval};
}

// Projection v1 shares the list model with the legacy object rows. Inspector
// still uses the selected lifetime's independent detail request.
function decodeProjection(columns) {
	if (!Array.isArray(columns) || ![25,27,29].includes(columns.length)) return null;
	const [id,source_ip,destination_ip,source_port,destination_port,ip_protocol,ip_family,
		vlan,first_seen_us,last_seen_us,conntrack_id,reply,classification,inspection_complete,
		application,protocol,category,hostname,forward_payload_bytes,reverse_payload_bytes,
		forward_packets,reverse_packets,forward_dscp,reverse_dscp,decision,evaluation,
		conntrack_started_ns,ended_us,retire_reason] = columns;
	const worker = typeof id==='string' && id.includes(':') ? Number(id[0]) : undefined;
	return {
		id,worker,source_ip,destination_ip,source_port,destination_port,ip_protocol,ip_family,
		vlan,first_seen_us,last_seen_us,conntrack_id,identity:reply===null?'unconfirmed':'confirmed',
		first_direction:reply===null?null:reply?'reply':'original',classification,inspection_complete,
		application,protocol,category,hostname,forward_payload_bytes,reverse_payload_bytes,
		forward_packets,reverse_packets,forward_dscp,reverse_dscp,decision,
		evaluation:worker===undefined?undefined:evaluation,
		conntrack_started_ns:worker===undefined?undefined:conntrack_started_ns,ended_us,retire_reason
	};
}

function forgetIncompatible(native, page) {
	for (const store of Object.values(snapshots)) {
		const data = store.snapshot?.data;
		if (!data) continue;
		if (native !== (data.source==='native') ||
			(page && (data.instance!==page.instance || data.device!==page.device || data.side!==page.capture_side)))
			store.snapshot = null;
	}
}

async function readNative(feed, first, deadline, previous) {
	const recent_fallback = first?.recent_fallback || null;
	const recent_flows = first?.recent_flows ?? null;
	const unavailable = native_state => ({source:'native',feed,native_state,recent_fallback,recent_flows,rows:[]});
	if (feed !== 'active' && feed !== 'recent') return unavailable('unsupported');
	const recent = feed === 'recent';

	const rows = new Map();
	const projected = first?.page?.projection === 1;
	let instance, device, side, priorRows, token = '';
	// Keep the time bound on both protocols. The legacy row limit stays
	// unchanged. The compact protocol uses larger bounded batches within that time budget.
	const maxPages = projected ? 256 : 48;
	for (let n=0; n<maxPages && performance.now()<deadline; n++) {
		let reply;
		try { reply = n ? await getNativePage(feed,token,projected) : first; }
		catch { return unavailable('unavailable'); }
		if (reply?.state==='source_changed') {
			forgetIncompatible(false);
			return unavailable('source_changed');
		}
		if (reply?.source !== 'native')
			return unavailable('invalid_reply');
		if (reply.state !== 'ready')
			return unavailable(reply.state || 'unavailable');
		const sampledAt = performance.now();
		const page = reply.page;
		if (!page || page.version!==1 || !/^[0-9a-f]{32}$/.test(page.instance) ||
			typeof page.device!=='string' || !['lan','wan'].includes(page.capture_side) ||
			!Array.isArray(page.flows) || page.flows.length>(projected?64:16) ||
			(projected ? page.projection!==1 : page.projection!=null))
			return unavailable('invalid_reply');
		forgetIncompatible(true,page);
		if (n && (page.instance!==instance || page.device!==device || page.capture_side!==side))
			return unavailable('stale_cursor');
		if (sampledAt>=deadline)
			return unavailable('incomplete');
		({instance,device,capture_side:side} = page);
		if (!n && !recent && previous?.source==='native' && previous.native_state==='ready' &&
			previous.instance===instance && previous.device===device && previous.side===side)
			priorRows = previous.rows;
		for (const entry of page.flows) {
			const row = projected ? decodeProjection(entry) : entry;
			if (!validNativeId(row) || rows.has(row.id))
				return unavailable('invalid_reply');
			const before = priorRows?.get(row.id);
			const previous = before && validPayloadCounters(before.row) ?
				[before.row.forward_payload_bytes,before.row.reverse_payload_bytes,before.sampledAt] : null;
			rows.set(row.id,{row,sampledAt,previous});
		}
		if (page.cursor===null)
			return {source:'native',feed,instance,device,side,connected:true,native_state:'ready',projected,recent_fallback,recent_flows,rows};
		if (typeof page.cursor!=='string' || !page.cursor.startsWith(instance+'-') || token===page.cursor)
			return unavailable('invalid_reply');
		token = page.cursor;
	}
	return unavailable('incomplete');
}

async function readSnapshot(feed, store, manual) {
	const started = performance.now();
	const probe = manual || !store.legacyNative;
	let info = await getNativePage(feed,'',probe);
	if (probe && info?.source==='native' && info.state==='unsupported')
		info = await getNativePage(feed,'',false);
	if (!info || info.error) throw Error('Could not read Live Flows.');
	if (info?.source!=='native') {
		forgetIncompatible(false);
		return {source:'native',feed,native_state:'invalid_reply',rows:[]};
	}
	if (info.state==='ready')
		store.legacyNative = info.page?.projection !== 1;
	return readNative(feed,info,started+4000,store.snapshot?.data);
}

async function snapshot(feed, mode) {
	const store = snapshots[feed];
	if (store.inflight) return store.inflight;
	const cached = store.snapshot;
	if (cached && mode==='reuse' && (cached.data.projected || store.failure))
		return {snapshot:cached,failure:store.failure};
	if (cached && !store.failure && mode!=='refresh' && Date.now()-cached.fetched<2000)
		return {snapshot:cached};
	hosts??=getHostHints().then(async hints=>{
		const macs=Object.keys(hints || {});
		const batches=[];
		for (let i=0;i<macs.length;i+=256) batches.push(macs.slice(i,i+256));
		const replies=await Promise.all(batches.map(batch=>lookupVendors(batch).catch(()=>null)));
		const prefixes=Object.assign({},...replies.map(reply=>reply?.prefixes));
		return hostIndex(hints,prefixes);
	}).catch(()=>{
		hosts = null;
		return {};
	});
	store.inflight=Promise.all([readSnapshot(feed,store,mode==='refresh'),hosts]).then(([data,index])=>{
		if (data.source==='native' && data.native_state!=='ready') {
			if (['source_changed','disabled','unsupported'].includes(data.native_state))
				store.snapshot = null;
			store.failure = data.native_state;
			store.recent_fallback = data.recent_fallback || null;
			store.recent_flows = data.recent_flows ?? null;
			return {snapshot:store.snapshot,failure:store.failure,recent_fallback:store.recent_fallback,recent_flows:store.recent_flows};
		}
		store.failure = null;
		store.recent_fallback = data.recent_fallback || null;
		store.recent_flows = data.recent_flows ?? null;
		store.snapshot={data,index,normalized:new Map(),fetched:Date.now()};
		return {snapshot:store.snapshot};
	}).catch(error=>{
		if (store.snapshot?.data.source!=='native') throw error;
		store.failure = 'unavailable';
		return {snapshot:store.snapshot,failure:store.failure,error};
	}).finally(()=>{store.inflight=null;});
	return store.inflight;
}

function nativeRow({row}, snap, nets) {
	const source=address(row.source_ip), destination=address(row.destination_ip);
	// The first observed tuple may be in either direction. WAN tuples may be
	// translated, and conntrack original/reply alone cannot identify the LAN endpoint.
	const srcIP=numberIP(source), dstIP=numberIP(destination);
	const fromLan=within(srcIP,nets), toLan=within(dstIP,nets);
	const special=foreign(source)||foreign(destination);
	const oriented=snap.data.side==='lan' && !special && srcIP && dstIP && fromLan!==toLan;
	const local_ip=oriented?(fromLan?source:destination):null;
	const dev=local_ip && snap.index[local_ip];
	const forward=row.forward_payload_bytes, reverse=row.reverse_payload_bytes;
	const validDscp=v=>Number.isInteger(v) && v>=0 && v<=63 ? v : null;
	const forward_dscp=validDscp(row.forward_dscp), reverse_dscp=validDscp(row.reverse_dscp);
	const upload_dscp=oriented ? (fromLan ? forward_dscp : reverse_dscp) : null;
	const download_dscp=oriented ? (fromLan ? reverse_dscp : forward_dscp) : null;
	const observed_dscp=upload_dscp ?? download_dscp ?? forward_dscp ?? reverse_dscp;
	return {
		native:true,retired:snap.data.feed==='recent',digest:snap.data.instance+':'+row.id,
		dpi_complete:row.inspection_complete,classification:row.classification,
		detection_guessed:row.classification==='guessed',
		observed_source:source,observed_destination:destination,
		observed_source_port:row.source_port,observed_destination_port:row.destination_port,
		forward_dscp,reverse_dscp,upload_dscp,download_dscp,observed_dscp,
		device:dev?.id||local_ip,device_name:dev?.name,device_vendor:dev?.vendor,device_mac_local:dev?.local,
		local_ip,other_ip:oriented?(fromLan?destination:source):null,
		local_port:oriented?(fromLan?row.source_port:row.destination_port):null,
		other_port:oriented?(fromLan?row.destination_port:row.source_port):null,
		ip_family:row.ip_family,ip_protocol:row.ip_protocol,vlan:row.vlan,
		app:row.application,app_name:row.application,category:row.category,
		detected_protocol_name:row.protocol,host:row.hostname,interface:snap.data.device,capture_side:snap.data.side,
		scope:special?'special':oriented?'offlan':snap.data.side==='lan'&&fromLan&&toLan?'local':'unknown',
		upload:oriented?(fromLan?forward:reverse):null,download:oriented?(fromLan?reverse:forward):null,
		lifetime_bytes:forward+reverse,traffic:forward+reverse,first_seen:row.first_seen_us/1000,
		last_seen:row.last_seen_us/1000,stored_dscp:null,ct_mark:null,
		decision:row.decision,
		mark_status:'unavailable',dscp_comparison:'unavailable',policy_dscp:null
	};
}
function nativeDisplay(flow, data) {
	const id = flow.digest.slice(33);
	const {row,sampledAt,previous} = data.rows.get(id);
	const {state,interval,forwardRate,reverseRate} = flow.retired ? {state:'retired'} :
		nativeSample(row,sampledAt,previous);
	const oriented = flow.local_ip != null;
	const fromLan = flow.local_ip === flow.observed_source;
	return {
		...flow,
		ended_at:row.ended_us ? row.ended_us/1000 : null,retire_reason:row.retire_reason||null,
		detection_updated:row.classification==='detection-update',
		identity:row.identity,conntrack_id:row.conntrack_id,first_direction:row.first_direction,
		decision:row.decision,evaluation:row.evaluation,worker:row.worker,conntrack_started_ns:row.conntrack_started_ns,
		forward_payload_bytes:row.forward_payload_bytes,reverse_payload_bytes:row.reverse_payload_bytes,
		forward_packets:row.forward_packets,reverse_packets:row.reverse_packets,
		payload_rate_state:state,payload_sample_ms:sampledAt,payload_interval_ms:interval,
		forward_payload_rate:forwardRate,reverse_payload_rate:reverseRate,
		upload_payload_rate:oriented?(fromLan?forwardRate:reverseRate):null,
		download_payload_rate:oriented?(fromLan?reverseRate:forwardRate):null
	};
}

function rowsFor(snap,prefixes) {
	if(snap.normalized.has(prefixes)) return snap.normalized.get(prefixes);
	const nets=lens(prefixes);
	const normalized=Array.from(snap.data.rows.values(),sample=>nativeRow(sample,snap,nets));
	const result={rows:normalized,prefixCount:nets.length};
	if (snap.data.projected) snap.normalized.clear();
	snap.normalized.set(prefixes,result);
	return result;
}
function searchText(flow,query) {
	return [flow.app_name,flow.category,flow.detected_protocol_name,flow.host,flow.device_name,flow.device,flow.device_vendor,
		flow.local_ip,flow.other_ip,flow.local_port,flow.other_port,
		flow.observed_source,flow.observed_destination,flow.observed_source_port,flow.observed_destination_port].some(value=>String(value??'').toLowerCase().includes(query));
}
function detection(flow,value) {
	if(value==='complete') return flow.dpi_complete;
	if(value==='guessed') return flow.detection_guessed;
	if(value==='not_guessed') return !flow.detection_guessed;
	if(value==='unknown') return !flow.app_name||flow.app_name.toLowerCase()==='unknown';
	if(value==='generic') return /^(tls|https?|quic)$/i.test(flow.app_name);
	return flow.classification==='pending' || flow.classification==='inspecting';
}
function summary(rows) {
	const result={total:rows.length,dscp_counts:{},upload:0,download:0,lifetime:0};
	const count=(key,n=1)=>{result[key]=(result[key]||0)+n;};
	for(const f of rows) {
		count(f.ip_family===6?'ipv6':'ipv4');
		if(detection(f,'unknown'))count('unknown');
		if(detection(f,'generic'))count('generic');
		if(f.dpi_complete) {count('complete');count('telemetry');}
		else if(f.detection_guessed)count('telemetry');
		if(f.detection_guessed)count('guessed');
		if(!f.local_ip||!f.other_ip||!f.ip_protocol)count('incomplete');
		if (f.native && f.upload!=null) count('oriented');
		count('upload',f.upload||0);count('download',f.download||0);count('lifetime',f.lifetime_bytes||0);
		if (f.native) {
			if (f.forward_dscp!=null)
				result.dscp_counts[f.forward_dscp]=(result.dscp_counts[f.forward_dscp]||0)+1;
			if (f.reverse_dscp!=null && f.reverse_dscp!==f.forward_dscp)
				result.dscp_counts[f.reverse_dscp]=(result.dscp_counts[f.reverse_dscp]||0)+1;
		} else if(f.mark_status==='valid') {
			count('qos_valid');
			result.dscp_counts[f.stored_dscp]=(result.dscp_counts[f.stored_dscp]||0)+1;
		} else count(f.mark_status==='unmarked'?'qos_unmarked':'qos_other');
		if(f.policy_dscp!=null)count('qos_observed');
		if (['same','different','pending'].includes(f.dscp_comparison))count('qos_'+f.dscp_comparison);
	}
	return result;
}
function facets(rows) {
	const result={devices:{},categories:{},applications:{},detected:{}};
	for(const f of rows) {
		if(f.device) result.devices[f.device]=f.device_name||f.device;
		for(const [group,key] of [['categories','category'],['applications','app_name'],['detected','detected_protocol_name']])
			if(f[key] && Object.hasOwn(f,key) && !Object.hasOwn(Object.prototype,f[key]))
				result[group][f[key]]=f[key];
	}
	return result;
}
// The root is the worst of the selected ranks. Only winners need a final
// sort. Deep offsets fall back to sorting the matching references once.
function firstRanks(rows, count, compare) {
	if (count*4 >= rows.length) return rows.sort(compare).slice(0,count);
	const heap = [];
	for (const row of rows) {
		if (heap.length < count) {
			let child=heap.length;
			heap.push(row);
			while (child > 0) {
				const parent=(child-1)>>1;
				if (compare(heap[parent],row)>=0) break;
				heap[child]=heap[parent];
				child=parent;
			}
			heap[child]=row;
		} else if (compare(row,heap[0])<0) {
			let parent=0;
			while (2*parent+1 < count) {
				let child=2*parent+1;
				if (child+1<count && compare(heap[child],heap[child+1])<0) child++;
				if (compare(row,heap[child])>=0) break;
				heap[parent]=heap[child];
				parent=child;
			}
			heap[parent]=row;
		}
	}
	return heap.sort(compare);
}

const TIN_KEYS = ['bulk', 'best-effort', 'video', 'voice'];
function flowTinKey(flow) {
	const enf = flow.decision?.enforcement;
	const active = !enf || ['applied', 'refreshed', 'marked', 'unchanged'].includes(enf);
	if ((flow.decision?.action === 'mark' || flow.decision?.action === 'mirror') &&
		active && Number.isInteger(flow.decision.requested_dscp)) {
		const idx = cake.codeTin('diffserv4', flow.decision.requested_dscp);
		return TIN_KEYS[idx != null ? idx : 1] || 'best-effort';
	}
	const dscpKeys = ['upload_dscp', 'download_dscp', 'forward_dscp', 'reverse_dscp', 'observed_dscp', 'stored_dscp'];
	for (const key of dscpKeys) {
		if (Number.isInteger(flow[key]) && flow[key] > 0 && flow[key] <= 63) {
			const idx = cake.codeTin('diffserv4', flow[key]);
			return TIN_KEYS[idx != null ? idx : 1] || 'best-effort';
		}
	}
	for (const key of dscpKeys) {
		if (Number.isInteger(flow[key]) && flow[key] >= 0 && flow[key] <= 63) {
			const idx = cake.codeTin('diffserv4', flow[key]);
			return TIN_KEYS[idx != null ? idx : 1] || 'best-effort';
		}
	}
	return 'best-effort';
}
function tinCountsFor(rows) {
	const counts = { all: rows.length, voice: 0, video: 0, 'best-effort': 0, bulk: 0 };
	for (const flow of rows) {
		const key = flowTinKey(flow);
		if (key in counts) counts[key]++;
	}
	return counts;
}

async function queryFlows(limit,offset,query,rule,mode) {
	const {snapshot:snap,failure,error,recent_fallback,recent_flows}=await snapshot(query.feed==='recent'?'recent':'active',mode);
	// Only Live Flows can visibly label and navigate a past population.
	if (failure && (!snap || !mode)) {
		if (error) throw error;
		return {source:'native',native_state:failure,recent_fallback:recent_fallback||null,recent_flows:recent_flows??null};
	}
	const native=snap.data.source==='native';
	if (native)
		query={...query,policy_dscp:'',mark_status:'',dscp_comparison:''};
	const {rows,prefixCount}=rowsFor(snap,query.prefixes||'');
	const search=(query.search||'').toLowerCase();
	const exact={device:'device',category:'category',application:'app_name',detected:'detected_protocol_name',
		protocol:'ip_protocol',family:'ip_family',scope:'scope',...(native?{}:{dscp:'stored_dscp'}),policy_dscp:'policy_dscp',
		mark_status:'mark_status',dscp_comparison:'dscp_comparison'};
	const entries=Object.entries(exact).filter(([key])=>query[key]);
	const preTin=rows.filter(flow=>
		(!search||searchText(flow,search)) &&
		entries.every(([key,field])=>String(flow[field]??'')===query[key]) &&
		(!native||!query.dscp||String(flow.forward_dscp??'')===query.dscp||String(flow.reverse_dscp??'')===query.dscp) &&
		(!query.detection||detection(flow,query.detection)) &&
		(!query.port||(query.port_side!=='peer'&&String(flow.local_port)===query.port)||
			(query.port_side!=='local'&&String(flow.other_port)===query.port)) &&
		(!query.hide_dns||!(native?[flow.observed_source_port,flow.observed_destination_port]:[flow.local_port,flow.other_port]).includes(53)) &&
		(!query.hide_group||flow.scope!=='special') &&
		(!query.hide_icmp||![1,58].includes(flow.ip_protocol)) &&
		(!query.hide_missing||flow.ip_protocol&&(native?flow.observed_source&&flow.observed_destination:flow.local_ip&&flow.other_ip)) &&
		(!rule||flowrules.test(rule,native?nativeDisplay(flow,snap.data):flow)===true));
	const tinCounts=tinCountsFor(preTin);
	const tinFilter=query.tin && query.tin!=='all' ? query.tin : '';
	const matching=tinFilter ? preTin.filter(flow=>flowTinKey(flow)===tinFilter) : preTin;
	const direction=query.direction==='asc'?1:-1;
	const key=native && query.sort==='stored_dscp' ? 'observed_dscp' :
		native && ['policy_dscp','ct_mark','mark_status','dscp_comparison'].includes(query.sort) ?
		'last_seen' : query.sort||'last_seen';
	// The completion order is stable by owner and lifetime. Use the original
	// ordinal as the final key, including when a flow's primary key is null.
	const order = snap.data.projected ? new Map(matching.map((row,i)=>[row,i])) : null;
	const compare = (a,b)=>{
		const x=a[key],y=b[key];
		const primary=x==null||y==null ? (x==null)-(y==null) :
			direction*(typeof x==='number'&&typeof y==='number'?x-y:String(x).localeCompare(String(y)));
		return primary||b.last_seen-a.last_seen||(order?order.get(a)-order.get(b):0);
	};
	offset=Math.min(Math.max(0,offset),Math.max(0,Math.ceil(matching.length/limit)-1)*limit);
	const ranked = snap.data.projected ? firstRanks(matching,offset+limit,compare) : matching.sort(compare);
	const page=ranked.slice(offset,offset+limit);
	return {source:snap.data.source,native_state:failure?'stale':snap.data.native_state,stale_reason:failure,
		recent_fallback:snap.data.recent_fallback||null,recent_flows:snap.data.recent_flows??null,
		instance:snap.data.instance,capture_side:snap.data.side,capture_device:snap.data.device,
		agent_connected:!failure && snap.data.connected, generated_at:snap.fetched, offset, total:matching.length,
		all_total:rows.length,retention:snap.data.retention,prefix_count:prefixCount,truncated:offset+limit<matching.length,
		flows:native?page.map(flow=>nativeDisplay(flow,snap.data)):page,facets:facets(rows),
		tin_counts:tinCounts,summary_all:summary(rows),summary_matching:summary(matching)};
}

async function readPolicy() {
	const reply=await getPolicy();
	if(!reply || reply.error) throw Error(reply?.error||'Could not read FPE policy.');
	const document=JSON.parse(reply.policy);
	const rules=flowrules.fromPolicy(document);
	nativeRules=document.version===2 ? rules : document.rules;
	Object.values(snapshots).forEach(store=>store.snapshot?.normalized.clear());
	return {rules,revision:reply.revision};
}
async function writePolicy(rules,revision) {
	const reply=await savePolicy(JSON.stringify(flowrules.toPolicy(rules)),revision);
	if(!reply||reply.error) throw Error(reply?.error||'Could not save FPE policy.');
	return reply;
}
let cachedPrefixes;
async function lanPrefixes() {
	if (cachedPrefixes) return cachedPrefixes;
	cachedPrefixes = lanStatus().then(data => [...new Set([
		...(data['ipv4-address']||[]),...(data['ipv6-address']||[]),
		...(data['ipv6-prefix-assignment']||[])
	].map(entry=>entry.address+'/'+entry.mask))].join(',')).catch(() => {
		cachedPrefixes = null;
		return '';
	});
	return cachedPrefixes;
}
async function nativeDetail(flow) {
    const separator=flow.digest.indexOf(':');
    const instance=flow.digest.slice(0,separator);
    const feed=flow.retired?'recent':'active';
    const reply=await getNativeDetail({
        instance,id:flow.digest.slice(separator+1),
        source_ip:flow.observed_source,destination_ip:flow.observed_destination,
        source_port:flow.observed_source_port,destination_port:flow.observed_destination_port,
        ip_protocol:flow.ip_protocol,vlan:flow.vlan
    },feed);
    if (['source_changed','stale_instance','disabled'].includes(reply?.state)) {
        for (const [key,store] of Object.entries(snapshots))
            if (store.snapshot?.data.instance===instance && (reply.state!=='disabled' || key===feed))
                store.snapshot=null;
    }
    return reply;
}
async function applicationSuggestions() {
	const prefixes = await lanPrefixes();
	const [active, recent] = await Promise.all([
		queryFlows(1, 0, {feed: 'active', prefixes}).catch(() => null),
		queryFlows(1, 0, {feed: 'recent', prefixes}).catch(() => null)
	]);
	const names = new Set();
	for (const reply of [active, recent]) {
		for (const name of Object.keys(reply?.facets?.applications || {})) {
			if (name && name.toLowerCase() !== 'unknown')
				names.add(name);
		}
	}
	return [...names].sort((a, b) => a.localeCompare(b));
}
async function deviceChoices() {
	const prefixes = await lanPrefixes();
	return (await queryFlows(1,0,{prefixes})).facets?.devices || {};
}
async function sampleReviewFlows(limit,offset,extra = {}) {
	const prefixes = await lanPrefixes();
	const recent = await queryFlows(limit,offset,{feed:'recent',sort:'last_seen',direction:'desc',prefixes,...extra});
	if (recent && recent.native_state !== 'disabled' && Array.isArray(recent.flows))
		return { ...recent, sampled_feed: 'recent', recent_disabled: false };
	const active = await queryFlows(limit,offset,{feed:'active',sort:'last_seen',direction:'desc',prefixes,...extra});
	return { ...active, flows: Array.isArray(active?.flows) ? active.flows : [], sampled_feed: 'active',
		recent_disabled: recent?.native_state === 'disabled' };
}
function reviewFlows(offset,search) { return sampleReviewFlows(24,offset,{search}); }
function decision(flow) { return flowrules.decision(nativeRules,flow); }

return baseclass.extend({fields,scopes,url,liveUrl,deviceUrl,deviceChoices,lanPrefixes,queryFlows,sampleReviewFlows,reviewFlows,nativeDetail,applicationSuggestions,readPolicy,writePolicy,getMetrics,decision});
