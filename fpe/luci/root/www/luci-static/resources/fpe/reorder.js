// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';

const MIN_PRIORITY = 1;
const MAX_PRIORITY = 999999;
const PRIORITY_STEP = 10;

function move(from, index, to, position) {
	if (index<0 || index>=from.length || position<0 || position>to.length) return false;
	if (from===to && index<position) position--;
	if (from===to && index===position) return false;
	const [entry]=from.splice(index,1);
	to.splice(position,0,entry);
	return true;
}

function nextPriority(priorities) {
	const max = Math.max(0, ...priorities.filter(p => Number.isInteger(p) && p > 0));
	const stepped = Math.floor(max / PRIORITY_STEP) * PRIORITY_STEP + PRIORITY_STEP;
	if (stepped <= MAX_PRIORITY) return stepped;
	return max < MAX_PRIORITY ? max + 1 : '';
}

function movePriorities(staged, source, target, after) {
	if (!target) return null;
	const order = staged.map(rule => rule.name);
	const fromIndex = order.indexOf(source);
	const targetIndex = order.indexOf(target);
	if (fromIndex < 0 || targetIndex < 0 || !move(order, fromIndex, order, targetIndex + Number(after)))
		return null;
	const byName = new Map(staged.map(rule => [rule.name, rule.priority]));
	const dest = order.indexOf(source);
	const before = dest > 0 ? byName.get(order[dest - 1]) : null;
	const afterVal = dest < order.length - 1 ? byName.get(order[dest + 1]) : null;
	let chosen = null;
	if (before != null && afterVal != null) {
		if (afterVal - before > 1) chosen = Math.floor((before + afterVal) / 2);
	} else if (before == null && afterVal != null) {
		if (afterVal > MIN_PRIORITY)
			chosen = afterVal > PRIORITY_STEP ? afterVal - PRIORITY_STEP : Math.floor(afterVal / 2);
	} else if (before != null && afterVal == null) {
		if (before < MAX_PRIORITY)
			chosen = before + PRIORITY_STEP <= MAX_PRIORITY ? before + PRIORITY_STEP : before + 1;
	}
	const slots = chosen != null
		? order.map(name => name === source ? chosen : byName.get(name))
		: staged.map(rule => rule.priority);
	return {order, slots};
}

function drag() {
	let source, highlighted;
	function clear() {
		if (!highlighted) return;
		highlighted.classList.remove('fpe-drop-before','fpe-drop-after','fpe-drop-inside');
		highlighted=null;
	}
	function handle(item, label) {
		const node=E('span',{class:'fpe-rule-handle',draggable:'true',title:'Drag '+label,'aria-hidden':'true'},'⠿');
		node.ondragstart=event=>{
			source=item;
			event.dataTransfer.effectAllowed='move';
			event.dataTransfer.setData('text/plain',label);
		};
		node.ondragend=()=>{ source=null;clear(); };
		return node;
	}
	function target(node, accept, drop, inside=false) {
		function position(event) {
			if (inside) return 'inside';
			const rect=node.getBoundingClientRect();
			return event.clientY>=rect.top+rect.height/2 ? 'after' : 'before';
		}
		node.ondragover=event=>{
			const edge=position(event);
			if (!source || !accept(source,edge)) return;
			event.preventDefault();
			event.stopPropagation();
			event.dataTransfer.dropEffect='move';
			clear();
			highlighted=node;
			node.classList.add('fpe-drop-'+edge);
		};
		node.ondragleave=event=>{ if (highlighted===node && !node.contains(event.relatedTarget)) clear(); };
		node.ondrop=event=>{
			const edge=position(event);
			if (!source || !accept(source,edge)) return;
			event.preventDefault();
			event.stopPropagation();
			const item=source;
			source=null;clear();
			drop(item,edge);
		};
		return node;
	}
	return {handle,target};
}

return baseclass.extend({drag,move,nextPriority,movePriorities});
