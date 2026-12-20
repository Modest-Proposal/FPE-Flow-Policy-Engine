// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require fpe.preferences as preferences';

const groupLimit = 32;
const depthLimit = 6;

function normalize(saved, rules) {
	const remaining = new Set(rules.map(rule => rule.name));
	let groups = 0;
	function visit(items, depth) {
		return (Array.isArray(items) ? items : []).flatMap(item => {
			if (typeof item === 'string')
				return remaining.delete(item) ? [item] : [];
			if (typeof item?.name !== 'string' || !item.name.trim() ||
				groups >= groupLimit || depth >= depthLimit)
				return [];
			groups++;
			return [{name:item.name.slice(0,60), children:visit(item.children,depth+1)}];
		});
	}
	return [...visit(saved,0), ...remaining];
}

function order(items) {
	return items.flatMap(item => typeof item === 'string' ? [item] : order(item.children));
}

function height(item) {
	return typeof item === 'string' ? 0 : 1 + Math.max(0,...item.children.map(height));
}

function widget(stagePriorities) {
	const panel = E('details',{class:'fpe-rule-organizer'});
	const tree = E('div');
	const status = E('p',{role:'status'});
	const focusTargets = new Map();
	let items = [], dragged, rules = [], loaded = false;
	const button = (text, description, click, disabled = false) =>
		E('button',{type:'button',class:'cbi-button',title:description,'aria-label':description,click,
			...(disabled ? {disabled:true} : {})},text);
	const name = item => typeof item === 'string' ? item : item.name;

	function positions() {
		const entries = [];
		function walk(list, parents) {
			for (const item of list) {
				entries.push({item,list,parents});
				if (typeof item !== 'string') walk(item.children,[...parents,item]);
			}
		}
		walk(items,[]);
		return entries;
	}

	function save(message, target) {
		preferences.save('rules',{organization:items});
		render();
		status.textContent = message;
		focusTargets.get(target)?.focus();
	}

	function canMove(source, list, parents, before) {
		return source != null && source !== before && !parents.includes(source) &&
			parents.length + height(source) <= depthLimit && !!list;
	}

	function move(source, list, parents, before) {
		if (!canMove(source,list,parents,before)) return;
		const origin = positions().find(entry => entry.item === source);
		if (!origin) return;
		origin.list.splice(origin.list.indexOf(source),1);
		list.splice(before == null ? list.length : list.indexOf(before),0,source);
		save('Moved '+name(source)+'.',source);
	}

	function dropTarget(node, list, parents, before) {
		node.ondragover = event => {
			if (!canMove(dragged,list,parents,before)) return;
			event.preventDefault();
			event.dataTransfer.dropEffect = 'move';
			node.classList.add('fpe-rule-drop');
		};
		node.ondragleave = () => node.classList.remove('fpe-rule-drop');
		node.ondrop = event => {
			if (!canMove(dragged,list,parents,before)) return;
			event.preventDefault();
			move(dragged,list,parents,before);
			dragged = undefined;
		};
		return node;
	}

	function render() {
		const groups = positions().filter(entry => typeof entry.item !== 'string');
		focusTargets.clear();
		function listRows(list, parents) {
			return E('ul',{},list.map((item,index) => {
				const group = typeof item !== 'string';
				const destinations = [{list:items,parents:[],label:'Top level'},
					...groups.map(entry => {
						const ancestors = [...entry.parents,entry.item];
						return {list:entry.item.children,parents:ancestors,label:ancestors.map(name).join(' / ')};
					})].filter(target => target.list !== list &&
						canMove(item,target.list,target.parents));
				const moveTo = E('select',{'aria-label':'Move '+name(item)+' into'},
					[E('option',{value:''},'Move to…'),...destinations.map((target,i) =>
						E('option',{value:i},target.label))]);
				moveTo.disabled = !destinations.length;
				moveTo.onchange = () => {
					if (moveTo.value === '') return;
					const target = destinations[Number(moveTo.value)];
					move(item,target.list,target.parents);
				};
				const handle = E('span',{class:'fpe-rule-handle',draggable:'true',title:'Drag '+name(item)},'⠿');
				handle.ondragstart = event => {
					dragged = item;
					event.dataTransfer.setData('text/plain',name(item));
					event.dataTransfer.effectAllowed = 'move';
				};
				handle.ondragend = () => {
					dragged = undefined;
					tree.querySelectorAll('.fpe-rule-drop').forEach(node => node.classList.remove('fpe-rule-drop'));
				};
				const earlier = button('↑','Move '+name(item)+' earlier',()=>move(item,list,parents,list[index-1]),index===0);
				const later = button('↓','Move '+name(item)+' later',()=>move(item,list,parents,list[index+2]),index===list.length-1);
				const controls = [handle,E(group?'strong':'span',{class:'fpe-rule-organizer-name'},name(item)),earlier,later,moveTo];
				if (group) {
					controls.push(button('Rename','Rename '+item.name,()=>{
						const entered = prompt('Group name',item.name)?.trim();
						if (entered) {
							item.name = entered.slice(0,60);
							save('Renamed group.',item);
						}
					}),button('Ungroup','Ungroup '+item.name,()=>{
						list.splice(index,1,...item.children);
						save('Ungrouped '+item.name+'.',item.children[0]);
					}));
				}
				const row = dropTarget(E('div',{class:'fpe-rule-organizer-row',tabindex:'-1'},controls),list,parents,item);
				focusTargets.set(item,row);
				return E('li',{},[row,...(group ? [
					listRows(item.children,[...parents,item]),
					dropTarget(E('div',{class:'fpe-rule-drop-target'},'Drop into '+item.name),
						item.children,[...parents,item])
				] : [])]);
			}));
		}
		tree.replaceChildren(listRows(items,[]),
			dropTarget(E('div',{class:'fpe-rule-drop-target'},'Drop at end of top level'),items,[]));
		add.disabled = groups.length >= groupLimit;
		stage.disabled = !rules.length;
	}

	const add = button('New group','Create a top-level group',()=>{
		const entered = prompt('Group name')?.trim();
		if (!entered) return;
		const group = {name:entered.slice(0,60),children:[]};
		items.push(group);
		save('Created '+group.name+'.',group);
	});
	const stage = button('Stage order as priorities','Stage the listed order as policy priorities',()=>{
		status.textContent = stagePriorities(order(items));
	});
	panel.append(E('summary',{},'Organize rules'),
		E('p',{},'Drag a rule or group, or use the move controls. Grouping changes the layout. Stage priorities separately to change which rule runs first.'),
		E('div',{class:'fpe-tools'},[add,stage]),tree,status);

	function update(next, renamed) {
		if (renamed && renamed.old !== renamed.new) {
			const entry = positions().find(entry => entry.item === renamed.old);
			if (entry) entry.list[entry.list.indexOf(renamed.old)] = renamed.new;
		}
		rules = next;
		items = normalize(loaded ? items : preferences.read('rules').organization,rules);
		loaded = true;
		if (renamed) preferences.save('rules',{organization:items});
		render();
	}
	return {panel,update};
}

return baseclass.extend({widget,normalize,order});
