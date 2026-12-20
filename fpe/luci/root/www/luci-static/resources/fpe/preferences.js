// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require rpc';

const keys = {
	live: 'fpe-flowdscp-explorer-display',
	rules: 'fpe-flowdscp-rules-display',
	device: 'fpe-flowdscp-device-display',
	review: 'fpe-flowdscp-review-display',
	settings: 'fpe-settings-layout',
	help: 'fpe-dscp-help-layout'
};

const getDefaults = rpc.declare({object:'luci.fpe', method:'layout_defaults'});
const setDefault = rpc.declare({object:'luci.fpe', method:'save_layout_default', params:['page','layout']});
let router = {};

async function load() {
	const reply = await getDefaults().catch(() => null);
	if (reply?.pages) router = reply.pages;
}

function read(page) {
	const baseline = router[page];
	try {
		const local = JSON.parse(localStorage.getItem(keys[page]));
		if (local && typeof local === 'object' && !Array.isArray(local) &&
			(!baseline || localStorage.getItem(keys[page] + '.router-default') === JSON.stringify(baseline)))
			return local;
	} catch {}
	return baseline || {};
}

function save(page, values) {
	try {
		const key = keys[page];
		localStorage.setItem(key, JSON.stringify({ ...read(page), ...values }));
		if (router[page]) localStorage.setItem(key + '.router-default', JSON.stringify(router[page]));
	} catch {}
}

function rememberSection(page, id, panel, defaultOpen = false) {
	panel.open = read(page).sections?.[id] ?? defaultOpen;
	panel.addEventListener('toggle', () => {
		const sections = read(page).sections || {};
		if ((sections[id] ?? defaultOpen) !== panel.open)
			save(page, { sections: { ...sections, [id]: panel.open } });
	});
	return panel;
}

function defaults(page, options = {}) {
	const status = E('span',{role:'status'});
	const action = (label, run) => E('button',{type:'button', class:'cbi-button', click:async()=>{
		set.disabled = restore.disabled = true;
		status.textContent = '';
		try { await run(); }
		catch (error) { status.textContent = error.message || _('Could not update page defaults.'); }
		finally { set.disabled = restore.disabled = false; }
	}},label);
	const set = action(_('Set as default'),async()=>{
		options.beforeSave?.();
		const result = await setDefault(page, JSON.stringify(read(page)));
		if (!result?.layout)
			throw Error(result?.error || _('Could not save page defaults on the router.'));
		router[page] = result.layout;
		save(page, {});
		status.textContent = _('Page defaults saved on the router.');
	});
	const restore = action(_('Restore defaults'),()=>{
		localStorage.removeItem(keys[page]);
		localStorage.removeItem(keys[page] + '.router-default');
		if (options.restore) options.restore();
		else location.reload();
	});
	return E('div',{class:'fpe-layout-defaults',style:'display:flex;align-items:center;gap:.45rem;flex-wrap:wrap;margin:.6rem 0'},[set,restore,status]);
}

const uiKeys = {
	theme: 'fpe-ui-theme',
	mode: 'fpe-ui-mode',
	layout: 'fpe-ui-layout'
};
let mediaBound = false;

function readStorage(key) {
	try { return localStorage.getItem(key); } catch { return null; }
}
function writeStorage(key, value) {
	try {
		if (value == null) localStorage.removeItem(key);
		else localStorage.setItem(key, value);
	} catch {}
}

function getTheme() {
	const saved = readStorage(uiKeys.theme);
	if (saved === 'light' || saved === 'dark') return saved;
	try {
		return window.matchMedia?.('(prefers-color-scheme: dark)')?.matches ? 'dark' : 'light';
	} catch { return 'light'; }
}
function setTheme(theme) {
	const next = theme === 'dark' ? 'dark' : 'light';
	writeStorage(uiKeys.theme, next);
	applyUiState();
	return next;
}
function getMode() {
	return readStorage(uiKeys.mode) === 'advanced' ? 'advanced' : 'basic';
}
function setMode(mode) {
	const next = mode === 'advanced' ? 'advanced' : 'basic';
	writeStorage(uiKeys.mode, next);
	applyUiState();
	return next;
}
function getLayout() {
	return readStorage(uiKeys.layout) === 'classic' ? 'classic' : 'modern';
}
function setLayout(layout) {
	const next = layout === 'classic' ? 'classic' : 'modern';
	writeStorage(uiKeys.layout, next);
	applyUiState();
	return next;
}

function applyUiState(root) {
	const state = { theme: getTheme(), mode: getMode(), layout: getLayout() };
	const targets = root ? [root] : Array.from(document.querySelectorAll('.fpe-ui'));
	for (const el of targets) {
		if (!el?.setAttribute) continue;
		el.setAttribute('data-fpe-theme', state.theme);
		el.setAttribute('data-fpe-mode', state.mode);
		el.setAttribute('data-fpe-layout', state.layout);
	}
	if (!mediaBound && typeof window !== 'undefined' && window.matchMedia) {
		mediaBound = true;
		try {
			window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
				if (!readStorage(uiKeys.theme)) applyUiState();
			});
		} catch {}
	}
	if (!root && typeof window !== 'undefined' && typeof CustomEvent === 'function') {
		try { window.dispatchEvent(new CustomEvent('fpe-ui-state-change', { detail: state })); } catch {}
	}
	return state;
}

return baseclass.extend({
	load, read, save, rememberSection, defaults,
	getTheme, setTheme, getMode, setMode, getLayout, setLayout, applyUiState
});
