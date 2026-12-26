// SPDX-License-Identifier: Apache-2.0
// End-to-end runtime test for fpe/web/static/luci-shim.js against the real
// unmodified LuCI JS views (liveflows, rules, queues, settings).
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const repoRoot = path.resolve(__dirname, '../..');
const shimSrc = fs.readFileSync(path.join(repoRoot, 'fpe/web/static/luci-shim.js'), 'utf8');
const resourcesRoot = path.join(repoRoot, 'fpe/luci/root/www/luci-static/resources');

class FakeNode {
	constructor(nodeType, tagName = '') {
		this.nodeType = nodeType;
		this.tagName = tagName.toUpperCase();
		this.childNodes = [];
		this.parentNode = null;
		this._attrs = new Map();
		this._listeners = new Map();
		this._text = '';
		this.style = {};
		this.dataset = {};
		this.hidden = false;
		this.disabled = false;
		this.checked = false;
		this.open = false;
		this.value = '';
		this.type = '';
		this.validity = { badInput: false };
		this.classList = {
			_set: () => new Set((this.className || '').split(/\s+/).filter(Boolean)),
			add: (...cls) => {
				const s = this.classList._set();
				cls.forEach(c => s.add(c));
				this.className = Array.from(s).join(' ');
			},
			remove: (...cls) => {
				const s = this.classList._set();
				cls.forEach(c => s.delete(c));
				this.className = Array.from(s).join(' ');
			},
			toggle: (c, force) => {
				const s = this.classList._set();
				const on = force === undefined ? !s.has(c) : Boolean(force);
				if (on) s.add(c); else s.delete(c);
				this.className = Array.from(s).join(' ');
				return on;
			},
			contains: c => this.classList._set().has(c)
		};
	}

	get isConnected() {
		let cur = this;
		while (cur) {
			if (cur._isRoot) return true;
			cur = cur.parentNode;
		}
		return false;
	}

	get className() { return this._attrs.get('class') || ''; }
	set className(v) { this._attrs.set('class', String(v)); }

	get id() { return this._attrs.get('id') || ''; }
	set id(v) { this._attrs.set('id', String(v)); }

	get children() { return this.childNodes.filter(n => n.nodeType === 1); }
	get options() {
		const out = [];
		const walk = n => {
			for (const c of n.childNodes) {
				if (c.tagName === 'OPTION') out.push(c);
				walk(c);
			}
		};
		walk(this);
		return out;
	}

	get textContent() {
		if (this.nodeType === 3) return this._text;
		return this.childNodes.map(c => c.textContent).join('');
	}
	set textContent(v) {
		if (this.nodeType === 3) {
			this._text = String(v ?? '');
			return;
		}
		this.childNodes = [];
		if (v !== '' && v != null) {
			const t = new FakeNode(3);
			t._text = String(v);
			t.parentNode = this;
			this.childNodes.push(t);
		}
	}

	setAttribute(k, v) {
		const val = String(v);
		this._attrs.set(k, val);
		if (k === 'class') this.className = val;
		else if (k === 'id') this.id = val;
		else if (k === 'value') this.value = val;
		else if (k === 'type') this.type = val;
		else if (k.startsWith('data-')) {
			const camel = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
			this.dataset[camel] = val;
		}
	}
	getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
	removeAttribute(k) { this._attrs.delete(k); }
	hasAttribute(k) { return this._attrs.has(k); }

	appendChild(child) {
		if (child.parentNode) child.remove();
		child.parentNode = this;
		this.childNodes.push(child);
		return child;
	}
	prepend(...items) {
		const first = this.childNodes[0] || null;
		for (const item of items) {
			if (item instanceof FakeNode) this.insertBefore(item, first);
			else if (item != null) {
				const t = new FakeNode(3);
				t._text = String(item);
				this.insertBefore(t, first);
			}
		}
	}
	get rows() { return this.children.filter(c => c.tagName === 'TR'); }
	append(...items) {
		for (const item of items) {
			if (item instanceof FakeNode) this.appendChild(item);
			else if (item != null) {
				const t = new FakeNode(3);
				t._text = String(item);
				this.appendChild(t);
			}
		}
	}
	insertBefore(child, ref) {
		if (!ref) return this.appendChild(child);
		const idx = this.childNodes.indexOf(ref);
		if (idx < 0) return this.appendChild(child);
		if (child.parentNode) child.remove();
		child.parentNode = this;
		this.childNodes.splice(idx, 0, child);
		return child;
	}
	remove() {
		if (!this.parentNode) return;
		const i = this.parentNode.childNodes.indexOf(this);
		if (i >= 0) this.parentNode.childNodes.splice(i, 1);
		this.parentNode = null;
	}
	replaceChildren(...items) {
		for (const c of this.childNodes) c.parentNode = null;
		this.childNodes = [];
		this.append(...items);
	}
	addEventListener(type, fn) {
		if (!this._listeners.has(type)) this._listeners.set(type, []);
		this._listeners.get(type).push(fn);
	}
	removeEventListener(type, fn) {
		const list = this._listeners.get(type);
		if (!list) return;
		const i = list.indexOf(fn);
		if (i >= 0) list.splice(i, 1);
	}
	dispatchEvent(ev) {
		ev.target = ev.target || this;
		ev.currentTarget = this;
		const list = this._listeners.get(ev.type) || [];
		for (const fn of [...list]) fn.call(this, ev);
		return true;
	}
	click() {
		return this.dispatchEvent({ type: 'click', preventDefault() {}, stopPropagation() {} });
	}
	focus() {}
	checkValidity() { return true; }
	reportValidity() { return true; }
	closest(sel) {
		let cur = this;
		while (cur) {
			if (matchesSelector(cur, sel)) return cur;
			cur = cur.parentNode;
		}
		return null;
	}
	querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
	querySelectorAll(sel) {
		const out = [];
		const walk = n => {
			for (const c of n.childNodes) {
				if (c.nodeType === 1) {
					if (matchesSelector(c, sel)) out.push(c);
					walk(c);
				}
			}
		};
		walk(this);
		return out;
	}
}

function matchesSelector(node, sel) {
	if (!node || node.nodeType !== 1) return false;
	for (const part of sel.split(',').map(s => s.trim())) {
		const tokens = part.split(/\s+/);
		const last = tokens[tokens.length - 1];
		if (last.startsWith('#') && node.id === last.slice(1)) return true;
		if (last.startsWith('.') && node.classList.contains(last.slice(1))) return true;
		if (last.includes(':checked')) {
			const base = last.replace(':checked', '');
			if ((!base || node.tagName === base.toUpperCase()) && node.checked) return true;
		}
		const attrMatch = /^\[([a-zA-Z0-9_-]+)(?:=["']?([^"'\]]*)["']?)?\]$/.exec(last);
		if (attrMatch) {
			const val = node.getAttribute(attrMatch[1]);
			if (val != null && (attrMatch[2] === undefined || val === attrMatch[2])) return true;
		}
		if (/^[a-zA-Z0-9]+$/.test(last) && node.tagName === last.toUpperCase()) return true;
	}
	return false;
}

function mockRPC(object, method) {
	if (object === 'network.interface.lan' && method === 'status') {
		return { 'ipv4-address': [{ address: '192.0.2.1', mask: 24 }], 'ipv6-address': [] };
	}
	if (object === 'luci-rpc' && method === 'getHostHints') {
		return { '00:11:22:33:44:55': { name: 'workstation', ipaddrs: ['192.0.2.42'] } };
	}
	if (object !== 'luci.fpe') return { error: 'Unknown object' };
	switch (method) {
		case 'flows':
			return {
				source: 'native',
				state: 'ready',
				page: {
					version: 1,
					instance: '0123456789abcdef0123456789abcdef',
					device: 'br-lan',
					capture_side: 'lan',
					cursor: null,
					flows: [{
						id: '0:1', worker: 0,
						source_ip: '192.0.2.42', destination_ip: '198.51.100.10',
						source_port: 51234, destination_port: 443,
						ip_protocol: 6, ip_family: 4, vlan: null,
						first_seen_us: 1000000, last_seen_us: 2000000,
						forward_payload_bytes: 1200, reverse_payload_bytes: 3400,
						forward_packets: 10, reverse_packets: 12,
						forward_dscp: 46, reverse_dscp: 46,
						inspection_complete: true, classification: 'detected',
						application: 'Zoom', category: 'VoIP', protocol: 'TLS', hostname: 'zoom.test'
					}]
				}
			};
		case 'policy': {
			const pol = JSON.stringify({
				version: 2,
				rules: [{
					name: 'Voice', priority: 10, dscp: 46, match: 'all',
					when: [{ path: '/category', op: 'ieq', value: 'VoIP' }]
				}]
			});
			return { policy: pol, revision: pol };
		}
	case 'queue_stats': {
			mockRPC._qCalls = (mockRPC._qCalls || 0) + 1;
			const step = mockRPC._qCalls;
			const delta = (step - 1) * 250000;
			return {
				sampled: 1000 + step * 2,
				queues: [{
					device: 'eth0', ifindex: 2, kind: 'cake', handle: '8001:', parent: 'root',
					mode: 'diffserv4', ingress_from: [], bytes: 102400 + delta, packets: 200 + (step - 1) * 200, drops: 1, backlog: 0,
					tins: [
						{ sent_bytes: 1000, sent_packets: 10, drops: 0, ecn_mark: 0, backlog_bytes: 0, avg_delay_us: 100, peak_delay_us: 200, base_delay_us: 50, target_us: 5000, threshold_rate: 1000000 },
						{ sent_bytes: 50000 + delta, sent_packets: 100 + (step - 1) * 200, drops: 1, ecn_mark: 0, backlog_bytes: 0, avg_delay_us: 300, peak_delay_us: 600, base_delay_us: 50, target_us: 5000, threshold_rate: 5000000 },
						{ sent_bytes: 30000, sent_packets: 50, drops: 0, ecn_mark: 0, backlog_bytes: 0, avg_delay_us: 200, peak_delay_us: 400, base_delay_us: 50, target_us: 5000, threshold_rate: 3000000 },
						{ sent_bytes: 21400, sent_packets: 40, drops: 0, ecn_mark: 0, backlog_bytes: 0, avg_delay_us: 80, peak_delay_us: 120, base_delay_us: 50, target_us: 5000, threshold_rate: 2000000 }
					]
				}],
				cake_mq: [], other_qdiscs: ['fq_codel', 'mq'], topology_partial: false, queues_truncated: false
			};
		}
	case 'settings':
			return {
				config: { fpe: { enabled: '1', wan: '', wan_hint: '', zone: '0', flow_limit: '8192', mark_ttl: '300', retention: '1', retention_seconds: '15', backend: 'tc-bpf' } },
				state: {
					fpe: {
						standalone: true,
						installed: true, running: true, boot: false, limits: true, tc_interfaces: false,
						runtime: {
							standalone: true,
							configured: {
								dpi_source: 'native', native_capture: 'br-lan', native_capture_side: 'lan',
								native_conntrack_mode: 'standard', early_marking: '0', strict_wash: '0', dscp_mirror: '0',
								native_workers: '4', native_ring_blocks: '64', native_ring_retire_ms: '4',
								native_worker_cpus: '', native_writer_cpus: '', native_flow_query: '1',
								native_evidence: '0', native_recent_flows: '0', native_recent_ttl: '300', live_source: 'native'
							},
							supported: false, single: true, parallel: true, evidence_supported: false,
							backend: 'tc-bpf', profile: '', running_source: 'native',
							conntrack_timestamp_state: 'disabled', conntrack_acct_state: 'disabled',
							timestamp_supported: false, socket: '/run/fpe-native/flows.sock', legacy_config: []
						}
					}
				},
				policy: { external: false, available: true, path: '/etc/fpe/policy.json' },
				readiness: {
					flow_offloading: false,
					flow_offloading_hw: false,
					cake_checked: true,
					cake_present: true,
					cake_wash: true,
					cake_wash_devices: ['ifb4eth0']
				}
			};
		case 'metrics':
			return { available: true, status: { active: 1, limit: 8192, peak: 5, expired: 0, capacity_skips: 0, conntrack_misses: 0, conntrack_errors: 0, write_errors: 0 } };
		case 'layout_defaults':
			return { pages: {} };
		case 'versions':
			return { versions: { fpe: '0.2.2', 'fpe-web': '0.2.2' }, sources: { fpe: 'standalone', 'fpe-web': 'standalone' } };
		case 'vendors':
			return { prefixes: { '001122': 'Example Corp' } };
		case 'evidence_status':
			return { state: 'idle', supported: false, configured_enabled: false, running: false, effective_enabled: false, active_capable: false, confirmed_stopped: false, legacy: { state: 'idle' } };
		case 'performance_status':
			return { status: 'idle', available: false };
		default:
			return { error: 'Unhandled mock method: ' + method };
	}
}

async function testRoute(pathname, expectedHeading, mockOverride = null) {
	const errors = [];
	const rpcCalls = [];
	const timers = [];
	const rafQueue = [];

	const docBody = new FakeNode(1, 'body');
	docBody._isRoot = true;
	const nav = new FakeNode(1, 'nav');
	nav.className = 'fpe-shell-nav';
	for (const [href, route] of [['/', 'liveflows'], ['/rules', 'rules'], ['/queues', 'queues'], ['/settings', 'settings']]) {
		const a = new FakeNode(1, 'a');
		a.setAttribute('href', href);
		a.setAttribute('data-route', route);
		nav.appendChild(a);
	}
	const notices = new FakeNode(1, 'div');
	notices.id = 'fpe-notifications';
	const main = new FakeNode(1, 'main');
	main.id = 'maincontent';
	docBody.append(nav, notices, main);

	const storage = new Map();
	const docListeners = new Map();
	const document = {
		readyState: 'complete',
		hidden: false,
		body: docBody,
		documentElement: docBody,
		createElement: tag => new FakeNode(1, tag),
		createElementNS: (ns, tag) => new FakeNode(1, tag),
		createTextNode: txt => { const n = new FakeNode(3); n._text = String(txt); return n; },
		getElementById: id => docBody.querySelector('#' + id),
		querySelector: sel => docBody.querySelector(sel),
		querySelectorAll: sel => docBody.querySelectorAll(sel),
		addEventListener: (t, fn) => {
			if (!docListeners.has(t)) docListeners.set(t, []);
			docListeners.get(t).push(fn);
		},
		removeEventListener: () => {}
	};

	const winListeners = new Map();
	const baseOrigin = 'http' + '://127.0.0.1:8080';
	const sandbox = {
		Node: FakeNode,
		HTMLElement: FakeNode,
		document,
		location: { pathname, search: '', hash: '', href: baseOrigin + pathname },
		history: { replaceState() {}, pushState() {} },
		localStorage: {
			getItem: k => storage.has(k) ? storage.get(k) : null,
			setItem: (k, v) => storage.set(k, String(v)),
			removeItem: k => storage.delete(k)
		},
		sessionStorage: {
			_m: new Map(),
			getItem(k) { return this._m.has(k) ? this._m.get(k) : null; },
			setItem(k, v) { this._m.set(k, String(v)); },
			removeItem(k) { this._m.delete(k); }
		},
		navigator: { clipboard: { writeText: async () => {} } },
		performance: { now: () => Date.now() },
		URL,
		URLSearchParams,
		Blob: class Blob { constructor(parts, opts) { this.parts = parts; this.opts = opts; } },
		structuredClone: v => JSON.parse(JSON.stringify(v)),
		crypto: { getRandomValues: arr => arr.fill(1) },
		Event: class Event { constructor(type) { this.type = type; } },
		CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
		requestAnimationFrame: fn => { rafQueue.push(fn); return rafQueue.length; },
		cancelAnimationFrame: () => {},
		getComputedStyle: () => ({ direction: 'ltr' }),
		setTimeout: (fn, ms) => { const id = setTimeout(fn, Math.min(ms || 0, 5)); timers.push(id); return id; },
		clearTimeout: id => clearTimeout(id),
		setInterval: () => { const id = timers.length + 1; timers.push(id); return id; },
		clearInterval: () => {},
		addEventListener: (t, fn) => {
			if (!winListeners.has(t)) winListeners.set(t, []);
			winListeners.get(t).push(fn);
		},
		removeEventListener: () => {},
		dispatchEvent: ev => {
			for (const fn of (winListeners.get(ev.type) || [])) fn(ev);
			return true;
		},
		console: {
			log: () => {},
			warn: () => {},
			error: (...args) => errors.push(args.map(a => a && a.stack ? a.stack : String(a)).join(' '))
		},
		fetch: async (url, opts = {}) => {
			if (url === '/api/rpc') {
				assert.strictEqual(opts.method, 'POST', 'RPC must use POST');
				assert.strictEqual(opts.headers?.['X-FPE-RPC'], '1', 'RPC must send X-FPE-RPC: 1');
				const payload = JSON.parse(opts.body);
				rpcCalls.push(`${payload.object}:${payload.method}`);
				const res = (mockOverride && mockOverride(payload.object, payload.method)) || mockRPC(payload.object, payload.method);
				return { ok: true, status: 200, json: async () => res, text: async () => JSON.stringify(res) };
			}
			if (url.startsWith('/luci-static/resources/')) {
				const rel = url.slice('/luci-static/resources/'.length).split('?')[0];
				const full = path.join(resourcesRoot, rel);
				const text = fs.readFileSync(full, 'utf8');
				return { ok: true, status: 200, text: async () => text };
			}
			return { ok: false, status: 404, statusText: 'Not Found', text: async () => 'Not Found' };
		}
	};
	sandbox.window = sandbox;
	sandbox.self = sandbox;
	sandbox.globalThis = sandbox;

	vm.runInNewContext(shimSrc, sandbox, { filename: 'luci-shim.js' });

	// Drain async boot(), RPC promises, and queued rAF callbacks
	for (let i = 0; i < 15; i++) {
		await new Promise(r => setImmediate(r));
		while (rafQueue.length) {
			const fn = rafQueue.shift();
			fn();
		}
	}
	await new Promise(r => setTimeout(r, 25));
	for (const id of timers) clearTimeout(id);

	assert.strictEqual(errors.length, 0, `${pathname}: console errors detected:\n${errors.join('\n')}`);
	const renderedText = main.textContent;
	assert(!renderedText.includes('Unable to load FPE view'), `${pathname}: failed to render view:\n${renderedText}`);
	assert(renderedText.includes(expectedHeading), `${pathname}: expected heading "${expectedHeading}", got:\n${renderedText.slice(0, 300)}`);
	const navEl = main.querySelector('.fpe-nav');
	const navHrefs = navEl ? navEl.querySelectorAll('a').map(a => a.getAttribute('href')) : [];
	for (const href of navHrefs) {
		assert(href && !href.startsWith('/admin/'), `${pathname}: unmapped LuCI nav href "${href}"`);
	}
	return { rpcCalls, renderedText, navHrefs, main, sessionStorage: sandbox.sessionStorage };
}

async function main() {
	const live = await testRoute('/', 'Live Flows');
	assert(live.rpcCalls.includes('luci.fpe:flows'), 'Live Flows must call luci.fpe:flows');
	assert(live.navHrefs.includes('/queues'), 'Live Flows nav must link Queues to /queues');
	assert(live.renderedText.includes('Web interface'), 'Standalone fpe-web must show Web interface version label');
	assert(!live.renderedText.includes('LuCI interface Unavailable'), 'Standalone fpe-web must not show LuCI interface Unavailable');
	assert(live.renderedText.includes('CAKE DSCP wash is enabled'), 'Live Flows must surface CAKE wash readiness banner');

	const rules = await testRoute('/rules', 'Rules');
	assert(rules.rpcCalls.includes('luci.fpe:policy'), 'Rules must call luci.fpe:policy');
	assert(rules.renderedText.includes('Voice'), 'Rules must render mocked Voice rule');
	assert(rules.renderedText.includes('Quick templates:'), 'Rules must render Quick Rule Templates');
	assert(rules.navHrefs.includes('/queues'), 'Rules nav must link Queues to /queues');

	mockRPC._qCalls = 0;
	const queues = await testRoute('/queues', 'Queue Statistics');
	assert(queues.rpcCalls.filter(c => c === 'luci.fpe:queue_stats').length >= 2, 'Queues must auto-sample live rate without clicking Refresh');
	assert(queues.renderedText.includes('eth0'), 'Queues must render mocked eth0 CAKE card');
	assert(queues.renderedText.includes('Mbit/s'), 'Queues must default to Live rate mode');
	assert(!queues.renderedText.includes('% share'), 'Queues Live rate mode must not switch to % share');
	assert(!queues.renderedText.includes('Other qdiscs detected'), 'Queues must hide extra qdisc clutter until Extra details is enabled');
	assert(!queues.renderedText.includes('ECN 0'), 'Queues must hide Drops/ECN badges until Extra details is enabled');
	const shareBtn = queues.main.querySelector('[data-queue-mode="share"]');
	assert(shareBtn, 'Queues must provide Total share mode toggle');
	shareBtn.click();
	assert(queues.main.textContent.includes('% share'), 'Switching to Total share must immediately render % share');
	assert(!queues.main.textContent.includes('Mbit/s · '), 'Total share mode must not show Mbit/s · pps rate');
	const detailsCheck = queues.main.querySelector('[data-queue-details-toggle="1"]');
	assert(detailsCheck, 'Queues must provide Extra details toggle');
	detailsCheck.checked = true;
	detailsCheck.dispatchEvent({ type: 'change' });
	assert(queues.main.textContent.includes('ECN 0'), 'Enabling Extra details must show Drops/ECN badges');
	assert(queues.main.textContent.includes('Other qdiscs detected'), 'Enabling Extra details must show other qdiscs notice');

	const settings = await testRoute('/settings', 'FPE Settings');
	assert(settings.rpcCalls.includes('luci.fpe:settings'), 'Settings must call luci.fpe:settings');
	assert(settings.renderedText.includes('CAKE DSCP wash is active on ifb4eth0'), 'Settings must render System Readiness banner');
	assert(settings.renderedText.includes('Standalone Linux mode (read-only engine settings)'), 'Standalone fpe-web must label Settings read-only');
	assert(!settings.renderedText.includes('Hardware Performance Profile'), 'Standalone fpe-web must not show UCI Hardware Performance Profile write cards');
	assert(settings.renderedText.includes('FPE DPI runtime (read-only)'), 'Standalone fpe-web must expose read-only FPE DPI runtime panel');
	assert.strictEqual(settings.main.querySelector('.fpe-classic-only .fpe-settings-services'), null,
		'Standalone fpe-web must not render Classic OpenWrt service controls');

	// Standalone stopped-daemon Live Flows onboarding banner (#333)
	const liveStopped = await testRoute('/', 'Live Flows', (obj, method) => {
		if (obj === 'luci.fpe' && method === 'settings') {
			const s = mockRPC(obj, method);
			s.state.fpe.running = false;
			return s;
		}
		return null;
	});
	assert(liveStopped.renderedText.includes('systemctl start fped.service'),
		'Stopped standalone Live Flows must guide user to systemctl start fped.service');
	assert(!liveStopped.renderedText.includes('Finish FPE setup') &&
		!liveStopped.renderedText.includes('Enable & Start FPE') &&
		!liveStopped.renderedText.includes('Start FPE'),
		'Stopped standalone Live Flows must not show OpenWrt procd setup/start controls');

	// Live Rule Review crash regression (#333) and workspace nested negate normalization (#333)
	await testReviewAndNestedNegate();

	// Verify OpenWrt Hardware Performance Profile staging, policy neutrality, CPU mismatch gate, and single atomic RPC
	await testOpenWrtHardwarePreset();

	console.log('fpe-web luci-shim.js runtime harness passed across all 4 views (liveflows, rules, queues, settings), review.js, nested negate, and OpenWrt preset staging.');
}

async function testReviewAndNestedNegate() {
	const loadMod = (rel, deps, extraGlobals = {}) => {
		const src = fs.readFileSync(path.join(resourcesRoot, rel), 'utf8');
		const reqs = [];
		const body = src.replace(/'require\s+([^']+)'\s*;/g, (_, spec) => {
			const parts = spec.trim().split(/\s+as\s+/);
			const mod = parts[0].trim();
			const alias = (parts[1] || mod.split('.').pop()).trim();
			reqs.push({ mod, alias });
			return '';
		});
		const E = (tag, attrs, children) => {
			if (attrs != null && (typeof attrs !== 'object' || attrs instanceof FakeNode || Array.isArray(attrs))) {
				children = attrs;
				attrs = null;
			}
			const el = new FakeNode(1, tag);
			if (attrs) {
				for (const [k, v] of Object.entries(attrs)) {
					if (v == null || v === false) continue;
					if (typeof v === 'function') el.addEventListener(k, v);
					else if (k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'open') el[k] = Boolean(v);
					else el.setAttribute(k, String(v));
				}
			}
			const add = c => {
				if (c == null || c === false) return;
				if (Array.isArray(c)) c.forEach(add);
				else if (c instanceof FakeNode) el.appendChild(c);
				else el.append(String(c));
			};
			add(children);
			return el;
		};
		const fn = vm.runInNewContext(`(function(${reqs.map(r => r.alias).join(',')}, E, L, _) {\n${body}\n})`, {
			Object, Array, Number, Boolean, Math, JSON, Date, Promise, Error, RegExp, Map, Set, TextEncoder, Uint8Array,
			console, structuredClone: v => JSON.parse(JSON.stringify(v)),
			document: { createTextNode: t => { const n = new FakeNode(3); n._text = String(t); return n; }, visibilityState: 'visible', addEventListener() {}, removeEventListener() {} },
			window: { addEventListener() {}, removeEventListener() {}, location: { assign() {} } },
			requestAnimationFrame: fn => fn(),
			setTimeout, clearTimeout,
			...extraGlobals
		});
		return fn(...reqs.map(r => deps[r.mod]), E, { resource: (...p) => '/' + p.join('/'), url: (...p) => '/' + p.join('/') }, s => s);
	};

	const policyMod = loadMod('fpe/policy.js', { baseclass: { extend: v => v } });
	const flowrulesMod = loadMod('fpe/flowrules.js', { baseclass: { extend: v => v }, 'fpe.policy': policyMod });
	const testRule = { name: 'Voice', priority: 10, dscp: 46, match: 'all', when: [{ path: '/category', op: 'ieq', value: 'VoIP' }] };
	const sampleFlow = { digest: 'd1', classification: 'detected', category: 'VoIP', app_name: 'Zoom', device: '02:00:00:00:00:01', stored_dscp: 46 };
	const reviewMod = loadMod('fpe/review.js', {
		baseclass: { extend: v => v },
		poll: { add() {} },
		'fpe.provider': {
			reviewFlows: async () => ({ agent_connected: true, offset: 0, total: 1, truncated: false, flows: [sampleFlow] }),
			decision: () => ({ winner: 'Voice', action: 'would_mark', dscp: 46 })
		},
		'fpe.flowrules': flowrulesMod,
		'fpe.preferences': { read: () => ({}), save() {}, defaults: () => new FakeNode(1, 'div') }
	});
	const sampled = [];
	const rv = reviewMod.create((f, m) => sampled.push({ f, m }), node => node.path);
	const rootWrap = new FakeNode(1, 'div');
	rootWrap._isRoot = true;
	rootWrap.appendChild(rv.panel);
	rv.open('Voice', [testRule], false);
	await new Promise(r => setImmediate(r));
	await new Promise(r => setImmediate(r));
	const statusText = rv.panel.querySelector('[role="status"]').textContent;
	assert.strictEqual(statusText, 'Retained flows 1–1 of 1 · 1 full, 0 partial on this page.',
		`review.js must render cleanly without ReferenceError, got: ${statusText}`);
	assert.strictEqual(sampled.length, 1, 'review.js must auto-sample first full match');

	// Verify workspace.js recursively normalizes nested { negate, ...c } -> join when editing a rule
	const nestedPolicy = [{
		name: 'NestedNeg', priority: 10, dscp: 26, match: 'all',
		when: [{
			negate: true,
			group: [{ path: '/category', op: 'ieq', value: 'Ads', negate: true }]
		}]
	}];
	const wsRules = await testRoute('/rules', 'Rules', (obj, method) => {
		if (obj === 'luci.fpe' && method === 'policy') {
			const pol = JSON.stringify({ version: 2, rules: nestedPolicy });
			return { policy: pol, revision: pol };
		}
		return null;
	});
	assert(wsRules.renderedText.includes('NestedNeg'), 'Rules must render NestedNeg');
	const editBtn = wsRules.main.querySelectorAll('button').find(b => b.textContent === 'Edit');
	assert(editBtn, 'Rules must render Edit button for NestedNeg');
	editBtn.click();
	const connectors = wsRules.main.querySelectorAll('select').filter(s => (s.getAttribute('aria-label') || '').startsWith('Connector for '));
	assert.strictEqual(connectors.length, 2, 'Expected 2 condition connectors (outer group + nested leaf)');
	for (const sel of connectors) {
		assert.strictEqual(sel.value, 'not', `Expected connector value 'not' for ${sel.getAttribute('aria-label')}, got '${sel.value}'`);
	}
	const rawDraft = wsRules.sessionStorage.getItem('fpe-rules-draft');
	assert(rawDraft, 'Editing rule must persist draft in sessionStorage');
	assert(!rawDraft.includes('"negate"'), `Persisted draft must not contain negate keys: ${rawDraft}`);
	const parsedDraft = JSON.parse(rawDraft);
	assert.strictEqual(parsedDraft.conditions[0].join, 'not', 'Outer group must normalize negate -> join: "not"');
	assert.strictEqual(parsedDraft.conditions[0].group[0].join, 'not', 'Nested child must normalize negate -> join: "not"');
}

async function testOpenWrtHardwarePreset() {
	const writes = [];
	const notes = [];
	const loadMod = (rel, deps) => {
		const src = fs.readFileSync(path.join(resourcesRoot, rel), 'utf8');
		const reqs = [];
		const body = src.replace(/'require\s+([^']+)'\s*;/g, (_, spec) => {
			const parts = spec.trim().split(/\s+as\s+/);
			const mod = parts[0].trim();
			const alias = (parts[1] || mod.split('.').pop()).trim();
			reqs.push({ mod, alias });
			return '';
		});
		const fn = vm.runInNewContext(`String.prototype.format = function(...args){let i=0;return this.replace(/%[ds]/g,()=>String(args[i++]));};\n(function(${reqs.map(r => r.alias).join(',')}, E, L, _) {\n${body}\n})`, {
			Object, Array, Number, Boolean, Math, JSON, Date, Promise, Error, RegExp, Map, Set,
			console, document: { querySelectorAll: () => [], hidden: false, addEventListener() {}, removeEventListener() {} },
			window: { addEventListener() {}, removeEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }) },
			localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
			CustomEvent: class CustomEvent { constructor(t, i) { this.type = t; this.detail = i?.detail; } },
			setTimeout, clearTimeout
		});
		const E = (tag, attrs, children) => {
			if (attrs != null && (typeof attrs !== 'object' || attrs instanceof FakeNode || Array.isArray(attrs))) {
				children = attrs;
				attrs = null;
			}
			const el = new FakeNode(1, tag);
			if (attrs) {
				for (const [k, v] of Object.entries(attrs)) {
					if (v == null || v === false) continue;
					if (typeof v === 'function') el.addEventListener(k, v);
					else if (k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'open') el[k] = Boolean(v);
					else el.setAttribute(k, String(v));
				}
			}
			const add = c => {
				if (c == null || c === false) return;
				if (Array.isArray(c)) c.forEach(add);
				else if (c instanceof FakeNode) el.appendChild(c);
				else el.append(String(c));
			};
			add(children);
			return el;
		};
		const L = { resource: (...p) => '/' + p.join('/'), url: (...p) => '/' + p.join('/') };
		if (!String.prototype.format) {
			String.prototype.format = function (...args) {
				let i = 0;
				return this.replace(/%[ds]/g, () => String(args[i++]));
			};
		}
		return fn(...reqs.map(r => deps[r.mod]), E, L, s => s);
	};

	let failNext = false;
	let running = false;
	const settingsData = () => ({
		config: { fpe: { enabled: '1', wan: 'eth1', zone: '0', flow_limit: '8192', mark_ttl: '300', retention: '0', retention_seconds: '45' } },
		state: { fpe: {
			standalone: false, installed: true, running, boot: false, limits: true, tc_interfaces: false,
			runtime: {
				standalone: false, supported: true, single: true, parallel: true, evidence_supported: true,
				backend: 'tc-bpf', running_source: running ? 'native' : 'stopped', timestamp_supported: true,
				conntrack_timestamp_state: 'enabled', conntrack_acct_state: 'enabled',
				configured: {
					dpi_source: 'native', native_capture: 'br-lan', native_capture_side: 'lan',
					native_conntrack_mode: 'standard', early_marking: '0', strict_wash: '1', dscp_mirror: '0',
					native_workers: '2', native_ring_blocks: '32', native_ring_retire_ms: '6',
					native_worker_cpus: '1;2', native_writer_cpus: '0',
					native_flow_query: '1', native_evidence: '0', native_recent_flows: '0', native_recent_ttl: '300'
				},
				effective: running ? { effective_workers: 2, configured_workers: 2, ring_blocks: 32, ring_retire_ms: 6, conntrack_effective_mode: 'standard', marking_mode: 'stock', btf_vmlinux: true, btf_nf_conntrack: true, kallsyms_available: true, writer: { effective_cpus: '0' }, owners: [{ worker: 0, effective_cpus: '1' }, { worker: 1, effective_cpus: '2' }] } : null,
				marking: running ? { mode: 'stock', strict_wash: true, dscp_mirror: false, early_rules: 0, early_reason: 'disabled' } : null,
				capture_interfaces: { defaultDevice: 'br-lan', options: { lan: [{ name: 'br-lan', present: true }] } }
			}
		} },
		policy: { path: '/etc/fpe/policy.json', available: true },
		readiness: {}
	});
	const view = loadMod('view/fpe/settings.js', {
		view: { extend: o => o },
		rpc: { declare: ({ method }) => async (component, values) => {
			if (method === 'settings') return settingsData();
			if (method === 'metrics') return { available: false };
			if (method === 'save_settings') {
				writes.push({ component, values });
				if (failNext) return { error: 'rolled back', rolled_back: true, saved: false, applied: false, running: true };
				return { ok: true, saved: true, applied: running, running };
			}
		} },
		poll: { add() {} },
		ui: { addNotification: (_t, body, kind) => notes.push({ text: body?.textContent || '', kind }) },
		'fpe.workspace': { navigation: () => new FakeNode(1, 'nav'), ruleUrl: () => '/rules' },
		'fpe.preferences': { defaults: () => new FakeNode(1, 'div'), rememberSection: (_p, _i, el) => el, getMode: () => 'basic', getTheme: () => 'light', getLayout: () => 'modern', applyUiState() {} },
		'fpe.performance': { panel: () => new FakeNode(1, 'div') }
	});
	const root = view.render(settingsData());
	const review = root.querySelector('[data-fpe-preset="multigig"]');
	assert(review, 'OpenWrt Settings must render Review changes button for multigig preset');
	review.click();
	const stage = root.querySelector('.fpe-preset-stage');
	assert(stage && !stage.hidden, 'Clicking Review changes must open staging diff panel');
	assert(stage.textContent.includes('Incompatible worker CPU pinning detected'), 'Staging panel must warn about incompatible worker CPUs');
	const confirmCheck = stage.querySelector('input');
	const applyBtn = stage.querySelectorAll('button').find(b => b.textContent === 'Apply staged profile');
	assert(applyBtn && applyBtn.disabled, 'Apply staged profile must stay disabled until incompatible CPU clearing is confirmed');
	confirmCheck.checked = true;
	confirmCheck.dispatchEvent({ type: 'change' });
	assert(!applyBtn.disabled, 'Apply staged profile must enable after confirming CPU pinning clear');
	applyBtn.click();
	await new Promise(r => setImmediate(r));
	await new Promise(r => setImmediate(r));
	assert.strictEqual(writes.length, 1, 'Preset apply must send exactly ONE RPC');
	assert.strictEqual(writes[0].component, 'hardware-preset');
	assert.strictEqual(writes[0].values.strict_wash, undefined);
	assert.strictEqual(writes[0].values.dscp_mirror, undefined);
	assert.strictEqual(writes[0].values.retention, undefined);
	assert.strictEqual(writes[0].values.native_recent_flows, undefined);
	assert.strictEqual(writes[0].values.native_worker_cpus, '');
	assert.strictEqual(writes[0].values.flow_limit, '32768');
	assert(notes[0].text.includes('FPE is stopped'), 'Stopped-service save must report honest stopped status');

	// Verify rollback keeps stage open and emits error notification
	writes.length = 0; notes.length = 0; running = true; failNext = true;
	const root2 = view.render(settingsData());
	root2.querySelector('[data-fpe-preset="compact"]').click();
	const stage2 = root2.querySelector('.fpe-preset-stage');
	const cb2 = stage2.querySelector('input');
	cb2.checked = true;
	cb2.dispatchEvent({ type: 'change' });
	stage2.querySelectorAll('button').find(b => b.textContent === 'Apply staged profile').click();
	await new Promise(r => setImmediate(r));
	assert.strictEqual(writes.length, 1);
	assert.strictEqual(notes[0].kind, 'error');
	assert(!stage2.hidden, 'Failed/rolled-back preset apply must keep stage open');
}

main().catch(err => {
	console.error(err);
	process.exit(1);
});
