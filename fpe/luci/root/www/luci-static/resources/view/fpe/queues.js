// SPDX-License-Identifier: Apache-2.0
'use strict';
'require view';
'require rpc';
'require fpe.cake as cake';
'require fpe.workspace as workspace';
'require fpe.preferences as preferences';

const snapshot = rpc.declare({ object: 'luci.fpe', method: 'queue_stats' });
const counters = ['sent_bytes', 'sent_packets', 'drops', 'ecn_mark'];

function compatible(previous, next, keys) {
	return previous && keys.every(key => previous[key] == null && next[key] == null ||
		Number.isSafeInteger(previous[key]) && Number.isSafeInteger(next[key]) && next[key] >= previous[key]);
}

function rate(previous, next, key, elapsed) {
	return previous && Number.isSafeInteger(previous[key]) && Number.isSafeInteger(next[key]) ?
		(next[key] - previous[key]) / elapsed : null;
}

function identity(q) {
	return JSON.stringify([q.device, q.ifindex, q.handle, q.parent, q.kind, q.mode, q.tins.length]);
}

function cells(kind, values) {
	return E('tr', {}, values.map(value => E(kind, {}, value)));
}

function fmt(value, unit, decimals = 0) {
	if (!Number.isFinite(value)) return '—';
	const text = decimals === 0 ? Math.round(value).toLocaleString() : value.toFixed(decimals);
	return text + (unit ? ' ' + unit : '');
}
function fmtHandle(handle) {
	return handle ? String(handle).replace(/:$/, '') : '—';
}

function fmtBytes(n) {
	if (!Number.isFinite(n) || n < 0) return '—';
	if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GiB';
	if (n >= 1048576) return (n / 1048576).toFixed(2) + ' MiB';
	if (n >= 1024) return (n / 1024).toFixed(1) + ' KiB';
	return n + ' B';
}

function tinStyle(mode, index) {
	if (mode === 'diffserv3') {
		return ([
			{ pill: 'fpe-pill-bulk', bar: 'fpe-tin-bar-bulk', short: _('Bulk') },
			{ pill: 'fpe-pill-best-effort', bar: 'fpe-tin-bar-best-effort', short: _('Best Effort') },
			{ pill: 'fpe-pill-voice', bar: 'fpe-tin-bar-voice', short: _('Voice') }
		])[index] || { pill: 'fpe-pill-best-effort', bar: 'fpe-tin-bar-best-effort', short: cake.tinLabel(mode, index) };
	}
	if (mode === 'diffserv4') {
		return ([
			{ pill: 'fpe-pill-bulk', bar: 'fpe-tin-bar-bulk', short: _('Bulk') },
			{ pill: 'fpe-pill-best-effort', bar: 'fpe-tin-bar-best-effort', short: _('Best Effort') },
			{ pill: 'fpe-pill-video', bar: 'fpe-tin-bar-video', short: _('Video') },
			{ pill: 'fpe-pill-voice', bar: 'fpe-tin-bar-voice', short: _('Voice') }
		])[index] || { pill: 'fpe-pill-best-effort', bar: 'fpe-tin-bar-best-effort', short: cake.tinLabel(mode, index) };
	}
	if (index === 0) return { pill: 'fpe-pill-bulk', bar: 'fpe-tin-bar-bulk', short: cake.tinLabel(mode, index) };
	if (index >= 6) return { pill: 'fpe-pill-voice', bar: 'fpe-tin-bar-voice', short: cake.tinLabel(mode, index) };
	if (index >= 3) return { pill: 'fpe-pill-video', bar: 'fpe-tin-bar-video', short: cake.tinLabel(mode, index) };
	return { pill: 'fpe-pill-best-effort', bar: 'fpe-tin-bar-best-effort', short: cake.tinLabel(mode, index) };
}

function renderQueueCard(q, old, elapsed) {
	const valid = q.ifindex && elapsed > 0 && elapsed <= 60 && compatible(old, q, ['bytes', 'packets', 'drops']) &&
		q.tins.every((tin, i) => compatible(old.tins[i], tin, counters));
	const direction = q.ingress_from.length ? _('Ingress redirect from %s').format(q.ingress_from.join(', ')) :
		_('Device egress');
	const ms = value => value == null ? null : value / 1000;
	const tinEntries = q.tins.map((tin, i) => {
		const prior = valid ? old.tins[i] : null;
		const bps = rate(prior, tin, 'sent_bytes', elapsed);
		const pps = rate(prior, tin, 'sent_packets', elapsed);
		const mbps = bps == null ? null : bps * 8 / 1e6;
		return { tin, index: i, mbps, pps };
	});
	const totalMbps = tinEntries.reduce((sum, e) => sum + (e.mbps != null && e.mbps > 0 ? e.mbps : 0), 0);
	const totalBytes = q.tins.reduce((sum, t) => sum + (Number.isFinite(t.sent_bytes) ? t.sent_bytes : 0), 0);
	const displayOrder = (q.mode === 'diffserv3' || q.mode === 'diffserv4') ? [...tinEntries].reverse() : tinEntries;

	const tinNodes = q.tins.length ? displayOrder.map(({ tin, index, mbps, pps }) => {
		const style = tinStyle(q.mode, index);
		const pct = mbps != null && totalMbps > 0 ? Math.min(100, Math.round(mbps * 100 / totalMbps)) :
			totalBytes > 0 && Number.isFinite(tin.sent_bytes) ? Math.min(100, Math.round(tin.sent_bytes * 100 / totalBytes)) : 0;
		const rateText = mbps != null ?
			_('%s Mbit/s · %s pps').format(fmt(mbps, '', 2), fmt(pps, '', 1)) :
			_('%s%% share').format(pct);
		const drops = Number.isFinite(tin.drops) ? tin.drops : 0;
		const ecn = Number.isFinite(tin.ecn_mark) ? tin.ecn_mark : 0;
		return E('div', { class: 'fpe-tin-row' }, [
			E('div', { class: 'fpe-tin-row-top' }, [
				E('span', { class: 'fpe-pill ' + style.pill }, style.short),
				E('span', { class: 'fpe-tin-rate' }, rateText)
			]),
			E('div', { class: 'fpe-tin-bar', role: 'progressbar', 'aria-valuenow': String(pct), 'aria-valuemin': '0', 'aria-valuemax': '100' }, [
				E('div', { class: 'fpe-tin-bar-fill ' + style.bar, style: 'width:' + pct + '%' })
			]),
			E('div', { class: 'fpe-tin-stats' }, [
				E('span', {}, _('%s · %s pkts · Avg %s ms').format(
					fmtBytes(tin.sent_bytes), fmt(tin.sent_packets), fmt(ms(tin.avg_delay_us), '', 2))),
				E('span', { class: 'fpe-tin-badges' }, [
					E('span', { class: 'fpe-badge' + (drops > 0 ? ' fpe-badge-drop' : '') }, _('Drops %s').format(fmt(drops))),
					E('span', { class: 'fpe-badge' + (ecn > 0 ? ' fpe-badge-ecn' : '') }, _('ECN %s').format(fmt(ecn)))
				])
			])
		]);
	}) : [E('p', { class: 'fpe-annotation' }, _('Per-tin statistics are unavailable.'))];

	return E('article', { class: 'fpe-queue-card' }, [
		E('div', { class: 'fpe-queue-card-head' }, [
			E('div', {}, [
				E('h3', { class: 'fpe-queue-card-title' }, [
					q.device + ' · ' + (q.mode || _('CAKE')),
					...(q.wash ? [' ', E('span', { class: 'fpe-pill fpe-pill-shadowed', title: _('CAKE wash zeroes incoming DSCP marks before shaping. Set nowash in SQM/CAKE so FPE marks reach CAKE tins.') }, _('DSCP wash active'))] : [])
				]),
				E('div', { class: 'fpe-queue-card-meta' }, direction + ' · ' + _('Handle %s').format(fmtHandle(q.handle)))
			]),
			E('div', { class: 'fpe-queue-summary' }, [
				E('span', {}, fmtBytes(q.bytes)),
				E('span', {}, _('%s pkts').format(fmt(q.packets))),
				E('span', {}, _('Drops %s').format(fmt(q.drops))),
				E('span', {}, _('Backlog %s').format(fmt(q.backlog, _('B'))))
			])
		]),
		E('div', { class: 'fpe-tin-list' }, tinNodes)
	]);
}

function renderQueueTable(q, old, elapsed) {
	const valid = q.ifindex && elapsed > 0 && elapsed <= 60 && compatible(old, q, ['bytes', 'packets', 'drops']) &&
		q.tins.every((tin, i) => compatible(old.tins[i], tin, counters));
	const direction = q.ingress_from.length ? _('Ingress redirect from %s').format(q.ingress_from.join(', ')) :
		_('Device egress · WAN direction unverified');
	const heading = E('h3', {}, q.device + ' · CAKE · ' + (q.mode || _('unknown mode')));
	const total = E('p', {}, [
		direction, ' · ', _('Handle %s').format(fmtHandle(q.handle)), ' · ',
		_('Bytes %s · Packets %s · Drops %s · Backlog %s').format(
			fmt(q.bytes), fmt(q.packets), fmt(q.drops), fmt(q.backlog, _('B')))
	]);
	if (!q.tins.length)
		return E('section', { class: 'cbi-section fpe-card fpe-advanced-only' }, [heading, total, E('p', {}, _('Per-tin statistics are unavailable.'))]);
	const headers = [_('Tin'), _('Bytes'), _('Packets'), _('Rate (Mbit/s)'), _('Packets/s'), _('Drops'), _('ECN marks'),
		_('Backlog (B)'), _('Average delay (ms)'), _('Peak delay (ms)'), _('Base delay (ms)'),
		_('Target (ms)'), _('Threshold (Mbit/s)')];
	const ms = value => value == null ? null : value / 1000;
	const rows = q.tins.map((tin, i) => {
		const prior = valid ? old.tins[i] : null;
		const bytes = rate(prior, tin, 'sent_bytes', elapsed);
		return cells('td', [cake.tinLabel(q.mode, i), fmt(tin.sent_bytes), fmt(tin.sent_packets),
			fmt(bytes == null ? null : bytes * 8 / 1e6, '', 3), fmt(rate(prior, tin, 'sent_packets', elapsed), '', 1),
			fmt(tin.drops), fmt(tin.ecn_mark), fmt(tin.backlog_bytes), fmt(ms(tin.avg_delay_us), '', 3),
			fmt(ms(tin.peak_delay_us), '', 3), fmt(ms(tin.base_delay_us), '', 3), fmt(ms(tin.target_us), '', 3),
			fmt(tin.threshold_rate == null ? null : tin.threshold_rate / 1e6, '', 3)]);
	});
	return E('section', { class: 'cbi-section fpe-card fpe-advanced-only' }, [heading, total,
		E('div', { style: 'overflow-x:auto' }, E('table', { class: 'table fpe-queue-table' }, [
			E('thead', {}, cells('th', headers)), E('tbody', {}, rows)
		]))]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,
	render() {
		const note = E('p', { role: 'status', class: 'fpe-status' });
		const cards = E('div', { class: 'fpe-queue-grid fpe-modern-only' });
		const tables = E('div');
		const refresh = E('button', { type: 'button', class: 'cbi-button cbi-button-action' }, _('Refresh'));
		let previous;
		refresh.addEventListener('click', async () => {
			refresh.disabled = true;
			note.textContent = _('Reading queue statistics…');
			try {
				const current = await snapshot();
				if (!Array.isArray(current?.queues))
					throw Error(current?.error || _('Queue statistics are unavailable.'));
				const old = new Map((previous?.queues || []).map(q => [identity(q), q]));
				const elapsed = current.sampled - (previous?.sampled ?? current.sampled);
				cards.replaceChildren(...current.queues.map(q => renderQueueCard(q, old.get(identity(q)), elapsed)));
				tables.replaceChildren(...current.queues.map(q => renderQueueTable(q, old.get(identity(q)), elapsed)));
				const notices = [];
				if (!current.queues.length)
					notices.push(_('No ordinary CAKE queues found.'));
				if (current.cake_mq.length)
					notices.push(_('CAKE-MQ aggregation is unavailable on: %s.').format(current.cake_mq.join(', ')));
				if (current.other_qdiscs.length)
					notices.push(_('Other qdiscs detected: %s.').format(current.other_qdiscs.join(', ')));
				if (current.topology_partial || current.queues_truncated)
					notices.push(_('Discovery was incomplete.'));
				if (current.queues.length && !notices.length)
					notices.push(_('Snapshot updated.'));
				note.textContent = notices.join(' ');
				previous = current;
			} catch (error) {
				previous = null;
				cards.replaceChildren();
				tables.replaceChildren();
				note.textContent = error.message;
			} finally {
				refresh.disabled = false;
			}
		});
		const root = E('div', { class: 'fpe-ui fpe-queues' }, [
			E('link', { rel: 'stylesheet', href: L.resource('fpe', 'fpe.css', '?v=39') }),
			E('h2', {}, _('Queue Statistics')),
			workspace.navigation('queues'),
			E('p', { class: 'fpe-annotation' }, _('Read live CAKE counters from the kernel. Refresh within 60 seconds to calculate rates between two snapshots.')),
			E('div', { class: 'cbi-section fpe-tools' }, [refresh]), note, cards, tables
		]);
		preferences.applyUiState(root);
		requestAnimationFrame(() => {
			if (root.isConnected) refresh.click();
		});
		return root;
	}
});
