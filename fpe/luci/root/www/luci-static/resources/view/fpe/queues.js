// SPDX-License-Identifier: Apache-2.0
'use strict';
'require view';
'require rpc';
'require poll';
'require fpe.cake as cake';
'require fpe.workspace as workspace';
'require fpe.preferences as preferences';

const snapshot = rpc.declare({ object: 'luci.fpe', method: 'queue_stats' });
const counters = ['sent_bytes', 'sent_packets', 'drops', 'ecn_mark'];
const POLL_SECONDS = 2;
const MODE_KEY = 'fpe-queues-mode';
const DETAILS_KEY = 'fpe-queues-details';

function readPref(key, fallback) {
	try {
		const value = localStorage.getItem(key);
		return value == null ? fallback : value;
	} catch { return fallback; }
}

function writePref(key, value) {
	try { localStorage.setItem(key, value); } catch {}
}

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

function fmtPps(value) {
	if (!Number.isFinite(value)) return '—';
	if (value > 0 && value < 10) return value.toFixed(1);
	return Math.round(value).toLocaleString();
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
	const label = cake.tinLabel(mode, index).replace(/\s+\(T\d+\)$/, '');
	if (index === 0) return { pill: 'fpe-pill-bulk', bar: 'fpe-tin-bar-bulk', short: label };
	if (index >= 6) return { pill: 'fpe-pill-voice', bar: 'fpe-tin-bar-voice', short: label };
	if (index >= 3) return { pill: 'fpe-pill-video', bar: 'fpe-tin-bar-video', short: label };
	return { pill: 'fpe-pill-best-effort', bar: 'fpe-tin-bar-best-effort', short: label };
}

function renderQueueCard(q, old, elapsed, displayMode, showDetails) {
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
	const headerTotal = displayMode === 'rate'
		? (valid ? _('%s Mbit/s').format(fmt(totalMbps, '', 2)) : _('Sampling…'))
		: fmtBytes(q.bytes);

	const tinNodes = q.tins.length ? displayOrder.map(({ tin, index, mbps, pps }) => {
		const style = tinStyle(q.mode, index);
		const sharePct = totalBytes > 0 && Number.isFinite(tin.sent_bytes)
			? Math.min(100, Math.round(tin.sent_bytes * 100 / totalBytes)) : 0;
		let pct, metricText;
		if (displayMode === 'rate') {
			if (mbps != null) {
				pct = totalMbps > 0 ? Math.min(100, Math.round(mbps * 100 / totalMbps)) : 0;
				metricText = _('%s Mbit/s · %s pps').format(fmt(mbps, '', 2), fmtPps(pps));
			} else {
				pct = 0;
				metricText = _('Sampling…');
			}
		} else {
			pct = sharePct;
			metricText = _('%s%% share').format(sharePct);
		}
		const drops = Number.isFinite(tin.drops) ? tin.drops : 0;
		const ecn = Number.isFinite(tin.ecn_mark) ? tin.ecn_mark : 0;
		const avgText = _('Avg %s ms').format(fmt(ms(tin.avg_delay_us), '', 2));
		const footerNodes = showDetails ? [
			E('div', { class: 'fpe-tin-counters' }, _('%s · %s pkts · %s').format(
				fmtBytes(tin.sent_bytes), fmt(tin.sent_packets), avgText)),
			E('div', { class: 'fpe-tin-badges-row' }, [
				E('span', { class: 'fpe-badge' + (drops > 0 ? ' fpe-badge-drop' : '') }, _('Drops %s').format(fmt(drops))),
				E('span', { class: 'fpe-badge' + (ecn > 0 ? ' fpe-badge-ecn' : '') }, _('ECN %s').format(fmt(ecn))),
				E('span', { class: 'fpe-badge' }, _('Backlog %s').format(fmt(tin.backlog_bytes, _('B'))))
			])
		] : [
			E('div', { class: 'fpe-tin-counters' }, avgText)
		];
		return E('div', { class: 'fpe-tin-row' }, [
			E('div', { class: 'fpe-tin-row-top' }, [
				E('span', { class: 'fpe-pill ' + style.pill, title: style.short }, style.short),
				E('span', { class: 'fpe-tin-rate' }, metricText)
			]),
			E('div', { class: 'fpe-tin-bar', role: 'progressbar', 'aria-valuenow': String(pct), 'aria-valuemin': '0', 'aria-valuemax': '100' }, [
				E('div', {
					class: 'fpe-tin-bar-fill ' + style.bar,
					'data-active': pct > 0 ? 'true' : 'false',
					style: 'width:' + pct + '%'
				})
			]),
			...footerNodes
		]);
	}) : [E('p', { class: 'fpe-annotation' }, _('Per-tin statistics are unavailable.'))];

	const headChildren = [
		E('div', { class: 'fpe-queue-card-head-top' }, [
			E('h3', { class: 'fpe-queue-card-title' }, [
				q.device + ' · ' + (q.mode || _('CAKE')),
				...(q.wash ? [' ', E('span', { class: 'fpe-pill fpe-pill-shadowed', title: _('CAKE wash zeroes incoming DSCP marks before shaping. Set nowash in SQM/CAKE so FPE marks reach CAKE tins.') }, _('DSCP wash active'))] : [])
			]),
			E('span', { class: 'fpe-queue-card-total' }, headerTotal)
		]),
		E('div', { class: 'fpe-queue-card-meta' }, showDetails
			? direction + ' · ' + _('Handle %s').format(fmtHandle(q.handle))
			: direction)
	];
	if (showDetails) {
		headChildren.push(E('div', { class: 'fpe-queue-summary' }, [
			E('span', {}, fmtBytes(q.bytes)),
			E('span', {}, _('%s pkts').format(fmt(q.packets))),
			E('span', {}, _('Drops %s').format(fmt(q.drops))),
			E('span', {}, _('Backlog %s').format(fmt(q.backlog, _('B'))))
		]));
	}

	return E('article', { class: 'fpe-queue-card' }, [
		E('div', { class: 'fpe-queue-card-head' }, headChildren),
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
		return E('section', { class: 'cbi-section fpe-card fpe-advanced-only fpe-queue-raw-table' }, [heading, total, E('p', {}, _('Per-tin statistics are unavailable.'))]);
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
	return E('section', { class: 'cbi-section fpe-card fpe-advanced-only fpe-queue-raw-table' }, [heading, total,
		E('div', { style: 'overflow-x:auto' }, E('table', { class: 'table fpe-queue-table' }, [
			E('thead', {}, cells('th', headers)), E('tbody', {}, rows)
		]))]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,
	render() {
		let displayMode = readPref(MODE_KEY, 'rate') === 'share' ? 'share' : 'rate';
		let showDetails = readPref(DETAILS_KEY, '0') === '1';
		let paused = false;
		let inflight = false;
		let latest = null;
		let previous = null;
		let lastError = null;
		let initialTimer = null;

		const note = E('p', { role: 'status', class: 'fpe-status' });
		const cards = E('div', { class: 'fpe-queue-grid fpe-modern-only' });
		const tables = E('div');

		const rateBtn = E('button', { type: 'button', 'data-queue-mode': 'rate' }, _('Live rate'));
		const shareBtn = E('button', { type: 'button', 'data-queue-mode': 'share' }, _('Total share'));
		const modeGroup = E('div', { class: 'fpe-segmented fpe-modern-only', role: 'group', 'aria-label': _('Queue display mode') }, [rateBtn, shareBtn]);

		const detailsInput = E('input', { type: 'checkbox', checked: showDetails, 'data-queue-details-toggle': '1' });
		const detailsToggle = E('label', { class: 'fpe-queue-toggle fpe-modern-only' }, [detailsInput, E('span', {}, _('Extra details'))]);

		const liveDot = E('span', { class: 'fpe-live-dot', 'aria-hidden': 'true' });
		const liveText = E('span', {});
		const liveBadge = E('span', { class: 'fpe-live-pill' }, [liveDot, liveText]);
		const pauseBtn = E('button', { type: 'button', class: 'cbi-button' }, _('Pause'));
		const liveControls = E('div', { class: 'fpe-queue-live' }, [liveBadge, pauseBtn]);

		const root = E('div', { class: 'fpe-ui fpe-queues' }, [
			E('link', { rel: 'stylesheet', href: L.resource('fpe', 'fpe.css', '?v=42') }),
			E('h2', {}, _('Queue Statistics')),
			workspace.navigation('queues'),
			E('div', { class: 'cbi-section fpe-tools fpe-queue-toolbar' }, [modeGroup, detailsToggle, liveControls]),
			note, cards, tables
		]);

		function syncControls() {
			rateBtn.setAttribute('aria-pressed', String(displayMode === 'rate'));
			shareBtn.setAttribute('aria-pressed', String(displayMode === 'share'));
			detailsInput.checked = showDetails;
			root.setAttribute('data-fpe-queue-details', showDetails ? 'on' : 'off');
			liveBadge.classList.toggle('is-paused', paused);
			liveText.textContent = paused ? _('Paused') : _('Live · %ds').format(POLL_SECONDS);
			pauseBtn.textContent = paused ? _('Resume') : _('Pause');
		}

		function redraw() {
			if (lastError) {
				cards.replaceChildren();
				tables.replaceChildren();
				note.textContent = lastError;
				return;
			}
			if (!latest) return;
			const old = new Map((previous?.queues || []).map(q => [identity(q), q]));
			const elapsed = latest.sampled - (previous?.sampled ?? latest.sampled);
			cards.replaceChildren(...latest.queues.map(q => renderQueueCard(q, old.get(identity(q)), elapsed, displayMode, showDetails)));
			tables.replaceChildren(...latest.queues.map(q => renderQueueTable(q, old.get(identity(q)), elapsed)));
			const notices = [];
			if (!latest.queues.length)
				notices.push(_('No ordinary CAKE queues found.'));
			if (latest.cake_mq?.length)
				notices.push(_('CAKE-MQ aggregation is unavailable on: %s.').format(latest.cake_mq.join(', ')));
			if (showDetails && latest.other_qdiscs?.length)
				notices.push(_('Other qdiscs detected: %s.').format(latest.other_qdiscs.join(', ')));
			if (latest.topology_partial || latest.queues_truncated)
				notices.push(_('Discovery was incomplete.'));
			note.textContent = notices.join(' ');
		}

		async function sampleNow() {
			if (inflight) return;
			inflight = true;
			try {
				const current = await snapshot();
				if (!Array.isArray(current?.queues))
					throw Error(current?.error || _('Queue statistics are unavailable.'));
				previous = latest;
				latest = current;
				lastError = null;
				redraw();
			} catch (error) {
				previous = null;
				latest = null;
				lastError = error.message || _('Queue statistics are unavailable.');
				redraw();
			} finally {
				inflight = false;
			}
		}

		rateBtn.addEventListener('click', () => {
			if (displayMode === 'rate') return;
			displayMode = 'rate';
			writePref(MODE_KEY, displayMode);
			syncControls();
			redraw();
		});
		shareBtn.addEventListener('click', () => {
			if (displayMode === 'share') return;
			displayMode = 'share';
			writePref(MODE_KEY, displayMode);
			syncControls();
			redraw();
		});
		detailsInput.addEventListener('change', () => {
			showDetails = Boolean(detailsInput.checked);
			writePref(DETAILS_KEY, showDetails ? '1' : '0');
			syncControls();
			redraw();
		});
		pauseBtn.addEventListener('click', () => {
			paused = !paused;
			syncControls();
			if (!paused) sampleNow();
		});

		const pollQueues = () => {
			if (!root.isConnected) {
				if (initialTimer) {
					clearTimeout(initialTimer);
					initialTimer = null;
				}
				poll.remove(pollQueues);
				document.removeEventListener('visibilitychange', onVisibility);
				return;
			}
			if (!paused && !document.hidden) return sampleNow();
		};
		const onVisibility = () => {
			if (!root.isConnected) {
				poll.remove(pollQueues);
				document.removeEventListener('visibilitychange', onVisibility);
				return;
			}
			if (!document.hidden && !paused) sampleNow();
		};

		syncControls();
		preferences.applyUiState(root);
		requestAnimationFrame(() => {
			if (!root.isConnected) return;
			note.textContent = _('Reading queue statistics…');
			document.addEventListener('visibilitychange', onVisibility);
			poll.add(pollQueues, POLL_SECONDS);
			sampleNow().then(() => {
				if (root.isConnected && !paused && !document.hidden && !previous) {
					initialTimer = setTimeout(() => {
						initialTimer = null;
						if (root.isConnected && !paused && !document.hidden) sampleNow();
					}, 1000);
				}
			});
		});
		return root;
	}
});
