// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require rpc';
'require poll';
'require ui';

const readStatus = rpc.declare({ object: 'luci.fpe', method: 'performance_status' });
const control = rpc.declare({ object: 'luci.fpe', method: 'performance_control',
	params: ['action', 'mode', 'seconds', 'id'] });
const readReport = rpc.declare({ object: 'luci.fpe', method: 'performance_report', params: ['id'] });

function button(text, click) {
	return E('button', { type: 'button', class: 'cbi-button', click }, text);
}

function panel() {
	const messages = {
		idle: _('No native performance capture yet.'),
		recording: _('Recording'),
		finishing: _('Collecting the final report'),
		finished: _('Capture complete'),
		interrupted: _('Capture interrupted.')
	};
	const duration = E('input', { class: 'cbi-input-text', type: 'number', min: 5, max: 300, required: true, step: 1 });
	duration.value = '30';
	const status = E('p', { role: 'status' });
	let capture, pending, busy = false, error = '';

	const recording = () => ['recording', 'finishing'].includes(capture?.status);

	function render() {
		const active = recording();
		start.disabled = duration.disabled = busy || !capture?.available || active;
		stop.disabled = busy || capture?.status !== 'recording';
		download.disabled = busy || !capture?.report_id;
		historical.hidden = !capture?.historical_id;
		historical.disabled = busy;
		const message = capture ? messages[capture.status] : _('Performance capture status is unavailable.');
		const interval = active ? _(' · %d of %d s').format(capture.elapsed_seconds, capture.duration_seconds) : '';
		const note = capture && !capture.available ? ' ' + _('Start a compatible FPE service to record a new capture.') : '';
		status.textContent = error || (message + interval + note);
	}

	async function refresh() {
		if (pending)
			return pending;
		pending = readStatus().then(state => { capture = state?.status ? state : null; })
			.catch(() => { capture = null; }).finally(() => { pending = null; render(); });
		return pending;
	}

	async function action(run) {
		if (busy)
			return;
		busy = true;
		error = '';
		render();
		try {
			const result = await run();
			if (!result || result.error)
				throw Error(result?.error || _('The router did not return a result.'));
		} catch (e) {
			error = e.message;
			ui.addNotification(null, E('p', {}, error), 'error');
		} finally {
			busy = false;
			await refresh();
		}
	}

	const start = button(_('Start capture'), () => {
		if (duration.reportValidity())
			action(() => control('start', 'aggregate', Number(duration.value), ''));
	});
	const stop = button(_('Stop capture'), () => action(() => control('stop', '', 0, capture.id)));
	function save(id) {
		return action(async () => {
			const result = await readReport(id);
			if (!result?.report)
				return result;
			const blob = new Blob([JSON.stringify(result.report, null, 2) + '\n'], { type: 'application/json' });
			const url = URL.createObjectURL(blob);
			E('a', { href: url, download: 'fpe-performance-' + id + '.json' }).click();
			setTimeout(() => URL.revokeObjectURL(url), 1000);
			return result;
		});
	}
	const download = button(_('Download report'), () => save(capture.report_id));
	const historical = button(_('Download historical report'), () => save(capture.historical_id));
	const view = E('details', { class: 'fpe-card fpe-section fpe-settings-panel' }, [
		E('summary', {}, _('Performance capture')),
		E('p', { class: 'fpe-annotation' }, _('Record FPE process and worker CPU, memory and counters over a timed interval. Capture continues after you close this page.')),
		E('div', { class: 'fpe-settings-fields' }, [
			E('label', { class: 'fpe-settings-field' }, [_('Duration (seconds)'), duration])
		]),
		E('div', { class: 'fpe-tools' }, [start, stop, download, historical]), status
	]);
	view.addEventListener('toggle', () => { if (view.open) refresh(); });
	poll.add(() => {
		if (recording() && view.isConnected && view.open && !document.hidden && !busy)
			return refresh();
	}, 2);
	render();
	return view;
}

return baseclass.extend({ panel });
