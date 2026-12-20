// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require rpc';
'require poll';

const status = rpc.declare({object: 'luci.fpe', method: 'evidence_status'});
const control = rpc.declare({object: 'luci.fpe', method: 'evidence_control',
	params: ['action', 'id', 'mode', 'device', 'minutes', 'mib', 'source', 'segment']});
const chunk = rpc.declare({object: 'luci.fpe', method: 'evidence_chunk',
	params: ['id', 'offset', 'segment', 'source'], nobatch: true});
const chunkSize = 48 * 1024;

function field(label, input) {
	return E('label', {}, [E('span', {}, label), input]);
}

function choice(options, initial) {
	const select = E('select', {}, options.map(([value, label]) => E('option', {value}, label)));
	select.value = initial;
	return select;
}

function button(label) {
	return E('button', {type: 'button', class: 'cbi-button'}, label);
}

function hide(element, hidden) {
	element.hidden = hidden;
	element.style.display = hidden ? 'none' : '';
}

function response(result) {
	if (!result || result.error)
		throw Error(result?.error || 'The router did not return a capture response.');
	return result;
}

function sessionId() {
	return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
}

async function download(capture, source) {
	const parts = [];
	for (let offset = 0; offset < capture.bytes;) {
		const offsets = [];
		for (let j = 0; j < 4 && offset < capture.bytes; j++, offset += chunkSize)
			offsets.push(offset);
		const blocks = await Promise.all(offsets.map(position =>
			chunk(capture.id, position, capture.segment ?? 0, source)));
		for (let j = 0; j < blocks.length; j++) {
			const block = response(blocks[j]);
			const bytes = Uint8Array.from(atob(block.data), char => char.charCodeAt(0));
			const expected = Math.min(chunkSize, capture.bytes - offsets[j]);
			if (bytes.length !== expected || block.next !== offsets[j] + expected)
				throw Error('The capture changed or the download was incomplete.');
			parts.push(bytes);
		}
	}
	const prefix = source === 'legacy' ? 'fpe-dpi-legacy-' : 'fpe-dpi-native-';
	const url = URL.createObjectURL(new Blob(parts, {type: 'application/x-ndjson'}));
	const link = E('a', {href: url, download: prefix + (capture.mode || 'reduced') + '-' + capture.id.slice(0, 8) + '.jsonl'});
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function render() {
	const mode = choice([
		['reduced', 'Reduced native fields'], ['detailed', 'Detailed native fields']
	], 'reduced');
	const minutes = choice([
		['5', '5 minutes'], ['15', '15 minutes'], ['30', '30 minutes'], ['60', '1 hour'],
		['120', '2 hours'], ['360', '6 hours'], ['720', '12 hours'], ['1440', '24 hours'], ['0', 'Until stopped']
	], '60');
	const mib = choice([8, 16, 32, 64].map(size => [String(size), size + ' MiB']), '16');
	const start = button('Start capture'), stop = button('Stop capture'), resume = button('Resume capture');
	const save = button('Download JSONL'), remove = button('Delete capture');
	const setup = E('div', {class: 'fpe-fields'}, [
		field('Fields', mode), field('Duration', minutes), field('RAM limit', mib)
	]);
	const info = E('p', {role: 'status'});
	const error = E('p', {role: 'alert'});
	const detailedNote = E('p', {class: 'fpe-annotation', hidden: true},
		'Detailed records include IP addresses, VLAN, hostname and confidence (no packet payloads). Reduced mode omits addresses/hostnames but is not cryptographically anonymous.');
	mode.addEventListener('change', () => hide(detailedNote, mode.value !== 'detailed'));

	const legacyInfo = E('p', {class: 'fpe-annotation'});
	const legacySave = button('Download legacy JSONL'), legacyRemove = button('Delete legacy capture');
	const legacyBox = E('div', {class: 'fpe-legacy-evidence', hidden: true}, [
		E('strong', {}, 'Saved legacy capture (read-only)'),
		legacyInfo,
		E('div', {class: 'fpe-tools'}, [legacySave, legacyRemove])
	]);

	const section = E('details', {class: 'fpe-section'}, [
		E('summary', {}, 'DPI evidence recording'),
		E('p', {class: 'fpe-annotation'},
			'Bounded on-demand native lifecycle recording in router RAM (independent of Live Flows queries). Device-specific filtering is deferred.'),
		setup, detailedNote, E('div', {class: 'fpe-tools'}, [start, stop, resume, save, remove]), info, error, legacyBox
	]);
	let capture, busy = false, reading = false;

	const endings = {
		stopped: 'Stopped', duration: 'Time limit reached', 'size-limit': 'RAM limit reached',
		'low-memory': 'Router RAM is low', shutdown: 'FPE stopped', 'write-error': 'Write error',
		'distributor-closed': 'DPI connection closed'
	};

	function redraw() {
		const state = capture?.state;
		const capable = !!capture?.active_capable;
		const idle = state === 'idle', active = state === 'recording' || state === 'starting';
		const canStop = capture?.stoppable ?? active;
		const canDelete = capture?.deletable ?? ['finished', 'interrupted'].includes(state);
		hide(setup, !idle || !capable);
		hide(start, !idle && state != null);
		hide(detailedNote, !idle || !capable || mode.value !== 'detailed');
		hide(stop, !canStop);
		hide(resume, !capture?.resumable);
		hide(save, state !== 'finished');
		hide(remove, !canDelete);
		for (const ctrl of [start, stop, resume, save, remove, legacySave, legacyRemove])
			ctrl.disabled = busy;
		if (!capable) {
			start.disabled = true;
			resume.disabled = true;
		}

		const leg = capture?.legacy;
		const hasLegacy = !!(leg && leg.state && leg.state !== 'idle');
		hide(legacyBox, !hasLegacy);
		if (hasLegacy) {
			hide(legacySave, leg.state !== 'finished');
			hide(legacyRemove, !['finished', 'interrupted'].includes(leg.state));
			legacyInfo.textContent = leg.state === 'finished' ?
				((endings[leg.reason] || 'Finished') + ' · ' + (leg.records ?? 0) + ' events · ' +
				((leg.bytes ?? 0) / 1048576).toFixed(2) + ' MiB') :
				'Interrupted legacy capture in router RAM. Delete to reclaim memory.';
		}

		if (busy)
			return;
		if (!capture) {
			info.textContent = 'Checking capture status…';
			return;
		}
		const count = (capture.records ?? 0) + ' events';
		const segNote = (capture.segment ?? 0) > 0 ? ' · segment ' + (capture.segment + 1) : '';
		const droppedNote = (capture.dropped ?? 0) > 0 ? ' · ' + capture.dropped + ' dropped' : '';
		if (capture.resume_error && !error.textContent)
			error.textContent = capture.resume_error;
		if (idle) {
			if (!capture.supported)
				info.textContent = 'This FPE build does not support native evidence recording.';
			else if (!capture.running)
				info.textContent = 'FPE is stopped. Start FPE to record native evidence.';
			else if (!capture.effective_enabled)
				info.textContent = capture.configured_enabled ?
					'Native evidence recording is configured; reload FPE in Settings to activate it.' :
					'Native evidence recording is disabled. Enable it in Settings → FPE DPI runtime.';
			else
				info.textContent = 'Ready';
		} else {
			info.textContent = ({
				starting: (capture.segment ?? 0) > 0 ? 'Resuming capture…' : 'Starting capture…',
				stopping: 'Stopping capture…',
				recording: 'Recording' + segNote + ' · ' + count + droppedNote + (capture.remaining == null ? '' : ' · ' +
					Math.ceil(capture.remaining / 60) + ' min left'),
				finished: (endings[capture.reason] || 'Capture finished') + segNote + ' · ' + count + droppedNote + ' · ' +
					((capture.bytes ?? 0) / 1048576).toFixed(2) + ' MiB',
				interrupted: capture.inferred ?
					'Capture status is stale or runtime capability is unavailable; the writer may still be active. Stop the capture or stop FPE before deleting.' :
					'The capture was interrupted. Delete it before starting another.'
			})[state] || 'Checking capture status…';
		}
	}

	const visible = () => section.isConnected && !section.hidden && section.open && !document.hidden;

	async function refresh() {
		if (!visible() || reading || busy)
			return;
		reading = true;
		try {
			const next = response(await status());
			if (!visible())
				return;
			capture = next;
			redraw();
		} catch (err) {
			if (!visible())
				return;
			error.textContent = err.message;
		} finally {
			reading = false;
		}
	}

	function action(ctrl, operation) {
		ctrl.addEventListener('click', async () => {
			if (busy || reading)
				return;
			busy = true;
			error.textContent = '';
			redraw();
			try {
				await operation();
			} catch (err) {
				error.textContent = err.message;
			} finally {
				busy = false;
				redraw();
				await refresh();
			}
		});
	}

	action(start, async () => {
		response(await control('start', sessionId(), mode.value, '', Number(minutes.value), Number(mib.value), 'native', 0));
	});
	action(stop, async () => { response(await control('stop', capture.id, '', '', 0, 0, 'native', capture.segment ?? 0)); });
	action(resume, async () => { response(await control('resume', capture.id, '', '', 0, 0, 'native', capture.segment ?? 0)); });
	action(save, async () => {
		info.textContent = 'Downloading capture…';
		await download(capture, 'native');
	});
	action(remove, async () => {
		if (confirm('Delete the native capture from router RAM?'))
			response(await control('delete', capture.id, '', '', 0, 0, 'native', capture.segment ?? 0));
	});
	action(legacySave, async () => {
		legacyInfo.textContent = 'Downloading legacy capture…';
		await download(capture.legacy, 'legacy');
	});
	action(legacyRemove, async () => {
		if (confirm('Delete the saved legacy capture from router RAM?'))
			response(await control('delete', capture.legacy.id, '', '', 0, 0, 'legacy', capture.legacy.segment ?? 0));
	});

	section.addEventListener('toggle', refresh);
	document.addEventListener('visibilitychange', () => {
		if (section.isConnected && section.open && !document.hidden)
			refresh();
	});
	// Poll only while a session is unresolved (no idle polling).
	poll.add(() => {
		if (capture && (capture.state === 'starting' || capture.state === 'recording' ||
			capture.state === 'stopping' || capture.inferred))
			refresh();
	}, 5);
	redraw();
	return section;
}

return baseclass.extend({render});
