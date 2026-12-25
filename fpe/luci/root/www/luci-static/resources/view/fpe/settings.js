// SPDX-License-Identifier: Apache-2.0
'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require fpe.workspace as workspace';
'require fpe.preferences as preferences';
'require fpe.performance as performance';

const getSettings = rpc.declare({ object: 'luci.fpe', method: 'settings' });
const getMetrics = rpc.declare({ object: 'luci.fpe', method: 'metrics' });
const saveSettings = rpc.declare({ object: 'luci.fpe', method: 'save_settings', params: ['component', 'values'] });
const serviceAction = rpc.declare({ object: 'luci.fpe', method: 'service', params: ['name', 'action'] });

function input(type, value = '', attrs = {}) {
	return E('input', Object.assign({ type, value, class: 'cbi-input-text' }, attrs));
}
function choice(options, value, label) {
	const element = E('select', { class: 'cbi-input-select', 'aria-label': label },
		options.map(([key, title]) => E('option', { value: key }, title)));
	element.value = value;
	return element;
}
function button(label, handler, attrs = {}) {
	const options = Object.assign({ type: 'button', class: 'cbi-button', click: handler }, attrs);
	if (!options.disabled)
		delete options.disabled;
	return E('button', options, label);
}
function tools(children) {
	return E('div', { class: 'fpe-tools' }, children);
}
function label(title, control, hint) {
	const caption = E('span', {}, title);
	const inline = control.type === 'checkbox';
	return E('label', { class: inline ? 'fpe-settings-check' : 'fpe-settings-field' }, [
		...(inline ? [E('span', { class: 'fpe-settings-check-line' }, [control, caption])] : [caption, control]),
		...(hint ? [E('small', { class: 'fpe-annotation' }, hint)] : [])
	]);
}
function markingChoices(title, devices, unassigned, selected, hint) {
	const choice = ({name, network, master}) => {
		const check = input('checkbox', name);
		check.checked = selected.includes(name);
		return E('label', { class: 'fpe-settings-check-line' }, [check, E('span', {}, [
			name, ...(network || master ? [E('small', { class: 'fpe-annotation' }, [network, master].filter(Boolean).join(' / '))] : [])
		])]);
	};
	return E('fieldset', { class: 'fpe-marking-choices' }, [
		E('legend', {}, title), ...devices.map(choice),
		...(unassigned.length ? [E('details', {}, [
			E('summary', {}, _('Other Ethernet interfaces')),
			...unassigned.map(choice)
		])] : []),
		E('small', {class:'fpe-annotation'}, hint)
	]);
}
function capturePicker(selected, discovery) {
	const options = [], seen = new Set();
	for (const [group, title] of [['lan', _('LAN')], ['wan', _('WAN')], ['unassigned', _('Other interfaces')]]) {
		const devices = (discovery?.options?.[group] || []).filter(device => device.present && !seen.has(device.name));
		if (!devices.length)
			continue;
		options.push(E('optgroup', { label: title }, devices.map(device => {
			seen.add(device.name);
			const detail = device.bridge ? _('Bridge') : device.master || device.network;
			return E('option', { value: device.name }, detail ? device.name + ' · ' + detail : device.name);
		})));
	}
	if (selected && !seen.has(selected))
		options.unshift(E('option', { value: selected }, selected + (discovery?.selectedPresent ?
			' · ' + _('Saved custom interface') : ' · ' + _('Saved interface unavailable'))));
	options.push(E('option', { value: '@custom' }, _('Enter an interface name…')));
	const select = E('select', { class: 'cbi-input-select', 'aria-label': _('Capture interface') }, options);
	select.value = selected;
	const custom = input('text', '', { required: true, maxlength: 15, pattern: '[a-zA-Z0-9_][a-zA-Z0-9_.:\\-]{0,14}',
		'aria-label': _('Custom capture interface') });
	const customField = label(_('Custom capture interface'), custom,
		_('Use a valid interface name. Applying an unavailable device to a running capture can trigger rollback.'));
	const hint = E('small', { class: 'fpe-annotation' });
	const sync = () => {
		customField.hidden = custom.disabled = select.value !== '@custom';
		hint.textContent = discovery?.options?.wan?.some(device => device.name === select.value) ?
			_('WAN capture can observe traffic before ingress shaping. NAT can hide local addresses, client MACs and local DNS. Device-scoped rules and evidence can differ.') :
			_('The LAN bridge normally preserves local device and DNS visibility. Selecting a LAN port limits capture to that port.');
	};
	select.addEventListener('change', sync);
	sync();
	return {
		node: E('div', {}, [label(_('Capture interface'), select), customField, hint]),
		value: () => select.value === '@custom' ? custom.value.trim() : select.value,
		valid: () => custom.disabled || custom.reportValidity()
	};
}

function runtimePanel(runtime, refresh) {
	if (!runtime)
		return null;
	const { configured, supported, single, parallel, backend, profile, socket, effective } = runtime;
	const timestampSupported = runtime.timestamp_supported === true;
	const runningSource = runtime.running_source || (effective ? 'native' : 'unknown');
	const legacyWarnings = Array.isArray(runtime.legacy_config) ? runtime.legacy_config : [];
	const sourceLabel = value => value === 'native' ? _('Native libnDPI') :
		value === 'stopped' ? _('Stopped') : _('Unknown (status unavailable or stale)');
	const canUseNative = single && backend === 'tc-bpf';
	const nativeUnavailable = !supported ? _('Install the FPE runtime settings adapter to edit these settings.') :
		!single ? _('This FPE build does not support native libnDPI capture.') :
			backend !== 'tc-bpf' ? _('Native DPI requires the TC BPF enforcement backend.') : '';
	const capture = capturePicker(configured.native_capture || runtime.capture_interfaces?.defaultDevice,
		runtime.capture_interfaces);
	const side = choice([['lan', _('LAN')], ['wan', _('WAN')]], configured.native_capture_side, _('Capture side'));
	const savedConntrackMode = configured.native_conntrack_mode || '';
	const conntrackMode = choice([
		['', timestampSupported ? _('Runtime default (timestamp-assisted)') : _('Runtime default (requires timestamps and accounting)')],
		['standard', _('Standard (OpenWrt compatible)')],
		['timestamp', timestampSupported ? _('Timestamp-assisted') : _('Timestamp-assisted (unavailable)')]
	], savedConntrackMode, _('Conntrack admission mode'));
	if (!timestampSupported && savedConntrackMode !== 'timestamp')
		conntrackMode.options[2].disabled = true;
	const stateLabel = state => state === 'enabled' ? _('enabled (1)') :
		state === 'disabled' ? _('supported, disabled (0)') :
		state === 'unavailable' ? _('unavailable (missing or unreadable)') : _('unknown');
	const conntrackHint = _('Timestamps: %s · Accounting: %s. ').format(
		stateLabel(runtime.conntrack_timestamp_state), stateLabel(runtime.conntrack_acct_state)) +
		(timestampSupported ? _('Timestamp-assisted admission checks connection birth times.') :
			_('Select Standard when either setting is off or absent. Stock kernels may omit timestamp support.'));
	const counts = Array.from({ length: parallel ? 8 : 1 }, (_, index) => {
		const count = String(index + 1);
		return [count, count];
	});
	if (!parallel && Number(configured.native_workers) > 1)
		counts.push([configured.native_workers, _('%s (saved, unavailable)').format(configured.native_workers)]);
	const workers = choice(counts, configured.native_workers, _('Native capture workers'));
	if (!parallel && counts.length > 1)
		workers.options[1].disabled = true;
	const ring = input('number', configured.native_ring_blocks, { min: 1, max: 256, placeholder: _('Automatic'),
		'aria-label': _('Total capture ring blocks') });
	const ringRetire = input('number', configured.native_ring_retire_ms, { min: 2, max: 20, step: 1, placeholder: _('Default (20 ms)'),
		'aria-label': _('Capture ring retirement timeout (ms)') });
	const writer = input('text', configured.native_writer_cpus, { placeholder: _('Inherit'), maxlength: 512, 'aria-label': _('Writer CPUs') });
	const savedCpus = configured.native_worker_cpus.split(';');
	const owners = Array.from({ length: 8 }, (unused, index) => {
		const cpu = input('text', savedCpus[index] === 'inherit' ? '' : (savedCpus[index] || ''),
			{ placeholder: _('Inherit'), maxlength: 512 });
		return { cpu, field: label(_('Worker %s CPUs').format(index + 1), cpu) };
	});
	const affinity = E('div', { class: 'fpe-settings-fields' }, owners.map(owner => owner.field));
	const ringBlocksField = label(_('Total capture ring blocks'), ring,
		_('Shared budget across workers. Each block is 128 KiB. Leave blank for the runtime default.'));
	const ringRetireField = label(_('Capture ring retirement timeout (ms)'), ringRetire,
		_('Requested TPACKET_V3 block retirement timeout (2–20 ms; default 20 ms). Lower values can reduce sparse-flow DPI wait but increase worker CPU under steady traffic.'));
	const cpuListHint = E('p', { class: 'fpe-annotation', style: 'margin-top:.65rem' },
		_('Use Linux CPU lists such as 0,2-3. Leave blank to inherit allowed CPUs.'));
	const singleWorkerHint = E('p', { class: 'fpe-annotation', style: 'margin-top:.55rem' },
		_('Select 2–8 workers to configure capture ring blocks, retirement timeout, and per-worker CPU pinning.'));
	const parallelTuning = E('div', { class: 'fpe-settings-fields' }, [ringBlocksField, ringRetireField]);
	const parallelFields = E('section', { class: 'fpe-settings-group' }, [
		E('h4', {}, _('Parallel capture')),
		E('div', { class: 'fpe-settings-fields' }, [
			label(_('Native capture workers'), workers),
			label(_('Writer CPUs'), writer, _('With one worker, writer and capture share this CPU list.'))
		]),
		singleWorkerHint,
		parallelTuning,
		cpuListHint,
		affinity
	]);
	const strictWash = input('checkbox');
	strictWash.checked = configured.strict_wash === '1';
	const dscpMirror = input('checkbox');
	dscpMirror.checked = configured.dscp_mirror !== '0';
	const earlyMarking = input('checkbox');
	earlyMarking.checked = configured.early_marking === '1';
	const earlyMarkingField = E('div', { class: 'fpe-settings-field' }, [
		label(_('Early bidirectional marking (enhanced WAN replies)'), earlyMarking,
			_('Marks eligible static/header WAN replies on packet 1 on BTF + kallsyms kernels (falls back to stock TCX otherwise).')),
		E('details', { class: 'fpe-early-disclosure' }, [
			E('summary', {}, _('Eligible rule criteria & scope')),
			E('p', { class: 'fpe-annotation' },
				_('Applies only to flat, positive static/header Mark rules (exact device MAC, exact or CIDR local_ip, optionally with exact or CIDR other_ip, ip_family, ip_protocol, and exact or ranged local_port/other_port via eq/ge/le/gt/lt) — not DPI, hostname, or negated rules; an earlier DPI or overlapping rule can shadow a lower static rule. Stock mode already marks eligible LAN uploads on packet 1 before CAKE; enabling this option adds confirmed IPv4 SNAT and routed IPv6 WAN replies.'))
		])
	]);
	const query = input('checkbox');
	query.checked = configured.native_flow_query === '1';
	const evidenceOpt = input('checkbox');
	evidenceOpt.checked = configured.native_evidence === '1';
	evidenceOpt.disabled = !runtime.evidence_supported;
	const recentFlows = input('number', configured.native_recent_flows ?? '256', { min: 0, max: 512, step: 1 });
	const recentFallback = effective?.recent_fallback || '';
	const recentFallbackText = recentFallback === 'low_memory_disabled' ?
		_('Warning: Native Recent Flows was automatically disabled at startup because available router memory was below 24 MiB. Active Flows continue normally.') :
		recentFallback === 'low_memory_oom' ?
		_('Warning: Native Recent Flows was disabled at runtime because buffer allocation failed due to low memory. Active Flows continue normally.') :
		recentFallback === 'low_memory_capped' ?
		_('Warning: Native Recent Flows was automatically reduced to %s flows due to limited router memory.').format(String(effective?.recent_flows ?? 64)) :
		'';
	const recentTtl = input('number', configured.native_recent_ttl ?? '300', { min: 0, max: 3600, step: 1 });
	const workerTotal = () => Number(workers.value);
	const nativeFields = E('div', { class: 'fpe-settings-groups' }, [
		E('section', { class: 'fpe-settings-group' }, [
			E('h4', {}, _('Native capture')),
			E('div', { class: 'fpe-settings-fields' }, [capture.node,
				label(_('Capture side'), side),
				label(_('Conntrack admission mode'), conntrackMode, conntrackHint),
				earlyMarkingField,
				label(_('Wash unregistered DSCP marks (Strict FPE registry)'), strictWash,
					_('Clear unregistered marks to CS0 before shaping in both directions. Active Observe rules are exclusions. Keep SQM/CAKE wash off. When disabled, FPE loads a marker with no wash checks.')),
				label(_('Mirror external DSCP marks'), dscpMirror,
					_('Automatically mirror non-zero external DSCP marks (e.g. inbound CS4 on unmatched or guessed flows) onto CS0 packets in the opposite direction so CAKE shapes both directions. Overridden when Strict DSCP wash is enabled.'))]),
			E('p', { class: 'fpe-annotation' }, profile ?
				_('Native DPI profile: %s').format(profile) : _('Native DPI uses the built-in profile defaults.'))
		]),
		parallelFields,
		E('section', { class: 'fpe-settings-group' }, [
			E('h4', {}, _('Live Flows data')),
			...(recentFallbackText ? [E('p', { role: 'status', class: 'fpe-annotation fpe-status-warn' }, recentFallbackText)] : []),
			E('div', { class: 'fpe-settings-fields' }, [
				label(_('Enable native query socket'), query, socket),
				label(_('Enable on-demand native evidence recording'), evidenceOpt,
					_('Allows bounded Start/Stop/Download evidence captures in router RAM without restarting FPE later, independently of Live Flows queries. Keeps one dormant control thread sleeping when idle.')),
				label(_('Native Recent Flows capacity (0 disables)'), recentFlows,
					_('Bounded total ended-flow snapshots across workers (0–512; default 256). Active when the native query socket is enabled; automatically capped or disabled if router memory is low. Saved value is preserved if queries are turned off. Changing runtime settings restarts FPE and clears in-memory history.')),
				label(_('Native Recent Flows max age (seconds)'), recentTtl,
					_('Hide ended snapshots older than this age on query (0–3600; 0 keeps until capacity overwrites).'))
			])
		])
	]);
	let applying = false;
	const save = button(_('Apply runtime settings'), async () => {
		if (!capture.valid() || !ring.reportValidity() || !ringRetire.reportValidity() || !recentFlows.reportValidity() || !recentTtl.reportValidity())
			return;
		const count = workerTotal();
		const values = {
			dpi_source: 'native',
			live_source: 'native',
			native_capture: capture.value(),
			native_capture_side: side.value,
			native_conntrack_mode: conntrackMode.value,
			strict_wash: strictWash.checked ? '1' : '0',
			dscp_mirror: dscpMirror.checked ? '1' : '0',
			early_marking: earlyMarking.checked ? '1' : '0',
			native_workers: workers.value,
			native_writer_cpus: writer.value.trim(),
			native_flow_query: query.checked ? '1' : '0',
			native_evidence: evidenceOpt.checked ? '1' : '0',
			native_recent_flows: recentFlows.value || '0',
			native_recent_ttl: recentTtl.value || '0'
		};
		if (count > 1) {
			values.native_ring_blocks = ring.value;
			values.native_ring_retire_ms = ringRetire.value;
			const cpus = owners.slice(0, count).map(({ cpu }) => cpu.value.trim() || 'inherit');
			values.native_worker_cpus = cpus.every(cpu => cpu === 'inherit') && !configured.native_worker_cpus ?
				'' : cpus.join(';');
		}
		applying = save.disabled = true;
		try {
			const reply = result(await saveSettings('native-runtime', values));
			ui.addNotification(null, E('p', {}, reply.unchanged ? _('No runtime changes.') : _('Runtime settings applied.')), 'info');
			if (!reply.unchanged)
				await refresh();
		} catch (error) {
			message(error);
		} finally {
			applying = false;
			sync();
		}
	}, { class: 'cbi-button cbi-button-apply' });
	function sync() {
		nativeFields.hidden = !canUseNative;
		const multiWorker = parallel && workerTotal() >= 2;
		singleWorkerHint.hidden = !parallel || multiWorker;
		parallelTuning.hidden = !multiWorker;
		affinity.hidden = !multiWorker;
		ring.disabled = !multiWorker;
		ringRetire.disabled = !multiWorker;
		for (const [index, owner] of owners.entries())
			owner.field.hidden = !multiWorker || index >= workerTotal();
		dscpMirror.disabled = strictWash.checked;
		recentFlows.disabled = !query.checked;
		recentTtl.disabled = !query.checked || Number(recentFlows.value || '0') === 0;
		save.disabled = applying || !supported || !canUseNative || workerTotal() > (parallel ? 8 : 1);
	}
	workers.addEventListener('change', sync);
	strictWash.addEventListener('change', sync);
	query.addEventListener('change', sync);
	recentFlows.addEventListener('input', sync);
	sync();

	const cpuMask = worker => worker.effective_cpus || _('Unavailable');
	const sourceNote = runningSource === 'unknown' ? ' — ' + _('Live runtime status is missing or stale; running source cannot be verified.') : '';
	const timerProvenanceLabel = kind => kind === 'hrtimer_expected' ? _('hrtimer expected (Linux 6.18+)') :
		kind === 'jiffies_expected' ? _('jiffies timer expected (tick quantization depends on kernel HZ)') : _('unknown');
	const kv = (term, val) => E('div', {}, [E('dt', {}, term), E('dd', {}, val)]);
	const retireEntries = effective => {
		if (!('ring_retire_ms' in effective))
			return [kv(_('Capture ring retirement'), _('Unknown (not reported)'))];
		if (effective.ring_retire_ms === null) {
			const savedNote = configured.native_ring_retire_ms ?
				_(' · saved %s ms (inactive)').format(configured.native_ring_retire_ms) : '';
			return [kv(_('Parallel ring tuning'), _('N/A (single worker)') + savedNote)];
		}
		const savedText = configured.native_ring_retire_ms || _('default (20)');
		const entries = [
			kv(_('Capture ring retirement'), _('saved %s ms · applied %s ms').format(savedText, effective.ring_retire_ms))
		];
		if (effective.ring_quiet_guard_ms != null)
			entries.push(kv(_('Guard / poll / clock fence'), _('%s ms / %s ms / %s ms').format(
				effective.ring_quiet_guard_ms, effective.ring_recovery_poll_ms ?? 20, effective.ring_clock_guard_ms ?? 50)));
		if (effective.kernel_release || effective.ring_retire_timer)
			entries.push(kv(_('Kernel & timer'), _('%s · %s').format(
				effective.kernel_release || _('unknown'), timerProvenanceLabel(effective.ring_retire_timer))));
		return entries;
	};
	const mode = effective?.conntrack_effective_mode || effective?.conntrack_mode;
	const present = value => value ? _('present') : _('unavailable');
	const earlyReasonLabel = reason => ({
		disabled: _('disabled'),
		unsupported_topology: _('unsupported topology'),
		missing_capability: _('missing kernel capability (BTF + kallsyms)'),
		no_eligible_rules: _('no eligible static/header IPv4/IPv6 rules'),
		compile_failed: _('rule compilation failed'),
		load_failed: _('BPF load failed'),
		publication_failed: _('BPF map publication failed')
	}[reason] || reason);
	const markingMode = runtime.marking?.mode ?? effective?.marking_mode ?? null;
	const earlyRules = runtime.marking?.early_rules;
	const earlyReason = runtime.marking?.early_reason;
	const markingEntries = () => {
		if (!markingMode)
			return [];
		if (markingMode === 'early') {
			const countText = Number.isInteger(earlyRules) ?
				_('early IPv4/IPv6 (bidirectional · %s rows)').format(earlyRules) : _('early IPv4/IPv6 (bidirectional)');
			return [kv(_('Effective marking mode'), countText)];
		}
		const stockRows = Number.isInteger(earlyRules) && earlyRules > 0 ?
			_('LAN-upload early rows: %s').format(earlyRules) : '';
		const replyState = configured.early_marking === '1' && earlyReason ?
			_('enhanced replies blocked: %s').format(earlyReasonLabel(earlyReason)) :
			_('enhanced replies disabled');
		const detail = stockRows ? '%s · %s'.format(stockRows, replyState) : replyState;
		return [kv(_('Effective marking mode'), _('stock (%s)').format(detail))];
	};
	const conntrackStateNote = mode === 'timestamp' ?
		_(' (active · timestamps and accounting enabled)') :
		!timestampSupported ?
			_(' (timestamp-assisted blocked: timestamps %s, accounting %s)').format(
				stateLabel(runtime.conntrack_timestamp_state), stateLabel(runtime.conntrack_acct_state)) :
			_(' (timestamp-assisted available)');
	const status = effective ? [E('dl', { class: 'fpe-effective-grid' }, [
		kv(_('Workers & ring blocks'), _('%s configured · %s effective · %s blocks').format(
			effective.configured_workers, effective.effective_workers, effective.ring_blocks)),
		...retireEntries(effective),
		...markingEntries(),
		...(runtime.marking?.strict_wash == null ? [] : [kv(_('Strict DSCP wash'), runtime.marking.strict_wash ?
			_('Active') : _('Off'))]),
		...(runtime.marking?.dscp_mirror == null ? [] : [kv(_('DSCP mirror mode'), runtime.marking.dscp_mirror ?
			_('Active') : (runtime.marking?.strict_wash ? _('Overridden by Strict wash') : _('Off')))]),
		...(mode ? [kv(_('Conntrack admission'), _('%s configured · %s effective%s').format(
			savedConntrackMode || _('default'), mode, conntrackStateNote))] : []),
		...('btf_vmlinux' in effective ? [
			kv(_('Kernel capabilities'), _('BTF %s · CT BTF %s · Kallsyms %s').format(
				present(effective.btf_vmlinux), present(effective.btf_nf_conntrack), present(effective.kallsyms_available)))
		] : []),
		...('evidence_enabled' in effective ? [kv(_('Native evidence recording'),
			effective.evidence_enabled ? _('Enabled') : _('Disabled'))] : []),
		...('recent_flows' in effective ? [kv(_('Recent Flows'),
			(effective.recent_flows > 0 ? _('%s flows · %s s TTL').format(effective.recent_flows, effective.recent_ttl ?? 0) : _('Disabled')) +
			(effective.recent_fallback ? ' (' + effective.recent_fallback + ')' : ''))] : []),
		kv(_('Writer effective CPUs'), cpuMask(effective.writer || {})),
		...(effective.owners || []).map(owner =>
			kv(_('Worker %s effective CPUs').format(Number(owner.worker) + 1), cpuMask(owner)))
	])] : [E('p', { class: 'fpe-annotation' }, _('No current native startup status.'))];
	return preferences.rememberSection('settings', 'native-runtime', E('details',
		{ class: 'fpe-card fpe-section fpe-settings-panel fpe-runtime-panel' }, [
			E('summary', {}, _('FPE DPI runtime')),
			E('p', { class: 'fpe-annotation' },
				_('Runtime: Native libnDPI · Running state: %s').format(sourceLabel(runningSource)) + sourceNote),
			...legacyWarnings.map(warning => E('p', { class: 'fpe-annotation' }, warning)),
			...(nativeUnavailable ? [E('p', { class: 'fpe-annotation' }, nativeUnavailable)] :
				!parallel ? [E('p', { class: 'fpe-annotation' }, _('This build supports one native capture worker.'))] : []),
			nativeFields,
			E('details', { class: 'fpe-settings-advanced' }, [
				E('summary', {}, _('Effective native startup settings')), ...status
			]),
			E('div', { class: 'fpe-settings-actions' }, [tools([save]), E('small', { class: 'fpe-annotation' },
				_('Capture changes reload a running FPE service. When FPE is stopped, settings apply at the next start.'))
			])
		]), preferences.getMode?.() === 'advanced');
}

function nativeProfilePanel(runtime, refresh) {
	const state = runtime?.profile_state;
	if (!runtime || !state)
		return null;
	const modeLabels = {
		default: _('Built-in native libnDPI defaults (no profile file selected)'),
		managed: _('FPE-managed native profile: %s').format(state.path),
		external: _('Externally managed native profile: %s').format(state.path),
		unselected_file: _('Unselected file present at managed path: %s').format(state.managed_path)
	};
	const core = state.core || {};
	const fmtValue = (item, isGuess = false) => {
		if (!item) return _('Unavailable');
		if (!item.valid) {
			if (isGuess && item.configured != null && /^[0-3]$/.test(String(item.configured).trim()))
				return _('0x%s (configured)').format(String(item.configured).trim());
			return _('Unverifiable (invalid value)');
		}
		return item.configured != null ? _('%s (configured)').format(item.configured) :
			_('%s (default)').format(item.predicted ?? item.defaultValue);
	};
	const readout = E('dl', { class: 'fpe-settings-readout' }, [
		E('div', {}, [E('dt', {}, _('Predicted First Packet Classification')), E('dd', {}, fmtValue(core.fpc))]),
		E('div', {}, [E('dt', {}, _('Predicted guess on give-up')), E('dd', {}, fmtValue(core.guess_on_giveup, true))]),
		E('div', {}, [E('dt', {}, _('Predicted native library packet budget')),
			E('dd', {}, core.packets_limit?.valid && core.packets_limit?.predicted === '0' ?
				_('Unlimited (0)') : fmtValue(core.packets_limit))])
	]);
	const predictedNote = E('p', { class: 'fpe-annotation' },
		_('Predicted next-start values derived from the saved profile and pinned libnDPI defaults; live libnDPI option values are not read back at runtime.'));
	const expert = advancedSettings(state.advanced, { native: true });
	if (!state.editable) {
		const reason = state.mode === 'unselected_file' ?
			_('An unselected file already exists at %s. Remove, move, or select it in UCI before saving managed native settings.').format(state.managed_path) :
			state.missing ?
				_('The configured native profile %s is missing. Restore the file or clear native_profile in UCI before saving.').format(state.path) :
				state.mode === 'external' ?
					_('This profile is externally managed. Edit its JSON file directly; LuCI will not overwrite it.') :
					!runtime.single ? _('This FPE build does not support native libnDPI profiles.') :
						_('The selected native profile could not be read or validated.');
		return preferences.rememberSection('settings', 'native-profile', E('details',
			{ class: 'fpe-card fpe-section fpe-settings-panel fpe-native-profile-panel' }, [
				E('summary', {}, _('Native libnDPI inspection')),
				E('p', { class: 'fpe-annotation' }, modeLabels[state.mode] || ''),
				E('p', {}, reason),
				...(state.readable ? [predictedNote, readout] : []),
				...(expert ? [expert.node] : [])
			]), true);
	}
	const fpc = choice([['', _('Use upstream default (enable)')], ['enable', _('Enabled')], ['disable', _('Disabled')]],
		core.fpc?.configured ?? '', _('Native First Packet Classification'));
	const guess = choice([
		['', _('Use upstream default (0x3)')],
		['0x0', _('Disabled (0x0)')], ['0x1', _('Port (0x1)')],
		['0x2', _('IP address (0x2)')], ['0x3', _('Port and IP address (0x3)')]
	], core.guess_on_giveup?.configured ?? '', _('Native guess when DPI gives up'));
	const packetsLimit = input('number', core.packets_limit?.configured ?? '', {
		min: 0, max: 255, step: 1, placeholder: _('Default 32'), 'aria-label': _('Native libnDPI packet budget')
	});
	const initial = {
		fpc: fpc.value, guess_on_giveup: guess.value, packets_limit: packetsLimit.value
	};
	let saving = false;
	const save = button(_('Save native inspection settings'), async () => {
		if (!packetsLimit.reportValidity())
			return;
		const changes = {};
		if (fpc.value !== initial.fpc) changes.fpc = fpc.value;
		if (guess.value !== initial.guess_on_giveup) changes.guess_on_giveup = guess.value;
		if (packetsLimit.value.trim() !== initial.packets_limit) changes.packets_limit = packetsLimit.value.trim();
		const options = expert?.changes();
		if (options === null) return;
		if (options && Object.keys(options).length) {
			if (!expert.acknowledged()) {
				expert.node.open = true;
				message(Error(_('Acknowledge the effect on native DPI rules and diagnostics before saving advanced settings.')));
				return;
			}
			changes.advanced = options;
		}
		if (!Object.keys(changes).length) {
			ui.addNotification(null, E('p', {}, _('No native profile changes.')), 'info');
			return;
		}
		saving = save.disabled = true;
		try {
			const reply = result(await saveSettings('native-profile', {
				profile_revision: state.revision, changes, acknowledged: expert?.acknowledged() === true
			}));
			ui.addNotification(null, E('p', {}, reply.warning || (reply.unchanged ? _('No native profile changes.') : _('Native inspection settings saved.'))),
				reply.warning ? 'warning' : 'info');
			if (!reply.unchanged)
				await refresh();
		} catch (error) {
			message(error);
		} finally {
			saving = save.disabled = false;
		}
	}, { class: 'cbi-button cbi-button-apply' });
	const reset = button(_('Reset native inspection fields'), () => {
		fpc.value = '';
		guess.value = '';
		packetsLimit.value = '';
	});
	return preferences.rememberSection('settings', 'native-profile', E('details',
		{ class: 'fpe-card fpe-section fpe-settings-panel fpe-native-profile-panel' }, [
			E('summary', {}, _('Native libnDPI inspection')),
			E('p', { class: 'fpe-annotation' }, modeLabels[state.mode] || ''),
			...(state.extra_count ? [E('p', { class: 'fpe-annotation' },
				_('%d additional custom option(s) in the managed profile will be preserved on save.').format(state.extra_count))] : []),
			predictedNote, readout,
			E('div', { class: 'fpe-settings-fields' }, [
				label(_('First Packet Classification'), fpc, _('Use libnDPI’s early classification hints.')),
				label(_('Guess when DPI gives up'), guess, _('FPE shows guess events and marks confirmed detections.')),
				label(_('Native libnDPI packet budget'), packetsLimit,
					_('0 means unlimited; leave blank for the 32-packet upstream default. nDPId daemon caps and packet export limits do not apply to native mode.'))
			]),
			...(expert ? [expert.node] : []),
			E('div', { class: 'fpe-settings-actions' }, [tools([save, reset]),
				E('small', { class: 'fpe-annotation' },
					_('Validated with fped --check-native-profile before saving. Reloads running native FPE with rollback on failure.'))
			])
		]), preferences.getMode?.() === 'advanced');
}

function advancedSettings(state, { native = false } = {}) {
	if (!state)
		return null;
	const groups = new Map(), fields = new Map();
	const search = input('search', '', { 'aria-label': _('Search advanced settings'), placeholder: _('Search options or native keys') });
	const acknowledgement = input('checkbox');
	const warning = label(native ?
		_('I understand these changes can affect native DPI rules and diagnostics.') :
		_('I understand these changes can affect rules, diagnostics and other nDPId subscribers.'), acknowledgement);
	const valueOf = value => value == null ? _('Default') : String(value);
	for (const option of state.options || []) {
		const key = native ? option.key : option.section + '/' + option.key;
		const initial = option.configured ?? '';
		let control = null;
		if (option.editable && option.kind === 'toggle') {
			control = choice([
				['', option.preset ? _('Use native preset (%s)').format(option.preset) : _('Use upstream default')],
				['enable', _('Enabled')], ['disable', _('Disabled')]
			], initial, option.label);
		} else if (option.editable && option.kind === 'integer') {
			control = input('number', initial, { min: option.min, max: option.max, step: 1,
				placeholder: _('Default %s').format(option.defaultValue), 'aria-label': option.label });
		}
		const nativeKeyLabel = native ? (option.protocol ? option.protocol + '.' + option.name : 'global.' + option.name) :
			'[' + option.section + '] ' + option.key;
		const row = E('div', { class: 'fpe-card' }, [
			...(control ? [label(option.label, control)] : [E('strong', {}, option.label)]),
			E('small', { class: 'fpe-annotation' }, (native ?
				_('Configured: %s · Predicted next start: %s · Upstream default: %s') :
				_('Configured: %s · Effective at startup: %s · Upstream default: %s')).format(
				valueOf(option.configured),
				native ? (option.predicted == null ? _('Unverifiable') : option.predicted) :
					(option.effective == null ? _('See native profile') : option.effective),
				option.defaultValue + (option.units ? ' ' + option.units : ''))),
			E('details', {}, [E('summary', {}, _('Impact and native key')),
				E('p', {}, option.help),
				E('p', {}, [E('code', {}, nativeKeyLabel), ' · ',
					E('a', { href: option.source, target: '_blank', rel: 'noopener noreferrer' }, _('Pinned upstream source'))]),
				...(option.editable ? [E('small', { class: 'fpe-annotation' }, native ?
					_('An effective change reloads running native FPE and clears active native flow state.') :
					_('An effective change restarts running capture. Shared events and external consumers may be affected.'))] : [])
			])
		]);
		if (!groups.has(option.group))
			groups.set(option.group, []);
		const item = { row, control, initial, key, text: (option.label + ' ' + key + ' ' + option.help).toLowerCase() };
		groups.get(option.group).push(item);
		if (control)
			fields.set(key, item);
	}
	const sections = Array.from(groups, ([name, items]) => {
		const reset = items.some(item => item.control) ? button(native ? _('Use defaults / presets for this group') : _('Use upstream defaults for this group'), () => {
			for (const {control} of items)
				if (control) control.value = '';
		}) : null;
		return { items, node: E('details', { class: 'fpe-settings-advanced' }, [
			E('summary', {}, name),
			...(reset ? [tools([reset])] : []),
			E('div', { class: 'fpe-settings-fields' }, items.map(item => item.row))
		]) };
	});
	search.addEventListener('input', () => {
		const term = search.value.trim().toLowerCase();
		for (const {items, node} of sections) {
			for (const item of items)
				item.row.hidden = !item.text.includes(term);
			node.hidden = items.every(item => item.row.hidden);
			if (term && !node.hidden) node.open = true;
		}
	});
	const introText = native ?
		_('Pinned native libnDPI option catalog. Write-only wildcard risk flags (flow_risk.all.info) remain outside managed profiles. Disabling metadata options can change hostname, TLS, or risk-based rule matches.') :
		_('Supported build: %s. Disabling optional metadata can change hostname or risk-based rule matches.').format(state.version);
	const node = E('details', { class: 'fpe-settings-advanced' }, [
		E('summary', {}, native ? _('Advanced native libnDPI options') : _('Advanced nDPI and nDPId options')),
		...(state.available ? [
			E('p', { class: 'fpe-annotation' }, introText),
			search, ...sections.map(section => section.node), ...(fields.size ? [warning] : [])
		] : [E('p', {}, _('Advanced values are unavailable for this build or native profile.'))])
	]);
	return {
		node, acknowledged: () => acknowledgement.checked,
		changes() {
			const values = {};
			for (const {control, initial, key} of fields.values()) {
				if (control.validity.badInput || !control.checkValidity()) {
					node.open = true;
					const section = sections.find(item => item.node.contains(control));
					section.node.hidden = false;
					section.node.open = true;
					control.closest('.fpe-card').hidden = false;
					control.reportValidity();
					return null;
				}
				if (control.value !== initial)
					values[key] = control.value;
			}
			return values;
		}
	};
}

function result(reply) {
	if (!reply || reply.error)
		throw Error(reply?.error || _('The router did not return a result.'));
	return reply;
}
function message(error) {
	ui.addNotification(null, E('p', {}, error.message || String(error)), 'error');
}

function nativeHealth(sample, expectedNative) {
	const status = sample?.available ? sample.status : null;
	if (!status?.native_runtime)
		return !status && expectedNative ? E('p', {}, _('Waiting for a fresh native health sample.')) : null;
	const health = status.native_health;
	const value = count => typeof count === 'number' ? String(count) : _('Unavailable');
	const facts = (data, fields) => E('dl', { class: 'fpe-settings-readout' }, fields.map(([key, label]) =>
		E('div', {}, [E('dt', {}, label), E('dd', {}, value(data?.[key]))])));
	const intakeFields = [
		['pending', _('Pending DPI admissions')], ['retained', _('Retained')], ['committed', _('Committed')],
		['rejected', _('Rejected')], ['expired', _('Expired')]
	];
	const children = [E('h4', {}, _('Native runtime health'))];
	if (!health) {
		children.push(E('p', {}, _('Live native counters are unavailable with this FPE engine.')));
		return E('section', {}, children);
	}
	children.push(E('p', { class: 'fpe-annotation' },
		_('Counters are cumulative since FPE started. Pending admissions and queued DESTROY notices show sampled depth. Worker counters may lag by one status refresh. Recovery discards are separate from kernel capture drops.')));
	const owners = health.owners;
	const aggregate = health.aggregate;
	if (owners && health.sampled_workers < owners.length)
		children.push(E('p', {}, _('Waiting for worker samples (%d of %d available).').format(health.sampled_workers, owners.length)));
	if (aggregate) {
		children.push(facts(aggregate, owners ? [
			['frames', _('Frames handled')], ['unprocessed', _('Frames not processed by DPI')], ['truncated', _('Truncated captures')],
			['ring_packets', _('Ring packets')], ['ring_drops', _('Ring drops')], ['ring_freezes', _('Ring freezes')],
			['recovery_discards', _('Recovery discards')], ['capacity_skips', _('DPI capacity skips')], ['decisions', _('Submitted decisions')]
		] : [
			['pcap_received', _('Captured packets')], ['pcap_drops', _('Capture drops')], ['capacity_skips', _('DPI capacity skips')]
		]));
		children.push(facts(owners ? aggregate : status.native_intake, intakeFields));
	}
	if (health.writer) {
		children.push(E('h5', {}, _('Lifecycle and writer')), facts(health.writer, [
			['destroyed', _('DESTROY notices routed')], ['split_destinations', _('Notices routed to two workers')],
			['destroy_overflows', _('DESTROY queue overflows')], ['stale', _('Stale verdicts discarded')]
		]));
	}
	if (owners) {
		const columns = [
			['frames', _('Frames')], ['ring_drops', _('Ring drops')], ['ring_freezes', _('Ring freezes')],
			['recovery_discards', _('Recovery discards')], ['pending', _('Pending DPI')], ['capacity_skips', _('DPI capacity skips')],
			['destroy_queued', _('DESTROY queued / capacity')], ['destroy_overflows', _('DESTROY overflows')], ['decisions', _('Decisions')]
		];
		children.push(E('div', { class: 'fpe-native-health-table' }, [
			E('table', { class: 'table' }, [
				E('thead', {}, E('tr', { class: 'tr table-titles' },
					[E('th', { scope: 'col', class: 'th' }, _('Worker')), ...columns.map(([, label]) =>
						E('th', { scope: 'col', class: 'th' }, label))])),
				E('tbody', {}, owners.map(owner => E('tr', { class: 'tr' }, [
					E('th', { scope: 'row', class: 'td' }, String(owner.worker + 1)),
					...columns.map(([key]) => E('td', { class: 'td' }, key === 'destroy_queued' ?
						_('%s / %s').format(value(owner[key]), value(owner.destroy_capacity)) : value(owner[key])))
				])))
			])
		]));
	}
	if (health.query) {
		children.push(E('h5', {}, _('Native current-flow queries')), facts(health.query, [
			['requests', _('Requests')], ['pages', _('Pages sent')], ['errors', _('Query errors')],
			['page_timeouts', _('Worker page timeouts')], ['send_failures', _('Reply send failures')]
		]));
	} else {
		children.push(E('p', { class: 'fpe-annotation' }, _('Native query counters are unavailable while the query socket is disabled.')));
	}
	return E('section', {}, children);
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	async load() {
		const [settings] = await Promise.all([getSettings(), preferences.load()]);
		return settings;
	},

	render(settings) {
		this.settings = settings;
		this.performancePanel = performance.panel();
		const settingsDefaults = preferences.defaults('settings');
		settingsDefaults.classList.add('fpe-advanced-only');
		this.body = E('div', {}, this.settingsPage());
		poll.add(() => this.refreshMetrics?.(), 6);
		document.addEventListener('visibilitychange', () => {
			if (this.body?.isConnected && !document.hidden)
				this.refreshMetrics?.();
		});
		const root = E('div', { class: 'fpe-ui fpe-settings' }, [
			E('link', { rel: 'stylesheet', href: L.resource('fpe', 'fpe.css', '?v=41') }),
			E('link', { rel: 'stylesheet', href: L.resource('fpe', 'settings.css', '?v=41') }),
			E('h2', {}, _('FPE Settings')), workspace.navigation('settings'), settingsDefaults, this.performancePanel, this.body
		]);
		preferences.applyUiState?.(root);
		return root;
	},

	settingsPage() {
		const settings = this.settings;
		if (!settings?.config)
			return E('p', {}, settings?.error || _('Settings are unavailable.'));
		const controls = (name, title) => {
			const service = settings.state[name];
			if (!service.installed)
				return E('div', { class: 'fpe-card' }, [E('strong', {}, title), E('div', {}, _('Package unavailable'))]);
			const action = (command, text) => button(text, async ev => {
				const control = ev.currentTarget;
				control.disabled = true;
				try {
					result(await serviceAction(name, command));
					this.settings = result(await getSettings());
					this.body.replaceChildren(this.settingsPage());
				} catch (err) {
					message(err);
					control.disabled = false;
				}
			});
			return E('div', { class: 'fpe-card' }, [
				E('strong', {}, title), E('div', { class: 'fpe-annotation' },
					(service.running ? _('Running') : _('Stopped')) + ' · ' + (service.boot ? _('Starts at boot') : _('Manual startup'))),
				tools([service.running ? action('stop', _('Stop')) : action('start', _('Start')),
					service.boot ? action('disable', _('Disable at boot')) : action('enable', _('Enable at boot'))])
			]);
		};
		const tuningDefaults = { flow_limit: '8192', mark_ttl: '300', retention_seconds: '15' };
		const form = (name, title, fields, { intro = [], groups = [], advanced = [], advancedTitle = _('Advanced settings'), notes = [], hint } = {}) => {
			const names = Object.keys(fields);
			const tuning = names.filter(key => key in tuningDefaults);
			const renderFields = keys => {
				const hasFieldset = keys.some(key => fields[key][1].tagName === 'FIELDSET');
				return E('div', { class: 'fpe-settings-fields' + (hasFieldset ? ' fpe-marking-pair' : '') }, keys.map(key => {
					const field = fields[key][1];
					return field.tagName === 'FIELDSET' || field.type === 'hidden' ? field : label(...fields[key]);
				}));
			};
			const advancedFields = advanced.filter(key => key in fields);
			const advancedSection = advancedFields.length || notes.length ? E('details', { class: 'fpe-settings-advanced' }, [
				E('summary', {}, advancedTitle),
				...notes,
				...(advancedFields.length ? [renderFields(advancedFields)] : [])
			]) : null;
			const groupedFields = groups.flatMap(([, keys]) => keys);
			const remaining = names.filter(key => !advancedFields.includes(key) && !groupedFields.includes(key));
			const read = key => {
				const field = fields[key][1];
				return field.type === 'checkbox' ? (field.checked ? '1' : '0') : field.value.trim();
			};
			const save = button(_('Save settings'), async () => {
				const values = {};
				for (const key of names) {
					const field = fields[key][1];
					if (key === 'retention_seconds' && field.disabled)
						continue;
					if (!field.checkValidity()) {
						if (advancedFields.includes(key))
							advancedSection.open = true;
						field.reportValidity();
						return;
					}
					if (field.tagName === 'FIELDSET') {
						values[key] = Array.from(field.querySelectorAll('input:checked'), check => check.value);
					} else {
						values[key] = read(key);
					}
				}
				if (values.tc_upload && values.tc_wan &&
					['tc_upload','tc_wan'].every(key => values[key].length === initialHooks[key].length &&
						values[key].every(device => initialHooks[key].includes(device)))) {
					delete values.tc_upload;
					delete values.tc_wan;
				}
				save.disabled = true;
				try {
					result(await saveSettings(name, values));
					ui.addNotification(null, E('p', {}, _('Settings saved.')), 'info');
					this.settings = result(await getSettings());
					this.body.replaceChildren(this.settingsPage());
				} catch (err) {
					message(err);
				} finally {
					save.disabled = false;
				}
			}, { class: 'cbi-button cbi-button-apply' });
			const reset = tuning.length ? button(_('Reset tuning fields'), () => {
				for (const key of tuning) {
					const field = fields[key][1];
					if (field.type === 'checkbox')
						field.checked = tuningDefaults[key] === '1';
					else
						field.value = tuningDefaults[key];
				}
				if (advancedSection)
					advancedSection.open = true;
			}) : null;
			return preferences.rememberSection('settings', name, E('details', { class: 'fpe-card fpe-section fpe-settings-panel' }, [
				E('summary', {}, title), ...intro,
				...(groups.length ? [E('div', { class: 'fpe-settings-groups' }, groups.map(([heading, keys]) =>
					E('section', { class: 'fpe-settings-group' }, [E('h4', {}, heading), renderFields(keys.filter(key => key in fields))])
				))] : []),
				...(remaining.length ? [renderFields(remaining)] : []),
				...(advancedSection ? [advancedSection] : []),
				E('div', { class: 'fpe-settings-actions' }, [
					tools(reset ? [save, reset] : [save]),
					...(hint ? [E('small', { class: 'fpe-annotation' }, hint)] : [])
				])
			]), true);
		};
		const toggle = value => {
			const el = input('checkbox');
			el.checked = value === '1';
			return el;
		};
		const number = (value, min, max) => input('number', value, { min, max, required: true });
		const fpe = settings.config.fpe;
		const showHooks = settings.state.fpe.tc_interfaces && fpe.marking_interfaces && !fpe.tc_download;
		const unassignedHooks = fpe.marking_interfaces?.unassigned ?? [];
		const initialHooks = {tc_upload:fpe.tc_upload ?? [],
			tc_wan:fpe.tc_wan?.length ? fpe.tc_wan : fpe.wan ? [fpe.wan] : []};
		const freshHooks = fpe.enabled !== '1' && !initialHooks.tc_upload.length && !initialHooks.tc_wan.length;
		const displayedHooks = freshHooks ? {
			tc_upload: fpe.suggested_interfaces?.lan ?? [],
			tc_wan: fpe.suggested_interfaces?.wan ?? []
		} : initialHooks;
		const metrics = E('p', { role: 'status' });
		const tcDetails = E('div');
		const nativeDetails = E('div');
		const showNativeHealth = sample => {
			const section = nativeHealth(sample, true);
			nativeDetails.replaceChildren(...(section ? [section] : []));
		};
		const diagnostics = settings.state.fpe.limits ? E('details', { class: 'fpe-card fpe-section fpe-settings-panel fpe-settings-advanced' }, [
			E('summary', {}, _('Enforcement diagnostics')), metrics, nativeDetails, tcDetails
		]) : null;
		const diagnosticsVisible = () => !!diagnostics?.isConnected && diagnostics.open && !document.hidden;
		let metricsInflight = false;
		this.refreshMetrics = async () => {
			if (!diagnosticsVisible() || metricsInflight)
				return;
			metricsInflight = true;
			try {
				const sample = await getMetrics();
				if (!diagnosticsVisible())
					return;
				const m = sample?.status;
				showNativeHealth(sample);
				metrics.textContent = sample?.available && m ?
					_('%d of %d marks active · peak %d · expired %d · capacity skips %d · conntrack misses %d · conntrack errors %d · controller write failures %d')
						.format(m.active, m.limit, m.peak, m.expired, m.capacity_skips, m.conntrack_misses, m.conntrack_errors, m.write_errors) :
					_('Waiting for enforcement counters.');
				const tc = sample?.available && m?.tc_bpf;
				if (!tc) {
					tcDetails.replaceChildren();
					return;
				}
				const roles = {upload: _('Upload'), download: _('Download')};
				const hooks = {ingress: _('ingress'), egress: _('egress')};
				const states = {attached: _('Attached'), missing: _('Device missing'), failed: _('Attach failed')};
				const packetLabels = {
					washed: _('Washed to CS0 (unregistered)'),
					mirrored: _('Mirrored external DSCP'),
					rewritten: _('Rewritten'), unchanged: _('Already correct'), preserved: _('Protected DSCP'),
					map_misses: _('No matching decision'), expired: _('Expired decision'), observed: _('Observe only'),
					parser_skips: _('Parser skips, including non-IP and unsupported packets'),
					rewrite_failures: _('Packet rewrite failures')
				};
				tcDetails.replaceChildren(
					E('h4', {}, _('TC BPF attachment health')),
					E('p', {}, _('%d of %d requested hooks attached').format(tc.attached, tc.requested)),
					E('ul', {}, tc.hooks.map(item => E('li', {},
						_('%s · %s · %s · %s').format(roles[item.direction], item.device,
							hooks[item.hook], states[item.state]) + (item.error ? ' — ' + item.error : '')))),
					E('h4', {}, _('TC BPF packet counters')),
					tc.packets ? E('div', {}, [
						E('p', {}, _('Totals across all hooks since FPE started. One grouped buffer can represent multiple packets.')),
						E('ul', {}, Object.entries(packetLabels).map(([key, label]) =>
							E('li', {}, _('%s · %s').format(label, String(tc.packets[key] ?? 0)))))
					]) : E('p', {}, _('Packet counters unavailable.'))
				);
			} catch (err) {
				if (!diagnosticsVisible())
					return;
				metrics.textContent = _('Enforcement counters unavailable.');
				tcDetails.replaceChildren();
				showNativeHealth(null);
			} finally {
				metricsInflight = false;
			}
		};
		if (diagnostics)
			diagnostics.addEventListener('toggle', () => { if (diagnostics.open) this.refreshMetrics(); });
		const runtime = settings.state.fpe.runtime;
		const reloadPage = async () => {
			this.settings = result(await getSettings());
			this.body.replaceChildren(this.settingsPage());
		};
		const runtimeSection = runtimePanel(runtime, reloadPage);
		const nativeInspection = nativeProfilePanel(runtime, reloadPage);
		const svc = settings.state.fpe;
		const presetsPanel = (() => {
			if (!runtime)
				return null;
			const cfg = runtime.configured || {};
			const eff = runtime.effective || {};
			const parallel = runtime.parallel === true;
			const timestampSupported = runtime.timestamp_supported === true;
			const btfReady = Boolean(eff.btf_vmlinux && eff.btf_nf_conntrack && eff.kallsyms_available);
			const canApply = Boolean(svc.installed && runtime.supported && runtime.single && runtime.backend === 'tc-bpf');
			const autoCt = timestampSupported ? 'timestamp' : 'standard';
			const autoEarly = btfReady ? '1' : '0';
			const profiles = [
				{
					id: 'compact',
					title: _('Compact Router'),
					hardware: _('2–4 cores · 256–512 MiB RAM · up to 500 Mbps'),
					examples: _('OpenWrt One, Flint 2, RPi 4, entry ARM64'),
					fpe: { flow_limit: '8192', mark_ttl: '300', retention: '1', retention_seconds: '15' },
					runtime: {
						native_workers: '1',
						native_conntrack_mode: 'standard',
						early_marking: '0',
						strict_wash: '0',
						dscp_mirror: '1',
						native_recent_flows: '256'
					},
					specs: [_('1 worker'), _('8,192 flows'), _('Standard CT'), _('Stock TCX'), _('256 recent')]
				},
				{
					id: 'performance',
					title: _('Performance Router'),
					hardware: _('4–8 cores · 2–8 GiB RAM · 1–2.5 Gbps'),
					examples: _('NanoPi R6S, Orange Pi 5, RPi 5'),
					fpe: { flow_limit: '16384', mark_ttl: '300', retention: '1', retention_seconds: '15' },
					runtime: {
						native_workers: parallel ? '2' : '1',
						...(parallel ? { native_ring_blocks: '32', native_ring_retire_ms: '6' } : {}),
						native_conntrack_mode: autoCt,
						early_marking: autoEarly,
						strict_wash: '0',
						dscp_mirror: '1',
						native_recent_flows: '256'
					},
					specs: [
						parallel ? _('2 workers · 32 blocks · 6 ms') : _('1 worker'),
						_('16,384 flows'),
						autoCt === 'timestamp' ? _('Timestamp CT') : _('Standard CT'),
						autoEarly === '1' ? _('Early bidirectional') : _('Stock TCX'),
						_('256 recent')
					]
				},
				{
					id: 'multigig',
					title: _('Multi-Gig Appliance'),
					hardware: _('4–8+ cores · 4+ GiB RAM · 2.5–10 Gbps'),
					examples: _('x86_64 mini-PCs (N100, N305), high-core gateways'),
					fpe: { flow_limit: '32768', mark_ttl: '300', retention: '1', retention_seconds: '15' },
					runtime: {
						native_workers: parallel ? '4' : '1',
						...(parallel ? { native_ring_blocks: '64', native_ring_retire_ms: '4' } : {}),
						native_conntrack_mode: autoCt,
						early_marking: autoEarly,
						strict_wash: '0',
						dscp_mirror: '1',
						native_recent_flows: '512'
					},
					specs: [
						parallel ? _('4 workers · 64 blocks · 4 ms') : _('1 worker'),
						_('32,768 flows'),
						autoCt === 'timestamp' ? _('Timestamp CT') : _('Standard CT'),
						autoEarly === '1' ? _('Early bidirectional') : _('Stock TCX'),
						_('512 recent')
					]
				}
			];
			const curCt = cfg.native_conntrack_mode || (timestampSupported ? 'timestamp' : 'standard');
			const curMirror = cfg.dscp_mirror === '0' ? '0' : '1';
			const curRetainSec = String(fpe.retention_seconds ?? '15');
			const matchesProfile = p => {
				if (svc.limits && (String(fpe.flow_limit) !== p.fpe.flow_limit || String(fpe.mark_ttl) !== p.fpe.mark_ttl))
					return false;
				if (String(fpe.retention) !== p.fpe.retention || curRetainSec !== p.fpe.retention_seconds)
					return false;
				if (String(cfg.native_workers || '1') !== p.runtime.native_workers)
					return false;
				if (curCt !== p.runtime.native_conntrack_mode ||
					String(cfg.early_marking || '0') !== p.runtime.early_marking ||
					String(cfg.strict_wash || '0') !== p.runtime.strict_wash ||
					curMirror !== p.runtime.dscp_mirror ||
					String(cfg.native_recent_flows ?? '256') !== p.runtime.native_recent_flows)
					return false;
				if (Number(p.runtime.native_workers) >= 2) {
					if (String(cfg.native_ring_blocks || '') !== p.runtime.native_ring_blocks)
						return false;
					if (String(cfg.native_ring_retire_ms || '20') !== p.runtime.native_ring_retire_ms)
						return false;
				}
				return true;
			};
			const activeProfile = profiles.find(matchesProfile) || null;
			const buttons = [];
			let busy = false;
			const applyProfile = async p => {
				if (busy || !canApply) return;
				busy = true;
				for (const btn of buttons) btn.disabled = true;
				try {
					const fpePayload = {
						enabled: fpe.enabled === '1' ? '1' : '0',
						wan: fpe.wan || (fpe.tc_wan?.[0] ?? ''),
						zone: String(fpe.zone ?? '0'),
						retention: p.fpe.retention,
						retention_seconds: p.fpe.retention_seconds,
						...(svc.limits ? { flow_limit: p.fpe.flow_limit, mark_ttl: p.fpe.mark_ttl } : {})
					};
					const fpeChanged = fpePayload.retention !== String(fpe.retention) ||
						fpePayload.retention_seconds !== curRetainSec ||
						(svc.limits && (fpePayload.flow_limit !== String(fpe.flow_limit) || fpePayload.mark_ttl !== String(fpe.mark_ttl)));
					if (fpeChanged)
						result(await saveSettings('fpe', fpePayload));

					const targetWorkers = Number(p.runtime.native_workers);
					const captureDev = cfg.native_capture || runtime.capture_interfaces?.defaultDevice ||
						fpe.tc_upload?.[0] || fpe.suggested_interfaces?.lan?.[0] || '';
					if (!captureDev)
						throw Error(_('Select a capture interface before applying a hardware profile.'));
					const savedWorkerCpus = String(cfg.native_worker_cpus || '');
					const workerCpuCount = savedWorkerCpus ? savedWorkerCpus.split(';').length : 0;
					const rtPayload = {
						dpi_source: 'native',
						live_source: 'native',
						native_capture: captureDev,
						native_capture_side: cfg.native_capture_side || 'lan',
						native_conntrack_mode: p.runtime.native_conntrack_mode,
						early_marking: p.runtime.early_marking,
						strict_wash: p.runtime.strict_wash,
						dscp_mirror: p.runtime.dscp_mirror,
						native_workers: p.runtime.native_workers,
						native_writer_cpus: String(cfg.native_writer_cpus || ''),
						native_flow_query: cfg.native_flow_query === '0' ? '0' : '1',
						native_evidence: cfg.native_evidence === '1' ? '1' : '0',
						native_recent_flows: p.runtime.native_recent_flows,
						native_recent_ttl: String(cfg.native_recent_ttl ?? '300')
					};
					if (targetWorkers > 1) {
						rtPayload.native_ring_blocks = p.runtime.native_ring_blocks;
						rtPayload.native_ring_retire_ms = p.runtime.native_ring_retire_ms;
						rtPayload.native_worker_cpus = workerCpuCount === targetWorkers ? savedWorkerCpus : '';
					}
					const rtReply = result(await saveSettings('native-runtime', rtPayload));
					const changed = fpeChanged || !rtReply.unchanged;
					ui.addNotification(null, E('p', {}, changed
						? _('Applied "%s" hardware profile.').format(p.title)
						: _('"%s" profile is already active.').format(p.title)), 'info');
					if (changed)
						await reloadPage();
				} catch (err) {
					message(err);
				} finally {
					busy = false;
					for (const btn of buttons) btn.disabled = !canApply;
				}
			};
			const tiles = profiles.map(p => {
				const isActive = activeProfile?.id === p.id;
				const applyBtn = button(isActive ? _('Active profile') : _('Apply profile'), () => applyProfile(p), {
					class: 'cbi-button' + (isActive ? '' : ' cbi-button-action'),
					disabled: !canApply || isActive,
					'data-fpe-preset': p.id
				});
				if (!isActive) buttons.push(applyBtn);
				return E('article', { class: 'fpe-preset-tile' + (isActive ? ' is-active' : '') }, [
					E('div', { class: 'fpe-preset-body' }, [
						E('div', { class: 'fpe-preset-top' }, [
							E('h4', { class: 'fpe-preset-title' }, p.title),
							...(isActive ? [E('span', { class: 'fpe-pill fpe-pill-early' }, _('Active'))] : [])
						]),
						E('div', { class: 'fpe-preset-hw' }, p.hardware),
						E('div', { class: 'fpe-preset-examples' }, p.examples),
						E('div', { class: 'fpe-preset-specs' }, p.specs.map(spec => E('span', { class: 'fpe-badge' }, spec)))
					]),
					E('div', { class: 'fpe-preset-foot' }, [applyBtn])
				]);
			});
			return E('section', { class: 'fpe-card fpe-section fpe-presets-card', 'aria-label': _('Hardware performance profile') }, [
				E('div', { class: 'fpe-presets-head' }, [
					E('div', {}, [
						E('h3', {}, _('Hardware Performance Profile')),
						E('p', { class: 'fpe-annotation' }, _('Quickly tune workers, flow table capacity, ring depth, and kernel features for your hardware. Preserves interfaces, rules, and compatible CPU pinning.'))
					]),
					E('span', { class: 'fpe-pill ' + (activeProfile ? 'fpe-pill-early' : 'fpe-pill-best-effort') },
						activeProfile ? _('Profile: %s').format(activeProfile.title) : _('Profile: Custom'))
				]),
				E('div', { class: 'fpe-presets-grid' }, tiles)
			]);
		})();
		const heroAction = (command, labelText, extraClass = '') => button(labelText, async ev => {
			const control = ev.currentTarget;
			control.disabled = true;
			try {
				result(await serviceAction('fpe', command));
				this.settings = result(await getSettings());
				this.body.replaceChildren(this.settingsPage());
			} catch (err) {
				message(err);
				control.disabled = false;
			}
		}, extraClass ? { class: 'cbi-button ' + extraClass } : {});
		const effInfo = runtime?.effective || {};
		const markInfo = runtime?.marking || runtime?.tc_bpf || {};
		const cfgInfo = runtime?.configured || {};
		const effMarkMode = markInfo.mode || effInfo.marking_mode || markInfo.marking_mode || '';
		const markMode = effMarkMode === 'early' ? _('Early bidirectional') :
			effMarkMode === 'stock' ? _('Stock TCX') :
			cfgInfo.early_marking === '1' ? _('Early (configured)') : _('Stock TCX');
		const earlyCount = Number.isInteger(markInfo.early_rules) ? markInfo.early_rules : 0;
		const earlyWhy = markInfo.early_reason;
		const markSub = earlyCount > 0 ? _(' (%d rules)').format(earlyCount) :
			effMarkMode === 'stock' && cfgInfo.early_marking === '1' && earlyWhy && earlyWhy !== 'disabled' ? ' · ' + earlyWhy : '';
		const effCtMode = effInfo.conntrack_effective_mode || effInfo.conntrack_mode || '';
		const ctMode = effCtMode === 'timestamp' ? _('Timestamp-assisted') :
			effCtMode === 'standard' ? _('Standard') :
			cfgInfo.native_conntrack_mode === 'timestamp' ? _('Timestamp-assisted') : _('Standard');
		const capSummary = (cfgInfo.native_capture || '—') + (cfgInfo.native_workers ? ' · ' + cfgInfo.native_workers + 'w' : '');
		const heroCard = E('section', { class: 'fpe-hero-card fpe-modern-only', 'aria-label': _('FPE engine status') }, [
			E('div', { class: 'fpe-hero-top' }, [
				E('div', { class: 'fpe-hero-title' }, [
					E('h3', {}, _('FPE Enforcement Engine')),
					E('span', { class: 'fpe-pill ' + (svc.running ? 'fpe-pill-early' : 'fpe-pill-voice') },
						svc.running ? _('Running') : _('Stopped')),
					E('span', { class: 'fpe-pill fpe-pill-bulk' },
						svc.boot ? _('Starts at boot') : _('Manual startup'))
				]),
				svc.installed ? tools([
					svc.running ? heroAction('stop', _('Stop')) : heroAction('start', _('Start'), 'cbi-button-apply'),
					...(svc.running ? [heroAction('restart', _('Restart'))] : []),
					svc.boot ? heroAction('disable', _('Disable at boot')) : heroAction('enable', _('Enable at boot'))
				]) : E('span', { class: 'fpe-annotation' }, _('Package unavailable'))
			]),
			E('div', { class: 'fpe-hero-metrics' }, [
				E('div', { class: 'fpe-hero-metric' }, [
					E('div', { class: 'fpe-hero-metric-label' }, _('Marking mode')),
					E('div', { class: 'fpe-hero-metric-val' }, markMode + markSub)
				]),
				E('div', { class: 'fpe-hero-metric' }, [
					E('div', { class: 'fpe-hero-metric-label' }, _('Conntrack admission')),
					E('div', { class: 'fpe-hero-metric-val' }, ctMode)
				]),
				E('div', { class: 'fpe-hero-metric' }, [
					E('div', { class: 'fpe-hero-metric-label' }, _('Capture & workers')),
					E('div', { class: 'fpe-hero-metric-val' }, capSummary)
				])
			])
		]);
		const classicServices = E('div', { class: 'fpe-classic-only' }, [
			E('h3', {}, _('Services')),
			E('div', { class: 'fpe-settings-services' }, [
				controls('fpe', _('FPE enforcement'))
			])
		]);
		const retentionToggle = toggle(fpe.retention);
		const retentionSecondsInput = number(fpe.retention_seconds ?? '15', 1, 3600);
		const syncRetentionWindow = () => { retentionSecondsInput.disabled = !retentionToggle.checked; };
		retentionToggle.addEventListener('change', syncRetentionWindow);
		syncRetentionWindow();
		const enforcementPanel = form('fpe', _('FPE enforcement'), {
			enabled: [_('Allow FPE to mark traffic'), toggle(fpe.enabled)],
			retention: [_('Default follow-up DSCP inheritance'), retentionToggle,
				_('Temporarily carry a prior DSCP mark onto immediate reconnects that reuse the same addresses and ports until DPI confirms or withdraws it. Individual rules can override this setting.')],
			retention_seconds: [_('Default inheritance window (seconds)'), retentionSecondsInput,
				_('How long an exact address/port tuple stays eligible to inherit after a prior flow ends (1–3600; default 15 s). Inherited marks never renew on activity and are replaced or withdrawn once DPI finishes.')],
			wan: [_('WAN interface'), input(showHooks ? 'hidden' : 'text', fpe.wan,
				{ placeholder: fpe.wan_hint, maxlength: 15 })],
			...(showHooks ? {
				tc_upload: ['', markingChoices(_('LAN upload marking'), fpe.marking_interfaces.lan, unassignedHooks, displayedHooks.tc_upload,
					_('Select a bridge or its individual ports.'))],
				tc_wan: ['', markingChoices(_('WAN download marking'), fpe.marking_interfaces.wan, unassignedHooks, displayedHooks.tc_wan,
					_('Select each internet-facing device to mark before shaping.'))]
			} : {}),
			zone: [_('Conntrack zone'), number(fpe.zone, 0, 65535)],
			...(settings.state.fpe.limits ? {
				flow_limit: [_('Active marking decisions'), number(fpe.flow_limit, 1, 65536)],
				mark_ttl: [_('Mark lifetime in seconds'), number(fpe.mark_ttl, 1, 3600)]
			} : {})
		}, {
			groups: [
				[_('Policy'), ['enabled', 'retention', 'retention_seconds']]
			],
			advanced: ['zone', ...(settings.state.fpe.limits ? ['flow_limit', 'mark_ttl'] : [])],
			advancedTitle: _('Conntrack & marking limits (Advanced)'),
			hint: settings.policy.external ? _('FPE uses a custom policy or inline rule. Saving reloads FPE.') :
				_('Saving these settings reloads FPE. Use Rules to edit the policy.')
		});
		const classicInput = input('checkbox');
		classicInput.checked = preferences.getLayout?.() === 'classic';
		classicInput.addEventListener('change', () => {
			preferences.setLayout?.(classicInput.checked ? 'classic' : 'modern');
		});
		window.addEventListener('fpe-ui-state-change', () => {
			classicInput.checked = preferences.getLayout?.() === 'classic';
		});
		const appearancePanel = preferences.rememberSection('settings', 'appearance', E('details', {
			class: 'fpe-card fpe-section fpe-settings-panel fpe-classic-toggle-panel'
		}, [
			E('summary', {}, _('Interface appearance')),
			E('div', { class: 'fpe-settings-fields' }, [
				label(_('Classic LuCI layout (regression fallback)'), classicInput,
					_('Bypasses modern FPE styling across all FPE views and renders the original utilitarian LuCI layout. Stored locally in this browser.'))
			])
		]));
		const readiness = settings.readiness;
		const readinessItems = [];
		if (readiness?.flow_offloading || readiness?.flow_offloading_hw) {
			const kind = readiness.flow_offloading_hw ? _('Hardware flow offloading') : _('Software flow offloading');
			readinessItems.push(E('div', { class: 'fpe-readiness-banner fpe-readiness-error', role: 'alert' }, [
				E('div', {}, [
					E('strong', {}, _('%s is enabled in Firewall settings').format(kind)),
					E('span', {}, _('Offloaded flows bypass Linux TC ingress and AF_PACKET, preventing FPE from classifying or marking them. Set flow_offloading=0 in OpenWrt Firewall settings.'))
				]),
				E('a', { class: 'cbi-button', href: L.url('admin', 'network', 'firewall') }, _('Open Firewall'))
			]));
		}
		if (readiness?.cake_wash) {
			const devs = Array.isArray(readiness.cake_wash_devices) && readiness.cake_wash_devices.length ?
				readiness.cake_wash_devices.join(', ') : _('CAKE interface');
			readinessItems.push(E('div', { class: 'fpe-readiness-banner fpe-readiness-warn', role: 'status' }, [
				E('div', {}, [
					E('strong', {}, _('CAKE DSCP wash is active on %s').format(devs)),
					E('span', {}, _('CAKE wash zeroes incoming DSCP marks before shaping. Set nowash in your SQM/CAKE configuration so FPE marks reach CAKE tins.'))
				]),
				E('a', { class: 'cbi-button', href: L.url('admin', 'status', 'fpe-queues') }, _('Inspect Queues'))
			]));
		}
		if (readiness?.cake_checked && !readiness.cake_present && svc.running) {
			readinessItems.push(E('div', { class: 'fpe-readiness-banner fpe-readiness-info', role: 'status' }, [
				E('div', {}, [
					E('strong', {}, _('No CAKE qdisc detected')),
					E('span', {}, _('FPE is marking DSCP headers, which requires a DiffServ-aware shaper such as SQM/CAKE (layer_cake.qos) to prioritize traffic during congestion.'))
				]),
				E('a', { class: 'cbi-button', href: L.url('admin', 'status', 'fpe-queues') }, _('Queue Statistics'))
			]));
		}
		const readinessStack = readinessItems.length ?
			E('section', { class: 'fpe-readiness-stack', 'aria-label': _('System readiness') }, readinessItems) : null;
		return E('section', { class: 'fpe-section' }, [
			...(readinessStack ? [readinessStack] : []),
			heroCard,
			classicServices,
			...(presetsPanel ? [presetsPanel] : []),
			enforcementPanel, runtimeSection, nativeInspection,
			...(diagnostics ? [diagnostics] : []),
			appearancePanel
		]);
	}
});
