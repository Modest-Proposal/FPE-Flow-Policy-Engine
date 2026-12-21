'use strict';

import * as fs from 'fs';

const librarySource = 'https://github.com/ntop/nDPI/blob/c8443f9747efa204fe8673f1fae99f462267d1f5/src/lib/ndpi_config.c';
const measured = 'https://github.com/Modest-Proposal/FPE-nDPI/issues/83#issuecomment-7505468840';

const diagnostic = [
    ['ndpi', 'flow_risk.all.info', 'Risk explanations', 'Controls explanatory strings and their allocations. Risk flags remain enabled. Per-risk overrides need native configuration.'],
    ['protos', 'bittorrent.metadata.hash', 'BitTorrent info hash', 'Disabling this omits the hash value and may skip extra BitTorrent inspection. Some consumers still receive an empty hash field.'],
    ['protos', 'http.metadata.req.referer', 'HTTP referrer', 'Disabling this omits the recorded referrer. Rules and external diagnostics that read it can stop matching.'],
    ['protos', 'http.metadata.req.username', 'HTTP username', 'Disabling this omits extracted HTTP usernames from metadata.'],
    ['protos', 'http.metadata.req.password', 'HTTP password', 'Disabling this omits extracted HTTP passwords from metadata.'],
    ['protos', 'http.metadata.resp.server', 'HTTP server header', 'Disabling this omits the HTTP response server header from metadata.'],
    ['protos', 'sip.metadata.attribute.from', 'SIP sender', 'Disabling this omits the parsed SIP From attribute.'],
    ['protos', 'sip.metadata.attribute.from_imsi', 'SIP sender IMSI', 'Disabling this omits the sender subscriber identity extracted from SIP.'],
    ['protos', 'sip.metadata.attribute.to', 'SIP recipient', 'Disabling this omits the parsed SIP To attribute.'],
    ['protos', 'sip.metadata.attribute.to_imsi', 'SIP recipient IMSI', 'Disabling this omits the recipient subscriber identity extracted from SIP.'],
    ['protos', 'ssdp.metadata', 'SSDP metadata', 'Disabling this can remove a hostname and change hostname rules. The #83 diagnostic group reproduced this on one SSDP flow.'],
    ['protos', 'ntp.metadata', 'NTP metadata', 'Disabling this omits optional NTP details used by diagnostic consumers.']
];
const tls = [
    ['sha1_fingerprint', 'Certificate SHA-1', 'Disabling this skips computing the certificate SHA-1 and removes its value from diagnostics.'],
    ['ja3s_fingerprint', 'Server JA3S', 'Disabling this skips the server JA3S calculation. Client JA4 remains independent.'],
    ['cert_server_names', 'Certificate server names', 'Disabling this stops retaining certificate names in telemetry. Later hostname and certificate evidence can differ.'],
    ['cert_validity', 'Certificate validity dates', 'Disabling this omits recorded certificate validity dates. Certificate risk outcomes can differ as inspection changes.'],
    ['cert_issuer', 'Certificate issuer', 'Disabling this omits the issuer name from certificate details.'],
    ['cert_subject', 'Certificate subject', 'Disabling this omits the subject name from certificate details.'],
    ['alpn_negotiated', 'Negotiated ALPN', 'Disabling this omits the server-negotiated ALPN. Client-advertised ALPN is separate.'],
    ['cipher', 'Negotiated cipher', 'Disabling this omits the negotiated cipher and can change later inspection and risk evidence.'],
    ['browser', 'Browser fingerprint hints', 'Disabling this omits browser hints from TLS metadata.'],
    ['versions_supported', 'Advertised TLS versions', 'Disabling this omits supported-version metadata.']
];

function toggle(group, section, key, label, help) {
    return { group, section, key, label, help, kind: 'toggle', defaultValue: 'enable', source: librarySource };
};

export const catalog = [
    ...map(diagnostic, row => toggle('Diagnostic metadata', ...row)),
    ...map(tls, row => toggle('TLS server details', 'protos', 'tls.metadata.' + row[0], row[1], row[2])),
    { group: 'Protocol refinement', section: 'protos', key: 'stun.max_packets_extra_dissection',
      label: 'STUN extra inspection budget', kind: 'integer', min: 0, max: 255, defaultValue: '6', units: 'packets',
      source: librarySource, help: 'Higher budgets can improve late app or media recognition and cost more inspection. Lower budgets can miss refinement. This setting was held fixed in #83.' },
    toggle('Protocol refinement', 'protos', 'dns.process_response', 'DNS response processing',
      'DNS responses feed hostname and address correlation and First Packet Classification. Disabling can reduce parsing and lose identification cues. This setting was held fixed in #83.')
];

export function interfaceName(value) {
    return type(value) == 'string' && !!match(value, /^[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}$/);
};

function integer(value, min, max) {
    return type(value) == 'string' && match(value, /^[0-9]{1,5}$/) && int(value, 10) >= min && int(value, 10) <= max;
};

function advancedValue(option, value) {
    return option.kind == 'toggle' ? (value == 'enable' || value == 'disable') :
        option.kind == 'integer' && integer(value, option.min, option.max);
};

export const nativeProfilePath = '/etc/fpe/native-profile.json';
const nativeCoreOptions = [
    { key: 'fpc', protocol: null, name: 'fpc', kind: 'toggle', defaultValue: 'enable' },
    { key: 'guess_on_giveup', protocol: null, name: 'dpi.guess_on_giveup', kind: 'guess', defaultValue: '0x3' },
    { key: 'packets_limit', protocol: null, name: 'packets_limit_per_flow', kind: 'integer', min: 0, max: 255, defaultValue: '32' }
];
const nativeTlsOptions = [
    { group: 'TLS inspection (native presets)', protocol: 'tls', name: 'application_blocks_tracking',
      key: 'tls/application_blocks_tracking', label: 'TLS application block tracking',
      kind: 'toggle', defaultValue: 'disable', preset: 'enable', source: librarySource,
      help: 'FPE enables this native preset by default for post-handshake TLS recognition. Unlike nDPId, native libnDPI allows overriding it.' },
    { group: 'TLS inspection (native presets)', protocol: 'tls', name: 'certificate_expiration_threshold',
      key: 'tls/certificate_expiration_threshold', label: 'TLS certificate expiry threshold',
      kind: 'integer', min: 0, max: 3650, defaultValue: '30', units: 'days', source: librarySource,
      help: 'Days before certificate expiry to flag risk. Native libnDPI keeps the 30-day upstream default unless overridden.' }
];

function nativeOptionSpec(option) {
    if (option.key == 'flow_risk.all.info' || 'effective' in option)
        return null;
    if (option.section == 'ndpi')
        return { ...option, protocol: null, name: option.key, key: 'global/' + option.key };
    if (option.section == 'protos') {
        const dot = index(option.key, '.');
        if (dot <= 0)
            return null;
        const protocol = substr(option.key, 0, dot), name = substr(option.key, dot + 1);
        return { ...option, protocol, name, key: protocol + '/' + name };
    }
    return null;
};

const nativeAdvancedCatalog = [
    ...nativeTlsOptions,
    ...filter(map(catalog, nativeOptionSpec), item => item != null)
];

function nativeOptionId(protocol, name) {
    return (protocol || 'global') + '/' + name;
};

function nativeTextValid(value) {
    return type(value) == 'string' && length(value) > 0 && length(value) <= 255 && !match(value, /[\r\n\t]/);
};

export function readNativeProfile(path) {
    const file = path && fs.stat(path);
    if (file?.type != 'file' || file.size > 65536)
        return null;
    const data = fs.readfile(path, 65537);
    if (data == null || length(data) > 65536)
        return null;
    let doc;
    try { doc = json(data); } catch (e) { return null; }
    if (type(doc) != 'object' || length(keys(doc)) != 1 || type(doc.options) != 'array' || length(doc.options) > 128)
        return null;
    const options = [], values = {};
    for (let entry in doc.options) {
        if (type(entry) != 'object' || !nativeTextValid(entry.name) || !nativeTextValid(entry.value))
            return null;
        const scoped = 'protocol' in entry;
        if (scoped && !nativeTextValid(entry.protocol))
            return null;
        if (length(keys(entry)) != (scoped ? 3 : 2))
            return null;
        const clean = scoped ? { protocol: entry.protocol, name: entry.name, value: entry.value } :
            { name: entry.name, value: entry.value };
        push(options, clean);
        values[nativeOptionId(scoped ? entry.protocol : null, entry.name)] = entry.value;
    }
    return { data, options, values };
};

function nativeValueValid(spec, value) {
    if (spec.kind == 'guess')
        return !!match(value, /^0x[0-3]$/);
    return advancedValue(spec, value);
};

export function nativeProfileReadback(path, supported) {
    const selected = path || '';
    const unselectedFile = !selected && !!fs.stat(nativeProfilePath);
    const mode = unselectedFile ? 'unselected_file' : !selected ? 'default' :
        selected == nativeProfilePath ? 'managed' : 'external';
    const exists = !!selected && !!fs.stat(selected);
    const missing = !!selected && !exists;
    const parsed = exists ? readNativeProfile(selected) : mode == 'default' ? { data: '', options: [], values: {} } : null;
    const readable = !!parsed;
    const editable = !!supported && readable && (mode == 'default' || mode == 'managed');
    const values = parsed?.values ?? {};
    const core = {};
    for (let spec in nativeCoreOptions) {
        const id = nativeOptionId(spec.protocol, spec.name);
        const configured = readable ? (values[id] ?? null) : null;
        const valid = readable && (configured == null || nativeValueValid(spec, configured));
        core[spec.key] = {
            configured, defaultValue: spec.defaultValue,
            predicted: valid ? (configured ?? spec.defaultValue) : null,
            valid
        };
    }
    const known = {};
    for (let spec in nativeCoreOptions)
        known[nativeOptionId(spec.protocol, spec.name)] = true;
    const options = map(nativeAdvancedCatalog, spec => {
        const id = nativeOptionId(spec.protocol, spec.name);
        known[id] = true;
        const configured = readable ? (values[id] ?? null) : null;
        const valid = readable && (configured == null || nativeValueValid(spec, configured));
        return {
            group: spec.group, key: id, protocol: spec.protocol, name: spec.name,
            label: spec.label, help: spec.help, kind: spec.kind,
            ...(spec.min != null ? { min: spec.min, max: spec.max } : {}),
            ...(spec.units ? { units: spec.units } : {}),
            defaultValue: spec.defaultValue,
            ...(spec.preset ? { preset: spec.preset } : {}),
            configured,
            predicted: valid ? (configured ?? spec.preset ?? spec.defaultValue) : null,
            valid,
            editable: editable && valid,
            source: spec.source
        };
    });
    const extraCount = readable ? length(filter(parsed.options, entry => !known[nativeOptionId(entry.protocol ?? null, entry.name)])) : 0;
    return {
        mode, path: selected, managed_path: nativeProfilePath,
        missing, unselected_file: unselectedFile,
        readable, editable, revision: readable ? parsed.data : '',
        extra_count: extraCount,
        core,
        advanced: { available: !!supported && readable, measured, options }
    };
};

export function prepareNativeProfile(current, changes) {
    if (type(changes) != 'object')
        return null;
    const edits = {};
    const coreMap = {}, advMap = {};
    for (let spec in nativeCoreOptions) coreMap[spec.key] = spec;
    for (let spec in nativeAdvancedCatalog) advMap[nativeOptionId(spec.protocol, spec.name)] = spec;

    for (let key, value in changes) {
        if (key == 'advanced') {
            if (type(value) != 'object')
                return null;
            for (let id, selected in value) {
                const spec = advMap[id];
                if (!spec || type(selected) != 'string' || (selected != '' && !nativeValueValid(spec, selected)))
                    return null;
                edits[id] = selected == '' ? null : spec.kind == 'integer' ? '' + int(selected, 10) : selected;
            }
            continue;
        }
        const spec = coreMap[key];
        if (!spec || type(value) != 'string')
            return null;
        const id = nativeOptionId(spec.protocol, spec.name);
        if (value == '') {
            edits[id] = null;
            continue;
        }
        if (spec.kind == 'toggle') {
            const norm = value == '1' ? 'enable' : value == '0' ? 'disable' : value;
            if (norm != 'enable' && norm != 'disable')
                return null;
            edits[id] = norm;
        } else if (spec.kind == 'guess') {
            const norm = match(value, /^[0-3]$/) ? '0x' + value : value;
            if (!nativeValueValid(spec, norm))
                return null;
            edits[id] = norm;
        } else {
            if (!nativeValueValid(spec, value))
                return null;
            edits[id] = '' + int(value, 10);
        }
    }

    const updated = [];
    const seen = {};
    for (let entry in (current?.options ?? [])) {
        const id = nativeOptionId(entry.protocol ?? null, entry.name);
        if (id in edits) {
            if (edits[id] != null && !seen[id]) {
                push(updated, entry.protocol ? { protocol: entry.protocol, name: entry.name, value: edits[id] } :
                    { name: entry.name, value: edits[id] });
            }
            seen[id] = true;
        } else {
            push(updated, entry);
        }
    }
    for (let id, value in edits) {
        if (seen[id] || value == null)
            continue;
        const spec = advMap[id] ?? filter(nativeCoreOptions, item => nativeOptionId(item.protocol, item.name) == id)[0];
        if (!spec)
            return null;
        push(updated, spec.protocol ? { protocol: spec.protocol, name: spec.name, value } :
            { name: spec.name, value });
    }
    if (length(updated) > 128)
        return null;
    const text = sprintf('{"options":%J}\n', updated);
    if (length(text) > 65536)
        return null;
    return { options: updated, data: text, empty: length(updated) == 0 };
};
