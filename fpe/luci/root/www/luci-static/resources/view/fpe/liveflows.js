// SPDX-License-Identifier: Apache-2.0
'use strict';
'require view';
'require rpc';
'require ui';
'require fpe.workspace as workspace';
'require fpe.provider as provider';
'require fpe.preferences as preferences';
'require fpe.evidence as evidence';
'require fpe.cake as cake';
'require poll';

const getSettings = rpc.declare({ object: 'luci.fpe', method: 'settings' });
const saveSettings = rpc.declare({ object: 'luci.fpe', method: 'save_settings', params: ['component', 'values'] });
const serviceAction = rpc.declare({ object: 'luci.fpe', method: 'service', params: ['name', 'action'] });

function str(v) {
    return v == null ? '' : String(v);
}

function num(v) {
    return Math.max(0, Number(v) || 0);
}

function text(tag, value, attrs) {
    var el = E(tag, attrs || {});
    el.textContent = str(value);
    return el;
}

function proto(n) {
    return ({
        0: 'Unknown',
        1: 'ICMP',
        6: 'TCP',
        17: 'UDP',
        47: 'GRE',
        50: 'ESP',
        58: 'ICMPv6'
    })[n] || str(n);
}

function family(f) {
    if (f.native) return f.ip_family ? 'IPv'+f.ip_family : '';
    if (!f.local_ip) return '';
    return str(f.local_ip).includes(':') ? 'IPv6' : 'IPv4';
}

function nativeDecision(decision) {
    if (!decision) return 'No submission yet';
    if (decision.action === 'unresolved') return 'Unresolved policy evaluation';
    if (decision.action === 'mark') return afDSCPName(decision.requested_dscp);
    if (decision.action === 'mirror') return 'Mirror ' + afDSCPName(decision.requested_dscp);
    return decision.action === 'observe' ? 'Observe' : 'No match';
}
function conntrackIdentity(flow, includeId = false) {
    switch (flow.identity) {
    case 'confirmed': return includeId ? 'Confirmed · ' + flow.conntrack_id : 'Confirmed';
    case 'pending': return 'Pending admission';
    case 'unattempted': return 'Identification not attempted';
    case 'unavailable': return 'Identity unavailable';
    default: return 'Unconfirmed';
    }
}
function observedDSCPValue(value) {
    return value == null ? '—' : afDSCPName(value);
}
function externalDSCP(flow) {
    const action = flow.decision?.action;
    return action !== 'mark' && action !== 'mirror' && action !== 'observe' && (flow.upload_dscp > 0 || flow.download_dscp > 0);
}
function observedDSCPText(flow) {
    if (flow.upload != null)
        return '↑ ' + observedDSCPValue(flow.upload_dscp) + ' · ↓ ' + observedDSCPValue(flow.download_dscp);
    return 'Fwd ' + observedDSCPValue(flow.forward_dscp) + ' · Rev ' + observedDSCPValue(flow.reverse_dscp);
}

const nativeStateLabels = {
    ready:'Native DPI connected',
    disabled:'Native Recent Flows retention is disabled. Enable it in Settings to retain ended flows.',
    unsupported:'Recent Flows are unsupported by the running FPE engine',
    stale_cursor:'Native flow list interrupted by another request or a restart. Refresh to try again.',
    incomplete:'Native flow list exceeded the refresh limit.',
    source_changed:'The Live Flows source changed. Refresh to reconnect.',
    timeout:'Native flow query timed out',
    invalid_reply:'Native flow query returned an unsupported reply',
    unavailable:'Native flow socket unavailable'
};

const nativeRetireLabels = {
    destroy:'Conntrack destroyed',
    closed:'Observation retired (closed)',
    idle:'Observation retired (idle)'
};

function nativeRetireText(reason) {
    return nativeRetireLabels[reason] || 'Ended';
}

function bytes(n) {
    n = num(n);
    if (n >= 1073741824)
        return (n / 1073741824).toFixed(2) + ' GiB';
    if (n >= 1048576)
        return (n / 1048576).toFixed(2) + ' MiB';
    if (n >= 1024)
        return (n / 1024).toFixed(1) + ' KiB';
    return n + ' B';
}

function payloadBytes(n) {
    return Number.isSafeInteger(n) && n >= 0 ? bytes(n) : '—';
}

function rateBytes(n) {
    return bytes(n < 1024 ? Number(n.toPrecision(3)) : n) + '/s';
}

function payloadRateText(flow) {
    if (flow.payload_rate_state !== 'ready')
        return ({
            insufficient:'Waiting for another sample',
            unavailable:'Payload counters unavailable',
            stale:'Rate sample gap',
            reset:'Payload counters reset'
        })[flow.payload_rate_state] || 'Rate unavailable';

    return flow.local_ip ?
        '↓ ' + rateBytes(flow.download_payload_rate) + ' · ↑ ' + rateBytes(flow.upload_payload_rate) :
        'Fwd ' + rateBytes(flow.forward_payload_rate) + ' · Rev ' + rateBytes(flow.reverse_payload_rate);
}

function sampleSeconds(ms) {
    return (ms / 1000).toFixed(1) + ' s';
}

function incomplete(f) {
    return !num(f.ip_protocol) ||
        !f.local_ip || !f.other_ip;
}

function isDNS(f) {
    return [6, 17].includes(Number(f.ip_protocol)) &&
        (Number(f.other_port) === 53 ||
         Number(f.local_port) === 53);
}

function csv(v) {
    v = str(v);
    if (/^\s*[=+\-@]/.test(v)) v = "'" + v;
    return '"' + v.replace(/"/g, '""') + '"';
}

function select(options) {
    var e = E('select', {'class': 'cbi-input-select'});
    options.forEach(function(o) {
        e.appendChild(text('option', o[1], {'value': o[0]}));
    });
    return e;
}

function checkbox(label, checked) {
    var input = E('input', {'type': 'checkbox'});
    input.checked = checked;
    return {
        input: input,
        node: E('label', {'class': 'af-check'}, [
            input, document.createTextNode(' ' + label)
        ])
    };
}

function button(label, extra) {
    return text('button', label, {
        'type': 'button',
        'class': 'cbi-button ' + (extra || '')
    });
}

function metric(label, detail) {
    var value = text('div', '—', {'class': 'af-value'});
    return {
        value: value,
        node: E('div', {'class': 'af-card'}, [
            text('div', label, {'class': 'af-muted'}),
            value,
            text('div', detail, {'class': 'af-sub'})
        ])
    };
}


function flag(v) {
    return v == null ? '—' :
        v === true ? 'Yes' :
        v === false ? 'No' : str(v);
}

function val(v) {
    return v == null || v === '' ? '—' : str(v);
}

var afScopes = provider.scopes;

function initialFilters(prefs, params, prefixes) {
    const query = { ...prefs.filters, feed:prefs.feed==='recent'?'recent':'active' };
    for (const field of ['device', 'search'])
        if (params.has(field)) query[field] = params.get(field);
    return { ...query, prefixes: typeof query.prefixes === 'string' ? query.prefixes : prefixes,
        hide_dns: prefs.hideDNS !== false, hide_group: prefs.hideGroup !== false,
        hide_icmp: prefs.hideICMP === true, hide_missing: prefs.hideMissing === true,
        sort: prefs.sort || 'last_seen', direction: prefs.direction === 'asc' ? 'asc' : 'desc' };
}

function initialRule(prefs, params, saved) {
    const name = params.has('rule') ? params.get('rule') : prefs.rule || '';
    const expression = !params.has('rule') && !name && Array.isArray(prefs.expression?.when) ? prefs.expression : null;
    return { name, expression, filter: name ? saved.find(rule => rule.name === name) || null : expression };
}

function afSet(el,v,fallback) {
    el.value = String(v == null ? fallback : v);
    if (el.selectedIndex < 0)
        el.value = fallback;
}

function afPct(a,b) {
    return num(b) ?
        (num(a)*100/num(b)).toFixed(1)+'%' : '—';
}


function afDSCPName(n) {
    var names = {
        0:'CS0',1:'LE',8:'CS1',
        10:'AF11',12:'AF12',14:'AF13',
        16:'CS2',18:'AF21',20:'AF22',22:'AF23',
        24:'CS3',26:'AF31',28:'AF32',30:'AF33',
        32:'CS4',34:'AF41',36:'AF42',38:'AF43',
        40:'CS5',44:'VA',46:'EF',48:'CS6',56:'CS7'
    };

    if (n == null) return '—';

    return names[n] ?
        names[n]+' ('+n+')' : 'DSCP '+n;
}

function afMarkLabel(v) {
    return ({
        valid:'Valid stored DSCP',
        unmarked:'No validity bit',
        unmatched:'No conntrack match',
        ambiguous:'Ambiguous tuple',
        unavailable:'Unavailable',
        unsupported:'Not TCP/UDP',
        incomplete:'Incomplete tuple'
    })[v] || 'Unavailable';
}

const TIN_META = [
    { key: 'bulk', label: 'Bulk', pill: 'fpe-pill-bulk' },
    { key: 'best-effort', label: 'Best Effort', pill: 'fpe-pill-best-effort' },
    { key: 'video', label: 'Video', pill: 'fpe-pill-video' },
    { key: 'voice', label: 'Voice', pill: 'fpe-pill-voice' }
];

function flowEffectiveDscp(f) {
    const enf = f.decision?.enforcement;
    const decisionActive = !enf || ['applied', 'refreshed', 'marked', 'unchanged'].includes(enf);
    if ((f.decision?.action === 'mark' || f.decision?.action === 'mirror') &&
        decisionActive && Number.isInteger(f.decision.requested_dscp))
        return f.decision.requested_dscp;
    const dscpKeys = ['upload_dscp', 'download_dscp', 'forward_dscp', 'reverse_dscp', 'stored_dscp'];
    for (const key of dscpKeys) {
        if (Number.isInteger(f[key]) && f[key] > 0 && f[key] <= 63)
            return f[key];
    }
    for (const key of dscpKeys) {
        if (Number.isInteger(f[key]) && f[key] >= 0 && f[key] <= 63)
            return f[key];
    }
    return 0;
}

function flowTin(f) {
    const idx = cake.codeTin('diffserv4', flowEffectiveDscp(f));
    return TIN_META[idx != null ? idx : 1] || TIN_META[1];
}

return view.extend({
    load:function() {
        const tab=location.hash.slice(1);
        if (['rules','device','settings','overview','help'].includes(tab)) {
            location.replace(workspace.ruleUrl(tab==='overview'?'settings':tab));
            return new Promise(()=>{});
        }
        return Promise.all([preferences.load(), provider.lanPrefixes(), workspace.loadRules(), getSettings().catch(() => null)])
            .then(([,autoPrefixes,,initialSettings]) => ({ autoPrefixes, initialSettings }));
    },

    render:function(loaded) {
        const autoPrefixes = typeof loaded === 'string' ? loaded : (loaded?.autoPrefixes ?? '');
        const initialSettings = loaded && typeof loaded === 'object' ? loaded.initialSettings : null;
        var data = {};
        var onboardingCard = null;
        var saved = workspace.readRules();
        const prefs = preferences.read('live');
        const focus = new URLSearchParams(location.search);
        const storedFilters = initialFilters(prefs, focus, autoPrefixes);
        const selected = initialRule(prefs, focus, saved);
        var selectedRule = selected.name;
        var filterRule = selected.filter;
        var customExpression = selected.expression;
        var missingRule = !!selectedRule && !filterRule;
        var expressionStatus = line('');
        var expressionMount = E('div');
        var draftMount = E('div');
        async function listFlows(limit, start, searchQuery, mode) {
            return provider.queryFlows(limit,start,JSON.parse(searchQuery),filterRule,mode);
        }
        var offset = 0;
        var initialPending = true;
        var hasData = false;
        const nativeNotice = line('Select a flow to see its classification and FPE decision. Active transfer rates estimate observed transport payload between refresh samples; Recent Flows retain bounded terminal snapshots when enabled in Settings.');
        const recordingPanel = evidence.render();
        var loadFailed = false;
        var busy = false;
        var pausePreference = prefs.paused === true;
        var paused = pausePreference;
        var queued = false;
        var lastPoll = Date.now();
        var css = E('style');
        css.textContent = [
            '.afe{font-size:13px;min-width:0;max-width:100%}',
            '.afe h2{margin-bottom:4px}',
            '.afe .af-sub{font-size:11px;opacity:.72}',
            '.afe .af-main{font-weight:600}',
            '.afe .af-muted{opacity:.72;font-size:12px}',
            '.afe .af-addr{font-family:monospace;',
            'font-size:11px;overflow-wrap:anywhere}',
            '.afe.fpe-ui .af-addr{font-size:inherit}',
            '.afe .af-up{color:#38a5ce}',
            '.afe .af-down{color:#36a875}',
            '.afe .af-check{display:inline-flex;',
            'align-items:center;gap:3px;white-space:nowrap}',
            '.afe .af-tools{display:flex;flex-wrap:wrap;',
            'align-items:center;gap:7px;margin:9px 0}',
            '.afe .af-tools select{width:auto;max-width:100%}',
            '.afe .af-tools input[type=text]{flex:1;min-width:180px}',
            '.afe .af-cards{display:grid;gap:10px;',
            'grid-template-columns:repeat(auto-fit,minmax(135px,1fr));',
            'margin:14px 0}',
            '.afe .af-card{padding:12px;border:1px solid #8884;',
            'border-radius:8px;background:#8881}',
            '.afe .af-value{font-size:23px;font-weight:700;',
            'font-variant-numeric:tabular-nums}',
            '.afe details{border:1px solid #8883;',
            'border-radius:7px;margin:8px 0;padding:9px 12px}',
            '.afe summary{cursor:pointer;font-weight:600}',
            '.afe .af-wrap{overflow:auto;box-sizing:border-box;width:100%;min-width:0;',
            'max-width:100%;border:1px solid #8884;border-radius:7px;margin:10px 0}',
            '.afe .af-wrap table{table-layout:fixed;max-width:none}',
            '.afe .af-wrap th{position:relative;padding-inline-end:18px;white-space:normal;overflow-wrap:break-word;word-break:normal}',
            '.afe .af-wrap td{white-space:normal;overflow-wrap:anywhere}',
            '.afe .af-wrap th button{max-width:100%;white-space:normal;',
            'overflow-wrap:break-word;word-break:normal;text-align:start}',
            '.afe .af-column-resize{position:absolute;inset-block:0;inset-inline-end:0;',
            'width:16px;cursor:col-resize;touch-action:none;user-select:none}',
            '.afe .af-column-resize::after{content:"";position:absolute;',
            'inset-block:20%;inset-inline-end:5px;border-inline-end:2px solid currentColor;opacity:.4}',
            '.afe .af-column-resize:hover,.afe .af-column-resize:focus-visible,',
            '.afe .af-column-resize.af-resizing{background:#8883}',
            '.afe .af-column-resize:focus-visible{outline:2px solid currentColor;outline-offset:-2px}',
            '.afe .af-wrap.sticky{max-height:65vh}',
            '.afe table{width:100%;border-collapse:separate;',
            'border-spacing:0;font-size:12px}',
            '.afe th{padding:9px 8px;background:#8882;',
            'text-align:left;white-space:nowrap}',
            '.afe .sticky th{position:sticky;top:0;z-index:2;',
            'background:var(--background-color,#333);',
            'box-shadow:0 1px 0 #8886}',
            '.afe th button{border:none;background:none;',
            'color:inherit;font-weight:600;cursor:pointer;padding:0}',
            '.afe td{border-top:1px solid #8883;',
            'padding:7px 8px;vertical-align:middle}',
            '.afe .compact td{padding:5px 8px}',
            '.afe .spacious td{padding:14px 8px}',
            '.afe tr:hover td{background:#8881}',
            '.afe .af-nowrap{white-space:nowrap}',
            '.afe .af-diag{display:grid;gap:10px;',
            'grid-template-columns:repeat(auto-fit,minmax(145px,1fr))}',
            '.afe .af-stat{padding:6px 0}',
            '.afe .af-stat strong{font-size:18px}',
            '.afe .af-details{display:grid;gap:7px;',
            'grid-template-columns:repeat(auto-fit,minmax(230px,1fr))}',
            '.afe .af-details div{overflow-wrap:anywhere}',
            '.afe .af-active-filters{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:6px 0}',
            '.afe .af-active-filters[hidden]{display:none}',
            '.afe .af-filter-chip{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;font-size:12px;line-height:1.3}'
        ].join('');

        function line(v,cls) {
            return text('div',v,{'class':cls || 'af-sub'});
        }

        function options(values) {
            return select(values);
        }

        function input(placeholder,value) {
            return E('input',{
                type:'text',
                'class':'cbi-input-text',
                placeholder:placeholder,
                value:value || ''
            });
        }

        function section(title,nodes,key) {
            const panel = E('details',{},[
                text('summary',title),
                E('div',{},nodes)
            ]);
            return key ? preferences.rememberSection('live', key, panel) : panel;
        }

        function toolrow(nodes) {
            return E('div',{'class':'af-tools'},nodes);
        }

        function deviceName(f) {
            if (f.device_vendor && (!f.device_name || f.device_name===f.device))
                return f.device_vendor+' · '+str(f.device).slice(-5);
            return str(f.device_name || f.device) || 'Unknown device';
        }

        function appName(f) {
            return !f.native && incomplete(f) ?
                'Metadata unavailable' : f.app_name || 'Unknown';
        }

        function age(t) {
            if (!t) return '—';

            var s = Math.max(0,Math.round(
                (num(data.generated_at)-num(t))/1000
            ));

            return s < 60 ? s+'s' :
                s < 3600 ? Math.floor(s/60)+'m' :
                s < 86400 ? Math.floor(s/3600)+'h' :
                Math.floor(s/86400)+'d';
        }

        function port(v,f) {
            return [6,17].includes(Number(f.ip_protocol)) ?
                val(v) : '—';
        }

        var status = line('');
        var error = line('');
        error.style.color = '#d66';
        var recentWarning = text('div', '', { class: 'af-sub', role: 'status', hidden: true });
        recentWarning.style.color = '#d97706';
        recentWarning.style.fontWeight = '600';

        var tracked = metric('Tracked flows','All retained records');
        var matching = metric('Matching flows','Global filters');
        var coverage = metric('DPI coverage','Selected statistics scope');
        var unknown = metric('Unknown applications','Selected statistics scope');

        var feed = options([['active','Active flows'],['recent','Recent flows']]);
        feed.setAttribute('aria-label','Flow history');
        afSet(feed,storedFilters.feed,'active');
        var search = input('Search applications, devices, IPs or hosts');
        search.setAttribute('aria-label','Search live flows');
        search.value = storedFilters.search || '';
        var rulePicker=options([['','All connections']].concat(saved.map(r=>[r.name,r.name])));
        rulePicker.setAttribute('aria-label','Filter by saved rule');
        rulePicker.value=selectedRule;
        function refreshRulePicker() {
            const selected=selectedRule;
            saved=workspace.readRules();
            if (selected) {
                filterRule=saved.find(r=>r.name===selected) || null;
                missingRule=!filterRule;
                refresh(true);
            }
            rulePicker.replaceChildren(text('option','All connections',{value:''}),
                ...saved.map(r=>text('option',r.name,{value:r.name})));
            rulePicker.value=selected;
        }
        function updateRuleUrl(name) {
            const url=new URL(location.href);
            if(name) url.searchParams.set('rule',name);
            else url.searchParams.delete('rule');
            history.replaceState(history.state,'',url);
        }
        rulePicker.onchange=function() {
            selectedRule=rulePicker.value;customExpression=null;
            filterRule=saved.find(r=>r.name===selectedRule) || null;
            missingRule=false;updateRuleUrl(rulePicker.value);expressionMount.replaceChildren();changed();
        };
        function applyExpression(rule) {
            filterRule=customExpression=rule;selectedRule='';missingRule=false;rulePicker.value='';updateRuleUrl('');
            expressionMount.replaceChildren();changed();
        }
        var openExpression=button('Build filter');
        openExpression.onclick=function() {
            if (expressionMount.childElementCount) { expressionMount.replaceChildren(); return; }
            const node=workspace.compose(null,{filter:applyExpression,expression:customExpression});
            expressionMount.replaceChildren(node);
        };
        var clearExpression=button('Clear expression');
        clearExpression.onclick=function(){applyExpression(null);};
        var targetDevice = storedFilters.device;
        var device = options(targetDevice ? [['','All devices'],[targetDevice,targetDevice]] : [['','All devices']]);
        device.setAttribute('aria-label','Filter by device');
        if (targetDevice) device.value = targetDevice;
        var deviceBanner = text('strong','');
        var clearDevice = button('All devices');
        var chooseDevice = E('a',{href:workspace.ruleUrl('device'),class:'cbi-button'},'Choose device');
        var deviceBar = toolrow([deviceBanner,clearDevice,chooseDevice]);
        var liveNav = workspace.navigation('live',false,device.value?location.href:null);
        function showDeviceFilter() {
            const id=device.value;
            deviceBanner.textContent=id ? 'Device · '+id : '';
            deviceBar.style.display=id?'':'none';
            const deviceTab=liveNav.querySelector('[data-flow-page=device]');
            deviceTab.href=id?location.href:workspace.ruleUrl('device');
            for (const link of liveNav.querySelectorAll('a')) {
                const active=link.dataset.flowPage===(id?'device':'live');
                link.setAttribute('aria-current',active?'page':'false');
                link.classList.toggle('cbi-button-action',active);
            }
        }
        function syncDeviceUrl() {
            const url=new URL(location.href);
            if (device.value) {
                url.searchParams.set('device',device.value);
                url.searchParams.set('focus','1');
            } else {
                url.searchParams.delete('device');
                url.searchParams.delete('focus');
            }
            history.replaceState(history.state,'',url);
            showDeviceFilter();
        }
        function setSelectOption(el, value, label) {
            if (value && !Array.from(el.options).some(option => option.value === value))
                el.append(text('option', label || value, { value }));
            el.value = value || '';
        }
        function filterDeviceId(id, label) {
            setSelectOption(device, id || '', label || id);
            syncDeviceUrl();changed();
        }
        clearDevice.onclick=()=>filterDeviceId('');
        device.addEventListener('change',syncDeviceUrl);
        showDeviceFilter();
        var category = options([['','All categories']]);
        var application = options([['','All applications']]);
        var detected = options([['','All detected protocols']]);

        var protocol = options([
            ['','All transport protocols'],
            ['6','TCP'],['17','UDP'],
            ['1','ICMP'],['58','ICMPv6'],
            ['47','GRE'],['50','ESP'],
            ['0','Missing protocol']
        ]);

        var ipFamily = options([
            ['','IPv4 + IPv6'],
            ['4','IPv4'],['6','IPv6']
        ]);

        var detection = options([
            ['','All detection states'],
            ['complete','DPI complete'],
            ['guessed','Guessed protocol'],
            ['not_guessed','Not guessed'],
            ['unknown','Unknown application'],
            ['generic','Generic encrypted'],
            ['unavailable','No detection telemetry']
        ]);


        var dscpOptions = [];

        for (var i=0;i<64;i++)
            dscpOptions.push([String(i),afDSCPName(i)]);

        var dscpFilter = options(
            [['','All observed DSCP']].concat(dscpOptions)
        );

        var scope = options([
            ['','All traffic scopes'],
            ['local','LAN-local'],
            ['offlan','Off-LAN'],
            ['special','Special / multicast'],
            ['unknown','Undetermined']
        ]);

        var prefixes = input('LAN prefixes, comma separated',storedFilters.prefixes);
        prefixes.value = storedFilters.prefixes;

        var prefixStatus = line('');
        var autoPrefixButton = button('Restore LAN prefixes');

        var exactPort = input('Exact port',storedFilters.port);
        exactPort.style.maxWidth = '120px';

        var portSide = options([
            ['either','Either port'],
            ['local','Local port'],
            ['peer','Peer port']
        ]);

        var hideDNS = checkbox('Hide DNS',prefs.hideDNS !== false);
        var hideGroup = checkbox('Hide multicast',prefs.hideGroup !== false);
        var hideICMP = checkbox('Hide ICMP',prefs.hideICMP === true);
        var hideMissing = checkbox('Hide incomplete',prefs.hideMissing === true);

        var size = options([
            ['25','25 rows'],['50','50 rows'],
            ['100','100 rows'],['200','200 rows']
        ]);

        afSet(size,prefs.size,'100');

        var interval = options([
            ['3','Every 3 seconds'],['6','Every 6 seconds'],
            ['12','Every 12 seconds'],['15','Every 15 seconds'],
            ['30','Every 30 seconds'],['60','Every 60 seconds']
        ]);

        afSet(interval,prefs.interval,'6');
        const refreshInterval = E('label', {'class':'af-nowrap'}, ['Auto-refresh ', interval]);
        const intervalNote = text('span', 'Rule filters use a minimum interval of 9 seconds.',
            {'class':'af-sub'});

        var density = options([
            ['compact','Compact rows'],
            ['comfortable','Comfortable rows'],
            ['spacious','Spacious rows']
        ]);

        afSet(density,prefs.density,'compact');

        var sticky = checkbox('Sticky table headings',prefs.sticky !== false);

        var statsScope = options([
            ['all','Statistics: all flows'],
            ['matching','Statistics: matching flows']
        ]);

        afSet(statsScope,prefs.statsScope,'matching');

        var statsBox = E('div',{'class':'af-diag'});

        function statistics() {
            if (!hasData) {
                coverage.value.textContent = unknown.value.textContent = '—';
                statsBox.replaceChildren();
                return;
            }

            var s = (statsScope.value === 'all' ?
                data.summary_all : data.summary_matching) || {};

            coverage.value.textContent =
                afPct(s.telemetry,s.total);

            unknown.value.textContent =
                num(s.unknown)+' / '+num(s.total);

            var rows = [
                ['Flow records',num(s.total)],
                ['IPv4',num(s.ipv4)],
                ['IPv6',num(s.ipv6)],
                ['Unknown application',num(s.unknown)],
                ['Generic encrypted',num(s.generic)],
                ['Incomplete endpoints',num(s.incomplete)],
                ['DPI coverage',num(s.telemetry)+' / '+num(s.total)],
                ['DPI complete',num(s.complete)],
                ['Guessed protocol',num(s.guessed)],
                ['Attributed upload',bytes(s.upload)],
                ['Attributed download',bytes(s.download)],
                ['Transferred bytes',bytes(s.lifetime)]
                ,['Valid stored DSCP',num(s.qos_valid)]
                ,['No validity bit',num(s.qos_unmarked)]
                ,['Other / unmatched marks',num(s.qos_other)]
                ,['Policy matches',num(s.qos_observed)]
                ,['Same DSCP',num(s.qos_same)]
                ,['Different DSCP',num(s.qos_different)]
                ,['Policy match without a stored mark',num(s.qos_pending)]
            ];

            const directionCount = (s.oriented || 0)+' / '+s.total+' flows oriented';
            rows.splice(9,rows.length,
                ['Attributed upload payload',s.oriented ? bytes(s.upload) : 'Unavailable', s.oriented ? directionCount : ''],
                ['Attributed download payload',s.oriented ? bytes(s.download) : 'Unavailable', s.oriented ? directionCount : ''],
                ['Observed payload total',bytes(s.lifetime)]);

            Object.entries(s.dscp_counts || {}).forEach(function(r){
                rows.push(['Observed '+afDSCPName(Number(r[0])),num(r[1])+' flows','either direction']);
            });
            statsBox.textContent = '';

            rows.forEach(function(r) {
                statsBox.appendChild(E('div',{'class':'af-stat'},[
                    line(r[0]),
                    text('strong',r[1]),
                    ...(r[2] ? [line(r[2],'af-sub')] : [])
                ]));
            });
        }

        var detailBox = E('div');
        var detailPanel = section('Flow Inspector',[detailBox]);
        detailPanel.classList.add('fpe-inspector');
        var inspectorBackdrop = E('div', { class: 'fpe-inspector-backdrop', 'aria-hidden': 'true' });
        let selectedDigest, returnFocus, stageCondition, inspectedNative;
        detailPanel.style.display = 'none';

        var closeDetail = button('Close inspector');
        detailPanel.addEventListener('keydown',event=>{
            if (event.key==='Escape' && !event.target.matches('input, textarea, select')) closeDetail.click();
        });

        closeDetail.addEventListener('click',function() {
            detailPanel.style.display = 'none';
            detailPanel.open = false;
            inspectorBackdrop.classList.remove('fpe-open');
            selectedDigest = null;
            tbody.querySelector('.fpe-selected-flow')?.classList.remove('fpe-selected-flow');
            if (returnFocus?.isConnected) returnFocus.focus();
            else search.focus();
        });
        inspectorBackdrop.addEventListener('click', () => closeDetail.click());
        function availableFields(f) {
            const choices = new Map();
            const aliases = ['app_name','category','host','local_ip','other_ip','local_port','other_port',
                'detected_protocol_name','classification','interface','ip_protocol','ip_family',
                'stored_dscp','mark_status','ct_mark','upload','download','lifetime_bytes'];
            for (const key of aliases)
                if (f[key]!=null && f[key]!=='') choices.set('/'+key,f[key]);
            function walk(path,value) {
                if (value && typeof value==='object') {
                    for (const [key,item] of Object.entries(value))
                        walk(path+'/'+key.replace(/~/g,'~0').replace(/\//g,'~1'),item);
                } else if (value!==undefined) choices.set(path,value);
            }
            if (f.ndpi) walk('/ndpi',f.ndpi);
            for (const [key,value] of Object.entries(f.event||{}))
                if (key!=='ndpi') walk('/event/'+key.replace(/~/g,'~0').replace(/\//g,'~1'),value);
            return choices;
        }
        function inspectorFields(f, focused, telemetryOnly = false) {
            const fields = availableFields(f);
            const lookup = E('input',{type:'search',class:'cbi-input-text',
                'aria-label':'Search flow fields',placeholder:'Search flow fields'});
            const rows = E('div',{class:'fpe-inspector-fields'});
            const feedback = E('p',{role:'status'});
            const evidence = section('Flow fields',[lookup,rows,feedback]);
            evidence.open = true;
            const selectFields = () => {
                const query = lookup.value.trim().toLowerCase();
                const matching = [...fields].filter(([path,value])=>
                    (path+' '+(provider.fields[path.slice(1)]||'')+' '+String(value)).toLowerCase().includes(query));
                if (focused) matching.sort(([a],[b])=>Number(b===focused)-Number(a===focused));
                rows.replaceChildren(...matching.map(([path,value])=>{
                    const title = provider.fields[path.slice(1)] || path;
                    const add = button(draftMount.childElementCount?'Add condition':'Start rule');
                    add.setAttribute('aria-label','Use '+title+' as a condition');
                    add.onclick = ()=>{
                        try {
                            openDraft(f);
                            stageCondition({path,value},f);
                            feedback.textContent=title+' added to the rule draft.';
                            selectFields();
                            rows.querySelector('[data-field="'+CSS.escape(path)+'"] button')?.focus();
                        } catch(error) { feedback.textContent=error.message; }
                    };
                    const telemetry = telemetryOnly &&
                        !['/local_ip','/other_ip','/local_port','/other_port','/ip_protocol','/ip_family'].includes(path);
                    const label = E('div',{},[
                        text('strong', title, {title:path}),
                        text('div', String(value), {class:'fpe-evidence-value'})
                    ]);
                    return E('div',{class:'fpe-evidence','data-field':path},[
                        label,
                        telemetry ? text('small','Event telemetry') : add
                    ]);
                }));
                if (!matching.length) rows.append(text('p','No matching fields',{class:'af-sub'}));
            };
            lookup.oninput = selectFields;
            selectFields();
            return evidence;
        }
        function nativeInspector(flow, focused) {
            const retired = !!flow.retired;
            const status = E('p',{role:'status',class:'af-sub'},retired ? 'Loading recently ended flow details…' : 'Loading current flow details…');
            const current = E('div',{},[status]);
            const messages = {
                flow_gone:retired ?
                    'This recently ended flow was overwritten or expired from the retention buffer. The list snapshot is still available below.' :
                    'This flow has retired or expired. The list snapshot is still available below.',
                disabled:'Native Recent Flows retention is disabled in Settings.',
                stale_instance:'FPE restarted. Refresh Live Flows and select the connection again.',
                unsupported:'The installed FPE engine does not support native Inspector details.',
                invalid_selection:'This row does not have a valid native flow identity.'
            };
            const outcomes = {
                applied:'Applied', refreshed:'Refreshed', unchanged:'No writer change',
                withdrawn:'Withdrawn', preserved:'Existing decision preserved',
                capacity:'Marking capacity reached', pending:'Waiting for writer',
                stale:'Rejected because the connection identity was stale',
                unavailable:'Writer result unavailable'
            };
            const isCurrent = () => current.isConnected && selectedDigest === flow.digest;
            provider.nativeDetail(flow).then(reply=>{
                if (!isCurrent()) return;
                if (reply?.state !== 'ready') {
                    status.textContent = messages[reply?.state] || nativeStateLabels[reply?.state] ||
                        'Current flow details are unavailable.';
                    return;
                }
                const latest = reply.flow;
                const evaluation = latest.evaluation || (latest.worker == null ? latest.decision : null);
                const parseObserved = key => {
                    if (!Object.hasOwn(latest, key)) return { state: 'unavailable' };
                    const value = latest[key];
                    if (value === null) return { state: 'empty' };
                    return Number.isInteger(value) && value >= 0 && value <= 63 ?
                        { state: 'value', value } : { state: 'unavailable' };
                };
                const forwardDscp = parseObserved('forward_dscp');
                const reverseDscp = parseObserved('reverse_dscp');
                const oriented = flow.upload != null;
                const fromLan = oriented && flow.observed_source === flow.local_ip;
                const upDscp = oriented ? (fromLan ? forwardDscp : reverseDscp) : null;
                const downDscp = oriented ? (fromLan ? reverseDscp : forwardDscp) : null;
                const fmtObserved = entry => entry.state === 'value' ? afDSCPName(entry.value) :
                    entry.state === 'empty' ? 'No packet observed' : 'Unavailable';
                const observationSide = flow.capture_side || data.capture_side;
                const grid = E('div',{class:'af-details'});
                for (const [label,value] of [
                    ...(retired ? [
                        ['Retirement reason',nativeRetireText(latest.retire_reason || flow.retire_reason)],
                        ['Ended',latest.ended_us ? age(latest.ended_us/1000)+' ago' : (flow.ended_at ? age(flow.ended_at)+' ago' : '—')]
                    ] : []),
                    ['Conntrack identity',conntrackIdentity(latest, true)],
                    ['Capture worker',latest.worker],
                    ['Observation point',(flow.interface || data.capture_device || '—') + (observationSide ? ' (' + observationSide.toUpperCase() + ')' : '')],
                    ['First observed conntrack direction',latest.first_direction],
                    ['LAN MAC retained by FPE',latest.lan_mac],
                    ...(oriented ? [
                        ['Observed upload DSCP',fmtObserved(upDscp)],
                        ['Observed download DSCP',fmtObserved(downDscp)]
                    ] : [
                        ['Observed forward DSCP',fmtObserved(forwardDscp)],
                        ['Observed reverse DSCP',fmtObserved(reverseDscp)]
                    ]),
                    ['Classification',latest.classification],
                    ['Inspection complete',flag(latest.inspection_complete)],
                    ['Application',latest.application],['Category',latest.category],
                    ['Detected protocol',latest.protocol],['Protocol ID',latest.protocol_id],
                    ['Hostname',latest.hostname],['DPI confidence',latest.confidence],['Media type',latest.media],
                    ['Latest policy evaluation',evaluation ? nativeDecision(evaluation) : 'Not evaluated yet'],
                    ['Evaluated rule',evaluation?.rule],
                    ['Last FPE submission',nativeDecision(latest.decision)],
                    ['Submission rule',latest.decision?.rule],
                    ['Writer outcome',outcomes[latest.decision?.enforcement]]
                ]) {
                    grid.appendChild(E('div',{},[line(label),line(val(value),'af-main')]));
                }
                status.textContent = retired ?
                    'Terminal payload totals reflect the last observed L4 counters before retirement (capture may be incomplete; not definitive wire totals). Observed packet DSCP shows the latest IP header mark seen per direction (ECN excluded).' :
                    'Observed packet DSCP shows the latest IP header mark seen per direction on the capture interface (ECN excluded; flow last-seen is not per-direction sample age). On LAN-side capture, upload packets are observed before WAN egress TC-BPF marking, so ↑ may still show CS0 even when bidirectional marking is applied.';
                current.appendChild(grid);
            }).catch(()=>{
                if (isCurrent()) status.textContent = retired ? 'Recently ended flow details are unavailable.' : 'Current flow details are unavailable.';
            });
            const panel = section(retired ? 'Recently ended native flow' : 'Current native flow',[current]);
            panel.open = true;
            return E('div',{},[panel,inspectorFields(flow,focused)]);
        }
        function inspectorEvents(flow, focused) {
            return nativeInspector(flow,focused);
        }
        function openDraft(f) {
            if (!draftMount.childElementCount)
                draftMount.appendChild(workspace.compose(f,{
                    onSaved:refreshRulePicker,
                    onEditor:add=>{ stageCondition=add; }
                }));
        }

        function showDetails(f, focused, trigger) {
            selectedDigest = f.digest;
            inspectedNative = !!f.native;
            returnFocus = trigger;
            for (const row of tbody.rows)
                row.classList.toggle('fpe-selected-flow',row.dataset.flow===f.digest);

            var rows = [
                ['Device',deviceName(f)],
                ['Device identifier',f.device],
                ['Device vendor',f.device_vendor || (f.device_mac_local?'Locally administered MAC':'—')],
                ['Application',appName(f)],
                ['Application key',f.app],
                ['Category',f.category],
                ['Transport protocol',proto(f.ip_protocol)],
                ['Detected protocol',f.detected_protocol_name],
                ['IP version',family(f)],
                ['Local IP',f.local_ip],
                ['Local port',port(f.local_port,f)],
                ['Peer IP',f.other_ip],
                ['Peer port',port(f.other_port,f)],
                ['Hostname',f.host],
                ['Traffic scope',afScopes[f.scope]],
                ['Capture interface',f.interface],
                ['DPI complete',flag(f.dpi_complete)],
                ['Guessed protocol',flag(f.detection_guessed)],
                ['Detection updated',flag(f.detection_updated)],
                ['Uploaded',f.native && f.upload==null ? 'Unavailable' : bytes(f.upload)],
                ['Downloaded',f.native && f.download==null ? 'Unavailable' : bytes(f.download)],
                ['Total bytes',bytes(f.lifetime_bytes)],
                ['First observed',age(f.first_seen)+' ago'],
                ['Last observed',age(f.last_seen)+' ago'],
                ['Connection state',f.retired ? nativeRetireText(f.retire_reason) : f.ended_at ? 'Ended' : 'Active when captured'],
                ...(f.retired ? [['Ended',f.ended_at ? age(f.ended_at)+' ago' : '—']] : []),
                ['Conntrack identity',conntrackIdentity(f, true)],
                ['First observed conntrack direction',f.first_direction],
                    ['Observed source',f.observed_source],['Observed source port',port(f.observed_source_port,f)],
                    ['Observed destination',f.observed_destination],['Observed destination port',port(f.observed_destination_port,f)],
                    ['Forward payload',payloadBytes(f.forward_payload_bytes)],['Reverse payload',payloadBytes(f.reverse_payload_bytes)],
                    ['Forward packets',f.forward_packets],['Reverse packets',f.reverse_packets],
                    ...(f.retired ? [] : [
                        ['Estimated payload rate',payloadRateText(f)],
                        ['Payload sample interval',f.payload_interval_ms == null ? '—' : sampleSeconds(f.payload_interval_ms)],
                        ['Payload sample age',sampleSeconds(Math.max(0, performance.now() - f.payload_sample_ms)) + ' ago']
                    ]),
                ['Flow identity',f.digest]
            ];

            var grid = E('div',{'class':'af-details'});

            rows.forEach(function(r) {
                grid.appendChild(E('div',{},[
                    line(r[0]),
                    line(val(r[1]),'af-main')
                ]));
            });

            const deviceActive = !!f.device && device.value === f.device;
            var filterDevice = button(deviceActive ? 'Clear device filter' : 'Filter by this device');
            filterDevice.disabled = !f.device;
            const appActive = !!f.app && application.value === f.app;
            var filterApp = button(appActive ? 'Clear application filter' : 'Filter this application');
            filterApp.disabled = !f.app;
            const peerActive = !!f.other_ip && search.value.trim() === f.other_ip;
            var filterPeer = button(peerActive ? 'Clear peer IP search' : 'Search peer IP');
            filterPeer.disabled = !f.other_ip;

            filterDevice.addEventListener('click',function(){
                if (!f.device) return;
                filterDeviceId(deviceActive ? '' : f.device, deviceName(f));
                closeDetail.click();
            });

            filterApp.addEventListener('click',function(){
                if (!f.app) return;
                setSelectOption(application, appActive ? '' : f.app, appName(f));
                changed();
                closeDetail.click();
            });

            filterPeer.addEventListener('click',function(){
                if (!f.other_ip) return;
                search.value = peerActive ? '' : f.other_ip;
                changed();
                closeDetail.click();
            });

            detailBox.replaceChildren();
            var build = button(draftMount.childElementCount ? 'Continue rule draft' : 'Create rule here', 'cbi-button-action');
            build.addEventListener('click',function(){
                openDraft(f);
                draftMount.scrollIntoView({block:'nearest'});
            });
            const filterFrom=button('Filter using this flow');
            filterFrom.addEventListener('click',function(){
                expressionMount.replaceChildren(workspace.compose(f,{filter:applyExpression}));
                closeDetail.click();
                expressionMount.scrollIntoView({block:'nearest'});
            });

            const heading = text('h3',appName(f),{tabindex:'-1'});
            const identity = E('div',{},[
                heading,
                line(deviceName(f) + (f.retired ? ' · ' + nativeRetireText(f.retire_reason) :
                    f.ended_at ? ' · Ended' : ' · Active when captured'),'af-muted')
            ]);
            detailBox.append(
                E('div',{class:'fpe-inspector-header'},[identity,closeDetail]),
                toolrow([build,filterDevice,filterApp,filterPeer,filterFrom]),
                draftMount,inspectorEvents(f,focused),section('List snapshot',[grid])
            );

            detailPanel.style.display = '';
            detailPanel.open = true;
            inspectorBackdrop.classList.add('fpe-open');
            heading.focus({preventScroll:true});

            if (detailPanel.isConnected && root.getAttribute('data-fpe-layout') === 'classic')
                detailPanel.scrollIntoView({ behavior:'smooth', block:'nearest' });
        }

        function fieldCell(f, label, path, address) {
            const cell = text('button', label, {
                type: 'button',
                class: 'fpe-flow-link' + (address ? ' fpe-flow-address' : ''),
                title: 'Inspect ' + label
            });
            cell.addEventListener('click', () => showDetails(f, path, cell));
            return cell;
        }

        function endpointLabel(label, control) {
            // Keep groups together where there is room without inserting characters into the address.
            const groups = label.split(/(?<=[:.])(?!:)/);
            control.replaceChildren(...groups.flatMap((group, index) =>
                index ? [E('wbr'), document.createTextNode(group)] : [document.createTextNode(group)]));
            return control;
        }

        function observedEndpoint(address,endpointPort,flow) {
            return [endpointLabel(val(address),line(val(address),'af-addr')),
                line('Observed · Port '+port(endpointPort,flow),'af-sub')];
        }

        var columns = [

            ['dscp','Observed packet DSCP (latest)','stored_dscp',function(f){
                const tin = flowTin(f);
                const enfLabels = {
                    applied: 'Applied', refreshed: 'Refreshed', marked: 'Marked',
                    preserved: 'Preserved', observed: 'Observe only', unmatched: 'No rule',
                    withdrawn: 'Withdrawn', capacity: 'Capacity full', stale: 'Stale',
                    pending: 'Pending', unavailable: 'Unavailable', failed: 'Failed',
                    not_applied: 'Not applied', skipped: 'Skipped'
                };
                const action = f.decision?.action;
                const rawEnf = f.decision?.enforcement;
                const activeMark = (action === 'mark' || action === 'mirror') &&
                    ['applied', 'refreshed', 'marked', 'unchanged'].includes(rawEnf);
                const mirrorPreserved = action === 'mirror' && rawEnf === 'preserved';
                const decisionText = activeMark
                    ? (action === 'mirror' ? 'Mirroring ' : 'Marking ') + afDSCPName(f.decision.requested_dscp)
                    : mirrorPreserved ? 'Existing mark preserved' : nativeDecision(f.decision);
                const decisionTitle = mirrorPreserved && Number.isInteger(f.decision?.requested_dscp)
                    ? 'Mirror ' + afDSCPName(f.decision.requested_dscp) + ' skipped — an explicit rule already marks this flow.' : null;
                const hideEnf = activeMark || mirrorPreserved ||
                    (action === 'observe' && (!rawEnf || ['unchanged', 'observed', 'applied', 'refreshed'].includes(rawEnf))) ||
                    (action === 'no_match' && (!rawEnf || rawEnf === 'unchanged' || rawEnf === 'unmatched'));
                const enfText = (!hideEnf && rawEnf) ? (enfLabels[rawEnf] || rawEnf) : '';
                const preWanUpload = (f.capture_side || data.capture_side) === 'lan' &&
                    activeMark &&
                    f.decision?.requested_dscp > 0 &&
                    f.upload_dscp === 0;
                const preWanTitle = preWanUpload ?
                    'Upload packets are captured on LAN before WAN egress TC-BPF rewrites them to ' + afDSCPName(f.decision.requested_dscp) + '. Both directions are marked before CAKE.' : null;
                return [
                    E('div', { class: 'fpe-dscp-row' }, [
                        text('span', tin.label, { class: 'fpe-pill ' + tin.pill }),
                        text('span', observedDSCPText(f), preWanTitle ? { class: 'af-main', title: preWanTitle } : { class: 'af-main' }),
                        ...(externalDSCP(f) ? [text('span', 'External DSCP', { class: 'fpe-pill',
                            title: 'Non-zero DSCP observed without an FPE Mark, Mirror, or Observe decision. Mirror mode can copy it to the opposite direction, or Strict wash can clear it to CS0.'
                        })] : [])
                    ]),
                    E('div', decisionTitle ? { title: decisionTitle } : {}, [
                        'FPE: ' + decisionText,
                        ...(enfText ? [
                            rawEnf === 'unavailable'
                                ? text('span', ' · ' + enfText, { class: 'fpe-advanced-only' })
                                : ' · ' + enfText
                        ] : []),
                        ...(preWanUpload ? [text('span', ' · ↑ WAN egress', { class: 'af-sub', title: preWanTitle })] : [])
                    ])
                ];
            }],

            ['device','Device','device_name',function(f){
                const name = deviceName(f);
                const b = fieldCell(f, name, '/local_ip');
                b.classList.add('fpe-flow-ellipsis');
                b.setAttribute('aria-label','Inspect flow for '+name);
                b.setAttribute('title', name + ' — Inspect flow or filter by this device');
                return [b, ...(f.device && f.device !== name ? [line(f.device,'af-sub af-nowrap')] : [])];
            }],

            ['vendor','Device vendor',null,function(f){
                return [line(f.device_vendor || (f.device_mac_local?'Locally administered MAC':'—'))];
            }],

            ['application','Application','app_name',function(f){
                return [fieldCell(f,appName(f),'/app_name')];
            }],

            ['category','Category','category',function(f){
                return [f.category ? fieldCell(f,f.category,'/category') : line(f.category)];
            }],

            ['protocol','Protocol','ip_protocol',function(f){
                return [
                    line(proto(f.ip_protocol),'af-main'),
                    line(family(f))
                ];
            }],

            ['detected','Detected protocol','detected_protocol_name',function(f){
                return [line(val(f.detected_protocol_name))];
            }],

            ['local','Local endpoint','local_ip',function(f){
                if (f.native && !f.local_ip) return observedEndpoint(f.observed_source,f.observed_source_port,f);
                return [
                    endpointLabel(val(f.local_ip), line(val(f.local_ip),'af-addr')),
                    line('Port '+port(f.local_port,f),'af-sub af-nowrap')
                ];
            }],

            ['peer','Peer endpoint','other_ip',function(f){
                if (f.native && !f.other_ip) return observedEndpoint(f.observed_destination,f.observed_destination_port,f);
                const address = val(f.other_ip);
                return [
                    endpointLabel(address, f.other_ip ?
                        fieldCell(f, address, '/other_ip', true) : line(address, 'af-addr')),
                    line('Port '+port(f.other_port,f),'af-sub af-nowrap')
                ];
            }],

            ['host','Hostname',null,function(f){
                const host = val(f.host);
                return [endpointLabel(host, f.host ?
                    fieldCell(f, host, '/host') : line(host, 'af-addr'))];
            }],

            ['scope','Scope','scope',function(f){
                return [line(afScopes[f.scope] || 'Undetermined')];
            }],

            ['detection','DPI status','dpi_complete',function(f){
                return [
                    line('Complete: '+flag(f.dpi_complete)),
                    ...(f.native ? [line('Conntrack · '+conntrackIdentity(f))] : []),
                    line('Guessed: '+flag(f.detection_guessed)),
                    line('Updated: '+flag(f.detection_updated))
                ];
            }],

            ['traffic','Transferred','traffic',function(f){
                const dirLine = (down, up) => E('div', { class: 'fpe-transfer-dir' }, [
                    text('span', '↓ ' + down, { class: 'af-down' }),
                    text('span', '/', { class: 'fpe-transfer-sep', 'aria-hidden': 'true' }),
                    text('span', '↑ ' + up, { class: 'af-up' })
                ]);
                if (f.native) {
                    const totals = f.local_ip ? [
                        dirLine(payloadBytes(f.download), payloadBytes(f.upload))
                    ] : [
                        dirLine(payloadBytes(f.forward_payload_bytes), payloadBytes(f.reverse_payload_bytes))
                    ];
                    if (f.retired) {
                        const ended = text('div',nativeRetireText(f.retire_reason) +
                            (f.ended_at ? ' · ' + age(f.ended_at) + ' ago' : ''),{class:'af-sub af-nowrap'});
                        return [...totals,ended];
                    }
                    const rate = text('div',payloadRateText(f),{
                        class:'af-sub af-nowrap',
                        title:f.payload_interval_ms == null ? null : 'Estimated payload rate over ' + sampleSeconds(f.payload_interval_ms)
                    });
                    return [...totals,rate];
                }
                return [dirLine(bytes(f.download), bytes(f.upload))];
            }],

            ['lifetime','Lifetime bytes','lifetime_bytes',function(f){
                return [line(bytes(f.lifetime_bytes),'af-nowrap')];
            }],

            ['interface','Interface',null,function(f){
                return [line(val(f.interface))];
            }],

            ['first','First seen','first_seen',function(f){
                return [line(age(f.first_seen))];
            }],

            ['seen','Last seen','last_seen',function(f){
                return [line(age(f.last_seen))];
            }]
        ];

        const minColumnWidth = 96, maxColumnWidth = 640;
        const defaultWidths = {
            dscp:240, device:148, protocol:96, category:112, local:172, peer:176,
            host:184, detection:144, traffic:196, first:96, seen:96
        };
        const defaultWidth = id => defaultWidths[id] ?? 144;
        let columnWidths = Object.fromEntries(columns.flatMap(([id]) => {
            const width = prefs.columnWidths?.[id];
            return Number.isInteger(width) && width >= minColumnWidth && width <= maxColumnWidth ?
                [[id,width]] : [];
        }));
        let columnScroll = Number.isInteger(prefs.columnScroll) ?
            Math.max(0,Math.min(prefs.columnScroll,columns.length*maxColumnWidth)) : 0;

        var presets = {
            overview:[
                'device','application','category',
                'protocol','peer','dscp','traffic','seen'
            ],

            applications:[
                'device','application','category','protocol',
                'detected','peer','host','traffic','seen'
            ],

            dpi:[
                'device','application','detected',
                'detection','seen'
            ],

            endpoints:[
                'device','application','protocol',
                'local','peer','host','scope','seen'
            ],

            qos:[
                'device','application','category',
                'protocol','peer','dscp',
                'traffic','seen'
            ],
            full:columns.map(function(c){return c[0];})
        };

        var preset = options([
            ['overview','Overview'],
            ['applications','Application analysis'],
            ['dpi','DPI diagnostics'],
            ['endpoints','Endpoint analysis'],
            ['qos','QoS analysis'],
            ['full','Full details'],
            ['custom','Custom columns']
        ]);

        afSet(preset,prefs.preset,'overview');

        var chosen = preset.value === 'custom' &&
            Array.isArray(prefs.columns) ?
            prefs.columns : presets[preset.value] || presets.overview;

        var columnChecks = {};
        let columnOrder = [...new Set([...chosen,...columns.map(c=>c[0])])];

        var columnGroups = {
            'Connection':E('div',{'class':'af-diag'}),
            'DPI evidence':E('div',{'class':'af-diag'}),
            'QoS':E('div',{'class':'af-diag'}),
            'Counters and time':E('div',{'class':'af-diag'})
        };
        var columnGrid = E('div',{class:'fpe-fields'},Object.entries(columnGroups).map(([name,group])=>
            E('div',{class:'fpe-card'},[text('strong',name),group])));
        columns.forEach(function(c) {
            var check = checkbox(c[1],chosen.includes(c[0]));
            columnChecks[c[0]] = check.input;
            var field=c[0];
            var group=/dscp|cake_tin|ct_mark|mark_status/.test(field)?'QoS':
                /application|category|detect|host|dpi|dhc|fhc/.test(field)?'DPI evidence':
                /traffic|upload|download|bytes|lifetime|first|seen/.test(field)?'Counters and time':'Connection';
            columnGroups[group].appendChild(check.node);
        });

        function columnTitle(column) {
            return ({dscp:'Observed packet DSCP (latest)', local:'Local / observed source',
                peer:'Peer / observed destination',traffic:'Payload transferred'})[column[0]] || column[1];
        }
        function activeColumns() {
            var selected = columns.filter(function(c) {
                return columnChecks[c[0]].checked;
            });

            const order = new Map(columnOrder.map((id,index)=>[id,index]));
            selected.sort((a,b)=>order.get(a[0])-order.get(b[0]));
            return selected.length ? selected : [columns[0]];
        }
        const orderPicker = E('select',{'aria-label':'Column to reorder'});
        const moveLeft = button('Move column left'), moveRight = button('Move column right');
        function updateColumnOrder() {
            const selected = orderPicker.value, active = activeColumns();
            orderPicker.replaceChildren(...active.map(c=>text('option',c[1],{value:c[0]})));
            if (active.some(c=>c[0]===selected)) orderPicker.value=selected;
            const index=active.findIndex(c=>c[0]===orderPicker.value);
            moveLeft.disabled=index<=0; moveRight.disabled=index>=active.length-1;
        }
        function moveColumn(direction) {
            const active = activeColumns().map(c=>c[0]);
            const index = active.indexOf(orderPicker.value), neighbor = active[index+direction];
            if (!neighbor) return;
            [active[index],active[index+direction]]=[neighbor,active[index]];
            columnOrder=[...active,...columnOrder.filter(id=>!active.includes(id))];
            preset.value='custom';
            savePrefs();redraw();
        }
        orderPicker.onchange=updateColumnOrder;
        moveLeft.onclick=()=>moveColumn(-1);
        moveRight.onclick=()=>moveColumn(1);

        var sort = options([
            ['last_seen','Last seen'],
            ['first_seen','First seen'],
            ['device_name','Device'],
            ['app_name','Application'],
            ['category','Application category'],
            ['detected_protocol_name','Detected protocol'],
            ['ip_protocol','Transport protocol'],
            ['ip_family','IP version'],
            ['stored_dscp','Observed DSCP (upload / forward)'],
            ['scope','Traffic scope'],
            ['local_ip','Local IP'],
            ['local_port','Local port'],
            ['other_ip','Peer IP'],
            ['other_port','Peer port'],
            ['detection_guessed','Guessed protocol'],
            ['dpi_complete','DPI complete'],
            ['traffic','Attributed traffic'],
            ['upload','Uploaded bytes'],
            ['download','Downloaded bytes'],
            ['lifetime_bytes','Lifetime bytes']
        ]);

        afSet(sort,prefs.sort,'last_seen');

        var order = options([
            ['asc','Ascending'],['desc','Descending']
        ]);

        afSet(order,prefs.direction,'desc');

        function savePrefs() {
            const filters = query();
            for (const key of ['sort','direction','hide_dns','hide_group','hide_icmp','hide_missing'])
                delete filters[key];
            if (filters.prefixes === autoPrefixes)
                delete filters.prefixes;
            preferences.save('live',{
                    filters,
                    feed:feed.value,
                    rule:selectedRule,
                    expression:customExpression,
                    paused:pausePreference,
                    preset:preset.value,
                    columns:activeColumns().map(function(c){return c[0];}),
                    columnWidths,columnScroll,
                    density:density.value,
                    sticky:sticky.input.checked,
                    size:Number(size.value),
                    interval:Number(interval.value),
                    statsScope:statsScope.value,
                    sort:sort.value,
                    direction:order.value,
                    hideDNS:hideDNS.input.checked,
                    hideGroup:hideGroup.input.checked,
                    hideICMP:hideICMP.input.checked,
                    hideMissing:hideMissing.input.checked
            });
        }

        var pause = button('Pause');
        var refreshButton = button('Refresh');
        var reset = button('Reset filters');
        var previous = button('Previous');
        var next = button('Next');

        var pageLabel = line('');

        const colgroup = E('colgroup');
        const thead = E('thead'), tbody = E('tbody');
        const table = E('table',{},[colgroup,thead,tbody]);
        const wrapper = E('div',{'class':'af-wrap',role:'region','aria-label':'Live Flows table',tabindex:0},[table]);
        let headers = new Map(), tableWidth = 0, drag, scrollTimer;
        const inlineDirection = () => getComputedStyle(wrapper).direction==='rtl' ? -1 : 1;

        function restoreColumnScroll() {
            if (wrapper.isConnected)
                wrapper.scrollLeft = inlineDirection()*columnScroll;
        }

        function saveColumnScroll() {
            clearTimeout(scrollTimer);
            scrollTimer = null;
            if (wrapper.isConnected)
                preferences.save('live',{columnScroll});
        }

        function rememberColumnScroll() {
            if (drag) return;
            const reachable = Math.max(0,wrapper.scrollWidth-wrapper.clientWidth);
            const actual = Math.min(reachable,Math.round(Math.abs(wrapper.scrollLeft)));
            // Layout changes can clamp the scroller. Keep the intended position
            // so showing those columns again restores it.
            if (actual===Math.min(columnScroll,reachable)) return;
            columnScroll = actual;
            clearTimeout(scrollTimer);
            scrollTimer = setTimeout(saveColumnScroll,150);
        }

        function flushColumnScroll() {
            if (!wrapper.isConnected) return;
            rememberColumnScroll();
            if (scrollTimer!=null) saveColumnScroll();
        }
        wrapper.addEventListener('scroll',rememberColumnScroll,{passive:true});
        window.addEventListener('pagehide',flushColumnScroll);

        function columnWidth(id) {
            return columnWidths[id] ?? defaultWidth(id);
        }

        function showWidth(header, width) {
            if (header.width===width) return;
            tableWidth += width-header.width;
            header.width = width;
            header.col.style.width = width+'px';
            header.handle.setAttribute('aria-valuenow',String(width));
            table.style.width = tableWidth+'px';
        }

        function saveWidth(id, width) {
            if (width===columnWidth(id)) return;
            if (width===defaultWidth(id)) delete columnWidths[id];
            else columnWidths[id] = width;
            preferences.save('live',{columnWidths});
        }

        function cancelColumnResize() {
            if (!drag) return;
            const {id,header,pointer} = drag;
            drag = null;
            header.handle.classList.remove('af-resizing');
            showWidth(header,columnWidth(id));
            if (header.handle.hasPointerCapture(pointer))
                header.handle.releasePointerCapture(pointer);
            restoreColumnScroll();
        }

        function columnHandle(id,name) {
            const handle = E('span',{'class':'af-column-resize',role:'separator',tabindex:0,
                'aria-label':'Resize '+name+' column','aria-orientation':'vertical',
                'aria-valuemin':minColumnWidth,'aria-valuemax':maxColumnWidth,
                'aria-valuenow':columnWidth(id),'aria-description':'Use arrow keys to resize. Enter resets this column.',
                title:'Drag or use arrow keys to resize. Enter resets this column.'});
            const bounded = width => Math.max(minColumnWidth,Math.min(maxColumnWidth,Math.round(width)));
            handle.addEventListener('pointerdown',event=>{
                if (drag || event.button!==0 || !event.isPrimary) return;
                event.preventDefault();
                handle.focus({preventScroll:true});
                handle.setPointerCapture(event.pointerId);
                drag = {id,header:headers.get(id),pointer:event.pointerId,x:event.clientX,
                    start:columnWidth(id),direction:inlineDirection()};
                handle.classList.add('af-resizing');
            });
            function move(event) {
                if (!drag || drag.pointer!==event.pointerId || drag.id!==id) return;
                showWidth(drag.header,bounded(drag.start+(event.clientX-drag.x)*drag.direction));
            }
            handle.addEventListener('pointermove',move);
            handle.addEventListener('pointerup',event=>{
                if (!drag || drag.pointer!==event.pointerId || drag.id!==id) return;
                move(event);
                const width = drag.header.width;
                drag = null;
                handle.classList.remove('af-resizing');
                saveWidth(id,width);
                restoreColumnScroll();
            });
            handle.addEventListener('lostpointercapture',event=>{
                if (drag?.id===id && drag.pointer===event.pointerId) cancelColumnResize();
            });
            handle.addEventListener('keydown',event=>{
                if (event.key==='Escape' && drag?.id===id) {
                    event.preventDefault();
                    cancelColumnResize();
                    return;
                }
                const step = event.key==='ArrowRight' ? 16 : event.key==='ArrowLeft' ? -16 : 0;
                if (drag || (!step && event.key!=='Enter')) return;
                event.preventDefault();
                const width = step ? bounded(columnWidth(id)+step*inlineDirection()) : defaultWidth(id);
                showWidth(headers.get(id),width);
                saveWidth(id,width);
                restoreColumnScroll();
            });
            return handle;
        }

        const resetWidths = button('Reset column widths');
        resetWidths.onclick = () => {
            cancelColumnResize();
            columnWidths = {};
            for (const [id,header] of headers) showWidth(header,defaultWidth(id));
            preferences.save('live',{columnWidths});
            restoreColumnScroll();
        };

        function updateHeaders(cols) {
            const changedColumns = [...headers.keys()].join(',')!==cols.map(c=>c[0]).join(',');
            if (changedColumns) {
                cancelColumnResize();
                headers = new Map();
                tableWidth = 0;
                for (const column of cols) {
                    const [id,,key] = column, width = columnWidth(id), name = columnTitle(column);
                    const col = E('col',{'data-column':id,style:'width:'+width+'px'});
                    const handle = columnHandle(id,name);
                    const label = key ? text('button',name,{type:'button'}) : text('span',name);
                    if (key) label.addEventListener('click',()=>{
                        if (sort.value===key)
                            order.value = order.value==='asc'?'desc':'asc';
                        else {
                            sort.value = key;
                            order.value = ['last_seen','first_seen','traffic','detection_packets',
                                'lifetime_bytes'].includes(key)?'desc':'asc';
                        }
                        changed();
                    });
                    const cell = E('th',{scope:'col','data-column':id},[label,handle]);
                    headers.set(id,{col,cell,handle,label,name,width,key});
                    tableWidth += width;
                }
                colgroup.replaceChildren(...Array.from(headers.values(),header=>header.col));
                thead.replaceChildren(E('tr',{},Array.from(headers.values(),header=>header.cell)));
                table.style.width = tableWidth+'px';
            }
            for (const {cell,label,name,key} of headers.values()) {
                if (!key) continue;
                const direction = key===sort.value ? order.value : '';
                const title = name+(direction==='asc'?' ↑':direction==='desc'?' ↓':'');
                if (label.textContent!==title) label.textContent = title;
                const ariaSort = direction==='asc'?'ascending':direction==='desc'?'descending':null;
                if (cell.getAttribute('aria-sort')!==ariaSort) {
                    if (ariaSort) cell.setAttribute('aria-sort',ariaSort);
                    else cell.removeAttribute('aria-sort');
                }
            }
            return changedColumns;
        }

        function rebuild(el,values,label) {
            var old = el.value;
            var oldLabel = el.selectedIndex >= 0 ?
                el.options[el.selectedIndex].textContent : old;

            el.textContent = '';
            el.appendChild(text('option',label,{value:''}));

            var entries = Object.entries(values || {});

            entries.sort(function(a,b) {
                return str(a[1]).localeCompare(str(b[1]));
            });

            entries.forEach(function(o) {
                el.appendChild(text('option',o[1],{value:o[0]}));
            });

            if (old && !entries.some(function(o){return o[0]===old;}))
                el.appendChild(text('option',oldLabel,{value:old}));

            el.value = old;
        }

        function updateOptions() {
            var f = data.facets || {};

            var names = {};

            Object.entries(f.devices || {}).forEach(function(o) {
                names[o[0]] = deviceName({
                    device:o[0],device_name:o[1]
                });
            });

            rebuild(device,names,'All devices');
            rebuild(category,f.categories,'All categories');
            rebuild(application,f.applications,'All applications');
            rebuild(detected,f.detected,'All detected protocols');
        }

        function query() {
            var p = exactPort.value.trim();

            if (p && /^\d+$/.test(p) &&
                Number(p) >= 0 && Number(p) <= 65535)
                p = String(Number(p));

            return {
                feed:feed.value,
                search:search.value.trim(),
                device:device.value,
                category:category.value,
                application:application.value,
                detected:detected.value,
                protocol:protocol.value,
                family:ipFamily.value,
                detection:detection.value,
                scope:scope.value,
                dscp:dscpFilter.value,
                tin:selectedTin === 'all' ? '' : selectedTin,
                prefixes:prefixes.value.replace(/\s+/g,''),
                port:p,
                port_side:portSide.value,
                sort:sort.value,
                direction:order.value,
                hide_dns:hideDNS.input.checked,
                hide_group:hideGroup.input.checked,
                hide_icmp:hideICMP.input.checked,
                hide_missing:hideMissing.input.checked
            };
        }

        let selectedTin = 'all';
        const makeKpi = (labelText) => {
            const labelEl = text('span', labelText, { class: 'fpe-kpi-label' });
            const valEl = text('div', '—', { class: 'fpe-kpi-value' });
            const subEl = text('div', '', { class: 'fpe-kpi-sub' });
            return {
                label: labelEl, value: valEl, sub: subEl,
                node: E('div', { class: 'fpe-kpi-card' }, [labelEl, valEl, subEl])
            };
        };
        const kpiFlows = makeKpi('Active flows');
        const kpiPriority = makeKpi('Priority flows');
        const kpiTransfer = makeKpi('Total transfer');
        const kpiHealth = makeKpi('Engine health');
        const kpiStrip = E('div', { class: 'fpe-kpi-strip fpe-modern-only', 'aria-label': 'Live Flows summary' }, [
            kpiFlows.node, kpiPriority.node, kpiTransfer.node, kpiHealth.node
        ]);

        const feedSegButtons = [
            ['active', 'Active'],
            ['recent', 'Recent']
        ].map(([valKey, lbl]) => {
            const btn = text('button', lbl, { type: 'button', 'aria-pressed': feed.value === valKey ? 'true' : 'false' });
            btn.addEventListener('click', () => {
                if (feed.value === valKey) return;
                feed.value = valKey;
                feed.dispatchEvent(new Event('change'));
            });
            return [valKey, btn];
        });
        const feedSegmented = E('div', { class: 'fpe-segmented fpe-modern-only', role: 'group', 'aria-label': 'Flow feed' },
            feedSegButtons.map(([, b]) => b));

        const densitySegButtons = [
            ['comfortable', 'Comfortable'],
            ['compact', 'Compact']
        ].map(([valKey, lbl]) => {
            const btn = text('button', lbl, { type: 'button', 'aria-pressed': density.value === valKey ? 'true' : 'false' });
            btn.addEventListener('click', () => {
                if (density.value === valKey) return;
                density.value = valKey;
                density.dispatchEvent(new Event('change'));
            });
            return [valKey, btn];
        });
        const densitySegmented = E('div', { class: 'fpe-segmented fpe-modern-only', role: 'group', 'aria-label': 'Row density' },
            densitySegButtons.map(([, b]) => b));

        const tinChipDefs = [
            ['all', 'All tins'],
            ['voice', 'Voice'],
            ['video', 'Video'],
            ['best-effort', 'Best Effort'],
            ['bulk', 'Bulk']
        ];
        const tinChipEls = new Map();
        const tinChipsBar = E('div', { class: 'fpe-tin-chips fpe-modern-only', role: 'group', 'aria-label': 'Filter by CAKE tin' },
            tinChipDefs.map(([key, lbl]) => {
                const countEl = text('span', '', { class: 'fpe-chip-count' });
                const btn = E('button', { type: 'button', class: 'fpe-chip', 'aria-pressed': key === 'all' ? 'true' : 'false' }, [lbl, countEl]);
                btn.addEventListener('click', () => {
                    if (selectedTin === key) return;
                    selectedTin = key;
                    offset = 0;
                    refresh(true, 'reuse');
                });
                tinChipEls.set(key, { btn, countEl });
                return btn;
            })
        );

        const activeFiltersBar = E('div', { class: 'af-active-filters', role: 'region', 'aria-label': 'Active filters', hidden: true });
        function selectedLabel(el) {
            return el.selectedIndex >= 0 ? el.options[el.selectedIndex].textContent : el.value;
        }
        function renderActiveFilters() {
            const chips = [];
            const addChip = (label, onClear) => {
                const btn = text('button', label + ' ×', { type: 'button', class: 'cbi-button af-filter-chip' });
                btn.setAttribute('aria-label', 'Clear ' + label + ' filter');
                btn.addEventListener('click', onClear);
                chips.push(btn);
            };
            if (device.value) addChip('Device: ' + selectedLabel(device), () => filterDeviceId(''));
            if (application.value) addChip('Application: ' + selectedLabel(application), () => { application.value = ''; changed(); });
            if (category.value) addChip('Category: ' + selectedLabel(category), () => { category.value = ''; changed(); });
            if (detected.value) addChip('Detected: ' + selectedLabel(detected), () => { detected.value = ''; changed(); });
            if (protocol.value) addChip('Protocol: ' + selectedLabel(protocol), () => { protocol.value = ''; changed(); });
            if (ipFamily.value) addChip('IP family: ' + selectedLabel(ipFamily), () => { ipFamily.value = ''; changed(); });
            if (detection.value) addChip('Detection: ' + selectedLabel(detection), () => { detection.value = ''; changed(); });
            if (scope.value) addChip('Scope: ' + selectedLabel(scope), () => { scope.value = ''; changed(); });
            if (dscpFilter.value) addChip('DSCP: ' + selectedLabel(dscpFilter), () => { dscpFilter.value = ''; changed(); });
            if (exactPort.value.trim()) addChip('Port: ' + exactPort.value.trim(), () => { exactPort.value = ''; portSide.value = 'either'; changed(); });
            if (filterRule || missingRule) addChip((selectedRule ? 'Rule: ' + selectedRule : 'Custom filter'), () => applyExpression(null));
            if (search.value.trim()) addChip('Search: ' + search.value.trim(), () => { search.value = ''; changed(); });
            if (chips.length) {
                const clearAll = button('Clear all filters');
                clearAll.addEventListener('click', () => reset.click());
                activeFiltersBar.replaceChildren(text('span', 'Active filters:', { class: 'af-sub' }), ...chips, clearAll);
                activeFiltersBar.hidden = false;
            } else {
                activeFiltersBar.replaceChildren();
                activeFiltersBar.hidden = true;
            }
        }

        function updateKpis(allRows) {
            kpiFlows.label.textContent = feed.value === 'recent' ? 'Recent flows' : 'Active flows';
            const summary = data.summary_all || data.summary_matching || {};
            if (!hasData) {
                kpiFlows.value.textContent = '—';
                kpiFlows.sub.textContent = loadFailed ? 'Unavailable' : 'Loading…';
                kpiPriority.value.textContent = '—';
                kpiPriority.sub.textContent = 'Voice · Video';
                kpiTransfer.value.textContent = '—';
                kpiTransfer.sub.textContent = 'Observed payload';
                kpiHealth.value.textContent = loadFailed ? 'Unavailable' : 'Connecting…';
                kpiHealth.value.className = 'fpe-kpi-value ' + (loadFailed ? 'fpe-kpi-health-err' : '');
                kpiHealth.sub.textContent = '';
                return;
            }
            kpiFlows.value.textContent = String(num(data.all_total));
            kpiFlows.sub.textContent = num(data.total) + ' matching filters';

            let tinCounts = data.tin_counts;
            if (!tinCounts) {
                tinCounts = { all: allRows.length, voice: 0, video: 0, 'best-effort': 0, bulk: 0 };
                for (const f of allRows) {
                    const t = flowTin(f).key;
                    if (t in tinCounts) tinCounts[t]++;
                }
            }
            const priorityVoice = num(tinCounts.voice), priorityVideo = num(tinCounts.video);
            kpiPriority.value.textContent = String(priorityVoice + priorityVideo);
            kpiPriority.sub.textContent = priorityVoice + ' Voice · ' + priorityVideo + ' Video';

            if (summary.oriented) {
                kpiTransfer.value.replaceChildren(
                    text('span', '↓ ' + bytes(summary.download), { class: 'fpe-kpi-dir' }),
                    text('span', '/', { class: 'fpe-transfer-sep', 'aria-hidden': 'true' }),
                    text('span', '↑ ' + bytes(summary.upload), { class: 'fpe-kpi-dir' })
                );
                kpiTransfer.sub.textContent = summary.oriented + ' / ' + num(summary.total) + ' oriented flows';
            } else {
                kpiTransfer.value.textContent = bytes(summary.lifetime);
                kpiTransfer.sub.textContent = 'Total observed payload';
            }

            const stale = data.native_state === 'stale';
            const ok = data.agent_connected && !stale;
            kpiHealth.value.textContent = ok ? 'Healthy' : stale ? 'Stale' : 'Disconnected';
            kpiHealth.value.className = 'fpe-kpi-value ' + (ok ? 'fpe-kpi-health-ok' : stale ? 'fpe-kpi-health-warn' : 'fpe-kpi-health-err');
            kpiHealth.sub.textContent = 'DPI ' + afPct(summary.telemetry, summary.total) +
                (data.capture_device ? ' · ' + data.capture_device : '');

            for (const [key, { btn, countEl }] of tinChipEls.entries()) {
                btn.setAttribute('aria-pressed', selectedTin === key ? 'true' : 'false');
                countEl.textContent = String(tinCounts[key] ?? 0);
            }
        }

        function controls() {
            previous.disabled = previousBottom.disabled = busy || offset === 0;
            next.disabled = nextBottom.disabled = busy || !data.truncated;
            dscpFilter.disabled = false;

            const recent = feed.value === 'recent';
            pause.hidden = refreshInterval.hidden = recent;
            intervalNote.hidden = recent || !filterRule || Number(interval.value) >= 9;
            pause.textContent = paused ? 'Resume live' : 'Pause';
            for (const [valKey, btn] of feedSegButtons)
                btn.setAttribute('aria-pressed', feed.value === valKey ? 'true' : 'false');
            for (const [valKey, btn] of densitySegButtons)
                btn.setAttribute('aria-pressed', density.value === valKey ? 'true' : 'false');
        }

        function redraw() {
            nativeNotice.hidden = false;
            if (hasData && data.agent_connected && onboardingCard)
                onboardingCard.hidden = true;
            var allRows = data.flows || [];
            var rows = allRows;
            var cols = activeColumns();
            updateKpis(allRows);
            renderActiveFilters();
            expressionStatus.textContent=missingRule?'That saved router rule is unavailable.':
                filterRule ? 'Filter: '+filterRule.name+(data.scanned ?
                    ' · '+data.scanned+' records checked'+(data.scan_limited?' (scan limit reached)':'') : '') : '';
            clearExpression.hidden=!filterRule && !missingRule;

            tracked.value.textContent = hasData ? num(data.all_total) : '—';
            matching.value.textContent = hasData ? num(data.total) : '—';

            if (!hasData || data.summary_matching || !filterRule) statistics();
            else statsBox.replaceChildren(line('Filtered statistics are unavailable.'));

            prefixStatus.textContent = hasData ?
                'Capture: '+data.capture_device+' · '+data.capture_side.toUpperCase()+
                    '. Upload/download attribution requires one LAN endpoint on LAN-side capture.' : '';

            const stale = data.native_state === 'stale';
            status.textContent =
                (stale ? 'Stale snapshot from '+new Date(data.generated_at).toLocaleTimeString()+
                    ' · '+(nativeStateLabels[data.stale_reason] || nativeStateLabels.unavailable) :
                hasData || data.native_state ? (nativeStateLabels[data.native_state] || nativeStateLabels.unavailable) :
                    (loadFailed ? 'Native Live Flows unavailable' : 'Waiting for flow data')) +
                (feed.value === 'recent' ? ' · Recent flows' + (data.retention ? ' · Last '+data.retention+' seconds' : '') :
                    paused ? ' · Paused' : hasData && !stale ? ' · Live' : '') +
                (busy ? ' · Refreshing' : '') +
                (data.facets_limited ? ' · Dropdown limit reached' : '');

            status.style.color = hasData ? (data.agent_connected ? '#36a875' : '#d66') : '';

            const fallbackText = feed.value !== 'recent' ? '' :
                data.recent_fallback === 'low_memory_disabled' ?
                    'Warning: Recent Flows was automatically disabled at startup due to low available router memory (< 24 MiB). Active Flows continue normally.' :
                data.recent_fallback === 'low_memory_oom' ?
                    'Warning: Recent Flows was disabled at runtime after buffer allocation failed due to low memory. Active Flows continue normally.' :
                data.recent_fallback === 'low_memory_capped' ?
                    'Warning: Recent Flows was automatically reduced to ' + (data.recent_flows ?? 64) + ' flows due to limited router memory.' :
                '';
            recentWarning.textContent = fallbackText;
            recentWarning.hidden = !fallbackText;

            const pageText = hasData ?
                (rows.length ? offset+1 : 0)+'–'+(offset+rows.length)+' of '+num(data.total) : '—';
            pageLabel.textContent = pageLabelBottom.textContent = pageText;

            wrapper.className = 'af-wrap'+
                (sticky.input.checked ? ' sticky' : '');

            table.className = density.value;

            const changedColumns = updateHeaders(cols);

            tbody.textContent = '';

            rows.forEach(function(f) {
                tbody.appendChild(E('tr',{'data-flow':f.digest,class:f.digest===selectedDigest?'fpe-selected-flow':''},cols.map(function(c) {
                    return E('td',{},c[3](f));
                })));
            });

            if (!rows.length) {
                const message = stale ? 'No matching flows in the saved snapshot' :
                    data.native_state && data.native_state !== 'ready' ?
                    nativeStateLabels[data.native_state] || nativeStateLabels.unavailable :
                    hasData ? 'No matching flows' :
                    loadFailed ? 'Flow data unavailable. Use Refresh to try again.' : 'Loading flows…';
                tbody.appendChild(E('tr',{},[
                    E('td',{colspan:cols.length},[text('span',message,{role:'status'})])
                ]));
            }

            if (changedColumns) restoreColumnScroll();
            updateColumnOrder();
            controls();
        }

        function refresh(force, mode='live') {
            if (!root.isConnected) return Promise.resolve();

            if (busy) {
                if (force && queued!=='refresh') queued = mode;
                return Promise.resolve();
            }

            if (!force && (document.hidden || paused || feed.value === 'recent'))
                return Promise.resolve();

            const seconds = Math.max(filterRule ? 9 : 0, Number(interval.value));
            // The poll callback arrives on a three-second tick. Allow for small timer jitter.
            if (!force && Date.now() - lastPoll < seconds * 1000 - 250)
                return Promise.resolve();

            const limit = Number(size.value);
            const start = offset;
            const searchQuery = JSON.stringify(query());
            const rule = filterRule;
            // Text input can change before its debounced refresh is queued.
            const current = () => root.isConnected && !queued && start === offset &&
                limit === Number(size.value) && rule === filterRule && searchQuery === JSON.stringify(query());

            initialPending = false;
            busy = true;
            lastPoll = Date.now();
            if (loadFailed && !hasData) {
                loadFailed = false;
                error.textContent = '';
                redraw();
            } else controls();

            return listFlows(limit,start,searchQuery,mode).then(function(result) {
                if (!current()) return;

                const previousInstance = data.instance;
                data = result || {};
                if (selectedDigest && previousInstance && previousInstance!==data.instance)
                    closeDetail.click();
                hasData = ['ready','stale'].includes(data.native_state);
                loadFailed = false;
                offset = num(data.offset);

                updateOptions();
                error.textContent = '';
            }).catch(function(e) {
                if (!current()) return;
                loadFailed = true;
                data = {source:'native',native_state:'unavailable'};
                hasData = false;
                updateOptions();
                error.textContent = 'Refresh failed: '+String(e);
            }).finally(function() {
                busy = false;
                if (!root.isConnected) return;

                if (queued) {
                    const nextMode = queued;
                    queued = false;
                    return refresh(true,nextMode);
                }

                redraw();
            });
        }

        function changed(event) {
            offset = 0;
            savePrefs();
            renderActiveFilters();
            refresh(true,event?.target===feed?'live':'reuse');
        }

        [
            device,application,category,detected,
            protocol,ipFamily,detection,
            scope,portSide,sort,order,size,
            dscpFilter,
            hideDNS.input,hideGroup.input,
            hideICMP.input,hideMissing.input
        ].forEach(function(el) {
            el.addEventListener('change',changed);
        });

        var timer;

        [search,exactPort].forEach(function(el) {
            el.addEventListener('input',function(){
                savePrefs();
                clearTimeout(timer);
                timer = setTimeout(changed,300);
            });
        });

        prefixes.addEventListener('input',savePrefs);
        prefixes.addEventListener('change',changed);

        autoPrefixButton.addEventListener('click',function(){
            prefixes.value = autoPrefixes;
            changed();
        });

        preset.addEventListener('change',function() {
            if (preset.value !== 'custom') {
                var c = presets[preset.value];
                columnOrder=[...new Set([...c,...columns.map(col=>col[0])])];

                Object.keys(columnChecks).forEach(function(k) {
                    columnChecks[k].checked = c.includes(k);
                });
            }

            savePrefs();
            redraw();
        });

        Object.values(columnChecks).forEach(function(el) {
            el.addEventListener('change',function() {
                preset.value = 'custom';
                savePrefs();
                redraw();
            });
        });

        [density,sticky.input,statsScope,interval].forEach(function(el){
            el.addEventListener('change',function(){
                savePrefs();
                redraw();
            });
        });

        reset.addEventListener('click',function() {
            [
                device,application,category,detected,
                protocol,ipFamily,detection,scope
            ].forEach(function(el){el.value='';});

            search.value = '';
            exactPort.value = '';
            dscpFilter.value = '';
            portSide.value = 'either';
            prefixes.value = autoPrefixes;

            hideDNS.input.checked = true;
            hideGroup.input.checked = true;
            hideICMP.input.checked = false;
            hideMissing.input.checked = false;
            selectedTin = 'all';
            syncDeviceUrl();
            applyExpression(null);
        });

        previous.addEventListener('click',function() {
            paused = true;
            offset = Math.max(0,offset-Number(size.value));
            refresh(true,'reuse');
        });

        next.addEventListener('click',function() {
            paused = true;
            offset += Number(size.value);
            refresh(true,'reuse');
        });

        pause.addEventListener('click',function() {
            pausePreference = paused = !paused;
            savePrefs();

            if (!paused) {
                offset = 0;
                refresh(true);
            }

            redraw();
        });

        refreshButton.addEventListener('click',function(){
            refresh(true,'refresh');
        });

        const controlsByField = { category, application, detected, protocol, family:ipFamily, detection,
            scope, dscp:dscpFilter, port_side:portSide };
        for (const [field, control] of Object.entries(controlsByField)) {
            const value = storedFilters[field];
            if (!value) continue;
            if (['category','application','detected'].includes(field))
                control.appendChild(text('option',value,{value}));
            afSet(control,value,field === 'port_side' ? 'either' : '');
        }
        var previousBottom = button('Previous');
        var nextBottom = button('Next');
        var pageLabelBottom = line('');
        previousBottom.addEventListener('click', () => previous.click());
        nextBottom.addEventListener('click', () => next.click());
        var pageBar = toolrow([
            previous,pageLabel,next,size
        ]);
        var pageBarBottom = toolrow([
            previousBottom,pageLabelBottom,nextBottom
        ]);
        redraw();

        feed.addEventListener('change',changed);

        const layoutDefaults = preferences.defaults('live',{
            beforeSave:savePrefs,
            restore:()=>{
                clearTimeout(scrollTimer);
                window.removeEventListener('pagehide',flushColumnScroll);
                wrapper.removeEventListener('scroll',rememberColumnScroll);
                const url=new URL(location.href);
                for (const key of ['device','focus','rule','search']) url.searchParams.delete(key);
                if (url.href === location.href) location.reload();
                else location.replace(url);
            }
        });
        const advancedFiltersPanel = section('Advanced filters',[
            toolrow([category,detected,protocol,ipFamily]), toolrow([scope,detection,exactPort,portSide]),
            toolrow([dscpFilter]),
            toolrow([hideDNS.node,hideGroup.node,hideICMP.node,hideMissing.node]),
            toolrow([prefixes,autoPrefixButton]),prefixStatus
        ],'filters');
        const columnPanel = section('Display options',[
            toolrow([preset,density,sticky.node]),
            toolrow([orderPicker,moveLeft,moveRight,resetWidths]),layoutDefaults,columnGrid
        ],'columns');
        advancedFiltersPanel.classList.add('fpe-advanced-only');
        columnPanel.classList.add('fpe-advanced-only');
        const statisticsPanel = section('Statistics',[
            E('div',{'class':'af-cards'},[tracked.node,matching.node,coverage.node,unknown.node]),
            toolrow([statsScope]),statsBox
        ],'statistics');
        statisticsPanel.classList.add('fpe-advanced-only');
        recordingPanel.classList.add('fpe-advanced-only');
        feed.classList.add('fpe-classic-only');

        const basicToolbar = E('div', { class: 'fpe-basic-toolbar' }, [
            feedSegmented, feed, search, densitySegmented, pause, refreshButton
        ]);
        const advancedFilterToolbar = E('div', { class: 'af-tools fpe-advanced-only' }, [
            device, application, rulePicker, openExpression, clearExpression, reset
        ]);
        const advancedSortToolbar = E('div', { class: 'af-tools fpe-advanced-only' }, [
            sort, order, refreshInterval, intervalNote
        ]);
        nativeNotice.classList.add('fpe-advanced-only');

        try {
            const sample = sessionStorage.getItem('fpe-inspect-sample');
            if (sample) {
                sessionStorage.removeItem('fpe-inspect-sample');
                showDetails(JSON.parse(sample));
            }
        } catch {}
        onboardingCard = (() => {
            const svc = initialSettings?.state?.fpe;
            const fpe = initialSettings?.config?.fpe;
            if (!svc?.installed || svc.running || !fpe)
                return E('div', { hidden: true });
            const savedLan = Array.isArray(fpe.tc_upload) ? fpe.tc_upload : [];
            const savedWan = Array.isArray(fpe.tc_wan) && fpe.tc_wan.length ? fpe.tc_wan : (fpe.wan ? [fpe.wan] : []);
            const fresh = fpe.enabled !== '1' && !savedLan.length && !savedWan.length;
            const suggested = fpe.suggested_interfaces || { lan: [], wan: [] };
            const canAutoSetup = fresh && svc.tc_interfaces && !fpe.tc_download && suggested.lan?.length > 0 && suggested.wan?.length > 0;
            const canQuickStart = fpe.enabled === '1' && (savedLan.length > 0 || savedWan.length > 0);
            const settingsLink = E('a', { href: workspace.ruleUrl('settings'), class: 'cbi-button' + (canAutoSetup || canQuickStart ? '' : ' cbi-button-apply') },
                canAutoSetup ? 'Change in Settings' : 'Open Settings');
            const actions = [];
            let title = 'Finish FPE setup';
            let summary = 'Select your LAN and WAN interfaces in Settings to start classifying traffic.';
            if (canAutoSetup) {
                title = 'Flow Policy Engine is ready to start';
                summary = 'Detected LAN: ' + suggested.lan.join(', ') + ' · WAN: ' + suggested.wan.join(', ') + '. Starter policy is loaded.';
                const startBtn = button('Enable & Start FPE', 'cbi-button-apply');
                startBtn.addEventListener('click', async () => {
                    startBtn.disabled = true;
                    try {
                        const values = {
                            enabled: '1',
                            wan: suggested.wan[0],
                            tc_upload: suggested.lan,
                            tc_wan: suggested.wan,
                            zone: fpe.zone || '0',
                            retention: fpe.retention ?? '1',
                            retention_seconds: fpe.retention_seconds || '15',
                            ...(svc.limits ? { flow_limit: fpe.flow_limit || '8192', mark_ttl: fpe.mark_ttl || '300' } : {})
                        };
                        const saved = await saveSettings('fpe', values);
                        if (!saved || saved.error)
                            throw Error(saved?.error || 'Could not save FPE settings.');
                        await serviceAction('fpe', 'enable');
                        const started = await serviceAction('fpe', 'start');
                        if (!started || started.error)
                            throw Error(started?.error || 'Could not start FPE.');
                        onboardingCard.hidden = true;
                        ui?.addNotification?.(null, E('p', {}, 'FPE enabled and started.'), 'info');
                        refresh(true, 'refresh');
                    } catch (err) {
                        ui?.addNotification?.(null, E('p', {}, err.message || String(err)), 'error');
                        startBtn.disabled = false;
                    }
                });
                actions.push(startBtn);
            } else if (canQuickStart) {
                title = 'Flow Policy Engine is stopped';
                summary = 'Start FPE to classify live traffic and apply your rules.';
                const startBtn = button('Start FPE', 'cbi-button-apply');
                startBtn.addEventListener('click', async () => {
                    startBtn.disabled = true;
                    try {
                        const started = await serviceAction('fpe', 'start');
                        if (!started || started.error)
                            throw Error(started?.error || 'Could not start FPE.');
                        onboardingCard.hidden = true;
                        ui?.addNotification?.(null, E('p', {}, 'FPE started.'), 'info');
                        refresh(true, 'refresh');
                    } catch (err) {
                        ui?.addNotification?.(null, E('p', {}, err.message || String(err)), 'error');
                        startBtn.disabled = false;
                    }
                });
                actions.push(startBtn);
            }
            actions.push(settingsLink);
            return E('section', { class: 'fpe-hero-card fpe-card', 'aria-label': 'FPE setup' }, [
                E('div', { class: 'fpe-hero-top' }, [
                    E('div', {}, [
                        text('h3', title),
                        text('p', summary, { class: 'af-sub' })
                    ]),
                    toolrow(actions)
                ])
            ]);
        })();
        const root = E('div',{'class':'afe fpe-ui'},[
            E('link',{rel:'stylesheet',href:L.resource('fpe', 'fpe.css', '?v=38')}),
            css,
            text('h2','Live Flows'),
            liveNav,
            onboardingCard,
            deviceBar,
            kpiStrip,
            status,error,recentWarning,nativeNotice,
            basicToolbar,
            tinChipsBar,
            activeFiltersBar,
            advancedFilterToolbar,
            expressionStatus,expressionMount,
            advancedFiltersPanel,columnPanel,
            advancedSortToolbar,

            pageBar,
            wrapper,
            pageBarBottom,
            statisticsPanel,
            recordingPanel,
            inspectorBackdrop,detailPanel,

            line('Select a connection to inspect its fields or build a rule.')
        ]);
        // LuCI mounts the returned node after render(). Give it a frame before querying rows.
        requestAnimationFrame(() => setTimeout(() => {
            if (!root.isConnected) return;
            restoreColumnScroll();
            const pollFlows = () => {
                if (!document.hidden) return refresh(initialPending);
            };
            poll.add(pollFlows,3);
            if (initialPending) pollFlows();
        },0));
        preferences.applyUiState?.(root);
        return root;
    },

    handleSaveApply:null,
    handleSave:null,
    handleReset:null
});
