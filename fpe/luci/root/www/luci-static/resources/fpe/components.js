// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';
'require rpc';

const readVersions = rpc.declare({ object: 'luci.fpe', method: 'versions' });
let versionRequest;

const SVG_NS = 'http://www.w3.org/2000/svg';
const ICON_PATHS = {
	live: 'M2 12h3l2-6 3 12 2-6h2',
	rules: 'M4 6h16M4 12h10M4 18h14',
	queues: 'M3 7h18v3H3zm0 5h14v3H3zm0 5h10v3H3z',
	device: 'M4 5h16a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1zm5 14h6m-3-3v3',
	settings: 'M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zm8 3.5-1.9.7a6.6 6.6 0 0 1-.6 1.5l.9 1.8-1.9 1.9-1.8-.9a6.6 6.6 0 0 1-1.5.6L12 20l-.7-1.9a6.6 6.6 0 0 1-1.5-.6l-1.8.9-1.9-1.9.9-1.8a6.6 6.6 0 0 1-.6-1.5L4 12l1.9-.7a6.6 6.6 0 0 1 .6-1.5l-.9-1.8 1.9-1.9 1.8.9a6.6 6.6 0 0 1 1.5-.6L12 4l.7 1.9a6.6 6.6 0 0 1 1.5.6l1.8-.9 1.9 1.9-.9 1.8a6.6 6.6 0 0 1 .6 1.5z',
	help: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-5v.01M9.5 9.5a2.5 2.5 0 0 1 4.8.9c0 1.4-2.3 1.8-2.3 3.1',
	sun: 'M12 4V2m0 20v-2M4.9 4.9 3.5 3.5m17 17-1.4-1.4M2 12h2m16 0h2M4.9 19.1l-1.4 1.4M20.5 3.5l-1.4 1.4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z',
	moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z'
};

function icon(name) {
	const svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('width', '15');
	svg.setAttribute('height', '15');
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', 'currentColor');
	svg.setAttribute('stroke-width', '1.8');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	svg.setAttribute('aria-hidden', 'true');
	svg.setAttribute('class', 'fpe-nav-icon');
	const path = document.createElementNS(SVG_NS, 'path');
	path.setAttribute('d', ICON_PATHS[name] || ICON_PATHS.live);
	svg.appendChild(path);
	return svg;
}

function versions() {
	const display = E('span', { class: 'fpe-component-versions fpe-advanced-only' });
	versionRequest ??= readVersions().catch(() => null);
	versionRequest.then(result => {
		const installed = result?.versions;
		if (!installed || !Object.keys(installed).length) {
			display.textContent = _('Component versions unavailable');
			return;
		}
		const uiKey = ('luci-app-fpe' in installed) ? 'luci-app-fpe' :
			('fpe-web' in installed) ? 'fpe-web' : 'luci-app-fpe';
		const labels = {
			fpe: _('FPE engine'),
			[uiKey]: uiKey === 'fpe-web' ? _('Web interface') : _('LuCI interface')
		};
		for (const [component, label] of Object.entries(labels)) {
			const raw = installed[component];
			const ver = typeof raw === 'string' ? raw.replace(/-r1$/, '') : raw;
			display.append(E('span', {}, [label, ' ', E('strong', {}, ver || _('Unavailable'))]));
		}
	});
	return display;
}

return baseclass.extend({ versions, icon });
