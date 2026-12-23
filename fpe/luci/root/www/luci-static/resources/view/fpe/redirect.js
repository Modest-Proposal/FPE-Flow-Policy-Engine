// SPDX-License-Identifier: Apache-2.0
'use strict';
'require view';
'require fpe.workspace as workspace';
'require fpe.provider as provider';

return view.extend({
	render() {
		const tab = location.hash.slice(1);
		const target = ['settings','overview'].includes(tab) || location.pathname.endsWith('/settings') ?
			workspace.ruleUrl('settings') :
			['rules','device','help'].includes(tab) || location.pathname.endsWith('/rules') ?
				workspace.ruleUrl(tab || 'rules') : provider.liveUrl() + location.search;
		location.replace(target);
		return E('a', { href: target }, _('Open FPE'));
	},
	handleSaveApply:null, handleSave:null, handleReset:null
});
