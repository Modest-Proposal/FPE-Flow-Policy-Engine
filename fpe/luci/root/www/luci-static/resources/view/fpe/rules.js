// SPDX-License-Identifier: Apache-2.0
'use strict';
'require view';
'require fpe.workspace as editor';
'require fpe.preferences as preferences';
return view.extend({
	load() { return Promise.all([editor.loadRules(), preferences.load()]); },
	render() { return editor.workspace(); },
	handleSaveApply:null, handleSave:null, handleReset:null
});
