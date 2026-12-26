'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const repoRoot = path.resolve(__dirname, '..', '..');
const rpcSrc = fs.readFileSync(path.join(repoRoot, 'fpe/luci/root/usr/libexec/fpe-rpc.uc'), 'utf8');
const configSrc = fs.readFileSync(path.join(repoRoot, 'fpe/openwrt/fpe.config'), 'utf8');
const mkSrc = fs.readFileSync(path.join(repoRoot, 'fpe/openwrt/Makefile'), 'utf8');

// 1. #293: OpenWrt defaults & postinst starter policy seeding
assert(/option\s+policy\s+'\/etc\/fpe\/policy\.json'/.test(configSrc),
	'fpe.config must default policy to /etc/fpe/policy.json');
assert(/option\s+native_flow_query\s+'1'/.test(configSrc),
	'fpe.config must default native_flow_query to 1');
assert(mkSrc.includes('IPKG_INSTROOT:-}/etc/fpe/policy.json') &&
	mkSrc.includes('default-starter.json'),
	'Package/fpe/postinst must seed /etc/fpe/policy.json from default-starter.json honoring IPKG_INSTROOT');

// 2. #293: saveSettings auto-derivation contract in fpe-rpc.uc
assert(rpcSrc.includes("const wan = ((v.wan == null || v.wan == '') && type(v.tc_wan) == 'array' && length(v.tc_wan) > 0) ? v.tc_wan[0] : v.wan;"),
	'saveSettings must auto-derive wan from tc_wan[0] when wan is empty');
assert(rpcSrc.includes("if (!uci.get('fpe', 'main', 'native_capture'))") &&
	rpcSrc.includes("candidate.native_capture = v.tc_upload[0];") &&
	rpcSrc.includes("candidate.native_capture_side = 'lan';"),
	'saveSettings must auto-derive native_capture from tc_upload[0] and default native_capture_side to lan when unset');

// 3. #294/#331: markingInterfaces L3 WAN (512 / 519 / 65534) vs Ethernet-only LAN/capture contract
assert(rpcSrc.includes("kind == '512' || kind == '519' || kind == '65534'"),
	'markingInterfaces must allow ARPHRD_PPP (512), ARPHRD_RAWIP (519), and ARPHRD_NONE (65534) for WAN download marking');
assert(rpcSrc.includes("function captureInterfaces(uci, selected)") &&
	rpcSrc.includes("const kind = tcDeviceType(device.name);"),
	'captureInterfaces must filter out non-Ethernet L3 devices');

// 4. #296: Auto-detected suggested_interfaces and 1-click Live Flows onboarding card
const liveSrc = fs.readFileSync(path.join(repoRoot, 'fpe/luci/root/www/luci-static/resources/view/fpe/liveflows.js'), 'utf8');
const settingsSrc = fs.readFileSync(path.join(repoRoot, 'fpe/luci/root/www/luci-static/resources/view/fpe/settings.js'), 'utf8');
assert(rpcSrc.includes('function suggestedInterfaces(marking)') &&
	rpcSrc.includes('config.fpe.suggested_interfaces = suggestedInterfaces(config.fpe.marking_interfaces);'),
	'fpe-rpc.uc must expose suggested_interfaces in getSettings()');
assert(liveSrc.includes('Enable & Start FPE') && liveSrc.includes('suggested_interfaces'),
	'liveflows.js must render the 1-click Enable & Start FPE onboarding card using suggested_interfaces');
assert(settingsSrc.includes('displayedHooks') && settingsSrc.includes('fpe.suggested_interfaces'),
	'settings.js must pre-check suggested_interfaces on fresh unconfigured installs');

// 5. System Readiness preflight checks (flow_offloading + CAKE wash) in fpe-rpc.uc, queue-stats.uc, settings.js, liveflows.js
const queueStatsSrc = fs.readFileSync(path.join(repoRoot, 'fpe/luci/root/usr/share/ucode/fpe/queue-stats.uc'), 'utf8');
assert(queueStatsSrc.includes('wash: q.options?.wash === true'),
	'queue-stats.uc must expose CAKE wash boolean');
assert(rpcSrc.includes('function systemReadiness(uci)') &&
	rpcSrc.includes('readiness: systemReadiness(uci)'),
	'fpe-rpc.uc must include systemReadiness(uci) in getSettings()');
assert(settingsSrc.includes('fpe-readiness-banner') && settingsSrc.includes('flow_offloading'),
	'settings.js must render System Readiness banners');
assert(liveSrc.includes('fpe-readiness-banner') && liveSrc.includes('cake_wash'),
	'liveflows.js must surface critical readiness alerts');

console.log('Onboarding (#293, #296), L3 WAN RPC (#294), and System Readiness static contract checks passed.');
