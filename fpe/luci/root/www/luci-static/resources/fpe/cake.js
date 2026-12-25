// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';

// Linux v6.12 sch_cake.c DSCP tables. Convert scheduler indices to
// tc JSON order with the same tin_order used when CAKE dumps statistics.
const modes = {
	diffserv3: {
		order: [1, 0, 2],
		names: ['Bulk', 'Best Effort', 'Voice'],
		graph: ['BK', 'BE', 'VO'],
		table: [
			0,1,0,0,2,0,0,0, 1,0,0,0,0,0,0,0,
			0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
			0,0,0,0,0,0,0,0, 0,0,0,0,2,0,2,0,
			2,0,0,0,0,0,0,0, 2,0,0,0,0,0,0,0
		]
	},
	diffserv4: {
		order: [1, 0, 2, 3],
		names: ['Bulk', 'Best Effort', 'Video', 'Voice'],
		graph: ['BK', 'BE', 'VI', 'VO'],
		table: [
			0,1,0,0,2,0,0,0, 1,0,0,0,0,0,0,0,
			2,0,2,0,2,0,2,0, 2,0,2,0,2,0,2,0,
			3,0,2,0,2,0,2,0, 3,0,0,0,3,0,3,0,
			3,0,0,0,0,0,0,0, 3,0,0,0,0,0,0,0
		]
	},
	diffserv8: {
		order: [0, 1, 2, 3, 4, 5, 6, 7],
		names: ['Background', 'High Throughput', 'Best Effort', 'Video Streaming',
			'Low Latency Transactions', 'Interactive Shell', 'Minimum Latency', 'Network Control'],
		graph: ['T0', 'T1', 'T2', 'T3', 'T4', 'T5', 'T6', 'T7'],
		table: [
			2,0,1,2,4,2,2,2, 1,2,1,2,1,2,1,2,
			5,2,4,2,4,2,4,2, 3,2,3,2,3,2,3,2,
			6,2,3,2,3,2,3,2, 6,2,2,2,6,2,6,2,
			7,2,2,2,2,2,2,2, 7,2,2,2,2,2,2,2
		]
	}
};

function codeTin(mode, code) {
	const map = modes[mode];
	return map && Number.isInteger(code) && code >= 0 && code < 64 ? map.order.indexOf(map.table[code]) : null;
}

function tinLabel(mode, tin) {
	const map = modes[mode];
	const name = map?.names[tin];
	return _('Tin %d').format(tin) + (name ? ' — ' + _(name) + ' (' + map.graph[tin] + ')' : '');
}

return baseclass.extend({ codeTin, tinLabel });
