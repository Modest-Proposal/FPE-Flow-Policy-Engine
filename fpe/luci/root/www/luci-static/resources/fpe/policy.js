// SPDX-License-Identifier: Apache-2.0
'use strict';
'require baseclass';

function evaluate(node, flow) {
	const [key, value] = Object.entries(node)[0];
	switch (key) {
	case 'all': {
		const values = value.map(child => evaluate(child, flow));
		return values.includes(false) ? false : values.includes(null) ? null : true;
	}
	case 'any': {
		const values = value.map(child => evaluate(child, flow));
		return values.includes(true) ? true : values.includes(null) ? null : false;
	}
	case 'not': {
		const result = evaluate(value, flow);
		return result === null ? null : !result;
	}
	case 'application_contains':
	case 'category_contains': {
		const text = flow[key.slice(0,-9)];
		const fold = value => value.replace(/[A-Z]/g, char=>char.toLowerCase());
		return text ? fold(text).includes(fold(value)) : null;
	}
	default:
		return flow[key] ? flow[key].toLowerCase() === value.toLowerCase() : null;
	}
}

function review(node, flow) {
	const [key, value] = Object.entries(node)[0];
	if (key === 'all' || key === 'any') {
		const children = value.map(child => review(child, flow));
		return { matched: children.reduce((sum, child) => sum + child.matched, 0),
			total: children.reduce((sum, child) => sum + child.total, 0) };
	}
	return { matched: evaluate(node, flow) === true ? 1 : 0, total: 1 };
}

function describe(node) {
	const [key, value] = Object.entries(node)[0];
	if (key === 'all' || key === 'any')
		return '(' + value.map(describe).join(key === 'all' ? ' AND ' : ' OR ') + ')';
	if (key === 'not')
		return 'NOT ' + describe(value);
	return (key === 'application' ? 'Application' : 'Category') + ' = ' + JSON.stringify(value);
}

function first(rules, flow) {
	if (flow.classification !== 'detected' && flow.classification !== 'detection-update')
		return null;
	return rules.find(rule => evaluate(rule.match, flow) === true) || null;
}

return baseclass.extend({ evaluate, review, describe, first });
