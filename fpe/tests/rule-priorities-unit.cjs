// Run with node fpe/tests/rule-priorities-unit.cjs.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '../luci/root/www/luci-static/resources/fpe');
function load(name, imports = {}) {
    const bindings = {baseclass: {extend: value => value}, ...imports};
    const source = fs.readFileSync(path.join(root, name + '.js'), 'utf8');
    return new Function(...Object.keys(bindings), source)(...Object.values(bindings));
}

const reorder = load('reorder');
const flowrules = load('flowrules', {policy: load('policy')});

function assertValidResult(res) {
    assert.ok(res && Array.isArray(res.order) && Array.isArray(res.slots));
    assert.equal(res.order.length, res.slots.length);
    for (let i = 0; i < res.slots.length; i++) {
        const p = res.slots[i];
        assert.ok(Number.isInteger(p) && p >= 1 && p <= 999999, `priority out of range: ${p}`);
        if (i > 0) assert.ok(res.slots[i - 1] < p, `priorities not strictly ascending: ${res.slots}`);
    }
    assert.equal(new Set(res.slots).size, res.slots.length);
}

// 1. Default priority spacing of 10 and ceiling fallback.
assert.equal(reorder.nextPriority([]), 10);
assert.equal(reorder.nextPriority([10]), 20);
assert.equal(reorder.nextPriority([10, 20]), 30);
assert.equal(reorder.nextPriority([31]), 40);
assert.equal(reorder.nextPriority([100, 200, 300]), 310);
assert.equal(reorder.nextPriority([999989]), 999990);
assert.equal(reorder.nextPriority([999990]), 999991);
assert.equal(reorder.nextPriority([999998]), 999999);
assert.equal(reorder.nextPriority([999999]), '');

// 2. Legacy/missing priority synthesis uses 10-step spacing; existing 100-spaced rules are preserved.
const v1 = {
    version: 1,
    rules: [
        {name: 'A', dscp: 26, match: {application: 'Video'}},
        {name: 'B', dscp: 46, match: {application: 'Voice'}},
    ],
};
assert.deepEqual(flowrules.fromPolicy(v1).map(r => r.priority), [10, 20]);

const v2Missing = {
    version: 2,
    rules: [
        {name: 'A', dscp: 26, match: 'all', when: []},
        {name: 'B', dscp: 46, match: 'all', when: []},
    ],
};
assert.deepEqual(flowrules.fromPolicy(v2Missing).map(r => r.priority), [10, 20]);

const v2Existing100 = {
    version: 2,
    rules: [
        {name: 'A', priority: 100, dscp: 26, match: 'all', when: []},
        {name: 'B', priority: 200, dscp: 46, match: 'all', when: []},
        {name: 'C', priority: 300, dscp: 8, match: 'all', when: []},
    ],
};
assert.deepEqual(flowrules.fromPolicy(v2Existing100).map(r => r.priority), [100, 200, 300]);

// 3. Direct move into an open gap: only moved rule changes (10-spaced and 100-spaced).
{
    const staged = [
        {name: 'A', priority: 10},
        {name: 'B', priority: 20},
        {name: 'C', priority: 30},
        {name: 'D', priority: 40},
    ];
    const r1 = reorder.movePriorities(staged, 'D', 'B', false); // D between A(10) and B(20)
    assertValidResult(r1);
    assert.deepEqual(r1.order, ['A', 'D', 'B', 'C']);
    assert.deepEqual(r1.slots, [10, 15, 20, 30]);

    const staged2 = r1.order.map((name, i) => ({name, priority: r1.slots[i]}));
    const r2 = reorder.movePriorities(staged2, 'C', 'D', false); // C between A(10) and D(15)
    assertValidResult(r2);
    assert.deepEqual(r2.order, ['A', 'C', 'D', 'B']);
    assert.deepEqual(r2.slots, [10, 12, 15, 20]);
}

{
    // Existing 100-spaced rules with a hidden neighbor (Rule 02 at 200):
    const staged = [
        {name: 'Rule 01', priority: 100},
        {name: 'Rule 02', priority: 200},
        {name: 'Rule 03', priority: 300},
        {name: 'Rule 04', priority: 400},
    ];
    const toTop = reorder.movePriorities(staged, 'Rule 03', 'Rule 01', false);
    assertValidResult(toTop);
    assert.deepEqual(toTop.order, ['Rule 03', 'Rule 01', 'Rule 02', 'Rule 04']);
    assert.deepEqual(toTop.slots, [90, 100, 200, 400]);

    const stagedAfterTop = toTop.order.map((name, i) => ({name, priority: toTop.slots[i]}));
    const afterR1 = reorder.movePriorities(stagedAfterTop, 'Rule 03', 'Rule 01', true);
    assertValidResult(afterR1);
    assert.deepEqual(afterR1.order, ['Rule 01', 'Rule 03', 'Rule 02', 'Rule 04']);
    assert.deepEqual(afterR1.slots, [100, 150, 200, 400]);
}

// 4. Top boundary moves (first > 10, first <= 10, first == 2).
{
    const s1 = [{name: 'A', priority: 10}, {name: 'B', priority: 20}];
    const r1 = reorder.movePriorities(s1, 'B', 'A', false);
    assertValidResult(r1);
    assert.deepEqual(r1.slots, [5, 10]);

    const s2 = [{name: 'A', priority: 2}, {name: 'B', priority: 10}];
    const r2 = reorder.movePriorities(s2, 'B', 'A', false);
    assertValidResult(r2);
    assert.deepEqual(r2.slots, [1, 2]);
}

// 5. Bottom boundary moves (normal +10 and near 999999 +1).
{
    const s1 = [{name: 'A', priority: 10}, {name: 'B', priority: 20}, {name: 'C', priority: 30}];
    const r1 = reorder.movePriorities(s1, 'A', 'C', true);
    assertValidResult(r1);
    assert.deepEqual(r1.order, ['B', 'C', 'A']);
    assert.deepEqual(r1.slots, [20, 30, 40]);

    const s2 = [{name: 'A', priority: 10}, {name: 'B', priority: 999995}];
    const r2 = reorder.movePriorities(s2, 'A', 'B', true);
    assertValidResult(r2);
    assert.deepEqual(r2.order, ['B', 'A']);
    assert.deepEqual(r2.slots, [999995, 999996]);
}

// 6. Tight-gap fallback: adjacent integers, before 1, after 999999; outside span unchanged.
{
    const sAdj = [
        {name: 'Z', priority: 5},
        {name: 'A', priority: 10},
        {name: 'B', priority: 11},
        {name: 'C', priority: 20},
        {name: 'D', priority: 30},
        {name: 'E', priority: 40},
    ];
    const rAdj = reorder.movePriorities(sAdj, 'D', 'B', false); // between A(10) and B(11)
    assertValidResult(rAdj);
    assert.deepEqual(rAdj.order, ['Z', 'A', 'D', 'B', 'C', 'E']);
    assert.deepEqual(rAdj.slots, [5, 10, 11, 20, 30, 40]); // Z(5), A(10), E(40) untouched

    const sMin = [{name: 'A', priority: 1}, {name: 'B', priority: 10}, {name: 'C', priority: 20}];
    const rMin = reorder.movePriorities(sMin, 'B', 'A', false);
    assertValidResult(rMin);
    assert.deepEqual(rMin.order, ['B', 'A', 'C']);
    assert.deepEqual(rMin.slots, [1, 10, 20]); // C(20) untouched

    const sMax = [{name: 'A', priority: 10}, {name: 'B', priority: 20}, {name: 'C', priority: 999999}];
    const rMax = reorder.movePriorities(sMax, 'B', 'C', true);
    assertValidResult(rMax);
    assert.deepEqual(rMax.order, ['A', 'C', 'B']);
    assert.deepEqual(rMax.slots, [10, 20, 999999]); // A(10) untouched
}

// 7. No-op move returns null.
assert.equal(
    reorder.movePriorities([{name: 'A', priority: 10}, {name: 'B', priority: 20}], 'A', 'B', false),
    null
);

console.log('Compact default priorities and minimal-diff direct move unit checks passed.');
