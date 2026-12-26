// Requires Playwright and Chromium. Set PLAYWRIGHT_CHROMIUM_EXECUTABLE for a local browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '../luci/root/www/luci-static/resources/fpe');
const modules = Object.fromEntries(['policy', 'cake', 'flowrules', 'ruleaudit', 'reorder', 'organizer', 'workspace']
    .map(name => [name, fs.readFileSync(path.join(root, name + '.js'), 'utf8')]));

function mount(sources) {
    const baseclass = {extend: value => value};
    const load = (name, bindings = {}) => {
        const imports = {baseclass, E, ...bindings};
        return new Function(...Object.keys(imports), sources[name])(...Object.values(imports));
    };

    function E(tag, attributes = {}, children = []) {
        const element = document.createElement(tag);
        for (const [name, value] of Object.entries(attributes)) {
            if (typeof value === 'function') element.addEventListener(name, value);
            else if (value === true) element.setAttribute(name, '');
            else if (value !== false) element.setAttribute(name, value);
        }
        for (const child of [children].flat(Infinity))
            if (child != null) element.append(child);
        return element;
    }

    const fixtureRules = Array.from({length: 12}, (_, index) => ({
        name: 'Rule ' + String(index + 1).padStart(2, '0'),
        priority: (index + 1) * 100,
        when: [{path: '/app_name', op: 'eq', value: 'Video'}],
        match: 'all',
        dscp: index === 0 ? 8 : 26,
        tags: index === 1 ? ['hidden-rule'] : ['shown-rule'],
    }));
    const state = JSON.parse(sessionStorage.getItem('fixture') || 'null') ??
        {rules: fixtureRules, revision: 1, writes: 0};
    const persist = () => sessionStorage.setItem('fixture', JSON.stringify(state));
    window.fixture = state;
    window.externalEdit = () => {
        state.rules[1].tags.push('outside-edit');
        state.revision++;
        persist();
    };

    const cake = load('cake');
    const flowrules = load('flowrules', {policy: load('policy')});
    const preferences = {
        read: key => JSON.parse(sessionStorage.getItem('prefs-' + key) || '{}'),
        rememberSection: (_, __, element) => element,
        save(key, values) { sessionStorage.setItem('prefs-' + key, JSON.stringify({...this.read(key), ...values})); },
        defaults: () => E('div'),
        getMode: () => 'advanced',
        getTheme: () => 'light',
        getLayout: () => 'modern',
        applyUiState() {},
    };
    const provider = {
        fields: {app_name: 'Application'}, url: () => '#rules', liveUrl: () => '#live',
        readPolicy: async () => ({rules: structuredClone(state.rules), revision: state.revision}),
        async writePolicy(rules, revision) {
            if (revision !== state.revision) throw Error('The router policy changed. Reload Rules before saving.');
            state.rules = structuredClone(rules);
            state.revision++;
            state.writes++;
            persist();
            return {applied: true};
        },
        sampleReviewFlows: async () => ({
            flows: [{classification: 'detected', app_name: 'Video', last_seen: 1764800000000}],
            total: 1, agent_connected: true,
        }),
        getMetrics: async () => ({available: false}),
        applicationSuggestions: async () => [],
        deviceChoices: async () => ({}),
    };
    const components = {versions: () => E('span'), icon: () => E('span')};
    const editor = load('workspace', {
        L: {resource: () => '/fpe.css', url: () => '#'}, components, provider, preferences, flowrules, cake,
        catalog: {entries: Array.from({length: 64}, (_, code) => ({code, label: 'DSCP ' + code})),
            standardEntries: [{code: 0, label: 'CS0'}, {code: 8, label: 'CS1'}, {code: 26, label: 'AF31'}],
            codeHint: e => e.label,
            reference: () => E('div')},
        organizer: load('organizer', {preferences}),
        reorder: load('reorder'),
        ruleaudit: load('ruleaudit', {flowrules}),
        review: {create: () => ({panel: E('div'), open() {}, update() {}})},
    });
    window.confirm = () => true;
    editor.loadRules().then(() => {
        document.body.append(editor.workspace());
        document.documentElement.dataset.ready = 'true';
    });
}

async function verify() {
    const browser = await chromium.launch({executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE});
    try {
        const page = await browser.newPage({viewport: {width: 1200, height: 900}});
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        page.setDefaultTimeout(5000);
        const url = 'http://fpe.test/rules';
        await page.route('http://fpe.test/**', route => route.request().url().endsWith('/fpe.css') ?
            route.fulfill({contentType: 'text/css', path: path.join(root, 'fpe.css')}) : route.fulfill({
            contentType: 'text/html',
            body: '<!doctype html><meta charset="utf-8"><body><script>(' + mount.toString() +
                ')(' + JSON.stringify(modules).replace(/</g, '\\u003c') + ')</script>',
        }));
        await page.goto(url);
        await page.waitForSelector('html[data-ready=true]');
        const list = page.locator('ol.fpe-policy-list');
        const order = async () => (await list.locator(':scope > li').evaluateAll(items =>
            items.map(li => (li.querySelector('.fpe-rule-title') || li.querySelector('strong'))?.textContent?.split(' · ')[0] || '')));
        const field = name => page.getByLabel('Priority for ' + name, {exact: true});
        const button = name => page.getByRole('button', {name, exact: true});
        const pager = page.locator('.fpe-tools').filter({has: button('Previous')});
        const row = name => list.locator(':scope > li').filter({has: field(name)});
        const writes = () => page.evaluate(() => fixture.writes);

        await field('Rule 01').fill('1050');
        await field('Rule 01').press('Enter');
        assert.deepEqual(await order(), ['Rule 10', 'Rule 01', 'Rule 11', 'Rule 12']);
        assert.equal(await field('Rule 01').inputValue(), '1050');
        assert.equal(await field('Rule 01').evaluate(input => input === document.activeElement), true);
        await page.getByText('Rule 01 · 100 → 1050', {exact: true}).waitFor();
        await page.getByText('Rule 01 (DSCP 8) → Rule 02 (DSCP 26)', {exact: true}).waitFor();
        assert.equal(await writes(), 0);
        await button('Discard staged priorities').click();
        await button('Previous').click();
        assert.equal((await order())[0], 'Rule 01');
        assert.equal(await field('Rule 01').inputValue(), '100');

        const search = page.getByRole('searchbox', {name: 'Filter rules'});
        await search.fill('"priority":100,');
        await field('Rule 01').fill('125');
        await field('Rule 01').press('Enter');
        assert.deepEqual(await order(), ['Rule 01']);
        await row('Rule 01').getByText('Saved 100', {exact: true}).waitFor();
        await button('Discard staged priorities').click();
        await search.clear();

        await page.getByRole('combobox', {name: 'Add tag filter'}).selectOption('shown-rule');
        assert.equal((await order()).includes('Rule 02'), false);
        await field('Rule 03').fill('200');
        await field('Rule 03').press('Enter');
        await page.getByText(/Each saved rule needs a unique priority.*Kept priority 300/).waitFor();
        assert.equal(await field('Rule 03').inputValue(), '300');
        assert.equal(await button('Apply priorities').isEnabled(), false);

        await row('Rule 03').locator('[draggable=true]').dragTo(row('Rule 01'), {targetPosition: {x: 15, y: 3}});
        assert.deepEqual((await order()).slice(0, 2), ['Rule 03', 'Rule 01']);
        assert.equal(await field('Rule 03').inputValue(), '90');
        assert.equal(await field('Rule 01').inputValue(), '100');
        await page.getByText('Rule 03 · 300 → 90', {exact: true}).waitFor();
        assert.equal(await page.getByText(/Rule 01 ·/).count(), 0);
        assert.equal(await page.getByText(/Rule 02 ·/).count(), 0);
        await button('Move Rule 03 later').press('Enter');
        assert.deepEqual((await order()).slice(0, 2), ['Rule 01', 'Rule 03']);
        assert.equal(await field('Rule 03').inputValue(), '150');
        assert.equal(await field('Rule 01').inputValue(), '100');
        await page.getByText('Rule 03 · 300 → 150', {exact: true}).waitFor();
        assert.equal(await page.getByText(/Rule 02 ·/).count(), 0);
        await button('Discard staged priorities').click();

        // Default new-rule priority steps by 10 from highest effective priority (1200 -> 1210)
        // without rewriting existing 100-spaced saved rules.
        await page.getByRole('button', {name: 'New rule', exact: true}).click();
        assert.equal(await page.getByLabel('Rule priority', {exact: true}).inputValue(), '1210');

        // Bottom boundary move places after last rule (+10) without changing other rules.
        await page.getByRole('button', {name: 'Reset rule filters', exact: true}).click();
        await pager.getByRole('button', {name: 'Next', exact: true}).click();
        const last = row('Rule 12');
        const lowerHalf = await last.evaluate(node => Math.floor(node.clientHeight * 0.75));
        await row('Rule 11').locator('[draggable=true]').dragTo(last, {targetPosition: {x: 15, y: lowerHalf}});
        assert.equal(await field('Rule 11').inputValue(), '1210');
        assert.equal(await field('Rule 12').inputValue(), '1200');
        await page.getByText('Rule 11 · 1100 → 1210', {exact: true}).waitFor();
        assert.equal(await page.getByText(/Rule 12 ·/).count(), 0);
        await button('Discard staged priorities').click();
        await button('Previous').click();

        // Tight-gap fallback when inserting before priority 1 renumbers only the moved span cleanly.
        await field('Rule 01').fill('1');
        await field('Rule 01').press('Enter');
        await row('Rule 02').locator('[draggable=true]').dragTo(row('Rule 01'), {targetPosition: {x: 15, y: 3}});
        assert.deepEqual((await order()).slice(0, 2), ['Rule 02', 'Rule 01']);
        assert.equal(await field('Rule 02').inputValue(), '1');
        assert.equal(await field('Rule 01').inputValue(), '200');
        assert.equal(await field('Rule 03').inputValue(), '300');
        await button('Discard staged priorities').click();
        await page.getByRole('combobox', {name: 'Add tag filter'}).selectOption('shown-rule');

        await field('Rule 03').fill('25');
        await field('Rule 03').press('Tab');
        await page.getByText('Rule 03 · 300 → 25', {exact: true}).waitFor();
        await list.locator(':scope > li').first().getByLabel('Priority for Rule 03', {exact: true}).waitFor();
        assert.equal((await order())[0], 'Rule 03');
        assert.equal(await page.evaluate(() => document.activeElement === document.body), false);
        assert.equal(await writes(), 0);
        await page.evaluate(() => externalEdit());
        await button('Apply priorities').click();
        await page.getByText('The router policy changed. Reload Rules before saving.', {exact: true}).waitFor();
        assert.equal(await writes(), 0);
        assert.equal(await field('Rule 03').inputValue(), '25');
        await button('Reload saved rules').click();
        assert.equal((await order())[0], 'Rule 01');
        await field('Rule 03').fill('25');
        await field('Rule 03').press('Enter');
        await button('Apply priorities').click();
        await page.getByText('Rules saved and applied on the router.', {exact: true}).waitFor();
        assert.equal(await writes(), 1);
        await page.reload();
        await page.waitForSelector('html[data-ready=true]');
        assert.equal((await order())[0], 'Rule 03');
        assert.equal(await field('Rule 03').inputValue(), '25');
        assert.deepEqual(await page.evaluate(() => fixture.rules.find(rule => rule.name === 'Rule 02').tags),
            ['hidden-rule', 'outside-edit']);

        await page.setViewportSize({width: 390, height: 850});
        await page.evaluate(() => localStorage.setItem('fpe-interface', 'classic'));
        await page.goto(url + '?ui=classic#rules');
        await page.waitForSelector('html[data-ready=true]');
        assert.equal(await page.locator('.fpe-ui .fpe-nav').count(), 1);
        await field('Rule 01').fill('10');
        await field('Rule 01').press('Enter');
        assert.equal((await order())[0], 'Rule 01');
        assert.equal(await field('Rule 01').evaluate(input => input === document.activeElement), true);
        assert.deepEqual(errors, []);
        console.log('Rules priorities passed numeric edits, drag, keyboard, filters, pagination, discard, stale revision and reload.');
    } finally {
        await browser.close();
    }
}

verify().catch(error => { console.error(error); process.exitCode = 1; });
