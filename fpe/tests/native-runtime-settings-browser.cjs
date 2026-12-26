// Requires Playwright and Chromium. Set PLAYWRIGHT_CHROMIUM_EXECUTABLE for a local browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const resources = path.resolve(__dirname, '../luci/root/www/luci-static/resources');
const source = fs.readFileSync(path.join(resources, 'view/fpe/settings.js'), 'utf8');

function mount({ source, single, parallel, health = false, standalone = false, running = true, presetMode = false, earlyMarking = '0', failSave = false }) {
    String.prototype.format = function (...values) { return this.replace(/%[ds]/g, () => values.shift()); };
    const E = (tag, attrs = {}, children = []) => {
        const element = document.createElement(tag);
        for (const [key, value] of Object.entries(attrs)) {
            if (typeof value === 'function') element.addEventListener(key, value);
            else if (value === true) element.setAttribute(key, '');
            else if (value !== false && value != null) element.setAttribute(key, String(value));
        }
        for (const child of [children].flat(Infinity))
            if (child != null && child !== false) element.append(child);
        return element;
    };
    const configured = standalone && !running ? {
        dpi_source: 'native', native_capture: '', native_capture_side: '',
        native_conntrack_mode: '', early_marking: '', strict_wash: '', dscp_mirror: '',
        native_workers: '', native_ring_blocks: '', native_ring_retire_ms: '',
        native_worker_cpus: '', native_writer_cpus: '',
        native_flow_query: '', native_evidence: '', native_recent_flows: '', native_recent_ttl: '',
        live_source: 'native'
    } : {
        dpi_source: 'native', native_capture: 'old-lan',
        native_capture_side: 'lan', native_conntrack_mode: 'standard',
        early_marking: earlyMarking, strict_wash: presetMode ? '1' : '0', dscp_mirror: presetMode || standalone ? '0' : '1',
        native_workers: parallel ? '4' : '1',
        native_ring_blocks: parallel ? '12' : '', native_ring_retire_ms: parallel ? '10' : '',
        native_worker_cpus: presetMode ? '1;2' : (parallel ? '1;inherit;2-3;inherit' : ''),
        native_writer_cpus: '0',
        native_flow_query: '1', native_evidence: '0',
        native_recent_flows: presetMode ? '0' : '256', native_recent_ttl: '300',
        live_source: 'native'
    };
    const profile_state = {
        mode: 'default', path: '', managed_path: '/etc/fpe/native-profile.json',
        readable: true, editable: single && !standalone, revision: '', extra_count: 0,
        core: {
            fpc: { configured: null, defaultValue: 'enable', predicted: 'enable', valid: true },
            guess_on_giveup: { configured: null, defaultValue: '0x3', predicted: '0x3', valid: true },
            packets_limit: { configured: null, defaultValue: '32', predicted: '32', valid: true }
        },
        advanced: {
            available: single && !standalone,
            options: [{
                group: 'TLS inspection (native presets)', key: 'tls/application_blocks_tracking',
                protocol: 'tls', name: 'application_blocks_tracking',
                label: 'TLS application block tracking', kind: 'toggle',
                defaultValue: 'disable', preset: 'enable', configured: null, predicted: 'enable', valid: true,
                editable: single && !standalone, source: 'https://example.invalid/ndpi', help: 'Native TLS preset.'
            }]
        }
    };
    const runtime = {
        standalone,
        configured, supported: !standalone, single, parallel, backend: 'tc-bpf',
        running_source: running ? (parallel || standalone ? 'native' : 'stopped') : 'stopped',
        timestamp_supported: false,
        profile_state,
        capture_interfaces: { options: { lan: [{name: 'br-lan', present: true}] } },
        effective: running && (parallel || standalone) ? {
            configured_workers: parallel ? 4 : 1, effective_workers: parallel ? 4 : 1,
            ring_blocks: 12, ring_retire_ms: 10, ring_quiet_guard_ms: 40,
            ring_recovery_poll_ms: 20, ring_clock_guard_ms: 50,
            kernel_release: '6.12.112', ring_retire_timer: 'jiffies_expected',
            conntrack_mode: 'standard', conntrack_effective_mode: 'standard',
            writer: { effective_cpus: '0' }, owners: [{ worker: 1, effective_cpus: '0-3' }]
        } : null,
        marking: running && standalone ? { mode: 'stock', strict_wash: false, dscp_mirror: false, early_reason: 'disabled', early_rules: 0 } : null
    };
    const settings = {
        config: { fpe: {
            enabled: standalone && !running ? '' : '1',
            wan: standalone && !running ? '' : 'wan0',
            zone: standalone && !running ? '' : '0',
            flow_limit: standalone && !running ? '' : '8192',
            mark_ttl: standalone && !running ? '' : '300',
            retention: standalone && !running ? '' : (presetMode ? '0' : '1'),
            retention_seconds: standalone && !running ? '' : '15'
        } },
        state: { fpe: { standalone, installed: true, running, boot: false, runtime, limits: health || presetMode || (standalone && running) } },
        policy: { path: '/etc/fpe/policy.json', available: true }
    };
    window.writes = [];
    window.notifications = [];
    window.metricsSample = null;
    window.metricsReads = 0;
    const rpc = { declare: ({method}) => async (component, values) => {
        if (method === 'settings') return settings;
        if (method === 'metrics') {
            window.metricsReads++;
            return window.metricsSample;
        }
        if (method === 'save_settings') {
            window.writes.push({ component, values });
            if (failSave)
                return { error: 'FPE did not activate with these settings. The previous settings and running service were restored.', rolled_back: true, saved: false, applied: false, running: true };
            return { ok: true, saved: true, applied: running, running };
        }
    } };
    const preferences = {
        defaults: () => E('div'),
        rememberSection: (_, __, element) => { element.open = true; return element; },
        getMode: () => 'advanced',
        getTheme: () => 'light',
        getLayout: () => 'modern',
        applyUiState() {}
    };
    const ui = {
        addNotification(_title, body, kind) {
            window.notifications.push({ text: body?.textContent || String(body), kind });
        }
    };
    const factory = new Function('view', 'rpc', 'poll', 'ui', 'workspace', 'preferences', 'performance',
        'L', 'E', '_', source);
    const view = factory(
        {extend: object => object},
        rpc,
        {add(callback) { window.refreshHealth = callback; }},
        ui,
        {navigation: () => E('nav'), ruleUrl: () => '#rules'},
        preferences,
        {panel: () => E('div')},
        {resource: () => '', url: () => '#'},
        E,
        text => text
    );
    document.body.replaceChildren(view.render(settings));
}

async function verify() {
    const browser = await chromium.launch({executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE});
    try {
        const page = await browser.newPage();
        page.setDefaultTimeout(4000);
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await page.addStyleTag({path: path.join(resources, 'fpe/settings.css')});
        if (process.argv.includes('--health')) {
            await page.evaluate(mount, {source, single: true, parallel: true, health: true});
            await page.evaluate(async () => { await window.refreshHealth(); });
            assert.equal(await page.evaluate(() => window.metricsReads), 0);
            await page.getByText('Enforcement diagnostics', {exact: true}).click();
            const diagnostics = page.locator('details').filter({has: page.getByText('Enforcement diagnostics', {exact: true})});
            await diagnostics.getByText('Waiting for a fresh native health sample.').waitFor();
            assert.equal(await page.evaluate(() => window.metricsReads), 1);
            await page.evaluate(async () => {
                Object.defineProperty(document, 'hidden', { configurable: true, value: true });
                await window.refreshHealth();
            });
            assert.equal(await page.evaluate(() => window.metricsReads), 1);
            await page.evaluate(() => {
                Object.defineProperty(document, 'hidden', { configurable: true, value: false });
                document.dispatchEvent(new Event('visibilitychange'));
            });
            await page.waitForFunction(() => window.metricsReads === 2);
            const show = sample => page.evaluate(async sample => {
                window.metricsSample = sample;
                await window.refreshHealth();
            }, sample);
            await show({available: true, status: {native_runtime: {}}});
            await diagnostics.getByText('Live native counters are unavailable with this FPE engine.').waitFor();
            await show({available: true, status: {native_runtime: {}, native_health: {
                sampled_workers: 1, owners: [{worker: 0, ring_drops: 0, recovery_discards: 2},
                    {worker: 1, destroy_overflows: 1}]
            }}});
            await diagnostics.getByText('Waiting for worker samples (1 of 2 available).').waitFor();
            const rows = diagnostics.locator('tbody tr');
            assert.equal(await rows.nth(0).locator('td').nth(1).textContent(), '0');
            assert.equal(await rows.nth(1).locator('td').nth(1).textContent(), 'Unavailable');
            await show({available: true, status: {native_runtime: {}, native_health: {
                sampled_workers: 2, aggregate: {recovery_discards: 3, ring_drops: 0},
                owners: [{worker: 0, recovery_discards: 2}, {worker: 1, recovery_discards: 1}],
                writer: {destroy_overflows: 1}, query: {requests: 7, pages: 6, errors: 1}
            }}});
            assert.equal(await rows.nth(1).locator('td').nth(3).textContent(), '1');
            await diagnostics.getByText('Worker page timeouts', {exact: true}).waitFor();
            await show({available: true, status: {native_runtime: {}, native_intake: {pending: 0},
                native_health: {aggregate: {pcap_received: 5, pcap_drops: 0}}}});
            await diagnostics.getByText('Capture drops', {exact: true}).waitFor();
            assert.equal(await rows.count(), 0);
            await show({available: false});
            await diagnostics.getByText('Waiting for a fresh native health sample.').waitFor();
            assert.equal(await rows.count(), 0);
            await show({available: true, status: {}});
            assert.equal(await diagnostics.getByText('Native runtime health', {exact: true}).count(), 0);
            assert.equal(await page.evaluate(() => window.metricsReads), 8);
            await page.getByText('Enforcement diagnostics', {exact: true}).click();
            await page.evaluate(async () => { await window.refreshHealth(); });
            assert.equal(await page.evaluate(() => window.metricsReads), 8);
            assert.deepEqual(errors, []);
            console.log('Native health refreshed on demand only when diagnostics open and visible.');
            return;
        }

        // 1. Single-worker vs parallel capabilities
        await page.evaluate(mount, {source, single: true, parallel: false, running: false});
        const panel = page.locator('.fpe-runtime-panel');
        const field = name => panel.getByLabel(new RegExp('^' + name + '(?: |$)'));
        assert.deepEqual(await field('Native capture workers').locator('option').allTextContents(), ['1']);
        assert.equal(await field('Total capture ring blocks').isVisible(), false);

        // 2. Parallel mode effective readback and runtime/profile writes
        await page.evaluate(mount, {source, single: true, parallel: true});
        assert.equal(await field('Capture interface').inputValue(), 'old-lan');
        assert.match(await field('Capture interface').locator('option:checked').textContent(), /unavailable/);
        assert.equal(await field('Writer CPUs').inputValue(), '0');
        assert.equal(await field('Worker 2 CPUs').inputValue(), '');
        await panel.getByText('Effective native startup settings').click();
        assert(await panel.getByText('4 configured · 4 effective · 12 blocks').isVisible());
        assert(await panel.getByText('saved 10 ms · applied 10 ms').isVisible());
        assert(await field('Conntrack admission mode').locator('option[value=timestamp]').evaluate(option => option.disabled));
        const nativeProfile = page.locator('.fpe-native-profile-panel');
        await nativeProfile.getByLabel('Native libnDPI packet budget').fill('16');
        await nativeProfile.getByRole('button', {name: 'Save native inspection settings'}).click();
        await field('Native capture workers').selectOption('8');
        await field('Worker 8 CPUs').fill('3');
        await field('Native Recent Flows capacity').fill('128');
        await field('Native Recent Flows max age').fill('240');
        await panel.getByRole('button', {name: 'Apply runtime settings'}).click();
        const writes = await page.evaluate(() => window.writes);
        assert.deepEqual(writes.map(w => w.component), ['native-profile', 'native-runtime']);
        assert.deepEqual(writes[0].values, {profile_revision: '', changes: {packets_limit: '16'}, acknowledged: false});
        assert.equal(writes[1].values.native_worker_cpus, '1;inherit;2-3;inherit;inherit;inherit;inherit;3');
        assert.equal(writes[1].values.native_recent_flows, '128');
        assert.equal(writes[1].values.native_recent_ttl, '240');

        // 3. Hardware preset staging, policy neutrality, CPU mismatch confirmation, and single atomic RPC
        await page.evaluate(mount, {source, single: true, parallel: true, presetMode: true, running: false});
        await page.locator('[data-fpe-preset="multigig"]').click();
        const stage = page.locator('.fpe-preset-stage');
        await stage.waitFor();
        assert(await stage.getByText(/Incompatible worker CPU pinning detected/).isVisible());
        const applyBtn = stage.getByRole('button', {name: 'Apply staged profile'});
        assert.equal(await applyBtn.isDisabled(), true);
        await stage.getByLabel(/Clear incompatible worker CPU pinning/).check();
        assert.equal(await applyBtn.isDisabled(), false);
        await applyBtn.click();
        const presetWrites = await page.evaluate(() => window.writes);
        assert.equal(presetWrites.length, 1);
        assert.equal(presetWrites[0].component, 'hardware-preset');
        assert.equal(presetWrites[0].values.strict_wash, undefined);
        assert.equal(presetWrites[0].values.dscp_mirror, undefined);
        assert.equal(presetWrites[0].values.retention, undefined);
        assert.equal(presetWrites[0].values.native_recent_flows, undefined);
        assert.equal(presetWrites[0].values.native_worker_cpus, '');
        assert.equal(presetWrites[0].values.flow_limit, '32768');
        assert.match((await page.evaluate(() => window.notifications))[0].text, /FPE is stopped/);

        // 3b. Stopped service with saved early_marking=1 preserves unknown capability instead of downgrading to 0 (#302)
        await page.evaluate(mount, {source, single: true, parallel: true, presetMode: true, running: false, earlyMarking: '1'});
        await page.locator('[data-fpe-preset="multigig"]').click();
        const stageStopped = page.locator('.fpe-preset-stage');
        await stageStopped.waitFor();
        assert(await stageStopped.getByText(/Kernel capability status unknown/).isVisible());
        assert(await stageStopped.getByText(/early bidirectional marking.*preserved unchanged/i).isVisible());
        await stageStopped.getByLabel(/Clear incompatible worker CPU pinning/).check();
        await stageStopped.getByRole('button', {name: 'Apply staged profile'}).click();
        const stoppedEarlyWrites = await page.evaluate(() => window.writes);
        assert.equal(stoppedEarlyWrites.length, 1);
        assert.equal(stoppedEarlyWrites[0].values.early_marking, undefined);

        // 4. Rollback handling keeps staged panel and reports error
        await page.evaluate(mount, {source, single: true, parallel: true, presetMode: true, running: true, failSave: true});
        await page.locator('[data-fpe-preset="compact"]').click();
        await page.locator('.fpe-preset-stage').getByLabel(/Clear incompatible worker CPU pinning/).check();
        await page.locator('.fpe-preset-stage').getByRole('button', {name: 'Apply staged profile'}).click();
        await page.waitForFunction(() => window.notifications.length > 0);
        assert.equal((await page.evaluate(() => window.notifications))[0].kind, 'error');
        assert.equal(await page.locator('.fpe-preset-stage').isVisible(), true);

        // 5. Standalone read-only (running & stopped)
        await page.evaluate(mount, {source, single: true, parallel: true, standalone: true, running: true});
        assert.equal(await page.locator('.fpe-presets-card').count(), 0);
        assert(await page.getByText('Standalone Linux mode (read-only engine settings)').isVisible());
        assert(await page.getByText('Disabled').first().isVisible());
        await page.evaluate(mount, {source, single: true, parallel: true, standalone: true, running: false});
        assert(await page.getByText('Unknown (daemon stopped)').first().isVisible());

        assert.deepEqual(errors, []);
        console.log('Settings browser fixture passed: runtime, profile, policy-neutral atomic preset staging, rollback, and standalone read-only.');
    } finally {
        await browser.close();
    }
}

verify().catch(error => { console.error(error); process.exitCode = 1; });
