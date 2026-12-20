const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const resources = path.resolve(__dirname, '../luci/root/www/luci-static/resources');
const source = fs.readFileSync(path.join(resources, 'view/fpe/settings.js'), 'utf8');

function mount({ source, single, parallel, health = false }) {
    String.prototype.format = function (...values) { return this.replace(/%[ds]/g, () => values.shift()); };
    const E = (tag, attrs = {}, children = []) => {
        const element = document.createElement(tag);
        for (const [key, value] of Object.entries(attrs)) {
            if (typeof value === 'function') element.addEventListener(key, value);
            else element.setAttribute(key, value);
        }
        for (const child of [children].flat(Infinity))
            if (child != null) element.append(child);
        return element;
    };
    const configured = { dpi_source: single ? 'native' : 'distributor', native_capture: 'old-lan',
        native_capture_side: 'lan', native_conntrack_mode: 'standard', native_workers: parallel ? '4' : '1',
        native_ring_blocks: '12', native_ring_retire_ms: '10',
        native_worker_cpus: '1;inherit;2-3;inherit', native_writer_cpus: '0',
        native_flow_query: '1', live_source: 'native' };
    const profile_state = {
        mode: 'default', path: '', managed_path: '/etc/fpe/native-profile.json',
        readable: true, editable: single, revision: '', extra_count: 0,
        core: {
            fpc: { configured: null, defaultValue: 'enable', predicted: 'enable', valid: true },
            guess_on_giveup: { configured: null, defaultValue: '0x3', predicted: '0x3', valid: true },
            packets_limit: { configured: null, defaultValue: '32', predicted: '32', valid: true }
        },
        advanced: {
            available: single, measured: 'https://example.invalid/83',
            options: [{
                group: 'TLS inspection (native presets)', key: 'tls/application_blocks_tracking',
                protocol: 'tls', name: 'application_blocks_tracking',
                label: 'TLS application block tracking', kind: 'toggle',
                defaultValue: 'disable', preset: 'enable', configured: null, predicted: 'enable', valid: true,
                editable: single, source: 'https://example.invalid/ndpi', help: 'Native TLS preset.'
            }]
        }
    };
    const runtime = { configured, supported: true, single, parallel, backend: 'tc-bpf',
        running_source: parallel ? 'native' : 'stopped', timestamp_supported: false,
        profile_state,
        capture_interfaces: { options: { lan: [{name: 'br-lan', present: true}] } },
        effective: parallel ? { configured_workers: 4, effective_workers: 4, ring_blocks: 12,
            ring_retire_ms: 10, ring_quiet_guard_ms: 40, ring_recovery_poll_ms: 20, ring_clock_guard_ms: 50,
            kernel_release: '6.12.112', ring_retire_timer: 'jiffies_expected',
            conntrack_mode: 'standard',
            writer: { effective_cpus: '0' }, owners: [{ worker: 1, effective_cpus: '0-3' }] } : null };
    const settings = {
        config: { ndpid: {}, fpe: { zone: '0', distributor: '/fixture' } },
        state: { ndpid: {}, fpe: { runtime, limits: health }, 'fpe-live': {} },
        policy: {}
    };
    window.writes = [];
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
            return { ok: true, unchanged: true };
        }
    } };
    const preferences = { defaults: () => null, rememberSection: (_, __, element) => {
        element.open = true;
        return element;
    } };
    const factory = new Function('view', 'rpc', 'poll', 'ui', 'workspace', 'preferences', 'performance',
        'L', 'E', '_', source);
    const view = factory({extend: object => object}, rpc, {add(callback) { window.refreshHealth = callback; }}, {addNotification() {}},
        {navigation: () => null}, preferences, {panel: () => null}, {resource: () => ''}, E, text => text);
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
            // Collapsed diagnostics panel must not poll getMetrics() on render or poll tick.
            await page.evaluate(async () => { await window.refreshHealth(); });
            assert.equal(await page.evaluate(() => window.metricsReads), 0);
            await page.getByText('Enforcement diagnostics', {exact: true}).click();
            const diagnostics = page.locator('details').filter({has: page.getByText('Enforcement diagnostics', {exact: true})});
            await diagnostics.getByText('Waiting for a fresh native health sample.').waitFor();
            assert.equal(await page.evaluate(() => window.metricsReads), 1);
            // Hidden tab must suppress poll; becoming visible triggers a prompt refresh.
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
            // Re-collapsing diagnostics suppresses further polls.
            await page.getByText('Enforcement diagnostics', {exact: true}).click();
            await page.evaluate(async () => { await window.refreshHealth(); });
            assert.equal(await page.evaluate(() => window.metricsReads), 8);
            assert.deepEqual(errors, []);
            console.log('Native health refreshed on demand only when diagnostics open and visible, and distinguished zero, missing, stale and older status.');
            return;
        }
        const panel = page.locator('.fpe-runtime-panel');
        const field = name => panel.getByLabel(new RegExp('^' + name + '(?: |$)'));
        const apply = () => panel.getByRole('button', {name: 'Apply runtime settings'}).click();
        await page.evaluate(mount, {source, single: false, parallel: false});
        assert(await field('FPE DPI source').locator('option[value=native]').evaluate(option => option.disabled));
        assert.equal(await field('Native capture workers').isVisible(), false);
        await page.evaluate(mount, {source, single: true, parallel: false});
        assert.deepEqual(await field('Native capture workers').locator('option').allTextContents(), ['1']);
        assert.equal(await field('Total capture ring blocks').isVisible(), false);
        await page.evaluate(mount, {source, single: true, parallel: true});
        assert.equal(await field('Capture interface').inputValue(), 'old-lan');
        assert.match(await field('Capture interface').locator('option:checked').textContent(), /unavailable/);
        assert.equal(await field('Writer CPUs').inputValue(), '0');
        assert.equal(await field('Worker 2 CPUs').inputValue(), '');
        await panel.getByText('Effective native startup settings').click();
        assert(await panel.getByText('4 configured workers · 4 effective · 12 effective ring blocks').isVisible());
        assert(await panel.getByText('Capture ring retirement: saved 10 ms · applied 10 ms (TPACKET_V3 timeout; not guaranteed verdict latency)').isVisible());
        assert(await panel.getByText('Recovery/quiet guard: 40 ms · Pending/recovery poll: 20 ms · Clock fence: 50 ms').isVisible());
        assert(await panel.getByText('Kernel: 6.12.112 · AF_PACKET timer provenance: jiffies timer expected (tick quantization depends on kernel HZ)').isVisible());
        assert(await panel.getByText('Configured conntrack mode: standard · Effective: standard').isVisible());
        assert(await panel.getByText('Worker 2 effective CPUs: 0-3').isVisible());
        assert(await field('Conntrack admission mode').locator('option[value=timestamp]').evaluate(option => option.disabled));
        assert.equal(await page.locator('.fpe-legacy-settings').evaluate(el => el.open), false);
        assert(await page.locator('.fpe-native-profile-panel').isVisible());
        const nativeProfile = page.locator('.fpe-native-profile-panel');
        await nativeProfile.getByLabel('Native libnDPI packet budget').fill('16');
        await nativeProfile.getByRole('button', {name: 'Save native inspection settings'}).click();
        await field('Native capture workers').selectOption('8');
        await field('Worker 8 CPUs').fill('3');
        await field('Native Recent Flows capacity').fill('128');
        await field('Native Recent Flows max age').fill('240');
        await apply();
        await field('Native capture workers').selectOption('1');
        assert.equal(await field('Worker 1 CPUs').isVisible(), false);
        await apply();
        await field('Native capture workers').selectOption('4');
        await field('Live Flows source').selectOption('collector');
        await field('Enable native query socket').uncheck();
        assert.equal(await field('Native Recent Flows capacity').isDisabled(), true);
        await apply();
        await field('FPE DPI source').selectOption('distributor');
        await apply();
        const writes = await page.evaluate(() => window.writes);
        assert.deepEqual(writes.map(write => write.component), ['native-profile', ...Array(4).fill('native-runtime')]);
        assert.deepEqual(writes[0].values, {profile_revision: '', changes: {packets_limit: '16'}, acknowledged: false});
        assert.equal(writes[1].values.native_conntrack_mode, 'standard');
        assert.equal(writes[1].values.native_worker_cpus, '1;inherit;2-3;inherit;inherit;inherit;inherit;3');
        assert.equal(writes[1].values.native_recent_flows, '128');
        assert.equal(writes[1].values.native_recent_ttl, '240');
        assert.equal(writes[1].values.native_ring_retire_ms, '10');
        assert.equal(writes[2].values.native_workers, '1');
        assert.equal(writes[2].values.native_worker_cpus, undefined);
        assert.equal(writes[2].values.native_ring_blocks, undefined);
        assert.equal(writes[2].values.native_ring_retire_ms, undefined);
        assert.equal(writes[3].values.native_worker_cpus, '1;inherit;2-3;inherit');
        assert.equal(writes[3].values.native_flow_query, '0');
        assert.equal(writes[3].values.native_recent_flows, '128');
        assert.deepEqual(writes[4].values, {dpi_source: 'distributor'});
        assert.deepEqual(errors, []);
        console.log('LuCI source-aware settings, conntrack mode, native profile, legacy collapse and 1/4/8-worker payloads passed.');
    } finally {
        await browser.close();
    }
}

verify().catch(error => { console.error(error); process.exitCode = 1; });
