// Requires Playwright and Chromium. Set PLAYWRIGHT_CHROMIUM_EXECUTABLE for a local browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

const root = path.resolve(__dirname, '../luci/root/www/luci-static/resources');
const sources = Object.fromEntries(['view/fpe/liveflows', 'fpe/provider', 'fpe/preferences', 'fpe/evidence', 'fpe/cake']
    .map(name => [name, fs.readFileSync(path.join(root, name + '.js'), 'utf8')]));

function mount(modules) {
    const now = () => Math.round(performance.now());
    const fixture = window.fixture = {start: now(), requests: [], pollers: []};
    if (location.pathname === '/hidden')
        Object.defineProperty(document,'hidden',{configurable:true,value:true});
    const identifiers = location.pathname === '/native-identifiers';
    const rates = location.pathname === '/native-rates';
    const columnLayout = location.pathname === '/native-columns';
    const projection = location.pathname === '/native-projection' || columnLayout;
    const firstRender = !identifiers && !rates && !projection && location.pathname !== '/native';
    if (rates) {
        fixture.sampleClock = 1000;
        Object.defineProperty(performance,'now',{value:()=>fixture.sampleClock});
    }
    const wallClock = Date.now;
    Date.now = () => wallClock() + (fixture.wallOffset || 0);
    fixture.phase = identifiers ? 'parallel' : 'mark';
    fixture.pages = [];
    fixture.details = [];
    fixture.replyDetail = (index, reply) => fixture.details[index].resolve(reply);
    let releaseFirst;
    const first = new Promise(resolve => { releaseFirst = resolve; });
    fixture.finishFirst = outcome => {
        fixture.released = now();
        releaseFirst(outcome);
    };
    const E = (tag, attrs = {}, children = []) => {
        const node = document.createElement(tag);
        for (const [name, value] of Object.entries(attrs)) {
            if (typeof value === 'function') node.addEventListener(name, value);
            else if (value != null && value !== false) node.setAttribute(name, value === true ? '' : value);
        }
        for (const child of [children].flat(Infinity))
            if (child != null) node.append(child);
        return node;
    };
    const baseclass = {extend: value => value};
    const read = (name, bindings) => new Function(...Object.keys(bindings), modules[name])(...Object.values(bindings));
    fixture.rpcCalls = [];
    const rpc = {declare: ({method, params, reject}) => async (...args) => {
        if (columnLayout) fixture.rpcCalls.push(method);
        if (method === 'save_layout_default' && columnLayout) {
            fixture.savedLayout = args[1];
            return {layout:JSON.parse(args[1])};
        }
        if (method === 'status') return {'ipv4-address': [{address:'192.0.2.1', mask:24}],
            ...(rates ? {'ipv6-address': [{address:'2001:db8:1::1', mask:64}]} : {})};
        if (method === 'settings') return {
            config: {fpe: {enabled: '1'}},
            state: {fpe: {installed: true, running: true}},
            readiness: {}
        };
        if (method === 'evidence_status') {
            fixture.evidenceStatusCalls = (fixture.evidenceStatusCalls || 0) + 1;
            return fixture.evidenceState || {state:'idle', supported:false};
        }
        if (method === 'inspect_flow' && params.includes('native_key'))
            return new Promise(resolve => fixture.details.push({key:args[0],resolve}));
        if (method === 'flows') {
            if (JSON.stringify(params) !== JSON.stringify(['feed','native_cursor','native_projection']))
                throw Error('Unexpected flows RPC params: ' + JSON.stringify(params));
            const feed = args[0];
            const token = args[1] || '';
            const continuation = token !== '';
            if (!continuation) fixture.requests.push({feed, at:now(), controls:document.querySelector('.afe input') !== null});
            if (firstRender) {
                if (fixture.requests.length === 1 && await first === 'reject') {
                    if (reject) throw Error('Fixture RPC unavailable');
                    return {source:'native', state:'unavailable'};
                }
                const application = feed === 'recent' ? 'Recent fixture' : 'Active fixture';
                const instance = 'b'.repeat(32);
                return {source:'native', state:'ready', page:{version:1, instance, device:'fixture', capture_side:'lan',
                    cursor:null, flows:[{id:'0:1', worker:0, identity:'confirmed', conntrack_id:1, first_direction:'original',
                        ip_family:4, ip_protocol:6, source_ip:'192.0.2.10', destination_ip:'198.51.100.20',
                        source_port:10000, destination_port:443, application, classification:'detected',
                        hostname:'stream.example', first_seen_us:Date.now()*1000, last_seen_us:Date.now()*1000,
                        inspection_complete:true, forward_payload_bytes:200, reverse_payload_bytes:100,
                        forward_packets:2, reverse_packets:1, forward_dscp:0, reverse_dscp:0}]}};
            }
            if (feed === 'recent' && !columnLayout) return {source:'native',state:'unsupported'};
            fixture.pages.push(token);
            const phase = fixture.phase, instance = 'a'.repeat(32);
            if (projection) {
                if (token && phase === 'timeout') return {source:'native',state:'timeout'};
                const flows = Array.from({length:26}, (_, i) => [
                    String(i+1),'192.0.2.10','198.51.100.20',10000+i,443,6,4,null,1000000,2000000+i,7,
                    false,'detected',true,feed==='recent'?'Ended HTTP':i?'Projected HTTP':'Rare HTTP','TLS','Web',
                    columnLayout?'very-long-endpoint-label-without-breakpoints'.repeat(4)+'.example':null,20,10,1,1,0,46,null
                ]);
                return {source:'native',state:'ready',page:{version:1,projection:1,instance,
                    device:'fixture',capture_side:'lan',cursor:token?null:instance+'-1',
                    flows:token?flows.slice(16):flows.slice(0,16)}};
            }
            if (rates) {
                const growth = phase === 'mark' ? 0 : 1;
                const row = {id:'0:1',worker:0,ip_family:6,ip_protocol:6,source_ip:'2001:db8:2::20',
                    destination_ip:'2001:db8:1::10',source_port:443,destination_port:10000,
                    application:'IPv6 fixture',first_seen_us:1000000,last_seen_us:2000000,
                    inspection_complete:true,classification:'detected',forward_dscp:46,reverse_dscp:0,
                    forward_payload_bytes:128+3072*growth,reverse_payload_bytes:256+1536*growth,
                    forward_packets:2,reverse_packets:2};
                return {source:'native',state:'ready',page:{version:1,instance,device:'fixture',capture_side:'lan',
                    cursor:null,flows:[row,{...row,id:'0:2',source_ip:'2001:db8:3::20',
                        destination_ip:'2001:db8:4::10',application:'Unknown direction'}]}};
            }
            if (identifiers) {
                const worker = token ? 7 : 0;
                const id = phase === 'single' ? '1' : (token && phase === 'duplicate' ? '0:1' : worker+':1');
                const row = {id, identity:'confirmed', conntrack_id:worker+10, first_direction:'original',
                    ip_family:4, ip_protocol:6, source_ip:'192.0.2.10', destination_ip:'198.51.100.20',
                    source_port:10000+worker, destination_port:443, application:worker ? 'Second owner' : 'First owner',
                    first_seen_us:Date.now()*1000, last_seen_us:Date.now()*1000, inspection_complete:true,
                    forward_payload_bytes:123, reverse_payload_bytes:42, forward_packets:2, reverse_packets:1,
                    classification:'detected', decision:{rule:'Submitted HTTP', action:'mark',
                        enforcement:'applied', requested_dscp:26}};
                if (phase !== 'single') {
                    row.worker = token && ['duplicate','mismatch'].includes(phase) ? 0 : worker;
                    row.evaluation = {rule:'Latest HTTP', action:'mark', requested_dscp:0};
                }
                const cursor = !token && phase !== 'single' ? instance+'-1' : null;
                return {source:'native', state:'ready', page:{version:1, instance, device:'fixture',
                    capture_side:'lan', cursor, flows:[row]}};
            }
            if (token && phase === 'stale') return {source:'native',state:'stale_cursor'};
            const id = token ? Number(token.split('-')[1])+1 : 1;
            const pending = id !== 1;
            const row = {id:String(id), identity:pending?'pending':'confirmed', conntrack_id:pending?null:7,
                first_direction:pending?null:'reply', ip_family:4, ip_protocol:6, source_ip:'198.51.100.20',
                destination_ip:pending?'203.0.113.8':'192.0.2.10', source_port:443, destination_port:10000,
                application:pending?'Unknown direction':'HTTP native', first_seen_us:Date.now()*1000,
                last_seen_us:Date.now()*1000, inspection_complete:!pending, forward_payload_bytes:123,
                reverse_payload_bytes:42, forward_packets:2, reverse_packets:1,
                classification:pending?'inspecting':phase==='cs0'?'detection-update':'detected',
                decision:pending ? null : {rule:'HTTP',action:'mark',enforcement:'applied',
                    requested_dscp:phase==='cs0'?0:26}};
            return {source:'native',state:'ready',page:{version:1,instance,device:'fixture',capture_side:'lan',
                cursor:!token || phase==='cap' ? instance+'-'+id : null,
                flows:token && !['cap','stale'].includes(phase) ? [row,
                    {...row,id:'3',application:'Observed application',decision:{action:'observe',enforcement:'unchanged'}},
                    {...row,id:'4',application:'Unmatched application',decision:{action:'no_match',enforcement:'unchanged'}}
                ] : [row]}};
        }
        return {};
    }};
    const L = {url:()=>'/fixture', resource:()=>'/fpe.css'};
    const cake = read('fpe/cake', {baseclass, _: value => value});
    const provider = read('fpe/provider', {baseclass, rpc, L, cake, flowrules:{decision:() => ({})}});
    const preferences = read('fpe/preferences', {baseclass, E, rpc, _: value => value});
    localStorage.setItem('fpe-ui-mode','advanced');
    const layoutKey = 'fpe-flowdscp-explorer-display';
    if (!columnLayout || !localStorage.getItem(layoutKey))
        localStorage.setItem(layoutKey, JSON.stringify({
            paused:true, interval:9, size:25, feed:location.pathname === '/saved-recent' ? 'recent' : 'active',
            filters:{search:firstRender?'fixture':'', application:location.pathname === '/saved-recent' ? 'Recent fixture' : ''},
            ...(columnLayout?{preset:'full',columnWidths:{application:'700',device:-24,protocol:900,unknown:200},
                columnScroll:'invalid'}:{})
        }));
    if (columnLayout) {
        fixture.layoutWrites = 0;
        const setItem = Storage.prototype.setItem;
        Storage.prototype.setItem = function(key,value) {
            if (key===layoutKey) fixture.layoutWrites++;
            setItem.call(this,key,value);
        };
    }
    const evidence = projection ? read('fpe/evidence', {baseclass, E, rpc, poll:{add:()=>{}}}) :
        {render:()=>E('button',{type:'button',click:()=>{ fixture.evidence = true; }},'Evidence control')};
    const view = read('view/fpe/liveflows', {view:baseclass, E, L, rpc, ui:{addNotification:()=>{}}, provider, preferences, cake,
        workspace:{ruleUrl:()=>'/fixture', loadRules:async()=>[], readRules:()=>[],
            navigation:()=>E('nav',{},[E('a',{'data-flow-page':'device'})]), compose:()=>E('div')},
        evidence,
        poll:{add:fn=>fixture.pollers.push(fn)}});
    new MutationObserver(() => {
        if (document.querySelector('tbody tr[data-flow]'))
            fixture.firstRow ??= now();
    }).observe(document.body,{childList:true,subtree:true});
    view.load().then(initial => {
        document.body.append(view.render(initial));
        fixture.controls = now();
    });
}

(async () => {
    const browser = await chromium.launch({executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE});
    try {
        const page = await browser.newPage();
        page.setDefaultTimeout(5000);
        const errors = [];
        page.on('pageerror', error => { errors.push(error.message); console.error(error.message); });
        const html = '<!doctype html><meta charset=utf-8><body><script>(' + mount.toString() + ')(' +
            JSON.stringify(sources).replace(/</g,'\\u003c') + ')</script>';
        await page.route('http://fpe.test/**', route => route.fulfill(
            route.request().resourceType() === 'stylesheet' ?
                {contentType:'text/css',path:path.join(root,'fpe/fpe.css')} : {contentType:'text/html',body:html}));

        const feedButton = name => page.getByRole('group',{name:'Flow feed'}).getByRole('button',{name,exact:true});
        async function open(pathname, feed) {
            if (page.url()==='about:blank')
                await page.goto('http://fpe.test' + pathname);
            else {
                await page.evaluate(path => history.replaceState(null,'',path), pathname);
                await page.setContent(html);
            }
            const search = page.getByRole('textbox',{name:'Search live flows'});
            await search.waitFor();
            assert.equal(await search.inputValue(),'fixture');
            assert.equal(await feedButton(feed==='active'?'Active':'Recent').getAttribute('aria-pressed'),'true');
            await page.waitForFunction(() => fixture.requests.length === 1);
            assert(await page.evaluate(() => fixture.requests[0].controls && fixture.controls <= fixture.requests[0].at));
            assert.equal(await page.getByText('Loading flows…',{exact:true}).count(),1);
            await page.getByRole('button',{name:'Evidence control'}).click();
            assert(await page.evaluate(() => fixture.evidence));
            return {search};
        }

        if (process.argv.includes('--native-columns')) {
            await page.setViewportSize({width:420,height:850});
            await page.goto('http://fpe.test/native-columns');
            const region = page.getByRole('region',{name:'Live Flows table'});
            const rows = region.locator('tbody tr[data-flow]');
            const application = region.getByRole('separator',{name:'Resize Application column'});
            const appHeader = region.locator('th[data-column="application"]');
            const widthValue = async () => Number(await application.getAttribute('aria-valuenow'));
            const scrolled = () => region.evaluate(el => el.scrollLeft);
            const showColumns = async () => {
                const settings = page.locator('details').filter({has:page.locator('summary').getByText('Display options',{exact:true})});
                const summary = settings.locator(':scope > summary');
                if (await settings.getAttribute('open')===null) await summary.click();
                return settings;
            };
            await page.waitForFunction(() => document.querySelectorAll('tbody tr[data-flow]').length===25);
            assert.equal(await widthValue(),144);
            assert.equal(await region.getByRole('separator',{name:'Resize Device column'}).getAttribute('aria-valuenow'),'148');
            assert.equal(await region.getByRole('separator',{name:'Resize Protocol column'}).getAttribute('aria-valuenow'),'96');
            assert.equal(await scrolled(),0);
            assert(await region.evaluate(el => el.scrollWidth > el.clientWidth && document.documentElement.scrollWidth<=innerWidth));
            assert.equal(await region.evaluate(el => getComputedStyle(el).touchAction),'auto');
            assert.equal(await application.evaluate(el => getComputedStyle(el).touchAction),'none');
            const host = rows.first().locator('button.fpe-flow-link').last();
            assert(await host.evaluate(el => el.textContent.includes('.example') &&
                el.scrollWidth<=el.parentElement.clientWidth));
            const stickyY = await appHeader.evaluate(el => el.getBoundingClientRect().top);
            await region.evaluate(el => {el.scrollTop=150;});
            assert(Math.abs(await appHeader.evaluate(el => el.getBoundingClientRect().top)-stickyY)<2);
            await region.evaluate(el => {el.scrollTop=0; el.scrollLeft=360;});
            await page.waitForFunction(() => JSON.parse(localStorage.getItem('fpe-flowdscp-explorer-display')).columnScroll===360);

            const baseline = await page.evaluate(() => [fixture.rpcCalls.length,fixture.layoutWrites]);
            const before = await rows.first().elementHandle();
            await region.scrollIntoViewIfNeeded();
            const handle = await application.boundingBox();
            assert(handle && handle.x>=0 && handle.x+handle.width<420);
            await page.mouse.move(handle.x+handle.width/2,handle.y+handle.height/2);
            await page.mouse.down();
            await page.mouse.move(handle.x+handle.width/2+65,handle.y+handle.height/2,{steps:4});
            assert.equal(await widthValue(),209);
            assert(await before.evaluate(el=>el.isConnected));
            assert.deepEqual(await page.evaluate(() => [fixture.rpcCalls.length,fixture.layoutWrites]),baseline);

            // The existing data refresh may replace rows while the drag is active.
            // Its header must keep pointer capture and the width preview.
            const head = await appHeader.elementHandle();
            await page.getByRole('button',{name:'Refresh',exact:true}).evaluate(el=>el.click());
            await page.waitForFunction(() => fixture.pages.length===4);
            await before.waitForElementState('hidden');
            assert(await head.evaluate(el=>el.isConnected));
            assert.equal(await widthValue(),209);
            await page.mouse.up();
            assert.equal(await scrolled(),360);
            assert.equal(await page.evaluate(() => fixture.layoutWrites),baseline[1]+1);
            assert.equal(await page.evaluate(() =>
                JSON.parse(localStorage.getItem('fpe-flowdscp-explorer-display')).columnWidths.application),209);
            assert.equal(await region.locator('th[aria-sort]').getAttribute('data-column'),'seen');

            const headerCalls = await page.evaluate(() => fixture.rpcCalls.length);
            await application.press('ArrowRight');
            assert.equal(await widthValue(),225);
            assert.equal(await page.evaluate(() => fixture.rpcCalls.length),headerCalls);
            await appHeader.getByRole('button',{name:/Application/}).click();
            await appHeader.getByRole('button',{name:/Application/}).click();
            await page.waitForFunction(() => document.querySelector('tbody tr[data-flow]')?.dataset.flow.endsWith(':1'));
            assert.equal(await scrolled(),360);
            assert.equal(await widthValue(),225);

            await page.getByRole('button',{name:'Next',exact:true}).first().click();
            await page.waitForFunction(() => document.querySelectorAll('tbody tr[data-flow]').length===1);
            assert.equal(await scrolled(),360);
            assert.equal(await widthValue(),225);
            await page.getByRole('button',{name:'Previous',exact:true}).first().click();
            await page.waitForFunction(() => document.querySelectorAll('tbody tr[data-flow]').length===25);

            const panel = await showColumns();
            const preset = panel.locator('select:has(option[value="full"])');
            await region.evaluate(el => {el.scrollLeft=1500;});
            await page.waitForFunction(() => JSON.parse(localStorage.getItem('fpe-flowdscp-explorer-display')).columnScroll===1500);
            await preset.selectOption('overview');
            assert((await scrolled())<1500);
            await preset.selectOption('full');
            assert.equal(await scrolled(),1500);
            await region.evaluate(el => {el.scrollLeft=360;});
            await page.waitForFunction(() => JSON.parse(localStorage.getItem('fpe-flowdscp-explorer-display')).columnScroll===360);
            await panel.getByRole('combobox',{name:'Column to reorder'}).selectOption('application');
            const position = await appHeader.evaluate(el=>el.cellIndex);
            await panel.getByRole('button',{name:'Move column left'}).click();
            assert.equal(await appHeader.evaluate(el=>el.cellIndex),position-1);
            assert.equal(await widthValue(),225);
            assert.equal(await scrolled(),360);
            await panel.getByText('DPI evidence',{exact:true}).click();
            const appCheck = panel.getByRole('checkbox',{name:'Application',exact:true});
            await appCheck.uncheck();
            assert.equal(await application.count(),0);
            await appCheck.check();
            assert.equal(await widthValue(),225);
            assert.equal(await scrolled(),360);

            // Widths are shared across Active/Recent and persisted by column ID.
            await feedButton('Recent').click();
            await rows.first().getByRole('button',{name:'Ended HTTP'}).waitFor();
            assert.equal(await widthValue(),225);
            assert.equal(await scrolled(),360);
            await feedButton('Active').click();
            await rows.first().getByRole('button',{name:'Rare HTTP'}).waitFor();

            await region.evaluate(el => {el.scrollLeft=277;});
            await page.reload();
            await page.waitForFunction(() => document.querySelectorAll('tbody tr[data-flow]').length===25);
            assert.equal(await widthValue(),225);
            assert.equal(await scrolled(),277);
            const widePanel = await showColumns();
            await page.setViewportSize({width:1400,height:850});
            assert(await region.evaluate(el => el.scrollWidth > el.clientWidth && document.documentElement.scrollWidth<=innerWidth));
            assert.equal(await scrolled(),277);

            await rows.first().getByRole('button',{name:'Rare HTTP'}).click();
            await page.waitForFunction(() => fixture.details.length===1);
            assert.equal(await page.evaluate(() => fixture.details[0].key.id),'1');
            await page.evaluate(() => fixture.replyDetail(0,{state:'flow_gone'}));
            await page.getByRole('button',{name:'Close inspector'}).click();

            await application.press('Enter');
            assert.equal(await widthValue(),144);
            await application.press('ArrowRight');
            await widePanel.getByRole('button',{name:'Save view defaults',exact:true}).click();
            const defaults = await page.evaluate(() => fixture.savedLayout);
            assert(Buffer.byteLength(defaults)<16384);
            assert.deepEqual(JSON.parse(defaults).columnWidths,{application:160});
            assert.equal(await page.evaluate(() => fixture.rpcCalls.filter(call=>call==='save_layout_default').length),1);
            await widePanel.getByRole('button',{name:'Reset column widths'}).click();
            assert.equal(await widthValue(),144);
            assert.equal(await page.evaluate(() => fixture.rpcCalls.filter(call=>call==='save_layout_default').length),1);
            assert.deepEqual(errors,[]);
            console.log('Passed narrow and wide contained scrolling, sticky headings, pointer and keyboard resizing, persistence and independent sorting/Inspector');
            return;
        }

        if (process.argv.includes('--native-projection')) {
            await page.goto('http://fpe.test/native-projection');
            const search = page.getByRole('textbox',{name:'Search live flows'});
            const rows = page.locator('tr[data-flow]');
            const first = page.locator('tr[data-flow$=":1"]');
            const last = page.locator('tr[data-flow$=":26"]');
            const refresh = page.getByRole('button',{name:'Refresh',exact:true});
            await last.waitFor();
            assert.equal(await page.evaluate(() => fixture.pages.length),2);

            await page.evaluate(() => { fixture.phase = 'timeout'; });
            await refresh.click();
            const stale = page.getByText(/Stale snapshot from .*Native flow query timed out/);
            await stale.waitFor();
            const timestamp = await stale.textContent();
            assert.doesNotMatch(timestamp,/ · Live|Native DPI connected/);
            assert.equal(await rows.count(),25);
            assert.equal(await page.evaluate(() => fixture.pages.length),4);

            await page.getByRole('button',{name:'Next',exact:true}).first().click();
            await first.waitFor();
            assert.equal(await rows.count(),1);
            await page.getByRole('button',{name:'Previous',exact:true}).first().click();
            await last.waitFor();
            await page.locator('select:has(option[value="asc"])').selectOption('asc');
            await first.waitFor();
            assert.match(await rows.first().getAttribute('data-flow'),/:1$/);
            await search.fill('Rare HTTP');
            await page.waitForFunction(() => document.querySelectorAll('tr[data-flow]').length===1);
            await first.waitFor();
            assert.equal(await stale.textContent(),timestamp);
            await search.fill('missing.example');
            await page.getByText('No matching flows in the saved snapshot',{exact:true}).waitFor();
            assert.equal(await page.evaluate(() => fixture.pages.length),4);

            await page.evaluate(() => { fixture.phase = 'mark'; });
            await search.fill('');
            await page.waitForFunction(() => document.querySelectorAll('tr[data-flow]').length===25);
            await refresh.click();
            await stale.waitFor({state:'hidden'});
            assert.equal(await rows.count(),25);
            assert.equal(await page.evaluate(() => fixture.pages.length),6);

            // Saved DPI evidence panel: visible, collapsed (0 status RPCs), disabled start from first render, working read-only saved capture.
            const evSummary = page.locator('summary', {hasText:'DPI evidence recording'});
            await evSummary.waitFor();
            assert.equal(await page.evaluate(() => fixture.evidenceStatusCalls || 0), 0);
            assert.equal(await page.evaluate(() => {
                const buttons = Array.from(document.querySelectorAll('details button'));
                return buttons.find(b => b.textContent === 'Start capture')?.disabled === true;
            }), true);
            await evSummary.click();
            await page.waitForFunction(() => (fixture.evidenceStatusCalls || 0) === 1);
            await page.getByText(/does not support native evidence recording/).first().waitFor();
            const evStart = page.getByRole('button', {name:'Start capture'});
            assert.equal(await evStart.isDisabled(), true);
            // Toggle closed, switch mock to finished saved capture, re-open to verify download/delete enabled & resume disabled.
            await evSummary.click();
            await page.evaluate(() => {
                fixture.evidenceState = {state:'idle', supported:false, legacy:{state:'finished',
                    id:'deadbeef1234', mode:'reduced', reason:'stopped', records:42, bytes:2048}};
            });
            await evSummary.click();
            await page.waitForFunction(() => (fixture.evidenceStatusCalls || 0) === 2);
            assert.equal(await page.getByRole('button', {name:'Download legacy JSONL'}).isDisabled(), false);
            assert.equal(await page.getByRole('button', {name:'Delete legacy capture'}).isDisabled(), false);
            assert.equal(await page.getByRole('button', {name:'Resume capture', exact:true}).count(), 0);
            // Toggle closed, switch mock to interrupted capture, verify truthful interrupted copy & delete enabled.
            await evSummary.click();
            await page.evaluate(() => {
                fixture.evidenceState = {state:'idle', supported:false, legacy:{state:'interrupted', id:'deadbeef1234'}};
            });
            await evSummary.click();
            await page.waitForFunction(() => (fixture.evidenceStatusCalls || 0) === 3);
            await page.getByText(/Interrupted legacy capture/).waitFor();
            assert.equal(await page.getByRole('button', {name:'Delete legacy capture'}).isDisabled(), false);

            assert.deepEqual(errors,[]);
            console.log('Passed continuation timeout, stale next/previous, sorting and filtering without RPC, manual recovery, and saved evidence read-only panel');
            return;
        }

        if (process.argv.includes('--native-rates')) {
            await page.goto('http://fpe.test/native-rates');
            const reversed = page.locator('tr[data-flow$=":0:1"]');
            const ambiguous = page.locator('tr[data-flow$=":0:2"]');
            await reversed.getByText('Waiting for another sample',{exact:true}).waitFor();
            await reversed.getByText('↑ CS0 (0) · ↓ EF (46)',{exact:true}).waitFor();
            assert.equal(await page.evaluate(() => fixture.pages.length),1);
            await page.evaluate(() => { fixture.sampleClock += 3000; fixture.wallOffset = 3000; fixture.phase = 'sample'; });
            const refresh = page.getByRole('button',{name:'Refresh',exact:true});
            await refresh.click();
            await page.waitForFunction(() => fixture.pages.length === 2);
            await reversed.getByText('↓ 1.0 KiB/s · ↑ 512 B/s',{exact:true}).waitFor();
            await ambiguous.getByText('Fwd 1.0 KiB/s · Rev 512 B/s',{exact:true}).waitFor();
            await reversed.getByText('↓ 3.1 KiB',{exact:true}).waitFor();
            await page.evaluate(() => { fixture.sampleClock += 200; fixture.wallOffset += 200; });
            // Local sorting reuses the sample, while manual Refresh always fetches.
            await page.locator('select').filter({has:page.locator('option[value="asc"]')}).selectOption('asc');
            await reversed.getByText('↓ 1.0 KiB/s · ↑ 512 B/s',{exact:true}).waitFor();
            assert.equal(await page.evaluate(() => fixture.pages.length),2);
            await reversed.getByRole('button',{name:'IPv6 fixture',exact:true}).click();
            await page.getByText('List snapshot',{exact:true}).click();
            await page.getByText('3.0 s',{exact:true}).waitFor();
            await page.getByText('0.2 s ago',{exact:true}).waitFor();
            await page.getByRole('button',{name:'Close inspector'}).click();
            await page.evaluate(() => { fixture.sampleClock += 3000; fixture.wallOffset += 3000; });
            await refresh.click();
            await reversed.getByText('↓ 0 B/s · ↑ 0 B/s',{exact:true}).waitFor();
            assert.equal(await page.evaluate(() => fixture.pages.length),3);
            assert.deepEqual(errors,[]);
            console.log('Passed native payload-rate rendering, IPv6 direction, DSCP, sample age and interval, cached refresh and idle zero.');
            return;
        }

        if (process.argv.includes('--native-identifiers')) {
            await page.goto('http://fpe.test/native-identifiers');
            const instance = 'a'.repeat(32);
            const first = page.locator('tr[data-flow="'+instance+':0:1"]');
            const second = page.locator('tr[data-flow="'+instance+':7:1"]');
            await first.getByText('FPE: Marking AF31 (26)',{exact:true}).waitFor();
            await second.getByText('FPE: Marking AF31 (26)',{exact:true}).waitFor();
            assert.equal(await page.locator('tr[data-flow]').count(),2);
            assert.equal(await page.evaluate(() => fixture.details.length),0);
            await first.getByRole('button',{name:'First owner'}).click();
            await page.getByText('Loading current flow details…',{exact:true}).waitFor();
            await page.getByRole('button',{name:'Close inspector'}).click();
            await second.getByRole('button',{name:'Second owner'}).click();
            await page.waitForFunction(() => fixture.details.length === 2);
            assert.deepEqual(await page.evaluate(() => fixture.details[1].key),{
                id:'7:1',instance,source_ip:'192.0.2.10',destination_ip:'198.51.100.20',
                source_port:10007,destination_port:443,ip_protocol:6,vlan:undefined
            });
            await page.evaluate(() => {
                fixture.replyDetail(1,{state:'ready',flow:{
                    worker:7,identity:'confirmed',conntrack_id:17,classification:'detection-update',
                    application:'Current second owner',confidence:'DPI',inspection_complete:true,protocol_id:'7',
                    evaluation:{rule:'Latest HTTP',action:'mark',requested_dscp:0},
                    decision:{rule:'Submitted HTTP',action:'mark',requested_dscp:26,enforcement:'applied'}
                }});
                fixture.replyDetail(0,{state:'ready',flow:{application:'Late first owner'}});
            });
            const details = page.locator('.af-details');
            await details.getByText('Latest HTTP',{exact:true}).waitFor();
            await details.getByText('Submitted HTTP',{exact:true}).waitFor();
            await details.getByText('CS0 (0)',{exact:true}).waitFor();
            await details.getByText('Applied',{exact:true}).waitFor();
            await details.getByText('Current second owner',{exact:true}).waitFor();
            assert.equal(await details.getByText('Late first owner',{exact:true}).count(),0);
            await page.getByRole('button',{name:'Close inspector'}).click();
            await first.getByRole('button',{name:'First owner'}).click();
            await page.waitForFunction(() => fixture.details.length === 3);
            await page.evaluate(() => fixture.replyDetail(2,{state:'flow_gone'}));
            await page.getByText(/This flow has retired or expired/).waitFor();
            await page.getByText('List snapshot',{exact:true}).click();
            await page.getByRole('button',{name:'Close inspector'}).click();

            async function refresh(phase) {
                const baseline = await page.evaluate(value => {
                    fixture.phase = value;
                    fixture.wallOffset = (fixture.wallOffset || 0)+3000;
                    return fixture.pages.length;
                }, phase);
                await page.getByRole('button',{name:'Refresh',exact:true}).click();
                await page.waitForFunction(count => fixture.pages.length >= count, baseline+(phase === 'single' ? 1 : 2));
            }

            for (const phase of ['duplicate','mismatch']) {
                await refresh('parallel');
                await second.waitFor();
                await refresh(phase);
                await page.getByText(/Stale snapshot from .*Native flow query returned an unsupported reply/).waitFor();
                assert.equal(await page.locator('tr[data-flow]').count(),2);
                await first.waitFor();
                await second.waitFor();
            }
            await refresh('single');
            await page.locator('tr[data-flow="'+instance+':1"]').getByText('FPE: Marking AF31 (26)',{exact:true}).waitFor();
            assert.equal(await page.locator('tr[data-flow]').count(),1);
            await page.getByRole('button',{name:'First owner'}).click();
            await page.waitForFunction(() => fixture.details.length === 4);
            assert.equal(await page.evaluate(() => fixture.details[3].key.id),'1');
            await page.evaluate(() => fixture.replyDetail(3,{state:'stale_instance'}));
            await page.getByText(/FPE restarted/).waitFor();
            assert.deepEqual(errors,[]);
            console.log('Passed native Inspector demand, worker-qualified and single IDs, stale replies, retirement, restart and separate evaluation and submission.');
            return;
        }

        if (process.argv.includes('--native')) {
            await page.goto('http://fpe.test/native');
            const http = page.locator('tr[data-flow$=":1"]');
            const pending = page.locator('tr[data-flow$=":2"]');
            await http.getByText('FPE: Marking AF31 (26)',{exact:true}).waitFor();
            await http.getByText('↓ 123 B',{exact:true}).waitFor();
            await http.getByText('↑ 42 B',{exact:true}).waitFor();
            await pending.getByText('Forward 123 B',{exact:true}).waitFor();
            await pending.getByText('Reverse 42 B',{exact:true}).waitFor();
            assert.equal(await page.getByRole('button',{name:'Export matching',includeHidden:true}).count(),0);
            await pending.getByRole('button',{name:'Unknown direction'}).click();
            await page.waitForFunction(() => fixture.details.length === 1);
            await page.evaluate(() => fixture.replyDetail(0,{state:'ready',flow:{
                identity:'pending',classification:'inspecting',inspection_complete:false
            }}));
            await page.locator('.af-details:visible').getByText('Pending admission',{exact:true}).waitFor();
            await page.getByRole('button',{name:'Close inspector'}).click();
            await page.locator('tr[data-flow$=":3"]').getByText('FPE: Observe',{exact:true}).waitFor();
            await page.locator('tr[data-flow$=":4"]').getByText('FPE: No match',{exact:true}).waitFor();
            const id = await http.getAttribute('data-flow');
            await http.getByRole('button',{name:'HTTP native'}).click();
            await page.waitForFunction(() => fixture.details.length === 2);
            await page.evaluate(() => fixture.replyDetail(1,{state:'unsupported'}));
            await page.getByText(/does not support native Inspector details/).waitFor();
            await page.getByRole('button',{name:'Close inspector'}).click();

            async function nativeRefresh(phase) {
                const baseline = await page.evaluate(value => {
                    fixture.phase = value;
                    fixture.wallOffset = (fixture.wallOffset || 0)+3000;
                    return fixture.pages.length;
                }, phase);
                await page.getByRole('button',{name:'Refresh',exact:true}).click();
                return baseline;
            }
            await nativeRefresh('cs0');
            await http.getByText('FPE: Marking CS0 (0)',{exact:true}).waitFor();
            assert.equal(await http.getAttribute('data-flow'),id);
            const beforeStale = await nativeRefresh('stale');
            await page.getByText(/Stale snapshot from .*Native flow list interrupted/).waitFor();
            assert.equal(await page.locator('tr[data-flow]').count(),4);
            assert.equal(await page.evaluate(() => fixture.pages.length),beforeStale+2);

            const beforeCap = await nativeRefresh('cap');
            await page.getByText(/Stale snapshot from .*exceeded the refresh limit/).waitFor();
            assert.equal(await page.locator('tr[data-flow]').count(),4);
            assert.equal(await page.evaluate(() => fixture.pages.length),beforeCap+48);

            await feedButton('Recent').click();
            await page.locator('tbody').getByText(/Recent Flows are unsupported by the running FPE engine/).waitFor();
            assert.equal(await page.evaluate(() => fixture.pages.length),beforeCap+48);

            await open('/saved-recent','recent');
            await page.evaluate(() => fixture.finishFirst('ok'));
            await page.getByRole('button',{name:'Recent fixture',exact:true}).waitFor();
            assert.deepEqual(errors,[]);
            console.log('Passed native decisions and direction, stable row identity, interrupted and capped walks, and native Recent');
            return;
        }

        await open('/saved-recent','recent');
        assert.equal(await page.locator('select').filter({has:page.locator('option[value="Recent fixture"]')}).inputValue(),'Recent fixture');
        await page.waitForFunction(() => performance.now() >= fixture.requests[0].at + 400);
        await page.evaluate(() => fixture.finishFirst('ok'));
        await page.getByRole('button',{name:'Recent fixture',exact:true}).waitFor();
        const timing = await page.evaluate(() => ({
            controlsMs:fixture.controls-fixture.start, requestMs:fixture.requests[0].at-fixture.start,
            rowsMs:fixture.firstRow-fixture.start, heldMs:fixture.released-fixture.requests[0].at
        }));
        assert(timing.rowsMs > timing.controlsMs);
        await page.evaluate(() => fixture.pollers[0]());
        assert.equal(await page.evaluate(() => fixture.requests.length),1);

        await open('/switch','active');
        await feedButton('Recent').click();
        await page.getByRole('button',{name:'Refresh',exact:true}).click();
        assert.equal(await page.evaluate(() => fixture.requests.length),1);
        await page.evaluate(() => {
            fixture.staleRow = false;
            new MutationObserver(() => {
                if (document.querySelector('tbody')?.textContent.includes('Active fixture')) fixture.staleRow = true;
            }).observe(document.body,{subtree:true,childList:true});
            fixture.finishFirst('ok');
        });
        await page.getByRole('button',{name:'Recent fixture',exact:true}).waitFor();
        assert.deepEqual(await page.evaluate(() => fixture.requests.map(request => request.feed)),['active','recent']);
        assert.equal(await page.evaluate(() => fixture.staleRow),false);

        const {search} = await open('/debounce','active');
        await search.fill('nomatch');
        await page.evaluate(() => fixture.finishFirst('reject'));
        await page.getByText('No matching flows',{exact:true}).waitFor();
        assert.equal(await page.getByText(/Refresh failed/).count(),0);

        await page.evaluate(() => history.replaceState(null,'','/hidden?search=stream.example'));
        await page.setContent(html);
        assert.equal(await page.getByRole('textbox',{name:'Search live flows'}).inputValue(),'stream.example');
        await page.waitForFunction(() => fixture.pollers.length === 1);
        await page.evaluate(() => fixture.pollers[0]());
        assert.equal(await page.evaluate(() => fixture.requests.length),0);
        await page.evaluate(() => {
            delete document.hidden;
            fixture.pollers[0]();
        });
        await page.waitForFunction(() => fixture.requests.length === 1);
        await page.evaluate(() => fixture.finishFirst('ok'));
        await page.getByRole('button',{name:'Active fixture',exact:true}).waitFor();

        await open('/detached','active');
        await page.evaluate(async () => {
            document.querySelector('.afe').remove();
            fixture.finishFirst('reject');
            await fixture.pollers[0]();
        });
        assert.equal(await page.evaluate(() => fixture.requests.length),1);

        await open('/unavailable','active');
        await page.evaluate(() => fixture.finishFirst('reject'));
        await page.locator('tbody').getByText('Native flow socket unavailable',{exact:true}).waitFor();
        await page.getByRole('button',{name:'Refresh',exact:true}).click();
        await page.getByRole('button',{name:'Active fixture',exact:true}).waitFor();
        assert.deepEqual(errors,[]);
        console.log(JSON.stringify(timing));
        console.log('Passed saved preferences, nonblocking controls, single queued refresh, stale data/error suppression, hidden and detached views, and retry');
    } finally {
        await browser.close();
    }
})().catch(error=>{console.error(error);process.exitCode=1;});
