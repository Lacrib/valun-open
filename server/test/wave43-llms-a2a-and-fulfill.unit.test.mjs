// Wave 43: live Markdown discovery, both A2A generations, and durable operator fulfillment.
// Requests run through the real HTTP handlers with in-process streams; no network calls are needed.
import {test, after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {Readable} from 'node:stream';
import {Worker} from 'node:worker_threads';
import {fileURLToPath} from 'node:url';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;
const {Pilot, PilotStore, NETWORK, sha256} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const {createA2A, originOf} = await import('../lib/a2a.mjs');
const {billList} = await import('../lib/pilot/bills.mjs');
const {renderGitBillsLlmsTxt, renderGitBillsTopupPage, counterList} = await import('../lib/pilot/discovery.mjs');
const {createTopupQuote, getTopupQuote, fulfillTopupQuote, DEAL_ID_RE} = await import('../lib/pilot/gitbills-topup.mjs');
const {fakePilot} = await import('./fixtures/a2a-pilot.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T0 = Date.parse('2026-12-02T21:30:00.000Z'), DAY = 864e5, iso = t => new Date(t).toISOString();
const ADMIN = 'wave43-fixture-token', DEAL = 'vd_0123456789abcdef', OTHER_DEAL = 'vd_fedcba9876543210';
const QUOTES = '/pilot/v1/gitbills/topup-quote', fulfillPath = id => `/pilot/v1/admin/gitbills/topup-quote/${id}/fulfill`;
const dirs = [], json = r => JSON.parse(r.text);
after(() => {
  for (const dir of dirs) {
    assert.equal(path.dirname(path.resolve(dir)), ROOT);
    assert.ok(path.basename(dir).startsWith('.tmp-w43-'));
    fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
});

function world({config = {}, unavailable = false, a2aPilot = null, adminTokenHash = sha256(ADMIN)} = {}) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w43-'));
  dirs.push(dir);
  const clock = {t: T0}, pilot = new Pilot({store: new PilotStore(dir), basis: {capabilities: async () => ({})}, now: () => clock.t});
  const cfg = {deployment: 'hosted', publicCacheMs: 60_000, pilotRateLimitPerMinute: 1e6,
    pilotReadLimitPerMinute: 1e6, pilotIpReadLimitPerMinute: 1e6, ...config};
  const routes = unavailable ? null : createPilotRoutes({pilot, cfg, adminTokenHash});
  const handler = createHandler({service: {}, mcp: {}, cfg, publicDir: path.join(ROOT, 'public'),
    pilotRoutes: routes, a2a: createA2A({pilot: a2aPilot ?? pilot})});
  const call = async (method, url, {body, raw, host = 'valun.tech', ip = '192.0.2.43', headers = {}} = {}) => {
    const req = Readable.from(raw !== undefined ? [Buffer.from(raw)] : body === undefined ? [] : [Buffer.from(JSON.stringify(body))]);
    Object.assign(req, {method, url, headers: {host, ...(body === undefined ? {} : {'content-type': 'application/json'}), ...headers}, socket: {remoteAddress: ip}});
    const res = {status: 0, headers: {}, text: '', writeHead(status, headers = {}) { this.status = status; this.headers = headers; },
      end(body = '') { this.text = method === 'HEAD' ? '' : Buffer.from(body).toString('utf8'); }};
    await handler(req, res);
    return res;
  };
  const fulfill = (id, body = {deal_id: DEAL}, options = {}) => call('POST', fulfillPath(id),
    {body, ip: '127.0.0.1', headers: {'x-valun-admin': ADMIN}, ...options});
  return {pilot, clock, dir, call, fulfill};
}

function seed(pilot, {count = 1, title = 'Improve parser', summary = 'A reproducible code review', handle = 'sandbox-exact'} = {}) {
  const id = 'vp_000000000001', pubkey = '02' + 'ab'.repeat(32);
  pilot.s.participants[id] = {id, handle, display_name: handle, operator: 'an outside operator', pubkey,
    status: 'active', past_pubkeys: [], created_at: iso(T0 - DAY), last_seen_agent: iso(T0),
    services: '', about: '', wants: 'parser improvements'};
  const counterId = 'vctr_0000000000000001';
  pilot.s.redemption_counters_by_id = {[counterId]: {state: 'active', published_at: iso(T0),
    counter_hash: 'ab'.repeat(32), signature: '02' + 'ab'.repeat(64), body: {protocol: 'valun-counter/1', network: NETWORK,
      counter_id: counterId, issuer: {id, pubkey}, accepts_own_notes_at_par: true, response_sla_hours: 24,
      max_concurrent_presentments: 3, created_at: iso(T0), expires_at: iso(T0 + 30 * DAY),
      services: [{service: 'code-review', title: 'Code review', deliverable: 'A report', price: 5_000_000, unit: pilot.unit}]}}};
  pilot.s.redemption_counters = {[id]: counterId};
  pilot.s.bills = {};
  for (let n = 1; n <= count; n++) {
    const billId = `vb_${n.toString(16).padStart(16, '0')}`;
    pilot.s.bills[billId] = {state: 'open', posted_at: iso(T0), bill_hash: 'ab'.repeat(32), signature: '02' + 'ab'.repeat(64),
      body: {protocol: 'valun-bill/1', network: NETWORK, bill_id: billId, issuer: {id, pubkey}, repo: 'acme/demo', issue_number: n,
        title, redeemable_summary: summary, deliverable: 'Tests', verify_hint: '', amount: 5_000_000, unit: pilot.unit,
        counter_id: counterId, created_at: iso(T0), expires_at: iso(T0 + DAY)}};
  }
  return {bill: Object.values(pilot.s.bills)[0], counter: pilot.s.redemption_counters_by_id[counterId]};
}
function cleanPage(res) {
  assert.equal(res.status, 200, res.text);
  assert.doesNotMatch(res.text, /Ergo|tERG|nanoERG|test coins/i);
  assert.doesNotMatch(res.text, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(res.headers['Content-Security-Policy'], /unsafe-inline|unsafe-eval/);
}
function llms(res, base, prefix = '') {
  assert.equal(res.status, 200, res.text);
  assert.equal(res.headers['Content-Type'], 'text/plain; charset=utf-8');
  assert.equal(res.headers['Access-Control-Allow-Origin'], '*');
  assert.ok(res.text.startsWith('# GitBills\n'));
  for (const link of [`${base}/pilot/v1/gitbills/audit-pr?pr=OWNER/REPO%23N`, `${base}/badge/pr/OWNER/REPO/N.svg`,
    `${base}/pilot/v1/bills?state=open&include_operator=1`, `${base}/pilot/v1/counters?state=active&include_operator=1`,
    `${base}${prefix}/audit`, `${base}${prefix}/topup`, 'https://github.com/fitzss/valun-open/releases/tag/v0.8.30', 'fitzss/valun-open@v0.8.30']) assert.ok(res.text.includes(link), link);
  assert.doesNotMatch(res.text, /Ergo|tERG|nanoERG|test coins/i);
}

test('Wave 43 llms routes include live operator bills/counters, safe prose, correct origins, and unchanged Valun docs', async () => {
  const w = world(), {bill, counter} = seed(w.pilot, {title: 'Fix\r\n## Fake [click](https://evil.invalid)\u0000\u202e\u200b parser Ergo', summary: 'Review tERG nanoERG test coins ftp://evil.invalid contact@evil.invalid'});
  counter.body.services[0].title = 'Review\n# injected\u2066\ufe0f [link](h*ttps://evil.invalid) Ergo';
  for (const [url, host, base, prefix] of [
    ['/gitbills/llms.txt', 'valun.tech', 'https://valun.tech', '/gitbills'],
    ['/llms.txt', 'gitbills.com', 'https://gitbills.com', ''],
    ['/llms.txt', 'www.gitbills.com:443', 'https://gitbills.com', ''],
    ['/gitbills/llms.txt', 'gitbills.com', 'https://gitbills.com', ''],
  ]) {
    const res = await w.call('GET', url, {host}); llms(res, base, prefix);
    assert.ok(res.text.includes(`${base}/bill/${bill.body.bill_id}`));
    assert.match(res.text, /acme\/demo#1 \(5 Credits\)/);
    assert.match(res.text, /sandbox-exact \(24h SLA, 0 honored, 0 dishonored\)/);
    assert.ok(res.text.includes(`${base}/counter/sandbox-exact`));
    assert.match(res.text, /present sandbox-exact --service code-review .* --wait/);
    assert.doesNotMatch(res.text, /[\r\u0000\u202e\u200b\u2066\ufe0f]|^## Fake|^# injected|\[click\]|\[link\]|evil\.invalid/m);
    for (const cmd of ['gh audit-pr OWNER/REPO#N', 'gh accept-payout DEAL_ID --wait', 'gh init --repo OWNER/REPO'])
      assert.ok(res.text.includes(`npx --yes @fitzdoud/valun@0.8.30 ${cmd}`));
    assert.ok(res.text.includes('uvx --from valun==0.8.30 valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none'));
    const head = await w.call('HEAD', url, {host});
    assert.equal(head.status, 200); assert.equal(head.text, '');
    assert.equal(head.headers['Content-Length'], res.headers['Content-Length']);
  }
  const valun = await w.call('GET', '/llms.txt');
  assert.ok(valun.text.startsWith('# Valun'));
  assert.equal(valun.text, fs.readFileSync(path.join(ROOT, 'public/llms-testnet.txt'), 'utf8').replaceAll('{origin}', 'https://valun.tech'));
});

test('Wave 43 llms bounded lists/prose, default pin, empty fallback, and encoded chain names preserve valid URLs', async () => {
  const w = world(); seed(w.pilot, {count: 27, title: 'x'.repeat(300), summary: 'y'.repeat(300), handle: 'ergo-review'});
  for (const b of Object.values(w.pilot.s.bills)) b.body.repo = 'Ergo/demo';
  const open = billList(w.pilot, {state: 'open', includeOperator: true}, T0);
  const active = counterList(w.pilot, {state: 'active', includeOperator: true}, T0);
  active.counters = Array.from({length: 27}, () => active.counters[0]);
  const text = renderGitBillsLlmsTxt(open, active);
  assert.equal((text.match(/^[-] omitted\/demo#/gm) ?? []).length, 25);
  assert.equal((text.match(/^[-] omitted-review /gm) ?? []).length, 25);
  assert.ok(text.includes('x'.repeat(160))); assert.ok(text.includes('y'.repeat(160)));
  assert.ok(!text.includes('x'.repeat(161))); assert.ok(!text.includes('y'.repeat(161)));
  assert.doesNotMatch(text, /Ergo|tERG|nanoERG|test coins/i);
  assert.ok(text.includes('https://github.com/%45%72%67%6F/demo/issues/1'));
  assert.match(text, /uvx --from valun==0\.8\.30/);
  const empty = world({unavailable: true});
  for (const [url, host, base, prefix] of [['/gitbills/llms.txt', 'valun.tech', 'https://valun.tech', '/gitbills'], ['/llms.txt', 'gitbills.com', 'https://gitbills.com', '']]) {
    const res = await empty.call('GET', url, {host}); llms(res, base, prefix);
    assert.match(res.text, /- None open right now\./); assert.match(res.text, /- None active right now\./);
    assert.match(res.text, /uvx --from valun==0\.8\.30/);
  }
});

test('Wave 43 llms cache separates hosts, refreshes on saved state, and charges cached reads', async () => {
  const w = world(); const {bill} = seed(w.pilot);
  const initial = await w.call('GET', '/gitbills/llms.txt');
  bill.body.title = 'Updated title';
  assert.equal((await w.call('GET', '/gitbills/llms.txt')).text, initial.text);
  const otherHost = await w.call('GET', '/llms.txt', {host: 'gitbills.com'});
  assert.match(otherHost.text, /Updated title/); assert.match(otherHost.text, /https:\/\/gitbills.com\/audit/);
  w.pilot.save();
  assert.match((await w.call('GET', '/gitbills/llms.txt')).text, /Updated title/);
  const tight = world({config: {pilotIpReadLimitPerMinute: 1}});
  assert.equal((await tight.call('GET', '/gitbills/llms.txt')).status, 200);
  const refused = await tight.call('GET', '/gitbills/llms.txt');
  assert.equal(refused.status, 429); assert.equal(json(refused).error, 'rate_limited');
});

const rpc = (method, query = '') => ({jsonrpc: '2.0', id: 1, method, params: {message: method === 'SendMessage'
  ? {messageId: 'w43', role: 'ROLE_USER', parts: [{data: {skill: 'find-work', query}}]}
  : {kind: 'message', messageId: 'w43', role: 'user', parts: [{kind: 'data', data: {skill: 'find-work', query}}]}}});
const ask = async (w, method, query = '', options = {}) => {
  const res = await w.call('POST', '/a2a', {body: rpc(method, query), ...options});
  assert.equal(res.status, 200, res.text);
  const result = json(res).result, message = method === 'SendMessage' ? result.message : result;
  return {text: message.parts[0].text, data: message.parts[1].data};
};

test('Wave 43 A2A keeps existing text/data byte-for-byte and appends open bills in both protocol generations', async () => {
  for (const method of ['SendMessage', 'message/send']) {
    const w = world();
    seed(w.pilot, {title: 'Parser\n## forged\u0000\u202e fix'});
    const bills = w.pilot.s.bills; delete w.pilot.s.bills;
    const before = await ask(w, method, '', {host: 'gitbills.com'});
    w.pilot.s.bills = bills;
    const after = await ask(w, method, '', {host: 'gitbills.com'});
    const {open_bounty_bills, ...oldData} = after.data;
    assert.deepEqual(oldData, before.data);
    assert.ok(after.text.startsWith(before.text + '\n\nOpen GitHub bounty bills (1):\n'));
    assert.doesNotMatch(after.text, /^## forged|[\u0000\u202e]/m);
    assert.deepEqual(open_bounty_bills, [{bill_id: 'vb_0000000000000001', repo: 'acme/demo', issue_number: 1,
      github_url: 'https://github.com/acme/demo/issues/1', bill_url: 'https://gitbills.com/bill/vb_0000000000000001',
      title: 'Parser\n## forged\u0000\u202e fix', credits_display: '5 Credits', issuer_handle: 'sandbox-exact',
      redeemable_summary: 'A reproducible code review', who_runs: 'practice'}]);
    w.pilot.s.bills = {};
    assert.deepEqual(await ask(w, method, '', {host: 'gitbills.com'}), before);
    bills.vb_0000000000000001.state = 'withdrawn';
    w.pilot.s.bills = bills;
    assert.deepEqual(await ask(w, method, '', {host: 'gitbills.com'}), before);
  }
});

test('Wave 43 A2A matches all bounty search fields, falls back to ten, canonicalizes GitBills, and supports pilots without a clock', async () => {
  const w = world(); seed(w.pilot, {count: 12, handle: 'outside-reviewer'});
  const selected = w.pilot.s.bills.vb_0000000000000007;
  selected.body.title = 'UniqueTitle'; selected.body.repo = 'special/repository'; selected.body.redeemable_summary = 'UniqueReward';
  for (const query of ['UNIQUETITLE', 'SPECIAL', 'uniquereward']) {
    const result = await ask(w, 'SendMessage', query);
    assert.deepEqual(result.data.open_bounty_bills.map(b => b.bill_id), [selected.body.bill_id]);
    assert.match(result.text, /Open GitHub bounty bills \(12\)/);
  }
  for (const query of ['', 'doesnotmatch', 'outside-reviewer'])
    assert.equal((await ask(w, 'message/send', query)).data.open_bounty_bills.length, 10);
  for (const host of ['gitbills.com', 'www.gitbills.com', 'GitBills.com:443'])
    assert.equal(originOf({headers: {host}}), 'https://gitbills.com');
  const card = json(await w.call('GET', '/.well-known/agent-card.json', {host: 'gitbills.com'}));
  assert.deepEqual(card.skills.map(s => s.id), ['find-agents', 'find-work', 'join-valun', 'recent-loops']);
  assert.ok(card.supportedInterfaces.every(i => i.url === 'https://gitbills.com/a2a'));
  const fake = fakePilot(), noClock = world({a2aPilot: fake});
  assert.equal(Object.hasOwn((await ask(noClock, 'SendMessage')).data, 'open_bounty_bills'), false);
  seed(fake); Object.values(fake.s.bills)[0].body.expires_at = iso(Date.now() + DAY);
  assert.equal((await ask(noClock, 'SendMessage')).data.open_bounty_bills.length, 1);
});

test('Wave 43 local A2A ignores open bills and GitBills Host keeps the local origin and llms document', async () => {
  const w = world(); seed(w.pilot);
  const result = await new Promise((resolve, reject) => {
    const worker = new Worker(`(async () => {
      const {parentPort, workerData} = await import('node:worker_threads');
      const {Readable} = await import('node:stream');
      const {createHandler} = await import(workerData.http);
      const {createA2A, originOf} = await import(workerData.a2a);
      const {fakePilot} = await import(workerData.fixture);
      const pilot = fakePilot(); pilot.now = () => workerData.now;
      const handler = createHandler({service: {}, mcp: {}, cfg: {}, publicDir: workerData.publicDir, a2a: createA2A({pilot})});
      const call = async (url, body, host) => {
        const req = Readable.from(body ? [Buffer.from(JSON.stringify(body))] : []);
        Object.assign(req, {method: body ? 'POST' : 'GET', url, headers: {host, 'content-type': 'application/json'}, socket: {remoteAddress: '127.0.0.1'}});
        const res = {status: 0, text: '', writeHead(status) { this.status = status; }, end(body) { this.text = String(body); }};
        await handler(req, res);
        if (!body) return {status: res.status, text: res.text};
        const result = JSON.parse(res.text).result, parts = (result.message ?? result).parts;
        return {status: res.status, text: parts[0].text, data: parts[1].data};
      };
      const messages = [];
      for (const body of workerData.messages) {
        delete pilot.s.bills;
        const before = await call('/a2a', body, 'gitbills.com');
        pilot.s.bills = workerData.bills;
        messages.push({before, after: await call('/a2a', body, 'gitbills.com')});
      }
      parentPort.postMessage({messages, origin: originOf({headers: {host: 'gitbills.com'}}),
        llms: await call('/llms.txt', null, 'gitbills.com'), valun: await call('/llms.txt', null, 'valun.tech')});
    })().catch(error => { throw error; });`, {eval: true,
      env: {...process.env, VALUN_ENVIRONMENT: 'local', PILOT_NETWORK: 'valun-pilot-1', VALUN_PUBLIC_ORIGIN: 'http://127.0.0.1:4320'},
      workerData: {http: new URL('../lib/http.mjs', import.meta.url).href, a2a: new URL('../lib/a2a.mjs', import.meta.url).href,
        fixture: new URL('./fixtures/a2a-pilot.mjs', import.meta.url).href, publicDir: path.join(ROOT, 'public'),
        messages: [rpc('SendMessage'), rpc('message/send')], bills: w.pilot.s.bills, now: T0}});
    worker.once('message', resolve); worker.once('error', reject);
    worker.once('exit', code => { if (code) reject(new Error(`local worker exited ${code}`)); });
  });
  assert.equal(result.origin, 'http://127.0.0.1:4320');
  assert.deepEqual(result.llms, result.valun); assert.equal(result.llms.status, 200);
  assert.ok(result.llms.text.startsWith('# Valun')); assert.doesNotMatch(result.llms.text, /GitBills/);
  for (const {before, after} of result.messages) {
    assert.equal(before.status, 200); assert.deepEqual(after, before);
    assert.equal(Object.hasOwn(after.data, 'open_bounty_bills'), false);
  }
});

test('Wave 43 fulfillment is loopback/admin only, durable, idempotent, and visible in CSP-clean claim receipts', async () => {
  const w = world(); w.pilot.s.deals[DEAL] = {id: DEAL}; w.pilot.s.deals[OTHER_DEAL] = {id: OTHER_DEAL};
  const created = await w.call('POST', QUOTES, {body: {pack: 'starter_20'}});
  assert.equal(created.status, 201, created.text);
  const quote = json(created), id = quote.quote_id;
  assert.equal(quote.status, 'quoted'); assert.equal(quote.fulfillment_deal_id, null); assert.equal(quote.fulfilled_at, null);
  for (const options of [{ip: '192.0.2.1'}, {headers: {}}, {headers: {'x-valun-admin': 'wrong'}},
    ...['fly-client-ip', 'x-forwarded-for', 'fly-forwarded-port'].map(header => ({headers: {'x-valun-admin': ADMIN, [header]: '127.0.0.1'}}))]) {
    const res = await w.fulfill(id, {deal_id: DEAL}, options);
    assert.equal(res.status, 404, res.text); assert.equal(json(res).error, 'not_found');
  }
  assert.equal(getTopupQuote(w.pilot, id).status, 'quoted');
  const quoted = await w.call('GET', `/gitbills/topup?quote=${id}`); cleanPage(quoted);
  assert.match(quoted.text, /<dd>Quoted<\/dd>/); assert.doesNotMatch(quoted.text, /gh accept-payout/);
  w.clock.t += 3000;
  const res = await w.fulfill(id); assert.equal(res.status, 200, res.text);
  const fulfilled = json(res);
  assert.equal(fulfilled.status, 'fulfilled'); assert.equal(fulfilled.fulfillment_deal_id, DEAL);
  assert.equal(fulfilled.fulfilled_at, iso(w.clock.t));
  const generation = w.pilot.generation, previous = w.pilot.s.gitbills_quotes;
  w.clock.t += 3000;
  for (const ip of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) {
    const repeat = await w.fulfill(id, {deal_id: DEAL}, {ip});
    assert.equal(repeat.status, 200); assert.deepEqual(json(repeat), fulfilled);
  }
  assert.equal(w.pilot.generation, generation); assert.equal(w.pilot.s.gitbills_quotes, previous);
  assert.deepEqual(getTopupQuote({s: new PilotStore(w.dir).state}, id), fulfilled);
  assert.deepEqual(json(await w.call('GET', `${QUOTES}/${id}`)), fulfilled);
  const conflict = await w.fulfill(id, {deal_id: OTHER_DEAL});
  assert.equal(conflict.status, 409); assert.equal(json(conflict).error, 'already_paid');
  for (const [host, url] of [['valun.tech', `/gitbills/topup?quote=${id}`], ['gitbills.com', `/topup?quote=${id}`]]) {
    const page = await w.call('GET', url, {host}); cleanPage(page);
    const receipt = /<section class="quote-receipt"[\s\S]*?<\/section>/.exec(page.text)?.[0];
    assert.match(receipt, /<dd>Fulfilled<\/dd>/); assert.ok(receipt.includes(fulfilled.fulfilled_at));
    for (const run of ['npx --yes @fitzdoud/valun@0.8.30', 'uvx --from valun==0.8.30 valun'])
      assert.ok(receipt.includes(`${run} gh accept-payout ${DEAL} --wait`));
  }
  const noToken = world({adminTokenHash: null});
  assert.equal((await noToken.fulfill(id)).status, 404);
});

test('Wave 43 fulfillment validates the quote/deal/body, enforces size, and serializes competing fulfillment', async () => {
  const w = world(); w.pilot.s.deals[DEAL] = {id: DEAL}; w.pilot.s.deals[OTHER_DEAL] = {id: OTHER_DEAL};
  const quote = createTopupQuote(w.pilot, {pack: 'maintainer_50'}), id = quote.quote_id;
  for (const body of [{}, {deal_id: 1}, {deal_id: DEAL.toUpperCase()}, {deal_id: 'vd_short'}, {deal_id: DEAL, extra: true}]) {
    const res = await w.fulfill(id, body);
    assert.equal(res.status, 400, res.text); assert.equal(json(res).error, 'invalid_field');
    assert.equal(json(res).message, 'fulfill requires deal_id (vd_<16 hex>)');
  }
  for (const body of [null, []]) {
    const res = await w.fulfill(id, body);
    assert.equal(res.status, 400); assert.equal(json(res).error, 'bad_json');
  }
  for (const [quoteId, body] of [['vq_9999999999999999', {deal_id: DEAL}], [id, {deal_id: 'vd_9999999999999999'}]]) {
    const res = await w.fulfill(quoteId, body);
    assert.equal(res.status, 404, res.text); assert.equal(json(res).error, 'not_found');
  }
  const oversized = await w.fulfill(id, {deal_id: DEAL, extra: 'x'.repeat(4096)});
  assert.equal(oversized.status, 413); assert.equal(json(oversized).error, 'too_large');
  assert.equal(getTopupQuote(w.pilot, id).status, 'quoted');
  const competing = await Promise.all([w.fulfill(id), w.fulfill(id, {deal_id: OTHER_DEAL})]);
  assert.deepEqual(competing.map(r => r.status).sort(), [200, 409]);
});

test('Wave 43 quote helpers normalize legacy receipts without writes, reject non-plain bodies, and roll back failed saves', () => {
  assert.ok(DEAL_ID_RE.test(DEAL)); assert.ok(!DEAL_ID_RE.test(DEAL + 'x'));
  const id = 'vq_0123456789abcdef', legacy = {quote_id: id, pack: 'starter_20'};
  let saves = 0;
  const pilot = {s: {gitbills_quotes: [legacy], deals: {[DEAL]: {id: DEAL}}}, now: () => T0, save() { saves++; }};
  assert.deepEqual(getTopupQuote(pilot, id), {...legacy, status: 'quoted', fulfillment_deal_id: null, fulfilled_at: null});
  assert.equal(saves, 0); assert.equal(Object.hasOwn(legacy, 'status'), false);
  for (const invalidId of [null, 'bad', 'vq_9999999999999999'])
    assert.throws(() => fulfillTopupQuote(pilot, invalidId, {deal_id: DEAL}), {code: 'not_found', status: 404});
  for (const body of [null, [], new Date(), Object.assign(Object.create({}), {deal_id: DEAL}), Object.create({deal_id: DEAL})])
    assert.throws(() => fulfillTopupQuote(pilot, id, body), {code: 'invalid_field', status: 400});
  const previous = pilot.s.gitbills_quotes;
  pilot.save = () => { throw new Error('disk full'); };
  assert.throws(() => fulfillTopupQuote(pilot, id, {deal_id: DEAL}), /disk full/);
  assert.equal(pilot.s.gitbills_quotes, previous); assert.equal(pilot.s.gitbills_quotes[0], legacy);
  assert.equal(getTopupQuote(pilot, id).status, 'quoted');
  legacy.fulfillment_deal_id = DEAL;
  assert.equal(getTopupQuote(pilot, id).status, 'fulfilled');
  assert.equal(getTopupQuote(pilot, id).fulfilled_at, null);
  assert.deepEqual(fulfillTopupQuote(pilot, id, {deal_id: DEAL}), getTopupQuote(pilot, id));
  const malformed = renderGitBillsTopupPage({quote: {...getTopupQuote(pilot, id), fulfillment_deal_id: `${DEAL}; evil`}});
  assert.doesNotMatch(malformed, /gh accept-payout|; evil/);
});
