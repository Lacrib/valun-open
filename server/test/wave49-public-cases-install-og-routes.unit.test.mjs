// Exercise the public route adapters, their host aliases, and actual HTTP framing offline.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {Readable} from 'node:stream';
import {after, test} from 'node:test';
import {fileURLToPath} from 'node:url';

const envKeys = ['PILOT_NETWORK', 'VALUN_PUBLIC_ORIGIN', 'VALUN_ENVIRONMENT'];
const originalEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;
const {Pilot, PilotStore, DEFAULT_MANDATE} = await import('../lib/pilot/core.mjs');
const {createHandler} = await import('../lib/http.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {billHash, billStatements} = await import('../lib/pilot/bills.mjs');
const {mandateRecordKey} = await import('../lib/pilot/mandates.mjs');
const {CASES_CSP, ROI_DEFAULTS} = await import('../lib/pilot/gitbills-cases.mjs');
const {OG_HEADERS, ogEtag} = await import('../lib/pilot/gitbills-og.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NOW = Date.parse('2026-12-03T12:00:00Z');
const BILL_ID = 'vb_0123456789abcdef', UNKNOWN_BILL = 'vb_fedcba9876543210';
const ISSUER_ID = 'vp_0123456789ab', CONTRIBUTOR_ID = 'vp_abcdef012345';
const CASES = '/pilot/v1/gitbills/cases', MANIFEST = '/pilot/v1/gitbills/github-app-manifest';
const OG_PATHS = [`/og/bill/${BILL_ID}.svg`, '/og/repo/acme/demo.svg', '/og/contributor/alice-dev.svg'];
const CHAIN = /Ergo|tERG|nanoERG|test\s*coins/i;
const AUTH = 'Bearer private-wave49-auth-do-not-reflect';
const STATE = 'wave49_state_0123456789';
const dirs = [], iso = value => new Date(value).toISOString();
const key = mandateRecordKey('1'.padStart(64, '0'));
const body = {
  protocol: 'valun-bill/1', network: 'valun-testnet-1', bill_id: BILL_ID,
  issuer: {id: ISSUER_ID, pubkey: key.pubkey}, repo: 'acme/demo', issue_number: 42,
  title: 'Make the parser accessible', deliverable: 'Merged pull request passing tests', verify_hint: 'Run the tests',
  amount: 2_750_000, unit: 'nanoERG', counter_id: null, redeemable_summary: 'Maintainer review',
  created_at: iso(NOW - 60_000), expires_at: iso(NOW + 86_400_000),
};
const signedBill = {body, state: 'open', posted_at: body.created_at, bill_hash: billHash(body),
  signature: key.sign(Buffer.from(billStatements.post(billHash(body))).toString('hex'))};
const decodeHtml = text => text.replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&apos;', "'")
  .replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
const json = response => JSON.parse(response.text);

after(() => {
  for (const dir of dirs) {
    assert.equal(path.dirname(path.resolve(dir)), ROOT, 'cleanup remains inside this worktree');
    assert.ok(path.basename(dir).startsWith('.tmp-w49-public-'));
    fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
  for (const [name, value] of Object.entries(originalEnv)) {
    if (value === undefined) delete process.env[name]; else process.env[name] = value;
  }
});

function world({noPilot = false, config = {}, fetchImpl} = {}) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w49-public-')); dirs.push(dir);
  const activity = {fetches: 0, tracker: 0, authentication: 0, writes: 0};
  const basis = {capabilities: async () => { activity.tracker++; assert.fail('public route called the tracker'); }};
  const pilot = new Pilot({store: new PilotStore(dir), basis, now: () => NOW});
  const participant = (id, handle) => ({id, handle, display_name: handle, operator: 'outside maintainer',
    about: '', services: '', status: 'active', pubkey: key.pubkey, created_at: iso(NOW - 86_400_000),
    owner_token_hash: 'private-owner-hash', agent_token_hash: 'private-agent-hash', enrollment: null,
    mandate: {...DEFAULT_MANDATE}, mandate_version: 1, past_pubkeys: [], last_seen_agent: iso(NOW)});
  pilot.s.participants[ISSUER_ID] = participant(ISSUER_ID, 'acme-maintainer');
  pilot.s.participants[CONTRIBUTOR_ID] = participant(CONTRIBUTOR_ID, 'alice-dev');
  pilot.s.bills = {[BILL_ID]: structuredClone(signedBill)};
  pilot.s.deals = {vd_0123456789abcdef: {status: 'note_issued', payer: ISSUER_ID, payee: CONTRIBUTOR_ID,
    terms: {price: {amount: 9_250_000}}}};
  pilot.authenticate = () => { activity.authentication++; assert.fail('public route authenticated a participant'); };
  pilot.safeVerify = () => { activity.tracker++; assert.fail('OG signature verification must be offline'); };
  pilot.save = () => { activity.writes++; assert.fail('public route changed stored state'); };
  const cfg = {deployment: 'hosted', publicCacheMs: 60_000, pilotRateLimitPerMinute: 100_000,
    pilotReadLimitPerMinute: 100_000, pilotIpReadLimitPerMinute: 100_000, ...config,
    githubFetch: async (url, options) => {
      activity.fetches++;
      if (fetchImpl) return fetchImpl(url, options);
      assert.fail('public route fetched from GitHub');
    }};
  const routes = noPilot ? null : createPilotRoutes({pilot, cfg});
  const handler = createHandler({service: {}, mcp: {}, cfg, publicDir: path.join(ROOT, 'public'), pilotRoutes: routes});
  const call = async (method, url, {host = 'gitbills.com', ip = '192.0.2.49', headers = {}} = {}) => {
    const req = Readable.from([]);
    Object.assign(req, {method, url, headers: {host, ...headers}, socket: {remoteAddress: ip}});
    const res = {status: 0, headers: {}, text: '', writeHead(status, values = {}) { this.status = status; this.headers = values; },
      end(value = '') { this.text = method === 'HEAD' ? '' : Buffer.from(value).toString('utf8'); }};
    await handler(req, res); return res;
  };
  return {pilot, routes, handler, call, activity};
}

function html(response, status = 200) {
  assert.equal(response.status, status, response.text);
  assert.match(response.headers['Content-Type'] ?? '', /^text\/html; charset=utf-8$/);
  assert.equal(response.headers['X-Content-Type-Options'], 'nosniff');
  assert.doesNotMatch(response.headers['Content-Security-Policy'] ?? '', /unsafe-inline|unsafe-eval/);
  assert.doesNotMatch(response.text, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(response.text, CHAIN);
  assert.ok(!response.text.includes(AUTH));
}
function svg(response, status = 200) {
  assert.equal(response.status, status, response.text);
  for (const [name, value] of Object.entries(OG_HEADERS)) assert.equal(response.headers[name], value, name);
  assert.match(response.text, /<svg\b/);
  assert.match(response.text, /width="1200"/);
  assert.match(response.text, /height="630"/);
  assert.doesNotMatch(response.text, /<script\b|foreignObject|<image\b|\son[a-z]+\s*=|(?:xlink:)?href\s*=/i);
  assert.doesNotMatch(response.text, CHAIN);
  assert.ok(Buffer.byteLength(response.text) < 24_576);
  if (status === 200) assert.equal(response.headers.ETag, ogEtag(response.text));
}
function publicJson(response, status = 200) {
  assert.equal(response.status, status, response.text);
  assert.equal(response.headers['Content-Type'], 'application/json; charset=utf-8');
  assert.equal(response.headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(response.headers['Access-Control-Allow-Origin'], '*');
  assert.equal(response.headers['Access-Control-Allow-Credentials'], undefined);
  assert.doesNotMatch(response.text, CHAIN);
  return json(response);
}
function headParity(get, head) {
  assert.equal(head.status, get.status);
  assert.deepEqual(head.headers, get.headers);
  assert.equal(head.text, '');
  assert.equal(Number(get.headers['Content-Length']), Buffer.byteLength(get.text));
}

test('Wave49: pilot exposes all five new public page and image adapters', () => {
  const w = world();
  for (const name of ['gitBillsCasesPage', 'gitBillsInstallPage', 'billOg', 'repoOg', 'contributorOg'])
    assert.equal(typeof w.routes[name], 'function', name);
});

for (const noPilot of [false, true]) {
  const mode = noPilot ? 'without pilot' : 'with pilot';
  test(`Wave49 cases/install ${mode}: global paths and exact branded aliases honor GET and HEAD`, async () => {
    const w = world({noPilot});
    for (const host of ['gitbills.com', 'www.gitbills.com', 'GITBILLS.COM:443', 'valun.tech', 'localhost', 'gitbills.com.evil.test']) {
      for (const name of ['cases', 'install']) {
        const isBranded = /^(?:www\.)?gitbills\.com(?::443)?$/i.test(host);
        for (const route of [`/gitbills/${name}`, `/${name}`]) {
          const get = await w.call('GET', route, {host}), head = await w.call('HEAD', route, {host});
          if (route === `/${name}` && !isBranded) {
            assert.equal(get.status, 404, host + route); headParity(get, head); continue;
          }
          html(get); headParity(get, head);
          assert.match(get.text, name === 'cases' ? /Maintainer ROI Calculator/ : /Continue on GitHub/);
          if (name === 'cases') assert.equal(get.headers['Content-Security-Policy'], CASES_CSP);
          else {
            assert.match(get.headers['Content-Security-Policy'], /default-src 'none'/);
            assert.match(get.headers['Content-Security-Policy'], /form-action https:\/\/github\.com(?:;|$)/);
          }
        }
      }
    }
  });

  test(`Wave49 public JSON ${mode}: CORS and HEAD work across hosts with Authorization`, async () => {
    const w = world({noPilot});
    for (const host of ['valun.tech', 'gitbills.com', 'www.gitbills.com', 'unrecognized.example']) {
      for (const route of [CASES, MANIFEST]) {
        const options = {host, headers: {authorization: AUTH, origin: 'https://external.example'}};
        const get = await w.call('GET', route, options), head = await w.call('HEAD', route, options);
        const payload = publicJson(get); headParity(get, head);
        if (route === CASES) {
          assert.equal(payload.protocol, 'gitbills-cases/1');
          assert.deepEqual(payload.roi.inputs, ROI_DEFAULTS);
          assert.equal(payload.roi.triage_savings_cents, 60000);
          assert.equal(payload.catalog.canonical_url, 'https://gitbills.com/cases');
          assert.equal(payload.catalog.pilot_origin, 'https://valun.tech');
          assert.deepEqual(payload.catalog.case_studies, []);
        } else {
          const origin = /^(?:www\.)?gitbills\.com$/.test(host) ? 'https://gitbills.com' : 'https://valun.tech';
          assert.equal(payload.url, origin);
          assert.equal(payload.hook_attributes.url, `${origin}/pilot/v1/github/webhook`);
          assert.equal(payload.redirect_url, `${origin}/install/callback`);
          assert.equal(payload.setup_url, `${origin}/install`);
          assert.equal(payload.public, true);
          assert.equal(payload.request_oauth_on_install, false);
          assert.deepEqual(payload.default_permissions, {metadata: 'read', pull_requests: 'write', checks: 'write', issues: 'read'});
          assert.deepEqual(payload.default_events, ['pull_request', 'issues']);
        }
      }
    }
  });

  test(`Wave49 ROI ${mode}: query values reach HTML controls and exact JSON calculation`, async () => {
    const w = world({noPilot});
    const query = 'prs=80&slop=25&rate=150.50&minutes=12.50&bounties=10';
    const data = publicJson(await w.call('GET', `${CASES}?${query}`));
    assert.deepEqual(data.roi.inputs, {monthlyPrs: 80, slopRatioPct: 25, maintainerHourlyUsd: 150.5,
      reviewMinutesPerPr: 12.5, monthlyBounties: 10});
    assert.equal(data.roi.triage_savings_cents, 62708);
    assert.equal(data.roi.recommended_tier, 'starter_10');
    assert.equal(data.roi.net_savings_cents, 61708);
    const page = await w.call('GET', `/gitbills/cases?${query}`); html(page);
    for (const [field, value] of [['prs', 80], ['slop', 25], ['rate', 150.5], ['minutes', 12.5], ['bounties', 10]])
      assert.match(page.text, new RegExp(`name="${field}"[^>]*value="${value}"`));
    assert.match(page.text, /\$627\.08/);
    const zero = publicJson(await w.call('GET', `${CASES}?prs=0&slop=0&rate=0&minutes=0&bounties=0`));
    assert.equal(zero.roi.triage_savings_cents, 0); assert.equal(zero.roi.recommended_tier, 'self_issued_0');
  });

  test(`Wave49 ROI ${mode}: invalid, duplicate and hostile query values are rejected without reflection`, async () => {
    const w = world({noPilot});
    const marker = '<script>private-wave49-invalid</script>';
    const invalid = ['prs=1&prs=2', 'slop=101', 'rate=-1', 'minutes=1441', 'bounties=1.5', 'prs=01',
      'prs=1e2', 'rate=Infinity', 'rate=NaN', 'minutes=0.001', 'prs=', 'prs=1000001', 'rate=100001',
      `prs=${encodeURIComponent(marker)}`, `${encodeURIComponent(marker)}=1`, 'unexpected=1'];
    for (const query of invalid) {
      for (const route of ['/gitbills/cases', CASES]) {
        const get = await w.call('GET', `${route}?${query}`, {headers: {authorization: AUTH}});
        if (route === CASES) assert.equal(publicJson(get, 400).error.code, 'invalid_query');
        else html(get, 400);
        assert.ok(!get.text.includes('private-wave49-invalid'));
        const head = await w.call('HEAD', `${route}?${query}`, {headers: {authorization: AUTH}}); headParity(get, head);
      }
    }
  });

  test(`Wave49 install ${mode}: optional state enters only the GitHub form and manifest remains exact JSON`, async () => {
    const w = world({noPilot});
    for (const host of ['valun.tech', 'gitbills.com']) {
      const page = await w.call('GET', `/gitbills/install?state=${STATE}`, {host}); html(page);
      assert.ok(page.text.includes(`action="https://github.com/settings/apps/new?state=${STATE}"`));
      const field = /<input\b[^>]*name="manifest"[^>]*value="([^"]*)"/.exec(page.text);
      assert.ok(field, 'the installation manifest is a hidden form field');
      const manifest = publicJson(await w.call('GET', MANIFEST, {host}));
      assert.deepEqual(JSON.parse(decodeHtml(field[1])), manifest);
      assert.ok(!JSON.stringify(manifest).includes(STATE));
      const plain = await w.call('GET', '/gitbills/install', {host}); html(plain);
      assert.ok(plain.text.includes('action="https://github.com/settings/apps/new"'));
      const head = await w.call('HEAD', `/gitbills/install?state=${STATE}`, {host}); headParity(page, head);
    }
    for (const state of ['a'.repeat(16), 'a'.repeat(128), '_-'.repeat(8)])
      html(await w.call('GET', `/gitbills/install?state=${state}`));
  });

  test(`Wave49 install ${mode}: duplicate, empty, short and hostile states cannot reach the response`, async () => {
    const w = world({noPilot});
    for (const query of [`state=${STATE}&state=${STATE}`, 'state=', 'state=short', `state=${'a'.repeat(129)}`,
      'state=private-wave49-state%3Cscript%3E', 'state=123456789012345%0A', 'state=1234567890123456%2F',
      'state=1234567890123456%20', 'state=1234567890123456%00']) {
      const page = await w.call('GET', `/gitbills/install?${query}`); html(page, 400);
      assert.ok(!page.text.includes('private-wave49-state'));
      assert.ok(!page.text.includes(STATE));
      assert.ok(!page.text.includes('action="https://github.com/settings/apps/new'));
      headParity(page, await w.call('HEAD', `/gitbills/install?${query}`));
    }
  });
}

test('Wave49 OG: all card kinds work on every host, with local Credits data and offline signature verification', async () => {
  const w = world();
  for (const host of ['gitbills.com', 'valun.tech', 'localhost', 'unrecognized.example']) {
    for (const route of OG_PATHS) {
      const response = await w.call('GET', route, {host, headers: {authorization: AUTH}}); svg(response);
      headParity(response, await w.call('HEAD', route, {host, headers: {authorization: AUTH}}));
    }
  }
  const bill = await w.call('GET', OG_PATHS[0]);
  assert.match(bill.text, /Make the parser accessible/); assert.match(bill.text, /2\.75 Credits/);
  assert.match(bill.text, />Verified</); assert.doesNotMatch(bill.text, />Unverified</);
  const repo = await w.call('GET', OG_PATHS[1]); assert.match(repo.text, /acme\/demo/); assert.match(repo.text, /2\.75 Credits/);
  const contributor = await w.call('GET', OG_PATHS[2]); assert.match(contributor.text, /alice-dev/); assert.match(contributor.text, /9\.25 Credits/);
  assert.deepEqual(w.activity, {fetches: 0, tracker: 0, authentication: 0, writes: 0});
});

test('Wave49 OG: a changed signed field or mismatched hash never claims a verified bill', async () => {
  for (const alter of [bill => { bill.body.title = 'Changed after signing'; }, bill => { bill.bill_hash = 'f'.repeat(64); },
    bill => { bill.signature = '00'.repeat(65); }, bill => { delete bill.signature; }]) {
    const w = world(); alter(w.pilot.s.bills[BILL_ID]);
    const response = await w.call('GET', OG_PATHS[0]); svg(response);
    assert.doesNotMatch(response.text, />Verified</);
    assert.match(response.text, /Unverified|Verify signature/);
  }
});

test('Wave49 OG: normalized repo and contributor names reuse the same rendered content', async () => {
  const w = world();
  const firstRepo = await w.call('GET', OG_PATHS[1]); svg(firstRepo);
  const firstContributor = await w.call('GET', OG_PATHS[2]); svg(firstContributor);
  const before = w.routes.cacheStats().computed;
  for (const [route, expected] of [['/og/repo/Acme/DEMO.svg', firstRepo], ['/og/repo/%61cme/demo.svg', firstRepo],
    ['/og/contributor/ALICE-DEV.svg', firstContributor], ['/og/contributor/%61lice-dev.svg', firstContributor]]) {
    const response = await w.call('GET', route); svg(response);
    assert.equal(response.text, expected.text); assert.equal(response.headers.ETag, expected.headers.ETag);
  }
  assert.equal(w.routes.cacheStats().computed, before);
});

test('Wave49 OG: absent bills, missing/unlisted contributors and invalid repository paths fail safely', async () => {
  const w = world();
  for (const route of [`/og/bill/${UNKNOWN_BILL}.svg`, '/og/bill/not-a-bill.svg', '/og/bill/%E0%A4%A.svg',
    '/og/contributor/missing-person.svg', '/og/contributor/%E0%A4%A.svg', '/og/contributor/alice%2Fdev.svg']) {
    const get = await w.call('GET', route); assert.equal(get.status, 404, route);
    assert.equal(get.headers['X-Content-Type-Options'], 'nosniff'); assert.doesNotMatch(get.text, CHAIN);
    headParity(get, await w.call('HEAD', route));
  }
  for (const route of ['/og/repo/acme/%E0%A4%A.svg', '/og/repo/%E0%A4%A/demo.svg',
    '/og/repo/acme/%2E%2E.svg', '/og/repo/acme/demo%2Fextra.svg', '/og/repo/acme/demo%3Fprivate-wave49-repo.svg',
    '/og/repo/acme/demo%0A.svg']) {
    const get = await w.call('GET', route); assert.equal(get.status, 400, route);
    assert.equal(get.headers['X-Content-Type-Options'], 'nosniff'); assert.doesNotMatch(get.text, CHAIN);
    assert.ok(!get.text.includes('private-wave49-repo')); headParity(get, await w.call('HEAD', route));
  }
  w.pilot.s.participants[CONTRIBUTOR_ID].unlisted = true;
  assert.equal((await w.call('GET', OG_PATHS[2])).status, 404);
  svg(await w.call('GET', '/og/repo/unknown/empty.svg'));
});

test('Wave49 OG: ETags validate exact bytes and conditional GET/HEAD have empty 304 bodies', async () => {
  const w = world();
  for (const route of OG_PATHS) {
    const first = await w.call('GET', route); svg(first);
    for (const method of ['GET', 'HEAD']) {
      for (const validator of [first.headers.ETag, `W/${first.headers.ETag}`, `"unrelated", ${first.headers.ETag}`, '*']) {
        const conditional = await w.call(method, route, {headers: {'if-none-match': validator}});
        assert.equal(conditional.status, 304, `${method} ${route} ${validator}`);
        assert.equal(conditional.text, ''); assert.equal(conditional.headers.ETag, first.headers.ETag);
        assert.equal(conditional.headers['Content-Length'], undefined);
        for (const [name, value] of Object.entries(OG_HEADERS)) assert.equal(conditional.headers[name], value);
      }
    }
    svg(await w.call('GET', route, {headers: {'if-none-match': '"different"'}}));
  }
});

test('Wave49 OG: cached cards and 304s bypass a shared exhausted public read budget', async () => {
  const w = world({config: {pilotIpReadLimitPerMinute: 3}});
  const first = [];
  for (const route of OG_PATHS) { const response = await w.call('GET', route); svg(response); first.push(response); }
  assert.equal((await w.call('GET', '/og/repo/acme/uncached.svg')).status, 429);
  const computed = w.routes.cacheStats().computed;
  for (let round = 0; round < 6; round++) {
    for (let i = 0; i < OG_PATHS.length; i++) {
      const response = await w.call(round % 2 ? 'HEAD' : 'GET', OG_PATHS[i]);
      assert.equal(response.status, 200); assert.equal(response.headers.ETag, first[i].headers.ETag);
      const conditional = await w.call('GET', OG_PATHS[i], {headers: {'if-none-match': first[i].headers.ETag}});
      assert.equal(conditional.status, 304); assert.equal(conditional.text, '');
    }
  }
  assert.equal(w.routes.cacheStats().computed, computed);
  svg(await w.call('GET', '/og/repo/acme/uncached.svg', {ip: '192.0.2.50'}));
});

test('Wave49 OG: cache invalidation updates the card and stops a stale ETag returning 304', async () => {
  const w = world();
  const before = await w.call('GET', OG_PATHS[0]); svg(before);
  w.pilot.s.bills[BILL_ID].body.title = 'A changed local bill title';
  w.pilot.generation = (w.pilot.generation ?? 0) + 1;
  const after = await w.call('GET', OG_PATHS[0], {headers: {'if-none-match': before.headers.ETag}}); svg(after);
  assert.match(after.text, /A changed local bill title/);
  assert.notEqual(after.headers.ETag, before.headers.ETag);
  assert.equal((await w.call('GET', OG_PATHS[0], {headers: {'if-none-match': after.headers.ETag}})).status, 304);
});

test('Wave49 OG: hostile local text is escaped and forbidden chain words never enter cards', async () => {
  const w = world();
  w.pilot.s.bills[BILL_ID].body.title = '<script>private-wave49-title</script> Ergo tERG nanoERG TEST coins';
  const bill = await w.call('GET', OG_PATHS[0]); svg(bill);
  assert.match(bill.text, /&lt;script&gt;/); assert.match(bill.text, /\[omitted\]/);
  svg(await w.call('GET', '/og/repo/Ergo/nanoERG-wallet.svg'));
});

test('Wave49 public reads: all new routes leave records untouched and make no external calls', async t => {
  const w = world(), before = structuredClone(w.pilot.s);
  t.mock.method(globalThis, 'fetch', async () => assert.fail('public route used global network fetch'));
  for (const route of ['/gitbills/cases', CASES, '/gitbills/install', MANIFEST, ...OG_PATHS]) {
    assert.equal((await w.call('GET', route, {headers: {authorization: AUTH}})).status, 200, route);
    assert.equal((await w.call('HEAD', route, {headers: {authorization: AUTH}})).status, 200, route);
  }
  assert.deepEqual(w.pilot.s, before);
  assert.deepEqual(w.activity, {fetches: 0, tracker: 0, authentication: 0, writes: 0});
});

test('Wave49 bill OG: an older state without the optional counter index stays unchanged', async () => {
  const w = world();
  w.pilot.s.bills[BILL_ID].body.counter_id = 'vrc_0123456789abcdef';
  delete w.pilot.s.redemption_counters_by_id;
  const before = structuredClone(w.pilot.s);
  const response = await w.call('GET', OG_PATHS[0]); svg(response);
  assert.deepEqual(w.pilot.s, before);
  assert.equal(Object.hasOwn(w.pilot.s, 'redemption_counters_by_id'), false,
    'a public card must not initialize a missing index on persisted state');
  assert.deepEqual(w.activity, {fetches: 0, tracker: 0, authentication: 0, writes: 0});
});

test('Wave49 referral: the four existing page adapters forward the optional ref to their renderers', () => {
  // These renderers intentionally ignore ref until their attribution presentation is enabled.
  // Verify the route-to-renderer boundary without adding a fake visible field to public pages.
  const source = fs.readFileSync(path.join(ROOT, 'lib/pilot/http.mjs'), 'utf8');
  for (const name of ['Audit', 'Scan', 'Launch', 'Topup']) {
    const start = source.indexOf(`handle.gitBills${name}Page =`);
    assert.ok(start >= 0);
    const end = source.indexOf('\n  handle.', start + 1);
    const adapter = source.slice(start, end < 0 ? undefined : end);
    assert.match(adapter, /url\.searchParams\.get\(['"]ref['"]\)/, name);
    const calls = [...adapter.matchAll(new RegExp(`renderGitBills${name}Page\\([\\s\\S]*?\\},?\\)?`, 'g'))];
    assert.ok(calls.length > 0, name);
    assert.ok(calls.some(match => /\bref\b/.test(match[0])), `${name} renderer must receive ref`);
  }
});

async function withServer(w, run) {
  const server = http.createServer(w.handler);
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const request = (route, {method = 'GET', host = 'gitbills.com', headers = {}} = {}) => new Promise((resolve, reject) => {
    const req = http.request({hostname: '127.0.0.1', port: server.address().port, path: route, method, agent: false,
      headers: {host, origin: 'https://external.example', authorization: AUTH, ...headers}}, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk)); response.on('error', reject);
      response.on('end', () => resolve({status: response.statusCode, headers: response.headers, raw: Buffer.concat(chunks)}));
    });
    req.setTimeout(5000, () => req.destroy(new Error('Wave49 live HTTP request timed out')));
    req.on('error', reject); req.end();
  });
  try { await run(request); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

test('Wave49 HTTP referral: HTML scans accept ref while the repository JSON API keeps its closed query', async () => {
  const fetched = [];
  const w = world({fetchImpl: async (url, options) => {
    fetched.push({url, options});
    assert.equal(url, 'https://api.github.com/repos/acme/demo');
    assert.equal(options.method, 'GET');
    assert.equal(new Headers(options.headers).has('authorization'), false);
    return new Response(JSON.stringify({description: 'A public repository', stargazers_count: 4,
      open_issues_count: 2, default_branch: 'main', license: {spdx_id: 'MIT'}}));
  }});
  await withServer(w, async request => {
    for (const [host, route] of [['gitbills.com', '/scan'], ['gitbills.com', '/gitbills/scan'], ['valun.tech', '/gitbills/scan']]) {
      const empty = await request(`${route}?ref=alice`, {host});
      assert.equal(empty.status, 200, `${host}${route}?ref=alice`);
      assert.match(empty.headers['content-type'], /^text\/html/);
      const scan = await request(`${route}?repo=acme/demo&ref=alice`, {host});
      assert.equal(scan.status, 200, `${host}${route}?repo=acme/demo&ref=alice`);
      assert.match(scan.raw.toString(), /acme\/demo/);
      assert.doesNotMatch(scan.raw.toString(), CHAIN);
      const fetchedBeforeInvalid = fetched.length;
      const refused = await request('/pilot/v1/gitbills/repo-scan?repo=acme/demo&ref=alice', {host});
      assert.equal(refused.status, 400);
      assert.equal(JSON.parse(refused.raw.toString()).error, 'invalid_field');
      assert.equal(refused.headers['access-control-allow-origin'], '*');
      assert.equal(fetched.length, fetchedBeforeInvalid, 'invalid API queries must not fetch metadata');
    }
  });
  assert.equal(fetched.length, 1, 'referral tags do not change the normalized repository metadata cache');
  assert.equal(w.activity.authentication, 0);
  assert.equal(w.activity.writes, 0);
});

test('Wave49 HTTP: GET/HEAD lengths, host aliases, CORS and SVG validators survive real transport', async () => {
  const w = world();
  await withServer(w, async request => {
    for (const host of ['valun.tech', 'gitbills.com']) {
      for (const route of ['/gitbills/cases', '/gitbills/install', CASES, MANIFEST, ...OG_PATHS]) {
        const get = await request(route, {host}), head = await request(route, {host, method: 'HEAD'});
        assert.equal(get.status, 200, host + route); assert.equal(head.status, get.status);
        assert.equal(Number(get.headers['content-length']), get.raw.byteLength);
        assert.equal(head.headers['content-length'], get.headers['content-length']); assert.equal(head.raw.byteLength, 0);
        for (const header of ['content-type', 'content-security-policy', 'x-content-type-options', 'etag', 'cache-control', 'access-control-allow-origin'])
          assert.equal(head.headers[header], get.headers[header], header);
        assert.equal(get.headers['x-content-type-options'], 'nosniff'); assert.doesNotMatch(get.raw.toString(), CHAIN);
        if ([CASES, MANIFEST].includes(route)) assert.equal(get.headers['access-control-allow-origin'], '*');
        if (route.startsWith('/og/')) {
          assert.equal(get.headers.etag, ogEtag(get.raw));
          for (const method of ['GET', 'HEAD']) {
            const unchanged = await request(route, {host, method, headers: {'if-none-match': get.headers.etag}});
            assert.equal(unchanged.status, 304); assert.equal(unchanged.raw.byteLength, 0);
            assert.equal(unchanged.headers['content-length'], undefined); assert.equal(unchanged.headers.etag, get.headers.etag);
          }
        }
      }
      for (const route of ['/cases', '/install']) assert.equal((await request(route, {host})).status, host === 'gitbills.com' ? 200 : 404);
    }
    assert.equal((await request(`${CASES}?prs=1&prs=2`)).status, 400);
    assert.equal((await request(`/install?state=${STATE}&state=${STATE}`)).status, 400);
    assert.equal((await request('/og/repo/acme/%E0%A4%A.svg')).status, 400);
  });
});
