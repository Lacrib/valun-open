// Wave 50 integration: demo, probe and admin route wiring through the real HTTP handler.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {Readable} from 'node:stream';
import {after, test} from 'node:test';
import {fileURLToPath} from 'node:url';

const envKeys = ['PILOT_NETWORK', 'VALUN_PUBLIC_ORIGIN', 'VALUN_ENVIRONMENT'];
const originalEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;
const {Pilot, PilotStore, sha256} = await import('../lib/pilot/core.mjs');
const {createHandler} = await import('../lib/http.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {DEMO_PROTOCOL} = await import('../lib/pilot/gitbills-demo.mjs');
const {PROBE_PROTOCOL, PROBE_ID_RE} = await import('../lib/pilot/gitbills-probe.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NOW = Date.parse('2026-12-03T12:00:00Z');
const CHAIN = /nanoerg|terg|ergo|test\s*coins/i;
const AUTH = 'Bearer private-wave50-auth-do-not-reflect';
const ADMIN = 'wave50-admin-fixture';
const dirs = [], json = r => JSON.parse(r.text);

after(() => {
  for (const dir of dirs) {
    assert.equal(path.dirname(path.resolve(dir)), ROOT, 'cleanup remains inside this worktree');
    assert.ok(path.basename(dir).startsWith('.tmp-w50-routes-'));
    fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
  for (const [name, value] of Object.entries(originalEnv)) {
    if (value === undefined) delete process.env[name]; else process.env[name] = value;
  }
});

function world({noPilot = false, config = {}} = {}) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w50-routes-')); dirs.push(dir);
  const activity = {tracker: 0, authentication: 0, writes: 0};
  const basis = {capabilities: async () => { activity.tracker++; assert.fail('public route called the tracker'); }};
  const pilot = new Pilot({store: new PilotStore(dir), basis, now: () => NOW});
  pilot.authenticate = () => { activity.authentication++; assert.fail('public route authenticated a participant'); };
  const originalSave = pilot.save.bind(pilot);
  pilot.save = function () { activity.writes++; return originalSave(); };
  const cfg = {deployment: 'hosted', publicCacheMs: 60_000, pilotRateLimitPerMinute: 1e6,
    pilotReadLimitPerMinute: 1e6, pilotIpReadLimitPerMinute: 1e6, pilotIpWriteLimitPerMinute: 1e6, ...config,
    githubFetch: async () => assert.fail('public route fetched from GitHub')};
  const routes = noPilot ? null : createPilotRoutes({pilot, cfg, adminTokenHash: sha256(ADMIN)});
  const handler = createHandler({service: {}, mcp: {}, cfg, publicDir: path.join(ROOT, 'public'), pilotRoutes: routes});
  const call = async (method, url, {body, raw, host = 'gitbills.com', ip = '192.0.2.50', headers = {}} = {}) => {
    const req = Readable.from(raw !== undefined ? [Buffer.from(raw)] : body !== undefined ? [Buffer.from(JSON.stringify(body))] : []);
    Object.assign(req, {method, url, headers: {host, ...(body !== undefined ? {'content-type': 'application/json'} : {}), ...headers}, socket: {remoteAddress: ip}});
    const res = {status: 0, headers: {}, text: '', writeHead(status, h = {}) { this.status = status; this.headers = h; },
      end(v = '') { this.text = method === 'HEAD' ? '' : Buffer.from(v).toString('utf8'); }};
    await handler(req, res); return res;
  };
  const probeForm = (params = 'target_kind=openapi_url&target_url=https%3A%2F%2Fapi.example.com%2Fopenapi.json&pack=starter_20&invariants=Any+5xx+status',
    {host = 'gitbills.com', url = '/probe', headers: extra = {}} = {}) =>
    call('POST', url, {raw: params, host, headers: {origin: `https://${host}`, 'content-type': 'application/x-www-form-urlencoded', ...extra}});
  return {pilot, routes, handler, call, activity, probeForm};
}

function html(response, status = 200) {
  assert.equal(response.status, status, `expected ${status}, got ${response.status}: ${response.text.slice(0, 200)}`);
  assert.match(response.headers['Content-Type'] ?? '', /^text\/html/);
  assert.equal(response.headers['X-Content-Type-Options'], 'nosniff');
  assert.doesNotMatch(response.text, CHAIN);
}
function publicJson(response, status = 200) {
  assert.equal(response.status, status, response.text.slice(0, 300));
  assert.match(response.headers['Content-Type'] ?? '', /application\/json/);
  assert.equal(response.headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(response.headers['Access-Control-Allow-Origin'], '*');
  assert.doesNotMatch(response.text, CHAIN);
  return json(response);
}
function headParity(get, head) {
  assert.equal(head.status, get.status);
  assert.deepEqual(head.headers, get.headers);
  assert.equal(head.text, '');
  assert.equal(Number(get.headers['Content-Length']), Buffer.byteLength(get.text));
}

// ---------------------------------------------------------------------------------------------------------------
// Demo routes
// ---------------------------------------------------------------------------------------------------------------
test('Wave50: pilot exposes demo and probe page adapters', () => {
  const w = world();
  for (const name of ['gitBillsDemoPage', 'gitBillsProbePage', 'gitBillsProbeSubmit'])
    assert.equal(typeof w.routes[name], 'function', name);
});

for (const noPilot of [false, true]) {
  const mode = noPilot ? 'without pilot' : 'with pilot';

  test(`Wave50 demo HTML ${mode}: global /gitbills/demo and branded /demo work with GET and HEAD`, async () => {
    const w = world({noPilot});
    for (const host of ['gitbills.com', 'www.gitbills.com', 'valun.tech', 'localhost']) {
      const isBranded = /^(?:www\.)?gitbills\.com$/i.test(host);
      for (const route of ['/gitbills/demo', '/demo']) {
        const get = await w.call('GET', route, {host});
        const head = await w.call('HEAD', route, {host});
        if (route === '/demo' && !isBranded) {
          assert.equal(get.status, 404, `${host}${route}`); headParity(get, head); continue;
        }
        html(get); headParity(get, head);
        assert.match(get.text, /Zero-Pedigree/);
        assert.match(get.text, /gitbills-demo\/1/);
      }
    }
  });

  test(`Wave50 demo JSON ${mode}: /pilot/v1/gitbills/demo returns CORS JSON with protocol`, async () => {
    const w = world({noPilot});
    for (const host of ['valun.tech', 'gitbills.com', 'unrecognized.example']) {
      const options = {host, headers: {authorization: AUTH}};
      const get = await w.call('GET', '/pilot/v1/gitbills/demo', options);
      const head = await w.call('HEAD', '/pilot/v1/gitbills/demo', options);
      const payload = publicJson(get);
      headParity(get, head);
      assert.equal(payload.protocol, DEMO_PROTOCOL);
      assert.ok(Array.isArray(payload.exhibits));
      assert.ok(payload.passport_preview);
      assert.ok(payload.three_doors);
    }
  });

  test(`Wave50 demo JSON ${mode}: default catalog and three doors are served`, async () => {
    const w = world({noPilot});
    const data = publicJson(await w.call('GET', '/pilot/v1/gitbills/demo'));
    assert.equal(data.passport_preview.shown_handle, 'your-handle');
    assert.ok(data.three_doors.commercial_teams.probe_path);
    assert.ok(data.three_doors.oss_maintainers.launch_path);
    assert.ok(data.three_doors.agents_and_builders.hunt_command);
    assert.equal(data.exhibits.length, 4);
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Probe routes
// ---------------------------------------------------------------------------------------------------------------
test('Wave50 probe HTML: /gitbills/probe and branded /probe serve form with GET and HEAD', async () => {
  const w = world();
  for (const host of ['gitbills.com', 'www.gitbills.com', 'valun.tech', 'localhost']) {
    const isBranded = /^(?:www\.)?gitbills\.com$/i.test(host);
    for (const route of ['/gitbills/probe', '/probe']) {
      const get = await w.call('GET', route, {host});
      const head = await w.call('HEAD', route, {host});
      if (route === '/probe' && !isBranded) {
        assert.equal(get.status, 404, `${host}${route}`); headParity(get, head); continue;
      }
      html(get); headParity(get, head);
      assert.match(get.text, /Stress-Test/);
      assert.match(get.text, /method="POST"/);
    }
  }
});

test('Wave50 probe HTML without pilot: /gitbills/probe returns 503 with error', async () => {
  const w = world({noPilot: true});
  const get = await w.call('GET', '/gitbills/probe');
  html(get, 503);
  assert.match(get.text, /Stress-Test|probe/i);
});

test('Wave50 probe POST form: CSRF and 303 redirect on success', async () => {
  const w = world();
  const success = await w.probeForm();
  assert.equal(success.status, 303);
  const location = success.headers.Location;
  assert.ok(location, 'redirect must have Location');
  assert.match(location, /\/probe\?id=vpq_[0-9a-f]{16}/);
  const id = new URL(location, 'https://gitbills.com').searchParams.get('id');
  assert.ok(PROBE_ID_RE.test(id));

  const receipt = await w.call('GET', `/probe?id=${id}`);
  html(receipt);
  assert.ok(receipt.text.includes(id));
});

test('Wave50 probe POST form: valun.tech uses /gitbills/probe path', async () => {
  const w = world();
  const success = await w.probeForm(undefined, {host: 'valun.tech', url: '/gitbills/probe'});
  assert.equal(success.status, 303);
  assert.match(success.headers.Location, /\/gitbills\/probe\?id=vpq_/);
});

test('Wave50 probe POST form: cross-origin refusal', async () => {
  const w = world();
  const bad = await w.probeForm(undefined, {headers: {origin: 'https://evil.example', 'sec-fetch-site': 'cross-site'}});
  assert.equal(bad.status, 403);
});

test('Wave50 probe POST form: wrong content-type refusal', async () => {
  const w = world();
  const bad = await w.call('POST', '/probe', {raw: '{}', host: 'gitbills.com',
    headers: {origin: 'https://gitbills.com', 'content-type': 'application/json'}});
  assert.equal(bad.status, 400);
});

test('Wave50 probe POST form: oversized body refusal', async () => {
  const w = world();
  const big = 'x'.repeat(5000);
  const bad = await w.probeForm(big);
  assert.equal(bad.status, 413);
});

test('Wave50 probe POST form: same-origin check requires Origin match Host', async () => {
  const w = world();
  const bad = await w.probeForm(undefined, {headers: {origin: 'https://other.example'}});
  assert.equal(bad.status, 403);
});

// ---------------------------------------------------------------------------------------------------------------
// Probe JSON API
// ---------------------------------------------------------------------------------------------------------------
test('Wave50 probe JSON API: POST creates, GET retrieves with CORS', async () => {
  const w = world();
  const created = await w.call('POST', '/pilot/v1/gitbills/probe-request', {
    body: {target_kind: 'openapi_url', target_url: 'https://api.example.com/openapi.json',
      pack: 'starter_20', invariants: 'Any 5xx response status.'}});
  assert.equal(created.status, 201);
  const probe = json(created);
  assert.equal(probe.protocol, PROBE_PROTOCOL);
  assert.ok(PROBE_ID_RE.test(probe.probe_id));
  assert.equal(probe.status, 'requested');
  assert.equal(created.headers['Access-Control-Allow-Origin'], '*');

  const fetched = await w.call('GET', `/pilot/v1/gitbills/probe-request/${probe.probe_id}`,
    {headers: {authorization: AUTH}});
  const result = publicJson(fetched);
  assert.equal(result.probe_id, probe.probe_id);
  assert.equal(result.protocol, PROBE_PROTOCOL);
});

test('Wave50 probe JSON API: HEAD parity on GET probe-request', async () => {
  const w = world();
  const created = json(await w.call('POST', '/pilot/v1/gitbills/probe-request', {
    body: {target_kind: 'mcp_endpoint', target_url: 'https://mcp.example.com/v1',
      pack: 'micro_2', invariants: 'Tool listing returns required fields.'}}));
  const get = await w.call('GET', `/pilot/v1/gitbills/probe-request/${created.probe_id}`);
  const head = await w.call('HEAD', `/pilot/v1/gitbills/probe-request/${created.probe_id}`);
  publicJson(get);
  headParity(get, head);
});

test('Wave50 probe JSON API: unknown probe-request id returns 404', async () => {
  const w = world();
  const r = await w.call('GET', '/pilot/v1/gitbills/probe-request/vpq_0000000000000000');
  assert.equal(r.status, 404);
});

test('Wave50 probe JSON API: malformed probe-request path returns 404', async () => {
  const w = world();
  const r = await w.call('GET', '/pilot/v1/gitbills/probe-request/not-a-valid-id');
  assert.equal(r.status, 404);
});

// ---------------------------------------------------------------------------------------------------------------
// Admin loopback routes
// ---------------------------------------------------------------------------------------------------------------
test('Wave50 admin: probe fulfill and launch blueprint require loopback + admin token', async () => {
  const w = world();
  const probeResp = json(await w.call('POST', '/pilot/v1/gitbills/probe-request', {
    body: {target_kind: 'openapi_url', target_url: 'https://api.example.com/openapi.json',
      pack: 'starter_20', invariants: 'Any 5xx status.'}}));

  for (const route of [
    `/pilot/v1/admin/gitbills/probe-request/${probeResp.probe_id}/fulfill`,
    '/pilot/v1/admin/gitbills/launch-request/vl_0123456789abcdef/blueprint',
  ]) {
    const noToken = await w.call('POST', route, {body: {}, ip: '192.0.2.50'});
    assert.equal(noToken.status, 404, `non-loopback ${route}`);

    const badToken = await w.call('POST', route, {body: {}, ip: '127.0.0.1',
      headers: {'x-valun-admin': 'wrong-token'}});
    assert.equal(badToken.status, 404, `bad token ${route}`);
  }
});

test('Wave50 admin: probe fulfill works from loopback with valid token', async () => {
  const w = world();
  const deal = 'vd_aaaaaaaaaaaaaaaa';
  w.pilot.s.deals = {[deal]: {}};
  const probe = json(await w.call('POST', '/pilot/v1/gitbills/probe-request', {
    body: {target_kind: 'openapi_url', target_url: 'https://api.example.com/openapi.json',
      pack: 'starter_20', invariants: 'Any 5xx status.'}}));

  const result = await w.call('POST',
    `/pilot/v1/admin/gitbills/probe-request/${probe.probe_id}/fulfill`,
    {body: {deal_id: deal}, ip: '127.0.0.1', headers: {'x-valun-admin': ADMIN}});
  assert.equal(result.status, 200);
  const fulfilled = json(result);
  assert.equal(fulfilled.status, 'fulfilled');
  assert.equal(fulfilled.fulfillment_deal_id, deal);
});

test('Wave50 admin: launch blueprint works from loopback with valid token', async () => {
  const w = world();
  w.pilot.s.gitbills_launches = [{launch_id: 'vl_bbbbbbbbbbbbbbbb', status: 'requested',
    repo: 'acme/demo', issue_number: 42, repo_issue: 'acme/demo#42', pack: 'micro_2',
    created_at: new Date(NOW).toISOString()}];

  const result = await w.call('POST',
    '/pilot/v1/admin/gitbills/launch-request/vl_bbbbbbbbbbbbbbbb/blueprint',
    {body: {summary: 'Investigate stale state.', hypotheses: ['Cache outlives payment.'],
      checklist: ['Retry and verify.']},
    ip: '127.0.0.1', headers: {'x-valun-admin': ADMIN}});
  assert.equal(result.status, 200);
  const updated = json(result);
  assert.ok(updated.triage_blueprint);
  assert.equal(updated.triage_blueprint.summary, 'Investigate stale state.');
});

// ---------------------------------------------------------------------------------------------------------------
// Chain words check across all new routes
// ---------------------------------------------------------------------------------------------------------------
test('Wave50: no chain jargon in any new route response', async () => {
  const w = world();
  const routes = [
    '/gitbills/demo', '/pilot/v1/gitbills/demo',
    '/gitbills/probe',
  ];
  for (const route of routes) {
    const r = await w.call('GET', route);
    assert.doesNotMatch(r.text, CHAIN, `chain word in ${route}`);
  }
  const probe = json(await w.call('POST', '/pilot/v1/gitbills/probe-request', {
    body: {target_kind: 'openapi_url', target_url: 'https://api.example.com/openapi.json',
      pack: 'starter_20', invariants: 'Any 5xx status.'}}));
  const receipt = await w.call('GET', `/pilot/v1/gitbills/probe-request/${probe.probe_id}`);
  assert.doesNotMatch(receipt.text, CHAIN);
});

// ---------------------------------------------------------------------------------------------------------------
// publicRead CORS on new paths
// ---------------------------------------------------------------------------------------------------------------
test('Wave50: demo and probe-request paths get CORS * even with Authorization header', async () => {
  const w = world();
  for (const route of ['/pilot/v1/gitbills/demo']) {
    const r = await w.call('GET', route, {headers: {authorization: AUTH}});
    assert.equal(r.headers['Access-Control-Allow-Origin'], '*', route);
  }
  const probe = json(await w.call('POST', '/pilot/v1/gitbills/probe-request', {
    body: {target_kind: 'openapi_url', target_url: 'https://api.example.com/openapi.json',
      pack: 'starter_20', invariants: 'Any 5xx.'}}));
  const r = await w.call('GET', `/pilot/v1/gitbills/probe-request/${probe.probe_id}`,
    {headers: {authorization: AUTH}});
  assert.equal(r.headers['Access-Control-Allow-Origin'], '*');
});
