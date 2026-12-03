// Wave 47: exact wire equivalence and cold/warm p95 at 10k bills, 500 repos, 5k participants, 4k deals.
// Run alone for stable timings: node --test --test-concurrency=1 test/wave47-scale-10k-benchmark.unit.test.mjs
// All setup/signing, assertions, and state saves are outside timed sections; no network/tracker calls.
import {test, before} from 'node:test';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {Readable} from 'node:stream';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;
const B = await import('../lib/pilot/bills.mjs');
const D = await import('../lib/pilot/discovery.mjs');
const L = await import('../lib/pilot/gitbills-leaderboard.mjs');
const S = await import('../lib/pilot/gitbills-scan.mjs');
const P = await import('../lib/pilot/presentment.mjs');
const M = await import('../lib/pilot/market.mjs');
const oldM = await import('./fixtures/wave47-baseline/market.mjs');
const oldB = await import('./fixtures/wave47-baseline/bills.mjs');
const oldD = await import('./fixtures/wave47-baseline/discovery.mjs');
const oldL = await import('./fixtures/wave47-baseline/gitbills-leaderboard.mjs');
const oldS = await import('./fixtures/wave47-baseline/gitbills-scan.mjs');
const oldP = await import('./fixtures/wave47-baseline/presentment.mjs');
const {scaleWorld, SCALE, T0, DAY} = await import('./fixtures/wave47-scale-world.mjs');
const {schnorrVerify} = await import('../public/verify.js');
const {CLIENT} = await import('../lib/a2a.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const wire = JSON.stringify;
const digest = s => crypto.createHash('sha256').update(wire(s)).digest('hex');
let w;
before(() => { w = scaleWorld(); });

function equalWire(actual, expected, label) {
  assert.deepEqual(actual, expected, label);
  assert.equal(wire(actual), wire(expected), label + ': JSON field/order/omission equivalence');
}
function measured(fn, samples = 20) {
  const times = [];
  let value;
  for (let i = 0; i < samples; i++) {
    const start = performance.now();
    value = fn();
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  return {value, samples, p50: times[Math.ceil(samples * .5) - 1], p95: times[Math.ceil(samples * .95) - 1], max: times.at(-1)};
}
const stats = ({samples, p50, p95, max}) => ({samples, p50_ms: +p50.toFixed(3), p95_ms: +p95.toFixed(3), max_ms: +max.toFixed(3)});

test('Wave 47 oracle: frozen sources match the recorded pre-optimization git blobs', () => {
  const dir = path.join(ROOT, 'test/fixtures/wave47-baseline');
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  for (const [name, expected] of Object.entries(manifest.sha256)) {
    const original = fs.readFileSync(path.join(dir, name), 'utf8').replaceAll('../../../lib/pilot/', '');
    assert.equal(crypto.createHash('sha256').update(original).digest('hex'), expected, name);
  }
});

test('Wave 47 fixture: 10,000 real signed bills / 500 repositories / 5,000 participants / 4,000 deals', () => {
  const s = w.pilot.s, bills = Object.values(s.bills);
  assert.equal(bills.length, SCALE.bills);
  assert.equal(new Set(bills.map(b => b.body.repo)).size, SCALE.repositories);
  assert.equal(Object.keys(s.participants).length, SCALE.participants);
  assert.equal(Object.keys(s.deals).length, SCALE.deals);
  assert.equal(Object.keys(s.presentments).length, 2000);
  assert.equal(bills.filter(b => b.award).length, 2000);
  assert.equal(bills.filter(b => b.body.repo === 'acme/repo-000').length, 250);
  // Signature verification is fixture validation, never included in read latency.
  for (const b of bills) {
    assert.equal(B.billHash(b.body), b.bill_hash);
    assert.equal(schnorrVerify(Buffer.from(b.body.issuer.pubkey, 'hex'),
      Buffer.from(B.billStatements.post(b.bill_hash)), Buffer.from(b.signature, 'hex')).ok, true, b.body.bill_id);
  }
});

test('Wave 47 frozen baseline: exact JSON, discovery HTML, scan, leaderboard and Atom output at scale', () => {
  const {pilot} = w, before = digest(pilot.s), now = pilot.now();
  for (const query of [{}, {includeOperator: true}, {state: 'open'}, {state: 'awarded', includeOperator: true},
    {state: 'transferred_second_hand', includeOperator: true}, {state: 'redeemed_at_counter', includeOperator: true},
    {repo: 'ACME/REPO-000'}, {repo: 'acme/repo-001', issue: 251}, {state: 'withdrawn'}, {state: 'expired'}]) {
    const actual = B.billList(pilot, query, now), expected = oldB.billList(pilot, query, now);
    equalWire(actual, expected, 'billList ' + wire(query));
    assert.equal(D.renderBillsIndexPage(actual, {query}), oldD.renderBillsIndexPage(expected, {query}));
  }
  for (const query of [{}, {state: 'all', includeOperator: true}, {service: 'code-review'}, {service: 'missing-service'},
    {state: 'expired'}, {state: 'withdrawn'}]) {
    const actual = D.counterList(pilot, query, now), expected = oldD.counterList(pilot, query, now);
    equalWire(actual, expected, 'counterList ' + wire(query));
    assert.equal(D.renderCountersIndexPage(actual, {query}), oldD.renderCountersIndexPage(expected, {query}));
  }
  for (const includeOperator of [false, true]) {
    const actual = L.buildLeaderboard(pilot, {includeOperator}), expected = oldL.buildLeaderboard(pilot, {includeOperator});
    equalWire(actual, expected, 'leaderboard');
    for (const isGitBillsHost of [false, true])
      assert.equal(D.renderGitBillsLeaderboardPage(actual, {isGitBillsHost}), oldD.renderGitBillsLeaderboardPage(expected, {isGitBillsHost}));
  }
  for (const handle of ['scale-0500', 'SCALE-1001', 'scale-4998', 'pioneer-escrow', 'missing-dev', '__proto__'])
    equalWire(L.contributorSummary(pilot, handle), oldL.contributorSummary(pilot, handle), 'contributor ' + handle);
  for (const repo of ['acme/repo-000', 'ACME/REPO-001', 'acme/repo-499', 'acme/missing']) {
    const actual = S.buildRepoScan(pilot, repo), expected = oldS.buildRepoScan(pilot, repo);
    equalWire(actual, expected, 'scan ' + repo);
    assert.equal(D.renderGitBillsScanPage({scan: actual}), oldD.renderGitBillsScanPage({scan: expected}));
  }
  for (const isGitBillsHost of [false, true]) {
    const actual = S.buildBountyFeed(pilot, {isGitBillsHost}), expected = oldS.buildBountyFeed(pilot, {isGitBillsHost});
    equalWire(actual, expected, 'feed');
    assert.equal(S.renderBountyAtomXml(actual), oldS.renderBountyAtomXml(expected));
  }
  const open = B.billList(pilot, {state: 'open'}), counters = D.counterList(pilot);
  assert.equal(D.renderGitBillsLandingPage(open, counters), oldD.renderGitBillsLandingPage(open, counters));
  assert.equal(D.renderGitBillsLlmsTxt(open, counters), oldD.renderGitBillsLlmsTxt(open, counters));
  assert.equal(digest(pilot.s), before, 'public reads preserve every stored field');
});


test('Wave 47 edge equivalence: custom participant hooks and duplicate bill IDs across the scan cap', () => {
  const {pilot} = w, p = pilot.s.participants[w.people[500].id];
  const originalDeal = Object.values(pilot.s.deals).find(d => d.payee === p.id);
  const originalBill = Object.values(pilot.s.bills).find(b => b.award?.claimant_id === p.id);
  for (const variant of ['built-in', 'directory', 'empty-public', 'house-public']) {
    const view = Object.create(pilot);
    Object.defineProperty(view, 's', {value: {...pilot.s, participants: {[p.id]: p}, deals: {[originalDeal.id]: originalDeal},
      bills: {[originalBill.body.bill_id]: originalBill}, presentments: {}}});
    if (variant === 'directory') view.directoryRecord = person => ({handle: person.handle, operator_run: true});
    if (variant === 'empty-public') view.publicParticipant = () => undefined;
    if (variant === 'house-public') view.publicParticipant = person => ({...pilot.publicParticipant(person), house_agent: true});
    assert.equal(M.authorWhoRuns(view, p), oldM.authorWhoRuns(view, p), variant + ' classification');
    equalWire(L.buildLeaderboard(view, {includeOperator: true}), oldL.buildLeaderboard(view, {includeOperator: true}), variant);
    equalWire(L.contributorSummary(view, p.handle), oldL.contributorSummary(view, p.handle), variant + ' contributor');
    equalWire(B.billList(view), oldB.billList(view), variant + ' author');
  }
  const records = Object.values(pilot.s.bills).filter(b => b.body.repo === 'acme/repo-000')
    .sort((a, b) => Date.parse(b.body.created_at) - Date.parse(a.body.created_at) || (a.body.bill_id < b.body.bill_id ? -1 : 1));
  const bills = Object.fromEntries(records.map(b => [b.body.bill_id, b]));
  bills.alias_first_page = records[199];
  bills.alias_second_page = records[201];
  const view = Object.create(pilot);
  Object.defineProperty(view, 's', {value: {...pilot.s, bills}});
  const actual = S.buildRepoScan(view, 'acme/repo-000');
  equalWire(actual, oldS.buildRepoScan(view, 'acme/repo-000'), 'duplicate IDs across 200-row cap');
  assert.equal(actual.awarded_bills_count, 251);
});

test('Wave 47 read indexes: bounded map enumeration and no canonicalization of signed bodies', () => {
  const {pilot} = w, original = {}, reads = {};
  for (const key of ['presentments', 'guarantees', 'participants', 'deals']) {
    original[key] = pilot.s[key]; reads[key] = 0;
    pilot.s[key] = new Proxy(original[key], {ownKeys(target) { reads[key]++; return Reflect.ownKeys(target); }});
  }
  let bodyEnumerations = 0;
  const bodies = Object.values(pilot.s.bills).map(b => [b, b.body]);
  for (const [bill, body] of bodies) bill.body = new Proxy(body, {ownKeys(target) { bodyEnumerations++; return Reflect.ownKeys(target); }});
  try {
    B.billList(pilot, {includeOperator: true});
    assert.ok(reads.presentments <= 6, 'presentments enumerated per request, not once per bill: ' + reads.presentments);
    assert.ok(reads.guarantees <= 2, 'guarantees indexed once: ' + reads.guarantees);
    assert.equal(bodyEnumerations, 0, 'signed bodies are not repeatedly canonicalized on public reads');
    for (const key of Object.keys(reads)) reads[key] = 0;
    L.buildLeaderboard(pilot);
    assert.ok(reads.presentments <= 4, 'leaderboard does not enumerate presentments per participant: ' + reads.presentments);
    assert.ok(reads.deals <= 1, 'one deal aggregation pass');
  } finally {
    for (const [bill, body] of bodies) bill.body = body;
    Object.assign(pilot.s, original);
  }
});

test('Wave 47 cache semantics: generation, map identity, map size, same-size edits, and clock changes match baseline', () => {
  const {pilot, clock} = w, original = structuredClone(pilot.s), first = Object.values(pilot.s.presentments)[1];
  const issuer = first.body.issuer.id, prId = first.body.presentment_id;
  const compare = label => {
    equalWire(P.issuerRecord(pilot, issuer), oldP.issuerRecord(pilot, issuer), label + ' issuer stats');
    equalWire(D.counterList(pilot, {state: 'all'}), oldD.counterList(pilot, {state: 'all'}), label + ' counters');
    equalWire(B.billList(pilot, {repo: 'acme/repo-000'}), oldB.billList(pilot, {repo: 'acme/repo-000'}), label + ' bills');
    equalWire(L.buildLeaderboard(pilot), oldL.buildLeaderboard(pilot), label + ' leaderboard');
  };
  try {
    compare('initial');
    const cached = P.issuerRecord(pilot, issuer);
    first.state = 'protested';
    compare('same-size unsaved edit');
    assert.deepEqual(P.issuerRecord(pilot, issuer), cached, 'preserve historical stats cache until invalidated');
    pilot.save(); compare('save generation');
    const newId = 'vpr_ffffffffffffffff';
    pilot.s.presentments[newId] = {...first, body: {...first.body, presentment_id: newId}};
    compare('same-map insert without save');
    delete pilot.s.presentments[newId]; compare('same-map delete without save');
    pilot.s.presentments = {...pilot.s.presentments, [prId]: {...first, state: 'void_by_holder'}};
    compare('same-size replacement map');
    clock.now += 2 * DAY; compare('clock expiry without save');
    const bill = Object.values(pilot.s.bills)[0];
    pilot.s.deals[bill.award.deal_id].discharged_amount += 1;
    pilot.s.origin_lots[bill.award.deal_id].retired_by_setoff += 1;
    pilot.s.guarantees[Object.keys(pilot.s.guarantees)[0]].state = 'expired';
    compare('deal lot and cover changes without save');
  } finally {
    pilot.store.state = original; clock.now = T0; pilot.save();
  }
});

function httpWorld(publicCacheMs = 60_000) {
  let githubCalls = 0;
  const cfg = {deployment: 'hosted', publicCacheMs, pilotRateLimitPerMinute: 1e6,
    pilotReadLimitPerMinute: 1e6, pilotIpReadLimitPerMinute: 1e6,
    githubFetch: async () => { githubCalls++; return new Response(JSON.stringify({description: 'Fixture', default_branch: 'main'})); }};
  const routes = createPilotRoutes({pilot: w.pilot, cfg});
  const handler = createHandler({service: {}, mcp: {handle: async () => null}, cfg, publicDir: path.join(ROOT, 'public'), pilotRoutes: routes});
  const call = async (url, method = 'GET') => {
    const req = Readable.from([]);
    Object.assign(req, {method, url, headers: {host: 'gitbills.com'}, socket: {remoteAddress: '192.0.2.47'}});
    const res = {status: 0, headers: {}, text: '', writeHead(status, headers) { this.status = status; this.headers = headers; },
      end(body = '') { this.text = method === 'HEAD' ? '' : Buffer.from(body).toString('utf8'); }};
    await handler(req, res); return res;
  };
  return {routes, call, githubCalls: () => githubCalls};
}

test('Wave 47 HTTP cache: exact GET/HEAD bytes, warm p95, save invalidation and independent upstream TTL', async t => {
  const h = httpWorld(), {pilot} = w;
  const paths = ['/pilot/v1/bills?include_operator=1', '/pilot/v1/counters?include_operator=1',
    '/pilot/v1/gitbills/leaderboard?include_operator=1', '/pilot/v1/gitbills/feed',
    '/pilot/v1/gitbills/repo-scan?repo=acme/repo-001'];
  const initial = [];
  for (const url of paths) {
    const res = await h.call(url);
    assert.equal(res.status, 200, url + ': ' + res.text.slice(0, 100)); initial.push(res);
  }
  const computed = h.routes.cacheStats().computed, times = [];
  for (let i = 0; i < 40; i++) {
    const n = i % paths.length, method = i % 2 ? 'HEAD' : 'GET', start = performance.now();
    const res = await h.call(paths[n], method);
    times.push(performance.now() - start);
    assert.equal(res.status, 200);
    assert.equal(res.text, method === 'HEAD' ? '' : initial[n].text);
    assert.equal(res.headers['Content-Length'], initial[n].headers['Content-Length']);
    assert.equal(Number(res.headers['Content-Length']), Buffer.byteLength(initial[n].text));
  }
  times.sort((a, b) => a - b);
  const p95 = times[Math.ceil(times.length * .95) - 1];
  t.diagnostic('warm HTTP p95=' + p95.toFixed(3) + 'ms, budget=50ms, samples=40');
  assert.ok(p95 < 50, 'warm HTTP p95 must stay under 50ms: ' + p95);
  assert.equal(h.routes.cacheStats().computed, computed, 'warm reads bypass computation');
  assert.equal(h.githubCalls(), 1);
  const bill = Object.values(pilot.s.bills).find(b => b.body.repo === 'acme/repo-001' && B.billState(b, pilot.now()) === 'open');
  const state = bill.state;
  try {
    bill.state = 'withdrawn'; pilot.save();
    for (const url of paths) assert.equal((await h.call(url)).status, 200);
    assert.equal(h.routes.cacheStats().computed, computed + paths.length);
    assert.equal(h.githubCalls(), 1, 'local saves retain independently cached GitHub metadata');
    assert.notEqual((await h.call(paths[4])).text, initial[4].text);
    equalWire(JSON.parse((await h.call(paths[0])).text), B.billList(pilot, {includeOperator: true}, pilot.now(), {client: CLIENT}), 'saved API');
    const realNow = Date.now, at = realNow();
    try {
      Date.now = () => at + 61_000; w.clock.now += 61_000;
      await h.call(paths[4]);
      assert.equal(h.githubCalls(), 2, 'upstream metadata expires at its original TTL');
    } finally { Date.now = realNow; w.clock.now -= 61_000; }
  } finally { bill.state = state; pilot.save(); }
  const uncached = httpWorld(0);
  const responseBefore = await uncached.call(paths[2]);
  const first = uncached.routes.cacheStats().computed;
  const payout = Object.values(pilot.s.deals).find(d => d.status === 'note_issued');
  const price = payout.versions[0].terms.price, amount = price.amount;
  try {
    price.amount += 100_000_000;
    assert.notEqual((await uncached.call(paths[2])).text, responseBefore.text, 'disabled cache sees unsaved same-size edits');
  } finally { price.amount = amount; }
  // Disabled sendCached bypasses cache accounting entirely.
  assert.equal(uncached.routes.cacheStats().computed, first);
});

test('Wave 47 tail latency: 20 cold request samples per module with fixed p95 budgets', t => {
  const {pilot} = w;
  const operations = [
    ['discovery bills + HTML', B, oldB, (mod, renderer) => renderer.renderBillsIndexPage(mod.billList(pilot, {includeOperator: true})), D, oldD, 750],
    ['discovery counters + HTML', D, oldD, (mod, renderer) => renderer.renderCountersIndexPage(mod.counterList(pilot, {state: 'all', includeOperator: true})), D, oldD, 250],
    ['leaderboard + HTML', L, oldL, (mod, renderer) => renderer.renderGitBillsLeaderboardPage(mod.buildLeaderboard(pilot, {includeOperator: true})), D, oldD, 250],
    ['repo scan + HTML (>200 bills)', S, oldS, (mod, renderer) => renderer.renderGitBillsScanPage({scan: mod.buildRepoScan(pilot, 'acme/repo-000')}), D, oldD, 250],
    ['bounty feed + Atom', S, oldS, mod => mod.renderBountyAtomXml(mod.buildBountyFeed(pilot)), D, oldD, 750],
  ];
  for (const [name, mod, old, run, renderer, oldRenderer, budget] of operations) {
    pilot.save();
    const start = performance.now(), expected = run(old, oldRenderer), baselineMs = performance.now() - start;
    // Warm JIT without retaining a public response or cross-request lookup index.
    for (let i = 0; i < 2; i++) run(mod, renderer);
    const times = [];
    for (let i = 0; i < 20; i++) {
      pilot.save(); // force old stats-generation invalidation, outside the measured read
      const result = measured(() => run(mod, renderer), 1);
      assert.equal(result.value, expected, name + ' exact response on every sample');
      times.push(result.p95);
    }
    times.sort((a, b) => a - b);
    const result = {samples: times.length, p50: times[9], p95: times[18], max: times[19]};
    t.diagnostic(wire({operation: name, baseline_ms: +baselineMs.toFixed(3), ...stats(result), budget_ms: budget}));
    assert.ok(result.p95 < budget, name + ' p95 ' + result.p95.toFixed(2) + 'ms exceeds ' + budget + 'ms');
  }
});
