// Wave 44: the impulse quote and contributor record, exercised without external services.
import {test, after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {Readable} from 'node:stream';
import {fileURLToPath} from 'node:url';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;

const {Pilot, PilotStore, DEFAULT_MANDATE} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const {GITBILLS_PACKS, createTopupQuote, getTopupQuote} = await import('../lib/pilot/gitbills-topup.mjs');
const L = await import('../lib/pilot/gitbills-leaderboard.mjs');
const B = await import('../lib/pilot/badges.mjs');
const D = await import('../lib/pilot/discovery.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T0 = Date.parse('2026-12-02T21:30:00.000Z'), DAY = 864e5, CREDIT = 1_000_000;
const API = '/pilot/v1/gitbills/leaderboard', QUOTES = '/pilot/v1/gitbills/topup-quote';
const dirs = [];
const iso = value => new Date(value).toISOString();
const json = res => JSON.parse(res.text);
const decode = value => value.replaceAll('&amp;', '&').replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>');
const texts = svg => [...svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)].map(match => match[1]);
after(() => {
  for (const dir of dirs) {
    assert.equal(path.dirname(path.resolve(dir)), ROOT, 'cleanup stays inside the worktree');
    assert.ok(path.basename(dir).startsWith('.tmp-w44-'));
    fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
});

function world({config = {}, unavailable = false} = {}) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w44-')); dirs.push(dir);
  const clock = {t: T0}, basis = {capabilities: async () => ({})};
  const pilot = new Pilot({store: new PilotStore(dir), basis, now: () => clock.t});
  let next = 0;
  const id = prefix => prefix + (++next).toString(16).padStart(16, '0');
  const person = (handle, extra = {}) => {
    const p = {id: id('vp_'), handle, display_name: handle, operator: 'outside maintainer', about: '', services: '',
      status: 'active', pubkey: '02' + next.toString(16).padStart(64, '0'), created_at: iso(T0 - DAY),
      owner_token_hash: 'private-owner-hash', agent_token_hash: 'private-agent-hash', enrollment: null,
      mandate: {...DEFAULT_MANDATE}, mandate_version: 1, past_pubkeys: [], last_seen_agent: iso(T0), ...extra};
    pilot.s.participants[p.id] = p; return p;
  };
  const counter = p => {
    (pilot.s.redemption_counters ??= {})[p.id] = id('vctr_');
  };
  const deal = (payer, payee, {status = 'note_issued', amount = CREDIT, paymentIssuer = null, extraTerms = {}, extra = {}} = {}) => {
    const dealId = id('vd_');
    const terms = {deal_id: dealId, version: 1, payer: {id: payer.id, pubkey: payer.pubkey}, payee: {id: payee.id, pubkey: payee.pubkey},
      service: {title: 'Reviewed pull request', description: 'Fixture', deliverable: 'Review'}, price: {amount, unit: pilot.unit},
      offer_expires_at: iso(T0 + DAY), deliver_by: iso(T0 + 2 * DAY),
      ...(paymentIssuer ? {payment_issuer: {id: paymentIssuer.id, pubkey: paymentIssuer.pubkey}} : {}), ...extraTerms};
    const d = {id: dealId, payer: payer.id, payee: payee.id, status, created_at: iso(T0), history: [],
      versions: [{v: 1, by: payer.id, terms, terms_hash: 'a'.repeat(64), signature: 'b'.repeat(128), created_at: iso(T0), state: 'open', offered_at: iso(T0)}], ...extra};
    pilot.s.deals[dealId] = d; return d;
  };
  const bill = (issuer, claimant = null, extra = {}) => {
    const billId = id('vb_');
    const b = {body: {bill_id: billId, issuer: {id: issuer.id, pubkey: issuer.pubkey}, repo: 'acme/demo', issue_number: next,
      amount: CREDIT, unit: pilot.unit, title: 'Verified change', created_at: iso(T0), expires_at: iso(T0 + DAY)}, state: claimant ? 'awarded' : 'open',
      ...(claimant ? {award: {claimant_id: claimant.id, claimant_handle: claimant.handle, deal_id: id('vd_'), awarded_at: iso(T0)}} : {}), ...extra};
    (pilot.s.bills ??= {})[billId] = b; return b;
  };
  const presentment = (issuer, holder, {honored = true, state = 'open'} = {}) => {
    const d = deal(holder, issuer, {status: 'agreed', extraTerms: {settlement_mode: 'bilateral_discharge'},
      ...(honored ? {extra: {discharge: {state: 'applied', discharged_amount: CREDIT}}} : {})});
    const pr = {body: {presentment_id: id('vpr_'), issuer: {id: issuer.id, pubkey: issuer.pubkey},
      holder: {id: holder.id, pubkey: holder.pubkey}, amount: CREDIT}, deal_id: d.id, state, sla_due_at: iso(T0 + DAY), opened_at: iso(T0)};
    (pilot.s.presentments ??= {})[pr.body.presentment_id] = pr; return pr;
  };
  const cfg = {deployment: 'hosted', publicCacheMs: 0, pilotRateLimitPerMinute: 1e6,
    pilotReadLimitPerMinute: 1e6, pilotIpReadLimitPerMinute: 1e6, ...config};
  const routes = unavailable ? null : createPilotRoutes({pilot, cfg});
  const handler = createHandler({service: {}, mcp: {handle: async () => null}, cfg, publicDir: path.join(ROOT, 'public'), pilotRoutes: routes});
  const call = async (method, url, {body, raw, host = 'valun.tech', ip = '192.0.2.44', headers = {}} = {}) => {
    const input = raw !== undefined ? [Buffer.from(raw)] : body === undefined ? [] : [Buffer.from(JSON.stringify(body))];
    const req = Readable.from(input);
    Object.assign(req, {method, url, headers: {host, ...(body === undefined ? {} : {'content-type': 'application/json'}), ...headers}, socket: {remoteAddress: ip}});
    let status = 0, responseHeaders = {}, text = '';
    const res = {writeHead(value, values = {}) { status = value; responseHeaders = {...values}; },
      end(value = '') { text = method === 'HEAD' ? '' : Buffer.from(value).toString('utf8'); }};
    await handler(req, res);
    return {status, headers: responseHeaders, text};
  };
  return {pilot, clock, dir, basis, person, counter, deal, bill, presentment, call, routes};
}

function cleanPage(res, status = 200) {
  assert.equal(res.status, status, res.text);
  assert.match(res.headers['Content-Type'] ?? '', /^text\/html/);
  assert.match(res.headers['Content-Security-Policy'] ?? '', /default-src 'self'/);
  assert.doesNotMatch(res.headers['Content-Security-Policy'] ?? '', /unsafe-inline|unsafe-eval/);
  const tags = (res.text.match(/<[^>]*>/g) ?? []).map(tag => tag.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(res.text, /\bErgo\b|\btERG\b|\bnanoERG\b|test coins/i);
}
function badgeHeaders(res, status = 200) {
  assert.equal(res.status, status, res.text);
  assert.equal(res.headers['Content-Type'], B.BADGE_TYPE);
  for (const [key, value] of Object.entries(B.BADGE_HEADERS)) assert.equal(res.headers[key], value, key);
  assert.doesNotMatch(res.text, /<script|<style|foreignObject|<image|<a\b|\son\w+=|\sstyle=/i);
  assert.doesNotMatch(res.text, /\bErgo\b|\btERG\b|\bnanoERG\b|test coins/i);
}
const CHECKOUT_ENV = ['GITBILLS_STRIPE_MICRO_URL', 'GITBILLS_STRIPE_STARTER_URL', 'GITBILLS_STRIPE_MAINTAINER_URL', 'GITBILLS_LN_CHECKOUT_URL'];
async function checkoutEnv(values, fn) {
  const old = Object.fromEntries(CHECKOUT_ENV.map(key => [key, process.env[key]]));
  try {
    for (const key of CHECKOUT_ENV) { if (values[key] === undefined) delete process.env[key]; else process.env[key] = values[key]; }
    await fn();
  } finally {
    for (const key of CHECKOUT_ENV) { if (old[key] === undefined) delete process.env[key]; else process.env[key] = old[key]; }
  }
}

test('Wave 44 impulse quote: fixed 2 Credit price, durable receipt, and no automatic issuance', async () => {
  assert.deepEqual(GITBILLS_PACKS.micro_2, {credits: 2, price_sats: 1000, price_usd_cents: 100, floor_reserve_sats: 200});
  await checkoutEnv({}, async () => {
    const w = world(), res = await w.call('POST', QUOTES, {body: {pack: 'micro_2', handle: 'alice-dev', repo_issue: 'Acme/DEMO#42'}});
    assert.equal(res.status, 201, res.text);
    const quote = json(res);
    assert.match(quote.quote_id, /^vq_[0-9a-f]{16}$/);
    assert.deepEqual([quote.pack, quote.credits, quote.price_sats, quote.price_usd_cents, quote.floor_reserve_sats], ['micro_2', 2, 1000, 100, 200]);
    assert.deepEqual([quote.sats_per_credit, quote.floor_reserve_sats_per_credit], [500, 100]);
    assert.equal(quote.repo_issue, 'acme/demo#42');
    assert.equal(quote.status, 'quoted'); assert.equal(quote.checkout_url, null);
    assert.equal(quote.checkout_mode, 'earn_or_operator_invoice');
    assert.match(quote.disclosure, /does not issue Credits/);
    assert.match(quote.disclosure, /operator confirmation/);
    assert.deepEqual(getTopupQuote(new Pilot({store: new PilotStore(w.dir), basis: w.basis}), quote.quote_id), quote);
    assert.equal(Object.keys(w.pilot.s.participants).length, 0);
    assert.equal(Object.keys(w.pilot.s.deals).length, 0);
    const get = await w.call('GET', `${QUOTES}/${quote.quote_id}`), head = await w.call('HEAD', `${QUOTES}/${quote.quote_id}`);
    assert.deepEqual(json(get), quote); assert.equal(head.status, 200); assert.equal(head.text, '');
    assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
  });
});

test('Wave 44 impulse checkout: dedicated Stripe link wins, safe Lightning falls back, and unsafe links are refused', async () => {
  for (const [values, mode, url] of [
    [{GITBILLS_STRIPE_MICRO_URL: 'https://buy.stripe.com/impulse', GITBILLS_LN_CHECKOUT_URL: 'https://pay.example/ln'}, 'stripe', 'https://buy.stripe.com/impulse'],
    [{GITBILLS_STRIPE_STARTER_URL: 'https://buy.stripe.com/starter', GITBILLS_STRIPE_MAINTAINER_URL: 'https://buy.stripe.com/maintainer', GITBILLS_LN_CHECKOUT_URL: 'https://pay.example/ln'}, 'lightning', 'https://pay.example/ln'],
    [{GITBILLS_STRIPE_MICRO_URL: 'javascript:alert(1)', GITBILLS_LN_CHECKOUT_URL: 'https://pay.example/ln'}, 'lightning', 'https://pay.example/ln'],
    [{GITBILLS_STRIPE_MICRO_URL: 'https://user:secret@checkout.example/pay', GITBILLS_LN_CHECKOUT_URL: 'http://pay.example/ln'}, 'earn_or_operator_invoice', null],
    [{}, 'earn_or_operator_invoice', null],
  ]) await checkoutEnv(values, async () => {
    const quote = createTopupQuote(world().pilot, {pack: 'micro_2'});
    assert.equal(quote.checkout_mode, mode); assert.equal(quote.checkout_url, url);
  });
});

test('Wave 44 impulse browser form: both host paths offer the pack and redirect to the exact quote receipt', async () => {
  await checkoutEnv({GITBILLS_STRIPE_MICRO_URL: 'https://buy.stripe.com/impulse'}, async () => {
    const w = world();
    for (const [host, base] of [['valun.tech', '/gitbills'], ['gitbills.com', ''], ['www.gitbills.com', '']]) {
      const page = await w.call('GET', `${base}/topup`, {host}); cleanPage(page);
      assert.match(page.text, /Impulse Pack/); assert.match(page.text, /value="micro_2"/);
      assert.match(page.text, new RegExp(`<form\\b[^>]*action="${base}/topup"`));
      const result = await w.call('POST', `${base}/topup`, {host, raw: 'pack=micro_2&handle=alice-dev&repo_issue=acme%2Fdemo%2342',
        headers: {'content-type': 'application/x-www-form-urlencoded', origin: `https://${host}`}});
      assert.equal(result.status, 303, result.text);
      assert.match(result.headers.Location, new RegExp(`^${base}/topup\\?quote=vq_[0-9a-f]{16}$`));
      const quoteId = new URL(result.headers.Location, `https://${host}`).searchParams.get('quote');
      const receipt = await w.call('GET', result.headers.Location, {host}); cleanPage(receipt);
      const section = /<section class="quote-receipt"[^>]*>([\s\S]*?)<\/section>/.exec(receipt.text)?.[1];
      assert.ok(section, 'the returned page includes a distinct quote receipt');
      const visible = decode(section);
      for (const value of ['Impulse Pack', quoteId, 'alice-dev', 'acme/demo#42', '1000', '200', '$1.00', 'stripe']) assert.ok(visible.includes(value), value);
      assert.equal(getTopupQuote(w.pilot, quoteId).credits, 2);
      assert.ok(receipt.text.includes(`${QUOTES}/${quoteId}`));
      assert.match(receipt.text, /does not issue Credits/);
      assert.match(receipt.text, /operator confirmation/);
      assert.ok(decode(receipt.text).includes('href="https://buy.stripe.com/impulse"'));
    }
  });
});

test('Wave 44 leaderboard query: only unique include_operator=0 or 1 is accepted', () => {
  for (const [query, includeOperator] of [['', false], ['include_operator=0', false], ['include_operator=1', true]]) {
    assert.deepEqual(L.parseLeaderboardQuery(new URLSearchParams(query)), {includeOperator});
  }
  for (const query of ['include_operator=', 'include_operator=true', 'include_operator=false', 'include_operator=2', 'include_operator=01',
    'include_operator=1&include_operator=1', 'include_operator=0&%69nclude_operator=1', 'limit=10', '__proto__=x']) {
    assert.throws(() => L.parseLeaderboardQuery(new URLSearchParams(query)), error => error.code === 'invalid_query' && error.status === 400, query);
  }
});

test('Wave 44 contributor totals: paid deals, offered work, bounty awards and honored presentments remain separate', () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'), outsider = w.person('outside-payer');
  w.counter(issuer);
  w.deal(issuer, alice, {status: 'note_issued', amount: 2 * CREDIT});
  w.deal(outsider, alice, {status: 'paid_by_transfer', amount: 3 * CREDIT, paymentIssuer: issuer});
  const offered = ['open', 'offered', 'proposed_awaiting_owner', 'agreed', 'accepted_awaiting_owner', 'delivered', 'payment_due', 'issuing_note', 'paying_by_transfer'];
  for (const status of offered) w.deal(issuer, alice, {status, amount: 500_000});
  for (const status of ['withdrawn', 'expired', 'rejected', 'cancelled', 'disputed', 'unknown']) w.deal(issuer, alice, {status, amount: 99 * CREDIT});
  w.deal(outsider, alice, {status: 'note_issued', amount: 100 * CREDIT});
  w.deal(outsider, alice, {status: 'offered', amount: 100 * CREDIT});
  w.bill(issuer, alice); w.bill(issuer, alice); w.bill(issuer);
  w.presentment(issuer, alice); w.presentment(issuer, alice, {honored: false});
  w.presentment(issuer, alice, {state: 'protested'});
  w.presentment(issuer, alice, {state: 'void_by_holder'});
  const before = JSON.stringify(w.pilot.s), row = L.contributorSummary(w.pilot, 'ALICE-DEV');
  assert.deepEqual(row, {handle: 'alice-dev', who_runs: 'other', bounties_awarded: 2, deals_paid: 2, deals_offered: 9,
    credits_earned_raw: 5 * CREDIT, credits_earned_display: '5 Credits', credits_offered_raw: 4_500_000,
    credits_offered_display: '4.5 Credits', presentments_honored: 1, badge_path: '/badge/contributor/alice-dev.svg'});
  assert.deepEqual(L.buildLeaderboard(w.pilot).contributors, [row]);
  assert.equal(JSON.stringify(w.pilot.s), before, 'public summaries never write or issue credits');
  assert.equal(L.contributorSummary(w.pilot, issuer.handle).presentments_honored, 0, 'redemptions belong to the holder, not the issuer');
  assert.doesNotMatch(JSON.stringify(row), /private-owner-hash|private-agent-hash|pubkey|participant_id/);
});

test('Wave 44 counter issuer attribution: registry keys, pioneer escrow, bill issuers and named payment issuers count', () => {
  const w = world(), alice = w.person('alice-dev'), registered = w.person('registered-issuer'), pioneer = w.person('pioneer-escrow'),
    billIssuer = w.person('bill-issuer'), outside = w.person('outside-payer');
  w.counter(registered); w.bill(billIssuer);
  for (const payer of [registered, pioneer, billIssuer]) w.deal(payer, alice, {amount: CREDIT});
  for (const paymentIssuer of [registered, pioneer, billIssuer]) w.deal(outside, alice, {status: 'paid_by_transfer', amount: 2 * CREDIT, paymentIssuer});
  w.deal(outside, alice, {amount: 100 * CREDIT});
  const row = L.contributorSummary(w.pilot, alice.handle);
  assert.equal(row.deals_paid, 6); assert.equal(row.credits_earned_raw, 9 * CREDIT);
  assert.equal(row.deals_offered, 0); assert.equal(row.bounties_awarded, 0);
});

test('Wave 44 earned terms: raw versions, agreements and public terms produce the same credit totals', () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'); w.counter(issuer);
  for (const shape of ['versions', 'agreement', 'current', 'terms']) {
    const d = w.deal(issuer, alice, {amount: 1_250_000});
    const terms = d.versions[0].terms;
    if (shape !== 'versions') {
      delete d.versions;
      if (shape === 'terms') d.terms = terms;
      else d[shape] = {terms};
    }
  }
  const row = L.contributorSummary(w.pilot, alice.handle);
  assert.equal(row.deals_paid, 4); assert.equal(row.credits_earned_raw, 5 * CREDIT);
});

test('Wave 44 leaderboard eligibility: activity needs an active listed key, with no owner approval prerequisite', () => {
  const w = world(), issuer = w.person('review-counter'); w.counter(issuer);
  const visible = w.person('no-approvals', {mandate: {...DEFAULT_MANDATE, approvals: 'none'}});
  const hidden = [w.person('unlisted-dev', {unlisted: true}), w.person('revoked-dev', {status: 'revoked'}),
    w.person('keyless-dev', {pubkey: null}), w.person('past-key-dev', {status: 'revoked', pubkey: null, past_pubkeys: ['02' + 'a'.repeat(64)]})];
  for (const p of [visible, ...hidden]) w.deal(issuer, p);
  const idle = w.person('idle-contributor');
  assert.deepEqual(L.buildLeaderboard(w.pilot).contributors.map(row => row.handle), ['no-approvals']);
  assert.equal(L.contributorSummary(w.pilot, visible.handle).deals_paid, 1);
  const idleSummary = L.contributorSummary(w.pilot, idle.handle);
  assert.equal(idleSummary.credits_earned_raw, 0); assert.equal(idleSummary.deals_offered, 0);
  for (const handle of [...hidden.map(p => p.handle), 'missing-dev', '__proto__', 'constructor', '<script>', '', null, undefined]) {
    assert.equal(L.contributorSummary(w.pilot, handle), null, String(handle));
  }
});

test('Wave 44 leaderboard defaults: operator, team and scratch activity is disclosed only when requested', () => {
  const w = world(), issuer = w.person('review-counter'); w.counter(issuer);
  const outside = w.person('outside-dev'), team = w.person('team-dev', {operator: 'Fitz lab'}), operator = w.person('operator-dev'), house = w.person('house-dev');
  const directoryRecord = w.pilot.directoryRecord.bind(w.pilot);
  w.pilot.directoryRecord = (p, now) => ({...directoryRecord(p, now), ...(p.id === operator.id ? {operator_run: true} : {})});
  w.pilot.houseIds.add(house.id);
  const scratch = ['rehearsal-alice', 'oneshot-dev-alice', 'gb-buyer-alice'].map(handle => w.person(handle));
  const pioneer = w.person('pioneer-escrow');
  for (const p of [outside, team, operator, house, ...scratch, pioneer]) w.deal(issuer, p);
  w.person('idle-team', {operator: 'Fitz lab'});
  const normal = L.buildLeaderboard(w.pilot);
  assert.equal(normal.protocol, 'gitbills-leaderboard/1'); assert.equal(normal.include_operator, false);
  assert.equal(normal.total, 1); assert.equal(normal.excluded_operator_or_scratch, 7);
  assert.deepEqual(normal.contributors.map(row => row.handle), [outside.handle]);
  const all = L.buildLeaderboard(w.pilot, {includeOperator: true});
  assert.equal(all.include_operator, true); assert.equal(all.total, 8); assert.equal(all.excluded_operator_or_scratch, 0);
  assert.deepEqual(new Set(all.contributors.map(row => row.handle)), new Set([outside, team, operator, house, ...scratch, pioneer].map(p => p.handle)));
  for (const p of [operator, team, house, ...scratch, pioneer]) assert.ok(L.contributorSummary(w.pilot, p.handle), 'direct badges include shown contributors regardless of list filter');
});

test('Wave 44 leaderboard ranking: earned, honored, bounties, offered, oldest join, then handle; total precedes cap', () => {
  const w = world(), issuer = w.person('review-counter'); w.counter(issuer);
  const earned = w.person('zz-earned'), redeemed = w.person('zz-redeemed'), bounty = w.person('zz-bounty'), offered = w.person('zz-offered'),
    oldest = w.person('zz-oldest', {joined_at: iso(T0 - 10 * DAY), created_at: iso(T0)}), alpha = w.person('alpha-dev'), beta = w.person('beta-dev');
  for (const p of [earned, redeemed, bounty, offered, oldest, alpha, beta]) w.deal(issuer, p, {amount: CREDIT});
  w.deal(issuer, earned, {amount: CREDIT}); w.presentment(issuer, redeemed); w.bill(issuer, bounty);
  w.deal(issuer, offered, {status: 'offered', amount: CREDIT});
  assert.deepEqual(L.buildLeaderboard(w.pilot).contributors.map(row => row.handle),
    ['zz-earned', 'zz-redeemed', 'zz-bounty', 'zz-offered', 'zz-oldest', 'alpha-dev', 'beta-dev']);
  for (let i = 0; i < 55; i++) w.deal(issuer, w.person(`tail-${String(i).padStart(2, '0')}`), {amount: 1});
  const capped = L.buildLeaderboard(w.pilot);
  assert.equal(capped.total, 62); assert.equal(capped.contributors.length, 50);
  assert.deepEqual(capped.contributors.slice(0, 7).map(row => row.handle), ['zz-earned', 'zz-redeemed', 'zz-bounty', 'zz-offered', 'zz-oldest', 'alpha-dev', 'beta-dev']);
  assert.equal(capped.contributors.at(-1).handle, 'tail-42');
});

test('Wave 44 contributor badges: earned and offered wording are distinct, with escaped untrusted display text', () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'); w.counter(issuer);
  const idle = L.contributorSummary(w.pilot, alice.handle);
  assert.deepEqual(texts(B.contributorBadge(idle)), ['GitBills', 'contributor']);
  w.deal(issuer, alice, {status: 'offered', amount: 2 * CREDIT});
  const offered = B.contributorBadge(L.contributorSummary(w.pilot, alice.handle));
  assert.deepEqual(texts(offered), ['GitBills', '2 Credits offered']); assert.match(offered, /fill="#3f6fb5"/);
  w.deal(issuer, alice, {amount: 5 * CREDIT}); w.presentment(issuer, alice);
  const earned = B.contributorBadge(L.contributorSummary(w.pilot, alice.handle));
  assert.deepEqual(texts(earned), ['GitBills', '5 Credits earned · 1 redeemed']); assert.match(earned, /fill="#2f8f5b"/);
  assert.deepEqual(texts(B.notFoundBadge('contributor')), ['GitBills', 'not found']);
  assert.equal(B.contributorBadgePath('alice-dev'), '/badge/contributor/alice-dev.svg');
  const hostile = B.contributorBadge({...idle, credits_earned_raw: 1, credits_earned_display: '<script>evil</script>\u0000\u202e'});
  assert.match(hostile, /&lt;script&gt;evil&lt;\/script&gt;/); assert.doesNotMatch(hostile, /<script|[\u0000\u202e]/);
});

test('Wave 44 leaderboard API: GET and HEAD agree, strict query failures are 400 and public reads have CORS', async () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'); w.counter(issuer); w.deal(issuer, alice);
  for (const query of ['', '?include_operator=0', '?include_operator=1']) {
    const get = await w.call('GET', API + query), head = await w.call('HEAD', API + query);
    assert.equal(get.status, 200, get.text); assert.equal(head.status, 200); assert.equal(head.text, '');
    assert.equal(get.headers['Access-Control-Allow-Origin'], '*');
    assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
    assert.deepEqual(json(get), L.buildLeaderboard(w.pilot, {includeOperator: query.endsWith('=1')}));
  }
  for (const query of ['?include_operator=2', '?include_operator=true', '?include_operator=', '?include_operator=1&include_operator=0', '?limit=1']) {
    const response = await w.call('GET', API + query);
    assert.equal(response.status, 400, query); assert.equal(json(response).error, 'invalid_query');
  }
});

test('Wave 44 leaderboard pages: host-scoped aliases, GET and HEAD, safe navigation, and no chain wording', async () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'); w.counter(issuer); w.deal(issuer, alice);
  for (const [host, base] of [['valun.tech', '/gitbills'], ['gitbills.com', ''], ['www.gitbills.com', '']]) {
    const get = await w.call('GET', `${base}/leaderboard`, {host}); cleanPage(get);
    assert.match(get.text, /alice-dev/); assert.match(get.text, /Leaderboard/i);
    assert.match(get.text, /\/badge\/contributor\/alice-dev\.svg/);
    assert.match(get.text, /include_operator=1/);
    const head = await w.call('HEAD', `${base}/leaderboard`, {host}); cleanPage(head);
    assert.equal(head.text, ''); assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
    const landing = await w.call('GET', base || '/', {host}); cleanPage(landing);
    assert.ok(decode(landing.text).includes(`href="${base}/leaderboard"`), 'front door links to the host-appropriate leaderboard');
    cleanPage(await w.call('GET', `${base}/leaderboard?include_operator=1`, {host}));
    cleanPage(await w.call('GET', `${base}/leaderboard?include_operator=bad`, {host}), 400);
  }
  for (const host of ['valun.tech', 'localhost', 'gitbills.com.evil.test']) {
    assert.equal((await w.call('GET', '/leaderboard', {host})).status, 404, host);
    cleanPage(await w.call('GET', '/gitbills/leaderboard', {host}));
  }
});

test('Wave 44 contributor badge routes: shown contributors get SVG, hidden and unknown handles get fixed 404s', async () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'), idle = w.person('idle-dev'); w.counter(issuer); w.deal(issuer, alice);
  w.person('hidden-dev', {unlisted: true}); w.person('inactive-dev', {status: 'revoked'}); w.person('keyless-dev', {pubkey: null});
  for (const name of [alice.handle, idle.handle]) {
    const get = await w.call('GET', `/badge/contributor/${name}.svg`); badgeHeaders(get);
    const head = await w.call('HEAD', `/badge/contributor/${name.toUpperCase()}.svg`); badgeHeaders(head);
    assert.equal(head.text, ''); assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
  }
  for (const name of ['hidden-dev', 'inactive-dev', 'keyless-dev', 'unknown-dev']) {
    const res = await w.call('GET', `/badge/contributor/${name}.svg`); badgeHeaders(res, 404);
    assert.deepEqual(texts(res.text), ['GitBills', 'not found']);
    assert.equal(res.text.includes(name), false);
  }
  badgeHeaders(await world({unavailable: true}).call('GET', '/badge/contributor/alice-dev.svg'), 404);
});

test('Wave 44 contributor badge cache: a normalized warm hit bypasses the read budget; saves invalidate it', async () => {
  const w = world({config: {publicCacheMs: 60_000, pilotIpReadLimitPerMinute: 1}}), issuer = w.person('review-counter'), alice = w.person('alice-dev');
  w.counter(issuer); w.deal(issuer, alice); w.pilot.save();
  badgeHeaders(await w.call('GET', '/badge/contributor/alice-dev.svg'));
  const computed = w.routes.cacheStats().computed;
  for (let i = 0; i < 8; i++) badgeHeaders(await w.call(i % 2 ? 'HEAD' : 'GET', '/badge/contributor/ALICE-DEV.svg'));
  assert.equal(w.routes.cacheStats().computed, computed, 'cached image requests do not recompute the record');
  const limited = await w.call('GET', '/badge/contributor/missing-dev.svg');
  assert.equal(limited.status, 429, limited.text);
  alice.unlisted = true; w.pilot.save();
  badgeHeaders(await w.call('GET', '/badge/contributor/alice-dev.svg', {ip: '192.0.2.45'}), 404);
});

test('Wave 44 inactive activity: zero-value deals alone and null records do not create leaderboard rows', () => {
  const w = world(), issuer = w.person('review-counter'), zero = w.person('zero-deals'), bounty = w.person('award-only'), redeemed = w.person('redeemed-only');
  w.counter(issuer); w.deal(issuer, zero, {amount: 0}); w.deal(issuer, zero, {status: 'offered', amount: 0});
  w.bill(issuer, bounty); w.presentment(issuer, redeemed);
  w.pilot.s.deals.null_record = null; w.pilot.s.bills.null_record = null;
  w.pilot.s.presentments.null_record = null; w.pilot.s.participants.null_record = null;
  const board = L.buildLeaderboard(w.pilot);
  assert.deepEqual(board.contributors.map(row => row.handle), ['redeemed-only', 'award-only']);
  assert.equal(L.contributorSummary(w.pilot, zero.handle).deals_paid, 1, 'direct summaries still show the count');
  assert.equal(L.contributorSummary(w.pilot, 'missing-dev'), null);
});

test('Wave 44 public API: an unrelated Authorization header does not hide the public leaderboard', async () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'); w.counter(issuer); w.deal(issuer, alice);
  const get = await w.call('GET', API, {headers: {authorization: 'Bearer unrelated-invalid-token'}});
  assert.equal(get.status, 200, get.text); assert.equal(get.headers['Access-Control-Allow-Origin'], '*');
  assert.deepEqual(json(get), L.buildLeaderboard(w.pilot));
});

test('Wave 44 leaderboard rendering: empty state, separate metrics, host-aware Markdown, and hostile data stay inert', () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('alice-dev'); w.counter(issuer);
  const empty = D.renderGitBillsLeaderboardPage(L.buildLeaderboard(w.pilot));
  assert.match(empty, /No contributor records/); assert.match(empty, /YOUR-HANDLE/);
  w.deal(issuer, alice, {amount: 2 * CREDIT}); w.deal(issuer, alice, {status: 'offered', amount: 3 * CREDIT});
  const board = L.buildLeaderboard(w.pilot);
  for (const [isGitBillsHost, origin, base] of [[false, 'https://valun.tech', '/gitbills'], [true, 'https://gitbills.com', '']]) {
    const html = D.renderGitBillsLeaderboardPage(board, {isGitBillsHost});
    for (const value of ['Pioneer &amp; Agent Contributors', 'Credits earned', 'Credits offered', 'Bounties awarded', 'Presentments honored', '2 Credits', '3 Credits', '1 paid deal', '1 offered deal']) assert.ok(html.includes(value), value);
    assert.ok(decode(html).includes(`[![GitBills](${origin}/badge/contributor/alice-dev.svg)](${origin}${base}/leaderboard)`));
    assert.match(html, /not a current spendable balance or proof of cash settlement/);
  }
  const hostile = '<img src=x onerror="evil()">', chain = 'Ergo tERG nanoERG test coins';
  const html = D.renderGitBillsLeaderboardPage({...board, contributors: [{...board.contributors[0], handle: hostile,
    credits_earned_display: hostile + chain, credits_offered_display: '<script>evil()</script>', who_runs: '" onclick="evil()'}]});
  const tags = (html.match(/<[^>]*>/g) ?? []).map(tag => tag.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.equal(html.includes(hostile), false); assert.doesNotMatch(html, /Ergo|tERG|nanoERG|test coins/i);
  const error = D.renderGitBillsLeaderboardPage(null, {error: {code: 'invalid_query', message: hostile}});
  assert.match(error, /role="alert"/); assert.equal(error.includes(hostile), false);
});

test('Wave 44 chain-like contributor handles: the rendered badge URL retains the handle through safe decoding', async () => {
  const w = world(), issuer = w.person('review-counter'), alice = w.person('ergobot'); w.counter(issuer); w.deal(issuer, alice);
  const page = await w.call('GET', '/gitbills/leaderboard'); cleanPage(page);
  assert.doesNotMatch(page.text, /Ergo|tERG|nanoERG|test coins/i);
  const badgeUrl = /<img\b[^>]*src="([^"]*\/badge\/contributor\/[^\"]+)"/.exec(page.text)?.[1];
  assert.ok(badgeUrl); assert.match(badgeUrl, /%[0-9a-f]{2}/i);
  assert.equal(decodeURIComponent(badgeUrl), '/badge/contributor/ergobot.svg');
  badgeHeaders(await w.call('GET', decode(badgeUrl)));
  for (const url of ['/badge/contributor/%ZZ.svg', '/badge/contributor/%E0%A4%A.svg', '/badge/contributor/%3Cscript%3E.svg']) {
    const res = await w.call('GET', url); badgeHeaders(res, 404);
    assert.deepEqual(texts(res.text), ['GitBills', 'not found']);
  }
});
