import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;
const {PilotError} = await import('../lib/pilot/core.mjs');
const {createLaunchRequest, getLaunchRequest, attachLaunchBlueprint, activateLaunchRequest}
  = await import('../lib/pilot/gitbills-launch.mjs');
const {verifyStripeWebhook, verifyBtcpayWebhook, recordVerifiedPayment}
  = await import('../lib/pilot/gitbills-webhooks.mjs');
const {renderGitBillsLaunchPage, renderGitBillsTopupPage, renderGitBillsAuditPage}
  = await import('../lib/pilot/discovery.mjs');

const T0 = Date.parse('2026-12-03T12:00:00.000Z'), TS = T0 / 1000;
const SECRET = 'wave50-webhook-fixture', PROBE = 'vpq_0123456789abcdef';
const QUOTE = 'vq_0123456789abcdef', LAUNCH = 'vl_0123456789abcdef';
const BILL = 'vb_0123456789abcdef';
const code = (expected, status) => error => error instanceof PilotError && error.code === expected && error.status === status;
const blueprintBody = () => ({summary: 'Investigate stale checkout state.',
  hypotheses: ['A cached request may outlive its payment.'],
  checklist: ['Retry the callback and verify one update.']});
function world() {
  const pilot = {s: {bills: {}, deals: {}, participants: {}}, now: () => T0,
    saves: 0, save() { this.saves++; }};
  const launch = createLaunchRequest(pilot, {repo_issue: 'acme/demo#42', pack: 'micro_2', handle: 'alice-dev', ref: 'scout-dev'});
  return {pilot, launch};
}
const stripeEvent = session => ({id: 'evt_wave50', type: 'checkout.session.completed', data: {object: {
  payment_status: 'paid', amount_total: 100, currency: 'usd', ...session,
}}});
function stripe(session, {signingSecret = SECRET, nowMs = T0, timestamp = TS} = {}) {
  const bytes = Buffer.from(JSON.stringify(stripeEvent(session)));
  const digest = createHmac('sha256', signingSecret).update(`${timestamp}.`).update(bytes).digest('hex');
  return verifyStripeWebhook(bytes, `t=${timestamp},v1=${digest}`, SECRET, {nowMs});
}
function btcpay(fields, signingSecret = SECRET) {
  const bytes = Buffer.from(JSON.stringify({deliveryId: 'delivery_wave50', invoiceId: 'invoice_wave50',
    type: 'InvoiceSettled', ...fields}));
  const digest = createHmac('sha256', signingSecret).update(bytes).digest('hex');
  return verifyBtcpayWebhook(bytes, `sha256=${digest}`, SECRET);
}
const CHAIN = /Ergo|tERG|nanoERG|test coins/i;
const GH_SECRET = 'ghp_' + 'a'.repeat(36), SK_SECRET = 'sk-' + 'b'.repeat(32);
const PEM = '-----BEGIN RSA PRIVATE KEY-----private-pem-body-----END RSA PRIVATE KEY-----';
const HOSTILE = `<script>alert("xss")</script><img src=x onerror="evil()"> & ' " ${GH_SECRET} ${SK_SECRET} ${PEM} E\u200brgo t\u0000ERG nanoERG test coins`;
function safePage(html) {
  const tags = (html.match(/<[^>]*>/g) ?? []).join('\n');
  assert.doesNotMatch(tags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, CHAIN);
  for (const secret of [GH_SECRET, SK_SECRET, 'private-pem-body', '-----BEGIN RSA PRIVATE KEY-----'])
    assert.equal(html.includes(secret), false, 'secret must not appear in public HTML');
}
const blueprintSection = html => {
  const section = /<section class="triage-blueprint" aria-labelledby="gb-blueprint-h">([\s\S]*?)<\/section>/.exec(html);
  assert.ok(section, 'blueprint section exists');
  return section[1];
};

test('Wave 50 Stripe: signed probes accept direct, metadata and legacy reference aliases', () => {
  for (const session of [
    {client_reference_id: PROBE},
    {metadata: {order_ref: PROBE}},
    {client_reference_id: null, metadata: {order_ref: PROBE}},
    {metadata: {gitbills_ref: PROBE}},
    {client_reference_id: PROBE, metadata: {order_ref: PROBE, gitbills_ref: PROBE}},
  ]) assert.deepEqual(stripe(session), {rail: 'stripe', event_id: 'evt_wave50', order_ref: PROBE,
    order_kind: 'probe_request', amount_total: 100, currency: 'usd'});
});

test('Wave 50 BTCPay: signed probes accept orderId and both metadata reference aliases', () => {
  for (const fields of [
    {orderId: PROBE, metadata: {amount_sats: 1000}},
    {metadata: {order_ref: PROBE, amount_sats: 1000}},
    {metadata: {orderId: PROBE, amount_sats: 1000}},
    {orderId: PROBE, metadata: {order_ref: PROBE, orderId: PROBE, amount_sats: 1000}},
  ]) assert.deepEqual(btcpay(fields), {rail: 'lightning', event_id: 'delivery_wave50',
    invoice_id: 'invoice_wave50', order_ref: PROBE, order_kind: 'probe_request', amount_sats: 1000});
});

test('Wave 50 webhooks: existing quote and launch response shapes stay exact', () => {
  for (const order_ref of [QUOTE, LAUNCH]) {
    for (const session of [{client_reference_id: order_ref}, {metadata: {gitbills_ref: order_ref}}, {metadata: {order_ref}}])
      assert.deepEqual(stripe(session), {rail: 'stripe', event_id: 'evt_wave50', order_ref, amount_total: 100, currency: 'usd'});
    for (const metadata of [{orderId: order_ref, amount_sats: 1000}, {order_ref, amount_sats: 1000}])
      assert.deepEqual(btcpay({metadata}), {rail: 'lightning', event_id: 'delivery_wave50',
        invoice_id: 'invoice_wave50', order_ref, amount_sats: 1000});
  }
});

test('Wave 50 webhooks: every probe reference alias rejects malformed ids', () => {
  for (const ref of ['', 'vpq_bad', 'vpq_' + 'a'.repeat(15), 'vpq_' + 'a'.repeat(17),
    'vpq_0123456789abcdeF', 'VPQ_0123456789abcdef', 'vpq_0123456789abcdeg', PROBE + '\n', ' ' + PROBE, PROBE + ' ', 42, {}]) {
    for (const session of [{client_reference_id: ref}, {metadata: {order_ref: ref}}, {metadata: {gitbills_ref: ref}}])
      assert.throws(() => stripe(session), code('invalid_field', 400));
    for (const fields of [{orderId: ref, metadata: {amount_sats: 1000}},
      {metadata: {order_ref: ref, amount_sats: 1000}}, {metadata: {orderId: ref, amount_sats: 1000}}])
      assert.throws(() => btcpay(fields), code('invalid_field', 400));
  }
});

test('Wave 50 webhooks: signed but disagreeing aliases are rejected', () => {
  for (const session of [
    {client_reference_id: PROBE, metadata: {order_ref: QUOTE}},
    {client_reference_id: PROBE, metadata: {gitbills_ref: LAUNCH}},
    {metadata: {order_ref: PROBE, gitbills_ref: QUOTE}},
    {client_reference_id: QUOTE, metadata: {order_ref: PROBE}},
  ]) assert.throws(() => stripe(session), code('invalid_field', 400));
  for (const fields of [
    {orderId: PROBE, metadata: {order_ref: QUOTE, amount_sats: 1000}},
    {orderId: PROBE, metadata: {orderId: LAUNCH, amount_sats: 1000}},
    {metadata: {order_ref: PROBE, orderId: QUOTE, amount_sats: 1000}},
  ]) assert.throws(() => btcpay(fields), code('invalid_field', 400));
});

test('Wave 50 probe webhooks retain authentication, paid status and amount checks', () => {
  assert.throws(() => stripe({client_reference_id: PROBE}, {signingSecret: 'wrong'}), code('bad_signature', 401));
  assert.throws(() => stripe({client_reference_id: PROBE}, {nowMs: T0 + 300_001}), code('bad_signature', 401));
  for (const change of [{payment_status: 'unpaid'}, {currency: 'eur'}, {amount_total: 1.5}])
    assert.throws(() => stripe({client_reference_id: PROBE, ...change}), code('invalid_field', 400));
  assert.throws(() => btcpay({metadata: {order_ref: PROBE, amount_sats: 1000}}, 'wrong'), code('bad_signature', 401));
  for (const amount_sats of [0, -1, 1.5, '1000'])
    assert.throws(() => btcpay({metadata: {order_ref: PROBE, amount_sats}}), code('invalid_field', 400));
});

test('Wave 50 probe verification never records a payment against a launch', () => {
  const {pilot} = world(), before = structuredClone(pilot.s), saves = pilot.saves;
  for (const payment of [stripe({client_reference_id: PROBE}), btcpay({metadata: {order_ref: PROBE, amount_sats: 1000}})])
    assert.throws(() => recordVerifiedPayment(pilot, payment), code('not_found', 404));
  assert.deepEqual(pilot.s, before);
  assert.equal(pilot.saves, saves);
});

test('Wave 50 blueprint: attachment persists defaults without altering the existing launch fields', () => {
  const {pilot, launch} = world(), input = blueprintBody();
  assert.deepEqual(getLaunchRequest(pilot, launch.launch_id), launch);
  assert.equal(Object.hasOwn(launch, 'triage_blueprint'), false);
  const attached = attachLaunchBlueprint(pilot, launch.launch_id, input);
  const {triage_blueprint, ...unchanged} = attached;
  assert.deepEqual(unchanged, launch);
  assert.deepEqual(triage_blueprint, {...input, verify_command: null, model_label: 'GitBills Triage', generated_at: new Date(T0).toISOString()});
  assert.deepEqual(pilot.s.gitbills_launches[0].triage_blueprint, triage_blueprint);
  assert.deepEqual(getLaunchRequest(pilot, launch.launch_id), attached);
  assert.equal(pilot.saves, 2);
  assert.deepEqual(pilot.s.bills, {});
  assert.deepEqual(pilot.s.deals, {});
});

test('Wave 50 blueprint: inclusive text and array limits, null-prototype objects, trimming and optional fields', () => {
  const {pilot, launch} = world();
  const input = Object.assign(Object.create(null), {summary: 's'.repeat(1200),
    hypotheses: Array(6).fill('h'.repeat(300)), checklist: Array(8).fill('c'.repeat(300)),
    verify_command: 'v'.repeat(240), model_label: 'm'.repeat(80)});
  const attached = attachLaunchBlueprint(pilot, launch.launch_id, input).triage_blueprint;
  for (const key of Object.keys(input)) assert.deepEqual(attached[key], input[key]);
  const min = attachLaunchBlueprint(pilot, launch.launch_id, {summary: ' s ', hypotheses: [' h '], checklist: [' c '],
    verify_command: ' v ', model_label: ' m '}).triage_blueprint;
  assert.deepEqual(min, {summary: 's', hypotheses: ['h'], checklist: ['c'], verify_command: 'v', model_label: 'm', generated_at: new Date(T0).toISOString()});
});

test('Wave 50 blueprint: invalid or absent launch ids return 404 before body validation', () => {
  const {pilot} = world(), before = pilot.s.gitbills_launches;
  for (const id of [undefined, null, 42, {}, '', 'bad', 'vl_ABCDEF0123456789', 'vl_0000000000000000', LAUNCH + '\n'])
    assert.throws(() => attachLaunchBlueprint(pilot, id, null), code('not_found', 404));
  assert.equal(pilot.s.gitbills_launches, before);
  assert.throws(() => attachLaunchBlueprint({s: {}, now: () => T0, save() { assert.fail('must not save'); }}, LAUNCH, blueprintBody()), code('not_found', 404));
});

test('Wave 50 blueprint: exact plain-object keys and required own fields', () => {
  const {pilot, launch} = world(), before = pilot.s.gitbills_launches;
  const extra = {...blueprintBody(), extra: true};
  const symbol = {...blueprintBody(), [Symbol('extra')]: true};
  const hidden = Object.defineProperty(blueprintBody(), 'extra', {value: true});
  for (const input of [undefined, null, [], 'text', 42, new Date(), new Map(), Object.create(blueprintBody()), extra, symbol, hidden,
    {}, {summary: 's'}, {summary: 's', hypotheses: ['h']}, {hypotheses: ['h'], checklist: ['c']},
    {summary: 's', checklist: ['c']}])
    assert.throws(() => attachLaunchBlueprint(pilot, launch.launch_id, input), code('invalid_field', 400));
  assert.equal(pilot.s.gitbills_launches, before);
  assert.equal(pilot.saves, 1);
});

test('Wave 50 blueprint: invalid scalar text types and length limits do not mutate state', () => {
  const {pilot, launch} = world(), before = pilot.s.gitbills_launches;
  for (const [field, max] of [['summary', 1200], ['verify_command', 240], ['model_label', 80]]) {
    for (const value of [undefined, null, 42, {}, [], new String('boxed'), '', '  ', 'x'.repeat(max + 1)])
      assert.throws(() => attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(), [field]: value}), code('invalid_field', 400), field);
  }
  assert.equal(pilot.s.gitbills_launches, before);
  assert.equal(pilot.saves, 1);
});

test('Wave 50 blueprint: bounded nonempty arrays validate every element, including sparse holes', () => {
  const {pilot, launch} = world(), before = pilot.s.gitbills_launches;
  for (const [field, max] of [['hypotheses', 6], ['checklist', 8]]) {
    for (const value of [undefined, null, {}, 'text', [], Array(max + 1).fill('x'), new Array(1), ['x', , 'y'],
      [undefined], [null], [42], [{}], [[]], [''], [' '], ['x'.repeat(301)], ['valid', '\u0000']])
      assert.throws(() => attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(), [field]: value}), code('invalid_field', 400), field);
  }
  assert.equal(pilot.s.gitbills_launches, before);
});

test('Wave 50 blueprint: sanitization removes split secrets, controls, PEM and chain words in every field', () => {
  const {pilot, launch} = world();
  const text = `  Keep\u0000 gh\u200bp_${'a'.repeat(36)} sk\u0000-${'b'.repeat(32)} ${PEM} E\u200brgo tERG nanoERG test coins  `;
  const input = {summary: text, hypotheses: [text], checklist: [text], verify_command: text, model_label: 'E\u200brgo ghp_' + 'a'.repeat(36)};
  const original = structuredClone(input);
  const stored = attachLaunchBlueprint(pilot, launch.launch_id, input).triage_blueprint;
  for (const value of [stored.summary, ...stored.hypotheses, ...stored.checklist, stored.verify_command, stored.model_label]) {
    assert.doesNotMatch(value, /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u);
    assert.doesNotMatch(value, CHAIN);
    assert.doesNotMatch(value, /ghp_|sk-|private-pem-body|PRIVATE KEY/);
    assert.match(value, /\[REDACTED\]/);
    assert.match(value, /\[omitted\]/);
    assert.equal(value, value.trim());
  }
  assert.deepEqual(input, original, 'caller-owned strings and arrays remain unchanged');
});

test('Wave 50 blueprint: text empty after sanitization is invalid in each field', () => {
  const {pilot, launch} = world();
  for (const empty of ['\u0000', '\u200b', '\u202e', '\u2028', ' \u0000\u200b ']) {
    for (const field of ['summary', 'verify_command', 'model_label'])
      assert.throws(() => attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(), [field]: empty}), code('invalid_field', 400));
    for (const field of ['hypotheses', 'checklist'])
      assert.throws(() => attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(), [field]: [empty]}), code('invalid_field', 400));
  }
  assert.equal(pilot.saves, 1);
});

test('Wave 50 blueprint: attachment results, lookup results and input arrays cannot mutate persisted blueprint', () => {
  const {pilot, launch} = world(), input = blueprintBody();
  const attached = attachLaunchBlueprint(pilot, launch.launch_id, input);
  const persisted = pilot.s.gitbills_launches[0].triage_blueprint, snapshot = structuredClone(persisted);
  input.hypotheses.push('changed input'); input.checklist[0] = 'changed input';
  attached.triage_blueprint.summary = 'changed output';
  attached.triage_blueprint.hypotheses.push('changed output'); attached.triage_blueprint.checklist[0] = 'changed output';
  const found = getLaunchRequest(pilot, launch.launch_id);
  found.triage_blueprint.summary = 'changed lookup'; found.triage_blueprint.hypotheses[0] = 'changed lookup';
  found.triage_blueprint.checklist.push('changed lookup');
  assert.deepEqual(persisted, snapshot);
  assert.notEqual(found.triage_blueprint, persisted);
  assert.notEqual(found.triage_blueprint.hypotheses, persisted.hypotheses);
  assert.notEqual(found.triage_blueprint.checklist, persisted.checklist);
});

test('Wave 50 blueprint: failed first attachment and replacement restore original array and record identities', () => {
  for (const existing of [false, true]) {
    const {pilot, launch} = world();
    if (existing) attachLaunchBlueprint(pilot, launch.launch_id, blueprintBody());
    const previous = pilot.s.gitbills_launches, record = previous[0], snapshot = structuredClone(pilot.s);
    const failure = new Error('save failed');
    pilot.save = () => {
      assert.notEqual(pilot.s.gitbills_launches, previous);
      assert.equal(pilot.s.gitbills_launches[0].triage_blueprint.summary, 'Replacement');
      throw failure;
    };
    assert.throws(() => attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(), summary: 'Replacement'}), error => error === failure);
    assert.equal(pilot.s.gitbills_launches, previous);
    assert.equal(pilot.s.gitbills_launches[0], record);
    assert.deepEqual(pilot.s, snapshot);
  }
});

test('Wave 50 blueprint: replacement updates provenance and preserves live status and unrelated records', () => {
  const {pilot, launch} = world();
  const other = createLaunchRequest(pilot, {repo_issue: 'acme/other#7', pack: 'starter_20'});
  const otherRecord = pilot.s.gitbills_launches[1];
  pilot.s.bills[BILL] = {body: {repo: 'acme/demo', issue_number: 42}};
  activateLaunchRequest(pilot, launch.launch_id, {bill_id: BILL});
  attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(), verify_command: 'node --test', model_label: 'Review model'});
  pilot.now = () => T0 + 60_000;
  const replaced = attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(), summary: 'New summary'});
  assert.equal(replaced.status, 'live'); assert.equal(replaced.bill_id, BILL);
  assert.equal(replaced.activated_at, new Date(T0).toISOString());
  assert.equal(replaced.triage_blueprint.generated_at, new Date(T0 + 60_000).toISOString());
  assert.equal(replaced.triage_blueprint.summary, 'New summary');
  assert.equal(replaced.triage_blueprint.verify_command, null);
  assert.equal(replaced.triage_blueprint.model_label, 'GitBills Triage');
  assert.equal(pilot.s.gitbills_launches[1], otherRecord);
  assert.deepEqual(getLaunchRequest(pilot, other.launch_id), other);
  assert.equal(Object.hasOwn(getLaunchRequest(pilot, other.launch_id), 'triage_blueprint'), false);
});

test('Wave 50 receipt: attached blueprint renders all labels, lists, command and honest provenance', () => {
  const {pilot, launch} = world();
  const attached = attachLaunchBlueprint(pilot, launch.launch_id, {...blueprintBody(),
    verify_command: 'node --test --test-name-pattern="checkout & retry"', model_label: 'Review Model <v2>'});
  for (const isGitBillsHost of [true, false]) {
    const html = renderGitBillsLaunchPage({launch: attached, isGitBillsHost});
    safePage(html);
    const section = blueprintSection(html);
    assert.match(section, /<h2 id="gb-blueprint-h">Architectural Triage &amp; Verification Blueprint<\/h2>/);
    assert.match(section, /<h3>Summary<\/h3>/);
    assert.ok(section.includes(blueprintBody().summary));
    assert.match(section, /<h3>Root-cause hypotheses<\/h3>\s*<ul><li>/);
    assert.match(section, /<h3>Edge-case verification checklist<\/h3>\s*<ul><li>/);
    assert.match(section, /<h3>Verification command<\/h3><pre class="bill-cmd"><code>node --test/);
    assert.match(section, /&quot;checkout &amp; retry&quot;/);
    assert.match(section, /Generated at 2026-12-03T12:00:00\.000Z · Review Model &lt;v2&gt;/);
    assert.match(section, /Automated triage guides contributors and reviewers; it is not a proof of correctness\./);
    assert.ok(html.indexOf('Launch Request Receipt') < html.indexOf('class="triage-blueprint"'));
    assert.match(html, /reserves no funds/); assert.match(html, /publishes no GitBill/);
  }
});

test('Wave 50 receipt: command is optional and blueprint appears only on a valid launch', () => {
  const {pilot, launch} = world();
  const attached = attachLaunchBlueprint(pilot, launch.launch_id, blueprintBody());
  const section = blueprintSection(renderGitBillsLaunchPage({launch: attached}));
  assert.match(section, /GitBills Triage/);
  assert.doesNotMatch(section, /Verification command|<pre/);
  for (const record of [null, launch, {...attached, launch_id: 'bad'}, {...attached, triage_blueprint: null},
    {...attached, triage_blueprint: 'text'}, {...attached, triage_blueprint: 42}]) {
    const html = renderGitBillsLaunchPage({launch: record});
    safePage(html);
    assert.doesNotMatch(html, /class="triage-blueprint"/);
  }
});

test('Wave 50 receipt: every raw blueprint field independently escapes XSS and redacts secrets and chain words', () => {
  const {pilot, launch} = world();
  const attached = attachLaunchBlueprint(pilot, launch.launch_id, blueprintBody());
  for (const field of ['summary', 'hypotheses', 'checklist', 'verify_command', 'model_label', 'generated_at']) {
    const raw = {...attached.triage_blueprint, [field]: ['hypotheses', 'checklist'].includes(field) ? [HOSTILE] : HOSTILE};
    const html = renderGitBillsLaunchPage({launch: {...attached, triage_blueprint: raw}});
    safePage(html);
    const section = blueprintSection(html);
    assert.match(section, /&lt;script&gt;alert\(&quot;xss&quot;\)&lt;\/script&gt;/, field);
    assert.match(section, /&lt;img src=x onerror=&quot;evil\(\)&quot;&gt;/, field);
    assert.match(section, /&amp; &#39; &quot;/, field);
    assert.match(section, /\[REDACTED\]/, field);
    assert.match(section, /\[omitted\]/, field);
    assert.doesNotMatch(section, /[\u0000\u200b]/u);
  }
});

test('Wave 50 receipt: malformed persisted blueprint values render safely without coercing objects', () => {
  const {launch} = world();
  const hostileObject = {toString() { assert.fail('must not coerce unvalidated objects'); }};
  for (const triage_blueprint of [[], {}, {summary: hostileObject, hypotheses: hostileObject, checklist: null,
    verify_command: hostileObject, model_label: hostileObject, generated_at: hostileObject},
    {hypotheses: [HOSTILE, null, 42, hostileObject], checklist: [hostileObject, HOSTILE]}]) {
    const html = renderGitBillsLaunchPage({launch: {...launch, triage_blueprint}});
    safePage(html);
    blueprintSection(html);
  }
});

test('Wave 50 receipt: blueprint stays visible after launch activation', () => {
  const {pilot, launch} = world();
  attachLaunchBlueprint(pilot, launch.launch_id, blueprintBody());
  pilot.s.bills[BILL] = {body: {repo: launch.repo, issue_number: launch.issue_number}};
  const live = activateLaunchRequest(pilot, launch.launch_id, {bill_id: BILL});
  const html = renderGitBillsLaunchPage({launch: live, isGitBillsHost: true});
  safePage(html);
  assert.match(html, /View the live GitBill/);
  assert.match(html, /Live means the operator linked a matching minted bill/);
  blueprintSection(html);
  live.triage_blueprint.hypotheses.push('changed activation response');
  live.triage_blueprint.checklist[0] = 'changed activation response';
  assert.deepEqual(getLaunchRequest(pilot, launch.launch_id).triage_blueprint.hypotheses, blueprintBody().hypotheses);
  assert.deepEqual(getLaunchRequest(pilot, launch.launch_id).triage_blueprint.checklist, blueprintBody().checklist);
});

test('Wave 50 navigation: shared footer links use host-aware paths and keep the main nav intact', () => {
  for (const isGitBillsHost of [true, false]) {
    const prefix = isGitBillsHost ? '' : '/gitbills';
    for (const html of [renderGitBillsLaunchPage({isGitBillsHost}), renderGitBillsTopupPage({isGitBillsHost}),
      renderGitBillsAuditPage(null, {isGitBillsHost})]) {
      safePage(html);
      const footer = /<footer class="foot">([\s\S]*?)<\/footer>/.exec(html)?.[1];
      assert.ok(footer);
      assert.ok(footer.includes(`href="${prefix}/demo">Live Combine</a>`));
      assert.ok(footer.includes(`href="${prefix}/probe">API &amp; MCP Probe</a>`));
      const nav = /<nav aria-label="Main">([\s\S]*?)<\/nav>/.exec(html)?.[1];
      assert.ok(nav);
      assert.doesNotMatch(nav, /Live Combine|MCP Probe/);
      assert.deepEqual([...nav.matchAll(/href="([^"]+)"/g)].map(match => match[1]), [
        `${prefix}/launch`, `${prefix}/scan`, `${prefix}/audit`, `${prefix}/topup`, `${prefix}/leaderboard`,
        '/#gb-open-h', '/#gb-counters-h', '/#gb-paths-h', '/verify', 'https://github.com/fitzss/valun-open',
      ]);
    }
  }
});
