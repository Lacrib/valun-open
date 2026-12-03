// Wave 50: public specification probes, backed only by in-memory pilot fixtures.
// These tests perform no network requests and create no stores, deals, or funds.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {PilotError} from '../lib/pilot/core.mjs';
import {GITBILLS_PACKS} from '../lib/pilot/gitbills-topup.mjs';
import {
  PROBE_PROTOCOL, PROBE_ID_RE, TARGET_KINDS, validatePublicTargetUrl, safeProbeText,
  parseProbeFormBody, createProbeRequest, getProbeRequest, fulfillProbeRequest,
  renderGitBillsProbePage,
} from '../lib/pilot/gitbills-probe.mjs';

const T0 = Date.parse('2026-12-03T12:00:00.000Z');
const DEAL = 'vd_0123456789abcdef', OTHER_DEAL = 'vd_fedcba9876543210';
const BODY = Object.freeze({target_kind: 'openapi_url', target_url: 'https://api.example.com/openapi.json',
  pack: 'starter_20', invariants: 'Invalid input returns a documented error.'});
const ENV_KEYS = ['GITBILLS_STRIPE_MICRO_URL', 'GITBILLS_STRIPE_STARTER_URL',
  'GITBILLS_STRIPE_MAINTAINER_URL', 'GITBILLS_LN_CHECKOUT_URL'];
const CHAIN_WORDS = /nanoerg|terg|ergo|test\s*coins/i;
const SECRETS = ['AKIA' + 'A'.repeat(16), 'ghp_' + 'b'.repeat(36), 'github_pat_' + 'c'.repeat(40),
  'sk-ant-' + 'd'.repeat(30), 'sk-' + 'e'.repeat(30), 'sk-proj-' + 'f'.repeat(30),
  'sk_live_' + 'g'.repeat(24), '-----BEGIN RSA PRIVATE KEY-----private-body-----END RSA PRIVATE KEY-----'];
const INVISIBLES = '\u0000\u0008\u007f\u0085\u00ad\u034f\u061c\u200b\u200d\u2028\u2029\u202e\u2060\u2066\ud800\ufe0f\ufeff';
const code = (expected, status = 400) => error => error instanceof PilotError
  && error.code === expected && error.status === status;
const decode = text => text.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
  .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
  .replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&apos;', "'")
  .replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');

function world(state = {}) {
  const clock = {t: T0}, saves = [];
  const pilot = {s: {deals: {[DEAL]: {}, [OTHER_DEAL]: {}}, ...state}, now: () => clock.t,
    save() { saves.push(this.s.gitbills_probes); }};
  return {pilot, clock, saves};
}

function checkoutEnv(values, fn) {
  const previous = Object.fromEntries(ENV_KEYS.map(key => [key, process.env[key]]));
  try {
    for (const key of ENV_KEYS) {
      if (values[key] === undefined) delete process.env[key];
      else process.env[key] = values[key];
    }
    return fn();
  } finally {
    for (const key of ENV_KEYS) {
      if (previous[key] === undefined) delete process.env[key];
      else process.env[key] = previous[key];
    }
  }
}

function cleanPage(html) {
  assert.equal(typeof html, 'string');
  assert.match(html, /<!doctype html>/i);
  assert.match(html, /GitBills/);
  assert.match(html, /href=["']\/site\.css["']/);
  assert.match(html, /href=["']\/bill\.css["']/);
  assert.match(html, /<meta\b[^>]*http-equiv=["']Content-Security-Policy["'][^>]*script-src 'none'/i);
  assert.doesNotMatch(html, /<script\b|<style\b|<[^>]*\s(?:style|on[a-z]+)\s*=/i);
  assert.doesNotMatch(html, CHAIN_WORDS);
  for (const secret of SECRETS) assert.equal(html.includes(secret), false, 'secret must not reach HTML');
}

function receipt(overrides = {}) {
  return checkoutEnv({}, () => ({...createProbeRequest(world().pilot, BODY), ...overrides}));
}

test('Wave 50 contract: protocol, exact identifier format, and frozen target kind list', () => {
  assert.equal(PROBE_PROTOCOL, 'gitbills-probe/1');
  assert.deepEqual(TARGET_KINDS, ['openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec']);
  assert.equal(Object.isFrozen(TARGET_KINDS), true);
  assert.equal(PROBE_ID_RE.source, '^vpq_[0-9a-f]{16}$');
  assert.equal(PROBE_ID_RE.flags, '');
  assert.ok(PROBE_ID_RE.test('vpq_0123456789abcdef'));
  for (const id of ['vpq_0123456789abcde', 'vpq_0123456789abcdef0', 'vpq_0123456789ABCDEF',
    'vq_0123456789abcdef', 'vpq_0123456789abcdef\n']) assert.equal(PROBE_ID_RE.test(id), false, id);
});

test('Wave 50 public target: trimmed HTTPS DNS URLs are canonicalized', () => {
  for (const [input, expected] of [
    ['https://API.Example.COM:443/v1/../openapi.json?version=2', 'https://api.example.com/openapi.json?version=2'],
    ['https://example.com', 'https://example.com/'],
    ['https://a-b.api.example.technology:8443/mcp?x=1&y=2', 'https://a-b.api.example.technology:8443/mcp?x=1&y=2'],
    ['https://api2.example.co/llms.txt', 'https://api2.example.co/llms.txt'],
  ]) assert.equal(validatePublicTargetUrl(input), expected);
  const exact = 'https://example.com/' + 'a'.repeat(256 - 'https://example.com/'.length);
  assert.equal(validatePublicTargetUrl(exact), exact);
  assert.throws(() => validatePublicTargetUrl(exact + 'a'), code('invalid_field'));
});

test('Wave 50 public target: rejects nonstrings, credentials, fragments, whitespace and markup', () => {
  for (const input of [undefined, null, 1, {}, [], new URL(BODY.target_url), '', '   ',
    'http://example.com/a', 'ftp://example.com/a', '//example.com/a', 'javascript:alert(1)',
    'https://user@example.com/a', 'https://user:pass@example.com/a', 'https://:pass@example.com/a',
    'https://@example.com/a', 'https://:@example.com/a',
    ' https://example.com/a', 'https://example.com/a ', 'https://example.com/a\n',
    'https://example.com\\@evil.example.com/a',
    'https://example.com/a#part', 'https://example.com/a#',
    ...[' ', '\t', '\n', '\r', '\u0000', '\u007f', '"', "'", '<', '>', '`'].map(c => `https://example.com/a${c}b`),
  ]) assert.throws(() => validatePublicTargetUrl(input), code('invalid_field'), String(input));
});

test('Wave 50 public target: rejects raw IP literals and URL-normalized numeric address forms', () => {
  for (const host of ['127.0.0.1', '192.0.2.1', '8.8.8.8', '0.0.0.0', '255.255.255.255',
    '10.0.0.1', '192.168.1.1', '172.16.0.1', '172.31.255.254', '169.254.1.1', '0.1.2.3',
    '[fc00::1]', '[fd00::1]', '[fe80::1]',
    '[::1]', '[2001:db8::1]', '[::ffff:127.0.0.1]', '2130706433', '127.1', '127.0.1',
    '0177.0.0.1', '0x7f000001', '0x7f.0.0.1', '0x08080808', '134744072', '127.0.0.1.',
    '%31%32%37.0.0.1', '\uff11\uff12\uff17\uff0e\uff10\uff0e\uff10\uff0e\uff11'])
    assert.throws(() => validatePublicTargetUrl(`https://${host}/spec`), code('invalid_field'), host);
});

test('Wave 50 public target: requires valid dotted DNS with a 2 to 24 letter TLD', () => {
  for (const host of ['localhost', 'localhost.local', 'api.local', 'api.internal', 'API.INTERNAL',
    'api.local.', 'api.internal.', 'LOCALHOST.',
    'example', '.example.com', 'example..com', '-api.example.com', 'api-.example.com',
    'api_service.example.com', 'a'.repeat(64) + '.example.com', 'example.c', 'example.123',
    'example.c0m', 'example.' + 'a'.repeat(25)])
    assert.throws(() => validatePublicTargetUrl(`https://${host}/spec`), code('invalid_field'), host);
  assert.equal(validatePublicTargetUrl(`https://${'a'.repeat(63)}.example.${'b'.repeat(24)}/`),
    `https://${'a'.repeat(63)}.example.${'b'.repeat(24)}/`);
});

test('Wave 50 safe text: removes invisible controls before redacting secrets and forbidden terms', () => {
  assert.equal(safeProbeText(null), '');
  assert.equal(safeProbeText(undefined), '');
  assert.equal(safeProbeText(42), '42');
  assert.equal(safeProbeText(`left${INVISIBLES}right`), 'leftright');
  for (const secret of SECRETS) {
    const cleaned = safeProbeText(`prefix ${secret} suffix`);
    assert.equal(cleaned.includes(secret), false);
    assert.match(cleaned, /\[REDACTED\]/);
    assert.match(cleaned, /^prefix .* suffix$/);
  }
  assert.equal(safeProbeText('-----BEGIN PRIVATE KEY-----unfinished-key'), '[REDACTED]');
  assert.equal(safeProbeText('gh\u200bp_' + 'b'.repeat(36)), '[REDACTED]');
  const cleaned = safeProbeText('nanoERG tERG Ergo TEST   COINS test\tcoins test\ncoins testcoins E\u200brgo');
  assert.doesNotMatch(cleaned, CHAIN_WORDS);
  assert.doesNotMatch(cleaned, /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u);
});

test('Wave 50 form: accepts only unique named fields, trims values, and omits blank handle/ref', () => {
  const body = parseProbeFormBody(new URLSearchParams({...BODY, target_kind: ' openapi_url ',
    invariants: '  Reject malformed requests.  ', handle: ' alice-dev ', ref: ' scout-50 '}).toString());
  assert.deepEqual(body, {...BODY, invariants: 'Reject malformed requests.', handle: 'alice-dev', ref: 'scout-50'});
  assert.deepEqual(parseProbeFormBody(new URLSearchParams({...BODY, handle: '  ', ref: '\t'}).toString()), BODY);
  assert.deepEqual(parseProbeFormBody('invariants=++'), {invariants: ''});
  for (const key of ['target_kind', 'target_url', 'pack', 'invariants', 'handle', 'ref'])
    assert.throws(() => parseProbeFormBody(`${key}=one&${key}=two`), code('invalid_field'), key);
  for (const key of ['extra', '__proto__', 'constructor', 'target_url[]', 'deal_id'])
    assert.throws(() => parseProbeFormBody(`${key}=untrusted`), code('invalid_field'), key);
  assert.throws(() => parseProbeFormBody('pack=starter_20&%70ack=micro_2'), code('invalid_field'));
});

test('Wave 50 creation: every target kind and pack produces an honest requested receipt', () => checkoutEnv({}, () => {
  const {pilot, saves} = world(), ids = new Set();
  for (const target_kind of TARGET_KINDS) {
    for (const [pack, price] of Object.entries(GITBILLS_PACKS)) {
      const input = {...BODY, target_kind, pack};
      const probe = createProbeRequest(pilot, input);
      assert.match(probe.probe_id, PROBE_ID_RE);
      assert.equal(ids.has(probe.probe_id), false); ids.add(probe.probe_id);
      assert.equal(probe.protocol, PROBE_PROTOCOL);
      assert.equal(probe.status, 'requested');
      assert.equal(probe.target_kind, target_kind);
      assert.equal(probe.target_url, BODY.target_url);
      assert.equal(probe.invariants, BODY.invariants);
      assert.equal(probe.pack, pack);
      for (const [key, value] of Object.entries(price)) assert.equal(probe[key], value, `${pack}.${key}`);
      for (const key of ['handle', 'referred_by', 'checkout_url', 'fulfillment_deal_id', 'triage_summary', 'fulfilled_at'])
        assert.equal(probe[key], null, key);
      assert.equal(probe.created_at, new Date(T0).toISOString());
      assert.equal(probe.checkout_mode, 'earn_or_operator_invoice');
      assert.equal(typeof probe.disclosure, 'string');
      assert.ok(probe.disclosure.trim().length > 0);
      assert.deepEqual(input, {...BODY, target_kind, pack}, 'creation does not mutate its body');
      assert.notEqual(probe, pilot.s.gitbills_probes.at(-1), 'returned receipt is a copy');
      assert.deepEqual(probe, pilot.s.gitbills_probes.at(-1));
    }
  }
  assert.equal(saves.length, TARGET_KINDS.length * Object.keys(GITBILLS_PACKS).length);
  assert.deepEqual(pilot.s.deals, {[DEAL]: {}, [OTHER_DEAL]: {}}, 'requesting creates no deal');
}));

test('Wave 50 creation: canonical target, trimmed sanitized invariants, optional handles and null-prototype bodies', () => checkoutEnv({}, () => {
  const {pilot} = world();
  const body = Object.assign(Object.create(null), {...BODY, target_url: 'https://API.EXAMPLE.COM:443/openapi.json',
    invariants: '  Return \u200bJSON, redact ' + SECRETS[1] + ' and Ergo.  ', handle: 'alice-dev', ref: 'scout_50'});
  const probe = createProbeRequest(pilot, body);
  assert.equal(probe.target_url, BODY.target_url);
  assert.equal(probe.invariants, 'Return JSON, redact [REDACTED] and [omitted].');
  assert.equal(probe.handle, 'alice-dev');
  assert.equal(probe.referred_by, 'scout_50');
  for (const size of [1, 360]) assert.equal(createProbeRequest(pilot, {...BODY, invariants: 'x'.repeat(size)}).invariants.length, size);
  assert.equal(createProbeRequest(pilot, {...BODY, invariants: 'ghp_' + 'x'.repeat(500)}).invariants, '[REDACTED]',
    'invariant length is checked after sanitizing a longer raw secret');
  for (const handle of ['abc', 'a_b', 'a-b', 'a'.repeat(24)])
    assert.equal(createProbeRequest(pilot, {...BODY, handle}).handle, handle);
}));

test('Wave 50 creation: strict body shape and named fields reject before mutating state', () => {
  const {pilot, saves} = world(), previous = pilot.s.gitbills_probes;
  const badBodies = [undefined, null, [], 'body', 42, new Date(), new (class Request {})(),
    Object.create(BODY), {...BODY, unknown: true}, {...BODY, [Symbol('extra')]: true},
    Object.defineProperty({...BODY}, 'hidden_unknown', {value: true}),
    ...Object.keys(BODY).map(key => { const body = {...BODY}; delete body[key]; return body; }),
    ...[null, '', 1, 'OPENAPI_URL', 'unknown', '__proto__'].map(target_kind => ({...BODY, target_kind})),
    ...[null, '', 20, 'starter', '__proto__', 'constructor'].map(pack => ({...BODY, pack})),
    ...[null, 1, '', ' ', 'x'.repeat(361), INVISIBLES].map(invariants => ({...BODY, invariants})),
    ...['handle', 'ref'].flatMap(key => [null, 1, '', 'ab', 'Alice', '1alice', 'alice@example.com',
      'alice space', ' alice', 'alice ', 'alice\n', 'a'.repeat(25)].map(value => ({...BODY, [key]: value}))),
    {...BODY, handle: 'alice', ref: 'alice'},
  ];
  for (const body of badBodies) assert.throws(() => createProbeRequest(pilot, body), code('invalid_field'));
  assert.throws(() => createProbeRequest(pilot, {...BODY, handle: 'alice', ref: 'alice'}), error =>
    code('invalid_field')(error) && error.message === 'ref cannot match your own handle');
  assert.equal(saves.length, 0);
  assert.equal(pilot.s.gitbills_probes, previous);
  assert.equal(Object.hasOwn(pilot.s, 'gitbills_probes'), false);
});

test('Wave 50 creation: malformed public URLs are not persisted or reflected in errors', () => {
  const {pilot, saves} = world();
  const marker = '<script>hostile-input-marker</script>' + SECRETS[1] + ' Ergo';
  for (const target_url of [marker, 'https://127.0.0.1/spec', 'http://example.com/spec']) {
    assert.throws(() => createProbeRequest(pilot, {...BODY, target_url}), error => {
      assert.ok(code('invalid_field')(error));
      assert.equal(error.message.includes(marker), false);
      assert.equal(error.message.includes(SECRETS[1]), false);
      assert.doesNotMatch(error.message, CHAIN_WORDS);
      return true;
    });
  }
  assert.equal(saves.length, 0);
  assert.equal(Object.hasOwn(pilot.s, 'gitbills_probes'), false);
});

test('Wave 50 storage: keeps the latest 500 requests without mutating the previous array', () => checkoutEnv({}, () => {
  const previous = Array.from({length: 500}, (_, i) => ({probe_id: `vpq_${i.toString(16).padStart(16, '0')}`}));
  const {pilot, saves} = world({gitbills_probes: previous});
  const first = createProbeRequest(pilot, BODY), second = createProbeRequest(pilot, BODY);
  assert.equal(pilot.s.gitbills_probes.length, 500);
  assert.equal(pilot.s.gitbills_probes[0].probe_id, 'vpq_0000000000000002');
  assert.deepEqual(pilot.s.gitbills_probes.slice(-2), [first, second]);
  assert.equal(previous.length, 500);
  assert.equal(previous[0].probe_id, 'vpq_0000000000000000');
  assert.equal(saves.length, 2);
}));

test('Wave 50 storage: failed creation restores both prior values and absent property ownership', () => checkoutEnv({}, () => {
  for (const state of [{}, {gitbills_probes: undefined}, {gitbills_probes: null},
    {gitbills_probes: [{probe_id: 'vpq_0123456789abcdef'}]}]) {
    const {pilot} = world(state), had = Object.hasOwn(pilot.s, 'gitbills_probes'), previous = pilot.s.gitbills_probes;
    const failure = new Error('simulated save failure');
    pilot.save = () => { throw failure; };
    assert.throws(() => createProbeRequest(pilot, BODY), error => error === failure);
    assert.equal(pilot.s.gitbills_probes, previous);
    assert.equal(Object.hasOwn(pilot.s, 'gitbills_probes'), had);
  }
}));

test('Wave 50 checkout: every pack expands raw or encoded order placeholders and Stripe wins', () => {
  for (const [pack, key] of [['micro_2', ENV_KEYS[0]], ['starter_20', ENV_KEYS[1]], ['maintainer_50', ENV_KEYS[2]]]) {
    for (const placeholder of ['{ORDER_ID}', '%7BORDER_ID%7D', '%7border_id%7d']) {
      checkoutEnv({[key]: `https://buy.stripe.com/start?client_reference_id=${placeholder}&again=${placeholder}`,
        GITBILLS_LN_CHECKOUT_URL: 'https://pay.example.com/ln/{ORDER_ID}'}, () => {
        const probe = createProbeRequest(world().pilot, {...BODY, pack});
        assert.equal(probe.checkout_mode, 'stripe');
        assert.equal(probe.checkout_url, `https://buy.stripe.com/start?client_reference_id=${probe.probe_id}&again=${probe.probe_id}`);
      });
    }
  }
});

test('Wave 50 checkout: invalid Stripe links fall back to Lightning or a null operator checkout', () => {
  for (const stripe of ['', 'javascript:alert(1)', 'http://pay.example.com/', 'https://user:pass@pay.example.com/',
    'https://@pay.example.com/', 'https://:@pay.example.com/']) {
    checkoutEnv({GITBILLS_STRIPE_STARTER_URL: stripe,
      GITBILLS_LN_CHECKOUT_URL: 'https://pay.example.com/ln/%7BORDER_ID%7D'}, () => {
      const probe = createProbeRequest(world().pilot, BODY);
      assert.equal(probe.checkout_mode, 'lightning');
      assert.equal(probe.checkout_url, `https://pay.example.com/ln/${probe.probe_id}`);
    });
  }
  for (const bad of ['', 'javascript:alert(1)', 'http://pay.example.com/', 'https://user@pay.example.com/',
    'https://@pay.example.com/', 'https://:@pay.example.com/']) {
    checkoutEnv({GITBILLS_STRIPE_STARTER_URL: bad, GITBILLS_LN_CHECKOUT_URL: bad}, () => {
      const probe = createProbeRequest(world().pilot, BODY);
      assert.equal(probe.checkout_mode, 'earn_or_operator_invoice');
      assert.equal(probe.checkout_url, null);
    });
  }
  checkoutEnv({GITBILLS_STRIPE_MAINTAINER_URL: 'https://buy.stripe.com/other-pack'}, () => {
    assert.equal(createProbeRequest(world().pilot, BODY).checkout_url, null, 'pack-specific links do not cross packs');
  });
});

test('Wave 50 lookup: returns a shallow copy and invalid or missing identifiers are 404 errors', () => checkoutEnv({}, () => {
  const {pilot, saves} = world(), created = createProbeRequest(pilot, BODY);
  const found = getProbeRequest(pilot, created.probe_id);
  assert.deepEqual(found, created);
  assert.notEqual(found, pilot.s.gitbills_probes[0]);
  found.invariants = 'changed externally';
  assert.equal(getProbeRequest(pilot, created.probe_id).invariants, BODY.invariants);
  for (const id of [undefined, null, 1, {}, '', created.probe_id + '\n', created.probe_id.toUpperCase(),
    'vpq_0000000000000000', '<script>bad-id</script>'])
    assert.throws(() => getProbeRequest(pilot, id), code('not_found', 404));
  assert.throws(() => getProbeRequest(world().pilot, created.probe_id), code('not_found', 404));
  assert.equal(saves.length, 1, 'reads do not save');
}));

test('Wave 50 fulfillment: binds an existing deal, sanitizes summary, and records the fulfillment time', () => checkoutEnv({}, () => {
  const {pilot, clock, saves} = world(), created = createProbeRequest(pilot, BODY), previous = pilot.s.gitbills_probes;
  clock.t += 60_000;
  const body = {deal_id: DEAL, triage_summary: `  Reject \u200bmissing IDs. ${SECRETS[1]} Ergo test   coins  `};
  const fulfilled = fulfillProbeRequest(pilot, created.probe_id, body);
  assert.equal(fulfilled.status, 'fulfilled');
  assert.equal(fulfilled.fulfillment_deal_id, DEAL);
  assert.equal(fulfilled.fulfilled_at, new Date(clock.t).toISOString());
  assert.equal(fulfilled.created_at, created.created_at);
  assert.equal(fulfilled.triage_summary, 'Reject missing IDs. [REDACTED] [omitted] [omitted]');
  assert.equal(previous[0].status, 'requested', 'earlier array and receipt are untouched');
  assert.notEqual(pilot.s.gitbills_probes, previous);
  assert.notEqual(fulfilled, pilot.s.gitbills_probes[0]);
  assert.deepEqual(getProbeRequest(pilot, created.probe_id), fulfilled);
  assert.equal(saves.length, 2);
}));

test('Wave 50 fulfillment: summary is optional, bounded, and null-prototype bodies are accepted', () => checkoutEnv({}, () => {
  const {pilot} = world();
  const created = createProbeRequest(pilot, BODY);
  const fulfilled = fulfillProbeRequest(pilot, created.probe_id, Object.assign(Object.create(null), {deal_id: DEAL}));
  assert.equal(fulfilled.triage_summary, null);
  for (const size of [1, 2000]) {
    const probe = createProbeRequest(pilot, BODY);
    assert.equal(fulfillProbeRequest(pilot, probe.probe_id, {deal_id: DEAL, triage_summary: 'x'.repeat(size)}).triage_summary.length, size);
  }
  const longSecret = createProbeRequest(pilot, BODY);
  assert.equal(fulfillProbeRequest(pilot, longSecret.probe_id,
    {deal_id: DEAL, triage_summary: 'ghp_' + 'x'.repeat(2100)}).triage_summary, '[REDACTED]',
  'summary length is checked after sanitizing a longer raw secret');
}));

test('Wave 50 fulfillment: strict keys, deal format, and summary validation leave state untouched', () => checkoutEnv({}, () => {
  const {pilot, saves} = world(), created = createProbeRequest(pilot, BODY), previous = pilot.s.gitbills_probes;
  for (const body of [undefined, null, [], 1, new Date(), {}, Object.create({deal_id: DEAL}),
    {deal_id: DEAL, extra: true}, {deal_id: DEAL, [Symbol('extra')]: true},
    Object.defineProperty({deal_id: DEAL}, 'hidden_unknown', {value: true}),
    ...[null, 1, '', 'vd_abc', DEAL.toUpperCase(), DEAL + '\n', 'vb_0123456789abcdef'].map(deal_id => ({deal_id})),
    ...[null, 1, '', ' ', 'x'.repeat(2001), INVISIBLES].map(triage_summary => ({deal_id: DEAL, triage_summary})),
  ]) assert.throws(() => fulfillProbeRequest(pilot, created.probe_id, body), code('invalid_field'));
  assert.equal(pilot.s.gitbills_probes, previous);
  assert.equal(getProbeRequest(pilot, created.probe_id).status, 'requested');
  assert.equal(saves.length, 1);
}));

test('Wave 50 fulfillment: unknown requests and absent or inherited deals are not found', () => checkoutEnv({}, () => {
  const {pilot, saves} = world(), created = createProbeRequest(pilot, BODY);
  for (const id of [null, 1, 'bad', created.probe_id + '\n', 'vpq_0000000000000000'])
    assert.throws(() => fulfillProbeRequest(pilot, id, {deal_id: DEAL}), code('not_found', 404));
  for (const deals of [undefined, null, {}, Object.create({[DEAL]: {}})]) {
    pilot.s.deals = deals;
    assert.throws(() => fulfillProbeRequest(pilot, created.probe_id, {deal_id: DEAL}), code('not_found', 404));
  }
  assert.equal(saves.length, 1);
  assert.equal(getProbeRequest(pilot, created.probe_id).fulfillment_deal_id, null);
}));

test('Wave 50 fulfillment: same-deal replay is idempotent and another existing deal conflicts', () => checkoutEnv({}, () => {
  const {pilot, clock, saves} = world(), created = createProbeRequest(pilot, BODY);
  const fulfilled = fulfillProbeRequest(pilot, created.probe_id, {deal_id: DEAL, triage_summary: 'Reproducer supplied.'});
  const previous = pilot.s.gitbills_probes;
  clock.t += 60_000;
  assert.deepEqual(fulfillProbeRequest(pilot, created.probe_id, {deal_id: DEAL}), fulfilled);
  assert.deepEqual(fulfillProbeRequest(pilot, created.probe_id, {deal_id: DEAL, triage_summary: 'A different summary.'}), fulfilled);
  assert.throws(() => fulfillProbeRequest(pilot, created.probe_id, {deal_id: OTHER_DEAL}), code('already_paid', 409));
  assert.equal(pilot.s.gitbills_probes, previous);
  assert.equal(saves.length, 2);
}));

test('Wave 50 fulfillment: save failure restores the original array and requested receipt', () => checkoutEnv({}, () => {
  const {pilot} = world(), created = createProbeRequest(pilot, BODY), previous = pilot.s.gitbills_probes;
  const failure = new Error('simulated fulfillment failure');
  pilot.save = () => { throw failure; };
  assert.throws(() => fulfillProbeRequest(pilot, created.probe_id, {deal_id: DEAL, triage_summary: 'Reproducer.'}), error => error === failure);
  assert.equal(pilot.s.gitbills_probes, previous);
  assert.deepEqual(getProbeRequest(pilot, created.probe_id), created);
}));

test('Wave 50 page: standalone branded form, clear offer, default Starter pack and deterministic reproducers', () => {
  for (const isGitBillsHost of [false, true]) {
    const html = renderGitBillsProbePage({isGitBillsHost}), plain = decode(html);
    cleanPage(html);
    assert.ok(plain.includes('Closed-Source Ready: Stress-Test Your Public API, MCP Server, or Spec'));
    assert.match(plain, /Starter[^<\n]*\$10[^<\n]*20|Starter[^<\n]*20[^<\n]*\$10/);
    assert.match(plain, /Maintainer[^<\n]*\$25[^<\n]*50|Maintainer[^<\n]*50[^<\n]*\$25/);
    const selection = html.match(/<(?:option|input)\b[^>]*\bvalue=["']starter_20["'][^>]*>/i)?.[0];
    assert.ok(selection, 'Starter pack has a form control');
    assert.match(selection, /\b(?:selected|checked)(?:\s|=|>)/i);
    assert.match(plain, /private code/i);
    assert.match(plain, /no public (?:GitHub )?issue/i);
    assert.match(plain, /valun-auditor/);
    assert.match(plain, /valun==0\.8\.31/);
    assert.match(plain, /deterministic[^.]*curl[^.]*JSON[^.]*reproducers/i);
    for (const field of ['target_kind', 'target_url', 'pack', 'invariants'])
      assert.match(html, new RegExp(`name=["']${field}["']`));
    assert.doesNotMatch(html, /Continue to checkout/);
  }
  assert.equal(renderGitBillsProbePage({}), renderGitBillsProbePage({}), 'default render is deterministic');
});

test('Wave 50 page: a valid receipt links safe checkout and displays its triage summary', () => {
  const probe = receipt({status: 'fulfilled', fulfillment_deal_id: DEAL, triage_summary: 'Boundary case reproduced.',
    fulfilled_at: new Date(T0 + 60_000).toISOString(), checkout_url: 'https://pay.example.com/probe?a=1&b=2'});
  const html = renderGitBillsProbePage({probe}), plain = decode(html);
  cleanPage(html);
  assert.ok(plain.includes(probe.probe_id));
  assert.ok(plain.includes(BODY.target_url));
  assert.ok(plain.includes(BODY.invariants));
  assert.match(html, /<a\b[^>]*class=["'][^"']*\bcheckout-cta\b[^"']*["'][^>]*>\s*Continue to checkout\s*<\/a>/i);
  assert.ok(plain.includes('https://pay.example.com/probe?a=1&b=2'));
  assert.ok(plain.includes('Triage & Reproducer Summary'));
  assert.ok(plain.includes('Boundary case reproduced.'));
});

test('Wave 50 page: malformed receipt IDs cannot render receipt fields or a checkout CTA', () => {
  for (const probe_id of [null, '', 'vpq_abc', 'vpq_0123456789abcdef\n', 'vpq_0123456789ABCDEF',
    '<script>invalid-id-marker</script>']) {
    const html = renderGitBillsProbePage({probe: receipt({probe_id, invariants: 'invalid-receipt-marker',
      checkout_url: 'https://pay.example.com/checkout'})});
    cleanPage(html);
    assert.doesNotMatch(html, /invalid-receipt-marker|invalid-id-marker|Continue to checkout/);
  }
});

test('Wave 50 page: unsafe checkout URLs never produce an active checkout CTA', () => {
  for (const checkout_url of [null, '', 'javascript:alert(1)', 'data:text/html,hello', 'http://pay.example.com/',
    'https://user:pass@pay.example.com/', 'https://user@pay.example.com/',
    'https://@pay.example.com/', 'https://:@pay.example.com/',
    'https://pay.example.com/\" onclick=\"alert(1)', 'https://pay.example.com/<' + 'script>']) {
    const html = renderGitBillsProbePage({probe: receipt({checkout_url})});
    cleanPage(html);
    assert.doesNotMatch(html, /Continue to checkout/);
  }
});

test('Wave 50 page: all public text and URL surfaces escape HTML and redact secrets and chain terms', () => {
  const hostile = '\"><img src=x onerror=alert(1)> hostile-marker ' + SECRETS.join(' ') + ' nanoERG tERG E\u200brgo test   coins';
  const base = receipt();
  for (const field of ['status', 'target_kind', 'target_url', 'pack', 'invariants', 'handle', 'referred_by',
    'disclosure', 'triage_summary', 'created_at', 'fulfilled_at', 'fulfillment_deal_id', 'checkout_mode', 'checkout_url',
    'credits', 'price_usd_cents', 'price_sats', 'floor_reserve_sats']) {
    const html = renderGitBillsProbePage({probe: {...base, [field]: hostile}});
    cleanPage(html);
    assert.doesNotMatch(html, /<img src=x\b/i, field);
    assert.doesNotMatch(html, /private-body|BEGIN RSA PRIVATE KEY/);
  }
  for (const options of [{error: {code: hostile, message: hostile}}, {error: hostile},
    {canonicalUrl: hostile}, {ref: hostile}, {client: hostile}]) {
    const html = renderGitBillsProbePage(options);
    cleanPage(html);
    assert.doesNotMatch(html, /<img src=x\b|private-body|BEGIN RSA PRIVATE KEY/i);
  }
  const escaped = renderGitBillsProbePage({probe: {...base, invariants: '<b>case & "quoted"</b>'}});
  assert.doesNotMatch(escaped, /<b>case/);
  assert.ok(decode(escaped).includes('<b>case & "quoted"</b>'), 'user text stays readable after HTML escaping');
});

test('Wave 50 page: URL-shaped secrets and forbidden terms never leak through href or canonical attributes', () => {
  for (const value of ['https://example.com/Ergo', 'https://example.com/test%20coins',
    'https://example.com/' + SECRETS[1], 'https://example.com/?key=' + SECRETS[0]]) {
    const html = renderGitBillsProbePage({canonicalUrl: value,
      probe: receipt({target_url: value, checkout_url: value})});
    cleanPage(html);
    assert.equal(html.includes(SECRETS[1]), false);
    assert.equal(html.includes(SECRETS[0]), false);
  }
});
