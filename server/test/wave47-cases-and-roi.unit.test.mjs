// Pure, offline checks for the GitBills case catalog and conservative ROI model.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {ROI_DEFAULTS, ROI_TIERS, CASES_CSP, CASES_HEADERS, computeMaintainerRoi,
  parseRoiQuery, renderCasesAndRoiPage, serializeCasesAndRoi, buildCasesAndRoiPayload,
  createCasesAndRoiResponse, safeCasesText} from '../lib/pilot/gitbills-cases.mjs';
const DEFAULTS = {monthlyPrs: 40, slopRatioPct: 50, maintainerHourlyUsd: 120,
  reviewMinutesPerPr: 15, monthlyBounties: 1};
const TIERS = [['self_issued_0', 0], ['impulse_1', 100], ['starter_10', 1000],
  ['maintainer_25', 2500], ['team_pro_99', 9900]];
const badField = e => e?.code === 'invalid_field' && e?.status === 400;
const badQuery = e => e?.code === 'invalid_query' && e?.status === 400;
const cleanHtml = html => {
  assert.equal(typeof html, 'string');
  assert.match(html, /<!doctype html>/i);
  const rawTags = (html.match(/<[^>]*>/g) ?? []).join('');
  assert.doesNotMatch(rawTags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(html.replace(/[\n\r\t]/g, ''), /[\p{Cc}\p{Cf}\p{Cs}]/u);
};
const stateIds = catalog => catalog.evidence_states.map(s => typeof s === 'string' ? s : s.id);
test('ROI defaults state the full monthly model explicitly', () => {
  assert.deepEqual(ROI_DEFAULTS, DEFAULTS);
  assert.deepEqual(computeMaintainerRoi().inputs, DEFAULTS);
  assert.deepEqual(computeMaintainerRoi({}).inputs, DEFAULTS);
});
test('ROI tier IDs and prices are fixed integer cents', () => {
  assert.deepEqual(ROI_TIERS.map(t => [t.id, t.price_usd_cents]), TIERS);
  for (const t of ROI_TIERS) assert.ok(Number.isSafeInteger(t.price_usd_cents));
});
test('default ROI values twenty low-quality PRs and five hours at $600', () => {
  const r = computeMaintainerRoi();
  assert.equal(r.low_quality_prs, 20); assert.equal(r.triage_minutes, 300);
  assert.equal(r.triage_savings_cents, 60000); assert.equal(r.recommended_tier, 'impulse_1');
  assert.equal(r.tier_price_cents, 100); assert.equal(r.net_savings_cents, 59900);
});
test('default break-even uses modeled rate and review duration', () => {
  assert.deepEqual(computeMaintainerRoi().break_even, {review_minutes: 0.5,
    low_quality_prs: 1, monthly_prs: 1, months_at_modeled_volume: 1, covered_by_modeled_month: true});
});
test('omitted and undefined fields use defaults', () => {
  assert.deepEqual(computeMaintainerRoi({monthlyPrs: undefined}).inputs, DEFAULTS);
  assert.deepEqual(computeMaintainerRoi(undefined).inputs, DEFAULTS);
});
test('decimal strings normalize to numeric inputs without changing model value', () => {
  const r = computeMaintainerRoi({monthlyPrs: '12', slopRatioPct: '12.50',
    maintainerHourlyUsd: '85.25', reviewMinutesPerPr: '7.50', monthlyBounties: '3'});
  assert.deepEqual(r.inputs, {monthlyPrs: 12, slopRatioPct: 12.5,
    maintainerHourlyUsd: 85.25, reviewMinutesPerPr: 7.5, monthlyBounties: 3});
  assert.equal(r.triage_savings_cents, 1598);
});
test('aggregate half-cent rounds half-up', () => {
  assert.equal(computeMaintainerRoi({monthlyPrs: 1, slopRatioPct: 100,
    reviewMinutesPerPr: 0.3, maintainerHourlyUsd: 1}).triage_savings_cents, 1);
});
test('less than half-cent rounds down', () => {
  assert.equal(computeMaintainerRoi({monthlyPrs: 1, slopRatioPct: 100,
    reviewMinutesPerPr: 0.29, maintainerHourlyUsd: 1}).triage_savings_cents, 0);
});
test('rounding occurs after monthly aggregation rather than per PR', () => {
  assert.equal(computeMaintainerRoi({monthlyPrs: 3, slopRatioPct: 100,
    reviewMinutesPerPr: 0.1, maintainerHourlyUsd: 1}).triage_savings_cents, 1);
});
test('decimal ratios and durations retain exact aggregate cent math', () => {
  const r = computeMaintainerRoi({monthlyPrs: 999, slopRatioPct: 33.33,
    reviewMinutesPerPr: 7.77, maintainerHourlyUsd: 123.45});
  const numerator = 999n * 3333n * 777n * 12345n;
  assert.equal(r.triage_savings_cents, Number((numerator + 30000000n) / 60000000n));
});
test('maximum inputs survive intermediate integer products larger than safe Number range', () => {
  const r = computeMaintainerRoi({monthlyPrs: 1000000, slopRatioPct: 100,
    reviewMinutesPerPr: 1440, maintainerHourlyUsd: 100000, monthlyBounties: 1000000});
  assert.equal(r.triage_savings_cents, 240000000000000);
  assert.equal(r.low_quality_prs, 1000000); assert.equal(r.triage_minutes, 1440000000);
  assert.ok(Number.isSafeInteger(r.net_savings_cents));
});
test('all bounty-count tier boundaries are explicit', () => {
  for (const [monthlyBounties, id, cents] of [[0, 'self_issued_0', 0], [1, 'impulse_1', 100],
    [2, 'starter_10', 1000], [10, 'starter_10', 1000], [11, 'maintainer_25', 2500],
    [25, 'maintainer_25', 2500], [26, 'team_pro_99', 9900], [1000000, 'team_pro_99', 9900]]) {
    const r = computeMaintainerRoi({monthlyBounties});
    assert.equal(r.recommended_tier, id); assert.equal(r.tier_price_cents, cents);
    assert.equal(r.net_savings_cents, r.triage_savings_cents - cents);
  }
});
test('zero volume preserves a possible loss and unreachable monthly break-even', () => {
  const r = computeMaintainerRoi({monthlyPrs: 0});
  assert.equal(r.triage_savings_cents, 0); assert.equal(r.net_savings_cents, -100);
  assert.equal(r.break_even.months_at_modeled_volume, null);
  assert.equal(r.break_even.covered_by_modeled_month, false);
});
test('zero slop prevents monthly PR break-even without dividing by zero', () => {
  const r = computeMaintainerRoi({slopRatioPct: 0});
  assert.equal(r.low_quality_prs, 0); assert.equal(r.triage_savings_cents, 0);
  assert.equal(r.break_even.monthly_prs, null); assert.equal(r.break_even.low_quality_prs, 1);
  assert.equal(r.break_even.months_at_modeled_volume, null);
});
test('zero hourly value cannot repay a paid tier', () => {
  const r = computeMaintainerRoi({maintainerHourlyUsd: 0});
  assert.equal(r.triage_savings_cents, 0);
  for (const key of ['review_minutes', 'low_quality_prs', 'monthly_prs', 'months_at_modeled_volume'])
    assert.equal(r.break_even[key], null, key);
  assert.equal(r.break_even.covered_by_modeled_month, false);
});
test('zero review time cannot create per-PR value', () => {
  const r = computeMaintainerRoi({reviewMinutesPerPr: 0});
  assert.equal(r.triage_minutes, 0); assert.equal(r.break_even.review_minutes, 0.5);
  assert.equal(r.break_even.low_quality_prs, null); assert.equal(r.break_even.monthly_prs, null);
  assert.equal(r.break_even.months_at_modeled_volume, null);
});
test('free self-issued tier breaks even at zero for a zero-value model', () => {
  const r = computeMaintainerRoi({monthlyPrs: 0, slopRatioPct: 0, reviewMinutesPerPr: 0,
    maintainerHourlyUsd: 0, monthlyBounties: 0});
  assert.equal(r.net_savings_cents, 0);
  assert.deepEqual(r.break_even, {review_minutes: 0, low_quality_prs: 0, monthly_prs: 0,
    months_at_modeled_volume: 0, covered_by_modeled_month: true});
});
test('rounded equality does not falsely claim exact break-even coverage', () => {
  const r = computeMaintainerRoi({monthlyPrs: 1, slopRatioPct: 100,
    reviewMinutesPerPr: 59.7, maintainerHourlyUsd: 1});
  assert.equal(r.triage_savings_cents, 100); assert.equal(r.net_savings_cents, 0);
  assert.equal(r.break_even.covered_by_modeled_month, false);
  assert.equal(r.break_even.months_at_modeled_volume, 2); assert.equal(r.break_even.low_quality_prs, 2);
});
test('exact equality covers the tier in one month', () => {
  const r = computeMaintainerRoi({monthlyPrs: 1, slopRatioPct: 100,
    reviewMinutesPerPr: 60, maintainerHourlyUsd: 1});
  assert.equal(r.triage_savings_cents, 100); assert.equal(r.break_even.covered_by_modeled_month, true);
  assert.equal(r.break_even.months_at_modeled_volume, 1); assert.equal(r.break_even.low_quality_prs, 1);
});
test('review-minute threshold rounds upward to hundredths', () => {
  assert.equal(computeMaintainerRoi({maintainerHourlyUsd: 7}).break_even.review_minutes, 8.58);
});
test('monthly PR threshold includes the low-quality proportion', () => {
  const r = computeMaintainerRoi({monthlyPrs: 1, slopRatioPct: 25,
    reviewMinutesPerPr: 60, maintainerHourlyUsd: 1});
  assert.equal(r.break_even.low_quality_prs, 1); assert.equal(r.break_even.monthly_prs, 4);
  assert.equal(r.break_even.months_at_modeled_volume, 4);
});
test('model calculation does not mutate caller input', () => {
  const input = Object.freeze({monthlyPrs: '2', monthlyBounties: 0});
  assert.equal(computeMaintainerRoi(input).inputs.monthlyPrs, 2);
  assert.deepEqual(input, {monthlyPrs: '2', monthlyBounties: 0});
});
test('null and non-object inputs do not silently become defaults', () => {
  for (const value of [null, [], '40', 40, true, new Date()])
    assert.throws(() => computeMaintainerRoi(value), badField);
});
test('unknown keys and prototype-spelling own keys are rejected', () => {
  for (const value of [{prs: 1}, {extra: undefined}, JSON.parse('{"__proto__":{}}'), {constructor: 1}])
    assert.throws(() => computeMaintainerRoi(value), badField);
});
test('null, booleans, objects, and non-finite numbers are not monetary input', () => {
  for (const value of [null, true, false, {}, [], NaN, Infinity, -Infinity])
    assert.throws(() => computeMaintainerRoi({maintainerHourlyUsd: value}), badField);
});
test('decimal syntax rejects signs, padding, exponent notation, hexadecimal, and whitespace', () => {
  for (const value of ['', ' ', '01', '+1', '-0', '-1', '.5', '1.', '1e2', '0x10',
    '1_000', '1,000', ' 1', '1 ', '1\n'])
    assert.throws(() => computeMaintainerRoi({maintainerHourlyUsd: value}), badField, JSON.stringify(value));
});
test('decimal inputs permit at most two fractional digits', () => {
  for (const field of ['slopRatioPct', 'maintainerHourlyUsd', 'reviewMinutesPerPr'])
    for (const value of ['1.001', 1.001, '0.000'])
      assert.throws(() => computeMaintainerRoi({[field]: value}), badField);
});
test('PR and bounty counts must be whole numbers', () => {
  for (const field of ['monthlyPrs', 'monthlyBounties'])
    for (const value of [0.5, '1.5']) assert.throws(() => computeMaintainerRoi({[field]: value}), badField);
});
test('each range rejects negative values and a step above its maximum', () => {
  for (const [field, high] of [['monthlyPrs', 1000001], ['monthlyBounties', 1000001],
    ['slopRatioPct', 100.01], ['maintainerHourlyUsd', 100000.01], ['reviewMinutesPerPr', 1440.01]]) {
    assert.throws(() => computeMaintainerRoi({[field]: -1}), badField);
    assert.throws(() => computeMaintainerRoi({[field]: high}), badField);
  }
});

test('query aliases normalize into complete numeric model inputs', () => {
  assert.deepEqual(parseRoiQuery('prs=12&slop=12.5&rate=85.25&minutes=7.5&bounties=3'), {
    monthlyPrs: 12, slopRatioPct: 12.5, maintainerHourlyUsd: 85.25,
    reviewMinutesPerPr: 7.5, monthlyBounties: 3});
  assert.deepEqual(parseRoiQuery(), DEFAULTS);
  assert.deepEqual(parseRoiQuery(new URLSearchParams()), DEFAULTS);
});
test('URLSearchParams input is parsed without mutation', () => {
  const params = new URLSearchParams('prs=0&bounties=0');
  assert.equal(parseRoiQuery(params).monthlyPrs, 0);
  assert.equal(params.toString(), 'prs=0&bounties=0');
});
test('duplicate query keys are rejected, including percent-encoded aliases', () => {
  for (const q of ['prs=1&prs=2', 'rate=1&rate=1', 'slop=1&%73lop=2'])
    assert.throws(() => parseRoiQuery(q), badQuery);
});
test('unknown query keys cannot set attributes or prototype fields', () => {
  for (const q of ['monthlyPrs=1', 'extra=1', '__proto__=1', 'constructor=1', 'onload=alert(1)'])
    assert.throws(() => parseRoiQuery(q), badQuery);
});
test('malformed, Unicode, empty, and control-bearing query values are invalid', () => {
  for (const q of ['prs=', 'prs=%', 'prs=%FF', 'prs=%00', 'prs=1%0A', 'rate=%EF%BC%91',
    'rate=1%20', 'slop=1e2', 'minutes=%E2%80%AE1', 'bounties=-1'])
    assert.throws(() => parseRoiQuery(q), badQuery);
});
test('unsupported query containers are rejected', () => {
  for (const q of [null, 1, true, {}, ['prs=1']]) assert.throws(() => parseRoiQuery(q), badQuery);
});
test('payload separates the modeled ROI from the evidence catalog', () => {
  const p = buildCasesAndRoiPayload();
  assert.equal(p.protocol, 'gitbills-cases/1'); assert.deepEqual(p.roi.inputs, DEFAULTS);
  assert.equal(p.roi.triage_savings_cents, 60000); assert.deepEqual(p.catalog.case_studies, []);
  assert.deepEqual(stateIds(p.catalog), ['offered', 'awarded', 'paid_in_note', 'redeemed_at_counter']);
});
test('catalog supplies verification sources without inventing paid outcomes', () => {
  const c = buildCasesAndRoiPayload().catalog;
  assert.ok(Array.isArray(c.verification_sources)); assert.ok(c.verification_sources.length > 0);
  assert.deepEqual(c.case_studies, []);
});
test('assumptions identify estimates, non-cash value, and uncertain tier capacity', () => {
  const text = JSON.stringify(computeMaintainerRoi({monthlyBounties: 26}).assumptions);
  assert.match(text, /assum|model|estimat/i); assert.match(text, /cash|revenue|guarantee/i);
  assert.match(text, /team|capacity|availability|illustrative/i);
  assert.doesNotMatch(text, /200\s*credits/i);
});
test('JSON serialization agrees with the object payload', () => {
  const options = {query: 'prs=5&bounties=0'};
  assert.deepEqual(JSON.parse(serializeCasesAndRoi(options)), buildCasesAndRoiPayload(options));
});
test('HTML contains a working GET form without script or inline styles', () => {
  const html = renderCasesAndRoiPage({query: 'prs=12&rate=90'}); cleanHtml(html);
  assert.ok((html.match(/<form\b[^>]*>/gi) ?? []).some(f => /\bmethod=["']get["']/i.test(f)));
  for (const key of ['prs', 'slop', 'rate', 'minutes', 'bounties'])
    assert.match(html, new RegExp('\\bname=["\']' + key + '["\']'));
});
test('CSP denies scripts and framing while allowing same-origin forms and styles', () => {
  for (const directive of ["default-src 'none'", "script-src 'none'", "style-src 'self'",
    "form-action 'self'", "frame-ancestors 'none'"]) assert.ok(CASES_CSP.includes(directive), directive);
  assert.doesNotMatch(CASES_CSP, /unsafe-inline|unsafe-eval|\*/i);
  assert.equal(CASES_HEADERS['Content-Security-Policy'], CASES_CSP);
});
test('HTML response carries a strict CSP and typed body', () => {
  const r = createCasesAndRoiResponse(); assert.equal(r.status, 200);
  assert.match(r.headers['Content-Type'], /^text\/html\b/i);
  assert.equal(r.headers['Content-Security-Policy'], CASES_CSP); cleanHtml(r.body);
});
test('JSON response has a parseable typed body and requested model', () => {
  const r = createCasesAndRoiResponse({format: 'json', query: 'bounties=2'});
  assert.equal(r.status, 200); assert.match(r.headers['Content-Type'], /^application\/json\b/i);
  assert.equal(JSON.parse(r.body).roi.recommended_tier, 'starter_10');
});
test('configuration accepts HTTPS origins and bare GitBills hostnames', () => {
  for (const gitbillsHost of ['gitbills.com', 'https://gitbills.com', 'cases.example.test']) {
    const html = renderCasesAndRoiPage({gitbillsHost, pilotOrigin: 'https://pilot.example.test'});
    cleanHtml(html); assert.match(html, /pilot\.example\.test/);
  }
});
test('origins reject unsafe schemes, credentials, paths, queries, and fragments', () => {
  for (const pilotOrigin of ['http://example.test', 'javascript:alert(1)', 'data:text/html,x',
    '//example.test', 'https://user:pass@example.test', 'https://example.test/path',
    'https://example.test?x=1', 'https://example.test#x'])
    assert.throws(() => renderCasesAndRoiPage({pilotOrigin}), badField);
});
test('origins reject controls and Unicode hidden characters before URL normalization', () => {
  for (const pilotOrigin of ['https://exa\tmple.test', 'https://example.test\n',
    ' https://example.test', 'https://example.test ', 'https://exam\u202Eple.test',
    'https://example.test\uD800', 'https://%65xample.test', 'https://example.test/%2e%2e'])
    assert.throws(() => renderCasesAndRoiPage({pilotOrigin}), badField);
});
test('GitBills hosts reject path injection, credentials, controls, and chain terms', () => {
  for (const gitbillsHost of ['example.test/path', 'user@example.test', '//example.test',
    'example.test?x=1', 'example.test#x', 'example\n.test', 'ergo.example.test', 'nanoerg.example.test'])
    assert.throws(() => renderCasesAndRoiPage({gitbillsHost}), badField);
});
test('HTML query errors never reflect XSS, bidi, or malformed surrogate payloads', () => {
  for (const attack of ['<img src=x onerror=alert(1)>', '" autofocus onfocus=alert(1) x="',
    '</textarea><script>alert(1)</script>', '\u202Eattack', '\uD800attack']) {
    const r = createCasesAndRoiResponse({query: new URLSearchParams({prs: attack})});
    assert.equal(r.status, 400); assert.equal(r.headers['Content-Security-Policy'], CASES_CSP);
    cleanHtml(r.body); assert.equal(r.body.includes(attack), false);
    assert.equal(r.body.includes('alert(1)'), false);
  }
});
test('JSON query errors never echo attacker-controlled values', () => {
  const attack = '</script><img src=x onerror=alert(1)>';
  const r = createCasesAndRoiResponse({format: 'json', query: new URLSearchParams({rate: attack})});
  assert.equal(r.status, 400); assert.doesNotThrow(() => JSON.parse(r.body));
  assert.equal(r.body.includes(attack), false); assert.equal(r.body.includes('alert(1)'), false);
});
test('origin errors never echo injected hostname or markup', () => {
  const attack = 'https://evil.test/\"><img src=x onerror=alert(1)>';
  for (const format of ['html', 'json']) {
    const r = createCasesAndRoiResponse({format, pilotOrigin: attack});
    assert.equal(r.status, 400); assert.equal(r.body.includes(attack), false);
    assert.equal(r.body.includes('evil.test'), false); assert.equal(r.body.includes('alert(1)'), false);
  }
});
test('text sanitizer removes hidden controls and unpaired surrogates', () => {
  const text = safeCasesText('safe\u202Eevil\u2069\u0000\uD800text\uDC00');
  assert.doesNotMatch(text, /[\p{Cc}\p{Cf}\p{Cs}]/u); assert.match(text, /safe/);
});
test('sanitizer truncates by Unicode code point without splitting a valid pair', () => {
  const text = safeCasesText('x'.repeat(999) + '😀suffix');
  assert.ok(Array.from(text).length <= 1000); assert.doesNotMatch(text, /\p{Cs}/u);
});
test('sanitizer removes hidden characters before forbidden-word and secret redaction', () => {
  const secret = 'ghp_' + 'a'.repeat(36);
  const text = safeCasesText('E\u200brgo n\u200banoERG test coins ' + secret);
  assert.doesNotMatch(text, /ergo|nanoerg|test coins|ghp_/i);
});
const fixtureStudy = (state = 'awarded') => ({id: state + '_fixture', contributor: 'human-reviewer',
  repo: 'acme/parser', pull_number: 42, state,
  record_id: ({offered: 'vd_', awarded: 'vb_', paid_in_note: 'vd_', redeemed_at_counter: 'vpr_'})[state] + '0123456789abcdef',
  observed_at: '2026-12-02T12:00:00.000Z', who_runs: 'other', summary: 'Parser change with public evidence'});
test('supplied evidence states remain distinct and explicitly unverified', () => {
  const states = ['offered', 'awarded', 'paid_in_note', 'redeemed_at_counter'];
  const c = buildCasesAndRoiPayload({studies: states.map(fixtureStudy)}).catalog;
  assert.deepEqual(c.case_studies.map(s => s.state), states);
  for (const study of c.case_studies)
    assert.equal(study.evidence_status, 'source_linked_not_independently_verified');
});
test('evidence links are constructed from validated record IDs and origin', () => {
  const json = serializeCasesAndRoi({pilotOrigin: 'https://pilot.example.test',
    studies: ['offered', 'awarded', 'paid_in_note', 'redeemed_at_counter'].map(fixtureStudy)});
  for (const path of ['deals/vd_', 'bills/vb_', 'presentments/vpr_'])
    assert.ok(json.includes('https://pilot.example.test/pilot/v1/' + path + '0123456789abcdef'));
});
test('invalid states, IDs, repositories, dates, and PR numbers cannot enter the catalog', () => {
  for (const patch of [{state: 'cashed_out'}, {record_id: 'vd_0123456789abcdef'},
    {repo: 'acme/../evil'}, {pull_number: 0}, {pull_number: 1.5}, {observed_at: 'yesterday'},
    {contributor: '<script>'}, {who_runs: 'verified_customer'}])
    assert.throws(() => buildCasesAndRoiPayload({studies: [{...fixtureStudy(), ...patch}]}), badField);
});
test('HTML safely escapes supplied summary markup after text sanitation', () => {
  const html = renderCasesAndRoiPage({studies: [{...fixtureStudy(),
    summary: '<script>alert(1)</script> & "text" \u202E\uD800'}]});
  cleanHtml(html); assert.doesNotMatch(html, /<script>|<\/script>/i);
  assert.match(html, /&lt;script&gt;/);
});
test('catalog has a bounded study count', () => {
  assert.throws(() => buildCasesAndRoiPayload({studies: Array.from({length: 51}, (_, i) =>
    ({...fixtureStudy(), id: 'case_' + i}))}), badField);
});
test('catalog and calculator perform no network requests', () => {
  const savedFetch = globalThis.fetch;
  globalThis.fetch = () => assert.fail('catalog and calculator must be local and read-only');
  try { computeMaintainerRoi(); buildCasesAndRoiPayload(); renderCasesAndRoiPage(); serializeCasesAndRoi(); }
  finally { globalThis.fetch = savedFetch; }
});


const forbiddenPublicTerms = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
test('complete default HTML, JSON, and object payloads omit chain terminology', () => {
  for (const output of [renderCasesAndRoiPage(), serializeCasesAndRoi(), JSON.stringify(buildCasesAndRoiPayload())])
    assert.doesNotMatch(output, forbiddenPublicTerms);
});
test('all four evidence states sanitize malicious text in every public representation', () => {
  const summary = 'E\u200brgo nanoERG test coins Bitcoin Lightning crypto wallet gas fees ' +
    'token mainnet testnet satoshis sats blockchain on-chain <unsafe>&text ' +
    'ghp_' + 'z'.repeat(36);
  const studies = ['offered', 'awarded', 'paid_in_note', 'redeemed_at_counter']
    .map(state => ({...fixtureStudy(state), summary}));
  for (const output of [renderCasesAndRoiPage({studies}), serializeCasesAndRoi({studies}),
    JSON.stringify(buildCasesAndRoiPayload({studies}))]) {
    assert.doesNotMatch(output, forbiddenPublicTerms);
    assert.doesNotMatch(output, /ghp_|z{36}|[\p{Cf}\p{Cs}]/u);
  }
});
test('compatibility Unicode and hidden characters cannot split terms or credentials', () => {
  const text = safeCasesText('Ｅｒｇｏ Ｂｉｔｃｏｉｎ gh\u200bp_' + 'a'.repeat(36));
  assert.doesNotMatch(text, forbiddenPublicTerms);
  assert.doesNotMatch(text, /ghp_|a{36}/);
});
test('valid emoji survive text sanitation and the code-point length boundary exactly', () => {
  assert.equal(safeCasesText('Useful 😀 review 🚀'), 'Useful 😀 review 🚀');
  assert.equal(safeCasesText('x'.repeat(999) + '😀suffix'), 'x'.repeat(999) + '😀');
  assert.equal(safeCasesText('😀'.repeat(1001)), '😀'.repeat(1000));
});
test('JSON escapes markup characters and stays losslessly parseable', () => {
  const options = {studies: [{...fixtureStudy(), summary: '<code>&"quoted"</code> 😀'}]};
  const serialized = serializeCasesAndRoi(options);
  assert.doesNotMatch(serialized, /[<>&\u2028\u2029]/u);
  assert.match(serialized, /\\u003c|\\u003e|\\u0026/);
  assert.deepEqual(JSON.parse(serialized), buildCasesAndRoiPayload(options));
});
test('sanitization removes lone surrogates from supplied summaries in HTML and JSON', () => {
  const options = {studies: [{...fixtureStudy(), summary: '\uD800left\uDC00😀right\u202E'}]};
  const summary = JSON.parse(serializeCasesAndRoi(options)).catalog.case_studies[0].summary;
  assert.equal(summary, 'left😀right');
  cleanHtml(renderCasesAndRoiPage(options));
});
test('every structured evidence field rejects trailing newline instead of normalizing it', () => {
  const valid = fixtureStudy();
  for (const field of ['id', 'contributor', 'repo', 'state', 'record_id', 'observed_at', 'who_runs'])
    for (const suffix of ['\n', '\r', '\u2028', '\u2029'])
      assert.throws(() => buildCasesAndRoiPayload({studies: [{...valid, [field]: valid[field] + suffix}]}),
        badField, field + JSON.stringify(suffix));
});
test('evidence structured strings reject embedded bidi and lone surrogate characters', () => {
  const valid = fixtureStudy();
  for (const field of ['id', 'contributor', 'repo', 'record_id'])
    for (const hidden of ['\u202E', '\u2066', '\uD800', '\uDC00'])
      assert.throws(() => buildCasesAndRoiPayload({studies: [{...valid, [field]: valid[field] + hidden}]}),
        badField, field);
});
test('duplicate case IDs do not allow ambiguous catalog records', () => {
  assert.throws(() => buildCasesAndRoiPayload({studies: [fixtureStudy(), fixtureStudy()]}), badField);
});
test('unknown study fields cannot substitute arbitrary evidence URLs', () => {
  for (const field of ['evidence_url', 'contribution_url', 'contributor_url', '__proto__']) {
    const study = {...fixtureStudy()};
    Object.defineProperty(study, field, {value: 'javascript:alert(1)', enumerable: true});
    assert.throws(() => buildCasesAndRoiPayload({studies: [study]}), badField, field);
  }
});
test('study collections reject non-arrays and malformed entries', () => {
  for (const studies of [null, {}, 'records', [null], [[]], new Array(1)])
    assert.throws(() => buildCasesAndRoiPayload({studies}), badField);
});
test('study timestamps reject impossible dates and noncanonical representations', () => {
  for (const observed_at of ['2026-02-30T12:00:00.000Z', '2026-12-02', '2026-12-02T12:00:00Z',
    '2026-12-02T12:00:00.000+00:00', '2026-13-01T12:00:00.000Z', '2026-12-02T25:00:00.000Z'])
    assert.throws(() => buildCasesAndRoiPayload({studies: [{...fixtureStudy(), observed_at}]}), badField);
});
test('operator provenance is explicit and is never relabeled independent adoption', () => {
  for (const who_runs of ['other', 'operator', 'team', 'unknown']) {
    const study = buildCasesAndRoiPayload({studies: [{...fixtureStudy(), who_runs}]}).catalog.case_studies[0];
    assert.equal(study.who_runs, who_runs);
    assert.equal(study.evidence_status, 'source_linked_not_independently_verified');
  }
  for (const who_runs of ['customer', 'independent', 'verified', '', null])
    assert.throws(() => buildCasesAndRoiPayload({studies: [{...fixtureStudy(), who_runs}]}), badField);
});
test('Team Pro carries no invented credits or verified capacity', () => {
  const team = computeMaintainerRoi({monthlyBounties: 26}).tiers.find(tier => tier.id === 'team_pro_99');
  assert.equal(team.credits, null);
  assert.equal(team.modeled_bounties, null);
  assert.match(team.availability, /illustrative|confirm|unverified/);
});
test('modeled savings are monotonic in PR volume, share, review time, and hourly value', () => {
  for (const [field, values] of [
    ['monthlyPrs', [0, 1, 10, 40, 1000, 1000000]],
    ['slopRatioPct', [0, 0.01, 12.5, 50, 100]],
    ['reviewMinutesPerPr', [0, 0.01, 7.77, 15, 1440]],
    ['maintainerHourlyUsd', [0, 0.01, 7, 120, 100000]],
  ]) {
    let previous = -1;
    for (const value of values) {
      const r = computeMaintainerRoi({[field]: value});
      assert.ok(r.triage_savings_cents >= previous, field + '=' + value);
      assert.equal(r.net_savings_cents, r.triage_savings_cents - r.tier_price_cents);
      previous = r.triage_savings_cents;
    }
  }
});
test('bounty budget changes do not invent additional time savings', () => {
  let previousNet = Infinity;
  for (const monthlyBounties of [0, 1, 2, 10, 11, 25, 26, 1000000]) {
    const r = computeMaintainerRoi({monthlyBounties});
    assert.equal(r.triage_savings_cents, 60000);
    assert.equal(r.triage_minutes, 300);
    assert.equal(r.low_quality_prs, 20);
    assert.ok(r.net_savings_cents <= previousNet);
    previousNet = r.net_savings_cents;
  }
});
test('each tier exposes integer cents and net savings computed from the same monthly model', () => {
  for (const inputs of [{}, {monthlyPrs: 0}, {monthlyPrs: 999, slopRatioPct: 33.33,
    reviewMinutesPerPr: 7.77, maintainerHourlyUsd: 123.45}]) {
    const r = computeMaintainerRoi(inputs);
    for (const tier of r.tiers) {
      assert.ok(Number.isSafeInteger(tier.price_usd_cents));
      assert.ok(Number.isSafeInteger(tier.net_savings_cents));
      assert.equal(tier.net_savings_cents, r.triage_savings_cents - tier.price_usd_cents);
    }
  }
});
const assertMinimalCeiling = (numerator, denominator, actual) => {
  if (numerator === 0n) return assert.equal(actual, 0);
  if (denominator === 0n) return assert.equal(actual, null);
  assert.ok(Number.isSafeInteger(actual));
  const threshold = BigInt(actual);
  assert.ok(threshold * denominator >= numerator, 'threshold covers the exact cost');
  assert.ok((threshold - 1n) * denominator < numerator, 'one fewer unit does not cover the exact cost');
};
test('break-even ceilings are sufficient and minimal over a grid of zero, fractional, and large inputs', () => {
  for (const monthlyPrs of [0, 1, 40, 1000000])
    for (const slopRatioPct of [0, 0.01, 33.33, 100])
      for (const reviewMinutesPerPr of [0, 0.01, 7.77, 1440])
        for (const maintainerHourlyUsd of [0, 0.01, 7, 120, 100000]) {
          const r = computeMaintainerRoi({monthlyPrs, slopRatioPct, reviewMinutesPerPr, maintainerHourlyUsd});
          const ratio = BigInt(Math.round(slopRatioPct * 100));
          const minutes = BigInt(Math.round(reviewMinutesPerPr * 100));
          const rate = BigInt(Math.round(maintainerHourlyUsd * 100));
          const monthly = BigInt(monthlyPrs) * ratio * minutes * rate;
          assert.equal(r.triage_savings_cents, Number((monthly + 30000000n) / 60000000n));
          for (const tier of r.tiers) {
            const fee = BigInt(tier.price_usd_cents), b = tier.break_even;
            assertMinimalCeiling(fee * 6000n, rate,
              b.review_minutes === null ? null : Math.round(b.review_minutes * 100));
            assertMinimalCeiling(fee * 60000000n, minutes * rate * 10000n, b.low_quality_prs);
            assertMinimalCeiling(fee * 60000000n, ratio * minutes * rate, b.monthly_prs);
            assertMinimalCeiling(fee * 60000000n, monthly, b.months_at_modeled_volume);
            assert.equal(b.covered_by_modeled_month, monthly >= fee * 60000000n);
          }
        }
});

test('case evidence labels distinguish participant-only deals from public records', () => {
  const studies = ['offered', 'awarded', 'paid_in_note', 'redeemed_at_counter'].map(fixtureStudy);
  const catalog = buildCasesAndRoiPayload({studies}).catalog;
  for (const study of catalog.case_studies) {
    if (['offered', 'paid_in_note'].includes(study.state)) {
      assert.equal(study.evidence_access, 'participant_authorization_required');
      assert.match(study.access_disclosure, /authoriz|participant/i);
      assert.match(study.access_disclosure, /PR|pull request|payout/i);
    } else {
      assert.equal(study.evidence_access, 'public_record');
    }
  }
});
test('escaped summary event-handler text is inert text rather than an HTML attribute', () => {
  const html = renderCasesAndRoiPage({studies: [{...fixtureStudy(),
    summary: '<img src=x onerror=alert(1)> <svg onload=alert(2)>'}]});
  cleanHtml(html);
  assert.doesNotMatch(html, /<img\b|<svg\b/i);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /&lt;svg onload=alert\(2\)&gt;/);
});
