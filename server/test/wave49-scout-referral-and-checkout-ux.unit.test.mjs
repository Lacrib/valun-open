// Wave 49: Supplier-Scout viral referral loop (?ref=<handle>) and operator checkout UX.
import {test} from 'node:test';
import assert from 'node:assert/strict';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;

const {parseTopupFormBody, createTopupQuote, GITBILLS_PACKS} = await import('../lib/pilot/gitbills-topup.mjs');
const {parseLaunchFormBody, createLaunchRequest} = await import('../lib/pilot/gitbills-launch.mjs');
const {validScoutRef, renderGitBillsAuditPage, renderGitBillsScanPage, renderGitBillsLaunchPage,
  renderGitBillsTopupPage, renderGitBillsLeaderboardPage} = await import('../lib/pilot/discovery.mjs');

const REF = {repo_issue: 'acme/demo#42', pack: 'micro_2'};
const CHAIN = /Ergo|tERG|nanoERG|test coins/i;
const decode = s => s.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
  .replace(/&#x([\da-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
  .replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
function mockPilot() {
  return {s: {deals: {}, bills: {}}, now: () => 1_765_000_000_000, save() {}};
}
function safeHtml(html) {
  const tags = (html.match(/<[^>]*>/g) ?? []).map(t => t.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i, 'no inline script/style');
  assert.doesNotMatch(html, CHAIN, 'chain-invisible');
}

// ---------- validScoutRef ----------
test('Wave 49 validScoutRef: accepts valid handles and rejects invalid ones', () => {
  assert.equal(validScoutRef('alice-dev'), 'alice-dev');
  assert.equal(validScoutRef('abc'), 'abc');
  assert.equal(validScoutRef('a23'), 'a23');
  assert.equal(validScoutRef('a-b_c'), 'a-b_c');
  assert.equal(validScoutRef('a'.repeat(24)), 'a'.repeat(24));
  for (const bad of [null, undefined, 42, {}, '', 'ab', 'a'.repeat(25), 'Alice', '1abc', '-abc', '_abc',
    'abc def', 'abc\nabc', '<script>evil</script>', 'abc\u0000', 'abc\t', ' abc', 'abc '])
    assert.equal(validScoutRef(bad), null, String(bad));
});

// ---------- parseTopupFormBody with ref ----------
test('Wave 49 topup form: ref accepted, blank ref omitted, duplicate ref rejected', () => {
  const withRef = parseTopupFormBody('pack=starter_20&ref=scout-dev');
  assert.deepEqual(withRef, {pack: 'starter_20', ref: 'scout-dev'});

  const blankRef = parseTopupFormBody('pack=starter_20&ref=+++');
  assert.deepEqual(blankRef, {pack: 'starter_20'});

  const emptyRef = parseTopupFormBody('pack=starter_20&ref=');
  assert.deepEqual(emptyRef, {pack: 'starter_20'});

  const noRef = parseTopupFormBody('pack=starter_20&handle=alice-dev');
  assert.deepEqual(noRef, {pack: 'starter_20', handle: 'alice-dev'});

  assert.throws(() => parseTopupFormBody('pack=starter_20&ref=abc&ref=def'),
    error => error.status === 400, 'duplicate ref');
});

// ---------- createTopupQuote with ref ----------
test('Wave 49 topup quote: valid ref stored as referred_by, missing ref is null', () => {
  const p = mockPilot();
  const withRef = createTopupQuote(p, {pack: 'starter_20', ref: 'scout-dev'});
  assert.equal(withRef.referred_by, 'scout-dev');

  const noRef = createTopupQuote(p, {pack: 'starter_20'});
  assert.equal(noRef.referred_by, null);
});

test('Wave 49 topup quote: invalid ref rejected, self-referral rejected', () => {
  const p = mockPilot();
  for (const ref of ['Alice', 'ab', 'a'.repeat(25), '1abc', '<script>', 'abc def', 'abc\n'])
    assert.throws(() => createTopupQuote(p, {pack: 'micro_2', ref}), error => error.status === 400, String(ref));

  assert.throws(() => createTopupQuote(p, {pack: 'micro_2', handle: 'alice-dev', ref: 'alice-dev'}),
    error => error.status === 400 && error.message.includes('ref cannot match'), 'self-referral');

  const different = createTopupQuote(p, {pack: 'micro_2', handle: 'alice-dev', ref: 'bob-dev'});
  assert.equal(different.referred_by, 'bob-dev');
  assert.equal(different.handle, 'alice-dev');
});

// ---------- parseLaunchFormBody with ref ----------
test('Wave 49 launch form: ref accepted, blank ref omitted, existing deepEqual preserved', () => {
  const withRef = parseLaunchFormBody('repo_issue=acme%2Fdemo%2342&pack=micro_2&ref=scout-dev');
  assert.deepEqual(withRef, {repo_issue: 'acme/demo#42', pack: 'micro_2', ref: 'scout-dev'});

  const blankRef = parseLaunchFormBody('repo_issue=acme%2Fdemo%2342&pack=micro_2&ref=+++');
  assert.deepEqual(blankRef, REF, 'blank ref omitted');

  const emptyRef = parseLaunchFormBody('repo_issue=acme%2Fdemo%2342&pack=micro_2&ref=');
  assert.deepEqual(emptyRef, REF, 'empty ref omitted');

  assert.deepEqual(parseLaunchFormBody('repo_issue=+acme%2Fdemo%2342+&pack=micro_2&deliverable=+++&handle='), REF,
    'backward-compatible: empty deliverable/handle/ref all omitted');

  assert.throws(() => parseLaunchFormBody('repo_issue=acme%2Fdemo%2342&pack=micro_2&ref=x&ref=y'),
    error => error.status === 400, 'duplicate ref');
});

// ---------- createLaunchRequest with ref ----------
test('Wave 49 launch request: valid ref stored, invalid ref rejected, self-referral rejected', () => {
  const p = mockPilot();
  const withRef = createLaunchRequest(p, {...REF, ref: 'scout-dev'});
  assert.equal(withRef.referred_by, 'scout-dev');
  assert.equal(withRef.handle, null);

  const noRef = createLaunchRequest(p, REF);
  assert.equal(noRef.referred_by, null);

  for (const ref of ['Alice', 'ab', 'a'.repeat(25), '1abc', '<script>'])
    assert.throws(() => createLaunchRequest(p, {...REF, ref}), error => error.status === 400);

  assert.throws(() => createLaunchRequest(p, {...REF, handle: 'alice-dev', ref: 'alice-dev'}),
    error => error.status === 400 && error.message.includes('ref cannot match'), 'self-referral');

  const different = createLaunchRequest(p, {...REF, handle: 'alice-dev', ref: 'bob-dev'});
  assert.equal(different.referred_by, 'bob-dev');
  assert.equal(different.handle, 'alice-dev');
});

// ---------- Audit page scout sections ----------
test('Wave 49 audit page: maintainer callout with scout, badge embed with scout attribution', () => {
  const audit = {repo: 'acme/demo', pull_number: 42, title: 'Test PR', verdict: 'clean',
    protocol: 'audit/1', author: 'alice', head_sha: 'a'.repeat(40), diff_sha256: 'b'.repeat(64),
    checked_at: '2026-12-02T22:00:00.000Z', files_changed: 2, lines_added: 10, lines_removed: 5,
    touches_tests: true, claim_marker: {present: false}, pr_url: 'https://github.com/acme/demo/pull/42',
    paths: ['src/a.mjs'], sensitive_paths: [], secret_findings: [], hunk_problems: [],
    deep_audit_npx: 'npx ...', deep_audit_uvx: 'uvx ...'};

  const withScout = renderGitBillsAuditPage(audit, {ref: 'scout-dev', isGitBillsHost: true});
  safeHtml(withScout);
  assert.match(withScout, /class="scout-adopt"/);
  assert.match(withScout, /Maintain acme\/demo/);
  assert.match(withScout, /Block AI-slop PRs/);
  assert.ok(decode(withScout).includes('href="/launch?ref=scout-dev"'));
  assert.ok(decode(withScout).includes('href="/scan?repo=acme%2Fdemo&ref=scout-dev"'));
  assert.match(withScout, /Scout referral active: @scout-dev/);
  assert.match(withScout, /Scout-attributed Markdown/);
  assert.ok(decode(withScout).includes('&ref=scout-dev)'));

  const noScout = renderGitBillsAuditPage(audit, {isGitBillsHost: true});
  safeHtml(noScout);
  assert.match(noScout, /class="scout-adopt"/);
  assert.doesNotMatch(noScout, /Scout referral active/);
  assert.doesNotMatch(noScout, /Scout-attributed Markdown/);

  const noAudit = renderGitBillsAuditPage(null, {ref: 'scout-dev'});
  safeHtml(noAudit);
  assert.doesNotMatch(noAudit, /scout-adopt/);

  const valunHost = renderGitBillsAuditPage(audit, {ref: 'scout-dev', isGitBillsHost: false});
  safeHtml(valunHost);
  assert.ok(decode(valunHost).includes('href="/gitbills/launch?ref=scout-dev"'));
  assert.ok(decode(valunHost).includes('href="/gitbills/scan?repo=acme%2Fdemo&ref=scout-dev"'));
});

// ---------- Scan page scout link ----------
test('Wave 49 scan page: launch link includes ref when scout is valid', () => {
  const scan = {protocol: 'gitbills-repo-scan/1', repo: 'acme/demo', repo_url: 'https://github.com/acme/demo',
    open_bills_count: 0, awarded_bills_count: 0, open_credits_raw: 0, open_credits_display: '0 Credits',
    open_bills: [], badge_path: '/badge/repo/acme/demo.svg', tier: 'ready_to_adopt'};

  const withScout = renderGitBillsScanPage({scan, ref: 'scout-dev', isGitBillsHost: true});
  safeHtml(withScout);
  assert.ok(decode(withScout).includes('href="/launch?ref=scout-dev"'));

  const noScout = renderGitBillsScanPage({scan, isGitBillsHost: true});
  safeHtml(noScout);
  assert.ok(decode(noScout).includes('href="/launch"'));
  assert.doesNotMatch(noScout, /ref=scout-dev/);
});

// ---------- Launch page scout input and receipt ----------
test('Wave 49 launch page: scout ref input, starter_20 selected, checkout-cta class', () => {
  const page = renderGitBillsLaunchPage({ref: 'scout-dev', isGitBillsHost: true});
  safeHtml(page);
  assert.match(page, /id="gb-launch-ref"/);
  assert.match(page, /name="ref"/);
  assert.match(page, /value="scout-dev"/);
  assert.match(page, /placeholder="scout-handle"/);
  assert.match(page, /<option value="starter_20" selected>/);
  assert.match(page, /<option value="micro_2">/);
  assert.match(page, /<option value="maintainer_50">/);
  assert.match(page, /\$0 Self-Issued Maintainer Counter/);
  assert.match(page, /1-Click Sponsored Launch Form/);
});

test('Wave 49 launch receipt: referred_by shown, checkout-cta class on valid HTTPS', () => {
  const launch = {launch_id: 'vl_0123456789abcdef', status: 'requested', bill_id: null, activated_at: null,
    repo: 'acme/demo', issue_number: 42, repo_issue: 'acme/demo#42', issue_url: 'https://github.com/acme/demo/issues/42',
    pack: 'starter_20', credits: 20, price_sats: 10000, price_usd_cents: 1000, floor_reserve_sats: 2000,
    sats_per_credit: 500, floor_reserve_sats_per_credit: 100,
    deliverable: 'Merged pull request passing tests', handle: 'alice-dev', referred_by: 'scout-dev',
    created_at: '2026-12-02T22:00:00.000Z', checkout_url: 'https://checkout.example/pay',
    checkout_mode: 'stripe', disclosure: 'A launch request reserves no funds and publishes no GitBill until confirmed by the operator.'};

  const page = renderGitBillsLaunchPage({launch, isGitBillsHost: true});
  safeHtml(page);
  assert.match(page, /Referred by/);
  assert.match(page, /scout-dev/);
  assert.match(page, /Launch Request Receipt/);
  assert.match(page, /Requested/);
  assert.match(page, /reserves no funds/);
  assert.match(page, /publishes no GitBill/);
  assert.match(page, /class="checkout-cta"/);
  assert.ok(decode(page).includes('Continue to checkout'));

  const noRef = renderGitBillsLaunchPage({launch: {...launch, referred_by: null}});
  safeHtml(noRef);
  assert.doesNotMatch(noRef, /Referred by/);

  const unsafeCheckout = renderGitBillsLaunchPage({launch: {...launch, checkout_url: 'javascript:alert(1)'}});
  safeHtml(unsafeCheckout);
  assert.doesNotMatch(unsafeCheckout, /Continue to checkout/);
});

// ---------- Topup page scout input, receipt, and operator messaging ----------
test('Wave 49 topup page: scout ref input, starter_20 selected, operator messaging', () => {
  const page = renderGitBillsTopupPage({ref: 'scout-dev', isGitBillsHost: true});
  safeHtml(page);
  assert.match(page, /id="gb-ref"/);
  assert.match(page, /name="ref"/);
  assert.match(page, /value="scout-dev"/);
  assert.match(page, /placeholder="scout-handle"/);
  assert.match(page, /<option value="starter_20" selected>/);
  assert.match(page, /<option value="micro_2">/);
  assert.match(page, /<option value="maintainer_50">/);
  assert.match(page, /Hermes, Claude Code, Codex and MCP Operators/);
  assert.match(page, /blind multi-model PR audits/);
  assert.match(page, /differential fuzzing/);
  assert.match(page, /Stripe USD card checkout/);
  assert.match(page, /compute-only service credits/i);
  assert.match(page, /no cash-out right/i);
  assert.match(page, /Impulse Pack/);
  assert.match(page, /Starter Pack/);
  assert.match(page, /Maintainer Pack/);
  assert.match(page, /\$0 to get started/);
  assert.match(page, /does not automatically mint credits/i);
  assert.match(page, /does not automatically fulfill purchases/i);
});

test('Wave 49 topup receipt: referred_by shown, checkout-cta class on valid HTTPS', () => {
  const quote = {quote_id: 'vq_0123456789abcdef', status: 'quoted', fulfillment_deal_id: null, fulfilled_at: null,
    pack: 'starter_20', credits: 20, price_sats: 10000, price_usd_cents: 1000, floor_reserve_sats: 2000,
    sats_per_credit: 500, floor_reserve_sats_per_credit: 100,
    handle: 'alice-dev', referred_by: 'scout-dev', repo_issue: 'acme/demo#42',
    created_at: '2026-12-02T22:00:00.000Z', checkout_url: 'https://checkout.example/pay',
    checkout_mode: 'stripe', disclosure: 'A quote does not issue Credits.'};

  const page = renderGitBillsTopupPage({quote, isGitBillsHost: true});
  safeHtml(page);
  assert.match(page, /Referred by/);
  assert.match(page, /scout-dev/);
  assert.match(page, /Order Quote Receipt/);
  assert.match(page, /class="checkout-cta"/);
  assert.ok(decode(page).includes('Continue to checkout'));

  const noRef = renderGitBillsTopupPage({quote: {...quote, referred_by: null}});
  safeHtml(noRef);
  assert.doesNotMatch(noRef, /Referred by/);

  const unsafeCheckout = renderGitBillsTopupPage({quote: {...quote, checkout_url: 'javascript:alert(1)'}});
  safeHtml(unsafeCheckout);
  assert.doesNotMatch(unsafeCheckout, /Continue to checkout/);
});

// ---------- Leaderboard scout referral section ----------
test('Wave 49 leaderboard: scout referral link section present', () => {
  const board = {protocol: 'gitbills-leaderboard/1', include_operator: false, total: 1,
    excluded_operator_or_scratch: 0, contributors: [{handle: 'alice-dev', who_runs: 'other',
      bounties_awarded: 1, deals_paid: 1, deals_offered: 0, credits_earned_raw: 1000000,
      credits_earned_display: '1 Credit', credits_offered_raw: 0, credits_offered_display: '0 Credits',
      presentments_honored: 0, badge_path: '/badge/contributor/alice-dev.svg'}]};

  for (const [isGitBillsHost, origin, base] of [[true, 'https://gitbills.com', ''], [false, 'https://valun.tech', '/gitbills']]) {
    const html = renderGitBillsLeaderboardPage(board, {isGitBillsHost});
    safeHtml(html);
    assert.match(html, /Supplier-Scout Referral Link/);
    assert.match(html, /id="gb-scout-h"/);
    assert.ok(decode(html).includes(`${origin}${base}/launch?ref=alice-dev`));
    assert.ok(decode(html).includes(`${origin}${base}/audit?pr=OWNER/REPO%23N&ref=alice-dev`));
    assert.match(html, /Scout bonus credits are operator-awarded/);
    assert.match(html, /not cash/);
  }

  const empty = renderGitBillsLeaderboardPage({...board, contributors: []});
  safeHtml(empty);
  assert.match(empty, /Supplier-Scout Referral Link/);
  assert.ok(decode(empty).includes('ref=YOUR-HANDLE'));
});

// ---------- Hostile ref non-reflection ----------
test('Wave 49 hostile ref values never reflected in any page HTML', () => {
  const hostile = '<script>alert("xss")</script>';
  const marker = 'raw-xss-marker';
  const xss = `${hostile}${marker}`;

  const audit = {repo: 'acme/demo', pull_number: 42, title: 'Test', verdict: 'clean',
    protocol: 'audit/1', author: 'a', head_sha: 'a'.repeat(40), diff_sha256: 'b'.repeat(64),
    checked_at: '2026-12-02T22:00:00.000Z', files_changed: 1, lines_added: 1, lines_removed: 0,
    touches_tests: false, claim_marker: {present: false}, pr_url: 'https://github.com/acme/demo/pull/42',
    paths: ['a.mjs'], sensitive_paths: [], secret_findings: [], hunk_problems: [],
    deep_audit_npx: 'npx ...', deep_audit_uvx: 'uvx ...'};

  for (const ref of [xss, 'ABC', '  abc  ', 'abc\ndef', '<img src=x onerror=evil>', '1abc']) {
    const auditPage = renderGitBillsAuditPage(audit, {ref});
    assert.doesNotMatch(auditPage, /raw-xss-marker/);
    assert.equal(validScoutRef(ref), null, `invalid ref "${ref}" returns null`);
    assert.doesNotMatch(auditPage, /Scout referral active/);

    const topupPage = renderGitBillsTopupPage({ref});
    assert.doesNotMatch(topupPage, /raw-xss-marker/);

    const launchPage = renderGitBillsLaunchPage({ref});
    assert.doesNotMatch(launchPage, /raw-xss-marker/);
  }
});

// ---------- Chain invisibility on all pages ----------
test('Wave 49 chain invisibility: zero Ergo/tERG/nanoERG/test coins on every GitBills page', () => {
  const audit = {repo: 'acme/demo', pull_number: 42, title: 'Test', verdict: 'clean',
    protocol: 'audit/1', author: 'a', head_sha: 'a'.repeat(40), diff_sha256: 'b'.repeat(64),
    checked_at: '2026-12-02T22:00:00.000Z', files_changed: 1, lines_added: 1, lines_removed: 0,
    touches_tests: false, claim_marker: {present: false}, pr_url: 'https://github.com/acme/demo/pull/42',
    paths: ['a.mjs'], sensitive_paths: [], secret_findings: [], hunk_problems: [],
    deep_audit_npx: 'npx ...', deep_audit_uvx: 'uvx ...'};

  const scan = {protocol: 'gitbills-repo-scan/1', repo: 'acme/demo', repo_url: 'https://github.com/acme/demo',
    open_bills_count: 0, awarded_bills_count: 0, open_credits_raw: 0, open_credits_display: '0 Credits',
    open_bills: [], badge_path: '/badge/repo/acme/demo.svg', tier: 'ready_to_adopt'};

  const board = {protocol: 'gitbills-leaderboard/1', include_operator: false, total: 1,
    excluded_operator_or_scratch: 0, contributors: [{handle: 'alice-dev', who_runs: 'other',
      bounties_awarded: 0, deals_paid: 0, deals_offered: 0, credits_earned_raw: 0,
      credits_earned_display: '0 Credits', credits_offered_raw: 0, credits_offered_display: '0 Credits',
      presentments_honored: 0, badge_path: '/badge/contributor/alice-dev.svg'}]};

  for (const isGitBillsHost of [true, false]) {
    safeHtml(renderGitBillsAuditPage(audit, {ref: 'scout-dev', isGitBillsHost}));
    safeHtml(renderGitBillsAuditPage(null, {isGitBillsHost}));
    safeHtml(renderGitBillsScanPage({scan, ref: 'scout-dev', isGitBillsHost}));
    safeHtml(renderGitBillsScanPage({error: {code: 'invalid_field'}, isGitBillsHost}));
    safeHtml(renderGitBillsLaunchPage({ref: 'scout-dev', isGitBillsHost}));
    safeHtml(renderGitBillsTopupPage({ref: 'scout-dev', isGitBillsHost}));
    safeHtml(renderGitBillsLeaderboardPage(board, {isGitBillsHost}));
  }
});

// ---------- Ref does not change existing data shape ----------
test('Wave 49 backward compat: quotes and launches without ref have referred_by: null', () => {
  const p = mockPilot();
  const quote = createTopupQuote(p, {pack: 'starter_20', handle: 'alice-dev', repo_issue: 'acme/demo#42'});
  assert.equal(quote.referred_by, null);
  assert.equal(quote.handle, 'alice-dev');
  assert.equal(quote.repo_issue, 'acme/demo#42');

  const launch = createLaunchRequest(p, {repo_issue: 'acme/demo#42', pack: 'micro_2', handle: 'alice-dev'});
  assert.equal(launch.referred_by, null);
  assert.equal(launch.handle, 'alice-dev');
});

test('Wave 49 ref without handle: ref stored even when no handle is present', () => {
  const p = mockPilot();
  const quote = createTopupQuote(p, {pack: 'micro_2', ref: 'scout-dev'});
  assert.equal(quote.referred_by, 'scout-dev');
  assert.equal(quote.handle, null);

  const launch = createLaunchRequest(p, {repo_issue: 'acme/demo#42', pack: 'micro_2', ref: 'scout-dev'});
  assert.equal(launch.referred_by, 'scout-dev');
  assert.equal(launch.handle, null);
});

test('Wave 49 self-referral: only blocked when both ref and handle are present and equal', () => {
  const p = mockPilot();
  assert.doesNotThrow(() => createTopupQuote(p, {pack: 'micro_2', ref: 'alice-dev'}));
  assert.doesNotThrow(() => createTopupQuote(p, {pack: 'micro_2', handle: 'alice-dev'}));
  assert.doesNotThrow(() => createTopupQuote(p, {pack: 'micro_2', handle: 'alice-dev', ref: 'bob-dev'}));
  assert.throws(() => createTopupQuote(p, {pack: 'micro_2', handle: 'alice-dev', ref: 'alice-dev'}),
    error => error.status === 400);

  assert.doesNotThrow(() => createLaunchRequest(p, {...REF, ref: 'alice-dev'}));
  assert.doesNotThrow(() => createLaunchRequest(p, {...REF, handle: 'alice-dev'}));
  assert.throws(() => createLaunchRequest(p, {...REF, handle: 'alice-dev', ref: 'alice-dev'}),
    error => error.status === 400);
});

test('Wave 49 ref regex: 3 to 24 lowercase, starting with letter, allowing digits/hyphens/underscores', () => {
  const p = mockPilot();
  for (const valid of ['abc', 'a-b', 'a_b', 'a23', 'abc-def_ghi', 'z'.repeat(24)])
    assert.equal(createTopupQuote(p, {pack: 'micro_2', ref: valid}).referred_by, valid);
  for (const invalid of ['ab', 'a'.repeat(25), 'ABC', '1ab', '-ab', '_ab', 'a b', 'a.b', 'a@b'])
    assert.throws(() => createTopupQuote(p, {pack: 'micro_2', ref: invalid}), error => error.status === 400, invalid);
});
