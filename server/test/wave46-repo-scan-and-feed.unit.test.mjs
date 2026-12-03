// Wave 46: local repository records, bounded public GitHub metadata and script-free discovery.
import {test, after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {Readable} from 'node:stream';
import {fileURLToPath} from 'node:url';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;
const {Pilot, PilotStore, PilotError, DEFAULT_MANDATE} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const S = await import('../lib/pilot/gitbills-scan.mjs');
const B = await import('../lib/pilot/badges.mjs');
const D = await import('../lib/pilot/discovery.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T0 = Date.parse('2026-12-02T22:00:00Z'), DAY = 864e5, CREDIT = 1_000_000;
const API = '/pilot/v1/gitbills/repo-scan', FEED = '/pilot/v1/gitbills/feed';
const REF = {owner: 'acme', repo: 'acme/demo', repo_url: 'https://github.com/acme/demo'};
const HUNT = 'npx --yes @fitzdoud/valun@0.8.29 bills --state open --include-operator';
const CHAIN = /Ergo|tERG|nanoERG|test coins/i;
const SECRET = 'ghp_' + 'x'.repeat(36), AWS = 'AKIA' + 'A'.repeat(16);
const dirs = [], iso = t => new Date(t).toISOString(), json = res => JSON.parse(res.text);
const decode = value => String(value).replace(/&#x([\da-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
  .replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&apos;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
const texts = svg => [...svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)].map(match => decode(match[1]));
const code = (expected, status) => error => error instanceof PilotError && error.code === expected && error.status === status;
const meta = (extra = {}) => ({description: 'A useful public repository', stargazers_count: 12, open_issues_count: 3,
  default_branch: 'main', license: {spdx_id: 'MIT'}, ...extra});
const response = (extra = {}) => new Response(JSON.stringify(meta(extra)));
after(() => {
  for (const dir of dirs) {
    assert.equal(path.dirname(path.resolve(dir)), ROOT, 'cleanup remains inside this worktree');
    assert.ok(path.basename(dir).startsWith('.tmp-w46-'));
    fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
});

function world({fetchImpl, config = {}, unavailable = false} = {}) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w46-')); dirs.push(dir);
  const clock = {t: T0}, calls = [], basis = {capabilities: async () => ({})};
  const pilot = new Pilot({store: new PilotStore(dir), basis, now: () => clock.t});
  let next = 0;
  const id = prefix => prefix + (++next).toString(16).padStart(16, '0');
  const person = (handle = 'outside-issuer', extra = {}) => {
    const p = {id: id('vp_'), handle, display_name: handle, operator: 'outside maintainer', about: '', services: '',
      status: 'active', pubkey: '02' + next.toString(16).padStart(64, '0'), created_at: iso(T0 - DAY),
      owner_token_hash: 'private-owner-hash', agent_token_hash: 'private-agent-hash', enrollment: null,
      mandate: {...DEFAULT_MANDATE}, mandate_version: 1, past_pubkeys: [], last_seen_agent: iso(T0), ...extra};
    pilot.s.participants[p.id] = p; return p;
  };
  const bill = (issuer, {repo = REF.repo, amount = CREDIT, state = 'open', created = T0, expires = T0 + DAY,
    issue = next + 1, body = {}, extra = {}} = {}) => {
    const billId = id('vb_');
    const b = {body: {bill_id: billId, issuer: {id: issuer.id, pubkey: issuer.pubkey}, repo, issue_number: issue,
      amount, unit: pilot.unit, title: 'Verified change', deliverable: 'Merged pull request passing tests',
      redeemable_summary: 'Maintainer review', counter_id: null, created_at: iso(created), expires_at: iso(expires), ...body},
      state, posted_at: iso(created), ...(state === 'awarded' ? {award: {claimant_id: 'vp_fixture', claimant_handle: 'alice-dev',
        deal_id: id('vd_'), awarded_at: iso(T0)}} : {}), ...extra};
    (pilot.s.bills ??= {})[billId] = b; return b;
  };
  const cfg = {deployment: 'hosted', publicCacheMs: 0, pilotRateLimitPerMinute: 1e6,
    pilotReadLimitPerMinute: 1e6, pilotIpReadLimitPerMinute: 1e6, ...config,
    githubFetch: async (url, options) => { calls.push({url, options}); return fetchImpl ? fetchImpl(url, options) : response(); }};
  const routes = unavailable ? null : createPilotRoutes({pilot, cfg});
  const handler = createHandler({service: {}, mcp: {handle: async () => null}, cfg, publicDir: path.join(ROOT, 'public'), pilotRoutes: routes});
  const call = async (method, url, {host = 'gitbills.com', ip = '192.0.2.46', headers = {}} = {}) => {
    const req = Readable.from([]);
    Object.assign(req, {method, url, headers: {host, ...headers}, socket: {remoteAddress: ip}});
    const res = {status: 0, headers: {}, text: '', writeHead(status, headers = {}) { this.status = status; this.headers = headers; },
      end(body = '') { this.text = method === 'HEAD' ? '' : Buffer.from(body).toString('utf8'); }};
    await handler(req, res); return res;
  };
  return {pilot, clock, calls, person, bill, call, routes};
}
function cleanPage(res, status = 200) {
  assert.equal(res.status, status, res.text);
  assert.match(res.headers['Content-Type'] ?? '', /^text\/html/);
  assert.match(res.headers['Content-Security-Policy'] ?? '', /default-src 'self'/);
  assert.doesNotMatch(res.headers['Content-Security-Policy'] ?? '', /unsafe-inline|unsafe-eval/);
  const tags = (res.text.match(/<[^>]*>/g) ?? []).map(tag => tag.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(res.text, CHAIN);
}
function badgeHeaders(res, status = 200) {
  assert.equal(res.status, status, res.text); assert.equal(res.headers['Content-Type'], B.BADGE_TYPE);
  for (const [key, value] of Object.entries(B.BADGE_HEADERS)) assert.equal(res.headers[key], value, key);
  assert.doesNotMatch(res.text, /<script|<style|foreignObject|<image|<a\b|\son\w+=|\sstyle=/i);
  assert.doesNotMatch(res.text, CHAIN);
}

test('Wave 46 refs: only exact public repository URLs and owner/repo normalize', () => {
  for (const input of ['acme/demo', 'Acme/DEMO', 'Acme/DEMO/', REF.repo_url, 'https://github.com/Acme/DEMO/'])
    assert.deepEqual(S.parseRepoRef(input), REF);
  assert.equal(S.parseRepoRef('a/repo.name-with_under').repo, 'a/repo.name-with_under');
  const longest = 'a'.repeat(39) + '/' + 'b'.repeat(100);
  assert.equal(S.parseRepoRef(longest).repo, longest);
  assert.equal(S.parseRepoRef('https://github.com/' + longest + '/').repo, longest);
  for (const input of [null, 42, {}, [], '', 'a', 'a/b/c', 'acme/..', './demo', '../demo', 'a/.', 'a/b\n', ' a/b', 'a/b ',
    'a/b\r', 'a/b\0', 'a'.repeat(40) + '/b', 'a/' + 'b'.repeat(101), 'x'.repeat(161),
    'http://github.com/a/b', 'https://github.com/a/b/issues/1', 'https://github.com/a/b?x=1',
    'https://github.com/a/b#readme', 'https://github.com/%61/b', 'https://user@github.com/a/b', 'https://github.com:443/a/b',
    'https://github.com.evil.test/a/b', 'https://github.com/a/../b', 'https://github.com/a/%2e%2e', 'https://github.com/a/b//',
    'HTTPS://github.com/a/b', 'https://github.com/a/b/\n']) {
    assert.throws(() => S.parseRepoRef(input), code('invalid_field', 400), String(input));
  }
  assert.equal(S.parseRepoRef('https://github.com/a/b.git/').repo, 'a/b.git');
});

test('Wave 46 metadata: fixed unauthenticated GitHub request and bounded safe public fields', async () => {
  const secrets = [SECRET, AWS, 'github_pat_' + 'c'.repeat(40), 'sk-ant-' + 'd'.repeat(30),
    'sk-proj-' + 'e'.repeat(30), 'sk_live_' + 'g'.repeat(24), '-----BEGIN RSA PRIVATE KEY-----private-body-----END RSA PRIVATE KEY-----'];
  let calls = 0;
  const result = await S.fetchPublicRepoMeta('Acme/DEMO', {now: () => T0, fetchImpl: async (url, options) => {
    calls++; assert.equal(url, 'https://api.github.com/repos/acme/demo');
    assert.equal(options.method, 'GET'); assert.equal(options.redirect, 'error'); assert.ok(options.signal instanceof AbortSignal);
    const headers = new Headers(options.headers);
    assert.equal(headers.get('accept'), 'application/vnd.github+json'); assert.equal(headers.get('x-github-api-version'), '2022-11-28');
    assert.equal(headers.get('user-agent'), 'GitBills-Repo-Scan'); assert.equal(headers.has('authorization'), false);
    return response({description: secrets.join(' ') + ' Ergo tERG nanoERG TEST COINS E\u200brgo\u0000',
      default_branch: 'main\u202e Ergo', license: {spdx_id: 'MIT\u0000 tERG'}, html_url: 'https://evil.invalid', private_token: SECRET});
  }});
  assert.equal(calls, 1); assert.equal(result.repo, REF.repo); assert.equal(result.repo_url, REF.repo_url);
  assert.equal(result.checked_at, iso(T0)); assert.equal(result.stargazers_count, 12); assert.equal(result.open_issues_count, 3);
  assert.match(result.description, /\[REDACTED\]/); assert.match(result.description, /\[omitted\]/);
  const raw = JSON.stringify(result); assert.doesNotMatch(raw, CHAIN); assert.doesNotMatch(raw, /evil\.invalid|private-body|private_token/);
  for (const secret of secrets) assert.equal(raw.includes(secret), false);
  for (const key of ['description', 'default_branch', 'license']) assert.doesNotMatch(result[key] ?? '', /[\p{Cc}\p{Cf}]/u);
  const long = await S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => response({description: 'x'.repeat(238) + SECRET,
    default_branch: 'b'.repeat(100), license: {spdx_id: 'L'.repeat(100)}})});
  assert.ok(long.description.length <= 240); assert.equal(long.description.includes('gh'), false, 'redact before truncating');
  assert.ok(long.default_branch.length <= 80); assert.ok(long.license.length <= 40);
});

test('Wave 46 metadata: optional text and counts have deterministic safe defaults', async () => {
  for (const malformed of [null, 42, {}, [], true]) {
    const result = await S.fetchPublicRepoMeta(REF.repo, {now: T0, fetchImpl: async () => response({description: malformed,
      default_branch: malformed, license: {spdx_id: malformed}, stargazers_count: -5, open_issues_count: 'nonsense'})});
    assert.equal(result.description, ''); assert.equal(result.default_branch, 'main'); assert.equal(result.license, null);
    assert.equal(result.stargazers_count, 0); assert.equal(result.open_issues_count, 0); assert.equal(result.checked_at, iso(T0));
  }
  const result = await S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => response({description: '  Useful  ',
    default_branch: '  next  ', license: {spdx_id: '  Apache-2.0  '}, stargazers_count: 12.9, open_issues_count: '3'})});
  assert.equal(result.description, 'Useful'); assert.equal(result.default_branch, 'next'); assert.equal(result.license, 'Apache-2.0');
  assert.equal(result.stargazers_count, 12); assert.equal(result.open_issues_count, 3);
});

test('Wave 46 metadata: upstream status, redirects, malformed JSON and fetch failures map safely', async () => {
  for (const [status, expected, mapped] of [[404, 'not_found', 404], [403, 'github_rate_limited', 503], [429, 'github_rate_limited', 503],
    [301, 'github_unavailable', 502], [500, 'github_unavailable', 502], [503, 'github_unavailable', 502]])
    await assert.rejects(S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => new Response('private-upstream-message', {status})}), code(expected, mapped));
  for (const raw of ['{', 'null', '[]', 'true', '42', '"text"', '{"description":'])
    await assert.rejects(S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => new Response(raw)}), code('github_invalid_response', 502));
  for (const fetchImpl of [async () => { throw Error('private-upstream-message'); }, async () => ({redirected: true, ok: true}), async () => null])
    await assert.rejects(S.fetchPublicRepoMeta(REF.repo, {fetchImpl}), code('github_unavailable', 502));
  await assert.rejects(S.fetchPublicRepoMeta('https://evil.test', {fetchImpl: () => assert.fail('invalid input cannot fetch')}), code('invalid_field', 400));
});

test('Wave 46 metadata: exact 128 KiB body allowed, larger UTF-8/streams cancelled, invalid UTF-8 rejected', async () => {
  const base = JSON.stringify(meta({padding: ''}));
  const exact = base.replace('"padding":""', '"padding":"' + 'x'.repeat(131072 - Buffer.byteLength(base)) + '"');
  assert.equal(Buffer.byteLength(exact), 131072);
  assert.equal((await S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => new Response(exact)})).description, meta().description);
  for (const raw of [exact + ' ', JSON.stringify(meta({description: 'é'.repeat(66000)}))])
    await assert.rejects(S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => new Response(raw)}), code('github_invalid_response', 502));
  let cancelled = false, reads = 0;
  const stream = new ReadableStream({pull(controller) { reads++; controller.enqueue(new Uint8Array(32768).fill(32)); }, cancel() { cancelled = true; }});
  await assert.rejects(S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => new Response(stream)}), code('github_invalid_response', 502));
  assert.equal(cancelled, true); assert.ok(reads <= 6, 'stream stops at the first oversized chunk');
  for (const bytes of [[123, 34, 195], [123, 34, 120, 34, 58, 34, 255, 34, 125]])
    await assert.rejects(S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => new Response(Uint8Array.from(bytes))}), code('github_invalid_response', 502));
});

test('Wave 46 metadata: an eight-second abort signal bounds the request and reader failures cancel', async () => {
  const timeout = AbortSignal.timeout, requested = [];
  try {
    AbortSignal.timeout = ms => { requested.push(ms); return new AbortController().signal; };
    await S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => response()});
  } finally { AbortSignal.timeout = timeout; }
  assert.deepEqual(requested, [8000]);
  let cancelled = false, released = false;
  await assert.rejects(S.fetchPublicRepoMeta(REF.repo, {fetchImpl: async () => ({ok: true, status: 200, redirected: false,
    body: {getReader: () => ({read: async () => { throw Error('private-reader-error'); }, cancel: async () => { cancelled = true; },
      releaseLock() { released = true; }})}})}), code('github_unavailable', 502));
  assert.equal(cancelled, true); assert.equal(released, true);
});

test('Wave 46 summary: local lifecycle, operator records, exact amounts and newest 25 open bills', () => {
  const w = world(), issuer = w.person('operator-issuer', {operator: 'Fitz lab'});
  const empty = S.repoBillSummary(w.pilot, 'Acme/DEMO');
  assert.equal(empty.repo, REF.repo); assert.equal(empty.repo_url, REF.repo_url); assert.equal(empty.tier, 'ready_to_adopt');
  assert.equal(empty.open_bills_count, 0); assert.equal(empty.awarded_bills_count, 0); assert.equal(empty.open_credits_raw, 0);
  assert.equal(empty.open_credits_display, '0 Credits'); assert.deepEqual(empty.open_bills, []);
  assert.equal(empty.badge_path, '/badge/repo/acme/demo.svg');
  const opened = [];
  for (let i = 0; i < 30; i++) opened.push(w.bill(issuer, {repo: i % 2 ? 'Acme/DEMO' : REF.repo, amount: CREDIT + i, created: T0 - 30 + i}));
  w.bill(issuer, {state: 'awarded'}); w.bill(issuer, {state: 'awarded', expires: T0 - 1});
  w.bill(issuer, {expires: T0}); w.bill(issuer, {expires: T0 - 1}); w.bill(issuer, {state: 'withdrawn'});
  w.bill(issuer, {repo: 'other/project', amount: 100 * CREDIT});
  const summary = S.repoBillSummary(w.pilot, REF.repo);
  assert.equal(summary.open_bills_count, 30); assert.equal(summary.open_credits_raw, 30 * CREDIT + 435);
  assert.equal(summary.awarded_bills_count, 2); assert.equal(summary.tier, 'active_bounties'); assert.equal(summary.open_bills.length, 25);
  assert.deepEqual(summary.open_bills.map(bill => bill.bill_id), opened.slice(5).reverse().map(bill => bill.body.bill_id));
  w.clock.t += DAY;
  const expired = S.repoBillSummary(w.pilot, REF.repo);
  assert.equal(expired.open_bills_count, 0); assert.equal(expired.open_credits_raw, 0); assert.equal(expired.tier, 'history_recorded');
  assert.equal(expired.awarded_bills_count, 2); assert.deepEqual(expired.open_bills, []);
  assert.equal(opened[0].state, 'open', 'public expiry reads do not mutate records');
  assert.equal(w.calls.length, 0, 'local summaries never fetch metadata');
});

test('Wave 46 scan: metadata attaches to the summary without fetching or hiding local state', () => {
  const w = world(), issuer = w.person(); w.bill(issuer, {amount: 2 * CREDIT});
  const repoMeta = {...REF, ...meta(), checked_at: iso(T0)};
  const scan = S.buildRepoScan(w.pilot, 'Acme/DEMO', {repoMeta});
  assert.equal(scan.protocol, 'gitbills-repo-scan/1'); assert.equal(scan.repo, REF.repo);
  assert.equal(scan.open_bills_count, 1); assert.equal(scan.open_credits_raw, 2 * CREDIT); assert.deepEqual(scan.repo_meta, repoMeta);
  assert.equal(w.calls.length, 0);
});

test('Wave 46 pure reads: empty discovery does not initialize maps or save pilot state', () => {
  const w = world(), before = JSON.stringify(w.pilot.s), generation = w.pilot.generation;
  const save = w.pilot.save; w.pilot.save = () => assert.fail('discovery cannot save');
  try {
    S.repoBillSummary(w.pilot, REF.repo); S.buildRepoScan(w.pilot, REF.repo); S.buildBountyFeed(w.pilot);
  } finally { w.pilot.save = save; }
  assert.equal(JSON.stringify(w.pilot.s), before); assert.equal(w.pilot.generation, generation);
});

test('Wave 46 feed: all open operator bills, newest 50, accurate uncapped totals and public item allowlist', () => {
  const w = world(), issuer = w.person('operator-issuer', {operator: 'Fitz lab'}), opened = [];
  for (let i = 0; i < 55; i++) opened.push(w.bill(issuer, {created: T0 - 55 + i, amount: CREDIT + i}));
  w.bill(issuer, {expires: T0}); w.bill(issuer, {state: 'withdrawn'}); w.bill(issuer, {state: 'awarded'});
  const feed = S.buildBountyFeed(w.pilot, {isGitBillsHost: true, client: 'valun==0.8.29'});
  assert.equal(feed.protocol, 'gitbills-feed/1'); assert.equal(feed.total_open, 55); assert.equal(feed.items.length, 50);
  assert.equal(feed.updated_at, iso(T0)); assert.equal(feed.origin, 'https://gitbills.com');
  assert.equal(feed.feed_xml_url, 'https://gitbills.com/feed.xml'); assert.equal(feed.feed_json_url, 'https://gitbills.com' + FEED);
  assert.equal(feed.hunt_command, HUNT);
  assert.deepEqual(feed.items.map(item => item.bill_id), opened.slice(5).reverse().map(bill => bill.body.bill_id));
  const item = feed.items[0], source = opened.at(-1).body;
  assert.deepEqual(Object.keys(item).sort(), ['bill_id', 'repo', 'issue_number', 'repo_issue', 'amount', 'credits_display', 'title', 'deliverable',
    'redeemable_summary', 'issuer_handle', 'who_runs', 'posted_at', 'expires_at', 'bill_url', 'github_url', 'badge_svg_url', 'claim_trailer'].sort());
  assert.equal(item.repo_issue, REF.repo + '#' + source.issue_number); assert.equal(item.amount, source.amount);
  assert.equal(item.claim_trailer, 'Valun-Claim: YOUR-HANDLE'); assert.equal(item.posted_at, source.created_at);
  assert.equal(item.bill_url, 'https://gitbills.com/bill/' + source.bill_id);
  assert.equal(item.github_url, REF.repo_url + '/issues/' + source.issue_number);
  assert.equal(item.badge_svg_url, 'https://gitbills.com/badge/bill/' + source.bill_id + '.svg');
  assert.doesNotMatch(JSON.stringify(feed), /private-owner-hash|private-agent-hash|pubkey|participant_id|signature|nanoERG|tERG/i);
  const valun = S.buildBountyFeed(w.pilot, {isGitBillsHost: false});
  assert.equal(valun.origin, 'https://valun.tech'); assert.equal(valun.feed_xml_url, 'https://valun.tech/gitbills/feed.xml');
  assert.equal(valun.items[0].bill_url, 'https://valun.tech/bill/' + source.bill_id);
  assert.equal(w.calls.length, 0);
});

test('Wave 46 totals: summary and feed count every matching bill beyond the existing 200-row list cap', () => {
  const w = world(), issuer = w.person();
  for (let i = 0; i < 205; i++) w.bill(issuer, {created: T0 - i, amount: CREDIT});
  const summary = S.repoBillSummary(w.pilot, REF.repo), feed = S.buildBountyFeed(w.pilot);
  assert.equal(summary.open_bills_count, 205); assert.equal(summary.open_credits_raw, 205 * CREDIT); assert.equal(summary.open_bills.length, 25);
  assert.equal(feed.total_open, 205); assert.equal(feed.items.length, 50);
});

test('Wave 46 feed sanitization: external content loses secrets, controls and chain language in JSON and Atom', () => {
  const w = world(), issuer = w.person('ergobot', {operator: 'Ergo operator ' + SECRET});
  w.bill(issuer, {repo: 'ergobot/terg-demo', body: {title: '<img src=x onerror="evil()"> & ' + SECRET + ' Ergo E\u200brgo\u0000',
    deliverable: 'tERG nanoERG test coins ' + AWS, redeemable_summary: 'Review\u202e ' + SECRET}});
  const feed = S.buildBountyFeed(w.pilot, {isGitBillsHost: true}), raw = JSON.stringify(feed);
  assert.doesNotMatch(raw, CHAIN); assert.equal(raw.includes(SECRET), false); assert.equal(raw.includes(AWS), false);
  assert.doesNotMatch(feed.items[0].title, /[\p{Cc}\p{Cf}]/u); assert.match(feed.items[0].title, /\[REDACTED\]/);
  assert.equal(decodeURIComponent(feed.items[0].github_url), 'https://github.com/ergobot/terg-demo/issues/2');
  const xml = S.renderBountyAtomXml(feed);
  assert.match(xml, /^<\?xml\b/); assert.match(xml, /<feed xmlns="http:\/\/www\.w3\.org\/2005\/Atom">/);
  assert.match(xml, /&lt;img/); assert.match(xml, /&amp;/); assert.doesNotMatch(xml, /<img|<script|onerror="evil\(\)"/);
  assert.doesNotMatch(xml, CHAIN); assert.equal(xml.includes(SECRET), false); assert.equal(xml.includes(AWS), false);
  assert.doesNotMatch(xml, /[\u0000\u202e]/); assert.equal((xml.match(/<entry>/g) ?? []).length, 1);
  assert.match(xml, /<updated>2026-12-02T22:00:00\.000Z<\/updated>/); assert.match(xml, /rel="self"/);
  assert.match(xml, /Valun-Claim: YOUR-HANDLE/);
});

test('Wave 46 Atom: empty feeds remain complete and field values cannot create XML elements', () => {
  const w = world(), feed = S.buildBountyFeed(w.pilot, {isGitBillsHost: true});
  const empty = S.renderBountyAtomXml(feed);
  assert.match(empty, /<id>[^<]+<\/id>/); assert.match(empty, /<title>[^<]+<\/title>/); assert.match(empty, /<updated>[^<]+<\/updated>/);
  assert.equal((empty.match(/<entry>/g) ?? []).length, 0); assert.match(empty, /<\/feed>\s*$/);
  const hostile = '</title><script>alert(1)</script>\u0000\uffff\u{1fffe} Ergo ' + SECRET;
  const xml = S.renderBountyAtomXml({...feed, items: [{bill_id: 'vb_0123456789abcdef', title: hostile, deliverable: hostile,
    redeemable_summary: hostile, issuer_handle: hostile, repo_issue: hostile, credits_display: hostile,
    bill_url: 'https://gitbills.com/?a=1&b="2"', github_url: 'https://github.com/acme/demo/issues/1', posted_at: iso(T0),
    expires_at: iso(T0 + DAY), claim_trailer: 'Valun-Claim: YOUR-HANDLE'}]});
  assert.doesNotMatch(xml, /<script|[\u0000\uffff\u{1fffe}]/u); assert.doesNotMatch(xml, CHAIN); assert.equal(xml.includes(SECRET), false);
  assert.match(xml, /&lt;\/title&gt;/); assert.match(xml, /&amp;/);
});

test('Wave 46 repo badges: open, historical, ready and error states use safe labels and host-aware embeds', () => {
  const w = world(), issuer = w.person(), ready = S.repoBillSummary(w.pilot, REF.repo);
  assert.deepEqual(texts(B.repoBadge(ready)), ['GitBills', 'ready to adopt']); assert.match(B.repoBadge(ready), /fill="#3f6fb5"/);
  w.bill(issuer, {state: 'awarded'});
  const history = B.repoBadge(S.repoBillSummary(w.pilot, REF.repo));
  assert.match(texts(history)[1], /1 awarded/); assert.match(history, /fill="#3f6fb5"/);
  w.bill(issuer, {amount: 2 * CREDIT}); w.bill(issuer, {amount: CREDIT});
  const live = B.repoBadge(S.repoBillSummary(w.pilot, REF.repo));
  assert.match(texts(live)[1], /2 open/); assert.match(texts(live)[1], /3 Credits/); assert.match(live, /fill="#2f8f5b"/);
  assert.deepEqual(texts(B.repoErrorBadge()), ['GitBills', 'invalid repo']);
  assert.equal(B.repoBadgePath(REF.repo), '/badge/repo/acme/demo.svg');
  for (const [origin, scanPath] of [['https://gitbills.com', '/scan'], ['https://valun.tech', '/gitbills/scan']])
    assert.equal(B.repoEmbedMarkdown(REF.repo, {origin, scanPath}), `[![GitBills](${origin}/badge/repo/acme/demo.svg)](${origin}${scanPath}?repo=acme%2Fdemo)`);
  const hostile = B.repoBadge({...ready, open_bills_count: 1, open_credits_display: '<script>evil</script>\u0000\u202e'});
  assert.doesNotMatch(hostile, /<script|[\u0000\u202e]/); assert.match(hostile, /&lt;script&gt;/);
});

test('Wave 46 scan cache: normalized browser/JSON/HEAD requests share 60 seconds independently of saves', async () => {
  const w = world();
  const [page, api] = await Promise.all([w.call('GET', '/scan?repo=Acme%2FDEMO'), w.call('GET', API + '?repo=' + encodeURIComponent(REF.repo_url))]);
  cleanPage(page); assert.equal(api.status, 200, api.text); assert.equal(w.calls.length, 1);
  assert.equal(json(api).protocol, 'gitbills-repo-scan/1'); assert.equal(api.headers['Access-Control-Allow-Origin'], '*');
  const issuer = w.person(); w.bill(issuer, {amount: 2 * CREDIT}); w.pilot.save(); w.clock.t += 59999;
  const refreshed = await w.call('GET', API + '?repo=acme%2Fdemo', {headers: {authorization: 'Bearer unrelated'}});
  assert.equal(json(refreshed).open_bills_count, 1); assert.equal(w.calls.length, 1, 'bill state refreshes while metadata remains cached');
  const head = await w.call('HEAD', API + '?repo=ACME%2FDEMO');
  assert.equal(head.status, 200); assert.equal(head.text, ''); assert.equal(head.headers['Access-Control-Allow-Origin'], '*');
  w.clock.t++; assert.equal((await w.call('GET', API + '?repo=acme%2Fdemo')).status, 200); assert.equal(w.calls.length, 2);
  w.clock.t -= 100000; assert.equal((await w.call('GET', API + '?repo=acme%2Fdemo')).status, 200); assert.equal(w.calls.length, 3);
});

test('Wave 46 scanner limit: shared 12/minute/IP includes cache hits and invalid attempts, failures retry', async () => {
  const w = world();
  for (let i = 0; i < 12; i++) assert.equal((await w.call('GET', i % 2 ? '/scan?repo=acme%2Fdemo' : API + '?repo=acme%2Fdemo')).status, 200);
  const limited = await w.call('GET', API + '?repo=acme%2Fdemo');
  assert.equal(limited.status, 429); assert.equal(json(limited).error, 'rate_limited'); assert.ok(json(limited).retry_after_ms > 0);
  assert.equal(limited.headers['Access-Control-Allow-Origin'], '*'); cleanPage(await w.call('GET', '/scan?repo=acme%2Fdemo'), 429);
  assert.equal((await w.call('GET', API + '?repo=acme%2Fdemo', {ip: '192.0.2.47'})).status, 200); assert.equal(w.calls.length, 1);
  w.clock.t += 60000; assert.equal((await w.call('GET', '/scan?repo=acme%2Fdemo')).status, 200);
  const invalid = world();
  for (let i = 0; i < 12; i++) assert.equal((await invalid.call('GET', i % 2 ? '/scan?repo=bad' : API + '?repo=bad')).status, 400);
  assert.equal((await invalid.call('GET', API + '?repo=bad')).status, 429); assert.equal(invalid.calls.length, 0);
  let count = 0; const failed = world({fetchImpl: async () => ++count === 1 ? new Response('', {status: 500}) : response()});
  assert.equal((await failed.call('GET', API + '?repo=acme%2Fdemo')).status, 502);
  assert.equal((await failed.call('GET', API + '?repo=acme%2Fdemo')).status, 200); assert.equal(count, 2);
});

test('Wave 46 scanner failures: in-flight HTML and JSON coalesce and failed metadata is evicted', async () => {
  let release;
  const w = world({fetchImpl: () => w.calls.length === 1 ? new Promise(resolve => { release = resolve; }) : response()});
  const pending = Promise.all([w.call('GET', '/scan?repo=Acme%2FDEMO'), w.call('GET', API + '?repo=acme%2Fdemo')]);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(w.calls.length, 1); assert.equal(typeof release, 'function');
  release(new Response('private-message', {status: 500}));
  const [html, api] = await pending;
  cleanPage(html, 502); assert.equal(api.status, 502); assert.equal(json(api).error, 'github_unavailable');
  const retry = await w.call('GET', API + '?repo=ACME%2FDEMO');
  assert.equal(retry.status, 200, retry.text); assert.equal(w.calls.length, 2);
});

test('Wave 46 scanner routes: strict query errors, mapped upstream errors, public auth independence', async () => {
  const w = world();
  for (const query of ['', '?repo=', '?repo=bad', '?repo=a%2Fb&repo=c%2Fd', '?repo=a%2Fb&extra=1']) {
    const res = await w.call('GET', API + query, {headers: {authorization: 'Bearer ignored'}});
    assert.equal(res.status, 400, query); assert.equal(res.headers['Access-Control-Allow-Origin'], '*');
  }
  assert.equal(w.calls.length, 0);
  for (const [status, mapped, expected] of [[404, 404, 'not_found'], [403, 503, 'github_rate_limited'], [429, 503, 'github_rate_limited'], [500, 502, 'github_unavailable']]) {
    const failed = world({fetchImpl: async () => new Response('private-message', {status})});
    const api = await failed.call('GET', API + '?repo=acme%2Fdemo');
    assert.equal(api.status, mapped); assert.equal(json(api).error, expected); assert.equal(api.headers['Access-Control-Allow-Origin'], '*');
    assert.equal(api.text.includes('private-message'), false);
    cleanPage(await failed.call('GET', '/scan?repo=acme%2Fdemo'), mapped);
  }
});

test('Wave 46 scanner pages: host aliases, empty form, GET/HEAD, navigation and no inline code', async () => {
  const w = world(), issuer = w.person(); w.bill(issuer, {amount: 2 * CREDIT});
  for (const [host, base] of [['valun.tech', '/gitbills'], ['gitbills.com', ''], ['www.gitbills.com', '']]) {
    const empty = await w.call('GET', base + '/scan', {host}); cleanPage(empty);
    assert.match(empty.text, /name="repo"/); assert.match(empty.text, /maxlength="160"/);
    const get = await w.call('GET', base + '/scan?repo=acme%2Fdemo', {host}); cleanPage(get);
    assert.match(get.text, /acme\/demo/); assert.match(get.text, /\/badge\/repo\/acme\/demo\.svg/); assert.match(get.text, /2 Credits/);
    const head = await w.call('HEAD', base + '/scan?repo=acme%2Fdemo', {host}); cleanPage(head);
    assert.equal(head.text, ''); assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
    const landing = await w.call('GET', base || '/', {host}); cleanPage(landing);
    assert.ok(decode(landing.text).includes(`href="${base}/scan"`)); assert.ok(decode(landing.text).includes(`href="${base}/feed.xml"`));
  }
  for (const host of ['valun.tech', 'localhost', 'gitbills.com.evil.test']) {
    assert.equal((await w.call('GET', '/scan', {host})).status, 404); cleanPage(await w.call('GET', '/gitbills/scan', {host}));
  }
});

test('Wave 46 renderer: empty/history/active records, both adoption clients, safe embeds and fixed errors', () => {
  const w = world(), issuer = w.person();
  for (const [isGitBillsHost, origin, base] of [[true, 'https://gitbills.com', ''], [false, 'https://valun.tech', '/gitbills']]) {
    const scan = S.buildRepoScan(w.pilot, REF.repo), html = D.renderGitBillsScanPage({scan, isGitBillsHost});
    assert.match(html, /0 open GitBills/); assert.match(html, /ready to adopt/); assert.match(html, /metadata is currently unavailable/i);
    assert.ok(decode(html).includes(`[![GitBills](${origin}/badge/repo/acme/demo.svg)](${origin}${base}/scan?repo=acme%2Fdemo)`));
    assert.ok(decode(html).includes('npx --yes @fitzdoud/valun@0.8.29 gh init --repo acme/demo --payee YOUR-HANDLE'));
    assert.ok(decode(html).includes('uvx --from valun==0.8.29 valun gh init --repo acme/demo --payee YOUR-HANDLE'));
    assert.ok(decode(html).includes(`href="${base}/launch"`));
  }
  w.bill(issuer, {state: 'awarded'}); w.bill(issuer, {amount: 2 * CREDIT, body: {title: '<script>evil()</script> Ergo ' + SECRET}});
  const scan = S.buildRepoScan(w.pilot, REF.repo), html = D.renderGitBillsScanPage({scan});
  assert.match(html, /Awarded GitBills/); assert.match(html, /2 Credits/); assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script\b/); assert.doesNotMatch(html, CHAIN); assert.equal(html.includes(SECRET), false);
  for (const options of [{error: {code: 'invalid_field', message: '<script>private-message</script>'}},
    {scan: {...scan, repo: '<script>private-message</script>'}}]) {
    const error = D.renderGitBillsScanPage(options);
    assert.match(error, /role="alert"/); assert.equal(error.includes('private-message'), false);
  }
});

test('Wave 46 repo badges: syntactic repos require no GitHub, invalid paths return fixed safe SVGs', async () => {
  const w = world({fetchImpl: () => assert.fail('repo badges must remain local')}), issuer = w.person(); w.bill(issuer);
  for (const repo of ['acme/demo', 'ACME/DEMO', 'missing/repository']) {
    const get = await w.call('GET', '/badge/repo/' + repo + '.svg'); badgeHeaders(get);
    const head = await w.call('HEAD', '/badge/repo/' + repo + '.svg'); badgeHeaders(head);
    assert.equal(head.text, ''); assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
  }
  for (const suffix of ['acme/%ZZ', 'acme/%E0%A4%A', '%3Cscript%3E/demo', 'acme/%2e%2e', 'acme/a%2Fb', 'a'.repeat(40) + '/demo']) {
    const res = await w.call('GET', '/badge/repo/' + suffix + '.svg'); badgeHeaders(res, 400);
    assert.deepEqual(texts(res.text), ['GitBills', 'invalid repo']);
  }
  assert.equal(w.calls.length, 0);
});

test('Wave 46 repo badge cache: normalized cache hits precede read budget and pilot saves invalidate', async () => {
  const w = world({config: {publicCacheMs: 60_000, pilotIpReadLimitPerMinute: 1}}), issuer = w.person();
  w.bill(issuer); w.pilot.save(); badgeHeaders(await w.call('GET', '/badge/repo/acme/demo.svg'));
  const computed = w.routes.cacheStats().computed;
  for (let i = 0; i < 8; i++) badgeHeaders(await w.call(i % 2 ? 'HEAD' : 'GET', '/badge/repo/ACME/DEMO.svg'));
  assert.equal(w.routes.cacheStats().computed, computed);
  assert.equal((await w.call('GET', '/badge/repo/other/project.svg')).status, 429);
  w.bill(issuer); w.pilot.save();
  const changed = await w.call('GET', '/badge/repo/acme/demo.svg', {ip: '192.0.2.47'}); badgeHeaders(changed);
  assert.match(texts(changed.text)[1], /2 open/); assert.equal(w.calls.length, 0);
});

test('Wave 46 feed routes: JSON and Atom host origins, GET/HEAD, CORS and public reads without GitHub', async () => {
  const w = world({fetchImpl: () => assert.fail('feeds must remain local')}), issuer = w.person(); w.bill(issuer);
  for (const [host, origin, atomPath] of [['valun.tech', 'https://valun.tech', '/gitbills/feed.xml'],
    ['gitbills.com', 'https://gitbills.com', '/feed.xml'], ['www.gitbills.com', 'https://gitbills.com', '/feed.xml']]) {
    const api = await w.call('GET', FEED, {host, headers: {authorization: 'Bearer ignored'}});
    assert.equal(api.status, 200, api.text); assert.equal(api.headers['Access-Control-Allow-Origin'], '*'); assert.equal(json(api).origin, origin);
    assert.equal(json(api).feed_xml_url, origin + atomPath); assert.doesNotMatch(api.text, CHAIN);
    const atom = await w.call('GET', atomPath, {host}); assert.equal(atom.status, 200, atom.text);
    assert.match(atom.headers['Content-Type'], /^application\/atom\+xml/); assert.equal(atom.headers['Access-Control-Allow-Origin'], '*');
    assert.equal(atom.headers['X-Content-Type-Options'], 'nosniff'); assert.doesNotMatch(atom.text, CHAIN);
    assert.match(atom.text, /http:\/\/www\.w3\.org\/2005\/Atom/);
    for (const url of [FEED, atomPath]) {
      const head = await w.call('HEAD', url, {host}), get = url === FEED ? api : atom;
      assert.equal(head.status, 200); assert.equal(head.text, ''); assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
      assert.equal(head.headers['Access-Control-Allow-Origin'], '*');
    }
  }
  for (const host of ['valun.tech', 'localhost', 'gitbills.com.evil.test']) assert.equal((await w.call('GET', '/feed.xml', {host})).status, 404);
  assert.equal((await w.call('GET', '/gitbills/feed.xml', {host: 'gitbills.com'})).status, 200); assert.equal(w.calls.length, 0);
});

test('Wave 46 feed cache: pilot saves invalidate host-specific JSON and Atom records, including expiry', async () => {
  const w = world({config: {publicCacheMs: 60_000}}), issuer = w.person();
  const routes = [[FEED, 'gitbills.com', 'json'], [FEED, 'valun.tech', 'json'],
    ['/feed.xml', 'gitbills.com', 'xml'], ['/gitbills/feed.xml', 'valun.tech', 'xml']];
  const read = async expected => {
    for (const [url, host, format] of routes) {
      const res = await w.call('GET', url, {host}); assert.equal(res.status, 200, res.text);
      if (format === 'json') assert.equal(json(res).total_open, expected);
      else assert.equal((res.text.match(/<entry>/g) ?? []).length, expected);
    }
  };
  await read(0);
  const computed = w.routes.cacheStats().computed;
  await read(0); assert.equal(w.routes.cacheStats().computed, computed, 'warm feeds reuse their host-specific views');
  w.bill(issuer); w.pilot.save(); await read(1);
  assert.ok(w.routes.cacheStats().computed > computed);
  w.clock.t += DAY; w.pilot.save(); await read(0);
  assert.equal(w.calls.length, 0);
});

test('Wave 46 public references: forbidden substrings disappear from wire text while URLs retain repo identity', async () => {
  const w = world({fetchImpl: async () => response({description: 'Ergo ' + SECRET})}), issuer = w.person();
  w.bill(issuer, {repo: 'ergobot/terg-demo', body: {title: 'nanoERG E\u200brgo ' + SECRET}});
  const query = '?repo=ergobot%2Fterg-demo';
  const api = await w.call('GET', API + query); assert.equal(api.status, 200, api.text);
  assert.doesNotMatch(api.text, CHAIN); assert.equal(json(api).repo, 'ergobot/terg-demo');
  assert.equal(json(api).repo_url, 'https://github.com/ergobot/terg-demo'); assert.equal(api.text.includes(SECRET), false);
  const page = await w.call('GET', '/scan' + query); cleanPage(page);
  assert.equal(page.text.includes(SECRET), false); assert.ok(decode(page.text).includes('ergobot/terg-demo'));
  const src = /<img\b[^>]*src="([^"]*\/badge\/repo\/[^\"]+)"/.exec(page.text)?.[1];
  assert.ok(src); assert.equal(decodeURIComponent(decode(src)), '/badge/repo/ergobot/terg-demo.svg');
  badgeHeaders(await w.call('GET', decode(src)));
  for (const url of [FEED, '/feed.xml']) { const feed = await w.call('GET', url); assert.equal(feed.status, 200); assert.doesNotMatch(feed.text, CHAIN); assert.equal(feed.text.includes(SECRET), false); }
});

test('Wave 46 unavailable pilot: public scanner and feeds use 503 responses with CORS', async () => {
  const w = world({unavailable: true});
  for (const url of [API + '?repo=acme%2Fdemo', FEED, '/feed.xml', '/gitbills/feed.xml']) {
    const res = await w.call('GET', url); assert.equal(res.status, 503, url + ': ' + res.text);
    assert.equal(res.headers['Access-Control-Allow-Origin'], '*'); assert.doesNotMatch(res.text, CHAIN);
    const head = await w.call('HEAD', url); assert.equal(head.status, 503); assert.equal(head.text, '');
  }
  cleanPage(await w.call('GET', '/scan'), 503); cleanPage(await w.call('GET', '/gitbills/scan?repo=acme%2Fdemo'), 503);
});
