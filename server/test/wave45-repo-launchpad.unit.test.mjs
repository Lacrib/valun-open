// Exercise the real handlers with streams and public GitHub fixtures; no network or minted funds.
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
const {Pilot, PilotStore, PilotError, sha256} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const {parseIssueRef, fetchPublicIssuePreview, createLaunchRequest, getLaunchRequest, activateLaunchRequest,
  parseLaunchFormBody, LAUNCH_ID_RE, BILL_ID_RE_LAUNCH} = await import('../lib/pilot/gitbills-launch.mjs');
const {GITBILLS_PACKS, createTopupQuote} = await import('../lib/pilot/gitbills-topup.mjs');
const {renderGitBillsLaunchPage} = await import('../lib/pilot/discovery.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T0 = Date.parse('2026-12-02T20:00:00Z'), ADMIN = 'wave45-admin-fixture';
const API = '/pilot/v1/gitbills/launch-request', PREVIEW = '/pilot/v1/gitbills/launch-issue';
const BILL = 'vb_0123456789abcdef', OTHER = 'vb_fedcba9876543210';
const REF = {owner: 'acme', repo: 'acme/demo', issue_number: 42, issue_url: 'https://github.com/acme/demo/issues/42', repo_issue: 'acme/demo#42'};
const BODY = {repo_issue: REF.repo_issue, pack: 'micro_2'};
const dirs = [], json = res => JSON.parse(res.text);
const decode = s => s.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
  .replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
after(() => {
  for (const dir of dirs) {
    assert.equal(path.dirname(path.resolve(dir)), ROOT);
    assert.ok(path.basename(dir).startsWith('.tmp-w45-'));
    fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
});
function tempDir() { const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w45-')); dirs.push(dir); return dir; }
const response = (meta = {title: 'Fix the parser', state: 'open'}) => new Response(JSON.stringify(meta));
const code = (expected, status) => error => error instanceof PilotError && error.code === expected && error.status === status;
function cleanPage(res, status = 200) {
  assert.equal(res.status, status, res.text);
  assert.match(res.headers['Content-Type'], /^text\/html/);
  assert.doesNotMatch(res.headers['Content-Security-Policy'], /unsafe-inline|unsafe-eval/);
  assert.doesNotMatch(res.text, /Ergo|tERG|nanoERG|test coins/i);
  assert.doesNotMatch(res.text, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
}
function world({fetchImpl, config = {}, unavailable = false} = {}) {
  const dir = tempDir(), clock = {t: T0}, calls = [], basis = {capabilities: async () => ({})};
  const pilot = new Pilot({store: new PilotStore(dir), basis, now: () => clock.t});
  const cfg = {deployment: 'hosted', publicCacheMs: 60_000, pilotRateLimitPerMinute: 1e6,
    pilotReadLimitPerMinute: 1e6, pilotIpReadLimitPerMinute: 1e6, ...config,
    githubFetch: async (url, options) => { calls.push({url, options}); return fetchImpl ? fetchImpl(url, options) : response(); }};
  const handler = createHandler({service: {}, mcp: {}, cfg, publicDir: path.join(ROOT, 'public'),
    pilotRoutes: unavailable ? null : createPilotRoutes({pilot, cfg, adminTokenHash: sha256(ADMIN)})});
  const call = async (method, url, {body, raw, chunks, host = 'gitbills.com', ip = '192.0.2.45', headers = {}} = {}) => {
    const req = Readable.from(chunks ?? (raw !== undefined ? [Buffer.from(raw)] : body === undefined ? [] : [Buffer.from(JSON.stringify(body))]));
    Object.assign(req, {method, url, headers: {host, ...(body === undefined ? {} : {'content-type': 'application/json'}), ...headers}, socket: {remoteAddress: ip}});
    const res = {status: 0, headers: {}, text: '', writeHead(status, headers = {}) { this.status = status; this.headers = headers; },
      end(body = '') { this.text = method === 'HEAD' ? '' : Buffer.from(body).toString('utf8'); }};
    await handler(req, res); return res;
  };
  const form = (raw = new URLSearchParams(BODY).toString(), {host = 'gitbills.com', url = '/launch', headers = {}, ...rest} = {}) => call('POST', url,
    {raw, host, ...rest, headers: {origin: `https://${host}`, 'content-type': 'application/x-www-form-urlencoded', ...headers}});
  const activate = (id, body = {bill_id: BILL}, {headers = {}, ...rest} = {}) => call('POST', `/pilot/v1/admin/gitbills/launch-request/${id}/activate`,
    {body, ip: '127.0.0.1', ...rest, headers: {'x-valun-admin': ADMIN, ...headers}});
  return {pilot, clock, calls, dir, basis, call, form, activate};
}

test('Wave 45 refs: exact public issue URLs and shorthand normalize without URL parser shortcuts', () => {
  for (const input of ['acme/demo#42', 'Acme/DEMO#42', 'https://github.com/Acme/DEMO/issues/42', REF.issue_url + '/'])
    assert.deepEqual(parseIssueRef(input), REF);
  assert.equal(parseIssueRef('a/repo.name-with_under#10000000').issue_number, 10_000_000);
  for (const input of [null, 42, {}, [], '', 'a/b#0', 'a/b#01', 'a/b#10000001', 'a/b#1e2', 'a/b#1.0', 'a/b#-1',
    'acme/..#42', './demo#42', 'acme/demo#42\n', ' acme/demo#42', 'acme/demo#42 ', 'x'.repeat(201),
    'http://github.com/acme/demo/issues/42', 'https://github.com/acme/demo/pull/42', 'https://github.com/acme/demo/issues/42?x=1',
    'https://github.com/acme/demo/issues/42#comment', 'https://github.com/acme/demo/issues/%34%32',
    'https://user@github.com/acme/demo/issues/42', 'https://github.com:443/acme/demo/issues/42',
    'https://github.com.evil.test/acme/demo/issues/42', 'https://github.com/acme/../demo/issues/42',
    'https://github.com/acme/%2e%2e/issues/42', 'https://github.com/acme/demo/issues/42\n'])
    assert.throws(() => parseIssueRef(input), code('invalid_field', 400), String(input));
});

test('Wave 45 preview: fixed endpoint, bounded title, redacted secrets and chain words, no reflected metadata URLs', async () => {
  const secrets = ['AKIA' + 'A'.repeat(16), 'ghp_' + 'b'.repeat(36), 'github_pat_' + 'c'.repeat(40),
    'sk-ant-' + 'd'.repeat(30), 'sk-proj-' + 'e'.repeat(30), 'sk-' + 'f'.repeat(30), 'sk_live_' + 'g'.repeat(24),
    '-----BEGIN RSA PRIVATE KEY-----private-body-----END RSA PRIVATE KEY-----'];
  let count = 0;
  const result = await fetchPublicIssuePreview('Acme/DEMO#42', {now: () => T0, fetchImpl: async (url, options) => {
    count++; assert.equal(url, 'https://api.github.com/repos/acme/demo/issues/42');
    assert.equal(options.method, 'GET'); assert.equal(options.redirect, 'error'); assert.ok(options.signal instanceof AbortSignal);
    assert.equal(new Headers(options.headers).has('authorization'), false);
    return response({title: secrets.join(' ') + ' Ergo tERG nanoERG TEST COINS nanoergo E\u200brgo\u0000', state: 'closed', html_url: 'https://evil.invalid'});
  }});
  assert.equal(count, 1); assert.equal(result.protocol, 'gitbills-issue-preview/1');
  assert.equal(result.issue_url, REF.issue_url); assert.equal(result.checked_at, new Date(T0).toISOString());
  assert.equal(result.state, 'closed'); assert.match(result.title, /\[REDACTED\]/); assert.match(result.title, /\[omitted\]/);
  assert.doesNotMatch(result.title, /ergo|terg|nanoerg|test coins|private-body|[\p{Cc}\p{Cf}]/iu);
  for (const secret of secrets) assert.equal(JSON.stringify(result).includes(secret), false);
  const long = await fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => response({title: 'x'.repeat(998) + secrets[0]})});
  assert.equal(long.title.includes('AK'), false, 'redaction precedes truncation');
});

test('Wave 45 preview: PRs, invalid JSON, upstream statuses, redirects and network failures use documented errors', async () => {
  for (const pull_request of [{}, true, 'https://github.com/acme/demo/pull/42'])
    await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => response({title: 'PR', pull_request})}), code('invalid_field', 400));
  for (const [status, expected, mapped] of [[404, 'not_found', 404], [403, 'github_rate_limited', 503], [429, 'github_rate_limited', 503],
    [301, 'github_unavailable', 502], [500, 'github_unavailable', 502]])
    await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => new Response('private-message', {status})}), code(expected, mapped));
  for (const body of ['{', 'null', '[]', '{}', '{"title":42}', '{"title":"x"'])
    await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => new Response(body)}), code('github_invalid_response', 502));
  await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => { throw Error('private-message'); }}), code('github_unavailable', 502));
  await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => ({redirected: true, ok: true})}), code('github_unavailable', 502));
  await assert.rejects(fetchPublicIssuePreview('https://evil.test', {fetchImpl: () => assert.fail('invalid input cannot fetch')}), code('invalid_field', 400));
});

test('Wave 45 preview: caps bytes including streams and UTF-8, cancels oversized bodies, permits exactly 65536 bytes', async () => {
  const exact = JSON.stringify({title: 'ok', padding: ''});
  const padded = exact.replace('"padding":""', '"padding":"' + 'x'.repeat(65536 - Buffer.byteLength(exact)) + '"');
  assert.equal(Buffer.byteLength(padded), 65536);
  assert.equal((await fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => new Response(padded)})).title, 'ok');
  for (const raw of [padded + ' ', JSON.stringify({title: 'é'.repeat(33000)})])
    await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => new Response(raw)}), code('github_invalid_response', 502));
  let cancelled = false, reads = 0;
  const stream = new ReadableStream({pull(c) { reads++; c.enqueue(new Uint8Array(32768).fill(32)); }, cancel() { cancelled = true; }});
  await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => new Response(stream)}), code('github_invalid_response', 502));
  assert.equal(cancelled, true); assert.ok(reads <= 4);
  await assert.rejects(fetchPublicIssuePreview(REF.repo_issue, {fetchImpl: async () => new Response(Uint8Array.from([123, 34, 195]))}), code('github_invalid_response', 502));
});

test('Wave 45 preview cache: HTML, HEAD and JSON share normalized in-flight results for 60s, independent of saves', async () => {
  const w = world();
  const pages = await Promise.all([w.call('GET', '/launch?issue=Acme%2FDEMO%2342'), w.call('GET', `${PREVIEW}?issue=${encodeURIComponent(REF.issue_url)}`)]);
  cleanPage(pages[0]); assert.equal(pages[1].status, 200); assert.equal(w.calls.length, 1);
  createLaunchRequest(w.pilot, BODY);
  w.clock.t += 59999;
  const head = await w.call('HEAD', `${PREVIEW}?issue=acme%2Fdemo%2342`, {headers: {authorization: 'Bearer ignored'}});
  assert.equal(head.status, 200); assert.equal(head.text, ''); assert.equal(head.headers['Access-Control-Allow-Origin'], '*');
  assert.equal(w.calls.length, 1);
  w.clock.t++;
  assert.equal((await w.call('GET', `${PREVIEW}?issue=acme%2Fdemo%2342`)).status, 200); assert.equal(w.calls.length, 2);
  w.clock.t -= 100000;
  assert.equal((await w.call('GET', `${PREVIEW}?issue=acme%2Fdemo%2342`)).status, 200); assert.equal(w.calls.length, 3);
});

test('Wave 45 previews: shared 12/minute/IP limit includes hits and invalid attempts, failures are not cached', async () => {
  const w = world();
  for (let i = 0; i < 12; i++) assert.equal((await w.call('GET', i % 2 ? '/launch?issue=acme%2Fdemo%2342' : `${PREVIEW}?issue=acme%2Fdemo%2342`)).status, 200);
  const limited = await w.call('GET', `${PREVIEW}?issue=acme%2Fdemo%2342`, {headers: {authorization: 'Bearer ignored'}});
  assert.equal(limited.status, 429); assert.equal(json(limited).error, 'rate_limited');
  assert.equal(limited.headers['Access-Control-Allow-Origin'], '*'); assert.ok(json(limited).retry_after_ms > 0);
  cleanPage(await w.call('GET', '/launch?issue=acme%2Fdemo%2342'), 429);
  assert.equal((await w.call('GET', `${PREVIEW}?issue=acme%2Fdemo%2342`, {ip: '192.0.2.46'})).status, 200);
  assert.equal(w.calls.length, 1);
  w.clock.t += 60000; assert.equal((await w.call('GET', '/launch?issue=acme%2Fdemo%2342')).status, 200);
  const invalid = world();
  for (let i = 0; i < 12; i++) assert.equal((await invalid.call('GET', `${PREVIEW}?issue=bad`)).status, 400);
  assert.equal((await invalid.call('GET', `${PREVIEW}?issue=bad`)).status, 429); assert.equal(invalid.calls.length, 0);
  let n = 0; const failing = world({fetchImpl: async () => ++n === 1 ? new Response('', {status: 500}) : response()});
  assert.equal((await failing.call('GET', `${PREVIEW}?issue=acme%2Fdemo%2342`)).status, 502);
  assert.equal((await failing.call('GET', `${PREVIEW}?issue=acme%2Fdemo%2342`)).status, 200); assert.equal(n, 2);
});

test('Wave 45 requests: public JSON create/read/HEAD normalize and persist all packs without issuing bills', async () => {
  const w = world();
  for (const pack of Object.keys(GITBILLS_PACKS)) {
    const created = await w.call('POST', API, {body: {...BODY, pack, repo_issue: 'https://github.com/Acme/DEMO/issues/42/'}});
    assert.equal(created.status, 201, created.text); const launch = json(created);
    assert.ok(LAUNCH_ID_RE.test(launch.launch_id)); assert.equal(launch.status, 'requested'); assert.equal(launch.bill_id, null); assert.equal(launch.activated_at, null);
    for (const [key, value] of Object.entries(GITBILLS_PACKS[pack])) assert.equal(launch[key], value);
    assert.equal(launch.repo_issue, REF.repo_issue); assert.equal(launch.issue_url, REF.issue_url);
    assert.equal(launch.sats_per_credit, 500); assert.equal(launch.floor_reserve_sats_per_credit, 100);
    assert.equal(launch.handle, null); assert.equal(launch.deliverable, 'Merged pull request passing tests');
    for (const method of ['GET', 'HEAD']) {
      const found = await w.call(method, `${API}/${launch.launch_id}`, {headers: {authorization: 'Bearer ignored'}});
      assert.equal(found.status, 200); assert.equal(found.headers['Access-Control-Allow-Origin'], '*');
      if (method === 'GET') assert.deepEqual(json(found), launch); else assert.equal(found.text, '');
    }
    assert.equal(new Pilot({store: new PilotStore(w.dir), basis: w.basis}).s.gitbills_launches.some(x => x.launch_id === launch.launch_id), true);
  }
  assert.equal(Object.keys(w.pilot.s.bills ?? {}).length, 0); assert.equal(Object.keys(w.pilot.s.deals).length, 0);
  assert.equal(Object.keys(w.pilot.s.participants).length, 0);
  for (const id of ['vl_0000000000000000', 'vl_ABCDEF0000000000', 'bogus']) {
    const missing = await w.call('GET', `${API}/${id}`, {headers: {authorization: 'Bearer ignored'}});
    assert.equal(missing.status, 404); assert.equal(missing.headers['Access-Control-Allow-Origin'], '*');
  }
});

test('Wave 45 model: strict objects, fields, handles, optional deliverables and form uniqueness', () => {
  const p = {s: {}, now: () => T0, save() {}};
  for (const bad of [null, [], new Date(), Object.create({repo_issue: REF.repo_issue}), {...BODY, extra: 1}, {...BODY, pack: '__proto__'},
    {...BODY, handle: 'Alice'}, {...BODY, handle: 'ab'}, {...BODY, handle: 'a'.repeat(25)}, {...BODY, handle: 'alice\n'},
    {...BODY, handle: null}, {...BODY, deliverable: ''}, {...BODY, deliverable: '\u0000'}, {...BODY, deliverable: 'x'.repeat(241)}, {...BODY, deliverable: 42}])
    assert.throws(() => createLaunchRequest(p, bad), code('invalid_field', 400));
  assert.equal(p.s.gitbills_launches, undefined);
  const good = createLaunchRequest(p, {...BODY, handle: 'alice-45', deliverable: '  Review Ergo\u0000 ' + 'ghp_' + 'x'.repeat(36) + '  '});
  assert.equal(good.deliverable, 'Review [omitted] [REDACTED]');
  assert.deepEqual(parseLaunchFormBody('repo_issue=+acme%2Fdemo%2342+&pack=micro_2&deliverable=+++&handle='), BODY);
  for (const form of ['repo_issue=a%2Fb%231&pack=micro_2&pack=starter_20', 'extra=x', 'handle=&handle=', '__proto__=x', 'deliverable=x&deliverable=y'])
    assert.throws(() => parseLaunchFormBody(form), code('invalid_field', 400));
});

test('Wave 45 checkout: exact top-up priority, safe HTTPS only and fallback for every pack', () => {
  const names = ['GITBILLS_STRIPE_MICRO_URL', 'GITBILLS_STRIPE_STARTER_URL', 'GITBILLS_STRIPE_MAINTAINER_URL', 'GITBILLS_LN_CHECKOUT_URL'];
  const previous = Object.fromEntries(names.map(name => [name, process.env[name]]));
  const p = {s: {}, now: () => T0, save() {}};
  try {
    for (const pack of Object.keys(GITBILLS_PACKS)) for (const stripe of [undefined, 'javascript:bad', 'http://bad', 'https://user:pass@checkout.example/pay', 'https://checkout.example/pay']) {
      for (const name of names) delete process.env[name];
      if (stripe) for (const name of names.slice(0, 3)) process.env[name] = stripe;
      process.env.GITBILLS_LN_CHECKOUT_URL = 'https://lightning.example/pay';
      const launch = createLaunchRequest(p, {...BODY, pack}), quote = createTopupQuote(p, {pack});
      assert.equal(launch.checkout_url, quote.checkout_url); assert.equal(launch.checkout_mode, quote.checkout_mode);
    }
    for (const name of names) delete process.env[name];
    const launch = createLaunchRequest(p, BODY); assert.equal(launch.checkout_url, null); assert.equal(launch.checkout_mode, 'earn_or_operator_invoice');
  } finally { for (const [name, value] of Object.entries(previous)) if (value === undefined) delete process.env[name]; else process.env[name] = value; }
});

test('Wave 45 persistence: latest 500, shallow lookup copies and create/activate rollback on save failure', () => {
  const p = {s: {bills: {[BILL]: {body: {repo: REF.repo, issue_number: 42}}}}, now: () => T0, save() {}};
  const first = createLaunchRequest(p, BODY);
  for (let i = 0; i < 500; i++) createLaunchRequest(p, BODY);
  assert.equal(p.s.gitbills_launches.length, 500); assert.throws(() => getLaunchRequest(p, first.launch_id), code('not_found', 404));
  const last = p.s.gitbills_launches.at(-1), copy = getLaunchRequest(p, last.launch_id);
  copy.pack = 'changed'; assert.equal(last.pack, BODY.pack);
  const previous = p.s.gitbills_launches;
  p.save = () => { throw new Error('save failed'); };
  assert.throws(() => createLaunchRequest(p, BODY), /save failed/); assert.equal(p.s.gitbills_launches, previous);
  assert.throws(() => activateLaunchRequest(p, last.launch_id, {bill_id: BILL}), /save failed/); assert.equal(p.s.gitbills_launches, previous);
  assert.equal(getLaunchRequest(p, last.launch_id).bill_id, null);
});

test('Wave 45 browser: all host paths redirect to durable receipts and preview prefills both CLI clients', async () => {
  const w = world();
  for (const [host, base] of [['valun.tech', '/gitbills/launch'], ['gitbills.com', '/launch'], ['www.gitbills.com', '/launch'], ['gitbills.com', '/gitbills/launch']]) {
    const form = await w.call('GET', `${base}?issue=Acme%2FDEMO%2342`, {host}); cleanPage(form);
    assert.ok(form.text.includes('value="acme/demo#42"'));
    const text = decode(form.text);
    for (const phrase of ['$0 Self-Issued Maintainer Counter', '1-Click Sponsored Launch Form', 'counter publish --service "maintainer-review:2:',
      '--sla-hours 24', 'gh bounty --repo acme/demo --issue 42', '--post-comment', 'npx --yes @fitzdoud/valun@0.8.31', 'uvx --from valun==0.8.31',
      'self-issued and unreserved', 'fitzss/valun-open#15', 'fitzss/valun-open#21']) assert.ok(text.includes(phrase), phrase);
    const submitted = await w.form(new URLSearchParams({...BODY, handle: 'alice-45', deliverable: 'Merged tests'}).toString(), {host, url: base});
    assert.equal(submitted.status, 303, submitted.text);
    const canonical = host === 'valun.tech' ? '/gitbills/launch' : '/launch';
    assert.ok(submitted.headers.Location.startsWith(canonical + '?id=vl_'));
    const page = await w.call('GET', submitted.headers.Location, {host}); cleanPage(page);
    for (const text of ['Launch Request Receipt', 'Requested', 'acme/demo#42', 'alice-45', 'Merged tests', 'reserves no funds', 'publishes no GitBill'])
      assert.ok(page.text.includes(text), text);
    assert.doesNotMatch(page.text, /<img class="badge-preview"/);
  }
  assert.equal((await w.call('GET', '/launch', {host: 'valun.tech'})).status, 404);
  assert.equal((await w.form(undefined, {host: 'valun.tech'})).status, 404);
  assert.equal((await w.call('HEAD', '/launch')).text, '');
});

test('Wave 45 browser: hostile titles, refs, deliverables and error messages preserve CSP and chain invisibility', async () => {
  const secret = 'ghp_' + 'x'.repeat(36), marker = '<script>raw-input-marker</script>';
  const w = world({fetchImpl: async () => response({title: `${marker} ${secret} Ergo tERG nanoERG test coins`, state: 'open'})});
  const preview = await w.call('GET', '/launch?issue=acme%2Fdemo%2342'); cleanPage(preview);
  assert.ok(preview.text.includes('&lt;script&gt;')); assert.equal(preview.text.includes(secret), false);
  for (const raw of ['', 'pack=micro_2', `repo_issue=${encodeURIComponent(marker)}&pack=micro_2`,
    `repo_issue=acme%2Fdemo%2342&pack=${secret}`, 'repo_issue=acme%2Fdemo%2342&pack=micro_2&extra=raw-input-marker',
    'repo_issue=acme%2Fdemo%2342&pack=micro_2&pack=starter_20', 'repo_issue=acme%2Fdemo%2342&pack=micro_2&handle=Alice']) {
    const bad = await w.form(raw); cleanPage(bad, 400); assert.doesNotMatch(bad.text, /raw-input-marker/); assert.equal(bad.text.includes(secret), false);
  }
  for (const query of ['id', 'issue']) {
    const bad = await w.call('GET', `/launch?${query}=${encodeURIComponent(marker + secret)}`); cleanPage(bad, query === 'id' ? 404 : 400);
    assert.doesNotMatch(bad.text, /raw-input-marker/); assert.equal(bad.text.includes(secret), false);
  }
  const chain = await w.call('GET', '/launch?issue=Ergo%2Fnanoergo%2342', {ip: '192.0.2.46'}); cleanPage(chain);
  assert.ok(decode(chain.text).includes('gh bounty --repo ergo/nanoergo --issue 42'), 'copyable repository stays exact');
  const standalone = renderGitBillsLaunchPage({error: {code: 'invalid_field', message: marker + secret}});
  assert.doesNotMatch(standalone, /raw-input-marker/); assert.equal(standalone.includes(secret), false);
});

test('Wave 45 browser CSRF: exact Origin and form media type; fetch-site, duplicate keys and byte limits', async () => {
  const w = world();
  for (const origin of [undefined, '', 'null', 'https://evil.test', 'https://gitbills.com.evil.test', 'https://user@ gitbills.com',
    'https://user:pass@gitbills.com', 'https://gitbills.com/path', 'https://gitbills.com:444', 'ftp://gitbills.com'])
    cleanPage(await w.form(undefined, {headers: {origin}}), 403);
  for (const site of ['cross-site', 'same-site', 'unexpected']) cleanPage(await w.form(undefined, {headers: {'sec-fetch-site': site}}), 403);
  for (const type of [undefined, 'text/plain', 'application/json', 'application/x-www-form-urlencodedevil'])
    cleanPage(await w.form(undefined, {headers: {'content-type': type}}), 400);
  for (const site of [undefined, 'same-origin', 'none']) {
    const result = await w.form(new URLSearchParams({...BODY, handle: ' ', deliverable: ''}).toString(), {headers: {'sec-fetch-site': site, 'content-type': 'application/x-www-form-urlencoded; charset=UTF-8'}});
    assert.equal(result.status, 303, result.text);
    const launch = getLaunchRequest(w.pilot, new URL(result.headers.Location, 'https://gitbills.com').searchParams.get('id'));
    assert.equal(launch.handle, null); assert.equal(launch.deliverable, 'Merged pull request passing tests');
  }
  const prefix = new URLSearchParams(BODY).toString() + '&handle=', exact = prefix + '+'.repeat(4096 - Buffer.byteLength(prefix));
  assert.equal((await w.form(exact)).status, 303);
  assert.equal((await w.form(exact + '+')).status, 413);
  assert.equal((await w.form('', {headers: {'content-length': '4097'}})).status, 413);
  assert.equal((await w.form(undefined, {chunks: [Buffer.from(exact), Buffer.from('+')]})).status, 413);
  assert.equal((await w.form(prefix + 'é'.repeat(2100))).status, 413);
  assert.equal((await w.call('POST', API, {body: {...BODY, deliverable: 'x'.repeat(4100)}})).status, 413);
});

test('Wave 45 browser and JSON writes share budgets, with Retry-After; unavailable routes stay branded', async () => {
  const w = world({config: {pilotIpWriteLimitPerMinute: 1}});
  assert.equal((await w.form()).status, 303);
  const limited = await w.form(); cleanPage(limited, 429); assert.ok(Number(limited.headers['Retry-After']) > 0);
  assert.equal((await w.call('POST', API, {body: BODY})).status, 429);
  const unavailable = world({unavailable: true});
  cleanPage(await unavailable.call('GET', '/launch'), 503); cleanPage(await unavailable.form(), 503);
});

test('Wave 45 activation: loopback and token gate, repo/issue binding, idempotence, conflicts, durable live badge receipt', async () => {
  const w = world(), launch = createLaunchRequest(w.pilot, BODY);
  w.pilot.s.bills = {[BILL]: {body: {repo: 'Acme/DEMO', issue_number: '42'}}, [OTHER]: {body: {repo: REF.repo, issue_number: 42}}};
  assert.ok(BILL_ID_RE_LAUNCH.test(BILL));
  for (const options of [{ip: '192.0.2.45'}, {headers: {'x-valun-admin': 'wrong'}}, {headers: {'x-forwarded-for': '127.0.0.1'}},
    {headers: {'fly-client-ip': '127.0.0.1'}}]) assert.equal((await w.activate(launch.launch_id, undefined, options)).status, 404);
  for (const body of [{}, {bill_id: 'bad'}, {bill_id: BILL, extra: 1}, {bill_id: BILL + '\n'}])
    assert.equal((await w.activate(launch.launch_id, body)).status, 400);
  assert.equal((await w.activate(launch.launch_id, {bill_id: 'vb_0000000000000000'})).status, 404);
  for (const body of [{repo: 'other/demo', issue_number: 42}, {repo: REF.repo, issue_number: 43}]) {
    w.pilot.s.bills[BILL].body = body;
    const mismatch = await w.activate(launch.launch_id); assert.equal(mismatch.status, 400); assert.equal(json(mismatch).error, 'invalid_field');
    assert.equal(getLaunchRequest(w.pilot, launch.launch_id).status, 'requested');
  }
  w.pilot.s.bills[BILL].body = {repo: 'Acme/DEMO', issue_number: '42'};
  const activated = await w.activate(launch.launch_id); assert.equal(activated.status, 200, activated.text);
  const live = json(activated); assert.equal(live.status, 'live'); assert.equal(live.bill_id, BILL); assert.equal(live.activated_at, new Date(T0).toISOString());
  w.clock.t += 1000;
  assert.deepEqual(json(await w.activate(launch.launch_id)), live);
  const conflict = await w.activate(launch.launch_id, {bill_id: OTHER}); assert.equal(conflict.status, 409); assert.equal(json(conflict).error, 'already_paid');
  const page = await w.call('GET', `/launch?id=${launch.launch_id}&issue=acme%2Fdemo%2342`); cleanPage(page);
  assert.ok(page.text.includes(`<img class="badge-preview" src="/badge/bill/${BILL}.svg"`));
  assert.ok(decode(page.text).includes(`[![GitBill](https://gitbills.com/badge/bill/${BILL}.svg)](https://gitbills.com/bill/${BILL})`));
  assert.equal(getLaunchRequest(new Pilot({store: new PilotStore(w.dir), basis: w.basis}), launch.launch_id).bill_id, BILL);
  assert.equal((await w.activate('vl_0000000000000000')).status, 404);
});

test('Wave 45 receipt checkout links are validated again; discovery links use the correct host paths', async () => {
  const w = world(), launch = createLaunchRequest(w.pilot, BODY), record = w.pilot.s.gitbills_launches[0];
  for (const url of ['javascript:alert(1)', 'http://bad', 'https://user:secret@checkout.example', 'malformed']) {
    record.checkout_url = url;
    const page = await w.call('GET', `/launch?id=${launch.launch_id}`); cleanPage(page); assert.doesNotMatch(page.text, /Continue to checkout/);
  }
  record.checkout_url = 'https://checkout.example/ergo';
  cleanPage(await w.call('GET', `/launch?id=${launch.launch_id}`));
  for (const [host, landing, llms, launchPath] of [['gitbills.com', '/', '/llms.txt', '/launch'], ['valun.tech', '/gitbills', '/gitbills/llms.txt', '/gitbills/launch']]) {
    const page = await w.call('GET', landing, {host}); cleanPage(page); assert.ok(page.text.includes(`href="${launchPath}">Post a GitBill`));
    const text = await w.call('GET', llms, {host}); assert.equal(text.status, 200);
    assert.ok(text.text.includes(`https://${host}${launchPath}`)); assert.doesNotMatch(text.text, /Ergo|tERG|nanoERG|test coins/i);
  }
});

test('Wave 45 local browser launch forms retain local host and write refusals', async () => {
  const dir = tempDir();
  const source = `
    const {parentPort} = await import('node:worker_threads');
    const {Readable} = await import('node:stream');
    const {Pilot, PilotStore} = await import(${JSON.stringify(new URL('../lib/pilot/core.mjs', import.meta.url).href)});
    const {createPilotRoutes} = await import(${JSON.stringify(new URL('../lib/pilot/http.mjs', import.meta.url).href)});
    const {createHandler} = await import(${JSON.stringify(new URL('../lib/http.mjs', import.meta.url).href)});
    const pilot = new Pilot({store: new PilotStore(${JSON.stringify(dir)}), basis: {capabilities: async () => ({})}});
    const cfg = {pilotRateLimitPerMinute: 100, pilotReadLimitPerMinute: 100};
    const handler = createHandler({service: {}, mcp: {}, cfg, publicDir: ${JSON.stringify(path.join(ROOT, 'public'))}, pilotRoutes: createPilotRoutes({pilot, cfg})});
    const statuses = [];
    for (const host of ['foreign.example', '127.0.0.1:4320']) {
      const req = Readable.from([Buffer.from('repo_issue=acme%2Fdemo%2342&pack=micro_2')]);
      Object.assign(req, {method: 'POST', url: '/gitbills/launch', headers: {host, origin: 'http://' + host,
        'content-type': 'application/x-www-form-urlencoded', 'content-length': '37'}, socket: {remoteAddress: '127.0.0.1'}});
      await handler(req, {writeHead(status) { statuses.push(status); }, end() {}});
    }
    parentPort.postMessage({statuses, launches: pilot.s.gitbills_launches?.length ?? 0});
  `;
  const result = await new Promise((resolve, reject) => {
    const worker = new Worker(`(async () => {${source}})().catch(error => { throw error; });`, {eval: true,
      env: {...process.env, VALUN_ENVIRONMENT: 'local', PILOT_NETWORK: 'valun-pilot-1', VALUN_PUBLIC_ORIGIN: 'http://127.0.0.1:4320'}});
    worker.once('message', resolve); worker.once('error', reject); worker.once('exit', code => { if (code) reject(Error(`Worker exited ${code}`)); });
  });
  assert.deepEqual(result, {statuses: [403, 415], launches: 0});
});
