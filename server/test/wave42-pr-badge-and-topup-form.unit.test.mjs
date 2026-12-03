// Wave 42: public PR badges, browser quote forms, and durable quote receipts.
// All requests use the in-process HTTP handler and bounded GitHub response fixtures.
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

const {Pilot, PilotStore} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const B = await import('../lib/pilot/badges.mjs');
const {createTopupQuote, getTopupQuote, QUOTE_ID_RE, parseTopupFormBody} = await import('../lib/pilot/gitbills-topup.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T0 = Date.parse('2026-12-02T21:30:00.000Z');
const dirs = [];
function temporaryDirectory() {
  const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w42-'));
  dirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of dirs) {
    assert.equal(path.dirname(path.resolve(dir)), ROOT, 'cleanup stays inside the worktree');
    assert.ok(path.basename(dir).startsWith('.tmp-w42-'));
    fs.rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  }
});
const REF = 'acme/demo#42';
const BADGE = '/badge/pr/acme/demo/42.svg';
const API = '/pilot/v1/gitbills/audit-pr?pr=' + encodeURIComponent(REF);
const QUOTES = '/pilot/v1/gitbills/topup-quote';
const META = {number: 42, title: 'Tested change', user: {login: 'contributor'}, head: {sha: 'a'.repeat(40)}, body: ''};
const addFile = name => [`diff --git a/${name} b/${name}`, 'new file mode 100644', '--- /dev/null', `+++ b/${name}`,
  '@@ -0,0 +1 @@', '+safe content', ''].join('\n');
const CLEAN = addFile('src/sum.mjs') + addFile('test/sum.test.mjs');
const json = res => JSON.parse(res.text);
const texts = svg => [...svg.matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)].map(match => match[1]);
const decode = value => value.replaceAll('&amp;', '&').replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>');
const retry = res => { assert.equal(res.status, 429, res.text); assert.ok(Number(res.headers['Retry-After']) > 0); };

function streamed(value, {status = 200} = {}) {
  const bytes = Buffer.from(value);
  let offset = 0;
  return new Response(new ReadableStream({pull(controller) {
    if (offset >= bytes.length) return controller.close();
    controller.enqueue(bytes.subarray(offset, offset + 17));
    offset += 17;
  }}), {status});
}
function github({patch = CLEAN} = {}) {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push(String(url));
    assert.match(String(url), /^https:\/\/api\.github\.com\/repos\/acme\/demo\/pulls\/[1-9][0-9]*$/);
    assert.equal(options.redirect, 'error');
    const headers = new Headers(options.headers);
    assert.equal(headers.has('authorization'), false);
    return streamed(/diff/.test(headers.get('accept') ?? '') ? patch : JSON.stringify(META));
  };
  return {calls, fetchImpl};
}
function makeRes(method) {
  let status = 0, headers = {}, text = '';
  return {
    writeHead(value, values = {}) { status = value; headers = {...values}; },
    // Native ServerResponse suppresses a HEAD body; emulate that without opening a socket.
    end(value = '') { text = method === 'HEAD' ? '' : Buffer.from(value).toString('utf8'); },
    get status() { return status; }, get headers() { return headers; }, get text() { return text; },
  };
}
function world({fetchImpl, config = {}, unavailable = false} = {}) {
  const dir = temporaryDirectory(), clock = {t: T0}, basis = {capabilities: async () => ({})};
  const pilot = new Pilot({store: new PilotStore(dir), basis, now: () => clock.t});
  const upstream = github();
  const cfg = {deployment: 'hosted', githubFetch: fetchImpl ?? upstream.fetchImpl,
    pilotRateLimitPerMinute: 1e6, pilotReadLimitPerMinute: 1e6, pilotIpReadLimitPerMinute: 1e6, ...config};
  const routes = unavailable ? null : createPilotRoutes({pilot, cfg});
  const handler = createHandler({service: {}, mcp: {handle: async () => null}, cfg, publicDir: path.join(ROOT, 'public'), pilotRoutes: routes});
  const call = async (method, url, {body, raw, chunks, host = 'gitbills.com', ip = '192.0.2.10', headers = {}} = {}) => {
    const input = chunks ?? (raw !== undefined ? [Buffer.from(raw)] : body === undefined ? [] : [Buffer.from(JSON.stringify(body))]);
    const req = Readable.from(input);
    Object.assign(req, {method, url, headers: {host, ...(body === undefined ? {} : {'content-type': 'application/json'}), ...headers}, socket: {remoteAddress: ip}});
    const res = makeRes(method);
    await handler(req, res);
    return res;
  };
  const form = (raw = 'pack=starter_20', {host = 'gitbills.com', url = '/topup', headers = {}, ...rest} = {}) =>
    call('POST', url, {raw, host, headers: {'content-type': 'application/x-www-form-urlencoded', origin: `https://${host}`, ...headers}, ...rest});
  return {pilot, clock, call, form, upstream, dir, basis, routes};
}
function badgeHeaders(res, status = 200, {uncached = false} = {}) {
  assert.equal(res.status, status, res.text);
  assert.equal(res.headers['Content-Type'], B.BADGE_TYPE);
  for (const [key, value] of Object.entries(B.BADGE_HEADERS)) {
    assert.equal(res.headers[key], key === 'Cache-Control' && uncached ? 'no-store' : value, key);
  }
  assert.doesNotMatch(res.headers['Content-Security-Policy'], /unsafe-inline|unsafe-eval/);
}
function cleanPage(res, status = 200) {
  assert.equal(res.status, status, res.text);
  assert.match(res.headers['Content-Type'] ?? '', /^text\/html/);
  assert.match(res.headers['Content-Security-Policy'] ?? '', /default-src 'self'/);
  assert.doesNotMatch(res.headers['Content-Security-Policy'] ?? '', /unsafe-inline|unsafe-eval/);
  const tags = (res.text.match(/<[^>]*>/g) ?? []).map(tag => tag.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(res.text, /Ergo|tERG|nanoERG|test coins/i);
}

test('Wave 42 badge helpers: clean file counts, flagged caution, unavailable dust, and fixed errors', () => {
  assert.equal(B.PR_AUDIT_LABEL, 'GitBills Audit');
  for (const n of [0, 1, 2]) {
    const badge = B.prAuditBadge({verdict: 'clean', files_changed: n});
    assert.deepEqual(texts(badge), ['GitBills Audit', `clean · ${n} file${n === 1 ? '' : 's'}`]);
    assert.match(badge, /fill="#2f8f5b"/);
  }
  assert.match(B.prAuditBadge({verdict: 'flagged', files_changed: 2}), /flagged/);
  assert.match(B.prAuditBadge({verdict: 'flagged'}), /fill="#b7791f"/);
  for (const audit of [null, {}, {verdict: 'unknown'}]) {
    assert.match(B.prAuditBadge(audit), /unavailable/);
    assert.match(B.prAuditBadge(audit), /fill="#6b7280"/);
  }
  for (const code of ['pr_not_found', 'invalid_pr_ref']) assert.deepEqual(texts(B.prAuditErrorBadge(code)), ['GitBills Audit', 'not found']);
  for (const error of [null, undefined, 'github_unavailable', 'rate_limited', '<script>hostile</script>']) {
    assert.deepEqual(texts(B.prAuditErrorBadge(error)), ['GitBills Audit', 'unavailable']);
  }
  assert.deepEqual(texts(B.notFoundBadge('pr')), ['GitBills Audit', 'not found']);
});

test('Wave 42 underlying badge renderer strips controls and escapes XML in text and accessibility labels', () => {
  const svg = B.renderBadge('A<&"\'\u0000\u202e\u200b', 'B>\u007f\ud800', '" onload="evil');
  assert.deepEqual(texts(svg), ['A&lt;&amp;&quot;&apos;', 'B&gt;']);
  assert.doesNotMatch(svg, /[\u0000\u007f\u202e\u200b\ud800]/);
  assert.match(svg, /aria-label="A&lt;&amp;&quot;&apos;: B&gt;"/);
  assert.match(svg, /fill="#6b7280"/);
  assert.doesNotMatch(svg, /<script|foreignObject|<image|<a\b|\sonload=|\sstyle=/i);
});

test('Wave 42 badge routes: GET and HEAD serve strict SVG headers and share normalized audit receipts', async () => {
  const w = world();
  const get = await w.call('GET', BADGE);
  badgeHeaders(get);
  assert.match(get.text, /clean · 2 files/);
  const head = await w.call('HEAD', '/badge/pr/Acme/DEMO/42.svg');
  badgeHeaders(head);
  assert.equal(head.text, '');
  assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
  assert.equal((await w.call('GET', API)).status, 200);
  cleanPage(await w.call('GET', '/audit?pr=' + encodeURIComponent('https://github.com/Acme/DEMO/pull/42')));
  assert.equal(w.upstream.calls.length, 2);
});

test('Wave 42 badge failures: safe 404/400 badges, noncacheable 502/503, and unavailable pilot fallback', async () => {
  for (const [upstreamStatus, status] of [[404, 404], [500, 502], [403, 503], [429, 503]]) {
    const w = world({fetchImpl: async () => streamed('private upstream details', {status: upstreamStatus})});
    const res = await w.call('GET', BADGE);
    badgeHeaders(res, status, {uncached: status >= 500});
    assert.match(res.text, status === 404 ? /not found/ : /unavailable/);
    assert.doesNotMatch(res.text, /private upstream details/);
  }
  const w = world();
  for (const url of ['/badge/pr/acme%2Fextra/demo/42.svg', '/badge/pr/acme/demo/10000001.svg']) {
    const res = await w.call('GET', url);
    badgeHeaders(res, 400);
    assert.match(res.text, /not found/);
  }
  for (const url of ['/badge/pr/acme/demo/0.svg', '/badge/pr/acme/demo/042.svg']) assert.equal((await w.call('GET', url)).status, 404);
  assert.equal(w.upstream.calls.length, 0);
  badgeHeaders(await world({unavailable: true}).call('GET', BADGE), 503, {uncached: true});
});

test('Wave 42 cached badges bypass both budgets while API and page cache hits retain their audit charge', async () => {
  const w = world();
  assert.equal((await w.call('GET', API)).status, 200);
  for (let i = 0; i < 30; i++) badgeHeaders(await w.call(i % 2 ? 'HEAD' : 'GET', i % 3 ? BADGE : '/badge/pr/ACME/DEMO/42.svg'));
  for (let i = 0; i < 11; i++) assert.equal((await w.call('GET', i % 2 ? API : '/audit?pr=acme%2Fdemo%2342')).status, 200);
  assert.equal((await w.call('GET', API)).status, 429);
  assert.equal((await w.call('GET', '/audit?pr=acme%2Fdemo%2342')).status, 429);
  badgeHeaders(await w.call('GET', BADGE));
  const missed = await w.call('GET', '/badge/pr/acme/demo/43.svg');
  badgeHeaders(missed, 429, {uncached: true}); retry(missed);
  assert.equal(w.upstream.calls.length, 2);
  const tight = world({config: {pilotIpReadLimitPerMinute: 1}});
  assert.equal((await tight.call('GET', API)).status, 200);
  for (let i = 0; i < 20; i++) badgeHeaders(await tight.call('GET', BADGE));
  assert.equal((await tight.call('GET', API)).status, 429, 'API cache hits still charge the general read budget');
  assert.equal((await tight.call('GET', '/audit?pr=acme%2Fdemo%2342')).status, 429, 'page cache hits still charge the general read budget');
  tight.clock.t += 60_000;
  badgeHeaders(await tight.call('GET', BADGE), 429, {uncached: true});
});

test('Wave 42 badge cache: in-flight successes are free and 60-second expiry fetches again', async () => {
  const upstream = github();
  let release, started;
  const waiting = new Promise(resolve => { release = resolve; });
  const entered = new Promise(resolve => { started = resolve; });
  let first = true;
  const w = world({config: {pilotIpReadLimitPerMinute: 1}, fetchImpl: async (...args) => {
    if (first) { first = false; started(); await waiting; }
    return upstream.fetchImpl(...args);
  }});
  const origin = w.call('GET', API);
  await entered;
  const badges = Array.from({length: 15}, (_, i) => w.call(i % 2 ? 'HEAD' : 'GET', BADGE));
  release();
  assert.equal((await origin).status, 200);
  for (const res of await Promise.all(badges)) badgeHeaders(res);
  assert.equal(upstream.calls.length, 2);
  const expiry = world();
  badgeHeaders(await expiry.call('GET', BADGE));
  expiry.clock.t += 59_999;
  badgeHeaders(await expiry.call('GET', BADGE));
  assert.equal(expiry.upstream.calls.length, 2);
  expiry.clock.t++;
  badgeHeaders(await expiry.call('GET', BADGE));
  assert.equal(expiry.upstream.calls.length, 4);
});

test('Wave 42 failed audit cache entries fall back through ordinary read budgets', async () => {
  let release, started;
  const waiting = new Promise(resolve => { release = resolve; });
  const entered = new Promise(resolve => { started = resolve; });
  const w = world({config: {pilotIpReadLimitPerMinute: 1}, fetchImpl: async () => {
    started(); await waiting; return streamed('failure', {status: 500});
  }});
  const origin = w.call('GET', API);
  await entered;
  const badge = w.call('GET', BADGE);
  release();
  assert.equal((await origin).status, 502);
  badgeHeaders(await badge, 429, {uncached: true});
  badgeHeaders(await w.call('GET', BADGE), 429, {uncached: true});
});

test('Wave 42 page navigation: host-aware audit forms, sample links, badge preview and Markdown embed', async () => {
  const w = world({config: {publicCacheMs: 60_000}});
  for (const [host, base, landing] of [['valun.tech', '/gitbills', '/gitbills'], ['gitbills.com', '', '/'], ['www.gitbills.com', '', '/']]) {
    for (const url of new Set([landing, '/gitbills', `${base}/audit`])) {
      const page = await w.call('GET', url, {host}); cleanPage(page);
      assert.match(page.text, new RegExp(`<form\\b[^>]*action="${base}/audit"`));
      const samples = [...page.text.matchAll(/href="([^"]*\?pr=[^"]+)"/g)].map(match => decode(match[1]));
      assert.ok(samples.length >= 2, 'two sample audit links are shown');
      for (const sample of samples) assert.equal(new URL(sample, `https://${host}`).pathname, `${base}/audit`);
      for (const sample of ['fitzss/valun-open#14', 'fitzss/valun-open#6']) {
        assert.ok(samples.some(link => new URL(link, `https://${host}`).searchParams.get('pr') === sample), `sample ${sample}`);
      }
    }
    const receipt = await w.call('GET', `${base}/audit?pr=acme%2Fdemo%2342`, {host}); cleanPage(receipt);
    assert.match(receipt.text, /<img\b[^>]*src="(?:https:\/\/[^/]+)?\/badge\/pr\/acme\/demo\/42\.svg"/);
    const origin = host === 'valun.tech' ? 'https://valun.tech' : 'https://gitbills.com';
    assert.ok(decode(receipt.text).includes(`[![GitBills Audit](${origin}${BADGE})](${origin}${base}/audit?pr=acme%2Fdemo%2342)`),
      'copyable Markdown uses the correct origin, badge, and receipt path');
    const topup = await w.call('GET', `${base}/topup`, {host}); cleanPage(topup);
    assert.match(topup.text, new RegExp(`<form\\b[^>]*action="${base}/topup"`));
    assert.match(topup.text, /<form\b[^>]*method="post"/i);
    for (const field of ['pack', 'handle', 'repo_issue']) assert.match(topup.text, new RegExp(`name="${field}"`));
  }
});

test('Wave 42 quote helpers: strict identifiers, missing lookup, and shallow copies protect stored receipts', () => {
  const w = world();
  const quote = createTopupQuote(w.pilot, {pack: 'starter_20'});
  assert.ok(QUOTE_ID_RE.test(quote.quote_id));
  const found = getTopupQuote(w.pilot, quote.quote_id);
  assert.deepEqual(found, quote);
  assert.notEqual(found, quote);
  found.credits = 999;
  assert.equal(getTopupQuote(w.pilot, quote.quote_id).credits, 20);
  for (const id of [null, undefined, {}, '', 'vq_0000000000000000', 'vq_ABCDEF0000000000', quote.quote_id + '\n', quote.quote_id + '/extra']) {
    assert.throws(() => getTopupQuote(w.pilot, id), error => error.status === 404, String(id));
  }
});

test('Wave 42 form parser: known unique names, trimmed values, optional blanks, and duplicate rejection', () => {
  assert.deepEqual(parseTopupFormBody('pack=+starter_20+&handle=+alice-dev+&repo_issue=+acme%2Fdemo%2342+'),
    {pack: 'starter_20', handle: 'alice-dev', repo_issue: 'acme/demo#42'});
  assert.deepEqual(parseTopupFormBody('pack=starter_20&handle=+++&repo_issue='), {pack: 'starter_20'});
  for (const raw of ['pack=starter_20&extra=x', 'pack=starter_20&pack=starter_20', 'pack=starter_20&handle=&handle=',
    'pack=starter_20&repo_issue=&repo_issue=', 'pack=starter_20&%70ack=maintainer_50', 'pack=starter_20&__proto__=x']) {
    assert.throws(() => parseTopupFormBody(raw), error => error.status === 400, raw);
  }
});

test('Wave 42 quote reads: GET and HEAD, missing records, and throttles all retain public CORS', async () => {
  const w = world({config: {pilotIpReadLimitPerMinute: 3}});
  const created = await w.call('POST', QUOTES, {body: {pack: 'starter_20', handle: 'alice-dev'}});
  assert.equal(created.status, 201, created.text);
  const quote = json(created), url = `${QUOTES}/${quote.quote_id}`;
  const get = await w.call('GET', url);
  assert.equal(get.status, 200); assert.deepEqual(json(get), quote); assert.equal(get.headers['Access-Control-Allow-Origin'], '*');
  const head = await w.call('HEAD', url);
  assert.equal(head.status, 200); assert.equal(head.text, ''); assert.equal(head.headers['Access-Control-Allow-Origin'], '*');
  assert.equal(head.headers['Content-Length'], get.headers['Content-Length']);
  const missing = await w.call('GET', `${QUOTES}/vq_0000000000000000`);
  assert.equal(missing.status, 404); assert.equal(missing.headers['Access-Control-Allow-Origin'], '*');
  const limited = await w.call('GET', url);
  assert.equal(limited.status, 429); assert.ok(json(limited).retry_after_ms > 0); assert.equal(limited.headers['Access-Control-Allow-Origin'], '*');
  const authenticatedPublicRead = await w.call('GET', url, {ip: '192.0.2.11', headers: {authorization: 'Bearer made-up-token'}});
  assert.equal(authenticatedPublicRead.status, 200); assert.equal(authenticatedPublicRead.headers['Access-Control-Allow-Origin'], '*');
  const invalid = world();
  for (const method of ['GET', 'HEAD']) for (const id of ['invalid-quote-marker', 'vq_ABCDEF0000000000', 'vq_123']) {
    const res = await invalid.call(method, `${QUOTES}/${id}`, {headers: {authorization: 'Bearer made-up-token'}});
    assert.equal(res.status, 404); assert.equal(res.headers['Access-Control-Allow-Origin'], '*');
    assert.doesNotMatch(res.text, /invalid-quote-marker/);
  }
});

const CHECKOUT_ENV = ['GITBILLS_STRIPE_STARTER_URL', 'GITBILLS_STRIPE_MAINTAINER_URL', 'GITBILLS_LN_CHECKOUT_URL'];
async function checkoutEnv(values, fn) {
  const old = Object.fromEntries(CHECKOUT_ENV.map(key => [key, process.env[key]]));
  try {
    for (const key of CHECKOUT_ENV) { if (values[key] === undefined) delete process.env[key]; else process.env[key] = values[key]; }
    await fn();
  } finally {
    for (const key of CHECKOUT_ENV) { if (old[key] === undefined) delete process.env[key]; else process.env[key] = old[key]; }
  }
}

test('Wave 42 browser topup: host-aware 303, complete durable receipt, optional checkout and honest disclosure', async () => {
  for (const checkout of [null, 'https://checkout.example/pay?pack=starter&source=form']) await checkoutEnv(
    checkout ? {GITBILLS_STRIPE_STARTER_URL: checkout} : {}, async () => {
      const w = world();
      for (const [host, base] of [['valun.tech', '/gitbills'], ['gitbills.com', ''], ['www.gitbills.com', '']]) {
        const result = await w.form('pack=starter_20&handle=alice-dev&repo_issue=Acme%2FDEMO%2342', {host, url: `${base}/topup`});
        assert.equal(result.status, 303, result.text);
        assert.match(result.headers.Location, new RegExp(`^${base}/topup\\?quote=vq_[0-9a-f]{16}$`));
        const quoteId = new URL(result.headers.Location, `https://${host}`).searchParams.get('quote');
        const quote = getTopupQuote(w.pilot, quoteId);
        const page = await w.call('GET', result.headers.Location, {host}); cleanPage(page);
        const receipt = /<section class="quote-receipt"[^>]*>([\s\S]*?)<\/section>/.exec(page.text)?.[1];
        assert.ok(receipt, 'quote is shown in a distinct receipt section');
        const visible = decode(receipt);
        assert.match(visible, /Order Quote Receipt/);
        for (const value of [quoteId, 'Starter Pack', quote.handle, quote.repo_issue, quote.created_at, quote.checkout_mode, quote.disclosure, '20', '10000', '2000']) {
          assert.ok(visible.includes(String(value)), `receipt shows ${value}`);
        }
        assert.match(visible, /\$10\.00/);
        assert.match(page.text, /does not issue Credits/i);
        assert.match(page.text, /operator confirmation/i);
        assert.ok(page.text.includes(`${QUOTES}/${quoteId}`), 'receipt links to its public JSON record');
        if (checkout) assert.ok(decode(page.text).includes(`href="${checkout}"`));
        else assert.equal(quote.checkout_url, null);
        assert.equal(new Pilot({store: new PilotStore(w.dir), basis: w.basis}).s.gitbills_quotes.some(q => q.quote_id === quoteId), true);
      }
      assert.equal(Object.keys(w.pilot.s.participants).length, 0);
      assert.equal(Object.keys(w.pilot.s.deals).length, 0);
    });
});

test('Wave 42 browser topup: blanks are optional and allowed fetch-site values submit once', async () => {
  const w = world();
  for (const site of [undefined, 'same-origin', 'none']) {
    const result = await w.form('pack=maintainer_50&handle=+++&repo_issue=', {headers: site ? {'sec-fetch-site': site} : {}});
    assert.equal(result.status, 303, result.text);
    const quote = getTopupQuote(w.pilot, new URL(result.headers.Location, 'https://gitbills.com').searchParams.get('quote'));
    assert.equal(quote.handle, null); assert.equal(quote.repo_issue, null); assert.equal(quote.credits, 50);
  }
});

test('Wave 42 quote receipts refuse unsafe checkout links in persisted records', async () => {
  const w = world();
  const quote = createTopupQuote(w.pilot, {pack: 'starter_20'});
  for (const checkout of ['javascript:alert(1)', 'http://checkout.example/pay', 'https://user:secret@checkout.example/pay', 'malformed-link']) {
    quote.checkout_url = checkout;
    const page = await w.call('GET', '/topup?quote=' + quote.quote_id); cleanPage(page);
    assert.doesNotMatch(page.text, /Continue to checkout/);
    assert.equal(decode(page.text).includes(`href="${checkout}"`), false);
  }
});

test('Wave 42 browser topup: invalid fields, unknown keys and duplicates fail without reflecting input', async () => {
  const w = world(), hostile = '<script>raw-input-marker</script>', secret = 'ghp_' + 'x'.repeat(36);
  for (const raw of ['', 'pack=unknown', `pack=${encodeURIComponent(hostile)}`, `pack=starter_20&handle=${encodeURIComponent(hostile)}`,
    'pack=starter_20&handle=Alice', 'pack=starter_20&repo_issue=acme%2Fdemo%230', 'pack=starter_20&extra=raw-input-marker',
    'pack=starter_20&pack=maintainer_50', 'pack=starter_20&handle=&handle=', 'pack=starter_20&repo_issue=&repo_issue=',
    'pack=starter_20&handle=' + secret]) {
    const res = await w.form(raw); cleanPage(res, 400);
    assert.doesNotMatch(res.text, /raw-input-marker|&lt;script&gt;/);
    assert.equal(res.text.includes(secret), false);
  }
  assert.equal(w.pilot.s.gitbills_quotes?.length ?? 0, 0);
});

test('Wave 42 browser topup: exact Origin host, safe fetch-site and form content type are required', async () => {
  const w = world();
  for (const origin of [undefined, '', 'null', 'https://elsewhere.example', 'https://gitbills.com.evil.test',
    'https://gitbills.com@evil.test', 'not an origin']) {
    assert.equal((await w.form('pack=starter_20', {headers: {origin}})).status, 403, String(origin));
  }
  for (const site of ['cross-site', 'same-site', 'unexpected']) {
    assert.equal((await w.form('pack=starter_20', {headers: {'sec-fetch-site': site}})).status, 403, site);
  }
  for (const type of [undefined, 'application/json', 'text/plain', 'multipart/form-data']) {
    assert.equal((await w.form('pack=starter_20', {headers: {'content-type': type}})).status, 400, String(type));
  }
  assert.equal(w.pilot.s.gitbills_quotes?.length ?? 0, 0);
  assert.equal((await w.form('pack=starter_20', {headers: {'content-type': 'application/x-www-form-urlencoded; charset=UTF-8'}})).status, 303);
  assert.equal((await w.form('pack=starter_20', {host: 'valun.tech', url: '/topup'})).status, 404, 'short alias stays host scoped');
});

test('Wave 42 browser topup: byte bounds cover declared, streamed and multibyte bodies', async () => {
  const w = world();
  const exact = 'pack=starter_20&handle=' + '+'.repeat(4096 - Buffer.byteLength('pack=starter_20&handle='));
  assert.equal(Buffer.byteLength(exact), 4096);
  assert.equal((await w.form(exact)).status, 303, 'exactly 4096 bytes are allowed');
  assert.equal((await w.form(exact + '+')).status, 413);
  assert.equal((await w.form(exact + '+', {headers: {'content-length': '4097'}})).status, 413);
  assert.equal((await w.form(undefined, {chunks: [Buffer.from(exact.slice(0, 2048)), Buffer.from(exact.slice(2048)), Buffer.from('+')]})).status, 413);
  const unicode = 'pack=starter_20&handle=' + 'é'.repeat(2200);
  assert.ok(unicode.length < 4096 && Buffer.byteLength(unicode) > 4096);
  assert.equal((await w.form(unicode)).status, 413);
});

test('Wave 42 browser topup: shared write budgets return Retry-After, and quote misses never reflect query values', async () => {
  const w = world({config: {pilotIpWriteLimitPerMinute: 1}});
  assert.equal((await w.form()).status, 303);
  const limited = await w.form(); retry(limited); cleanPage(limited, 429);
  assert.equal((await w.call('POST', QUOTES, {body: {pack: 'starter_20'}})).status, 429, 'JSON and form share the address write budget');
  for (const value of ['', 'vq_0000000000000000', '<script>missing-quote-marker</script>', 'vq_ABCDEF0000000000']) {
    const missing = await w.call('GET', '/topup?quote=' + encodeURIComponent(value)); cleanPage(missing, 404);
    assert.match(missing.text, /Quote not found/);
    assert.doesNotMatch(missing.text, /missing-quote-marker/);
  }
});

test('Wave 42 local browser forms retain the existing local host and JSON-write refusals', async () => {
  const dir = temporaryDirectory();
  const source = `
    const {parentPort} = await import('node:worker_threads');
    const {Readable} = await import('node:stream');
    const {Pilot, PilotStore} = await import(${JSON.stringify(new URL('../lib/pilot/core.mjs', import.meta.url).href)});
    const {createPilotRoutes} = await import(${JSON.stringify(new URL('../lib/pilot/http.mjs', import.meta.url).href)});
    const {createHandler} = await import(${JSON.stringify(new URL('../lib/http.mjs', import.meta.url).href)});
    const pilot = new Pilot({store: new PilotStore(${JSON.stringify(dir)}), basis: {capabilities: async () => ({})}});
    const cfg = {pilotRateLimitPerMinute: 100, pilotReadLimitPerMinute: 100};
    const handler = createHandler({service: {}, mcp: {}, cfg, publicDir: ${JSON.stringify(path.join(ROOT, 'public'))}, pilotRoutes: createPilotRoutes({pilot, cfg})});
    const results = [];
    for (const host of ['foreign.example', '127.0.0.1:4320']) {
      const req = Readable.from([Buffer.from('pack=starter_20')]);
      Object.assign(req, {method: 'POST', url: '/gitbills/topup', headers: {host, origin: 'http://' + host,
        'content-type': 'application/x-www-form-urlencoded', 'content-length': '15'}, socket: {remoteAddress: '127.0.0.1'}});
      const result = {};
      await handler(req, {writeHead(status) { result.status = status; }, end(body) { result.text = String(body); }});
      results.push(result);
    }
    parentPort.postMessage({results, quotes: pilot.s.gitbills_quotes?.length ?? 0});
  `;
  const output = await new Promise((resolve, reject) => {
    const worker = new Worker(`(async () => {${source}})().catch(error => { throw error; });`, {eval: true,
      env: {...process.env, VALUN_ENVIRONMENT: 'local', PILOT_NETWORK: 'valun-pilot-1', VALUN_PUBLIC_ORIGIN: 'http://127.0.0.1:4320'}});
    worker.once('message', resolve);
    worker.once('error', reject);
    worker.once('exit', code => { if (code) reject(new Error(`Local environment worker exited ${code}`)); });
  });
  assert.deepEqual(output.results.map(result => result.status), [403, 415]);
  assert.equal(output.quotes, 0);
});
