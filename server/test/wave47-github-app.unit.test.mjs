import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac, generateKeyPairSync, verify} from 'node:crypto';
import {
  buildGitHubAppManifest, renderGitHubAppInstallPage, verifyGitHubWebhookSignature,
  createGitHubAppJwt, handleGitHubWebhookEvent,
} from '../lib/pilot/gitbills-github-app.mjs';

const ORIGIN = 'https://gitbills.example';
const T0 = Date.parse('2026-12-02T20:00:00.000Z'), TS = T0 / 1000, ISO = new Date(T0).toISOString();
const SECRET = 'wave47-test-webhook-secret', SHA = 'a'.repeat(40);
const PERMISSIONS = {metadata: 'read', pull_requests: 'write', checks: 'write', issues: 'read'};
const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048});
const PEM = privateKey.export({type: 'pkcs8', format: 'pem'});
const invalid = error => error instanceof TypeError && error.code === 'invalid_field' && error.status === 400;
const digest = (body, secret = SECRET) => 'sha256=' + createHmac('sha256', secret).update(body).digest('hex');
const decodeHtml = text => text.replace(/&#x([\da-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replaceAll('&quot;', '"')
  .replaceAll('&apos;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');

function world(state = {}) {
  const saves = {count: 0};
  return {saves, pilot: {s: state, now: () => T0, save() { saves.count++; }}};
}
const installationPayload = (action = 'created', extra = {}) => ({
  action, installation: {id: 42, account: {login: 'Acme'}, repository_selection: 'selected'}, ...extra,
});
const prPayload = (action = 'opened', extra = {}) => ({
  action, number: 7, installation: {id: 42}, repository: {full_name: 'Acme/Demo'},
  pull_request: {number: 7, head: {sha: SHA.toUpperCase()}, html_url: 'https://untrusted.invalid/pull/7'}, ...extra,
});
const issuePayload = (extra = {}) => ({
  action: 'labeled', label: {name: 'gitbill'}, installation: {id: 42}, repository: {full_name: 'Acme/Demo'},
  issue: {number: 9, html_url: 'https://untrusted.invalid/issues/9'}, ...extra,
});
const dispatch = (pilot, eventName, deliveryId, payload) => handleGitHubWebhookEvent({eventName, deliveryId, payload, pilot});
const install = (pilot, id = 'install-1', payload = installationPayload()) => dispatch(pilot, 'installation', id, payload);
const pr = (pilot, id = 'pr-1', payload = prPayload()) => dispatch(pilot, 'pull_request', id, payload);
const issue = (pilot, id = 'issue-1', payload = issuePayload()) => dispatch(pilot, 'issues', id, payload);
function unchanged(w, snapshot, saves = 0) {
  assert.deepEqual(w.pilot.s, snapshot);
  assert.equal(w.saves.count, saves);
}

test('Wave 47 manifest: exact least-privilege permissions, events and onboarding endpoints', () => {
  const manifest = buildGitHubAppManifest({origin: ORIGIN});
  assert.equal(manifest.name, 'GitBills'); assert.equal(manifest.url, ORIGIN);
  assert.deepEqual(manifest.default_permissions, PERMISSIONS);
  assert.deepEqual(manifest.default_events, ['pull_request', 'issues']);
  assert.deepEqual(manifest.hook_attributes, {url: ORIGIN + '/pilot/v1/github/webhook', active: true});
  assert.equal(manifest.redirect_url, ORIGIN + '/install/callback');
  assert.equal(manifest.setup_url, ORIGIN + '/install');
  assert.equal(manifest.public, true); assert.equal(manifest.request_oauth_on_install, false);
  assert.equal(Object.hasOwn(manifest, 'callback_urls'), false);
  assert.equal(Object.hasOwn(manifest, 'callback_url'), false);
});

test('Wave 47 manifest: custom names and endpoint URLs are preserved', () => {
  const manifest = buildGitHubAppManifest({origin: ORIGIN, appName: 'Bills for Teams',
    webhookUrl: 'https://hooks.example/github', callbackUrl: 'https://setup.example/return?step=1&done=2'});
  assert.equal(manifest.name, 'Bills for Teams');
  assert.equal(manifest.hook_attributes.url, 'https://hooks.example/github');
  assert.equal(manifest.redirect_url, 'https://setup.example/return?step=1&done=2');
  assert.deepEqual(manifest.default_permissions, PERMISSIONS);
});

test('Wave 47 manifest: HTTP loopback origins support local development', () => {
  for (const origin of ['http://localhost:3000', 'http://127.0.0.1:3000', 'http://[::1]:3000']) {
    const manifest = buildGitHubAppManifest({origin});
    assert.equal(manifest.url, origin);
    assert.equal(manifest.hook_attributes.url, origin + '/pilot/v1/github/webhook');
  }
});

test('Wave 47 manifest: insecure, credential-bearing and non-origin inputs are rejected', () => {
  for (const origin of [undefined, null, '', 'https://', 'http://example.com', 'file:///tmp/bills',
    'javascript:alert(1)', 'https://user:pass@example.com', 'https://example.com/path',
    'https://example.com?next=1', 'https://example.com#fragment', ' https://example.com',
    'https://example.com ', 'https://example.com\n', 'https://example.com\r', 'https://exam\tple.com'])
    assert.throws(() => buildGitHubAppManifest({origin}), invalid, String(origin));
});

test('Wave 47 manifest: unsafe webhook and redirect overrides are rejected', () => {
  for (const field of ['webhookUrl', 'callbackUrl'])
    for (const value of ['javascript:alert(1)', 'http://remote.example/path', 'https://a:b@example.com/path',
      'https://example.com/path#fragment', '//example.com/path', ' https://example.com/path',
      'https://example.com/path\r\n', 'https://exam\tple.com/path'])
      assert.throws(() => buildGitHubAppManifest({origin: ORIGIN, [field]: value}), invalid, field + ': ' + value);
});

test('Wave 47 manifest: caller mutation cannot broaden future permissions or events', () => {
  const first = buildGitHubAppManifest({origin: ORIGIN});
  try { first.default_permissions.contents = 'write'; first.default_events.push('push'); }
  catch (error) { assert.ok(error instanceof TypeError); }
  const second = buildGitHubAppManifest({origin: ORIGIN});
  assert.deepEqual(second.default_permissions, PERMISSIONS);
  assert.deepEqual(second.default_events, ['pull_request', 'issues']);
  assert.notEqual(first, second);
});

test('Wave 47 install HTML: static form and restrictive CSP require no inline code', () => {
  const html = renderGitHubAppInstallPage({origin: ORIGIN});
  assert.equal(typeof html, 'string');
  assert.match(html, /<form\b[^>]*method=["']post["']/i);
  assert.match(html, /action=["']https:\/\/github\.com\/settings\/apps\/new["']/i);
  assert.match(html, /http-equiv=["']Content-Security-Policy["']/i);
  assert.match(decodeHtml(html), /default-src 'none'/);
  assert.match(decodeHtml(html), /form-action https:\/\/github\.com/);
  assert.doesNotMatch(html, /<(?:script|style)\b|\son[a-z]+\s*=|\sstyle\s*=|javascript:/i);
  assert.match(html, /type=["']submit["']/i);
});

test('Wave 47 install HTML: escaped hidden manifest round-trips metacharacters losslessly', () => {
  const options = {origin: ORIGIN, appName: 'Bills <&"\' >', callbackUrl: ORIGIN + '/return?a=1&b=2'};
  const html = renderGitHubAppInstallPage(options);
  const input = [...html.matchAll(/<input\b[^>]*>/gi)].map(match => match[0])
    .find(tag => /\bname=["']manifest["']/.test(tag));
  assert.ok(input, 'manifest input is present'); assert.match(input, /\btype=["']hidden["']/);
  const value = /\bvalue="([^"]*)"/.exec(input)?.[1];
  assert.ok(value, 'manifest is in a quoted attribute');
  assert.deepEqual(JSON.parse(decodeHtml(value)), buildGitHubAppManifest(options));
  assert.equal(html.includes('<&'), false);
  assert.doesNotMatch(html, /<script\b|\sonerror\s*=/i);
});

test('Wave 47 install HTML: state has strict bounds and cannot change the form destination', () => {
  for (const state of ['A_-' + 's'.repeat(13), 's'.repeat(128)])
    assert.ok(renderGitHubAppInstallPage({origin: ORIGIN, state})
      .includes('https://github.com/settings/apps/new?state=' + encodeURIComponent(state)));
  for (const state of ['', 's'.repeat(15), 's'.repeat(129), 's'.repeat(15) + '&', 's'.repeat(15) + ' ',
    's'.repeat(16) + '\n', 's'.repeat(16) + '\r', null, 42])
    assert.throws(() => renderGitHubAppInstallPage({origin: ORIGIN, state}), invalid);
});

test('Wave 47 HMAC: exact UTF-8 bytes, whitespace and trailing newline verify', () => {
  const body = Buffer.from('{\n  "message": "caf\u00e9 \ud83d\ude80", "action": "opened"\n}\n');
  assert.equal(verifyGitHubWebhookSignature(body, digest(body), SECRET), true);
  assert.equal(verifyGitHubWebhookSignature(Buffer.alloc(0), digest(Buffer.alloc(0)), SECRET), true);
});

test('Wave 47 HMAC: changed bytes, reserialized JSON and another secret fail verification', () => {
  const body = Buffer.from('{ "action": "opened", "n": 1 }\n'), signature = digest(body);
  for (const other of [Buffer.from(JSON.stringify(JSON.parse(body))), Buffer.concat([body, Buffer.from(' ')]),
    Buffer.from('{ "action": "closed", "n": 1 }\n')])
    assert.equal(verifyGitHubWebhookSignature(other, signature, SECRET), false);
  assert.equal(verifyGitHubWebhookSignature(body, signature, SECRET + '-wrong'), false);
});

test('Wave 47 HMAC: malformed headers fail without unsafe comparison length errors', () => {
  const body = Buffer.from('{}'), valid = digest(body);
  for (const signature of [undefined, null, 42, [], [valid], '', 'sha256=', 'sha1=' + 'a'.repeat(40),
    valid.toUpperCase(), 'sha256=' + 'a'.repeat(63), 'sha256=' + 'a'.repeat(65), 'sha256=' + 'g'.repeat(64),
    ' ' + valid, valid + ' ', valid + '\n', valid + '\r', valid + '\r\n', valid + ',' + valid])
    assert.equal(verifyGitHubWebhookSignature(body, signature, SECRET), false, String(signature));
});

test('Wave 47 HMAC: non-byte bodies and empty or invalid secrets fail closed', () => {
  const body = Buffer.from('{}'), signature = digest(body);
  for (const invalidBody of ['{}', {}, [], null, undefined, body.buffer])
    assert.equal(verifyGitHubWebhookSignature(invalidBody, signature, SECRET), false);
  for (const secret of ['', null, undefined, 42, {}, [], Buffer.alloc(0), new Uint8Array(0)])
    assert.equal(verifyGitHubWebhookSignature(body, signature, secret), false);
});

test('Wave 47 HMAC: body and secret Uint8Array offsets are honored exactly', () => {
  const backing = Buffer.from('prefix{"ok":true}suffix');
  const body = new Uint8Array(backing.buffer, backing.byteOffset + 6, 11);
  const secretBacking = Buffer.from('before-secret-after');
  const secret = new Uint8Array(secretBacking.buffer, secretBacking.byteOffset + 7, 6);
  assert.equal(Buffer.from(body).toString(), '{"ok":true}');
  assert.equal(Buffer.from(secret).toString(), 'secret');
  assert.equal(verifyGitHubWebhookSignature(body, digest(body, secret), secret), true);
  assert.equal(verifyGitHubWebhookSignature(backing, digest(body, secret), secret), false);
});

test('Wave 47 HMAC: uppercase hex is accepted while the algorithm prefix stays exact', () => {
  const body = Buffer.from('{}'), signature = digest(body);
  assert.equal(verifyGitHubWebhookSignature(body, 'sha256=' + signature.slice(7).toUpperCase(), SECRET), true);
  assert.equal(verifyGitHubWebhookSignature(body, 'SHA256=' + signature.slice(7), SECRET), false);
});

test('Wave 47 JWT: RS256 header and exact backdated ten-minute claims are emitted', () => {
  const parts = createGitHubAppJwt({appId: 12345, privateKeyPem: PEM, nowSec: TS}).split('.');
  assert.equal(parts.length, 3);
  for (const part of parts) assert.match(part, /^[A-Za-z0-9_-]+$/);
  assert.deepEqual(JSON.parse(Buffer.from(parts[0], 'base64url')), {alg: 'RS256', typ: 'JWT'});
  assert.deepEqual(JSON.parse(Buffer.from(parts[1], 'base64url')), {iat: TS - 60, exp: TS + 540, iss: '12345'});
});

test('Wave 47 JWT: public-key verification succeeds and a changed payload fails', () => {
  const [header, payload, signature] = createGitHubAppJwt({appId: '12345', privateKeyPem: PEM, nowSec: TS}).split('.');
  assert.equal(verify('RSA-SHA256', Buffer.from(header + '.' + payload), publicKey, Buffer.from(signature, 'base64url')), true);
  const changed = Buffer.from(JSON.stringify({iss: 'other', iat: TS - 60, exp: TS + 540})).toString('base64url');
  assert.equal(verify('RSA-SHA256', Buffer.from(header + '.' + changed), publicKey, Buffer.from(signature, 'base64url')), false);
});

test('Wave 47 JWT: invalid app IDs and unsafe clock values are refused', () => {
  for (const appId of [undefined, null, '', 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, '0', '-2', '1e3',
    '12x', ' 12', '12\n', '12\r', {}])
    assert.throws(() => createGitHubAppJwt({appId, privateKeyPem: PEM, nowSec: TS}), invalid, String(appId));
  for (const nowSec of [0, 59, -1, 60.5, NaN, Infinity, '60', Number.MAX_SAFE_INTEGER])
    assert.throws(() => createGitHubAppJwt({appId: 12, privateKeyPem: PEM, nowSec}), invalid, String(nowSec));
  const payload = createGitHubAppJwt({appId: 12, privateKeyPem: PEM, nowSec: 60}).split('.')[1];
  assert.equal(JSON.parse(Buffer.from(payload, 'base64url')).iat, 0);
});

test('Wave 47 JWT: EC, public-only, undersized RSA and RSA-PSS keys are refused', () => {
  const ec = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
  const small = generateKeyPairSync('rsa', {modulusLength: 1024});
  const pss = generateKeyPairSync('rsa-pss', {modulusLength: 2048});
  const keys = [publicKey.export({type: 'spki', format: 'pem'}),
    ...[ec, small, pss].map(pair => pair.privateKey.export({type: 'pkcs8', format: 'pem'}))];
  for (const privateKeyPem of keys)
    assert.throws(() => createGitHubAppJwt({appId: 12, privateKeyPem, nowSec: TS}), invalid);
});

test('Wave 47 JWT: malformed keys produce safe errors without private material', () => {
  const marker = 'private-key-material-wave47';
  for (const privateKeyPem of [undefined, null, '', {}, marker,
    '-----BEGIN PRIVATE KEY-----\n' + marker + '\n-----END PRIVATE KEY-----'])
    assert.throws(() => createGitHubAppJwt({appId: 12, privateKeyPem, nowSec: TS}), error => {
      assert.ok(invalid(error)); assert.equal(error.message.includes(marker), false);
      assert.equal(error.message.includes('-----BEGIN'), false); return true;
    });
});

test('Wave 47 installation: created stores only normalized metadata and delivery', () => {
  const w = world(), result = install(w.pilot);
  assert.equal(result.duplicate, false); assert.equal(result.handled, true);
  assert.deepEqual(w.pilot.s.gitbills_github_installations, [{installation_id: 42, account: 'Acme',
    repository_selection: 'selected', status: 'active', updated_at: ISO}]);
  assert.deepEqual(w.pilot.s.gitbills_github_deliveries, ['install-1']);
  assert.equal(w.saves.count, 1);
});

test('Wave 47 installation: absent account and repository selection normalize to null', () => {
  const w = world();
  install(w.pilot, 'minimal-install', installationPayload('created', {installation: {id: 43}}));
  assert.deepEqual(w.pilot.s.gitbills_github_installations, [{installation_id: 43, account: null,
    repository_selection: null, status: 'active', updated_at: ISO}]);
});

test('Wave 47 installation: suspend, unsuspend and permission acceptance update one record', () => {
  const w = world(); install(w.pilot);
  for (const [action, status] of [['suspend', 'suspended'], ['unsuspend', 'active'], ['new_permissions_accepted', 'active']]) {
    install(w.pilot, 'delivery-' + action, installationPayload(action, {
      installation: {id: 42, account: {login: 'Updated'}, repository_selection: 'all'},
    }));
    assert.equal(w.pilot.s.gitbills_github_installations.length, 1);
    assert.deepEqual(w.pilot.s.gitbills_github_installations[0], {installation_id: 42, account: 'Updated',
      repository_selection: 'all', status, updated_at: ISO});
  }
  assert.equal(w.saves.count, 4);
});

test('Wave 47 installation: deletion removes only the addressed installation', () => {
  const w = world(); install(w.pilot);
  install(w.pilot, 'other-install', installationPayload('created', {installation: {id: 43}}));
  assert.equal(install(w.pilot, 'delete-install', installationPayload('deleted')).handled, true);
  assert.deepEqual(w.pilot.s.gitbills_github_installations.map(row => row.installation_id), [43]);
  assert.equal(w.pilot.s.gitbills_github_deliveries.at(-1), 'delete-install');
  assert.equal(w.saves.count, 3);
});

test('Wave 47 installation: malformed supported metadata never mutates state', () => {
  for (const installation of [undefined, null, [], {}, {id: 0}, {id: -1}, {id: 1.5}, {id: '42'},
    {id: Number.MAX_SAFE_INTEGER + 1}, {id: 42, account: {login: ''}},
    {id: 42, account: {login: 'Acme\n'}}, {id: 42, account: {login: 'Acme\r'}},
    {id: 42, repository_selection: 'everything'}]) {
    const w = world();
    assert.throws(() => install(w.pilot, 'invalid-install', installationPayload('created', {installation})), invalid);
    unchanged(w, {});
  }
});

test('Wave 47 pull request: opened queues canonical metadata and ignores payload URLs', () => {
  const w = world(), result = pr(w.pilot);
  const expected = {kind: 'audit_pr', event: 'pull_request', action: 'opened', delivery_id: 'pr-1',
    installation_id: 42, repo: 'acme/demo', pull_number: 7, head_sha: SHA,
    pr_url: 'https://github.com/acme/demo/pull/7', received_at: ISO};
  assert.equal(result.duplicate, false); assert.equal(result.handled, true);
  assert.deepEqual(result.queued, expected); assert.deepEqual(w.pilot.s.gitbills_github_queue, [expected]);
  assert.deepEqual(w.pilot.s.gitbills_github_deliveries, ['pr-1']); assert.equal(w.saves.count, 1);
});

test('Wave 47 pull request: synchronize accepts a new head without a top-level number', () => {
  const w = world(), payload = prPayload('synchronize', {pull_request: {number: 7, head: {sha: 'B'.repeat(40)}}});
  delete payload.number;
  const result = pr(w.pilot, 'pr-sync', payload);
  assert.equal(result.queued.action, 'synchronize'); assert.equal(result.queued.head_sha, 'b'.repeat(40));
  assert.equal(result.queued.pull_number, 7); assert.equal(w.saves.count, 1);
});

test('Wave 47 pull request: returned queue metadata is detached from stored state', () => {
  const w = world(), result = pr(w.pilot);
  assert.notEqual(result.queued, w.pilot.s.gitbills_github_queue[0]);
  result.queued.repo = 'attacker/repo'; result.queued.head_sha = '0'.repeat(40);
  assert.equal(w.pilot.s.gitbills_github_queue[0].repo, 'acme/demo');
  assert.equal(w.pilot.s.gitbills_github_queue[0].head_sha, SHA);
});

test('Wave 47 pull request: unrelated actions do not enqueue or consume delivery IDs', () => {
  for (const action of ['closed', 'edited', 'reopened', 'labeled', 'ready_for_review']) {
    const w = world(), result = pr(w.pilot, 'ignored-pr', {action});
    assert.equal(result.handled, false); assert.equal(result.duplicate, false); unchanged(w, {});
  }
});

test('Wave 47 pull request: malformed identity, head and repository metadata fail atomically', () => {
  const base = prPayload();
  const invalidPayloads = [{...base, installation: {id: 0}}, {...base, repository: null},
    ...['bad', 'acme/demo/extra', 'https://github.com/acme/demo', 'acme/../demo', 'acme/demo;echo',
      'acme/demo\n', 'acme/demo\r'].map(full_name => ({...base, repository: {full_name}})),
    {...base, pull_request: null}, {...base, pull_request: {number: 0, head: {sha: SHA}}},
    {...base, pull_request: {number: '7', head: {sha: SHA}}}, {...base, number: 8},
    ...['', 'a'.repeat(39), 'a'.repeat(41), 'g'.repeat(40), SHA + '\n', SHA + '\r']
      .map(sha => ({...base, pull_request: {number: 7, head: {sha}}}))];
  for (const payload of invalidPayloads) {
    const w = world(); assert.throws(() => pr(w.pilot, 'bad-pr', payload), invalid); unchanged(w, {});
  }
});

test('Wave 47 issue: exact gitbill label queues a canonical issue launch', () => {
  const w = world(), result = issue(w.pilot);
  const expected = {kind: 'launch_issue', event: 'issues', action: 'labeled', delivery_id: 'issue-1',
    installation_id: 42, repo: 'acme/demo', issue_number: 9,
    issue_url: 'https://github.com/acme/demo/issues/9', received_at: ISO};
  assert.equal(result.handled, true); assert.deepEqual(result.queued, expected);
  assert.deepEqual(w.pilot.s.gitbills_github_queue, [expected]);
  assert.deepEqual(w.pilot.s.gitbills_github_deliveries, ['issue-1']); assert.equal(w.saves.count, 1);
});

test('Wave 47 issue: other labels, actions and PR issue objects are ignored', () => {
  for (const payload of [issuePayload({action: 'opened'}), issuePayload({action: 'unlabeled'}),
    issuePayload({label: {name: 'GitBill'}}), issuePayload({label: {name: 'gitbills'}}),
    issuePayload({label: {name: ' gitbill'}}), issuePayload({label: undefined}), issuePayload({label: null}),
    issuePayload({issue: {number: 9, pull_request: {url: 'https://api.github.com/x'}}})]) {
    const w = world(), result = issue(w.pilot, 'ignored-issue', payload);
    assert.equal(result.duplicate, false); assert.equal(result.handled, false); unchanged(w, {});
  }
});

test('Wave 47 issue: malformed relevant payloads fail without poisoning retry IDs', () => {
  for (const extra of [{installation: {id: 0}}, {repository: {full_name: 'bad'}}, {issue: null},
    {issue: {}}, {issue: {number: 0}}, {issue: {number: '9'}}, {issue: {number: Number.MAX_SAFE_INTEGER + 1}}]) {
    const w = world(); assert.throws(() => issue(w.pilot, 'retry-issue', issuePayload(extra)), invalid);
    unchanged(w, {}); assert.equal(issue(w.pilot, 'retry-issue').handled, true); assert.equal(w.saves.count, 1);
  }
});

test('Wave 47 events: unsupported event names and installation actions are no-ops', () => {
  for (const eventName of ['ping', 'push', 'check_run', 'workflow_run', 'pull_request_target']) {
    const w = world(), result = dispatch(w.pilot, eventName, 'ignored-event', {});
    assert.equal(result.duplicate, false); assert.equal(result.handled, false); unchanged(w, {});
  }
  const w = world(); assert.equal(install(w.pilot, 'ignored-install', {action: 'unknown'}).handled, false);
  unchanged(w, {});
});

test('Wave 47 events: duplicate IDs are strict no-ops even across event types', () => {
  const w = world(); pr(w.pilot, 'shared-delivery');
  const state = w.pilot.s, deliveries = state.gitbills_github_deliveries, queue = state.gitbills_github_queue;
  const before = structuredClone(state), result = issue(w.pilot, 'shared-delivery');
  assert.equal(result.duplicate, true); assert.equal(result.handled, false); unchanged(w, before, 1);
  assert.equal(state.gitbills_github_deliveries, deliveries); assert.equal(state.gitbills_github_queue, queue);
});

test('Wave 47 dedupe: newest 2000 unique accepted IDs survive FIFO eviction', () => {
  const ids = Array.from({length: 2000}, (_, index) => 'delivery-' + index);
  const w = world({gitbills_github_deliveries: ids});
  assert.equal(install(w.pilot, 'delivery-0').duplicate, true); assert.equal(w.saves.count, 0);
  assert.equal(w.pilot.s.gitbills_github_deliveries, ids);
  install(w.pilot, 'delivery-new');
  assert.equal(w.pilot.s.gitbills_github_deliveries.length, 2000);
  assert.deepEqual(w.pilot.s.gitbills_github_deliveries.slice(0, 2), ['delivery-1', 'delivery-2']);
  assert.equal(w.pilot.s.gitbills_github_deliveries.at(-1), 'delivery-new');
  assert.equal(install(w.pilot, 'delivery-0').duplicate, false, 'evicted IDs become eligible again');
  assert.equal(w.pilot.s.gitbills_github_deliveries.length, 2000);
  assert.equal(w.pilot.s.gitbills_github_deliveries[0], 'delivery-2'); assert.equal(w.saves.count, 2);
});

test('Wave 47 queue: 2000th item fits and capacity errors preserve retry eligibility', () => {
  const w = world(); pr(w.pilot, 'seed-pr');
  const seed = w.pilot.s.gitbills_github_queue[0];
  w.pilot.s.gitbills_github_queue = Array.from({length: 1999}, (_, index) => ({...seed, delivery_id: 'old-' + index}));
  pr(w.pilot, 'last-slot'); assert.equal(w.pilot.s.gitbills_github_queue.length, 2000);
  assert.equal(pr(w.pilot, 'last-slot').duplicate, true, 'a full queue still accepts duplicate no-ops');
  const before = structuredClone(w.pilot.s), queue = w.pilot.s.gitbills_github_queue;
  const deliveries = w.pilot.s.gitbills_github_deliveries;
  assert.throws(() => issue(w.pilot, 'retry-after-drain'), error => error.code === 'queue_full' && error.status === 503);
  unchanged(w, before, 2); assert.equal(w.pilot.s.gitbills_github_queue, queue);
  assert.equal(w.pilot.s.gitbills_github_deliveries, deliveries);
  w.pilot.s.gitbills_github_queue = queue.slice(1);
  assert.equal(issue(w.pilot, 'retry-after-drain').handled, true);
  assert.equal(w.pilot.s.gitbills_github_queue.length, 2000);
});

test('Wave 47 persistence: save failure restores absent optional properties', () => {
  for (const send of [install, pr, issue]) {
    const w = world({unrelated: {keep: true}}), original = w.pilot.s.unrelated, failure = new Error('save unavailable');
    w.pilot.save = () => { throw failure; };
    assert.throws(() => send(w.pilot, 'failed-delivery'), error => error === failure);
    assert.deepEqual(w.pilot.s, {unrelated: {keep: true}}); assert.equal(w.pilot.s.unrelated, original);
    for (const key of ['gitbills_github_deliveries', 'gitbills_github_installations', 'gitbills_github_queue'])
      assert.equal(Object.hasOwn(w.pilot.s, key), false);
  }
});

test('Wave 47 persistence: save failure restores exact existing array and record references', () => {
  const w = world(); install(w.pilot); pr(w.pilot);
  const deliveries = w.pilot.s.gitbills_github_deliveries, installations = w.pilot.s.gitbills_github_installations;
  const queue = w.pilot.s.gitbills_github_queue, firstInstallation = installations[0], firstQueued = queue[0];
  const before = structuredClone(w.pilot.s), failure = new Error('save unavailable');
  w.pilot.save = () => { throw failure; };
  for (const send of [() => install(w.pilot, 'failed-delete', installationPayload('deleted')),
    () => pr(w.pilot, 'failed-pr'), () => issue(w.pilot, 'failed-issue')]) {
    assert.throws(send, error => error === failure); assert.deepEqual(w.pilot.s, before);
    assert.equal(w.pilot.s.gitbills_github_deliveries, deliveries);
    assert.equal(w.pilot.s.gitbills_github_installations, installations);
    assert.equal(w.pilot.s.gitbills_github_queue, queue);
    assert.equal(installations[0], firstInstallation); assert.equal(queue[0], firstQueued);
  }
});

test('Wave 47 persistence: retry after failed save records the delivery exactly once', () => {
  const w = world(), failure = new Error('transient save failure');
  w.pilot.save = () => { throw failure; };
  assert.throws(() => pr(w.pilot, 'retry-save'), error => error === failure);
  w.pilot.save = () => { w.saves.count++; };
  assert.equal(pr(w.pilot, 'retry-save').handled, true); assert.equal(pr(w.pilot, 'retry-save').duplicate, true);
  assert.deepEqual(w.pilot.s.gitbills_github_deliveries, ['retry-save']);
  assert.equal(w.pilot.s.gitbills_github_queue.length, 1); assert.equal(w.saves.count, 1);
});

test('Wave 47 persistence: rejected Promise returns violate sync save without unhandled rejection', async () => {
  for (const initial of [{}, {gitbills_github_deliveries: ['old'], gitbills_github_queue: []}]) {
    const w = world(initial), before = structuredClone(initial);
    const deliveries = initial.gitbills_github_deliveries, queue = initial.gitbills_github_queue;
    w.pilot.save = () => Promise.reject(new Error('async failure'));
    assert.throws(() => pr(w.pilot, 'async-save'), error => invalid(error) && /synchronous/i.test(error.message));
    assert.deepEqual(w.pilot.s, before);
    assert.equal(w.pilot.s.gitbills_github_deliveries, deliveries); assert.equal(w.pilot.s.gitbills_github_queue, queue);
    assert.equal(Object.hasOwn(w.pilot.s, 'gitbills_github_deliveries'), Object.hasOwn(before, 'gitbills_github_deliveries'));
    assert.equal(Object.hasOwn(w.pilot.s, 'gitbills_github_queue'), Object.hasOwn(before, 'gitbills_github_queue'));
  }
  await new Promise(resolve => setImmediate(resolve));
});

test('Wave 47 event input: malformed payloads and delivery identifiers fail without writes', () => {
  for (const payload of [undefined, null, [], 'payload', 42]) {
    const w = world();
    assert.throws(() => dispatch(w.pilot, 'pull_request', 'bad-payload', payload), invalid); unchanged(w, {});
  }
  for (const deliveryId of [undefined, null, '', ' padded', 'padded ', 'bad\nheader', 'valid-id\n', 'valid-id\r', 42, []]) {
    const w = world();
    assert.throws(() => dispatch(w.pilot, 'pull_request', deliveryId, prPayload()), invalid); unchanged(w, {});
  }
});

test('Wave 47 event clock: invalid dates fail before persistence', () => {
  for (const now of [NaN, Infinity, -Infinity, 8.64e15 + 1]) {
    const w = world(); w.pilot.now = () => now;
    assert.throws(() => pr(w.pilot), invalid); unchanged(w, {});
  }
});

test('Wave 47 events: untrusted code, refs and URLs are not fetched or retained', t => {
  t.mock.method(globalThis, 'fetch', () => assert.fail('event intake must remain local'));
  const w = world(), executable = 'globalThis.__wave47GithubPayloadExecuted = true';
  delete globalThis.__wave47GithubPayloadExecuted;
  pr(w.pilot, 'hostile-metadata', prPayload('opened', {repository: {full_name: 'Acme/Demo',
    clone_url: 'file:///private', ssh_url: 'ssh://untrusted.invalid/repo', contents_url: 'http://127.0.0.1/private'},
    pull_request: {number: 7, head: {sha: SHA, ref: executable, repo: {clone_url: 'file:///private'}},
      title: executable, body: executable, patch_url: 'http://127.0.0.1/private', diff_url: 'https://untrusted.invalid/diff'}}));
  assert.equal(globalThis.__wave47GithubPayloadExecuted, undefined);
  const recorded = JSON.stringify(w.pilot.s);
  assert.equal(recorded.includes(executable), false);
  assert.doesNotMatch(recorded, /untrusted\.invalid|file:\/\/|127\.0\.0\.1|clone_url|patch_url|diff_url|contents_url/);
  assert.equal(w.pilot.s.gitbills_github_queue[0].repo, 'acme/demo');
});

test('Wave 47 HMAC: GitHub published test vector verifies independently of the digest helper', () => {
  // https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
  const signature = 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17';
  assert.equal(verifyGitHubWebhookSignature(Buffer.from('Hello, World!'), signature, "It's a Secret to Everybody"), true);
  assert.equal(verifyGitHubWebhookSignature(Buffer.from('Hello, World!\n'), signature, "It's a Secret to Everybody"), false);
});

test('Wave 47 queue: full work queue still permits installation suspension and deletion', () => {
  const w = world();
  install(w.pilot);
  pr(w.pilot);
  const seed = w.pilot.s.gitbills_github_queue[0];
  const full = Array.from({length: 2000}, (_, index) => ({...seed, delivery_id: 'queued-' + index}));
  w.pilot.s.gitbills_github_queue = full;
  assert.equal(install(w.pilot, 'full-queue-suspend', installationPayload('suspend')).handled, true);
  assert.equal(w.pilot.s.gitbills_github_installations[0].status, 'suspended');
  assert.equal(install(w.pilot, 'full-queue-delete', installationPayload('deleted')).handled, true);
  assert.deepEqual(w.pilot.s.gitbills_github_installations, []);
  assert.equal(w.pilot.s.gitbills_github_queue, full);
  assert.equal(full.length, 2000);
  assert.deepEqual(w.pilot.s.gitbills_github_deliveries.slice(-2), ['full-queue-suspend', 'full-queue-delete']);
  assert.equal(w.saves.count, 4);
});
