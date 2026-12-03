// Open bounty discovery is an anonymous public read; every returned bill is checked offline.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {basis, bytesToHex, utf8, presentment} from '../src/index.js';
import {huntOpenBounties} from '../src/gh.js';
import {generatorNonces} from './helpers.js';

const SECRET = new Uint8Array(32).fill(46);
const PUBKEY = bytesToHex(basis.publicKey(SECRET));
const NETWORK = 'valun-testnet-1';
const BASE_TIME = Date.parse('2026-12-02T12:00:00Z');
const clone = value => structuredClone(value);
const id = number => `vb_${number.toString(16).padStart(16, '0')}`;

function signedBill(number = 1, options = {}, metadata = {}) {
  const body = presentment.buildBill({
    issuerId: 'vp_464646464646', issuerPubkey: PUBKEY, repo: 'acme/demo', issueNumber: number,
    amount: 5_000_000, title: 'Fix the parser', deliverable: 'A reviewed pull request',
    redeemableSummary: 'A code review', verifyHint: 'Run the regression suite',
    billId: id(number), now: BASE_TIME, ...options,
  });
  const message = utf8(presentment.billPostStatement(presentment.bodyHash(body)));
  const signature = bytesToHex(basis.sign(message, SECRET, PUBKEY, {randomBytes: generatorNonces(SECRET, message)}));
  return {...body, signature, state: 'open', issuer_handle: 'reviewer', who_runs: 'community', ...metadata};
}

const FIRST = signedBill();
const response = body => new Response(JSON.stringify(body), {headers: {'content-type': 'application/json'}});
function fixtureFetch(bills, extra = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({url: String(url), init});
    return response({network: NETWORK, bills, ...extra});
  };
  return {fetchImpl, calls};
}

test('hunt defaults to one anonymous public GET and derives its complete output from the signed bill', async () => {
  const view = {...clone(FIRST), credits_display: '999 Credits', github_url: 'javascript:alert(1)', bill_url: 'https://evil.test/',
    audit_pr_command: 'run untrusted code', claim_trailer: 'Valun-Claim: attacker'};
  const {fetchImpl, calls} = fixtureFetch([view]);
  const result = await huntOpenBounties({fetchImpl});
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://valun.tech/pilot/v1/bills?state=open&include_operator=1');
  assert.equal(calls[0].init.method, 'GET');
  assert.equal(calls[0].init.redirect, 'error');
  assert.equal(calls[0].init.body, undefined);
  assert.equal(new Headers(calls[0].init.headers).has('authorization'), false);
  assert.deepEqual(Object.keys(result).sort(), ['protocol', 'server', 'network', 'include_operator', 'repo', 'min_amount',
    'total_verified', 'invalid_skipped', 'items', 'quickstart'].sort());
  assert.equal(result.protocol, 'valun-gh-hunt/1');
  assert.equal(result.server, 'https://valun.tech');
  assert.equal(result.network, NETWORK);
  assert.equal(result.include_operator, true);
  assert.equal(result.repo, null);
  assert.equal(result.min_amount, 0);
  assert.equal(result.total_verified, 1);
  assert.equal(result.invalid_skipped, 0);
  assert.deepEqual(result.items, [{
    bill_id: FIRST.bill_id, repo: FIRST.repo, issue_number: FIRST.issue_number, amount: FIRST.amount,
    credits_display: '5 Credits', title: FIRST.title, deliverable: FIRST.deliverable,
    redeemable_summary: FIRST.redeemable_summary, verify_hint: FIRST.verify_hint,
    issuer_id: FIRST.issuer.id, issuer_handle: 'reviewer', who_runs: 'community', expires_at: FIRST.expires_at,
    github_url: 'https://github.com/acme/demo/issues/1', bill_url: `https://valun.tech/bill/${FIRST.bill_id}`,
    claim_trailer: 'Valun-Claim: YOUR-HANDLE', audit_pr_command: 'npx --yes @fitzdoud/valun gh audit-pr acme/demo#PR_NUMBER',
  }]);
  assert.deepEqual(result.quickstart, {
    join_npx: 'npx --yes @fitzdoud/valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none',
    join_uvx: 'uvx valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none',
    claim_trailer: 'Valun-Claim: YOUR-HANDLE',
  });
});

test('hunt ranks verified open bills by amount, newest timestamp, then bill ID before limiting', async () => {
  const older = signedBill(10, {amount: 9_000_000, now: BASE_TIME - 1000});
  const recentB = signedBill(12, {amount: 9_000_000});
  const recentA = signedBill(11, {amount: 9_000_000});
  const richest = signedBill(13, {amount: 10_000_000, now: BASE_TIME - 10_000});
  const closed = {...clone(FIRST), state: 'awarded'};
  const tampered = {...clone(FIRST), amount: 999_000_000};
  const forged = {...clone(FIRST), signature: '00'.repeat(64)};
  const malformed = {...clone(FIRST), repo: '../escape'};
  const invalidClosed = {...clone(forged), state: 'withdrawn'};
  const {fetchImpl} = fixtureFetch([recentB, tampered, closed, richest, forged, older, malformed, recentA, invalidClosed, null]);
  const result = await huntOpenBounties({limit: 3, fetchImpl});
  assert.deepEqual(result.items.map(item => item.bill_id), [richest.bill_id, recentA.bill_id, recentB.bill_id]);
  assert.equal(result.total_verified, 4);
  assert.equal(result.invalid_skipped, 5);
});

test('operator and team bounties appear by default without profile configuration', async () => {
  const rows = [signedBill(21, {}, {who_runs: 'operator', issuer_handle: 'valun-auditor'}),
    signedBill(22, {}, {who_runs: 'team', issuer_handle: 'gitbills-counter'})];
  const result = await huntOpenBounties({...fixtureFetch(rows)});
  assert.equal(result.include_operator, true);
  assert.deepEqual(result.items.map(item => item.issuer_handle), ['valun-auditor', 'gitbills-counter']);
});

test('repo, fractional Credits, and operator filters apply locally even if the server ignores them', async () => {
  const rows = [
    clone(FIRST), signedBill(2, {amount: 2_749_999}), signedBill(3, {amount: 2_750_000}),
    signedBill(4, {repo: 'other/project', amount: 8_000_000}),
    signedBill(5, {amount: 9_000_000}, {who_runs: 'operator'}),
    signedBill(6, {amount: 9_000_000}, {who_runs: 'team'}),
    signedBill(7, {amount: 3_000_000}, {who_runs: null}),
    {...clone(FIRST), repo: 'wrong/repo'},
  ];
  const {fetchImpl, calls} = fixtureFetch(rows);
  const result = await huntOpenBounties({server: 'https://example.test/base/', repo: 'ACME/demo', minCredits: '2.750000',
    limit: 2, includeOperator: false, fetchImpl});
  assert.equal(calls[0].url, 'https://example.test/base/pilot/v1/bills?state=open&include_operator=0&repo=ACME%2Fdemo');
  assert.equal(result.server, 'https://example.test/base');
  assert.equal(result.repo, 'ACME/demo');
  assert.equal(result.include_operator, false);
  assert.equal(result.min_amount, 2_750_000);
  assert.equal(result.total_verified, 7);
  assert.equal(result.invalid_skipped, 1);
  assert.deepEqual(result.items.map(item => item.bill_id), [id(1), id(7)]);
  assert.equal(result.items[0].bill_url, `https://example.test/base/bill/${id(1)}`);
  const inclusive = await huntOpenBounties({repo: 'acme/demo', minCredits: '2.75', includeOperator: false,
    ...fixtureFetch(rows)});
  assert.deepEqual(inclusive.items.map(item => item.bill_id), [id(1), id(7), id(3)]);
});

test('hunt uses nested signed fields and removes ANSI and C0/C1 controls from unsigned display metadata', async () => {
  const {signature, state, issuer_handle, who_runs, ...body} = FIRST;
  const metadata = '\x1b[31mreviewer\x1b[0m\x00\n\r\t\x7f\x85\x9b';
  const view = {bill: clone(body), signature, state, issuer_handle: metadata, who_runs: metadata,
    repo: 'evil/repo', issue_number: 999, amount: 999_000_000, title: 'untrusted shadow',
    github_url: 'https://evil.test', bill_url: 'https://evil.test'};
  const result = await huntOpenBounties({...fixtureFetch([view])});
  assert.equal(result.total_verified, 1);
  assert.equal(result.items[0].title, FIRST.title);
  assert.equal(result.items[0].amount, FIRST.amount);
  assert.equal(result.items[0].github_url, 'https://github.com/acme/demo/issues/1');
  assert.equal(result.items[0].issuer_handle, 'reviewer');
  assert.equal(result.items[0].who_runs, 'reviewer');
  for (const item of result.items) for (const value of Object.values(item)) {
    if (typeof value === 'string') assert.doesNotMatch(value, /[\x00-\x1f\x7f-\x9f]/);
  }
  const nullMetadata = await huntOpenBounties({...fixtureFetch([{...clone(FIRST), issuer_handle: {text: 'bad'}, who_runs: ['operator']}])});
  assert.equal(nullMetadata.items[0].issuer_handle, null);
  assert.equal(nullMetadata.items[0].who_runs, null);
});

test('control characters in signed display fields fail schema verification before display', async () => {
  const fields = ['title', 'deliverable', 'redeemable_summary', 'verify_hint'];
  const rows = fields.map(field => ({...clone(FIRST), [field]: 'unsafe\x1b[2J\ntext'}));
  const result = await huntOpenBounties({...fixtureFetch(rows)});
  assert.equal(result.invalid_skipped, fields.length);
  assert.equal(result.total_verified, 0);
  assert.deepEqual(result.items, []);
});

test('network pin comes from explicit expectation or the response and mismatched bills are invalid', async () => {
  const explicit = await huntOpenBounties({expectedNetwork: NETWORK, ...fixtureFetch([FIRST], {network: 'valun-pilot-1'})});
  assert.equal(explicit.network, NETWORK);
  assert.equal(explicit.items.length, 1);
  const wrongNetwork = await huntOpenBounties({...fixtureFetch([FIRST], {network: 'valun-pilot-1'})});
  assert.equal(wrongNetwork.network, 'valun-pilot-1');
  assert.equal(wrongNetwork.invalid_skipped, 1);
  assert.deepEqual(wrongNetwork.items, []);
  const noNetwork = await huntOpenBounties({...fixtureFetch([FIRST], {network: 'unknown\x1b[2J'})});
  assert.equal(noNetwork.network, null);
  assert.equal(noNetwork.items.length, 1);
});

test('default limit is ten and maximum limit is fifty; zero thresholds do not exclude a valid bill', async () => {
  const rows = Array.from({length: 12}, (_, index) => signedBill(100 + index));
  const defaults = await huntOpenBounties({...fixtureFetch(rows)});
  assert.equal(defaults.total_verified, 12);
  assert.equal(defaults.items.length, 10);
  assert.deepEqual(defaults.items.map(item => item.bill_id), rows.slice(0, 10).map(row => row.bill_id));
  const max = await huntOpenBounties({limit: 50, ...fixtureFetch(rows)});
  assert.equal(max.items.length, 12);
  for (const minCredits of [0, '0', '0.000000', '0.000001']) {
    const result = await huntOpenBounties({minCredits, ...fixtureFetch([FIRST])});
    assert.equal(result.items.length, 1);
    assert.equal(result.min_amount, minCredits === '0.000001' ? 1 : 0);
  }
});

test('invalid options and unsafe server URLs fail before fetching', async () => {
  let fetched = 0;
  const fetchImpl = async () => { fetched++; return response({bills: []}); };
  const badOptions = [
    ...[0, 51, -1, 1.5, NaN, Infinity, true, '2'].map(limit => ({limit})),
    ...[-1, '-0', '-0.0', '-1', 1.5, '1e2', '0x10', ' 1', '1 ', '1.0000001', '1001', true].map(minCredits => ({minCredits})),
    ...['repo', '../repo', 'owner/..', 'owner/repo?x=1', 'owner/repo\n', 'a/b/c'].map(repo => ({repo})),
    ...['ftp://example.test', 'https://user:secret@example.test', 'https://@example.test',
      'https://example.test?q=1', 'https://example.test?', 'https://example.test#fragment', 'https://example.test#',
      ' https://example.test', 'https://example.test\n', 'https:\\example.test', 'not-a-url',
      'https://faß.de', 'https://%65xample.test'].map(server => ({server})),
    {includeOperator: 'false'}, {includeOperator: 0}, {expectedNetwork: 17},
  ];
  for (const options of badOptions) {
    await assert.rejects(huntOpenBounties({...options, fetchImpl}), undefined, JSON.stringify(options));
  }
  assert.equal(fetched, 0);
});

test('non-OK, redirected, malformed, or unexpected public responses fail without yielding items', async () => {
  for (const makeResponse of [
    () => new Response('unavailable', {status: 503}),
    () => new Response('', {status: 302, headers: {location: 'https://evil.test/'}}),
    () => new Response('{broken'),
    () => response({bills: {}}),
    () => response({}),
    () => response(null),
    () => { const result = response({bills: []}); Object.defineProperty(result, 'redirected', {value: true}); return result; },
  ]) {
    await assert.rejects(huntOpenBounties({fetchImpl: async () => makeResponse()}));
  }
  await assert.rejects(huntOpenBounties({fetchImpl: async () => { throw new Error('offline'); }}), /offline|request|network/i);
});

test('public response limit counts UTF-8 bytes and cancels oversized streamed bodies', async () => {
  const chunk = new Uint8Array(1024 * 1024 + 1);
  let cancelled = false;
  const stream = new ReadableStream({
    pull(controller) { controller.enqueue(chunk); },
    cancel() { cancelled = true; },
  });
  await assert.rejects(huntOpenBounties({fetchImpl: async () => new Response(stream)}), /large|limit|size|exceeds/i);
  assert.equal(cancelled, true);
  // UTF-8 encoding must be counted, not JavaScript string length.
  const oversized = JSON.stringify({bills: [], padding: 'é'.repeat(1024 * 1024)});
  await assert.rejects(huntOpenBounties({fetchImpl: async () => new Response(oversized)}), /large|limit|size|exceeds/i);
  await assert.rejects(huntOpenBounties({fetchImpl: async () => new Response('{"bills":[]}',
    {headers: {'content-length': String(2 * 1024 * 1024 + 1)}})}), /large|limit|size|exceeds/i);
  const prefix = '{"bills":[],"padding":"', suffix = '"}';
  const exact = prefix + ' '.repeat(2 * 1024 * 1024 - prefix.length - suffix.length) + suffix;
  const atLimit = await huntOpenBounties({fetchImpl: async () => new Response(exact)});
  assert.deepEqual(atLimit.items, []);
});

test('Python and JavaScript hunt return identical JSON for the same signed public response', async t => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const dir = fs.mkdtempSync(path.join(root, '.wave46-hunt-parity-'));
  t.after(() => {
    const relative = path.relative(fs.realpathSync(root), fs.realpathSync(dir));
    assert.ok(relative && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
    fs.rmSync(dir, {recursive: true, force: true});
  });
  const bills = [signedBill(2, {amount: 8_000_000}), signedBill(3, {amount: 8_000_000}),
    signedBill(4, {repo: 'other/project', amount: 9_000_000}),
    signedBill(5, {amount: 10_000_000}, {who_runs: 'operator'}),
    {...clone(FIRST), issuer_handle: '\x1b[31mreviewer\x1b[0m\n', who_runs: null},
    {...clone(FIRST), state: 'awarded'}, {...clone(FIRST), amount: 5_000_001}, null];
  const options = [
    {server: 'https://example.test/base/', limit: 3},
    {server: 'http://example.test:8080', repo: 'ACME/demo', minCredits: '5.000001', includeOperator: false},
    {repo: 'missing/repo', expectedNetwork: NETWORK},
  ];
  const input = path.join(dir, 'input.json'), output = path.join(dir, 'output.json'), errors = path.join(dir, 'stderr');
  fs.writeFileSync(input, JSON.stringify({response: {network: NETWORK, bills}, options}));
  const python = [
    'import json, sys',
    'from valun.gh import hunt_open_bounties',
    'payload = json.load(sys.stdin)',
    'class FakeClient:',
    '    def get_open_bounties(self, server, repo=None, include_operator=True):',
    '        return payload["response"]',
    'names = {"minCredits": "min_credits", "includeOperator": "include_operator", "expectedNetwork": "expected_network"}',
    'results = [hunt_open_bounties(github_client=FakeClient(), **{names.get(k, k): v for k, v in options.items()}) for options in payload["options"]]',
    'print(json.dumps(results))',
  ].join('\n');
  const result = await new Promise((resolve, reject) => {
    const fds = [fs.openSync(input, 'r'), fs.openSync(output, 'w'), fs.openSync(errors, 'w')];
    let processHandle;
    try {
      processHandle = spawn(process.env.PYTHON || 'python', ['-c', python], {cwd: root, windowsHide: true, stdio: fds,
        env: {...process.env, PYTHONDONTWRITEBYTECODE: '1', PYTHONPATH: path.join(root, 'python', 'src')}});
    } catch (error) { reject(error); return; }
    finally { for (const fd of fds) fs.closeSync(fd); }
    const timer = setTimeout(() => { processHandle.kill(); reject(new Error('Python hunt parity timed out')); }, 30_000);
    processHandle.once('error', error => { clearTimeout(timer); reject(error); });
    processHandle.once('close', code => { clearTimeout(timer); resolve(code); });
  });
  assert.equal(result, 0, fs.readFileSync(errors, 'utf8'));
  const expected = JSON.parse(fs.readFileSync(output, 'utf8'));
  const actual = [];
  for (const option of options) actual.push(await huntOpenBounties({...option, ...fixtureFetch(bills)}));
  assert.deepEqual(actual, expected);
});
