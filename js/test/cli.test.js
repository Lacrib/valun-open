// CLI regressions for the two cold bounty-discovery spellings.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {basis, bytesToHex, utf8, presentment} from '../src/index.js';
import {runCli} from '../src/cli.js';
import {generatorNonces} from './helpers.js';
// Keep the established CLI regressions in the requested CLI test entrypoint.
import './wave41-npx-cli.test.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const ALIASES = [['hunt'], ['gh', 'hunt']];
const KEY = new Uint8Array(32).fill(46);
const PUBKEY = bytesToHex(basis.publicKey(KEY));
const body = presentment.buildBill({
  issuerId: 'vp_464646464646', issuerPubkey: PUBKEY, repo: 'acme/demo', issueNumber: 46,
  amount: 2_750_000, title: 'Fix the parser', deliverable: 'A reviewed pull request',
  redeemableSummary: 'One code review', verifyHint: 'Run regression tests',
  now: Date.parse('2026-12-02T12:00:00Z'), billId: 'vb_4646464646464646',
});
const message = utf8(presentment.billPostStatement(presentment.bodyHash(body)));
const BILL = {...body, signature: bytesToHex(basis.sign(message, KEY, PUBKEY, {randomBytes: generatorNonces(KEY, message)})),
  state: 'open', issuer_handle: 'reviewer', who_runs: 'community'};
const response = bills => new Response(JSON.stringify({network: 'valun-testnet-1', bills}));

async function run(args, options = {}) {
  const output = [], errors = [];
  const code = await runCli(args, {...options, out: text => output.push(text), err: text => errors.push(text)});
  return {code, output, errors, json: () => JSON.parse(output.join('\n'))};
}

test('help advertises hunt and gh hunt without opening a profile or fetching', async () => {
  const result = await run(['--help'], {fetchImpl: async () => { throw new Error('must not fetch'); }});
  assert.equal(result.code, 0);
  assert.match(result.output.join('\n'), /\bhunt\b/);
  assert.match(result.output.join('\n'), /gh hunt/);
  assert.deepEqual(result.errors, []);
});

test('both hunt aliases accept every option and perform the same anonymous verified public read', async () => {
  const outputs = [];
  for (const alias of ALIASES) {
    const calls = [];
    const result = await run([...alias, '--repo', 'acme/demo', '--min-credits', '2.750000', '--limit', '1',
      '--exclude-operator', '--server', 'https://example.test/base/', '--json'], {
      client: new Proxy({}, {get() { throw new Error('hunt must not use a profile client'); }}),
      fetchImpl: async (url, init) => { calls.push({url: String(url), init}); return response([BILL]); },
    });
    assert.equal(result.code, 0, result.errors.join('\n'));
    assert.deepEqual(result.errors, []);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://example.test/base/pilot/v1/bills?state=open&include_operator=0&repo=acme%2Fdemo');
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.redirect, 'error');
    assert.equal(new Headers(calls[0].init.headers).has('authorization'), false);
    assert.equal(calls[0].init.body, undefined);
    assert.equal(result.json().protocol, 'valun-gh-hunt/1');
    assert.equal(result.json().include_operator, false);
    assert.equal(result.json().min_amount, 2_750_000);
    assert.deepEqual(result.json().items.map(item => item.bill_id), [BILL.bill_id]);
    outputs.push(result.json());
  }
  assert.deepEqual(outputs[0], outputs[1]);
});

test('human hunt output contains ranked verified tasks and the three-step join, claim, and payout footer', async () => {
  for (const alias of ALIASES) {
    const result = await run(alias, {fetchImpl: async () => response([{...BILL, issuer_handle: '\x1b[31mreviewer\x1b[0m\x00\x85'}])});
    assert.equal(result.code, 0, result.errors.join('\n'));
    const text = result.output.join('\n');
    for (const wanted of ['[1] 2.75 Credits', 'acme/demo#46', 'Fix the parser', 'Deliverable: A reviewed pull request',
      'Issue: https://github.com/acme/demo/issues/46', 'Valun-Claim: YOUR-HANDLE',
      '1. Join once: npx --yes @fitzdoud/valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none',
      '2. Open a PR with Valun-Claim: YOUR-HANDLE',
      '3. Collect payout: valun gh accept-payout DEAL_ID --wait']) {
      assert.ok(text.includes(wanted), `output includes ${wanted}`);
    }
    assert.doesNotMatch(text, /[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    assert.deepEqual(result.errors, []);
  }
});

test('empty or wholly unverified hunt succeeds with the exact empty message', async () => {
  for (const alias of ALIASES) for (const bills of [[], [{...BILL, amount: BILL.amount + 1}]]) {
    const result = await run(alias, {fetchImpl: async () => response(bills)});
    assert.equal(result.code, 0);
    assert.equal(result.output[0], 'No open verified GitBills matched.');
    assert.deepEqual(result.errors, []);
    const json = await run([...alias, '--json'], {fetchImpl: async () => response(bills)});
    assert.equal(json.code, 0);
    assert.deepEqual(json.json().items, []);
    assert.equal(json.json().invalid_skipped, bills.length);
  }
});

test('hunt argument errors exit two before fetching for either alias', async () => {
  let calls = 0;
  for (const alias of ALIASES) for (const args of [
    ['--limit', '0'], ['--limit', '51'], ['--limit', '1.5'], ['--limit', '1e1'], ['--limit', '0x10'],
    ['--min-credits', '-0'], ['--min-credits', '-1'], ['--min-credits', '0.0000001'], ['--min-credits', '1001'],
    ['--repo', '../repo'], ['--server', 'https://name:password@example.test'], ['--server', 'https://example.test?'],
    ['--server', 'https://faß.de'], ['--server', 'https://%65xample.test'],
    ['--limit'], ['--min-credits'], ['--repo'], ['--server'], ['--unknown'], ['extra'],
  ]) {
    const result = await run([...alias, ...args], {fetchImpl: async () => { calls++; return response([]); }});
    assert.equal(result.code, 2, `${alias.join(' ')} ${args.join(' ')}: ${result.errors.join('\n')}`);
    assert.deepEqual(result.output, []);
    assert.ok(result.errors.length > 0);
  }
  assert.equal(calls, 0);
});

test('hunt network, HTTP, JSON, and response-shape failures exit one and print no success output', async () => {
  for (const alias of ALIASES) for (const fetchImpl of [
    async () => { throw new Error('offline\x1b[2J\x00\x85'); },
    async () => new Response('', {status: 503}),
    async () => new Response('', {status: 302, headers: {location: 'https://evil.test'}}),
    async () => new Response('{malformed'),
    async () => new Response(JSON.stringify({bills: {}})),
  ]) {
    const result = await run([...alias, '--json'], {fetchImpl});
    assert.equal(result.code, 1, result.errors.join('\n'));
    assert.deepEqual(result.output, []);
    assert.ok(result.errors.length > 0);
    assert.doesNotMatch(result.errors.join(''), /[\x00-\x1f\x7f-\x9f]/);
  }
});

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.wave46-hunt-cli-'));
  t.after(() => {
    const relative = path.relative(fs.realpathSync(ROOT), fs.realpathSync(dir));
    assert.ok(relative && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
    fs.rmSync(dir, {recursive: true, force: true});
  });
  return dir;
}

async function child(args, dir, env) {
  return new Promise((resolve, reject) => {
    const stdoutPath = path.join(dir, 'stdout'), stderrPath = path.join(dir, 'stderr');
    const stdoutFd = fs.openSync(stdoutPath, 'w'), stderrFd = fs.openSync(stderrPath, 'w');
    let processHandle;
    try { processHandle = spawn(process.execPath, [CLI, ...args], {cwd: dir, env, windowsHide: true, stdio: ['ignore', stdoutFd, stderrFd]}); }
    catch (error) { reject(error); return; }
    finally { fs.closeSync(stdoutFd); fs.closeSync(stderrFd); }
    const timer = setTimeout(() => { processHandle.kill(); reject(new Error('cold hunt timed out')); }, 15_000);
    processHandle.once('error', error => { clearTimeout(timer); reject(error); });
    processHandle.once('close', code => {
      clearTimeout(timer);
      resolve({code, stdout: fs.readFileSync(stdoutPath, 'utf8'), stderr: fs.readFileSync(stderrPath, 'utf8')});
    });
  });
}

test('real CLI entrypoint runs both aliases with zero profile and never creates VALUN_HOME', async t => {
  const dir = tempDir(t), valunHome = path.join(dir, 'missing-profile-home');
  const requests = [];
  const server = http.createServer((request, reply) => {
    requests.push({url: request.url, method: request.method, authorization: request.headers.authorization});
    reply.writeHead(200, {'content-type': 'application/json'});
    reply.end(JSON.stringify({network: 'valun-testnet-1', bills: [BILL]}));
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const env = {...process.env, VALUN_HOME: valunHome, VALUN_PROFILE: 'invalid profile must not be read', VALUN_SERVER: base};
  for (const alias of ALIASES) {
    const result = await child([...alias, '--json'], dir, env);
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.equal(JSON.parse(result.stdout).items[0].bill_id, BILL.bill_id);
    assert.equal(fs.existsSync(valunHome), false);
  }
  assert.deepEqual(requests, ALIASES.map(() => ({url: '/pilot/v1/bills?state=open&include_operator=1', method: 'GET', authorization: undefined})));
});
