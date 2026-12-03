// Offline regressions for public probe requests and receipt retrieval.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {runCli} from '../src/cli.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const ALIASES = [['probe'], ['gh', 'probe']];
const ID = 'vpq_5151515151515151';
const TARGET = 'https://api.example.com/openapi.json';
const INVARIANTS = 'Every response must match the published OpenAPI schema.';
const LIMIT = 2 * 1024 * 1024;
const RECEIPT = {
  protocol: 'gitbills-probe/1', probe_id: ID, status: 'requested',
  target_kind: 'openapi_url', target_url: TARGET, invariants: INVARIANTS,
  pack: 'starter_20', price_usd_cents: 1000, credits: 20,
  handle: null, referred_by: null, created_at: '2026-12-03T12:00:00.000Z',
  checkout_url: 'https://checkout.example.com/session/probe', checkout_mode: 'stripe',
  fulfillment_deal_id: null, triage_summary: null, fulfilled_at: null,
};
const POST_ARGS = ['--url', TARGET, '--invariants', INVARIANTS];
const NO_PROFILE = new Proxy({}, {get() { throw new Error('probe must not use a profile client'); }});
const response = (value = RECEIPT, options) => new Response(JSON.stringify(value), options);

async function run(args, options = {}) {
  const output = [], errors = [];
  const code = await runCli(args, {client: NO_PROFILE, ...options,
    out: value => output.push(value), err: value => errors.push(value)});
  return {code, output, errors, json: () => JSON.parse(output.join('\n'))};
}

function streamResponse(raw, {headers = {}, chunkSize = 65536, status = 200} = {}) {
  const bytes = new TextEncoder().encode(raw);
  const state = {pulls: 0, cancelled: false};
  let position = 0;
  const body = new ReadableStream({
    pull(controller) {
      state.pulls++;
      if (position === bytes.length) { controller.close(); return; }
      const end = Math.min(position + chunkSize, bytes.length);
      controller.enqueue(bytes.subarray(position, end));
      position = end;
    },
    cancel() { state.cancelled = true; },
  }, {highWaterMark: 0});
  return {state, response: new Response(body, {status, headers})};
}

test('probe help and package aliases expose both public command spellings', async () => {
  const result = await run(['--help'], {fetchImpl: async () => { throw new Error('must not fetch'); }});
  assert.equal(result.code, 0);
  assert.deepEqual(result.errors, []);
  assert.match(result.output.join('\n'), /\bprobe\b/);
  assert.match(result.output.join('\n'), /gh probe/);
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.bin.valun, './src/cli.js');
  assert.equal(pkg.bin.gitbills, pkg.bin.valun);
});

test('both probe aliases POST anonymous public requests with exact defaults and compact JSON', async () => {
  const previous = process.env.VALUN_SERVER;
  delete process.env.VALUN_SERVER;
  try {
    for (const alias of ALIASES) {
      const calls = [];
      const result = await run([...alias, ...POST_ARGS, '--json'], {
        fetchImpl: async (url, init) => { calls.push({url: String(url), init}); return response(); },
      });
      assert.equal(result.code, 0, result.errors.join('\n'));
      assert.deepEqual(result.errors, []);
      assert.deepEqual(result.output, [JSON.stringify(RECEIPT)]);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, 'https://valun.tech/pilot/v1/gitbills/probe-request');
      const {init} = calls[0], headers = new Headers(init.headers);
      assert.equal(init.method, 'POST');
      assert.equal(init.redirect, 'error');
      assert.equal(headers.get('accept'), 'application/json');
      assert.match(headers.get('content-type'), /^application\/json(?:;|$)/i);
      assert.equal(headers.has('authorization'), false);
      assert.equal(headers.has('cookie'), false);
      assert.deepEqual(JSON.parse(init.body), {
        target_kind: 'openapi_url', target_url: TARGET, pack: 'starter_20', invariants: INVARIANTS,
      });
    }
  } finally {
    if (previous === undefined) delete process.env.VALUN_SERVER;
    else process.env.VALUN_SERVER = previous;
  }
});

test('probe accepts every target kind, all packs, optional handles, and boundary text lengths', async () => {
  const kinds = ['openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec'];
  const packs = ['starter_20', 'maintainer_50', 'micro_2'];
  for (const [index, kind] of kinds.entries()) {
    const pack = packs[index % packs.length], invariants = index % 2 ? 'x' : 'x'.repeat(360);
    const target = index === 0 ? `https://example.com/${'a'.repeat(256 - 'https://example.com/'.length)}`
      : index === 2 ? `https://example.com/${'é'.repeat(100)}` : TARGET;
    if (index === 2) {
      assert.ok(target.length <= 256);
      assert.ok(new URL(target).href.length > 256, 'the client must send the original validated URL, without expanding it twice');
    }
    const handle = index % 2 ? 'abc' : `a${'b'.repeat(23)}`;
    let submitted;
    const result = await run(['gh', 'probe', '--kind', kind, '--url', target, '--pack', pack,
      '--invariants', invariants, '--handle', handle, '--ref', 'scout_51-test',
      '--server', 'https://gateway.example.com/base/', '--json'], {
      fetchImpl: async (url, init) => {
        assert.equal(String(url), 'https://gateway.example.com/base/pilot/v1/gitbills/probe-request');
        submitted = JSON.parse(init.body);
        return response({...RECEIPT, target_kind: kind, target_url: target, pack});
      },
    });
    assert.equal(result.code, 0, result.errors.join('\n'));
    assert.deepEqual(submitted, {target_kind: kind, target_url: target, pack, invariants, handle, ref: 'scout_51-test'});
    assert.deepEqual(result.errors, []);
  }
});

test('probe GET needs only an ID and takes precedence over valid creation options', async () => {
  for (const alias of ALIASES) for (const creationOptions of [[], POST_ARGS]) {
    const calls = [];
    const result = await run([...alias, '--id', ID, ...creationOptions,
      '--server', 'https://gateway.example.com/base/', '--json'], {
      fetchImpl: async (url, init) => { calls.push({url: String(url), init}); return response(); },
    });
    assert.equal(result.code, 0, result.errors.join('\n'));
    assert.deepEqual(result.json(), RECEIPT);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, `https://gateway.example.com/base/pilot/v1/gitbills/probe-request/${ID}`);
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.redirect, 'error');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(new Headers(calls[0].init.headers).has('authorization'), false);
    assert.equal(new Headers(calls[0].init.headers).has('cookie'), false);
  }
});

test('probe respects VALUN_SERVER and an explicit server overrides it', async () => {
  const previous = process.env.VALUN_SERVER;
  process.env.VALUN_SERVER = 'https://environment.example.com/service/';
  try {
    for (const [args, expected] of [
      [[], `https://environment.example.com/service/pilot/v1/gitbills/probe-request/${ID}`],
      [['--server', 'https://explicit.example.com/'], `https://explicit.example.com/pilot/v1/gitbills/probe-request/${ID}`],
    ]) {
      const calls = [];
      const result = await run(['probe', '--id', ID, ...args, '--json'], {
        fetchImpl: async url => { calls.push(String(url)); return response(); },
      });
      assert.equal(result.code, 0, result.errors.join('\n'));
      assert.deepEqual(calls, [expected]);
    }
  } finally {
    if (previous === undefined) delete process.env.VALUN_SERVER;
    else process.env.VALUN_SERVER = previous;
  }
});

test('probe rejects malformed arguments before making a request for either alias', async () => {
  const invalid = [
    [], ['--url', TARGET], ['--invariants', INVARIANTS],
    [...POST_ARGS, '--kind', 'OPENAPI_URL'], [...POST_ARGS, '--kind', 'file'],
    [...POST_ARGS, '--pack', 'starter'], [...POST_ARGS, '--pack', ''],
    ['--url', TARGET, '--invariants', ''], ['--url', TARGET, '--invariants', '   '],
    ['--url', TARGET, '--invariants', 'x'.repeat(361)],
    ['--url', TARGET, '--invariants', 'x'.repeat(360) + ' '],
    ['--url', TARGET, '--invariants', '\u200b'],
    [...POST_ARGS, '--handle', 'scout', '--ref', 'scout'],
    ...['ab', 'Aaa', '1abc', 'a.b', ' abc', 'abc ', 'abc\n', `a${'b'.repeat(24)}`].flatMap(value =>
      ['--handle', '--ref'].map(flag => [...POST_ARGS, flag, value])),
    ...['', 'vpq_515151515151515', 'vpq_51515151515151515', 'vpq_abcdefABCDEF1234',
      'vq_5151515151515151', `${ID}/more`, ` ${ID}`, `${ID}\n`].map(value => ['--id', value]),
    ...['--kind', '--url', '--pack', '--invariants', '--handle', '--ref', '--id', '--server'].map(flag => [flag]),
    [...POST_ARGS, '--not-a-probe-option'], [...POST_ARGS, '--wait'], [...POST_ARGS, '--repo', 'acme/repo'],
    [...POST_ARGS, 'extra'],
    ...['file:///tmp/server', 'ftp://example.com', 'https://user:pass@example.com',
      'https://example.com?x=1', 'https://example.com#fragment', 'not-a-url'].map(value => [...POST_ARGS, '--server', value]),
  ];
  let calls = 0;
  for (const alias of ALIASES) for (const args of invalid) {
    const result = await run([...alias, ...args], {fetchImpl: async () => { calls++; return response(); }});
    assert.equal(result.code, 2, `${alias.join(' ')} ${JSON.stringify(args)}: ${result.errors.join('\n')}`);
    assert.deepEqual(result.output, []);
    assert.ok(result.errors.length > 0);
  }
  assert.equal(calls, 0);
});

test('probe target validation rejects private names, IP spellings, credentials, fragments, and unsafe text', async () => {
  const invalidUrls = [
    '', ' ', 'http://example.com/openapi.json', 'file:///tmp/schema.json',
    'https://localhost/schema', 'https://api.localhost/schema', 'https://service.local/schema',
    'https://service.internal/schema', 'https://intranet/schema', 'https://127.0.0.1/schema',
    'https://2130706433/schema', 'https://0177.0.0.1/schema', 'https://0x7f000001/schema',
    'https://[::1]/schema', 'https://user:pass@example.com/schema', 'https://@example.com/schema',
    'https://example.com/schema#fragment', 'https://example.com/schema#',
    'https://-bad.example.com/schema', 'https://bad-.example.com/schema', 'https://example.com./schema',
    'https://example.123/schema', `https://${'a'.repeat(64)}.example.com/schema`,
    ' https://example.com/schema', 'https://example.com/schema ', 'https://example.com/a b',
    'https://example.com/\\path', 'https://example.com/\"bad', "https://example.com/'bad",
    'https://example.com/<bad>', 'https://example.com/`bad', 'https://example.com/a\nb',
    'https://example.com/a\x00b', 'https://example.com/a\u200bb',
    `https://example.com/${'a'.repeat(257 - 'https://example.com/'.length)}`,
  ];
  let calls = 0;
  for (const alias of ALIASES) for (const url of invalidUrls) {
    const result = await run([...alias, '--url', url, '--invariants', INVARIANTS], {
      fetchImpl: async () => { calls++; return response(); },
    });
    assert.equal(result.code, 2, `${alias.join(' ')} --url ${JSON.stringify(url)}: ${result.errors.join('\n')}`);
    assert.deepEqual(result.output, []);
  }
  assert.equal(calls, 0);
});

test('probe GET still validates every supplied creation option before fetching', async () => {
  let calls = 0;
  for (const alias of ALIASES) for (const extra of [
    ['--url', 'http://localhost/spec'], ['--kind', 'unknown'], ['--pack', 'unknown'],
    ['--invariants', ''], ['--invariants', 'x'.repeat(361)], ['--handle', 'UPPER'], ['--ref', 'ab'],
  ]) {
    const result = await run([...alias, '--id', ID, ...extra], {
      fetchImpl: async () => { calls++; return response(); },
    });
    assert.equal(result.code, 2, `${alias.join(' ')} ${JSON.stringify(extra)}: ${result.errors.join('\n')}`);
    assert.deepEqual(result.output, []);
  }
  assert.equal(calls, 0);
});

test('human probe receipts show exact facts, optional checkout, and only fulfilled triage', async () => {
  for (const alias of ALIASES) for (const fulfilled of [false, true]) {
    const receipt = {...RECEIPT, status: fulfilled ? 'fulfilled' : 'requested',
      triage_summary: 'One reproducible schema mismatch.',
      fulfillment_deal_id: fulfilled ? 'vd_5151515151515151' : null};
    const result = await run([...alias, '--id', ID], {fetchImpl: async () => response(receipt)});
    assert.equal(result.code, 0, result.errors.join('\n'));
    assert.equal(result.output[0], `Probe ID: ${ID} · Status: ${receipt.status} · Pack: starter_20 ($10.00 · 20 Credits)`);
    assert.equal(result.output[1], `Target: [openapi_url] ${TARGET}`);
    const text = result.output.join('\n');
    assert.ok(result.output.includes(`Checkout URL: ${RECEIPT.checkout_url}`));
    assert.equal(text.includes(receipt.triage_summary), fulfilled);
    if (fulfilled) assert.ok(result.output.includes(`Triage summary: ${receipt.triage_summary}`));
    assert.deepEqual(result.errors, []);
  }
  const noOptional = await run(['probe', '--id', ID], {
    fetchImpl: async () => response({...RECEIPT, checkout_url: null}),
  });
  assert.equal(noOptional.code, 0, noOptional.errors.join('\n'));
  assert.equal(noOptional.output.length, 2);
});

test('human probe output removes complete ANSI sequences, controls, and invisible characters', async () => {
  const noisy = 'Lead\x1b[31mred\x1b[0m\x1b]8;;https://hidden.example.com\x07linked\x1b]8;;\x1b\\'
    + '\x1bPdiscarded-dcs\x1b\\\x9b2J\x00\x85\u200b\u202e\u2066\u2069\ufefftail';
  const result = await run(['probe', '--id', ID], {
    fetchImpl: async () => response({...RECEIPT, status: 'fulfilled',
      fulfillment_deal_id: 'vd_5151515151515151', triage_summary: noisy}),
  });
  assert.equal(result.code, 0, result.errors.join('\n'));
  const text = result.output.join('\n');
  assert.ok(text.includes('Leadredlinkedtail'), text);
  assert.doesNotMatch(text, /discarded-dcs|hidden\.example|\[31m|\[0m|\[2J/);
  assert.doesNotMatch(text, /[\x00-\x09\x0b-\x1f\x7f-\x9f\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u);
});

test('probe transport, HTTP, malformed JSON, and malformed object failures exit one', async () => {
  for (const alias of ALIASES) for (const fetchImpl of [
    async () => { throw new Error('offline'); },
    async () => new Response('unavailable', {status: 503}),
    async () => new Response('missing', {status: 404}),
    async () => new Response('', {status: 302, headers: {location: 'https://redirect.example.com'}}),
    async () => new Response('{malformed'),
    async () => new Response(''),
    async () => response(null), async () => response([]), async () => response('receipt'),
  ]) {
    const result = await run([...alias, '--id', ID, '--json'], {fetchImpl});
    assert.equal(result.code, 1, `${alias.join(' ')}: ${result.errors.join('\n')}`);
    assert.deepEqual(result.output, []);
    assert.ok(result.errors.length > 0);
  }
});

test('probe error output removes ANSI payloads and invisible characters for network and argument errors', async () => {
  const unsafe = '\x1b[31moffline\x1b[0m\x1b]0;hidden-title\x07\x1bPsecret-dcs\x1b\\\x9b2J\x00\x85\u200b\u202e';
  for (const [args, expectedCode] of [
    [['probe', '--id', ID], 1], [['probe', '--not-an-option' + unsafe], 2],
  ]) {
    const result = await run(args, {fetchImpl: async () => { throw new Error(unsafe); }});
    assert.equal(result.code, expectedCode);
    assert.deepEqual(result.output, []);
    const text = result.errors.join('');
    assert.ok(text.includes('offline'));
    assert.doesNotMatch(text, /hidden-title|secret-dcs|\[31m|\[0m|\[2J/);
    assert.doesNotMatch(text, /[\x00-\x1f\x7f-\x9f\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}]/u);
  }
});

test('probe accepts a real streamed JSON response exactly at the two MiB byte limit', async () => {
  const base = JSON.stringify({...RECEIPT, padding: ''});
  const raw = JSON.stringify({...RECEIPT, padding: 'x'.repeat(LIMIT - Buffer.byteLength(base))});
  assert.equal(Buffer.byteLength(raw), LIMIT);
  const streamed = streamResponse(raw, {headers: {'content-length': String(LIMIT)}});
  const result = await run(['probe', '--id', ID, '--json'], {fetchImpl: async () => streamed.response});
  assert.equal(result.code, 0, result.errors.join('\n'));
  assert.equal(result.json().probe_id, ID);
  assert.ok(streamed.state.pulls > 1);
  assert.equal(streamed.state.cancelled, false);
});

test('probe rejects over-limit streamed bytes and cancels the body without trusting Content-Length', async () => {
  for (const headers of [{}, {'content-length': '10'}]) {
    // Multibyte content is below the character limit but above the byte limit.
    const raw = JSON.stringify({...RECEIPT, padding: 'é'.repeat(Math.floor(LIMIT / 2))});
    assert.ok(raw.length < LIMIT);
    assert.ok(Buffer.byteLength(raw) > LIMIT);
    const streamed = streamResponse(raw, {headers});
    const result = await run(['probe', '--id', ID], {fetchImpl: async () => streamed.response});
    assert.equal(result.code, 1, result.errors.join('\n'));
    assert.deepEqual(result.output, []);
    assert.ok(result.errors.length > 0);
    assert.equal(streamed.state.cancelled, true);
  }
});

test('probe rejects an oversized Content-Length before reading the response stream', async () => {
  const streamed = streamResponse(JSON.stringify(RECEIPT), {headers: {'content-length': String(LIMIT + 1)}});
  const result = await run(['probe', '--id', ID], {fetchImpl: async () => streamed.response});
  assert.equal(result.code, 1, result.errors.join('\n'));
  assert.deepEqual(result.output, []);
  assert.ok(result.errors.length > 0);
  assert.equal(streamed.state.pulls, 0);
});

test('probe handles a stream read failure as a remote failure', async () => {
  const body = new ReadableStream({pull(controller) { controller.error(new Error('stream failed')); }});
  const result = await run(['probe', ...POST_ARGS], {fetchImpl: async () => new Response(body)});
  assert.equal(result.code, 1);
  assert.deepEqual(result.output, []);
  assert.ok(result.errors.length > 0);
});

test('probe decodes UTF-8 across stream chunks and rejects malformed UTF-8 bytes', async () => {
  const receipt = {...RECEIPT, triage_summary: 'Schema café 🧪'};
  const valid = streamResponse(JSON.stringify(receipt), {chunkSize: 1});
  const accepted = await run(['probe', '--id', ID, '--json'], {fetchImpl: async () => valid.response});
  assert.equal(accepted.code, 0, accepted.errors.join('\n'));
  assert.deepEqual(accepted.json(), receipt);
  const malformed = Buffer.concat([
    Buffer.from(JSON.stringify(RECEIPT).slice(0, -1) + ',"extra":"'),
    Buffer.from([0xc3, 0x28]), Buffer.from('"}'),
  ]);
  const rejected = await run(['probe', '--id', ID, '--json'], {fetchImpl: async () => new Response(malformed)});
  assert.equal(rejected.code, 1, rejected.errors.join('\n'));
  assert.deepEqual(rejected.output, []);
  assert.ok(rejected.errors.length > 0);
});

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.wave51-probe-cli-'));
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
    try { processHandle = spawn(process.execPath, [CLI, ...args], {cwd: dir, env, windowsHide: true,
      stdio: ['ignore', stdoutFd, stderrFd]}); }
    catch (error) { reject(error); return; }
    finally { fs.closeSync(stdoutFd); fs.closeSync(stderrFd); }
    const timer = setTimeout(() => { processHandle.kill(); reject(new Error('cold probe CLI timed out')); }, 15_000);
    processHandle.once('error', error => { clearTimeout(timer); reject(error); });
    processHandle.once('close', code => {
      clearTimeout(timer);
      resolve({code, stdout: fs.readFileSync(stdoutPath, 'utf8'), stderr: fs.readFileSync(stderrPath, 'utf8')});
    });
  });
}

test('real probe CLI POST and GET need no profile and never create VALUN_HOME', async t => {
  const dir = tempDir(t), valunHome = path.join(dir, 'missing-profile-home');
  const requests = [];
  const server = http.createServer(async (request, reply) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    requests.push({url: request.url, method: request.method, authorization: request.headers.authorization,
      body: Buffer.concat(chunks).toString('utf8')});
    reply.writeHead(200, {'content-type': 'application/json'});
    reply.end(JSON.stringify(RECEIPT));
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const env = {...process.env, VALUN_HOME: valunHome, VALUN_PROFILE: 'invalid profile must not be read',
    VALUN_SERVER: `http://127.0.0.1:${server.address().port}`};
  for (const alias of ALIASES) for (const args of [POST_ARGS, ['--id', ID]]) {
    const result = await child([...alias, ...args, '--json'], dir, env);
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.deepEqual(JSON.parse(result.stdout), RECEIPT);
    assert.equal(fs.existsSync(valunHome), false);
  }
  assert.equal(requests.length, 4);
  for (const [index, request] of requests.entries()) {
    assert.equal(request.authorization, undefined);
    assert.equal(request.method, index % 2 ? 'GET' : 'POST');
    assert.equal(request.url, `/pilot/v1/gitbills/probe-request${index % 2 ? `/${ID}` : ''}`);
    if (index % 2) assert.equal(request.body, '');
    else assert.deepEqual(JSON.parse(request.body), {
      target_kind: 'openapi_url', target_url: TARGET, pack: 'starter_20', invariants: INVARIANTS,
    });
  }
});
