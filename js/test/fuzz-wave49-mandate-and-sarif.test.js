// Wave 49: deterministic, offline property checks. Run the paired Python suite for
// the persistent JSONL parity corpus; this file is also its zero-test worker.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createInterface} from 'node:readline';
import {test} from 'node:test';
import {
  buildMandateBody, validateMandateBody, mandateHash, mandateIdOf,
  parseMandateEnvelope, verifyMandateOffline, verifyMandateAnswer, verifyNoteReceipt,
} from '../src/records.js';
import {toSarif, toJunitXml, toGithubAnnotations} from '../src/audit_formats.js';
import {dispatchGitbillsMcpTool} from '../src/gitbills_mcp.js';

const SEED = 0x49a11d17;
const BODY_KEYS = 'protocol network tracker_nft_id unit owner agent caps scope backing valid_from expires_at nonce';
const ENVELOPE_KEYS = 'mandate_id body signatures revocation';
const clone = value => structuredClone(value);
const digest = value => createHash('sha256').update(value, 'utf8').digest('hex');
const canonicalOracle = value => value !== null && typeof value === 'object'
  ? Array.isArray(value) ? `[${value.map(canonicalOracle).join(',')}]`
    : `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalOracle(value[key])}`).join(',')}}`
  : JSON.stringify(value);

function random(seed = SEED) {
  let state = seed >>> 0;
  return () => { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; return state >>> 0; };
}

function auditBundle(value, options = {}) {
  return {sarif: toSarif(value, options), junit: toJunitXml(value, options),
    github: toGithubAnnotations(value, options)};
}

function workerCase(row) {
  const options = {...row.options};
  if ('workspace_root' in row) options.workspaceRoot = row.workspace_root;
  if ('now_ms' in row) options.nowMs = row.now_ms;
  try {
    switch (row.op) {
      case 'body':
        validateMandateBody(row.value);
        return {ok: true, hash: mandateHash(row.value), id: mandateIdOf(row.value)};
      case 'build': {
        const body = buildMandateBody(row.value);
        return {ok: true, body, hash: mandateHash(body), id: mandateIdOf(body)};
      }
      case 'parse': return {ok: true, value: parseMandateEnvelope(row.value)};
      case 'envelope': return verifyMandateOffline(row.value, options);
      case 'answer': return verifyMandateAnswer(row.value, options);
      case 'receipt': return verifyNoteReceipt(row.value, options);
      case 'audit': return auditBundle(row.value, options);
      default: throw new Error(`unknown Wave 49 operation: ${row.op}`);
    }
  } catch (error) {
    return {ok: false, error: error.message};
  }
}

if (process.argv.includes('--wave49-worker')) {
  // One request array per line, one response array per line. The process stays
  // alive across batches and never imports another test file or registers tests.
  for await (const line of createInterface({input: process.stdin, crlfDelay: Infinity})) {
    if (!line.trim()) continue;
    const rows = JSON.parse(line);
    if (!Array.isArray(rows)) throw new Error('Wave 49 worker expects a JSON array');
    process.stdout.write(`${JSON.stringify(rows.map(workerCase))}\n`);
  }
} else {
  const fixtureText = readFileSync(new URL('../../python/tests/fixtures/mandate-v1.json', import.meta.url), 'utf8');
  const fixture = JSON.parse(fixtureText);
  const vectors = JSON.parse(readFileSync(new URL('../../spec/vectors/note-receipts.json', import.meta.url), 'utf8'));
  const opts = {server_pubkey: fixture.signatures.record.server_pubkey, now: Date.parse('2026-12-01T00:00:00.000Z')};

  function failure(label, index, input, expected, actual) {
    assert.fail(`${label}; seed=${SEED}; case=${index}; expected=${expected}; actual=${actual}; input=${JSON.stringify(input)}`);
  }

  function refuses(fn, input, expected, label, index) {
    let error;
    try { fn(input); } catch (caught) { error = caught.message; }
    if (error !== expected) failure(label, index, input, expected, error ?? 'accepted');
  }

  function report(findings = []) {
    return {protocol: 'valun-harness-result/1', job_type: 'patch-audit', verdict: 'clean',
      limitations: [], findings, patch_audit: {clean: true}};
  }

  test('Wave 49: 50,000 seeded mandate shape and text refusals', t => {
    const next = random();
    for (let i = 0; i < 50_000; i++) {
      const token = next().toString(16).padStart(8, '0');
      const body = {...fixture.body};
      let expected;
      switch (i % 5) {
        case 0:
          body[`unknown_${token}`] = i;
          expected = `body must contain exactly: ${BODY_KEYS}`;
          break;
        case 1:
          body.protocol = `valun-mandate/${token}`;
          expected = 'unsupported mandate protocol';
          break;
        case 2:
          body.network = i % 2 ? false : '';
          body.unit = token;
          expected = 'mandate network and unit must be nonempty text';
          break;
        case 3:
          body.tracker_nft_id = token.repeat(7);
          expected = 'mandate tracker or nonce is malformed';
          break;
        default:
          body.owner = {participant_id: `vp_${token}`, pubkey: token, [`extra_${token}`]: i};
          expected = 'owner must contain exactly: participant_id pubkey';
      }
      refuses(validateMandateBody, body, expected, 'body', i);
    }
    t.diagnostic(`seed=${SEED}; generated_cases=50000; actual validateMandateBody calls`);
  });

  test('Wave 49: 50,000 seeded receipt protocol, network, person and clock refusals', t => {
    const next = random(SEED ^ 0x231);
    for (let i = 0; i < 50_000; i++) {
      const token = next().toString(16);
      let value, nowMs = vectors.now_ms, expected;
      switch (i % 4) {
        case 0:
          value = {protocol: `valun-note-receipt/${token}`};
          expected = 'receipt.protocol';
          break;
        case 1:
          value = {protocol: 'valun-note-receipt/1', network: `unknown-${token}`};
          expected = 'receipt.network';
          break;
        case 2:
          value = {protocol: 'valun-note-receipt/1', network: 'valun-testnet-1',
            issuer: {id: `vp_${token}`, pubkey: token}, holder: null,
            slice: {lot_id: token, amount: i, unit: 'nanoERG'}};
          expected = 'receipt.issuer';
          break;
        default:
          value = {protocol: token};
          nowMs = i % 3 === 0 ? true : i % 3 === 1 ? `clock-${token}` : 8.64e15 + next() + 1;
          expected = 'clock';
      }
      const out = verifyNoteReceipt(value, {nowMs});
      const firstFailure = out.signature_checks.find(check => check.ok === false);
      if (out.valid !== false || out.status !== 'invalid' || firstFailure?.check !== expected
        || out.live_collateral_proven_offline !== false) {
        failure('receipt', i, {value, nowMs}, expected, JSON.stringify(out));
      }
    }
    t.diagnostic(`seed=${SEED ^ 0x231}; generated_cases=50000; actual verifyNoteReceipt calls`);
  });

  test('Wave 49: 25,000 seeded strict JSON duplicate, numeric and prototype-key refusals', t => {
    const next = random(SEED ^ 0x137);
    for (let i = 0; i < 25_000; i++) {
      const token = next().toString(16);
      let source, expected;
      switch (i % 5) {
        case 0:
          source = `{"${token}":0,"${token}":1}`;
          expected = `duplicate JSON key: ${token}`;
          break;
        case 1:
          source = `{"${token}":1e400}`;
          expected = 'JSON number out of range';
          break;
        case 2:
          source = `{"${token}":NaN}`;
          expected = 'invalid JSON value';
          break;
        case 3:
          source = `{"__proto__":{"polluted":"${token}"},"constructor":${i}}`;
          expected = `mandate envelope must contain exactly: ${ENVELOPE_KEYS}`;
          break;
        default:
          source = `{"${token}":0} ${i}`;
          expected = 'trailing JSON content';
      }
      refuses(parseMandateEnvelope, source, expected, 'strict JSON', i);
    }
    assert.equal(Object.prototype.polluted, undefined);
    t.diagnostic(`seed=${SEED ^ 0x137}; generated_cases=25000; actual parseMandateEnvelope calls`);
  });

  test('Wave 49: builder, hash and id bind exact integers, text and canonical order', () => {
    const flat = {...fixture.body, caps: undefined, scope: undefined, backing: undefined,
      per_deal: 1, outstanding: Number.MAX_SAFE_INTEGER, categories: ['z', 'a', 'z'],
      counterparties: [fixture.body.owner.participant_id, fixture.body.owner.participant_id]};
    const built = buildMandateBody(flat);
    assert.deepEqual(built.caps, {per_deal: 1, outstanding: Number.MAX_SAFE_INTEGER,
      per_period: null, period_seconds: null, lifetime: null});
    assert.deepEqual(built.scope.categories, ['a', 'z']);
    assert.equal(built.scope.only_own_proposals, true);
    assert.equal(built.scope.max_offer_ttl_seconds, 7200);
    assert.equal(built.backing.owner_cover, null);
    assert.equal(mandateHash(fixture.body), fixture.mandate_id.slice(3));
    assert.equal(mandateIdOf(fixture.body), fixture.mandate_id);
    const hashes = new Set();
    for (const text of ['\u00e9', 'e\u0301', '\uff21', 'A', '\u212b', '\u00c5', '\ud83d\ude80']) {
      const body = {...built, network: text, unit: text};
      const before = JSON.stringify(body), validated = validateMandateBody(body);
      const hash = digest(canonicalOracle(body));
      assert.equal(validated.network, text);
      assert.equal(validated.unit, text);
      assert.equal(mandateHash(body), hash);
      assert.equal(mandateIdOf(body), `vm_${hash}`);
      assert.equal(JSON.stringify(body), before);
      assert.notEqual(validated, body);
      assert.notEqual(validated.caps, body.caps);
      hashes.add(hash);
    }
    assert.equal(hashes.size, 7, 'NFC and NFKC lookalikes must retain distinct signed bytes');
    for (const value of [0, -0, -1, 0.5, true, false, '1', Number.MAX_SAFE_INTEGER + 1, NaN, Infinity]) {
      const body = clone(built); body.caps.per_deal = value;
      assert.throws(() => validateMandateBody(body), /caps\.per_deal must be a positive safe integer/);
      assert.throws(() => mandateHash(body));
      assert.throws(() => mandateIdOf(body));
    }
    for (const text of ['\ud800', '\udfff', 'x\ud800y']) {
      assert.throws(() => validateMandateBody({...built, network: text}), /a lone surrogate/);
      assert.throws(() => buildMandateBody({...flat, unit: text}), /a lone surrogate/);
    }
    for (const date of ['2026-02-30T00:00:00.000Z', '2026-12-01T24:00:00.000Z',
      '0000-01-01T00:00:00.000Z', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00.000+00:00',
      '2026-12-01T00:00:00.000Z\n', '\uff12\uff10\uff12\uff16-12-01T00:00:00.000Z']) {
      assert.throws(() => validateMandateBody({...built, valid_from: date}), /mandate date/);
    }
    assert.throws(() => buildMandateBody({...flat, owner_cover: {}, cap_total: 1}), /give owner_cover or cap_total/);
    for (const key of ['__proto__', 'constructor', 'prototype', 'unknown']) {
      const body = clone(built);
      Object.defineProperty(body, key, {enumerable: true, value: {polluted: true}});
      assert.throws(() => validateMandateBody(body), /body must contain exactly/);
    }
  });

  test('Wave 49: signed fixture, signer swaps, signature mutations and validity boundaries', () => {
    const before = JSON.stringify(fixture);
    const good = verifyMandateOffline(fixture, opts);
    assert.equal(good.ok, true);
    assert.equal(good.in_force, true);
    assert.equal(good.status, 'active');
    assert.deepEqual(verifyMandateOffline(fixtureText, opts), good);
    assert.deepEqual(parseMandateEnvelope(fixtureText), fixture);
    assert.notEqual(parseMandateEnvelope(fixture).body, fixture.body);
    for (const [now, status] of [[Date.parse(fixture.body.valid_from) - 1, 'not_yet_valid'],
      [fixture.body.valid_from, 'active'], [Date.parse(fixture.body.expires_at) - 1, 'active'],
      [fixture.body.expires_at, 'expired']]) {
      const out = verifyMandateOffline(fixture, {...opts, now});
      assert.equal(out.ok, true); assert.equal(out.status, status);
      assert.equal(out.in_force, status === 'active');
    }
    for (const mutate of [
      e => { e.signatures.grant = `${e.signatures.grant.slice(0, -1)}${e.signatures.grant.endsWith('0') ? '1' : '0'}`; },
      e => { e.signatures.ack = e.signatures.grant; },
      e => { e.signatures.record.signature = e.signatures.ack; },
      e => { [e.body.owner, e.body.agent] = [e.body.agent, e.body.owner]; },
      e => { e.signatures.record.server_pubkey = e.body.owner.pubkey; },
      e => { e.signatures.record.recorded_at = '2026-11-30T01:00:00.001Z'; },
      e => { e.body.caps.outstanding += 1; },
      e => { e.revocation = {revoked_at: '2026-12-01T00:00:00.000Z', signature: e.signatures.grant}; },
    ]) {
      const value = clone(fixture); mutate(value);
      const out = verifyMandateOffline(value, opts);
      assert.equal(out.ok, false); assert.equal(out.in_force, false);
      assert.ok(out.checks.some(check => check.ok === false));
    }
    assert.equal(verifyMandateOffline(fixture, {...opts, server_pubkey: null}).ok, false);
    assert.equal(verifyMandateOffline(fixture, {...opts, server_pubkey: fixture.body.owner.pubkey}).ok, false);
    const answer = JSON.parse(`{"mandate":${JSON.stringify(fixture)},"status":"active","room":{"room_left":9007199254740991},"__proto__":{"polluted":true},"\ud83d\ude80":0,"\ue000":0}`);
    const checked = verifyMandateAnswer(answer, opts);
    assert.equal(checked.ok, true);
    assert.deepEqual(checked.answer_fields_not_checked, ['__proto__', 'room', 'status', '\ue000', '\ud83d\ude80']);
    assert.equal(Object.hasOwn(checked, 'room'), false);
    for (const source of [fixtureText.replace('"unit":', '"unit":"bad","un\\u0069t":'),
      `{"mandate":${JSON.stringify(fixture)},"status":1,"status":2}`,
      `{"mandate":${JSON.stringify(fixture)},"claim":1e400}`]) {
      assert.equal(verifyMandateAnswer(source, opts).ok, false);
    }
    assert.equal(JSON.stringify(fixture), before);
    assert.equal(Object.prototype.polluted, undefined);
  });

  test('Wave 49: receipt chains, integer and clock boundaries retain evidence limitations', () => {
    const base = vectors.receipts.holder_with_transfer;
    const good = verifyNoteReceipt(base, {nowMs: vectors.now_ms});
    assert.equal(good.valid, true);
    assert.equal(good.live_collateral_proven_offline, false);
    assert.ok(good.limitations.some(value => value.includes('not that the tracker applied')));
    for (const value of [0, -0, true, false, Number.MAX_SAFE_INTEGER + 1]) {
      const receipt = clone(base); receipt.slice.amount = value;
      const out = verifyNoteReceipt(receipt, {nowMs: vectors.now_ms});
      assert.equal(out.valid, false);
      assert.ok(out.signature_checks.some(check => check.check === 'receipt.slice' && check.ok === false));
    }
    const boundary = clone(base); boundary.slice.amount = Number.MAX_SAFE_INTEGER;
    assert.equal(verifyNoteReceipt(boundary, {nowMs: vectors.now_ms}).signature_checks
      .find(check => check.check === 'receipt.slice').ok, true);
    for (const length of [0, 1, 64, 65]) {
      const receipt = clone(base); receipt.transfer_chain = Array(length).fill(null);
      const out = verifyNoteReceipt(receipt, {nowMs: vectors.now_ms});
      assert.equal(out.signature_checks.find(check => check.check === 'transfer_chain.length').ok, length <= 64);
      if (length >= 1 && length <= 64) {
        assert.equal(out.signature_checks.filter(check => /^transfer_chain\[\d+\]$/.test(check.check)).length, length);
      }
    }
    for (const nowMs of [true, false, '', '0', 0.5, NaN, Infinity, -Infinity,
      Number.MAX_SAFE_INTEGER, 8.64e15 + 1, -8.64e15 - 1, [], {}]) {
      const out = verifyNoteReceipt(base, {nowMs});
      assert.equal(out.reason, 'invalid_clock');
      assert.equal(out.signature_checks.length, 1);
      assert.equal(out.signature_checks[0].check, 'clock');
    }
    for (const nowMs of [0, -0, 8.64e15, -8.64e15]) {
      assert.equal(verifyNoteReceipt({protocol: 'bad'}, {nowMs}).signature_checks[0].check, 'receipt.protocol');
    }
    for (const mutate of [r => { r.transfer_chain[0].timestamp += 1; },
      r => { r.transfer_chain[0].amount = true; },
      r => { r.transfer_chain[0].to_prior_total = Number.MAX_SAFE_INTEGER; },
      r => { r.transfer_chain[0].denomination = 'token:' + '0'.repeat(64); }]) {
      const receipt = clone(base); mutate(receipt);
      const out = verifyNoteReceipt(receipt, {nowMs: vectors.now_ms});
      assert.equal(out.valid, false);
      assert.ok(out.signature_checks.some(check => check.check.startsWith('transfer_chain[') && check.ok === false));
    }
  });

  test('Wave 49: seeded hostile audit paths, XML, Markdown, controls and fingerprints', () => {
    const next = random(SEED ^ 0x5a12f);
    const paths = ['C:\\REPO\\src\\..\\a & <b>?#.js', '/repo/a/../../x.js',
      '../../.git/config', '//server/share/../x.js', 'a/ . . /b/./c.js',
      'src/\u00e9 e\u0301 \ud83d\ude80.js', 'src/\ud800x\udfff.js', 'src/\u001b[31mred\u0000.js'];
    const hostile = '<script>&"\' [click](https://evil.invalid) **bold** `code` | table\nnext\rline\t\u001b[31m\u0000\u0001\ud800X\udfff\ufffe';
    for (let i = 0; i < 128; i++) {
      const start = [0, -0, true, 1, 2, 2147483648, Number.MAX_SAFE_INTEGER,
        Number.MAX_SAFE_INTEGER + 1, 1.5, '3'][next() % 10];
      const input = report([{rule_id: `hostile/${i % 7}`, severity: ['high', 'low', 'warning'][i % 3],
        message: `${hostile}${next()}`, path: paths[next() % paths.length], start_line: start,
        end_line: i % 2 ? 1 : Number.MAX_SAFE_INTEGER, remediation: 'Review **signed** policy.'}]);
      input.limitations = [hostile];
      const before = JSON.stringify(input), output = auditBundle(input, {workspaceRoot: i % 2 ? 'C:\\repo' : '/repo'});
      const result = output.sarif.runs[0].results[0];
      assert.equal(output.sarif.version, '2.1.0');
      assert.equal(output.sarif.runs[0].tool.driver.rules[result.ruleIndex].id, result.ruleId);
      assert.match(result.partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{64}$/);
      assert.ok(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/u.test(output.junit));
      assert.ok(!/\p{Cs}/u.test(output.junit));
      assert.ok(!output.junit.includes('<script>'));
      assert.ok(output.junit.includes('&lt;script&gt;&amp;&quot;&apos;'));
      assert.ok(output.github.step_summary.includes('\\[click\\]\\(https://evil\\.invalid\\)'));
      assert.ok(!output.github.step_summary.includes('<script>'));
      for (const annotation of output.github.annotations) {
        assert.ok(!annotation.path.startsWith('/') && !annotation.path.includes('\\'));
        assert.ok(!annotation.path.split('/').some(part => !part || part === '.' || part === '..'));
        assert.ok(Number.isSafeInteger(annotation.start_line) && annotation.start_line > 0);
        assert.ok(annotation.end_line >= annotation.start_line);
        assert.ok(Buffer.byteLength(annotation.message, 'utf8') <= 65535);
      }
      if (!(typeof start === 'number' && Number.isSafeInteger(start) && start >= 1)) {
        assert.equal(output.github.annotations.length, 0);
      }
      const physical = result.locations?.[0]?.physicalLocation;
      if (physical) {
        assert.ok(!/[?#\u0000-\u0020\u007f-\uffff]/u.test(physical.artifactLocation.uri));
        const normalized = decodeURIComponent(physical.artifactLocation.uri);
        const region = physical.region;
        const identity = [result.ruleId, normalized, region?.startLine ?? null, region?.endLine ?? null, result.message.text];
        assert.equal(result.partialFingerprints.primaryLocationLineHash, digest(JSON.stringify(identity)));
      }
      assert.deepEqual(auditBundle(input, {workspaceRoot: i % 2 ? 'C:\\repo' : '/repo'}), output);
      assert.equal(JSON.stringify(input), before);
    }
    const findings = Array.from({length: 123}, (_, i) => ({code: `batch/${i}`, path: 'src/batch.js',
      line: i + 1, severity: i % 3 === 0 ? 'note' : 'warning', message: `finding ${i}`}));
    const output = auditBundle(report(findings));
    assert.equal(output.sarif.runs[0].results.length, 123);
    assert.equal((output.junit.match(/<testcase\b/g) || []).length, 123);
    assert.deepEqual(output.github.annotation_batches.map(batch => batch.length), [50, 50, 23]);
    assert.deepEqual(output.github.annotation_batches.flat(), output.github.annotations);
    const huge = '\ud83d\ude80'.repeat(70_000);
    const large = toGithubAnnotations(report([{rule_id: 'r'.repeat(300), path: 'src/large.js', line: 1, message: huge}]));
    assert.equal(Array.from(large.summary).length, 65535);
    assert.match(large.summary, /Summary truncated/);
    assert.ok(large.step_summary.includes(huge));
    assert.equal(Array.from(large.annotations[0].title).length, 255);
    assert.ok(Buffer.byteLength(large.annotations[0].message, 'utf8') <= 65535);
    assert.ok(!/\p{Cs}/u.test(large.annotations[0].message));
    for (const invalid of [null, [], {}, {protocol: 'valun-harness-result/1', job_type: 'other', patch_audit: {}}]) {
      assert.throws(() => toSarif(invalid));
      assert.throws(() => toJunitXml(invalid));
      assert.throws(() => toGithubAnnotations(invalid));
    }
  });

  test('Wave 49: numeric IPv4 bases have complete Python/JavaScript MCP parity', async () => {
    const {spawnSync} = await import('node:child_process');
    const {fileURLToPath} = await import('node:url');
    const invalid = ['999.999.999.999', '256.0.0.1', '1.2.3.256', '1.2.3.4.5',
      '1..2', '.1', 'example.1', 'example.0x1', '08', '09.0.0.1', '1.2.3.08',
      '4294967296', '1.16777216', '1.2.65536', '0x100000000', '040000000000',
      '0x100.0.0.1', '1.0x1000000', '1.2.0x10000', '1.2.3.0x100',
      '999.999.999.999.', '1.2.3.256:443'];
    const valid = ['0', '0x', '0X', '0.0.0.0', '127.1', '127.0.1', '127.0.0.1',
      '4294967295', '255.16777215', '255.255.65535', '255.255.255.255',
      '0xffffffff', '037777777777', '0x7f.01', '0177.0.0.01', '0X7F.0X0.0X0.0X1',
      '127.1.', '127.1:443/', '0x0.0x0.0x0.0x', 'example.test', 'example.0xg',
      `0${'0'.repeat(5000)}1`];
    const bases = [...invalid, ...valid].map(host => `https://${host}`);
    const args = {diff: '--- a/src/main.py\n+++ b/src/main.py\n@@ -1 +1 @@\n-old\n+new\n'};
    const python = spawnSync(process.env.PYTHON ?? 'python', ['-B', '-c', [
      'import json, sys',
      "sys.path.insert(0, 'python/src')",
      'from valun.gitbills_mcp import dispatch_gitbills_mcp_tool',
      'payload = json.load(sys.stdin)',
      'requests = []',
      'def no_network(*args, **kwargs):',
      '    requests.append(args)',
      "    raise AssertionError('an offline diff must not access the network')",
      "outputs = [dispatch_gitbills_mcp_tool('gitbills_audit_pr', payload['args'], base_url=base, now_ms=0, opener=no_network) for base in payload['bases']]",
      "assert not requests, 'an offline diff must not access the network'",
      'print(json.dumps(outputs))',
    ].join('\n')], {
      cwd: fileURLToPath(new URL('../../', import.meta.url)), encoding: 'utf8',
      env: {...process.env, PYTHONDONTWRITEBYTECODE: '1'},
      input: JSON.stringify({bases, args}), timeout: 30000, maxBuffer: 4 * 1024 * 1024,
    });
    assert.equal(python.status, 0, python.stderr || String(python.error));
    const expected = JSON.parse(python.stdout);
    assert.equal(expected.length, bases.length);
    let requests = 0;
    for (const [index, baseUrl] of bases.entries()) {
      const output = await dispatchGitbillsMcpTool('gitbills_audit_pr', args,
        {baseUrl, nowMs: 0, fetchImpl: async () => {
          requests++;
          assert.fail('an offline diff must not access the network');
        }});
      assert.deepEqual(output, expected[index], baseUrl);
      assert.equal(output.isError, index < invalid.length, baseUrl);
      if (index < invalid.length) assert.equal(output.structuredContent.error, 'bad_arguments', baseUrl);
    }
    assert.equal(requests, 0);
  });
}
