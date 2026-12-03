// Package exports and browser-safe behavior of the Wave 49 public SDK surface.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import * as api from '@fitzdoud/valun';
import * as auditFormats from '../src/audit_formats.js';
import * as gitbillsMcp from '../src/gitbills_mcp.js';
import {HUNT_PROTOCOL, huntOpenBounties} from '../src/gh.js';

const encoder = new TextEncoder();
const CLEAN_PATCH = '--- a/notes.txt\n+++ b/notes.txt\n@@ -1 +1 @@\n-old\n+new\n';
const BASE = 'https://gitbills.com';
const NOW = Date.parse('2026-12-03T12:00:00Z');

async function withoutBuffer(run) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'Buffer');
  Object.defineProperty(globalThis, 'Buffer', {configurable: true, writable: true, value: undefined});
  try { return await run(); }
  finally {
    if (descriptor) Object.defineProperty(globalThis, 'Buffer', descriptor);
    else delete globalThis.Buffer;
  }
}

// Avoid Response here: the test transport itself must not depend on Node's Buffer.
function streamed(raw, {chunkSize = 8191, contentLength = null} = {}) {
  const bytes = typeof raw === 'string' ? encoder.encode(raw) : raw;
  const state = {reads: 0, cancelled: false, released: false};
  let offset = 0;
  const cancel = async () => { state.cancelled = true; };
  return {
    state,
    response: {
      status: 200, ok: true, redirected: false,
      headers: {get: name => name.toLowerCase() === 'content-length' ? contentLength : null},
      body: {
        cancel,
        getReader: () => ({
          read: async () => {
            state.reads++;
            if (offset >= bytes.length) return {done: true};
            const value = bytes.subarray(offset, offset + chunkSize);
            offset += value.byteLength;
            return {done: false, value};
          },
          cancel,
          releaseLock: () => { state.released = true; },
        }),
      },
    },
  };
}

function unbox(value) {
  const lines = value.split('\n');
  assert.equal(lines.length, 3);
  assert.equal(lines[0], '```untrusted_text');
  assert.equal(lines[2], '```');
  return JSON.parse(lines[1]);
}

function assertError(result, code) {
  assert.equal(result.isError, true);
  assert.equal(result.structuredContent.error, code);
  assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
}

test('package root and namespaces expose the same hunt, audit and MCP implementations', () => {
  assert.equal(api.huntOpenBounties, huntOpenBounties);
  assert.equal(api.gh.huntOpenBounties, huntOpenBounties);
  assert.equal(api.HUNT_PROTOCOL, HUNT_PROTOCOL);
  assert.equal(api.HUNT_PROTOCOL, 'valun-gh-hunt/1');
  for (const name of ['toSarif', 'toJunitXml', 'toGithubAnnotations']) {
    assert.equal(typeof api[name], 'function', name);
    assert.equal(api[name], auditFormats[name]);
    assert.equal(api.auditFormats[name], auditFormats[name]);
  }
  for (const name of ['gitbillsMcpTools', 'dispatchGitbillsMcpTool']) {
    assert.equal(typeof api[name], 'function', name);
    assert.equal(api[name], gitbillsMcp[name]);
    assert.equal(api.gitbillsMcp[name], gitbillsMcp[name]);
  }
  assert.deepEqual(Object.keys(api.auditFormats).sort(), Object.keys(auditFormats).sort());
  assert.deepEqual(Object.keys(api.gitbillsMcp).sort(), Object.keys(gitbillsMcp).sort());
  for (const name of ['DEFAULT_BASE_URL', 'MAX_RESPONSE_BYTES', 'MAX_DIFF_BYTES']) {
    assert.equal(api.gitbillsMcp[name], gitbillsMcp[name]);
  }
});

test('declarations expose every added package entry and both module namespaces', () => {
  const dts = readFileSync(new URL('../src/index.d.ts', import.meta.url), 'utf8');
  for (const name of ['huntOpenBounties', 'HUNT_PROTOCOL', 'toSarif', 'toJunitXml',
    'toGithubAnnotations', 'gitbillsMcpTools', 'dispatchGitbillsMcpTool']) {
    assert.match(dts, new RegExp(`export (?:function|const) ${name}\\b`), name);
  }
  for (const name of ['auditFormats', 'gitbillsMcp']) {
    assert.match(dts, new RegExp(`export namespace ${name}\\b`), name);
  }
});

test('root bounty discovery works without Buffer and preserves anonymous GET options', async () => {
  const transport = streamed(JSON.stringify({network: 'valun-testnet-1', bills: []}), {chunkSize: 1});
  const calls = [];
  const result = await withoutBuffer(() => api.huntOpenBounties({
    repo: 'acme/demo', includeOperator: false, minCredits: '0.250000',
    fetchImpl: async (url, options) => { calls.push({url, options}); return transport.response; },
  }));
  assert.equal(result.protocol, api.HUNT_PROTOCOL);
  assert.equal(result.min_amount, 250000);
  assert.deepEqual(result.items, []);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://valun.tech/pilot/v1/bills?state=open&include_operator=0&repo=acme%2Fdemo');
  assert.equal(calls[0].options.method, 'GET');
  assert.equal(calls[0].options.redirect, 'error');
  assert.deepEqual(calls[0].options.headers, {accept: 'application/json'});
  assert.equal(transport.state.released, true);
});

test('audit exporters hash Unicode findings and cap annotation UTF-8 bytes without Buffer', async () => {
  const message = 'Review caf\u00e9 \u6f22 \u{1f600} <tag> & value';
  const report = {...api.runPatchAudit({protocol: 'valun-harness-job/1', job_type: 'patch-audit', patch: CLEAN_PATCH}),
    findings: [{rule_id: 'custom/unicode', severity: 'high', path: 'C:\\repo\\src\\caf\u00e9.js',
      line: 7, end_line: 9, message, remediation: 'Keep <safe> & explicit.'}]};
  const expectedHash = createHash('sha256').update(JSON.stringify([
    'custom/unicode', 'src/caf\u00e9.js', 7, 9, message,
  ]), 'utf8').digest('hex');
  const longMessage = '\u{1f600}'.repeat(17000);
  const longReport = {...report, findings: [{rule_id: 'custom/long', path: 'src/a.js', line: 1,
    message: longMessage, remediation: 'Review the complete finding.'}]};
  const output = await withoutBuffer(() => ({
    sarif: api.toSarif(report, {workspaceRoot: 'C:\\repo'}),
    junit: api.auditFormats.toJunitXml(report, {workspaceRoot: 'C:\\repo'}),
    github: api.toGithubAnnotations(report, {workspaceRoot: 'C:\\repo'}),
    long: api.auditFormats.toGithubAnnotations(longReport),
  }));
  const finding = output.sarif.runs[0].results[0];
  assert.equal(finding.partialFingerprints.primaryLocationLineHash, expectedHash);
  assert.equal(finding.locations[0].physicalLocation.artifactLocation.uri, 'src/caf%C3%A9.js');
  assert.equal(finding.message.text, message);
  assert.match(output.junit, /&lt;tag&gt; &amp; value/);
  assert.ok(output.junit.includes(expectedHash));
  assert.equal(output.github.annotations[0].raw_details, `Fingerprint: ${expectedHash}`);
  assert.equal(output.github.annotations[0].path, 'src/caf\u00e9.js');
  const truncated = output.long.annotations[0].message;
  assert.equal(truncated, '\u{1f600}'.repeat(Math.floor(65535 / 4)));
  assert.equal(encoder.encode(truncated).byteLength, 65532);
  assert.ok(output.long.step_summary.includes(longMessage));
});

test('MCP schemas and offline audits work without Buffer and enforce UTF-8 diff byte limits', async () => {
  const prefix = '--- a/notes.txt\n+++ b/notes.txt\n@@ -1 +1 @@\n-old\n+';
  const available = gitbillsMcp.MAX_DIFF_BYTES - encoder.encode(prefix + '\n').byteLength;
  const exact = prefix + '\u00e9'.repeat(Math.floor(available / 2)) + 'x'.repeat(available % 2) + '\n';
  const oversized = exact.slice(0, -1) + '\u00e9\n';
  assert.equal(encoder.encode(exact).byteLength, gitbillsMcp.MAX_DIFF_BYTES);
  assert.ok(oversized.length < gitbillsMcp.MAX_DIFF_BYTES);
  const fetchImpl = async () => { throw new Error('An inline audit must not fetch'); };
  const output = await withoutBuffer(async () => ({
    tools: api.gitbillsMcpTools(),
    exact: await api.gitbillsMcp.dispatchGitbillsMcpTool('gitbills_audit_pr', {diff: exact}, {fetchImpl, nowMs: NOW}),
    oversized: await api.dispatchGitbillsMcpTool('gitbills_audit_pr', {diff: oversized}, {fetchImpl, nowMs: NOW}),
  }));
  assert.equal(output.tools.length, 6);
  assert.ok(output.tools.every(tool => tool.annotations.readOnlyHint && !tool.annotations.destructiveHint));
  assert.equal(output.exact.isError, false);
  assert.equal(output.exact.structuredContent.offline, true);
  const report = unbox(output.exact.structuredContent.report);
  assert.equal(report.protocol, 'valun-gh-pr-audit/1');
  assert.equal(api.verifyHarnessResult(report.patch_audit).ok, true);
  assertError(output.oversized, 'invalid_diff');
});

test('MCP streams preserve split two-, three- and four-byte UTF-8 characters without Buffer', async () => {
  const handle = 'caf\u00e9 \u6f22 \u{1f600}';
  const transport = streamed(JSON.stringify({protocol: 'gitbills-leaderboard/1', total: 1,
    contributors: [{handle, who_runs: 'community', credits_offered_raw: 1250000, credits_earned_raw: 500000}]}),
  {chunkSize: 1});
  const calls = [];
  const result = await withoutBuffer(() => api.dispatchGitbillsMcpTool('gitbills_leaderboard', {}, {
    nowMs: NOW, fetchImpl: async (url, options) => { calls.push({url, options}); return transport.response; },
  }));
  assert.equal(result.isError, false);
  assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  const contributor = result.structuredContent.contributors[0];
  assert.equal(unbox(contributor.handle), handle);
  assert.equal(contributor.credits_offered_display, '1.25 Credits');
  assert.equal(contributor.credits_earned_display, '0.5 Credits');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, BASE + '/pilot/v1/gitbills/leaderboard?include_operator=0');
  assert.equal(calls[0].options.redirect, 'manual');
  assert.equal(calls[0].options.credentials, 'omit');
  assert.equal(transport.state.released, true);
  assert.equal(transport.state.cancelled, false);
});

test('MCP rejects malformed or incomplete streamed UTF-8 without Buffer', async () => {
  for (const bytes of [new Uint8Array([0xc3, 0x28]), new Uint8Array([0xf0, 0x9f])]) {
    const transport = streamed(bytes, {chunkSize: 1});
    const result = await withoutBuffer(() => api.gitbillsMcp.dispatchGitbillsMcpTool('gitbills_leaderboard', {}, {
      nowMs: NOW, fetchImpl: async () => transport.response,
    }));
    assertError(result, 'bad_response');
    assert.equal(transport.state.released, true);
  }
});

test('MCP response limits count UTF-8 bytes and cancel oversized streams without Buffer', async () => {
  const prefix = '{"protocol":"gitbills-leaderboard/1","contributors":[],"total":0,"padding":"';
  const suffix = '"}';
  const available = gitbillsMcp.MAX_RESPONSE_BYTES - encoder.encode(prefix + suffix).byteLength;
  const exact = prefix + '\u00e9'.repeat(Math.floor(available / 2)) + 'x'.repeat(available % 2) + suffix;
  assert.equal(encoder.encode(exact).byteLength, gitbillsMcp.MAX_RESPONSE_BYTES);
  assert.ok(exact.length + 1 < gitbillsMcp.MAX_RESPONSE_BYTES);
  const accepted = streamed(exact), oversized = streamed(exact + ' ');
  const declared = streamed('{}', {contentLength: String(gitbillsMcp.MAX_RESPONSE_BYTES + 1)});
  const output = await withoutBuffer(async () => {
    const results = [];
    for (const transport of [accepted, oversized, declared]) {
      results.push(await api.dispatchGitbillsMcpTool('gitbills_leaderboard', {}, {
        nowMs: NOW, fetchImpl: async () => transport.response,
      }));
    }
    return results;
  });
  assert.equal(output[0].isError, false);
  assert.deepEqual(output[0].structuredContent.contributors, []);
  assert.equal(accepted.state.released, true);
  assertError(output[1], 'too_large');
  assert.equal(oversized.state.cancelled, true);
  assert.equal(oversized.state.released, true);
  assertError(output[2], 'too_large');
  assert.equal(declared.state.reads, 0);
  assert.equal(declared.state.cancelled, true);
});

test('MCP fetched PR diffs use the same UTF-8 byte limit without Buffer', async () => {
  const meta = streamed(JSON.stringify({number: 1, base: {repo: {full_name: 'acme/demo'}}}));
  const diff = streamed('\u00e9'.repeat(Math.floor(gitbillsMcp.MAX_DIFF_BYTES / 2) + 1));
  const responses = [meta.response, diff.response];
  const calls = [];
  const result = await withoutBuffer(() => api.dispatchGitbillsMcpTool('gitbills_audit_pr', {pr: 'acme/demo#1'}, {
    nowMs: NOW, fetchImpl: async (url, options) => {
      calls.push({url, accept: options.headers.Accept});
      assert.ok(responses.length > 0);
      return responses.shift();
    },
  }));
  assertError(result, 'invalid_diff');
  assert.deepEqual(calls, [
    {url: 'https://api.github.com/repos/acme/demo/pulls/1', accept: 'application/json'},
    {url: 'https://api.github.com/repos/acme/demo/pulls/1', accept: 'application/vnd.github.diff'},
  ]);
  assert.equal(meta.state.released, true);
  assert.equal(diff.state.released, true);
});
