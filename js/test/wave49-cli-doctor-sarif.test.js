// Wave 49: cold doctor command and audit-pr SARIF/format/--diff-file regressions.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {runCli} from '../src/cli.js';
import {reportJson} from '../src/gh_doctor.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));

async function run(args, options = {}) {
  const output = [], errors = [];
  const code = await runCli(args, {...options, out: line => output.push(line), err: line => errors.push(line)});
  return {code, output, errors, text: () => output.join('\n'), json: () => JSON.parse(output.join('\n'))};
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(ROOT, '.wave49-'));
  t.after(() => {
    const relative = path.relative(fs.realpathSync(ROOT), fs.realpathSync(dir));
    assert.ok(relative && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
    fs.rmSync(dir, {recursive: true, force: true});
  });
  return dir;
}

// ---------- doctor ----------
test('doctor --help lists the doctor command', async () => {
  const result = await run(['--help']);
  assert.equal(result.code, 0);
  assert.match(result.text(), /\bdoctor\b/);
  assert.match(result.text(), /gh doctor/);
});

test('doctor --repo with --json returns valid report with grade', async () => {
  const fetched = [];
  const result = await run(['doctor', '--repo', 'acme/demo', '--server', 'https://valun.test', '--now-ms', '1700000000000', '--json'], {
    fetchImpl: async (url) => {
      fetched.push(url);
      if (url.includes('/contents/')) return new Response(JSON.stringify(null), {status: 404});
      if (url.includes('/bills')) return new Response(JSON.stringify({bills: []}));
      if (url.includes('/counters')) return new Response(JSON.stringify({counters: []}));
      if (url.includes('/presentments')) return new Response(JSON.stringify({presentments: []}));
      return new Response(JSON.stringify(null), {status: 404});
    },
  });
  assert.equal(result.code, 1);
  const report = result.json();
  assert.equal(report.protocol, 'valun-gh-doctor/1');
  assert.equal(report.repo, 'acme/demo');
  assert.ok(['misconfigured', 'needs_workflow', 'needs_counter', 'ready'].includes(report.grade));
  assert.ok(Array.isArray(report.checks));
});

test('gh doctor --repo with --json returns same report', async () => {
  const fetched = [];
  const result = await run(['gh', 'doctor', '--repo', 'acme/demo', '--server', 'https://valun.test', '--now-ms', '1700000000000', '--json'], {
    fetchImpl: async (url) => {
      fetched.push(url);
      if (url.includes('/contents/')) return new Response(JSON.stringify(null), {status: 404});
      if (url.includes('/bills')) return new Response(JSON.stringify({bills: []}));
      if (url.includes('/counters')) return new Response(JSON.stringify({counters: []}));
      return new Response(JSON.stringify(null), {status: 404});
    },
  });
  assert.equal(result.code, 1);
  const report = result.json();
  assert.equal(report.protocol, 'valun-gh-doctor/1');
});

test('doctor --dir on a local directory (human output)', async (t) => {
  const dir = tempDir(t);
  const result = await run(['doctor', '--dir', dir, '--now-ms', '1700000000000']);
  assert.ok([0, 1].includes(result.code));
  assert.match(result.text(), /Grade:/);
  assert.match(result.text(), /\[(PASS|FAIL|SKIP)\]/);
});

test('doctor rejects unknown options', async () => {
  const result = await run(['doctor', '--unknown-flag', 'x']);
  assert.equal(result.code, 2);
});

// ---------- audit-pr --diff-file ----------
const MINIMAL_DIFF = `--- a/hello.txt
+++ b/hello.txt
@@ -1 +1 @@
-old
+new
`;

test('gh audit-pr --diff-file runs offline patch audit', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'test.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', '--diff-file', diffFile, '--json'], {
    fetchImpl: async () => { throw new Error('must not fetch with --diff-file'); },
  });
  assert.ok([0, 1].includes(result.code));
  const report = result.json();
  assert.equal(report.protocol, 'valun-gh-pr-audit/1');
  assert.ok(['clean', 'flagged'].includes(report.verdict));
  assert.ok(report.patch_audit);
  assert.equal(report.patch_audit.protocol, 'valun-harness-result/1');
  assert.equal(report.patch_audit.job_type, 'patch-audit');
  assert.equal(report.pr_gate, null);
});

test('gh audit-pr --diff-file with named PR wraps correctly', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'named.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', 'acme/demo#1', '--diff-file', diffFile, '--json'], {
    fetchImpl: async () => { throw new Error('must not fetch'); },
  });
  assert.ok([0, 1].includes(result.code));
  const report = result.json();
  assert.equal(report.protocol, 'valun-gh-pr-audit/1');
});

test('gh audit-pr requires PR or --diff-file', async () => {
  const result = await run(['gh', 'audit-pr']);
  assert.equal(result.code, 2);
  assert.match(result.errors.join('\n'), /name the pull request|--diff-file/);
});

test('gh audit-pr --diff-file refuses symlinks', async (t) => {
  const dir = tempDir(t);
  const realFile = path.join(dir, 'real.diff');
  const linkFile = path.join(dir, 'link.diff');
  fs.writeFileSync(realFile, MINIMAL_DIFF);
  try { fs.symlinkSync(realFile, linkFile); } catch { t.skip('symlinks not available'); return; }
  const result = await run(['gh', 'audit-pr', '--diff-file', linkFile]);
  assert.equal(result.code, 2);
  assert.match(result.errors.join('\n'), /symb|link/i);
});

// ---------- audit-pr --format ----------
test('gh audit-pr --diff-file --format sarif returns SARIF 2.1.0', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'sarif.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', '--diff-file', diffFile, '--format', 'sarif']);
  assert.ok([0, 1].includes(result.code));
  const sarif = JSON.parse(result.text());
  assert.equal(sarif.version, '2.1.0');
  assert.ok(Array.isArray(sarif.runs));
  assert.ok(sarif.runs[0].tool);
});

test('gh audit-pr --diff-file --format junit returns XML', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'junit.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', '--diff-file', diffFile, '--format', 'junit']);
  assert.ok([0, 1].includes(result.code));
  assert.match(result.text(), /^<\?xml version="1\.0"/);
  assert.match(result.text(), /<testsuite/);
});

test('gh audit-pr --diff-file --format github returns annotations', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'github.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', '--diff-file', diffFile, '--format', 'github']);
  assert.ok([0, 1].includes(result.code));
  const ann = JSON.parse(result.text());
  assert.ok(typeof ann.title === 'string');
  assert.ok(typeof ann.summary === 'string');
  assert.ok(Array.isArray(ann.annotations));
});

test('gh audit-pr --diff-file --format text returns human output', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'text.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', '--diff-file', diffFile, '--format', 'text']);
  assert.ok([0, 1].includes(result.code));
  assert.match(result.text(), /PR audit:/);
});

// ---------- audit-pr --output ----------
test('gh audit-pr --diff-file --format sarif -o FILE writes to file', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'out.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', '--diff-file', diffFile, '--format', 'sarif', '-o', 'result.sarif'], {cwd: dir});
  assert.ok([0, 1].includes(result.code), `expected 0 or 1 but got ${result.code}: ${result.errors.join('\n')}`);
  const outFile = path.join(dir, 'result.sarif');
  assert.ok(fs.existsSync(outFile));
  const sarif = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  assert.equal(sarif.version, '2.1.0');
});

test('gh audit-pr --output refuses traversal', async (t) => {
  const dir = tempDir(t);
  const diffFile = path.join(dir, 'trav.diff');
  fs.writeFileSync(diffFile, MINIMAL_DIFF);
  const result = await run(['gh', 'audit-pr', '--diff-file', diffFile, '--format', 'json', '-o', '../escape.json'], {cwd: dir});
  assert.equal(result.code, 2);
});

// ---------- reportJson determinism ----------
test('reportJson produces sorted ASCII JSON', () => {
  const report = {z: 1, a: 'hello', m: [3, 2, 1], nested: {b: true, a: null}};
  const json = reportJson(report);
  assert.equal(json, '{"a":"hello","m":[3,2,1],"nested":{"a":null,"b":true},"z":1}');
  assert.ok(!json.includes('\n'));
});
