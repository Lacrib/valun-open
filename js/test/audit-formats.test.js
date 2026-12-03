import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {readFileSync, readSync, writeSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {runPatchAudit} from '../src/harness.js';
import {toSarif, toJunitXml, toGithubAnnotations} from '../src/audit_formats.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const LEVELS = new Set(['error', 'warning', 'note']);
const GH_LEVELS = new Set(['failure', 'warning', 'notice']);
const CLEAN_PATCH = '--- a/src/main.py\n+++ b/src/main.py\n@@ -1 +1 @@\n-old\n+new\n';

function positiveInteger(value, label) {
  assert.ok(Number.isSafeInteger(value) && value > 0, `${label} must be a positive safe integer`);
}

/** Independently validate the SARIF 2.1.0 subset produced by these exporters. */
export function validateSarif(sarif) {
  assert.ok(sarif && typeof sarif === 'object' && !Array.isArray(sarif));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(typeof sarif.$schema, 'string');
  assert.match(sarif.$schema, /sarif.*2\.1\.0|2\.1\.0.*sarif/i);
  assert.ok(Array.isArray(sarif.runs));
  assert.equal(sarif.runs.length, 1);
  const run = sarif.runs[0];
  assert.ok(run.tool && run.tool.driver);
  const driver = run.tool.driver;
  assert.equal(typeof driver.name, 'string');
  assert.ok(driver.name.length > 0);
  assert.ok(Array.isArray(driver.rules));
  const ids = new Set();
  for (const rule of driver.rules) {
    assert.equal(typeof rule.id, 'string');
    assert.ok(rule.id.length > 0 && !ids.has(rule.id), `duplicate or empty rule ID: ${rule.id}`);
    ids.add(rule.id);
    assert.equal(typeof rule.shortDescription?.text, 'string');
    assert.equal(typeof rule.help?.text, 'string');
    if (rule.defaultConfiguration?.level !== undefined) assert.ok(LEVELS.has(rule.defaultConfiguration.level));
  }
  assert.ok(Array.isArray(run.results));
  for (const result of run.results) {
    assert.ok(ids.has(result.ruleId), `result has no matching rule: ${result.ruleId}`);
    assert.ok(Number.isSafeInteger(result.ruleIndex) && result.ruleIndex >= 0);
    assert.equal(driver.rules[result.ruleIndex]?.id, result.ruleId);
    assert.ok(LEVELS.has(result.level));
    assert.equal(typeof result.message?.text, 'string');
    assert.equal(typeof result.properties?.remediation, 'string');
    assert.ok(result.partialFingerprints && typeof result.partialFingerprints === 'object');
    assert.ok(Object.keys(result.partialFingerprints).length > 0);
    for (const fingerprint of Object.values(result.partialFingerprints)) assert.match(fingerprint, /^[a-f0-9]{64}$/);
    if (result.locations !== undefined) {
      assert.ok(Array.isArray(result.locations));
      assert.equal(result.locations.length, 1);
      const physical = result.locations[0].physicalLocation;
      assert.ok(physical && physical.artifactLocation);
      const uri = physical.artifactLocation.uri;
      assert.equal(typeof uri, 'string');
      assert.ok(uri.length > 0 && !uri.startsWith('/') && !uri.includes('\\'));
      assert.ok(!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(uri), `unexpected URI scheme: ${uri}`);
      assert.ok(!/[\x00-\x20\x7f-\uffff]/.test(uri), `unescaped URI character: ${uri}`);
      assert.ok(!/%(?![0-9A-F]{2})/.test(uri), `invalid percent escape: ${uri}`);
      assert.ok(!/[?#]/.test(uri), `unexpected query or fragment: ${uri}`);
      const path = decodeURIComponent(uri);
      assert.ok(!path.split('/').some(part => part === '' || part === '.' || part === '..'));
      if (physical.region) {
        const region = physical.region;
        positiveInteger(region.startLine, 'startLine');
        positiveInteger(region.endLine, 'endLine');
        assert.ok(region.endLine >= region.startLine && region.endLine <= Number.MAX_SAFE_INTEGER);
      }
    }
  }
  return sarif;
}

function audit(patch = CLEAN_PATCH, options = {}) {
  return runPatchAudit({protocol: 'valun-harness-job/1', job_type: 'patch-audit', patch, ...options});
}

function structured(findings) {
  return {...audit(), findings};
}

function bundle(report, workspaceRoot = '') {
  const options = {workspaceRoot};
  return {sarif: validateSarif(toSarif(report, options)), junit: toJunitXml(report, options),
    github: toGithubAnnotations(report, options)};
}

function results(report) {
  return validateSarif(toSarif(report)).runs[0].results;
}

function validateGithub(output) {
  assert.equal(typeof output.title, 'string');
  assert.equal(typeof output.summary, 'string');
  assert.equal(typeof output.step_summary, 'string');
  assert.ok(Array.from(output.summary).length <= 65535);
  assert.ok(Array.isArray(output.annotations) && Array.isArray(output.annotation_batches));
  for (const batch of output.annotation_batches) assert.ok(batch.length > 0 && batch.length <= 50);
  assert.deepEqual(output.annotation_batches.flat(), output.annotations);
  for (const annotation of output.annotations) {
    assert.equal(typeof annotation.path, 'string');
    assert.ok(annotation.path.length > 0 && !annotation.path.startsWith('/') && !annotation.path.includes('\\'));
    assert.ok(!annotation.path.split('/').some(part => part === '.' || part === '..'));
    positiveInteger(annotation.start_line, 'annotation.start_line');
    positiveInteger(annotation.end_line, 'annotation.end_line');
    assert.ok(annotation.end_line >= annotation.start_line);
    assert.ok(GH_LEVELS.has(annotation.annotation_level));
    assert.equal(typeof annotation.message, 'string');
    assert.ok(Buffer.byteLength(annotation.message, 'utf8') <= 65535);
  }
}

function validateWithPython(bundles) {
  if (process.argv.includes('--xml-bridge')) {
    // Some Windows sandboxes allow Python to start Node but prohibit Node from
    // starting children. The Python test runner parses each XML document before
    // replying over stdin; validation is still mandatory and synchronous.
    writeSync(1, '@valun-xml ' + JSON.stringify(bundles) + '\n');
    const byte = Buffer.alloc(1);
    const response = [];
    while (true) {
      assert.equal(readSync(0, byte, 0, 1, null), 1, 'XML validator bridge closed before replying');
      if (byte[0] === 10) break;
      response.push(byte[0]);
      assert.ok(response.length <= 1024 * 1024, 'XML validator bridge response is too large');
    }
    const answer = JSON.parse(Buffer.from(response).toString('utf8'));
    assert.ok(answer?.ok === true, answer?.error || 'Python XML validation failed');
    return;
  }
  const executable = process.env.PYTHON || process.env.PYTHON_EXECUTABLE || 'python';
  const proc = spawnSync(executable, ['-B', 'python/tests/test_audit_formats.py', '--validate-json'], {
    cwd: ROOT, input: JSON.stringify(bundles), encoding: 'utf8',
    env: {...process.env, PYTHONDONTWRITEBYTECODE: '1'}, maxBuffer: 4 * 1024 * 1024,
    timeout: 60_000, windowsHide: true,
  });
  assert.ifError(proc.error);
  assert.equal(proc.status, 0, `Python XML/structure validation failed:\n${proc.stderr}\n${proc.stdout}`);
}

// Importing node:test alone registers no tests. The parity subprocess emits only JSON.
if (process.argv.includes('--parity-worker')) {
  const cases = JSON.parse(readFileSync(0, 'utf8'));
  assert.ok(Array.isArray(cases));
  process.stdout.write(JSON.stringify(cases.map(({report, workspace_root = ''}) => bundle(report, workspace_root))));
} else {
  test('clean native reports have no findings and one passing JUnit case', () => {
    const output = bundle(audit());
    assert.deepEqual(output.sarif.runs[0].results, []);
    assert.equal((output.junit.match(/<testcase\b/g) || []).length, 1);
    assert.equal((output.junit.match(/<failure\b/g) || []).length, 0);
    assert.equal((output.junit.match(/<skipped\b/g) || []).length, 0);
    validateGithub(output.github);
    assert.equal(output.github.annotations.length, 0);
    validateWithPython([output]);
  });

  test('native secret findings retain exact new-file lines across multiple hunks', () => {
    const token = 'ghp_' + 'Q'.repeat(36), aws = 'AKIA' + '1'.repeat(16);
    const patch = ['--- a/src/main.py', '+++ b/src/main.py', '@@ -1,2 +1,3 @@',
      ' context', `+token = "${token}"`, ' tail', '@@ -20,2 +21,3 @@',
      ' alpha', `+aws = "${aws}"`, ' omega', ''].join('\n');
    const report = audit(patch);
    assert.deepEqual(report.patch_audit.secret_findings,
      ['src/main.py:2: github-token', 'src/main.py:22: aws-access-key-id']);
    const output = bundle(report), findings = output.sarif.runs[0].results;
    for (const [rule, line] of [['github-token', 2], ['aws-access-key-id', 22]]) {
      const finding = findings.find(row => row.ruleId === `valun/secret/${rule}`);
      assert.ok(finding);
      assert.equal(finding.level, 'error');
      assert.equal(finding.locations[0].physicalLocation.region.startLine, line);
      assert.equal(finding.locations[0].physicalLocation.artifactLocation.uri, 'src/main.py');
    }
    assert.ok(!JSON.stringify(output).includes(token) && !JSON.stringify(output).includes(aws));
    validateGithub(output.github);
    assert.deepEqual(output.github.annotations.map(row => row.start_line).sort((a, b) => a - b), [2, 22]);
    validateWithPython([output]);
  });

  test('required tests and failed PR gates do not invent source locations', () => {
    const missingTests = audit(CLEAN_PATCH, {require_tests: true});
    const testFinding = results(missingTests).find(row => row.ruleId === 'valun/tests-required');
    assert.ok(testFinding && !testFinding.locations);
    const wrapper = {protocol: 'valun-gh-pr-audit/1', verdict: 'flagged', repo: 'acme/demo', number: 42,
      patch_audit: audit(), pr_gate: {pass: false, verdict: 'needs_bond'}};
    const output = bundle(wrapper);
    const gateFinding = output.sarif.runs[0].results.find(row => row.ruleId === 'valun/pr-gate/needs_bond');
    assert.ok(gateFinding && !gateFinding.locations);
    validateGithub(output.github);
    assert.equal(output.github.annotations.length, 0);
    assert.match(output.github.summary, /bond/i);
    const passing = {...wrapper, verdict: 'clean', pr_gate: {pass: true, verdict: 'exempt'}};
    assert.deepEqual(results(passing), []);
    validateWithPython([bundle(missingTests), output, bundle(passing)]);
  });

  test('diff line numbers and apply hunk ordinals remain distinct from source lines', () => {
    const malformed = bundle(audit('not a unified diff\n'));
    const badDiff = malformed.sarif.runs[0].results.find(row => row.ruleId === 'valun/patch/no_file_diffs');
    assert.ok(badDiff && !badDiff.locations);
    assert.equal(badDiff.properties.diffLine, 1);
    const apply = bundle(audit(CLEAN_PATCH, {files: {'src/main.py': 'different\n'}}));
    const badApply = apply.sarif.runs[0].results.find(row => row.ruleId === 'valun/apply/context_mismatch');
    assert.ok(badApply);
    assert.equal(badApply.locations[0].physicalLocation.region.startLine, 1);
    assert.equal(badApply.properties.locationKind, 'file');
    assert.equal(badApply.properties.hunk, 1);
    validateGithub(malformed.github);
    assert.equal(malformed.github.annotations.length, 0);
    validateGithub(apply.github);
    validateWithPython([malformed, apply]);
  });

  test('file-wide native findings mark line one as a file location', () => {
    const report = audit(CLEAN_PATCH.replaceAll('src/main.py', '.github/workflows/ci.yml'));
    const finding = results(report).find(row => row.ruleId === 'valun/sensitive-path');
    assert.ok(finding);
    assert.equal(finding.locations[0].physicalLocation.region.startLine, 1);
    assert.equal(finding.properties.locationKind, 'file');
  });

  test('Windows and POSIX paths yield escaped relative URIs with traversal removed', () => {
    const make = path => structured([{rule_id: 'custom/path', severity: 'warning', path,
      line: 4, end_line: 6, message: 'Review this path'}]);
    const left = bundle(make('C:\\work\\repo\\src\\..\\lib\\file name.py'), 'C:\\work\\repo');
    const right = bundle(make('/work/repo/src/../lib/file name.py'), '/work/repo');
    const location = left.sarif.runs[0].results[0].locations[0].physicalLocation;
    assert.equal(location.artifactLocation.uri, 'lib/file%20name.py');
    assert.deepEqual(location, right.sarif.runs[0].results[0].locations[0].physicalLocation);
    assert.equal(left.github.annotations[0].path, 'lib/file name.py');
    validateGithub(left.github);
    validateGithub(right.github);
    validateWithPython([left, right]);
  });

  test('JUnit skips notes and fails warnings and errors', () => {
    const report = structured(['note', 'warning', 'error'].map((severity, i) => ({
      rule_id: `custom/${severity}`, severity, path: 'src/a.py', line: i + 1,
      message: `${severity} finding`, remediation: 'Review the change.',
    })));
    const output = bundle(report);
    assert.deepEqual(new Set(output.sarif.runs[0].results.map(row => row.level)), LEVELS);
    assert.equal((output.junit.match(/<testcase\b/g) || []).length, 3);
    assert.equal((output.junit.match(/<failure\b/g) || []).length, 2);
    assert.equal((output.junit.match(/<skipped\b/g) || []).length, 1);
    validateGithub(output.github);
    assert.deepEqual(new Set(output.github.annotations.map(row => row.annotation_level)), GH_LEVELS);
    validateWithPython([output]);
  });

  test('XML escapes text and excludes illegal controls and lone surrogates', () => {
    const text = 'Text <tag> & "quote" \'apostrophe\' Ω 😀\u0000\u0001\ud800X\udc00\ufffe\uffff\t\n\r';
    const output = bundle(structured([{rule_id: 'custom/xml', severity: 'warning',
      path: 'src/xml & <tag>.py', line: 2, message: text, remediation: text}]));
    assert.ok(output.junit.includes('&amp;') && output.junit.includes('&lt;'));
    assert.ok(!output.junit.includes('<tag>'));
    assert.ok(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/u.test(output.junit));
    assert.ok(!/\p{Cs}/u.test(output.junit));
    assert.ok(output.junit.includes('Ω') && output.junit.includes('😀'));
    validateGithub(output.github);
    validateWithPython([output]);
  });

  test('stable fingerprints use compact UTF-8 identity without mutating reports', () => {
    const report = structured([{rule_id: 'custom/stable', severity: 'warning', path: 'src/a.py',
      line: 3, end_line: 4, message: 'Example Ω 😀', remediation: 'Inspect this finding.'}]);
    const before = JSON.stringify(report), first = bundle(report), second = bundle(JSON.parse(before));
    assert.equal(JSON.stringify(report), before);
    assert.deepEqual(first, second);
    const expected = createHash('sha256').update(JSON.stringify([
      'custom/stable', 'src/a.py', 3, 4, 'Example Ω 😀',
    ]), 'utf8').digest('hex');
    assert.ok(Object.values(first.sarif.runs[0].results[0].partialFingerprints).includes(expected));
    const changedHash = {...report, job_sha256: 'f'.repeat(64), patch_sha256: 'e'.repeat(64)};
    assert.deepEqual(results(changedHash)[0].partialFingerprints, results(report)[0].partialFingerprints);
  });

  test('GitHub retains all annotations in batches of fifty or fewer', () => {
    const report = structured(Array.from({length: 123}, (_, i) => ({code: `batch-${i}`,
      severity: i % 3 === 0 ? 'note' : 'warning', path: 'src/batch.py',
      start_line: i + 1, end_line: i + 1, message: `Finding ${i}`})));
    const output = bundle(report);
    validateGithub(output.github);
    assert.equal(output.github.annotations.length, 123);
    assert.deepEqual(output.github.annotation_batches.map(batch => batch.length), [50, 50, 23]);
    validateWithPython([output]);
  });

  test('invalid source lines cannot create GitHub annotations', () => {
    for (const line of [null, true, false, -1, 0, 0.1, 1.5, '3', NaN, Infinity, 9007199254740992]) {
      const report = structured([{rule_id: 'custom/line', path: 'src/a.py', line, message: 'Invalid line'}]);
      const output = bundle(report);
      assert.equal(output.github.annotations.length, 0);
      const physical = output.sarif.runs[0].results[0].locations?.[0]?.physicalLocation;
      assert.ok(!physical?.region);
    }
    const output = bundle(structured([{path: 'src/a.py', line: 8, end_line: 2, message: 'Range'}]));
    assert.equal(output.github.annotations[0].end_line, 8);
  });

  test('source lines preserve safe integers beyond the signed 32-bit range', () => {
    for (const line of [2147483648, Number.MAX_SAFE_INTEGER]) {
      const output = bundle(structured([{path: 'src/large.py', line, message: 'Exact source line'}]));
      assert.equal(output.sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, line);
      assert.equal(output.github.annotations[0].start_line, line);
      assert.equal(output.github.annotations[0].end_line, line);
      validateWithPython([output]);
    }
  });

  test('Check Run size limits retain the complete Markdown Step Summary', () => {
    const message = '😀'.repeat(70000);
    const output = toGithubAnnotations(structured([{rule_id: 'custom/long', path: 'src/a.py',
      line: 1, message, remediation: 'Review the complete finding.'}]));
    validateGithub(output);
    assert.equal(Array.from(output.summary).length, 65535);
    assert.match(output.summary, /Summary truncated/);
    assert.ok(output.step_summary.includes(message));
    assert.ok(!/\p{Cs}/u.test(output.annotations[0].message));
  });

  test('unsupported report protocols and job types are rejected', () => {
    for (const report of [null, [], {}, {protocol: 'unrelated/1'}, {...audit(), job_type: 'run-entry'}]) {
      assert.throws(() => toSarif(report));
      assert.throws(() => toJunitXml(report));
      assert.throws(() => toGithubAnnotations(report));
    }
  });
}
