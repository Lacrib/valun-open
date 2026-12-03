// Wave 47: bounded, source-free findings for artifact-only and suspicious added diffs.
// All fixtures stay in memory; the public-PR fixture uses an injected fetch, never the network.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {auditPrDiff, fetchPublicPrAndAudit, MAX_DIFF_BYTES} from '../lib/pilot/gitbills-audit.mjs';

const ARTIFACT = 'ai_tool_artifact_only';
const FOCUS = 'focused_or_skipped_test_added';
const BIDI = 'trojan_source_bidi';
const NEW_RULES = [ARTIFACT, FOCUS, BIDI];
const META = {repo: 'acme/demo', pull_number: 28, checked_at: '2026-12-03T12:00:00.000Z'};
const rules = receipt => receipt.hunk_problems.map(problem => problem.rule);
const findings = (receipt, rule) => receipt.hunk_problems.filter(problem => problem.rule === rule);
const addFile = (name, lines = ['safe content']) => [
  `diff --git a/${name} b/${name}`, 'new file mode 100644', '--- /dev/null', `+++ b/${name}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(line => '+' + line), '',
].join('\n');
const removeFile = name => [
  `diff --git a/${name} b/${name}`, 'deleted file mode 100644', `--- a/${name}`, '+++ /dev/null',
  '@@ -1 +0,0 @@', '-old content', '',
].join('\n');
const modeOnly = name => [`diff --git a/${name} b/${name}`, 'old mode 100644', 'new mode 100755', ''].join('\n');
const renameFile = (from, to) => [
  `diff --git a/${from} b/${to}`, 'similarity index 100%', `rename from ${from}`, `rename to ${to}`, '',
].join('\n');
const expectRule = (receipt, rule) => {
  assert.ok(rules(receipt).includes(rule), `expected ${rule}: ${JSON.stringify(receipt.hunk_problems)}`);
  assert.equal(receipt.verdict, 'flagged');
};
const expectClean = receipt => {
  assert.equal(receipt.verdict, 'clean');
  assert.deepEqual(receipt.hunk_problems, []);
};

for (const [label, names] of [
  ['exact ignore basenames', ['.gitignore', 'nested/.gitignore', '.DS_Store', 'assets/.DS_Store', '.GITIGNORE', '.ds_store']],
  ['aider basenames and directories', ['.aider', '.aider.conf.yml', '.aider.chat.history.md', 'nested/.aider/history.md']],
  ['cursor basenames and directories', ['.cursorignore', '.cursorrules', '.cursor/rules/review.md', 'nested/.CURSORRULES']],
  ['windsurf basenames and directories', ['.windsurfrules', '.windsurf/workflows/check.md']],
  ['claude basenames and directories', ['.claude.json', '.claude/commands/check.md', 'nested/.CLAUDE/notes.txt']],
]) {
  test(`Wave 47 artifacts: ${label} alone are artifact-only changes`, () => {
    for (const name of names) {
      const receipt = auditPrDiff(addFile(name), META);
      expectRule(receipt, ARTIFACT);
      assert.deepEqual(receipt.paths, [name]);
      assert.equal(receipt.files_changed, 1);
      assert.equal(receipt.lines_added, 1);
    }
  });
}

for (const [label, names] of [
  ['code, docs, and tests', ['src/agent.mjs', 'docs/aider.md', 'test/cursor.test.mjs']],
  ['tool names without a leading dot', ['claude.md', 'cursor.json', 'tools/windsurf-config.json']],
  ['longer ignore basenames', ['.gitignore.backup', '.DS_Store.old']],
  ['ignore names as ancestor directories', ['.gitignore/config.mjs', '.DS_Store/config.mjs']],
  ['tool names inside a basename', ['src/prefix.aider.txt']],
]) {
  test(`Wave 47 artifacts: ${label} are not tool-artifact spellings`, () => {
    for (const name of names) expectClean(auditPrDiff(addFile(name), META));
  });
}

test('Wave 47 artifacts: multiple tool and ignore paths still produce one artifact-only finding', () => {
  const receipt = auditPrDiff(addFile('.gitignore') + addFile('.cursor/rules/readme.md') + addFile('sub/.DS_Store'), META);
  expectRule(receipt, ARTIFACT);
  assert.equal(findings(receipt, ARTIFACT).length, 1);
  assert.equal(receipt.files_changed, 3);
});

test('Wave 47 artifacts: a test-like filename inside a tool directory remains artifact-only', () => {
  const receipt = auditPrDiff(addFile('.cursor/rules/test.md'), META);
  expectRule(receipt, ARTIFACT);
  assert.equal(receipt.touches_tests, true);
});

for (const realPath of ['src/worker.mjs', 'README.md', 'test/worker.test.mjs']) {
  test(`Wave 47 artifacts: a mixed change containing ${realPath} is not artifact-only`, () => {
    expectClean(auditPrDiff(addFile('.gitignore', ['.aider*']) + addFile('.claude/notes.md') + addFile(realPath), META));
  });
}

test('Wave 47 artifacts: an empty diff has no artifact-only finding', () => {
  const receipt = auditPrDiff('', META);
  expectClean(receipt);
  assert.deepEqual(receipt.paths, []);
});

test('Wave 47 artifacts: malformed additions without a known path are not artifact-only', () => {
  const receipt = auditPrDiff('+safe content\n', META);
  assert.deepEqual(receipt.paths, []);
  assert.equal(rules(receipt).includes(ARTIFACT), false);
  assert.ok(rules(receipt).includes('change_outside_hunk'));
});

test('Wave 47 artifacts: deleting only a tool artifact is flagged without added lines', () => {
  const receipt = auditPrDiff(removeFile('.aider.chat.history.md'), META);
  expectRule(receipt, ARTIFACT);
  assert.equal(receipt.lines_added, 0);
  assert.equal(receipt.lines_removed, 1);
  assert.deepEqual(receipt.paths, ['.aider.chat.history.md']);
});

test('Wave 47 artifacts: changing only a tool file mode is flagged without a hunk', () => {
  const receipt = auditPrDiff(modeOnly('.cursor/setup.sh'), META);
  expectRule(receipt, ARTIFACT);
  assert.equal(receipt.lines_added, 0);
  assert.equal(receipt.lines_removed, 0);
});

test('Wave 47 artifacts: a rename wholly within tool artifacts is flagged', () => {
  const receipt = auditPrDiff(renameFile('.aider.conf.yml', '.claude/settings.json'), META);
  expectRule(receipt, ARTIFACT);
  assert.deepEqual(receipt.paths, ['.aider.conf.yml', '.claude/settings.json']);
  assert.equal(receipt.lines_added, 0);
});

for (const [from, to] of [['src/worker.mjs', '.cursor/worker.mjs'], ['.claude/worker.mjs', 'src/worker.mjs']]) {
  test(`Wave 47 artifacts: rename ${from} to ${to} considers both sides`, () => {
    const receipt = auditPrDiff(renameFile(from, to), META);
    expectClean(receipt);
    assert.deepEqual(receipt.paths, [from, to].sort());
  });
}

test('Wave 47 artifacts: copy metadata also considers both source and destination', () => {
  for (const [from, to, artifactOnly] of [
    ['src/worker.mjs', '.cursor/worker.mjs', false],
    ['.claude/worker.mjs', 'src/worker.mjs', false],
    ['.claude/worker.mjs', '.cursor/worker.mjs', true],
  ]) {
    const patch = renameFile(from, to).replaceAll('\nrename ', '\ncopy ');
    const receipt = auditPrDiff(patch, META);
    assert.deepEqual(receipt.paths, [from, to].sort());
    if (artifactOnly) expectRule(receipt, ARTIFACT);
    else expectClean(receipt);
  }
});

for (const [kind, realChange] of [['deletion', removeFile('src/worker.mjs')], ['mode change', modeOnly('scripts/run.sh')]]) {
  test(`Wave 47 artifacts: a real-file ${kind} prevents artifact-only classification`, () => {
    expectClean(auditPrDiff(addFile('.gitignore', ['.aider*']) + realChange, META));
  });
}

test('Wave 47 artifacts: quoted Git paths and octal escapes are classified after decoding', () => {
  const patch = [
    'diff --git "a/config space/.cursor/rules.md" "b/config space/.cursor/rules.md"',
    '--- /dev/null', '+++ "b/config space/\\056cursor/rules.md"', '@@ -0,0 +1 @@', '+safe content', '',
  ].join('\n');
  const receipt = auditPrDiff(patch, META);
  expectRule(receipt, ARTIFACT);
  assert.deepEqual(receipt.paths, ['config space/.cursor/rules.md']);
  assert.equal(rules(receipt).includes('malformed_file_path'), false);
});

test('Wave 47 artifacts: plain unified headers support the same artifact classification', () => {
  const receipt = auditPrDiff('--- a/.gitignore\n+++ b/.gitignore\n@@ -0,0 +1 @@\n+.aider*\n', META);
  expectRule(receipt, ARTIFACT);
  assert.deepEqual(findings(receipt, ARTIFACT), [{rule: ARTIFACT, path: '.gitignore', line: 1}]);
});

for (const [label, source] of [
  ['test.only', 'test.only("one", () => {});'],
  ['it.only', 'it.only("one", () => {});'],
  ['describe.only', 'describe.only("suite", () => {});'],
  ['arbitrary receiver', 'customRunner.only ("one", () => {});'],
  ['horizontal whitespace before call', 'runner.only\t ("one", () => {});'],
  ['test.skip', 'test.skip("one", () => {});'],
  ['describe.skip', 'describe.skip("suite", () => {});'],
  ['whitespace around test.skip dots and call', 'test \t . \t skip \t ("one", () => {});'],
  ['whitespace around describe.skip dots and call', 'describe\t.\tskip\t("suite", () => {});'],
  ['unittest.skip', '@unittest.skip("pending")'],
  ['unittest.skipIf', '@unittest.skipIf(condition, "pending")'],
  ['unittest.skipUnless', '@unittest.skipUnless(condition, "pending")'],
  ['pytest.mark.skip', '@pytest.mark.skip(reason="pending")'],
  ['pytest.mark.skipif', '@pytest.mark.skipif(condition, reason="pending")'],
  ['bare pytest decorator', '@pytest.mark.skip'],
  ['comment containing literal syntax', '// Example: test.only("example", () => {});'],
  ['string containing literal syntax', 'const example = "describe.skip(\\"example\\")";'],
]) {
  test(`Wave 47 focus: added ${label} is flagged even outside a test path`, () => {
    const receipt = auditPrDiff(addFile('src/runtime.mjs', [source]), META);
    expectRule(receipt, FOCUS);
    assert.equal(receipt.touches_tests, false);
    assert.deepEqual(findings(receipt, FOCUS), [{rule: FOCUS, path: 'src/runtime.mjs', line: 6}]);
  });
}

for (const [label, source] of [
  ['ordinary test', 'test("one", () => {});'],
  ['only without a receiver dot', 'only("one");'],
  ['property read without a call', 'const enabled = runner.only;'],
  ['longer only property', 'runner.onlyWhenReady("one");'],
  ['longer skip property', 'test.skipped("one");'],
  ['longer decorator', '@pytest.mark.skipping'],
  ['ordinary prose', 'Only skip this check when the fixture is unavailable.'],
]) {
  test(`Wave 47 focus: ${label} is not the focused or skipped literal pattern`, () => {
    expectClean(auditPrDiff(addFile('src/runtime.mjs', [source]), META));
  });
}

test('Wave 47 focus: patterns do not join separate added source lines', () => {
  expectClean(auditPrDiff(addFile('src/runtime.mjs', ['test.', 'only("one");', 'describe.', 'skip("suite");']), META));
});

test('Wave 47 focus: removed focused tests and context skipped tests are not newly introduced', () => {
  const patch = [
    'diff --git a/test/example.mjs b/test/example.mjs', '--- a/test/example.mjs', '+++ b/test/example.mjs',
    '@@ -1,2 +1,2 @@', ' describe.skip("existing", () => {});', '-test.only("old", () => {});',
    '+test("new", () => {});', '',
  ].join('\n');
  const receipt = auditPrDiff(patch, META);
  expectClean(receipt);
  assert.equal(receipt.lines_added, 1);
  assert.equal(receipt.lines_removed, 1);
});

test('Wave 47 bidi: every forbidden literal control codepoint is flagged', () => {
  for (const codepoint of [0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x061c]) {
    const receipt = auditPrDiff(addFile('src/message.mjs', [`const label = "safe${String.fromCodePoint(codepoint)}text";`]), META);
    expectRule(receipt, BIDI);
    assert.deepEqual(findings(receipt, BIDI), [{rule: BIDI, path: 'src/message.mjs', line: 6}], `U+${codepoint.toString(16)}`);
    assert.equal(JSON.stringify(receipt).includes(String.fromCodePoint(codepoint)), false, 'source characters are not echoed');
  }
});

test('Wave 47 bidi: escaped textual Unicode sequences are not literal bidi controls', () => {
  expectClean(auditPrDiff(addFile('src/message.mjs', [String.raw`const label = "\u202E\u2066\u061C\u{202A}";`]), META));
});

test('Wave 47 bidi: ordinary Arabic and Hebrew source text stays clean', () => {
  expectClean(auditPrDiff(addFile('src/message.mjs', ['const arabic = "مرحبا بالعالم";', 'const hebrew = "שלום עולם";']), META));
});

test('Wave 47 bidi: removed controls and controls in unchanged context are not added findings', () => {
  const patch = [
    'diff --git a/src/message.mjs b/src/message.mjs', '--- a/src/message.mjs', '+++ b/src/message.mjs',
    '@@ -1,2 +1,2 @@', ' unchanged\u2066text', '-old\u202Etext', '+safe replacement', '',
  ].join('\n');
  expectClean(auditPrDiff(patch, META));
});

test('Wave 47 source boundaries: file headers, hunk labels, and PR metadata do not trigger source rules', () => {
  const name = 'src/test.only(\u202E.mjs';
  const patch = [
    `diff --git a/${name} b/${name}`, `--- a/${name}`, `+++ b/${name}`,
    '@@ -1 +1 @@ test.only("header"); \u2066', '-safe old', '+safe new', '',
  ].join('\n');
  const receipt = auditPrDiff(patch, {...META, title: 'test.skip("title")\u202E', body: '@pytest.mark.skip\u061C'});
  expectClean(receipt);
  assert.deepEqual(receipt.paths, [name]);
});

test('Wave 47 source boundaries: rename metadata containing literal source patterns is not source', () => {
  const receipt = auditPrDiff(renameFile('src/test.only(.mjs', 'src/describe.skip(\u202E.mjs'), META);
  expectClean(receipt);
});

test('Wave 47 source boundaries: a valid +++ added source line is scanned, not treated as a file header', () => {
  const receipt = auditPrDiff(addFile('src/runtime.mjs', ['++ test.only("one"); \u202E']), META);
  expectRule(receipt, FOCUS);
  expectRule(receipt, BIDI);
  assert.deepEqual(receipt.paths, ['src/runtime.mjs']);
  assert.equal(receipt.lines_added, 1);
  assert.deepEqual(findings(receipt, BIDI), [{rule: BIDI, path: 'src/runtime.mjs', line: 6}]);
});

test('Wave 47 malformed diffs: additions following a malformed hunk still receive both source rules', () => {
  const patch = [
    'diff --git a/src/runtime.mjs b/src/runtime.mjs', '--- a/src/runtime.mjs', '+++ b/src/runtime.mjs',
    '@@ malformed @@', '+test.only("one"); \u202E', '',
  ].join('\n');
  const receipt = auditPrDiff(patch, META);
  expectRule(receipt, FOCUS);
  expectRule(receipt, BIDI);
  assert.ok(rules(receipt).includes('malformed_hunk'));
  assert.ok(rules(receipt).includes('change_outside_hunk'));
  assert.deepEqual(findings(receipt, FOCUS), [{rule: FOCUS, path: 'src/runtime.mjs', line: 5}]);
});

test('Wave 47 malformed diffs: unassociated added lines are scanned with a null path', () => {
  const receipt = auditPrDiff('+describe.skip("suite"); \u2069\n', META);
  expectRule(receipt, FOCUS);
  expectRule(receipt, BIDI);
  assert.deepEqual(findings(receipt, BIDI), [{rule: BIDI, path: null, line: 1}]);
  assert.equal(rules(receipt).includes(ARTIFACT), false);
});

test('Wave 47 malformed diffs: an invalid hunk line cannot suppress scanning subsequent additions', () => {
  const patch = [
    'diff --git a/src/runtime.mjs b/src/runtime.mjs', '--- a/src/runtime.mjs', '+++ b/src/runtime.mjs',
    '@@ -0,0 +1,2 @@', 'unprefixed malformed content', '+test.skip("one"); \u061C', '',
  ].join('\n');
  const receipt = auditPrDiff(patch, META);
  expectRule(receipt, FOCUS);
  expectRule(receipt, BIDI);
  assert.ok(rules(receipt).includes('malformed_hunk_line'));
  assert.deepEqual(findings(receipt, FOCUS), [{rule: FOCUS, path: 'src/runtime.mjs', line: 6}]);
});

test('Wave 47 locations: source findings use diff line numbers across hunks and CRLF', () => {
  const patch = [
    'diff --git a/src/runtime.mjs b/src/runtime.mjs', '--- a/src/runtime.mjs', '+++ b/src/runtime.mjs',
    '@@ -100 +100 @@', '-old', '+test.only("one");',
    '@@ -200 +200 @@', '-old again', '+const label = "\u2066";', '',
  ].join('\r\n');
  const receipt = auditPrDiff(patch, META);
  assert.deepEqual(findings(receipt, FOCUS), [{rule: FOCUS, path: 'src/runtime.mjs', line: 6}]);
  assert.deepEqual(findings(receipt, BIDI), [{rule: BIDI, path: 'src/runtime.mjs', line: 9}]);
  assert.equal(receipt.lines_added, 2);
  assert.equal(receipt.lines_removed, 2);
  assert.deepEqual(rules(receipt).sort(), [FOCUS, BIDI].sort());
});

test('Wave 47 composition: artifact-only, focused test, bidi, and secret findings can coexist', () => {
  const secret = 'ghp_' + 'a'.repeat(36);
  const receipt = auditPrDiff(addFile('.cursor/rules/review.md', [`test.only("DO_NOT_ECHO_${secret}"); \u202E`]), META);
  for (const rule of NEW_RULES) expectRule(receipt, rule);
  assert.deepEqual(receipt.secret_findings, ['github_token']);
  assert.equal(JSON.stringify(receipt).includes(secret), false);
  assert.equal(JSON.stringify(receipt).includes('DO_NOT_ECHO'), false);
});

test('Wave 47 bounds: repeated new findings share the existing cap and omission marker', () => {
  const receipt = auditPrDiff(addFile('src/runtime.mjs', Array.from({length: 300}, (_, i) => `test.only("${i}"); \u202E`)), META);
  expectRule(receipt, FOCUS);
  expectRule(receipt, BIDI);
  assert.ok(receipt.hunk_problems.length <= 128);
  assert.equal(receipt.hunk_problems.at(-1).rule, 'additional_problems_omitted');
  assert.equal(receipt.lines_added, 300, 'finding truncation does not stop bounded diff accounting');
});

test('Wave 47 redaction: long secret-bearing paths remain redacted and bounded in new findings', () => {
  const secret = 'ghp_' + 'z'.repeat(36);
  const name = `src/${secret}/${'x'.repeat(4000)}.mjs`;
  const receipt = auditPrDiff(addFile(name, Array.from({length: 200}, () => 'test.only("DO_NOT_ECHO"); \u2067')), META);
  expectRule(receipt, FOCUS);
  expectRule(receipt, BIDI);
  for (const problem of receipt.hunk_problems) {
    assert.deepEqual(Object.keys(problem).sort(), ['line', 'path', 'rule']);
    assert.ok(problem.path === null || problem.path.length <= 1024);
    assert.equal(Number.isSafeInteger(problem.line), true);
  }
  const serialized = JSON.stringify(receipt);
  assert.equal(serialized.includes(secret), false);
  assert.equal(serialized.includes('DO_NOT_ECHO'), false);
  assert.ok(serialized.includes('[REDACTED]'));
  assert.ok(Buffer.byteLength(serialized) < 250 * 1024);
});

test('Wave 47 bounds: source beyond the byte cap is not scanned and the prefix digest stays exact', () => {
  const prefix = [
    'diff --git a/src/large.mjs b/src/large.mjs', '--- /dev/null', '+++ b/src/large.mjs', '@@ -0,0 +1,2 @@', '+',
  ].join('\n');
  const patch = prefix + 'x'.repeat(MAX_DIFF_BYTES) + '\n+test.only("outside cap"); \u202E\n';
  const receipt = auditPrDiff(patch, META);
  assert.equal(receipt.truncated_diff, true);
  assert.equal(receipt.verdict, 'flagged');
  assert.ok(rules(receipt).includes('truncated_diff'));
  assert.equal(rules(receipt).includes(FOCUS), false);
  assert.equal(rules(receipt).includes(BIDI), false);
  assert.equal(receipt.diff_sha256, createHash('sha256').update(Buffer.from(patch).subarray(0, MAX_DIFF_BYTES)).digest('hex'));
});

test('Wave 47 receipts: new rules preserve deterministic serialization and the existing public schema', () => {
  const patch = addFile('.gitignore', ['.aider*', 'test.only("example"); \u202E']);
  const first = auditPrDiff(patch, META);
  assert.equal(JSON.stringify(first), JSON.stringify(auditPrDiff(patch, META)));
  assert.deepEqual(Object.keys(first).sort(), [
    'protocol', 'repo', 'pull_number', 'pr_url', 'title', 'author', 'head_sha', 'diff_sha256', 'truncated_diff',
    'verdict', 'files_changed', 'paths', 'lines_added', 'lines_removed', 'touches_tests', 'sensitive_paths',
    'secret_findings', 'hunk_problems', 'claim_marker', 'checked_at', 'deep_audit_npx', 'deep_audit_uvx',
  ].sort());
  for (const rule of NEW_RULES) expectRule(first, rule);
});

test('Wave 47 PR #28: a Fixes #15 claim with only +.aider* in .gitignore is flagged through the fetch path', async () => {
  // The repository is synthetic. Only the issue claim and one-line ignore change are fixture facts.
  const patch = [
    'diff --git a/.gitignore b/.gitignore', 'index 1111111..2222222 100644',
    '--- a/.gitignore', '+++ b/.gitignore', '@@ -0,0 +1 @@', '+.aider*', '',
  ].join('\n');
  const metadata = {title: 'Fixes #15: TypeScript declarations + parity test', body: 'Fixes #15'};
  const calls = [];
  const fetchImpl = async (url, options) => {
    const headers = new Headers(options.headers);
    calls.push({url, accept: headers.get('accept')});
    assert.equal(url, 'https://api.github.com/repos/acme/demo/pulls/28');
    assert.equal(options.method, 'GET');
    assert.equal(options.redirect, 'error');
    assert.equal(headers.has('authorization'), false);
    const bytes = Buffer.from(headers.get('accept').includes('diff') ? patch : JSON.stringify(metadata));
    let offset = 0;
    return new Response(new ReadableStream({pull(controller) {
      if (offset === bytes.length) { controller.close(); return; }
      const end = Math.min(offset + 7, bytes.length);
      controller.enqueue(bytes.subarray(offset, end));
      offset = end;
    }}));
  };
  const receipt = await fetchPublicPrAndAudit('Acme/DEMO#28', {fetchImpl, now: () => Date.parse(META.checked_at)});
  assert.equal(calls.length, 2);
  assert.match(calls[0].accept, /json/);
  assert.match(calls[1].accept, /diff/);
  expectRule(receipt, ARTIFACT);
  assert.deepEqual(receipt.hunk_problems, [{rule: ARTIFACT, path: '.gitignore', line: 1}]);
  assert.equal(receipt.pull_number, 28);
  assert.equal(receipt.title, metadata.title);
  assert.equal(receipt.checked_at, META.checked_at);
  assert.deepEqual(receipt.paths, ['.gitignore']);
  assert.equal(receipt.files_changed, 1);
  assert.equal(receipt.lines_added, 1);
  assert.equal(receipt.lines_removed, 0);
  assert.equal(receipt.touches_tests, false);
  assert.deepEqual(receipt.claim_marker, {present: false, claim: null});
  assert.deepEqual(receipt.secret_findings, []);
});
