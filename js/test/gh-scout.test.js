import assert from 'node:assert/strict';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {scoutRepository, scout_repository, reportJson, report_json, cleanText, clean_text, main} from '../src/gh_scout.js';

const root = fileURLToPath(new URL('../../', import.meta.url));
const repo = 'owner/project';
const protocol = 'valun-gh-scout/1';
const maxBytes = 2 * 1024 * 1024;
const workflow = '.github/workflows/valun-pr-gate.yml';
const fullPaths = ['python/parser.py', 'js/codec.js', 'spec/vectors/golden.json', '.github/workflows/test.yml'];
const signalKeys = ['has_python', 'has_javascript', 'has_rust', 'has_go', 'dual_runtime',
  'has_parsers_or_codecs', 'has_test_vectors', 'has_github_workflows', 'has_valun_pr_gate'];
const tree = (paths = []) => ({tree: paths.map(path => ({path, type: 'blob', mode: '100644'})), truncated: false});
const responseFor = document => new Response(JSON.stringify(document), {status: 200});
const remote = (paths = [], options = {}) => scoutRepository({repo, fetchImpl: async () => responseFor(tree(paths)), ...options});
const expectError = (code, options) => assert.rejects(() => scoutRepository(options), error => {
  assert.equal(error.code, code); return true;
});

function temporary(t, paths = [], content = Buffer.from('untrusted repository content\xff')) {
  const directory = mkdtempSync(join(tmpdir(), 'valun-scout-'));
  t.after(() => {
    // Cleanup is confined to the specific temporary repository allocated above.
    assert.equal(dirname(resolve(directory)), resolve(tmpdir()));
    assert.ok(directory.startsWith(join(tmpdir(), 'valun-scout-')));
    rmSync(directory, {recursive: true, force: true});
  });
  for (const path of paths) {
    const file = join(directory, ...path.split('/'));
    mkdirSync(dirname(file), {recursive: true});
    writeFileSync(file, content);
  }
  return directory;
}

async function bridgeReport(input) {
  const {tree: snapshot = tree(), ...options} = input;
  try { return await scoutRepository({...options, fetchImpl: async () => responseFor(snapshot)}); }
  catch (error) { return {protocol, error: error.code}; }
}

function parityInputs() {
  return [
    {repo, tree: tree()},
    {repo: 'Owner/Project', tree: tree(fullPaths), scout_handle: 'scout-one'},
    {repo, tree: tree([...fullPaths, workflow]), base_url: 'http://localhost:8080/'},
    {repo, tree: tree(['python/README.md', 'js/README.md'])},
    {repo, tree: tree(['src/lib.rs', 'src/main.go', 'tests/FUZZ/input.txt'])},
    {repo: '../bad', tree: tree()},
    {repo, tree: tree(['../unsafe.py'])},
    {repo, tree: {tree: [], truncated: true}},
  ];
}

function pythonBytes(value, mode = '--scout-json') {
  if (mode === '--scout-json' && process.env.VALUN_SCOUT_PY_ORACLES) {
    const oracles = JSON.parse(process.env.VALUN_SCOUT_PY_ORACLES), key = reportJson(value);
    assert.ok(Object.hasOwn(oracles, key), 'missing Python oracle for parity input');
    return Buffer.from(oracles[key], 'ascii');
  }
  if (mode === '--report-json' && process.env.VALUN_SCOUT_REPORT_ORACLES) {
    const oracles = JSON.parse(process.env.VALUN_SCOUT_REPORT_ORACLES), key = reportJson(value);
    assert.ok(Object.hasOwn(oracles, key), 'missing Python serialization oracle');
    return Buffer.from(oracles[key], 'ascii');
  }
  const child = spawnSync(process.env.PYTHON || 'python', ['-B', resolve(root, 'python/tests/test_gh_scout.py'), mode], {
    input: Buffer.from(JSON.stringify(value)), cwd: root, timeout: 30_000,
    env: {...process.env, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'},
  });
  assert.ifError(child.error);
  assert.equal(child.status, 0, child.stderr?.toString() || child.stdout?.toString());
  return child.stdout;
}

async function cli(args) {
  const write = process.stdout.write, writeError = process.stderr.write;
  let stdout = '', stderr = '', status;
  try {
    process.stdout.write = chunk => { stdout += String(chunk); return true; };
    process.stderr.write = chunk => { stderr += String(chunk); return true; };
    status = await main(args);
  } finally {
    process.stdout.write = write;
    process.stderr.write = writeError;
  }
  return {stdout, stderr, status};
}

const serializationInput = {z: '\u00e9\ud83d\ude00\n\t', a: [{z: false, a: null}], slash: '/'};

// Bridges avoid test registration so their stdout is exactly canonical JSON + LF.
if (process.argv.includes('--scout-json')) {
  process.stdout.write(reportJson(await bridgeReport(JSON.parse(readFileSync(0, 'utf8')))) + '\n');
} else if (process.argv.includes('--report-json')) {
  process.stdout.write(reportJson(JSON.parse(readFileSync(0, 'utf8'))) + '\n');
} else if (process.argv.includes('--parity-inputs')) {
  process.stdout.write(JSON.stringify({reports: parityInputs(), serialization: [serializationInput]}) + '\n');
} else {
  test('empty local repository has the complete fixed schema and starter score', async t => {
    const report = await scoutRepository({dir: temporary(t)});
    assert.deepEqual(Object.keys(report).sort(), ['protocol', 'repo', 'files_scanned', 'signals',
      'fit_score', 'tier', 'recommended_bounties', 'scout_referral'].sort());
    assert.equal(report.protocol, protocol);
    assert.equal(report.repo, null);
    assert.equal(report.files_scanned, 0);
    assert.deepEqual(Object.keys(report.signals).sort(), [...signalKeys].sort());
    assert.ok(Object.values(report.signals).every(value => value === false));
    assert.equal(report.fit_score, 10);
    assert.equal(report.tier, 'starter');
  });

  test('local dual runtimes, parser, vectors and workflow yield a prime score of 100', async t => {
    const report = await scoutRepository({dir: temporary(t, fullPaths)});
    assert.equal(report.files_scanned, 4);
    assert.equal(report.fit_score, 100);
    assert.equal(report.tier, 'prime');
    for (const key of ['has_python', 'has_javascript', 'dual_runtime', 'has_parsers_or_codecs',
      'has_test_vectors', 'has_github_workflows']) assert.equal(report.signals[key], true, key);
  });

  test('a local parser-only repository scores good without dual runtime', async t => {
    const report = await scoutRepository({dir: temporary(t, ['src/parser.py'])});
    assert.equal(report.fit_score, 35);
    assert.equal(report.tier, 'good');
    assert.equal(report.signals.dual_runtime, false);
  });

  test('all documented ecosystem extensions and manifests are recognized', async () => {
    for (const [path, key] of [['a.py', 'has_python'], ['src/pyproject.toml', 'has_python'],
      ['a.js', 'has_javascript'], ['a.mjs', 'has_javascript'], ['a.ts', 'has_javascript'],
      ['src/package.json', 'has_javascript'], ['a.rs', 'has_rust'], ['src/Cargo.toml', 'has_rust'],
      ['a.go', 'has_go'], ['src/go.mod', 'has_go']]) {
      assert.equal((await remote([path])).signals[key], true, path);
    }
  });

  test('ecosystem extension and manifest matching is case-sensitive', async () => {
    const report = await remote(['a.PY', 'a.JS', 'a.MJS', 'a.TS', 'a.RS', 'a.GO',
      'PYPROJECT.TOML', 'PACKAGE.JSON', 'cargo.toml', 'GO.MOD']);
    for (const key of ['has_python', 'has_javascript', 'has_rust', 'has_go', 'dual_runtime']) {
      assert.equal(report.signals[key], false, key);
    }
  });

  test('Rust and Go count as dual runtime', async () => {
    assert.equal((await remote(['src/lib.rs', 'src/main.go'])).signals.dual_runtime, true);
  });

  test('regular files below python and js imply dual runtime without suffix evidence', async () => {
    const report = await remote(['python/README.md', 'js/README.md']);
    assert.equal(report.signals.dual_runtime, true);
    assert.equal(report.signals.has_python, false);
    assert.equal(report.signals.has_javascript, false);
    assert.equal((await remote(['python', 'js'])).signals.dual_runtime, false);
  });

  test('parser and vector keyword matching is case-insensitive', async () => {
    for (const word of ['parse', 'codec', 'serial', 'canonical', 'schema', 'yaml', 'json', 'xml',
      'sarif', 'diff', 'patch', 'wire', 'token', 'jwt', 'crypto', 'sign', 'verify']) {
      assert.equal((await remote([`src/${word.toUpperCase()}.txt`])).signals.has_parsers_or_codecs, true, word);
    }
    for (const word of ['vectors', 'fixtures', 'golden', 'corpus', 'fuzz']) {
      assert.equal((await remote([`tests/${word.toUpperCase()}/sample.txt`])).signals.has_test_vectors, true, word);
    }
  });

  test('workflow prefix and Valun gate filename matching are exact', async () => {
    assert.equal((await remote(['.github/workflows/README'])).signals.has_github_workflows, true);
    for (const path of ['.GITHUB/workflows/test.yml', '.github/workflows', 'x/.github/workflows/test.yml']) {
      assert.equal((await remote([path])).signals.has_github_workflows, false, path);
    }
    assert.equal((await remote([workflow])).signals.has_valun_pr_gate, true);
    assert.equal((await remote([workflow.replace('.yml', '.yaml')])).signals.has_valun_pr_gate, false);
    assert.equal((await remote([...fullPaths, workflow])).fit_score, 90);
  });

  test('scoring implements starter, good and prime boundaries', async () => {
    for (const [paths, score, tier] of [[[], 10, 'starter'], [['fixtures/a.txt'], 25, 'starter'],
      [['fixtures/a.txt', workflow], 30, 'good'], [['a.py', 'a.js'], 45, 'good'],
      [['a.py', 'a.js', 'fixtures/a.txt'], 60, 'prime']]) {
      const report = await remote(paths);
      assert.equal(report.fit_score, score);
      assert.equal(report.tier, tier);
    }
  });

  test('ignored directories contribute neither files nor source signals', async t => {
    const ignored = ['.git', 'node_modules', '__pycache__', '.venv', 'dist', 'build', 'target'];
    const paths = [...ignored.map(name => `${name}/parser.py`), 'nested/node_modules/codec.js', 'README.md'];
    const report = await scoutRepository({dir: temporary(t, paths)});
    assert.equal(report.files_scanned, 1);
    assert.equal(report.fit_score, 10);
    assert.equal((await remote(paths)).files_scanned, 1);
  });

  test('empty directories with source-like names are not scanned files', async t => {
    const dir = temporary(t);
    for (const path of ['parser.py', 'python', 'js']) mkdirSync(join(dir, path));
    const report = await scoutRepository({dir});
    assert.equal(report.files_scanned, 0);
    assert.equal(report.fit_score, 10);
  });

  test('local inspection never executes repository code or package scripts', async t => {
    const dir = temporary(t, ['setup.py', 'package.json', 'run.js']);
    const marker = join(dir, 'executed.txt');
    writeFileSync(join(dir, 'run.js'), `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'executed');`);
    writeFileSync(join(dir, 'package.json'), JSON.stringify({scripts: {preinstall: 'node run.js', test: 'node run.js'}}));
    writeFileSync(join(dir, 'setup.py'), `open(${JSON.stringify(marker)}, 'w').write('executed')`);
    const report = await scoutRepository({dir});
    assert.equal(report.files_scanned, 3);
    assert.equal(existsSync(marker), false);
  });

  test('directory source wins over remote and repository metadata is lowercase', async t => {
    const report = await scoutRepository({dir: temporary(t, ['main.py']), repo: 'Owner/Project',
      fetchImpl: () => assert.fail('local source must not fetch')});
    assert.equal(report.repo, repo);
    assert.equal(report.files_scanned, 1);
  });

  test('root, ancestor, scanned and ignored-name directory symlinks are refused', async t => {
    const dir = temporary(t), target = join(dir, 'target');
    mkdirSync(join(target, 'nested'), {recursive: true});
    const linked = join(dir, 'linked');
    try { symlinkSync(target, linked, process.platform === 'win32' ? 'junction' : 'dir'); }
    catch (error) {
      if (['EPERM', 'EACCES', 'ENOTSUP'].includes(error.code)) { t.skip('host cannot create directory symlinks'); return; }
      throw error;
    }
    await expectError('unsafe_path', {dir: linked});
    await expectError('unsafe_path', {dir: join(linked, 'nested')});
    await expectError('unsafe_path', {dir});
    const ignoredRoot = join(dir, 'ignored-root');
    mkdirSync(ignoredRoot);
    symlinkSync(target, join(ignoredRoot, 'node_modules'), process.platform === 'win32' ? 'junction' : 'dir');
    await expectError('unsafe_path', {dir: ignoredRoot});
  });

  test('local file symlinks are refused when the host permits their creation', async t => {
    const dir = temporary(t, ['target.txt']);
    try { symlinkSync(join(dir, 'target.txt'), join(dir, 'link.py'), 'file'); }
    catch (error) {
      if (['EPERM', 'EACCES', 'ENOTSUP'].includes(error.code)) { t.skip('host cannot create file symlinks'); return; }
      throw error;
    }
    await expectError('unsafe_path', {dir});
  });

  test('regular file count accepts 2000 and rejects 2001', async () => {
    const paths = Array.from({length: 2000}, (_, i) => `file-${i}.txt`);
    assert.equal((await remote(paths)).files_scanned, 2000);
    await expectError('too_many_files', {repo, fetchImpl: async () => responseFor(tree([...paths, 'overflow.txt']))});
  });

  test('local file limit refuses a partial report', async t => {
    const dir = temporary(t, Array.from({length: 2001}, (_, i) => `file-${i}.txt`));
    await expectError('too_many_files', {dir});
  });

  test('HTTP fetch uses one unauthenticated public HEAD tree GET and refuses redirects', async () => {
    const calls = [];
    const report = await scoutRepository({repo: 'Owner/Project', fetchImpl: async (url, init) => {
      calls.push({url, init});
      const response = responseFor(tree());
      Object.defineProperty(response, 'url', {value: url});
      return response;
    }});
    assert.equal(report.repo, repo);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, `https://api.github.com/repos/${repo}/git/trees/HEAD?recursive=1`);
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.redirect, 'error');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(new Headers(calls[0].init.headers).has('authorization'), false);
    assert.ok(calls[0].init.signal instanceof AbortSignal);
  });

  test('redirect responses, changed response URLs and HTTP failures are refused', async () => {
    for (const status of [302, 503]) {
      await expectError('read_failed', {repo, fetchImpl: async () => new Response('{}', {status})});
    }
    for (const property of ['url', 'redirected']) {
      const response = responseFor(tree());
      Object.defineProperty(response, property, {value: property === 'url' ? 'https://example.org/redirected' : true});
      await expectError('read_failed', {repo, fetchImpl: async () => response});
    }
  });

  test('transport errors are stable and never expose exception secrets', async () => {
    await assert.rejects(() => scoutRepository({repo, fetchImpl: async () => { throw new Error('SECRET_TOKEN=never-print-this'); }}),
      error => { assert.equal(error.code, 'read_failed'); assert.ok(!error.message.includes('never-print-this')); return true; });
  });

  test('oversized content-length is rejected before the stream is read', async () => {
    for (const length of [String(maxBytes + 1), '9'.repeat(5000)]) {
      let reads = 0;
      const response = responseFor(tree());
      response.headers.set('content-length', length);
      Object.defineProperty(response, 'body', {value: {getReader() { reads++; assert.fail('must not acquire reader'); }}});
      await expectError('too_large', {repo, fetchImpl: async () => response});
      assert.equal(reads, 0);
    }
  });

  test('large ignored numeric metadata and zero-padded content-length are accepted', async () => {
    const body = '{"tree":[],"truncated":false,"ignored":' + '9'.repeat(5000) + '}';
    const report = await scoutRepository({repo, fetchImpl: async () => new Response(body, {
      headers: {'content-length': '0'.repeat(5000) + Buffer.byteLength(body)},
    })});
    assert.equal(report.files_scanned, 0);
  });

  test('HTTP byte limit accepts exact MAX_BYTES and rejects one additional byte', async () => {
    const raw = Buffer.from(JSON.stringify(tree()));
    for (const size of [maxBytes, maxBytes + 1]) {
      const body = Buffer.concat([raw, Buffer.alloc(size - raw.length, 32)]);
      const options = {repo, fetchImpl: async () => new Response(body)};
      if (size === maxBytes) assert.equal((await scoutRepository(options)).files_scanned, 0);
      else await expectError('too_large', options);
    }
  });

  test('streaming oversize is bounded and cancels the reader', async () => {
    let reads = 0, cancelled = false, released = false;
    const reader = {
      async read() { reads++; return {done: false, value: new Uint8Array(1024 * 1024)}; },
      async cancel() { cancelled = true; }, releaseLock() { released = true; },
    };
    const response = responseFor(tree());
    Object.defineProperty(response, 'body', {value: {getReader: () => reader}});
    await expectError('too_large', {repo, fetchImpl: async () => response});
    assert.equal(reads, 3);
    assert.equal(cancelled, true);
    assert.equal(released, true);
  });

  test('malformed JSON, malformed UTF-8 and a UTF-8 BOM are refused', async () => {
    for (const body of [Buffer.from('{'), Buffer.from([0xff]),
      Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(tree()))])]) {
      await expectError('bad_json', {repo, fetchImpl: async () => new Response(body)});
    }
  });

  test('malformed tree envelopes and rows fail closed', async () => {
    for (const snapshot of [null, [], {}, {tree: {}}, {tree: [], truncated: 'false'},
      {tree: [null], truncated: false}, {tree: [{path: 'a.py', type: 'blob'}], truncated: false},
      {tree: [{path: 3, type: 'blob', mode: '100644'}], truncated: false}]) {
      await expectError('bad_tree', {repo, fetchImpl: async () => responseFor(snapshot)});
    }
  });

  test('truncated trees never produce a partial score', async () => {
    await expectError('incomplete', {repo, fetchImpl: async () => responseFor({...tree(fullPaths), truncated: true})});
  });

  test('remote tree directory and submodule records do not count as regular files', async () => {
    const snapshot = tree(['src/main.py']);
    snapshot.tree.push({path: 'codec.js', type: 'tree', mode: '040000'}, {path: 'vendor/rust', type: 'commit', mode: '160000'});
    const report = await remote([], {fetchImpl: async () => responseFor(snapshot)});
    assert.equal(report.files_scanned, 1);
    assert.equal(report.signals.has_javascript, false);
  });

  test('remote symlinks are refused even below ignored directory names', async () => {
    for (const path of ['link.py', 'node_modules/link.py']) {
      await expectError('unsafe_path', {repo, fetchImpl: async () => responseFor({tree: [{path, type: 'blob', mode: '120000'}], truncated: false})});
    }
  });

  test('remote paths reject traversal, separators, controls, bidi and lone surrogates', async () => {
    for (const path of ['', '/root.py', './main.py', '../main.py', 'a/../b.py', 'a//b.py', 'a/',
      'a\\b.py', 'nul\x00.py', 'line\n.py', 'bidi\u202e.py', 'bad\ud800.py']) {
      await expectError('unsafe_path', {repo, fetchImpl: async () => responseFor(tree([path]))});
    }
  });

  test('total entry limit includes directory records and accepts exactly 20000', async () => {
    const snapshot = {tree: Array.from({length: 20001}, (_, i) => ({path: `directory-${i}`, type: 'tree', mode: '040000'})), truncated: false};
    await expectError('too_large', {repo, fetchImpl: async () => responseFor(snapshot)});
    snapshot.tree.pop();
    assert.equal((await remote([], {fetchImpl: async () => responseFor(snapshot)})).files_scanned, 0);
  });

  test('invalid source and referral arguments fail before any network activity', async () => {
    const cases = [{}, {repo: ''}, {repo: 3}, {repo: '../project'}, {repo: 'a/b/c'},
      {repo: 'owner/repo\n'}, {repo: 'https://github.com/a/b'}, {dir: []}, {dir: ''}, {dir: 'bad\x00path'},
      {repo, scout_handle: ''}, {repo, scout_handle: 'BadHandle'}, {repo, scout_handle: 'ab'},
      {repo, scout_handle: 'a'.repeat(25)}, {repo, scout_handle: 'abc&ref=evil'}, {repo, scout_handle: 'abc\u202e'}];
    if (process.platform === 'win32') {
      cases.push(...['bad<path', 'bad>path', 'bad"path', 'bad|path', 'bad?path', 'bad*path',
        'bad:stream', 'directory.', 'directory ', 'C:relative'].map(dir => ({dir})));
    }
    for (const options of cases) {
      await expectError('bad_arguments', {...options, fetchImpl: () => assert.fail('invalid arguments must not fetch')});
    }
  });

  test('a local source cannot hide an invalid repository argument', async t => {
    await expectError('bad_arguments', {dir: temporary(t), repo: '../project'});
  });

  test('invalid base URLs fail before transport', async () => {
    for (const base_url of ['http://example.org', 'file:///tmp', 'https://user:secret@example.org',
      'https://example.org/path', 'https://example.org?q=1', 'https://example.org#x', 'https://example.org\\evil',
      'https://example.org:0', 'https://example.org:65536', 'https://example.org\n', '', null]) {
      await expectError('bad_arguments', {repo, base_url, fetchImpl: () => assert.fail('invalid URL must not fetch')});
    }
  });

  test('referral URLs preserve repository slash and honor supported custom hosts', async () => {
    for (const requested of ['https://example.org/', 'http://localhost:8080/', 'http://127.0.0.1:1/']) {
      const report = await remote([], {scout_handle: 'scout-one', base_url: requested});
      const base = requested.slice(0, -1), audit = `${base}/audit?pr=${repo}#PR_NUMBER&ref=scout-one`;
      assert.deepEqual(report.scout_referral, {
        scout_handle: 'scout-one', scan_url: `${base}/scan?repo=${repo}&ref=scout-one`,
        launch_url: `${base}/launch?ref=scout-one`, audit_url_template: audit,
        pr_badge_markdown_template: `[![Valun PR Gate](${base}/badge/pr/${repo}/PR_NUMBER.svg)](${audit})`,
      });
    }
  });

  test('unnamed local sources use OWNER/REPO templates and omit an absent referral', async t => {
    const {scout_referral: referral} = await scoutRepository({dir: temporary(t)});
    assert.equal(referral.scout_handle, null);
    assert.equal(referral.scan_url, 'https://gitbills.com/scan');
    assert.equal(referral.launch_url, 'https://gitbills.com/launch');
    assert.equal(referral.audit_url_template, 'https://gitbills.com/audit?pr=OWNER/REPO#PR_NUMBER');
    assert.ok(referral.pr_badge_markdown_template.includes('/badge/pr/OWNER/REPO/PR_NUMBER.svg'));
  });

  test('camelCase options and exported snake_case aliases match', async () => {
    assert.equal(scout_repository, scoutRepository);
    assert.equal(report_json, reportJson);
    assert.equal(clean_text, cleanText);
    const snake = await remote([], {scout_handle: 'scout-one', base_url: 'https://example.org/'});
    const camel = await remote([], {scoutHandle: 'scout-one', baseUrl: 'https://example.org/'});
    assert.equal(reportJson(camel), reportJson(snake));
    await expectError('bad_arguments', {repo, scout_handle: 'scout-one', scoutHandle: 'scout-two', fetchImpl: () => assert.fail('alias conflict must not fetch')});
  });

  test('bounty selection preserves priority, fixed shape, credit amounts and fallbacks', async () => {
    const report = await remote(fullPaths);
    assert.deepEqual(report.recommended_bounties.map(row => row.id), ['diff-parity-fuzz', 'parser-boundary-corpus', 'fork-safe-pr-gate']);
    assert.deepEqual(report.recommended_bounties.map(row => row.recommended_credits), [10, 5, 2]);
    for (const row of report.recommended_bounties) {
      assert.deepEqual(Object.keys(row).sort(), ['id', 'kind', 'recommended_credits', 'title', 'deliverable', 'verify_hint'].sort());
      for (const key of ['title', 'deliverable', 'verify_hint']) assert.ok(typeof row[key] === 'string' && row[key].length > 0);
    }
    assert.deepEqual((await remote([workflow])).recommended_bounties.map(row => row.id),
      ['regression-test-sprint', 'verification-quickstart', 'boundary-input-audit']);
  });

  test('repeat reports are deterministic and do not mutate input snapshots', async () => {
    const snapshot = tree(fullPaths), before = structuredClone(snapshot);
    const options = {fetchImpl: async () => responseFor(snapshot)};
    assert.equal(reportJson(await remote([], options)), reportJson(await remote([], options)));
    assert.deepEqual(snapshot, before);
  });

  test('canonical serialization is recursive, ASCII, compact and control-safe', () => {
    assert.equal(reportJson({z: '\u00e9\ud83d\ude00', a: [{b: true, a: null}]}), '{"a":[{"a":null,"b":true}],"z":"\\u00e9\\ud83d\\ude00"}');
    assert.equal(cleanText('\x1b[31mred\x1b[0m\x85\u202e\n'), 'red');
    assert.equal(cleanText('a\x1b]0;hidden\x07b'), 'ab');
  });

  test('standalone CLI emits only one canonical success document', async t => {
    const result = await cli(['--dir', temporary(t, ['main.py']), '--repo', 'Owner/Project',
      '--ref', 'scout-one', '--base-url', 'https://example.org/']);
    assert.equal(result.status, 0);
    assert.equal(result.stderr, '');
    const report = JSON.parse(result.stdout);
    assert.equal(result.stdout, reportJson(report) + '\n');
    assert.equal(report.repo, repo);
  });

  test('CLI invalid inputs and operational errors use stable JSON and exit codes', async t => {
    for (const args of [[], ['--repo', '../bad'], ['--dir', join(temporary(t), 'missing')]]) {
      const result = await cli(args);
      assert.equal(result.status, 2);
      assert.equal(result.stderr, '');
      assert.equal(result.stdout, reportJson({protocol, error: 'bad_arguments'}) + '\n');
    }
    t.mock.method(globalThis, 'fetch', async () => { throw new Error('SECRET_TOKEN=never-print-this'); });
    const result = await cli(['--repo', repo]);
    assert.equal(result.status, 1);
    assert.equal(result.stderr, '');
    assert.equal(result.stdout, reportJson({protocol, error: 'read_failed'}) + '\n');
  });

  test('CLI rejects unknown, duplicate and incomplete flags and supports help', async () => {
    for (const args of [['--unknown'], ['--dir'], ['--repo', repo, '--repo', repo], ['--ref', '--repo', repo]]) {
      const result = await cli(args);
      assert.equal(result.status, 2);
      assert.equal(result.stdout, '');
      assert.match(result.stderr, /invalid arguments/i);
    }
    const help = await cli(['--help']);
    assert.equal(help.status, 0);
    assert.equal(help.stderr, '');
    assert.ok(help.stdout.includes('--dir'));
  });

  test('Python and JavaScript emit byte-identical reports including the terminal LF', async () => {
    for (const options of parityInputs()) {
      assert.deepEqual(Buffer.from(reportJson(await bridgeReport(options)) + '\n', 'ascii'), pythonBytes(options));
    }
  });

  test('Python and JavaScript serialize arbitrary Unicode values to identical raw bytes', () => {
    assert.deepEqual(Buffer.from(reportJson(serializationInput) + '\n', 'ascii'), pythonBytes(serializationInput, '--report-json'));
  });
}
