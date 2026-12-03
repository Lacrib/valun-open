// Read-only, filename-only repository scouting; Python valun.gh_scout emits identical reports.
import {lstatSync, opendirSync, realpathSync} from 'node:fs';
import {dirname, isAbsolute, join, resolve, sep} from 'node:path';
import {pathToFileURL} from 'node:url';
import {cleanText, reportJson} from './gh_doctor.js';

export {cleanText, reportJson};
export const clean_text = cleanText;
export const report_json = reportJson;
export const PROTOCOL = 'valun-gh-scout/1';
export const MAX_BYTES = 2 * 1024 * 1024;
export const MAX_FILES = 2000;
const MAX_ENTRIES = 20000;
const SKIP = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'dist', 'build', 'target']);
const REPO = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/;
const HANDLE = /^[a-z][a-z0-9_-]{2,23}$/;
const PARSERS = /parse|codec|serial|canonical|schema|yaml|json|xml|sarif|diff|patch|wire|token|jwt|crypto|sign|verify/;
const VECTORS = /vectors|fixtures|golden|corpus|fuzz/;
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const full = (pattern, value) => typeof value === 'string' && pattern.test(value) && !value.endsWith('\n');
const asciiLower = value => value.replace(/[A-Z]/g, c => c.toLowerCase());
const pySort = (a, b) => {
  const x = Array.from(a, c => c.codePointAt(0)), y = Array.from(b, c => c.codePointAt(0));
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
};
const fail = code => { const error = new Error(code); error.code = code; throw error; };

function alias(options, snake, camel, fallback) {
  const left = options[snake], right = options[camel];
  if (left !== undefined && right !== undefined && left !== right) fail('bad_arguments');
  return left !== undefined ? left : right !== undefined ? right : fallback;
}

function baseUrl(value) {
  if (typeof value !== 'string' || cleanText(value) !== value) fail('bad_arguments');
  const normalized = value.replace(/\/+$/, '');
  const match = /^(https?):\/\/([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?$/.exec(normalized);
  if (!match || normalized.endsWith('\n')) fail('bad_arguments');
  const [, scheme, host, port] = match;
  if (host.length > 253 || host.split('.').some(label => label.length > 63
    || !full(/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/, label))) fail('bad_arguments');
  if (scheme === 'http' && asciiLower(host) !== 'localhost' && host !== '127.0.0.1') fail('bad_arguments');
  if (port !== undefined && !(Number(port) >= 1 && Number(port) <= 65535)) fail('bad_arguments');
  return normalized;
}

function validPath(path) {
  if (typeof path !== 'string' || !path || cleanText(path) !== path || path.includes('\\')
    || path.split('/').some(part => !part || part === '.' || part === '..')) fail('unsafe_path');
  return path;
}

function fileCollector() {
  const files = [];
  let size = 0;
  return {
    files,
    add(path) {
      files.push(path);
      if (files.length > MAX_FILES) fail('too_many_files');
      size += Buffer.byteLength(path, 'utf8');
      if (size > MAX_BYTES) fail('too_large');
    }
  };
}

function isMacosSystemLink(path) {
  return process.platform === 'darwin'
    && (path === '/var' || path === '/tmp' || path === '/etc')
    && realpathSync(path) === '/private' + path;
}

function checkDirectory(root) {
  const ancestors = [];
  for (let path = root; ; path = dirname(path)) {
    ancestors.push(path);
    if (dirname(path) === path) break;
  }
  for (const path of ancestors.reverse()) {
    const stat = lstatSync(path);
    if (stat.isSymbolicLink()) {
      if (path !== root && isMacosSystemLink(path)) continue;
      fail('unsafe_path');
    }
    if (!stat.isDirectory()) fail('bad_arguments');
  }
}

function localFiles(directory) {
  if (process.platform === 'win32' && /^[A-Za-z]:(?![\\/])/.test(directory)) fail('bad_arguments');
  checkDirectory(isAbsolute(directory) ? directory : process.cwd() + sep + directory);
  const collector = fileCollector(), root = resolve(directory);
  const pending = [[root, '']];
  let entries = 0;
  while (pending.length) {
    const [directoryPath, prefix] = pending.pop();
    checkDirectory(directoryPath);
    const stream = opendirSync(directoryPath), children = [];
    try {
      for (;;) {
        const entry = stream.readSync();
        if (entry === null) break;
        if (++entries > MAX_ENTRIES) fail('too_large');
        children.push(entry.name);
      }
    } finally { stream.closeSync(); }
    for (const name of children.sort(pySort)) {
      const path = join(directoryPath, name), stat = lstatSync(path);
      if (stat.isSymbolicLink()) fail('unsafe_path');
      if (stat.isDirectory() && SKIP.has(name)) continue;
      const relative = validPath(prefix + name);
      if (stat.isDirectory()) pending.push([path, relative + '/']);
      else if (stat.isFile()) collector.add(relative);
    }
  }
  return collector.files.sort(pySort);
}

async function remoteTree(repo, fetchImpl) {
  const url = 'https://api.github.com/repos/' + repo + '/git/trees/HEAD?recursive=1';
  const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 15_000);
  try {
    let response;
    try {
      response = await fetchImpl(url, {method: 'GET', redirect: 'error', signal: controller.signal,
        headers: {Accept: 'application/vnd.github+json', 'User-Agent': PROTOCOL}});
    } catch { fail('read_failed'); }
    const rejectResponse = code => {
      try { response?.body?.cancel()?.catch(() => {}); } catch { /* Preserve the original failure. */ }
      fail(code);
    };
    if (!response || response.redirected || (response.url && response.url !== url)
      || !response.ok || !(response.status >= 200 && response.status < 300)) rejectResponse('read_failed');
    const declared = response.headers?.get('content-length');
    if (typeof declared === 'string' && /^[0-9]+$/.test(declared) && Number(declared) > MAX_BYTES) rejectResponse('too_large');
    if (!response.body || typeof response.body.getReader !== 'function') fail('read_failed');
    const reader = response.body.getReader(), chunks = [];
    let size = 0;
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        if (!(value instanceof Uint8Array)) fail('read_failed');
        size += value.byteLength;
        if (size > MAX_BYTES) {
          try { await reader.cancel(); } catch { /* Preserve the resource-limit error. */ }
          fail('too_large');
        }
        chunks.push(value);
      }
    } finally { reader.releaseLock(); }
    try {
      return JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(Buffer.concat(chunks, size)));
    } catch { fail('bad_json'); }
  } finally { clearTimeout(timer); }
}

function remoteFiles(document) {
  if (!isObject(document) || !Array.isArray(document.tree)) fail('bad_tree');
  if (Object.hasOwn(document, 'truncated') && typeof document.truncated !== 'boolean') fail('bad_tree');
  if (document.truncated === true) fail('incomplete');
  if (document.tree.length > MAX_ENTRIES) fail('too_large');
  const collector = fileCollector(), seen = new Set();
  for (const row of document.tree) {
    if (!isObject(row) || typeof row.path !== 'string' || typeof row.type !== 'string'
      || typeof row.mode !== 'string') fail('bad_tree');
    const path = validPath(row.path);
    if (seen.has(path)) fail('bad_tree');
    seen.add(path);
    if (row.mode === '120000') fail('unsafe_path');
    if (row.type === 'tree' && row.mode === '040000') continue;
    if (row.type === 'commit' && row.mode === '160000') continue;
    if (row.type !== 'blob' || !['100644', '100755'].includes(row.mode)) fail('bad_tree');
    if (!path.split('/').slice(0, -1).some(part => SKIP.has(part))) collector.add(path);
  }
  return collector.files.sort(pySort);
}

const BOUNTIES = [
  {id: 'diff-parity-fuzz', kind: 'differential-fuzzing', recommended_credits: 10,
    title: 'Fuzz cross-runtime parity',
    deliverable: 'A deterministic corpus exposing cross-runtime output or rejection differences, with regression tests.',
    verify_hint: 'Replay identical inputs in each runtime and compare canonical output bytes and rejection codes.'},
  {id: 'parser-boundary-corpus', kind: 'parser-hardening', recommended_credits: 5,
    title: 'Build a parser boundary corpus',
    deliverable: 'Boundary and malformed-input fixtures with bounded, deterministic parser regression tests.',
    verify_hint: 'Replay valid and invalid fixtures; confirm byte limits, strict decoding and stable rejection behavior.'},
  {id: 'fork-safe-pr-gate', kind: 'workflow-hardening', recommended_credits: 2,
    title: 'Add a fork-safe Valun PR gate',
    deliverable: 'A pinned Valun PR gate workflow that inspects fork PR metadata without executing contributor code.',
    verify_hint: 'Check the pinned action, pull_request_target trigger and minimal permissions; reject checkout or run steps.'},
  {id: 'regression-test-sprint', kind: 'regression-testing', recommended_credits: 5,
    title: 'Add deterministic regression tests',
    deliverable: 'Focused regression tests for a documented behavior and its failure cases.',
    verify_hint: 'Run the documented test command twice and confirm stable results without network access.'},
  {id: 'verification-quickstart', kind: 'verification-docs', recommended_credits: 2,
    title: 'Document a reproducible verification path',
    deliverable: 'A concise verification guide with prerequisites, test commands and expected results.',
    verify_hint: 'Follow the guide in a clean environment and reproduce the stated results.'},
  {id: 'boundary-input-audit', kind: 'input-hardening', recommended_credits: 5,
    title: 'Audit input boundaries',
    deliverable: 'A small corpus covering empty, oversized and malformed inputs at a public interface.',
    verify_hint: 'Confirm bounded resource use and deterministic acceptance or rejection for each fixture.'}
];

function reportFor(files, repo, handle, base) {
  const signals = {
    has_python: false, has_javascript: false, has_rust: false, has_go: false,
    dual_runtime: false, has_parsers_or_codecs: false, has_test_vectors: false,
    has_github_workflows: false, has_valun_pr_gate: false
  };
  for (const path of files) {
    const name = path.slice(path.lastIndexOf('/') + 1), lower = asciiLower(path);
    signals.has_python ||= path.endsWith('.py') || name === 'pyproject.toml';
    signals.has_javascript ||= ['.js', '.mjs', '.ts'].some(suffix => path.endsWith(suffix)) || name === 'package.json';
    signals.has_rust ||= path.endsWith('.rs') || name === 'Cargo.toml';
    signals.has_go ||= path.endsWith('.go') || name === 'go.mod';
    signals.has_parsers_or_codecs ||= PARSERS.test(lower);
    signals.has_test_vectors ||= VECTORS.test(lower);
    signals.has_github_workflows ||= path.startsWith('.github/workflows/');
    signals.has_valun_pr_gate ||= path === '.github/workflows/valun-pr-gate.yml';
  }
  signals.dual_runtime = [signals.has_python, signals.has_javascript, signals.has_rust, signals.has_go].filter(Boolean).length >= 2
    || (files.some(path => path.startsWith('python/')) && files.some(path => path.startsWith('js/')));
  const fit_score = 35 * signals.dual_runtime + 25 * signals.has_parsers_or_codecs + 15 * signals.has_test_vectors
    + 15 * signals.has_github_workflows + 10 * !signals.has_valun_pr_gate;
  const selected = BOUNTIES.filter((_, i) => i === 0 ? signals.dual_runtime : i === 1 ? signals.has_parsers_or_codecs
    : i === 2 ? !signals.has_valun_pr_gate : true).slice(0, 3).map(bounty => ({...bounty}));
  const query = [repo === null ? '' : 'repo=' + repo, handle === null ? '' : 'ref=' + handle].filter(Boolean).join('&');
  const target = repo ?? 'OWNER/REPO', referral = handle === null ? '' : '&ref=' + handle;
  const audit = base + '/audit?pr=' + target + '#PR_NUMBER' + referral;
  return {protocol: PROTOCOL, repo, files_scanned: files.length, signals, fit_score,
    tier: fit_score >= 60 ? 'prime' : fit_score >= 30 ? 'good' : 'starter', recommended_bounties: selected,
    scout_referral: {scout_handle: handle, scan_url: base + '/scan' + (query ? '?' + query : ''),
      launch_url: base + '/launch' + (handle === null ? '' : '?ref=' + handle), audit_url_template: audit,
      pr_badge_markdown_template: '[![Valun PR Gate](' + base + '/badge/pr/' + target + '/PR_NUMBER.svg)](' + audit + ')'}};
}

/** Inspect local filenames or one bounded GitHub tree response, without reading or running repository code. */
export async function scoutRepository(options = {}) {
  if (!isObject(options)) fail('bad_arguments');
  const dir = options.dir ?? null, repo = options.repo ?? null;
  const handle = alias(options, 'scout_handle', 'scoutHandle', null);
  const base = baseUrl(alias(options, 'base_url', 'baseUrl', 'https://gitbills.com'));
  const fetchImpl = options.fetchImpl === undefined ? globalThis.fetch : options.fetchImpl;
  if ((dir === null && repo === null) || (dir !== null && (typeof dir !== 'string' || !dir || cleanText(dir) !== dir))
    || (repo !== null && (!full(REPO, repo) || ['.', '..'].includes(repo.split('/')[1])))
    || (handle !== null && !full(HANDLE, handle)) || typeof fetchImpl !== 'function') fail('bad_arguments');
  if (dir !== null && process.platform === 'win32') {
    const tail = dir.replace(/^[A-Za-z]:/, '');
    if (/[<>:"|?*]/.test(tail) || tail.split(/[\\/]/).some(part => part.endsWith(' ')
      || (part.endsWith('.') && part !== '.' && part !== '..'))) fail('bad_arguments');
  }
  const named = repo === null ? null : repo.toLowerCase();
  let files;
  try { files = dir !== null ? localFiles(dir) : remoteFiles(await remoteTree(named, fetchImpl)); }
  catch (error) {
    if (['bad_arguments', 'read_failed', 'too_large', 'bad_json', 'bad_tree', 'unsafe_path', 'incomplete', 'too_many_files'].includes(error?.code)) throw error;
    if (dir !== null && ['ENOENT', 'ENOTDIR'].includes(error?.code)) fail('bad_arguments');
    fail('read_failed');
  }
  return reportFor(files, named, handle, base);
}

export const scout_repository = scoutRepository;

export async function main(argv = process.argv.slice(2)) {
  const options = {}, flags = new Map([['--dir', 'dir'], ['--repo', 'repo'], ['--ref', 'scout_handle'], ['--base-url', 'base_url']]);
  const invalid = () => { process.stderr.write('Invalid arguments; use --help.\n'); return 2; };
  if (!Array.isArray(argv) || argv.some(arg => typeof arg !== 'string')) return invalid();
  if (argv.length === 1 && ['--help', '-h'].includes(argv[0])) {
    process.stdout.write('Usage: node gh_scout.js [--dir DIRECTORY] [--repo OWNER/REPO] [--ref HANDLE] [--base-url URL]\n');
    return 0;
  }
  for (let i = 0; i < argv.length; i++) {
    const key = flags.get(argv[i]);
    if (key === undefined || Object.hasOwn(options, key) || i + 1 >= argv.length || argv[i + 1].startsWith('--')
      || argv[i + 1] === '-h') return invalid();
    options[key] = argv[++i];
  }
  try {
    process.stdout.write(reportJson(await scoutRepository(options)) + '\n');
    return 0;
  } catch (error) {
    const code = error?.code || 'read_failed';
    process.stdout.write(reportJson({protocol: PROTOCOL, error: code}) + '\n');
    return code === 'bad_arguments' ? 2 : 1;
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) process.exitCode = await main();
