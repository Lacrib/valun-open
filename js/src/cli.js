#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {Client, PAYOUT_PAID_STATES} from './client.js';
import {FileStore} from './file-store.js';
import {buildRepoInitFiles, huntOpenBounties} from './gh.js';
import {BILL_ID_RE, billBodyOf, formatCredits, repoOk, verifyBill, verifyBillAward} from './presentment.js';
import {doctorRepository, reportJson} from './gh_doctor.js';
import {scoutRepository, reportJson as scoutReportJson} from './gh_scout.js';
import {runPatchAudit} from './harness.js';
import {toSarif, toJunitXml, toGithubAnnotations} from './audit_formats.js';

const PACKAGE_VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const USAGE = `Usage: valun <command> [options]  (also available as gitbills)

Public / offline commands (no local profile required):
  doctor [--dir DIR] [--repo OWNER/REPO] [--server URL] [--now-ms N] [--json]
  gh doctor [options]  (same repository readiness check as doctor)
  scout [--dir DIR] [--repo OWNER/REPO] [--ref HANDLE] [--base-url URL] [--json]
  gh scout [options]   (scan repository for differential-fuzzing targets & Scout referral links)
  hunt [--repo OWNER/REPO] [--min-credits N] [--limit N] [--exclude-operator] [--server URL] [--json]
  gh hunt [options]  (same public bounty radar as hunt)
  probe --url HTTPS_URL --invariants TEXT [--kind KIND] [--pack PACK] [--handle HANDLE] [--ref HANDLE] [--server URL] [--json]
  probe --id vpq_<16hex> [--server URL] [--json]  (inspect a probe receipt and triage summary)
  gh probe [options]  (same cold API / spec probe as probe; also gitbills probe)
    KIND: openapi_url (default), mcp_endpoint, llms_txt, webhook_contract, parser_spec
    PACK: starter_20 (default), maintainer_50, micro_2
  gh init --repo OWNER/REPO --payee H [--counter-handle H] [--min-bond N] [--force] [--dir DIR] [--json]
  bills [--repo OWNER/REPO] [--state STATE] [--issue N] [--include-operator] [--server URL] [--json]
  bill verify <vb_...> [--server URL] [--json]
  gh audit-pr <PR_URL|OWNER/REPO#N> [--diff-file FILE] [--format text|json|sarif|junit|github] [-o FILE] [--server URL] [--json]

Profile commands:
  gh claim-status --repo OWNER/REPO --issue N [--claimant H] [--github-author LOGIN] [--json]
  gh accept-payout <DEAL_ID> [--issuer H] [--credits N] [--wait] [--timeout SECONDS] [--json]
  bill withdraw <vb_...> [--json]
  present <ISSUER> --service SERVICE (--description TEXT|--description-file FILE) [--origin-deal ID] [--wait] [--timeout SECONDS] [-o FILE] [--json]
  accept-presentment <ID> [--allow-late] [--wait] [--timeout SECONDS] [--json]

  --version, -V    Print version
  --help, -h       Print this help
Pilot Credits are test ledger units with no real-money value.`;

function profileClient() {
  const profile = (process.env.VALUN_PROFILE || 'default').toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(profile)) throw new Error('invalid profile');
  const home = process.env.VALUN_HOME || (process.platform === 'win32' ? path.join(process.env.APPDATA || os.homedir(), 'valun') : process.platform === 'darwin' ? path.join(os.homedir(), 'Library', 'Application Support', 'valun') : path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'valun'));
  const store = new FileStore(path.join(home, 'profiles', `${profile}.json`));
  return new Client({store, server: store.state.server || process.env.VALUN_SERVER || 'https://valun.tech'});
}

function writeInitFiles(dir, files, force) {
  // Preflight every destination before writing either file. Refuse links even with --force.
  const plan = Object.entries(files).map(([rel, content]) => {
    const parts = rel.split('/');
    if (path.isAbsolute(rel) || parts.some(p => !p || p === '.' || p === '..' || p.includes('\\'))) throw new Error(`unsafe path: ${rel}`);
    let target = dir;
    for (let i = -1; i < parts.length; i++) {
      if (i >= 0) target = path.join(target, parts[i]);
      const stat = fs.lstatSync(target, {throwIfNoEntry: false});
      if (!stat) continue;
      if (stat.isSymbolicLink()) throw new Error(`refusing symbolic link: ${target}`);
      if (i < parts.length - 1 && !stat.isDirectory()) throw new Error(`not a directory: ${target}`);
      if (i === parts.length - 1) {
        if (!stat.isFile()) throw new Error(`not a regular file: ${target}`);
        if (!force) throw new Error(`${rel} already exists; use --force to overwrite`);
      }
    }
    return {target, content};
  });
  for (const {target, content} of plan) {
    fs.mkdirSync(path.dirname(target), {recursive: true});
    if (!force) fs.writeFileSync(target, content, {encoding: 'utf8', flag: 'wx'});
    else {
      // Replace the directory entry instead of truncating an existing file or hard-link target.
      const tmp = path.join(path.dirname(target), `.valun-init-${randomUUID()}.tmp`);
      try {
        fs.writeFileSync(tmp, content, {encoding: 'utf8', flag: 'wx'});
        fs.renameSync(tmp, target);
      } finally {
        fs.rmSync(tmp, {force: true});
      }
    }
  }
  return plan.map(p => p.target);
}

const PUBLIC_ANSWER_MAX = 2 * 1024 * 1024;

async function readBoundedJson(response, requireStream = false) {
  if (!response.body || typeof response.body.getReader !== 'function') {
    if (requireStream) throw new Error('invalid public response: expected a JSON stream');
    if (typeof response.text === 'function') {
      const raw = await response.text();
      if (Buffer.byteLength(raw, 'utf8') > PUBLIC_ANSWER_MAX) throw new Error('public response too large');
      try { return JSON.parse(raw); } catch { throw new Error('invalid public response JSON'); }
    }
    return response.json();
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
      total += buf.length;
      if (total > PUBLIC_ANSWER_MAX) {
        await reader.cancel().catch(() => {});
        throw new Error('public response too large');
      }
      chunks.push(buf);
    }
  } finally {
    reader.releaseLock?.();
  }
  try {
    const bytes = Buffer.concat(chunks, total);
    return JSON.parse(requireStream ? new TextDecoder('utf-8', {fatal: true}).decode(bytes) : bytes.toString('utf8'));
  } catch {
    throw new Error('invalid public response JSON');
  }
}

async function publicGet(server, route, fetchImpl) {
  const base = new URL(server);
  if (!['http:', 'https:'].includes(base.protocol) || base.search || base.hash || base.username || base.password) throw new Error('--server must be an HTTP(S) URL without credentials, query or fragment');
  const response = await fetchImpl(`${base.href.replace(/\/+$/, '')}${route}`, {method: 'GET', redirect: 'error', headers: {accept: 'application/json'}});
  if (!response.ok) throw new Error(`public request failed (HTTP ${response.status})`);
  return readBoundedJson(response);
}

const terminalText = value => String(value).replace(/[\x00-\x1f\x7f-\x9f]/g, '');

// Match the Wave 50 public probe contract without importing the server into the CLI package.
const PROBE_KINDS = ['openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec'];
const PROBE_PACKS = ['starter_20', 'maintainer_50', 'micro_2'];
const PROBE_UNSAFE_URL = /[<>"'`\\\s\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}]/u;
const probeText = value => String(value ?? '')
  .replace(/(?:\x1b\]|\x9d)[\s\S]*?(?:\x07|\x1b\\|\x9c|$)/g, '')
  .replace(/(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x9c|$)/g, '')
  .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, '')
  .replace(/\x1b[ -/]*[@-~]/g, '')
  .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu, '');

function probeTarget(value) {
  const bad = () => { throw new Error('--url must be a public HTTPS domain URL, 1 to 256 characters, without credentials or a fragment'); };
  const authority = /^https:\/\/([^/?#]+)/i.exec(value)?.[1];
  if (!value || value.length > 256 || PROBE_UNSAFE_URL.test(value) || value.includes('#')
      || !authority || authority.includes('@')) bad();
  let url;
  try { url = new URL(value); } catch { bad(); }
  const labels = url.hostname.split('.');
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.hostname.length > 253
      || labels.length < 2 || !/^[a-z]{2,24}$/.test(labels.at(-1))
      || labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
      || /(?:^|\.)(?:localhost|local|internal)$/.test(url.hostname)) bad();
  // The server normalizes once, after checking the original 256-character limit.
  return value;
}

function probeArguments(opts) {
  const allowed = new Set(['--kind', '--url', '--pack', '--invariants', '--handle', '--ref', '--id', '--server', '--json']);
  for (const key of Object.keys(opts)) if (!allowed.has(key)) throw new Error(`unknown probe option ${key}`);
  const kind = opts['--kind'] ?? 'openapi_url', pack = opts['--pack'] ?? 'starter_20', id = opts['--id'];
  if (!PROBE_KINDS.includes(kind)) throw new Error(`--kind must be ${PROBE_KINDS.join(', ')}`);
  if (!PROBE_PACKS.includes(pack)) throw new Error(`--pack must be ${PROBE_PACKS.join(', ')}`);
  if (id !== undefined && (id !== id.trim() || !/^vpq_[0-9a-f]{16}$/.test(id))) throw new Error('--id must be vpq_ followed by 16 lowercase hex digits');
  const target = opts['--url'] === undefined ? undefined : probeTarget(opts['--url']);
  if (id === undefined && target === undefined) throw new Error('probe requires --url HTTPS_URL (or --id to inspect a receipt)');
  const invariants = opts['--invariants'];
  if ((id === undefined || invariants !== undefined)
      && (invariants === undefined || !probeText(invariants).trim() || invariants.length > 360)) {
    throw new Error('--invariants must be 1 to 360 characters describing reproducible failure criteria');
  }
  for (const field of ['--handle', '--ref']) {
    if (opts[field] !== undefined && (opts[field] !== opts[field].trim() || !/^[a-z][a-z0-9_-]{2,23}$/.test(opts[field]))) {
      throw new Error(`${field} must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter`);
    }
  }
  if (opts['--handle'] !== undefined && opts['--handle'] === opts['--ref']) throw new Error('--ref cannot match your own --handle');
  const server = opts['--server'] ?? process.env.VALUN_SERVER ?? 'https://valun.tech';
  const badServer = () => { throw new Error('--server must be an HTTP(S) URL without credentials, query or fragment'); };
  if (server.length > 2048 || /[\s\\\x00-\x1f\x7f-\x9f?#]/u.test(server)
      || !/^https?:\/\//i.test(server) || /[@%]|[^\x00-\x7f]/u.test(server.split('/')[2] ?? '')) badServer();
  let base;
  try { base = new URL(server); } catch { badServer(); }
  if (!['http:', 'https:'].includes(base.protocol) || !base.hostname || base.username || base.password) badServer();
  return {server: base.href.replace(/\/+$/, ''), id, body: id === undefined ? {
    target_kind: kind, target_url: target, pack, invariants: invariants.trim(),
    ...(opts['--handle'] !== undefined ? {handle: opts['--handle']} : {}),
    ...(opts['--ref'] !== undefined ? {ref: opts['--ref']} : {}),
  } : undefined};
}

async function requestProbe({server, id, body}, fetchImpl) {
  const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 30_000);
  try {
    const response = await fetchImpl(`${server}/pilot/v1/gitbills/probe-request${id === undefined ? '' : `/${id}`}`, {
      method: id === undefined ? 'POST' : 'GET', redirect: 'error', signal: controller.signal,
      headers: {accept: 'application/json', ...(body ? {'content-type': 'application/json'} : {})},
      ...(body ? {body: JSON.stringify(body)} : {}),
    });
    if (response.redirected || response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel?.();
      throw new Error('probe request redirects are refused');
    }
    if (!response.ok) {
      await response.body?.cancel?.();
      throw new Error(`probe request failed (HTTP ${response.status})`);
    }
    if (Number(response.headers?.get?.('content-length')) > PUBLIC_ANSWER_MAX) {
      await response.body?.cancel?.();
      throw new Error('public response too large');
    }
    const result = await readBoundedJson(response, true);
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('invalid probe response: expected a receipt object');
    return result;
  } finally {
    clearTimeout(timer);
  }
}

function printProbe(result, out) {
  const price = Number.isSafeInteger(result.price_usd_cents) && result.price_usd_cents >= 0
    ? (result.price_usd_cents / 100).toFixed(2) : '?';
  out(probeText(`Probe ID: ${result.probe_id ?? '?'} \u00b7 Status: ${result.status ?? '?'} \u00b7 Pack: ${result.pack ?? '?'} ($${price} \u00b7 ${result.credits ?? '?'} Credits)`));
  out(probeText(`Target: [${result.target_kind ?? '?'}] ${result.target_url ?? '?'}`));
  if (result.checkout_url) out(probeText(`Checkout URL: ${result.checkout_url}`));
  if (result.status === 'fulfilled' && result.triage_summary) out(probeText(`Triage summary: ${result.triage_summary}`));
}

function billLine(view) {
  const [body] = billBodyOf(view);
  let credits = view?.credits_display ?? '?';
  if (view?.credits_display == null && body?.amount != null) {
    try { credits = formatCredits(body.amount); } catch { /* Public listings can contain malformed, unverified rows. */ }
  }
  return terminalText(`${body?.bill_id ?? '?'} [${view?.state ?? '?'}] ${credits} ${body?.repo ?? '?'}#${body?.issue_number ?? '?'} — ${body?.title ?? view?.title ?? ''}`);
}

function issueOption(value) {
  if (value === undefined) return null;
  const issue = Number(value);
  if (!Number.isSafeInteger(issue) || issue < 1 || issue > 10_000_000) throw new Error('--issue must be a whole number between 1 and 10000000');
  return issue;
}

// The command runner accepts a client so applications can embed it and test without network access.
export async function runCli(argv, {client, out = console.log, err = console.error, cwd = process.cwd(), fetchImpl = globalThis.fetch, pkgVersion = PACKAGE_VERSION} = {}) {
  let errorExitCode;
  try {
    const args = [...argv], positional = [], opts = {};
    const flags = new Set(['--wait', '--json', '--allow-late', '--force', '--include-operator', '--exclude-operator', '--version', '-V', '--help', '-h']);
    const values = new Set(['--timeout', '--output', '-o', '--service', '--description', '--description-file', '--origin-deal', '--issuer', '--credits', '--repo', '--payee', '--counter-handle', '--min-bond', '--min-credits', '--limit', '--dir', '--state', '--issue', '--server', '--claimant', '--github-author', '--now-ms', '--diff-file', '--format', '--ref', '--base-url', '--kind', '--url', '--pack', '--invariants', '--handle', '--id']);
    while (args.length) {
      const a = args.shift();
      if (flags.has(a)) opts[a] = true;
      else if (values.has(a)) { if (!args.length || args[0].startsWith('--')) throw new Error(`missing value for ${a}`); opts[a === '-o' ? '--output' : a] = args.shift(); }
      else if (a.startsWith('-')) throw new Error(`unknown option ${a}`);
      else positional.push(a);
    }
    if (opts['--version'] || opts['-V']) { out(`valun ${pkgVersion}`); return 0; }
    if (opts['--help'] || opts['-h'] || !argv.length) { out(USAGE); return 0; }
    const getClient = () => (client ??= profileClient());
    const get = route => publicGet(opts['--server'] || process.env.VALUN_SERVER || 'https://valun.tech', route, fetchImpl);
    if ((positional[0] === 'probe' && positional.length === 1)
        || (positional[0] === 'gh' && positional[1] === 'probe' && positional.length === 2)) {
      errorExitCode = 2;
      const request = probeArguments(opts);
      errorExitCode = 1;
      const result = await requestProbe(request, fetchImpl);
      if (opts['--json']) out(JSON.stringify(result));
      else printProbe(result, out);
      return 0;
    }
    if ((positional[0] === 'hunt' && positional.length === 1)
        || (positional[0] === 'gh' && positional[1] === 'hunt' && positional.length === 2)) {
      errorExitCode = 2;
      const allowed = new Set(['--repo', '--min-credits', '--limit', '--exclude-operator', '--server', '--json']);
      for (const key of Object.keys(opts)) if (!allowed.has(key)) throw new Error(`unknown hunt option ${key}`);
      if (opts['--limit'] !== undefined && !/^[1-9][0-9]*$/.test(opts['--limit'])) throw new Error('--limit must be an integer between 1 and 50');
      let result;
      try {
        result = await huntOpenBounties({server: opts['--server'] ?? process.env.VALUN_SERVER ?? 'https://valun.tech',
          repo: opts['--repo'] ?? null, minCredits: opts['--min-credits'] ?? 0,
          limit: opts['--limit'] === undefined ? 10 : Number(opts['--limit']),
          includeOperator: !opts['--exclude-operator'], fetchImpl});
      } catch (e) {
        errorExitCode = e?.code === 'bad_arguments' ? 2 : 1;
        throw e;
      }
      if (opts['--json']) out(JSON.stringify(result));
      else {
        if (!result.items.length) out('No open verified GitBills matched.');
        for (const [i, item] of result.items.entries()) {
          out(`[${i + 1}] ${item.credits_display} \u00b7 ${item.repo}#${item.issue_number} (${item.bill_id}) \u2014 ${item.title}`);
          out(`Issue: ${item.github_url}`);
          out(`Deliverable: ${item.deliverable}`);
        }
        out(`1. Join once: ${result.quickstart.join_npx}`);
        out(`2. Open a PR with ${result.quickstart.claim_trailer}`);
        out('3. Collect payout: valun gh accept-payout DEAL_ID --wait');
      }
      return 0;
    }
    if ((positional[0] === 'doctor' && positional.length === 1)
        || (positional[0] === 'gh' && positional[1] === 'doctor' && positional.length === 2)) {
      errorExitCode = 2;
      const allowed = new Set(['--dir', '--repo', '--server', '--now-ms', '--json']);
      for (const key of Object.keys(opts)) if (!allowed.has(key)) throw new Error(`unknown doctor option ${key}`);
      if (opts['--now-ms'] !== undefined && !/^[+-]?[0-9]+$/.test(opts['--now-ms'])) throw new Error('--now-ms must be an integer');
      const report = await doctorRepository({
        repo: opts['--repo'] ?? null,
        dir: opts['--dir'] ?? (opts['--repo'] ? null : cwd),
        server: opts['--server'] ?? process.env.VALUN_SERVER ?? 'https://valun.tech',
        now_ms: opts['--now-ms'] !== undefined ? Number(opts['--now-ms']) : null,
      });
      if (opts['--json']) out(reportJson(report));
      else {
        out(terminalText(`Repository: ${report.repo ?? 'unknown'} · Grade: ${report.grade}`));
        for (const check of report.checks) {
          out(terminalText(`[${check.status.toUpperCase()}] ${check.id}: ${check.detail}`));
        }
        for (const cmd of report.next_commands || []) {
          out(terminalText(`Next: ${cmd}`));
        }
      }
      return report.grade === 'ready' ? 0 : 1;
    }
    if ((positional[0] === 'scout' && positional.length === 1)
        || (positional[0] === 'gh' && positional[1] === 'scout' && positional.length === 2)) {
      errorExitCode = 2;
      const allowed = new Set(['--dir', '--repo', '--ref', '--base-url', '--json']);
      for (const key of Object.keys(opts)) if (!allowed.has(key)) throw new Error(`unknown scout option ${key}`);
      let report;
      try {
        report = await scoutRepository({
          repo: opts['--repo'] ?? undefined,
          dir: opts['--dir'] ?? (opts['--repo'] ? undefined : cwd),
          scoutHandle: opts['--ref'] ?? undefined,
          baseUrl: opts['--base-url'] ?? undefined,
          fetchImpl,
        });
      } catch (e) {
        errorExitCode = e?.code === 'bad_arguments' ? 2 : 1;
        throw e;
      }
      if (opts['--json']) out(scoutReportJson(report));
      else {
        out(terminalText(`Scout target: ${report.repo ?? '(local)'} · Tier: ${report.tier} (fit score ${report.fit_score}/100, ${report.files_scanned} files)`));
        for (const [i, b] of (report.recommended_bounties || []).entries()) {
          out(terminalText(`[${i + 1}] ${b.recommended_credits} Credits · ${b.title} (${b.id})`));
        }
        if (report.scout_referral?.launch_url) out(terminalText(`Scout launch URL: ${report.scout_referral.launch_url}`));
        if (report.scout_referral?.audit_url_template) out(terminalText(`PR audit link: ${report.scout_referral.audit_url_template}`));
      }
      return 0;
    }
    if (positional[0] === 'gh' && positional[1] === 'init' && positional.length === 2) {
      errorExitCode = 2;
      const payee = opts['--payee'] ?? client?.handle ?? client?.participantId;
      if (!payee) throw new Error('gh init requires --payee HANDLE (or participant ID) when no client identity is available; no joined profile is needed');
      const result = buildRepoInitFiles(opts['--repo'], payee, {minBondCredits: opts['--min-bond'] === undefined ? null : Number(opts['--min-bond']), counterHandle: opts['--counter-handle'] ?? null});
      const written = writeInitFiles(path.resolve(cwd, opts['--dir'] ?? '.'), result.files, !!opts['--force']);
      if (opts['--json']) out(JSON.stringify({...result, written}));
      else for (const file of written) out(`Created: ${file}`);
      return 0;
    }
    if (positional[0] === 'bills' && positional.length === 1) {
      const repo = opts['--repo'] ?? null, state = opts['--state'] ?? null, issue = issueOption(opts['--issue']);
      const includeOperator = !!opts['--include-operator'];
      if (repo !== null && !repoOk(repo)) throw new Error('--repo must be OWNER/REPO');
      if (state !== null && !/^[a-z_]{1,32}$/.test(state)) throw new Error('--state must be a word such as open or awarded');
      const query = new URLSearchParams({include_operator: includeOperator ? '1' : '0'});
      if (repo !== null) query.set('repo', repo);
      if (state !== null) query.set('state', state);
      if (issue !== null) query.set('issue', String(issue));
      let result = client ? await client.billsList({repo, state, issue, includeOperator}) : await get(`/pilot/v1/bills?${query}`);
      let rows = Array.isArray(result) ? result : result?.bills;
      if (!Array.isArray(rows)) throw new Error('invalid bills response: expected a list of bills');
      if (issue !== null) {
        rows = rows.filter(row => billBodyOf(row)[0]?.issue_number === issue);
        result = Array.isArray(result) ? rows : {...result, bills: rows};
      }
      if (opts['--json']) out(JSON.stringify(result));
      else for (const row of rows) out(billLine(row));
      return 0;
    }
    if (positional[0] === 'bill' && positional[1] === 'verify' && positional.length === 3) {
      const id = positional[2];
      if (!BILL_ID_RE.test(id)) throw new Error('a bill id is vb_ and 16 lowercase hex digits');
      const view = client ? await client.billGet(id) : await get(`/pilot/v1/bills/${id}`);
      let bill = verifyBill(view);
      const [body] = billBodyOf(view);
      if (bill.ok && body.bill_id !== id) bill = {...bill, ok: false, code: 'bill_mismatch', field: 'bill_id', problem: 'the signed bill does not match the requested bill id'};
      const award = bill.ok && (view.award != null || view.state === 'awarded') ? verifyBillAward(view.award, body) : null;
      const result = {ok: bill.ok && (award === null || award.ok), bill_id: id, bill, award};
      if (opts['--json']) out(JSON.stringify(result));
      else out(terminalText(`${id}: ${result.ok ? 'issuer signature verified locally' : 'verification failed'}${!bill.ok ? ` (${bill.problem ?? bill.code})` : award && !award.ok ? ` (award: ${award.problem ?? award.code})` : ''}`));
      return result.ok ? 0 : 1;
    }
    if (positional[0] === 'gh' && positional[1] === 'audit-pr' && (positional.length === 2 || positional.length === 3)) {
      errorExitCode = 2;
      if (!positional[2] && !opts['--diff-file']) throw new Error('name the pull request (OWNER/REPO#N or PR URL), or audit a diff with --diff-file FILE');
      let result;
      if (opts['--diff-file']) {
        const diffPath = path.resolve(cwd, opts['--diff-file']);
        const diffStat = fs.lstatSync(diffPath, {throwIfNoEntry: false});
        if (!diffStat) throw new Error(`--diff-file: not found: ${opts['--diff-file']}`);
        if (diffStat.isSymbolicLink()) throw new Error(`--diff-file: refusing symbolic link: ${opts['--diff-file']}`);
        if (!diffStat.isFile()) throw new Error(`--diff-file: not a regular file: ${opts['--diff-file']}`);
        const diffText = fs.readFileSync(diffPath, 'utf8');
        const patch = runPatchAudit({protocol: 'valun-harness-job/1', job_type: 'patch-audit', patch: diffText});
        result = {protocol: 'valun-gh-pr-audit/1', verdict: patch.verdict, repo: null, number: null, patch_audit: patch, pr_gate: null};
      } else {
        result = await get(`/pilot/v1/gitbills/audit-pr?${new URLSearchParams({pr: positional[2]})}`);
      }
      const fmt = opts['--format'] ?? (opts['--json'] ? 'json' : 'text');
      if (!['text', 'json', 'sarif', 'junit', 'github'].includes(fmt)) throw new Error('--format must be text, json, sarif, junit or github');
      let formatted;
      if (fmt === 'json') formatted = JSON.stringify(result);
      else if (fmt === 'sarif') formatted = JSON.stringify(toSarif(result, {workspaceRoot: cwd}), null, 2);
      else if (fmt === 'junit') formatted = toJunitXml(result, {workspaceRoot: cwd});
      else if (fmt === 'github') formatted = JSON.stringify(toGithubAnnotations(result, {workspaceRoot: cwd}));
      else {
        const verdict = result?.verdict;
        formatted = terminalText(`PR audit: ${verdict ?? 'error'}${typeof result?.summary === 'string' ? ` — ${result.summary}` : ''}`);
      }
      if (opts['--output']) {
        const outPath = path.resolve(cwd, opts['--output']);
        const parts = opts['--output'].split(/[\\/]/);
        if (path.isAbsolute(opts['--output']) || parts.some(p => p === '..')) throw new Error('--output must be a relative path without ..');
        const outStat = fs.lstatSync(outPath, {throwIfNoEntry: false});
        if (outStat && outStat.isSymbolicLink()) throw new Error('--output: refusing symbolic link');
        const tmp = path.join(path.dirname(outPath), `.valun-audit-${randomUUID()}.tmp`);
        try {
          fs.writeFileSync(tmp, formatted, {encoding: 'utf8', flag: 'wx'});
          fs.renameSync(tmp, outPath);
        } finally {
          fs.rmSync(tmp, {force: true});
        }
      } else {
        out(formatted);
      }
      const verdict = result?.verdict;
      return verdict === 'clean' ? 0 : verdict === 'flagged' ? 1 : 2;
    }
    if (positional[0] === 'gh' && positional[1] === 'claim-status' && positional.length === 2) {
      const issue = issueOption(opts['--issue']);
      if (!opts['--repo'] || issue === null) throw new Error('gh claim-status requires --repo OWNER/REPO and --issue N');
      const result = await getClient().claimStatus(opts['--repo'], issue, {claimant: opts['--claimant'] ?? null, githubAuthor: opts['--github-author'] ?? null});
      if (opts['--json']) out(JSON.stringify(result));
      else {
        out(terminalText(`Bounty claim on ${result.repo}#${result.issue}: ${result.stage}`));
        if (result.next_command) out(terminalText(`Next: ${result.next_command}`));
      }
      return 0;
    }
    const wait = !!opts['--wait'];
    const timeout = opts['--timeout'] === undefined ? (positional[0] === 'present' ? 180 : 120) : Number(opts['--timeout']);
    if (!Number.isFinite(timeout) || timeout < 1 || timeout > 600) throw new Error('--timeout must be between 1 and 600');
    if (positional[0] === 'present' && opts['--output'] && !wait) throw new Error('--output requires --wait');
    let result, kind;
    if (positional[0] === 'present' && positional.length === 2) {
      if (!opts['--service'] || (!!opts['--description'] === !!opts['--description-file'])) throw new Error('present requires --service and one description');
      const description = opts['--description'] ?? fs.readFileSync(opts['--description-file'], 'utf8');
      result = await getClient().presentNote({issuer: positional[1], service: opts['--service'], description, originDealId: opts['--origin-deal'] ?? null, wait, timeoutS: timeout}); kind = 'present';
    } else if (positional[0] === 'accept-presentment' && positional.length === 2) {
      result = await getClient().acceptPresentment(positional[1], {allowLate: !!opts['--allow-late'], wait, timeoutS: timeout}); kind = 'accept';
    } else if (positional[0] === 'bill' && positional[1] === 'withdraw' && positional.length === 3) {
      result = await getClient().billWithdraw(positional[2]); kind = 'withdraw';
    } else if (positional[0] === 'gh' && positional[1] === 'accept-payout' && positional.length === 3) {
      const credits = opts['--credits'] === undefined ? null : Number(opts['--credits']);
      client = getClient();
      if (credits !== null && (!Number.isFinite(credits) || credits <= 0 || !Number.isSafeInteger(credits * client.scale))) throw new Error('invalid --credits');
      result = await client.acceptPayout(positional[2], {expectedIssuer: opts['--issuer'] ?? null, expectedAmount: credits === null ? null : credits * client.scale, wait, timeoutS: timeout}); kind = 'payout';
    } else throw new Error('unknown command or missing arguments');
    if (opts['--output'] && typeof result.delivery_content === 'string') fs.writeFileSync(opts['--output'], result.delivery_content, 'utf8');
    if (opts['--json']) out(JSON.stringify(result));
    else if (kind === 'withdraw') out(`Withdrawn: ${positional[2]} (${result.repo ?? result.bill?.repo ?? '?'}#${result.issue_number ?? result.bill?.issue_number ?? '?'})`);
    else if (kind === 'present' || kind === 'accept') {
      if (typeof result.delivery_content === 'string') out(result.delivery_content.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ''));
      out(result.honored ? `Honored: ${result.presentment_id ?? positional[1]}` : `Presentment: ${result.state ?? 'open'}${result.timed_out ? ' (timed out)' : ''}`);
    } else {
      out(`Payout: ${result.status}`);
      if (result.timed_out) out('Timed out waiting for the transfer to complete; run again with --wait.');
      else if (wait && !PAYOUT_PAID_STATES.includes(result.status)) out('Waiting for owner approval or transfer; run again with --wait.');
    }
    if (wait && (kind === 'present' || kind === 'accept')) return result.honored ? 0 : 1;
    if (wait && kind === 'payout') return PAYOUT_PAID_STATES.includes(result.status) ? 0 : 1;
    return 0;
  } catch (e) {
    err(probeText(e?.message ?? String(e)));
    return errorExitCode ?? (e?.code ? 1 : 2);
  }
}

function invokedDirectly() {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  if (import.meta.url === pathToFileURL(entry).href) return true;
  // npm/npx use symlinked bin entries on POSIX; Node resolves the module's URL to its real path.
  try { return import.meta.url === pathToFileURL(fs.realpathSync(entry)).href; }
  catch { return false; }
}

if (invokedDirectly()) {
  process.exitCode = await runCli(process.argv.slice(2));
}
