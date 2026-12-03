// Read-only repository readiness inspection; Python valun.gh_doctor has identical reports.
import {openSync, readSync, closeSync, lstatSync, realpathSync, statSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {billBodyOf, counterBodyOf, isoMs, verifyBill, verifyCounter} from './presentment.js';
import {isSpace, strip} from './py.js';

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (value, key) => isObject(value) && Object.hasOwn(value, key);
const get = (value, key, fallback = null) => own(value, key) ? value[key] : fallback;
const str = value => typeof value === 'string' ? value : '';
const pySort = (a, b) => {
  const x = Array.from(a, c => c.codePointAt(0)), y = Array.from(b, c => c.codePointAt(0));
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
};
/** Stable ASCII JSON with recursively sorted keys (Python json.dumps sort_keys=True). */
export function reportJson(value) {
  const encode = v => {
    if (Array.isArray(v)) return '[' + v.map(encode).join(',') + ']';
    if (isObject(v)) return '{' + Object.keys(v).sort(pySort).map(k => encode(k) + ':' + encode(v[k])).join(',') + '}';
    return JSON.stringify(v).replace(/[\u007f-\uffff]/g, ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
  };
  return encode(value);
}

export const PROTOCOL = 'valun-gh-doctor/1';
export const WORKFLOW = '.github/workflows/valun-pr-gate.yml';
export const POLICY = '.valun/README.md';
export const PATHS = Object.freeze([WORKFLOW, POLICY, 'README.md']);
export const MAX_BYTES = 2 * 1024 * 1024;
export const MAX_ROWS = 1000;
export const CHECK_IDS = Object.freeze(['repository', 'workflow', 'workflow.syntax', 'workflow.trigger',
  'workflow.checkout', 'workflow.pin', 'workflow.comment', 'readme', 'badge', 'bills', 'counter.signature',
  'counter.active', 'counter.capacity', 'counter.expiry', 'counter.sla']);
const REPO = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/;
const PAYEE = /^(?:vp_[0-9a-f]{12}|[a-z][a-z0-9_-]{2,23})$/;
const PIN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@(?:[0-9a-fA-F]{40}|v?[0-9]+\.[0-9]+\.[0-9]+)$/;
const PREFIX = 'npx --yes @fitzdoud/valun';
const obj = value => isObject(value) ? value : {};
const nat = value => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
const full = (pattern, value) => typeof value === 'string' && pattern.test(value) && !value.endsWith('\n');
const validRepo = value => full(REPO, value) && !['.', '..'].includes(value.split('/')[1]);
const rstrip = value => { let end = value.length; while (end && isSpace(value[end - 1])) end--; return value.slice(0, end); };
const truthy = value => Array.isArray(value) ? value.length > 0 : isObject(value) ? Object.keys(value).length > 0 : !!value;

/** Remove ANSI sequences, C0/C1 controls, bidi controls and lone surrogates. */
export function cleanText(value) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/(?:\x1b\]|\x9d)[\s\S]*?(?:\x07|\x1b\\|\x9c|$)/g, '')
    .replace(/(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x9c|$)/g, '')
    .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b[ -/]*[@-~]/g, '')
    .replace(/[\x00-\x1f\x7f-\x9f]/g, '')
    .replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u206f\ud800-\udfff]/gu, '');
}

function serverOf(value) {
  if (typeof value !== 'string') return null;
  value = cleanText(value).replace(/\/+$/, '');
  if (!full(/^https?:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~-]+)*$/, value)) return null;
  const authority = value.split('/')[2], port = authority.includes(':') ? Number(authority.split(':')[1]) : null;
  if (port !== null && !(port >= 1 && port <= 65535)) return null;
  if (value.split('/').slice(3).some(p => p === '.' || p === '..')) return null;
  return value;
}

async function getJson(url) {
  const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const response = await fetch(url, {method: 'GET', redirect: 'error',
      headers: {Accept: 'application/json', 'User-Agent': PROTOCOL}, signal: controller.signal});
    if (response.url !== new URL(url).href || !response.ok) {
      const error = new Error('read_failed'); error.status = response.status; throw error;
    }
    const declared = response.headers.get('content-length');
    if (typeof declared === 'string' && /^[0-9]+$/.test(declared) && Number(declared) > MAX_BYTES) throw new Error('too_large');
    const reader = response.body.getReader(), chunks = [];
    let size = 0;
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_BYTES) { await reader.cancel(); throw new Error('too_large'); }
        chunks.push(value);
      }
    } finally { reader.releaseLock(); }
    return JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(Buffer.concat(chunks, size)));
  } finally { clearTimeout(timer); }
}

function comment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote === '"' && ch === '\\') { i++; continue; }
    if (quote === "'" && ch === "'" && line[i + 1] === "'") { i++; continue; }
    if ("'\"".includes(ch) && (quote === null || quote === ch)) quote = quote === null ? ch : null;
    else if (quote === null && ch === '#' && (i === 0 || line[i - 1] === ' ')) return rstrip(line.slice(0, i));
  }
  if (quote !== null) throw new Error('yaml');
  return rstrip(line);
}

function scalar(raw) {
  if (raw === '{}') return {};
  if (raw.startsWith('[') && raw.endsWith(']')) {
    const inside = strip(raw.slice(1, -1));
    return inside ? inside.split(',').map(x => scalar(strip(x))) : [];
  }
  if (raw.startsWith('"')) {
    const value = JSON.parse(raw);
    if (typeof value !== 'string') throw new Error('yaml');
    return value;
  }
  if (raw.startsWith("'") && raw.endsWith("'")) return raw.slice(1, -1).replace(/''/g, "'");
  if (!raw || '&*!>|{[\'"'.includes(raw[0]) || ['---', '...'].includes(raw) || raw.includes(': ')) throw new Error('yaml');
  return raw;
}

function yaml(text) {
  if (Buffer.byteLength(text, 'utf8') > MAX_BYTES || /[\x00-\x09\x0b\x0c\x0e-\x1f]/.test(text)) throw new Error('yaml');
  const flat = text.replace(/[\r\n]/g, '');
  if (cleanText(flat) !== flat) throw new Error('yaml');
  const lines = [];
  for (const raw of text.replace(/\r\n/g, '\n').split('\n')) {
    const line = comment(raw);
    if (strip(line)) lines.push([line.length - line.replace(/^ +/, '').length, line.replace(/^ +/, '')]);
  }
  if (!lines.length || lines[0][0] !== 0 || lines.length > 10000) throw new Error('yaml');
  function block(rows, depth = 0) {
    if (depth > 30 || !rows.length) throw new Error('yaml');
    const level = rows[0][0], isList = rows[0][1].startsWith('- '), result = isList ? [] : {};
    let i = 0;
    while (i < rows.length) {
      const [indent, text] = rows[i];
      if (indent !== level || text.startsWith('- ') !== isList) throw new Error('yaml');
      let j = i + 1;
      while (j < rows.length && rows[j][0] > level) j++;
      const children = rows.slice(i + 1, j);
      if (isList) result.push(block([[level + 2, text.slice(2)], ...children], depth + 1));
      else {
        const match = /^([A-Za-z0-9_.-]+|"[A-Za-z0-9_.-]+"|'[A-Za-z0-9_.-]+'):(?: +([\s\S]*))?$/.exec(text);
        if (!match || text.endsWith('\n')) throw new Error('yaml');
        const key = match[1].replace(/^['"]|['"]$/g, ''), value = match[2];
        if (Object.hasOwn(result, key) || (value !== undefined && children.length)) throw new Error('yaml');
        Object.defineProperty(result, key, {value: value !== undefined ? scalar(value) : children.length ? block(children, depth + 1) : {},
          enumerable: true, configurable: true, writable: true});
      }
      i = j;
    }
    return result;
  }
  return block(lines);
}

function workflow(text) {
  const doc = yaml(text);
  if (!isObject(doc)) throw new Error('yaml');
  const event = doc.on;
  const trigger = event === 'pull_request_target'
    || (isObject(event) && Object.keys(event).length === 1 && Object.hasOwn(event, 'pull_request_target') && isObject(event.pull_request_target))
    || (Array.isArray(event) && event.length === 1 && event[0] === 'pull_request_target');
  const jobs = doc.jobs;
  if (!isObject(jobs) || !Object.keys(jobs).length) throw new Error('yaml');
  let safe = true, pinned = true, comments = true, gates = 0;
  const payees = new Set();
  for (const job of Object.values(jobs)) {
    if (!isObject(job) || !Array.isArray(job.steps) || !job.steps.length) {
      safe = pinned = comments = false; continue;
    }
    if (['uses', 'container', 'services', 'env', 'defaults', 'if'].some(k => own(job, k))) safe = false;
    const permissions = get(job, 'permissions', get(doc, 'permissions'));
    for (let step of job.steps) {
      step = obj(step);
      const action = step.uses;
      if (typeof action !== 'string' || action.toLowerCase().startsWith('actions/checkout@')
        || ['run', 'env', 'if'].some(k => own(step, k))) safe = false;
      if (!full(PIN, action) || action.includes('/..')) pinned = false;
      if (typeof action === 'string' && action.startsWith('fitzss/valun-open@')) {
        gates++;
        const inputs = obj(step.with), payee = inputs.payee;
        const allowed = ['mode', 'payee', 'min-bond', 'post-comment', 'fail-on-unbonded',
          'expected-network', 'server', 'github-token', 'valun-version'];
        if (Object.entries(inputs).some(([k, v]) => !allowed.includes(k) || typeof v !== 'string'
          || (v.includes('$' + '{{') && !(k === 'github-token' && v === '$' + '{{ github.token }}')))) safe = false;
        if (own(inputs, 'server') && serverOf(inputs.server) !== inputs.server) safe = false;
        if (full(PAYEE, payee)) payees.add(payee); else safe = false;
        if (inputs.mode !== 'gate-pr') safe = false;
        if (inputs['post-comment'] !== 'true' || obj(permissions)['pull-requests'] !== 'write') comments = false;
      } else safe = false;
    }
  }
  if (['env', 'defaults'].some(k => own(doc, k))) safe = false;
  return {trigger, checkout: safe && gates > 0, pin: pinned && gates > 0, comment: comments && gates > 0,
    payees: [...payees].sort(pySort)};
}

function localFiles(directory) {
  if (typeof directory !== 'string' || !statSync(directory).isDirectory()) throw new Error('directory');
  const root = realpathSync(directory), result = {};
  for (const rel of PATHS) {
    let path = root;
    for (const part of rel.split('/')) {
      path = resolve(path, part);
      try { if (lstatSync(path).isSymbolicLink()) throw new Error('unsafe_path'); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    try {
      const stat = statSync(path);
      if (!stat.isFile()) throw new Error('not_file');
      if (stat.size > MAX_BYTES) throw new Error('too_large');
      const descriptor = openSync(path, 'r'), buffer = Buffer.alloc(MAX_BYTES + 1);
      let length = 0;
      try {
        while (length < buffer.length) {
          const count = readSync(descriptor, buffer, length, buffer.length - length, null);
          if (!count) break;
          length += count;
        }
      } finally { closeSync(descriptor); }
      if (length > MAX_BYTES) throw new Error('too_large');
      const raw = buffer.subarray(0, length);
      result[rel] = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(raw);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  return result;
}

async function remoteFiles(repo, request) {
  const result = {};
  for (const path of PATHS) {
    let response;
    try { response = await request('https://api.github.com/repos/' + repo + '/contents/' + path); }
    catch (error) { if (error.status === 404 || error.code === 404) continue; throw error; }
    if (response === null || response === undefined) continue;
    if (!isObject(response) || response.type !== 'file' || response.encoding !== 'base64') throw new Error('contents');
    let encoded = response.content;
    if (typeof encoded !== 'string' || encoded.length > MAX_BYTES * 2) throw new Error('contents');
    encoded = encoded.replace(/[\r\n]/g, '');
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error('contents');
    const raw = Buffer.from(encoded, 'base64');
    if (raw.length > MAX_BYTES) throw new Error('too_large');
    result[path] = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(raw);
  }
  return result;
}

function rows(value, key) {
  const items = Array.isArray(value) ? value : get(obj(value), key), envelope = obj(value);
  if (!Array.isArray(items) || items.length > MAX_ROWS) throw new Error('rows');
  const total = get(envelope, 'total');
  if (truthy(envelope.next) || truthy(envelope.next_cursor) || envelope.has_more === true) throw new Error('incomplete');
  if (total !== null && (nat(total) === null || total !== items.length)) throw new Error('incomplete');
  return items;
}

/** Public read-only readiness; injected snapshots are complete and never mutated. */
export async function doctorRepository(options = {}) {
  const {repo = null, dir = null, files = null, bills = null, counters = null, presentments = null} = options;
  const clock = options.now_ms ?? options.nowMs ?? null;
  const now = clock === null ? Date.now() : nat(clock);
  const server = serverOf(options.server === undefined ? 'https://valun.tech' : options.server);
  let named = typeof repo === 'string' ? cleanText(repo) : null;
  const request = options.request_json ?? options.requestJson ?? getJson;
  const validArgs = (repo === null || validRepo(named)) && server !== null && now !== null && typeof request === 'function';
  const checks = [], commands = [];
  let bad = !validArgs, work = false, fileError = false, snapshot = {};
  const add = (id, status, detail) => checks.push({id, status, detail});
  if (validArgs) {
    try {
      snapshot = files !== null ? files : dir !== null ? localFiles(dir) : named ? await remoteFiles(named, request) : {};
      if (!isObject(snapshot)) throw new Error('files');
      for (const path of PATHS) {
        const value = snapshot[path];
        if (own(snapshot, path) && (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_BYTES
          || /[\ud800-\udfff]/u.test(value))) throw new Error('files');
      }
      if (named === null) {
        const candidates = [...str(snapshot['README.md']).matchAll(/\/badge\/repo\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\.svg/g)].map(m => m[1]);
        candidates.push(...[...str(snapshot[POLICY]).split('\n')[0].matchAll(/\x60([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\x60/g)].map(m => m[1]));
        const unique = [...new Set(candidates.filter(validRepo).map(x => x.toLowerCase()))].sort(pySort);
        named = unique.length === 1 ? unique[0] : null;
      }
    } catch { fileError = bad = true; snapshot = {}; }
  }
  if (!validRepo(named)) { bad = true; named = null; }
  add('repository', bad ? 'fail' : 'pass', bad ? 'invalid_input_or_unreadable_repository' : 'repository_identified');
  const text = get(snapshot, WORKFLOW), exists = typeof text === 'string' && !!strip(text);
  add('workflow', exists ? 'pass' : 'fail', exists ? 'workflow_found' : 'workflow_missing');
  work = !exists;
  let flow = null;
  if (exists) {
    try { flow = workflow(text); } catch { bad = true; }
  }
  add('workflow.syntax', flow ? 'pass' : exists ? 'fail' : 'skip',
    flow ? 'supported_workflow' : exists ? 'unsupported_or_invalid_yaml' : 'workflow_missing');
  for (const part of ['trigger', 'checkout', 'pin', 'comment']) {
    const status = flow === null ? 'skip' : flow[part] ? 'pass' : 'fail';
    const descriptions = {trigger: ['fork_safe_trigger', 'requires_pull_request_target'],
      checkout: ['no_untrusted_code_execution', 'unsafe_code_execution'],
      pin: ['action_reference_pinned', 'unpinned_action_reference'],
      comment: ['sticky_comment_enabled', 'sticky_comment_permission_missing']};
    add('workflow.' + part, status, status === 'skip' ? 'workflow_not_checked' : descriptions[part][status === 'pass' ? 0 : 1]);
    if (status === 'fail') bad = true;
  }
  const policy = get(snapshot, POLICY), policyOk = typeof policy === 'string' && !!strip(cleanText(policy));
  add('readme', policyOk ? 'pass' : 'fail', policyOk ? 'policy_found' : 'policy_missing');
  let readme = get(snapshot, 'README.md', '');
  readme = readme.replace(/<!--[\s\S]*?(?:-->|$)/g, '');
  readme = readme.replace(/^ *(\x60{3,}|~{3,})[^\n]*\n[\s\S]*?(?:^ *\1 *$(?:\n|$)|(?![\s\S]))/gm, '');
  const escapeRe = value => value.replace(/[.*+?^\u0024{}()|[\]\\]/g, '\\$&');
  readme = readme.replace(/[A-Z]/g, c => c.toLowerCase());
  const space = '\\t\\n\\v\\f\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
  const badgePath = '/badge/repo/' + escapeRe((named || '').toLowerCase()) + '\\.svg(?:\\?[^' + space + ')"\']*)?';
  const badge = !!(named && (new RegExp('!\\[[^\\]\\n]*\\]\\([^' + space + ')]*' + badgePath + '\\)').test(readme)
    || new RegExp('<img(?=[' + space + '/>])[^>]*[' + space + ']src=["\'][^' + space + '"\']*' + badgePath + '["\'][^>]*>').test(readme)));
  add('badge', badge ? 'pass' : 'fail', badge ? 'repository_badge_found' : 'repository_badge_missing');
  work = work || !policyOk || !badge;

  const verified = [];
  let billBad = false;
  const canRead = validArgs && named !== null && !fileError;
  if (canRead) {
    try {
      const items = rows(bills !== null ? bills : await request(server + '/pilot/v1/bills?state=open&include_operator=1&repo='
        + named.replace('/', '%2F')), 'bills');
      for (const view of items) {
        if (!isObject(view)) throw new Error('bill');
        if (['awarded', 'withdrawn', 'expired'].includes(view.state)) continue;
        if (view.state !== 'open' || !verifyBill(view).ok) throw new Error('bill');
        const [body] = billBodyOf(view);
        if (body.repo.toLowerCase() !== named.toLowerCase() || isoMs(body.created_at) > now || isoMs(body.expires_at) <= now) throw new Error('bill');
        if (verified.some(b => b.bill_id === body.bill_id)) throw new Error('duplicate_bill');
        verified.push(body);
      }
    } catch { billBad = bad = true; }
  }
  add('bills', billBad ? 'fail' : canRead ? 'pass' : 'skip',
    billBad ? 'invalid_or_unreadable_bills' : canRead ? 'open_bills_verified' : 'repository_unavailable');

  const selected = [];
  let counterBad = false, historyBad = false, missing = false, history = [];
  const pair = (issuer, counter) => {
    if ((issuer !== null && typeof issuer === 'object') || (counter !== null && typeof counter === 'object')) throw new Error('counter');
    return JSON.stringify([issuer ?? null, counter ?? null]);
  };
  if (canRead && !billBad) {
    try {
      const items = rows(counters !== null ? counters : await request(server + '/pilot/v1/counters?state=all&include_operator=1'), 'counters');
      const payees = flow ? flow.payees : [], needed = new Set(verified.map(b => pair(b.issuer.id, b.counter_id))), seen = new Set();
      for (const row of items) {
        if (!isObject(row)) throw new Error('counter');
        const view = obj(row.counter);
        let [body, sig] = counterBodyOf(view);
        body = obj(body);
        const issuer = obj(body.issuer), key = pair(issuer.id, body.counter_id);
        const related = verified.length ? needed.has(key) : payees.some(p => p === row.handle || p === issuer.id);
        if (!related) continue;
        if (seen.has(key) || !verifyCounter(body, sig).ok) throw new Error('counter');
        if (get(row, 'participant_id') !== null && row.participant_id !== issuer.id) throw new Error('issuer');
        for (const bill of verified) {
          if (key === pair(bill.issuer.id, bill.counter_id)
            && (reportJson(issuer) !== reportJson(bill.issuer) || body.network !== bill.network)) throw new Error('issuer');
        }
        seen.add(key);
        selected.push([row, view, body]);
      }
      missing = !selected.length || [...needed].some(key => !seen.has(key));
      if (!verified.length && payees.length) missing = missing || payees.some(p => !selected.some(([r, , b]) => p === r.handle || p === b.issuer.id));
    } catch { counterBad = bad = true; }
    if (selected.length && !counterBad) {
      try {
        if (presentments !== null) history = rows(presentments, 'presentments');
        else {
          const issuers = [...new Set(selected.map(([, , b]) => b.issuer.id))].sort(pySort);
          for (const issuer of issuers) history.push(...rows(await request(server + '/pilot/v1/presentments?issuer='
            + issuer + '&state=open'), 'presentments'));
        }
        if (history.some(p => !isObject(p) || !['open', 'delivered_on_time', 'honored', 'delivered_late', 'void_by_holder', 'protested'].includes(p.state)
          || typeof p.counter_id !== 'string')) throw new Error('history');
      } catch { historyBad = bad = true; history = []; }
    }
  } else missing = true;

  let active = !!selected.length && !missing && !counterBad, expiry = active, capacity = active, sla = active;
  for (const [row, view, body] of selected) {
    active = active && row.active === true && view.state === 'active';
    expiry = expiry && isoMs(body.created_at) <= now && now < isoMs(body.expires_at);
    const stats = obj(row.stats), opened = nat(stats.open_presentments), dishonors = nat(stats.dishonored_presentments);
    const maximum = body.max_concurrent_presentments;
    capacity = capacity && opened !== null && opened < maximum;
    if (own(stats, 'max_concurrent_presentments')) capacity = capacity && nat(stats.max_concurrent_presentments) === maximum;
    if (own(stats, 'capacity_available')) capacity = capacity && nat(stats.capacity_available) === Math.max(0, maximum - (opened !== null ? opened : maximum));
    sla = sla && body.response_sla_hours <= 24 && dishonors === 0 && !historyBad;
    for (const p of history) {
      if (get(p, 'counter_id') !== body.counter_id && get(obj(get(p, 'issuer')), 'id') !== body.issuer.id) continue;
      if (['delivered_late', 'protested'].includes(get(p, 'state'))) sla = false;
      if (p.state === 'open') {
        const due = isoMs(p.sla_due_at);
        sla = sla && due !== null && due >= now && p.overdue !== true;
      }
    }
  }
  add('counter.signature', counterBad ? 'fail' : selected.length ? 'pass' : 'skip',
    counterBad ? 'invalid_or_unreadable_counters' : selected.length ? 'counter_signatures_verified' : 'no_matching_counter');
  for (const [part, ok] of [['active', active], ['capacity', capacity], ['expiry', expiry], ['sla', sla]]) {
    add('counter.' + part, ok ? 'pass' : 'fail', (ok ? 'healthy_' : 'needs_') + part);
  }
  const counterNeeded = ![active, expiry, capacity, sla].every(Boolean);
  if (named && server) {
    const payees = flow ? flow.payees : [];
    if (work || (exists && (flow === null || !['trigger', 'checkout', 'pin', 'comment'].every(p => flow[p])))) {
      commands.push(PREFIX + ' gh init --repo ' + named + (payees.length ? ' --payee ' + payees[0] + ' --dry-run' : ' --help'));
    }
    if (!badge) commands.push('curl --fail --silent --show-error ' + server + '/badge/repo/' + named + '.svg');
    if (billBad) commands.push(PREFIX + ' --server ' + server + ' bill list --repo ' + named + ' --state open --include-operator --json');
    if (counterNeeded || counterBad || historyBad) {
      commands.push(PREFIX + ' --server ' + server + ' counter list --state all --include-operator --json');
      commands.push(PREFIX + ' counter publish --help');
    }
  }
  const grade = bad ? 'misconfigured' : work ? 'needs_workflow' : counterNeeded ? 'needs_counter' : 'ready';
  return {protocol: PROTOCOL, repo: named, server, grade, checks, next_commands: commands};
}

export const doctor_repository = doctorRepository;
export const clean_text = cleanText;
export const report_json = reportJson;

export async function main(argv = process.argv.slice(2)) {
  const options = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      process.stdout.write('Usage: node gh_doctor.js [--dir DIRECTORY] [--repo OWNER/REPO] [--server URL] [--now-ms MILLISECONDS]\n');
      return 0;
    }
    if (!['--dir', '--repo', '--server', '--now-ms'].includes(arg) || i + 1 >= argv.length) {
      process.stderr.write('Invalid arguments; use --help.\n'); return 2;
    }
    const value = argv[++i];
    if (arg === '--now-ms') {
      if (!/^[+-]?[0-9]+$/.test(value)) { process.stderr.write('Invalid --now-ms; expected an integer.\n'); return 2; }
      options.now_ms = Number(value);
    } else options[arg.slice(2)] = value;
  }
  const report = await doctorRepository(options);
  process.stdout.write(reportJson(report) + '\n');
  return report.grade === 'ready' ? 0 : 1;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) process.exitCode = await main();
