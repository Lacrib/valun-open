// A request records intent only. An operator must bind a matching minted bill before it is live.
import {randomBytes} from 'node:crypto';
import {PilotError} from './core.mjs';
import {REPO_RE, repoOk} from './bills.mjs';
import {GITBILLS_PACKS} from './gitbills-topup.mjs';

export const LAUNCH_ID_RE = /^vl_[0-9a-f]{16}$/;
export const BILL_ID_RE_LAUNCH = /^vb_[0-9a-f]{16}$/;
const invalid = message => { throw new PilotError('invalid_field', message, 400); };
const badRef = () => invalid('Use https://github.com/owner/repo/issues/123 or owner/repo#123.');
const plain = body => body && typeof body === 'object' && !Array.isArray(body)
  && [Object.prototype, null].includes(Object.getPrototypeOf(body));
const KEYS = ['repo_issue', 'pack', 'deliverable', 'handle', 'ref'];

export function parseIssueRef(input) {
  if (typeof input !== 'string' || input.length > 200) return badRef();
  const m = /^https:\/\/github\.com\/([A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})\/issues\/([1-9][0-9]{0,7})\/?$/.exec(input)
    ?? /^([A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})#([1-9][0-9]{0,7})$/.exec(input);
  if (!m || m[0] !== input || !REPO_RE.test(m[1]) || !repoOk(m[1])) return badRef();
  const issue_number = Number(m[2]), repo = m[1].toLowerCase();
  if (issue_number > 10_000_000) return badRef();
  return {owner: repo.split('/')[0], repo, issue_number,
    issue_url: `https://github.com/${repo}/issues/${issue_number}`, repo_issue: `${repo}#${issue_number}`};
}

// Strip invisible controls before redaction, so they cannot split a token or a forbidden word.
// Substrings are removed too: the public page invariant is stricter than a whole-word match.
export const safeLaunchText = value => String(value ?? '')
  .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu, '')
  .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, '[REDACTED]')
  .replace(/AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}/gi, '[REDACTED]')
  .replace(/nanoerg|terg|ergo|test coins/gi, '[omitted]');

const unavailable = () => new PilotError('github_unavailable', 'GitHub could not return this public issue. Try again shortly.', 502);
const invalidResponse = () => new PilotError('github_invalid_response', 'GitHub returned an invalid issue response.', 502);
export async function fetchPublicIssuePreview(issueRef, {fetchImpl = globalThis.fetch, now = Date.now} = {}) {
  const ref = parseIssueRef(issueRef);
  let response;
  try {
    response = await fetchImpl(`https://api.github.com/repos/${ref.repo}/issues/${ref.issue_number}`, {
      method: 'GET', redirect: 'error', signal: AbortSignal.timeout(8000),
      headers: {Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'GitBills-Issue-Preview'},
    });
  } catch { throw unavailable(); }
  if (!response || response.redirected || !response.ok) {
    try { await response?.body?.cancel(); } catch { /* Expose only the fixed status mapping. */ }
    if (!response || response.redirected) throw unavailable();
    if (response.status === 404) throw new PilotError('not_found', 'This public GitHub issue was not found.', 404);
    if (response.status === 403 || response.status === 429)
      throw new PilotError('github_rate_limited', 'GitHub is rate limiting public issue checks. Try again shortly.', 503);
    throw unavailable();
  }
  if (typeof response.body?.getReader !== 'function') throw invalidResponse();
  const reader = response.body.getReader(), chunks = [];
  let size = 0, done = false;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) { done = true; break; }
      if (!(chunk.value instanceof Uint8Array)) throw invalidResponse();
      size += chunk.value.byteLength;
      if (size > 65_536) throw invalidResponse();
      chunks.push(Buffer.from(chunk.value));
    }
  } catch (error) {
    if (error instanceof PilotError) throw error;
    throw unavailable();
  } finally {
    if (!done) { try { await reader.cancel(); } catch { /* Preserve the safe error. */ } }
    reader.releaseLock();
  }
  let meta;
  // Fatal UTF-8 decoding also rejects an incomplete multibyte tail. Stream/network failures above
  // remain unavailable; only decoding/parsing and invalid metadata are invalid responses.
  try { meta = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks, size))); }
  catch { throw invalidResponse(); }
  if (!plain(meta)) throw invalidResponse();
  if (meta.pull_request)
    invalid('That number is a pull request, not an issue. Use Audit a PR for pull requests, or choose an issue number.');
  if (typeof meta.title !== 'string') throw invalidResponse();
  return {protocol: 'gitbills-issue-preview/1', repo: ref.repo, issue_number: ref.issue_number,
    repo_issue: ref.repo_issue, issue_url: ref.issue_url, title: safeLaunchText(meta.title).slice(0, 1000),
    state: meta.state === 'closed' ? 'closed' : 'open', checked_at: new Date(typeof now === 'function' ? now() : now).toISOString()};
}

const checkoutUrl = (value, orderId) => {
  if (typeof value !== 'string' || !value || value !== value.trim()) return null;
  const expanded = orderId ? value.replace(/\{ORDER_ID\}|%7BORDER_ID%7D/gi, orderId) : value;
  try {
    const url = new URL(expanded);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch { return null; }
};

export function createLaunchRequest(pilot, body) {
  if (!plain(body) || Reflect.ownKeys(body).some(key => !KEYS.includes(key)))
    invalid('launch request accepts only repo_issue, pack, deliverable, handle, and ref');
  const ref = parseIssueRef(body.repo_issue);
  if (typeof body.pack !== 'string' || !Object.hasOwn(GITBILLS_PACKS, body.pack))
    invalid('pack must be micro_2, starter_20, or maintainer_50');
  if (Object.hasOwn(body, 'handle') && (typeof body.handle !== 'string' || !/^[a-z][a-z0-9_-]{2,23}$/.test(body.handle)
      || body.handle !== body.handle.trim()))
    invalid('handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  let deliverable = 'Merged pull request passing tests';
  if (Object.hasOwn(body, 'deliverable')) {
    if (typeof body.deliverable !== 'string' || !body.deliverable.trim() || body.deliverable.trim().length > 240)
      invalid('deliverable must be 1 to 240 characters');
    deliverable = safeLaunchText(body.deliverable.trim()).trim();
    if (!deliverable) invalid('deliverable must be 1 to 240 characters');
  }
  if (Object.hasOwn(body, 'ref')) {
    if (typeof body.ref !== 'string' || !/^[a-z][a-z0-9_-]{2,23}$/.test(body.ref) || body.ref !== body.ref.trim())
      invalid('ref must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
    if (body.handle && body.ref === body.handle) invalid('ref cannot match your own handle');
  }
  const launchId = `vl_${randomBytes(8).toString('hex')}`;
  const stripeKey = {micro_2: 'GITBILLS_STRIPE_MICRO_URL', starter_20: 'GITBILLS_STRIPE_STARTER_URL', maintainer_50: 'GITBILLS_STRIPE_MAINTAINER_URL'}[body.pack];
  const stripe = checkoutUrl(process.env[stripeKey], launchId), lightning = checkoutUrl(process.env.GITBILLS_LN_CHECKOUT_URL, launchId);
  const launch = {launch_id: launchId, status: 'requested', bill_id: null, activated_at: null,
    repo: ref.repo, issue_number: ref.issue_number, repo_issue: ref.repo_issue, issue_url: ref.issue_url,
    pack: body.pack, ...GITBILLS_PACKS[body.pack], sats_per_credit: 500, floor_reserve_sats_per_credit: 100,
    deliverable, handle: body.handle ?? null, referred_by: body.ref ?? null, created_at: new Date(pilot.now()).toISOString(),
    checkout_url: stripe ?? lightning, checkout_mode: stripe ? 'stripe' : lightning ? 'lightning' : 'earn_or_operator_invoice',
    disclosure: 'A launch request reserves no funds and publishes no GitBill until confirmed by the operator. Or run the free self-issued CLI commands below to post an unreserved Maintainer Review bill immediately.'};
  const previous = pilot.s.gitbills_launches;
  pilot.s.gitbills_launches = [...(Array.isArray(previous) ? previous.slice(-499) : []), launch];
  try { pilot.save(); } catch (error) { pilot.s.gitbills_launches = previous; throw error; }
  return {...launch};
}

export function getLaunchRequest(pilot, id) {
  const launch = typeof id === 'string' && LAUNCH_ID_RE.test(id)
    ? pilot.s.gitbills_launches?.find(launch => launch.launch_id === id) : null;
  if (!launch) throw new PilotError('not_found', 'not found', 404);
  return {...launch, status: launch.bill_id ? 'live' : 'requested', bill_id: launch.bill_id ?? null, activated_at: launch.activated_at ?? null,
    ...(Object.hasOwn(launch, 'triage_blueprint') ? {triage_blueprint: structuredClone(launch.triage_blueprint)} : {})};
}

const BLUEPRINT_KEYS = ['summary', 'hypotheses', 'checklist', 'verify_command', 'model_label'];
const blueprintText = (value, field, max) => {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > max)
    invalid(`${field} must be 1 to ${max} characters`);
  const text = safeLaunchText(value.trim()).trim();
  if (!text) invalid(`${field} must be 1 to ${max} characters`);
  return text;
};
const blueprintList = (value, field, max) => {
  if (!Array.isArray(value) || value.length < 1 || value.length > max)
    invalid(`${field} must contain 1 to ${max} strings`);
  // Array.from also validates holes, which Array#map would silently preserve.
  return Array.from(value, item => blueprintText(item, field, 300));
};

export function attachLaunchBlueprint(pilot, id, body) {
  getLaunchRequest(pilot, id);
  if (!plain(body) || Reflect.ownKeys(body).some(key => !BLUEPRINT_KEYS.includes(key))
      || ['summary', 'hypotheses', 'checklist'].some(key => !Object.hasOwn(body, key)))
    invalid('blueprint requires summary, hypotheses, and checklist; only verify_command and model_label are optional');
  const summary = blueprintText(body.summary, 'summary', 1200);
  const hypotheses = blueprintList(body.hypotheses, 'hypotheses', 6);
  const checklist = blueprintList(body.checklist, 'checklist', 8);
  const verifyCommand = Object.hasOwn(body, 'verify_command') ? blueprintText(body.verify_command, 'verify_command', 240) : undefined;
  const modelLabel = Object.hasOwn(body, 'model_label') ? blueprintText(body.model_label, 'model_label', 80) : undefined;
  const triage_blueprint = {summary, hypotheses, checklist, verify_command: verifyCommand ?? null,
    model_label: modelLabel ?? 'GitBills Triage', generated_at: new Date(pilot.now()).toISOString()};
  const previous = pilot.s.gitbills_launches;
  pilot.s.gitbills_launches = previous.map(launch => launch.launch_id === id ? {...launch, triage_blueprint} : launch);
  try { pilot.save(); } catch (error) { pilot.s.gitbills_launches = previous; throw error; }
  return getLaunchRequest(pilot, id);
}

export function parseLaunchFormBody(rawText) {
  const params = new URLSearchParams(rawText), seen = new Set(), body = {};
  for (const [key, value] of params) {
    if (seen.has(key) || !KEYS.includes(key)) invalid('launch request accepts only unique repo_issue, pack, deliverable, and handle fields');
    seen.add(key);
    const trimmed = value.trim();
    if (!['deliverable', 'handle', 'ref'].includes(key) || trimmed) body[key] = trimmed;
  }
  return body;
}

export function activateLaunchRequest(pilot, id, body) {
  const launch = getLaunchRequest(pilot, id);
  if (!plain(body) || Reflect.ownKeys(body).length !== 1 || !Object.hasOwn(body, 'bill_id')
      || typeof body.bill_id !== 'string' || !BILL_ID_RE_LAUNCH.test(body.bill_id))
    invalid('activate requires bill_id (vb_<16 hex>)');
  if (!Object.hasOwn(pilot.s.bills || {}, body.bill_id)) throw new PilotError('not_found', 'bill not found', 404);
  const bill = pilot.s.bills[body.bill_id]?.body;
  if (typeof bill?.repo !== 'string' || bill.repo.toLowerCase() !== launch.repo || Number(bill.issue_number) !== launch.issue_number)
    invalid('bill must name the requested repository and issue');
  if (launch.bill_id === body.bill_id) return launch;
  if (launch.bill_id) throw new PilotError('already_paid', 'launch request is already activated with another bill', 409);
  const updated = {...launch, status: 'live', bill_id: body.bill_id, activated_at: new Date(pilot.now()).toISOString()};
  const previous = pilot.s.gitbills_launches;
  pilot.s.gitbills_launches = previous.map(item => item.launch_id === id ? updated : item);
  try { pilot.save(); } catch (error) { pilot.s.gitbills_launches = previous; throw error; }
  return getLaunchRequest(pilot, id);
}
