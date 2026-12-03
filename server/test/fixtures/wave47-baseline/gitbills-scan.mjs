// Wave 46: public repository discovery and open-bounty feeds. All bill state comes from the existing local views;
// the optional GitHub metadata read never publishes, funds, or changes a bill.
import {PilotError} from '../../../lib/pilot/./core.mjs';
import {REPO_RE, repoOk, billList, BILLS_LISTED} from './bills.mjs';
import {safeLaunchText} from '../../../lib/pilot/./gitbills-launch.mjs';
import {creditsText} from './presentment.mjs';
import {PUBLIC_ORIGIN} from '../../../lib/pilot/./units.mjs';
import {repoBadgePath} from '../../../lib/pilot/./badges.mjs';

const badRef = () => { throw new PilotError('invalid_field', 'Use https://github.com/owner/repo or owner/repo.', 400); };
const plain = value => value && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const iso = value => new Date(typeof value === 'function' ? value() : value).toISOString();
const count = value => Math.max(0, Math.trunc(Number(value) || 0));

export function parseRepoRef(input) {
  if (typeof input !== 'string' || input.length > 160) return badRef();
  const match = /^https:\/\/github\.com\/([A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})\/?$/.exec(input)
    ?? /^([A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})\/?$/.exec(input);
  if (!match || match[0] !== input || !REPO_RE.test(match[1]) || !repoOk(match[1])) return badRef();
  const repo = match[1].toLowerCase();
  return {owner: repo.split('/')[0], repo, repo_url: `https://github.com/${repo}`};
}

const unavailable = () => new PilotError('github_unavailable', 'GitHub could not return this public repository. Try again shortly.', 502);
const invalidResponse = () => new PilotError('github_invalid_response', 'GitHub returned an invalid repository response.', 502);
export async function fetchPublicRepoMeta(repoRef, {fetchImpl = globalThis.fetch, now = Date.now} = {}) {
  const ref = parseRepoRef(repoRef);
  let response;
  try {
    response = await fetchImpl(`https://api.github.com/repos/${ref.repo}`, {
      method: 'GET', redirect: 'error', signal: AbortSignal.timeout(8000),
      headers: {Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'GitBills-Repo-Scan'},
    });
  } catch { throw unavailable(); }
  if (!response || response.redirected || !response.ok) {
    try { await response?.body?.cancel(); } catch { /* Preserve only the fixed error mapping. */ }
    if (!response || response.redirected) throw unavailable();
    if (response.status === 404) throw new PilotError('not_found', 'This public GitHub repository was not found.', 404);
    if (response.status === 403 || response.status === 429)
      throw new PilotError('github_rate_limited', 'GitHub is rate limiting public repository checks. Try again shortly.', 503);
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
      if (size > 131_072) throw invalidResponse();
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
  try { meta = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks, size))); }
  catch { throw invalidResponse(); }
  if (!plain(meta)) throw invalidResponse();
  return {repo: ref.repo, repo_url: ref.repo_url,
    description: typeof meta.description === 'string' ? safeLaunchText(meta.description).trim().slice(0, 240) : '',
    stargazers_count: count(meta.stargazers_count), open_issues_count: count(meta.open_issues_count),
    default_branch: (typeof meta.default_branch === 'string' ? safeLaunchText(meta.default_branch).trim().slice(0, 80) : '') || 'main',
    license: (typeof meta.license?.spdx_id === 'string' ? safeLaunchText(meta.license.spdx_id).trim().slice(0, 40) : '') || null,
    checked_at: iso(now)};
}

// Some existing view helpers initialize absent top-level maps. Give them a shallow state facade so discovery stays
// a read even for a fresh pilot. Retain the pilot prototype and methods (directoryRecord, publicParticipant, etc.).
function readPilot(pilot, bills = pilot.s.bills ?? {}) {
  const view = Object.create(pilot);
  Object.defineProperty(view, 's', {value: {...pilot.s, bills}});
  return view;
}
const newestFirst = (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)
  || (a.bill_id < b.bill_id ? -1 : a.bill_id > b.bill_id ? 1 : 0);
function allRepoBills(pilot, repo, now) {
  const query = {repo, includeOperator: true}, first = billList(readPilot(pilot), query, now);
  if (first.total <= first.bills.length) return first.bills;
  // billList has no cursor. Partition only the records it did not return into batches no larger than its own cap;
  // each batch still uses billList's live state, issuer handling, and repository matching.
  const seen = new Set(first.bills.map(bill => bill.bill_id));
  const rest = Object.entries(pilot.s.bills ?? {}).filter(([, record]) =>
    record.body.repo.toLowerCase() === repo && !seen.has(record.body.bill_id));
  const bills = [...first.bills];
  for (let offset = 0; offset < rest.length; offset += BILLS_LISTED)
    bills.push(...billList(readPilot(pilot, Object.fromEntries(rest.slice(offset, offset + BILLS_LISTED))), query, now).bills);
  return bills.sort(newestFirst);
}

function summaryBill(bill) {
  const text = field => safeLaunchText(bill[field]);
  return {bill_id: text('bill_id'), repo: bill.repo, issue_number: bill.issue_number,
    repo_issue: `${bill.repo}#${bill.issue_number}`, amount: bill.amount, credits_display: text('credits_display'),
    title: text('title'), deliverable: text('deliverable'), redeemable_summary: text('redeemable_summary'),
    issuer_handle: text('issuer_handle'), who_runs: text('who_runs'), posted_at: text('posted_at'),
    expires_at: text('expires_at'), state: text('state'), url: bill.url, github_url: bill.github_url,
    badge_svg_url: `${PUBLIC_ORIGIN}/badge/bill/${text('bill_id')}.svg`};
}

export function repoBillSummary(pilot, repoInput) {
  const ref = parseRepoRef(repoInput), now = pilot.now(), bills = allRepoBills(pilot, ref.repo, now);
  const open = bills.filter(bill => bill.state === 'open'), awarded = bills.filter(bill => bill.state === 'awarded');
  const openCredits = open.reduce((total, bill) => total + (Number(bill.amount) || 0), 0);
  return {repo: ref.repo, repo_url: ref.repo_url, open_bills: open.slice(0, 25).map(summaryBill),
    open_bills_count: open.length, open_credits_raw: openCredits, open_credits_display: creditsText(openCredits),
    awarded_bills_count: awarded.length, tier: open.length ? 'active_bounties' : awarded.length ? 'history_recorded' : 'ready_to_adopt',
    badge_path: repoBadgePath(ref.repo), checked_at: iso(now)};
}

export function buildRepoScan(pilot, repoInput, {repoMeta = null} = {}) {
  return {protocol: 'gitbills-repo-scan/1', ...repoBillSummary(pilot, repoInput), repo_meta: repoMeta};
}

// URL escapes retain the target repository when its name contains a display-redacted word. After escaping those
// characters, safeLaunchText still strips controls and redacts credentials from every public feed string.
const feedUrl = value => {
  const raw = String(value ?? ''), safe = safeLaunchText(raw);
  // Detect secrets before URL escaping, which could otherwise split a credential's recognizable prefix.
  if (safe.includes('[REDACTED]')) return safe;
  return safeLaunchText(raw.replace(/nanoerg|terg|ergo|test coins/gi,
    token => [...token].map(character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`).join('')));
};
export function buildBountyFeed(pilot, {isGitBillsHost = false, client} = {}) {
  const now = pilot.now(), listed = billList(readPilot(pilot), {state: 'open', includeOperator: true}, now, {client});
  const origin = isGitBillsHost ? 'https://gitbills.com' : PUBLIC_ORIGIN, prefix = isGitBillsHost ? '' : '/gitbills';
  const items = listed.bills.slice(0, 50).map(bill => {
    const text = field => safeLaunchText(bill[field]);
    return {bill_id: text('bill_id'), repo: text('repo'), issue_number: bill.issue_number,
      repo_issue: safeLaunchText(`${bill.repo}#${bill.issue_number}`), amount: bill.amount, credits_display: text('credits_display'),
      title: text('title'), deliverable: text('deliverable'), redeemable_summary: text('redeemable_summary'),
      issuer_handle: text('issuer_handle'), who_runs: text('who_runs'), posted_at: text('posted_at'), expires_at: text('expires_at'),
      bill_url: feedUrl(`${origin}/bill/${bill.bill_id}`), github_url: feedUrl(bill.github_url),
      badge_svg_url: feedUrl(`${origin}/badge/bill/${bill.bill_id}.svg`), claim_trailer: 'Valun-Claim: YOUR-HANDLE'};
  });
  return {protocol: 'gitbills-feed/1', updated_at: iso(now), total_open: listed.total, origin: feedUrl(origin),
    feed_xml_url: feedUrl(`${origin}${prefix}/feed.xml`), feed_json_url: feedUrl(`${origin}/pilot/v1/gitbills/feed`),
    hunt_command: 'npx --yes @fitzdoud/valun@0.8.29 bills --state open --include-operator', items};
}

// XML noncharacters are disallowed even though they are neither controls nor format characters. Escape after
// redaction so hostile text cannot introduce markup or an entity that restores a removed word or credential.
const xml = value => safeLaunchText(value).replace(/[\uFDD0-\uFDEF\uFFFE\uFFFF]|[\u{1FFFE}-\u{1FFFF}\u{2FFFE}-\u{2FFFF}\u{3FFFE}-\u{3FFFF}\u{4FFFE}-\u{4FFFF}\u{5FFFE}-\u{5FFFF}\u{6FFFE}-\u{6FFFF}\u{7FFFE}-\u{7FFFF}\u{8FFFE}-\u{8FFFF}\u{9FFFE}-\u{9FFFF}\u{AFFFE}-\u{AFFFF}\u{BFFFE}-\u{BFFFF}\u{CFFFE}-\u{CFFFF}\u{DFFFE}-\u{DFFFF}\u{EFFFE}-\u{EFFFF}\u{FFFFE}-\u{FFFFF}\u{10FFFE}-\u{10FFFF}]/gu, '')
  .replace(/[&<>"']/g, character => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'})[character]);
export function renderBountyAtomXml(feed) {
  const entries = (feed.items ?? []).map(item => `  <entry>
    <id>${xml(item.bill_url)}</id>
    <title>${xml(`${item.credits_display} — ${item.repo_issue}: ${item.title}`)}</title>
    <updated>${xml(item.posted_at || feed.updated_at)}</updated>
    <published>${xml(item.posted_at || feed.updated_at)}</published>
    <author><name>${xml(item.issuer_handle || 'GitBills')}</name></author>
    <link rel="alternate" type="text/html" href="${xml(item.bill_url)}"/>
    <link rel="related" href="${xml(item.github_url)}"/>
    <summary type="text">${xml(`${item.deliverable}. Redeemable for ${item.redeemable_summary}. Expires ${item.expires_at}. ${item.claim_trailer}`)}</summary>
  </entry>`).join('\n');
  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${xml(feed.feed_xml_url)}</id>
  <title>GitBills open bounties</title>
  <updated>${xml(feed.updated_at)}</updated>
  <author><name>GitBills</name></author>
  <link rel="self" type="application/atom+xml" href="${xml(feed.feed_xml_url)}"/>
  <link rel="alternate" type="application/json" href="${xml(feed.feed_json_url)}"/>
  <link rel="alternate" type="text/html" href="${xml(feed.origin)}"/>
  <subtitle>${xml(`${feed.total_open ?? 0} open bounties. ${feed.hunt_command ?? ''}`.trim())}</subtitle>
${entries}${entries ? '\n' : ''}</feed>
`;
}
