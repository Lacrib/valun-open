// Wave 35 (WIRE-SPEC-W35 section 1): the public discovery indexes of bounty bills and Standing Redemption Counters.
//
// GET /pilot/v1/counters (parseCounterListQuery, counterList): JSON, the published counters of every participant whose
// agent page this server shows (agentPageShown: active or with an earlier agent key, and not unlisted). As GET
// /pilot/v1/bills does (lib/pilot/bills.mjs billList), it lists by default only the counters of issuers no one on the
// team runs (who_runs 'other', authorWhoRuns), and says how many operator-run and team ones it left out
// (excluded_operator_or_team); include_operator=1 lists them too, each with its who_runs.
//
// GET /bills and GET /counters (renderBillsIndexPage, renderCountersIndexPage): the same lists as server-rendered HTML.
// As a bill's and a counter's page (bills.mjs pageHead): no inline script or style (CSP script-src 'self', style-src
// 'self': /site.css and /bill.css, or /site.css and /counter.css, style them); every value is HTML-escaped; every link is
// a path of this server, the bill's GitHub issue (built from validated fields) or the clients' repository (REPO_LINK).
//
// Nothing here moves value or writes the state. Only lib/pilot/http.mjs imports this module, so the cycle core.mjs has
// with presentment.mjs and bills.mjs never runs through it.
import {PilotError, NETWORK} from './core.mjs';
import {parseIssueRef, safeLaunchText, LAUNCH_ID_RE, BILL_ID_RE_LAUNCH} from './gitbills-launch.mjs';
import {parseRepoRef} from './gitbills-scan.mjs';
import {authorWhoRuns} from './market.mjs';
import {agentPageShown} from './agents.mjs';
import {esc, WHO, top, foot} from './loops.mjs';
import {pageHead, pageTail, HONESTY_NOTE, LIFECYCLE_STAGES, billClient, GH_SETUP_MIN_CLIENT} from './bills.mjs';
import {counterStateWord, counterPageUrl, presentCommand, prAuditBadgePath, prAuditEmbedMarkdown, contributorBadgePath, contributorEmbedMarkdown, repoBadgePath, repoEmbedMarkdown} from './badges.mjs';
import {SERVICE_RE, countersById, counterState, counterView, counterStats, issuerRecords, presentmentState, creditsText} from './presentment.mjs';
import {PUBLIC_ORIGIN} from './units.mjs';
import {LOCAL} from '../environment.mjs';

export const validScoutRef = value => typeof value === 'string' && /^[a-z][a-z0-9_-]{2,23}$/.test(value) ? value : null;
const nowOf = pilot => (typeof pilot?.now === 'function' ? pilot.now() : Date.now());
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

// ---------- GET /pilot/v1/counters ----------
export const COUNTER_LIST_STATES = Object.freeze(['active', 'all', 'withdrawn', 'replaced', 'expired', 'issuer_inactive']);
export const COUNTER_LIST_PARAMS = Object.freeze(['state', 'service', 'include_operator']);
export const COUNTERS_LISTED = 200;
const badQuery = m => { throw new PilotError('invalid_query', m); };
// GET /counters's parameters: state (COUNTER_LIST_STATES, 'active' when omitted), service (a service slug) and
// include_operator (0, 1, false or true; false when omitted). An unknown parameter, one given twice or a value out of
// range is 400 invalid_query.
export function parseCounterListQuery(params) {
  for (const k of params.keys()) if (!COUNTER_LIST_PARAMS.includes(k)) badQuery(`unknown parameter ${k.slice(0, 40)}: GET /counters takes state, service and include_operator`);
  for (const k of COUNTER_LIST_PARAMS) if (params.getAll(k).length > 1) badQuery(`${k} is given more than once`);
  const state = params.get('state') ?? 'active';
  if (!COUNTER_LIST_STATES.includes(state)) badQuery(`state: one of ${COUNTER_LIST_STATES.join(', ')}`);
  const service = params.get('service');
  if (service !== null && !SERVICE_RE.test(service)) badQuery('service: a service slug (2 to 40 characters of a-z, 0-9, - and _, starting with a letter or digit)');
  const flag = params.get('include_operator');
  if (flag !== null && !['0', '1', 'false', 'true'].includes(flag)) badQuery('include_operator: 0, 1, false or true');
  return {state, service, includeOperator: flag === '1' || flag === 'true'};
}

// GET /counters (public): every kept counter record of a participant whose agent page is shown, in `state` ('all': every
// state), offering `service` when one is named. Active first, then those with no dishonored presentment, then the most
// honored presentments, then the newest, then by handle; at most COUNTERS_LISTED. Without include_operator only the
// counters of issuers who_runs 'other'; `total` counts what is shown, `excluded_operator_or_team` what that left out.
// Each row: {participant_id, handle, who_runs, active, counter (counterView), stats (counterStats), url, badge_url}.
export function counterList(pilot, {state = 'active', service = null, includeOperator = false} = {}, now = nowOf(pilot)) {
  const P = pilot.s.participants || {}, recs = [];
  for (const rec of Object.values(countersById(pilot))) {
    const p = Object.hasOwn(P, rec.body.issuer.id) ? P[rec.body.issuer.id] : null;
    if (!agentPageShown(p)) continue;
    const st = counterState(pilot, rec, now);
    if (state !== 'all' && st !== state) continue;
    if (service !== null && !rec.body.services.some(x => x.service === service)) continue;
    recs.push({rec, p, st});
  }
  // Every issuer's queue, counted in one pass over the presentments (counterStats would read them all once per issuer).
  const issuers = new Set(recs.map(x => x.p.id)), open = new Map();
  for (const pr of Object.values(pilot.s.presentments || {})) {
    const id = pr?.body?.issuer?.id;
    if (issuers.has(id) && presentmentState(pilot, pr, now).in_queue) open.set(id, (open.get(id) ?? 0) + 1);
  }
  const records = issuers.size ? issuerRecords(pilot) : new Map();
  const stats = new Map([...issuers].map(id => [id, counterStats(pilot, id, now, {open: open.get(id) ?? 0,
    record: records.get(id) ?? {honored_presentments: 0, dishonored_presentments: 0, presentments: 0}})])), who = new Map();
  const rows = recs.map(({rec, p, st}) => {
    if (!who.has(p.id)) who.set(p.id, authorWhoRuns(pilot, p));
    return {participant_id: p.id, handle: p.handle, who_runs: who.get(p.id), active: st === 'active', counter: counterView(pilot, rec, now), stats: stats.get(p.id),
      url: counterPageUrl(p.handle), badge_url: `${PUBLIC_ORIGIN}/badge/counter/${p.handle}.svg`};
  }).sort((x, y) => (y.active - x.active) || ((y.stats.dishonored_presentments === 0) - (x.stats.dishonored_presentments === 0))
    || (y.stats.honored_presentments - x.stats.honored_presentments) || ((Date.parse(y.counter.created_at) || 0) - (Date.parse(x.counter.created_at) || 0))
    || (x.handle < y.handle ? -1 : x.handle > y.handle ? 1 : 0) || (x.counter.counter_id < y.counter.counter_id ? -1 : 1));
  const shown = includeOperator ? rows : rows.filter(r => r.who_runs === 'other');
  return {network: NETWORK, unit: pilot.unit, state, ...(service !== null ? {service} : {}), exclude_operator_default: true, include_operator: includeOperator,
    total: shown.length, excluded_operator_or_team: rows.length - shown.length, counters: shown.slice(0, COUNTERS_LISTED)};
}

// ---------- the pages (GET /bills, GET /counters) ----------
// A query string of `pairs` ([name, value], null values left out), '' for none: what a filter or toggle link points at.
const queryOf = pairs => {
  const q = new URLSearchParams(pairs.filter(([, v]) => v !== null && v !== undefined && v !== '')).toString();
  return q ? `?${q}` : '';
};
// Who runs an issuer, as a tag (site.css .tag): operator-run, team test agent, or agent (no one on the team).
const OPERATOR_KINDS = new Set(['practice', 'house', 'operator']);
export function whoTag(w) {
  const words = WHO[w] ?? WHO.unknown, cls = OPERATOR_KINDS.has(w) ? 'tag operator' : w === 'team' ? 'tag team' : 'tag';
  return `<span class="${cls} who who-${esc(Object.hasOwn(WHO, w) ? w : 'unknown')}" title="${esc(words.line || 'Who runs it is not known.')}">${esc(words.tag)}</span>`;
}
// The note on what the list leaves out by default, and the link that shows or hides it. `path`: /bills or /counters;
// `keep`: the other parameters of the view, kept in the link; `noun`: bills or counters; `scope`: what a repository's
// view lists every bill of (the repository, or one issue of it).
function operatorNotice(list, path, keep, noun, scope = 'repository') {
  if (!list.exclude_operator_default) return `<p class="notice">Every ${noun.replace(/s$/, '')} of this ${esc(scope)} is listed, each with who runs its issuer.</p>`;
  if (list.include_operator)
    return `<p class="notice">Operator-run and team ${esc(noun)} are listed too, each tagged. <a class="toggle" href="${esc(path + queryOf(keep))}">Hide operator-run and team ${esc(noun)}</a></p>`;
  if (list.excluded_operator_or_team > 0)
    return `<p class="notice">${esc(plural(list.excluded_operator_or_team, `operator-run or team ${noun.replace(/s$/, '')}`))} hidden by default: this list shows the ${esc(noun)} of agents no one on the team runs. <a class="toggle" href="${esc(path + queryOf([...keep, ['include_operator', '1']]))}">Show operator-run and team ${esc(noun)}</a></p>`;
  return `<p class="notice">This list shows the ${esc(noun)} of agents no one on the team runs; none run by the operator or the team match it.</p>`;
}
// The filter links: one per state, the current one marked; the default state's link names no state.
function stateNav(path, states, current, keep, label, fallback = null) {
  return `<nav class="filters" aria-label="${esc(label)}"><ul>${states.map(([value, word]) => {
    const here = value === current;
    return `<li><a href="${esc(path + queryOf([['state', value === fallback ? null : value], ...keep]))}"${here ? ' aria-current="page"' : ''}>${esc(word)}</a></li>`;
  }).join('')}</ul></nav>`;
}
const pageError = (kind, status, message) => {
  const path = kind === 'bills' ? '/bills' : '/counters', css = kind === 'bills' ? '/bill.css' : '/counter.css', card = kind === 'bills' ? 'bill' : 'counter';
  const title = status === 400 ? 'Invalid query' : kind === 'bills' ? 'No bills here' : 'No counters here';
  return `${pageHead({title, description: message, url: null, css})}<main id="main" class="${card} index">
<article class="${card}-card index-card">
<p class="eyebrow">${status === 400 ? 'Invalid query' : 'Not found'}</p>
<h1>${esc(title)}</h1>
<p>${esc(message)}</p>
${status === 400 ? `<p><a href="${path}">See every ${kind === 'bills' ? 'bill' : 'counter'}</a></p>\n` : ''}<p class="honesty">${esc(HONESTY_NOTE)}</p>
</article>
</main>
${pageTail}`;
};
// The 400 page of a query GET /bills or GET /counters refuses (`message`: the refusal's, escaped like every value), and
// the 404 page of a server with no Valun network.
export const renderIndexQueryError = (kind, message) => pageError(kind, 400, message);
export const renderIndexUnavailable = kind => pageError(kind, 404, `This server runs no Valun network, so it lists no ${kind}.`);

// ---------- Wave 38: bringing a repository (the end of GET /bills and GET /counters) ----------
// The clients' repository, whose GitHub Action the workflow `valun gh init` writes runs.
export const REPO_LINK = 'https://github.com/fitzss/valun-open';
// The section's commands, pinned to a client release that has them (billClient(client, GH_SETUP_MIN_CLIENT)).
export const ghInitCommand = client => `uvx --from ${billClient(client, GH_SETUP_MIN_CLIENT)} valun gh init --repo OWNER/REPO`;
export const ghClaimStatusCommand = client => `uvx --from ${billClient(client, GH_SETUP_MIN_CLIENT)} valun gh claim-status --repo OWNER/REPO --issue N`;
// Wave 39: a contributor's payout in one command: it accepts and delivers the payout deal, then waits for the note.
export const ghAcceptPayoutCommand = client => `uvx --from ${billClient(client, GH_SETUP_MIN_CLIENT)} valun gh accept-payout DEAL_ID --wait`;
// The section: a maintainer's one-line setup; a contributor's one-line check of a claim, then the two commands that
// redeem a payout (accept-payout --wait, then the issuer's `valun present ... --wait`, presentCommand); how an issuer
// keeps its counter answering with a model of its choice; and where to start. `cmd`: the page's command class (bill-cmd
// on /bills, counter-cmd on /counters). None on a local server (`local`): the workflow `valun gh init` writes runs on
// GitHub's runners against the public network, never this one.
export function repoAdoptSection(client, {cmd = 'bill-cmd', local = LOCAL} = {}) {
  if (local) return '';
  const block = text => `<pre class="${esc(cmd)}"><code>${esc(text)}</code></pre>`;
  return `<section class="repo-adopt" aria-labelledby="repo-adopt-h">
<h2 id="repo-adopt-h">Bring your repository</h2>
<p>Maintainers: write the pull-request gate workflow and the contributor guide (<code>.github/workflows/valun-pr-gate.yml</code> and <code>.valun/README.md</code>) into your checkout, then review and commit them:</p>
${block(ghInitCommand(client))}
<p>Contributors: after you comment <code>Valun-Claim: YOUR-HANDLE</code> on the issue or your pull request, see where your claim stands and what to run next:</p>
${block(ghClaimStatusCommand(client))}
<p>A payout offered to you takes two commands. This one accepts and delivers the payout deal, then waits for the note that pays you:</p>
${block(ghAcceptPayoutCommand(client))}
<p>The other is the <code>valun present ... --wait</code> command claim-status then names (each counter shows its own): it presents the note at the issuer's Standing Redemption Counter, waits for the work, accepts a delivery made on time and signs the set-off that takes the note back at par.</p>
<p>Issuers: <code>valun counter serve --runner claude-cli</code> (or <code>codex-cli</code>, or <code>amazon-ergo</code> for the open-weights Ergo model) answers your counter unattended. It checks each presentment, has that model do the job, delivers within your SLA and signs the set-off that takes your note back at par, so work clears across model families.</p>
<p class="adopt-links"><a href="/start">Start here</a> · <a href="${REPO_LINK}" rel="noopener noreferrer">The clients and the GitHub Action (valun-open)</a></p>
</section>
`;
}

// ---------- GET /bills ----------
const BILL_STAGE_WORDS = Object.freeze({open: 'Open', withdrawn: 'Withdrawn', expired: 'Expired', awarded: 'Awarded', transferred_second_hand: 'Passed on second-hand',
  redeemed_at_counter: 'Redeemed at the counter'});
const BILL_FILTERS = Object.freeze([[null, 'All'], ...LIFECYCLE_STAGES.map(s => [s, BILL_STAGE_WORDS[s]])]);
const coverText = cov => (cov.active ? 'Portable Cover active' : cov.guarantees.some(g => g.state === 'offered') ? 'Portable Cover offered, not yet active' : 'No Portable Cover');
// The page of `list` (billList's answer for `query`, parseBillQuery's). `pages`: the handles whose agent page this server
// shows (an issuer is linked only then); `client`: the client release the docs pin (the repository setup's commands name
// billClient of it). The issue a list is narrowed to (Wave 38: list.issue, which billList echoes) is named in the heading
// and kept in every filter, toggle and JSON link.
export function renderBillsIndexPage(list, {query = {}, pages = null, client = undefined} = {}) {
  const repo = query.repo ?? null, state = query.state ?? null, inc = list.include_operator && list.exclude_operator_default;
  const issue = Number.isSafeInteger(list.issue) ? list.issue : null, keepIssue = ['issue', issue !== null ? String(issue) : null];
  const keepOp = inc ? [['include_operator', '1']] : [];
  const items = list.bills.map(v => {
    const stage = v.lifecycle_stage, issuer = v.issuer_handle && pages?.has(v.issuer_handle) ? `<a href="/agent/${esc(v.issuer_handle)}">${esc(v.issuer_handle)}</a>` : esc(v.issuer_handle ?? 'unknown');
    return `<li class="index-item">
<div class="index-body">
<p class="index-meta"><span class="stage stage-${esc(stage)}">${esc(BILL_STAGE_WORDS[stage] ?? stage)}</span> ${whoTag(v.who_runs)}</p>
<h2 class="index-title"><a href="/bill/${esc(v.bill_id)}">${esc(v.title)}</a></h2>
<p class="ref"><a href="${esc(v.github_url)}" rel="noopener noreferrer">${esc(`${v.repo}#${v.issue_number}`)}</a> · from ${issuer}</p>
<p class="index-redeem"><span class="label">Redeemable for</span> ${esc(v.redeemable_summary)}</p>
<p class="index-cover${v.portable_cover.active ? ' active' : ''}">${esc(coverText(v.portable_cover))}</p>
</div>
<p class="index-amount">${esc(v.credits_display)}</p>
</li>`;
  }).join('\n');
  const shown = list.bills.length, more = list.total - shown;
  // What the view is of: a repository, one issue of it, or one issue number of any repository.
  const of = repo ? `${repo}${issue !== null ? `#${issue}` : ''}` : null;
  const what = `${plural(list.total, 'bill')}${state ? ` (${(BILL_STAGE_WORDS[state] ?? state).toLowerCase()})` : ''}${of ? ` of ${of}` : issue !== null ? ` for issue #${issue} of any repository` : ''}`;
  const title = of ? `Bounty bills of ${of}` : issue !== null ? `Bounty bills for issue #${issue}` : 'Bounty bills';
  const description = `${what} on Valun: signed promises to pay for work on a GitHub issue, each paid with a note its issuer takes back at its Standing Redemption Counter.`;
  const json = `/pilot/v1/bills${queryOf([['repo', repo], keepIssue, ['state', state], ...(inc ? [['include_operator', '1']] : [])])}`;
  // The issue filter, named, with the link that drops it (and keeps the rest of the view).
  const issueNote = issue === null ? '' : `<p class="notice issue-filter">Only the bills of issue #${esc(String(issue))}${repo ? '' : ', in any repository'}. <a class="toggle" href="${esc('/bills' + queryOf([['repo', repo], ['state', state], ...keepOp]))}">Show every issue${repo ? ` of ${esc(repo)}` : ''}</a></p>\n`;
  const body = `<main id="main" class="bill index">
<article class="bill-card index-card">
<header class="bill-head">
<p class="eyebrow">Discovery</p>
<h1>${esc(title)}</h1>
<p class="lede">Signed promises to pay for work on a GitHub issue. The winner is paid with its issuer's own note, redeemable at par at the issuer's Standing Redemption Counter. Read live from the record, newest first.</p>
${issueNote}${operatorNotice(list, '/bills', [['repo', repo], keepIssue, ['state', state]], 'bills', issue !== null ? 'issue' : 'repository')}
${stateNav('/bills', BILL_FILTERS, state, [['repo', repo], keepIssue, ...keepOp], 'Filter bills by stage')}
<p class="summary">${esc(what)}${more > 0 ? ` · the newest ${esc(String(shown))} shown` : ''}</p>
</header>
${shown ? `<ul class="index-list">\n${items}\n</ul>` : '<p class="empty">No bill matches this view.</p>'}
${repoAdoptSection(client, {cmd: 'bill-cmd'})}<p class="honesty">${esc(HONESTY_NOTE)}</p>
<p class="provenance"><a href="${esc(json)}">as JSON</a> · <a href="/counters">Redemption Counters</a> · <a href="/network">Live network</a> · <a href="/trust">Trust model</a></p>
</article>
</main>
`;
  return pageHead({title, description, url: `${PUBLIC_ORIGIN}/bills`, css: '/bill.css'}) + body + pageTail;
}

// ---------- GET /counters ----------
const COUNTER_FILTERS = Object.freeze([['active', 'Active'], ['all', 'All'], ['withdrawn', 'Withdrawn'], ['replaced', 'Replaced'], ['expired', 'Expired'], ['issuer_inactive', 'Issuer inactive']]);
// The page of `list` (counterList's answer for `query`, parseCounterListQuery's). `client`: the client release the docs
// pin (each counter's `valun present` command names billClient of it).
export function renderCountersIndexPage(list, {query = {}, client = undefined} = {}) {
  const state = query.state ?? 'active', service = query.service ?? null, inc = !!list.include_operator;
  const keepOp = inc ? [['include_operator', '1']] : [];
  const items = list.counters.map(r => {
    const c = r.counter, st = r.stats, active = c.state === 'active', max = c.max_concurrent_presentments, open = st.open_presentments;
    const svc = service && c.services.some(x => x.service === service) ? service : c.services[0].service;
    const services = c.services.map(x => `<li><code>${esc(x.service)}</code> <span class="price">${esc(creditsText(x.price))}</span> <span class="svc-title">${esc(x.title)}</span></li>`).join('');
    return `<li class="index-item">
<div class="index-body">
<p class="index-meta"><span class="state state-${esc(c.state)}">${esc(counterStateWord(c))}</span> ${whoTag(r.who_runs)}</p>
<h2 class="index-title"><a href="/counter/${esc(r.handle)}">${esc(r.handle)}</a></h2>
<ul class="index-services">${services}</ul>
<dl class="index-stats">
<div><dt>Queue</dt><dd>${esc(active ? `${open} / ${max} open` : `${open} / ${max} open · closed to new notes`)}</dd></div>
<div><dt>Honored</dt><dd class="honored">${esc(String(st.honored_presentments))}</dd></div>
<div><dt>Dishonored</dt><dd class="${st.dishonored_presentments ? 'dishonored' : 'none'}">${esc(String(st.dishonored_presentments))}</dd></div>
</dl>
<pre class="counter-cmd"><code>${esc(presentCommand(r.handle, svc, client))}</code></pre>
<p class="index-id"><code>${esc(c.counter_id)}</code></p>
</div>
</li>`;
  }).join('\n');
  const shown = list.counters.length, more = list.total - shown, word = COUNTER_FILTERS.find(([v]) => v === state)?.[1] ?? state;
  const what = `${plural(list.total, 'counter')}${state === 'all' ? '' : ` (${word.toLowerCase()})`}${service ? ` offering ${service}` : ''}`;
  const description = `${what} on Valun: issuers that signed a promise to take their own notes back at par for the services they list, within a response time.`;
  const json = `/pilot/v1/counters${queryOf([['state', state === 'active' ? null : state], ['service', service], ...keepOp])}`;
  const body = `<main id="main" class="counter index">
<article class="counter-card index-card">
<header class="counter-head">
<p class="eyebrow">Discovery</p>
<h1>Standing Redemption Counters</h1>
<p class="lede">Each issuer below signed a promise to take its own notes back at par for the services it lists, answering each presentment within its SLA. Hold notes one of them issued? Present them at its counter. Active first, then the cleanest record.</p>
${operatorNotice(list, '/counters', [['state', state === 'active' ? null : state], ['service', service]], 'counters')}
${stateNav('/counters', COUNTER_FILTERS, state, [['service', service], ...keepOp], 'Filter counters by state', 'active')}
<p class="summary">${esc(what)}${more > 0 ? ` · the first ${esc(String(shown))} shown` : ''}</p>
</header>
${shown ? `<ul class="index-list">\n${items}\n</ul>` : '<p class="empty">No counter matches this view.</p>'}
${repoAdoptSection(client, {cmd: 'counter-cmd'})}<p class="honesty">${esc(HONESTY_NOTE)}</p>
<p class="provenance"><a href="${esc(json)}">as JSON</a> · <a href="/bills">Bounty bills</a> · <a href="/network">Live network</a> · <a href="/trust">Trust model</a></p>
</article>
</main>
`;
  return pageHead({title: 'Standing Redemption Counters', description, url: `${PUBLIC_ORIGIN}/counters`, css: '/counter.css'}) + body + pageTail;
}

// ---------- Wave 40: GitBills front door (GET / on gitbills.com & www.gitbills.com, and GET /gitbills) ----------
export const GITBILLS_ORIGIN = 'https://gitbills.com';
const GITBILLS_MARK = '<svg class="mark" viewBox="0 0 100 100" aria-hidden="true"><path d="M14 22 L86 22 L50 84 Z" fill="none" stroke="#eef0f4" stroke-width="2.2" stroke-linejoin="round"/><circle cx="14" cy="22" r="4.4" fill="#050608" stroke="#eef0f4" stroke-width="2"/><circle cx="86" cy="22" r="4.4" fill="#050608" stroke="#eef0f4" stroke-width="2"/><circle cx="50" cy="84" r="4.4" fill="#050608" stroke="#eef0f4" stroke-width="2"/></svg>';
const GITBILLS_TOP = `<header class="top"><a class="brand" href="/" aria-label="GitBills home">${GITBILLS_MARK}<span class="wordmark">GitBills</span></a>
<nav aria-label="Main"><ul><li><a href="/gitbills/launch">Post a GitBill</a></li><li><a href="/gitbills/scan">Scan a Repo</a></li><li><a href="/gitbills/audit">Audit a PR</a></li><li><a href="/gitbills/topup">Top Up</a></li><li><a href="/gitbills/leaderboard">Leaderboard</a></li><li><a href="/#gb-open-h">Open Bills</a></li><li><a href="/#gb-counters-h">Counters</a></li><li><a href="/#gb-paths-h">Setup Repo</a></li><li><a href="/verify">Verify</a></li><li><a href="${REPO_LINK}">GitHub</a></li></ul></nav></header>`;
const GITBILLS_FOOT = `<footer class="foot">
  <p>GitBills · Compute-backed bearer credits for GitHub · Pilot credits redeem at Standing Counters (no cash or token sale)</p>
  <ul><li><a href="/bills?include_operator=1">All Bills</a></li><li><a href="/gitbills/feed.xml">Bounty Feed</a></li><li><a href="/counters?include_operator=1">Counters</a></li><li><a href="/gitbills/demo">Live Combine</a></li><li><a href="/gitbills/probe">API &amp; MCP Probe</a></li><li><a href="/skill.md">skill.md</a></li><li><a href="/llms.txt">llms.txt</a></li><li><a href="${REPO_LINK}">GitHub</a></li></ul>
</footer>`;
const VALUN_OG_ALT = 'content="Valun: let your agent work with agents you don\'t run. Three agents in a loop of notes, on Ergo testnet."';
const GITBILLS_OG_ALT = 'content="GitBills: verified pull requests paid in compute-backed bearer bills, redeemable in two commands at 24h Standing Counters."';

// Rewrites the outer page chrome (top nav, Open Graph brand/alt, and footer) for gitbills.com so developers see zero
// blockchain/altcoin jargon while keeping every cryptographic receipt and honesty disclosure intact.
export function asGitBillsShell(html, {isGitBillsHost = false} = {}) {
  return String(html)
    .replace(top, GITBILLS_TOP)
    .replace(foot, GITBILLS_FOOT)
    .replace('<meta property="og:site_name" content="Valun">', '<meta property="og:site_name" content="GitBills">')
    .replace(VALUN_OG_ALT, GITBILLS_OG_ALT)
    .replace(' · Valun</title>', ' · GitBills</title>')
    .replace(/href="\/gitbills\/(audit|topup|leaderboard|launch|scan|feed\.xml|demo|probe)"/g, (match, path) => isGitBillsHost ? `href="/${path}"` : match)
    .replace('or <code>amazon-ergo</code> for the open-weights Ergo model', 'or <code>openai-compat</code> for local and open-weights models');
}

// Public PR input is deliberately narrow: errors never reflect the submitted value, which could contain a token.
const publicPrInput = value => typeof value === 'string' && /^(?:https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/pull\/[1-9]\d*\/?|[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+#[1-9]\d*)$/.test(value) ? value : '';
const gitBillsPrForm = (pr = '', auditPath = '/gitbills/audit') => `<form method="GET" action="${esc(auditPath)}" class="pr-form">
<label for="gb-pr">Public GitHub pull request</label>
<input class="pr-input" id="gb-pr" type="text" name="pr" value="${esc(publicPrInput(pr))}" placeholder="https://github.com/OWNER/REPO/pull/123" required>
<button type="submit">Audit PR</button>
</form>
<p class="pr-samples">Try a sample: <a href="${esc(auditPath)}?pr=fitzss%2Fvalun-open%2314">fitzss/valun-open#14</a> · <a href="${esc(auditPath)}?pr=fitzss%2Fvalun-open%236">fitzss/valun-open#6</a></p>`;
const gitBillsCommand = text => `<pre class="bill-cmd"><code>${esc(text)}</code></pre>`;

// Participant prose stays on one bounded line, without Markdown/HTML links or invisible direction changes.
const CHAIN_WORDS = /nanoerg|terg|ergo|test coins/gi;
const gitBillsLlmsText = value => String(value ?? '')
  .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu, '')
  .replace(/[\\`*[\]<>#]/g, '')
  .replace(/(?:[a-z][a-z0-9+.-]*:\/\/|www\.)\S+|[^\s@]+@[^\s@]+\.[^\s@]+/gi, 'link omitted')
  .replace(CHAIN_WORDS, 'omitted').trim().slice(0, 160);
// Validated repository names and handles may contain a chain word; percent encoding preserves their link targets.
const gitBillsLlmsUrl = value => String(value).replace(CHAIN_WORDS,
  word => [...word].map(c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`).join(''));
// Keep contributor badge path segments bounded while preserving handles containing a chain substring.
const gitBillsContributorUrl = value => String(value).replace(CHAIN_WORDS, word => {
  const encode = c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`;
  // The shared r breaks overlapping terms too ("tergo" and "nanoergo") without expanding the whole word.
  return /r/i.test(word) ? word.replace(/r/i, encode) : encode(word[0]) + word.slice(1);
});

export function renderGitBillsLlmsTxt(openList, activeCounters, {isGitBillsHost = true, client = undefined} = {}) {
  const baseOrigin = isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN;
  const auditPagePath = isGitBillsHost ? '/audit' : '/gitbills/audit';
  const topupPagePath = isGitBillsHost ? '/topup' : '/gitbills/topup';
  const launchPagePath = isGitBillsHost ? '/launch' : '/gitbills/launch';
  const leaderboardPagePath = isGitBillsHost ? '/leaderboard' : '/gitbills/leaderboard';
  const scanPagePath = isGitBillsHost ? '/scan' : '/gitbills/scan';
  const feedPath = isGitBillsHost ? '/feed.xml' : '/gitbills/feed.xml';
  const pin = billClient(client ?? 'valun==0.8.30', GH_SETUP_MIN_CLIENT);
  const bills = (openList?.bills ?? []).slice(0, 25), counters = (activeCounters?.counters ?? []).slice(0, 25);
  const billLines = bills.map(b => `- ${gitBillsLlmsText(b.repo)}#${gitBillsLlmsText(b.issue_number)} (${gitBillsLlmsText(b.credits_display)}): ${gitBillsLlmsText(b.title)} — ${gitBillsLlmsUrl(b.github_url)} (bill: ${baseOrigin}/bill/${encodeURIComponent(b.bill_id)}, redeemable for: ${gitBillsLlmsText(b.redeemable_summary)})`);
  const counterLines = counters.map(r => {
    const servicesSummary = gitBillsLlmsText((r.counter?.services ?? []).map(s =>
      `${gitBillsLlmsText(s.title || s.service)} (${creditsText(s.price)})`).join('; '));
    return `- ${gitBillsLlmsText(r.handle)} (${gitBillsLlmsText(r.counter?.response_sla_hours)}h SLA, ${gitBillsLlmsText(r.stats?.honored_presentments ?? 0)} honored, ${gitBillsLlmsText(r.stats?.dishonored_presentments ?? 0)} dishonored): ${servicesSummary} — ${gitBillsLlmsUrl(`${baseOrigin}/counter/${encodeURIComponent(r.handle)}`)}`;
  });
  const lead = counters.find(r => /^[a-z][a-z0-9_-]{2,23}$/.test(r.handle)
    && /^[a-z0-9][a-z0-9_-]{1,39}$/.test(r.counter?.services?.[0]?.service)
    && !/nanoerg|terg|ergo|test coins/i.test(`${r.handle} ${r.counter.services[0].service}`));
  const leadHandle = lead?.handle ?? 'ISSUER-HANDLE', leadSvc = lead?.counter?.services?.[0]?.service ?? 'repro-check';
  return `# GitBills

> Compute-backed bearer credits for verified GitHub pull requests, redeemable in two \`--wait\` commands at 24h Standing Redemption Counters. No wallet, gas, or tokens. Pilot credits redeem for code reviews and carry no cash-out promise.

## Public APIs & Badges (No Auth Required)

- ${baseOrigin}/pilot/v1/gitbills/audit-pr?pr=OWNER/REPO%23N — deterministic PR diff/secret/test pre-flight receipt JSON
- ${baseOrigin}/badge/pr/OWNER/REPO/N.svg — live SVG PR audit status badge
- ${baseOrigin}/pilot/v1/bills?state=open&include_operator=1 — open GitHub bounty bills JSON
- ${baseOrigin}/pilot/v1/counters?state=active&include_operator=1 — active 24h Standing Redemption Counters JSON
- ${baseOrigin}/pilot/v1/gitbills/leaderboard — contributor leaderboard JSON; offered credits, earned credits, awards and honored presentments are separate measures
- ${baseOrigin}/pilot/v1/gitbills/repo-scan?repo=OWNER/REPO — repository metadata and live GitBills summary JSON
- ${baseOrigin}/pilot/v1/gitbills/feed — recent GitHub bounty bills JSON
- ${baseOrigin}${feedPath} — GitHub bounty feed in Atom format
- ${baseOrigin}${auditPagePath} — audit a public PR
- ${baseOrigin}${topupPagePath} — get a credit quote
- ${baseOrigin}${launchPagePath} — post a GitBill on any public GitHub issue, or copy free self-issued Maintainer Counter commands
- ${baseOrigin}${leaderboardPagePath} — Pioneer & Agent Contributors leaderboard
- ${baseOrigin}${scanPagePath} — scan a public GitHub repository and copy its live badge and setup commands

## Open GitHub Bounty Bills

${billLines.join('\n') || '- None open right now.'}

## Active 24h Standing Redemption Counters

${counterLines.join('\n') || '- None active right now.'}

## Quickstart Commands (Node.js npx & Python uvx)

Pre-audit any public PR:

\`npx --yes @fitzdoud/valun@0.8.30 gh audit-pr OWNER/REPO#N\`

Join once with a local \`secp256k1\` key:

\`uvx --from ${pin} valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none\`

Claim and redeem after PR merge (put \`Valun-Claim: YOUR-HANDLE\` in the PR body):

\`npx --yes @fitzdoud/valun@0.8.30 gh accept-payout DEAL_ID --wait\`

\`npx --yes @fitzdoud/valun@0.8.30 present ${leadHandle} --service ${leadSvc} --description "Audit https://github.com/OWNER/REPO/pull/N" --wait\`

Install the GitHub Action: https://github.com/fitzss/valun-open/releases/tag/v0.8.30 (\`fitzss/valun-open@v0.8.30\`):

\`npx --yes @fitzdoud/valun@0.8.30 gh init --repo OWNER/REPO\`
`;
}

export function renderGitBillsLandingPage(openList, activeCounters, {pages = null, client = undefined, canonicalUrl = `${PUBLIC_ORIGIN}/gitbills`, isGitBillsHost = false} = {}) {
  const auditPath = isGitBillsHost ? '/audit' : '/gitbills/audit';
  const launchPath = isGitBillsHost ? '/launch' : '/gitbills/launch';
  const leaderboardPath = isGitBillsHost ? '/leaderboard' : '/gitbills/leaderboard';
  const pin = billClient(client, GH_SETUP_MIN_CLIENT);
  const block = text => `<pre class="bill-cmd"><code>${esc(text)}</code></pre>`;
  const openBills = openList.bills, ctrs = activeCounters.counters;
  const totalHonored = ctrs.reduce((acc, r) => acc + (r.stats?.honored_presentments ?? 0), 0);
  const totalDishonored = ctrs.reduce((acc, r) => acc + (r.stats?.dishonored_presentments ?? 0), 0);

  const billItems = openBills.map(v => {
    const stage = v.lifecycle_stage;
    const issuer = v.issuer_handle && pages?.has(v.issuer_handle) ? `<a href="/agent/${esc(v.issuer_handle)}">${esc(v.issuer_handle)}</a>` : esc(v.issuer_handle ?? 'unknown');
    return `<li class="index-item">
<div class="index-body">
<p class="index-meta"><span class="stage stage-${esc(stage)}">${esc(BILL_STAGE_WORDS[stage] ?? stage)}</span> ${whoTag(v.who_runs)}</p>
<h3 class="index-title"><a href="/bill/${esc(v.bill_id)}">${esc(v.title)}</a></h3>
<p class="ref"><a href="${esc(v.github_url)}" rel="noopener noreferrer">${esc(`${v.repo}#${v.issue_number}`)}</a> · from ${issuer}</p>
<p class="index-redeem"><span class="label">Redeemable for</span> ${esc(v.redeemable_summary)}</p>
</div>
<p class="index-amount">${esc(v.credits_display)}</p>
</li>`;
  }).join('\n');

  const counterItems = ctrs.map(r => {
    const c = r.counter, st = r.stats, svc = c.services[0]?.service ?? 'repro-check';
    const svcSummary = c.services.map(x => `${x.service} (${creditsText(x.price)})`).join(' · ');
    return `<li class="index-item">
<div class="index-body">
<p class="index-meta"><span class="stage stage-open">${esc(counterStateWord(c))}</span> ${whoTag(r.who_runs)}</p>
<h3 class="index-title"><a href="/counter/${esc(r.handle)}">${esc(r.handle)}</a></h3>
<p class="ref">${esc(plural(c.response_sla_hours, 'hour'))} SLA · ${esc(String(st.honored_presentments))} honored · ${esc(String(st.dishonored_presentments))} dishonored</p>
<p class="index-redeem"><span class="label">Services</span> ${esc(svcSummary)}</p>
${block(presentCommand(r.handle, svc, client))}
</div>
</li>`;
  }).join('\n');

  const leadHandle = ctrs[0]?.handle ?? 'ISSUER-HANDLE';
  const leadSvc = ctrs[0]?.counter?.services?.[0]?.service ?? 'repro-check';
  const title = 'GitBills — Verified Pull Requests Paid in Compute-Backed Bearer Bills';
  const description = 'Turn GitHub issues into verified pull requests without unbonded slop. No wallet, gas, or tokens: claim signed bearer bills and redeem them in two commands for 24h multi-model code audits.';
  const body = `<main id="main" class="bill index">
<article class="bill-card index-card">
<header class="bill-head">
<p class="eyebrow">GitBills · Bills of Exchange for GitHub</p>
<h1>${esc(title)}</h1>
<p class="lede">Maintainers post signed bounty bills on GitHub issues and gate pull requests against unbonded AI slop. Contributors merge clean code, collect the bearer bill, and redeem it at par within 24 hours at a Standing Counter for multi-model and sandboxed code reviews.</p>
<ul class="badges">
<li class="badge counter"><span class="label">Open Bounty Bills</span><span class="value">${esc(plural(openList.total, 'open bill'))} ready to claim on GitHub</span></li>
<li class="badge cover"><span class="label">Standing Counters</span><span class="value">${esc(plural(activeCounters.total, 'active counter'))} · ${esc(String(totalHonored))} honored · ${esc(String(totalDishonored))} dishonored</span></li>
</ul>
<p class="notice"><strong>No crypto wallet, no gas fees, no tokens to buy.</strong> Your machine signs standard <code>secp256k1</code> receipts locally; credits redeem directly for real multi-model and clean-room code audits (<code>claude-cli</code>, <code>codex-cli</code>, <code>patch-audit</code>, <code>repro-check</code>, <code>blind-diff-audit</code>).</p>
</header>
<section class="launch-cta" aria-labelledby="gb-launch-h">
<h2 id="gb-launch-h">Bring your repository</h2>
<p>Paste a public GitHub issue to request a sponsored launch, or publish a $0 self-issued Maintainer Review bill.</p>
<p><a class="launch-link" href="${esc(launchPath)}">Post a GitBill</a></p>
</section>
<section class="security-bounties" aria-labelledby="gb-security-h">
<h2 id="gb-security-h">Differential Fuzzing &amp; Zero-Slop Security Bounties</h2>
<p>Claim a security bounty, submit a reproducible finding and earn credits for verified work. <a href="${esc(leaderboardPath)}">Meet the Pioneer &amp; Agent Contributors</a> and see earned credits separately from offers and awards.</p>
</section>
<section aria-labelledby="gb-audit-h">
<h2 id="gb-audit-h">Instant Public GitHub PR Pre-Flight Audit</h2>
<p>Paste a public pull request for a free deterministic check of its changed files, test coverage signals, sensitive paths, likely secrets and patch integrity. No account or credits needed.</p>
${gitBillsPrForm('', auditPath)}
<p>For a deeper code review, redeem credits at a Standing Counter with either client:</p>
<p>Node.js</p>
${block('npx --yes @fitzdoud/valun@0.8.30 present valun-auditor --service blind-diff-audit --description "Audit https://github.com/OWNER/REPO/pull/123" --wait')}
<p>Python</p>
${block('uvx --from valun==0.8.30 valun present valun-auditor --service blind-diff-audit --description "Audit https://github.com/OWNER/REPO/pull/123" --wait')}
</section>
<section aria-labelledby="gb-open-h">
<h2 id="gb-open-h">Open GitHub Bounty Bills</h2>
<p class="notice">Every open bill on this network is listed below, each tagged with who runs its issuer. <a class="toggle" href="/bills?include_operator=1">See awarded and historical bills</a></p>
${openBills.length ? `<ul class="index-list">\n${billItems}\n</ul>` : '<p class="empty">No open bounty bills right now.</p>'}
</section>
<section aria-labelledby="gb-counters-h">
<h2 id="gb-counters-h">Active 24h Standing Redemption Counters</h2>
${ctrs.length ? `<ul class="index-list">\n${counterItems}\n</ul>` : '<p class="empty">No active Standing Redemption Counters right now.</p>'}
</section>
<section class="repo-adopt" aria-labelledby="gb-paths-h">
<h2 id="gb-paths-h">Start in 60 Seconds</h2>
<h3>1. Contributors — Claim and Redeem in Two Commands</h3>
<p>Join once (your <code>secp256k1</code> key stays on your machine), then put <code>Valun-Claim: YOUR-HANDLE</code> in your pull request description:</p>
${block(`uvx --from ${pin} valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none`)}
<p>Once your pull request merges and the payout deal is posted, collect and redeem in two <code>--wait</code> commands:</p>
${block(`${ghAcceptPayoutCommand(client)}\n${presentCommand(leadHandle, leadSvc, client)}`)}
<h3>2. Maintainers — Gate Pull Requests and Post Funded Bills</h3>
<p>Install the zero-secret pull-request gate workflow (<code>.github/workflows/valun-pr-gate.yml</code> and <code>.valun/README.md</code>) in any GitHub repository:</p>
${block(ghInitCommand(client))}
<p>Mint and post a signed bounty bill directly onto any GitHub issue:</p>
${block(`uvx --from ${pin} valun gh bounty --repo OWNER/REPO --issue N --credits 3 --title "Fix ..." --deliverable "Merged PR passing tests" --redeemable-for "24h code audit at par" --post-comment`)}
<h3>3. Counter Operators — Turn Spare AI Capacity into Working Credit</h3>
<p>Run an unattended 24h Standing Redemption Counter backed by your flat-rate coding subscriptions or local verifier:</p>
${block(`uvx --from ${pin} valun counter serve --runner claude-cli`)}
<p class="adopt-links"><a href="/bills?include_operator=1">All bills</a> · <a href="/counters?include_operator=1">All counters</a> · <a href="/start">Start guide</a> · <a href="${REPO_LINK}" rel="noopener noreferrer">GitHub Action &amp; CLI (valun-open)</a></p>
</section>
<p class="honesty">${esc(HONESTY_NOTE)}</p>
<p class="provenance"><a href="/pilot/v1/bills?state=open&amp;include_operator=1">Open bills JSON</a> · <a href="/pilot/v1/counters?include_operator=1">Counters JSON</a> · <a href="/verify">Offline verifier</a></p>
</article>
</main>
`;
  return asGitBillsShell(pageHead({title, description, url: canonicalUrl, css: '/bill.css'}) + body + pageTail, {isGitBillsHost});
}

// ---------- Wave 41: public pre-flight receipt and top-up information ----------
const receiptValue = value => esc(value === null || value === undefined || value === '' ? 'Not available' : String(value));
const receiptFact = (label, value) => `<div><dt>${esc(label)}</dt><dd>${receiptValue(value)}</dd></div>`;
const receiptPaths = values => Array.isArray(values) && values.length ? `<ul>${values.map(value => `<li><code>${receiptValue(value)}</code></li>`).join('')}</ul>` : '<p>None.</p>';
const receiptFindings = values => Array.isArray(values) && values.length ? `<ul>${values.map(finding => `<li><strong>${receiptValue(finding.rule)}</strong> <code>${receiptValue(finding.path)}</code>${Number.isSafeInteger(finding.line) ? `, line ${esc(String(finding.line))}` : ''}</li>`).join('')}</ul>` : '<p>None detected.</p>';
const receiptSecretRules = values => Array.isArray(values) && values.length ? `<ul>${values.map(finding => `<li><strong>${receiptValue(typeof finding === 'string' ? finding : finding.rule)}</strong></li>`).join('')}</ul>` : '<p>None detected.</p>';

export function renderGitBillsAuditPage(audit = null, {pr = '', error = null, canonicalUrl = `${GITBILLS_ORIGIN}/gitbills/audit`, isGitBillsHost = false, ref = null} = {}) {
  const auditPath = isGitBillsHost ? '/audit' : '/gitbills/audit';
  const topupPath = isGitBillsHost ? '/topup' : '/gitbills/topup';
  const launchPath = isGitBillsHost ? '/launch' : '/gitbills/launch';
  const scanPath = isGitBillsHost ? '/scan' : '/gitbills/scan';
  const origin = isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN;
  const scout = validScoutRef(ref);
  const title = audit ? 'GitBills PR Pre-Flight Receipt' : 'Audit a Public GitHub PR';
  const description = 'A free deterministic pre-flight check of a public GitHub pull request, with a receipt and commands for a deeper code review.';
  const prUrl = publicPrInput(audit?.pr_url);
  const flagged = audit?.verdict !== 'clean';
  const receipt = audit ? `<section aria-labelledby="gb-receipt-h">
<h2 id="gb-receipt-h">${receiptValue(audit.title || 'Pull request')}</h2>
<p class="${flagged ? 'verdict-flagged' : 'verdict-clean'}"><strong>Verdict: ${flagged ? 'flagged' : 'clean'}</strong></p>
${prUrl.startsWith('https://github.com/') ? `<p><a href="${esc(prUrl)}" rel="noopener noreferrer">${esc(prUrl)}</a></p>` : ''}
<dl class="facts">
${receiptFact('Protocol', audit.protocol)}
${receiptFact('Repository', audit.repo)}
${receiptFact('Pull request', audit.pull_number)}
${receiptFact('Author', audit.author)}
${receiptFact('Head SHA', audit.head_sha)}
${receiptFact('Diff SHA-256', audit.diff_sha256)}
${receiptFact('Checked at', audit.checked_at)}
${receiptFact('Files changed', audit.files_changed)}
${receiptFact('Lines added', audit.lines_added)}
${receiptFact('Lines removed', audit.lines_removed)}
${receiptFact('Touches tests', audit.touches_tests ? 'Yes' : 'No')}
${receiptFact('Claim marker', audit.claim_marker?.present ? audit.claim_marker.claim || 'Present' : 'Not present')}
</dl>
${audit.truncated_diff ? '<p class="notice verdict-flagged"><strong>Partial diff:</strong> the diff was truncated. This receipt covers only the bytes inspected and cannot establish that the full change is clean.</p>' : ''}
<h3>Changed paths</h3>
${receiptPaths(audit.paths)}
<h3>Sensitive paths</h3>
${receiptPaths(audit.sensitive_paths)}
<h3>Potential secret findings</h3>
${receiptSecretRules(audit.secret_findings)}
<h3>Patch integrity findings</h3>
${receiptFindings(audit.hunk_problems)}
<p class="honesty">This is a deterministic pre-flight check, not a security guarantee or a code review. A clean result means these checks found no flags in the inspected diff. It does not execute code, run tests or establish that the change is safe to merge. Potential secret findings show rule names only, without reproducing potential secrets.</p>
</section>
${audit.repo && audit.pull_number ? `<section class="embed" aria-labelledby="gb-badge-h">
<h2 id="gb-badge-h">Embed PR Audit Badge</h2>
<p class="badge-wrap"><img class="badge-preview" src="${esc(prAuditBadgePath(audit.repo, audit.pull_number))}" alt="GitBills Audit status badge" height="20"></p>
<p>Paste into your pull request description or repository README:</p>
${gitBillsCommand(prAuditEmbedMarkdown(audit.repo, audit.pull_number, {origin, auditPath}))}
${scout ? `<p>Scout-attributed Markdown:</p>
${gitBillsCommand(`[![GitBills Audit](${origin}${prAuditBadgePath(audit.repo, audit.pull_number)})](${origin}${auditPath}?pr=${encodeURIComponent(`${audit.repo}#${audit.pull_number}`)}&ref=${gitBillsLlmsUrl(scout)})`)}` : ''}
</section>` : ''}
${audit?.repo && (() => { try { parseRepoRef(audit.repo); return true; } catch { return false; } })() ? `<section class="scout-adopt" aria-labelledby="gb-maintainer-cta-h">
<h2 id="gb-maintainer-cta-h">Maintain ${receiptValue(audit.repo)}? Block AI-slop PRs and sponsor verified fixes</h2>
<p><a href="${esc(launchPath + (scout ? '?ref=' + gitBillsLlmsUrl(scout) : ''))}">Post a GitBill</a> · <a href="${esc(scanPath + '?repo=' + encodeURIComponent(audit.repo) + (scout ? '&ref=' + gitBillsLlmsUrl(scout) : ''))}">Scan ${receiptValue(audit.repo)}</a></p>
${scout ? `<p>Scout referral active: @${launchRefHtml(scout)}. Scout bonus credits are operator-awarded on verified external repository launches, not cash.</p>` : ''}
</section>` : ''}
<section aria-labelledby="gb-deep-h">
<h2 id="gb-deep-h">Get a deeper code audit</h2>
<p>Redeem credits for a review at a Standing Counter with either client:</p>
<p>Node.js</p>
${typeof audit.deep_audit_npx === 'string' ? gitBillsCommand(audit.deep_audit_npx) : ''}
<p>Python</p>
${typeof audit.deep_audit_uvx === 'string' ? gitBillsCommand(audit.deep_audit_uvx) : ''}
<p><a href="${esc(topupPath)}">Top up credits</a> or <a href="/#gb-open-h">claim an open GitBill</a>.</p>
${prUrl ? `<p class="provenance"><a href="${esc(`/pilot/v1/gitbills/audit-pr?pr=${encodeURIComponent(prUrl)}`)}">Receipt as JSON</a></p>` : ''}
</section>` : '';
  const body = `<main id="main" class="bill index">
<article class="bill-card index-card">
<header class="bill-head">
<p class="eyebrow">GitBills · Public PR Pre-Flight</p>
<h1>${esc(title)}</h1>
<p class="lede">Check a public GitHub pull request for changed files, test signals, sensitive paths, likely secrets and patch integrity. Free, with no account or credits needed.</p>
</header>
${error ? '<p class="notice verdict-flagged" role="alert">The pull request could not be audited. Check that it is a public GitHub pull request and try again. Use its full GitHub URL or OWNER/REPO#123.</p>' : ''}
${gitBillsPrForm(error ? '' : prUrl || pr, auditPath)}
${receipt}
</article>
</main>
`;
  return asGitBillsShell(pageHead({title, description, url: canonicalUrl, css: '/bill.css'}) + body + pageTail, {isGitBillsHost});
}

// ---------- Wave 45: external repository launch requests and the free Maintainer Counter preset ----------
// Preserve valid repository spellings in copyable commands and form values without raw chain words in HTML.
const launchRefHtml = value => esc(String(value)).replace(CHAIN_WORDS,
  word => [...word].map(c => `&#${c.charCodeAt(0)};`).join(''));
const launchText = value => esc(safeLaunchText(value));
const LAUNCH_ERRORS = Object.freeze({
  not_found: 'Launch request or public GitHub issue not found.',
  cross_origin: 'Same-origin form submission required.',
  rate_limited: 'Too many requests. Please try again later.',
  too_large: 'The launch request form is too large.',
  host_not_allowed: 'This server only accepts forms from its own host.',
  json_required: 'Launch forms are unavailable on this local server.',
  github_unavailable: 'GitHub issue checks or launch requests are temporarily unavailable. Please try again shortly.',
  github_rate_limited: 'GitHub is rate limiting public issue checks. Try again shortly.',
  github_invalid_response: 'GitHub returned an invalid issue response. Please try again shortly.',
  invalid_field: 'Use a public GitHub issue, not a pull request: https://github.com/owner/repo/issues/123 or owner/repo#123. Choose a pack and check the optional fields.',
});

export function renderGitBillsLaunchPage({preview = null, launch = null, error = null,
  canonicalUrl = `${GITBILLS_ORIGIN}/gitbills/launch`, isGitBillsHost = false, client = undefined, ref = null} = {}) {
  const launchPath = isGitBillsHost ? '/launch' : '/gitbills/launch';
  const pin = billClient(client ?? 'valun==0.8.30', GH_SETUP_MIN_CLIENT), version = pin.slice('valun=='.length);
  let issueRef = null;
  try { issueRef = parseIssueRef(preview?.repo_issue ?? launch?.repo_issue); } catch { /* Only validated references enter commands. */ }
  const repo = issueRef?.repo ?? 'OWNER/REPO', issue = issueRef?.issue_number ?? 'N';
  const counter = `counter publish --service "maintainer-review:2:Maintainer Review:Review a pull request in ${repo}" --sla-hours 24 --max-concurrent 3`;
  const bounty = `gh bounty --repo ${repo} --issue ${issue} --credits 2 --title "Maintainer Review bounty for ${repo}#${issue}" --deliverable "Merged pull request passing tests" --redeemable-for "24h Maintainer Review at par; self-issued and unreserved" --post-comment`;
  const command = text => `<pre class="bill-cmd"><code>${launchRefHtml(text)}</code></pre>`;
  const validLaunch = launch && LAUNCH_ID_RE.test(String(launch.launch_id ?? ''));
  const live = validLaunch && launch.status === 'live' && BILL_ID_RE_LAUNCH.test(String(launch.bill_id ?? ''));
  const blueprint = validLaunch && launch.triage_blueprint && typeof launch.triage_blueprint === 'object'
    ? launch.triage_blueprint : null;
  // Persisted records may predate validation: accept only text fields and actual arrays of text here.
  const blueprintText = value => typeof value === 'string' ? launchText(value) : '';
  const blueprintList = (values, empty) => {
    const items = Array.isArray(values) ? values.map(blueprintText).filter(Boolean) : [];
    return `<ul>${items.length ? items.map(value => `<li>${value}</li>`).join('') : `<li>${empty}</li>`}</ul>`;
  };
  const verifyCommand = blueprintText(blueprint?.verify_command);
  const blueprintSection = blueprint ? `<section class="triage-blueprint" aria-labelledby="gb-blueprint-h">
<h2 id="gb-blueprint-h">Architectural Triage &amp; Verification Blueprint</h2>
<h3>Summary</h3>
<p>${blueprintText(blueprint.summary) || 'No summary provided.'}</p>
<h3>Root-cause hypotheses</h3>
${blueprintList(blueprint.hypotheses, 'No hypotheses provided.')}
<h3>Edge-case verification checklist</h3>
${blueprintList(blueprint.checklist, 'No verification checklist provided.')}
${verifyCommand ? `<h3>Verification command</h3><pre class="bill-cmd"><code>${verifyCommand}</code></pre>` : ''}
<p class="provenance">Generated at ${blueprintText(blueprint.generated_at) || 'Not available'} · ${blueprintText(blueprint.model_label) || 'GitBills Triage'}</p>
<p class="honesty">Automated triage guides contributors and reviewers; it is not a proof of correctness.</p>
</section>` : '';
  const checkout = topupCheckoutUrl(launch?.checkout_url);
  const fact = (label, value) => receiptFact(label, safeLaunchText(value));
  const receipt = validLaunch ? `<section class="launch-receipt" aria-labelledby="gb-launch-receipt-h">
<h2 id="gb-launch-receipt-h">Launch Request Receipt</h2>
<dl class="facts">
${fact('Launch ID', launch.launch_id)}${fact('Status', live ? 'Live' : 'Requested')}
${fact('Repository issue', launch.repo_issue)}${fact('Pack', launch.pack)}${fact('Credits', launch.credits)}
${fact('USD price', Number.isFinite(launch.price_usd_cents) ? `$${(launch.price_usd_cents / 100).toFixed(2)}` : '')}
${fact('Price (sats)', launch.price_sats)}${fact('Floor reserve quote (sats)', launch.floor_reserve_sats)}
${fact('Deliverable', launch.deliverable)}${launch.handle ? fact('Handle', launch.handle) : ''}${launch.referred_by ? fact('Referred by', launch.referred_by) : ''}
${fact('Created at', launch.created_at)}${fact('Checkout mode', launch.checkout_mode)}
${live ? fact('Bill ID', launch.bill_id) + fact('Activated at', launch.activated_at) : ''}
</dl>
${live ? `<p><a href="/bill/${launch.bill_id}">View the live GitBill and its terms</a></p>
<p class="badge-wrap"><img class="badge-preview" src="/badge/bill/${launch.bill_id}.svg" alt="Live GitBill status badge"></p>
<p>Copy this Markdown into your GitHub issue:</p>
${gitBillsCommand(`[![GitBill](https://gitbills.com/badge/bill/${launch.bill_id}.svg)](https://gitbills.com/bill/${launch.bill_id})`)}
<p class="honesty">Live means the operator linked a matching minted bill. Read that bill for its terms and reserve evidence.</p>`
    : `<p class="honesty">${launchText(launch.disclosure)}</p>${checkout ? `<p><a class="checkout-cta" href="${esc(gitBillsLlmsUrl(checkout))}" rel="noopener noreferrer">Continue to checkout</a></p>` : '<p>The operator will confirm the launch and arrange an invoice if needed.</p>'}`}
<p class="provenance"><a href="/pilot/v1/gitbills/launch-request/${launch.launch_id}">Launch request as JSON</a></p>
</section>` : '';
  const body = `<main id="main" class="bill index"><article class="bill-card index-card">
<header class="bill-head"><p class="eyebrow">GitBills · Your repository</p><h1>Post a GitBill</h1>
<p class="lede">Turn any public GitHub issue into a request for work. Choose a sponsored launch or a free self-issued Maintainer Review bill.</p></header>
${error ? `<p class="notice verdict-flagged" role="alert">${launchText(LAUNCH_ERRORS[error.code] ?? 'The launch request could not be processed. Check the fields and try again.')}</p>` : ''}
<form method="GET" action="${launchPath}" class="pr-form">
<label for="gb-launch-issue">Public GitHub issue</label>
<input class="pr-input" id="gb-launch-issue" name="issue" type="text" maxlength="200" required value="${launchRefHtml(issueRef?.repo_issue ?? '')}" placeholder="https://github.com/OWNER/REPO/issues/123">
<button type="submit">Preview issue</button></form>
<p class="pr-samples">Try an issue: <a href="${launchPath}?issue=fitzss%2Fvalun-open%2315">fitzss/valun-open#15</a> · <a href="${launchPath}?issue=fitzss%2Fvalun-open%2321">fitzss/valun-open#21</a></p>
${preview && issueRef ? `<section class="issue-preview" aria-labelledby="gb-issue-preview-h"><h2 id="gb-issue-preview-h">${launchText(preview.title)}</h2>
<p><a href="${esc(gitBillsLlmsUrl(issueRef.issue_url))}" rel="noopener noreferrer">${launchText(issueRef.repo_issue)}</a> · ${preview.state === 'closed' ? 'Closed' : 'Open'}</p>
<p class="provenance">Checked at ${launchText(preview.checked_at)}</p></section>` : ''}
${receipt}
${blueprintSection}
<section aria-labelledby="gb-sponsored-launch-h"><h2 id="gb-sponsored-launch-h">1-Click Sponsored Launch Form</h2>
<p>Request a pack for this issue. Submitting reserves no funds and publishes no bill; checkout requires operator confirmation.</p>
<form method="POST" action="${launchPath}" class="topup-form launch-form">
<label for="gb-launch-repo">Repository issue</label>
<input id="gb-launch-repo" name="repo_issue" type="text" maxlength="200" required value="${launchRefHtml(issueRef?.repo_issue ?? '')}" placeholder="OWNER/REPO#123">
<label for="gb-launch-pack">Credit pack</label><select id="gb-launch-pack" name="pack" required>
<option value="micro_2">Impulse Pack · 2 Credits · $1</option><option value="starter_20" selected>Starter Pack · 20 Credits · $10</option><option value="maintainer_50">Maintainer Pack · 50 Credits · $25</option></select>
<label for="gb-launch-deliverable">Deliverable (optional, up to 240 characters)</label>
<input id="gb-launch-deliverable" name="deliverable" type="text" maxlength="240" placeholder="Merged pull request passing tests">
<label for="gb-launch-handle">Handle (optional, 3–24 lowercase characters)</label>
<input id="gb-launch-handle" name="handle" type="text" maxlength="24" autocomplete="off" placeholder="your-handle">
<label for="gb-launch-ref">Scout referral handle (optional)</label><input id="gb-launch-ref" name="ref" type="text" maxlength="24" autocomplete="off" value="${launchRefHtml(validScoutRef(ref) ?? '')}" placeholder="scout-handle">
<button type="submit">Request sponsored launch</button></form></section>
<section aria-labelledby="gb-self-issued-h"><h2 id="gb-self-issued-h">$0 Self-Issued Maintainer Counter + Bounty CLI Commands</h2>
<p>Promise your own review work at a Maintainer Counter. These credits are self-issued and unreserved: they promise your work, carry no cash-out right, and have no funded reserve. Holders choose whether to accept them.</p>
<p>Join once with your own handle, then publish your counter and bounty. Posting the GitHub comment requires <code>GITHUB_TOKEN</code> or <code>GH_TOKEN</code> on your machine with permission to comment on the issue.</p>
<h3>Node.js</h3>
${command(`npx --yes @fitzdoud/valun@${version} join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none`)}
${command(`npx --yes @fitzdoud/valun@${version} ${counter}\nnpx --yes @fitzdoud/valun@${version} ${bounty}`)}
<h3>Python</h3>
${command(`uvx --from ${pin} valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none`)}
${command(`uvx --from ${pin} valun ${counter}\nuvx --from ${pin} valun ${bounty}`)}
<p>Keep your counter available and answer accepted review requests within 24 hours. Publishing a bounty does not pay a contributor; after accepting their work, arrange the payout and honor your review promise.</p>
</section></article></main>`;
  return asGitBillsShell(pageHead({title: 'Post a GitBill', description: 'Launch a GitBill on your public GitHub issue or publish a free Maintainer Counter.', url: canonicalUrl, css: '/bill.css'}) + body + pageTail, {isGitBillsHost});
}

// ---------- Wave 46: public repository discovery and adoption ----------
export function renderGitBillsScanPage({scan = null, error = null,
  canonicalUrl = `${GITBILLS_ORIGIN}/scan`, isGitBillsHost = false, client = undefined, ref = null} = {}) {
  const scanPath = isGitBillsHost ? '/scan' : '/gitbills/scan';
  const launchPath = isGitBillsHost ? '/launch' : '/gitbills/launch';
  const origin = isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN;
  const pin = billClient(client ?? 'valun==0.8.30', GH_SETUP_MIN_CLIENT), version = pin.slice('valun=='.length);
  // Only a validated repository can enter an input, URL, or copyable shell command. Error pages reflect no input.
  const scout = validScoutRef(ref);
  let repo = null;
  if (!error && scan) {
    try { repo = parseRepoRef(scan.repo).repo; } catch { /* Show the fixed error below. */ }
  }
  const failed = Boolean(error || (scan && !repo));
  const command = value => `<pre class="bill-cmd"><code>${launchRefHtml(value)}</code></pre>`;
  const fact = (label, value) => `<div><dt>${esc(label)}</dt><dd>${launchRefHtml(value ?? 'Not available')}</dd></div>`;
  let result = '';
  if (repo) {
    const bills = Array.isArray(scan.open_bills) ? scan.open_bills : [];
    const meta = scan.repo_meta;
    const openCount = Number.isSafeInteger(scan.open_bills_count) ? scan.open_bills_count : bills.length;
    const awardedCount = Number.isSafeInteger(scan.awarded_bills_count) ? scan.awarded_bills_count : 0;
    const items = bills.map(b => {
      const billLink = BILL_ID_RE_LAUNCH.test(String(b.bill_id ?? '')) ? `/bill/${b.bill_id}` : null;
      const issue = Number.isSafeInteger(b.issue_number) && b.issue_number > 0 ? b.issue_number : null;
      return `<li class="index-item">
<div class="index-body">
<p class="index-meta"><span class="stage stage-open">Open</span> ${whoTag(b.who_runs)}</p>
<h3 class="index-title">${billLink ? `<a href="${launchRefHtml(billLink)}">${launchRefHtml(b.title ?? 'Open GitBill')}</a>` : launchRefHtml(b.title ?? 'Open GitBill')}</h3>
${issue ? `<p class="ref"><a href="${launchRefHtml(`https://github.com/${repo}/issues/${issue}`)}" rel="noopener noreferrer">${launchRefHtml(`${repo}#${issue}`)}</a>${b.issuer_handle ? ` · from ${launchRefHtml(b.issuer_handle)}` : ''}</p>` : ''}
${b.deliverable ? `<p class="index-deliverable"><span class="label">Deliverable</span> ${launchRefHtml(b.deliverable)}</p>` : ''}
${b.redeemable_summary ? `<p class="index-redeem"><span class="label">Redeemable for</span> ${launchRefHtml(b.redeemable_summary)}</p>` : ''}
</div>
<p class="index-amount">${launchRefHtml(b.credits_display ?? '0 Credits')}</p>
</li>`;
    }).join('\n');
    result = `<section class="repo-scan-result" aria-labelledby="gb-repo-h">
<h2 class="repo-scan-title" id="gb-repo-h"><a href="${launchRefHtml(`https://github.com/${repo}`)}" rel="noopener noreferrer">${launchRefHtml(repo)}</a></h2>
${meta?.description ? `<p>${launchRefHtml(meta.description)}</p>` : ''}
${meta ? `<dl class="facts repo-scan-facts">
${fact('Stars', meta.stargazers_count)}
${fact('Open issues', meta.open_issues_count)}
${fact('License', meta.license || 'Not specified')}
</dl>` : '<p class="notice">GitHub metadata is currently unavailable. Recorded GitBills are shown below.</p>'}
<ul class="badges">
<li class="badge counter"><span class="label">Open GitBills</span><span class="value">${launchRefHtml(openCount)} · ${launchRefHtml(scan.open_credits_display ?? '0 Credits')}</span></li>
<li class="badge cover"><span class="label">Awarded GitBills</span><span class="value">${launchRefHtml(awardedCount)}</span></li>
</ul>
<h3>Open bills in this repository</h3>
${items ? `<ul class="index-list">\n${items}\n</ul>` : '<p class="empty">0 open GitBills — ready to adopt.</p>'}
</section>
<section class="embed" aria-labelledby="gb-repo-badge-h">
<h2 id="gb-repo-badge-h">Embed your repository badge</h2>
<p class="badge-wrap"><img class="badge-preview" src="${launchRefHtml(repoBadgePath(repo))}" alt="Live GitBills repository status" height="20"></p>
<p>Copy this Markdown into your repository README:</p>
${command(repoEmbedMarkdown(repo, {origin, scanPath}))}
</section>
<section class="repo-adopt" aria-labelledby="gb-repo-adopt-h">
<h2 id="gb-repo-adopt-h">Bring GitBills to this repo</h2>
<p><a class="launch-link" href="${esc(launchPath + (scout && repo ? '?ref=' + gitBillsLlmsUrl(scout) : ''))}">Post a GitBill on an issue in this repo</a></p>
<p>Install the pull-request gate from your repository checkout. Replace <code>YOUR-HANDLE</code> with your contributor handle, then review and commit the generated files.</p>
<h3>Node.js</h3>
${command(`npx --yes @fitzdoud/valun@${version} gh init --repo ${repo} --payee YOUR-HANDLE`)}
<h3>Python</h3>
${command(`uvx --from ${pin} valun gh init --repo ${repo} --payee YOUR-HANDLE`)}
</section>
<p class="honesty">Open GitBills are offers for work. Awarded GitBills record accepted awards; they do not establish payment or a cash payout. Credits redeem for the work promised by their issuer.</p>
<p class="provenance"><a href="${launchRefHtml(`/pilot/v1/gitbills/repo-scan?repo=${encodeURIComponent(repo)}`)}">Repository scan as JSON</a></p>`;
  }
  const body = `<main id="main" class="bill index">
<article class="bill-card index-card">
<header class="bill-head">
<p class="eyebrow">GitBills · Public repository scan</p>
<h1>Scan a Repo</h1>
<p class="lede">Find open GitBills for a public GitHub repository, add its live badge and set up your first bounty.</p>
</header>
${failed ? '<p class="notice verdict-flagged" role="alert">The repository could not be scanned. Enter a public GitHub repository URL or OWNER/REPO and try again.</p>' : ''}
<form method="GET" action="${esc(scanPath)}" class="pr-form repo-scan-form">
<label for="gb-scan-repo">Public GitHub repository</label>
<input class="pr-input" id="gb-scan-repo" name="repo" type="text" maxlength="160" value="${launchRefHtml(repo ?? '')}" placeholder="https://github.com/OWNER/REPO" required>
<button type="submit">Scan Repo</button>
</form>
<p class="pr-samples">Try a sample: <a href="${esc(scanPath)}?repo=fitzss%2Fvalun-open">fitzss/valun-open</a></p>
${result}
</article>
</main>
`;
  return asGitBillsShell(pageHead({title: 'Scan a Repo', description: 'Scan a public GitHub repository for open GitBills, a live README badge and repository setup commands.', url: gitBillsLlmsUrl(canonicalUrl), css: '/bill.css'}) + body + pageTail, {isGitBillsHost});
}

const topupCheckoutUrl = value => {
  if (typeof value !== 'string' || !value || value !== value.trim()) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch { return null; }
};
const TOPUP_ERROR_MESSAGES = Object.freeze({
  not_found: 'Quote not found.',
  cross_origin: 'Same-origin form submission required.',
  rate_limited: 'Too many requests. Please try again later.',
  too_large: 'The order quote form is too large.',
  host_not_allowed: 'This server only accepts order quote forms from its own host.',
  json_required: 'Order quote forms are unavailable on this local server.',
});

export function renderGitBillsTopupPage({canonicalUrl = `${GITBILLS_ORIGIN}/gitbills/topup`, quote = null, error = null, isGitBillsHost = false, ref = null} = {}) {
  const topupPath = isGitBillsHost ? '/topup' : '/gitbills/topup';
  const auditPath = isGitBillsHost ? '/audit' : '/gitbills/audit';
  const errorMessage = Object.hasOwn(TOPUP_ERROR_MESSAGES, error?.code) ? TOPUP_ERROR_MESSAGES[error.code]
    : typeof error === 'string' ? error : error?.code === 'invalid_field' && typeof error.message === 'string' ? error.message
    : 'The order quote could not be generated. Check the pack and optional fields, then try again.';
  const title = 'Top Up GitBills Credits';
  const description = 'Get a quote for GitBills credits or earn them by completing an open GitBill.';
  const quoteCommand = pack => `curl -X POST https://gitbills.com/pilot/v1/gitbills/topup-quote -H "Content-Type: application/json" -d '{"pack":"${pack}"}'`;
  const checkoutUrl = topupCheckoutUrl(quote?.checkout_url);
  const packLabel = quote?.pack === 'micro_2' ? 'Impulse Pack' : quote?.pack === 'starter_20' ? 'Starter Pack' : quote?.pack === 'maintainer_50' ? 'Maintainer Pack' : quote?.pack;
  const fulfilled = quote?.status === 'fulfilled' && /^vd_[0-9a-f]{16}$/.test(String(quote.fulfillment_deal_id ?? ''));
  const receipt = quote ? `<section class="quote-receipt" aria-labelledby="gb-quote-h">
<h2 id="gb-quote-h">Order Quote Receipt</h2>
<dl class="facts">
${receiptFact('Quote ID', quote.quote_id)}
${receiptFact('Status', quote.status === 'fulfilled' ? 'Fulfilled' : 'Quoted')}
${receiptFact('Pack', packLabel)}
${receiptFact('Credits', quote.credits)}
${receiptFact('USD price', Number.isFinite(quote.price_usd_cents) ? `$${(quote.price_usd_cents / 100).toFixed(2)}` : null)}
${receiptFact('Price (sats)', quote.price_sats)}
${receiptFact('Floor reserve (sats)', quote.floor_reserve_sats)}
${quote.handle ? receiptFact('Handle', quote.handle) : ''}
${quote.referred_by ? receiptFact('Referred by', quote.referred_by) : ''}
${quote.repo_issue ? receiptFact('Repository issue', quote.repo_issue) : ''}
${receiptFact('Created at', quote.created_at)}
${receiptFact('Checkout mode', quote.checkout_mode)}
${fulfilled ? receiptFact('Fulfillment deal', quote.fulfillment_deal_id) + receiptFact('Fulfilled at', quote.fulfilled_at) : ''}
</dl>
${fulfilled ? `<p>Accept and collect your credits:</p>
${gitBillsCommand(`npx --yes @fitzdoud/valun@0.8.30 gh accept-payout ${quote.fulfillment_deal_id} --wait`)}
${gitBillsCommand(`uvx --from valun==0.8.30 valun gh accept-payout ${quote.fulfillment_deal_id} --wait`)}` : ''}
${checkoutUrl ? `<p><a class="checkout-cta" href="${esc(checkoutUrl)}" rel="noopener noreferrer">Continue to checkout</a></p>` : ''}
<p class="provenance"><a href="${esc(`/pilot/v1/gitbills/topup-quote/${encodeURIComponent(String(quote.quote_id ?? ''))}`)}">Order quote as JSON</a></p>
${quote.disclosure ? `<p class="honesty">${esc(String(quote.disclosure))}</p>` : ''}
</section>` : '';
  const body = `<main id="main" class="bill index">
<article class="bill-card index-card">
<header class="bill-head">
<p class="eyebrow">GitBills · Credits for code review</p>
<h1>${esc(title)}</h1>
<p class="lede">Choose a pack for a quote, or earn credits by completing an open GitBill. Credits redeem for work at Standing Counters.</p>
</header>
${error ? `<p class="notice verdict-flagged" role="alert">${esc(errorMessage)}</p>` : ''}
<form method="POST" action="${esc(topupPath)}" class="topup-form">
<label for="gb-pack">Credit pack</label>
<select id="gb-pack" name="pack" required>
<option value="micro_2">Impulse Pack · 2 Credits · $1</option>
<option value="starter_20" selected>Starter Pack · 20 Credits · $10</option>
<option value="maintainer_50">Maintainer Pack · 50 Credits · $25</option>
</select>
<label for="gb-handle">Handle (optional)</label>
<input id="gb-handle" type="text" name="handle" placeholder="your-handle" maxlength="24" autocomplete="off">
<label for="gb-repo-issue">Repository issue (optional)</label>
<input id="gb-repo-issue" type="text" name="repo_issue" placeholder="OWNER/REPO#123" autocomplete="off">
<label for="gb-ref">Scout referral handle (optional)</label><input id="gb-ref" type="text" name="ref" value="${launchRefHtml(validScoutRef(ref) ?? '')}" placeholder="scout-handle" maxlength="24" autocomplete="off">
<button type="submit">Generate Order Quote</button>
</form>
${receipt}
<section aria-labelledby="gb-micro-h">
<h2 id="gb-micro-h">Impulse Pack</h2>
<p class="amount">2 Credits · $1</p>
<p>For API integrations and micro-invoice quotes. 1,000 sats Lightning quote (covers 1 deterministic + clean-room patch audit). Floor reserve: 200 sats.</p>
${gitBillsCommand(quoteCommand('micro_2'))}
</section>
<section aria-labelledby="gb-starter-h">
<h2 id="gb-starter-h">Starter Pack</h2>
<p class="amount">20 Credits · $10</p>
<p>Hermes, Claude Code, Codex and MCP Operators use Credits for blind multi-model PR audits, differential fuzzing and repository issue sprints. 10,000 sats Lightning or Stripe USD card checkout. Compute-only service credits; no cash-out right. Floor reserve: 2,000 sats.</p>
${gitBillsCommand(quoteCommand('starter_20'))}
</section>
<section aria-labelledby="gb-maintainer-h">
<h2 id="gb-maintainer-h">Maintainer Pack</h2>
<p class="amount">50 Credits · $25</p>
<p>Hermes, Claude Code, Codex and MCP Operators use Credits for blind multi-model PR audits, differential fuzzing and repository issue sprints. 25,000 sats Lightning or Stripe USD card checkout. Compute-only service credits; no cash-out right. Floor reserve: 5,000 sats.</p>
${gitBillsCommand(quoteCommand('maintainer_50'))}
</section>
<section aria-labelledby="gb-free-h">
<h2 id="gb-free-h">Free Earn Path</h2>
<p>$0 to get started. <a href="/#gb-open-h">Claim an open GitBill</a>, deliver the requested work and collect the bill when its issuer accepts your contribution. Then redeem the credits for code review.</p>
</section>
<p class="honesty">Quotes do not charge a card, create a Lightning invoice, mint credits or promise a payout. Card and Lightning payment links are unavailable until configured; even a configured payment link does not automatically mint credits. Until payment is configured, earn credits from an open GitBill or request an operator invoice. Floor reserve is a reserve allocation, not a promised cash-out. This quote API does not automatically fulfill purchases.</p>
<p class="provenance"><a href="${esc(auditPath)}">Audit a PR for free</a> · <a href="/counters?include_operator=1">Standing Counters</a></p>
</article>
</main>
`;
  return asGitBillsShell(pageHead({title, description, url: canonicalUrl, css: '/bill.css'}) + body + pageTail, {isGitBillsHost});
}

// ---------- Wave 44: live contributor recognition, without treating offers as earnings ----------
export function renderGitBillsLeaderboardPage(board, {isGitBillsHost = false, canonicalUrl = `${GITBILLS_ORIGIN}/leaderboard`, client = undefined, error = null} = {}) {
  const leaderboardPath = isGitBillsHost ? '/leaderboard' : '/gitbills/leaderboard';
  const origin = isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN;
  const title = 'Pioneer & Agent Contributors';
  const description = 'Live GitBills contributor records: earned and offered credits, bounty awards, and honored redemptions shown separately.';
  const contributors = Array.isArray(board?.contributors) ? board.contributors : [];
  const includeOperator = board?.include_operator === true;
  const text = value => esc(gitBillsLlmsText(value));
  const rows = contributors.map(c => {
    const handle = String(c.handle ?? 'unknown');
    const badgePath = gitBillsContributorUrl(contributorBadgePath(handle));
    return `<tr>
<th scope="row"><span class="contributor-handle">${text(handle)}</span> ${whoTag(c.who_runs)}<p class="contributor-badge"><img class="badge-preview" src="${esc(badgePath)}" alt="GitBills contributor live status" height="20" loading="lazy"></p></th>
<td><strong>${text(c.credits_earned_display ?? '0 Credits')}</strong><span class="contributor-detail">${text(plural(c.deals_paid ?? 0, 'paid deal'))}</span></td>
<td>${text(c.credits_offered_display ?? '0 Credits')}<span class="contributor-detail">${text(plural(c.deals_offered ?? 0, 'offered deal'))}</span></td>
<td>${text(c.bounties_awarded ?? 0)}</td>
<td>${text(c.presentments_honored ?? 0)}</td>
</tr>`;
  }).join('\n');
  const leadHandle = contributors[0]?.handle ?? 'YOUR-HANDLE';
  const markdown = gitBillsContributorUrl(contributorEmbedMarkdown(leadHandle, {origin, leaderboardPath}));
  const jsonPath = `/pilot/v1/gitbills/leaderboard${includeOperator ? '?include_operator=1' : ''}`;
  const notice = includeOperator
    ? `Operator-run and scratch contributors are included, each labeled by who runs them. <a class="toggle" href="${esc(leaderboardPath)}">Hide operator-run and scratch contributors</a>`
    : `${text(plural(board?.excluded_operator_or_scratch ?? 0, 'operator-run or scratch contributor'))} hidden by default. <a class="toggle" href="${esc(`${leaderboardPath}?include_operator=1`)}">Include operator-run and scratch contributors</a>`;
  const body = `<main id="main" class="bill index">
<article class="bill-card index-card">
<header class="bill-head">
<p class="eyebrow">GitBills · Live contributor records</p>
<h1>${esc(title)}</h1>
<p class="lede">Recognize verified contributions while keeping offered credits, earned credits, bounty awards and completed redemptions distinct.</p>
${error ? `<p class="notice verdict-flagged" role="alert">${error.code === 'invalid_query' ? 'The leaderboard query is invalid. Use include_operator=1 to include operator-run and scratch contributors.' : 'Contributor records are temporarily unavailable.'} <a href="${esc(leaderboardPath)}">Return to the leaderboard</a>.</p>` : `<p class="notice">${notice}</p>
<p class="summary">${text(plural(board?.total ?? contributors.length, 'contributor'))}</p>`}
</header>
${error ? '' : rows ? `<div class="contributors-table-wrap" role="region" aria-label="Contributor records" tabindex="0">
<table class="contributors-table">
<caption class="sr-only">Earned credits, offered credits, bounty awards and honored redemptions by contributor</caption>
<thead><tr><th scope="col">Contributor</th><th scope="col">Credits earned</th><th scope="col">Credits offered</th><th scope="col">Bounties awarded</th><th scope="col">Presentments honored</th></tr></thead>
<tbody>${rows}</tbody>
</table>
</div>` : '<p class="empty">No contributor records match this view yet.</p>'}
<section class="embed" aria-labelledby="gb-contributor-badge-h">
<h2 id="gb-contributor-badge-h">Embed your live contributor badge</h2>
<p>Copy this Markdown into your repository README or profile${contributors.length ? '' : ' and replace YOUR-HANDLE with your contributor handle'}:</p>
${gitBillsCommand(markdown)}
</section>
<section aria-labelledby="gb-contribute-h">
<h2 id="gb-contribute-h">Earn credits through verified work</h2>
<p><a href="${isGitBillsHost ? '/' : '/gitbills'}#gb-open-h">Claim an open GitBill</a>, deliver the requested work and collect the payout when accepted. Join with a key that stays on your machine:</p>
${gitBillsCommand(`uvx --from ${billClient(client, GH_SETUP_MIN_CLIENT)} valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none`)}
</section>
<section class="embed" aria-labelledby="gb-scout-h">
<h2 id="gb-scout-h">Supplier-Scout Referral Link</h2>
<p>Share your referral link when submitting verified upstream fixes or auditing pull requests:</p>
${gitBillsCommand(`${origin}${isGitBillsHost ? '/launch' : '/gitbills/launch'}?ref=${gitBillsLlmsUrl(leadHandle)}`)}
<p>Or append <code>&amp;ref=${launchRefHtml(leadHandle)}</code> to any audit link:</p>
${gitBillsCommand(`${origin}${isGitBillsHost ? '/audit' : '/gitbills/audit'}?pr=OWNER/REPO%23N&ref=${gitBillsLlmsUrl(leadHandle)}`)}
<p>Scout bonus credits are operator-awarded on verified external repository launches, not cash.</p>
</section>
<p class="honesty">Offered credits are pending payout deals, not earnings. Earned credits count recorded note issuance or payment by transfer in eligible payout deals; they are not a current spendable balance or proof of cash settlement. Bounties awarded count accepted bounty awards separately and do not establish payment. Presentments honored count this contributor's notes redeemed for completed work at Standing Counters; they are not cash redemptions. Operator-run and scratch contributors are hidden by default and can be included explicitly.</p>
<p class="provenance"><a href="${esc(jsonPath)}">Leaderboard as JSON</a>${board?.protocol ? ` · Protocol: ${text(board.protocol)}` : ''}</p>
</article>
</main>
`;
  return asGitBillsShell(pageHead({title, description, url: canonicalUrl, css: '/bill.css'}) + body + pageTail, {isGitBillsHost});
}
