// Pure read-only helpers for GET /cases and its JSON representation.
// No route registration, network requests, state writes, or payment side effects.
export const CASES_PROTOCOL = 'gitbills-cases/1';
export const CASES_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const CASES_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': CASES_CSP,
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
});
export const ROI_DEFAULTS = Object.freeze({monthlyPrs: 40, slopRatioPct: 50,
  maintainerHourlyUsd: 120, reviewMinutesPerPr: 15, monthlyBounties: 1});

// Pack prices match gitbills-topup.mjs. Two Credits per planned bounty is a
// review-budget assumption, NOT a contributor reward or a service guarantee.
// No published capacity or checkout for Team Pro is asserted here.
export const ROI_TIERS = Object.freeze([
  {id: 'self_issued_0', label: 'Self-issued', price_usd_cents: 0, credits: null,
    modeled_bounties: 0, availability: 'self_issued'},
  {id: 'impulse_1', label: 'Impulse', price_usd_cents: 100, credits: 2,
    modeled_bounties: 1, availability: 'pack_quote'},
  {id: 'starter_10', label: 'Starter', price_usd_cents: 1000, credits: 20,
    modeled_bounties: 10, availability: 'pack_quote'},
  {id: 'maintainer_25', label: 'Maintainer', price_usd_cents: 2500, credits: 50,
    modeled_bounties: 25, availability: 'pack_quote'},
  {id: 'team_pro_99', label: 'Team Pro', price_usd_cents: 9900, credits: null,
    modeled_bounties: null, availability: 'illustrative_confirm_with_operator'},
].map(Object.freeze));
const FIELDS = Object.freeze({
  monthlyPrs: {max: 1_000_000, integer: true}, slopRatioPct: {max: 100},
  maintainerHourlyUsd: {max: 100_000}, reviewMinutesPerPr: {max: 1440},
  monthlyBounties: {max: 1_000_000, integer: true},
});
const QUERY_FIELDS = Object.freeze({prs: 'monthlyPrs', slop: 'slopRatioPct',
  rate: 'maintainerHourlyUsd', minutes: 'reviewMinutesPerPr', bounties: 'monthlyBounties'});
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
function invalid(code = 'invalid_field') {
  const error = new Error(code === 'invalid_query'
    ? 'Use unique prs, slop, rate, minutes and bounties fields with numbers in the stated ranges.'
    : 'Invalid case study or calculator input.');
  error.code = code; error.status = 400;
  throw error;
}

// Parse base-10 hundredths without floating-point multiplication. Bounds keep
// public integers safe; BigInt preserves exact products before rounding.
function hundredths(value, {max, integer}) {
  if (!['number', 'string'].includes(typeof value)) invalid();
  if (typeof value === 'number' && (!Number.isFinite(value) || Object.is(value, -0))) invalid();
  const raw = String(value);
  if (raw.length > 20 || raw !== raw.trim() || !(integer ? /^(?:0|[1-9][0-9]*)$/ : /^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,2})?$/).test(raw)) invalid();
  const [whole, fraction = ''] = raw.split('.');
  const scaled = BigInt(whole) * 100n + BigInt(fraction.padEnd(2, '0'));
  if (scaled > BigInt(max) * 100n) invalid();
  return scaled;
}
const ceilDiv = (n, d) => (n + d - 1n) / d;
const roundCents = (n, d) => Number((n + d / 2n) / d);
const SAVINGS_DENOMINATOR = 60_000_000n;
function breakEven(cost, {rate, minutes, ratio, monthlyNumerator}) {
  const fee = BigInt(cost);
  const threshold = denominator => fee === 0n ? 0 : denominator === 0n ? null
    : Number(ceilDiv(fee * SAVINGS_DENOMINATOR, denominator));
  return {
    // Displayed time rounds UP to the next hundredth of a minute.
    review_minutes: fee === 0n ? 0 : rate === 0n ? null : Number(ceilDiv(fee * 6000n, rate)) / 100,
    low_quality_prs: threshold(minutes * rate * 10_000n),
    monthly_prs: threshold(ratio * minutes * rate),
    months_at_modeled_volume: threshold(monthlyNumerator),
    covered_by_modeled_month: monthlyNumerator >= fee * SAVINGS_DENOMINATOR,
  };
}

/** Exact cents, rounded half up ONCE after aggregating the modeled month.
 * monthlyBounties is a count, not USD spend. Valued time is not cash income.
 */
export function computeMaintainerRoi(input = {}) {
  if (!plain(input) || Reflect.ownKeys(input).some(key => !Object.hasOwn(FIELDS, key))) invalid();
  const scaled = {}, inputs = {};
  for (const [key, bounds] of Object.entries(FIELDS)) {
    scaled[key] = hundredths(input[key] === undefined ? ROI_DEFAULTS[key] : input[key], bounds);
    inputs[key] = Number(scaled[key]) / 100;
  }
  const prs = scaled.monthlyPrs / 100n, ratio = scaled.slopRatioPct,
    minutes = scaled.reviewMinutesPerPr, rate = scaled.maintainerHourlyUsd;
  const timeNumerator = prs * ratio * minutes, monthlyNumerator = timeNumerator * rate;
  const savings = roundCents(monthlyNumerator, SAVINGS_DENOMINATOR), count = inputs.monthlyBounties;
  const recommended = ROI_TIERS[count === 0 ? 0 : count === 1 ? 1 : count <= 10 ? 2 : count <= 25 ? 3 : 4];
  const tiers = ROI_TIERS.map(tier => ({...tier, net_savings_cents: savings - tier.price_usd_cents,
    break_even: breakEven(tier.price_usd_cents, {rate, minutes, ratio, monthlyNumerator})}));
  const chosen = tiers.find(tier => tier.id === recommended.id);
  return {
    inputs, triage_savings_cents: savings, triage_minutes: Number(timeNumerator) / 1_000_000,
    low_quality_prs: Number(prs * ratio) / 10_000,
    recommended_tier: chosen.id, tier_price_cents: chosen.price_usd_cents,
    net_savings_cents: chosen.net_savings_cents, break_even: {...chosen.break_even}, tiers,
    assumptions: [
      'Scenario estimate, not measured customer savings or a promise of results.',
      'Potential triage savings assume every minute spent reviewing the selected low-quality PR share can be avoided. Actual savings may be lower or zero.',
      'Savings = monthly PRs × low-quality share × review minutes per PR × hourly USD rate ÷ 60. The full monthly total rounds half up once to integer cents.',
      'The hourly rate values maintainer time; saved time is not cash received. Fractional expected PRs are allowed in the estimate.',
      'Monthly bounties counts planned bounties. Each is modeled with a two-Credit review budget, separate from any contributor reward.',
      'The recommendation uses one pack: zero bounties selects self-issued; 1 selects Impulse; 2–10 Starter; 11–25 Maintainer; above 25 an illustrative Team Pro budget. It does not optimize repeated pack purchases.',
      'Pack costs model one purchase in the month, not a subscription. Availability and service capacity require confirmation. The $99 Team Pro budget has no verified capacity or checkout here.',
      'Net savings subtract only the selected review budget. Contributor rewards, setup, false positives, ongoing review, taxes and other operating costs are excluded.',
      'Break-even counts round upward using unrounded value. A zero denominator has no finite break-even; a free tier needs zero savings. Months assume the same scenario repeats and recover one purchase cost.',
      'Self-issued work has no platform purchase price here, but still uses the issuer’s time and capacity. Credits promise issuer work and are not a cash payout.',
    ],
  };
}

/** GET parameters are small and closed; raw input is never echoed. */
export function parseRoiQuery(query = '') {
  if (!(typeof query === 'string' || query instanceof URLSearchParams)) invalid('invalid_query');
  if (typeof query === 'string' && (query.length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query))) invalid('invalid_query');
  const params = new URLSearchParams(query), input = {}, seen = new Set();
  for (const [key, value] of params) {
    if (!Object.hasOwn(QUERY_FIELDS, key) || seen.has(key)) invalid('invalid_query');
    seen.add(key); input[QUERY_FIELDS[key]] = value;
  }
  try { return computeMaintainerRoi(input).inputs; }
  catch (error) { if (error.code === 'invalid_field') invalid('invalid_query'); throw error; }
}
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/gi;
/** Sanitize before limiting by code points so emoji are never split. */
export function safeCasesText(value) {
  if (typeof value !== 'string') invalid();
  const clean = value.normalize('NFKC').replace(HIDDEN, '')
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, '[redacted]')
    .replace(/AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}/gi, '[redacted]')
    .replace(FORBIDDEN, '[omitted]');
  return Array.from(clean).slice(0, 1000).join('');
}
const esc = value => String(value).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const text = value => esc(safeCasesText(value));
function origin(value, fallback, bareHost = false) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || new RegExp(FORBIDDEN.source, 'i').test(value)) invalid();
  const raw = bareHost && !value.includes('://') ? `https://${value}` : value;
  if (!/^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?\/?$/.test(raw)) invalid();
  let url;
  try { url = new URL(raw); } catch { invalid(); }
  if (url.username || url.password || !url.hostname.split('.').every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) invalid();
  return url.origin;
}

const EVIDENCE_STATES = Object.freeze([
  {id: 'offered', label: 'Offered', record: 'deal',
    meaning: 'A proposed reward or payout deal. Acceptance and payment are not established.',
    required_evidence: 'An offer or pending deal naming the contributor, work and terms.'},
  {id: 'awarded', label: 'Awarded', record: 'bill',
    meaning: 'An accepted bounty award. An award alone does not establish note issuance or redemption.',
    required_evidence: 'A bill award linking the contributor and accepted work to its payout deal.'},
  {id: 'paid_in_note', label: 'Paid in a note', record: 'deal',
    meaning: 'Recorded issuance of a signed note for the contributor. This is a claim on issuer work, not cash received.',
    required_evidence: 'A matching payout deal with note issuance evidence, recipient and amount.'},
  {id: 'redeemed_at_counter', label: 'Redeemed at a counter', record: 'presentment',
    meaning: 'A note was redeemed for completed issuer work at a Standing Counter. This is not a cash redemption.',
    required_evidence: 'An honored presentment linked to the note, holder and completed counter work.'},
].map(Object.freeze));
const RECORDS = Object.freeze({deal: {prefix: 'vd_', path: 'deals'},
  bill: {prefix: 'vb_', path: 'bills'}, presentment: {prefix: 'vpr_', path: 'presentments'}});
const STUDY_KEYS = ['id', 'contributor', 'repo', 'pull_number', 'state', 'record_id', 'observed_at', 'who_runs', 'summary'];

// Curated reports never silently become independent verification. Fixed record
// paths prevent an arbitrary URL from masquerading as a service evidence record.
function studyRecord(study, pilotOrigin) {
  if (!plain(study) || Reflect.ownKeys(study).some(key => !STUDY_KEYS.includes(key))) invalid();
  for (const key of STUDY_KEYS.filter(key => !['summary', 'pull_number'].includes(key))) {
    if (typeof study[key] !== 'string' || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(study[key])) invalid();
  }
  const state = EVIDENCE_STATES.find(item => item.id === study.state);
  if (!state || typeof study.id !== 'string' || !/^[a-z][a-z0-9_-]{1,63}$/.test(study.id)
      || typeof study.contributor !== 'string' || !/^[a-z0-9][a-z0-9_-]{1,31}$/.test(study.contributor)
      || typeof study.repo !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/.test(study.repo)
      || !Number.isSafeInteger(study.pull_number) || study.pull_number < 1 || study.pull_number > 10_000_000
      || !['other', 'operator', 'team', 'unknown'].includes(study.who_runs)) invalid();
  const kind = RECORDS[state.record];
  if (typeof study.record_id !== 'string' || !new RegExp(`^${kind.prefix}[0-9a-f]{16}$`).test(study.record_id)
      || typeof study.observed_at !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(study.observed_at)
      || !Number.isFinite(Date.parse(study.observed_at)) || new Date(study.observed_at).toISOString() !== study.observed_at) invalid();
  for (const value of [study.id, study.contributor, study.repo])
    if (new RegExp(FORBIDDEN.source, 'i').test(value)) invalid();
  const summary = study.summary === undefined ? state.meaning : safeCasesText(study.summary);
  return {id: study.id, contributor: study.contributor, repo: study.repo, pull_number: study.pull_number,
    state: state.id, state_label: state.label, summary, who_runs: study.who_runs,
    observed_at: study.observed_at, record_id: study.record_id,
    evidence_status: 'source_linked_not_independently_verified', evidence_requirement: state.required_evidence,
    evidence_access: state.record === 'deal' ? 'participant_authorization_required' : 'public_record',
    access_disclosure: state.record === 'deal'
      ? 'Deal details require participant authorization. The public contribution alone does not prove the reported payout state.'
      : 'Inspect the public record and its linked work; availability and contents are not checked here.',
    evidence_url: `${pilotOrigin}/pilot/v1/${kind.path}/${study.record_id}`,
    contribution_url: `https://github.com/${study.repo}/pull/${study.pull_number}`,
    contributor_url: `${pilotOrigin}/agent/${study.contributor}`};
}

/** No fabricated testimonials: absent curated evidence, case_studies is empty.
 * Optional studies supply a contributor, PR, typed record ID, observation time,
 * operator provenance and one of the four distinct reported states.
 */
export function buildCaseStudiesCatalog({pilotOrigin, gitbillsHost, studies = []} = {}) {
  const pilot = origin(pilotOrigin, 'https://valun.tech');
  const host = origin(gitbillsHost, 'https://gitbills.com', true);
  if (!Array.isArray(studies) || studies.length > 50) invalid();
  const caseStudies = Array.from(studies, study => studyRecord(study, pilot));
  if (new Set(caseStudies.map(study => study.id)).size !== caseStudies.length) invalid();
  return {protocol: CASES_PROTOCOL, title: 'GitBills Case Studies',
    canonical_url: `${host}/cases`, pilot_origin: pilot,
    evidence_policy: 'Offers, awards, note payments and counter redemptions are separate evidence states. Source links are provided for inspection; this module does not fetch or independently verify their contents. No state proves a cash payout or independent customer adoption.',
    catalog_status: caseStudies.length ? 'curated_reports' : 'awaiting_verified_case_records',
    case_studies: caseStudies, evidence_states: EVIDENCE_STATES.map(({record, ...state}) => ({...state})),
    verification_sources: [
      {label: 'Contributor records', url: `${host}/leaderboard`},
      {label: 'Contributor records as JSON', url: `${pilot}/pilot/v1/gitbills/leaderboard`},
      {label: 'Bounty records including operator activity', url: `${pilot}/bills?include_operator=1`},
      {label: 'Counter records including operator activity', url: `${pilot}/counters?include_operator=1`},
    ],
  };
}
export function buildCasesAndRoiPayload({query = '', pilotOrigin, gitbillsHost, studies} = {}) {
  return {protocol: CASES_PROTOCOL, catalog: buildCaseStudiesCatalog({pilotOrigin, gitbillsHost, studies}),
    roi: computeMaintainerRoi(parseRoiQuery(query))};
}
// This is a JSON response, never an inline script.
export function serializeCasesAndRoi(options = {}) {
  return JSON.stringify(buildCasesAndRoiPayload(options)).replace(/[<>&\u2028\u2029]/g,
    c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}
const money = cents => `${cents < 0 ? '-' : ''}$${Math.floor(Math.abs(cents) / 100)}.${String(Math.abs(cents) % 100).padStart(2, '0')}`;
const shownThreshold = value => value === null ? 'No finite break-even' : String(value);
function page(payload) {
  const {roi, catalog} = payload;
  const query = new URLSearchParams(Object.entries(QUERY_FIELDS).map(([key, field]) => [key, String(roi.inputs[field])]));
  const jsonPath = `/pilot/v1/gitbills/cases?${query}`;
  const input = (name, label, step) => {
    const field = QUERY_FIELDS[name];
    return `<p><label for="roi-${name}">${label}</label> <input id="roi-${name}" name="${name}" type="number" min="0" max="${FIELDS[field].max}" step="${step}" value="${roi.inputs[field]}" required></p>`;
  };
  const rows = roi.tiers.map(tier => `<tr><th scope="row">${text(tier.label)}${tier.id === roi.recommended_tier ? ' (recommended budget)' : ''}</th><td>${money(tier.price_usd_cents)}</td><td>${money(tier.net_savings_cents)}</td><td>${shownThreshold(tier.break_even.review_minutes)}</td><td>${shownThreshold(tier.break_even.monthly_prs)}</td></tr>`).join('\n');
  const cases = catalog.case_studies.map(study => `<article class="index-item">
<h3>${text(study.contributor)}: ${text(study.state_label)}</h3><p>${text(study.summary)}</p>
<p>Reported state: <code>${text(study.state)}</code>. Who runs it: ${text(study.who_runs)}. Reported observation: <time datetime="${esc(study.observed_at)}">${text(study.observed_at)}</time>.</p>
<p>Curated report; not independently verified here. ${text(study.evidence_requirement)} ${text(study.access_disclosure)}</p>
<p><a href="${esc(study.contribution_url)}" rel="noopener noreferrer">Contribution</a> · <a href="${esc(study.evidence_url)}" rel="noopener noreferrer">Inspect the evidence record</a> · <a href="${esc(study.contributor_url)}" rel="noopener noreferrer">Contributor</a></p></article>`).join('\n');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(CASES_CSP)}"><meta name="referrer" content="no-referrer">
<title>GitBills Case Studies &amp; Maintainer ROI Calculator</title>
<link rel="canonical" href="${esc(catalog.canonical_url)}">
<link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css">
</head><body><a href="#main">Skip to content</a>
<header><nav aria-label="Main"><a href="/">GitBills</a> · <a href="/launch">Post a GitBill</a> · <a href="/leaderboard">Contributors</a></nav></header>
<main id="main" class="bill index"><article class="bill-card index-card">
<h1>GitBills Case Studies &amp; Maintainer ROI Calculator</h1>
<section aria-labelledby="roi-heading"><h2 id="roi-heading">Estimate monthly triage savings</h2>
<p>Value the time spent triaging low-quality pull requests. This is a scenario estimate, not measured savings.</p>
<form method="GET" action="/cases">
${input('prs', 'Monthly pull requests', '1')}
${input('slop', 'Low-quality PR share (%)', '0.01')}
${input('rate', 'Maintainer hourly value (USD)', '0.01')}
${input('minutes', 'Review minutes per PR', '0.01')}
${input('bounties', 'Planned monthly bounties (count)', '1')}
<button type="submit">Calculate ROI</button></form>
<p><a href="/cases?prs=40&amp;rate=120">Try 40 PRs at $120 per hour</a></p>
<dl><dt>Potential monthly triage savings</dt><dd>${money(roi.triage_savings_cents)}</dd>
<dt>Potential review time saved</dt><dd>${roi.triage_minutes} minutes</dd>
<dt>Recommended review budget</dt><dd>${text(roi.tiers.find(tier => tier.id === roi.recommended_tier).label)}: ${money(roi.tier_price_cents)}</dd>
<dt>Net modeled savings after this budget</dt><dd>${money(roi.net_savings_cents)}</dd>
<dt>Low-quality PRs needed to recover the budget</dt><dd>${shownThreshold(roi.break_even.low_quality_prs)}</dd>
<dt>Months to recover one purchase at this volume</dt><dd>${shownThreshold(roi.break_even.months_at_modeled_volume)}</dd>
<dt>Does the unrounded monthly estimate cover this budget?</dt><dd>${roi.break_even.covered_by_modeled_month ? 'Yes' : 'No'}</dd></dl>
<table><caption>Review budgets and break-even under your assumptions</caption>
<thead><tr><th scope="col">Tier</th><th scope="col">Budget</th><th scope="col">Net savings</th><th scope="col">Review minutes to recover cost</th><th scope="col">Monthly PRs to recover cost</th></tr></thead><tbody>${rows}</tbody></table>
<h3>Assumptions and limits</h3><ul>${roi.assumptions.map(item => `<li>${text(item)}</li>`).join('')}</ul></section>
<section aria-labelledby="cases-heading"><h2 id="cases-heading">Contributor case studies and evidence</h2>
<p>${text(catalog.evidence_policy)}</p>
${cases || '<p>No verified contributor case records are bundled with this catalog. Inspect the public records below; no contributor earnings, redemptions or measured ROI are claimed here.</p>'}
<h3>What each reported state means</h3><dl>${catalog.evidence_states.map(state => `<dt>${text(state.label)} (<code>${text(state.id)}</code>)</dt><dd>${text(state.meaning)} Evidence needed: ${text(state.required_evidence)}</dd>`).join('')}</dl>
<ul>${catalog.verification_sources.map(source => `<li><a href="${esc(source.url)}" rel="noopener noreferrer">${text(source.label)}</a></li>`).join('')}</ul>
</section><p><a href="${esc(jsonPath)}">Cases and ROI as JSON</a> · ${CASES_PROTOCOL}</p>
</article></main><footer><p>GitBills · Inspect the record behind every claim.</p></footer></body></html>`;
}
export function renderCasesAndRoiPage(options = {}) {
  return page(buildCasesAndRoiPayload(options));
}

/** Adapter for GET /cases or GET /pilot/v1/gitbills/cases.
 * Set the HTTP headers: frame-ancestors is not enforced by a CSP meta alone.
 */
export function createCasesAndRoiResponse({format = 'html', ...options} = {}) {
  const json = format === 'json';
  const headers = {...CASES_HEADERS, 'Content-Type': json ? 'application/json; charset=utf-8' : CASES_HEADERS['Content-Type']};
  try {
    if (!['html', 'json'].includes(format)) invalid('invalid_query');
    return {status: 200, headers, body: json ? serializeCasesAndRoi(options) : renderCasesAndRoiPage(options)};
  } catch (error) {
    if (error.status !== 400) throw error;
    return {status: 400, headers, body: json
      ? JSON.stringify({protocol: CASES_PROTOCOL, error: {code: error.code, message: error.message}})
      : '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invalid calculator input</title></head><body><main><h1>Invalid calculator input</h1><p>Use numbers in the stated ranges and unique query fields.</p><a href="/cases">Return to the calculator</a></main></body></html>'};
  }
}
