// Wave 44: contributor activity derived from the existing pilot records. These reads never write state or imply
// that a note is cash: issued notes and completed transfers are earned Credits; work still under way is offered.
import {Pilot, PilotError} from './core.mjs';
import {whoRuns} from './loops.mjs';
import {creditsText, presentmentState} from './presentment.mjs';
import {contributorBadgePath} from './badges.mjs';

// agents.mjs AGENT_HANDLE_RE covers the older, narrower agent-page handles; contributor routes accept this range.
const HANDLE_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
const SCRATCH_HANDLE_RE = /^(?:rehearsal-|oneshot-dev-|gb-buyer-)/i;
const EARNED = new Set(['note_issued', 'paid_by_transfer']);
const OFFERED = new Set(['open', 'offered', 'proposed_awaiting_owner', 'agreed', 'accepted_awaiting_owner',
  'delivered', 'payment_due', 'issuing_note', 'paying_by_transfer']);
const LIST_LIMIT = 50;
const shownParticipant = p => p?.status === 'active' && !p.unlisted && !!p.pubkey;
const joinedAt = p => Date.parse(p.joined_at || p.created_at || 0) || 0;
const hasActivity = r => r.credits_earned_raw > 0 || r.credits_offered_raw > 0 || r.bounties_awarded > 0 || r.presentments_honored > 0;

export function parseLeaderboardQuery(searchParams) {
  const values = searchParams.getAll('include_operator');
  if ([...searchParams.keys()].some(k => k !== 'include_operator') || values.length > 1
      || (values.length === 1 && values[0] !== '0' && values[0] !== '1')) {
    throw new PilotError('invalid_query', 'leaderboard accepts only include_operator=0 or 1', 400);
  }
  return {includeOperator: values[0] === '1'};
}

function participantWhoRuns(pilot, p, now) {
  // The built-in directory adds statistics unused by whoRuns; keep custom view hooks intact.
  const record = pilot.directoryRecord === Pilot.prototype.directoryRecord && pilot.publicParticipant === Pilot.prototype.publicParticipant
    ? pilot.publicParticipant(p) : typeof pilot.directoryRecord === 'function' ? pilot.directoryRecord(p, now)
      : typeof pilot.publicParticipant === 'function' ? pilot.publicParticipant(p) : p;
  return whoRuns(record);
}

// Public deal views expose terms/current.terms, while the persisted pilot stores agreement and versions. Reading
// those raw forms too keeps production totals identical to the same deals represented by a public view.
const dealTerms = d => d.terms ?? d.current?.terms ?? d.agreement?.terms ?? d.versions?.at(-1)?.terms ?? {};

function contributorRows(pilot, participants = Object.values(pilot.s.participants || {})) {
  const s = pilot.s, now = pilot.now(), allParticipants = Object.values(s.participants || {});
  const counterIssuers = new Set(Object.keys(s.redemption_counters || {}));
  for (const p of allParticipants) if (p?.handle === 'pioneer-escrow') counterIssuers.add(p.id);
  for (const b of Object.values(s.bills || {})) if (b?.body?.issuer?.id) counterIssuers.add(b.body.issuer.id);

  const rows = new Map();
  for (const p of participants) {
    if (!shownParticipant(p)) continue;
    rows.set(p.id, {participant: p, entry: {
      handle: p.handle, who_runs: participantWhoRuns(pilot, p, now), bounties_awarded: 0, deals_paid: 0, deals_offered: 0,
      credits_earned_raw: 0, credits_earned_display: creditsText(0), credits_offered_raw: 0, credits_offered_display: creditsText(0),
      presentments_honored: 0, badge_path: contributorBadgePath(p.handle),
    }});
  }

  for (const d of Object.values(s.deals || {})) {
    if (!d) continue;
    const t = dealTerms(d), payee = d.payee ?? t.payee?.id, payer = d.payer ?? t.payer?.id;
    const row = rows.get(payee)?.entry;
    if (!row || (!counterIssuers.has(payer) && !counterIssuers.has(t.payment_issuer?.id))) continue;
    const amount = Number(t.price?.amount) || 0;
    if (EARNED.has(d.status)) {
      row.deals_paid += 1;
      row.credits_earned_raw += amount;
    } else if (OFFERED.has(d.status)) {
      row.deals_offered += 1;
      row.credits_offered_raw += amount;
    }
  }
  for (const b of Object.values(s.bills || {})) {
    const row = rows.get(b?.award?.claimant_id)?.entry;
    if (row) row.bounties_awarded += 1;
  }
  for (const pr of Object.values(s.presentments || {})) {
    const row = rows.get(pr?.body?.holder?.id)?.entry;
    if (row && presentmentState(pilot, pr, now).state === 'honored') row.presentments_honored += 1;
  }
  for (const {entry} of rows.values()) {
    entry.credits_earned_display = creditsText(entry.credits_earned_raw);
    entry.credits_offered_display = creditsText(entry.credits_offered_raw);
  }
  return [...rows.values()];
}

// A direct badge includes every active, listed participant with a key, including an operator or a participant who
// has not done work yet. Owner approval records are unrelated to whether this public activity can be displayed.
export function contributorSummary(pilot, handle) {
  if (typeof handle !== 'string') return null;
  const normalized = handle.toLowerCase();
  if (!HANDLE_RE.test(normalized)) return null;
  const p = Object.values(pilot.s.participants || {}).find(x => x?.handle === normalized);
  if (!shownParticipant(p)) return null;
  return contributorRows(pilot, [p])[0].entry;
}

export function buildLeaderboard(pilot, {includeOperator = false} = {}) {
  const active = contributorRows(pilot).filter(({entry}) => hasActivity(entry));
  const shown = includeOperator ? active : active.filter(({participant: p, entry}) =>
    entry.who_runs === 'other' && p.handle !== 'pioneer-escrow' && !SCRATCH_HANDLE_RE.test(p.handle));
  shown.sort((a, b) => b.entry.credits_earned_raw - a.entry.credits_earned_raw
    || b.entry.presentments_honored - a.entry.presentments_honored
    || b.entry.bounties_awarded - a.entry.bounties_awarded
    || b.entry.credits_offered_raw - a.entry.credits_offered_raw
    || joinedAt(a.participant) - joinedAt(b.participant)
    || (a.entry.handle < b.entry.handle ? -1 : a.entry.handle > b.entry.handle ? 1 : 0));
  return {protocol: 'gitbills-leaderboard/1', include_operator: includeOperator, total: shown.length,
    excluded_operator_or_scratch: active.length - shown.length, contributors: shown.slice(0, LIST_LIMIT).map(x => x.entry)};
}
