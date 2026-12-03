// Deterministic offline read model, with real Basis Schnorr signatures and public fixture keys.
// The synthetic 10k deliberately exceeds the unchanged 5k admission cap; no production limits are changed.
import {Pilot, DEFAULT_MANDATE, NETWORK, PROTOCOL} from '../../lib/pilot/core.mjs';
import {billHash, billStatements} from '../../lib/pilot/bills.mjs';
import {testKey, signMessage} from './verify-world.mjs';

export const SCALE = Object.freeze({bills: 10_000, repositories: 500, participants: 5_000, deals: 4_000});
export const T0 = Date.parse('2026-12-02T12:00:00Z'), DAY = 86_400_000;
const iso = n => new Date(n).toISOString();
const id = (prefix, n) => prefix + (n + 1).toString(16).padStart(prefix === 'vp_' ? 12 : 16, '0');
const party = p => ({id: p.id, pubkey: p.pubkey});

export function scaleWorld() {
  const clock = {now: T0};
  const store = {state: {version: 1, network: NETWORK, createdAt: iso(T0), participants: {}, deals: {}, approvals: {}, invites: {}},
    save() {}, audit() {}, appendEdgeLog() {}};
  const pilot = new Pilot({store, basis: {capabilities: async () => ({})}, now: () => clock.now, log() {}});
  const s = pilot.s;
  Object.assign(s, {bills: {}, redemption_counters: {}, redemption_counters_by_id: {}, presentments: {},
    presentment_void_pruned: {}, guarantees: {}, origin_lots: {}});
  const keys = [], people = [];
  for (let n = 0; n < SCALE.participants; n++) {
    const key = testKey('wave47-' + n); keys.push(key);
    const p = {id: id('vp_', n), handle: n === 4999 ? 'pioneer-escrow' : 'scale-' + String(n).padStart(4, '0'),
      display_name: 'Participant ' + n, operator: n % 43 === 0 ? 'Fitz lab' : 'outside maintainer', about: '', services: '',
      pubkey: key.pubkey, status: n >= 4900 && n % 3 === 0 ? 'revoked' : 'active', unlisted: n >= 4900 && n % 7 === 0,
      created_at: iso(T0 - DAY - (n % 23) * 1000), mandate: {...DEFAULT_MANDATE}, mandate_version: 1,
      past_pubkeys: [], last_seen_agent: iso(T0), enrollment: null};
    people.push(p); s.participants[p.id] = p;
    if (n % 97 === 0) pilot.houseIds.add(p.id);
    if (n % 89 === 0) pilot.operatorTestIds.add(p.id);
  }
  for (let n = 0; n < 500; n++) {
    const p = people[n], counterId = id('vctr_', n);
    const body = {protocol: 'valun-counter/1', network: NETWORK, counter_id: counterId, issuer: party(p),
      services: [{service: 'code-review', title: 'Code review', deliverable: 'Reproducible review', price: 1_000_000, unit: pilot.unit}],
      accepts_own_notes_at_par: true, response_sla_hours: 24, max_concurrent_presentments: 20,
      created_at: iso(T0 - DAY), expires_at: iso(n % 19 === 0 ? T0 - 1 : T0 + 30 * DAY)};
    s.redemption_counters[p.id] = counterId;
    s.redemption_counters_by_id[counterId] = {body, counter_hash: String(n).padStart(64, '0'), signature: '02' + 'a'.repeat(128),
      state: n % 37 === 0 ? 'withdrawn' : 'active', published_at: iso(T0 - DAY)};
    if (n % 11 === 0) s.presentment_void_pruned[p.id] = 2;
  }
  const statuses = ['note_issued', 'paid_by_transfer', 'offered', 'agreed', 'payment_due', 'withdrawn'];
  for (let n = 0; n < 2000; n++) {
    const issuer = people[n % 500], payee = people[500 + n], dealId = id('vd_', n), amount = 1_000_000 + n;
    const terms = {protocol: PROTOCOL, network: NETWORK, deal_id: dealId, version: 1, payer: party(issuer), payee: party(payee),
      service: {title: 'Payout', description: 'Synthetic work', deliverable: 'Review'}, price: {amount, unit: pilot.unit},
      offer_expires_at: iso(T0 + DAY), deliver_by: iso(T0 + 2 * DAY)};
    s.deals[dealId] = {id: dealId, payer: issuer.id, payee: payee.id, status: statuses[n % statuses.length],
      created_at: iso(T0 - DAY), history: [], versions: [{terms}], discharged_amount: n % 13 === 0 ? amount : 0};
    s.origin_lots[dealId] = {slices: [{holder_id: n % 3 === 0 ? people[2500 + n].id : payee.id, units: amount}],
      second_hand: n % 17 === 0, retired_by_setoff: n % 23 === 0 ? amount : 0};
    if (n % 2 === 0) {
      const gid = id('vg_', n);
      s.guarantees[gid] = {id: gid, backer: people[4500 + n % 500].id, state: n % 4 ? 'active' : 'offered',
        terms: {protocol: 'valun-guarantee/3', scope: 'current_holder_of_deal', origin_deal_id: dealId,
          cap: {amount}, offer_expires_at: iso(n % 8 === 0 ? T0 - 1 : T0 + DAY), expires_at: iso(T0 + DAY)}};
    }
  }
  for (let n = 0; n < 2000; n++) {
    const issuer = people[n % 500], holder = people[2500 + n], dealId = id('vd_', 2000 + n), prId = id('vpr_', n);
    const terms = {deal_id: dealId, version: 1, payer: party(holder), payee: party(issuer),
      price: {amount: 1_000_000, unit: pilot.unit}, settlement_mode: 'bilateral_discharge',
      supersedes_deal_id: id('vd_', n),
      ...(n % 4 === 0 ? {supersedes_deal_ids: [{origin_id: id('vd_', n), amount: 500_000},
        {origin_id: id('vd_', (n + 500) % 2000), amount: 500_000}]} : {}),
      offer_expires_at: iso(n % 9 === 0 ? T0 - 1 : T0 + DAY), deliver_by: iso(T0 + DAY)};
    s.deals[dealId] = {id: dealId, payer: holder.id, payee: issuer.id, status: 'agreed', history: [], versions: [{terms}],
      ...(n % 3 === 0 ? {discharge: {state: 'applied', discharged_amount: 1_000_000}} : {}),
      ...(n % 7 === 0 ? {delivery: {delivered_at: iso(T0 - 1000)}} : {})};
    s.presentments[prId] = {body: {presentment_id: prId, issuer: party(issuer), holder: party(holder), amount: 1_000_000},
      deal_id: dealId, state: n % 13 === 0 ? 'protested' : n % 17 === 0 ? 'void_by_holder' : 'open',
      opened_at: iso(T0 - DAY), sla_due_at: iso(n % 5 === 0 ? T0 - 5000 : T0 + DAY)};
  }
  for (let n = 0; n < 10000; n++) {
    // 250 records in one repo cross the legacy 200-row batch cap. The rest span 499 repositories.
    const repoNumber = n < 250 ? 0 : 1 + (n - 250) % 499, issuer = people[n % 500], billId = id('vb_', n);
    const body = {protocol: 'valun-bill/1', network: NETWORK, bill_id: billId, issuer: party(issuer),
      repo: 'acme/repo-' + String(repoNumber).padStart(3, '0'), issue_number: n + 1, title: 'Review change ' + n + ' <&>',
      deliverable: 'Merged pull request with tests', verify_hint: 'node --test', amount: 1_000_000 + n, unit: pilot.unit,
      counter_id: s.redemption_counters[issuer.id], redeemable_summary: 'Maintainer code review',
      created_at: iso(T0 - 1000 - (n % 100) * 1000), expires_at: iso(n % 7 === 0 ? T0 - 1 : T0 + DAY)};
    const hash = billHash(body), signature = signMessage(Buffer.from(billStatements.post(hash)), keys[n % 500]);
    s.bills[billId] = {body, bill_hash: hash, signature, posted_at: body.created_at,
      state: n < 2000 ? 'awarded' : n % 11 === 0 ? 'withdrawn' : 'open',
      ...(n >= 2000 && n % 11 === 0 ? {withdrawn_at: iso(T0 - 1)} : {}),
      ...(n < 2000 ? {award: {deal_id: id('vd_', n), claimant_id: people[500 + n].id, claimant_handle: people[500 + n].handle,
        merge_sha: 'a'.repeat(40), pr_url: 'https://github.com/' + body.repo + '/pull/' + (n + 1),
        guarantee_id: n % 2 === 0 ? id('vg_', n) : null, awarded_at: iso(T0), signature: '02' + 'b'.repeat(128)}} : {})};
  }
  pilot.save();
  return {pilot, clock, people};
}
