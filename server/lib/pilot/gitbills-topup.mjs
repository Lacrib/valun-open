// Quotes reserve no funds and issue no Credits. Checkout fulfillment is a separate operator action.
import {randomBytes} from 'node:crypto';
import {PilotError} from './core.mjs';
import {parsePrRef} from './gitbills-audit.mjs';

export const QUOTE_ID_RE = /^vq_[0-9a-f]{16}$/;
export const DEAL_ID_RE = /^vd_[0-9a-f]{16}$/;
export function getTopupQuote(pilot, id) {
  const quote = typeof id === 'string' && QUOTE_ID_RE.test(id)
    ? pilot.s.gitbills_quotes?.find(quote => quote.quote_id === id) : null;
  if (!quote) throw new PilotError('not_found', 'not found', 404);
  return {...quote, status: quote.status ?? (quote.fulfillment_deal_id ? 'fulfilled' : 'quoted'),
    fulfillment_deal_id: quote.fulfillment_deal_id ?? null, fulfilled_at: quote.fulfilled_at ?? null};
}

export function fulfillTopupQuote(pilot, id, body) {
  const index = typeof id === 'string' && QUOTE_ID_RE.test(id)
    ? pilot.s.gitbills_quotes?.findIndex(quote => quote.quote_id === id) : -1;
  if (index == null || index < 0) throw new PilotError('not_found', 'not found', 404);
  if (!body || typeof body !== 'object' || Array.isArray(body)
      || ![Object.prototype, null].includes(Object.getPrototypeOf(body))
      || Object.keys(body).length !== 1 || !Object.hasOwn(body, 'deal_id')
      || typeof body.deal_id !== 'string' || !DEAL_ID_RE.test(body.deal_id))
    throw new PilotError('invalid_field', 'fulfill requires deal_id (vd_<16 hex>)', 400);
  if (!Object.hasOwn(pilot.s.deals || {}, body.deal_id)) throw new PilotError('not_found', 'deal not found', 404);
  const quote = pilot.s.gitbills_quotes[index];
  if (quote.fulfillment_deal_id) {
    if (quote.fulfillment_deal_id === body.deal_id) return getTopupQuote(pilot, id);
    throw new PilotError('already_paid', 'topup quote is already fulfilled by another deal', 409);
  }
  const updated = {...quote, status: 'fulfilled', fulfillment_deal_id: body.deal_id,
    fulfilled_at: new Date(pilot.now()).toISOString()};
  const previous = pilot.s.gitbills_quotes;
  pilot.s.gitbills_quotes = [...previous];
  pilot.s.gitbills_quotes[index] = updated;
  try { pilot.save(); } catch (error) { pilot.s.gitbills_quotes = previous; throw error; }
  return {...updated};
}

export function parseTopupFormBody(rawText) {
  const params = new URLSearchParams(rawText), seen = new Set(), body = {};
  for (const [key, value] of params) {
    if (seen.has(key) || !['pack', 'handle', 'repo_issue', 'ref'].includes(key))
      throw new PilotError('invalid_field', 'topup quote accepts only pack, handle, repo_issue, and ref', 400);
    seen.add(key);
    const trimmed = value.trim();
    if (key === 'pack' || trimmed) body[key] = trimmed;
  }
  return body;
}

export const GITBILLS_PACKS = Object.freeze({
  micro_2: Object.freeze({credits: 2, price_sats: 1000, price_usd_cents: 100, floor_reserve_sats: 200}),
  starter_20: Object.freeze({credits: 20, price_sats: 10_000, price_usd_cents: 1000, floor_reserve_sats: 2000}),
  maintainer_50: Object.freeze({credits: 50, price_sats: 25_000, price_usd_cents: 2500, floor_reserve_sats: 5000}),
});
const invalid = message => { throw new PilotError('invalid_field', message, 400); };
const checkoutUrl = (value, orderId) => {
  if (typeof value !== 'string' || !value || value !== value.trim()) return null;
  const expanded = orderId ? value.replace(/\{ORDER_ID\}|%7BORDER_ID%7D/gi, orderId) : value;
  try {
    const url = new URL(expanded);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch { return null; }
};

export function createTopupQuote(pilot, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)
      || Object.keys(body).some(key => !['pack', 'handle', 'repo_issue', 'ref'].includes(key)))
    invalid('topup quote accepts only pack, handle, repo_issue, and ref');
  if (typeof body.pack !== 'string' || !Object.hasOwn(GITBILLS_PACKS, body.pack))
    invalid('pack must be micro_2, starter_20, or maintainer_50');
  if (Object.hasOwn(body, 'handle') && (typeof body.handle !== 'string'
      || !/^[a-z][a-z0-9_-]{2,23}$/.test(body.handle) || body.handle !== body.handle.trim()))
    invalid('handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  let repoIssue = null;
  if (Object.hasOwn(body, 'repo_issue')) {
    if (typeof body.repo_issue !== 'string' || !/^[^/#]+\/[^/#]+#[1-9][0-9]*$/.test(body.repo_issue))
      invalid('repo_issue must be owner/repo#number');
    try {
      const ref = parsePrRef(body.repo_issue);
      repoIssue = `${ref.repo}#${ref.pull_number}`;
    } catch { invalid('repo_issue must be owner/repo#number, with number from 1 to 10000000'); }
  }
  if (Object.hasOwn(body, 'ref')) {
    if (typeof body.ref !== 'string' || !/^[a-z][a-z0-9_-]{2,23}$/.test(body.ref) || body.ref !== body.ref.trim())
      invalid('ref must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
    if (body.handle && body.ref === body.handle) invalid('ref cannot match your own handle');
  }
  const quoteId = `vq_${randomBytes(8).toString('hex')}`;
  const stripeKey = {micro_2: 'GITBILLS_STRIPE_MICRO_URL', starter_20: 'GITBILLS_STRIPE_STARTER_URL', maintainer_50: 'GITBILLS_STRIPE_MAINTAINER_URL'}[body.pack];
  const stripe = checkoutUrl(process.env[stripeKey], quoteId);
  const lightning = checkoutUrl(process.env.GITBILLS_LN_CHECKOUT_URL, quoteId);
  const quote = {
    quote_id: quoteId,
    status: 'quoted', fulfillment_deal_id: null, fulfilled_at: null,
    pack: body.pack, ...GITBILLS_PACKS[body.pack], sats_per_credit: 500, floor_reserve_sats_per_credit: 100,
    handle: body.handle ?? null, referred_by: body.ref ?? null, repo_issue: repoIssue,
    created_at: new Date(pilot.now()).toISOString(),
    checkout_url: stripe ?? lightning,
    checkout_mode: stripe ? 'stripe' : lightning ? 'lightning' : 'earn_or_operator_invoice',
    disclosure: 'A quote does not issue Credits. Payment links, when configured, do not automatically mint Credits; fulfillment requires operator confirmation. You can also earn Credits by claiming an open GitBill.',
  };
  const previous = pilot.s.gitbills_quotes;
  pilot.s.gitbills_quotes = [...(Array.isArray(previous) ? previous.slice(-499) : []), quote];
  try { pilot.save(); } catch (error) { pilot.s.gitbills_quotes = previous; throw error; }
  return quote;
}
