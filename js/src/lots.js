// Lot sales (fix inbox #217), the parts with no network access: a port of the Python lots.py's keys, messages, BOLT11
// check, signed price line and recovery from the deal list. A preview, off by default: the Client's lot methods need
// state.lot_sales = true, and the Valun server must offer lot sales too.
//
// A lot key is SHA-256("basis/lot-key/1" || profile secret || deal id || 0x00 || role) mod n: one of a participant's
// recipient keys besides its registered one, bound to one deal and one role (seller: the deal's payer; buyer: its
// payee) by bindingText signed with the registered key and with the lot key. Valun keeps the signed binding with the
// deal, so a client that lost its lot records finds its lots again in its deal list (recover), each binding checked
// against the key its own secret derives and its registered key. A profile that enrolls a new key derives other lot keys.
import {N, publicKey, sign, verifyHex, debtKey, noteMessage} from './basis.js';
import {bigIntToBytes, bytesToBigInt, bytesToHex, concatBytes, hexToBytes, utf8} from './bytes.js';
import {ValunError} from './errors.js';
import {sha256} from './sha256.js';

export const LOT_KEY_TAG = 'basis/lot-key/1';
export const ROLES = Object.freeze(['seller', 'buyer']);
export const QUOTE_TAG = 'valun-lot/1';
export const STATE_FLAG = 'lot_sales';
export const STATE_KEY = 'lots';
const PRICE_RE = /(?:^|\s)valun-lot\/1 price_sat=(\d{1,12})(?=\s|$|[.,;)])/;

const secretOf = s => (s instanceof Uint8Array ? s : hexToBytes(s));

/** The lot key's 32-byte secret for this profile's secret (bytes or hex), deal and role. */
export function lotSecret(secret, dealId, role) {
  if (!ROLES.includes(role)) throw new ValunError('bad_arguments', `a lot role is seller or buyer, not ${JSON.stringify(role)}`);
  const h = sha256(concatBytes(utf8(LOT_KEY_TAG), secretOf(secret), utf8(dealId), new Uint8Array([0]), utf8(role)));
  const k = bytesToBigInt(h) % N;
  if (k === 0n) throw new ValunError('lot_key_zero', 'this deal and role give no lot key');
  return bigIntToBytes(k, 32);
}

export const lotPubkey = (secret, dealId, role) => bytesToHex(publicKey(lotSecret(secret, dealId, role)));

export function lotSign(secret, dealId, role, message) {
  const s = lotSecret(secret, dealId, role);
  try { return bytesToHex(sign(message, s, publicKey(s))); } finally { s.fill(0); }
}

/** What the registered key and the lot key both sign (as UTF-8) to bind the lot key to the deal and the role. */
export const bindingText = (dealId, role, pubkey) => `valun/lot-key/1\n${dealId}\n${role}\n${pubkey}`;

const u64 = n => bigIntToBytes(BigInt(n), 8);

/** basis/held-transfer/1 (205 bytes): the held transfer fromKey -> toKey of `amount` of issuer's debt. */
export function heldConditionMessage({issuer, fromKey, toKey, amount, timestamp, fromBefore, toBefore, paymentHash, deadlineMs, nft, denomination = 'erg'}) {
  const A = hexToBytes(issuer);
  const m = concatBytes(utf8('basis/held-transfer/1'), debtKey(A, hexToBytes(fromKey), denomination), debtKey(A, hexToBytes(toKey), denomination),
    u64(amount), u64(timestamp), u64(fromBefore.total), u64(fromBefore.timestamp), u64(toBefore ? toBefore.total : 0), u64(toBefore ? toBefore.timestamp : 0),
    hexToBytes(paymentHash), u64(deadlineMs), hexToBytes(nft));
  if (m.length !== 205) throw new ValunError('bad_template', 'the held condition is not 205 bytes');
  return m;
}

/** basis/held-decision/1: the payer's release (or refusal) of a held transfer. */
export const decisionMessage = (holdId, nft, release = true) =>
  concatBytes(utf8('basis/held-decision/1'), hexToBytes(holdId), new Uint8Array([release ? 1 : 0]), hexToBytes(nft));

/**
 * The two note slots of a lot payment (<A>><Bs>:new and <A>><Ds>:new): a lot payment takes the held path from its
 * first signature and never signs an ordinary <A>><Bs>:prior acknowledgment.
 */
export function lotPaymentMessages({issuer, sellerKey, buyerKey, amount, timestamp, fromBefore, toBefore, nft, denomination = 'erg'}) {
  return {
    [`${issuer}>${sellerKey}:new`]: noteMessage(issuer, sellerKey, fromBefore.total - amount, timestamp, nft, denomination),
    [`${issuer}>${buyerKey}:new`]: noteMessage(issuer, buyerKey, (toBefore ? toBefore.total : 0) + amount, timestamp, nft, denomination),
  };
}

// ---- BOLT11, as far as a buyer checks one (the checksum, not the node's signature) ----
const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const HRP_RE = /^ln(bcrt|bc|tbs|tb|sb)(\d+)?([munp])?$/;
const MSAT_PER = {m: 100_000_000n, u: 100_000n, n: 100n};

function polymod(values) {
  const g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk = (chk ^ g[i]) >>> 0;
  }
  return chk;
}
function bytesOfWords(words) {
  let acc = 0, bits = 0;
  const out = [];
  for (const w of words) {
    acc = ((acc << 5) | w) & 0xffff; bits += 5;
    while (bits >= 8) { bits -= 8; out.push((acc >>> bits) & 0xff); }
  }
  return Uint8Array.from(out);
}
const intOfWords = words => words.reduce((n, w) => n * 32 + w, 0);

/** {network, amount_msat, amount_sat, timestamp, payment_hash, payee_node, expiry_s} of a BOLT11 invoice; bad_invoice. */
export function bolt11(invoice) {
  const s = typeof invoice === 'string' ? invoice.trim().toLowerCase() : '';
  const pos = s.lastIndexOf('1');
  if (!s.startsWith('ln') || pos < 4 || s.length - pos < 8 + 104 + 6) throw new ValunError('bad_invoice', 'not a BOLT11 invoice');
  const hrp = s.slice(0, pos), data = s.slice(pos + 1);
  if ([...data].some(ch => !B32.includes(ch))) throw new ValunError('bad_invoice', 'not a BOLT11 invoice (characters)');
  let words = [...data].map(ch => B32.indexOf(ch));
  const hrpx = [...[...hrp].map(c => c.charCodeAt(0) >> 5), 0, ...[...hrp].map(c => c.charCodeAt(0) & 31)];
  if (polymod([...hrpx, ...words]) !== 1) throw new ValunError('bad_invoice', 'the invoice checksum does not match');
  const m = HRP_RE.exec(hrp);
  if (!m) throw new ValunError('bad_invoice', `unknown invoice prefix ${JSON.stringify(hrp)}`);
  let msat = null;
  if (m[2]) {
    const n = BigInt(m[2]);
    if (m[3] === 'p') { if (n % 10n) throw new ValunError('bad_invoice', 'the invoice amount is not a whole millisatoshi'); msat = n / 10n; }
    else msat = n * (m[3] ? MSAT_PER[m[3]] : 100_000_000_000n);
  }
  words = words.slice(0, -6);
  const out = {network: m[1], amount_msat: msat === null ? null : Number(msat), amount_sat: msat !== null && msat % 1000n === 0n ? Number(msat / 1000n) : null,
    timestamp: intOfWords(words.slice(0, 7)), payment_hash: null, payee_node: null, expiry_s: 3600};
  for (let i = 7, end = words.length - 104; i + 3 <= end;) {
    const t = words[i], len = words[i + 1] * 32 + words[i + 2], d = words.slice(i + 3, i + 3 + len);
    i += 3 + len;
    if (t === 1 && len === 52) out.payment_hash = bytesToHex(bytesOfWords(d).subarray(0, 32));
    else if (t === 19 && len === 53) out.payee_node = bytesToHex(bytesOfWords(d).subarray(0, 33));
    else if (t === 6) out.expiry_s = intOfWords(d);
  }
  if (!out.payment_hash) throw new ValunError('bad_invoice', 'the invoice names no payment hash');
  return out;
}

// ---- terms ----
/** The agreed terms of a deal view (else its current offer's): the object that names the payer and the payee. */
export function termsOf(d) {
  if (d && typeof d === 'object' && !Array.isArray(d)) {
    if (d.payer && typeof d.payer === 'object' && d.payee && typeof d.payee === 'object' && 'price' in d) return d;
    for (const k of ['agreement', 'current', 'terms']) { const t = termsOf(d[k]); if (t) return t; }
  }
  return null;
}

/** The Lightning price a lot quote's signed terms carry (`valun-lot/1 price_sat=N`), or null. */
export function priceSatOf(terms) {
  for (const k of ['description', 'deliverable']) {
    const v = terms?.service?.[k] ?? terms?.[k];
    const m = typeof v === 'string' ? PRICE_RE.exec(v) : null;
    if (m) return Number(m[1]);
  }
  return null;
}

/**
 * null when binding b binds lot key `expectedPubkey` (or one of `expectedPubkeys`, when given: the keys this profile
 * derives) for the deal and role, signed by `registeredKey` (or one of `registeredKeys`) and by the bound key; otherwise why not.
 */
export function verifyBinding(b, {dealId, role, registeredKey, registeredKeys = null, expectedPubkey = null, expectedPubkeys = null}) {
  if (!b || typeof b !== 'object' || typeof b.pubkey !== 'string') return 'no binding';
  const expKeys = Array.isArray(expectedPubkeys) ? expectedPubkeys : (expectedPubkey !== null ? [expectedPubkey] : null);
  if (expKeys !== null && !expKeys.includes(b.pubkey)) return 'the bound key is not the one this profile derives for this deal and role';
  const text = bindingText(dealId, role, b.pubkey);
  if (b.text !== undefined && b.text !== null && b.text !== text) return 'the binding is not over the text this deal, role and key give';
  const regKeys = Array.isArray(registeredKeys) && registeredKeys.length ? registeredKeys : [registeredKey];
  if (!regKeys.some(rk => typeof rk === 'string' && verifyHex(b.signature, utf8(text), rk))) {
    return 'the binding is not signed by the registered key';
  }
  if (!verifyHex(b.lot_signature, utf8(text), b.pubkey)) return 'the binding is not signed by the lot key';
  return null;
}

/**
 * The lots of participant `participantId` found in its deal list (each deal view's lot section), as recover() in the
 * Python client: {found: {deal_id: record}, refused: [{deal_id, role, why}]}. lotPubkeyOf(dealId, role) (or
 * lotPubkeysOf(dealId, role) across rotated keys) derives this profile's lot keys; registeredKey / registeredKeys are
 * its registered keys.
 */
export function recover(deals, {participantId, registeredKey, registeredKeys = null, lotPubkeyOf, lotPubkeysOf = null}) {
  const found = {}, refused = [];
  for (const d of Array.isArray(deals) ? deals : []) {
    const lot = d?.lot, t = termsOf(d);
    if (!lot || typeof lot !== 'object' || !t) continue;
    const role = t.payer?.id === participantId ? 'seller' : t.payee?.id === participantId ? 'buyer' : null;
    const b = role ? lot.bindings?.[role] : null;
    if (!b) continue;
    const did = d.id ?? t.deal_id;
    const expectedPubkeys = typeof lotPubkeysOf === 'function' ? lotPubkeysOf(did, role) : [lotPubkeyOf(did, role)];
    const why = verifyBinding(b, {dealId: did, role, registeredKey, registeredKeys, expectedPubkeys});
    if (why) { refused.push({deal_id: did, role, why}); continue; }
    const h = lot.hold || {};
    found[did] = {role, lot_pubkey: b.pubkey, issuer_id: lot.issuer?.id ?? null, issuer_pubkey: lot.issuer?.pubkey ?? null,
      amount: t.price?.amount ?? null, price_sat: priceSatOf(t), counterparty: (role === 'seller' ? t.payee : t.payer)?.id ?? null,
      source: 'recovered from the deal list',
      ...Object.fromEntries(['transfer_id', 'hold_id', 'payment_hash', 'deadline_ms'].filter(k => h[k] !== undefined && h[k] !== null).map(k => [k, h[k]]))};
  }
  return {found, refused};
}
