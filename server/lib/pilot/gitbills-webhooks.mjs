import {createHmac, timingSafeEqual} from 'node:crypto';
import {PilotError} from './core.mjs';

const MAX_BODY_BYTES = 65_536;
const MAX_EVENTS = 2_000;
const MAX_PAID_QUEUE = 500;
// Unlike $, this end check also refuses a final newline.
const ORDER_REF_RE = /^(?:vq|vl|vpq)_[0-9a-f]{16}(?![\s\S])/;

const invalid = message => { throw new PilotError('invalid_field', message, 400); };
const badSignature = () => { throw new PilotError('bad_signature', 'webhook signature did not verify', 401); };
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));

function bodyBytes(rawBodyBuffer) {
  if (!(rawBodyBuffer instanceof Uint8Array)) invalid('raw webhook body must be bytes');
  if (rawBodyBuffer.byteLength > MAX_BODY_BYTES) invalid(`raw webhook body exceeds ${MAX_BODY_BYTES} bytes`);
  return Buffer.from(rawBodyBuffer.buffer, rawBodyBuffer.byteOffset, rawBodyBuffer.byteLength);
}

function webhookSecret(secret) {
  if (typeof secret === 'string' && secret.length > 0) return secret;
  if (secret instanceof Uint8Array && secret.byteLength > 0)
    return Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength);
  return invalid('webhook secret must not be empty');
}

function signedJson(bytes) {
  let text;
  try { text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes); }
  catch { return invalid('webhook body must be valid UTF-8 JSON'); }
  let value;
  try { value = JSON.parse(text); }
  catch { return invalid('webhook body must be valid UTF-8 JSON'); }
  if (!plain(value)) invalid('webhook body must be a plain JSON object');
  return value;
}

function requiredId(value, field) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 512 || value !== value.trim())
    invalid(`${field} must be a non-empty identifier`);
  return value;
}

function orderReference(values, invalidMessage, disagreementMessage) {
  const references = values.filter(value => value != null), orderRef = references[0];
  if (typeof orderRef !== 'string' || !ORDER_REF_RE.test(orderRef)) invalid(invalidMessage);
  if (references.some(value => value !== orderRef)) invalid(disagreementMessage);
  return orderRef;
}

function orderKind(orderRef) {
  return orderRef.startsWith('vpq_') ? 'probe_request'
    : orderRef.startsWith('vq_') ? 'topup_quote' : 'launch_request';
}

function parseStripeSignature(sigHeader) {
  if (typeof sigHeader !== 'string' || sigHeader.length < 1 || sigHeader.length > 8192)
    invalid('malformed Stripe-Signature header');
  let timestampText;
  const candidates = [];
  for (const rawPart of sigHeader.split(',')) {
    const part = rawPart.trim(), separator = part.indexOf('=');
    if (separator < 1 || separator !== part.lastIndexOf('=')) invalid('malformed Stripe-Signature header');
    const key = part.slice(0, separator), value = part.slice(separator + 1);
    if (!/^[A-Za-z0-9_-]+$/.test(key) || value.length < 1) invalid('malformed Stripe-Signature header');
    if (key === 't') {
      if (timestampText !== undefined) invalid('malformed Stripe-Signature header');
      timestampText = value;
    } else if (key === 'v1') {
      if (!/^[0-9a-fA-F]+$/.test(value) || value.length % 2 !== 0)
        invalid('malformed Stripe-Signature header');
      candidates.push(Buffer.from(value, 'hex'));
    }
  }
  if (timestampText === undefined || !/^(?:0|[1-9][0-9]*)$/.test(timestampText) || candidates.length === 0)
    invalid('malformed Stripe-Signature header');
  const timestamp = Number(timestampText);
  if (!Number.isSafeInteger(timestamp) || !Number.isSafeInteger(timestamp * 1000))
    invalid('malformed Stripe-Signature header');
  return {timestamp, timestampText, candidates};
}

export function verifyStripeWebhook(rawBodyBuffer, sigHeader, secret, options = {}) {
  if (!plain(options)) invalid('Stripe verification options must be a plain object');
  const {nowMs = Date.now(), toleranceSeconds = 300} = options;
  const toleranceMs = toleranceSeconds * 1000;
  if (!Number.isFinite(nowMs) || !Number.isFinite(toleranceSeconds) || toleranceSeconds < 0
      || !Number.isFinite(toleranceMs))
    invalid('Stripe verification time options are invalid');
  const bytes = bodyBytes(rawBodyBuffer), key = webhookSecret(secret);
  const {timestamp, timestampText, candidates} = parseStripeSignature(sigHeader);
  if (Math.abs(nowMs - timestamp * 1000) > toleranceMs) badSignature();

  const expected = createHmac('sha256', key).update(`${timestampText}.`, 'utf8').update(bytes).digest();
  const matches = candidates.some(candidate => candidate.byteLength === expected.byteLength
    && timingSafeEqual(candidate, expected));
  if (!matches) badSignature();

  const event = signedJson(bytes);
  if (event.type !== 'checkout.session.completed' || !plain(event.data) || !plain(event.data.object))
    invalid('webhook is not a completed checkout session');
  const session = event.data.object;
  if (session.payment_status !== 'paid') invalid('checkout session is not paid');
  const eventId = requiredId(event.id, 'event id');
  const metadata = session.metadata;
  if (metadata !== undefined && metadata !== null && !plain(metadata)) invalid('checkout metadata must be a plain object');
  const orderRef = orderReference([session.client_reference_id, metadata?.order_ref, metadata?.gitbills_ref],
    'checkout order reference is invalid', 'checkout order references disagree');
  if (!Number.isSafeInteger(session.amount_total) || session.amount_total < 0)
    invalid('checkout amount_total must be an exact number of cents');
  if (session.currency !== 'usd') invalid('checkout currency must be usd');
  return {rail: 'stripe', event_id: eventId, order_ref: orderRef,
    ...(orderKind(orderRef) === 'probe_request' ? {order_kind: 'probe_request'} : {}),
    amount_total: session.amount_total, currency: session.currency};
}

export function verifyBtcpayWebhook(rawBodyBuffer, sigHeader, secret) {
  const bytes = bodyBytes(rawBodyBuffer), key = webhookSecret(secret);
  if (typeof sigHeader !== 'string' || sigHeader.length > 256)
    invalid('malformed BTCPay-Sig header');
  const match = /^sha256=([0-9a-fA-F]{64})$/.exec(sigHeader);
  if (!match) invalid('malformed BTCPay-Sig header');
  const supplied = Buffer.from(match[1], 'hex');
  const expected = createHmac('sha256', key).update(bytes).digest();
  if (supplied.byteLength !== expected.byteLength || !timingSafeEqual(supplied, expected)) badSignature();

  const event = signedJson(bytes);
  if (event.type !== 'InvoiceSettled') invalid('webhook is not a settled invoice');
  const deliveryId = requiredId(event.deliveryId, 'deliveryId');
  const invoiceId = requiredId(event.invoiceId, 'invoiceId');
  if (!plain(event.metadata)) invalid('invoice metadata must be a plain object');
  const orderRef = orderReference([event.orderId, event.metadata.order_ref, event.metadata.orderId],
    'invoice orderId is invalid', 'invoice order references disagree');
  const amountSats = event.metadata.amount_sats;
  if (!Number.isSafeInteger(amountSats) || amountSats < 1)
    invalid('invoice amount_sats must be an exact positive integer');
  return {rail: 'lightning', event_id: deliveryId, invoice_id: invoiceId,
    order_ref: orderRef,
    ...(orderKind(orderRef) === 'probe_request' ? {order_kind: 'probe_request'} : {}), amount_sats: amountSats};
}

function restore(state, key, had, previous) {
  if (had) state[key] = previous;
  else delete state[key];
}

function optionalArray(state, key) {
  const value = state[key];
  if (value === undefined) return [];
  if (!Array.isArray(value)) invalid(`${key} must be an array`);
  return value;
}

function normalizedPayment(paymentEvent) {
  if (!plain(paymentEvent)) invalid('payment event must be a plain object');
  const eventId = requiredId(paymentEvent.event_id, 'event_id');
  const orderRef = paymentEvent.order_ref;
  if (typeof orderRef !== 'string' || !ORDER_REF_RE.test(orderRef)) invalid('order_ref is invalid');
  const rail = paymentEvent.rail ?? paymentEvent.payment_rail;
  if (paymentEvent.rail !== undefined && paymentEvent.payment_rail !== undefined
      && paymentEvent.rail !== paymentEvent.payment_rail)
    invalid('payment rail fields disagree');
  if (rail === 'stripe') {
    const amountCents = paymentEvent.amount_cents ?? paymentEvent.amount_total;
    if (paymentEvent.amount_cents !== undefined && paymentEvent.amount_total !== undefined
        && paymentEvent.amount_cents !== paymentEvent.amount_total)
      invalid('Stripe amount fields disagree');
    if (!Number.isSafeInteger(amountCents) || amountCents < 0 || paymentEvent.currency !== 'usd')
      invalid('Stripe payment amount or currency is invalid');
    return {eventId, orderRef, rail, amountCents};
  }
  if (rail === 'lightning') {
    if (!Number.isSafeInteger(paymentEvent.amount_sats) || paymentEvent.amount_sats < 1)
      invalid('Lightning payment amount is invalid');
    const invoiceId = paymentEvent.invoice_id === undefined ? undefined
      : requiredId(paymentEvent.invoice_id, 'invoice_id');
    return {eventId, orderRef, rail, amountSats: paymentEvent.amount_sats, invoiceId};
  }
  return invalid('payment rail must be stripe or lightning');
}

export function recordVerifiedPayment(pilot, paymentEvent) {
  if (!pilot || !plain(pilot.s)) invalid('pilot state is invalid');
  const payment = normalizedPayment(paymentEvent), state = pilot.s;
  // Probe verification has no persisted request collection or fulfillment route yet.
  if (orderKind(payment.orderRef) === 'probe_request') throw new PilotError('not_found', 'not found', 404);
  const targetKey = payment.orderRef.startsWith('vq_') ? 'gitbills_quotes' : 'gitbills_launches';
  const targetIdKey = targetKey === 'gitbills_quotes' ? 'quote_id' : 'launch_id';
  const targets = Array.isArray(state[targetKey]) ? state[targetKey] : [];
  const targetIndex = targets.findIndex(item => plain(item) && item[targetIdKey] === payment.orderRef);
  if (targetIndex < 0) throw new PilotError('not_found', 'not found', 404);

  const previousEvents = optionalArray(state, 'gitbills_webhook_events');
  if (previousEvents.includes(payment.eventId)) return {duplicate: true, order: {...targets[targetIndex]}};

  const target = targets[targetIndex];
  if (payment.rail === 'stripe') {
    if (!Number.isSafeInteger(target.price_usd_cents) || target.price_usd_cents < 0)
      invalid('order price is invalid');
    if (payment.amountCents < target.price_usd_cents) invalid('underpaid_order');
  } else {
    if (!Number.isSafeInteger(target.price_sats) || target.price_sats < 1) invalid('order price is invalid');
    if (payment.amountSats < target.price_sats) invalid('underpaid_order');
  }

  const previousQueue = optionalArray(state, 'gitbills_paid_queue');
  const now = typeof pilot.now === 'function' ? pilot.now() : Date.now();
  if (!Number.isFinite(now)) invalid('pilot clock is invalid');
  let verifiedAt;
  try { verifiedAt = new Date(now).toISOString(); }
  catch { return invalid('pilot clock is invalid'); }
  const updated = {...target, payment_verified: true, payment_rail: payment.rail,
    payment_verified_at: verifiedAt};
  const queueEntry = {event_id: payment.eventId, order_ref: payment.orderRef,
    payment_verified: true, payment_rail: payment.rail, payment_verified_at: verifiedAt,
    ...(payment.rail === 'stripe'
      ? {amount_cents: payment.amountCents, currency: 'usd'}
      : {amount_sats: payment.amountSats, ...(payment.invoiceId === undefined ? {} : {invoice_id: payment.invoiceId})})};

  const hadTarget = Object.hasOwn(state, targetKey), previousTargets = state[targetKey];
  const hadEvents = Object.hasOwn(state, 'gitbills_webhook_events');
  const hadQueue = Object.hasOwn(state, 'gitbills_paid_queue');
  const nextTargets = [...targets];
  nextTargets[targetIndex] = updated;
  state[targetKey] = nextTargets;
  state.gitbills_webhook_events = [...previousEvents.slice(-(MAX_EVENTS - 1)), payment.eventId];
  state.gitbills_paid_queue = [...previousQueue.slice(-(MAX_PAID_QUEUE - 1)), queueEntry];
  try { pilot.save(); }
  catch (error) {
    restore(state, targetKey, hadTarget, previousTargets);
    restore(state, 'gitbills_webhook_events', hadEvents, previousEvents);
    restore(state, 'gitbills_paid_queue', hadQueue, previousQueue);
    throw error;
  }
  return {duplicate: false, order: {...updated}};
}
