import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';

process.env.PILOT_NETWORK = 'valun-testnet-1';
const {PilotError} = await import('../lib/pilot/core.mjs');
const {verifyStripeWebhook, verifyBtcpayWebhook, recordVerifiedPayment}
  = await import('../lib/pilot/gitbills-webhooks.mjs');

const T0 = Date.parse('2026-12-02T20:00:00.000Z');
const TS = Math.floor(T0 / 1000);
const SECRET = 'wave46-secret';
const QUOTE = 'vq_0123456789abcdef';
const LAUNCH = 'vl_fedcba9876543210';
const UNKNOWN_QUOTE = 'vq_aaaaaaaaaaaaaaaa';
const UNKNOWN_LAUNCH = 'vl_bbbbbbbbbbbbbbbb';
const code = (expected, status, message) => error => error instanceof PilotError
  && error.code === expected && error.status === status && (message === undefined || error.message === message);

const stripeEvent = (overrides = {}) => ({
  id: 'evt_wave46_1',
  type: 'checkout.session.completed',
  data: {object: {
    payment_status: 'paid',
    client_reference_id: QUOTE,
    metadata: {},
    amount_total: 100,
    currency: 'usd',
  }},
  ...overrides,
});
const stripeBody = event => Buffer.from(JSON.stringify(event));
const stripeDigest = (body, timestamp = TS, secret = SECRET) => createHmac('sha256', secret)
  .update(`${timestamp}.`, 'utf8').update(body).digest('hex');
const stripeHeader = (body, timestamp = TS, secret = SECRET) => `t=${timestamp},v1=${stripeDigest(body, timestamp, secret)}`;

const btcpayEvent = (overrides = {}) => ({
  deliveryId: 'delivery-wave46-1',
  type: 'InvoiceSettled',
  invoiceId: 'invoice-wave46-1',
  metadata: {orderId: LAUNCH, amount_sats: 1000},
  ...overrides,
});
const btcpayBody = event => Buffer.from(JSON.stringify(event));
const btcpayHeader = (body, secret = SECRET) => `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;

function paymentWorld() {
  const saves = {count: 0};
  const pilot = {
    s: {
      gitbills_quotes: [{quote_id: QUOTE, pack: 'micro_2', price_usd_cents: 100, price_sats: 1000}],
      gitbills_launches: [{launch_id: LAUNCH, pack: 'micro_2', price_usd_cents: 100, price_sats: 1000}],
    },
    now: () => T0,
    save() { saves.count++; },
  };
  return {pilot, saves};
}

test('Wave 46 Stripe: exact signed bodies, reference fallback, and rotating v1 signatures verify', () => {
  const directBody = stripeBody(stripeEvent());
  assert.deepEqual(verifyStripeWebhook(directBody, stripeHeader(directBody), SECRET, {nowMs: T0}), {
    rail: 'stripe', event_id: 'evt_wave46_1', order_ref: QUOTE, amount_total: 100, currency: 'usd',
  });

  const fallback = stripeEvent({id: 'evt_wave46_2', data: {object: {
    payment_status: 'paid', client_reference_id: null, metadata: {gitbills_ref: LAUNCH}, amount_total: 125, currency: 'usd',
  }}});
  const fallbackBody = Buffer.from(JSON.stringify(fallback, null, 2));
  const valid = stripeDigest(fallbackBody);
  const rotated = `v0=${'1'.repeat(64)},v1=deadbeef,t=${TS},other=value,v1=${valid}`;
  assert.deepEqual(verifyStripeWebhook(fallbackBody, rotated, SECRET, {nowMs: T0}), {
    rail: 'stripe', event_id: 'evt_wave46_2', order_ref: LAUNCH, amount_total: 125, currency: 'usd',
  });
  assert.equal(verifyStripeWebhook(fallbackBody, `v1=${valid},t=${TS},v1=${'3'.repeat(64)}`, SECRET,
    {nowMs: T0}).event_id, 'evt_wave46_2');
});

test('Wave 46 Stripe: invalid HMACs and stale or future timestamps are refused at inclusive boundaries', () => {
  const body = stripeBody(stripeEvent());
  for (const header of [
    stripeHeader(body, TS, 'wrong-secret'),
    `t=${TS},v1=${'0'.repeat(64)},v1=${'f'.repeat(64)}`,
  ]) assert.throws(() => verifyStripeWebhook(body, header, SECRET, {nowMs: T0}), code('bad_signature', 401));
  const changed = Buffer.concat([body, Buffer.from(' ')]);
  assert.throws(() => verifyStripeWebhook(changed, stripeHeader(body), SECRET, {nowMs: T0}), code('bad_signature', 401));

  for (const nowMs of [TS * 1000 - 300_000, TS * 1000 + 300_000])
    assert.equal(verifyStripeWebhook(body, stripeHeader(body), SECRET, {nowMs}).event_id, 'evt_wave46_1');
  for (const nowMs of [TS * 1000 - 300_001, TS * 1000 + 300_001])
    assert.throws(() => verifyStripeWebhook(body, stripeHeader(body), SECRET, {nowMs}), code('bad_signature', 401));
  assert.equal(verifyStripeWebhook(body, stripeHeader(body), SECRET, {nowMs: TS * 1000, toleranceSeconds: 0}).event_id,
    'evt_wave46_1');
  assert.throws(() => verifyStripeWebhook(body, stripeHeader(body), SECRET,
    {nowMs: TS * 1000 + 1, toleranceSeconds: 0}), code('bad_signature', 401));
});

test('Wave 46 Stripe: malformed signature headers are fixed 400 errors', () => {
  const body = stripeBody(stripeEvent()), good = stripeDigest(body);
  const malformed = [null, '', `v1=${good}`, `t=${TS}`, `t=${TS},t=${TS},v1=${good}`,
    `t=+${TS},v1=${good}`, `t=-1,v1=${good}`, `t=${TS}.0,v1=${good}`, `t=1e3,v1=${good}`,
    `t=090,v1=${good}`, `t=9007199254740992,v1=${good}`, `t=${TS},v1=0`, `t=${TS},v1=${'g'.repeat(64)}`,
    `t=${TS},v1=${'0'.repeat(63)}`, `t=${TS},v1=${'0'.repeat(65)}`, `t=${TS},v1=${good}=x`, `t=${TS},broken`];
  for (const header of malformed)
    assert.throws(() => verifyStripeWebhook(body, header, SECRET, {nowMs: T0}), code('invalid_field', 400), String(header));
  for (const options of [null, [], {nowMs: NaN}, {toleranceSeconds: -1}, {toleranceSeconds: Infinity}])
    assert.throws(() => verifyStripeWebhook(body, stripeHeader(body), SECRET, options), code('invalid_field', 400));
});

test('Wave 46 Stripe: only bounded fatal-UTF8 paid USD checkout objects are accepted', () => {
  const valid = stripeEvent();
  const invalidEvents = [
    null, [], 'text', 1,
    {...valid, id: ''}, {...valid, type: 'payment_intent.succeeded'},
    {...valid, data: null}, {...valid, data: {object: null}},
    {...valid, data: {object: {...valid.data.object, payment_status: 'unpaid'}}},
    {...valid, data: {object: {...valid.data.object, client_reference_id: 'vq_bad'}}},
    {...valid, data: {object: {...valid.data.object, client_reference_id: LAUNCH,
      metadata: {gitbills_ref: QUOTE}}}},
    {...valid, data: {object: {...valid.data.object, amount_total: -1}}},
    {...valid, data: {object: {...valid.data.object, amount_total: 1.5}}},
    {...valid, data: {object: {...valid.data.object, amount_total: '100'}}},
    {...valid, data: {object: {...valid.data.object, amount_total: Number.MAX_SAFE_INTEGER + 1}}},
    {...valid, data: {object: {...valid.data.object, currency: 'USD'}}},
    {...valid, data: {object: {...valid.data.object, currency: 'eur'}}},
  ];
  for (const event of invalidEvents) {
    const body = Buffer.from(JSON.stringify(event));
    assert.throws(() => verifyStripeWebhook(body, stripeHeader(body), SECRET, {nowMs: T0}), code('invalid_field', 400));
  }
  for (const body of [Buffer.from('{'), Uint8Array.from([123, 34, 120, 34, 58, 34, 195])]) {
    assert.throws(() => verifyStripeWebhook(body, stripeHeader(body), SECRET, {nowMs: T0}), code('invalid_field', 400));
  }

  const exactBase = JSON.stringify({...valid, padding: ''});
  const exact = Buffer.from(exactBase.replace('"padding":""', `"padding":"${'x'.repeat(65_536 - Buffer.byteLength(exactBase))}"`));
  assert.equal(exact.byteLength, 65_536);
  assert.equal(verifyStripeWebhook(exact, stripeHeader(exact), SECRET, {nowMs: T0}).event_id, 'evt_wave46_1');
  const tooLarge = Buffer.concat([exact, Buffer.from(' ')]);
  assert.throws(() => verifyStripeWebhook(tooLarge, stripeHeader(tooLarge), SECRET, {nowMs: T0}), code('invalid_field', 400));
});

test('Wave 46 BTCPay: exact raw-body HMAC and settled metadata normalize safely', () => {
  const body = Buffer.from(JSON.stringify(btcpayEvent(), null, 2));
  assert.deepEqual(verifyBtcpayWebhook(body, btcpayHeader(body), SECRET), {
    rail: 'lightning', event_id: 'delivery-wave46-1', invoice_id: 'invoice-wave46-1',
    order_ref: LAUNCH, amount_sats: 1000,
  });
  const oneSat = btcpayBody(btcpayEvent({deliveryId: 'delivery-wave46-2', metadata: {orderId: QUOTE, amount_sats: 1}}));
  assert.equal(verifyBtcpayWebhook(oneSat, btcpayHeader(oneSat).toUpperCase().replace('SHA256=', 'sha256='), SECRET).amount_sats, 1);
});

test('Wave 46 BTCPay: invalid HMACs and malformed headers are refused without unsafe comparisons', () => {
  const body = btcpayBody(btcpayEvent());
  assert.throws(() => verifyBtcpayWebhook(body, btcpayHeader(body, 'wrong-secret'), SECRET), code('bad_signature', 401));
  assert.throws(() => verifyBtcpayWebhook(Buffer.concat([body, Buffer.from(' ')]), btcpayHeader(body), SECRET),
    code('bad_signature', 401));
  assert.throws(() => verifyBtcpayWebhook(body, `sha256=${'0'.repeat(64)}`, SECRET), code('bad_signature', 401));
  for (const header of [null, '', 'sha256=', `SHA256=${'0'.repeat(64)}`, `sha256=${'0'.repeat(63)}`,
    `sha256=${'0'.repeat(65)}`, `sha256=${'z'.repeat(64)}`, ` sha256=${'0'.repeat(64)}`,
    `sha256=${'0'.repeat(64)} `, `sha256=${'0'.repeat(64)},sha256=${'1'.repeat(64)}`])
    assert.throws(() => verifyBtcpayWebhook(body, header, SECRET), code('invalid_field', 400), String(header));
});

test('Wave 46 BTCPay: only settled events with exact IDs, refs, and positive integer sats pass', () => {
  const valid = btcpayEvent();
  const invalidEvents = [
    null, [], 'text',
    {...valid, type: 'InvoiceProcessing'}, {...valid, deliveryId: ''}, {...valid, invoiceId: null},
    {...valid, metadata: null}, {...valid, metadata: {orderId: 'vl_bad', amount_sats: 1000}},
    {...valid, metadata: {orderId: LAUNCH, amount_sats: 0}},
    {...valid, metadata: {orderId: LAUNCH, amount_sats: -1}},
    {...valid, metadata: {orderId: LAUNCH, amount_sats: 1.5}},
    {...valid, metadata: {orderId: LAUNCH, amount_sats: '1000'}},
    {...valid, metadata: {orderId: LAUNCH, amount_sats: Number.MAX_SAFE_INTEGER + 1}},
    {...valid, orderId: LAUNCH, amount_sats: 1000, metadata: {}},
  ];
  for (const event of invalidEvents) {
    const body = Buffer.from(JSON.stringify(event));
    assert.throws(() => verifyBtcpayWebhook(body, btcpayHeader(body), SECRET), code('invalid_field', 400));
  }
  for (const body of [Buffer.from('{'), Uint8Array.from([123, 34, 120, 34, 58, 34, 195])])
    assert.throws(() => verifyBtcpayWebhook(body, btcpayHeader(body), SECRET), code('invalid_field', 400));
  const tooLarge = Buffer.alloc(65_537, 32);
  assert.throws(() => verifyBtcpayWebhook(tooLarge, btcpayHeader(tooLarge), SECRET), code('invalid_field', 400));
});

test('Wave 46 recorder: exact and excess Stripe or Lightning payments mark quotes and launches and enqueue them', () => {
  const first = paymentWorld();
  const stripe = {rail: 'stripe', event_id: 'evt-paid-1', order_ref: QUOTE, amount_total: 100, currency: 'usd'};
  const recorded = recordVerifiedPayment(first.pilot, stripe);
  assert.equal(recorded.duplicate, false);
  assert.deepEqual([recorded.order.payment_verified, recorded.order.payment_rail, recorded.order.payment_verified_at],
    [true, 'stripe', new Date(T0).toISOString()]);
  assert.equal(first.pilot.s.gitbills_quotes[0].payment_verified, true);
  assert.deepEqual(first.pilot.s.gitbills_webhook_events, ['evt-paid-1']);
  assert.deepEqual([first.pilot.s.gitbills_paid_queue[0].order_ref,
    first.pilot.s.gitbills_paid_queue[0].amount_cents], [QUOTE, 100]);
  assert.equal(first.saves.count, 1);

  const second = paymentWorld();
  const lightning = {rail: 'lightning', event_id: 'delivery-paid-1', invoice_id: 'invoice-paid-1',
    order_ref: LAUNCH, amount_sats: 1001};
  const overpaid = recordVerifiedPayment(second.pilot, lightning);
  assert.deepEqual([overpaid.order.payment_verified, overpaid.order.payment_rail], [true, 'lightning']);
  assert.equal(second.pilot.s.gitbills_launches[0].payment_verified, true);
  assert.deepEqual([second.pilot.s.gitbills_paid_queue[0].amount_sats,
    second.pilot.s.gitbills_paid_queue[0].invoice_id], [1001, 'invoice-paid-1']);
  assert.equal(second.saves.count, 1);
});

test('Wave 46 recorder: duplicate event IDs are strict no-ops and return the current order', () => {
  const {pilot, saves} = paymentWorld();
  const event = {rail: 'stripe', event_id: 'evt-replay-1', order_ref: QUOTE, amount_cents: 100, currency: 'usd'};
  const first = recordVerifiedPayment(pilot, event);
  const quotes = pilot.s.gitbills_quotes, events = pilot.s.gitbills_webhook_events, queue = pilot.s.gitbills_paid_queue;
  const duplicate = recordVerifiedPayment(pilot, {...event, amount_cents: 99});
  assert.equal(duplicate.duplicate, true);
  assert.deepEqual(duplicate.order, first.order);
  assert.equal(pilot.s.gitbills_quotes, quotes);
  assert.equal(pilot.s.gitbills_webhook_events, events);
  assert.equal(pilot.s.gitbills_paid_queue, queue);
  assert.equal(saves.count, 1);
});

test('Wave 46 recorder: underpaid micro packs and unknown quote or launch refs never mutate state', () => {
  for (const event of [
    {rail: 'stripe', event_id: 'evt-under-1', order_ref: QUOTE, amount_cents: 99, currency: 'usd'},
    {rail: 'lightning', event_id: 'delivery-under-1', order_ref: QUOTE, amount_sats: 999},
  ]) {
    const {pilot, saves} = paymentWorld(), quotes = pilot.s.gitbills_quotes, launches = pilot.s.gitbills_launches;
    assert.throws(() => recordVerifiedPayment(pilot, event), code('invalid_field', 400, 'underpaid_order'));
    assert.equal(pilot.s.gitbills_quotes, quotes); assert.equal(pilot.s.gitbills_launches, launches);
    assert.equal(Object.hasOwn(pilot.s, 'gitbills_webhook_events'), false);
    assert.equal(Object.hasOwn(pilot.s, 'gitbills_paid_queue'), false);
    assert.equal(saves.count, 0);
  }
  for (const event of [
    {rail: 'stripe', event_id: 'evt-unknown-1', order_ref: UNKNOWN_QUOTE, amount_cents: 100, currency: 'usd'},
    {rail: 'lightning', event_id: 'delivery-unknown-1', order_ref: UNKNOWN_LAUNCH, amount_sats: 1000},
  ]) {
    const {pilot, saves} = paymentWorld();
    assert.throws(() => recordVerifiedPayment(pilot, event), code('not_found', 404));
    assert.equal(Object.hasOwn(pilot.s, 'gitbills_webhook_events'), false);
    assert.equal(Object.hasOwn(pilot.s, 'gitbills_paid_queue'), false);
    assert.equal(saves.count, 0);
  }
});

test('Wave 46 recorder: the newest 2000 event IDs and 500 paid queue entries are retained', () => {
  const {pilot, saves} = paymentWorld();
  const ids = Array.from({length: 2000}, (_, index) => `old-event-${index}`);
  const queued = Array.from({length: 500}, (_, index) => ({event_id: `old-queue-${index}`}));
  pilot.s.gitbills_webhook_events = ids;
  pilot.s.gitbills_paid_queue = queued;
  recordVerifiedPayment(pilot, {rail: 'stripe', event_id: 'new-event', order_ref: QUOTE,
    amount_cents: 100, currency: 'usd'});
  assert.equal(pilot.s.gitbills_webhook_events.length, 2000);
  assert.deepEqual(pilot.s.gitbills_webhook_events.slice(0, 2), ['old-event-1', 'old-event-2']);
  assert.equal(pilot.s.gitbills_webhook_events.at(-1), 'new-event');
  assert.equal(pilot.s.gitbills_paid_queue.length, 500);
  assert.equal(pilot.s.gitbills_paid_queue[0], queued[1]);
  assert.equal(pilot.s.gitbills_paid_queue.at(-1).event_id, 'new-event');
  assert.equal(saves.count, 1);
});

test('Wave 46 recorder: a save failure restores exact references and absent optional properties', () => {
  const first = paymentWorld(), failure = new Error('save failed');
  first.pilot.s.gitbills_webhook_events = ['old-event'];
  first.pilot.s.gitbills_paid_queue = [{event_id: 'old-event'}];
  const quotes = first.pilot.s.gitbills_quotes, events = first.pilot.s.gitbills_webhook_events;
  const queue = first.pilot.s.gitbills_paid_queue;
  first.pilot.save = () => { throw failure; };
  assert.throws(() => recordVerifiedPayment(first.pilot, {rail: 'stripe', event_id: 'failed-event',
    order_ref: QUOTE, amount_cents: 100, currency: 'usd'}), error => error === failure);
  assert.equal(first.pilot.s.gitbills_quotes, quotes);
  assert.equal(first.pilot.s.gitbills_webhook_events, events);
  assert.equal(first.pilot.s.gitbills_paid_queue, queue);
  assert.equal(first.pilot.s.gitbills_quotes[0].payment_verified, undefined);

  const second = paymentWorld(), launches = second.pilot.s.gitbills_launches;
  second.pilot.save = () => { throw failure; };
  assert.throws(() => recordVerifiedPayment(second.pilot, {rail: 'lightning', event_id: 'failed-delivery',
    order_ref: LAUNCH, amount_sats: 1000}), error => error === failure);
  assert.equal(second.pilot.s.gitbills_launches, launches);
  assert.equal(Object.hasOwn(second.pilot.s, 'gitbills_webhook_events'), false);
  assert.equal(Object.hasOwn(second.pilot.s, 'gitbills_paid_queue'), false);
  assert.equal(second.pilot.s.gitbills_launches[0].payment_verified, undefined);
});
