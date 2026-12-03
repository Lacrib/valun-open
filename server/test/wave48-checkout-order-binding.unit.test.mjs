import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {createTopupQuote} from '../lib/pilot/gitbills-topup.mjs';
import {createLaunchRequest} from '../lib/pilot/gitbills-launch.mjs';
import {verifyStripeWebhook, verifyBtcpayWebhook, recordVerifiedPayment} from '../lib/pilot/gitbills-webhooks.mjs';

function mockPilot() {
  const s = {deals: {}, bills: {}};
  return {s, now: () => 1_765_000_000_000, save() {}};
}

function withEnv(overrides, fn) {
  const keys = ['GITBILLS_STRIPE_MICRO_URL', 'GITBILLS_STRIPE_STARTER_URL', 'GITBILLS_STRIPE_MAINTAINER_URL', 'GITBILLS_LN_CHECKOUT_URL'];
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]));
  try {
    for (const k of keys) delete process.env[k];
    for (const [k, v] of Object.entries(overrides)) if (v !== undefined) process.env[k] = v;
    return fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test('Wave 48: {ORDER_ID} and %7BORDER_ID%7D bind quote_id / launch_id into Stripe Payment Link client_reference_id and verify end-to-end', () => {
  const pilot = mockPilot();
  withEnv({
    GITBILLS_STRIPE_MICRO_URL: 'https://buy.stripe.com/live_micro?client_reference_id={ORDER_ID}',
    GITBILLS_STRIPE_STARTER_URL: 'https://buy.stripe.com/live_starter?client_reference_id=%7BORDER_ID%7D',
    GITBILLS_STRIPE_MAINTAINER_URL: 'https://buy.stripe.com/live_maint?client_reference_id={ORDER_ID}',
  }, () => {
    const q = createTopupQuote(pilot, {pack: 'micro_2', handle: 'alice'});
    assert.equal(q.checkout_mode, 'stripe');
    assert.equal(q.checkout_url, `https://buy.stripe.com/live_micro?client_reference_id=${q.quote_id}`);

    const qStarter = createTopupQuote(pilot, {pack: 'starter_20', handle: 'bob'});
    assert.equal(qStarter.checkout_url, `https://buy.stripe.com/live_starter?client_reference_id=${qStarter.quote_id}`);

    const l = createLaunchRequest(pilot, {repo_issue: 'fitzss/valun-open#19', pack: 'maintainer_50', deliverable: 'Fix bug'});
    assert.equal(l.checkout_mode, 'stripe');
    assert.equal(l.checkout_url, `https://buy.stripe.com/live_maint?client_reference_id=${l.launch_id}`);

    // Simulate Stripe firing checkout.session.completed with the client_reference_id carried by checkout_url
    const secret = 'whsec_test_wave48_secret';
    const ts = 1_765_000_000;
    for (const [url, expectedId, cents] of [
      [q.checkout_url, q.quote_id, 100],
      [l.checkout_url, l.launch_id, 2500],
    ]) {
      const clientRef = new URL(url).searchParams.get('client_reference_id');
      assert.equal(clientRef, expectedId);
      const raw = Buffer.from(JSON.stringify({
        id: `evt_${expectedId}`,
        type: 'checkout.session.completed',
        data: {object: {payment_status: 'paid', client_reference_id: clientRef, amount_total: cents, currency: 'usd'}},
      }), 'utf8');
      const sig = createHmac('sha256', secret).update(`${ts}.`, 'utf8').update(raw).digest('hex');
      const verified = verifyStripeWebhook(raw, `t=${ts},v1=${sig}`, secret, {nowMs: ts * 1000});
      const rec = recordVerifiedPayment(pilot, verified);
      assert.equal(rec.duplicate, false);
      assert.equal(rec.order.payment_verified, true);
      assert.equal(rec.order.payment_rail, 'stripe');
    }
    assert.equal(pilot.s.gitbills_paid_queue.length, 2);
    assert.equal(pilot.s.gitbills_paid_queue[0].order_ref, q.quote_id);
    assert.equal(pilot.s.gitbills_paid_queue[1].order_ref, l.launch_id);
  });
});

test('Wave 48: Lightning {ORDER_ID} template binds orderId and verifies BTCPay InvoiceSettled end-to-end', () => {
  const pilot = mockPilot();
  withEnv({GITBILLS_LN_CHECKOUT_URL: 'https://btcpay.example/apps/abc/pos?orderId={ORDER_ID}'}, () => {
    const q = createTopupQuote(pilot, {pack: 'starter_20', handle: 'carol'});
    assert.equal(q.checkout_mode, 'lightning');
    assert.equal(q.checkout_url, `https://btcpay.example/apps/abc/pos?orderId=${q.quote_id}`);
    const orderId = new URL(q.checkout_url).searchParams.get('orderId');
    const secret = 'btcpay_test_secret_wave48';
    const raw = Buffer.from(JSON.stringify({
      type: 'InvoiceSettled',
      deliveryId: `del_${orderId}`,
      invoiceId: `inv_${orderId}`,
      metadata: {orderId, amount_sats: 10_000},
    }), 'utf8');
    const sig = createHmac('sha256', secret).update(raw).digest('hex');
    const verified = verifyBtcpayWebhook(raw, `sha256=${sig}`, secret);
    const rec = recordVerifiedPayment(pilot, verified);
    assert.equal(rec.duplicate, false);
    assert.equal(rec.order.payment_verified, true);
    assert.equal(rec.order.payment_rail, 'lightning');
  });
});

test('Wave 48: static URLs without {ORDER_ID} remain byte-identical', () => {
  const pilot = mockPilot();
  withEnv({GITBILLS_STRIPE_MICRO_URL: 'https://buy.stripe.com/static_link'}, () => {
    const q = createTopupQuote(pilot, {pack: 'micro_2'});
    assert.equal(q.checkout_url, 'https://buy.stripe.com/static_link');
  });
});
