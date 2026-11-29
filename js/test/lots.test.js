// Lot sales (fix inbox #217; src/lots.js): the JS port against the Python client's own outputs (fixtures/lots-vectors.json,
// written by fixtures/generate_lots_vectors.py from python/src/valun/lots.py): lot keys, bindings signed by Python and
// checked here, the held condition and decision messages, the BOLT11 check, the signed price line; recovery from a deal
// list; and the Client's switch (off by default).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {test} from 'node:test';
import {Client, MemoryStore, ValunError, basis, bytesToHex, lots, utf8} from '../src/index.js';

const V = JSON.parse(fs.readFileSync(new URL('./fixtures/lots-vectors.json', import.meta.url), 'utf8'));

test('lot keys: the same keys as the Python client derives', () => {
  assert.equal(V.keys.length, 8);
  for (const k of V.keys) assert.equal(lots.lotPubkey(k.secret, k.deal_id, k.role), k.pubkey, `${k.deal_id} ${k.role}`);
  assert.throws(() => lots.lotPubkey(V.keys[0].secret, V.keys[0].deal_id, 'issuer'), e => e instanceof ValunError && e.code === 'bad_arguments');
});

test('bindings the Python client signed verify here, and a JS lot signature verifies under the lot key', () => {
  for (const b of V.bindings) {
    assert.equal(lots.bindingText(b.deal_id, b.role, b.pubkey), b.text);
    assert.equal(lots.verifyBinding(b, {dealId: b.deal_id, role: b.role, registeredKey: b.registered_key, expectedPubkey: b.pubkey}), null);
    assert.match(lots.verifyBinding(b, {dealId: b.deal_id, role: b.role, registeredKey: V.bindings.find(x => x.registered_key !== b.registered_key).registered_key}),
      /registered key/);
    assert.match(lots.verifyBinding({...b, lot_signature: b.signature}, {dealId: b.deal_id, role: b.role, registeredKey: b.registered_key}), /lot key/);
    assert.match(lots.verifyBinding(b, {dealId: 'vd_0000000000000000', role: b.role, registeredKey: b.registered_key}), /text/);
  }
  const k = V.keys[1], sig = lots.lotSign(k.secret, k.deal_id, k.role, utf8('any message'));
  assert.equal(basis.verifyHex(sig, utf8('any message'), k.pubkey), true);
});

test('the held condition and the decision: byte for byte the Python messages', () => {
  for (const c of V.held_conditions) assert.equal(bytesToHex(lots.heldConditionMessage(c.input)), c.message_hex);
  for (const d of V.decisions) assert.equal(bytesToHex(lots.decisionMessage(d.hold_id, d.nft, d.release)), d.message_hex);
});

test('BOLT11: the spec example as Python reads it; a changed invoice is refused', () => {
  for (const x of V.invoices) assert.deepEqual(lots.bolt11(x.invoice), x.decoded);
  const inv = V.invoices[0].invoice, bad = inv.slice(0, 20) + (inv[20] === 'q' ? 'p' : 'q') + inv.slice(21);
  assert.throws(() => lots.bolt11(bad), e => e.code === 'bad_invoice');
  for (const x of ['', 'hello', 'lnbc1', null]) assert.throws(() => lots.bolt11(x), e => e.code === 'bad_invoice');
});

test('the signed price line', () => {
  for (const q of V.quotes) assert.equal(lots.priceSatOf(q.terms), q.price_sat);
});

test('recover: a lot found again from the deal list with its hold ids; a binding not this profile\'s is refused', () => {
  const b = V.bindings.find(x => x.role === 'buyer' && x.registered_key === V.bindings[0].registered_key), secret = V.keys[0].secret;
  const deal = (lot, payee = 'vp_dddddddddddd') => ({id: b.deal_id, status: 'paid_by_transfer', agreement: {terms: {deal_id: b.deal_id, payer: {id: 'vp_bbbbbbbbbbbb'},
    payee: {id: payee}, price: {amount: 3_000_000}, payment_issuer: {id: 'vp_issuer00000'}, service: {description: 'valun-lot/1 price_sat=3100'}}}, lot});
  const opts = {participantId: 'vp_dddddddddddd', registeredKey: b.registered_key, lotPubkeyOf: (d, role) => lots.lotPubkey(secret, d, role)};
  const hold = {transfer_id: 'vt_0000000000000001', hold_id: 'aa'.repeat(32), payment_hash: 'bb'.repeat(32), deadline_ms: 5};
  const r = lots.recover([deal({issuer: {id: 'vp_issuer00000', pubkey: '02' + '33'.repeat(32)}, bindings: {buyer: b}, hold})], opts);
  assert.deepEqual(r.refused, []);
  assert.deepEqual(r.found[b.deal_id], {role: 'buyer', lot_pubkey: b.pubkey, issuer_id: 'vp_issuer00000', issuer_pubkey: '02' + '33'.repeat(32),
    amount: 3_000_000, price_sat: 3100, counterparty: 'vp_bbbbbbbbbbbb', source: 'recovered from the deal list', ...hold});
  const other = V.bindings.find(x => x.role === 'buyer' && x.registered_key !== b.registered_key);
  const r2 = lots.recover([deal({bindings: {buyer: other}})], opts);
  assert.deepEqual(r2.found, {});
  assert.match(r2.refused[0].why, /derives/);
  assert.deepEqual(lots.recover([deal(null), deal({bindings: {}}), deal({bindings: {buyer: b}}, 'vp_someoneelse0')], opts), {found: {}, refused: []});
});

test('the Client: lot methods are off until the profile turns lot sales on; recoverLots saves what its records lack', async () => {
  const secret = V.keys[0].secret, b = V.bindings.find(x => x.role === 'buyer' && x.registered_key === V.bindings[0].registered_key);
  const deals = [{id: b.deal_id, agreement: {terms: {deal_id: b.deal_id, payer: {id: 'vp_bbbbbbbbbbbb'}, payee: {id: 'vp_dddddddddddd'}, price: {amount: 3},
    payment_issuer: {id: 'vp_issuer00000'}, service: {description: 'valun-lot/1 price_sat=3100'}}}, lot: {bindings: {buyer: b}}}];
  const store = new MemoryStore({state: {participant_id: 'vp_dddddddddddd', server: 'http://127.0.0.1:9'}, secret, token: 'vpa_' + 'x'.repeat(32)});
  const c = new Client({store, server: 'http://127.0.0.1:9', fetch: async () => { throw new Error('no network in this test'); }});
  assert.throws(() => c.lotPubkey(b.deal_id, 'buyer'), e => e.code === 'lots_off');
  await assert.rejects(c.recoverLots(), e => e.code === 'lots_off');
  c.state.lot_sales = true;
  assert.equal(c.lotPubkey(b.deal_id, 'buyer'), b.pubkey);
  c.deals = async () => deals;
  const r = await c.recoverLots();
  assert.deepEqual(r.recovered, [b.deal_id]);
  assert.equal(c.state.lots[b.deal_id].lot_pubkey, b.pubkey);
  assert.deepEqual((await c.recoverLots()).recovered, [], 'a lot the records hold is not recovered again');
});

test('lot payment takes the held path from its first signature: payLot signs only the two :new note slots, never :prior', async () => {
  const {novation, sha256Hex} = await import('../src/index.js');
  const sellerSecret = V.keys[0].secret, dealId = V.keys[0].deal_id;
  const sellerRegPk = basis.bytesToHex ? bytesToHex(basis.publicKey(sellerSecret)) : V.bindings[0].registered_key;
  const buyerSecret = '44'.repeat(32), buyerRegPk = bytesToHex(basis.publicKey(buyerSecret));
  const issuerPk = '02' + '33'.repeat(32), nft = '42'.repeat(32);
  const Bs = lots.lotPubkey(sellerSecret, dealId, 'seller');
  const Ds = lots.lotPubkey(buyerSecret, dealId, 'buyer');
  const bText = lots.bindingText(dealId, 'buyer', Ds);
  const buyerBinding = {
    participant: 'vp_dddddddddddd', pubkey: Ds, text: bText,
    signature: bytesToHex(basis.sign(utf8(bText), buyerSecret, buyerRegPk)),
    lot_signature: lots.lotSign(buyerSecret, dealId, 'buyer', utf8(bText)),
  };
  const termsHash = 'ab'.repeat(32), deliverableSha = sha256Hex('ready');
  const T = 1_764_000_001_999, fb = {total: 3_000_000, timestamp: 1_764_000_000_999};
  const msgs = lots.lotPaymentMessages({issuer: issuerPk, sellerKey: Bs, buyerKey: Ds, amount: 3_000_000, timestamp: T,
    fromBefore: fb, toBefore: null, nft, denomination: 'erg'});
  assert.deepEqual(Object.keys(msgs).sort(), [`${issuerPk}>${Bs}:new`, `${issuerPk}>${Ds}:new`].sort());
  assert.ok(Object.keys(msgs).every(k => !k.endsWith(':prior')));
  const q = novation.quoteDigest({network: 'valun-testnet-1', tracker_nft_id: nft, denomination: 'erg', deal_id: dealId,
    terms_hash: termsHash, deliverable_sha256: deliverableSha, issuer_pubkey: issuerPk, payer_pubkey: Bs, payee_pubkey: Ds, amount: 3_000_000});
  const posted = [];
  const dealView = {
    id: dealId, status: 'delivered',
    agreement: {terms_hash: termsHash, terms: {network: 'valun-testnet-1', deal_id: dealId, payer: {id: 'vp_bbbbbbbbbbbb'},
      payee: {id: 'vp_dddddddddddd'}, price: {amount: 3_000_000, unit: 'nanoERG'}, payment_issuer: {id: 'vp_issuer00000'},
      service: {description: 'valun-lot/1 price_sat=3100'}}},
    lot: {issuer: {id: 'vp_issuer00000', pubkey: issuerPk}, seller_key: Bs, buyer_key: Ds, bindings: {buyer: buyerBinding}},
  };
  const tpl = {
    terms_hash: termsHash, deliverable_sha256: deliverableSha, quote_digest: q,
    issuer: {id: 'vp_issuer00000', pubkey: issuerPk}, payer: {pubkey: Bs}, payee: {pubkey: Ds},
    amount: 3_000_000, timestamp: T, from_edge: {before: fb}, to_edge: {before: null},
    messages: Object.fromEntries(Object.entries(msgs).map(([k, m]) => [k, bytesToHex(m)])),
  };
  const store = new MemoryStore({state: {participant_id: 'vp_bbbbbbbbbbbb', pubkey: sellerRegPk, server: 'https://valun.invalid',
    network: 'valun-testnet-1', lot_sales: true}, secret: sellerSecret, token: 'vpa_seller'});
  const c = new Client({store, server: 'https://valun.invalid', fetch: async (url, init) => {
    const p = new URL(url).pathname;
    if (p === '/pilot/v1/info') return new Response(JSON.stringify({network: 'valun-testnet-1', tracker_nft_id: nft, denomination: 'erg'}), {status: 200});
    if (p === `/pilot/v1/deals/${dealId}`) return new Response(JSON.stringify(dealView), {status: 200});
    if (p === '/pilot/v1/participants/vp_dddddddddddd') return new Response(JSON.stringify({id: 'vp_dddddddddddd', status: 'active', pubkey: buyerRegPk}), {status: 200});
    if (p === `/pilot/v1/deals/${dealId}/transfer-template`) return new Response(JSON.stringify(tpl), {status: 200});
    if (p === `/pilot/v1/deals/${dealId}/pay-by-transfer`) {
      posted.push(JSON.parse(init.body));
      return new Response(JSON.stringify({payment: {transfer_id: 'vt_0000000000000099'}}), {status: 200});
    }
    throw new Error(`unexpected ${p}`);
  }});
  const tid = await c.payLot(dealId, 'vp_issuer00000');
  assert.equal(tid, 'vt_0000000000000099');
  assert.equal(posted.length, 1);
  const sigs = posted[0].signatures;
  assert.deepEqual(Object.keys(sigs).sort(), [`${issuerPk}>${Bs}:new`, `${issuerPk}>${Ds}:new`].sort());
  for (const [k, sigHex] of Object.entries(sigs)) {
    assert.ok(!k.endsWith(':prior'));
    assert.equal(basis.verifyHex(sigHex, msgs[k], Bs), true);
  }
});
