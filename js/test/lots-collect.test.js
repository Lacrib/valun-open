// Collecting from a lot key (fix inbox #226, #229; Client.collectLot, and redeem with a lot key). First against the Python
// client (fixtures/lots-vectors.json lot_collect, written by fixtures/generate_lots_vectors.py): the redemption checks
// and refusals, the lot key's proof byte for byte under the same nonce, and every request, result and record of `valun
// lots collect`. Then this client's own: the dry run and the broadcast, what is never signed, what cannot be collected,
// and a lot recovered before a restart. Offline: the Valun server and the Ergo node are one fake fetch.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {test} from 'node:test';
import {Client, MemoryStore, ValunError, basis, bytesToHex, ergo, hexToBytes, lots} from '../src/index.js';
import {FileStore} from '../src/file-store.js';
import {fakeFetch} from './helpers.js';

const V = JSON.parse(fs.readFileSync(new URL('./fixtures/lots-vectors.json', import.meta.url), 'utf8'));
const L = V.lot_collect;
const STATE = L.scenarios[0].state;                 // the collecting profile: on testnet, lot sales on, no lot records
const TOKEN = 'vpa_TEST-ONLY-lots';
const BUILD = 'POST /pilot/v1/redemption/build', SUBMIT = 'POST /pilot/v1/redemption/submit';
const VIEW = `GET /pilot/v1/deals/${L.deal_id}/lot`;
const ISSUER_ID = L.built.issuer.id, ISSUER = L.built.issuer.pubkey;
const LOT_SECRET = bytesToHex(lots.lotSecret(L.profile_secret, L.deal_id, L.role));
const CHECK = {issuerPubkey: L.expected.issuer_pubkey, recipientPubkey: L.lot_pubkey, amount: L.amount,
  trackerNftId: L.expected.tracker_nft_id, reserveTree: L.expected.reserve_tree};

/** A Client on `store` (or a MemoryStore holding `state`), the server and node answering the recorded routes changed by `routes`. */
function world({state = STATE, routes = {}, store = null} = {}) {
  const fetch = fakeFetch({...L.routes, ...routes}, L.server);
  const st = store ?? new MemoryStore({state: structuredClone(state), secret: L.profile_secret, token: TOKEN});
  return {store: st, fetch, client: new Client({store: st, server: L.server, fetch, now: () => L.now_ms, readRetryWaitsMs: []})};
}
const keys = w => w.fetch.calls.map(c => c.key);
const sentTo = (w, key) => w.fetch.calls.filter(c => c.key === key).map(c => c.body);

/** The redemption vector `r` changes, as the tracker would answer it, and the boxes the node would report for it. */
function changed(r) {
  const built = {...L.built, unsigned_tx: r.unsigned_tx, partial_tx: {...L.built.partial_tx, id: r.partial_id}};
  const boxes = r.input_boxes ?? L.input_boxes;
  const routes = {[BUILD]: {body: built}};
  L.input_boxes.forEach((b, i) => { routes[`GET ${L.node}/utxo/byId/${b.boxId}`] = {body: boxes[i]}; });
  return {built, boxes, routes};
}

/** A request body with its proof replaced, as the generator records it (a fresh nonce here, so other bytes). */
function withoutProof(body) {
  if (!body?.signed_tx) return body;
  const b = structuredClone(body);
  b.signed_tx.inputs[0].spendingProof.proofBytes = '<proof>';
  return b;
}

/** Input 0 of a submitted transaction carries the lot key's proof of exactly that transaction, and nobody else's. */
function assertSignedByLotKeyOnly({signed_tx: signed, unsigned_tx: unsigned}, lotPubkey) {
  const proof = hexToBytes(signed.inputs[0].spendingProof.proofBytes), message = ergo.txBytesToSign(unsigned);
  assert.equal(basis.ergoVerifyDlog(proof, message, lotPubkey), true, 'the lot key\'s proof of the transaction');
  assert.equal(basis.ergoVerifyDlog(proof, message, L.registered_pubkey), false, 'not the registered key\'s');
}

// ---------- the shared vectors ----------

test('the lot key, its address, and the redemption checks: the Python client\'s, refusals word for word', () => {
  assert.equal(lots.lotPubkey(L.profile_secret, L.deal_id, L.role), L.lot_pubkey);
  assert.equal(ergo.p2pkAddress(L.lot_pubkey), L.lot_address);
  assert.equal(ergo.addressToTree(L.routes['GET /pilot/v1/chain'].body.reserve_contract), L.expected.reserve_tree);
  assert.equal(bytesToHex(ergo.txBytesToSign(L.built.unsigned_tx)), L.bytes_to_sign_hex);
  assert.deepEqual(ergo.checkRedemption(L.built, {...CHECK, inputBoxes: L.input_boxes}), L.checked);
  assert.ok(L.refusals.length >= 14);
  for (const r of L.refusals) {
    const {built, boxes} = changed(r);
    assert.throws(() => ergo.checkRedemption(built, {...CHECK, inputBoxes: boxes}),
      e => e instanceof ValunError && e.code === r.code && e.message === r.message, r.name);
  }
});

test('the lot key\'s proof under the same nonce gives the Python client\'s signed transaction, byte for byte', () => {
  const signed = ergo.signRedemption(L.built, LOT_SECRET, {randomBytes: () => hexToBytes(L.nonce_hex)});
  assert.deepEqual(signed, L.signed);
  assertSignedByLotKeyOnly({signed_tx: signed, unsigned_tx: L.built.unsigned_tx}, L.lot_pubkey);
});

// The JS package has no CLI: where Python's dry run says to add --broadcast, this client names its option.
const jsWords = line => line.replace('NOT submitted: add --broadcast.', 'NOT submitted: pass {broadcast: true} to submit it.');

test(`collectLot: ${L.scenarios.length} scenarios give \`valun lots collect\`'s results, requests and records`, async t => {
  assert.ok(L.scenarios.length >= 18);
  for (const sc of L.scenarios) {
    await t.test(sc.name, async () => {
      const w = world({state: sc.state, routes: sc.routes});
      const {deal_id: dealId, amount, broadcast} = sc.kwargs;
      let result;
      try {
        result = {value: await w.client.collectLot(dealId, {amount, broadcast})};
      } catch (e) {
        if (!(e instanceof ValunError)) throw e;
        result = {raises: 'ValunError', code: e.code, message: e.message};
      }
      const want = structuredClone(sc.result);
      if (want.value) want.value.say = want.value.say.map(jsWords);
      assert.deepEqual(result, want);
      assert.equal(JSON.stringify(result.value), JSON.stringify(want.value), 'the same keys in the same order');
      assert.deepEqual(w.fetch.calls.map(c => ({key: c.key, body: withoutProof(c.body ?? null)})), sc.requests);
      assert.deepEqual(w.store.state.lots ?? null, sc.lots_after);
      for (const body of sentTo(w, SUBMIT)) {
        assertSignedByLotKeyOnly(body, body.signed_tx.outputs[1].ergoTree.slice('0008cd'.length));
      }
    });
  }
});

// ---------- the dry run and the broadcast ----------

test('a dry run checks and signs but submits nothing, and keeps no collection record', async () => {
  const w = world();
  const r = await w.client.collectLot(L.deal_id);
  assert.deepEqual([r.broadcast, r.amount, r.address, r.role, r.deal_id], [false, L.amount, L.lot_address, 'buyer', L.deal_id]);
  assert.ok(!('signed' in r), 'the signed transaction is not handed out');
  assert.match(r.say[0], /NOT submitted/);
  assert.deepEqual(sentTo(w, BUILD), [{issuer: ISSUER_ID, amount: L.amount, recipient_pubkey: L.lot_pubkey}]);
  assert.deepEqual(sentTo(w, SUBMIT), []);
  assert.equal(w.store.state.lots[L.deal_id].lot_pubkey, L.lot_pubkey);
  assert.equal(w.store.state.lots[L.deal_id].collect_tx, undefined);
});

test('a broadcast submits the tracker\'s transaction once, paid to the lot key\'s address; the lot key signs input 0 only', async () => {
  const w = world();
  const r = await w.client.collectLot(L.deal_id, {broadcast: true});
  assert.equal(r.broadcast, true);
  assert.equal(r.address, L.lot_address);
  const [body, ...more] = sentTo(w, SUBMIT);
  assert.equal(more.length, 0);
  assert.deepEqual(body.unsigned_tx, L.built.unsigned_tx);
  assertSignedByLotKeyOnly(body, L.lot_pubkey);
  assert.deepEqual(body.signed_tx.inputs.slice(1), L.built.partial_tx.inputs.slice(1), 'no other input gets a proof from this client');
  assert.deepEqual(body.signed_tx.outputs, L.built.partial_tx.outputs);
  const paid = body.signed_tx.outputs.filter(o => o.ergoTree === ergo.p2pkTree(L.lot_pubkey));
  assert.deepEqual(paid.map(o => [o.value, o.assets]), [[L.amount, []]]);
  assert.equal(ergo.addressToTree(r.address), paid[0].ergoTree);
  assert.equal(w.store.state.lots[L.deal_id].collect_tx, r.tx_id);
  assert.equal(w.store.state.lots[L.deal_id].collected_amount, L.amount);
  // neither secret is sent, answered or kept, and the agent token never goes to the Ergo node
  const seen = JSON.stringify([w.fetch.calls.map(c => [c.url, c.body, c.headers]), r, w.store.state]);
  for (const secret of [L.profile_secret, LOT_SECRET]) assert.ok(!seen.includes(secret));
  assert.ok(w.fetch.calls.filter(c => c.url.startsWith(L.node)).every(c => !c.headers.Authorization));
});

test('a record that cannot be written after the submit does not hide the transaction', async () => {
  const lot = {role: 'buyer', lot_pubkey: L.lot_pubkey};
  const store = new MemoryStore({state: {...STATE, lots: {[L.deal_id]: lot}}, secret: L.profile_secret, token: TOKEN});
  store.save = () => { throw new ValunError('profile_busy', 'another process holds the profile'); };
  const w = world({store});
  const r = await w.client.collectLot(L.deal_id, {broadcast: true});
  assert.equal(r.tx_id, L.built.partial_tx.id);
  assert.equal(sentTo(w, SUBMIT).length, 1);
});

// ---------- what is never signed ----------

test('a built transaction that pays the wrong address or amount, or spends the lot key\'s own box: nothing signed or submitted', async t => {
  for (const r of L.refusals) {
    await t.test(r.name, async () => {
      const w = world({routes: changed(r).routes});
      await assert.rejects(w.client.collectLot(L.deal_id, {broadcast: true}), {code: 'bad_redemption', message: r.message});
      assert.deepEqual(sentTo(w, SUBMIT), []);
      assert.equal(w.store.state.lots[L.deal_id].collect_tx, undefined);
    });
  }
});

test('a box that moved before the read is reserve_busy, with the wait; nothing is submitted', async () => {
  const w = world({routes: {[`GET ${L.node}/utxo/byId/${L.input_boxes[0].boxId}`]: {status: 404, body: {error: 404, reason: 'not-found'}}}});
  await assert.rejects(w.client.collectLot(L.deal_id, {broadcast: true}),
    e => e.code === 'reserve_busy' && e.status === 409 && e.extra.cause === 'box_moved' && e.extra.retry_after_ms === 180_000);
  assert.deepEqual(sentTo(w, SUBMIT), []);
});

test('redeem takes a lot key only with its own secret, both or neither, and sends nothing otherwise', async () => {
  const other = bytesToHex(lots.lotSecret(L.profile_secret, L.deal_id, 'seller'));
  const bad = [{recipientPubkey: L.lot_pubkey}, {secretHex: LOT_SECRET}, {recipientPubkey: L.lot_pubkey, secretHex: other},
    {recipientPubkey: L.lot_pubkey, secretHex: L.profile_secret}, {recipientPubkey: L.lot_pubkey, secretHex: 'not hex'},
    {recipientPubkey: L.lot_pubkey, secretHex: '00'.repeat(32)}, {recipientPubkey: '', secretHex: LOT_SECRET}];
  for (const options of bad) {
    const w = world();
    await assert.rejects(w.client.redeem(ISSUER_ID, L.amount, {broadcast: true, ...options}),
      e => e.code === 'invalid_field' && !e.message.includes(LOT_SECRET) && !e.message.includes(L.profile_secret), JSON.stringify(Object.keys(options)));
    assert.deepEqual(keys(w), []);
  }
});

test('redeem with a lot key: a dry run returns the transaction the lot key signed, for that key\'s address', async () => {
  const w = world();
  const r = await w.client.redeem(ISSUER_ID, L.amount, {recipientPubkey: L.lot_pubkey, secretHex: LOT_SECRET});
  assert.equal(r.address, L.lot_address);
  assertSignedByLotKeyOnly({signed_tx: r.signed, unsigned_tx: L.built.unsigned_tx}, L.lot_pubkey);
  assert.deepEqual(sentTo(w, SUBMIT), []);
});

test('redeem without a lot key is unchanged: no recipient_pubkey, the registered key\'s address and proof', async () => {
  const built = structuredClone(L.built);
  built.unsigned_tx.inputs[0].extension['1'] = `07${L.registered_pubkey}`;
  built.unsigned_tx.outputs[1].ergoTree = ergo.p2pkTree(L.registered_pubkey);
  built.partial_tx.id = ergo.txId(built.unsigned_tx);
  const w = world({routes: {[BUILD]: {body: built}}});
  const r = await w.client.redeem(ISSUER_ID, L.amount, {broadcast: true});
  assert.equal(r.address, ergo.p2pkAddress(L.registered_pubkey));
  assert.deepEqual(sentTo(w, BUILD), [{issuer: ISSUER_ID, amount: L.amount}]);
  const [{signed_tx: signed}] = sentTo(w, SUBMIT);
  assert.equal(basis.ergoVerifyDlog(hexToBytes(signed.inputs[0].spendingProof.proofBytes), ergo.txBytesToSign(built.unsigned_tx),
    L.registered_pubkey), true);
  // the lot key's build is not one the registered key signs
  const lotBuild = world();
  await assert.rejects(lotBuild.client.redeem(ISSUER_ID, L.amount, {broadcast: true}), {code: 'bad_redemption'});
  assert.deepEqual(sentTo(lotBuild, SUBMIT), []);
});

// ---------- what cannot be collected ----------

test('an unknown lot, a deal that is not this profile\'s, or one with nothing collectable: refused before any build', async () => {
  const [deal] = L.routes['GET /pilot/v1/deals'].body;
  const theirs = structuredClone(deal);
  theirs.agreement.terms.payee.id = 'vp_eeeeeeeeeeee';
  const note = n => ({[VIEW]: {body: {...L.routes[VIEW].body, notes: n}}});
  const cases = [
    ['an unknown deal', 'not_a_lot', {}, 'vd_00000000000000ee'],
    ['a deal list with no deal', 'not_a_lot', {'GET /pilot/v1/deals': {body: []}}],
    ['another participant\'s deal', 'not_a_lot', {'GET /pilot/v1/deals': {body: [theirs]}}],
    ['a deal without a lot', 'not_a_lot', {'GET /pilot/v1/deals': {body: [{...deal, lot: null}]}}],
    ['a property name as the deal id', 'not_a_lot', {}, 'constructor'],
    ['nothing collectable yet', 'nothing_collectable', note({buyer_lot: {exists: true, owned_amount: L.amount, collectable_amount: 0}})],
    ['no note on the lot key', 'nothing_collectable', note({})],
    ['only the other role\'s key holds something', 'nothing_collectable', note({seller_lot: {exists: true, collectable_amount: L.amount}})],
    ['a collectable amount that is not a number', 'nothing_collectable', note({buyer_lot: {exists: true, collectable_amount: 'all'}})],
    ['an issuer with no active key', 'counterparty_inactive', {[`GET /pilot/v1/participants/${ISSUER_ID}`]: {body: {id: ISSUER_ID, status: 'revoked'}}}],
    ['a lot view naming another key', 'bad_template', {[VIEW]: {body: {...L.routes[VIEW].body, issuer: {id: ISSUER_ID, pubkey: L.registered_pubkey}}}}],
    ['a lot view naming no issuer', 'bad_template', {[VIEW]: {body: {...L.routes[VIEW].body, issuer: null}}}],
    ['a server with no lot sales', 'lots_unavailable', {[VIEW]: {status: 404, body: {error: 'not_found', message: 'not found'}}}],
    ['a deal the server does not know', 'not_found', {[VIEW]: {status: 404, body: {error: 'not_found', message: 'unknown deal'}}}],
  ];
  assert.equal(ISSUER, L.routes[VIEW].body.issuer.pubkey);
  for (const [name, code, routes, dealId = L.deal_id] of cases) {
    const w = world({routes});
    await assert.rejects(w.client.collectLot(dealId, {broadcast: true}), {code}, name);
    assert.ok(!keys(w).includes(BUILD) && !keys(w).includes(SUBMIT), `${name}: nothing built or submitted`);
  }
});

test('the amount: whole nanoERG of at least 1, at most what can be collected now', async () => {
  for (const [amount, code] of [[0, 'invalid_field'], [-1, 'invalid_field'], [1.5, 'invalid_field'], ['3000000', 'invalid_field'],
    [true, 'invalid_field'], [Number.NaN, 'invalid_field'], [L.amount + 1, 'insufficient_claim']]) {
    const w = world();
    await assert.rejects(w.client.collectLot(L.deal_id, {amount, broadcast: true}), {code}, String(amount));
    assert.ok(!keys(w).includes(BUILD));
  }
});

test('lot sales off, no testnet, no deal id: refused, and nothing is built', async () => {
  const off = world({state: {...STATE, lot_sales: false}});
  await assert.rejects(off.client.collectLot(L.deal_id, {broadcast: true}), {code: 'lots_off'});
  assert.deepEqual(keys(off), []);
  const pilot = world({state: {...STATE, network: 'valun-pilot-1'}});
  await assert.rejects(pilot.client.collectLot(L.deal_id, {broadcast: true}), {code: 'not_testnet'});
  assert.ok(!keys(pilot).includes(BUILD));
  const none = world();
  await assert.rejects(none.client.collectLot('', {broadcast: true}), {code: 'bad_id'});
  assert.deepEqual(keys(none), []);
});

// ---------- after a restart ----------

test('a restarted client: recoverLots saves the lot to the profile, and a new client collects it from those records', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-lots-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const file = path.join(dir, 'profile.json');
  fs.writeFileSync(file, JSON.stringify({...STATE, secret: L.profile_secret, agent_token: TOKEN}));

  const before = world({store: new FileStore(file)});
  assert.deepEqual((await before.client.recoverLots()).recovered, [L.deal_id]);

  // restarted: a new store and client read the file; the deal list is not needed again
  const after = world({store: new FileStore(file), routes: {'GET /pilot/v1/deals': {status: 500, body: {error: 'unavailable'}}}});
  const r = await after.client.collectLot(L.deal_id, {broadcast: true});
  assert.equal(r.address, L.lot_address);
  assert.ok(!keys(after).includes('GET /pilot/v1/deals'));
  assertSignedByLotKeyOnly(sentTo(after, SUBMIT)[0], L.lot_pubkey);
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.deepEqual(saved.lots[L.deal_id], {...before.store.state.lots[L.deal_id], collect_tx: r.tx_id, collected_amount: L.amount, updated_at: L.now_ms});
  assert.equal(saved.secret, L.profile_secret);
  assert.ok(!JSON.stringify(saved.lots).includes(LOT_SECRET), 'the lot secret is derived again, never kept');
});

test('a restarted client with no lot records recovers the lot itself while collecting, and saves it', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-lots-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const file = path.join(dir, 'profile.json');
  fs.writeFileSync(file, JSON.stringify({...STATE, secret: L.profile_secret, agent_token: TOKEN}));
  const w = world({store: new FileStore(file)});
  const r = await w.client.collectLot(L.deal_id);
  assert.equal(r.address, L.lot_address);
  const saved = JSON.parse(fs.readFileSync(file, 'utf8')).lots[L.deal_id];
  assert.deepEqual([saved.role, saved.lot_pubkey, saved.source, saved.transfer_id], ['buyer', L.lot_pubkey, 'recovered from the deal list', 'vt_0000000000000001']);
});

test('lot keys survive an agent key rotation: open lot is recovered, signed and collected after enroll(replace: true) and saveCredentials', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-lots-rot-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const file = path.join(dir, 'profile.json');
  fs.writeFileSync(file, JSON.stringify({...STATE, secret: L.profile_secret, agent_token: TOKEN}));

  // Rotate the agent key via enroll({replace: true}), then rotate again via saveCredentials
  const rot1Bytes = new Uint8Array(32).fill(0x66);
  const rot2Hex = '88'.repeat(32);
  const fsBefore = new FileStore(file);
  const wEnroll = world({
    store: fsBefore,
    routes: {'POST /pilot/v1/enroll': {status: 201, body: {participant_id: STATE.participant_id, agent_token: 'vpa_rot1', network: STATE.network}}},
  });
  // Inject deterministic secret generator on a Client bound to fsBefore
  const {Client: ValunClient, basis: vb, bytesToHex: b2h} = await import('../src/index.js');
  const enrollClient = new ValunClient({
    store: fsBefore, server: STATE.server,
    fetch: wEnroll.fetch,
    generateSecret: () => rot1Bytes.slice(),
  });
  const enrolled = await enrollClient.enroll(STATE.participant_id, 'vpe_rotate1', {replace: true});
  assert.equal(enrolled.pubkey, b2h(vb.publicKey(rot1Bytes)));
  fsBefore.saveCredentials(rot2Hex, 'vpa_rot2');
  fsBefore.state.pubkey = b2h(vb.publicKey(new Uint8Array(32).fill(0x88)));
  delete fsBefore.state.lots;
  fsBefore.save();

  // Reopen from disk: secret is rot2Hex, lotSecret stays pinned to L.profile_secret, nothing secret in state
  const fsAfter = new FileStore(file);
  assert.equal(fsAfter.secret(), rot2Hex);
  assert.equal(fsAfter.lotSecret(), L.profile_secret);
  assert.deepEqual(fsAfter.priorSecrets(), [L.profile_secret, b2h(rot1Bytes)]);
  assert.ok(!JSON.stringify(fsAfter.state).includes(L.profile_secret));
  assert.ok(!JSON.stringify(fsAfter.state).includes(rot2Hex));

  const wAfter = world({store: fsAfter});
  assert.equal(wAfter.client.lotPubkey(L.deal_id, 'buyer'), L.lot_pubkey, 'new/derived lot key stays pinned to lot_secret_hex');
  const rec = await wAfter.client.recoverLots();
  assert.deepEqual(rec.refused, []);
  assert.deepEqual(rec.recovered, [L.deal_id]);

  // Wipe state.lots again and prove collectLot recovers and signs with the pre-rotation lot key!
  delete fsAfter.state.lots;
  fsAfter.save();
  const wCollect = world({store: new FileStore(file)});
  const r = await wCollect.client.collectLot(L.deal_id, {broadcast: true});
  assert.equal(r.address, L.lot_address);
  assertSignedByLotKeyOnly(sentTo(wCollect, SUBMIT)[0], L.lot_pubkey);
});
