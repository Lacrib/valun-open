"""Lot sales (fix inbox #217; valun/lots.py): the lot key, its binding, the held condition, the BOLT11 check a buyer makes,
the quote's signed price line, recovery from the deal list, and the profile switch (off by default)."""
import contextlib
import hashlib
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from unittest import mock

from valun import basis as vb
from valun import cli
from valun import lots as vl
from valun.client import ValunError

SECRET = '11' * 32
DEAL = 'vd_0123456789abcdef'
# The cross-implementation vectors (js/test/lots.test.mjs has the same): the lot keys of profile secret 11..11 for DEAL.
VECTORS = {'seller': '0260caa5a1e733a2310089016b9ad199a18fac12992990323059d138424afa12c0',
           'buyer': '02c4d1a996402f19b3c7a63e8c19559a477fd98a7c4ce1a146eacfc34b756ba65f'}
# BOLT11's own example (the spec's "Please send $3 for a cup of coffee to the same peer, within one minute").
SPEC_INVOICE = ('lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpuaztrnwngzn3kdzw5hydl'
                'zf03qdgm2hdq27cqv3agm2awhz5se903vruatfhq77w3ls4evs3ch9zw97j25emudupq63nyw24cg27h2rspfj9srp')


class FakeStore:
    def __init__(self, secret, state=None):
        self._secret, self.state = secret, state or {}

    def secret(self):
        return self._secret

    def update(self, fn):
        fn(self.state)


class FakeClient:
    def __init__(self, secret, pid='vp_aaaaaaaaaaaa', deals=()):
        self.store = FakeStore(secret, {'participant_id': pid})
        self.pubkey = vb.public_key(bytes.fromhex(secret)).hex()
        self._deals = list(deals)

    def deals(self):
        return self._deals

    def _sign(self, text):
        return vb.sign(text.encode('utf-8'), bytes.fromhex(self.store.secret()), bytes.fromhex(self.pubkey)).hex()


def binding(c, deal_id, role, secret=None):
    """A binding as Valun keeps it with the deal, made by client c (or, with secret, by the lot key of another secret)."""
    pk = vl.lot_pubkey(secret or c.store.secret(), deal_id, role)
    text = vl.binding_text(deal_id, role, pk)
    return {'participant': c.store.state['participant_id'], 'pubkey': pk, 'text': text, 'signature': c._sign(text),
            'lot_signature': vl.lot_sign(secret or c.store.secret(), deal_id, role, text.encode('utf-8'))}


class Keys(unittest.TestCase):
    def test_lot_keys_are_the_documented_derivation(self):
        for role, want in VECTORS.items():
            self.assertEqual(vl.lot_pubkey(SECRET, DEAL, role), want)
            h = hashlib.sha256(b'basis/lot-key/1' + bytes.fromhex(SECRET) + DEAL.encode() + b'\x00' + role.encode()).digest()
            self.assertEqual(vb.public_key((int.from_bytes(h, 'big') % vb.N).to_bytes(32, 'big')).hex(), want)
        self.assertNotEqual(vl.lot_pubkey(SECRET, DEAL, 'seller'), vl.lot_pubkey(SECRET, 'vd_0123456789abcdee', 'seller'))
        with self.assertRaises(ValunError):
            vl.lot_pubkey(SECRET, DEAL, 'issuer')

    def test_a_lot_signature_verifies_under_the_lot_key_only(self):
        msg = b'any message'
        sig = vl.lot_sign(SECRET, DEAL, 'buyer', msg)
        self.assertTrue(vb.verify(bytes.fromhex(sig), msg, bytes.fromhex(VECTORS['buyer'])))
        self.assertFalse(vb.verify(bytes.fromhex(sig), msg, bytes.fromhex(VECTORS['seller'])))

    def test_messages(self):
        self.assertEqual(vl.binding_text(DEAL, 'seller', VECTORS['seller']), f"valun/lot-key/1\n{DEAL}\nseller\n{VECTORS['seller']}")
        A = vb.public_key(bytes.fromhex('22' * 32)).hex()
        m = vl.held_condition_message(A, VECTORS['seller'], VECTORS['buyer'], 3, 1000, {'total': 3, 'timestamp': 999}, None, 'ab' * 32,
                                      2000, 'cd' * 32, 'erg')
        self.assertEqual(len(m), 205)
        self.assertTrue(m.startswith(b'basis/held-transfer/1'))
        self.assertEqual(vl.decision_message('ef' * 32, 'cd' * 32), b'basis/held-decision/1' + bytes.fromhex('ef' * 32) + b'\x01' + bytes.fromhex('cd' * 32))


class Invoices(unittest.TestCase):
    def test_the_spec_example(self):
        r = vl.bolt11(SPEC_INVOICE)
        self.assertEqual((r['network'], r['amount_sat'], r['expiry_s'], r['timestamp']), ('bc', 250000, 60, 1496314658))
        self.assertEqual(r['payment_hash'], '0001020304050607080900010203040506070809000102030405060708090102')

    def test_a_changed_invoice_is_refused(self):
        bad = SPEC_INVOICE[:20] + ('q' if SPEC_INVOICE[20] != 'q' else 'p') + SPEC_INVOICE[21:]
        with self.assertRaises(ValunError) as e:
            vl.bolt11(bad)
        self.assertEqual(e.exception.code, 'bad_invoice')
        for x in ('', 'hello', 'lnbc1', None):
            with self.assertRaises(ValunError):
                vl.bolt11(x)


class Quotes(unittest.TestCase):
    def test_the_signed_price_line(self):
        title, desc, deliverable = vl.quote_text('b', 'd', 'a', 3_000_000, 'nanoERG', 3100)
        terms = {'service': {'title': title, 'description': desc, 'deliverable': deliverable}}
        self.assertEqual(vl.price_sat_of(terms), 3100)
        self.assertIsNone(vl.price_sat_of({'service': {'description': 'an ordinary job'}}))
        self.assertIsNone(vl.price_sat_of({'service': {'description': 'valun-lot/1 price_sat=abc'}}))


class Recovery(unittest.TestCase):
    def deal(self, did, seller, buyer, lot):
        return {'id': did, 'status': 'paid_by_transfer', 'agreement': {'terms': {
            'deal_id': did, 'payer': {'id': seller}, 'payee': {'id': buyer}, 'price': {'amount': 3_000_000, 'unit': 'nanoERG'},
            'payment_issuer': {'id': 'vp_issuer00000'}, 'service': {'description': 'valun-lot/1 price_sat=3100'}}}, 'lot': lot}

    def test_a_lot_is_found_again_from_the_deal_list_with_its_hold(self):
        D = FakeClient(SECRET, 'vp_dddddddddddd')
        lot = {'issuer': {'id': 'vp_issuer00000', 'pubkey': '02' + '33' * 32}, 'bindings': {'buyer': binding(D, DEAL, 'buyer')},
               'hold': {'transfer_id': 'vt_0000000000000001', 'hold_id': 'aa' * 32, 'payment_hash': 'bb' * 32, 'deadline_ms': 5}}
        found, refused = vl.recover(D, [self.deal(DEAL, 'vp_bbbbbbbbbbbb', 'vp_dddddddddddd', lot)])
        self.assertEqual(refused, [])
        r = found[DEAL]
        self.assertEqual((r['role'], r['lot_pubkey'], r['issuer_id'], r['amount'], r['price_sat']),
                         ('buyer', VECTORS['buyer'], 'vp_issuer00000', 3_000_000, 3100))
        self.assertEqual((r['transfer_id'], r['hold_id'], r['payment_hash']), ('vt_0000000000000001', 'aa' * 32, 'bb' * 32))

    def test_a_binding_this_profile_did_not_make_is_refused(self):
        D, other = FakeClient(SECRET, 'vp_dddddddddddd'), FakeClient('44' * 32, 'vp_dddddddddddd')
        forged = binding(other, DEAL, 'buyer')                       # another secret's lot key and registered key
        half = dict(binding(D, DEAL, 'buyer'), signature=other._sign(vl.binding_text(DEAL, 'buyer', VECTORS['buyer'])))
        for b, why in ((forged, 'derives'), (half, 'registered key')):
            found, refused = vl.recover(D, [self.deal(DEAL, 'vp_bbbbbbbbbbbb', 'vp_dddddddddddd', {'bindings': {'buyer': b}})])
            self.assertEqual(found, {})
            self.assertIn(why, refused[0]['why'])

    def test_another_participants_binding_checks_under_its_registered_key(self):
        B, D = FakeClient('55' * 32, 'vp_bbbbbbbbbbbb'), FakeClient(SECRET, 'vp_dddddddddddd')
        b = binding(B, DEAL, 'seller')
        self.assertIsNone(vl.verify_binding(D, DEAL, 'seller', b, registered_key=B.pubkey))
        self.assertIsNotNone(vl.verify_binding(D, DEAL, 'seller', b, registered_key=D.pubkey))

    def test_deals_without_a_lot_or_a_binding_are_skipped(self):
        D = FakeClient(SECRET, 'vp_dddddddddddd')
        found, refused = vl.recover(D, [self.deal(DEAL, 'vp_bbbbbbbbbbbb', 'vp_dddddddddddd', None),
                                        self.deal('vd_0000000000000002', 'vp_bbbbbbbbbbbb', 'vp_dddddddddddd', {'bindings': {}})])
        self.assertEqual((found, refused), ({}, []))


VECTORS_FILE = os.path.join(os.path.dirname(__file__), '..', '..', 'js', 'test', 'fixtures', 'lots-vectors.json')


@unittest.skipUnless(os.path.exists(VECTORS_FILE), 'the JS client is not beside this one')
class SharedVectors(unittest.TestCase):
    """The vectors the JS client's lots.js is checked against are still what this client makes (so a change on either
    side fails a test): regenerate them with js/test/fixtures/generate_lots_vectors.py after a deliberate change."""

    def test_the_shared_vectors_are_this_clients(self):
        with open(VECTORS_FILE, encoding='utf-8') as f:
            v = json.load(f)
        for k in v['keys']:
            self.assertEqual(vl.lot_pubkey(k['secret'], k['deal_id'], k['role']), k['pubkey'])
        for b in v['bindings']:
            self.assertIsNone(vl.verify_binding(None, b['deal_id'], b['role'], b, registered_key=b['registered_key']))
        for c in v['held_conditions']:
            x = c['input']
            self.assertEqual(vl.held_condition_message(x['issuer'], x['fromKey'], x['toKey'], x['amount'], x['timestamp'], x['fromBefore'],
                                                       x['toBefore'], x['paymentHash'], x['deadlineMs'], x['nft'], x['denomination']).hex(), c['message_hex'])
        for d in v['decisions']:
            self.assertEqual(vl.decision_message(d['hold_id'], d['nft'], d['release']).hex(), d['message_hex'])
        for i in v['invoices']:
            self.assertEqual(vl.bolt11(i['invoice']), i['decoded'])
        for q in v['quotes']:
            self.assertEqual(vl.price_sat_of(q['terms']), q['price_sat'])

    def test_the_shared_vectors_are_what_the_generator_makes_now(self):
        """The whole file, `valun lots collect` included (fix inbox #229: its checks and refusals, the lot key's proof,
        every request it sends): a change to what this client signs, sends or refuses fails here until the vectors are
        generated again, and then the JS client's tests must still reproduce them."""
        with mock.patch.object(sys, 'path', list(sys.path)):            # the generator puts python/src on it
            generator = runpy.run_path(os.path.join(os.path.dirname(VECTORS_FILE), 'generate_lots_vectors.py'))
            made = json.loads(json.dumps(generator['generate']()))
        with open(VECTORS_FILE, encoding='utf-8') as f:
            self.assertEqual(made, json.load(f), 'run: python js/test/fixtures/generate_lots_vectors.py')


class Switch(unittest.TestCase):
    def run_cli(self, home, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_lot_sales_are_off_until_the_profile_turns_them_on(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {'VALUN_HOME': home}):
            os.environ.pop('VALUN_PROFILE', None)
            os.makedirs(os.path.join(home, 'profiles'))
            path = os.path.join(home, 'profiles', 'default.json')
            with open(path, 'w', encoding='utf-8') as f:
                json.dump({'server': 'http://127.0.0.1:9', 'participant_id': 'vp_0a0a0a0a0a0a', 'network': 'valun-testnet-1',
                           'secret': SECRET, 'agent_token': 'vpa_' + 'x' * 32}, f)
            code, out = self.run_cli(home, 'lots', 'list')
            self.assertEqual(code, 1)
            self.assertIn('Lot sales are a preview, off', out)
            code, out = self.run_cli(home, 'config', 'lot_sales', 'on')
            self.assertEqual(code, 0, out)
            with open(path, encoding='utf-8') as f:
                self.assertIs(json.load(f)['lot_sales'], True)


class ListWords(unittest.TestCase):
    def test_a_lot_in_words(self):
        row = {'deal_id': DEAL, 'role': 'buyer', 'deal_status': 'paid_by_transfer', 'source': 'recovered from the deal list',
               'lot_key': VECTORS['buyer'], 'lot_key_matches_record': True, 'paid_to_address': '3Wexample',
               'issuer': {'id': 'vp_issuer00000', 'handle': 'issuer-a', 'pubkey': '03' + 'ab' * 32},
               'paid': {'credit': "b paid d 3000000 nanoERG of issuer-a's note by transfer (transfer applied)", 'lightning': 'd pays b 3100 sat (hold completed)'},
               'owned_amount': 3_000_000, 'collectable_amount': 0, 'collect_blocked_by': 'current_total_not_committed',
               'collect_blocked_words': 'this total is not committed on chain yet',
               'reserve_capacity': {'reserve_collateral': 10, 'issuer_outstanding': 5, 'verified': False, 'why_unverified': 'as reported'}}
        text = '\n'.join(cli._lot_lines(row, 'nanoERG'))
        for want in ('you are the buyer', 'recovered from the deal list', 'Issuer who owes this lot key: issuer-a (vp_issuer00000)',
                     'paid on chain to 3Wexample', 'You own: 3000000 nanoERG', 'You can collect on chain now: 0 nanoERG',
                     '(this total is not committed on chain yet)', '(NOT verified)', 'd pays b 3100 sat'):
            self.assertIn(want, text)
        self.assertNotIn('NOT the key', text)
        self.assertIn('NOT the key your record names', '\n'.join(cli._lot_lines(dict(row, lot_key_matches_record=False), 'nanoERG')))


class Collect(unittest.TestCase):
    """`valun lots collect` (fix inbox #226): what the lot key holds, redeemed with the lot key, to its own address."""
    ISSUER = vb.public_key(bytes.fromhex('22' * 32)).hex()

    def client(self, collectable, exists=True, records=None):
        D = FakeClient(SECRET, 'vp_dddddddddddd')
        if records is not None:
            D.store.state['lots'] = records
        lot = {'issuer': {'id': 'vp_issuer00000', 'pubkey': self.ISSUER}, 'bindings': {'buyer': binding(D, DEAL, 'buyer')}}
        D._deals = [Recovery.deal(None, DEAL, 'vp_bbbbbbbbbbbb', 'vp_dddddddddddd', lot)]
        view = dict(lot, notes={'buyer_lot': {'exists': exists, 'owned_amount': 3_000_000, 'collectable_amount': collectable,
                                              'collect_blocked_words': None if collectable else 'this total is not committed on chain yet'}})
        D.unit, D.redeemed = 'nanoERG', []
        D.request = lambda method, path, body=None: view if path == f'/pilot/v1/deals/{DEAL}/lot' else self.fail(f'unexpected {method} {path}')
        D._registered_key = lambda pid: self.ISSUER
        D.redeem = lambda issuer, amount, broadcast=False, recipient_pubkey=None, secret_hex=None: (
            D.redeemed.append((issuer, amount, broadcast, recipient_pubkey, secret_hex))
            or {'broadcast': broadcast, 'tx_id': 'ab' * 32, 'address': '3Wlot', 'amount': amount, 'signed': {'id': 'x'}})
        return D

    def test_collects_all_that_is_collectable_with_the_lot_key_after_recovering_the_lot(self):
        D = self.client(3_000_000)
        r = vl.LotSales(D).collect(DEAL, broadcast=True)
        issuer, amount, broadcast, pk, secret = D.redeemed[0]
        self.assertEqual((issuer, amount, broadcast, pk), ('vp_issuer00000', 3_000_000, True, VECTORS['buyer']))
        self.assertEqual(vb.public_key(bytes.fromhex(secret)).hex(), VECTORS['buyer'], 'signed with the lot key, not the registered key')
        self.assertNotIn('signed', r)
        self.assertEqual(D.store.state['lots'][DEAL]['source'], 'recovered from the deal list')
        self.assertEqual(D.store.state['lots'][DEAL]['collect_tx'], 'ab' * 32)

    def test_nothing_collectable_or_too_much_is_refused_before_anything_is_signed(self):
        D = self.client(0)
        with self.assertRaises(ValunError) as e:
            vl.LotSales(D).collect(DEAL)
        self.assertEqual(e.exception.code, 'nothing_collectable')
        self.assertIn('not committed on chain yet', str(e.exception))
        D = self.client(3_000_000)
        for amount, code in ((3_000_001, 'insufficient_claim'), (0, 'invalid_field'), (True, 'invalid_field')):
            with self.assertRaises(ValunError) as e:
                vl.LotSales(D).collect(DEAL, amount=amount)
            self.assertEqual(e.exception.code, code)
        self.assertEqual(D.redeemed, [])
        D = self.client(3_000_000, records={DEAL: {'role': 'buyer', 'lot_pubkey': VECTORS['seller']}})
        with self.assertRaises(ValunError) as e:
            vl.LotSales(D).collect(DEAL)
        self.assertEqual(e.exception.code, 'bad_template', 'a record naming another key is never signed for')

    def test_redeem_takes_a_lot_key_only_with_its_own_secret(self):
        from types import SimpleNamespace
        from valun import client as vc
        fake = SimpleNamespace(_on_testnet=lambda: None)
        for pk, secret in ((VECTORS['buyer'], None), (None, '11' * 32), (VECTORS['buyer'], '44' * 32)):
            with self.assertRaises(ValunError) as e:
                vc.Client.redeem(fake, 'vp_issuer00000', 3_000_000, recipient_pubkey=pk, secret_hex=secret)
            self.assertEqual(e.exception.code, 'invalid_field')

    def test_lot_keys_survive_agent_key_rotation_for_recovery_signing_and_collection(self):
        from valun import client as vc
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'profile.json')
            store = vc.FileStore(path)
            store.state.update({'server': 'https://valun.invalid', 'participant_id': 'vp_dddddddddddd',
                                'pubkey': vb.public_key(bytes.fromhex(SECRET)).hex(), 'network': 'valun-testnet-1',
                                'lot_sales': True})
            store.save_credentials(SECRET, 'vpa_old_token')
            c_before = vc.Client(store, 'https://valun.invalid')
            b_open = binding(c_before, DEAL, 'buyer')
            self.assertEqual(b_open['pubkey'], VECTORS['buyer'])

            # Rotate the agent key via enroll(replace=True), then rotate a second time via save_credentials:
            rot1_sec = '66' * 32
            rot1_pk = vb.public_key(bytes.fromhex(rot1_sec)).hex()
            with mock.patch.object(vc.Client, 'request', lambda _self, method, p, body=None, **kw:
                                   {'participant_id': 'vp_dddddddddddd', 'agent_token': 'vpa_rot1', 'network': 'valun-testnet-1'}
                                   if method == 'POST' and p == '/pilot/v1/enroll' else AssertionError(p)):
                res = c_before.enroll('vp_dddddddddddd', 'vpe_rotate1', secret=rot1_sec, replace=True)
            self.assertEqual(res['pubkey'], rot1_pk)
            store.save_credentials('88' * 32, 'vpa_rot2')
            store.state['pubkey'] = vb.public_key(bytes.fromhex('88' * 32)).hex()
            store.state.pop('lots', None)                   # force full recovery from the deal list!
            store.save()

            reloaded = vc.FileStore(path)
            self.assertEqual(reloaded.lot_secret(), SECRET)
            self.assertEqual(reloaded.secret(), '88' * 32)
            self.assertEqual(reloaded.prior_secrets(), [SECRET, rot1_sec])

            lot = {'issuer': {'id': 'vp_issuer00000', 'pubkey': self.ISSUER}, 'bindings': {'buyer': b_open}}
            deals = [Recovery.deal(None, DEAL, 'vp_bbbbbbbbbbbb', 'vp_dddddddddddd', lot)]
            view = dict(lot, notes={'buyer_lot': {'exists': True, 'owned_amount': 3_000_000, 'collectable_amount': 3_000_000,
                                                  'collect_blocked_words': None}})
            c_after = vc.Client(reloaded, 'https://valun.invalid')
            c_after.deals = lambda: deals
            c_after.request = lambda method, p, body=None, **kw: view if p == f'/pilot/v1/deals/{DEAL}/lot' else self.fail(p)
            c_after._registered_key = lambda _pid: self.ISSUER
            redeemed = []
            c_after.redeem = lambda issuer, amount, broadcast=False, recipient_pubkey=None, secret_hex=None: (
                redeemed.append((issuer, amount, broadcast, recipient_pubkey, secret_hex))
                or {'broadcast': broadcast, 'tx_id': 'ef' * 32, 'address': '3Wlot', 'amount': amount, 'signed': {'id': 'x'}})

            r = vl.LotSales(c_after).collect(DEAL, broadcast=True)
            self.assertEqual(len(redeemed), 1)
            issuer, amount, broadcast, pk, lot_sec_hex = redeemed[0]
            self.assertEqual((issuer, amount, broadcast, pk), ('vp_issuer00000', 3_000_000, True, VECTORS['buyer']))
            self.assertEqual(vb.public_key(bytes.fromhex(lot_sec_hex)).hex(), VECTORS['buyer'])
            self.assertEqual(reloaded.state['lots'][DEAL]['collect_tx'], 'ef' * 32)
            self.assertNotIn('signed', r)

    def test_lot_payment_signs_only_note_slots_never_ordinary_prior_acknowledgment(self):
        from valun import novation as nv
        from valun.client import sha256_hex
        B = FakeClient(SECRET, 'vp_bbbbbbbbbbbb')
        D = FakeClient('44' * 32, 'vp_dddddddddddd')
        A_pk = self.ISSUER
        Bs = VECTORS['seller']
        Ds = vl.lot_pubkey('44' * 32, DEAL, 'buyer')
        deliverable_sha = sha256_hex('ready')
        terms = {'network': 'valun-testnet-1', 'deal_id': DEAL, 'payer': {'id': 'vp_bbbbbbbbbbbb'},
                 'payee': {'id': 'vp_dddddddddddd'}, 'price': {'amount': 3_000_000, 'unit': 'nanoERG'},
                 'payment_issuer': {'id': 'vp_issuer00000'}, 'service': {'description': 'valun-lot/1 price_sat=3100'}}
        lv = {'issuer': {'id': 'vp_issuer00000', 'pubkey': A_pk}, 'seller_key': Bs, 'buyer_key': Ds,
              'bindings': {'seller': binding(B, DEAL, 'seller'), 'buyer': binding(D, DEAL, 'buyer')}}
        d = {'id': DEAL, 'status': 'delivered', 'agreement': {'terms_hash': TERMS_HASH, 'terms': terms}, 'lot': lv}
        T = 1_764_000_001_999
        fb = {'total': 3_000_000, 'timestamp': 1_764_000_000_999}
        msgs = vl.lot_payment_messages(A_pk, Bs, Ds, 3_000_000, T, fb, None, NFT_HEX, 'erg')
        self.assertEqual(set(msgs.keys()), {f'{A_pk}>{Bs}:new', f'{A_pk}>{Ds}:new'})
        self.assertTrue(all(not k.endswith(':prior') for k in msgs))
        q = nv.quote_digest({'network': 'valun-testnet-1', 'tracker_nft_id': NFT_HEX, 'denomination': 'erg',
                             'deal_id': DEAL, 'terms_hash': TERMS_HASH, 'deliverable_sha256': deliverable_sha,
                             'issuer_pubkey': A_pk, 'payer_pubkey': Bs, 'payee_pubkey': Ds, 'amount': 3_000_000})
        tpl = {'terms_hash': TERMS_HASH, 'deliverable_sha256': deliverable_sha, 'quote_digest': q,
               'issuer': {'id': 'vp_issuer00000', 'pubkey': A_pk}, 'payer': {'pubkey': Bs}, 'payee': {'pubkey': Ds},
               'amount': 3_000_000, 'timestamp': T, 'from_edge': {'before': fb}, 'to_edge': {'before': None},
               'messages': {k: v.hex() for k, v in msgs.items()}}
        posted = []

        def req(method, path, body=None):
            if method == 'GET' and path.startswith(f'/pilot/v1/deals/{DEAL}/transfer-template'):
                return tpl
            if method == 'POST' and path == f'/pilot/v1/deals/{DEAL}/pay-by-transfer':
                posted.append(body)
                return {'payment': {'transfer_id': 'vt_0000000000000099'}}
            raise AssertionError(f'unexpected {method} {path}')

        B.request = req
        B._registered_key = lambda pid: D.pubkey if pid == 'vp_dddddddddddd' else A_pk
        tid = vl.LotSales(B)._pay_from_lot(DEAL, d, lv, 'vp_issuer00000', {'nft': NFT_HEX, 'denomination': 'erg'})
        self.assertEqual(tid, 'vt_0000000000000099')
        sigs = posted[0]['signatures']
        self.assertEqual(set(sigs.keys()), {f'{A_pk}>{Bs}:new', f'{A_pk}>{Ds}:new'})
        for slot_key, sig_hex in sigs.items():
            self.assertFalse(slot_key.endswith(':prior'))
            self.assertTrue(vb.verify(bytes.fromhex(sig_hex), msgs[slot_key], bytes.fromhex(Bs)))


try:
    import cryptography  # noqa: F401  (the `lots` extra)
    HAVE_PYCA = True
except ImportError:
    HAVE_PYCA = False
SEALED_VECTOR = os.path.join(os.path.dirname(__file__), 'fixtures', 'tr23f-sealed-release.json')
NFT_HEX = '42' * 32
TERMS_HASH = 'ab' * 32


class FakeNode:
    """The seller's or buyer's own LND node, as LndRest answers: an invoice state, a settle, a payment's preimage."""

    def __init__(self, state='ACCEPTED', fail_first_settle=False, preimage=None):
        self.state, self.fail, self.settled, self.preimage = state, fail_first_settle, [], preimage

    def invoice_state(self, payment_hash):
        return self.state

    def settle(self, preimage):
        if self.fail:
            self.fail = False
            raise ValunError('lnd_unreachable', 'your node did not answer POST /v2/invoices/settle: ConnectionRefusedError')
        self.settled.append(preimage)
        self.state = 'SETTLED'

    def payment_preimage(self, payment_hash):
        return self.preimage


class SealingRelay(FakeClient):
    """The seller's client against a fake Valun relay and tracker that seal as TR-23f does (pyca/cryptography HPKE, the
    tracker's info), after checking the lot key's signature over the sealed release message. The first box is kept: a
    retry gets it again, byte for byte."""

    def __init__(self, preimage):
        super().__init__(SECRET, 'vp_bbbbbbbbbbbb')
        self.unit, self.asked, self.box, self.preimage = 'nanoERG', [], None, preimage
        self.hold_id, self.ph = 'cd' * 32, hashlib.sha256(preimage).hexdigest()
        self.store.state['lots'] = {DEAL: {'role': 'seller', 'lot_pubkey': VECTORS['seller'], 'payment_hash': self.ph}}

    def deal(self, deal_id):
        return {'id': DEAL, 'status': 'paying_by_transfer', 'agreement': {'terms_hash': TERMS_HASH, 'terms': {
            'deal_id': DEAL, 'payer': {'id': 'vp_bbbbbbbbbbbb'}, 'payee': {'id': 'vp_dddddddddddd'}, 'price': {'amount': 3_000_000},
            'payment_issuer': {'id': 'vp_issuer00000'}, 'service': {'description': 'valun-lot/1 price_sat=3100'}}},
            'lot': {'transfer_id': 'vt_0000000000000001', 'sale_ref': vl.sale_ref(DEAL, TERMS_HASH).hex()}}

    def info(self):
        return {'tracker_nft_id': NFT_HEX, 'denomination': 'erg'}

    def request(self, method, path, body=None, **kw):
        self.asked.append((method, path, body))
        if path == '/pilot/v1/transfers/vt_0000000000000001':
            return {'id': 'vt_0000000000000001', 'condition': {'hold_id': self.hold_id, 'payment_hash': self.ph}}
        if path == '/pilot/v1/transfers/vt_0000000000000001/lot-release':
            from cryptography.hazmat.primitives import hpke
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
            ref = bytes.fromhex(body['sale_ref'])
            msg = vl.sealed_release_message(self.hold_id, body['release_pubkey'], ref, NFT_HEX)
            assert vb.verify(bytes.fromhex(body['signature']), msg, bytes.fromhex(VECTORS['seller'])), 'signed by the seller lot key'
            if self.box is None:
                info = vl.seal_info(self.hold_id, self.ph, NFT_HEX, VECTORS['seller'], body['release_pubkey'], ref)
                suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
                out = suite.encrypt(self.preimage, X25519PublicKey.from_public_bytes(bytes.fromhex(body['release_pubkey'])), info)
                self.box = {'suite': vl.SEAL_SUITE, 'release_pubkey': body['release_pubkey'], 'sale_ref': body['sale_ref'],
                            'enc': out[:32].hex(), 'ct': out[32:].hex()}
            return {'hold_id': self.hold_id, 'state': 'released', 'sealed_release': self.box}
        if path == '/pilot/v1/transfers/vt_0000000000000001/lot-complete':
            return {'state': 'completed', 'transfer': {'state': 'applied'}}
        raise AssertionError(f'unexpected {method} {path}')


@unittest.skipUnless(HAVE_PYCA, 'needs the `lots` extra (cryptography)')
class SealedRelease(unittest.TestCase):
    """TR-23f in the seller's client: the release key bound to the exact sale, the tracker's box opened here only, and
    the preimage handed to the node, never printed."""
    P = bytes(range(32))

    def test_messages_and_the_sale_reference_match_the_server_and_the_tracker(self):
        self.assertEqual(vl.sale_ref(DEAL, TERMS_HASH).hex(), 'dd3ee19fc458f4ae1bfd2ca98c5bf5bbf63aa3dcc7e939bfc24dd7e57c96bd48')
        m = vl.sealed_release_message('aa' * 32, 'bb' * 32, b'\xcc' * 32, NFT_HEX)
        self.assertEqual((len(m), m[:21], m[53]), (150, b'basis/held-decision/2', 1))
        info = vl.seal_info('aa' * 32, 'ee' * 32, NFT_HEX, VECTORS['seller'], 'bb' * 32, b'\xcc' * 32)
        self.assertEqual((len(info), info[:17]), (210, b'basis/held-seal/1'))

    def test_the_release_key_is_bound_to_the_exact_sale(self):
        sk, pk = vl.release_key(SECRET, DEAL, TERMS_HASH, 'cd' * 32)
        self.assertEqual(vl.release_key(SECRET, DEAL, TERMS_HASH, 'cd' * 32)[1], pk, 'derived again: the same key (a restart needs nothing stored)')
        others = {vl.release_key(SECRET, 'vd_0000000000000001', TERMS_HASH, 'cd' * 32)[1], vl.release_key(SECRET, DEAL, 'ac' * 32, 'cd' * 32)[1],
                  vl.release_key(SECRET, DEAL, TERMS_HASH, 'ce' * 32)[1], vl.release_key('44' * 32, DEAL, TERMS_HASH, 'cd' * 32)[1]}
        self.assertEqual(len(others), 4)
        self.assertNotIn(pk, others, 'another deal, agreement, hold or profile: another key')

    def test_the_trackers_box_opens_here_and_under_no_other_info_or_key(self):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        with open(SEALED_VECTOR, encoding='utf-8') as f:
            v = json.load(f)
        self.assertEqual(v['suite'], vl.SEAL_SUITE)
        sk = X25519PrivateKey.from_private_bytes(bytes.fromhex(v['release_secret']))
        box = {'enc': v['enc'], 'ct': v['ct']}
        self.assertEqual(vl.open_sealed_release(sk, box, bytes.fromhex(v['info'])).hex(), v['preimage'])
        for info, key in ((bytes.fromhex(v['info'])[:-1] + b'\x00', sk), (bytes.fromhex(v['info']), X25519PrivateKey.from_private_bytes(b'\x01' * 32))):
            with self.assertRaises(ValunError) as e:
                vl.open_sealed_release(key, box, info)
            self.assertEqual(e.exception.code, 'bad_sealed_release')

    def test_release_settles_through_the_node_and_a_retry_keeps_the_binding_never_showing_the_preimage(self):
        c, node = SealingRelay(self.P), FakeNode(fail_first_settle=True)
        with self.assertRaises(ValunError) as e:                  # the release went through; the node did not answer
            vl.LotSales(c).release(DEAL, lnd=node)
        self.assertEqual(e.exception.code, 'lnd_unreachable')
        self.assertNotIn(self.P.hex(), str(e.exception))
        first_box = dict(c.box)
        out = vl.LotSales(c).release(DEAL, lnd=node)              # the same command again
        self.assertEqual(node.settled, [self.P], 'the node got the preimage')
        self.assertEqual(c.box, first_box, 'the retry got the same box')
        self.assertEqual(out['box_sha256'], hashlib.sha256(bytes.fromhex(first_box['enc'] + first_box['ct'])).hexdigest())
        self.assertEqual((out['release_pubkey'], out['sale_ref']), (first_box['release_pubkey'], vl.sale_ref(DEAL, TERMS_HASH).hex()))
        seen = json.dumps(out) + json.dumps(c.store.state) + json.dumps([a for a in c.asked])
        self.assertNotIn(self.P.hex(), seen, 'the preimage is in no output, record or request to Valun')
        again = vl.LotSales(c).release(DEAL, lnd=node)            # settled: nothing asked again
        self.assertEqual(again['delivered'], 'already settled')

    def test_release_needs_one_destination_and_a_node_that_holds_the_payment(self):
        c = SealingRelay(self.P)
        for kw in ({}, {'lnd': FakeNode(), 'preimage_file': 'x'}):
            with self.assertRaises(ValunError) as e:
                vl.LotSales(c).release(DEAL, **kw)
            self.assertEqual(e.exception.code, 'bad_arguments')
        with self.assertRaises(ValunError) as e:
            vl.LotSales(c).release(DEAL, lnd=FakeNode(state='OPEN'))
        self.assertEqual(e.exception.code, 'not_paid_yet')
        self.assertFalse([a for a in c.asked if a[1].endswith('/lot-release')], 'nothing was released')

    def test_release_to_a_new_0600_file(self):
        c = SealingRelay(self.P)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'pre')
            out = vl.LotSales(c).release(DEAL, preimage_file=path)
            with open(path, encoding='ascii') as f:
                self.assertEqual(f.read(), self.P.hex())
            if os.name == 'posix':
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertNotIn(self.P.hex(), json.dumps(out))
            with self.assertRaises(ValunError) as e:
                vl.LotSales(c).release(DEAL, preimage_file=path)
            self.assertEqual(e.exception.code, 'bad_arguments', 'an existing file is never overwritten')

    def test_complete_takes_the_preimage_from_the_node_or_a_file_never_the_command_line(self):
        c = SealingRelay(self.P)
        out = vl.LotSales(c).complete(DEAL, lnd=FakeNode(preimage=self.P))
        self.assertEqual(out['state'], 'completed')
        self.assertEqual(c.asked[-1][2], {'preimage': self.P.hex()})
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'pre')
            with open(path, 'w', encoding='ascii') as f:
                f.write('00' * 32)
            with self.assertRaises(ValunError) as e:
                vl.LotSales(c).complete(DEAL, preimage_file=path)
            self.assertEqual(e.exception.code, 'bad_preimage')
        with self.assertRaises(SystemExit):                       # argparse: no positional preimage any more
            with contextlib.redirect_stderr(io.StringIO()):
                cli.main(['lots', 'complete', DEAL, self.P.hex()])


if __name__ == '__main__':
    unittest.main()
