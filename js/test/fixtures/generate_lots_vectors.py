"""Writes lots-vectors.json: lot-sale vectors from the Python client (valun/lots.py) that the JS client's lots.js must
reproduce (js/test/lots.test.js) and the Python tests check against (python/tests/test_lots.py); and lot_collect (fix
inbox #229), what the Python client does to collect from a lot key (`valun lots collect`): the checks of a redemption and
what they refuse, the lot key's proof under a fixed nonce, and every request, result and record of LotSales.collect
against recorded server and Ergo node answers (js/test/lots-collect.test.js). Offline. Signing nonces and the clock are
fixed, so a rerun writes the same file. Run from the repository root: python js/test/fixtures/generate_lots_vectors.py
(it puts python/src on the path)."""
import copy
import hashlib
import io
import json
import os
import sys
import types
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..', 'python', 'src'))
from valun import basis as vb  # noqa: E402
from valun import client as vc  # noqa: E402
from valun import ergo as ve  # noqa: E402
from valun import lots as vl  # noqa: E402

SECRETS = ['11' * 32, '7f' * 31 + '01']
DEALS = ['vd_0123456789abcdef', 'vd_fedcba9876543210']
NFT = 'cd' * 32
SPEC_INVOICE = ('lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpuaztrnwngzn3kdzw5hydl'
                'zf03qdgm2hdq27cqv3agm2awhz5se903vruatfhq77w3ls4evs3ch9zw97j25emudupq63nyw24cg27h2rspfj9srp')

# The collecting profile (secret SECRETS[0]) is ME: the buyer D of DEALS[0] and the seller of DEALS[1].
T0_MS = 1_764_000_000_000
SERVER, NODE, EXPLORER = 'https://valun.invalid', 'http://node.invalid:9052', 'https://explorer.invalid'
ME, OTHER, ISSUER_ID = 'vp_dddddddddddd', 'vp_bbbbbbbbbbbb', 'vp_aaaaaaaaaaaa'
ISSUER_SECRET, TRACKER_SECRET = '22' * 32, '33' * 32
AVL = '64' + '00' * 33 + '0320' + '00'
RESERVE_ID, FEE_ID, TRACKER_BOX_ID, RESERVE_NFT = '31' * 32, '32' * 32, '33' * 32, '77' * 32
RESERVE_VALUE, FEE_VALUE = 1_000_000_000, 50_000_000


def _number(label):
    return int(hashlib.sha256(f'valun-open/js/lots-vectors/{label}'.encode('ascii')).hexdigest(), 16)


class _Nonces:
    """valun.basis's `secrets` while generating, so that every signature is the same on every run."""

    def __init__(self):
        self.n = 0

    def randbelow(self, limit):
        self.n += 1
        return _number(f'nonce/{self.n}') % limit


def _pub(secret_hex):
    return vb.public_key(bytes.fromhex(secret_hex)).hex()


def _scalar(label):
    return _number(label) % (vb.N - 1) + 1


def _with_nonce(r, fn):
    """fn() with r as the nonce of the proof it makes (valun.basis draws randbelow(n - 1) + 1)."""
    saved, vb.secrets = vb.secrets, types.SimpleNamespace(randbelow=lambda limit: r - 1)
    try:
        return fn()
    finally:
        vb.secrets = saved


# ---------------------------------------------------------------- a redemption, as the tracker builds it
def _p2s_address(tree):
    body = bytes([0x13]) + bytes.fromhex(tree)                      # a testnet P2S address
    return ve._base58(body + hashlib.blake2b(body, digest_size=32).digest()[:4])


def _reserve_tree():
    return '100108cd' + _pub(ISSUER_SECRET) + '7300'                # a stand-in script: the checks compare it, never run it


def _boxes():
    """The boxes the redemption spends, as the Ergo node reports them: the issuer's reserve and the tracker's fee box."""
    reserve = {'boxId': RESERVE_ID, 'value': RESERVE_VALUE, 'ergoTree': _reserve_tree(), 'creationHeight': 639_600,
               'assets': [{'tokenId': RESERVE_NFT, 'amount': 1}],
               'additionalRegisters': {'R4': '07' + _pub(ISSUER_SECRET), 'R5': AVL, 'R6': '0e20' + NFT}}
    fee = {'boxId': FEE_ID, 'value': FEE_VALUE, 'ergoTree': ve.p2pk_tree(_pub(TRACKER_SECRET)), 'creationHeight': 639_600,
           'assets': [], 'additionalRegisters': {}}
    return [reserve, fee]


def _resign(built):
    """The (changed) transaction as the tracker's fee-signed one, so that a check after that one is reached."""
    built['partial_tx']['id'] = ve.tx_id(built['unsigned_tx'])


def _built(amount, recipient):
    """POST /redemption/build's answer for `amount` to the key `recipient`: the reserve that much lower, the payment to the
    key's P2PK address, the miner fee and the tracker's change; the tracker has signed its fee box."""
    reserve, fee = _boxes()
    extension = {'0': '0200', '1': '07' + recipient, '2': '0e0122', '3': '0580897a', '4': '05a09c01', '5': '0e0155', '6': '0e00',
                 '8': '0e0188'}
    outputs = [
        {'value': reserve['value'] - amount, 'ergoTree': reserve['ergoTree'], 'creationHeight': 639_650,
         'assets': reserve['assets'], 'additionalRegisters': reserve['additionalRegisters']},
        {'value': amount, 'ergoTree': ve.p2pk_tree(recipient), 'creationHeight': 639_650, 'assets': [], 'additionalRegisters': {}},
        {'value': ve.FEE, 'ergoTree': ve.MINER_FEE_TREE, 'creationHeight': 639_650, 'assets': [], 'additionalRegisters': {}},
        {'value': fee['value'] - ve.FEE, 'ergoTree': fee['ergoTree'], 'creationHeight': 639_650, 'assets': [], 'additionalRegisters': {}}]
    unsigned = {'inputs': [{'boxId': RESERVE_ID, 'extension': extension}, {'boxId': FEE_ID, 'extension': {}}],
                'dataInputs': [{'boxId': TRACKER_BOX_ID}], 'outputs': outputs}
    tx_id = ve.tx_id(unsigned)
    fee_proof = _with_nonce(_scalar(f'the fee proof of {tx_id}'),        # the same for the same transaction, whenever built
                            lambda: vb.ergo_prove_dlog(ve.tx_bytes_to_sign(unsigned), bytes.fromhex(TRACKER_SECRET)).hex())
    partial = {'id': tx_id,
               'inputs': [{'boxId': RESERVE_ID, 'spendingProof': {'proofBytes': '', 'extension': extension}},
                          {'boxId': FEE_ID, 'spendingProof': {'proofBytes': fee_proof, 'extension': {}}}],
               'dataInputs': unsigned['dataInputs'],
               'outputs': [dict(o, boxId=hashlib.sha256(f'{tx_id}/{i}'.encode('ascii')).hexdigest(), transactionId=tx_id, index=i)
                           for i, o in enumerate(outputs)]}
    issuer = {'id': ISSUER_ID, 'handle': 'issuer-a', 'pubkey': _pub(ISSUER_SECRET)}
    return copy.deepcopy({'issuer': issuer, 'amount': amount, 'unsigned_tx': unsigned, 'partial_tx': partial})


def _refusals(amount, recipient, registered):
    """Redemptions that must not be signed, each with the Python client's refusal: what it changes in the good one (the
    unsigned transaction and the id the tracker fee-signed; the input boxes, where the node's differ)."""
    def change(name, fn, resign=True):
        built, boxes = _built(amount, recipient), _boxes()
        fn(built['unsigned_tx'], boxes)
        if resign:
            _resign(built)
        try:
            ve.check_redemption(built, issuer_pubkey=_pub(ISSUER_SECRET), recipient_pubkey=recipient, amount=amount,
                                tracker_nft_id=NFT, reserve_tree=_reserve_tree(), input_boxes=boxes)
        except vc.ValunError as e:
            out = {'name': name, 'unsigned_tx': built['unsigned_tx'], 'partial_id': built['partial_tx']['id'], 'code': e.code,
                   'message': str(e)}
            return out if boxes == _boxes() else dict(out, input_boxes=boxes)
        raise AssertionError(f'not refused: {name}')

    def output(i, **fields):
        return lambda tx, boxes: tx['outputs'][i].update(fields)

    def extension(key, value):
        return lambda tx, boxes: tx['inputs'][0]['extension'].update({key: value})

    def box(i, **fields):
        return lambda tx, boxes: boxes[i].update(fields)
    own, registers = ve.p2pk_tree(recipient), _boxes()[0]['additionalRegisters']
    return [
        change('it pays the registered key, not the lot key', output(1, ergoTree=ve.p2pk_tree(registered))),
        change('it pays one nanoERG less', output(1, value=amount - 1)),
        change('it pays one nanoERG more', output(1, value=amount + 1)),
        change('a second output pays the lot key', output(3, ergoTree=own)),
        change('the payment carries a token', output(1, assets=[{'tokenId': RESERVE_NFT, 'amount': 1}])),
        change("it spends a box at the lot key's address", box(1, ergoTree=own)),
        change('the reserve loses more than the amount', output(0, value=RESERVE_VALUE - amount - 1)),
        change("the reserve's tracker changes", output(0, additionalRegisters=dict(registers, R6='0e20' + '00' * 32))),
        change("the reserve's token leaves it", output(0, assets=[])),
        change('the reserve input names the registered key as receiver', extension('1', '07' + registered)),
        change('the reserve input is spent by another action', extension('0', '0201')),
        change("it is not the issuer's reserve", box(0, additionalRegisters=dict(registers, R4='07' + registered))),
        change('the node reports another box', box(1, boxId='34' * 32)),
        change('it is not the transaction the tracker fee-signed', output(1, value=amount - 1), resign=False),
    ]


# ---------------------------------------------------------------- `valun lots collect`, run by the Python client
class _Profile:
    def __init__(self, state, secret):
        self.state, self._secret = state, secret

    def secret(self):
        return self._secret

    def token(self):
        return 'vpa_TEST-ONLY-lots'

    def save(self):
        pass

    def update(self, fn):
        return fn(self.state)


def _without_proof(body):
    """A request body with this client's proof replaced: its nonce is random in a real run."""
    body = copy.deepcopy(body)
    if isinstance(body, dict) and 'signed_tx' in body:
        body['signed_tx']['inputs'][0]['spendingProof']['proofBytes'] = '<proof>'
    return body


def _collect(scenario, base_routes):
    """LotSales.collect(**kwargs) of a profile in `state`, the server and the node answering from the base routes changed
    by the scenario's own."""
    routes, log = {**base_routes, **scenario['routes']}, []

    def answer(key):
        r = routes.get(key)
        return (599, {'error': 'unexpected_request', 'message': key}) if r is None else (r.get('status', 200), copy.deepcopy(r.get('body')))

    def request(method, path, body=None, auth=True, token=None):
        key = f'{method} {path}'
        log.append({'key': key, 'body': _without_proof(body)})
        status, payload = answer(key)
        if 200 <= status < 300:
            return payload
        raise vc.ValunError(payload.get('error', 'http_error'), payload.get('message') or payload.get('error'), status)

    def node_open(req, timeout=None):
        key = f'{req.get_method()} {req.full_url}'
        log.append({'key': key, 'body': None})
        status, payload = answer(key)
        text = io.BytesIO(json.dumps(payload).encode('utf-8'))
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, 'refused', {}, text)
        return text

    store = _Profile(copy.deepcopy(scenario['state']), SECRETS[0])
    c = vc.Client(store)
    c.request = request
    c._ergo_node = lambda chain, node_url=None: ve.Node(chain['node'], opener=node_open)
    try:
        result = {'value': vl.LotSales(c).collect(**scenario['kwargs'])}
    except vc.ValunError as e:
        result = {'raises': 'ValunError', 'code': e.code, 'message': str(e)}
    return dict(scenario, result=result, requests=log, lots_after=store.state.get('lots'))


def _deal(deal_id, role, signer=SECRETS[0]):
    """The deal view in this profile's list: its lot section binds this profile's lot key, signed by `signer` (its
    registered key) and by the lot key."""
    pk = vl.lot_pubkey(SECRETS[0], deal_id, role)
    text = vl.binding_text(deal_id, role, pk)
    binding = {'pubkey': pk, 'text': text, 'signature': vb.sign(text.encode('utf-8'), bytes.fromhex(signer)).hex(),
               'lot_signature': vl.lot_sign(SECRETS[0], deal_id, role, text.encode('utf-8'))}
    payer, payee = (OTHER, ME) if role == 'buyer' else (ME, OTHER)
    issuer = {'id': ISSUER_ID, 'pubkey': _pub(ISSUER_SECRET)}
    terms = {'deal_id': deal_id, 'payer': {'id': payer}, 'payee': {'id': payee}, 'price': {'amount': 3_000_000},
             'payment_issuer': issuer, 'service': {'description': 'valun-lot/1 price_sat=3100'}}
    return {'id': deal_id, 'status': 'paid_by_transfer', 'agreement': {'terms': terms},
            'lot': {'issuer': issuer, 'bindings': {role: binding}, 'hold': {'transfer_id': 'vt_0000000000000001', 'hold_id': 'aa' * 32,
                                                                            'payment_hash': 'bb' * 32, 'deadline_ms': T0_MS + 1}}}


def _view(role, collectable, exists=True, why=None):
    note = {'exists': exists, 'owned_amount': 3_000_000, 'collectable_amount': collectable, 'collect_blocked_words': why,
            'collect_blocked_by': 'current_total_not_committed' if why else None}
    other = 'seller_lot' if role == 'buyer' else 'buyer_lot'
    return {'issuer': {'id': ISSUER_ID, 'handle': 'issuer-a', 'pubkey': _pub(ISSUER_SECRET)},
            'notes': {f'{role}_lot': note, other: {'exists': False}}}


def _routes(deal_id, role, amount, **changed):
    """What the server and the node answer for a collection of `amount` from this profile's `role` lot key of the deal."""
    pk = vl.lot_pubkey(SECRETS[0], deal_id, role)
    built, boxes = _built(amount, pk), _boxes()
    tx_id = built['partial_tx']['id']
    routes = {
        'GET /pilot/v1/deals': {'body': [_deal(deal_id, role)]},
        f'GET /pilot/v1/deals/{deal_id}/lot': {'body': _view(role, 3_000_000)},
        f'GET /pilot/v1/participants/{ISSUER_ID}': {'body': {'id': ISSUER_ID, 'handle': 'issuer-a', 'status': 'active',
                                                             'pubkey': _pub(ISSUER_SECRET)}},
        'GET /pilot/v1/chain': {'body': {'node': NODE, 'explorer': EXPLORER, 'tracker_nft_id': NFT,
                                         'reserve_contract': _p2s_address(_reserve_tree())}},
        f'GET {NODE}/info': {'body': {'network': 'testnet', 'fullHeight': 639_650}},
        f'GET {NODE}/utxo/byId/{RESERVE_ID}': {'body': boxes[0]},
        f'GET {NODE}/utxo/byId/{FEE_ID}': {'body': boxes[1]},
        'POST /pilot/v1/redemption/build': {'body': built},
        'POST /pilot/v1/redemption/submit': {'body': {'tx_id': tx_id, 'explorer': f'{EXPLORER}/en/transactions/{tx_id}'}},
    }
    routes.update(changed.get('routes') or {})
    return routes


def _scenarios(base_routes):
    deal, other_deal = DEALS
    buyer = vl.lot_pubkey(SECRETS[0], deal, 'buyer')
    state = {'server': SERVER, 'participant_id': ME, 'pubkey': _pub(SECRETS[0]), 'network': 'valun-testnet-1', 'lot_sales': True}
    known = dict(state, lots={deal: {'role': 'buyer', 'lot_pubkey': buyer, 'issuer_id': ISSUER_ID, 'source': 'profile'}})
    amount = 3_000_000
    build, view = 'POST /pilot/v1/redemption/build', f'GET /pilot/v1/deals/{deal}/lot'

    def sc(name, kwargs=None, profile=state, routes=None, role='buyer', asked=amount):
        did = (kwargs or {}).get('deal_id', deal)
        full = _routes(deal if role == 'buyer' else other_deal, role, asked, routes=routes)
        return {'name': name, 'kwargs': dict({'deal_id': did}, **(kwargs or {})), 'state': profile,
                'routes': {k: v for k, v in full.items() if base_routes.get(k) != v}}

    def pays(fn):
        built = _built(amount, buyer)
        fn(built['unsigned_tx'])
        _resign(built)
        return {build: {'body': built}}
    return [
        sc('dry run: the lot recovered from the deal list, all that can be collected now'),
        sc('broadcast: the lot recovered from the deal list', {'broadcast': True}),
        sc("broadcast: the lot from the profile's records, a smaller amount named", {'amount': 2_000_000, 'broadcast': True},
           profile=known, asked=2_000_000),
        sc('the seller collects what its seller lot key holds', {'deal_id': other_deal, 'broadcast': True}, role='seller'),
        sc('nothing collectable while the chain does not commit the total', {'broadcast': True},
           routes={view: {'body': _view('buyer', 0, why='this total is not committed on chain yet')}}),
        sc('nothing collectable: the lot key holds no note', routes={view: {'body': _view('buyer', 3_000_000, exists=False)}}),
        sc('more than can be collected', {'amount': amount + 1, 'broadcast': True}),
        sc('an amount of 0', {'amount': 0}),
        sc('a deal with no lot of this profile', {'deal_id': 'vd_00000000000000ff', 'broadcast': True}),
        sc('a binding in the deal list that this profile did not sign', {'broadcast': True},
           routes={'GET /pilot/v1/deals': {'body': [_deal(deal, 'buyer', signer=SECRETS[1])]}}),
        sc('a record that names another key than this profile derives', {'broadcast': True},
           profile=dict(state, lots={deal: {'role': 'buyer', 'lot_pubkey': vl.lot_pubkey(SECRETS[1], deal, 'buyer')}})),
        sc("the lot view's issuer is not under its registered key", {'broadcast': True},
           routes={f'GET /pilot/v1/participants/{ISSUER_ID}': {'body': {'id': ISSUER_ID, 'status': 'active', 'pubkey': _pub(SECRETS[1])}}}),
        sc('a server without lot sales', {'broadcast': True}, profile=known,
           routes={view: {'status': 404, 'body': {'error': 'not_found', 'message': 'not found'}}}),
        sc("the server refuses to build for a key that is not this agent's lot key", {'broadcast': True},
           routes={build: {'status': 403, 'body': {'error': 'not_your_key', 'message': "recipient_pubkey: one of your own lot keys"}}}),
        sc('the tracker pays the registered key, not the lot key', {'broadcast': True},
           routes=pays(lambda tx: tx['outputs'][1].update(ergoTree=ve.p2pk_tree(_pub(SECRETS[0]))))),
        sc('the tracker pays less than the amount', {'broadcast': True}, routes=pays(lambda tx: tx['outputs'][1].update(value=amount - 1))),
        sc("the build spends a box at the lot key's address", {'broadcast': True},
           routes={f'GET {NODE}/utxo/byId/{FEE_ID}': {'body': dict(_boxes()[1], ergoTree=ve.p2pk_tree(buyer))}}),
        sc('a box moved between the build and the read', {'broadcast': True},
           routes={f'GET {NODE}/utxo/byId/{FEE_ID}': {'status': 404, 'body': {'error': 404, 'reason': 'not-found'}}}),
    ]


def _lot_collect():
    deal, amount = DEALS[0], 3_000_000
    secret, registered = SECRETS[0], _pub(SECRETS[0])
    lot = vl.lot_pubkey(secret, deal, 'buyer')
    built = _built(amount, lot)
    nonce = _scalar('the lot proof')
    signed = _with_nonce(nonce, lambda: ve.sign_redemption(built, vl.lot_secret(secret, deal, 'buyer').hex()))
    routes = _routes(deal, 'buyer', amount)
    assert routes['POST /pilot/v1/redemption/build']['body'] == built
    return {
        'now_ms': T0_MS, 'server': SERVER, 'node': NODE, 'profile_secret': secret, 'registered_pubkey': registered,
        'deal_id': deal, 'role': 'buyer', 'lot_pubkey': lot, 'lot_address': ve.p2pk_address(lot), 'amount': amount,
        'expected': {'issuer_pubkey': _pub(ISSUER_SECRET), 'tracker_nft_id': NFT, 'reserve_tree': _reserve_tree()},
        'built': built, 'input_boxes': _boxes(),
        'checked': ve.check_redemption(built, issuer_pubkey=_pub(ISSUER_SECRET), recipient_pubkey=lot, amount=amount, tracker_nft_id=NFT,
                                       reserve_tree=_reserve_tree(), input_boxes=_boxes()),
        'bytes_to_sign_hex': ve.tx_bytes_to_sign(built['unsigned_tx']).hex(),
        'nonce_hex': nonce.to_bytes(32, 'big').hex(), 'signed': signed,
        'refusals': _refusals(amount, lot, registered),
        'routes': routes,
        'scenarios': [_collect(s, routes) for s in _scenarios(routes)],
    }


def _vectors():
    keys = [{'secret': s, 'deal_id': d, 'role': r, 'pubkey': vl.lot_pubkey(s, d, r)} for s in SECRETS for d in DEALS for r in vl.ROLES]
    bindings = []
    for s in SECRETS:
        reg = vb.public_key(bytes.fromhex(s)).hex()
        for r in vl.ROLES:
            pk = vl.lot_pubkey(s, DEALS[0], r)
            text = vl.binding_text(DEALS[0], r, pk)
            bindings.append({'deal_id': DEALS[0], 'role': r, 'registered_key': reg, 'pubkey': pk, 'text': text,
                             'signature': vb.sign(text.encode('utf-8'), bytes.fromhex(s), bytes.fromhex(reg)).hex(),
                             'lot_signature': vl.lot_sign(s, DEALS[0], r, text.encode('utf-8'))})
    A = vb.public_key(bytes.fromhex('22' * 32)).hex()
    Bs, Ds = keys[0]['pubkey'], keys[1]['pubkey']
    cond = {'issuer': A, 'fromKey': Bs, 'toKey': Ds, 'amount': 3_000_000, 'timestamp': 1_764_000_000_999, 'fromBefore': {'total': 3_000_000, 'timestamp': 1_764_000_000_000},
            'toBefore': None, 'paymentHash': 'ab' * 32, 'deadlineMs': 1_764_086_400_000, 'nft': NFT, 'denomination': 'erg'}
    cond_hex = vl.held_condition_message(A, Bs, Ds, cond['amount'], cond['timestamp'], cond['fromBefore'], None, cond['paymentHash'], cond['deadlineMs'],
                                         NFT, 'erg').hex()
    cond2 = dict(cond, toBefore={'total': 5, 'timestamp': 1_764_000_000_500})
    cond2_hex = vl.held_condition_message(A, Bs, Ds, cond['amount'], cond['timestamp'], cond['fromBefore'], cond2['toBefore'], cond['paymentHash'],
                                          cond['deadlineMs'], NFT, 'erg').hex()
    title, desc, deliverable = vl.quote_text('seller-b', 'buyer-d', 'issuer-a', 3_000_000, 'nanoERG', 3100)
    return {
        'meta': {'generator': 'js/test/fixtures/generate_lots_vectors.py', 'from': 'python/src/valun/lots.py'},
        'keys': keys, 'bindings': bindings,
        'held_conditions': [{'input': cond, 'message_hex': cond_hex}, {'input': cond2, 'message_hex': cond2_hex}],
        'decisions': [{'hold_id': 'ef' * 32, 'nft': NFT, 'release': rel, 'message_hex': vl.decision_message('ef' * 32, NFT, rel).hex()} for rel in (True, False)],
        'invoices': [{'invoice': SPEC_INVOICE, 'decoded': vl.bolt11(SPEC_INVOICE)}],
        'quotes': [{'terms': {'service': {'title': title, 'description': desc, 'deliverable': deliverable}}, 'price_sat': 3100},
                   {'terms': {'service': {'description': 'an ordinary job'}}, 'price_sat': None}],
        'lot_collect': _lot_collect(),
    }


def generate():
    saved = vb.secrets, vl.time
    vb.secrets, vl.time = _Nonces(), types.SimpleNamespace(time=lambda: T0_MS / 1000)
    try:
        return _vectors()
    finally:
        vb.secrets, vl.time = saved


if __name__ == '__main__':
    out = os.path.join(os.path.dirname(__file__), 'lots-vectors.json')
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(generate(), f, indent=1)
        f.write('\n')
    print(out)
