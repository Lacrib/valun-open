"""Writes lots-vectors.json: lot-sale vectors from the Python client (valun/lots.py) that the JS client's lots.js must
reproduce (js/test/lots.test.mjs) and the Python tests check against (python/tests/test_lots.py). Run from the
repository root: python js/test/fixtures/generate_lots_vectors.py (with python/src on the path)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..', 'python', 'src'))
from valun import basis as vb  # noqa: E402
from valun import lots as vl  # noqa: E402

SECRETS = ['11' * 32, '7f' * 31 + '01']
DEALS = ['vd_0123456789abcdef', 'vd_fedcba9876543210']
NFT = 'cd' * 32
SPEC_INVOICE = ('lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpuaztrnwngzn3kdzw5hydl'
                'zf03qdgm2hdq27cqv3agm2awhz5se903vruatfhq77w3ls4evs3ch9zw97j25emudupq63nyw24cg27h2rspfj9srp')


def generate():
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
    }


if __name__ == '__main__':
    out = os.path.join(os.path.dirname(__file__), 'lots-vectors.json')
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(generate(), f, indent=1)
        f.write('\n')
    print(out)
