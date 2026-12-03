"""Seeded, batched public-verifier differential properties (no third-party dependencies).

CI: python -m unittest discover -s python/tests -p 'test_megafuzz_parity.py' -v
Large sweep: python python/tests/test_megafuzz_parity.py --cases 50000 --batch-size 5000
Every batch travels over the same Node process; no per-case subprocesses.
"""
import argparse
import copy
import json
import random
import shutil
import subprocess
import time
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from test_parity_findings import ROOT, VEC, extra_cases, json_equal, run_case


SEED = 0xC2AC_51_1C
NOW = 1_796_126_400_000
NETWORK = 'valun-testnet-1'
WHITESPACE = [' ', '\t', '\n', '\r', '\x85', '\xa0', '\u1680', *map(chr, range(0x2000, 0x200b)),
              '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff']
PROTOTYPES = ['__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty']
ATOMS = [None, False, True, 0, -0.0, 1, 1.0, -1, 0.5, -0.5, 2**53 - 1, 2**53, 2**53 + 1,
         1e308, -1e308, 1e-300, '', '0', '1', 'true', 'null', [], {}, [False], {'__proto__': {'x': 1}},
         '\ud800', '\udfff', '\U0001f600', '\x00', 'a\n', {'$parity': 'NaN'},
         {'$parity': 'Infinity'}, {'$parity': '-Infinity'}]
NUMBERS = ['1e308', '1.7976931348623157e+308', '1.7976931348623159e+308', '-1e309', '-0', '0.0',
           '1e-400', '9007199254740993', '01', '+1', '.1', '1.', '1e', 'NaN', 'Infinity']
STRINGS = ['"\\ud83d\\ude00"', '"\\ud800"', '"\\udfff"', '"\\ud83d\\u0041"', '"\\u0000"',
           '"\\ud800\\u"', '"\\u000g"', '"\\x00"', '"\\"', '"', '"\x00"', '"\\/"']


def generate_cases(count=2000, seed=SEED):
    """Mutate real signed wire fixtures, plus adversarial JSON grammar and runtime arguments."""
    rng = random.Random(seed)
    mandate = json.loads((ROOT / 'python/tests/fixtures/mandate-v1.json').read_text(encoding='utf-8'))
    receipts = list(json.loads((VEC / 'note-receipts.json').read_text(encoding='utf-8'))['receipts'].values())
    private = json.loads((VEC / 'private-envelope.json').read_text(encoding='utf-8'))
    wire = private['encrypt'][0]
    wave = json.loads((VEC / 'wave33.json').read_text(encoding='utf-8'))['cases']
    bodies = {kind: next(c['args'] for c in wave if c['kind'] == kind)
              for kind in ('verify_bill', 'verify_counter', 'verify_presentment', 'verify_protest')}
    cases = []
    for i in range(count):
        lane = i % 20
        atom = copy.deepcopy(rng.choice(ATOMS))
        if lane < 5:
            token = rng.choice(NUMBERS + STRINGS + ['{}', '[]', 'true', 'false', 'null'])
            mode = rng.randrange(8)
            key = rng.choice(PROTOTYPES + ['x', '\U00010000', '\ue000'])
            if mode == 0:
                raw = rng.choice(WHITESPACE) + token + rng.choice(WHITESPACE)
            elif mode == 1:
                raw = '{' + json.dumps(key) + ':' + token + ',' + json.dumps(key) + ':0}'
            elif mode == 2:
                depth = rng.choice([22, 23, 24, 25, 26])
                raw = '[' * depth + token + ']' * depth
            elif mode == 3:
                depth = rng.choice([22, 23, 24, 25])
                raw = '{"x":' * depth + token + '}' * depth
            elif mode == 4:
                raw = '{"mandate":{},' + json.dumps(key) + ':' + token + '}'
            elif mode == 5:
                raw = '{' + json.dumps(key) + ':' + token + ',"serial":' + str(rng.getrandbits(48)) + '}'
            elif mode == 6:
                raw = token + rng.choice([',', ':', ']', '}', '/*x*/', '\\u0000'])
            else:
                raw = rng.choice(['[', '{"x":', '{', '[0,', '{"x"', '{"x":0,']) + token
            kind = ['parse_mandate_envelope', 'mandate_offline', 'mandate_answer_full'][lane % 3]
            args = {'value': raw, 'options': {'now': NOW}}
        elif lane in (5, 6):
            value = copy.deepcopy(mandate)
            if lane == 5:
                target = rng.choice(['caps', 'scope', 'owner', 'agent', 'backing'])
                value['body'][target] = atom
            else:
                target = rng.choice(['valid_from', 'expires_at', 'unit', 'nonce', 'network', 'protocol'])
                value['body'][target] = atom
            kind = rng.choice(['parse_mandate_envelope', 'mandate_offline', 'mandate_answer_full'])
            args = {'value': value, 'options': {'now': rng.choice(ATOMS), 'server_pubkey': atom}}
        elif lane in (7, 8, 9):
            value = copy.deepcopy(rng.choice(receipts))
            if lane == 7:
                value[rng.choice(['protocol', 'network', 'issuer', 'holder', 'slice'])] = atom
            elif lane == 8:
                value['slice'][rng.choice(['amount', 'unit', 'lot_id', 'origin_deal_id'])] = atom
            else:
                # Invalid clocks must short-circuit before reading even a fully signed receipt.
                atom = rng.choice([False, True, 0.25, '0', [], {}, {'$parity': 'NaN'}, {'$parity': 'Infinity'},
                                   8_640_000_000_000_001, -8_640_000_000_000_001])
            kind, args = 'note_receipt', {'value': value, 'options': {'now_ms': atom if lane == 9 else NOW}}
        elif lane in (10, 11, 12, 13):
            kind = ['verify_bill', 'verify_counter', 'verify_presentment', 'verify_protest'][lane - 10]
            args = copy.deepcopy(bodies[kind])
            key = kind.removeprefix('verify_')
            body = args[key]
            args['signature'] = None  # Schema checks and canonical hashing without per-case signature cost.
            if rng.randrange(4) == 0:
                body[rng.choice(PROTOTYPES) + str(rng.getrandbits(48))] = atom
            else:
                body[rng.choice(list(body))] = atom
            if rng.randrange(5) == 0:
                args['expected_network'] = atom
        elif lane in (14, 15):
            protocol = rng.choice(['valun-bill-bundle/1', 'valun-counter-bundle/1', 'valun-note-receipt/1'])
            value = {'protocol': protocol, rng.choice(PROTOTYPES): atom, 'serial': rng.getrandbits(48)}
            if lane == 15:
                value = json.dumps(value, ensure_ascii=True)
            kind, args = 'verify_bundle', {'bundle': value, 'now_ms': NOW, 'expected_network': NETWORK}
        elif lane == 16:
            parts = wire['envelope'].split(':')
            part = rng.randrange(1, 8)
            text = rng.choice(['\n', '\r', '\x00', ':', '=', '!', 'A', 'g', '\ud800', '\xa0', '\u2028'])
            mode = rng.randrange(3)
            parts[part] = text if mode == 0 else parts[part] + text if mode == 1 else text + parts[part]
            kind, args = 'private_parse', {'envelope': ':'.join(parts)}
        elif lane == 17:
            kind = rng.choice(['private_max', 'private_envelope_chars'])
            number = rng.choice([atom, rng.randrange(-1000, 100_000), 2**53 - 1, -2**53 + 1])
            args = {'max_chars' if kind == 'private_max' else 'plaintext_bytes': number,
                    'network': NETWORK, 'field_kind': rng.choice(['description', 'deliverable_spec', 'deliverable'])}
        elif lane == 18:
            kind, args = 'private_encrypt', {'plaintext': atom, 'secret': '', 'recipient_pubkey': '',
                                             'network': rng.choice([NETWORK, atom]), 'field_kind': 'description',
                                             'nonce_hex': '00' * 24}
        else:
            payer, payee = private['keys'][wire['sender']], private['keys'][wire['recipient']]
            kind, args = 'private_deal', {'deal': {'current': {'terms': {'service': {'description':
                rng.choice([wire['envelope'], 'valun-private/1:' + str(rng.getrandbits(48))])},
                'payer': {'pubkey': payer['pubkey']}, 'payee': {'pubkey': payee['pubkey']}}}},
                'secret': payee['secret'] if rng.randrange(5) == 0 else atom,
                'my_pubkey': payee['pubkey'] if rng.randrange(3) == 0 else atom, 'network': NETWORK}
        cases.append({'name': f'{seed:x}/{i}/{kind}', 'kind': kind, 'args': args, 'error_messages': True})
    # Fixed positive controls ensure that a blanket reject cannot pass the property.
    controls = [
        {'kind': 'parse_mandate_envelope', 'args': {'value': mandate}, 'expect': mandate},
        {'kind': 'mandate_offline', 'args': {'value': mandate, 'options': {
            'now': '2026-12-01T00:00:00.000Z', 'server_pubkey': mandate['signatures']['record']['server_pubkey']}},
            'expect_fields': {'ok': True, 'in_force': True, 'status': 'active'}},
        {'kind': 'private_decrypt', 'args': {'envelope': wire['envelope'], 'secret': private['keys'][wire['recipient']]['secret'],
            'network': wire['network'], 'field_kind': wire['field_kind'], 'peer_pubkey': private['keys'][wire['sender']]['pubkey']},
            'expect': wire['plaintext']},
        {'kind': 'note_receipt', 'args': {'value': receipts[0], 'options': {'now_ms': NOW}}, 'expect_fields': {'valid': True}},
    ]
    pin = mandate['signatures']['record']['server_pubkey']
    clocks = [False, True, -0.0, -1, 0.5, 1e308, -1e308, 1e-300,
              {'$parity': 'NaN'}, {'$parity': 'Infinity'}, {'$parity': '-Infinity'},
              {'$parity': 'Date:2026-12-01T00:00:00.000Z'},
              '2026-12-01T00:00:00Z', '2026-12-01', '2026-12-01T00:00:00.000Z\n', [], {}]
    for clock in clocks:
        controls.append({'kind': 'mandate_offline', 'args': {'value': mandate,
                         'options': {'now': clock, 'server_pubkey': pin}}})
    for value in [False, True, 0, 1, [], {}, '\ud800']:
        controls.append({'kind': 'mandate_answer_full', 'args': {'value': {'mandate': mandate, '__proto__': {'x': 1}},
                         'options': {'now': NOW, 'server_pubkey': value}}})
    for token in NUMBERS + STRINGS:
        controls.append({'kind': 'mandate_answer_full', 'args': {
            'value': '{"mandate":' + json.dumps(mandate) + ',"__proto__":{"x":' + token + '}}',
            'options': {'now': NOW, 'server_pubkey': pin}}})
    for kind in ('verify_bill_bundle', 'verify_counter_bundle'):
        if kind == 'verify_bill_bundle':
            bundle = {'protocol': 'valun-bill-bundle/1', **copy.deepcopy(bodies['verify_bill']),
                      'award': None, 'counter': None, 'receipt': None, 'server_statement': None}
        else:
            bundle = {'protocol': 'valun-counter-bundle/1', 'counter': copy.deepcopy(bodies['verify_counter']),
                      'card': None, 'protests': [], 'server_statement': None}
        controls.append({'kind': kind, 'args': {'bundle': bundle, 'now_ms': NOW}})
        for raw in (bundle, json.dumps(bundle)):
            controls.append({'kind': 'verify_bundle', 'args': {'bundle': raw, 'now_ms': NOW}})
    encrypt_args = {'plaintext': wire['plaintext'], 'secret': private['keys'][wire['sender']]['secret'],
                    'recipient_pubkey': private['keys'][wire['recipient']]['pubkey'], 'network': wire['network'],
                    'field_kind': wire['field_kind'], 'nonce_hex': wire['nonce']}
    controls.append({'kind': 'private_encrypt', 'args': encrypt_args, 'expect': wire['envelope']})
    controls.append({'kind': 'private_parse', 'args': {'envelope': wire['envelope']}})
    controls.append({'kind': 'private_deal', 'args': {
        'deal': {'current': {'terms': {'service': {'description': wire['envelope']},
            'payer': {'pubkey': encrypt_args['recipient_pubkey']},
            'payee': {'pubkey': private['keys'][wire['sender']]['pubkey']}}}},
        'secret': encrypt_args['secret'], 'my_pubkey': private['keys'][wire['sender']]['pubkey'], 'network': NETWORK},
        'expect': {'encrypted': True, 'decrypted': True, 'protocol': 'valun-private/1', 'description': wire['plaintext']}})
    for value in ATOMS:
        controls.append({'kind': 'private_utf8', 'args': {'value': value}})
    for nonce in (False, True, [], [0] * 24, '', '00' * 24):
        args = {k: v for k, v in encrypt_args.items() if k != 'nonce_hex'}
        controls.append({'kind': 'private_encrypt', 'args': dict(args, nonce=nonce)})
    for field in ('envelope', 'secret', 'network', 'field_kind', 'peer_pubkey', 'expected_sender'):
        for value in (False, [], {}, '\ud800'):
            args = copy.deepcopy(controls[2]['args'])
            args[field] = value
            controls.append({'kind': 'private_decrypt', 'args': args})
    for index, control in enumerate(controls[:count]):
        cases[index] = dict(control, name=f'positive control {index}', error_messages=True)
    for index, (_, regression) in enumerate(extra_cases(), start=len(controls)):
        if index >= len(cases):
            break
        cases[index] = copy.deepcopy(regression)
    return cases


def differential(cases, batch_size=5000):
    """Return mismatches and timings, using exactly one Node subprocess for the entire sweep."""
    node = shutil.which('node')
    if node is None:
        raise unittest.SkipTest('node is not on PATH')
    start = time.perf_counter()
    payload = ''.join(json.dumps(cases[i:i + batch_size], ensure_ascii=True, separators=(',', ':')) + '\n'
                      for i in range(0, len(cases), batch_size))
    payload_done = time.perf_counter()
    def node_answers():
        proc = subprocess.run([node, str(VEC / 'parity_runner.mjs'), '--stdin'], input=payload,
                              cwd=ROOT, capture_output=True, text=True, encoding='utf-8', timeout=120)
        return proc, time.perf_counter() - payload_done
    # The clients execute independently on the same immutable cases, with one Node process.
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(node_answers)
        py = [run_case(case) for case in cases]
        python_done = time.perf_counter()
        proc, node_seconds = future.result()
    if proc.returncode:
        raise AssertionError(proc.stderr)
    js = [answer for line in proc.stdout.splitlines() for answer in json.loads(line)]
    if len(js) != len(cases):
        raise AssertionError(f'Node answered {len(js)} of {len(cases)} cases')
    bad = [(case, a, b) for case, a, b in zip(cases, py, js)
           if not json_equal(a, b) or ('expect' in case and not json_equal(a, case['expect']))
           or ('expect_fields' in case and (not isinstance(a, dict)
               or not json_equal({k: a.get(k) for k in case['expect_fields']}, case['expect_fields'])))]
    return bad, {'python_seconds': round(python_done - payload_done, 3),
                 'node_seconds': round(node_seconds, 3),
                 'total_seconds': round(time.perf_counter() - start, 3)}


class MegafuzzParityTest(unittest.TestCase):
    def test_seeded_adversarial_public_verifiers(self):
        cases = generate_cases()
        self.assertEqual(len(cases), 2000)
        bad, timings = differential(cases)
        self.assertFalse(bad, json.dumps({'mismatches': bad[:5], 'timings': timings}, ensure_ascii=True)[:12000])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=int, default=50000)
    parser.add_argument('--batch-size', type=int, default=5000)
    parser.add_argument('--seed', type=lambda s: int(s, 0), default=SEED)
    parser.add_argument('--include-blocked-claims', action='store_true',
                        help='also reproduce known claim splits requiring edits to excluded js/src/gh.js')
    options = parser.parse_args()
    if options.cases < 4 or options.batch_size < 1:
        parser.error('--cases must be at least 4 and --batch-size must be positive')
    generated = generate_cases(options.cases, options.seed)
    if options.include_blocked_claims:
        for path in sorted((VEC / 'parity-findings').glob('*.json')):
            generated.extend(json.loads(path.read_text(encoding='utf-8')).get('scope_blocked_cases', []))
    mismatches, measured = differential(generated, options.batch_size)
    print(json.dumps({'cases': len(generated), 'disagreements': len(mismatches), 'seed': options.seed,
                      'kinds': dict(Counter(c['kind'] for c in generated)), **measured}))
    for mismatch in mismatches[:10]:
        print(json.dumps(mismatch, ensure_ascii=True)[:6000])
    raise SystemExit(bool(mismatches))
