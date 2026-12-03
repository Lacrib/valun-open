"""Deterministic offline client differential fuzzing; no sockets, stores or scratch files.

CI: python -B -m unittest discover -s python/tests -p test_fuzz_client_offline_100k.py
Campaign: python -B python/tests/test_fuzz_client_offline_100k.py --cases 100000
Each batch is one Node process (10,000 cases in the full campaign). Signatures
are genuine, seeded fixtures; neither implementation's cryptography is mocked.
"""
import argparse
from collections import Counter
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
from valun import basis as vb  # noqa: E402
from valun import client as vc  # noqa: E402
from valun import presentment as pr  # noqa: E402

SEED = 0x46C11E17
BATCH = 10_000
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
IDS = ['vp_' + c * 12 for c in 'abc']
SECRETS = [(i + 1).to_bytes(32, 'big') for i in range(3)]
KEYS = [vb.public_key(s).hex() for s in SECRETS]
NFT = '01' * 32
INFO = {'network': vc.NETWORK, 'protocol': vc.PROTOCOL, 'unit': 'PC',
        'tracker_nft_id': NFT, 'denomination': 'token:' + vc.PILOT_TOKEN_ID}
STATE = {'participant_id': IDS[1], 'pubkey': KEYS[1], 'network': vc.NETWORK}
OPS = ('verify_offer', 'verified_agreement', 'claim_payout_check', 'claim_title_names',
       'counter_row_check', 'check_offer_settlement', 'server_problem')
BAD = [None, False, True, 0, 1, -1, 1.0, -0.0, 1.5, 2 ** 53 - 1, 2 ** 53 + 1,
       '', 'x', [], {}, ['x'], {'x': 1}, '\ud800', 'é', '😀']
DELETE = object()

NODE = r"""
import fs from 'node:fs';
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const m = await import(input.module);
const {Client, MemoryStore} = m;
const client = new Client({store: new MemoryStore({state: input.state}),
  now: () => input.now, fetch: () => { throw new Error('unexpected network'); }});
let context;
client.info = async () => context.info;
client.participant = async id => context.directory[id] ?? {status: 'awaiting_agent', pubkey: null};
const result = [];
for (const c of input.cases) {
  context = c;
  try {
    let value;
    switch (c.op) {
      case 'verify_offer': value = await client.verifyOffer(c.value); break;
      case 'verified_agreement': value = client.verifiedAgreement(c.value); break;
      case 'claim_payout_check': value = m.claimPayoutCheck(c.value, c.payee, c.network); break;
      case 'claim_title_names': value = m.claimTitleNames(c.value, c.repo, c.issue); break;
      case 'counter_row_check': value = m.counterRowCheck(c.value, c.network); break;
      case 'check_offer_settlement': value = m.checkOfferSettlement(c.value); break;
      case 'server_problem': value = m.serverProblem(c.value); break;
      default: throw new Error('unknown operation');
    }
    result.push({ok: true, value: value ?? null});
  } catch (e) {
    result.push({ok: false, code: e.code ?? `unexpected:${e.name}`});
  }
}
process.stdout.write(JSON.stringify(result));
"""


class FrozenDateTime(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW if tz else NOW.replace(tzinfo=None)


def put(value, path, replacement):
    target = value
    for key in path[:-1]:
        target = target[key]
    if replacement is DELETE:
        target.pop(path[-1], None)
    else:
        target[path[-1]] = copy.deepcopy(replacement)


def fixtures():
    rng = random.Random(SEED)
    terms = {'protocol': vc.PROTOCOL, 'network': vc.NETWORK, 'tracker_nft_id': NFT,
             'denomination': INFO['denomination'], 'deal_id': 'vd_' + 'a' * 16,
             'version': 1, 'prior_terms_hash': None, 'nonce': '12' * 16, 'proposer': IDS[0],
             'payer': {'id': IDS[0], 'pubkey': KEYS[0]}, 'payee': {'id': IDS[1], 'pubkey': KEYS[1]},
             'service': {'title': 'Bounty payout: Owner/Repo#12', 'description': 'Report', 'deliverable': 'text'},
             'price': {'amount': 20, 'unit': 'PC'}, 'consideration': 'credit_note_on_delivery_accepted',
             'deliver_by': '2030-01-03T00:00:00.000Z', 'offer_expires_at': '2030-01-02T00:00:00.000Z'}
    def signed(t):
        h = vc.terms_hash(t)
        prop = vb.sign(vc.statement('propose', h).encode(), SECRETS[0]).hex()
        acc = vb.sign(vc.statement('accept', h).encode(), SECRETS[1]).hex()
        return {'id': t['deal_id'], 'status': 'open',
                'current': {'version': t['version'], 'by': IDS[0], 'terms': t, 'terms_hash': h, 'signature': prop},
                'agreement': {'version': 1, 'terms_hash': h, 'proposer_signature': prop, 'acceptor_signature': acc}}

    with patch.object(vb.secrets, 'randbelow', side_effect=rng.randrange):
        base = signed(terms)
        variants = [base]
        for path, value in [
            (('deal_id',), 'vd_' + 'b' * 16), (('proposer',), IDS[2]),
            (('version',), 2), (('prior_terms_hash',), 'ab' * 32),
            (('version',), True), (('price', 'amount'), True), (('price', 'amount'), -1),
            (('price', 'unit'), 'nanoERG'), (('consideration',), 'unknown'),
            (('service', 'title'), 42), (('service', 'extra'), 'hidden'), (('extra',), 'hidden'),
            (('offer_expires_at',), '2029-01-01T00:00:00Z'),
            (('offer_expires_at',), '2030-02-30T00:00:00Z'),
            (('offer_expires_at',), '2030-01-02'), (('offer_expires_at',), '2030-01-02T00:00:00'),
            (('deliver_by',), 'bad'), (('network',), vc.TESTNET), (('protocol',), 'unknown'),
            (('tracker_nft_id',), '02' * 32), (('mandate',), {'mandate_id': 'bad', 'category': None}),
            (('settlement_mode',), 'discharge'), (('settlement_mode',), 'rollover'),
            (('payment_issuer',), {'id': IDS[2], 'pubkey': KEYS[2]}),
            (('price', 'consideration'), 1),
            (('mandate',), {'mandate_id': ['vm_' + '1' * 64], 'category': None}),
            (('mandate',), {'mandate_id': 'vm_' + '1' * 64, 'category': 'review'}),
            (('mandate',), {'mandate_id': 'vm_' + '1' * 64 + '\n', 'category': None}),
            (('mandate',), {'mandate_id': 'vm_' + '1' * 64, 'category': 'review\n'}),
            (('payment_issuer',), None), (('payment_issuer',), {'id': IDS[0], 'pubkey': KEYS[0]}),
            (('payer', 'pubkey'), KEYS[0].upper()),
            (('offer_expires_at',), '2030-01-02T00:00:00.123456789+01:00'),
            (('offer_expires_at',), '2030-01-02T24:00:00Z'),
            (('offer_expires_at',), '2030-01-02T00:00:00+24:00'),
            (('offer_expires_at',), '0001-01-02T00:00:00+23:59'),
        ]:
            t = copy.deepcopy(terms)
            put(t, path, value)
            d = signed(t)
            # Bind metadata unless the case deliberately tests mismatches below.
            variants.append(d)
        counter = pr.build_counter(IDS[0], KEYS[0],
                                   [{'service': 'review', 'title': 'Review', 'deliverable': 'Report', 'price': 20}],
                                   network=vc.NETWORK, counter_id='vctr_' + '1' * 16, now=NOW)
        sig = vb.sign(pr.counter_publish_statement(pr.body_hash(counter)).encode(), SECRETS[0]).hex()
    return variants, {'participant_id': IDS[0], 'counter': {**counter, 'signature': sig}}


def controls(variants, counter, common):
    """Pin positive paths and concrete findings, even if random mutations miss them."""
    result = []

    def add(op, value, expect=DELETE, **options):
        c = dict(common, op=op, value=copy.deepcopy(value), **options)
        if expect is not DELETE:
            c['expect'] = expect
        result.append(c)

    base = variants[0]
    for variant in variants:
        for op in OPS[:3]:
            d = copy.deepcopy(variant)
            if op == 'verify_offer':
                d.pop('agreement')
            add(op, d)
    add('verify_offer', base, {'ok': True, 'value': {'terms_hash': base['current']['terms_hash'],
                                                  'proposer_signature_valid': True, 'terms': base['current']['terms']}})
    add('verified_agreement', base, {'ok': True, 'value': base['current']['terms']})
    for path, replacement, code in [(('id',), 'vd_' + 'f' * 16, 'wrong_deal'),
                                    (('current', 'signature'), 'zz', 'bad_signature'),
                                    (('current', 'signature'), base['current']['signature'].upper(), 'bad_signature'),
                                    (('current', 'terms'), None, 'bad_terms'),
                                    (('current',), None, 'no_offer')]:
        d = copy.deepcopy(base)
        put(d, path, replacement)
        add('verify_offer', d, {'ok': False, 'code': code})
    for field in ('proposer_signature', 'acceptor_signature'):
        d = copy.deepcopy(base)
        d['agreement'][field] = 'zz'
        add('verified_agreement', d, {'ok': False, 'code': 'bad_signature'})
    # An agreement's signatures are authoritative; current.signature is only the open-offer copy.
    d = copy.deepcopy(base)
    d['current']['signature'] = 'zz'
    add('claim_payout_check', d)
    d = copy.deepcopy(base)
    d['current']['terms']['price']['amount'] = 20.0
    d['current']['terms']['version'] = 1.0
    add('verify_offer', d, {'ok': True, 'value': {'terms_hash': base['current']['terms_hash'],
                                              'proposer_signature_valid': True, 'terms': d['current']['terms']}})
    for bad in BAD:
        add('verify_offer', bad, {'ok': False, 'code': 'no_offer'})
        add('verified_agreement', bad, {'ok': False, 'code': 'not_agreed'})
        add('claim_payout_check', bad, {'ok': True, 'value': None})
    for title, want in [('Owner/Repo#12', True), ('éOwner/Repo#12', False), ('𝟙Owner/Repo#12', False),
                        ('²Owner/Repo#12', False), ('Owner/Repo#123', False), ('xOwner/Repo#12 Owner/Repo#12', True)]:
        add('claim_title_names', title, {'ok': True, 'value': want}, repo='owner/repo', issue=12)
    add('counter_row_check', counter, {'ok': True, 'value': {'verified_offline': True, 'verified_offline_code': None}})
    for mode in (None, 'additional', 'rollover', 'bilateral_discharge', 'discharge', 'unknown'):
        for target in (None, 'vd_' + '1' * 16, 'vgc_' + '1' * 16, 'bad'):
            for required in (False, True):
                add('check_offer_settlement', {'settlementMode': mode, 'supersedesDealId': target,
                                              'payWith': None, 'consideration': None, 'requireTarget': required,
                                              'supersedesDealIds': None})
    for amount in (1, 1.0, True, 0, -1, 1.5, 2 ** 53 + 1):
        add('check_offer_settlement', {'settlementMode': 'bilateral_discharge', 'supersedesDealId': 'vd_' + '1' * 16,
                                      'payWith': None, 'consideration': None, 'requireTarget': True,
                                      'supersedesDealIds': [{'origin_id': 'vd_' + '1' * 16, 'amount': amount},
                                                            {'origin_id': 'vd_' + '2' * 16, 'amount': 2}]})
    for url in ('http://09', 'http://example.123', 'http://1.2.3.256'):
        add('server_problem', url, {'ok': True, 'value': 'has a host or port that is not valid'})
    add('server_problem', 'https://valun.invalid', {'ok': True, 'value': None})
    return result


def cases(count):
    rng = random.Random(SEED)
    variants, counter = fixtures()
    directory = {pid: {'id': pid, 'pubkey': pk, 'status': 'active'} for pid, pk in zip(IDS, KEYS)}
    common = {'info': INFO, 'directory': directory, 'network': vc.NETWORK, 'payee': IDS[1]}
    fixed = controls(variants, counter, common)[:count]
    yield from fixed
    paths = [('current',), ('agreement',), ('id',), ('current', 'terms'), ('current', 'terms_hash'),
             ('current', 'by'), ('current', 'signature'), ('current', 'version'),
             ('agreement', 'terms_hash'), ('agreement', 'proposer_signature'), ('agreement', 'acceptor_signature')]
    term_paths = [(k,) for k in variants[0]['current']['terms']]
    term_paths += [(role, k) for role in ('payer', 'payee') for k in ('id', 'pubkey')]
    term_paths += [(role, k) for role, keys in [('price', ('amount', 'unit')),
                                             ('service', ('title', 'description', 'deliverable'))] for k in keys]
    urls = ['https://valun.invalid', 'http://localhost:1/base', 'HTTPS://[::1]:65535',
            'http://127.1', 'http://999.1', 'http://0x7f.1', 'http://09', 'http://1.2.3.256',
            'http://example.123', 'http://[::ffff:192.168.001.1]', 'https://host:',
            'http:', 'http://', 'ftp://host', 'host', 'https://u:p@host', 'https://host?x',
            'https://host/#', 'https://host:0', 'https://host:65536', 'https://host:abc',
            'https://host/path', 'https://[fe80::1%eth0]', 'https://host/é', 'https://host/😀']
    for i in range(count - len(fixed)):
        op = OPS[i % len(OPS)]
        c = dict(common, op=op)
        if op in OPS[:3]:
            d = copy.deepcopy(variants[rng.randrange(len(variants))])
            if op == 'verify_offer':
                d.pop('agreement')
            mode = rng.randrange(9)
            if mode == 0:
                d = copy.deepcopy(rng.choice(BAD))
            elif mode in (1, 2):
                put(d, rng.choice(paths[:8] if op == 'verify_offer' else paths), rng.choice(BAD + [DELETE]))
            elif mode == 3:
                put(d['current']['terms'], rng.choice(term_paths), rng.choice(BAD + [DELETE]))
            elif mode == 4:
                field = 'signature' if op == 'verify_offer' else rng.choice(['signature', 'proposer_signature', 'acceptor_signature'])
                obj = d['current'] if field == 'signature' else d['agreement']
                obj[field] = rng.choice([obj[field].upper(), ' ' + obj[field], 'zz', '', None, [], 12])
            elif mode == 5:
                d['id'] = rng.choice([None, 'vd_' + 'f' * 16, 1, {}])
                d['current']['by'] = rng.choice([IDS[2], None, {}, '__proto__', 'constructor'])
            elif mode == 6:
                c['info'] = dict(INFO, **rng.choice([{'network': vc.TESTNET}, {'tracker_nft_id': '02' * 32}]))
            elif mode == 7:
                d['versions'] = rng.choice([[None], [True], [{'version': True, 'terms_hash': 'bad'}],
                                            [{'version': 1, 'terms_hash': 'bad'}]])
            c['value'] = d
        elif op == 'claim_title_names':
            repo = rng.choice(['Owner/Repo', 'o/r', 'İ/Repo', 'Σ/R'])
            issue = rng.choice([1, 12, 123, 10_000_000])
            c.update(repo=repo, issue=issue)
            before = rng.choice(['', ' ', ':', '/', '-', '.', '_', 'x', '1', 'é', '中', '𝟙', '²', '😀'])
            after = rng.choice(['', ' ', ')', '0', '1', 'x', 'é', '١'])
            c['value'] = rng.choice([before + repo + '#' + str(issue) + after,
                                     f'{before}{repo.lower()}#{issue} {repo}#{issue})', None, 3, []])
        elif op == 'counter_row_check':
            d = copy.deepcopy(counter)
            mode = rng.randrange(8)
            if mode == 0:
                d = copy.deepcopy(rng.choice(BAD))
            elif mode == 1:
                put(d, ('counter', rng.choice(list(counter['counter']))), rng.choice(BAD + [DELETE]))
            elif mode == 2:
                d['participant_id'] = rng.choice(BAD + IDS)
            elif mode == 3:
                c['network'] = rng.choice([None, '', vc.TESTNET, 'other'])
            elif mode == 4:
                d['counter']['signature'] = rng.choice([None, '', 'ab' * 65, d['counter']['signature'].upper()])
            elif mode == 5:
                d['counter'] = {'counter': d['counter'], 'signature': d['counter']['signature']}
            elif mode == 6:
                d['counter']['services'][0][rng.choice(['price', 'title', 'service', 'unit'])] = rng.choice(BAD)
            c['value'] = d
        elif op == 'check_offer_settlement':
            c['value'] = {'settlementMode': rng.choice([None, 'additional', 'rollover', 'bilateral_discharge', 'discharge'] + BAD),
                          'supersedesDealId': rng.choice([None, 'vd_' + '1' * 16, 'vgc_' + '1' * 16] + BAD),
                          'requireTarget': rng.choice([True, False] + BAD),
                          'payWith': rng.choice([None, None, 'own_note'] + BAD),
                          'consideration': rng.choice([None, None, 1] + BAD),
                          'supersedesDealIds': rng.choice([None, None, [],
                              [{'origin_id': 'vd_' + '1' * 16, 'amount': 1}, {'origin_id': 'vd_' + '2' * 16, 'amount': 2}]])}
        else:
            value = rng.choice(urls + BAD)
            if isinstance(value, str) and rng.randrange(3) == 0:
                at = rng.randrange(len(value) + 1)
                value = value[:at] + rng.choice(['\x00', '\x1f', '\x7f', ' ', '\\', '\u200b', '\ue000', '\u0378', '\ud800']) + value[at:]
            c['value'] = value
        yield c


def python_result(c, client):
    try:
        op, value = c['op'], c['value']
        if op == 'verify_offer':
            client.info = lambda: c['info']
            client.participant = lambda pid: c['directory'].get(pid, {'status': 'awaiting_agent', 'pubkey': None})
            result = client.verify_offer(value)
        elif op == 'verified_agreement':
            result = client.verified_agreement(value)
        elif op == 'claim_payout_check':
            result = vc.claim_payout_check(value, c['payee'], c['network'])
        elif op == 'claim_title_names':
            result = vc.claim_title_names(value, c['repo'], c['issue'])
        elif op == 'counter_row_check':
            result = vc.counter_row_check(value, c['network'])
        elif op == 'check_offer_settlement':
            result = vc.check_offer_settlement(value['settlementMode'], value['supersedesDealId'], value['payWith'],
                                               value['consideration'], value['requireTarget'], value['supersedesDealIds'])
        else:
            result = vc.server_problem(value)
        return {'ok': True, 'value': result}
    except Exception as error:
        return {'ok': False, 'code': error.code if isinstance(error, vc.ValunError) else 'unexpected:' + type(error).__name__}


def run_campaign(count):
    node = shutil.which('node')
    if node is None:
        raise unittest.SkipTest('Node.js is required for the client differential fuzzer')
    # No FileStore: all directory and info reads are in-memory and every other request fails.
    store = type('Store', (), {'state': dict(STATE)})()
    client = vc.Client(store)
    client.request = lambda *a, **kw: (_ for _ in ()).throw(AssertionError('unexpected network'))
    stream = iter(cases(count))
    mismatches, outcomes, differences = [], Counter(), Counter()
    processed = 0
    with patch.object(vc, 'datetime', FrozenDateTime):
        while processed < count:
            batch = [next(stream) for _ in range(min(BATCH, count - processed))]
            payload = {'module': (ROOT / 'js' / 'src' / 'client.js').as_uri(), 'state': STATE,
                       'now': int(NOW.timestamp() * 1000), 'cases': batch}
            proc = subprocess.run([node, '--input-type=module', '-e', NODE], input=json.dumps(payload, ensure_ascii=True),
                                  capture_output=True, text=True, encoding='utf-8', cwd=ROOT, timeout=120)
            if proc.returncode:
                raise AssertionError(proc.stderr)
            js = json.loads(proc.stdout)
            if len(js) != len(batch):
                raise AssertionError('Node did not evaluate every case')
            for offset, (case, actual) in enumerate(zip(batch, js)):
                expected = python_result(case, client)
                if 'expect' in case and (expected != case['expect'] or actual != case['expect']):
                    raise AssertionError(json.dumps({'index': processed + offset, 'case': case,
                                                     'python': expected, 'js': actual}, ensure_ascii=True))
                outcomes[(case['op'], expected.get('code', 'returned'))] += 1
                if expected != actual:
                    differences[(case['op'], str(expected.get('code', 'returned')), str(actual.get('code', 'returned')))] += 1
                    if len(mismatches) < 5:
                        mismatches.append({'index': processed + offset, 'case': case, 'python': expected, 'js': actual})
                elif expected == actual and str(expected.get('code', '')).startswith('unexpected:'):
                    raise AssertionError(f'unexpected exception at {processed + offset}: {expected}')
            processed += len(batch)
            if count > BATCH:
                print(f'{processed:,}/{count:,} cases checked', flush=True)
    if mismatches:
        raise AssertionError(json.dumps({'differences': [[*k, n] for k, n in differences.items()],
                                         'examples': mismatches}, ensure_ascii=True))
    return processed, outcomes


class OfflineClientDifferentialTest(unittest.TestCase):
    def test_2000_deterministic_cases(self):
        count, outcomes = run_campaign(2_000)
        self.assertEqual(count, 2_000)
        self.assertEqual({op for op, _ in outcomes}, set(OPS))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=int, default=2_000)
    args = parser.parse_args()
    if args.cases < 1:
        parser.error('--cases must be positive')
    started = time.monotonic()
    total, coverage = run_campaign(args.cases)
    print(f'{total:,} cases, 0 disagreements; batch={BATCH:,}; {time.monotonic() - started:.2f}s')
    print(json.dumps({op: sum(n for (name, _), n in coverage.items() if name == op) for op in OPS}, sort_keys=True))
