"""Deterministic, offline Python/Node differential corpus.

CI runs 2,500 cases. Reproduce the full campaign (ten Node processes, 10,000
cases each) with::

    PYTHONPATH=python/src python python/tests/test_fuzz_novation_protocol_100k.py --cases 100000

No generated files, third-party dependencies, network or wall clock. The existing
novation fixtures supply real signed notes; a deterministic injected verifier
isolates the firewall decisions from the separately tested signature primitive.
Every result field, refusal reason and rebuilt signing byte is compared. Raised
errors are compared by protocol code or exception class, not runtime wording.
"""

import copy
import json
import math
import random
import shutil
import struct
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

from valun import novation as nv
from valun import protocol as pv
import test_novation as fx


ROOT = Path(__file__).resolve().parents[2]
SEED = 0x46F022
MAX = 2**53 - 1
OPS = ('canonical', 'canonical_strict', 'terms_hash', 'statement', 'surety_problems',
       'contract_problem', 'parse_edge', 'slot_messages', 'attempt_outcome',
       'evaluate_consent', 'evaluate_payer_template', 'evaluate_bound_template')
NUMBERS = [0, -0.0, 1, 1.0, -1, True, False, 0.5, 1e-7, 1e-6, 1e20, 1e21,
           MAX, MAX + 1, MAX + 2, -(MAX + 2), 2**64 - 1,
           float('nan'), float('inf'), float('-inf')]
TEXTS = ['', 'x', '\ue000', '\U00010000', '\ud800', '\udfff', '\n', '\u2028',
         '__proto__', 'constructor', 'toString', '\x00', 'é', '😀']
JUNK = [None, True, False, -1, 0, 1, 1.0, MAX, MAX + 1, MAX + 2, 2**64 - 1,
        '', 'x', '__proto__', [], {}, ['new'], ['prior', 'new'], float('nan')]


NODE = r"""
import fs from 'node:fs';
import * as p from './js/src/protocol.js';
import * as n from './js/src/novation.js';
const names = {canonical: 'canonical', canonical_strict: 'canonicalStrict', terms_hash: 'termsHash',
  statement: 'statement', surety_problems: 'suretyProblems', contract_problem: 'contractProblem',
  parse_edge: 'parseEdge', slot_messages: 'slotMessages', attempt_outcome: 'attemptOutcome',
  evaluate_consent: 'evaluateConsent', evaluate_payer_template: 'evaluatePayerTemplate',
  evaluate_bound_template: 'evaluateBoundTemplate'};
function decode(v) {
  if (Array.isArray(v)) return v.map(decode);
  if (v && typeof v === 'object') {
    if (Object.keys(v).length === 1 && Object.hasOwn(v, '$fuzz_number'))
      return {NaN: NaN, Infinity: Infinity, '-Infinity': -Infinity}[v.$fuzz_number];
    for (const k of Object.keys(v)) Object.defineProperty(v, k,
      {value: decode(v[k]), enumerable: true, writable: true, configurable: true});
  }
  return v;
}
function clean(v) {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  if (typeof v === 'number' && !Number.isFinite(v)) return {$fuzz_number: String(v)};
  if (Array.isArray(v)) return v.map(clean);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, clean(x)]));
  return v;
}
const cases = decode(JSON.parse(fs.readFileSync(0, 'utf8')));
const results = cases.map(c => {
  try {
    if (c.op.startsWith('evaluate_')) {
      c.args[1].verify = () => {
        if (c.verify === 'throw') throw new Error('injected verifier failure');
        return c.verify === 'integer' ? 1 : c.verify !== 'false';
      };
    }
    return {value: clean((p[names[c.op]] || n[names[c.op]])(...c.args))};
  } catch (e) {
    return {error: e.code || e.name};
  }
});
process.stdout.write(JSON.stringify(results));
"""


def clean(v):
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, float) and not math.isfinite(v):
        return {'$fuzz_number': 'NaN' if math.isnan(v) else 'Infinity' if v > 0 else '-Infinity'}
    if isinstance(v, dict):
        return {k: clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [clean(x) for x in v]
    return v


def encoded(v):
    return json.dumps(clean(v), ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False)


def json_value(rng, depth=0):
    leaves = [None, rng.choice(NUMBERS), rng.choice(TEXTS)]
    if depth > 3 or rng.randrange(3) == 0:
        return rng.choice(leaves)
    if rng.randrange(2):
        return [json_value(rng, depth + 1) for _ in range(rng.randrange(4))]
    return {k: json_value(rng, depth + 1) for k in rng.sample(TEXTS, rng.randrange(5))}


def paths(v, prefix=()):
    out = []
    if isinstance(v, dict):
        for k, x in v.items():
            out.append(prefix + (k,))
            out.extend(paths(x, prefix + (k,)))
    elif isinstance(v, list):
        for k, x in enumerate(v):
            out.append(prefix + (k,))
            out.extend(paths(x, prefix + (k,)))
    return out


def mutate(v, rng):
    if rng.randrange(12) == 0:
        return copy.deepcopy(rng.choice(JUNK))
    for _ in range(rng.randrange(1, 4)):
        options = paths(v)
        if not options:
            break
        path = rng.choice(options)
        parent = v
        for k in path[:-1]:
            parent = parent[k]
        k = path[-1]
        old = parent[k]
        mode = rng.randrange(7)
        if mode == 0 and isinstance(parent, dict):
            del parent[k]
        elif mode == 1 and isinstance(old, (int, float)) and not isinstance(old, bool):
            parent[k] = old + rng.choice([-1000, -1, 1, 1000])
        elif mode == 2 and isinstance(old, str):
            parent[k] = old + rng.choice(['\n', '\x00', '\ud800', '\U00010000'])
        elif mode == 3 and isinstance(old, list) and old:
            old.append(copy.deepcopy(rng.choice(old)))
        elif mode == 4 and isinstance(old, dict):
            old[rng.choice(['__proto__', 'constructor', 'toString', '\ue000', '\U00010000'])] = rng.choice(JUNK)
        else:
            parent[k] = copy.deepcopy(rng.choice(JUNK))
    return v


def bases():
    pairs = [
        ('evaluate_payer_template', fx.payer_tpl(), fx.payer_ctx()),
        ('evaluate_bound_template', fx.bound_tpl(), fx.payer_ctx()),
        ('evaluate_consent', fx.member_item(), fx.member_ctx()),
        ('evaluate_consent', fx.issuer_item(), fx.issuer_ctx()),
        ('evaluate_consent', fx.payee_item(), fx.payee_ctx()),
        ('evaluate_consent', fx.payer_item(), fx.regen_ctx()),
        ('evaluate_consent', fx.two_phase_item(), fx.member_ctx()),
        ('evaluate_consent', fx.holder_item(), fx.holder_ctx()),
        ('evaluate_consent', fx.backer_item(), fx.backer_ctx()),
    ]
    for _, _, ctx in pairs:
        del ctx['verify']
    # v4 templates bind the exact prior timestamp (older fixtures deliberately
    # omit it in some examples to exercise the gate).
    for op, item, _ in pairs:
        if op == 'evaluate_bound_template':
            item['prior_timestamp'] = item['prior_note']['timestamp'] if item['prior_note'] else 0
        elif op == 'evaluate_payer_template':
            for key in ('from_edge', 'to_edge'):
                e = item[key]
                e['prior_timestamp'] = e['before']['timestamp'] if e['before'] else 0
        else:
            for e in item['edges']:
                e['prior_timestamp'] = e['before']['timestamp'] if e['before'] else 0
    return pairs


def make_case(index, fixtures):
    rng = random.Random(SEED + index)
    op = OPS[index % len(OPS)]
    case = {'op': op}
    if op in ('canonical', 'canonical_strict', 'terms_hash'):
        mode = rng.randrange(7)
        if mode == 0:
            value = {'\ue000': 1, '\U00010000': 2, '__proto__': {'constructor': 3}}
        elif mode == 1:
            value = rng.choice(NUMBERS)
        elif mode == 2:
            value = rng.choice(TEXTS)
        elif mode == 3:
            value = rng.choice([0, None, '\ud800'])
            for _ in range(rng.choice([31, 32, 33, 64, 80])):
                value = [value] if rng.randrange(2) else {'x': value}
        elif mode == 4:
            value = struct.unpack('>d', rng.getrandbits(64).to_bytes(8, 'big'))[0]
        else:
            value = json_value(rng)
        args = [value]
    elif op == 'statement':
        args = [rng.choice(TEXTS + ['pay', 'guarantee-call', None, 1, True, [], {}])]
        args.extend(rng.choice(TEXTS + [None, 1, True, []]) for _ in range(rng.randrange(4)))
    elif op == 'surety_problems':
        network, unit = rng.choice([(pv.TESTNET, 'nanoERG'), (pv.NETWORK, 'PC')])
        fields = {'backing_level': 'promise_only', 'collateral_ref': None,
                  'surety_fee': {'bps_or_flat': {'type': 'flat', 'amount': 3, 'unit': unit},
                                 'payer': fx.A_ID, 'paid_deal_id': None}}
        if rng.randrange(2):
            fields['backing_level'] = 'shared_reserve'
            fields['collateral_ref'] = {'chain': 'ergo-testnet', 'box_id': 'ab'*32, 'contract_hash': 'cd'*32,
                                        'verified_amount': MAX, 'verified_height': 1, 'encumbrance_mode': 'shared'}
        if rng.randrange(4) == 0:
            fields['surety_fee']['bps_or_flat'] = {'type': 'bps', 'value': rng.choice([0, 1, 10000, 10001, True, -1, 1.0])}
        args = [mutate(fields, rng) if rng.randrange(4) else fields, network, unit]
    elif op == 'contract_problem':
        args = [mutate(dict(fx.INFO_NOVATION), rng) if rng.randrange(4) else dict(fx.INFO_NOVATION)]
    elif op == 'parse_edge':
        args = [rng.choice([fx.AB, fx.AC, fx.AB+'\n', fx.A.pk+'\n>'+fx.B.pk, fx.AB.upper(),
                            fx.AB+'>'+fx.C.pk, '', None, True, 1, {}, '__proto__'])]
    elif op == 'slot_messages':
        total, ts = rng.choice(NUMBERS), rng.choice([fx.T999, fx.T998, fx.T997, 995, 996, MAX, True, -1, 1.0])
        slot = rng.choice([fx.AB+':new', fx.AB+':prior', '__proto__', 'constructor'])
        entry = [slot, fx.A.pk, fx.B.pk, total, ts]
        if slot.endswith(':prior'):
            entry.append(rng.choice([0, fx.TS_AB, MAX, True, -1, 1.0]))
        args = [[entry], fx.NFT, fx.DENOM]
        if rng.randrange(7) == 0:
            args[0] = rng.choice([[], [[]], [None], [entry, entry], None])
    elif op == 'attempt_outcome':
        ts = rng.choice([fx.T999, fx.T998, fx.T997, 995, 996, MAX])
        total = rng.choice([0, 1, 3, MAX, -1, True, False, 1.0])
        attempt = {'route': rng.choice(['note', 'transfer']), 'total': total, 'timestamp': ts,
                   'outcome': rng.choice([None, 'applied', 'not_applied']),
                   'server_ended': rng.choice([None, {}, 'expired'])}
        state = rng.choice([None, {'total': total, 'timestamp': ts}, {'total': rng.choice([0, 1, True, False, -1]),
                            'timestamp': ts + rng.choice([-1, 0, 1])}])
        args = [attempt, ts + nv.MAX_AGE_MS + nv.FALLBACK_MARGIN_MS + rng.choice([-1, 0, 1]), state]
    else:
        candidates = [x for x in fixtures if x[0] == op]
        _, item, ctx = copy.deepcopy(rng.choice(candidates))
        mode = rng.randrange(12)
        if mode < 4:
            item = mutate(item, rng)
        elif mode < 6:
            ctx = mutate(ctx, rng)
            if not isinstance(ctx, dict):
                ctx = {'me_pk': ctx}
        elif mode == 6:
            ts = fx.res(fx.NOW - 1500, rng.choice([994, 995, 996, 997, 998, 999]))
            if op == 'evaluate_consent':
                for e in item['edges']:
                    e['timestamp'] = ts
            else:
                item['timestamp'] = ts
        elif mode == 7:
            if op == 'evaluate_consent':
                item['edges'].append(copy.deepcopy(item['edges'][0]))
            else:
                item['prior_timestamp'] = rng.choice([True, -1, MAX, 0])
        elif mode == 8:
            ctx['now_ms'] = rng.choice([True, -1, 0, MAX, MAX+1, float(fx.NOW)])
        elif mode == 9:
            ctx['transfer_attempts'] = {fx.DEAL: [fx.attempt('transfer', fx.AB, 10, 7, fx.T_OLD,
                prior_timestamp=rng.choice([0, fx.TS_AB, MAX, MAX+1, True]), ack=nv.PRIOR_ACK)]}
        elif mode == 10:
            case['verify'] = rng.choice(['false', 'integer', 'throw'])
        args = [item, ctx]
    case['args'] = args
    return case


def python_result(case):
    args = copy.deepcopy(case['args'])
    try:
        if case['op'].startswith('evaluate_'):
            def verify(*_):
                mode = case.get('verify')
                if mode == 'throw':
                    raise RuntimeError('injected verifier failure')
                return 1 if mode == 'integer' else mode != 'false'
            args[1]['verify'] = verify
        fn = getattr(pv if case['op'] in OPS[:5] else nv, case['op'])
        return {'value': clean(fn(*args))}
    except Exception as exc:
        return {'error': getattr(exc, 'code', type(exc).__name__)}


def run_campaign(count=2500, batch_size=10000):
    node = shutil.which('node')
    if not node:
        raise RuntimeError('Node is required for differential verification')
    fixtures = bases()
    mismatches = []
    counts, exercised = Counter(), Counter()
    for start in range(0, count, batch_size):
        cases = [make_case(i, fixtures) for i in range(start, min(start+batch_size, count))]
        proc = subprocess.run([node, '--input-type=module', '-e', NODE], input=encoded(cases),
                              text=True, encoding='utf-8', errors='strict', capture_output=True, cwd=ROOT,
                              timeout=120, check=False)
        if proc.returncode:
            raise AssertionError(f'Node batch {start // batch_size + 1} failed: {proc.stderr[:3000]}')
        results = json.loads(proc.stdout)
        if len(results) != len(cases):
            raise AssertionError('Node did not return one result per case')
        for offset, (case, actual) in enumerate(zip(cases, results)):
            expected = python_result(case)
            exercised[case['op']] += 1
            if encoded(expected) != encoded(actual):
                counts[case['op']] += 1
                if sum(x['case']['op'] == case['op'] for x in mismatches) < 4:
                    mismatches.append({'index': start+offset, 'case': clean(case),
                                       'python': expected, 'javascript': actual})
        if count > 2500:
            print(f'Batch {start // batch_size + 1}: {len(cases):,} cases; mismatches {dict(counts)}', flush=True)
    return counts, mismatches, exercised


class Differential2500(unittest.TestCase):
    def test_deterministic_2500_case_corpus(self):
        counts, mismatches, exercised = run_campaign()
        self.assertEqual(set(exercised), set(OPS))
        self.assertFalse(counts, encoded({'counts': counts, 'examples': mismatches}))


if __name__ == '__main__':
    if '--cases' in sys.argv:
        count = int(sys.argv[sys.argv.index('--cases') + 1])
        counts, examples, exercised = run_campaign(count)
        print(encoded({'cases': count, 'seed': SEED, 'exercised': exercised,
                       'mismatches': counts, 'examples': examples}))
        sys.exit(bool(counts))
    unittest.main()
