"""Differential fuzzing (Drop 4 #1 / issue #26): >=5,000-case Python vs JS parity for mandate & note-receipt verifiers."""
import json
import os
import random
import subprocess
import unittest

from valun import records as rec

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


class TestDifferentialFuzzMandateAndReceipt(unittest.TestCase):
    def test_5000_targeted_boundary_cases_match_js(self):
        rng = random.Random(20261203)
        cases = []

        # 2,000 verify_mandate_answer boundary cases (depth 23..26, escaped dup keys, float overflow, -0, surrogates, ws)
        seed_strs = [
            '{"a":1,"a":2}',
            '{"\\u0061":1,"a":2}',
            '{"a":"\\uD800"}',
            '{"a":1e309}',
            '{"a":-0}',
            '{"a":1} trailing',
            '\u00a0{"a":1}',
            '[' * 24 + '1' + ']' * 24,
            '[' * 25 + '1' + ']' * 25,
            '{"mandate":' + ('[' * 24) + '1' + (']' * 24) + '}',
        ]
        for i in range(2000):
            if i < len(seed_strs):
                inp = seed_strs[i]
            else:
                pick = rng.randrange(5)
                if pick == 0:
                    d = rng.choice([22, 23, 24, 25, 26])
                    inp = '{"x":' + ('{"y":' * d) + '1' + ('}' * d) + '}'
                elif pick == 1:
                    k1 = rng.choice(['a', '\\u0061', 'mandate', '\\u006dandate'])
                    k2 = rng.choice(['a', 'mandate', 'b'])
                    inp = f'{{"{k1}":1,"{k2}":2}}'
                elif pick == 2:
                    num = rng.choice(['1e309', '-1e309', '-0', '0.0', '9007199254740993', '1e-324'])
                    inp = f'{{"mandate":{{"v":{num}}}}}'
                elif pick == 3:
                    ws = rng.choice([' ', '\t', '\n', '\r', '\u00a0'])
                    trail = rng.choice(['', ' ', ' 0', ' ,'])
                    inp = f'{ws}{{"mandate":null}}{trail}'
                else:
                    inp = rng.choice([None, 0, True, False, [], {}, {'mandate': None}, {'mandate': 'bad'}])
            cases.append({'kind': 'answer', 'input': inp, 'now': 1700000000})

        # 1,500 parse_mandate_envelope & verify_mandate_offline cases
        for i in range(1500):
            kind = 'envelope' if i < 750 else 'offline'
            obj = {
                'protocol': rng.choice(['valun-mandate/1', 'valun-mandate/2', None, 123]),
                'body': rng.choice([
                    None, [], 'str',
                    {
                        'protocol': 'valun-mandate/1',
                        'mandate_id': rng.choice(['vm_' + 'a' * 64, 'vm_bad', 123]),
                        'issued_at': rng.choice([1700000000, -1, 1.5, True, 2 ** 53]),
                        'expires_at': rng.choice([1800000000, 0, True, 2 ** 64]),
                        'cap': rng.choice([100, -5, 1.5, True, False]),
                    },
                ]),
                'server_signature': rng.choice(['00' * 64, 'zz', None, 123]),
            }
            if rng.random() < 0.15:
                obj = rng.choice([None, [], 42, True, 'bad'])
            cases.append({'kind': kind, 'input': obj, 'now': 1700000000})

        # 1,500 verify_note_receipt cases (clock boundaries, malformed hex/slices)
        clocks = [None, 0, 1700000000000, -8640000000000000, 8640000000000000, 8640000000000001, -8640000000000001, 1.5, True, False, '1700000000000']
        for _ in range(1500):
            rcpt = {
                'protocol': rng.choice(['valun-note-receipt/1', 'bad', None]),
                'note': rng.choice([None, {}, {'amount': rng.choice([100, True, -1, 1.5])}]),
                'guarantee': rng.choice([None, {}, []]),
            }
            if rng.random() < 0.1:
                rcpt = rng.choice([None, [], 'bad', 0])
            cases.append({'kind': 'receipt', 'input': rcpt, 'now_ms': rng.choice(clocks)})

        py_out = []
        for c in cases:
            k = c['kind']
            try:
                if k == 'answer':
                    r = rec.verify_mandate_answer(c['input'], now=c['now'])
                    py_out.append((False, bool(r.get('ok')), r.get('code')))
                elif k == 'envelope':
                    rec.parse_mandate_envelope(c['input'])
                    py_out.append((False, True, None))
                elif k == 'offline':
                    r = rec.verify_mandate_offline(c['input'], now=c['now'])
                    py_out.append((False, bool(r.get('ok')), r.get('code')))
                else:
                    r = rec.verify_note_receipt(c['input'], now_ms=c['now_ms'])
                    py_out.append((False, bool(r.get('ok')), r.get('code')))
            except Exception:
                py_out.append((True, False, 'ERR'))

        js_script = """
import fs from 'node:fs';
import { parseMandateEnvelope, verifyMandateOffline, verifyMandateAnswer, verifyNoteReceipt } from './js/src/records.js';
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = cases.map(c => {
  try {
    if (c.kind === 'answer') {
      const r = verifyMandateAnswer(c.input, { now: c.now });
      return [false, Boolean(r?.ok), r?.code ?? null];
    } else if (c.kind === 'envelope') {
      parseMandateEnvelope(c.input);
      return [false, true, null];
    } else if (c.kind === 'offline') {
      const r = verifyMandateOffline(c.input, { now: c.now });
      return [false, Boolean(r?.ok), r?.code ?? null];
    } else {
      const r = verifyNoteReceipt(c.input, { nowMs: c.now_ms });
      return [false, Boolean(r?.ok), r?.code ?? null];
    }
  } catch {
    return [true, false, 'ERR'];
  }
});
process.stdout.write(JSON.stringify(out));
"""
        proc = subprocess.run(
            ['node', '--input-type=module', '-e', js_script],
            input=json.dumps(cases),
            text=True,
            capture_output=True,
            cwd=ROOT,
            check=True,
        )
        js_out = [tuple(x) for x in json.loads(proc.stdout)]
        self.assertEqual(len(py_out), 5000)
        self.assertEqual(py_out, js_out)


if __name__ == '__main__':
    unittest.main()
