"""Cross-language parity regression tests for spec/vectors/parity-findings/ and spec/vectors/wave33.json (#9, #14)."""
import json
from datetime import datetime
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VEC = ROOT / 'spec' / 'vectors'
if str(VEC) not in sys.path:
    sys.path.insert(0, str(VEC))

import parity_runner  # noqa: E402


def json_equal(left, right):
    """Compare JSON outputs without Python's bool == int coercion."""
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(json_equal(a, b) for a, b in zip(left, right))
    return left == right


def runtime_value(value):
    """Decode explicit runtime-only values that cannot be represented in JSON."""
    if isinstance(value, dict) and set(value) == {'$parity'}:
        tag = value['$parity']
        if tag in ('NaN', 'Infinity', '-Infinity'):
            return float(tag)
        if isinstance(tag, str) and tag.startswith('Date:'):
            return datetime.fromisoformat(tag[5:].replace('Z', '+00:00'))
    if isinstance(value, dict):
        return {k: runtime_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [runtime_value(v) for v in value]
    return value


def private_parse(args):
    parts = parity_runner.pe.parse(args['envelope'])
    return {**parts, 'ciphertext': list(parts['ciphertext'])}


def run_case(case):
    """Complete public API results, including stable error messages when requested.

    Keep the legacy release runner unchanged: the additional surfaces live in this
    permitted test module and are sent to the reusable Node runner in one batch.
    """
    r, p, e = parity_runner.records, parity_runner.vpr, parity_runner.pe
    kinds = {
        'parse_mandate_envelope': lambda a: r.parse_mandate_envelope(a['value']),
        'mandate_offline': lambda a: r.verify_mandate_offline(a['value'], **a.get('options', {})),
        'mandate_answer_full': lambda a: r.verify_mandate_answer(a['value'], **a.get('options', {})),
        'note_receipt': lambda a: r.verify_note_receipt(a['value'], **a.get('options', {})),
        'verify_bundle': lambda a: p.verify_bundle(a['bundle'], a.get('expected_network'), a.get('now_ms'),
                                                   mandate_record_pubkey=a.get('mandate_record_pubkey')),
        'verify_bill_bundle': lambda a: p.verify_bill_bundle(a['bundle'], a.get('expected_network'), a.get('now_ms')),
        'verify_counter_bundle': lambda a: p.verify_counter_bundle(a['bundle'], a.get('expected_network'), a.get('now_ms'),
                                                                   mandate_record_pubkey=a.get('mandate_record_pubkey')),
        'private_encrypt': lambda a: e.encrypt(a['plaintext'], a['secret'], a['recipient_pubkey'], a['network'],
                                               a['field_kind'], bytes.fromhex(a['nonce_hex']) if 'nonce_hex' in a else a.get('nonce')),
        'private_decrypt': lambda a: e.decrypt(a['envelope'], a['secret'], a['network'], a['field_kind'], a['peer_pubkey'],
                                               a.get('expected_sender')),
        'private_max': lambda a: e.max_plaintext_bytes(a['max_chars'], a['network'], a['field_kind']),
        'private_envelope_chars': lambda a: e.envelope_chars(a['plaintext_bytes'], a['network'], a['field_kind']),
        'private_utf8': lambda a: e.utf8_length(a['value']),
        'private_parse': private_parse,
        'private_deal': lambda a: e.decrypt_deal_fields(a['deal'], a['secret'], a['my_pubkey'], a['network']),
        'private_view': lambda a: e.plaintext_view(a['deal'], a['fields']),
        'item_claim': lambda a: dict(zip(('claim', 'ambiguous_authors'), p.evaluate_item_claim(
            a['item'], a['comments'], github_author=a.get('github_author'),
            claimant_names=a.get('claimant_names', ()), truncated=a.get('truncated', False))[:2])),
    }
    try:
        fn = kinds.get(case['kind']) or parity_runner.KINDS[case['kind']]
        return fn(runtime_value(case['args']))
    except Exception as exc:
        out = {'error': getattr(exc, 'code', None) or type(exc).__name__}
        if case.get('error_messages'):
            out['message'] = str(exc)
        return out


def extra_cases():
    """Additional API vectors alongside the legacy release-runner cases."""
    for path in sorted((VEC / 'parity-findings').glob('*.json')):
        doc = json.loads(path.read_text(encoding='utf-8'))
        for index, case in enumerate(doc.get('adversarial_cases', [])):
            yield f"{path.name}: {case.get('name', index)}", case


class ParityFindingsTest(unittest.TestCase):
    def test_comparison_preserves_json_value_types(self):
        self.assertFalse(json_equal({'checks': [{'ok': True}]}, {'checks': [{'ok': 1}]}))
        self.assertFalse(json_equal([False, {'value': None}], [0, {}]))
        self.assertFalse(json_equal({}, {'value': None}))
        self.assertTrue(json_equal({'value': 1}, {'value': 1.0}))

    def test_every_parity_finding_matches_expected_verdict(self):
        files = sorted((VEC / 'parity-findings').glob('*.json'))
        self.assertGreaterEqual(len(files), 18)
        for path in files:
            for where, case in parity_runner.load_cases([str(path)]):
                got = run_case(case)
                if 'expect' in case:
                    self.assertTrue(json_equal(got, case['expect']), (where, got, case['expect']))
                if path.name.startswith('receipt-backing-'):
                    self.assertFalse(got['valid'], where)
                    chk = next(c for c in got['signature_checks'] if c['check'] == 'backing.parties_and_units')
                    self.assertFalse(chk['ok'], where)

    def test_extended_api_findings(self):
        cases = list(extra_cases())
        if not cases:
            return
        node = shutil.which('node')
        if node is None:
            self.skipTest('node is not on PATH')
        proc = subprocess.run([node, str(VEC / 'parity_runner.mjs'), '--stdin'],
                              input=json.dumps([c for _, c in cases], ensure_ascii=True) + '\n',
                              cwd=ROOT, capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        results = json.loads(proc.stdout)
        self.assertEqual(len(results), len(cases))
        for (where, case), js in zip(cases, results):
            with self.subTest(where):
                py = run_case(case)
                self.assertTrue(json_equal(py, js), (py, js))
                self.assertTrue(json_equal(py, case['expect']), (py, case['expect']))

    def test_python_and_js_verifiers_agree_across_all_vectors(self):
        node = shutil.which('node')
        if node is None:
            self.skipTest('node is not on PATH')
        proc = subprocess.run(
            [sys.executable, '-B', str(VEC / 'check_parity.py'), '--node', node],
            cwd=str(ROOT), capture_output=True, text=True, encoding='utf-8',
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        last = (proc.stdout.strip().splitlines() or [''])[-1]
        self.assertRegex(last, r'^\d+ cases, 0 disagreements$')


if __name__ == '__main__':
    unittest.main()
