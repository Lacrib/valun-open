"""Wave 49: 125,000 generated local cases plus 10,000+ live differential pairs.

Run with unittest discovery; no opt-in campaign flag, fixture writes or network.
Together with the sibling Node suite this always exercises over 250,000 inputs.
The one persistent Node child reads batches of JSON lines, including real signed
fixtures. Large counts exercise early refusals; the smaller deep corpus checks
cryptography, exact hashes, transfer evidence and byte-identical audit exports.
Seed and case indexes are included in differential failures for reproduction.
"""
import copy
import datetime
import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
from valun import records as r  # noqa: E402
from valun.audit_formats import to_sarif, to_junit_xml, to_github_annotations  # noqa: E402
from valun.gitbills_mcp import dispatch_gitbills_mcp_tool  # noqa: E402

SEED = 0x49_250_000
MANDATE_CASES, RECEIPT_CASES, ORACLE_CASES = 90_000, 35_000, 10_000
MAX_SAFE = 2 ** 53 - 1
NOW = '2026-12-01T00:00:00.000Z'
VECTOR = json.loads((ROOT / 'python/tests/fixtures/mandate-v1.json').read_text(encoding='utf-8'))
BODY = VECTOR['body']
KEY = VECTOR['signatures']['record']['server_pubkey']
RECEIPTS = json.loads((ROOT / 'spec/vectors/note-receipts.json').read_text(encoding='utf-8'))
RECEIPT_NOW = RECEIPTS['now_ms']
REVOKED = json.loads((ROOT / 'js/test/fixtures/mandate-parity-python.json').read_text(encoding='utf-8'))['bases']['revoked']
HOSTILE_KEYS = ('__proto__', 'constructor', 'toString', 'prototype', 'hasOwnProperty')
NUMBERS = (0, -0.0, -1, True, False, MAX_SAFE, MAX_SAFE + 1, 1.5, '1', None)
TEXT = ('é', 'e\u0301', 'K', 'K', 'Ａ', 'A', '😀', '\ud800', '\udfff',
        '\x00\x01\x08\x0b\x0c\x1b[31m', '\r\n\t', ']]> &<>\'"', '`# [x](y) *_~')
PATHS = ('C:\\workspace\\..\\secret.env', '//server/share/file.py',
         'C:\\WORKSPACE\\src\\a.py', 'src/name. ', 'src/.. /file.py',
         'src/./a.py', '\\server\\share\\a.py', '../a.py', '/root/a.py',
         'src/\ud800a.py', 'src/\udfff.py', 'src/\x00\x1b[31ma.py',
         'src/é.py', 'src/e\u0301.py', 'src/😀.py', '__proto__/constructor/toString')


def body_mutation(index, rng):
    """Distinct seeded inputs with independently known first refusal points."""
    token = f'{rng.getrandbits(64):016x}{index:016x}'
    body = dict(BODY, nonce=token)
    kind = index % 6
    if kind == 0:
        del body[tuple(BODY)[rng.randrange(len(BODY))]]
        error = 'body must contain exactly:'
    elif kind == 1:
        body[HOSTILE_KEYS[index % len(HOSTILE_KEYS)]] = {'polluted': token}
        error = 'body must contain exactly:'
    elif kind == 2:
        body['protocol'] = 'valun-mandate/' + token
        error = 'unsupported mandate protocol'
    elif kind == 3:
        body['network'] = (None, False, 0, [], {})[rng.randrange(5)]
        error = 'mandate network and unit must be nonempty text'
    elif kind == 4:
        body['tracker_nft_id'] = token + 'G' + token[:-1]
        error = 'mandate tracker or nonce is malformed'
    else:
        body['owner'] = {'participant_id': token, 'pubkey': BODY['owner']['pubkey']}
        error = 'owner must name a participant id and compressed public key'
    return body, error


def receipt_mutation(index, rng):
    token = rng.getrandbits(64)
    if index % 3:
        clock = (True, False, MAX_SAFE, MAX_SAFE + 1, 0.5, str(token), [], {})[index % 8]
        return {'protocol': r.NOTE_RECEIPT_PROTOCOL, 'nonce': token}, clock, 'clock'
    clock = (0, -0.0, -r.NOTE_RECEIPT_CLOCK_LIMIT_MS, r.NOTE_RECEIPT_CLOCK_LIMIT_MS)[index % 4]
    return {'protocol': f'valun-note-receipt/{token:x}'}, clock, 'receipt.protocol'


def build_options(body):
    return dict(owner=body['owner'], agent=body['agent'], network=body['network'],
                tracker_nft_id=body['tracker_nft_id'], unit=body['unit'],
                **body['caps'], **body['scope'], **body['backing'],
                valid_from=body['valid_from'], expires_at=body['expires_at'], nonce=body['nonce'])


def audit_report(findings=(), **audit):
    return {'protocol': 'valun-harness-result/1', 'job_type': 'patch-audit',
            'verdict': 'flagged' if findings else 'clean', 'patch_audit': audit,
            'findings': list(findings), 'limitations': ['Signed evidence ≠ live collateral.']}


def audit_bundle(value, root=''):
    return {'sarif': to_sarif(value, workspace_root=root),
            'junit': to_junit_xml(value, workspace_root=root),
            'github': to_github_annotations(value, workspace_root=root)}


def json_same(left, right):
    """JSON equality: never let Python's True == 1 hide an oracle mismatch."""
    if type(left) is bool or type(right) is bool:
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(json_same(value, right[key]) for key, value in left.items())
    if isinstance(left, list):
        return len(left) == len(right) and all(json_same(a, b) for a, b in zip(left, right))
    return left == right


def answer(case):
    """Worker contract: expected refusals are data; unexpected exceptions fail."""
    op, value, options = case['op'], case['value'], case.get('options', {})
    try:
        if op in ('body', 'build'):
            body = r.build_mandate_body(**value) if op == 'build' else r.validate_mandate_body(value)
            out = {'ok': True, 'hash': r.mandate_hash(body), 'id': r.mandate_id_of(body)}
            if op == 'build':
                out['body'] = body
            return out
        if op == 'parse':
            return {'ok': True, 'value': r.parse_mandate_envelope(value)}
        if op == 'envelope':
            return r.verify_mandate_offline(value, **options)
        if op == 'answer':
            return r.verify_mandate_answer(value, **options)
        if op == 'receipt':
            return r.verify_note_receipt(value, now_ms=options['nowMs'])
        if op == 'audit':
            return audit_bundle(value, options.get('workspaceRoot', ''))
        raise AssertionError('unknown operation: ' + op)
    except ValueError as error:
        if op not in ('body', 'build', 'parse', 'audit'):
            raise
        return {'ok': False, 'error': str(error)}


def mandate_cases():
    options = {'server_pubkey': KEY, 'now': NOW}
    yield {'op': 'envelope', 'value': VECTOR, 'options': options}
    yield {'op': 'parse', 'value': VECTOR}
    yield {'op': 'parse', 'value': json.dumps(VECTOR)}
    yield {'op': 'envelope', 'value': REVOKED, 'options': {
        'server_pubkey': REVOKED['signatures']['record']['server_pubkey'], 'now': NOW}}
    for kind in ('grant', 'ack', 'record'):
        env = copy.deepcopy(VECTOR)
        slot = env['signatures']
        if kind == 'record':
            slot = slot[kind]
            kind = 'signature'
        # Preserve signature shape, but alter the signed scalar.
        sig = slot[kind]
        slot[kind] = sig[:-1] + ('0' if sig[-1] != '0' else '1')
        yield {'op': 'envelope', 'value': env, 'options': options}
    env = copy.deepcopy(VECTOR)
    env['body']['owner'], env['body']['agent'] = env['body']['agent'], env['body']['owner']
    yield {'op': 'envelope', 'value': env, 'options': options}
    env = copy.deepcopy(VECTOR)
    env['signatures']['grant'], env['signatures']['ack'] = env['signatures']['ack'], env['signatures']['grant']
    yield {'op': 'envelope', 'value': env, 'options': options}
    for key in HOSTILE_KEYS:
        env = dict(VECTOR, **{key: True})
        yield {'op': 'parse', 'value': env}
        for path in (('body', 'owner'), ('body', 'caps'), ('body', 'scope'),
                     ('body', 'backing'), ('signatures',), ('signatures', 'record')):
            env = copy.deepcopy(VECTOR)
            target = env
            for part in path:
                target = target[part]
            target[key] = True
            yield {'op': 'parse', 'value': env}
    for instant in (BODY['valid_from'], BODY['expires_at'], '2026-11-29T23:59:59.999Z',
                    True, -0.0, MAX_SAFE, MAX_SAFE + 1, '2026-02-30T00:00:00.000Z'):
        yield {'op': 'envelope', 'value': VECTOR, 'options': dict(options, now=instant)}
    for status in ('active', 'revoked', {'__proto__': 'active'}):
        saved = {'mandate': VECTOR, 'status': status, 'room': MAX_SAFE, '😀': 1, '\ue000': 2}
        yield {'op': 'answer', 'value': saved, 'options': options}
    for raw in ('{"x":1,"x":2}', '{"__proto__":{},"\\u005f_proto__":{}}',
                '{"x":1e999}', '{"x":NaN}', '{"x":-0}', '[' * 26 + '0' + ']' * 26,
                json.dumps(VECTOR) + ' trailing', json.dumps(VECTOR).replace('"body":', '"body":null,"body":', 1)):
        yield {'op': 'parse', 'value': raw}
    for text in TEXT:
        body = copy.deepcopy(BODY)
        body['unit'] = text
        yield {'op': 'body', 'value': body}
    for number in NUMBERS:
        for field in ('per_deal', 'lifetime', 'period_seconds'):
            body = copy.deepcopy(BODY)
            body['caps'][field] = number
            yield {'op': 'body', 'value': body}
    for date in ('0000-01-01T00:00:00.000Z', '2026-02-30T00:00:00.000Z',
                 '2026-12-01T24:00:00.000Z', '2026-12-01T00:00:60.000Z',
                 '2026-12-01T00:00:00Z', '2026-12-01T00:00:00.000+00:00',
                 '２０２６-12-01T00:00:00.000Z', NOW + '\n'):
        body = dict(BODY, valid_from=date)
        yield {'op': 'body', 'value': body}
    for index in range(64):
        body = copy.deepcopy(BODY)
        body['nonce'] = f'{index:032x}'
        body['unit'] = TEXT[index % 7]
        body['caps']['per_deal'] = MAX_SAFE if index % 2 else index + 1
        yield {'op': 'body', 'value': body}
        if index < 12:
            opts = build_options(body)
            opts['categories'] = ['summaries', 'research', 'research']
            yield {'op': 'build', 'value': opts}


def receipt_cases():
    base = RECEIPTS['receipts']['holder_with_transfer']
    yield {'op': 'receipt', 'value': base, 'options': {'nowMs': RECEIPT_NOW}}
    yield {'op': 'receipt', 'value': RECEIPTS['receipts']['offeree_incomplete'], 'options': {'nowMs': RECEIPT_NOW}}
    for field, *_ in r.TRANSFER_SIGNATURES:
        value = copy.deepcopy(base)
        signature = value['transfer_chain'][0][field]
        value['transfer_chain'][0][field] = signature[:-1] + ('0' if signature[-1] != '0' else '1')
        yield {'op': 'receipt', 'value': value, 'options': {'nowMs': RECEIPT_NOW}}
    for chain in (None, {}, [None], [base['transfer_chain'][0]] * 65):
        yield {'op': 'receipt', 'value': dict(base, transfer_chain=chain), 'options': {'nowMs': RECEIPT_NOW}}
    for number in NUMBERS:
        value = dict(base, slice=dict(base['slice'], amount=number))
        yield {'op': 'receipt', 'value': value, 'options': {'nowMs': RECEIPT_NOW}}
    for clock in (True, False, 0, -0.0, MAX_SAFE, MAX_SAFE + 1, 0.5,
                  -r.NOTE_RECEIPT_CLOCK_LIMIT_MS, r.NOTE_RECEIPT_CLOCK_LIMIT_MS,
                  -r.NOTE_RECEIPT_CLOCK_LIMIT_MS - 1, r.NOTE_RECEIPT_CLOCK_LIMIT_MS + 1):
        yield {'op': 'receipt', 'value': {'protocol': 'mutated'}, 'options': {'nowMs': clock}}


def audit_cases():
    for index in range(256):
        finding = {'rule_id': HOSTILE_KEYS[index % 5], 'severity': ('ERROR', 'warn', 'info')[index % 3],
                   'path': PATHS[index % len(PATHS)], 'message': TEXT[index % len(TEXT)] + f' case {index}',
                   'line': NUMBERS[index % len(NUMBERS)], 'end_line': MAX_SAFE,
                   'remediation': 'Review `# heading` &< >\n' + TEXT[(index + 1) % len(TEXT)]}
        yield {'op': 'audit', 'value': audit_report([finding]), 'options': {'workspaceRoot': 'C:\\workspace'}}
    for count in (0, 1, 49, 50, 51, 100, 101):
        findings = [{'rule_id': 'valun/batch', 'path': f'src/{i}.py', 'line': 1,
                     'message': ']]> &<>\'" `# 😀 ' + str(i)} for i in range(count)]
        yield {'op': 'audit', 'value': audit_report(findings)}
    for size in (65534, 65535, 65536):
        yield {'op': 'audit', 'value': audit_report([{'path': 'a.py', 'line': 1,
                 'rule_id': '😀' * 256, 'message': '😀' * size, 'remediation': 'fix'}])}
    yield {'op': 'audit', 'value': audit_report(problems=['bad ]]> & at line 1'],
                 unsafe_paths=list(PATHS), sensitive_paths=['a/.env'],
                 secret_findings=['a.py:2: api_key'], apply_problems=['mismatch: a.py (hunk 2)'],
                 applies_cleanly=False, require_tests=True, touches_tests=False)}
    yield {'op': 'audit', 'value': {'protocol': 'valun-gh-pr-audit/1', 'verdict': 'flagged',
           'patch_audit': audit_report(), 'pr_gate': {'pass': False, 'verdict': 'constructor',
           'bond_check': {'reason': ']]> &<>\'"'}}}}


class Wave49Conformance(unittest.TestCase):
    def test_125000_seeded_generated_refusals(self):
        self.assertEqual(MANDATE_CASES + RECEIPT_CASES, 125_000)
        rng = random.Random(SEED)
        counts = [0] * 6
        for index in range(MANDATE_CASES):
            value, prefix = body_mutation(index, rng)
            try:
                r.validate_mandate_body(value)
            except ValueError as error:
                if not str(error).startswith(prefix):
                    self.fail(f'seed={SEED} mandate={index}: {error}')
            else:
                self.fail(f'seed={SEED} mandate={index}: accepted malformed body')
            counts[index % 6] += 1
        self.assertEqual(counts, [15_000] * 6)
        for index in range(RECEIPT_CASES):
            value, clock, failed = receipt_mutation(index, rng)
            report = r.verify_note_receipt(value, now_ms=clock)
            if report['status'] != 'invalid' or report['valid'] or report['signature_checks'][0]['check'] != failed:
                self.fail(f'seed={SEED} receipt={index}: {report}')

    def test_signed_mandates_and_exact_builder_hash_invariants(self):
        report = r.verify_mandate_offline(VECTOR, server_pubkey=KEY, now=NOW)
        self.assertTrue(report['ok'])
        self.assertTrue(report['in_force'])
        revoked = r.verify_mandate_offline(REVOKED,
            server_pubkey=REVOKED['signatures']['record']['server_pubkey'], now=NOW)
        self.assertTrue(revoked['ok'])
        self.assertEqual(revoked['status'], 'revoked')
        self.assertFalse(revoked['in_force'])
        self.assertEqual(r.mandate_id_of(BODY), VECTOR['mandate_id'])
        self.assertEqual(r.mandate_hash(BODY), VECTOR['mandate_id'][3:])
        built = r.build_mandate_body(**build_options(BODY))
        self.assertEqual(built, BODY)
        reversed_body = dict(reversed(tuple(BODY.items())))
        self.assertEqual(r.mandate_hash(reversed_body), r.mandate_hash(BODY))
        hashes = []
        for text in ('é', 'e\u0301', 'K', 'K', 'Ａ', 'A'):
            hashes.append(r.mandate_hash(dict(BODY, unit=text)))
        self.assertEqual(len(set(hashes)), len(hashes), 'signed Unicode must not silently normalize')
        for text in ('\ud800', '\udfff'):
            with self.assertRaisesRegex(ValueError, 'lone surrogate'):
                r.validate_mandate_body(dict(BODY, unit=text))
        for case in mandate_cases():
            if case['op'] == 'envelope' and case['value'] not in (VECTOR, REVOKED):
                self.assertFalse(answer(case)['ok'], case)
        for field in ('per_deal', 'outstanding', 'per_period', 'period_seconds', 'lifetime'):
            for value in (0, -0.0, True, False, MAX_SAFE + 1):
                body = copy.deepcopy(BODY)
                body['caps'][field] = value
                with self.assertRaisesRegex(ValueError, 'positive safe integer'):
                    r.validate_mandate_body(body)
        for instant, status in ((BODY['valid_from'], 'active'), (BODY['expires_at'], 'expired'),
                                ('2026-11-29T23:59:59.999Z', 'not_yet_valid')):
            self.assertEqual(r.verify_mandate_offline(VECTOR, server_pubkey=KEY, now=instant)['status'], status)
        saved = r.verify_mandate_answer({'mandate': VECTOR, 'room': {'available': MAX_SAFE}, 'status': 'revoked'},
                                       server_pubkey=KEY, now=NOW)
        self.assertTrue(saved['ok'])
        self.assertEqual(saved['status'], 'active')
        self.assertEqual(saved['answer_fields_not_checked'], ['room', 'status'])
        opts = build_options(BODY)
        opts['valid_from'] = datetime.datetime(2026, 11, 30)
        with self.assertRaisesRegex(ValueError, 'timezone'):
            r.build_mandate_body(**opts)

    def test_receipt_signatures_and_transfer_mutations(self):
        cases = list(receipt_cases())
        genuine = answer(cases[0])
        self.assertTrue(genuine['valid'])
        self.assertFalse(genuine['live_collateral_proven_offline'])
        self.assertFalse(genuine['server_claims']['signed'])
        passed = {check['check'] for check in genuine['signature_checks'] if check['ok'] is True}
        for field, *_ in r.TRANSFER_SIGNATURES:
            self.assertIn('transfer_chain[0].' + field, passed)
        incomplete = answer(cases[1])
        self.assertEqual(incomplete['status'], 'incomplete')
        self.assertTrue(incomplete['instrument_verified'])
        for case in cases[2:2 + len(r.TRANSFER_SIGNATURES)]:
            self.assertFalse(answer(case)['valid'])
        # Exactly 64 entries are read; 65 refuses before any signature work.
        base = RECEIPTS['receipts']['holder_with_transfer']
        short = dict(base, origin={'agreement': None, 'issuance': None},
                     backing={'type': 'none'}, transfer_chain=[None] * 64)
        for length in (63, 64, 65):
            report = r.verify_note_receipt(dict(short, transfer_chain=[None] * length), now_ms=RECEIPT_NOW)
            check = next(c for c in report['signature_checks'] if c['check'] == 'transfer_chain.length')
            self.assertIs(check['ok'], length <= 64)
            processed = sum(c['check'].startswith('transfer_chain[') and c['check'].endswith(']')
                            for c in report['signature_checks'])
            self.assertEqual(processed, length if length <= 64 else 0)

    def test_exporter_structure_independent_fingerprints_and_limits(self):
        for original, normalized in ((PATHS[0], 'secret.env'), (PATHS[1], 'server/share/file.py'),
                                     (PATHS[2], 'src/a.py'), (PATHS[3], 'src/name. ')):
            report = audit_report([{'rule_id': 'valun/check', 'path': original, 'line': 2,
                                   'end_line': 1, 'message': ']]> &<>\'" 😀', 'remediation': 'fix'}])
            bundle = audit_bundle(report, 'C:\\workspace')
            result = bundle['sarif']['runs'][0]['results'][0]
            identity = ['valun/check', normalized, 2, 2, ']]> &<>\'" 😀']
            fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
            self.assertEqual(result['partialFingerprints']['primaryLocationLineHash'], fingerprint)
            parsed = ET.fromstring(bundle['junit'])
            self.assertEqual(parsed.attrib['failures'], '1')
            self.assertIn(']]> &<>\'" 😀', parsed.find('testcase/failure').text)
            self.assertEqual(bundle['github']['annotations'][0]['path'], normalized)
        report = audit_report([{'path': f'a/{i}.py', 'line': 1, 'message': 'x' * 700} for i in range(101)])
        github = to_github_annotations(report)
        self.assertEqual([len(b) for b in github['annotation_batches']], [50, 50, 1])
        self.assertEqual(len(github['summary']), 65535)
        self.assertGreater(len(github['step_summary']), 65535)
        self.assertTrue(github['summary'].endswith('[Summary truncated; see the full Step Summary.]\n'))
        long = to_github_annotations(audit_report([{'path': 'a.py', 'line': 1, 'message': '😀' * 65536}]))
        self.assertLessEqual(len(long['annotations'][0]['message'].encode('utf-8')), 65535)
        ET.fromstring(to_junit_xml(audit_report([{'message': ''.join(TEXT)}])))

    def test_persistent_node_oracle_10000_plus_pairs(self):
        self.assertFalse(json_same({'ok': True}, {'ok': 1}))
        self.assertTrue(json_same({'amount': 1.0}, {'amount': 1}))
        node = shutil.which('node')
        self.assertIsNotNone(node, 'Node is required for the Wave 49 differential gate')
        rng = random.Random(SEED ^ 0xD1FF)
        cases = []
        for index in range(ORACLE_CASES):
            if index % 5:
                body, _ = body_mutation(index, rng)
                cases.append({'op': 'body', 'value': body})
            else:
                receipt, clock, _ = receipt_mutation(index, rng)
                cases.append({'op': 'receipt', 'value': receipt, 'options': {'nowMs': clock}})
        cases.extend(mandate_cases())
        cases.extend(receipt_cases())
        cases.extend(audit_cases())
        self.assertGreater(len(cases), 10_000)
        expected = [answer(case) for case in cases]
        batches = [cases[i:i + 256] for i in range(0, len(cases), 256)]
        payload = ''.join(json.dumps(batch, ensure_ascii=True, separators=(',', ':')) + '\n' for batch in batches)
        with subprocess.Popen([node, str(ROOT / 'js/test/fuzz-wave49-mandate-and-sarif.test.js'), '--wave49-worker'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, encoding='utf-8', cwd=ROOT) as worker:
            try:
                stdout, stderr = worker.communicate(payload, timeout=20)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.communicate()
                self.fail('persistent Node oracle exceeded 20 seconds')
            self.assertEqual(worker.returncode, 0, stderr)
        lines = stdout.splitlines()
        self.assertEqual(len(lines), len(batches), stderr)
        actual = [value for line in lines for value in json.loads(line)]
        self.assertEqual(len(actual), len(cases))
        for index, (case, py, js) in enumerate(zip(cases, expected, actual)):
            if not json_same(py, js):
                self.assertEqual(json.dumps(py, sort_keys=True), json.dumps(js, sort_keys=True),
                    f'seed={SEED ^ 0xD1FF} index={index} op={case["op"]} input={ascii(case)[:1500]}')
            if case['op'] == 'audit':
                ET.fromstring(py['junit'])
                self.assertEqual(py['junit'].encode('utf-8'), js['junit'].encode('utf-8'))
                self.assertEqual(json.dumps(py['github'], ensure_ascii=False, separators=(',', ':')).encode('utf-8'),
                                 json.dumps(js['github'], ensure_ascii=False, separators=(',', ':')).encode('utf-8'))

    def test_mcp_untrusted_diff_refusals_are_local(self):
        def no_network(*args, **kwargs):
            raise AssertionError('malformed arguments reached the network')
        for value in ('\ud800', '\udfff', '', True, 0, {'__proto__': 'diff'}):
            result = dispatch_gitbills_mcp_tool('gitbills_audit_pr', {'diff': value}, opener=no_network, now_ms=0)
            self.assertTrue(result['isError'])
            self.assertEqual(result['structuredContent']['error'], 'invalid_diff')

    def test_known_mcp_numeric_ipv4_base_parity_gap(self):
        # Release Integrator: JS new URL() refuses this IPv4 spelling with
        # bad_arguments; Python _Reader currently checks a regex and port only.
        # This pins the observed discrepancy without changing either runtime.
        def no_network(*args, **kwargs):
            raise AssertionError('an offline diff must not access the network')
        result = dispatch_gitbills_mcp_tool('gitbills_audit_pr', {
            'diff': '--- a/src/main.py\n+++ b/src/main.py\n@@ -1 +1 @@\n-old\n+new\n',
        }, base_url='https://999.999.999.999', now_ms=0, opener=no_network)
        self.assertFalse(result['isError'])
        self.assertEqual(result['structuredContent']['verdict'], 'clean')


if __name__ == '__main__':
    unittest.main()
