"""Offline exporters: independent structural checks, XML parsing, 20,000 byte-parity cases.

Run: python -B python/tests/test_audit_formats.py -v
Node tests with a parent-owned XML parser: python -B python/tests/test_audit_formats.py --node-tests
The JS test file doubles as a batch worker; no fixture/cache/output files are written.
--validate-json is also called by node:test to parse JavaScript-produced XML with
the standard library's actual XML parser (Node has no built-in XML parser).
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import unittest
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
from valun.audit_formats import to_sarif, to_junit_xml, to_github_annotations
from valun import gh, harness


def canonical(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def bundle(report, workspace_root=''):
    return {'sarif': to_sarif(report, workspace_root=workspace_root),
            'junit': to_junit_xml(report, workspace_root=workspace_root),
            'github': to_github_annotations(report, workspace_root=workspace_root)}


def validate_sarif(doc):
    """Validate the emitted SARIF 2.1.0 subset, plus cross-references/URI semantics.

    This is structural validation, not a substitute for the full OASIS schema or
    GitHub's server ingestion. Every emitted schema object/key is checked here.
    """
    assert set(doc) == {'$schema', 'version', 'runs'}
    assert doc['version'] == '2.1.0'
    assert doc['$schema'].endswith('/sarif-schema-2.1.0.json')
    assert isinstance(doc['runs'], list) and len(doc['runs']) == 1
    run = doc['runs'][0]
    assert set(run) == {'tool', 'results', 'properties'}
    assert set(run['tool']) == {'driver'}
    driver = run['tool']['driver']
    assert set(driver) == {'name', 'rules'} and isinstance(driver['name'], str) and driver['name']
    assert isinstance(driver['rules'], list)
    assert set(run['properties']) == {'limitations'}
    assert all(isinstance(x, str) for x in run['properties']['limitations'])
    ids = []
    for rule in driver['rules']:
        assert set(rule) == {'id', 'shortDescription', 'help'}
        assert isinstance(rule['id'], str) and rule['id'] and rule['id'] not in ids
        ids.append(rule['id'])
        assert set(rule['shortDescription']) == {'text'} and isinstance(rule['shortDescription']['text'], str)
        assert set(rule['help']) == {'text', 'markdown'}
        assert all(isinstance(s, str) and s for s in rule['help'].values())
    assert isinstance(run['results'], list)
    for result in run['results']:
        required = {'ruleId', 'ruleIndex', 'level', 'message', 'partialFingerprints', 'properties'}
        assert required <= set(result) <= required | {'locations'}
        assert type(result['ruleIndex']) is int and 0 <= result['ruleIndex'] < len(ids)
        assert ids[result['ruleIndex']] == result['ruleId']
        assert result['level'] in ('error', 'warning', 'note')
        assert set(result['message']) == {'text', 'markdown'}
        assert all(isinstance(s, str) and s for s in result['message'].values())
        assert set(result['partialFingerprints']) == {'primaryLocationLineHash'}
        assert re.fullmatch('[0-9a-f]{64}', result['partialFingerprints']['primaryLocationLineHash'])
        assert isinstance(result['properties'], dict) and isinstance(result['properties']['remediation'], str)
        if 'locations' in result:
            assert len(result['locations']) == 1 and set(result['locations'][0]) == {'physicalLocation'}
            physical = result['locations'][0]['physicalLocation']
            assert {'artifactLocation'} <= set(physical) <= {'artifactLocation', 'region'}
            assert set(physical['artifactLocation']) == {'uri'}
            uri = physical['artifactLocation']['uri']
            assert isinstance(uri, str) and uri and uri.isascii()
            assert not re.search(r'%(?![0-9A-F]{2})', uri)
            parts = urlsplit(uri)
            assert not parts.scheme and not parts.netloc and not parts.query and not parts.fragment
            path = unquote(uri)
            assert not path.startswith('/') and '\\' not in path
            assert all(x not in ('', '.', '..') for x in path.split('/'))
            if 'region' in physical:
                region = physical['region']
                assert set(region) == {'startLine', 'endLine'}
                assert all(type(n) is int for n in region.values())
                assert 1 <= region['startLine'] <= region['endLine'] <= 9007199254740991


def validate_bundle(value):
    validate_sarif(value['sarif'])
    results = value['sarif']['runs'][0]['results']
    # Parse every byte of both runtimes' XML, including attributes and entity text.
    xml = value['junit'].encode('utf-8')
    tree = ET.fromstring(xml)
    assert tree.tag == 'testsuite'
    cases = tree.findall('testcase')
    failures = tree.findall('testcase/failure')
    skips = tree.findall('testcase/skipped')
    assert int(tree.attrib['tests']) == len(cases) == max(1, len(results))
    assert int(tree.attrib['failures']) == len(failures) == sum(x['level'] != 'note' for x in results)
    assert int(tree.attrib['skipped']) == len(skips) == sum(x['level'] == 'note' for x in results)
    assert tree.attrib['errors'] == '0'
    for case, result in zip(cases, results):
        assert case.attrib['classname'] == result['ruleId']
        child = next(iter(case))
        assert child.attrib['message'] == result['message']['text']
        assert result['properties']['remediation'] in child.text
        assert result['partialFingerprints']['primaryLocationLineHash'] in child.text
    github = value['github']
    assert isinstance(github['summary'], str) and isinstance(github['title'], str)
    assert len(github['summary']) <= 65535
    assert isinstance(github['step_summary'], str)
    assert [a for batch in github['annotation_batches'] for a in batch] == github['annotations']
    assert all(1 <= len(batch) <= 50 for batch in github['annotation_batches'])
    expected = [x for x in results if x.get('locations') and 'region' in x['locations'][0]['physicalLocation']]
    assert len(expected) == len(github['annotations'])
    for annotation, result in zip(github['annotations'], expected):
        assert set(annotation) == {'path', 'start_line', 'end_line', 'annotation_level', 'message', 'title', 'raw_details'}
        physical = result['locations'][0]['physicalLocation']
        assert annotation['path'] == unquote(physical['artifactLocation']['uri'])
        assert annotation['start_line'] == physical['region']['startLine']
        assert annotation['end_line'] == physical['region']['endLine']
        assert annotation['annotation_level'] == {'error': 'failure', 'warning': 'warning', 'note': 'notice'}[result['level']]
        assert len(annotation['title']) <= 255 and len(annotation['message'].encode('utf-8')) <= 65535
        assert result['partialFingerprints']['primaryLocationLineHash'] in annotation['raw_details']


def report(audit=None, **extra):
    value = {'protocol': 'valun-harness-result/1', 'job_type': 'patch-audit',
             'job_sha256': 'a' * 64, 'patch_sha256': 'b' * 64, 'verdict': 'clean',
             'patch_audit': audit or {}, 'limitations': []}
    value.update(extra)
    return value


def wrap(value, gate=None):
    return {'protocol': 'valun-gh-pr-audit/1', 'verdict': value['verdict'], 'repo': 'owner/repo',
            'number': 7, 'patch_audit': value, 'pr_gate': gate}


def patch(path='src/config.py', line=41):
    return (f'diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n'
            f'@@ -{line},2 +{line},3 @@\n context\n-old\n+new\n+ghp_' + 'A' * 36 + '\n'
            f'@@ -{line + 20} +{line + 21},2 @@\n kept\n+AKIA' + 'B' * 16 + '\n')


class ExporterTests(unittest.TestCase):
    def test_actual_producers_exact_multi_hunk_lines_and_no_secret_leak(self):
        text = patch()
        raw = harness.run_patch_audit({'protocol': 'valun-harness-job/1', 'job_type': 'patch-audit', 'patch': text})
        wrapped = gh.audit_pull_request('owner/repo#7', diff_text=text)
        self.assertEqual(bundle(raw), bundle(wrapped))
        value = bundle(raw)
        validate_bundle(value)
        results = value['sarif']['runs'][0]['results']
        self.assertEqual([r['ruleId'] for r in results], ['valun/secret/github-token', 'valun/secret/aws-access-key-id'])
        self.assertEqual([r['locations'][0]['physicalLocation']['region']['startLine'] for r in results], [43, 63])
        self.assertNotIn('ghp_' + 'A' * 36, canonical(value).decode())
        self.assertNotIn('AKIA' + 'B' * 16, canonical(value).decode())

    def test_diff_coordinates_and_hunk_ordinals_are_not_source_lines(self):
        value = bundle(report({'problems': ['hunk_count_mismatch at line 93'],
                               'apply_problems': ['context_mismatch: src/a.py (hunk 8)']}))
        validate_bundle(value)
        first, second = value['sarif']['runs'][0]['results']
        self.assertNotIn('locations', first)
        self.assertEqual(first['properties']['diffLine'], 93)
        self.assertEqual(second['properties']['hunk'], 8)
        self.assertEqual(second['locations'][0]['physicalLocation']['region']['startLine'], 1)
        self.assertEqual(len(value['github']['annotations']), 1)

    def test_gate_and_missing_tests_and_implicit_failure(self):
        value = bundle(wrap(report({'require_tests': True, 'touches_tests': False}),
                            {'pass': False, 'verdict': 'bond_refused', 'bond_check': {'reason': 'Too small'}}))
        validate_bundle(value)
        rules = [r['ruleId'] for r in value['sarif']['runs'][0]['results']]
        self.assertEqual(rules, ['valun/tests-required', 'valun/pr-gate/bond_refused'])
        self.assertEqual(value['github']['annotations'], [])
        self.assertIn('Too small', value['github']['summary'])
        fallback = bundle(report(verdict='flagged'))
        self.assertEqual(fallback['sarif']['runs'][0]['results'][0]['ruleId'], 'valun/flagged')
        self.assertEqual(to_sarif(report({'applies_cleanly': None}))['runs'][0]['results'], [])

    def test_xml_controls_entities_and_surrogates_round_trip(self):
        bad = ''.join(chr(i) for i in range(32)) + '\ud800X\udfff\ufffe\uffff'
        message = 'A<&>"\'\t\r\n' + bad + '\ud83d\ude00\U0001f642'
        value = bundle(report(findings=[{'rule_id': 'R"<&', 'severity': 'note', 'path': 'src/\u00e9.py',
                                        'line': 7, 'message': message, 'remediation': '**Fix** <&>'}]))
        validate_bundle(value)
        result = value['sarif']['runs'][0]['results'][0]
        self.assertIn('\U0001f600\U0001f642', result['message']['text'])
        self.assertIn('\t\n\r', result['message']['text'])
        self.assertNotRegex(value['junit'], r'[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]')
        self.assertIn('&amp;', value['junit'])
        self.assertIn('&lt;', value['junit'])
        self.assertIn('&quot;', value['junit'])
        self.assertIn('&apos;', value['junit'])
        self.assertEqual(value['github']['annotations'][0]['annotation_level'], 'notice')

    def test_paths_are_relative_encoded_and_workspace_boundary_is_exact(self):
        cases = [('C:\\REPO\\src\\..\\lib\\a #%.py', 'c:/repo', 'lib/a #%.py'),
                 ('C:/repository/a.py', 'C:/repo', 'repository/a.py'),
                 ('../../etc/./a.py', '', 'etc/a.py'), ('/x/y/../z.py', '', 'x/z.py'),
                 ('//host/share/src/a.py', '//HOST/SHARE', 'src/a.py'),
                 ('src/../.. /a.py', '', 'a.py'), ('a/keep.py', '', 'a/keep.py'),
                 ('src/%2e%2e%2fkeep.py', '', 'src/%2e%2e%2fkeep.py')]
        for source, root, expected in cases:
            value = bundle(report(findings=[{'path': source, 'line': 3}]), root)
            validate_bundle(value)
            self.assertEqual(value['github']['annotations'][0]['path'], expected)
            result = value['sarif']['runs'][0]['results'][0]
            if source != expected:
                self.assertEqual(result['properties']['originalPath'], source)

    def test_fingerprint_preimage_and_stability_and_no_mutation(self):
        source = report(findings=[{'rule_id': 'R1', 'message': 'hello', 'path': 'src/a.py', 'line': 4,
                                  'end_line': 7, 'remediation': '**Repair**'}])
        snapshot = copy.deepcopy(source)
        first = bundle(source)
        self.assertEqual(source, snapshot)
        digest = hashlib.sha256(b'["R1","src/a.py",4,7,"hello"]').hexdigest()
        self.assertEqual(first['sarif']['runs'][0]['results'][0]['partialFingerprints']['primaryLocationLineHash'], digest)
        source['job_sha256'] = 'c' * 64
        source['findings'][0].update(severity='note', remediation='Other help')
        self.assertEqual(to_sarif(source)['runs'][0]['results'][0]['partialFingerprints']['primaryLocationLineHash'], digest)
        source['findings'][0]['line'] = 5
        self.assertNotEqual(to_sarif(source)['runs'][0]['results'][0]['partialFingerprints']['primaryLocationLineHash'], digest)

    def test_rules_deduplicate_and_batches_keep_all_findings(self):
        value = bundle(report(findings=[{'rule_id': 'R', 'path': 'a.py', 'line': i + 1,
                                        'message': 'Issue', 'severity': ('error', 'warning', 'note')[i % 3]}
                                       for i in range(123)]))
        validate_bundle(value)
        self.assertEqual(len(value['sarif']['runs'][0]['tool']['driver']['rules']), 1)
        self.assertEqual([len(x) for x in value['github']['annotation_batches']], [50, 50, 23])

    def test_github_limits_preserve_utf8_and_complete_step_summary(self):
        value = bundle(report(findings=[{'rule_id': '\U0001f642' * 300, 'path': 'src/a.py', 'line': 1,
                                        'message': '\U0001f600' * 70000, 'remediation': '**Fix**'}]))
        validate_bundle(value)
        output = value['github']
        annotation = output['annotations'][0]
        self.assertEqual(len(annotation['title']), 255)
        self.assertEqual(len(annotation['message'].encode('utf-8')), 65532)
        self.assertEqual(len(output['summary']), 65535)
        self.assertIn('Summary truncated', output['summary'])
        self.assertIn('\U0001f600' * 70000, output['step_summary'])

    def test_invalid_lines_and_empty_paths_never_fabricate_coordinates(self):
        for line in (None, True, False, -1, 0, 0.1, 1.5, '3', float('nan'), float('inf'), 9007199254740992):
            value = bundle(report(findings=[{'path': 'x.py', 'line': line}]))
            validate_bundle(value)
            self.assertEqual(value['github']['annotations'], [])
        value = bundle(report(findings=[{'path': '../', 'line': 3}, {'path': 'a', 'line': 8, 'end_line': 2}]))
        self.assertEqual(value['github']['annotations'][0]['end_line'], 8)
        value = bundle(report({'secret_findings': ['src/a.py:9007199254740991: github-token']}))
        self.assertEqual(value['github']['annotations'][0]['start_line'], 9007199254740991)

    def test_rejects_non_reports_and_malformed_lists(self):
        for value in (None, [], {}, {'protocol': 'other'}, wrap({'verdict': 'clean'}), report({'problems': 'bad'}),
                      report({'secret_findings': [True]}), report(findings=[None]), report(limitations=None)):
            for fn in (to_sarif, to_junit_xml, to_github_annotations):
                with self.assertRaises(ValueError):
                    fn(value)

    def test_clean_report_and_actual_vector_reports(self):
        value = bundle(report())
        validate_bundle(value)
        self.assertEqual(value['sarif']['runs'][0]['results'], [])
        self.assertEqual(ET.fromstring(value['junit']).find('testcase').attrib['name'], 'clean')
        vectors = json.loads((ROOT / 'spec/vectors/wave35-patch-audit.json').read_text(encoding='utf-8'))
        for case in vectors['jobs']:
            if 'value' in case['expect']:
                validate_bundle(bundle(case['expect']['value']))


PATHS = ['src/main.py', '../src/x.py', 'a/../../b.js', 'C:\\repo\\lib\\x.js', '/repo/src/a.py',
         '//server/share/a.py', 'src/a:12: b.py', 'sp ace/\u00e9\U0001f642.py', 'a\\b\\c.py',
         'src/<>&"\'.py', 'src/%2e%2e/x#?.py', '', '../..', './a', 'a/. ./b',
         'src/\ud800x\udfff.py', 'src/\ud83d\ude00.py', 'src/line\nname.py', 'src/tab\tname.py',
         'a/..\n/b', 'a/..\r/b', 'a/..\r\n/b', 'a/..\u2028/b', 'a/..\u2029/b']
TEXTS = ['plain', '<script>&"\' end', '**bold** | [x](url)', '\x00\x01\x08\x0b\x0c\x1fZ',
         '\ud800lone\udfff', '\ud83d\ude00', '\u00e9\U0001f642\u2028\u2029', '\ufffe\uffff',
         'a\r\nb\rc\td', '', 'end\n', 'a\\b ` # ! ~']
LINES = [None, 0, -1, True, False, 1, 2, 41, 999, 2.5, '12', 2147483647, 2147483648, 9007199254740991]


def parity_cases():
    rng = random.Random(6212)
    for i in range(20000):
        path = rng.choice(PATHS)
        audit = {'clean': True, 'hunk_integrity_ok': True, 'require_tests': False, 'touches_tests': False}
        for key in ('problems', 'unsafe_paths', 'sensitive_paths', 'secret_findings', 'apply_problems'):
            audit[key] = []
        if i % 7 == 0:
            audit['problems'] = [rng.choice(['bad_hunk_header', 'hunk_count_mismatch', 'binary_patch']) + f' at line {rng.randrange(1, 1000)}']
        if i % 5 == 0:
            audit['unsafe_paths'] = [path]
        if i % 11 == 0:
            audit['sensitive_paths'] = [path]
        if i % 3 == 0:
            audit['secret_findings'] = [f'{path}:{rng.randrange(0, 5000)}: ' + rng.choice(['github-token', 'aws-access-key-id', 'private-key'])]
        if i % 13 == 0:
            audit['apply_problems'] = ['context_mismatch: ' + path + f' (hunk {rng.randrange(1, 100)})']
        if i % 17 == 0:
            audit.update(require_tests=True, touches_tests=False)
        audit['clean'] = not any(audit[k] for k in ('problems', 'unsafe_paths', 'sensitive_paths', 'secret_findings', 'apply_problems')) and not audit['require_tests']
        value = report(audit, verdict='clean' if audit['clean'] else 'flagged', limitations=[rng.choice(TEXTS)])
        if i % 2 == 0:
            gate = rng.choice([None, {'pass': True, 'verdict': 'exempt'},
                               {'pass': False, 'verdict': 'needs_bond'},
                               {'pass': False, 'verdict': 'bond_refused', 'bond_check': {'reason': rng.choice(TEXTS)}}])
            value = wrap(value, gate)
        if i % 29 != 0:
            owner = value if i % 2 else audit
            owner['findings'] = [{'rule_id': rng.choice(['R1', '2', '10', '__proto__', 'constructor', rng.choice(TEXTS)]),
                                  'severity': rng.choice(['error', 'WARNING', 'note', 'info', 'high', 'low', '', None]),
                                  'message': rng.choice(TEXTS) + str(i), 'remediation': rng.choice(TEXTS),
                                  'path': rng.choice(PATHS), 'start_line': rng.choice(LINES), 'end_line': rng.choice(LINES)}]
        if i % 100 == 0:
            text = patch('src/a.py', i + 1)
            value = harness.run_patch_audit({'protocol': 'valun-harness-job/1', 'job_type': 'patch-audit', 'patch': text})
            if i % 200 == 0:
                value = wrap(value)
        root = rng.choice(['', 'C:/repo', '/repo', '//SERVER/share'])
        # JS $ also matches before a final newline; these regressions require an
        # actual absolute end for dot-segment detection and root slash trimming.
        if i < 10:
            terminator = ['\n', '\r', '\r\n', '\u2028', '\u2029'][i % 5]
            path = 'a/..' + terminator + '/b' if i < 5 else 'a/' + terminator + '/x'
            root = '' if i < 5 else 'a/' + terminator
            value = report(findings=[{'path': path, 'line': 1}])
        yield {'report': value, 'workspace_root': root}


class DifferentialTests(unittest.TestCase):
    def test_20000_cases_byte_parity_and_structural_xml_validation(self):
        node = shutil.which('node')
        self.assertIsNotNone(node, 'Node is required: the parity gate must not silently skip')
        worker = ROOT / 'js/test/audit-formats.test.js'
        cases = list(parity_cases())
        self.assertEqual(len(cases), 20000)
        checked = 0
        for offset in range(0, len(cases), 250):
            chunk = cases[offset:offset + 250]
            proc = subprocess.run([node, str(worker), '--parity-worker'],
                                  input=json.dumps(chunk, ensure_ascii=True).encode('ascii'),
                                  capture_output=True, timeout=180, cwd=ROOT,
                                  env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
            self.assertEqual(proc.returncode, 0, proc.stderr.decode('utf-8', 'replace'))
            other = json.loads(proc.stdout)
            self.assertEqual(len(other), len(chunk))
            self.assertEqual(proc.stdout, canonical(other), 'JavaScript must emit the same canonical JSON bytes')
            for case, javascript in zip(chunk, other):
                python = bundle(case['report'], case['workspace_root'])
                # Assert actual serialized bytes, not just decoded object equality.
                self.assertEqual(canonical(python), canonical(javascript), f'parity case {checked}: {case!r}')
                validate_bundle(python)
                validate_bundle(javascript)
                checked += 1
            if checked % 5000 == 0:
                print(f'  {checked}/20000 cases: byte parity + both SARIF structures + both XML parses passed', flush=True)
        self.assertEqual(checked, 20000)


def run_node_tests():
    """Serve real XML parser checks over stdio when Node child spawning is unavailable.

    Each Node assertion waits for a successful parse response before it can pass.
    This needs no files, sockets, third-party parser or child process from Node.
    Normal Node environments can run the JS test file directly instead.
    """
    node = shutil.which('node')
    if not node:
        raise RuntimeError('Node is required for JavaScript validation')
    proc = subprocess.Popen([node, str(ROOT / 'js/test/audit-formats.test.js'), '--xml-bridge'],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            cwd=ROOT, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    requests, documents, errors = 0, 0, []
    try:
        for raw in proc.stdout:
            if not raw.startswith(b'@valun-xml '):
                # TAP may contain Unicode test names; preserve their bytes.
                sys.stdout.buffer.write(raw)
                sys.stdout.buffer.flush()
                continue
            requests += 1
            try:
                values = json.loads(raw[len(b'@valun-xml '):])
                for value in values:
                    validate_bundle(value)
                    documents += 1
                response = {'ok': True}
            except Exception as error:
                errors.append(repr(error))
                response = {'ok': False, 'error': repr(error)}
            proc.stdin.write(json.dumps(response, ensure_ascii=True).encode('ascii') + b'\n')
            proc.stdin.flush()
        code = proc.wait(timeout=60)
        if code or errors or not requests or not documents:
            raise RuntimeError(f'Node test gate failed: exit={code}, requests={requests}, errors={errors}')
        print(f'Parsed {documents} JavaScript XML documents in {requests} synchronous validation requests.', flush=True)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()


if __name__ == '__main__':
    if '--node-tests' in sys.argv:
        run_node_tests()
    elif '--validate-json' in sys.argv:
        values = json.load(sys.stdin)
        for value in values:
            validate_bundle(value)
        print(len(values))
    else:
        unittest.main()
