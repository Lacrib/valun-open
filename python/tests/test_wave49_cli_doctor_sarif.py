"""Wave 49: cold doctor command, audit-pr --format/--output, and GitHub Action claim-status + sarif-file.

    PYTHONPATH=python/src python -m pytest python/tests/test_wave49_cli_doctor_sarif.py -v
    PYTHONPATH=python/src python -m unittest discover -s python/tests -t python -p test_wave49_cli_doctor_sarif.py
"""
import io
import json
import os
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'src'))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))

from valun import audit_formats as vaf
from valun import gh_doctor as vdr
from valun import harness as vharness


# ---------- gh_doctor.report_json ----------
class TestReportJson(unittest.TestCase):
    def test_deterministic_sorted_ascii(self):
        report = {'z': 1, 'a': 'hello', 'm': [3, 2, 1], 'nested': {'b': True, 'a': None}}
        result = vdr.report_json(report)
        self.assertEqual(result, '{"a":"hello","m":[3,2,1],"nested":{"a":null,"b":true},"z":1}')
        self.assertNotIn('\n', result)

    def test_doctor_repository_local_dir(self):
        with tempfile.TemporaryDirectory() as d:
            report = vdr.doctor_repository(dir=d, now_ms=1700000000000)
        self.assertEqual(report['protocol'], 'valun-gh-doctor/1')
        self.assertIn(report['grade'], ('misconfigured', 'needs_workflow', 'needs_counter', 'ready'))
        self.assertIsInstance(report['checks'], list)
        self.assertTrue(len(report['checks']) > 0)


# ---------- Python CLI cold doctor ----------
class TestCliDoctor(unittest.TestCase):
    def _run(self, argv):
        from valun import cli
        old_argv = sys.argv
        buf = io.StringIO()
        try:
            sys.argv = ['valun'] + argv
            with mock.patch('sys.stdout', buf), mock.patch('sys.stderr', io.StringIO()):
                try:
                    code = cli.main(argv)
                except SystemExit as e:
                    code = e.code
        finally:
            sys.argv = old_argv
        return code, buf.getvalue()

    def test_gh_doctor_json(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run(['gh', 'doctor', '--dir', d, '--now-ms', '1700000000000', '--json'])
        report = json.loads(out)
        self.assertEqual(report['protocol'], 'valun-gh-doctor/1')
        self.assertIn(code, (0, 1))

    def test_doctor_human_output(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run(['gh', 'doctor', '--dir', d, '--now-ms', '1700000000000'])
        self.assertIn('Grade:', out)
        self.assertRegex(out, r'\[(PASS|FAIL|SKIP)\]')

    def test_top_level_doctor_with_dir(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = self._run(['doctor', '--dir', d, '--now-ms', '1700000000000', '--json'])
        report = json.loads(out)
        self.assertEqual(report['protocol'], 'valun-gh-doctor/1')


# ---------- audit_formats smoke ----------
class TestAuditFormats(unittest.TestCase):
    CLEAN_REPORT = {
        'protocol': 'valun-gh-pr-audit/1',
        'verdict': 'clean',
        'repo': 'acme/demo',
        'number': 1,
        'patch_audit': {
            'protocol': 'valun-harness-result/1',
            'job_type': 'patch-audit',
            'job_sha256': 'a' * 64,
            'patch_sha256': 'b' * 64,
            'verdict': 'clean',
            'patch_audit': {
                'files_changed': 1, 'lines_added': 1, 'lines_removed': 1,
                'touches_tests': False, 'clean': True,
                'problems': [], 'unsafe_paths': [], 'sensitive_paths': [],
                'secret_findings': [], 'apply_problems': [],
            },
            'limitations': [],
        },
        'pr_gate': None,
    }

    def test_to_sarif(self):
        sarif = vaf.to_sarif(self.CLEAN_REPORT, workspace_root='/tmp')
        self.assertEqual(sarif['version'], '2.1.0')
        self.assertIn('$schema', sarif)
        self.assertIsInstance(sarif['runs'], list)
        self.assertEqual(len(sarif['runs']), 1)

    def test_to_junit_xml(self):
        xml = vaf.to_junit_xml(self.CLEAN_REPORT, workspace_root='/tmp')
        self.assertTrue(xml.startswith('<?xml version="1.0"'))
        self.assertIn('<testsuite', xml)

    def test_to_github_annotations(self):
        ann = vaf.to_github_annotations(self.CLEAN_REPORT, workspace_root='/tmp')
        self.assertIn('title', ann)
        self.assertIn('summary', ann)
        self.assertIsInstance(ann['annotations'], list)
        self.assertIsInstance(ann['annotation_batches'], list)

    def test_flagged_report_sarif(self):
        report = json.loads(json.dumps(self.CLEAN_REPORT))
        report['verdict'] = 'flagged'
        report['patch_audit']['verdict'] = 'flagged'
        report['patch_audit']['patch_audit']['clean'] = False
        report['patch_audit']['patch_audit']['secret_findings'] = ['src/config.py:5: aws_access_key']
        sarif = vaf.to_sarif(report, workspace_root='/workspace')
        self.assertEqual(sarif['version'], '2.1.0')
        results = sarif['runs'][0]['results']
        self.assertTrue(len(results) > 0)


# ---------- GitHub Action runner: claim-status ----------
class TestActionClaimStatus(unittest.TestCase):
    def test_claim_status_bad_input(self):
        import gh_action_runner as runner
        env = {
            'INPUT_MODE': 'claim-status',
            'GITHUB_REPOSITORY': '',
            'INPUT_ISSUE_NUMBER': '1',
            'INPUT_SERVER': 'https://valun.tech',
            'INPUT_GITHUB_TOKEN': 'ghp_test',
            'GITHUB_OUTPUT': '',
            'GITHUB_STEP_SUMMARY': '',
        }
        out = io.StringIO()
        code = runner.main(env=env, out=out)
        self.assertEqual(code, 2)

    def test_claim_status_missing_issue(self):
        import gh_action_runner as runner
        env = {
            'INPUT_MODE': 'claim-status',
            'GITHUB_REPOSITORY': 'acme/demo',
            'INPUT_ISSUE_NUMBER': '',
            'INPUT_SERVER': 'https://valun.tech',
            'INPUT_GITHUB_TOKEN': 'ghp_test',
            'GITHUB_OUTPUT': '',
            'GITHUB_STEP_SUMMARY': '',
        }
        out = io.StringIO()
        code = runner.main(env=env, out=out)
        self.assertEqual(code, 2)


# ---------- GitHub Action runner: audit-pr sarif-file ----------
class TestActionSarifFile(unittest.TestCase):
    def test_sarif_file_refuses_traversal(self):
        import gh_action_runner as runner
        with self.assertRaises(runner.ActionError) as ctx:
            runner._safe_relative('../escape.sarif', 'sarif-file')
        self.assertIn('unsafe', ctx.exception.code)

    def test_sarif_file_refuses_absolute(self):
        import gh_action_runner as runner
        with self.assertRaises(runner.ActionError):
            runner._safe_relative('/tmp/absolute.sarif', 'sarif-file')

    def test_sarif_output_in_audit_modes(self):
        import gh_action_runner as runner
        self.assertIn('claim-status', runner.MODES)
        self.assertIn('audit-pr', runner.MODES)


# ---------- run_patch_audit integration ----------
class TestRunPatchAudit(unittest.TestCase):
    DIFF = textwrap.dedent("""\
        --- a/hello.txt
        +++ b/hello.txt
        @@ -1 +1 @@
        -old
        +new
    """)

    def test_offline_patch_audit(self):
        job = {'protocol': 'valun-harness-job/1', 'job_type': 'patch-audit', 'patch': self.DIFF}
        result = vharness.run_patch_audit(job)
        self.assertEqual(result['protocol'], 'valun-harness-result/1')
        self.assertEqual(result['job_type'], 'patch-audit')
        self.assertIn(result['verdict'], ('clean', 'flagged'))

    def test_sarif_from_patch_audit(self):
        job = {'protocol': 'valun-harness-job/1', 'job_type': 'patch-audit', 'patch': self.DIFF}
        result = vharness.run_patch_audit(job)
        report = {
            'protocol': 'valun-gh-pr-audit/1', 'verdict': result['verdict'],
            'repo': None, 'number': None, 'patch_audit': result, 'pr_gate': None,
        }
        sarif = vaf.to_sarif(report, workspace_root='')
        self.assertEqual(sarif['version'], '2.1.0')
        self.assertIsInstance(sarif['runs'], list)


if __name__ == '__main__':
    unittest.main()
