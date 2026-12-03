"""Repository doctor regression and cross-runtime tests; all scenarios are read-only.

The --doctor-json bridge reads one options object from standard input and prints the
canonical report. It deliberately does not start unittest, so the JS suite can use it.
--js-suite runs every JS test with freshly computed Python oracles, even on hosts
where Node cannot spawn child processes. It creates no files and skips no tests.
"""
import base64
import copy
import contextlib
from datetime import datetime, timezone
import io
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))

from valun import basis as vb
from valun import client as vc
from valun import gh
from valun import gh_doctor as doctor
from valun import presentment as vpr

REPO = 'fitzss/valun-open'
SERVER = 'https://valun.tech'
WORKFLOW = '.github/workflows/valun-pr-gate.yml'
POLICY = '.valun/README.md'
CHECK_IDS = ('repository', 'workflow', 'workflow.syntax', 'workflow.trigger',
             'workflow.checkout', 'workflow.pin', 'workflow.comment', 'readme',
             'badge', 'bills', 'counter.signature', 'counter.active',
             'counter.capacity', 'counter.expiry', 'counter.sla')
with (ROOT / 'spec' / 'vectors' / 'wave35-bill-bundle.json').open(encoding='utf-8') as stream:
    VECTOR = json.load(stream)


def options():
    files = gh.build_repo_init_files(REPO, 'vector-issuer')['files']
    files['README.md'] = '[![GitBills](https://gitbills.com/badge/repo/fitzss/valun-open.svg)](https://gitbills.com/scan)\n'
    bill = copy.deepcopy(VECTOR['builds'][0]['bill_view'])
    bill['state'] = 'open'
    counter = copy.deepcopy(VECTOR['builds'][0]['counter_view'])
    counter['stats']['dishonored_presentments'] = 0
    return {'repo': REPO, 'server': SERVER, 'files': files, 'bills': [bill],
            'counters': [counter], 'presentments': [], 'now_ms': VECTOR['now_ms']}


def sign_pair(opts, counter_changes=None, bill_changes=None):
    """Change actual signed terms, then produce fresh valid signatures for both bodies."""
    secret = (1).to_bytes(32, 'big')
    public = vb.public_key(secret).hex()
    body, _ = vpr.bill_body_of(opts['bills'][0])
    counter, _ = vpr.counter_body_of(opts['counters'][0]['counter'])
    body, counter = copy.deepcopy(body), copy.deepcopy(counter)
    body['issuer']['pubkey'] = public
    counter['issuer']['pubkey'] = public
    body.update(bill_changes or {})
    counter.update(counter_changes or {})
    bill_signature = vb.sign(vpr.bill_post_statement(vpr.body_hash(body)).encode('utf-8'), secret).hex()
    counter_signature = vb.sign(vpr.counter_publish_statement(vpr.body_hash(counter)).encode('utf-8'), secret).hex()
    opts['bills'][0] = dict(body, signature=bill_signature, state='open', issuer_handle='vector-issuer')
    opts['counters'][0]['counter'] = dict(counter, signature=counter_signature, state='active')


class DoctorTests(unittest.TestCase):
    def run_report(self, opts=None):
        return doctor.doctor_repository(**(options() if opts is None else opts))

    def check(self, report, name):
        return next(row for row in report['checks'] if row['id'] == name)

    def assert_grade(self, opts, grade):
        report = self.run_report(opts)
        self.assertEqual(report['grade'], grade, doctor.report_json(report))
        return report

    def test_ready_signed_fixture(self):
        report = self.assert_grade(options(), 'ready')
        self.assertEqual(report['protocol'], 'valun-gh-doctor/1')
        self.assertEqual(report['repo'], REPO)
        self.assertEqual(report['server'], SERVER)
        self.assertEqual(report['next_commands'], [])

    def test_check_order_and_shape_are_fixed(self):
        report = self.run_report()
        self.assertEqual(tuple(row['id'] for row in report['checks']), CHECK_IDS)
        for row in report['checks']:
            self.assertEqual(set(row), {'id', 'status', 'detail'})
            self.assertIn(row['status'], ('pass', 'fail', 'skip'))
            self.assertIsInstance(row['detail'], str)

    def test_repeated_inputs_produce_identical_bytes(self):
        opts = options()
        self.assertEqual(doctor.report_json(self.run_report(opts)), doctor.report_json(self.run_report(opts)))

    def test_inputs_are_not_mutated(self):
        opts = options()
        before = copy.deepcopy(opts)
        self.run_report(opts)
        self.assertEqual(opts, before)

    def test_canonical_json_is_ascii_sorted_and_compact(self):
        self.assertEqual(doctor.report_json({'z': '\u00e9', 'a': [1, True, None]}),
                         '{"a":[1,true,null],"z":"\\u00e9"}')

    def test_no_profile_is_constructed(self):
        with mock.patch.object(vc, 'FileStore', side_effect=AssertionError('profile must not be read')):
            self.assert_grade(options(), 'ready')

    def test_fully_injected_inputs_never_call_transport(self):
        opts = options()
        opts['request_json'] = mock.Mock(side_effect=AssertionError('network must not be read'))
        self.assert_grade(opts, 'ready')
        opts['request_json'].assert_not_called()

    def test_fully_injected_inputs_never_open_files(self):
        opts = options()
        with mock.patch('builtins.open', side_effect=AssertionError('file must not be opened')):
            self.assert_grade(opts, 'ready')

    def test_local_files_are_read_only_and_match_injected_snapshot(self):
        opts = options()
        expected = self.run_report(opts)
        files = opts.pop('files')
        opts['dir'] = 'virtual-repository'
        opened = []

        def open_file(path, mode):
            self.assertEqual(mode, 'rb')
            normalized = str(path).replace('\\', '/')
            rel = next(name for name in files if normalized.endswith('/' + name))
            opened.append(rel)
            return io.BytesIO(files[rel].encode('utf-8'))

        with mock.patch.object(doctor.os.path, 'isdir', return_value=True), \
                mock.patch.object(doctor.os.path, 'islink', return_value=False), \
                mock.patch.object(doctor.os.path, 'isjunction', return_value=False, create=True), \
                mock.patch.object(doctor.os, 'stat', return_value=mock.Mock(st_mode=stat.S_IFREG)), \
                mock.patch('builtins.open', side_effect=open_file):
            self.assertEqual(self.run_report(opts), expected)
        self.assertEqual(opened, [WORKFLOW, POLICY, 'README.md'])

    def test_local_symbolic_link_is_rejected_before_open(self):
        opts = options()
        opts.pop('files')
        opts['dir'] = 'virtual-repository'
        with mock.patch.object(doctor.os.path, 'isdir', return_value=True), \
                mock.patch.object(doctor.os.path, 'islink', return_value=True), \
                mock.patch('builtins.open') as opened:
            self.assert_grade(opts, 'misconfigured')
            opened.assert_not_called()

    def test_local_junction_is_rejected_before_open(self):
        opts = options()
        opts.pop('files')
        opts['dir'] = 'virtual-repository'
        with mock.patch.object(doctor.os.path, 'isdir', return_value=True), \
                mock.patch.object(doctor.os.path, 'islink', return_value=False), \
                mock.patch.object(doctor.os.path, 'isjunction', return_value=True, create=True), \
                mock.patch('builtins.open') as opened:
            self.assert_grade(opts, 'misconfigured')
            opened.assert_not_called()

    def test_nonexistent_local_directory_is_misconfigured(self):
        opts = options()
        opts.pop('files')
        opts['dir'] = 'virtual-repository'
        with mock.patch.object(doctor.os.path, 'isdir', return_value=False):
            self.assert_grade(opts, 'misconfigured')

    def test_missing_workflow_needs_workflow(self):
        opts = options()
        del opts['files'][WORKFLOW]
        self.assert_grade(opts, 'needs_workflow')

    def test_missing_policy_needs_workflow(self):
        opts = options()
        del opts['files'][POLICY]
        self.assert_grade(opts, 'needs_workflow')

    def test_missing_root_readme_needs_workflow(self):
        opts = options()
        del opts['files']['README.md']
        self.assert_grade(opts, 'needs_workflow')

    def test_badge_for_another_repository_does_not_pass(self):
        opts = options()
        opts['files']['README.md'] = opts['files']['README.md'].replace('fitzss/valun-open.svg', 'other/project.svg')
        report = self.run_report(opts)
        self.assertEqual(self.check(report, 'badge')['status'], 'fail')
        self.assertNotEqual(report['grade'], 'ready')

    def test_badge_plain_text_does_not_pass(self):
        opts = options()
        opts['files']['README.md'] = 'Add /badge/repo/fitzss/valun-open.svg later.'
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_html_image_repository_badge_is_accepted(self):
        opts = options()
        opts['files']['README.md'] = '<img alt="GitBills" src="https://gitbills.com/badge/repo/fitzss/valun-open.svg">'
        self.assert_grade(opts, 'ready')

    def test_empty_file_map_needs_workflow(self):
        opts = options()
        opts['files'] = {}
        self.assert_grade(opts, 'needs_workflow')

    def test_empty_bills_use_matching_workflow_payee(self):
        opts = options()
        opts['bills'] = []
        self.assert_grade(opts, 'ready')

    def test_no_bills_cannot_select_unrelated_counter(self):
        opts = options()
        opts['bills'] = []
        opts['counters'][0]['handle'] = 'unrelated'
        self.assert_grade(opts, 'needs_counter')

    def test_missing_counter_needs_counter(self):
        opts = options()
        opts['counters'] = []
        self.assert_grade(opts, 'needs_counter')

    def test_inactive_counter_needs_counter(self):
        opts = options()
        opts['counters'][0]['active'] = False
        self.assert_grade(opts, 'needs_counter')

    def test_exhausted_capacity_needs_counter(self):
        opts = options()
        opts['counters'][0]['stats'].update(open_presentments=5, capacity_available=0)
        self.assert_grade(opts, 'needs_counter')

    def test_capacity_at_one_slot_passes(self):
        opts = options()
        opts['counters'][0]['stats'].update(open_presentments=4, capacity_available=1)
        self.assert_grade(opts, 'ready')

    def test_capacity_claim_cannot_override_signed_limit(self):
        opts = options()
        opts['counters'][0]['stats'].update(open_presentments=5, capacity_available=5)
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_negative_capacity_is_not_ready(self):
        opts = options()
        opts['counters'][0]['stats']['capacity_available'] = -1
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_boolean_capacity_is_not_ready(self):
        opts = options()
        opts['counters'][0]['stats']['capacity_available'] = True
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_string_capacity_is_not_ready(self):
        opts = options()
        opts['counters'][0]['stats']['capacity_available'] = '5'
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_expiry_equality_is_expired(self):
        opts = options()
        opts['now_ms'] = vpr._iso_ms(opts['counters'][0]['counter']['expires_at'])
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_one_millisecond_before_expiry_is_ready(self):
        opts = options()
        opts['now_ms'] = vpr._iso_ms(opts['counters'][0]['counter']['expires_at']) - 1
        self.assert_grade(opts, 'ready')

    def test_signed_sla_above_24_hours_needs_counter(self):
        opts = options()
        sign_pair(opts, {'response_sla_hours': 25})
        self.assert_grade(opts, 'needs_counter')

    def test_signed_sla_at_24_hours_is_ready(self):
        opts = options()
        sign_pair(opts, {'response_sla_hours': 24})
        self.assert_grade(opts, 'ready')

    def test_signed_faster_sla_is_ready(self):
        opts = options()
        sign_pair(opts, {'response_sla_hours': 1})
        self.assert_grade(opts, 'ready')

    def test_dishonored_presentment_is_not_ready(self):
        opts = options()
        opts['counters'][0]['stats']['dishonored_presentments'] = 1
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_overdue_presentment_fails_sla(self):
        opts = options()
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'],
                                'state': 'open', 'sla_due_at': '2026-11-27T12:00:00.000Z'}]
        report = self.assert_grade(opts, 'needs_counter')
        self.assertEqual(self.check(report, 'counter.sla')['status'], 'fail')

    def test_future_presentment_due_time_passes(self):
        opts = options()
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'],
                                'state': 'open', 'sla_due_at': '2026-12-27T12:00:00.000Z'}]
        self.assert_grade(opts, 'ready')

    def test_missing_presentment_due_time_fails_sla(self):
        opts = options()
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'], 'state': 'open'}]
        self.assert_grade(opts, 'needs_counter')

    def test_historical_closed_presentment_does_not_fail_sla(self):
        opts = options()
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'],
                                'state': 'honored', 'sla_due_at': '2026-11-27T12:00:00.000Z'}]
        self.assert_grade(opts, 'ready')

    def test_due_time_equality_is_not_overdue(self):
        opts = options()
        due = datetime.fromtimestamp(opts['now_ms'] / 1000, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'],
                                'state': 'open', 'sla_due_at': due}]
        self.assert_grade(opts, 'ready')

    def test_due_time_one_millisecond_past_is_overdue(self):
        opts = options()
        due = datetime.fromtimestamp((opts['now_ms'] - 1) / 1000, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'],
                                'state': 'open', 'sla_due_at': due}]
        self.assert_grade(opts, 'needs_counter')

    def test_server_overdue_flag_cannot_be_hidden_by_future_due_time(self):
        opts = options()
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'],
                                'state': 'open', 'sla_due_at': '2026-12-27T12:00:00.000Z', 'overdue': True}]
        self.assert_grade(opts, 'needs_counter')

    def test_delivered_late_presentment_fails_sla(self):
        opts = options()
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'], 'state': 'delivered_late'}]
        self.assert_grade(opts, 'needs_counter')

    def test_protested_presentment_fails_sla(self):
        opts = options()
        opts['presentments'] = [{'counter_id': opts['counters'][0]['counter']['counter_id'], 'state': 'protested'}]
        self.assert_grade(opts, 'needs_counter')

    def test_old_counter_obligation_of_same_issuer_still_fails_sla(self):
        opts = options()
        opts['presentments'] = [{'counter_id': 'vctr_1111111111111111', 'state': 'protested',
                                'issuer': opts['counters'][0]['counter']['issuer']}]
        self.assert_grade(opts, 'needs_counter')

    def test_non_object_history_row_reports_misconfiguration_without_crashing(self):
        opts = options()
        opts['presentments'] = [None]
        self.assert_grade(opts, 'misconfigured')

    def test_history_without_counter_id_reports_misconfiguration(self):
        opts = options()
        opts['presentments'] = [{'state': 'open'}]
        self.assert_grade(opts, 'misconfigured')

    def test_history_with_unknown_state_reports_misconfiguration(self):
        opts = options()
        opts['presentments'] = [{'state': 'everything_is_fine', 'counter_id': 'vctr_1111111111111111'}]
        self.assert_grade(opts, 'misconfigured')

    def test_tampered_bill_signature_is_misconfigured(self):
        opts = options()
        opts['bills'][0]['title'] += ' altered'
        self.assert_grade(opts, 'misconfigured')

    def test_missing_bill_signature_is_misconfigured(self):
        opts = options()
        del opts['bills'][0]['signature']
        self.assert_grade(opts, 'misconfigured')

    def test_tampered_counter_signature_is_misconfigured(self):
        opts = options()
        opts['counters'][0]['counter']['response_sla_hours'] = 12
        self.assert_grade(opts, 'misconfigured')

    def test_missing_counter_signature_is_misconfigured(self):
        opts = options()
        del opts['counters'][0]['counter']['signature']
        self.assert_grade(opts, 'misconfigured')

    def test_counter_cannot_be_listed_under_another_participant(self):
        opts = options()
        opts['counters'][0]['participant_id'] = 'vp_111111111111'
        self.assertNotEqual(self.run_report(opts)['grade'], 'ready')

    def test_non_open_bill_is_not_verified_as_open(self):
        opts = options()
        opts['bills'][0]['state'] = 'withdrawn'
        opts['bills'][0]['title'] += ' irrelevant unsigned alteration'
        self.assert_grade(opts, 'ready')

    def test_list_envelopes_match_direct_snapshots(self):
        opts = options()
        direct = self.run_report(opts)
        for name in ('bills', 'counters', 'presentments'):
            opts[name] = {name: opts[name]}
        self.assertEqual(self.run_report(opts), direct)

    def test_version_pin_is_accepted(self):
        self.assert_grade(options(), 'ready')

    def test_full_commit_pin_is_accepted(self):
        opts = options()
        opts['files'][WORKFLOW] = re.sub(r'@v\d+\.\d+\.\d+', '@' + 'a' * 40, opts['files'][WORKFLOW])
        self.assert_grade(opts, 'ready')

    def test_comments_cannot_forge_missing_trigger(self):
        opts = options()
        opts['files'][WORKFLOW] = opts['files'][WORKFLOW].replace('  pull_request_target:', '  workflow_dispatch:')
        self.assert_grade(opts, 'misconfigured')

    def test_workflow_comments_do_not_execute_checkout(self):
        opts = options()
        opts['files'][WORKFLOW] += '# - uses: actions/checkout@main\n'
        self.assert_grade(opts, 'ready')

    def test_fixed_github_token_expression_is_accepted(self):
        opts = options()
        opts['files'][WORKFLOW] += '          github-token: ${{ github.token }}\n'
        self.assert_grade(opts, 'ready')

    def test_remote_files_and_public_snapshot_reads(self):
        opts = options()
        files, bills, counters = opts.pop('files'), opts.pop('bills'), opts.pop('counters')
        urls = []

        def request(url):
            urls.append(url)
            if '/contents/' in url:
                path = url.split('/contents/', 1)[1]
                text = files.get(path)
                return None if text is None else {'type': 'file', 'encoding': 'base64',
                                                  'content': base64.b64encode(text.encode('utf-8')).decode('ascii')}
            if '/pilot/v1/bills?' in url:
                return {'bills': bills}
            if '/pilot/v1/counters?' in url:
                return {'counters': counters}
            raise AssertionError(url)

        opts['request_json'] = request
        self.assert_grade(opts, 'ready')
        self.assertIn(SERVER + '/pilot/v1/bills?state=open&include_operator=1&repo=fitzss%2Fvalun-open', urls)
        self.assertIn(SERVER + '/pilot/v1/counters?state=all&include_operator=1', urls)

    def test_transport_failure_is_fixed_safe_report(self):
        opts = options()
        opts['bills'] = None
        opts['request_json'] = mock.Mock(side_effect=OSError('secret\x1b[31m\u202e'))
        report = self.assert_grade(opts, 'misconfigured')
        encoded = doctor.report_json(report)
        self.assertNotIn('secret', encoded)
        self.assertNotIn('\\u202e', encoded)

    def test_remote_invalid_file_base64_fails(self):
        opts = options()
        opts['files'] = None
        opts['request_json'] = lambda url: {'type': 'file', 'encoding': 'base64', 'content': '!!!!'}
        self.assert_grade(opts, 'misconfigured')

    def test_remote_non_file_response_fails(self):
        opts = options()
        opts['files'] = None
        opts['request_json'] = lambda url: {'type': 'symlink', 'target': '/private'}
        self.assert_grade(opts, 'misconfigured')

    def test_remote_404_is_missing_file_not_transport_corruption(self):
        opts = options()
        opts['files'] = None
        error = OSError('missing')
        error.status = 404
        opts['request_json'] = mock.Mock(side_effect=error)
        self.assert_grade(opts, 'needs_workflow')

    def test_get_transport_is_public_get_with_bounded_read(self):
        url = SERVER + '/pilot/v1/counters'
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = url
        response.read.return_value = b'{"counters":[]}'
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(gh, 'github_opener', return_value=opener):
            self.assertEqual(doctor._get_json(url), {'counters': []})
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), 'GET')
        self.assertFalse(request.has_header('Authorization'))
        self.assertIsNone(request.data)
        response.read.assert_called_once_with(doctor.MAX_BYTES + 1)

    def assert_bad_transport(self, *, raw=b'{}', status=200, redirected=False):
        url = SERVER + '/pilot/v1/counters'
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = status
        response.geturl.return_value = SERVER + '/elsewhere' if redirected else url
        response.read.return_value = raw
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(gh, 'github_opener', return_value=opener), self.assertRaises(ValueError):
            doctor._get_json(url)

    def test_get_transport_rejects_redirect(self):
        self.assert_bad_transport(redirected=True)

    def test_get_transport_rejects_failed_status(self):
        self.assert_bad_transport(status=500)

    def test_get_transport_rejects_oversize_body(self):
        self.assert_bad_transport(raw=b'x' * (doctor.MAX_BYTES + 1))

    def test_get_transport_rejects_invalid_utf8(self):
        self.assert_bad_transport(raw=b'\xff')

    def test_get_transport_rejects_nonfinite_json(self):
        self.assert_bad_transport(raw=b'{"count":NaN}')

    def test_get_transport_rejects_malformed_json(self):
        self.assert_bad_transport(raw=b'{broken')

    def test_misconfiguration_precedes_missing_workflow(self):
        opts = options()
        opts['files'] = {}
        opts['bills'][0]['title'] += ' tampered'
        self.assert_grade(opts, 'misconfigured')

    def test_missing_workflow_precedes_missing_counter(self):
        opts = options()
        opts['files'] = {}
        opts['counters'] = []
        self.assert_grade(opts, 'needs_workflow')

    def test_fix_commands_are_repeatable_and_have_no_controls(self):
        opts = options()
        opts['files'] = {}
        opts['counters'] = []
        first = self.run_report(opts)['next_commands']
        self.assertEqual(first, self.run_report(opts)['next_commands'])
        self.assertTrue(first)
        for command in first:
            self.assertIsInstance(command, str)
            self.assertEqual(command, doctor.clean_text(command))

    def test_cli_help_needs_no_profile_or_network(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / 'python' / 'src'), PYTHONDONTWRITEBYTECODE='1')
        result = subprocess.run([sys.executable, '-B', '-m', 'valun.gh_doctor', '--help'],
                                cwd=ROOT, env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--repo', result.stdout)
        self.assertIn('--dir', result.stdout)

    def test_cli_invalid_repo_exits_one_with_canonical_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
                mock.patch.object(doctor, '_get_json', side_effect=AssertionError('network must not be read')):
            status = doctor.main(['--repo', 'not-a-repository', '--now-ms', str(VECTOR['now_ms'])])
        self.assertEqual(status, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report['grade'], 'misconfigured')
        self.assertEqual(output.getvalue(), doctor.report_json(report) + '\n')

    def test_cli_local_ready_exits_zero(self):
        opts = options()
        output = io.StringIO()
        bills, counters = opts['bills'], opts['counters']

        def request(url):
            if '/bills?' in url:
                return {'bills': bills}
            if '/counters?' in url:
                return {'counters': counters}
            if '/presentments?' in url:
                return {'presentments': []}
            raise AssertionError(url)

        with contextlib.redirect_stdout(output), \
                mock.patch.object(doctor, '_local_files', return_value=opts['files']), \
                mock.patch.object(doctor, '_get_json', side_effect=request):
            status = doctor.main(['--dir', 'virtual-repository', '--now-ms', str(VECTOR['now_ms'])])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue())['grade'], 'ready')

    def test_python_json_bridge(self):
        opts = options()
        result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--doctor-json'],
                                input=json.dumps(opts), cwd=ROOT, capture_output=True, text=True, timeout=30,
                                env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), doctor.report_json(self.run_report(opts)))

    @unittest.skipUnless(shutil.which('node'), 'Node.js is needed for cross-runtime verification')
    def test_javascript_reports_match_python_byte_for_byte(self):
        scenarios = [options()]
        for change in ('counter', 'workflow', 'signature', 'unsafe', 'badge', 'expiry',
                       'unicode_badge', 'unicode_workflow', 'lone_surrogate', 'unicode_space', 'html_boundary', 'bom'):
            opts = options()
            if change == 'counter':
                opts['counters'] = []
            elif change == 'workflow':
                opts['files'] = {}
            elif change == 'signature':
                opts['bills'][0]['title'] += ' changed'
            elif change == 'unsafe':
                opts['files'][WORKFLOW] = re.sub(r'@v\d+\.\d+\.\d+', '@main', opts['files'][WORKFLOW])
            elif change == 'badge':
                opts['files']['README.md'] = 'No badge yet.'
            elif change == 'expiry':
                opts['now_ms'] = vpr._iso_ms(opts['counters'][0]['counter']['expires_at'])
            elif change == 'unicode_badge':
                opts['files']['README.md'] = opts['files']['README.md'].replace('fitzss/', 'f\u0130tzss/')
            elif change == 'unicode_workflow':
                opts['files'][WORKFLOW] = opts['files'][WORKFLOW].replace('Valun PR Gate', 'Valun PR\u2028Gate')
            elif change == 'lone_surrogate':
                opts['files'][POLICY] += '\ud800'
            elif change == 'unicode_space':
                opts['files']['README.md'] = opts['files']['README.md'].replace('https://gitbills.com/badge', 'https://gitbills.com/\x85/badge')
            elif change == 'html_boundary':
                opts['files']['README.md'] = '<img \u03c3src="https://valun.tech/badge/repo/fitzss/valun-open.svg">'
            elif change == 'bom':
                opts['files'][WORKFLOW] = '\ufeff' + opts['files'][WORKFLOW]
            scenarios.append(opts)
        for opts in scenarios:
            with self.subTest(expected=self.run_report(opts)['grade']):
                result = subprocess.run(['node', str(ROOT / 'js' / 'test' / 'gh-doctor.test.js'), '--doctor-json'],
                                        input=json.dumps(opts), cwd=ROOT, capture_output=True, text=True, timeout=40)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), doctor.report_json(self.run_report(opts)))


def _invalid_repo_test(value):
    def test(self):
        opts = options()
        opts['repo'] = value
        self.assert_grade(opts, 'misconfigured')
    return test


for _name, _value in {
    'empty': '', 'no_slash': 'owner', 'extra_segment': 'owner/repo/extra',
    'dot_owner': './repo', 'dotdot_repo': 'owner/..', 'shell_separator': 'owner/repo;id',
    'newline': 'owner/repo\n', 'null': 'owner/rep\x00o', 'array': [], 'number': 12,
}.items():
    setattr(DoctorTests, 'test_invalid_repo_' + _name, _invalid_repo_test(_value))


def _unsafe_workflow_test(transform):
    def test(self):
        opts = options()
        opts['files'][WORKFLOW] = transform(opts['files'][WORKFLOW])
        self.assert_grade(opts, 'misconfigured')
    return test


for _name, _transform in {
    'moving_main_pin': lambda text: re.sub(r'@v\d+\.\d+\.\d+', '@main', text),
    'moving_major_pin': lambda text: re.sub(r'@v\d+\.\d+\.\d+', '@v0', text),
    'short_sha_pin': lambda text: re.sub(r'@v\d+\.\d+\.\d+', '@abcdef0', text),
    'expression_pin': lambda text: re.sub(r'@v\d+\.\d+\.\d+', '@${{ github.event.pull_request.head.sha }}', text),
    'checkout_action': lambda text: text + '      - uses: actions/checkout@' + 'a' * 40 + '\n',
    'shell_step': lambda text: text + '      - run: echo unsafe\n',
    'unrelated_action': lambda text: text + '      - uses: example/action@v1.2.3\n',
    'wrong_trigger': lambda text: text.replace('  pull_request_target:', '  pull_request:'),
    'duplicate_permissions': lambda text: text + 'permissions: write-all\n',
    'write_all_permissions': lambda text: text.replace('permissions:\n  contents: read\n  pull-requests: write', 'permissions: write-all'),
    'read_only_comments': lambda text: text.replace('pull-requests: write', 'pull-requests: read'),
    'comments_disabled': lambda text: text.replace("post-comment: 'true'", "post-comment: 'false'"),
    'duplicate_payee': lambda text: text + "          payee: 'someone-else'\n",
    'yaml_anchor': lambda text: text.replace('permissions:', 'permissions: &privileges'),
    'yaml_alias': lambda text: text.replace('  contents: read', '  contents: *privileges'),
    'multiline_scalar': lambda text: text.replace('name: Valun PR Gate', 'name: |\n  Valun PR Gate'),
    'unknown_action_input': lambda text: text + '          source-directory: attacker\n',
    'untrusted_token_expression': lambda text: text + '          github-token: ${{ github.event.pull_request.body }}\n',
    'untrusted_server_expression': lambda text: text + '          server: ${{ github.event.pull_request.body }}\n',
    'untrusted_version_expression': lambda text: text + '          valun-version: ${{ github.event.pull_request.body }}\n',
    'invalid_trigger_value': lambda text: text.replace('  pull_request_target:\n    types: [opened, edited, synchronize, reopened]', '  pull_request_target: disabled'),
}.items():
    setattr(DoctorTests, 'test_workflow_rejects_' + _name, _unsafe_workflow_test(_transform))


def _bad_snapshot_test(name, value):
    def test(self):
        opts = options()
        opts[name] = value
        self.assert_grade(opts, 'misconfigured')
    return test


for _name, _field, _value in (
    ('bills_string', 'bills', 'not a list'), ('bills_bad_envelope', 'bills', {'bills': {}}),
    ('counters_number', 'counters', 5), ('counters_bad_envelope', 'counters', {'counters': 'x'}),
    ('presentments_bad_envelope', 'presentments', {'presentments': 1}),
    ('files_list', 'files', []), ('file_non_text', 'files', {WORKFLOW: 1}),
):
    setattr(DoctorTests, 'test_malformed_' + _name, _bad_snapshot_test(_field, _value))


def _sanitizer_test(raw, expected):
    def test(self):
        self.assertEqual(doctor.clean_text(raw), expected)
    return test


for _name, _raw, _expected in (
    ('ansi_csi', '\x1b[31mred\x1b[0m', 'red'),
    ('ansi_osc_bel', 'a\x1b]0;hidden\x07b', 'ab'),
    ('ansi_osc_st', 'a\x1b]0;hidden\x1b\\b', 'ab'),
    ('c1_csi', '\x9b31mred\x9b0m', 'red'),
    ('c1_control', 'a\x85b\x9fc', 'ab'),
    ('bidi_override', 'a\u202eb\u202cc', 'abc'),
    ('bidi_isolate', 'a\u2066b\u2069c', 'abc'),
    ('direction_marks', 'a\u061cb\u200ec\u200fd', 'abcd'),
):
    setattr(DoctorTests, 'test_clean_text_' + _name, _sanitizer_test(_raw, _expected))


if __name__ == '__main__':
    if sys.argv[1:] == ['--doctor-json']:
        print(doctor.report_json(doctor.doctor_repository(**json.load(sys.stdin))))
    elif sys.argv[1:] == ['--js-suite']:
        test_file = str(ROOT / 'js' / 'test' / 'gh-doctor.test.js')
        inputs = subprocess.run(['node', test_file, '--parity-inputs'], cwd=ROOT,
                                capture_output=True, text=True, check=True, timeout=40)
        oracles = {doctor.report_json(opts): doctor.report_json(doctor.doctor_repository(**opts))
                   for opts in json.loads(inputs.stdout)}
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1',
                   VALUN_DOCTOR_PY_ORACLES=json.dumps(oracles, ensure_ascii=True, separators=(',', ':')))
        raise SystemExit(subprocess.run(['node', test_file], cwd=ROOT, env=env, timeout=120).returncode)
    else:
        unittest.main()
