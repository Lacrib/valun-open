"""Offline scout safety, scoring, CLI, and cross-runtime canonical-byte tests.

--scout-json accepts options plus a synthetic ``tree`` on stdin. --report-json
serializes an arbitrary JSON value. Both bridges emit only canonical JSON + LF.
--js-suite supplies freshly computed Python oracles on hosts where Node cannot
spawn Python, while retaining every cross-runtime comparison in the JS suite.
All temporary repositories live in the operating system temporary directory.
"""
import sys
sys.dont_write_bytecode = True

import contextlib
import copy
from email.message import Message
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
from uuid import uuid4

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
from valun import gh_scout as scout

REPO = 'owner/project'
PROTOCOL = 'valun-gh-scout/1'
MAX_BYTES = 2 * 1024 * 1024
WORKFLOW = '.github/workflows/valun-pr-gate.yml'
FULL_PATHS = ['python/parser.py', 'js/codec.js', 'spec/vectors/golden.json',
              '.github/workflows/test.yml']
SIGNALS = {'has_python', 'has_javascript', 'has_rust', 'has_go', 'dual_runtime',
           'has_parsers_or_codecs', 'has_test_vectors', 'has_github_workflows',
           'has_valun_pr_gate'}


def tree(paths=()):
    return {'tree': [{'path': path, 'type': 'blob', 'mode': '100644'} for path in paths],
            'truncated': False}


def remote(paths=(), **options):
    options.setdefault('repo', REPO)
    options.setdefault('fetch_json', lambda url: tree(paths))
    return scout.scout_repository(**options)


def bridge_report(options):
    options = dict(options)
    snapshot = options.pop('tree', tree())
    options['fetch_json'] = lambda url: snapshot
    try:
        return scout.scout_repository(**options)
    except ValueError as error:
        return {'protocol': PROTOCOL, 'error': error.code}


class Response:
    def __init__(self, body=None, *, status=200, url=None, headers=None):
        self.body = io.BytesIO(json.dumps(tree()).encode() if body is None else body)
        self.status = status
        self.url = url or f'https://api.github.com/repos/{REPO}/git/trees/HEAD?recursive=1'
        self.headers = Message()
        for name, value in (headers or {}).items():
            self.headers[name] = value
        self.read_sizes = []

    def geturl(self):
        return self.url

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self.body.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.body.close()


class ScoutTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.gettempdir()) / ('valun-scout-' + uuid4().hex)
        self.directory.mkdir(mode=0o777)
        self.addCleanup(self.cleanup_directory)

    def cleanup_directory(self):
        target = self.directory.resolve()
        self.assertEqual(target.parent, Path(tempfile.gettempdir()).resolve())
        self.assertTrue(target.name.startswith('valun-scout-'))
        shutil.rmtree(target)

    def files(self, paths, contents=b'not executable repository content\xff'):
        for path in paths:
            target = self.directory / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(contents)

    def assert_error(self, code, **options):
        with self.assertRaises(ValueError) as caught:
            scout.scout_repository(**options)
        self.assertEqual(caught.exception.code, code)

    def test_empty_local_repository_has_fixed_schema(self):
        report = scout.scout_repository(dir=str(self.directory))
        self.assertEqual(set(report), {'protocol', 'repo', 'files_scanned', 'signals',
                                      'fit_score', 'tier', 'recommended_bounties', 'scout_referral'})
        self.assertEqual(report['protocol'], PROTOCOL)
        self.assertIsNone(report['repo'])
        self.assertEqual(report['files_scanned'], 0)
        self.assertEqual(set(report['signals']), SIGNALS)
        self.assertTrue(all(value is False for value in report['signals'].values()))
        self.assertEqual((report['fit_score'], report['tier']), (10, 'starter'))

    def test_local_dual_runtime_parser_vectors_workflows_score_one_hundred(self):
        self.files(FULL_PATHS)
        report = scout.scout_repository(dir=str(self.directory))
        self.assertEqual(report['files_scanned'], 4)
        self.assertEqual((report['fit_score'], report['tier']), (100, 'prime'))
        for key in ('has_python', 'has_javascript', 'dual_runtime', 'has_parsers_or_codecs',
                    'has_test_vectors', 'has_github_workflows'):
            self.assertIs(report['signals'][key], True, key)

    def test_parser_only_repository_is_good(self):
        self.files(['src/parser.py'])
        report = scout.scout_repository(dir=str(self.directory))
        self.assertEqual((report['fit_score'], report['tier']), (35, 'good'))
        self.assertFalse(report['signals']['dual_runtime'])

    def test_all_ecosystem_extensions_and_manifests_are_recognized(self):
        for path, key in [('a.py', 'has_python'), ('src/pyproject.toml', 'has_python'),
                          ('a.js', 'has_javascript'), ('a.mjs', 'has_javascript'),
                          ('a.ts', 'has_javascript'), ('src/package.json', 'has_javascript'),
                          ('a.rs', 'has_rust'), ('src/Cargo.toml', 'has_rust'),
                          ('a.go', 'has_go'), ('src/go.mod', 'has_go')]:
            with self.subTest(path=path):
                self.assertTrue(remote([path])['signals'][key])

    def test_ecosystem_detection_is_case_sensitive(self):
        report = remote(['a.PY', 'a.JS', 'a.MJS', 'a.TS', 'a.RS', 'a.GO',
                         'PYPROJECT.TOML', 'PACKAGE.JSON', 'cargo.toml', 'GO.MOD'])
        for key in ('has_python', 'has_javascript', 'has_rust', 'has_go', 'dual_runtime'):
            self.assertFalse(report['signals'][key], key)

    def test_any_two_ecosystems_are_dual_runtime(self):
        self.assertTrue(remote(['src/lib.rs', 'src/main.go'])['signals']['dual_runtime'])

    def test_python_and_js_regular_subtrees_are_dual_runtime(self):
        report = remote(['python/README.md', 'js/README.md'])
        self.assertTrue(report['signals']['dual_runtime'])
        self.assertFalse(report['signals']['has_python'])
        self.assertFalse(report['signals']['has_javascript'])
        self.assertFalse(remote(['python', 'js'])['signals']['dual_runtime'])

    def test_parser_and_vector_keywords_ignore_case(self):
        for word in ('parse', 'codec', 'serial', 'canonical', 'schema', 'yaml', 'json', 'xml',
                     'sarif', 'diff', 'patch', 'wire', 'token', 'jwt', 'crypto', 'sign', 'verify'):
            with self.subTest(word=word):
                self.assertTrue(remote([f'src/{word.upper()}.txt'])['signals']['has_parsers_or_codecs'])
        for word in ('vectors', 'fixtures', 'golden', 'corpus', 'fuzz'):
            with self.subTest(word=word):
                self.assertTrue(remote([f'tests/{word.upper()}/sample.txt'])['signals']['has_test_vectors'])

    def test_workflow_prefix_and_gate_are_exact(self):
        self.assertTrue(remote(['.github/workflows/README'])['signals']['has_github_workflows'])
        for path in ('.GITHUB/workflows/test.yml', '.github/workflows', 'x/.github/workflows/test.yml'):
            with self.subTest(path=path):
                self.assertFalse(remote([path])['signals']['has_github_workflows'])
        self.assertTrue(remote([WORKFLOW])['signals']['has_valun_pr_gate'])
        self.assertFalse(remote([WORKFLOW.replace('.yml', '.yaml')])['signals']['has_valun_pr_gate'])
        self.assertEqual(remote(FULL_PATHS + [WORKFLOW])['fit_score'], 90)

    def test_scoring_tier_boundaries(self):
        for paths, score, tier in [([], 10, 'starter'), (['fixtures/a.txt'], 25, 'starter'),
                                   (['fixtures/a.txt', WORKFLOW], 30, 'good'),
                                   (['a.py', 'a.js'], 45, 'good'),
                                   (['a.py', 'a.js', 'fixtures/a.txt'], 60, 'prime')]:
            with self.subTest(score=score):
                report = remote(paths)
                self.assertEqual((report['fit_score'], report['tier']), (score, tier))

    def test_ignored_directories_do_not_contribute_files_or_signals(self):
        ignored = ('.git', 'node_modules', '__pycache__', '.venv', 'dist', 'build', 'target')
        self.files([f'{name}/parser.py' for name in ignored] + ['nested/node_modules/codec.js', 'README.md'])
        report = scout.scout_repository(dir=str(self.directory))
        self.assertEqual(report['files_scanned'], 1)
        self.assertEqual(report['fit_score'], 10)
        self.assertEqual(remote([f'{name}/parser.py' for name in ignored] + ['README.md'])['files_scanned'], 1)

    def test_directories_are_not_counted_or_treated_as_source_files(self):
        (self.directory / 'parser.py').mkdir()
        (self.directory / 'js').mkdir()
        (self.directory / 'python').mkdir()
        report = scout.scout_repository(dir=str(self.directory))
        self.assertEqual(report['files_scanned'], 0)
        self.assertEqual(report['fit_score'], 10)

    def test_local_scan_never_opens_or_executes_repository_code(self):
        self.files(['setup.py', 'package.json', 'run.js'], b'raise RuntimeError("must not run")\xff')
        with mock.patch('builtins.open', side_effect=AssertionError('repository contents must not be opened')), \
                mock.patch('subprocess.run', side_effect=AssertionError('repository commands must not run')):
            report = scout.scout_repository(dir=str(self.directory))
        self.assertEqual(report['files_scanned'], 3)

    def test_directory_wins_over_remote_and_repo_is_normalized(self):
        self.files(['main.py'])
        fetch = mock.Mock(side_effect=AssertionError('local source must not fetch'))
        report = scout.scout_repository(dir=str(self.directory), repo='Owner/Project', fetch_json=fetch)
        self.assertEqual(report['repo'], REPO)
        self.assertEqual(report['files_scanned'], 1)
        fetch.assert_not_called()

    def test_root_ancestor_scanned_and_ignored_symlinks_are_rejected_with_lstat(self):
        real_lstat = os.lstat
        self.files(['linked.py'])
        (self.directory / 'node_modules').mkdir()
        for target in (self.directory, self.directory.parent, self.directory / 'linked.py',
                       self.directory / 'node_modules'):
            def lstat(path, *args, **kwargs):
                if os.path.normcase(os.path.abspath(path)) == os.path.normcase(str(target)):
                    return mock.Mock(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
                return real_lstat(path, *args, **kwargs)

            with self.subTest(target=target), mock.patch.object(os, 'lstat', side_effect=lstat):
                self.assert_error('unsafe_path', dir=str(self.directory))

    def test_macos_bsd_system_root_aliases_are_accepted_only_as_strict_ancestors(self):
        dir_info = mock.Mock(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0)
        lnk_info = mock.Mock(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
        with mock.patch.object(scout.sys, 'platform', 'darwin'), \
                mock.patch.object(scout.os, 'lstat', side_effect=lambda p: lnk_info if p == '/var' else dir_info), \
                mock.patch.object(scout.os.path, 'realpath', side_effect=lambda p: '/private/var' if p == '/var' else p), \
                mock.patch.object(scout.os.path, 'dirname', side_effect=lambda p: '/' if p == '/var' else ('/var' if p == '/var/folders' else '/')):
            scout._directory('/var/folders')
            with self.assertRaises(ValueError) as caught:
                scout._directory('/var')
            self.assertEqual(caught.exception.code, 'unsafe_path')

    def test_local_symlink_file_is_rejected_when_supported(self):
        self.files(['target.txt'])
        try:
            (self.directory / 'link.py').symlink_to(self.directory / 'target.txt')
        except (OSError, NotImplementedError) as error:
            self.skipTest(f'host cannot create file symlinks: {error}')
        self.assert_error('unsafe_path', dir=str(self.directory))

    def test_regular_file_limit_is_exact(self):
        paths = [f'file-{number}.txt' for number in range(2000)]
        self.assertEqual(remote(paths)['files_scanned'], 2000)
        self.assert_error('too_many_files', repo=REPO, fetch_json=lambda url: tree(paths + ['overflow.txt']))

    def test_local_file_limit_refuses_partial_report(self):
        self.files([f'file-{number}.txt' for number in range(2001)])
        self.assert_error('too_many_files', dir=str(self.directory))

    def test_remote_uses_public_head_tree_once_without_authentication(self):
        response, requests = Response(), []

        def opener(request, **kwargs):
            requests.append(request)
            self.assertGreater(kwargs.get('timeout', 0), 0)
            return response

        report = scout.scout_repository(repo='Owner/Project', opener=SimpleNamespace(open=opener))
        self.assertEqual(report['repo'], REPO)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].full_url, f'https://api.github.com/repos/{REPO}/git/trees/HEAD?recursive=1')
        self.assertEqual(requests[0].get_method(), 'GET')
        self.assertIsNone(requests[0].data)
        self.assertIsNone(requests[0].get_header('Authorization'))
        self.assertTrue(response.read_sizes)
        self.assertTrue(all(0 < size <= MAX_BYTES + 1 for size in response.read_sizes))

    def test_remote_redirects_and_http_errors_are_refused(self):
        for response in (Response(status=302), Response(status=503),
                         Response(url='https://example.org/redirected')):
            with self.subTest(status=response.status, url=response.url):
                self.assert_error('read_failed', repo=REPO, opener=SimpleNamespace(open=lambda *a, **kw: response))

    def test_remote_network_error_is_sanitized(self):
        opener = SimpleNamespace(open=mock.Mock(side_effect=OSError('SECRET_TOKEN=never-print-this')))
        with self.assertRaises(ValueError) as caught:
            scout.scout_repository(repo=REPO, opener=opener)
        self.assertEqual(caught.exception.code, 'read_failed')
        self.assertNotIn('never-print-this', str(caught.exception))

    def test_declared_oversize_is_rejected_without_reading(self):
        for length in (str(MAX_BYTES + 1), '9' * 5000):
            with self.subTest(header_digits=len(length)):
                response = Response(headers={'Content-Length': length})
                self.assert_error('too_large', repo=REPO, opener=SimpleNamespace(open=lambda *a, **kw: response))
                self.assertEqual(response.read_sizes, [])

    def test_large_ignored_numeric_metadata_and_zero_padded_length_are_accepted(self):
        body = b'{"tree":[],"truncated":false,"ignored":' + b'9' * 5000 + b'}'
        response = Response(body, headers={'Content-Length': '0' * 5000 + str(len(body))})
        report = scout.scout_repository(repo=REPO, opener=SimpleNamespace(open=lambda *a, **kw: response))
        self.assertEqual(report['files_scanned'], 0)

    def test_http_byte_limit_accepts_exact_boundary_and_rejects_one_more(self):
        raw = json.dumps(tree()).encode()
        for size, error in ((MAX_BYTES, None), (MAX_BYTES + 1, 'too_large')):
            response = Response(raw + b' ' * (size - len(raw)))
            with self.subTest(size=size):
                if error:
                    self.assert_error(error, repo=REPO, opener=SimpleNamespace(open=lambda *a, **kw: response))
                else:
                    self.assertEqual(scout.scout_repository(repo=REPO, opener=SimpleNamespace(open=lambda *a, **kw: response))['files_scanned'], 0)

    def test_malformed_json_utf8_and_bom_are_rejected(self):
        for body in (b'{', b'\xff', b'\xef\xbb\xbf' + json.dumps(tree()).encode()):
            with self.subTest(body=body[:10]):
                self.assert_error('bad_json', repo=REPO, opener=SimpleNamespace(open=lambda *a, **kw: Response(body)))

    def test_malformed_tree_envelopes_and_rows_fail_closed(self):
        invalid = [None, [], {}, {'tree': {}}, {'tree': [], 'truncated': 'false'},
                   {'tree': [None], 'truncated': False},
                   {'tree': [{'path': 'a.py', 'type': 'blob'}], 'truncated': False},
                   {'tree': [{'path': 3, 'type': 'blob', 'mode': '100644'}], 'truncated': False}]
        for snapshot in invalid:
            with self.subTest(snapshot=snapshot):
                self.assert_error('bad_tree', repo=REPO, fetch_json=lambda url: snapshot)

    def test_truncated_tree_never_produces_partial_score(self):
        snapshot = dict(tree(FULL_PATHS), truncated=True)
        self.assert_error('incomplete', repo=REPO, fetch_json=lambda url: snapshot)

    def test_tree_directories_and_submodules_do_not_count(self):
        snapshot = tree(['src/main.py'])
        snapshot['tree'] += [{'path': 'codec.js', 'type': 'tree', 'mode': '040000'},
                             {'path': 'vendor/rust', 'type': 'commit', 'mode': '160000'}]
        report = remote(fetch_json=lambda url: snapshot)
        self.assertEqual(report['files_scanned'], 1)
        self.assertFalse(report['signals']['has_javascript'])

    def test_remote_symlinks_including_ignored_names_are_refused(self):
        for path in ('link.py', 'node_modules/link.py'):
            snapshot = {'tree': [{'path': path, 'type': 'blob', 'mode': '120000'}], 'truncated': False}
            with self.subTest(path=path):
                self.assert_error('unsafe_path', repo=REPO, fetch_json=lambda url: snapshot)

    def test_unsafe_remote_paths_are_refused(self):
        for path in ('', '/root.py', './main.py', '../main.py', 'a/../b.py', 'a//b.py', 'a/',
                     'a\\b.py', 'nul\x00.py', 'line\n.py', 'bidi\u202e.py', 'bad\ud800.py'):
            with self.subTest(path=repr(path)):
                self.assert_error('unsafe_path', repo=REPO, fetch_json=lambda url: tree([path]))

    def test_remote_entry_limit_includes_directories(self):
        snapshot = {'tree': [{'path': f'directory-{i}', 'type': 'tree', 'mode': '040000'}
                             for i in range(20001)], 'truncated': False}
        self.assert_error('too_large', repo=REPO, fetch_json=lambda url: snapshot)
        snapshot['tree'].pop()
        self.assertEqual(remote(fetch_json=lambda url: snapshot)['files_scanned'], 0)

    def test_malformed_arguments_are_rejected_before_transport(self):
        cases = [{}, {'repo': ''}, {'repo': 3}, {'repo': '../project'}, {'repo': 'a/b/c'},
                 {'repo': 'owner/repo\n'}, {'repo': 'https://github.com/a/b'},
                 {'dir': []}, {'dir': ''}, {'dir': 'bad\x00path'},
                 {'repo': REPO, 'scout_handle': ''}, {'repo': REPO, 'scout_handle': 'BadHandle'},
                 {'repo': REPO, 'scout_handle': 'ab'}, {'repo': REPO, 'scout_handle': 'a' * 25},
                 {'repo': REPO, 'scout_handle': 'abc&ref=evil'},
                 {'repo': REPO, 'scout_handle': 'abc\u202e'}]
        if os.name == 'nt':
            cases += [{'dir': value} for value in ('bad<path', 'bad>path', 'bad"path', 'bad|path',
                                                   'bad?path', 'bad*path', 'bad:stream', 'directory.',
                                                   'directory ', 'C:relative')]
        for options in cases:
            with self.subTest(options=options):
                fetch = mock.Mock(side_effect=AssertionError('invalid args must not fetch'))
                with mock.patch.object(os, 'lstat', side_effect=AssertionError('invalid args must not inspect files')):
                    self.assert_error('bad_arguments', fetch_json=fetch, **options)
                fetch.assert_not_called()

    def test_invalid_repo_is_not_hidden_by_local_source(self):
        self.assert_error('bad_arguments', dir=str(self.directory), repo='../project')

    def test_base_url_validation_happens_before_transport(self):
        for base in ('http://example.org', 'file:///tmp', 'https://user:secret@example.org',
                     'https://example.org/path', 'https://example.org?q=1', 'https://example.org#x',
                     'https://example.org\\evil', 'https://example.org:0', 'https://example.org:65536',
                     'https://example.org\n', '', None):
            with self.subTest(base=base):
                self.assert_error('bad_arguments', repo=REPO, base_url=base,
                                  fetch_json=mock.Mock(side_effect=AssertionError('must not fetch')))

    def test_referral_links_preserve_repo_slash_and_use_requested_base(self):
        for base in ('https://example.org/', 'http://localhost:8080/', 'http://127.0.0.1:1/'):
            with self.subTest(base=base):
                report = remote(scout_handle='scout-one', base_url=base)
                base = base[:-1]
                audit = f'{base}/audit?pr={REPO}#PR_NUMBER&ref=scout-one'
                self.assertEqual(report['scout_referral'], {
                    'scout_handle': 'scout-one',
                    'scan_url': f'{base}/scan?repo={REPO}&ref=scout-one',
                    'launch_url': f'{base}/launch?ref=scout-one',
                    'audit_url_template': audit,
                    'pr_badge_markdown_template': f'[![Valun PR Gate]({base}/badge/pr/{REPO}/PR_NUMBER.svg)]({audit})'})

    def test_local_referral_without_repo_uses_placeholders_and_omits_null_ref(self):
        referral = scout.scout_repository(dir=str(self.directory))['scout_referral']
        self.assertIsNone(referral['scout_handle'])
        self.assertEqual(referral['scan_url'], 'https://gitbills.com/scan')
        self.assertEqual(referral['launch_url'], 'https://gitbills.com/launch')
        self.assertEqual(referral['audit_url_template'], 'https://gitbills.com/audit?pr=OWNER/REPO#PR_NUMBER')
        self.assertIn('/badge/pr/OWNER/REPO/PR_NUMBER.svg', referral['pr_badge_markdown_template'])

    def test_bounty_priority_fixed_shape_and_fallback(self):
        report = remote(FULL_PATHS)
        self.assertEqual([row['id'] for row in report['recommended_bounties']],
                         ['diff-parity-fuzz', 'parser-boundary-corpus', 'fork-safe-pr-gate'])
        self.assertEqual([row['recommended_credits'] for row in report['recommended_bounties']], [10, 5, 2])
        for row in report['recommended_bounties']:
            self.assertEqual(set(row), {'id', 'kind', 'recommended_credits', 'title', 'deliverable', 'verify_hint'})
            for field in ('title', 'deliverable', 'verify_hint'):
                self.assertIsInstance(row[field], str)
                self.assertTrue(row[field])
        self.assertEqual([row['id'] for row in remote([WORKFLOW])['recommended_bounties']],
                         ['regression-test-sprint', 'verification-quickstart', 'boundary-input-audit'])

    def test_repeated_reports_are_deterministic_and_snapshot_not_mutated(self):
        snapshot = tree(FULL_PATHS)
        before = copy.deepcopy(snapshot)
        first = remote(fetch_json=lambda url: snapshot)
        second = remote(fetch_json=lambda url: snapshot)
        self.assertEqual(scout.report_json(first), scout.report_json(second))
        self.assertEqual(snapshot, before)

    def test_canonical_serialization_and_sanitization(self):
        self.assertEqual(scout.report_json({'z': '\u00e9\U0001f600', 'a': [{'b': True, 'a': None}]}),
                         '{"a":[{"a":null,"b":true}],"z":"\\u00e9\\ud83d\\ude00"}')
        self.assertEqual(scout.clean_text('\x1b[31mred\x1b[0m\x85\u202e\n'), 'red')
        self.assertEqual(scout.clean_text('a\x1b]0;hidden\x07b'), 'ab')

    def test_cli_success_emits_only_canonical_json(self):
        self.files(['main.py'])
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = scout.main(['--dir', str(self.directory), '--repo', 'Owner/Project',
                                 '--ref', 'scout-one', '--base-url', 'https://example.org/'])
        self.assertEqual(status, 0)
        self.assertEqual(stderr.getvalue(), '')
        report = json.loads(stdout.getvalue())
        self.assertEqual(stdout.getvalue(), scout.report_json(report) + '\n')
        self.assertEqual(report['repo'], REPO)

    def test_cli_bad_arguments_and_operational_errors_have_stable_json(self):
        for args, error, code in [([], 'bad_arguments', 2), (['--repo', '../bad'], 'bad_arguments', 2)]:
            with self.subTest(args=args):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    status = scout.main(args)
                self.assertEqual(status, code)
                self.assertEqual(stdout.getvalue(), scout.report_json({'protocol': PROTOCOL, 'error': error}) + '\n')
                self.assertEqual(stderr.getvalue(), '')
        failure = ValueError('read_failed')
        failure.code = 'read_failed'
        with mock.patch.object(scout, 'scout_repository', side_effect=failure):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = scout.main(['--repo', REPO])
        self.assertEqual(status, 1)
        self.assertEqual(stdout.getvalue(), scout.report_json({'protocol': PROTOCOL, 'error': 'read_failed'}) + '\n')

    def test_cli_unknown_duplicate_missing_flags_and_help(self):
        for args in (['--unknown'], ['--dir'], ['--repo', REPO, '--repo', REPO], ['--ref', '--repo', REPO]):
            with self.subTest(args=args):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    status = scout.main(args)
                self.assertEqual(status, 2)
                self.assertEqual(stdout.getvalue(), '')
                self.assertIn('invalid arguments', stderr.getvalue().lower())
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(scout.main(['--help']), 0)
        self.assertIn('--dir', stdout.getvalue())

    def test_cross_runtime_report_bytes_for_remote_local_and_errors(self):
        self.files(FULL_PATHS)
        cases = [{'repo': REPO, 'tree': tree()},
                 {'repo': 'Owner/Project', 'tree': tree(FULL_PATHS), 'scout_handle': 'scout-one'},
                 {'repo': REPO, 'tree': tree(FULL_PATHS + [WORKFLOW]), 'base_url': 'http://localhost:8080/'},
                 {'repo': REPO, 'tree': tree(['python/README.md', 'js/README.md'])},
                 {'dir': str(self.directory), 'scout_handle': 'scout-one'},
                 {'repo': '../bad', 'tree': tree()},
                 {'repo': REPO, 'tree': tree(['../unsafe.py'])}]
        for options in cases:
            with self.subTest(options=options):
                child = subprocess.run(['node', str(ROOT / 'js/test/gh-scout.test.js'), '--scout-json'],
                                       input=json.dumps(options, ensure_ascii=True).encode(), capture_output=True,
                                       cwd=ROOT, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), timeout=30)
                self.assertEqual(child.returncode, 0, child.stderr.decode(errors='replace'))
                self.assertEqual(child.stdout, (scout.report_json(bridge_report(options)) + '\n').encode('ascii'))

    def test_cross_runtime_arbitrary_serialization_bytes(self):
        value = {'z': '\u00e9\U0001f600\n\t', 'a': [{'z': False, 'a': None}], 'slash': '/'}
        child = subprocess.run(['node', str(ROOT / 'js/test/gh-scout.test.js'), '--report-json'],
                               input=json.dumps(value, ensure_ascii=True).encode(), capture_output=True,
                               cwd=ROOT, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr.decode(errors='replace'))
        self.assertEqual(child.stdout, (scout.report_json(value) + '\n').encode('ascii'))


if __name__ == '__main__':
    if sys.argv[1:] == ['--scout-json']:
        sys.stdout.buffer.write((scout.report_json(bridge_report(json.load(sys.stdin))) + '\n').encode('ascii'))
    elif sys.argv[1:] == ['--report-json']:
        sys.stdout.buffer.write((scout.report_json(json.load(sys.stdin)) + '\n').encode('ascii'))
    elif sys.argv[1:] == ['--js-suite']:
        test_file = str(ROOT / 'js/test/gh-scout.test.js')
        inputs = subprocess.run(['node', test_file, '--parity-inputs'], cwd=ROOT,
                                capture_output=True, text=True, check=True, timeout=30)
        cases = json.loads(inputs.stdout)
        reports = {scout.report_json(options): scout.report_json(bridge_report(options)) + '\n'
                   for options in cases['reports']}
        serialized = {scout.report_json(value): scout.report_json(value) + '\n'
                      for value in cases['serialization']}
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1',
                   NODE_OPTIONS=' '.join(filter(None, (os.environ.get('NODE_OPTIONS'), '--test-isolation=none'))),
                   VALUN_SCOUT_PY_ORACLES=json.dumps(reports, ensure_ascii=True, separators=(',', ':')),
                   VALUN_SCOUT_REPORT_ORACLES=json.dumps(serialized, ensure_ascii=True, separators=(',', ':')))
        raise SystemExit(subprocess.run(['node', '--test', 'js/test/gh-scout.test.js'], cwd=ROOT,
                                       env=env, timeout=120).returncode)
    else:
        unittest.main()
