"""Open-bounty discovery: real signatures, cold CLI aliases, bounded public reads and redirect refusal."""
import contextlib
import http.server
import io
import json
import os
import sys
import threading
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
from valun import basis as vb
from valun import cli
from valun import client as vc
from valun import gh as vgh
from valun import presentment as vpr

SECRET = (123456789).to_bytes(32, 'big')
PUBKEY = vb.public_key(SECRET).hex()
REPO = 'acme/widget'
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def signed_bill(number, amount=5_000_000, created='2026-12-01T00:00:00.000Z', repo=REPO,
                network=vc.TESTNET, state='open', who_runs='other'):
    body = vpr.build_bill('vp_123456789abc', PUBKEY, repo, number, amount, 'Fix the parser',
                          'A merged pull request with regression coverage', 'One code review, at par',
                          verify_hint='Run the parser tests', bill_id=f'vb_{number:016x}', now=NOW, network=network)
    body['created_at'] = created
    signature = vb.sign(vpr.bill_post_statement(vpr.body_hash(body)).encode(), SECRET).hex()
    return dict(body, signature=signature, state=state, issuer_handle='alice', who_runs=who_runs)


class FakeClient:
    def __init__(self, response):
        self.response, self.calls = response, []

    def get_open_bounties(self, server, repo=None, include_operator=True):
        self.calls.append((server, repo, include_operator))
        return self.response


class Response:
    def __init__(self, raw, url=None, status=200):
        self.raw, self.url, self.status, self.read_sizes = raw, url, status, []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size):
        self.read_sizes.append(size)
        return self.raw[:size]

    def geturl(self):
        return self.url


class Opener:
    def __init__(self, response):
        self.response, self.calls = response, []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if isinstance(self.response, Exception):
            raise self.response
        if self.response.url is None:
            self.response.url = request.full_url
        return self.response


class HuntTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.low = signed_bill(1, amount=2_000_000)
        cls.older = signed_bill(2, created='2026-12-01T00:00:00Z')
        cls.newer = signed_bill(3, created='2026-12-01T00:00:00.1Z')
        cls.tied = signed_bill(4, created='2026-12-01T00:00:00.100000Z')
        cls.operator = signed_bill(5, amount=9_000_000, who_runs='operator')
        cls.team = signed_bill(6, amount=8_000_000, who_runs='team')
        cls.other_repo = signed_bill(7, repo='other/project')
        cls.pilot = signed_bill(8, network=vc.NETWORK)

    def hunt(self, rows, **kwargs):
        response = {'network': vc.TESTNET, 'bills': rows}
        return vgh.hunt_open_bounties(github_client=FakeClient(response), **kwargs)

    def test_real_signatures_ranking_parsed_time_and_limit(self):
        rows = [self.older, self.tied, self.newer, self.low, self.team, self.operator]
        result = self.hunt(rows, limit=5)
        self.assertEqual(result['protocol'], 'valun-gh-hunt/1')
        self.assertEqual(result['total_verified'], 6)
        self.assertEqual(result['invalid_skipped'], 0)
        self.assertEqual([x['issue_number'] for x in result['items']], [5, 6, 3, 4, 2])
        self.assertEqual(result['min_amount'], 0)
        self.assertTrue(result['include_operator'])

    def test_filters_are_local_and_total_is_before_filters(self):
        result = self.hunt([self.low, self.older, self.newer, self.team, self.operator, self.other_repo],
                           min_credits='2.000001', repo='ACME/Widget', include_operator=False, limit=1)
        self.assertEqual(result['total_verified'], 6)
        self.assertEqual(result['min_amount'], 2_000_001)
        self.assertEqual([x['issue_number'] for x in result['items']], [3])
        self.assertEqual(result['repo'], 'ACME/Widget')

    def test_invalid_signature_schema_and_network_never_surface(self):
        tampered = dict(self.older, title='Tampered')
        hostile = dict(self.older, repo='../../evil', github_url='https://evil.test', signature='00')
        closed = dict(self.newer, state='awarded')
        closed_invalid = dict(self.newer, state='withdrawn', signature='nope')
        rows = [self.low, tampered, hostile, closed, closed_invalid, self.pilot, None, 3, {}, []]
        with mock.patch.object(vpr, 'verify_bill', wraps=vpr.verify_bill) as verifier:
            result = self.hunt(rows)
        self.assertEqual(verifier.call_count, len(rows))
        self.assertTrue(all(call.args[1:] == (None, vc.TESTNET) for call in verifier.call_args_list))
        self.assertEqual((result['total_verified'], result['invalid_skipped']), (1, 8))
        self.assertEqual([x['issue_number'] for x in result['items']], [1])

    def test_network_explicit_response_or_null(self):
        for response, expected, network, total in [
                ({'network': vc.TESTNET, 'bills': [self.low, self.pilot]}, None, vc.TESTNET, 1),
                ({'network': vc.TESTNET, 'bills': [self.low, self.pilot]}, vc.NETWORK, vc.NETWORK, 1),
                ({'network': 'unknown', 'bills': [self.low, self.pilot]}, None, None, 2),
                ({'network': [], 'bills': [self.low]}, None, None, 1),
                ([self.low], None, None, 1)]:
            with self.subTest(network=network, response=response):
                result = vgh.hunt_open_bounties(expected_network=expected, github_client=FakeClient(response))
                self.assertEqual((result['network'], result['total_verified']), (network, total))

    def test_nested_body_urls_and_output_schema(self):
        body = {key: self.low[key] for key in vpr.BILL_FIELDS}
        view = {'bill': body, 'signature': self.low['signature'], 'state': 'open',
                'repo': 'evil/repo', 'issue_number': 999, 'id': 'bad', 'github_url': 'https://evil.test',
                'bill_url': 'https://evil.test', 'credits_display': '999999 Credits'}
        result = self.hunt([view], server='HTTPS://EXAMPLE.TEST:443/root///')
        item = result['items'][0]
        self.assertEqual(set(item), {'bill_id', 'repo', 'issue_number', 'amount', 'credits_display', 'title',
                                    'deliverable', 'redeemable_summary', 'verify_hint', 'issuer_id', 'issuer_handle',
                                    'who_runs', 'expires_at', 'github_url', 'bill_url', 'claim_trailer', 'audit_pr_command'})
        self.assertEqual(result['server'], 'https://example.test/root')
        self.assertEqual(item['github_url'], 'https://github.com/acme/widget/issues/1')
        self.assertEqual(item['bill_url'], 'https://example.test/root/bill/vb_0000000000000001')
        self.assertEqual(item['credits_display'], '2 Credits')
        self.assertIsNone(item['issuer_handle'])
        self.assertIsNone(item['who_runs'])
        self.assertEqual(item['audit_pr_command'], 'npx --yes @fitzdoud/valun gh audit-pr acme/widget#PR_NUMBER')
        self.assertEqual(item['claim_trailer'], 'Valun-Claim: YOUR-HANDLE')
        self.assertEqual(result['quickstart'], {
            'join_npx': 'npx --yes @fitzdoud/valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none',
            'join_uvx': 'uvx valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none',
            'claim_trailer': 'Valun-Claim: YOUR-HANDLE'})

    def test_untrusted_metadata_strips_ansi_and_all_c0_c1(self):
        value = '\x1b[31malice\x1b[0m\x1b]title\x1b[31mhidden\x07\x90secret\x1b[32m\x9c'
        value += ''.join(chr(n) for n in range(32)) + ''.join(chr(n) for n in range(127, 160))
        view = dict(self.low, issuer_handle=value, who_runs='\x9b32mother\x9b0m\n')
        result = self.hunt([view])
        self.assertEqual(result['items'][0]['issuer_handle'], 'alice')
        self.assertEqual(result['items'][0]['who_runs'], 'other')

    def test_zero_forms_defaults_and_no_token_resolution(self):
        for minimum in (0, 0.0, '0', '0.0', '0.000000'):
            self.assertEqual(self.hunt([self.low], min_credits=minimum)['min_amount'], 0)
        opener = Opener(Response(b'{"bills":[]}'))
        with mock.patch.dict(os.environ, {'GITHUB_TOKEN': 'bad\ntoken', 'GH_TOKEN': 'also\nbad'}), \
                mock.patch.object(vgh, 'github_opener', return_value=opener):
            report = vgh.hunt_open_bounties()
        self.assertEqual(report['server'], 'https://valun.tech')
        self.assertNotIn('Authorization', dict(opener.calls[0][0].header_items()))

    def test_bad_arguments_are_rejected_before_client_creation_or_fetch(self):
        cases = [{'repo': value} for value in ('', '../repo', 'a/..', 'a/b/c', 'a/b?x', 3)]
        cases += [{'limit': value} for value in (0, 51, -1, 1.5, True, '10', None)]
        cases += [{'min_credits': value} for value in ('-0', '-0.0', -0.0, -1, True, '', '00', '01', '+1', '.5',
                                                      '1.', '1e2', ' 1', '0.0000000', '1000.000001', 0.5,
                                                      float('nan'), float('inf'), None)]
        cases += [{'include_operator': value} for value in (0, 1, 'true', None)]
        cases += [{'expected_network': value} for value in ('', 'unknown', [], 3)]
        cases += [{'server': value} for value in ('', None, 3, 'file:///tmp', 'https:', 'https:///path',
                                                 'https://example.test?', 'https://example.test#',
                                                 'https://a:b@example.test', 'https://@example.test',
                                                 'https://[::1]foo', 'https://[::1]:notaport', 'https://fa\u00df.de',
                                                 'https://example.test\\x', ' https://example.test',
                                                 'https://example.test/\n', 'https://example.test/\x9b',
                                                 'https://example.test:65536', 'https://example.test/' + 'a' * 2048)]
        with mock.patch.object(vgh, 'GitHubClient', side_effect=AssertionError('must not construct')):
            for kwargs in cases:
                with self.subTest(kwargs=kwargs), self.assertRaises(vgh.GitHubError) as caught:
                    vgh.hunt_open_bounties(**kwargs)
                self.assertEqual(caught.exception.code, 'bad_arguments')

    def test_bad_response_shape_fails_closed(self):
        for response in (None, {}, {'bills': {}}, {'bills': 'bad'}, 12):
            with self.subTest(response=response), self.assertRaises(vgh.GitHubError) as caught:
                vgh.hunt_open_bounties(github_client=FakeClient(response))
            self.assertEqual(caught.exception.code, 'bad_response')


class TransportTest(unittest.TestCase):
    def test_public_get_path_encoded_repo_no_token_and_exact_read_bound(self):
        opener = Opener(Response(b'{"bills":[]}'))
        client = vgh.GitHubClient(token='secret', opener=opener)
        result = vgh.hunt_open_bounties(server='http://localhost:8765/prefix/', repo='Acme/Widget',
                                       include_operator=False, github_client=client)
        request, timeout = opener.calls[0]
        self.assertEqual(request.full_url, 'http://localhost:8765/prefix/pilot/v1/bills?state=open&include_operator=0&repo=Acme%2FWidget')
        self.assertEqual(request.get_method(), 'GET')
        self.assertIsNone(request.data)
        self.assertFalse(request.has_header('Authorization'))
        self.assertEqual(opener.response.read_sizes, [2 * 1024 * 1024 + 1])
        self.assertEqual(timeout, 30)
        self.assertEqual(result['items'], [])

    def test_size_limit_bad_json_http_and_network_errors(self):
        cases = [(Response(b'x' * (vgh.HUNT_ANSWER_MAX + 2)), 'response_too_large'),
                 (Response(b'not json'), 'bad_response'), (Response(b'\xff'), 'bad_response'),
                 (Response(b'{"bills":[],"unknown":NaN}'), 'bad_response'),
                 (Response(b'{"bills":[],"unknown":Infinity}'), 'bad_response'),
                 (Response(b'{"bills":[],"unknown":-Infinity}'), 'bad_response'),
                 (Response(b'{}', status=503), 'http_error'),
                 (urllib.error.URLError('offline'), 'network_error')]
        for response, code in cases:
            with self.subTest(code=code), self.assertRaises(vgh.GitHubError) as caught:
                vgh.hunt_open_bounties(github_client=vgh.GitHubClient(env={}, opener=Opener(response)))
            self.assertEqual(caught.exception.code, code)

    def test_redirect_status_and_final_url_rejected_before_body_read(self):
        for response in (Response(b'{}', status=302), Response(b'{}', url='https://elsewhere.test/'),
                         Response(b'{}', url='https://valun.tech/another-path')):
            with self.subTest(url=response.url, status=response.status), self.assertRaises(vgh.GitHubError) as caught:
                vgh.hunt_open_bounties(github_client=vgh.GitHubClient(env={}, opener=Opener(response)))
            self.assertEqual(caught.exception.code, 'redirected')
            self.assertEqual(response.read_sizes, [])

    def test_real_opener_never_follows_any_redirect(self):
        calls = []

        class Handler(http.server.BaseHTTPRequestHandler):
            redirect_status = 302

            def do_GET(self):
                calls.append(self.path)
                self.send_response(self.redirect_status)
                self.send_header('Location', '/redirect-destination')
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = vgh.GitHubClient(env={})
            for status in (301, 302, 303, 307, 308):
                Handler.redirect_status = status
                with self.subTest(status=status), self.assertRaises(vgh.GitHubError) as caught:
                    vgh.hunt_open_bounties(server=f'http://127.0.0.1:{server.server_port}', github_client=client)
                self.assertEqual(caught.exception.code, 'redirected')
                self.assertEqual(caught.exception.status, status)
            self.assertEqual(calls, ['/pilot/v1/bills?state=open&include_operator=1'] * 5)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class CLITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bill = signed_bill(1)

    def run_cli(self, args, response=None, error=None):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors), \
                mock.patch.object(cli, '_store', side_effect=AssertionError('hunt cannot read a profile')), \
                mock.patch.object(vgh.GitHubClient, 'get_open_bounties', return_value=response,
                                  side_effect=error) as fetch:
            try:
                code = cli.main(args)
            except SystemExit as exited:
                code = exited.code
        return code, output.getvalue(), errors.getvalue(), fetch

    def test_both_aliases_are_cold_and_json_reports_equal(self):
        with mock.patch.dict(os.environ, {'VALUN_SERVER': 'https://valun.tech', 'GITHUB_TOKEN': 'bad\ntoken'}):
            top = self.run_cli(['hunt', '--json'], {'network': vc.TESTNET, 'bills': [self.bill]})
            nested = self.run_cli(['gh', 'hunt', '--json'], {'network': vc.TESTNET, 'bills': [self.bill]})
        self.assertEqual(top[:3], nested[:3])
        self.assertEqual(top[0], 0)
        self.assertEqual(json.loads(top[1])['items'][0]['bill_id'], self.bill['bill_id'])

    def test_human_rank_issue_deliverable_and_three_line_quickstart(self):
        code, output, errors, _fetch = self.run_cli(['hunt'], {'bills': [self.bill]})
        self.assertEqual((code, errors), (0, ''))
        self.assertIn('[1] 5 Credits \u00b7 acme/widget#1 (vb_0000000000000001) \u2014 Fix the parser', output)
        self.assertIn('Issue: https://github.com/acme/widget/issues/1', output)
        self.assertIn('Deliverable: A merged pull request with regression coverage', output)
        self.assertEqual(output.splitlines()[-3:], [
            '1. Join once: npx --yes @fitzdoud/valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME" --approvals none',
            '2. Open a PR with Valun-Claim: YOUR-HANDLE',
            '3. Collect payout: valun gh accept-payout DEAL_ID --wait'])

    def test_empty_results_and_server_flags_at_each_level(self):
        for args in (['--server', 'https://custom.test', 'hunt'], ['hunt', '--server', 'https://custom.test'],
                     ['gh', '--server', 'https://custom.test', 'hunt'], ['gh', 'hunt', '--server', 'https://custom.test']):
            with self.subTest(args=args):
                code, output, _errors, fetch = self.run_cli(args, {'bills': []})
                self.assertEqual(code, 0)
                self.assertEqual(output.splitlines()[0], 'No open verified GitBills matched.')
                fetch.assert_called_once_with('https://custom.test', repo=None, include_operator=True)

    def test_cli_options_and_environment_server_do_not_load_profile(self):
        with mock.patch.dict(os.environ, {'VALUN_SERVER': 'https://environment.test'}):
            code, output, _errors, fetch = self.run_cli(
                ['gh', 'hunt', '--repo', 'ACME/widget', '--min-credits', '5.000001', '--limit', '1',
                 '--exclude-operator', '--json'], {'bills': [self.bill]})
        self.assertEqual(code, 0)
        result = json.loads(output)
        self.assertEqual((result['items'], result['min_amount']), ([], 5_000_001))
        fetch.assert_called_once_with('https://environment.test', repo='ACME/widget', include_operator=False)

    def test_invalid_args_exit_two_and_read_failures_exit_one(self):
        for args in (['hunt', '--limit', '0'], ['gh', 'hunt', '--limit', 'abc'], ['hunt', '--limit', '+1'],
                     ['hunt', '--limit', '01'], ['hunt', '--limit', ' 1'], ['hunt', '--limit', '\u0661'],
                     ['hunt', '--min-credits', '-0'],
                     ['hunt', '--repo', 'bad'], ['hunt', '--server', 'https://u:p@example.test'],
                     ['hunt', '--unexpected']):
            with self.subTest(args=args):
                code, _output, _errors, fetch = self.run_cli(args, {'bills': []})
                self.assertEqual(code, 2)
                fetch.assert_not_called()
        code, output, _errors, _fetch = self.run_cli(['hunt', '--json'], error=vgh.GitHubError('network_error', 'offline'))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)['error'], 'network_error')


if __name__ == '__main__':
    unittest.main()
