"""Wave 51 public probe CLI: offline validation, cold requests, bounded reads and no redirects."""
import contextlib
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from valun import cli

PROBE_ID = 'vpq_0123456789abcdef'
PATH = '/pilot/v1/gitbills/probe-request'
TARGET = 'https://api.example.com/openapi.json'
INVARIANTS = 'Reject invalid inputs with a documented error.'
POST = ['--url', TARGET, '--invariants', INVARIANTS]
RECEIPT = {'protocol': 'gitbills-probe/1', 'probe_id': PROBE_ID, 'status': 'requested',
           'target_kind': 'openapi_url', 'target_url': TARGET, 'pack': 'starter_20',
           'credits': 20, 'price_usd_cents': 1000, 'invariants': INVARIANTS,
           'checkout_url': 'https://checkout.example.com/probe', 'triage_summary': None}


class Response:
    def __init__(self, value=None, *, raw=None, status=200, url=None, headers=None, chunk_limit=None):
        self.raw = io.BytesIO(raw if raw is not None else json.dumps(RECEIPT if value is None else value).encode())
        self.status, self.url, self.headers = status, url, headers or {}
        self.chunk_limit, self.sizes = chunk_limit, []

    def read(self, size):
        self.sizes.append(size)
        return self.raw.read(min(size, self.chunk_limit) if self.chunk_limit else size)

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.raw.close()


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


class ProbeTests(unittest.TestCase):
    def run_cli(self, argv, *, response=None, env=None, program='valun', real_http=False):
        opener = Opener(response if response is not None else Response())
        out, err = io.StringIO(), io.StringIO()
        clean_env = {key: value for key, value in os.environ.items()
                     if not key.startswith(('VALUN_', 'GH_', 'GITHUB_'))}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {**clean_env, 'NO_PROXY': '*', **(env or {})}, clear=True))
            stack.enter_context(mock.patch.object(sys, 'argv', [program, *argv]))
            stack.enter_context(mock.patch('sys.stdout', out))
            stack.enter_context(mock.patch('sys.stderr', err))
            for name in ('_store', '_profile_path', 'home_dir'):
                stack.enter_context(mock.patch.object(cli, name, side_effect=AssertionError('profile touched')))
            stack.enter_context(mock.patch.object(cli.vc, 'Client', side_effect=AssertionError('profile client touched')))
            stack.enter_context(mock.patch.object(cli.vgh, 'resolve_token', side_effect=AssertionError('token lookup')))
            if not real_http:
                stack.enter_context(mock.patch.object(cli.vgh, 'github_opener', return_value=opener))
            try:
                code = cli.main(argv)
            except SystemExit as error:
                code = error.code
        return code, out.getvalue(), err.getvalue(), opener

    def invalid(self, arguments):
        code, out, err, opener = self.run_cli(['probe', *arguments])
        self.assertEqual(code, 2, (arguments, out, err))
        self.assertFalse(opener.calls, arguments)
        self.assertTrue(err)

    def test_post_defaults_and_compact_json_for_all_entrypoints(self):
        for program, command in [('valun', ['probe']), ('gitbills', ['probe']), ('valun', ['gh', 'probe'])]:
            with self.subTest(program=program, command=command):
                code, out, err, opener = self.run_cli([*command, *POST, '--json'], program=program)
                self.assertEqual((code, err), (0, ''))
                self.assertEqual(json.loads(out), RECEIPT)
                self.assertEqual(out, json.dumps(RECEIPT, separators=(',', ':')) + '\n')
                self.assertEqual(len(opener.calls), 1)
                request, timeout = opener.calls[0]
                self.assertEqual(request.full_url, 'https://valun.tech' + PATH)
                self.assertEqual(request.get_method(), 'POST')
                self.assertEqual(request.get_header('Content-type'), 'application/json')
                self.assertEqual(request.get_header('Accept'), 'application/json')
                self.assertEqual(timeout, 30)
                self.assertEqual(json.loads(request.data), {'target_kind': 'openapi_url', 'target_url': TARGET,
                                 'pack': 'starter_20', 'invariants': INVARIANTS})
                self.assertIsNone(request.get_header('Authorization'))
                self.assertIsNone(request.get_header('Cookie'))

    def test_explicit_options_and_all_enum_values(self):
        for kind in ('openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec'):
            for pack in ('starter_20', 'maintainer_50', 'micro_2'):
                code, out, err, opener = self.run_cli(['gh', 'probe', *POST, '--kind', kind, '--pack', pack,
                                                     '--handle', 'alice-dev', '--ref', 'scout_50'])
                self.assertEqual((code, err), (0, ''))
                body = json.loads(opener.calls[0][0].data)
                self.assertEqual((body['target_kind'], body['pack'], body['handle'], body['ref']),
                                 (kind, pack, 'alice-dev', 'scout_50'))

    def test_get_requires_no_post_fields_and_takes_precedence(self):
        for fields in ([], POST, [*POST, '--handle', 'alice-dev', '--ref', 'scout_50']):
            code, out, err, opener = self.run_cli(['probe', '--id', PROBE_ID, *fields, '--json'])
            self.assertEqual((code, err), (0, ''))
            self.assertEqual(json.loads(out), RECEIPT)
            request = opener.calls[0][0]
            self.assertEqual(request.get_method(), 'GET')
            self.assertEqual(request.full_url, 'https://valun.tech' + PATH + '/' + PROBE_ID)
            self.assertIsNone(request.data)
            self.assertIsNone(request.get_header('Content-type'))

    def test_server_precedence_prefix_normalization_and_global_flags(self):
        cases = [(['probe'], {}, 'https://valun.tech'),
                 (['probe'], {'VALUN_SERVER': 'https://environment.example/root/'}, 'https://environment.example/root'),
                 (['--server', 'https://FLAG.example:443/v1/../root/', 'probe'],
                  {'VALUN_SERVER': 'https://ignored.example'}, 'https://flag.example/root'),
                 (['gh', '--server', 'http://127.0.0.1:9123/base', 'probe'], {}, 'http://127.0.0.1:9123/base'),
                 (['gh', 'probe', '--server', 'https://flag.example/'], {}, 'https://flag.example')]
        for prefix, env, expected in cases:
            with self.subTest(prefix=prefix):
                code, out, err, opener = self.run_cli([*prefix, '--id', PROBE_ID], env=env)
                self.assertEqual((code, err), (0, ''))
                self.assertEqual(opener.calls[0][0].full_url, expected + PATH + '/' + PROBE_ID)

    def test_cold_profile_neither_read_nor_written_even_with_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {'VALUN_HOME': directory, 'VALUN_PROFILE': 'broken', 'GITHUB_TOKEN': 'do-not-read',
                   'GH_TOKEN': 'do-not-read', 'VALUN_REQUIRE_SERVER': '1'}
            code, out, err, _ = self.run_cli(['--profile', 'missing', 'probe', *POST], env=env)
            self.assertEqual((code, err), (0, ''))
            self.assertEqual(list(Path(directory).iterdir()), [])
            self.assertNotIn('do-not-read', out + err)

    def test_missing_post_fields_and_invalid_enums(self):
        for args in ([], ['--url', TARGET], ['--invariants', INVARIANTS],
                     [*POST, '--kind', 'unknown'], [*POST, '--pack', 'unknown'], [*POST, '--unknown']):
            with self.subTest(args=args):
                self.invalid(args)

    def test_invalid_ids_including_empty_whitespace_and_wrong_case(self):
        for value in ('', 'vq_0123456789abcdef', 'vpq_0123456789abcde', PROBE_ID + '0',
                      PROBE_ID.upper(), PROBE_ID + '\n', '../' + PROBE_ID):
            self.invalid(['--id', value, *POST])

    def test_target_rejects_nonpublic_schemes_credentials_fragments_and_markup(self):
        values = ['', 'http://example.com', '//example.com', 'ftp://example.com',
                  'https://user:pass@example.com', 'https://@example.com', 'https://:@example.com',
                  'https://example.com/#', 'https://example.com/#part', ' https://example.com',
                  'https://example.com\\@evil.example', 'https://example.com:65536', 'https://example.com:abc']
        values += ['https://example.com/a' + ch + 'b' for ch in " \t\r\n\x00\x7f\"'<>`\\"]
        for value in values:
            with self.subTest(value=value):
                self.invalid(['--url', value, '--invariants', INVARIANTS])

    def test_target_rejects_numeric_ips_local_domains_and_invalid_dns(self):
        hosts = ['127.0.0.1', '192.0.2.1', '[::1]', '[2001:db8::1]', '2130706433', '0177.0.0.1',
                 '127.1', '0x7f000001', '0x7f.0.0.1', '%31%32%37.0.0.1', '\uff11\uff12\uff17\uff0e0\uff0e0\uff0e1',
                 'localhost', 'api.local', 'api.internal', 'api.localhost', 'example.com.', 'example',
                 '.example.com', 'example..com', '-api.example.com', 'api-.example.com', 'api_service.example.com',
                 'a' * 64 + '.example.com', 'example.c', 'example.123', 'example.c0m', 'example.' + 'a' * 25,
                 'x\ufffd.com', 'x%EF%BF%BD.com', '%E2%80%8B.com', '%C2%AD.com', '%CC%81.com',
                 'x%EF%BF%BF.com', 'x\u0378.com', 'x\ufdd0.com']
        for host in hosts:
            with self.subTest(host=host):
                self.invalid(['--url', 'https://' + host + '/spec', '--invariants', INVARIANTS])

    def test_target_rejects_invisible_unicode(self):
        for value in ('\x85', '\xad', '\u034f', '\u061c', '\u115f', '\u180e', '\u200b', '\u200d',
                      '\u2028', '\u2029', '\u202e', '\u2066', '\u3164', '\ud800', '\ufe0f', '\ufeff', '\U000e0100'):
            self.invalid(['--url', TARGET + value, '--invariants', INVARIANTS])

    def test_valid_targets_preserve_raw_input_for_server_normalization(self):
        exact = 'https://example.com/' + 'a' * (256 - len('https://example.com/'))
        cases = ['https://API.Example.COM:443/v1/../openapi.json?version=2', 'https://example.com',
                 'https://a-b.api.example.technology:8443/mcp?x=1&y=2', 'https://example.com/a/%2e%2e/b/.',
                 'https://%65xample.com/spec', 'https://b\u00fccher.example/spec',
                 'https://example.com/spec?label=\u00e9', 'https://example.com/' + '\u00e9' * 50,
                 'https://fa\u00df.example/spec', 'https://x%E2%80%8B.com/spec', exact]
        for target in cases:
            code, out, err, opener = self.run_cli(['probe', '--url', target, '--invariants', INVARIANTS])
            self.assertEqual((code, err), (0, ''), target)
            self.assertEqual(json.loads(opener.calls[0][0].data)['target_url'], target)
        self.invalid(['--url', exact + 'a', '--invariants', INVARIANTS])

    def test_invariants_length_trimming_visible_content_and_utf16(self):
        for value in ('', '   ', '\u200b\u034f', 'x' * 361, 'x' * 360 + ' ', '\U0001f600' * 181):
            self.invalid(['--url', TARGET, '--invariants', value])
        for value, expected in [('  Check the schema.  ', 'Check the schema.'), ('x' * 360, 'x' * 360),
                                ('\U0001f600' * 180, '\U0001f600' * 180)]:
            code, out, err, opener = self.run_cli(['probe', '--url', TARGET, '--invariants', value])
            self.assertEqual((code, err), (0, ''))
            self.assertEqual(json.loads(opener.calls[0][0].data)['invariants'], expected)

    def test_handles_and_referral_self_match(self):
        for flag in ('--handle', '--ref'):
            for value in ('', 'ab', 'Aaa', '1abc', 'abc.def', 'abc/def', 'abc\n', ' abc', 'a' * 25):
                self.invalid([*POST, flag, value])
        self.invalid([*POST, '--handle', 'alice', '--ref', 'alice'])
        for value in ('abc', 'a_1', 'a-b', 'a' * 24):
            code, out, err, _ = self.run_cli(['probe', *POST, '--handle', value])
            self.assertEqual((code, err), (0, ''))

    def test_get_validates_every_supplied_option(self):
        for flags in (['--url', 'http://example.com'], ['--invariants', ''], ['--handle', 'BAD'],
                      ['--ref', 'BAD'], ['--kind', 'BAD'], ['--pack', 'BAD'],
                      ['--handle', 'alice', '--ref', 'alice']):
            self.invalid(['--id', PROBE_ID, *flags])

    def test_invalid_servers_never_connect_and_never_echo_credentials(self):
        for server in ('', 'file:///tmp/a', '//example.com', 'https://', 'https://@example.com',
                       'https://user:secret@example.com', 'https://example.com?query=1',
                       'https://example.com/#part', 'https://example.com\\path', 'https://example.com/a\nb'):
            code, out, err, opener = self.run_cli(['probe', '--id', PROBE_ID, '--server', server])
            self.assertEqual(code, 2, (server, err))
            self.assertFalse(opener.calls)
            self.assertNotIn('secret', out + err)

    def test_human_receipt_and_fulfilled_triage(self):
        response = Response(dict(RECEIPT, status='fulfilled', triage_summary='Found a reproducible parser mismatch.'))
        code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=response)
        self.assertEqual((code, err), (0, ''))
        self.assertIn('Probe ID: ' + PROBE_ID + ' \u00b7 Status: fulfilled \u00b7 Pack: starter_20 ($10.00 \u00b7 20 Credits)', out)
        self.assertIn('Target: [openapi_url] ' + TARGET, out)
        self.assertIn('Checkout URL: ' + RECEIPT['checkout_url'], out)
        self.assertIn('Triage summary: Found a reproducible parser mismatch.', out)
        code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=Response(dict(RECEIPT, checkout_url=None)))
        self.assertNotIn('Checkout URL:', out)
        self.assertNotIn('Triage summary:', out)

    def test_human_output_strips_terminal_sequences_and_unicode_controls(self):
        hostile = '\x1b[31mvisible\x1b[0m\x1b]0;HIDDEN\x07\x90HIDDEN\x9c\r\n\u202e\u200b\ufe0f\ud800'
        result = {key: hostile for key in ('probe_id', 'pack', 'target_kind', 'target_url', 'checkout_url', 'triage_summary')}
        result.update(status='fulfilled', credits=2, price_usd_cents=100)
        code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=Response(result))
        self.assertEqual((code, err), (0, ''))
        self.assertNotIn('HIDDEN', out)
        self.assertEqual(len(out.splitlines()), 4)
        for char in ('\x1b', '\x07', '\x90', '\x9c', '\r', '\u202e', '\u200b', '\ufe0f', '\ud800'):
            self.assertNotIn(char, out)
        self.assertIn('($1.00 \u00b7 2 Credits)', out)

    def test_json_is_escaped_compact_and_preserves_receipt(self):
        result = dict(RECEIPT, triage_summary='\x1b[31m\u202e\ud800\n')
        code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID, '--json'], response=Response(result))
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out), result)
        self.assertEqual(len(out.splitlines()), 1)
        self.assertTrue(out.isascii())

    def test_http_and_network_failures_return_one(self):
        errors = [urllib.error.HTTPError('https://server.example', n, 'hostile\x1b[31m', {}, io.BytesIO(b'secret'))
                  for n in (301, 302, 303, 307, 308, 400, 401, 404, 429, 500)]
        errors += [urllib.error.URLError('secret\x1b[31m'), TimeoutError('secret'), OSError('secret'),
                   http.client.IncompleteRead(b'partial')]
        for error in errors:
            code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=error)
            self.assertEqual(code, 1, (error, out, err))
            self.assertNotIn('secret', out + err)
            self.assertNotIn('\x1b', out + err)

    def test_invalid_json_and_nonobjects_return_one(self):
        for raw in (b'', b'<html>failure</html>', b'{', b'[]', b'null', b'1', b'"text"',
                    b'{"x":NaN}', b'{"x":Infinity}', b'{"x":1e999}', b'{"x":-1e999}',
                    b'{"x":"\xff"}', b'[' * 2000 + b']' * 2000):
            code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=Response(raw=raw))
            self.assertEqual(code, 1, (raw[:30], err))
            self.assertIn('valid JSON object', err)

    def test_response_limit_accepts_exact_boundary_and_handles_short_reads(self):
        raw = b'{"x":"' + b'x' * (cli._PROBE_MAX_BYTES - 8) + b'"}'
        response = Response(raw=raw, chunk_limit=17000)
        code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID, '--json'], response=response)
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(len(json.loads(out)['x']), cli._PROBE_MAX_BYTES - 8)
        self.assertTrue(all(0 < size <= 65536 for size in response.sizes))
        response = Response(raw=raw + b' ')
        code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=response)
        self.assertEqual(code, 1)
        self.assertIn('2 MiB', err)
        self.assertEqual(sum(response.sizes), cli._PROBE_MAX_BYTES + 1)

    def test_large_content_length_rejected_before_body_read(self):
        response = Response(headers={'Content-Length': str(cli._PROBE_MAX_BYTES + 1)})
        code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=response)
        self.assertEqual(code, 1)
        self.assertIn('2 MiB', err)
        self.assertEqual(response.sizes, [])

    def test_response_redirect_defense_checks_status_and_final_url(self):
        for response in (Response(status=302), Response(url='https://elsewhere.example/' + PROBE_ID), Response(status=503)):
            code, out, err, _ = self.run_cli(['probe', '--id', PROBE_ID], response=response)
            self.assertEqual(code, 1)
            self.assertEqual(response.sizes, [])

    def test_real_loopback_http_post_get_and_redirect_refusal(self):
        calls = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers['Content-Length']))
                calls.append((self.command, self.path, dict(self.headers), json.loads(raw)))
                self.respond()

            def do_GET(self):
                calls.append((self.command, self.path, dict(self.headers), None))
                self.respond()

            def respond(self):
                if self.path.startswith('/redirect/'):
                    self.send_response(int(self.path.split('/')[2]))
                    self.send_header('Location', '/must-not-follow')
                    self.end_headers()
                    return
                raw = json.dumps(RECEIPT).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = 'http://127.0.0.1:' + str(server.server_port)
            for flags, method in ((POST, 'POST'), (['--id', PROBE_ID], 'GET')):
                code, out, err, _ = self.run_cli(['probe', *flags, '--server', base, '--json'], real_http=True)
                self.assertEqual((code, err), (0, ''))
                self.assertEqual(json.loads(out), RECEIPT)
                self.assertEqual(calls[-1][0], method)
                self.assertNotIn('Authorization', calls[-1][2])
                self.assertNotIn('Cookie', calls[-1][2])
            for status in (301, 302, 303, 307, 308):
                before = len(calls)
                code, out, err, _ = self.run_cli(['probe', *POST, '--server', base + '/redirect/' + str(status)], real_http=True)
                self.assertEqual(code, 1, err)
                self.assertEqual(len(calls), before + 1)
            self.assertFalse(any(path == '/must-not-follow' for _, path, _, _ in calls))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
