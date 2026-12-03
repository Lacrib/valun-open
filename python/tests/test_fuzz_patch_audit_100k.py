"""Seeded adversarial parity checks for all six public harness entry points.

CI runs exactly 2,500 cases. Replay the full audit from the repository root with:
  python -B python/tests/test_fuzz_patch_audit_100k.py --cases 100000
The full run starts exactly ten Node children, each handling 10,000 cases over
stdin/stdout. No generated scripts, fixtures, patches, or other temporary files.
Only HarnessValidationError is an expected exception; crashes fail the audit.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'python' / 'src'))
from valun import harness as h  # noqa: E402

SEED = 0x46_F022_100000
BATCH_SIZE = 10_000
CI_CASES = 2_500
OPS = ('audit', 'apply', 'parse', 'run', 'verify', 'deliverable')
JS = r"""
import fs from 'node:fs';
const h = await import(process.argv[1]);
function answer(c) {
  try {
    let value;
    switch (c.op) {
      case 'audit': value = h.auditUnifiedPatch(c.patch, c.options); break;
      case 'apply': value = h.checkPatchApplies(c.patch, c.files); break;
      case 'parse': value = h.parseJobSpec(c.text); break;
      case 'run': value = h.runPatchAudit(c.job); break;
      case 'verify': value = h.verifyHarnessResult(c.result, c.job); break;
      case 'deliverable': value = h.verifyDeliverable(c.deliverable, c.job); break;
      default: throw new Error(`unknown operation ${c.op}`);
    }
    return {value};
  } catch (e) {
    if (e instanceof h.HarnessValidationError) return {refused: {code: e.code, field: e.field}};
    return {crash: {name: e.name, message: e.message}};
  }
}
process.stdout.write(JSON.stringify(JSON.parse(fs.readFileSync(0, 'utf8')).map(answer)));
"""


def answer(c):
    try:
        op = c['op']
        if op == 'audit':
            # JS accepts both spellings. Match its documented camelCase priority.
            o = c.get('options') or {}
            value = h.audit_unified_patch(c['patch'],
                                         forbid_paths=o.get('forbidPaths', o.get('forbid_paths', [])),
                                         require_tests=o.get('requireTests', o.get('require_tests', False)))
        elif op == 'apply':
            value = h.check_patch_applies(c['patch'], c['files'])
        elif op == 'parse':
            value = h.parse_job_spec(c['text'])
        elif op == 'run':
            value = h.run_patch_audit(c['job'])
        elif op == 'verify':
            value = h.verify_harness_result(c['result'], c.get('job'))
        elif op == 'deliverable':
            value = h.verify_deliverable(c['deliverable'], c.get('job'))
        else:
            raise ValueError(op)
        return {'value': value}
    except h.HarnessValidationError as e:
        return {'refused': {'code': e.code, 'field': e.field}}
    except Exception as e:  # keep the batch running so every crash is reported
        return {'crash': {'name': type(e).__name__, 'message': str(e)}}


def patch(path='README.md', old='hello', new='world', *, quote=None):
    a, b = ('a/' + path, 'b/' + path) if quote is None else ('"a/' + quote + '"', '"b/' + quote + '"')
    return '\n'.join((f'diff --git {a} {b}', 'index 1111111..2222222 100644',
                      f'--- {a}', f'+++ {b}', '@@ -1 +1 @@', '-' + old, '+' + new, ''))


def job(p=None, **kw):
    return {'protocol': h.HARNESS_JOB_PROTOCOL, 'job_type': h.JOB_PATCH_AUDIT,
            'patch': patch() if p is None else p, **kw}


ENTRY = {'protocol': h.HARNESS_JOB_PROTOCOL, 'service': 'repro-check', 'entry': 'a.py',
         'files': [{'path': 'a.py', 'content': 'print(1)\n'}]}
EMPTY_HASH = hashlib.sha256(b'').hexdigest()
DELIVERABLE = {
    'protocol': h.DELIVERABLE_PROTOCOL, 'service': ENTRY['service'], 'bundle_sha256': h.bundle_sha256(ENTRY),
    'execution': {'backend': 'docker', 'exit_code': 0, 'timed_out': False, 'duration_ms': 1,
                  'stdout_sha256': EMPTY_HASH, 'stderr_sha256': EMPTY_HASH,
                  'stdout_preview': '', 'stderr_preview': ''},
    'findings': [], 'model_review': None, 'limitations': ['Local deterministic fixture; no entry was executed.'],
}


def deep_text(depth, *, duplicate=False):
    head = json.dumps(job())[:-1]
    key = 'files' if duplicate else 'x'
    return head + ',"' + key + '":' + '[' * (depth - 1) + '0' + ']' * (depth - 1) + (
        ',"files":{}}' if duplicate else '}')


def pinned_cases():
    """Expected outcomes supplement differential equality (which alone misses shared bugs)."""
    def checked(c, **checks):
        return {**c, 'checks': checks}

    for suffix in ('\n', '\r', '\r\n', '\u2028', '\u2029'):
        yield checked({'op': 'parse', 'text': job(files={'a' + suffix: ''})},
                      **{'refused.code': 'bad_path'})
        yield checked({'op': 'audit', 'patch': patch(), 'options': {'forbid_paths': ['README.md' + suffix]}},
                      **{'refused.code': 'bad_forbid_paths'})
        for field in ('job_sha256', 'patch_sha256'):
            r = h.run_patch_audit(job())
            r[field] += suffix
            yield checked({'op': 'verify', 'result': r}, **{'value.code': 'bad_field', 'value.field': field})
        d = copy.deepcopy(DELIVERABLE)
        d['bundle_sha256'] += suffix
        yield checked({'op': 'deliverable', 'deliverable': d}, **{'value.code': 'bad_field'})
    for name in ('__proto__', 'constructor', 'prototype', 'toString', 'hasOwnProperty'):
        j = job(patch(name), files={name: 'hello\n'})
        yield checked({'op': 'parse', 'text': j}, **{'value.files': {name: 'hello\n'}})
        yield checked({'op': 'run', 'job': j}, **{'value.patch_audit.applies_cleanly': True})
        yield checked({'op': 'audit', 'patch': patch(), 'options': {name: {'require_tests': True}}},
                      **{'value.clean': True})
    for value in (True, False, 1, 0, 1.0, 0.0, -0.0, 1.5, 2**53, '1', None):
        yield checked({'op': 'audit', 'patch': patch(), 'options': {'require_tests': value}},
                      **({'value.require_tests': value} if type(value) is bool else
                         {'refused.code': 'bad_require_tests'}))
        r = h.run_patch_audit(job())
        r['patch_audit']['files_changed'] = value
        yield checked({'op': 'verify', 'result': r, 'job': job()},
                      **{'value.ok': type(value) in (int, float) and value == 1})
        d = copy.deepcopy(DELIVERABLE)
        d['execution']['duration_ms'] = value
        yield checked({'op': 'deliverable', 'deliverable': d, 'job': ENTRY},
                      **{'value.ok': type(value) in (int, float) and 0 <= value < 2**53 and value == int(value)})
    for cp in (0x378, 0xC5C, 0x1FA54, 0x1F6D8, 0x323B0, 0x10FFFF, 0xD800):
        yield checked({'op': 'parse', 'text': {**ENTRY, 'question': chr(cp)}},
                      **{'refused.code': 'bad_question'})
    yield checked({'op': 'parse', 'text': {**ENTRY, 'question': 'caf\u00e9 \U0001f600'}},
                  **{'value.question': 'caf\u00e9 \U0001f600'})
    for depth in (31, 32, 33, 34, 64, 1000):
        for duplicate in (False, True):
            text = deep_text(depth, duplicate=duplicate)
            expected = ({'value.files': {}} if duplicate else {'refused.code': 'unknown_field'}) if depth <= 32 else {
                'refused.code': 'no_job'}
            yield checked({'op': 'parse', 'text': text}, **expected)
            if depth > 32:
                yield checked({'op': 'parse', 'text': text + '\n' + json.dumps(job())}, **{'value.files': {}})
    # A discarded duplicate value still passes through the JSON decoder. Python's
    # configurable integer digit ceiling must not change which job gets selected.
    for digits in (4299, 4300, 4301, 5000):
        for sign in ('', '-'):
            number = sign + '1' * digits
            prefix = json.dumps(job())[:-1]
            yield checked({'op': 'parse', 'text': prefix + ',"x":' + number + '}'},
                          **{'refused.code': 'unknown_field', 'refused.field': 'x'})
            text = prefix + ',"files":' + number + ',"files":{}}'
            yield checked({'op': 'parse', 'text': text}, **{'value.files': {}})
            yield checked({'op': 'run', 'job': text + '\n```diff\nnot the selected patch\n```\n'},
                          **{'value.patch_sha256': hashlib.sha256(patch().encode()).hexdigest()})
    for name in ('.GIT/config', 'git~1/config', '.git./config', '.git /config', '.g\u200cit/config'):
        yield checked({'op': 'audit', 'patch': patch(name), 'options': {}}, **{'value.clean': False})
    for mode in ('120000', '160000'):
        yield checked({'op': 'audit', 'patch': patch().replace('100644', mode), 'options': {}},
                      **{'value.clean': False, 'value.hunk_integrity_ok': False})
    for quoted in ('foo\\303\\251\\nbar', '\\056git/config', '\\147it~1/config', 'bad\\400', 'bad\\x41'):
        yield checked({'op': 'audit', 'patch': patch(quote=quoted), 'options': {}}, **{'value.clean': False})
    # A terminal LF separates lines; it is not a missing blank context line.
    truncated = '--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\n'
    yield checked({'op': 'audit', 'patch': truncated, 'options': {}}, **{'value.hunk_integrity_ok': False})
    yield checked({'op': 'audit', 'patch': truncated + '\n', 'options': {}}, **{'value.hunk_integrity_ok': True})
    yield checked({'op': 'apply', 'patch': truncated + '\n', 'files': {'x': 'a\n\n'}},
                  **{'value.applies_cleanly': True})
    for before, detected in (('', True), ('_', False), ('a', False), ('\u00e9', True), ('-', True)):
        yield checked({'op': 'audit', 'patch': patch(new=before + 'ghp_' + 'A' * 20), 'options': {}},
                      **{'value.secret_findings': ['README.md:1: github-token'] if detected else []})


PATHS = ('README.md', 'src/a.py', 'tests/test_a.py', 'test.js', '__proto__', 'constructor', 'toString',
         '.git/config', '.GIT/config', 'git~1/config', '.git./config', '.git /config', '.g\u200cit/config',
         '.github/workflows/ci.yml', '.env', 'Dockerfile', 'key.pem', '../escape', 'a//b', '.', '..',
         'a/.. /b', '/absolute', 'C:/drive', 'a\\b', 'with space', '\u00e9', '\U0001f600', '\ufeffx',
         'a\tstamp', 'a\r', 'a\n', 'a\u2028', 'a\u2029', 'CON', 'NUL.txt', 'x.', 'a/b/c/d/e/f/g/h')
QUOTED = ('foo\\303\\251\\nbar', '\\056git/config', '\\147it~1/config', 'space\\040name',
          '\\357\\273\\277x', '\\360\\237\\230\\200', '\\300\\257', '\\377', '\\400', '\\77',
          '\\000', '\\n', '\\t', '\\r', '\\a', '\\b', '\\v', '\\f', '\\"', '\\\\', '\\x41',
          '\\u0061', 'unterminated\\', '\u00e9', '\U0001f600')
VALUES = (None, True, False, 0, 1, 0.0, 1.0, -0.0, 1.5, -1, 2**53 - 1, 2**53, '', '1', [], {})


def mutated_patch(rng, i):
    """Mostly readable patches, mixed with adversarial syntax and interacting headers."""
    path = rng.choice(PATHS)
    word = f'v{i:x}_{rng.getrandbits(32):08x}'
    token = rng.choice(('ghp_' + 'A' * rng.choice((19, 20, 21)), 'github_pat_',
                        'AKIA' + 'Z' * rng.choice((15, 16, 17)), 'ASIA' + '1' * 16,
                        'sk-' + 'a' * rng.choice((19, 20, 21)), 'PRIVATE KEY-----', word))
    new = rng.choice(('', '_', '-', 'a', '0', '\u00e9', '\U0001f600', ' ')) + token
    p = patch(path, new=new)
    family = i % 18
    if family == 0:
        p = patch(path, new=new, quote=rng.choice(QUOTED))
    elif family == 1:
        a, b = rng.sample(PATHS, 2)
        verb = rng.choice(('rename from', 'rename old', 'copy from'))
        to = {'rename from': 'rename to', 'rename old': 'rename new', 'copy from': 'copy to'}[verb]
        p = f'diff --git a/{a} b/{b}\n{verb} {a}\n{to} {b}\n'
    elif family == 2:
        p = p.replace('index 1111111..2222222 100644', rng.choice(('old mode ', 'new mode ', 'index x..y ',
                                                               'new file mode ', 'deleted file mode ')) +
                      rng.choice(('120000', '160000', '100644', '100755', '000000', '10064', '100648', '100644\r')))
    elif family == 3:
        p = f'--- a/{path}\n+++ b/{path}\n@@ -1,2 +1,2 @@\n hello\n' + rng.choice(('', '\n', ' \n', '+\n', '\r\n'))
    elif family == 4:
        p = p[:rng.randrange(len(p) + 1)]
    elif family == 5:
        p = p.replace('@@ -1 +1 @@', rng.choice(('@@ -0,0 +1 @@', '@@ -1,1 +1,1 @@', '@@ -1,2 +1,0 @@',
                                               '@@ -999999999 +0,0 @@', '@@ -1000000000 +1 @@', '@@ bad')))
    elif family == 6:
        p = p.replace('\n', '\r\n')
    elif family == 7:
        p = p.rstrip('\n') + rng.choice(('', '\n', '\n\n', '\r', '\r\n'))
    elif family == 8:
        p = p.replace('-hello\n', '-hello\n\\ No newline at end of file\n')
        p += rng.choice(('\\ No newline at end of file\n', '\\anything\n', '+extra\n', '-- \n'))
    elif family == 9:
        p = p.replace('a/' + path, '/dev/null').replace('@@ -1 +1 @@\n-hello', '@@ -0,0 +1 @@')
    elif family == 10:
        p = p.replace('b/' + path, '/dev/null').replace('@@ -1 +1 @@', '@@ -1 +0,0 @@').replace('+' + new + '\n', '')
    elif family == 11:
        p += patch(rng.choice(PATHS), old='world', new=word)
    elif family == 12:
        p = p.replace('--- a/' + path, '--- a/' + path + ' 2026-12-02 12:00:00 +0000')
        p = p.replace('+++ b/' + path, '+++ b/' + path + '\t2026-12-02')
    elif family == 13:
        p = f'diff --git a/{path} b/{path}\n' + rng.choice(('GIT binary patch\n', 'Binary files a/x and b/x differ\n'))
    elif family == 14:
        p += '@@ -1 +1 @@\n-hello\n+' + word + '\n'
    elif family == 15:
        p = p.split('\n', 2)[2]  # traditional ---/+++ diff without the git headers
    elif family == 16:
        p = patch(path, old='', new=new) + rng.choice(('\n', '\r\n', ' \n', '\\ No newline at end of file\n'))
    return p, path


def generated_case(rng, i):
    # Separate operation and patch-family cycles so every operation reaches every family.
    op = OPS[i % len(OPS)]
    p, path = mutated_patch(rng, i // len(OPS))
    files = {path: rng.choice(('hello\n', 'hello', '', '\n', '\n\n', 'hello\r\n', 'hello\n\n'))}
    opts = {'require_tests': rng.choice((False, False, True)), 'forbid_paths': rng.choice(([], [], ['*.pem'], ['src/']))}
    if rng.randrange(7) == 0:
        opts[rng.choice(('require_tests', 'forbid_paths'))] = copy.deepcopy(rng.choice(VALUES))
    if rng.randrange(4) == 0:
        opts[rng.choice(('__proto__', 'constructor', 'toString'))] = {'require_tests': True, 'forbidPaths': None}
    if rng.randrange(5) == 0:
        opts = {({'require_tests': 'requireTests', 'forbid_paths': 'forbidPaths'}.get(k, k)): v for k, v in opts.items()}
    if op == 'audit':
        return {'op': op, 'patch': p, 'options': opts}
    if op == 'apply':
        if rng.randrange(5) == 0:
            files = copy.deepcopy(rng.choice((None, [], True, {'__proto__': 'hello\n'}, {'constructor': 'hello\n'},
                                              {'\U0001f600': 0, '\ue000': None}, {path: False})))
        return {'op': op, 'patch': p, 'files': files}
    j = job(p)
    if rng.randrange(2):
        j['files'] = files
    for a, b in (('require_tests', 'requireTests'), ('forbid_paths', 'forbidPaths')):
        j[a] = opts.get(b, opts.get(a, False if a == 'require_tests' else []))
    if op in ('parse', 'run'):
        form = rng.randrange(12)
        if form == 0:
            j[rng.choice(('job_type', 'protocol', 'patch', 'files', 'require_tests'))] = copy.deepcopy(rng.choice(VALUES))
        elif form == 1:
            j['files'] = {rng.choice(PATHS): 'hello\n', rng.choice(PATHS): 'hello\n'}
        elif form == 2:
            j = {**ENTRY, 'question': rng.choice(('ok', '\u0378', '\u0c5c', '\U0001fa54', '\udfff',
                                                '\U0001f600' * rng.choice((1999, 2000, 2001))))}
        text = j
        if form in (3, 4):
            text = json.dumps(j, ensure_ascii=True)
            if form == 4:
                text = 'Buyer description\n\t' + text + '\n```diff\n' + p + '```\n'
        elif form == 5:
            text = rng.choice(('```diff\n', '````patch\r\n', '```diff\u2028\n')) + p + '`````\n'
        elif form == 6:
            text = deep_text(rng.choice((1, 2, 31, 32, 33, 34, 64, 100)), duplicate=bool(i % 2))
            if rng.randrange(2):
                text += '\n' + json.dumps(j)
        elif form == 7:
            text = '\n'.join(('{}',) * rng.choice((199, 200, 201))) + '\n' + json.dumps(j)
        elif form == 8:
            text = json.dumps(j).replace('"protocol":', '"x":"[{}]\\\"", "protocol":')
        elif form in (9, 10, 11):
            number = rng.choice(('', '-')) + '9' * rng.choice((20, 308, 309, 4300, 4301, 5000))
            text = json.dumps(job(p or '\n'))[:-1] + ',"files":' + number + ',"files":{}}'
            if form == 10:
                text += '\n' + json.dumps(job())
            elif form == 11:
                text += '\n```diff\n' + patch('fallback') + '```\n'
        return {'op': op, 'text' if op == 'parse' else 'job': text}
    if op == 'verify':
        # A valid anchor avoids spending all verifier cases on rejected jobs.
        anchor = job(p or '\n')
        r = h.run_patch_audit(anchor)
        mode = rng.randrange(10)
        if mode < 3:
            field = rng.choice(h.PATCH_AUDIT_KEYS)
            r['patch_audit'][field] = copy.deepcopy(rng.choice(VALUES + (['\ud800'], ['x'], ['\U0001fa54'])))
        elif mode == 3:
            r[rng.choice(h.RESULT_KEYS)] = copy.deepcopy(rng.choice(VALUES))
        elif mode == 4:
            r[rng.choice(('job_sha256', 'patch_sha256'))] += rng.choice(('\n', '\r', '\u2028', '\u2029', '0'))
        elif mode == 5:
            r['patch_audit'][rng.choice(('files_changed', 'lines_added', 'lines_removed'))] = float(
                r['patch_audit'][rng.choice(('files_changed', 'lines_added', 'lines_removed'))])
        elif mode == 6:
            r['limitations'] = [rng.choice(('x' * 501, '\U0001f600' * 500, '\ud800', '\u0c5c'))]
        elif mode == 7:
            r['patch_audit'][rng.choice(('__proto__', 'constructor', '\U0001f600', '\ue000'))] = 0
        return {'op': op, 'result': r, 'job': rng.choice((anchor, anchor, None, j))}
    d = copy.deepcopy(DELIVERABLE)
    mode = rng.randrange(12)
    if mode < 4:
        d['execution'][rng.choice(h.EXECUTION_KEYS)] = copy.deepcopy(rng.choice(VALUES))
    elif mode == 4:
        d[rng.choice(h.DELIVERABLE_KEYS)] = copy.deepcopy(rng.choice(VALUES))
    elif mode == 5:
        d['bundle_sha256'] += rng.choice(('\n', '\r', '\u2028', '\u2029'))
    elif mode == 6:
        d['execution']['stdout_preview'] = rng.choice(('\ud800', '\u0c5c', '\U0001f600' * 501))
    elif mode == 7:
        d['findings'] = [{'kind': 'program', 'severity': 'info', 'summary': rng.choice(('x', '\U0001f600' * 501))}]
    elif mode == 8:
        d['model_review'] = {'model': rng.choice(('', 'x' * 129, '\U0001f600' * 128)), 'text': 'review'}
    elif mode == 9:
        d['execution'][rng.choice(('duration_ms', 'exit_code'))] = rng.choice((True, False, 1.0, 0.0, -0.0, 2**53))
    elif mode == 10:
        d[rng.choice(('__proto__', 'constructor', '\U0001f600', '\ue000'))] = 0
    return {'op': op, 'deliverable': d, 'job': rng.choice((ENTRY, ENTRY, None, j))}


def cases(count, seed=SEED):
    rng = random.Random(seed)
    pinned = list(pinned_cases())
    for i in range(count):
        yield pinned[i] if i < len(pinned) else generated_case(rng, i - len(pinned))


def canonical(value):
    # Serialized equality distinguishes bools from integers (True == 1 in Python).
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'))


def run_differential(count, *, progress=False):
    failures, counts, checked, children = [], dict.fromkeys(OPS, 0), 0, 0
    stream = iter(cases(count))
    while checked < count:
        batch = [next(stream) for _ in range(min(BATCH_SIZE, count - checked))]
        proc = subprocess.run(['node', '--input-type=module', '-e', JS, (ROOT / 'js/src/harness.js').as_uri()],
                              input=json.dumps(batch, ensure_ascii=True).encode('ascii'),
                              capture_output=True, timeout=180, cwd=ROOT)
        children += 1
        if proc.returncode:
            raise AssertionError(f'Node exited {proc.returncode}: {proc.stderr.decode("utf-8", "replace")}')
        theirs = json.loads(proc.stdout)
        if not isinstance(theirs, list) or len(theirs) != len(batch):
            raise AssertionError('Node did not return exactly one outcome per case')
        for offset, (c, b) in enumerate(zip(batch, theirs)):
            counts[c['op']] += 1
            a = answer(c)
            errors = []
            if 'crash' in a or 'crash' in b:
                errors.append('unexpected exception')
            if canonical(a) != canonical(b):
                errors.append('different outcomes')
            for path, expected in c.get('checks', {}).items():
                for label, result in (('Python', a), ('JavaScript', b)):
                    actual = result
                    for key in path.split('.'):
                        actual = actual.get(key) if isinstance(actual, dict) else None
                    if canonical(actual) != canonical(expected):
                        errors.append(f'{label} {path}: expected {expected!r}, got {actual!r}')
            if errors and len(failures) < 30:
                failures.append({'index': checked + offset, 'errors': errors, 'case': c, 'python': a, 'javascript': b})
        checked += len(batch)
        if progress:
            print(f'{checked:,}/{count:,} cases; {children} Node batches; {len(failures)} recorded failures', flush=True)
    if failures:
        raise AssertionError(json.dumps(failures, ensure_ascii=True, indent=2))
    if not all(counts.values()):
        raise AssertionError(f'An entry point was not exercised: {counts}')
    return {'cases': checked, 'node_processes': children, 'operations': counts, 'seed': seed_hex()}


def seed_hex():
    return hex(SEED)


@unittest.skipUnless(shutil.which('node'), 'Node is required for cross-runtime differential checks')
class FuzzPatchAudit100K(unittest.TestCase):
    def test_deterministic_2500_cases(self):
        summary = run_differential(CI_CASES)
        self.assertEqual(summary['cases'], CI_CASES)
        self.assertEqual(summary['node_processes'], 1)
        self.assertTrue(all(n >= 300 for n in summary['operations'].values()))


if __name__ == '__main__':
    if '--cases' in sys.argv:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--cases', type=int, required=True)
        args = parser.parse_args()
        if args.cases < CI_CASES:
            parser.error(f'--cases must be at least {CI_CASES}')
        print(json.dumps(run_differential(args.cases, progress=True), sort_keys=True))
    else:
        unittest.main()
