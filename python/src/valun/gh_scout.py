"""Read-only supplier opportunities from repository paths: valun-gh-scout/1.

No profile, credentials, repository content reads, code execution or writes.
Local inventories take precedence over public GitHub trees. Incomplete or unsafe
inventories fail closed; scores describe path signals, not verified code quality.
opener.open(request, timeout=15) injects the bounded HTTP transport; fetch_json(url)
injects an already decoded tree for offline tests. report_json is the doctor's
canonical ASCII serializer, identical to JavaScript reportJson for reports.
"""
import json
import os
import re
import stat
import sys
import urllib.request

from . import gh
from .gh_doctor import clean_text, report_json

PROTOCOL = 'valun-gh-scout/1'
MAX_BYTES = 2 * 1024 * 1024
MAX_FILES = 2000
_MAX_ENTRIES = MAX_FILES * 10
_SKIP = frozenset(('.git', 'node_modules', '__pycache__', '.venv', 'dist', 'build', 'target'))
_REPO = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,38}/[A-Za-z0-9_.-]{1,100}')
_HANDLE = re.compile(r'[a-z][a-z0-9_-]{2,23}')
_BASE = re.compile(r'(https?)://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?')
_LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
_PARSERS = re.compile(r'parse|codec|serial|canonical|schema|yaml|json|xml|sarif|diff|patch|wire|token|jwt|crypto|sign|verify', re.I | re.A)
_VECTORS = re.compile(r'vectors|fixtures|golden|corpus|fuzz', re.I | re.A)
_WORKFLOW = '.github/workflows/valun-pr-gate.yml'


def _error(code):
    error = ValueError(code)
    error.code = code
    return error


def _base_url(value):
    if not isinstance(value, str):
        raise _error('bad_arguments')
    value = value.rstrip('/')
    match = _BASE.fullmatch(value)
    if not match:
        raise _error('bad_arguments')
    scheme, host, port = match.groups()
    if (len(host) > 253 or any(not _LABEL.fullmatch(label) for label in host.split('.'))
            or (scheme == 'http' and host.lower() not in ('localhost', '127.0.0.1'))
            or (port is not None and not 1 <= int(port) <= 65535)):
        raise _error('bad_arguments')
    return value


def _path(value):
    if (not isinstance(value, str) or not value or clean_text(value) != value
            or '\\' in value or any(part in ('', '.', '..') for part in value.split('/'))):
        raise _error('unsafe_path')
    return value


def _link(info):
    # Windows junctions and other reparse points must not escape the root either.
    return (stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)))


def _macos_system_link(path):
    return (sys.platform == 'darwin'
            and path in ('/var', '/tmp', '/etc')
            and os.path.realpath(path) == '/private' + path)


def _directory(path):
    """Check the root and every ancestor before enumerating a directory."""
    target = path
    ancestors = []
    while True:
        ancestors.append(path)
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    for path in reversed(ancestors):
        info = os.lstat(path)
        if _link(info):
            if path != target and _macos_system_link(path):
                continue
            raise _error('unsafe_path')
        if not stat.S_ISDIR(info.st_mode):
            raise _error('bad_arguments')


def _local_paths(directory):
    if os.name == 'nt' and re.match(r'[A-Za-z]:(?![\\/])', directory):
        raise _error('bad_arguments')
    paths, pending = [], [(os.path.abspath(directory), '')]
    entries = size = 0
    try:
        # Inspect before abspath normalizes away a symlink followed by '..'.
        _directory(os.path.join(os.getcwd(), directory))
        while pending:
            folder, prefix = pending.pop()
            _directory(folder)
            children = []
            with os.scandir(folder) as stream:
                for entry in stream:
                    entries += 1
                    if entries > _MAX_ENTRIES:
                        raise _error('too_large')
                    children.append(entry.name)
            for name in sorted(children):
                full = os.path.join(folder, name)
                info = os.lstat(full)
                if _link(info):
                    raise _error('unsafe_path')
                if stat.S_ISDIR(info.st_mode) and name in _SKIP:
                    continue
                rel = _path(prefix + name)
                if stat.S_ISDIR(info.st_mode):
                    pending.append((full, rel + '/'))
                elif stat.S_ISREG(info.st_mode):
                    if len(paths) >= MAX_FILES:
                        raise _error('too_many_files')
                    size += len(rel.encode('utf-8'))
                    if size > MAX_BYTES:
                        raise _error('too_large')
                    paths.append(rel)
    except OSError as error:
        raise _error('bad_arguments' if isinstance(error, (FileNotFoundError, NotADirectoryError))
                     else 'read_failed') from None
    return sorted(paths)


def _get_json(url, opener=None):
    request = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': PROTOCOL})
    try:
        transport = gh.github_opener() if opener is None else opener
        with transport.open(request, timeout=15) as response:
            if response.geturl() != url or not 200 <= response.status < 300:
                raise _error('read_failed')
            declared = response.headers.get('content-length')
            if isinstance(declared, str) and re.fullmatch(r'[0-9]+', declared):
                digits, limit = declared.lstrip('0'), str(MAX_BYTES)
                if len(digits) > len(limit) or (len(digits) == len(limit) and digits > limit):
                    raise _error('too_large')
            chunks, size = [], 0
            while True:
                chunk = response.read(min(65536, MAX_BYTES + 1 - size))
                if not isinstance(chunk, bytes):
                    raise _error('read_failed')
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_BYTES:
                    raise _error('too_large')
                chunks.append(chunk)
    except Exception as error:
        if getattr(error, 'code', None) in ('read_failed', 'too_large'):
            raise
        raise _error('read_failed') from None

    def reject(_):
        raise _error('bad_json')

    try:
        # Consumed tree fields are strings/booleans. Decode numeric metadata as
        # JS Numbers, avoiding Python's decimal-integer digit limit on ignored fields.
        return json.loads(b''.join(chunks).decode('utf-8'), parse_int=float, parse_constant=reject)
    except (ValueError, RecursionError):
        raise _error('bad_json') from None


def _remote_paths(tree):
    if (not isinstance(tree, dict) or not isinstance(tree.get('tree'), list)
            or ('truncated' in tree and not isinstance(tree['truncated'], bool))):
        raise _error('bad_tree')
    if tree.get('truncated') is True:
        raise _error('incomplete')
    if len(tree['tree']) > _MAX_ENTRIES:
        raise _error('too_large')
    paths, seen, size = [], set(), 0
    for row in tree['tree']:
        if (not isinstance(row, dict) or not isinstance(row.get('path'), str)
                or not isinstance(row.get('type'), str) or not isinstance(row.get('mode'), str)):
            raise _error('bad_tree')
        path = _path(row.get('path'))
        if path in seen:
            raise _error('bad_tree')
        seen.add(path)
        kind, mode = row.get('type'), row.get('mode')
        if mode == '120000':
            raise _error('unsafe_path')
        if not ((kind == 'blob' and mode in ('100644', '100755'))
                or (kind == 'tree' and mode == '040000')
                or (kind == 'commit' and mode == '160000')):
            raise _error('bad_tree')
        if kind != 'blob' or any(part in _SKIP for part in path.split('/')[:-1]):
            continue
        if len(paths) >= MAX_FILES:
            raise _error('too_many_files')
        size += len(path.encode('utf-8'))
        if size > MAX_BYTES:
            raise _error('too_large')
        paths.append(path)
    return sorted(paths)


def _signals(paths):
    names = {path.rsplit('/', 1)[-1] for path in paths}
    signals = {
        'has_python': 'pyproject.toml' in names or any(path.endswith('.py') for path in paths),
        'has_javascript': 'package.json' in names or any(path.endswith(('.js', '.mjs', '.ts')) for path in paths),
        'has_rust': 'Cargo.toml' in names or any(path.endswith('.rs') for path in paths),
        'has_go': 'go.mod' in names or any(path.endswith('.go') for path in paths),
    }
    signals['dual_runtime'] = (sum(signals.values()) >= 2
                               or (any(path.startswith('python/') for path in paths)
                                   and any(path.startswith('js/') for path in paths)))
    signals.update(has_parsers_or_codecs=any(_PARSERS.search(path) is not None for path in paths),
                   has_test_vectors=any(_VECTORS.search(path) is not None for path in paths),
                   has_github_workflows=any(path.startswith('.github/workflows/') for path in paths),
                   has_valun_pr_gate=_WORKFLOW in paths)
    return signals


def _bounties(signals):
    rows = []

    def add(id, kind, credits, title, deliverable, verify_hint):
        rows.append({'id': id, 'kind': kind, 'recommended_credits': credits,
                     'title': title, 'deliverable': deliverable, 'verify_hint': verify_hint})

    if signals['dual_runtime']:
        add('diff-parity-fuzz', 'differential-fuzzing', 10, 'Fuzz cross-runtime parity',
            'A deterministic corpus exposing cross-runtime output or rejection differences, with regression tests.',
            'Replay identical inputs in each runtime and compare canonical output bytes and rejection codes.')
    if signals['has_parsers_or_codecs']:
        add('parser-boundary-corpus', 'parser-hardening', 5, 'Build a parser boundary corpus',
            'Boundary and malformed-input fixtures with bounded, deterministic parser regression tests.',
            'Replay valid and invalid fixtures; confirm byte limits, strict decoding and stable rejection behavior.')
    if not signals['has_valun_pr_gate']:
        add('fork-safe-pr-gate', 'workflow-hardening', 2, 'Add a fork-safe Valun PR gate',
            'A pinned Valun PR gate workflow that inspects fork PR metadata without executing contributor code.',
            'Check the pinned action, pull_request_target trigger and minimal permissions; reject checkout or run steps.')
    add('regression-test-sprint', 'regression-testing', 5, 'Add deterministic regression tests',
        'Focused regression tests for a documented behavior and its failure cases.',
        'Run the documented test command twice and confirm stable results without network access.')
    add('verification-quickstart', 'verification-docs', 2, 'Document a reproducible verification path',
        'A concise verification guide with prerequisites, test commands and expected results.',
        'Follow the guide in a clean environment and reproduce the stated results.')
    add('boundary-input-audit', 'input-hardening', 5, 'Audit input boundaries',
        'A small corpus covering empty, oversized and malformed inputs at a public interface.',
        'Confirm bounded resource use and deterministic acceptance or rejection for each fixture.')
    return rows[:3]


def _referral(repo, handle, base):
    query = (['repo=' + repo] if repo is not None else []) + (['ref=' + handle] if handle is not None else [])
    target = repo or 'OWNER/REPO'
    audit = base + '/audit?pr=' + target + '#PR_NUMBER' + ('&ref=' + handle if handle is not None else '')
    return {'scout_handle': handle,
            'scan_url': base + '/scan' + ('?' + '&'.join(query) if query else ''),
            'launch_url': base + '/launch' + ('?ref=' + handle if handle is not None else ''),
            'audit_url_template': audit,
            'pr_badge_markdown_template': '[![Valun PR Gate](' + base + '/badge/pr/' + target + '/PR_NUMBER.svg)](' + audit + ')'}


def scout_repository(*, dir=None, repo=None, scout_handle=None, base_url='https://gitbills.com',
                     opener=None, fetch_json=None):
    """Return a deterministic opportunity report; invalid arguments raise ValueError.

    Every failure has a stable .code. Transport injection never changes validation,
    path safety, bounds, scoring or recommendation order. A supplied dir wins over
    remote discovery; repo still supplies the normalized referral identity.
    """
    if dir is None and repo is None:
        raise _error('bad_arguments')
    if repo is not None and (not isinstance(repo, str) or not _REPO.fullmatch(repo)
                             or repo.split('/')[1] in ('.', '..')):
        raise _error('bad_arguments')
    if scout_handle is not None and (not isinstance(scout_handle, str) or not _HANDLE.fullmatch(scout_handle)):
        raise _error('bad_arguments')
    base = _base_url(base_url)
    if dir is not None:
        if not isinstance(dir, (str, os.PathLike)):
            raise _error('bad_arguments')
        dir = os.fspath(dir)
        if not isinstance(dir, str) or not dir or clean_text(dir) != dir:
            raise _error('bad_arguments')
        if os.name == 'nt':
            tail = os.path.splitdrive(dir)[1]
            if (re.search(r'[<>:"|?*]', tail) or any(part.endswith(' ')
                    or (part.endswith('.') and part not in ('.', '..')) for part in re.split(r'[\\/]', tail))):
                raise _error('bad_arguments')
    if ((fetch_json is not None and not callable(fetch_json))
            or (opener is not None and not callable(getattr(opener, 'open', None)))
            or (fetch_json is not None and opener is not None)):
        raise _error('bad_arguments')
    named = repo.lower() if repo is not None else None
    if dir is not None:
        paths = _local_paths(dir)
    else:
        url = 'https://api.github.com/repos/' + named + '/git/trees/HEAD?recursive=1'
        if fetch_json is None:
            tree = _get_json(url, opener)
        else:
            try:
                tree = fetch_json(url)
            except Exception:
                raise _error('read_failed') from None
        paths = _remote_paths(tree)
    signals = _signals(paths)
    score = (35 * signals['dual_runtime'] + 25 * signals['has_parsers_or_codecs']
             + 15 * signals['has_test_vectors'] + 15 * signals['has_github_workflows']
             + 10 * (not signals['has_valun_pr_gate']))
    return {'protocol': PROTOCOL, 'repo': named, 'files_scanned': len(paths), 'signals': signals,
            'fit_score': score, 'tier': 'prime' if score >= 60 else 'good' if score >= 30 else 'starter',
            'recommended_bounties': _bounties(signals), 'scout_referral': _referral(named, scout_handle, base)}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    options, i = {}, 0
    names = {'--dir': 'dir', '--repo': 'repo', '--ref': 'scout_handle', '--base-url': 'base_url'}
    if not isinstance(argv, (list, tuple)) or any(not isinstance(arg, str) for arg in argv):
        print('Invalid arguments; use --help.', file=sys.stderr)
        return 2
    if len(argv) == 1 and argv[0] in ('--help', '-h'):
        print('Usage: python -m valun.gh_scout [--dir DIR] [--repo OWNER/REPO] [--ref HANDLE] [--base-url URL]')
        return 0
    while i < len(argv):
        arg = argv[i]
        if (arg not in names or names[arg] in options or i + 1 >= len(argv)
                or argv[i + 1].startswith('--') or argv[i + 1] == '-h'):
            print('Invalid arguments; use --help.', file=sys.stderr)
            return 2
        options[names[arg]] = argv[i + 1]
        i += 2
    try:
        report = scout_repository(**options)
    except ValueError as error:
        code = getattr(error, 'code', 'read_failed')
        print(report_json({'protocol': PROTOCOL, 'error': code}))
        return 2 if code == 'bad_arguments' else 1
    print(report_json(report))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
