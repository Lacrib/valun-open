"""Zero-profile, read-only repository readiness: valun-gh-doctor/1.

doctor_repository accepts repo, dir, server, files, bills, counters,
presentments, now_ms and request_json. Snapshots are complete: missing file
keys mean absent; [] means known empty; None fetches public data. Local files
win over remote files. No profile, credentials, subprocess, code execution or
writes. request_json(url) injects the GET transport. Pin now_ms for parity.

The conservative YAML subset supports block mappings/lists and scalar flow
lists, not anchors, tags, duplicate keys or multiline scalars. Unsupported
workflows fail closed. Only pinned Valun gate actions with no checkout/run
are certified. Exact release tags and full commit pins match gh init.

Grade precedence: misconfigured, needs_workflow, needs_counter, ready.
Every open bill needs its named counter; absent bills use the workflow payee.
Signatures prove signed terms; activity, queue and SLA history remain server
observations. Healthy SLA: <=24h, no dishonors or overdue open presentments.
report_json emits canonical ASCII JSON, identical to JS reportJson.
"""
import argparse
import base64
import json
import os
import re
import stat
import time
import urllib.parse
import urllib.request

from . import client as vc
from . import gh
from . import presentment as vpr

PROTOCOL = 'valun-gh-doctor/1'
WORKFLOW = '.github/workflows/valun-pr-gate.yml'
POLICY = '.valun/README.md'
PATHS = (WORKFLOW, POLICY, 'README.md')
MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 1000
CHECK_IDS = ('repository', 'workflow', 'workflow.syntax', 'workflow.trigger',
             'workflow.checkout', 'workflow.pin', 'workflow.comment', 'readme',
             'badge', 'bills', 'counter.signature', 'counter.active',
             'counter.capacity', 'counter.expiry', 'counter.sla')
_REPO = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,38}/[A-Za-z0-9_.-]{1,100}')
_PAYEE = re.compile(r'(?:vp_[0-9a-f]{12}|[a-z][a-z0-9_-]{2,23})')
_PIN = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:[0-9a-fA-F]{40}|v?[0-9]+\.[0-9]+\.[0-9]+)')
_BIDI = re.compile('[\u061c\u200e\u200f\u202a-\u202e\u2066-\u206f\ud800-\udfff]')
_PREFIX = 'npx --yes @fitzdoud/valun'


def clean_text(value):
    """Strip complete ANSI sequences, C0/C1, bidi and lone surrogates."""
    return _BIDI.sub('', gh._hunt_text(value)) if isinstance(value, str) else ''


def report_json(report):
    return json.dumps(report, ensure_ascii=True, separators=(',', ':'), sort_keys=True)


def _obj(value):
    return value if isinstance(value, dict) else {}


def _nat(value):
    n = vc.js_safe_int(value)
    return n if n is not None and n >= 0 else None


def _repo(value):
    return isinstance(value, str) and _REPO.fullmatch(value) is not None and value.split('/')[1] not in ('.', '..')


def _server(value):
    # Restricted ASCII URL grammar also makes the emitted shell argument safe.
    if not isinstance(value, str):
        return None
    value = clean_text(value).rstrip('/')
    if not re.fullmatch(r'https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*', value):
        return None
    parts = urllib.parse.urlsplit(value)
    try:
        if parts.port is not None and not 1 <= parts.port <= 65535:
            return None
    except ValueError:
        return None
    if any(p in ('.', '..') for p in parts.path.split('/')):
        return None
    return value


def _get_json(url):
    request = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': PROTOCOL})
    with gh.github_opener().open(request, timeout=15) as response:
        if response.geturl() != url or not 200 <= response.status < 300:
            raise ValueError('read_failed')
        declared = getattr(response, 'headers', {}).get('content-length')
        if isinstance(declared, str) and re.fullmatch(r'[0-9]+', declared) and int(declared) > MAX_BYTES:
            raise ValueError('too_large')
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('too_large')
    def reject(_):
        raise ValueError('bad_json')
    return json.loads(raw.decode('utf-8'), parse_constant=reject)


def _comment(line):
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote == '"' and ch == '\\':
            i += 2
            continue
        if quote == "'" and ch == "'" and i + 1 < len(line) and line[i + 1] == "'":
            i += 2
            continue
        if ch in "'\"" and (quote is None or quote == ch):
            quote = ch if quote is None else None
        elif quote is None and ch == '#' and (i == 0 or line[i - 1] == ' '):
            return line[:i].rstrip()
        i += 1
    if quote is not None:
        raise ValueError('yaml')
    return line.rstrip()


def _scalar(raw):
    if raw == '{}':
        return {}
    if raw.startswith('[') and raw.endswith(']'):
        inside = raw[1:-1].strip()
        return [] if not inside else [_scalar(x.strip()) for x in inside.split(',')]
    if raw.startswith('"'):
        value = json.loads(raw)
        if not isinstance(value, str):
            raise ValueError('yaml')
        return value
    if raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1].replace("''", "'")
    if not raw or raw[0] in '&*!>|{[\'"' or raw in ('---', '...') or ': ' in raw:
        raise ValueError('yaml')
    return raw


def _yaml(text):
    if len(text.encode('utf-8')) > MAX_BYTES or any(ord(c) < 32 and c not in '\r\n' for c in text):
        raise ValueError('yaml')
    flat = text.replace('\r', '').replace('\n', '')
    if clean_text(flat) != flat:
        raise ValueError('yaml')
    lines = []
    for raw in text.replace('\r\n', '\n').split('\n'):
        line = _comment(raw)
        if line.strip():
            lines.append((len(line) - len(line.lstrip(' ')), line.lstrip(' ')))
    if not lines or lines[0][0] != 0 or len(lines) > 10000:
        raise ValueError('yaml')

    def block(rows, depth=0):
        if depth > 30 or not rows:
            raise ValueError('yaml')
        level = rows[0][0]
        is_list = rows[0][1].startswith('- ')
        result = [] if is_list else {}
        i = 0
        while i < len(rows):
            indent, text = rows[i]
            if indent != level or text.startswith('- ') != is_list:
                raise ValueError('yaml')
            j = i + 1
            while j < len(rows) and rows[j][0] > level:
                j += 1
            children = rows[i + 1:j]
            if is_list:
                result.append(block([(level + 2, text[2:])] + children, depth + 1))
            else:
                match = re.fullmatch(r'([A-Za-z0-9_.-]+|\"[A-Za-z0-9_.-]+\"|\'[A-Za-z0-9_.-]+\'):(?: +(.*))?', text)
                if not match:
                    raise ValueError('yaml')
                key = match[1].strip('\'"')
                if key in result:
                    raise ValueError('yaml')
                value = match[2]
                if value is not None and children:
                    raise ValueError('yaml')
                result[key] = _scalar(value) if value is not None else block(children, depth + 1) if children else {}
            i = j
        return result
    return block(lines)


def _workflow(text):
    doc = _yaml(text)
    if not isinstance(doc, dict):
        raise ValueError('yaml')
    event = doc.get('on')
    trigger = event == 'pull_request_target' or (isinstance(event, dict) and set(event) == {'pull_request_target'})
    if isinstance(event, dict) and trigger:
        trigger = isinstance(event['pull_request_target'], dict)
    if isinstance(event, list):
        trigger = event == ['pull_request_target']
    jobs = doc.get('jobs')
    if not isinstance(jobs, dict) or not jobs:
        raise ValueError('yaml')
    safe, pinned, comments, gates, payees = True, True, True, 0, set()
    for job in jobs.values():
        if not isinstance(job, dict) or not isinstance(job.get('steps'), list) or not job['steps']:
            safe = pinned = comments = False
            continue
        if any(k in job for k in ('uses', 'container', 'services', 'env', 'defaults', 'if')):
            safe = False
        permissions = job.get('permissions', doc.get('permissions'))
        for step in job['steps']:
            step = _obj(step)
            action = step.get('uses')
            if (not isinstance(action, str) or action.lower().startswith('actions/checkout@')
                    or any(k in step for k in ('run', 'env', 'if'))):
                safe = False
            if not isinstance(action, str) or not _PIN.fullmatch(action) or '/..' in action:
                pinned = False
            if isinstance(action, str) and action.startswith('fitzss/valun-open@'):
                gates += 1
                inputs = _obj(step.get('with'))
                allowed = {'mode', 'payee', 'min-bond', 'post-comment', 'fail-on-unbonded',
                           'expected-network', 'server', 'github-token', 'valun-version'}
                if any(k not in allowed or not isinstance(v, str)
                       or ('${{' in v and not (k == 'github-token' and v == '${{ github.token }}'))
                       for k, v in inputs.items()):
                    safe = False
                if 'server' in inputs and _server(inputs['server']) != inputs['server']:
                    safe = False
                payee = inputs.get('payee')
                if isinstance(payee, str) and _PAYEE.fullmatch(payee):
                    payees.add(payee)
                else:
                    safe = False
                if inputs.get('mode') != 'gate-pr':
                    safe = False
                if inputs.get('post-comment') != 'true' or _obj(permissions).get('pull-requests') != 'write':
                    comments = False
            else:
                safe = False
    if any(k in doc for k in ('env', 'defaults')):
        safe = False
    return {'trigger': trigger, 'checkout': safe and gates > 0, 'pin': pinned and gates > 0,
            'comment': comments and gates > 0, 'payees': sorted(payees)}


def _local_files(directory):
    if not isinstance(directory, (str, os.PathLike)) or not os.path.isdir(directory):
        raise ValueError('directory')
    root = os.path.realpath(directory)
    result = {}
    for rel in PATHS:
        path = root
        for part in rel.split('/'):
            path = os.path.join(path, part)
            if os.path.islink(path) or (hasattr(os.path, 'isjunction') and os.path.isjunction(path)):
                raise ValueError('unsafe_path')
        try:
            if not stat.S_ISREG(os.stat(path).st_mode):
                raise ValueError('not_file')
            with open(path, 'rb') as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError('too_large')
            result[rel] = raw.decode('utf-8')
        except FileNotFoundError:
            pass
    return result


def _remote_files(repo, get):
    result = {}
    for path in PATHS:
        try:
            response = get('https://api.github.com/repos/' + repo + '/contents/' + path)
        except Exception as error:
            if getattr(error, 'status', None) == 404 or getattr(error, 'code', None) == 404:
                continue
            raise
        if response is None:
            continue
        if not isinstance(response, dict) or response.get('type') != 'file' or response.get('encoding') != 'base64':
            raise ValueError('contents')
        encoded = response.get('content')
        if not isinstance(encoded, str) or len(encoded) > MAX_BYTES * 2:
            raise ValueError('contents')
        encoded = encoded.replace('\n', '').replace('\r', '')
        if not re.fullmatch(r'(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?', encoded):
            raise ValueError('contents')
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) > MAX_BYTES:
            raise ValueError('too_large')
        result[path] = raw.decode('utf-8')
    return result


def _rows(value, key):
    rows = value if isinstance(value, list) else _obj(value).get(key)
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError('rows')
    envelope = _obj(value)
    total = envelope.get('total')
    if envelope.get('next') or envelope.get('next_cursor') or envelope.get('has_more') is True:
        raise ValueError('incomplete')
    if total is not None and (_nat(total) is None or total != len(rows)):
        raise ValueError('incomplete')
    return rows


def doctor_repository(repo=None, *, dir=None, server='https://valun.tech', files=None,
                      bills=None, counters=None, presentments=None, now_ms=None, request_json=None):
    """Return fixed ordered {id,status,detail} checks; never echo exception text.

    With no open bills, the gate payee selects counters. Each open bill must
    name a counter signed by that same issuer/key on the same network.
    Missing snapshots fetch public data; missing history is not healthy.
    """
    now = int(time.time() * 1000) if now_ms is None else _nat(now_ms)
    server = _server(server)
    named = clean_text(repo) if isinstance(repo, str) else None
    valid_args = (repo is None or _repo(named)) and server is not None and now is not None
    get = _get_json if request_json is None else request_json
    valid_args = valid_args and callable(get)
    checks, commands = [], []
    bad, work = not valid_args, False

    def add(id, status, detail):
        checks.append({'id': id, 'status': status, 'detail': detail})

    file_error = False
    snapshot = {}
    if valid_args:
        try:
            snapshot = files if files is not None else _local_files(dir) if dir is not None else _remote_files(named, get) if named else {}
            if not isinstance(snapshot, dict):
                raise ValueError('files')
            for path in PATHS:
                value = snapshot.get(path)
                if path in snapshot and (not isinstance(value, str) or len(value.encode('utf-8')) > MAX_BYTES):
                    raise ValueError('files')
            if named is None:
                candidates = re.findall(r'/badge/repo/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\.svg', snapshot.get('README.md', ''))
                candidates += re.findall(r'`([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`', snapshot.get(POLICY, '').split('\n')[0])
                candidates = sorted(set(x.lower() for x in candidates if _repo(x)))
                named = candidates[0] if len(candidates) == 1 else None
        except Exception:
            file_error = bad = True
            snapshot = {}
    if not _repo(named):
        bad = True
        named = None
    add('repository', 'fail' if bad else 'pass', 'invalid_input_or_unreadable_repository' if bad else 'repository_identified')
    text = snapshot.get(WORKFLOW)
    exists = isinstance(text, str) and bool(text.strip())
    add('workflow', 'pass' if exists else 'fail', 'workflow_found' if exists else 'workflow_missing')
    work = not exists
    workflow = None
    if exists:
        try:
            workflow = _workflow(text)
        except Exception:
            bad = True
    add('workflow.syntax', 'pass' if workflow else 'fail' if exists else 'skip',
        'supported_workflow' if workflow else 'unsupported_or_invalid_yaml' if exists else 'workflow_missing')
    for part in ('trigger', 'checkout', 'pin', 'comment'):
        status = 'skip' if workflow is None else 'pass' if workflow[part] else 'fail'
        descriptions = {'trigger': ('fork_safe_trigger', 'requires_pull_request_target'),
                        'checkout': ('no_untrusted_code_execution', 'unsafe_code_execution'),
                        'pin': ('action_reference_pinned', 'unpinned_action_reference'),
                        'comment': ('sticky_comment_enabled', 'sticky_comment_permission_missing')}
        add('workflow.' + part, status, 'workflow_not_checked' if status == 'skip'
            else descriptions[part][0 if status == 'pass' else 1])
        if status == 'fail':
            bad = True
    policy = snapshot.get(POLICY)
    policy_ok = isinstance(policy, str) and bool(clean_text(policy).strip())
    add('readme', 'pass' if policy_ok else 'fail', 'policy_found' if policy_ok else 'policy_missing')
    readme = snapshot.get('README.md', '')
    readme = re.sub(r'<!--[\s\S]*?(?:-->|$)', '', readme)
    readme = re.sub(r'(?m)^ *(`{3,}|~{3,})[^\n]*\n[\s\S]*?(?:^ *\1 *$|\Z)', '', readme)
    # Match ASCII identifier case only; Python's Unicode IGNORECASE differs
    # from JavaScript for such letters as dotted capital I and long s.
    readme = vpr._ascii_lower(readme)
    space = '\\t\\n\\v\\f\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000'
    badge_path = r'/badge/repo/' + re.escape((named or '').lower()) + r'\.svg(?:\?[^' + space + r')\"\']*)?'
    badge = bool(named and (re.search(r'!\[[^\]\n]*\]\([^' + space + r')]*' + badge_path + r'\)', readme)
                           or re.search(r'<img(?=[' + space + r'/>])[^>]*[' + space + r']src=[\"\'][^' + space + r'\"\']*'
                                        + badge_path + r'[\"\'][^>]*>', readme)))
    add('badge', 'pass' if badge else 'fail', 'repository_badge_found' if badge else 'repository_badge_missing')
    work = work or not policy_ok or not badge

    verified, bill_bad = [], False
    can_read = valid_args and named is not None and not file_error
    if can_read:
        try:
            rows = _rows(bills if bills is not None else get(server + '/pilot/v1/bills?state=open&include_operator=1&repo=' + named.replace('/', '%2F')), 'bills')
            for view in rows:
                if not isinstance(view, dict):
                    raise ValueError('bill')
                if view.get('state') in ('awarded', 'withdrawn', 'expired'):
                    continue
                if view.get('state') != 'open' or not vpr.verify_bill(view)['ok']:
                    raise ValueError('bill')
                body, _ = vpr.bill_body_of(view)
                if body['repo'].lower() != named.lower() or vpr._iso_ms(body['created_at']) > now or vpr._iso_ms(body['expires_at']) <= now:
                    raise ValueError('bill')
                if any(b['bill_id'] == body['bill_id'] for b in verified):
                    raise ValueError('duplicate_bill')
                verified.append(body)
        except Exception:
            bill_bad = bad = True
    add('bills', 'fail' if bill_bad else 'pass' if can_read else 'skip',
        'invalid_or_unreadable_bills' if bill_bad else 'open_bills_verified' if can_read else 'repository_unavailable')

    selected, counter_bad, history_bad = [], False, False
    missing = False
    history = []
    if can_read and not bill_bad:
        try:
            rows = _rows(counters if counters is not None else get(server + '/pilot/v1/counters?state=all&include_operator=1'), 'counters')
            payees = workflow['payees'] if workflow else []
            needed = {(b['issuer']['id'], b['counter_id']) for b in verified}
            seen = set()
            for row in rows:
                if not isinstance(row, dict):
                    raise ValueError('counter')
                view = _obj(row.get('counter'))
                body, sig = vpr.counter_body_of(view)
                body = _obj(body)
                issuer = _obj(body.get('issuer'))
                key = (issuer.get('id'), body.get('counter_id'))
                related = key in needed if verified else any(p in (row.get('handle'), issuer.get('id')) for p in payees)
                if not related:
                    continue
                if key in seen or not vpr.verify_counter(body, sig)['ok']:
                    raise ValueError('counter')
                if row.get('participant_id') not in (None, issuer['id']):
                    raise ValueError('issuer')
                for bill in verified:
                    if key == (bill['issuer']['id'], bill['counter_id']) and (issuer != bill['issuer'] or body['network'] != bill['network']):
                        raise ValueError('issuer')
                seen.add(key)
                selected.append((row, view, body))
            missing = not selected or bool(needed - seen)
            if not verified and payees:
                missing = missing or any(not any(p in (r.get('handle'), b['issuer']['id']) for r, v, b in selected) for p in payees)
        except Exception:
            counter_bad = bad = True
        if selected and not counter_bad:
            try:
                if presentments is not None:
                    history = _rows(presentments, 'presentments')
                else:
                    for issuer in sorted({b['issuer']['id'] for r, v, b in selected}):
                        history += _rows(get(server + '/pilot/v1/presentments?issuer=' + issuer + '&state=open'), 'presentments')
                if any(not isinstance(p, dict) or p.get('state') not in
                       ('open', 'delivered_on_time', 'honored', 'delivered_late', 'void_by_holder', 'protested')
                       or not isinstance(p.get('counter_id'), str) for p in history):
                    raise ValueError('history')
            except Exception:
                history_bad = bad = True
                history = []
    else:
        missing = True

    active = expiry = capacity = sla = bool(selected) and not missing and not counter_bad
    for row, view, body in selected:
        active = active and row.get('active') is True and view.get('state') == 'active'
        expiry = expiry and vpr._iso_ms(body['created_at']) <= now < vpr._iso_ms(body['expires_at'])
        stats = _obj(row.get('stats'))
        opened, dishonors = _nat(stats.get('open_presentments')), _nat(stats.get('dishonored_presentments'))
        maximum = body['max_concurrent_presentments']
        capacity = capacity and opened is not None and opened < maximum
        if 'max_concurrent_presentments' in stats:
            capacity = capacity and _nat(stats['max_concurrent_presentments']) == maximum
        if 'capacity_available' in stats:
            capacity = capacity and _nat(stats['capacity_available']) == max(0, maximum - (opened if opened is not None else maximum))
        sla = sla and body['response_sla_hours'] <= 24 and dishonors == 0 and not history_bad
        for p in history:
            if p.get('counter_id') != body['counter_id'] and _obj(p.get('issuer')).get('id') != body['issuer']['id']:
                continue
            if p.get('state') in ('delivered_late', 'protested'):
                sla = False
            if p.get('state') == 'open':
                due = vpr._iso_ms(p.get('sla_due_at'))
                sla = sla and due is not None and due >= now and p.get('overdue') is not True
    add('counter.signature', 'fail' if counter_bad else 'pass' if selected else 'skip',
        'invalid_or_unreadable_counters' if counter_bad else 'counter_signatures_verified' if selected else 'no_matching_counter')
    for part, ok in (('active', active), ('capacity', capacity), ('expiry', expiry), ('sla', sla)):
        add('counter.' + part, 'pass' if ok else 'fail', ('healthy_' if ok else 'needs_') + part)
    counter_needed = not all((active, expiry, capacity, sla))
    if named and server:
        payees = workflow['payees'] if workflow else []
        if work or (exists and (workflow is None or not all(workflow[p] for p in ('trigger', 'checkout', 'pin', 'comment')))):
            commands.append(_PREFIX + ' gh init --repo ' + named + (' --payee ' + payees[0] + ' --dry-run' if payees else ' --help'))
        if not badge:
            commands.append('curl --fail --silent --show-error ' + server + '/badge/repo/' + named + '.svg')
        if bill_bad:
            commands.append(_PREFIX + ' --server ' + server + ' bill list --repo ' + named + ' --state open --include-operator --json')
        if counter_needed or counter_bad or history_bad:
            commands.append(_PREFIX + ' --server ' + server + ' counter list --state all --include-operator --json')
            commands.append(_PREFIX + ' counter publish --help')
    grade = 'misconfigured' if bad else 'needs_workflow' if work else 'needs_counter' if counter_needed else 'ready'
    return {'protocol': PROTOCOL, 'repo': named, 'server': server, 'grade': grade, 'checks': checks, 'next_commands': commands}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dir')
    parser.add_argument('--repo')
    parser.add_argument('--server', default='https://valun.tech')
    parser.add_argument('--now-ms', type=int)
    report = doctor_repository(**vars(parser.parse_args(argv)))
    print(report_json(report))
    return 0 if report['grade'] == 'ready' else 1


if __name__ == '__main__':
    raise SystemExit(main())
