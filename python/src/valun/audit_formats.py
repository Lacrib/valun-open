"""Deterministic, standard-library-only audit exporters; no I/O or input mutation.

to_sarif returns an object, to_junit_xml XML text, to_github_annotations a bundle.
Serialize objects with json.dumps(value, ensure_ascii=False, separators=(',', ':'))
for the exact UTF-8 bytes of the companion JavaScript module's JSON.stringify.

Accepts valun-gh-pr-audit/1 and run_patch_audit's valun-harness-result/1. Secret
locations are exact new-file lines. Syntax diagnostics have diff lines, retained
as properties.diffLine without inventing source coordinates. File-wide findings
anchor at line 1 with locationKind='file'; apply hunk ordinals remain metadata.
Paths are lexical display paths: strip workspace_root, drives, roots, traversal.
Original paths are retained in SARIF properties when normalization changes them.

Optional report/patch_audit findings accept rule_id (ruleId/code), severity,
message, path, line (start_line), end_line and remediation (Markdown). Fingerprints
are SHA-256 over compact UTF-8 JSON [rule,path,start,end,message], independent of
report/job digests and presentation. All text strips XML 1.0 illegal characters,
preserving valid surrogate pairs. JUnit errors/warnings fail; notes are skipped;
an empty audit has one passing test. GitHub annotations are also batched by 50.
"""
import hashlib
import json
import re
from urllib.parse import quote

__all__ = ['to_sarif', 'to_junit_xml', 'to_github_annotations']
_SCHEMA = 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json'
_TITLE = 'Valun patch audit'
_MAX_LINE = 9007199254740991
_HELP = {
    'secret': 'Remove the credential from the patch, revoke or rotate it, and load secrets from a secure store.',
    'unsafe-path': 'Keep changes inside the workspace and outside Git metadata; use regular files and safe relative paths.',
    'sensitive-path': 'Review this sensitive file change and obtain the required maintainer approval.',
    'patch': 'Regenerate the unified diff from the intended base and check its file headers and hunk ranges.',
    'apply': 'Rebase the patch onto the supplied base files and regenerate any conflicting hunks.',
    'tests-required': 'Add or update tests that exercise the changed behavior.',
    'pr-gate': 'Resolve the pull-request gate requirement and rerun the audit.',
    'finding': 'Review this finding and correct the reported issue.',
    'flagged': 'Review the original audit report and resolve its flagged checks.',
}


def _text(value):
    if not isinstance(value, str):
        return ''
    value = value.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'ignore')
    return ''.join(c for c in value if c in '\t\n\r' or 0x20 <= ord(c) <= 0xD7FF
                   or 0xE000 <= ord(c) <= 0xFFFD or 0x10000 <= ord(c) <= 0x10FFFF)


def _lower(value):
    return value.translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'))


def _path(value, workspace_root):
    path = _text(value).replace('\\', '/')
    root = _text(workspace_root).replace('\\', '/').rstrip('/')
    windows = bool(re.match(r'^[A-Za-z]:', root) or root.startswith('//'))
    p, r = (_lower(path), _lower(root)) if windows else (path, root)
    if root and (p == r or p.startswith(r + '/')):
        path = path[len(root):]
    path = re.sub(r'^[A-Za-z]:', '', path)
    parts = []
    for part in path.split('/'):
        dots = part.replace(' ', '')
        if not dots or all(c == '.' for c in dots):
            if len(dots) >= 2 and parts:
                parts.pop()
            continue
        parts.append(part)
    return '/'.join(parts)


def _line(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 1 <= value <= _MAX_LINE:
        if int(value) == value:
            return int(value)
    return None


def _strings(obj, key):
    value = obj.get(key, [])
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError(key + ' must be an array of strings')
    return value


def _normalize(report, workspace_root):
    if not isinstance(report, dict):
        raise ValueError('report must be an audit report object')
    protocol = report.get('protocol')
    if protocol == 'valun-gh-pr-audit/1':
        result = report.get('patch_audit')
    elif protocol == 'valun-harness-result/1':
        result = report
    else:
        raise ValueError('unsupported audit report protocol')
    if (not isinstance(result, dict) or result.get('protocol') != 'valun-harness-result/1'
            or result.get('job_type') != 'patch-audit' or not isinstance(result.get('patch_audit'), dict)):
        raise ValueError('report must contain a patch-audit harness result')
    audit, findings = result['patch_audit'], []

    def add(rule, level, message, path='', start=None, end=None, help_kind='finding', remediation='', **props):
        original = _text(path)
        path = _path(original, workspace_root)
        start = _line(start) if path else None
        end = max(start, _line(end) or start) if start else None
        message = _text(message) or rule
        remediation = _text(remediation) or _HELP[help_kind]
        if original != path:
            props['originalPath'] = original
        identity = json.dumps([rule, path, start, end, message], ensure_ascii=False, separators=(',', ':'))
        digest = hashlib.sha256(identity.encode('utf-8')).hexdigest()
        findings.append({'rule': rule, 'level': level, 'message': message, 'path': path,
                         'start': start, 'end': end, 'remediation': remediation,
                         'fingerprint': digest, 'properties': props})

    for value in _strings(audit, 'problems'):
        match = re.fullmatch(r'(.*?) at line ([0-9]+)', value, re.S)
        code = _text(match[1] if match else value) or 'malformed_patch'
        props = {}
        if match and len(match[2]) <= 16 and _line(int(match[2])):
            props['diffLine'] = int(match[2])
        add('valun/patch/' + code, 'error', value, help_kind='patch', **props)
    for key, kind, level in [('unsafe_paths', 'unsafe-path', 'error'),
                             ('sensitive_paths', 'sensitive-path', 'warning')]:
        for value in _strings(audit, key):
            path = value[2:] if key == 'unsafe_paths' and value.startswith(('a/', 'b/')) else value
            add('valun/' + kind, level, kind.replace('-', ' ').capitalize() + ': ' + value,
                path, 1, help_kind=kind, locationKind='file')
    for value in _strings(audit, 'secret_findings'):
        match = re.fullmatch(r'(.*):([0-9]+): ([^\r\n]+)', value, re.S)
        path, line, pattern = '', None, 'unknown'
        if match:
            path, number, pattern = match.groups()
            line = _line(int(number)) if len(number) <= 16 else None
        pattern = _text(pattern) or 'unknown'
        add('valun/secret/' + pattern, 'error', 'Possible secret: ' + pattern,
            path, line, help_kind='secret', locationKind='source' if line else 'unknown')
    for value in _strings(audit, 'apply_problems'):
        code, sep, path = value.partition(': ')
        props = {'locationKind': 'file'} if sep else {}
        match = re.fullmatch(r'(.*) \(hunk ([0-9]+)\)', path, re.S)
        if match:
            path = match[1]
            if len(match[2]) <= 16 and _line(int(match[2])):
                props['hunk'] = int(match[2])
        add('valun/apply/' + (_text(code) or 'failed'), 'error', value,
            path, 1 if path else None, help_kind='apply', **props)
    if audit.get('applies_cleanly') is False and not audit.get('apply_problems'):
        add('valun/apply/failed', 'error', 'Patch does not apply cleanly.', help_kind='apply')
    if audit.get('hunk_integrity_ok') is False and not audit.get('problems'):
        add('valun/patch/malformed_patch', 'error', 'Patch hunk integrity failed.', help_kind='patch')
    if audit.get('require_tests') is True and audit.get('touches_tests') is not True:
        add('valun/tests-required', 'warning', 'Required test changes are missing.', help_kind='tests-required')
    gate = report.get('pr_gate') if protocol == 'valun-gh-pr-audit/1' else None
    if isinstance(gate, dict) and gate.get('pass') is not True:
        verdict = _text(gate.get('verdict')) or 'failed'
        reason = _text(gate['bond_check'].get('reason')) if isinstance(gate.get('bond_check'), dict) else ''
        add('valun/pr-gate/' + verdict, 'warning', 'Pull-request gate: ' + verdict + ('. ' + reason if reason else ''),
            help_kind='pr-gate')
    for owner in (report, audit):
        items = owner.get('findings', [])
        if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
            raise ValueError('findings must be an array of objects')
        for item in items:
            rule = _text(item.get('rule_id') or item.get('ruleId') or item.get('code')) or 'valun/finding'
            severity = _lower(_text(item.get('severity')))
            level = {'error': 'error', 'critical': 'error', 'high': 'error', 'warning': 'warning',
                     'warn': 'warning', 'medium': 'warning', 'note': 'note', 'info': 'note', 'low': 'note'}.get(severity, 'warning')
            start = item.get('start_line', item.get('line'))
            add(rule, level, item.get('message'), item.get('path'), start, item.get('end_line'),
                remediation=item.get('remediation'), locationKind='source' if _line(start) else 'unknown')
    if not findings and (report.get('verdict') == 'flagged' or result.get('verdict') == 'flagged'
                         or audit.get('clean') is False):
        add('valun/flagged', 'error', 'Audit was flagged without detailed findings.', help_kind='flagged')
    return findings, [_text(x) for x in _strings(result, 'limitations')]


def to_sarif(report, *, workspace_root=''):
    """Return a SARIF 2.1.0 object, retaining unlocated diagnostics as results."""
    findings, limits = _normalize(report, workspace_root)
    rules, indices, results = [], {}, []
    for f in findings:
        rule = f['rule']
        if rule not in indices:
            indices[rule] = len(rules)
            rules.append({'id': rule, 'shortDescription': {'text': rule},
                          'help': {'text': f['remediation'], 'markdown': f['remediation']}})
        result = {'ruleId': rule, 'ruleIndex': indices[rule], 'level': f['level'],
                  'message': {'text': f['message'], 'markdown': f['message'] + '\n\n' + f['remediation']},
                  'partialFingerprints': {'primaryLocationLineHash': f['fingerprint']},
                  'properties': {'remediation': f['remediation'], **f['properties']}}
        if f['path']:
            physical = {'artifactLocation': {'uri': quote(f['path'], safe='/-._~')}}
            if f['start']:
                physical['region'] = {'startLine': f['start'], 'endLine': f['end']}
            result['locations'] = [{'physicalLocation': physical}]
        results.append(result)
    return {'$schema': _SCHEMA, 'version': '2.1.0',
            'runs': [{'tool': {'driver': {'name': _TITLE, 'rules': rules}},
                      'results': results, 'properties': {'limitations': limits}}]}


def _xml(value):
    value = _text(value)
    for before, after in [('&', '&amp;'), ('<', '&lt;'), ('>', '&gt;'), ('"', '&quot;'), ("'", '&apos;'),
                          ('\t', '&#9;'), ('\n', '&#10;'), ('\r', '&#13;')]:
        value = value.replace(before, after)
    return value


def to_junit_xml(report, *, workspace_root=''):
    """Return XML 1.0 with stable counts, order, whitespace and escaping."""
    findings, limits = _normalize(report, workspace_root)
    failures = sum(f['level'] != 'note' for f in findings)
    skipped = len(findings) - failures
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           f'<testsuite name="{_TITLE}" tests="{max(1, len(findings))}" failures="{failures}" errors="0" skipped="{skipped}">']
    for f in findings:
        location = f['path'] or 'audit'
        if f['start']:
            location += ':' + str(f['start'])
        out.append(f'  <testcase classname="{_xml(f["rule"])}" name="{_xml(location)}">')
        tag = 'skipped' if f['level'] == 'note' else 'failure'
        body = f['message'] + '\n\n' + f['remediation'] + '\n\nFingerprint: ' + f['fingerprint']
        out.append(f'    <{tag} message="{_xml(f["message"])}" type="{f["level"]}">{_xml(body)}</{tag}>')
        out.append('  </testcase>')
    if not findings:
        out.append('  <testcase classname="valun.audit" name="clean"/>')
    if limits:
        out.append('  <system-out>' + _xml('\n'.join(limits)) + '</system-out>')
    out.append('</testsuite>')
    return '\n'.join(out) + '\n'


def _md(value):
    value = _text(value).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    value = re.sub(r'([\\`*_{}\[\]()#+.!|~\-])', r'\\\1', value)
    return value.replace('\r\n', '\n').replace('\r', '\n').replace('\n', '<br>')


def to_github_annotations(report, *, workspace_root=''):
    """Return title, summary, annotations, annotation_batches and step_summary.

    title/summary/one batch form a Check Run output. summary is capped to 65535
    characters; step_summary is the complete Markdown for GITHUB_STEP_SUMMARY.
    Annotation messages are capped to 65535 UTF-8 bytes without splitting a
    character. Unlocated findings remain in the summary, not annotations.
    This function performs no I/O and never submits a Check Run.
    """
    findings, limits = _normalize(report, workspace_root)
    counts = {level: sum(f['level'] == level for f in findings) for level in ('error', 'warning', 'note')}
    rows = ['## ' + _TITLE, '', f'{counts["error"]} error(s), {counts["warning"]} warning(s), {counts["note"]} note(s).', '']
    annotations = []
    for f in findings:
        location = f['path'] or 'report'
        if f['start']:
            location += ':' + str(f['start'])
            if f['end'] != f['start']:
                location += '-' + str(f['end'])
        rows += ['### ' + _md(f['rule']) + ' (' + f['level'] + ')', '',
                 '**Location:** ' + _md(location), '', _md(f['message']), '', f['remediation'], '',
                 'Fingerprint: `' + f['fingerprint'] + '`', '']
        if f['path'] and f['start']:
            annotations.append({'path': f['path'], 'start_line': f['start'], 'end_line': f['end'],
                                'annotation_level': {'error': 'failure', 'warning': 'warning', 'note': 'notice'}[f['level']],
                                'message': (f['message'] + '\n\n' + f['remediation']).encode('utf-8')[:65535].decode('utf-8', 'ignore'),
                                'title': f['rule'][:255], 'raw_details': 'Fingerprint: ' + f['fingerprint']})
    if not findings:
        rows += ['No findings.', '']
    if limits:
        rows += ['### Limitations', ''] + ['- ' + _md(x) for x in limits] + ['']
    step_summary = '\n'.join(rows)
    marker = '\n\n[Summary truncated; see the full Step Summary.]\n'
    summary = step_summary if len(step_summary) <= 65535 else step_summary[:65535 - len(marker)] + marker
    return {'title': _TITLE, 'summary': summary, 'annotations': annotations,
            'annotation_batches': [annotations[i:i + 50] for i in range(0, len(annotations), 50)],
            'step_summary': step_summary}
