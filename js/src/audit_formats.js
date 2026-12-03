/** Deterministic, side-effect-free audit exporters shared with the Python SDK. */
import { sha256 } from './sha256.js';
import { bytesToHex, utf8 } from './bytes.js';

const TITLE = 'Valun patch audit';
const SCHEMA = 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json';
const HELP = {
  secret: 'Remove the credential from the patch, revoke or rotate it, and load secrets from a secure store.',
  'unsafe-path': 'Keep changes inside the workspace and outside Git metadata; use regular files and safe relative paths.',
  'sensitive-path': 'Review this sensitive file change and obtain the required maintainer approval.',
  patch: 'Regenerate the unified diff from the intended base and check its file headers and hunk ranges.',
  apply: 'Rebase the patch onto the supplied base files and regenerate any conflicting hunks.',
  'tests-required': 'Add or update tests that exercise the changed behavior.',
  'pr-gate': 'Resolve the pull-request gate requirement and rerun the audit.',
  finding: 'Review this finding and correct the reported issue.',
  flagged: 'Review the original audit report and resolve its flagged checks.',
};

const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
const get = (object, key, fallback = undefined) => own(object, key) ? object[key] : fallback;
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function text(value) {
  if (typeof value !== 'string') return '';
  let cleaned = '';
  for (const character of value) {
    const point = character.codePointAt(0);
    if (point === 9 || point === 10 || point === 13
      || (point >= 0x20 && point <= 0xd7ff)
      || (point >= 0xe000 && point <= 0xfffd)
      || (point >= 0x10000 && point <= 0x10ffff)) cleaned += character;
  }
  return cleaned;
}

const lower = (value) => value.replace(/[A-Z]/g, (character) => character.toLowerCase());
const line = (value) => typeof value === 'number' && Number.isSafeInteger(value)
  && value >= 1 && value <= 9007199254740991 ? value : null;
const slice = (value, length) => Array.from(value).slice(0, length).join('');

function utf8Slice(value, length) {
  let bytes = 0;
  let end = 0;
  for (const character of value) {
    const point = character.codePointAt(0);
    const size = point <= 0x7f ? 1 : point <= 0x7ff ? 2 : point <= 0xffff ? 3 : 4;
    if (bytes + size > length) break;
    bytes += size;
    end += character.length;
  }
  return value.slice(0, end);
}

function truthy(value) {
  if (Array.isArray(value)) return value.length > 0;
  if (isObject(value)) return Object.keys(value).length > 0;
  return Boolean(value);
}

function fullmatch(pattern, value) {
  const match = pattern.exec(value);
  return match && match[0].length === value.length ? match : null;
}

function path(value, workspaceRoot) {
  let normalized = text(value).replace(/\\/g, '/');
  // Unlike $, this end assertion cannot match before a final line terminator.
  const root = text(workspaceRoot).replace(/\\/g, '/').replace(/\/+(?![\s\S])/, '');
  const insensitive = /^[A-Za-z]:/.test(root) || root.startsWith('//');
  const comparedPath = insensitive ? lower(normalized) : normalized;
  const comparedRoot = insensitive ? lower(root) : root;
  if (root && (comparedPath === comparedRoot || comparedPath.startsWith(`${comparedRoot}/`))) {
    normalized = normalized.slice(root.length);
  }
  normalized = normalized.replace(/^[A-Za-z]:/, '');
  const parts = [];
  for (const part of normalized.split('/')) {
    const dots = part.replace(/ /g, '');
    if (!dots || !/[^.]/.test(dots)) {
      if (dots.length >= 2 && parts.length) parts.pop();
      continue;
    }
    parts.push(part);
  }
  return parts.join('/');
}

function strings(object, key) {
  const values = get(object, key, []);
  if (!Array.isArray(values) || values.some((value) => typeof value !== 'string')) {
    throw new TypeError(`${key} must be an array of strings`);
  }
  return values;
}

function normalize(report, workspaceRoot) {
  if (!isObject(report)) throw new TypeError('report must be an audit report object');
  let result;
  if (get(report, 'protocol') === 'valun-gh-pr-audit/1') result = get(report, 'patch_audit');
  else if (get(report, 'protocol') === 'valun-harness-result/1') result = report;
  else throw new TypeError('unsupported audit report protocol');
  if (!isObject(result) || get(result, 'protocol') !== 'valun-harness-result/1'
    || get(result, 'job_type') !== 'patch-audit' || !isObject(get(result, 'patch_audit'))) {
    throw new TypeError('report must contain a patch-audit harness result');
  }
  const audit = result.patch_audit;
  const findings = [];
  function add(rule, level, message, originalPath = '', start = null, end = null,
    helpKind = 'finding', remediation = '', properties = {}) {
    const original = text(originalPath);
    const normalizedPath = path(original, workspaceRoot);
    start = normalizedPath ? line(start) : null;
    end = start ? Math.max(start, line(end) || start) : null;
    message = text(message) || rule;
    remediation = text(remediation) || HELP[helpKind];
    properties = { ...properties };
    if (original !== normalizedPath) properties.originalPath = original;
    const fingerprint = bytesToHex(sha256(utf8(JSON.stringify([rule, normalizedPath, start, end, message]))));
    findings.push({
      rule, level, message, path: normalizedPath, start, end, remediation, fingerprint, properties,
    });
  }

  const problems = strings(audit, 'problems');
  for (const value of problems) {
    const match = fullmatch(/^(.*?) at line ([0-9]+)$/s, value);
    const code = text(match ? match[1] : value) || 'malformed_patch';
    const properties = {};
    if (match && match[2].length <= 16) {
      const diffLine = line(Number(match[2]));
      if (diffLine) properties.diffLine = diffLine;
    }
    add(`valun/patch/${code}`, 'error', value, '', null, null, 'patch', '', properties);
  }

  for (const [key, kind, level, label] of [
    ['unsafe_paths', 'unsafe-path', 'error', 'Unsafe path: '],
    ['sensitive_paths', 'sensitive-path', 'warning', 'Sensitive path: '],
  ]) {
    for (const value of strings(audit, key)) {
      const originalPath = kind === 'unsafe-path' && (value.startsWith('a/') || value.startsWith('b/'))
        ? value.slice(2) : value;
      add(`valun/${kind}`, level, label + value, originalPath, 1, null, kind, '', { locationKind: 'file' });
    }
  }

  for (const value of strings(audit, 'secret_findings')) {
    const match = fullmatch(/^(.*):([0-9]+): ([^\r\n]+)$/s, value);
    let originalPath = '';
    let start = null;
    let pattern = 'unknown';
    if (match) {
      originalPath = match[1];
      if (match[2].length <= 16) start = line(Number(match[2]));
      pattern = text(match[3]) || 'unknown';
    }
    add(`valun/secret/${pattern}`, 'error', `Possible secret: ${pattern}`, originalPath, start, null,
      'secret', '', { locationKind: start ? 'source' : 'unknown' });
  }

  const applyProblems = strings(audit, 'apply_problems');
  for (const value of applyProblems) {
    const separator = value.indexOf(': ');
    const code = separator < 0 ? value : value.slice(0, separator);
    let originalPath = separator < 0 ? '' : value.slice(separator + 2);
    const properties = separator < 0 ? {} : { locationKind: 'file' };
    const match = fullmatch(/^(.*) \(hunk ([0-9]+)\)$/s, originalPath);
    if (match) {
      originalPath = match[1];
      if (match[2].length <= 16) {
        const hunk = line(Number(match[2]));
        if (hunk) properties.hunk = hunk;
      }
    }
    add(`valun/apply/${text(code) || 'failed'}`, 'error', value, originalPath,
      originalPath ? 1 : null, null, 'apply', '', properties);
  }
  if (get(audit, 'applies_cleanly') === false && !applyProblems.length) {
    add('valun/apply/failed', 'error', 'Patch does not apply cleanly.', '', null, null, 'apply');
  }
  if (get(audit, 'hunk_integrity_ok') === false && !problems.length) {
    add('valun/patch/malformed_patch', 'error', 'Patch hunk integrity failed.', '', null, null, 'patch');
  }
  if (get(audit, 'require_tests') === true && get(audit, 'touches_tests') !== true) {
    add('valun/tests-required', 'warning', 'Required test changes are missing.', '', null, null, 'tests-required');
  }

  const gate = get(report, 'protocol') === 'valun-gh-pr-audit/1' ? get(report, 'pr_gate') : null;
  if (isObject(gate) && get(gate, 'pass') !== true) {
    const verdict = text(get(gate, 'verdict')) || 'failed';
    const bond = get(gate, 'bond_check');
    const reason = isObject(bond) ? text(get(bond, 'reason')) : '';
    add(`valun/pr-gate/${verdict}`, 'warning', `Pull-request gate: ${verdict}${reason ? `. ${reason}` : ''}`,
      '', null, null, 'pr-gate');
  }

  for (const owner of [report, audit]) {
    const entries = get(owner, 'findings', []);
    if (!Array.isArray(entries) || entries.some((entry) => !isObject(entry))) {
      throw new TypeError('findings must be an array of objects');
    }
    for (const item of entries) {
      const ruleId = get(item, 'rule_id');
      const camelRuleId = get(item, 'ruleId');
      const rule = text(truthy(ruleId) ? ruleId : truthy(camelRuleId) ? camelRuleId : get(item, 'code'))
        || 'valun/finding';
      const severity = lower(text(get(item, 'severity')));
      let level = 'warning';
      if (['error', 'critical', 'high'].includes(severity)) level = 'error';
      else if (['note', 'info', 'low'].includes(severity)) level = 'note';
      const start = get(item, 'start_line', get(item, 'line'));
      add(rule, level, get(item, 'message'), get(item, 'path'), start, get(item, 'end_line'),
        'finding', get(item, 'remediation'), { locationKind: line(start) ? 'source' : 'unknown' });
    }
  }
  if (!findings.length && (get(report, 'verdict') === 'flagged' || get(result, 'verdict') === 'flagged'
    || get(audit, 'clean') === false)) {
    add('valun/flagged', 'error', 'Audit was flagged without detailed findings.', '', null, null, 'flagged');
  }
  return { findings, limitations: strings(result, 'limitations').map(text) };
}

function xml(value) {
  return text(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&apos;').replace(/\t/g, '&#9;')
    .replace(/\n/g, '&#10;').replace(/\r/g, '&#13;');
}

function markdown(value) {
  return text(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/[\\`*_{}\[\]()#+.!|~\-]/g, '\\$&')
    .replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n/g, '<br>');
}

function uri(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`).replace(/%2F/g, '/');
}

/** Return a SARIF 2.1.0 object without reading or modifying the workspace. */
export function toSarif(report, { workspaceRoot = '' } = {}) {
  const { findings, limitations } = normalize(report, workspaceRoot);
  const rules = [];
  const indices = new Map();
  const results = [];
  for (const finding of findings) {
    if (!indices.has(finding.rule)) {
      indices.set(finding.rule, rules.length);
      rules.push({
        id: finding.rule,
        shortDescription: { text: finding.rule },
        help: { text: finding.remediation, markdown: finding.remediation },
      });
    }
    const result = {
      ruleId: finding.rule,
      ruleIndex: indices.get(finding.rule),
      level: finding.level,
      message: { text: finding.message, markdown: `${finding.message}\n\n${finding.remediation}` },
      partialFingerprints: { primaryLocationLineHash: finding.fingerprint },
      properties: { remediation: finding.remediation, ...finding.properties },
    };
    if (finding.path) {
      const physical = { artifactLocation: { uri: uri(finding.path) } };
      if (finding.start) physical.region = { startLine: finding.start, endLine: finding.end };
      result.locations = [{ physicalLocation: physical }];
    }
    results.push(result);
  }
  return {
    $schema: SCHEMA,
    version: '2.1.0',
    runs: [{ tool: { driver: { name: TITLE, rules } }, results, properties: { limitations } }],
  };
}

/** Return deterministic JUnit XML, including a passing testcase for a clean audit. */
export function toJunitXml(report, { workspaceRoot = '' } = {}) {
  const { findings, limitations } = normalize(report, workspaceRoot);
  const failures = findings.filter((finding) => finding.level !== 'note').length;
  const skipped = findings.length - failures;
  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="${TITLE}" tests="${Math.max(1, findings.length)}" failures="${failures}" errors="0" skipped="${skipped}">`,
  ];
  for (const finding of findings) {
    let location = finding.path || 'audit';
    if (finding.start) location += `:${finding.start}`;
    lines.push(`  <testcase classname="${xml(finding.rule)}" name="${xml(location)}">`);
    const tag = finding.level === 'note' ? 'skipped' : 'failure';
    const body = `${finding.message}\n\n${finding.remediation}\n\nFingerprint: ${finding.fingerprint}`;
    lines.push(`    <${tag} message="${xml(finding.message)}" type="${finding.level}">${xml(body)}</${tag}>`);
    lines.push('  </testcase>');
  }
  if (!findings.length) lines.push('  <testcase classname="valun.audit" name="clean"/>');
  if (limitations.length) lines.push(`  <system-out>${xml(limitations.join('\n'))}</system-out>`);
  lines.push('</testsuite>');
  return `${lines.join('\n')}\n`;
}

/**
 * Return a Check Run summary and annotation batches of at most 50.
 * Use summary for Check Run output and step_summary for GITHUB_STEP_SUMMARY.
 * Annotation messages fit 65535 UTF-8 bytes; the complete report is retained in
 * step_summary. This function performs no I/O and never submits a Check Run.
 */
export function toGithubAnnotations(report, { workspaceRoot = '' } = {}) {
  const { findings, limitations } = normalize(report, workspaceRoot);
  const counts = { error: 0, warning: 0, note: 0 };
  for (const finding of findings) counts[finding.level] += 1;
  const rows = [
    `## ${TITLE}`, '',
    `${counts.error} error(s), ${counts.warning} warning(s), ${counts.note} note(s).`, '',
  ];
  const annotations = [];
  for (const finding of findings) {
    let location = finding.path || 'report';
    if (finding.start) {
      location += `:${finding.start}`;
      if (finding.end !== finding.start) location += `-${finding.end}`;
    }
    rows.push(`### ${markdown(finding.rule)} (${finding.level})`, '',
      `**Location:** ${markdown(location)}`, '', markdown(finding.message), '',
      finding.remediation, '', `Fingerprint: \`${finding.fingerprint}\``, '');
    if (finding.path && finding.start) {
      annotations.push({
        path: finding.path,
        start_line: finding.start,
        end_line: finding.end,
        annotation_level: finding.level === 'error' ? 'failure' : finding.level === 'note' ? 'notice' : 'warning',
        message: utf8Slice(`${finding.message}\n\n${finding.remediation}`, 65535),
        title: slice(finding.rule, 255),
        raw_details: `Fingerprint: ${finding.fingerprint}`,
      });
    }
  }
  if (!findings.length) rows.push('No findings.', '');
  if (limitations.length) rows.push('### Limitations', '', ...limitations.map((value) => `- ${markdown(value)}`), '');
  const annotationBatches = [];
  for (let index = 0; index < annotations.length; index += 50) annotationBatches.push(annotations.slice(index, index + 50));
  const stepSummary = rows.join('\n');
  const marker = '\n\n[Summary truncated; see the full Step Summary.]\n';
  const summary = Array.from(stepSummary).length > 65535
    ? slice(stepSummary, 65535 - marker.length) + marker : stepSummary;
  return { title: TITLE, summary, annotations, annotation_batches: annotationBatches, step_summary: stepSummary };
}
