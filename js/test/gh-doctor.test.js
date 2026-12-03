import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
import test from 'node:test';
import {buildRepoInitFiles, GH_INIT_WORKFLOW_PATH, GH_INIT_README_PATH} from '../src/gh.js';
import {doctorRepository, reportJson, main} from '../src/gh_doctor.js';

const root = fileURLToPath(new URL('../../', import.meta.url));
const vector = JSON.parse(readFileSync(new URL('../../spec/vectors/wave35-bill-bundle.json', import.meta.url), 'utf8'));
const repo = 'fitzss/valun-open';
const clone = value => JSON.parse(JSON.stringify(value));
const now = Date.parse('2026-11-28T13:00:00.000Z');
const workflowPath = GH_INIT_WORKFLOW_PATH;
const readmePath = GH_INIT_README_PATH;
const badge = `![Valun](https://valun.tech/badge/repo/${repo}.svg)`;
const baseline = () => {
  const bill = clone(vector.builds[0].bill_view);
  bill.state = 'open';
  const counter = clone(vector.builds[0].counter_view);
  counter.stats.dishonored_presentments = 0;
  return {repo, server: 'https://valun.tech', now_ms: now,
    files: {...buildRepoInitFiles(repo, 'vector-issuer').files, 'README.md': badge + '\n'},
    bills: [bill], counters: [counter], presentments: []};
};
function parityInputs() {
  return [
    ['ready', () => {}],
    ['needs workflow', options => { delete options.files[workflowPath]; }],
    ['needs counter', options => { options.counters = []; }],
    ['unsafe workflow', options => { options.files[workflowPath] += '      - run: echo unsafe\n'; }],
    ['inactive counter', options => { options.counters[0].active = false; }],
    ['invalid bill', options => { options.bills[0].amount += 1; }],
    ['invalid repo', options => { options.repo = '../repo'; }],
    ['empty bill discovery', options => { options.bills = []; }],
  ].map(([name, mutate]) => { const options = baseline(); mutate(options); return {name, options}; });
}

// The bridge also serves the Python suite. Keep it outside the test-registration
// branch so parity checks receive exactly one JSON document and never TAP output.
if (process.argv.includes('--doctor-json')) {
  const options = JSON.parse(readFileSync(0, 'utf8'));
  process.stdout.write(reportJson(await doctorRepository(options)) + '\n');
} else if (process.argv.includes('--parity-inputs')) {
  process.stdout.write(JSON.stringify(parityInputs().map(entry => entry.options)) + '\n');
} else {
  const check = (report, id) => {
    const value = report.checks.find(entry => entry.id === id);
    assert.ok(value, `missing check ${id}: ${reportJson(report)}`);
    return value;
  };
  const expectGrade = async (options, grade) => {
    const report = await doctorRepository(options);
    assert.equal(report.grade, grade, reportJson(report));
    return report;
  };
  const alteredWorkflow = mutate => {
    const options = baseline();
    const old = options.files[workflowPath];
    options.files[workflowPath] = mutate(old);
    assert.notEqual(options.files[workflowPath], old, 'workflow mutation must change the fixture');
    return options;
  };
  const pythonReport = options => {
    if (process.env.VALUN_DOCTOR_PY_ORACLES) {
      const oracles = JSON.parse(process.env.VALUN_DOCTOR_PY_ORACLES);
      const key = reportJson(options);
      assert.ok(Object.hasOwn(oracles, key), 'Python oracle missing for this parity snapshot');
      assert.equal(typeof oracles[key], 'string');
      return oracles[key];
    }
    const child = spawnSync(process.env.PYTHON || 'python', ['-B', resolve(root, 'python/tests/test_gh_doctor.py'), '--doctor-json'], {
      input: JSON.stringify(options), encoding: 'utf8', cwd: root,
      env: {...process.env, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'}, timeout: 30_000,
    });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stderr || child.stdout);
    return child.stdout.trim();
  };

  test('a generated cold gate, repository badge, and signed healthy counter are ready', async () => {
    const report = await expectGrade(baseline(), 'ready');
    assert.equal(report.protocol, 'valun-gh-doctor/1');
    assert.equal(report.repo, repo);
    assert.equal(report.server, 'https://valun.tech');
    assert.ok(report.checks.every(entry => ['pass', 'fail', 'skip'].includes(entry.status)));
    assert.ok(report.checks.every(entry => typeof entry.detail === 'string'));
    assert.equal(new Set(report.checks.map(entry => entry.id)).size, report.checks.length);
    assert.deepEqual(report.next_commands, []);
  });

  test('a full forty-character action commit is accepted', async () => {
    await expectGrade(alteredWorkflow(text => text.replace(/fitzss\/valun-open@v\d+\.\d+\.\d+/, 'fitzss/valun-open@' + 'a'.repeat(40))), 'ready');
  });
  test('a known empty bill list still checks the workflow payee counter', async () => {
    const options = baseline(); options.bills = [];
    await expectGrade(options, 'ready');
  });
  test('fully injected snapshots never invoke transport', async () => {
    const options = baseline();
    options.requestJson = () => { throw new Error('transport must not run'); };
    await expectGrade(options, 'ready');
  });
  test('inspection does not mutate the caller snapshots', async () => {
    const options = baseline(), before = clone(options);
    await doctorRepository(options);
    assert.deepEqual(options, before);
  });
  test('an injected file snapshot does not depend on a local directory', async () => {
    const options = baseline(); options.dir = resolve(root, 'doctor-directory-that-does-not-exist');
    await expectGrade(options, 'ready');
  });
  test('an unreadable local directory fails without falling back to the network', async () => {
    const options = baseline(); delete options.files;
    options.dir = resolve(root, 'doctor-directory-that-does-not-exist');
    options.requestJson = () => assert.fail('local errors must not use remote fallback');
    await expectGrade(options, 'misconfigured');
  });
  test('standalone CLI accepts its documented options and emits one JSON report', async () => {
    const dir = resolve(root, 'doctor-directory-that-does-not-exist');
    const write = process.stdout.write, writeError = process.stderr.write;
    let stdout = '', stderr = '', status;
    try {
      process.stdout.write = chunk => { stdout += String(chunk); return true; };
      process.stderr.write = chunk => { stderr += String(chunk); return true; };
      status = await main(['--dir', dir, '--repo', repo, '--server', 'https://valun.tech', '--now-ms', String(now)]);
    } finally {
      process.stdout.write = write;
      process.stderr.write = writeError;
    }
    assert.equal(status, 1);
    assert.equal(stderr, '');
    const report = JSON.parse(stdout);
    assert.equal(report.grade, 'misconfigured');
    assert.equal(report.repo, repo);
    assert.equal(report.server, 'https://valun.tech');
    assert.equal(stdout.trim(), reportJson(report));
  });
  test('repeated reports have identical canonical bytes', async () => {
    const options = baseline();
    assert.equal(reportJson(await doctorRepository(options)), reportJson(await doctorRepository(clone(options))));
  });
  test('camelCase nowMs matches the Python-compatible clock name', async () => {
    const options = baseline(), expected = await doctorRepository(options);
    options.nowMs = options.now_ms; delete options.now_ms;
    assert.equal(reportJson(await doctorRepository(options)), reportJson(expected));
  });
  test('an omitted bills snapshot uses the injected public transport', async () => {
    const options = baseline(), urls = [];
    delete options.bills;
    options.requestJson = async url => { urls.push(url); return {bills: []}; };
    await expectGrade(options, 'ready');
    assert.equal(urls.length, 1);
    assert.match(urls[0], /^https:\/\/valun\.tech\/pilot\/v1\/bills\?/);
    assert.ok(urls[0].includes('repo=fitzss%2Fvalun-open'));
  });
  test('an explicit empty bills snapshot does not trigger discovery', async () => {
    const options = baseline(); options.bills = [];
    options.requestJson = () => assert.fail('empty means known empty, not missing');
    await expectGrade(options, 'ready');
  });
  test('the snake_case injected transport alias is supported', async () => {
    const options = baseline(); delete options.bills;
    let calls = 0;
    options.request_json = async () => { calls++; return {bills: []}; };
    await expectGrade(options, 'ready');
    assert.equal(calls, 1);
  });
  test('default public transport sends only an unauthenticated GET and refuses redirects', async t => {
    const options = baseline(), calls = []; delete options.bills;
    t.mock.method(globalThis, 'fetch', async (url, init) => {
      calls.push({url, init});
      const response = new Response(JSON.stringify({bills: []}), {status: 200});
      Object.defineProperty(response, 'url', {value: url});
      return response;
    });
    await expectGrade(options, 'ready');
    assert.equal(calls.length, 1);
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(calls[0].init.redirect, 'error');
    assert.equal(calls[0].init.body, undefined);
    assert.equal(new Headers(calls[0].init.headers).has('authorization'), false);
  });
  for (const [name, body, init] of [
    ['redirect', '{}', {status: 302, headers: {location: 'https://example.org/private'}}],
    ['HTTP error', '{}', {status: 503}],
    ['invalid JSON', '{', {status: 200}],
    ['oversized declared body', '{}', {status: 200, headers: {'content-length': String(2 * 1024 * 1024 + 1)}}],
  ]) {
    test(`default transport fails closed on ${name}`, async t => {
      const options = baseline(); delete options.bills;
      t.mock.method(globalThis, 'fetch', async url => {
        const response = new Response(body, init);
        Object.defineProperty(response, 'url', {value: url});
        return response;
      });
      await expectGrade(options, 'misconfigured');
    });
  }
  test('transport failure is a failed report and does not expose the exception', async () => {
    const options = baseline(); delete options.bills;
    options.requestJson = async () => { throw new Error('SECRET_TOKEN=never-print-this'); };
    const report = await expectGrade(options, 'misconfigured');
    assert.ok(!reportJson(report).includes('never-print-this'));
  });
  for (const [name, response] of [
    ['text', 'not JSON data'], ['missing bills', {}], ['object bills', {bills: {}}],
    ['partial page', {bills: [], has_more: true}], ['next cursor', {bills: [], next_cursor: 'next'}],
    ['incorrect total', {bills: [], total: 1}],
  ]) {
    test(`malformed ${name} discovery response fails closed`, async () => {
      const options = baseline(); delete options.bills;
      options.requestJson = async () => response;
      await expectGrade(options, 'misconfigured');
    });
  }
  test('remote repository files are read from the public GitHub contents endpoint', async () => {
    const options = baseline(), files = options.files, urls = [];
    delete options.files;
    options.requestJson = async url => {
      urls.push(url);
      assert.ok(url.startsWith(`https://api.github.com/repos/${repo}/contents/`));
      const path = url.split('/contents/')[1];
      assert.ok(Object.hasOwn(files, path));
      return {type: 'file', encoding: 'base64', content: Buffer.from(files[path]).toString('base64')};
    };
    await expectGrade(options, 'ready');
    assert.equal(urls.length, 3);
  });
  test('remote missing files produce setup guidance', async () => {
    const options = baseline(); delete options.files;
    options.requestJson = async () => null;
    await expectGrade(options, 'needs_workflow');
  });
  for (const [name, response] of [
    ['symlink', {type: 'symlink', encoding: 'base64', content: ''}],
    ['non-base64 encoding', {type: 'file', encoding: 'utf8', content: 'text'}],
    ['invalid base64', {type: 'file', encoding: 'base64', content: '%%%'}],
    ['invalid UTF-8', {type: 'file', encoding: 'base64', content: Buffer.from([0xff]).toString('base64')}],
  ]) {
    test(`remote ${name} content fails closed`, async () => {
      const options = baseline(); delete options.files;
      options.requestJson = async () => response;
      await expectGrade(options, 'misconfigured');
    });
  }

  for (const [name, mutate] of [
    ['missing workflow', options => { delete options.files[workflowPath]; }],
    ['missing Valun README', options => { delete options.files[readmePath]; }],
    ['missing repository README', options => { delete options.files['README.md']; }],
    ['missing repository badge', options => { options.files['README.md'] = '# Project\n'; }],
    ['wrong repository badge', options => { options.files['README.md'] = '![Valun](https://valun.tech/badge/repo/other/project.svg)'; }],
  ]) {
    test(`${name} needs workflow setup`, async () => {
      const options = baseline(); mutate(options);
      const report = await expectGrade(options, 'needs_workflow');
      assert.ok(report.next_commands.length > 0);
    });
  }
  test('a custom badge host retains a valid repository badge path', async () => {
    const options = baseline(); options.files['README.md'] = badge.replace('valun.tech', 'example.org');
    await expectGrade(options, 'ready');
  });
  test('an HTML image can display the repository badge', async () => {
    const options = baseline(); options.files['README.md'] = `<img alt="Valun" src="https://valun.tech/badge/repo/${repo}.svg">`;
    await expectGrade(options, 'ready');
  });
  for (const [name, content] of [
    ['HTML comment', `<!-- ${badge} -->`],
    ['backtick code fence', '```md\n' + badge + '\n```'],
    ['tilde code fence', '~~~md\n' + badge + '\n~~~'],
  ]) {
    test(`a badge hidden in a ${name} does not count`, async () => {
      const options = baseline(); options.files['README.md'] = content;
      await expectGrade(options, 'needs_workflow');
    });
  }

  for (const [name, mutate] of [
    ['pull_request trigger', text => text.replace('  pull_request_target:', '  pull_request:')],
    ['push trigger', text => text.replace('  pull_request_target:', '  push:')],
    ['checkout of pull request code', text => text + '      - uses: actions/checkout@v4\n'],
    ['shell run step', text => text + '      - run: echo untrusted\n'],
    ['another third-party action', text => text + '      - uses: example/unsafe@v1\n'],
    ['local action', text => text + '      - uses: ./action\n'],
    ['mutable action main reference', text => text.replace(/@v\d+\.\d+\.\d+/, '@main')],
    ['floating major action reference', text => text.replace(/@v\d+\.\d+\.\d+/, '@v1')],
    ['short commit reference', text => text.replace(/@v\d+\.\d+\.\d+/, '@abcdef1')],
    ['disabled comments', text => text.replace("post-comment: 'true'", "post-comment: 'false'")],
    ['missing comment setting', text => text.replace(/^.*post-comment:.*\n/m, '')],
    ['duplicate action input', text => text + "          post-comment: 'false'\n"],
    ['duplicate trigger key', text => text + 'on:\n  push:\n'],
    ['YAML anchor', text => text.replace('  valun-gate:', '  valun-gate: &gate')],
    ['YAML alias', text => text + '  copied-job: *gate\n'],
    ['YAML merge key', text => text + '  <<: *gate\n'],
    ['multiline scalar', text => text.replace('name: Valun PR Gate', 'name: |\n  Valun PR Gate')],
    ['folded scalar', text => text.replace('name: Valun PR Gate', 'name: >\n  Valun PR Gate')],
    ['tab indentation', text => text.replace('  valun-gate:', '\tvalun-gate:')],
    ['PR-controlled checkout reference', text => text.replace(/fitzss\/valun-open@v\d+\.\d+\.\d+/, 'fitzss/valun-open@${{ github.event.pull_request.head.sha }}')],
    ['untrusted payee expression', text => text.replace("payee: 'vector-issuer'", "payee: '${{ github.event.pull_request.title }}'")],
    ['untrusted extra action input', text => text + "          server: '${{ github.event.pull_request.title }}'\n"],
    ['secret-bearing action input', text => text + "          token: '${{ secrets.VALUN_TOKEN }}'\n"],
  ]) {
    test(`unsafe workflow rejects ${name}`, async () => {
      const report = await expectGrade(alteredWorkflow(mutate), 'misconfigured');
      assert.ok(report.checks.some(entry => entry.status === 'fail'));
    });
  }

  for (const invalid of ['', 'missing-slash', 'a/b/c', '../repo', 'owner/..', 'owner/repo;echo', 'https://github.com/a/b']) {
    test(`invalid repository ${JSON.stringify(invalid)} fails closed`, async () => {
      const options = baseline(); options.repo = invalid;
      options.requestJson = () => { throw new Error('must reject before transport'); };
      await expectGrade(options, 'misconfigured');
    });
  }
  test('ANSI, C1, bidi and newline controls are stripped from repository output', async () => {
    const options = baseline(); options.repo = '\x1b[31m' + repo + '\x1b[0m\x85\u202e\n';
    const report = await expectGrade(options, 'ready');
    assert.equal(report.repo, repo);
    assert.ok(!/[\x1b\x85\u202e]/.test(reportJson(report)));
  });
  for (const invalid of ['file:///etc/passwd', 'https://user:secret@example.org', 'https://example.org?token=secret', 'https://example.org#fragment', 'https://example.org\\evil']) {
    test(`invalid server ${JSON.stringify(invalid)} fails closed`, async () => {
      const options = baseline(); options.server = invalid;
      await expectGrade(options, 'misconfigured');
    });
  }

  test('a missing signed counter needs counter setup', async () => {
    const options = baseline(); options.counters = [];
    const report = await expectGrade(options, 'needs_counter');
    assert.ok(report.next_commands.length > 0);
  });
  for (const [name, mutate, id] of [
    ['inactive counter', counter => { counter.active = false; }, 'counter.active'],
    ['counter at capacity', counter => { counter.stats.capacity_available = 0; counter.stats.open_presentments = 5; }, 'counter.capacity'],
    ['dishonored presentment', counter => { counter.stats.dishonored_presentments = 1; }, 'counter.sla'],
  ]) {
    test(`${name} prevents readiness`, async () => {
      const options = baseline(); mutate(options.counters[0]);
      const report = await expectGrade(options, 'needs_counter');
      assert.equal(check(report, id).status, 'fail');
    });
  }
  test('expiry is evaluated at the injected time', async () => {
    const options = baseline(); options.bills = [];
    options.now_ms = Date.parse(options.counters[0].counter.expires_at);
    const report = await expectGrade(options, 'needs_counter');
    assert.equal(check(report, 'counter.expiry').status, 'fail');
  });
  for (const [name, changes, grade] of [
    ['future due time', {sla_due_at: new Date(now + 1).toISOString()}, 'ready'],
    ['exactly due time', {sla_due_at: new Date(now).toISOString()}, 'ready'],
    ['past due time', {sla_due_at: new Date(now - 1).toISOString()}, 'needs_counter'],
    ['server overdue flag', {sla_due_at: new Date(now + 1).toISOString(), overdue: true}, 'needs_counter'],
    ['missing due time', {}, 'needs_counter'],
    ['invalid due time', {sla_due_at: 'tomorrow'}, 'needs_counter'],
    ['late delivery', {state: 'delivered_late'}, 'needs_counter'],
    ['protest', {state: 'protested'}, 'needs_counter'],
    ['honored delivery', {state: 'honored'}, 'ready'],
  ]) {
    test(`presentment ${name} is reflected in SLA readiness`, async () => {
      const options = baseline();
      options.presentments = [{counter_id: options.counters[0].counter.counter_id, state: 'open', ...changes}];
      const report = await expectGrade(options, grade);
      assert.equal(check(report, 'counter.sla').status, grade === 'ready' ? 'pass' : 'fail');
    });
  }
  test('late history at another counter of the same issuer prevents readiness', async () => {
    const options = baseline();
    options.presentments = [{counter_id: 'vctr_0000000000000000', issuer: options.bills[0].issuer, state: 'delivered_late'}];
    await expectGrade(options, 'needs_counter');
  });
  for (const [name, history] of [
    ['non-object', [null]], ['missing state', [{counter_id: 'vctr_3535353535353535'}]],
    ['unknown state', [{counter_id: 'vctr_3535353535353535', state: 'unknown'}]],
    ['non-text counter id', [{counter_id: 42, state: 'honored'}]],
  ]) {
    test(`malformed ${name} presentment history fails closed`, async () => {
      const options = baseline(); options.presentments = history;
      await expectGrade(options, 'misconfigured');
    });
  }
  for (const [name, mutate] of [
    ['signature', counter => { counter.signature = '00'.repeat(65); }],
    ['issuer key', counter => { counter.issuer.pubkey = '02' + '00'.repeat(32); }],
    ['network', counter => { counter.network = 'valun-pilot-1'; }],
    ['capacity', counter => { counter.max_concurrent_presentments += 1; }],
    ['service price', counter => { counter.services[0].price += 1; }],
  ]) {
    test(`counter ${name} tampering fails signature validation`, async () => {
      const options = baseline(); mutate(options.counters[0].counter);
      await expectGrade(options, 'misconfigured');
    });
  }
  test('a counter with a different issuer id cannot satisfy the open bill', async () => {
    const options = baseline(); options.counters[0].counter.issuer.id = 'vp_000000000000';
    await expectGrade(options, 'needs_counter');
  });
  for (const [name, mutate] of [
    ['signature', bill => { bill.signature = '00'.repeat(65); }],
    ['amount', bill => { bill.amount += 1; }],
    ['counter id', bill => { bill.counter_id = 'vctr_0000000000000000'; }],
    ['issuer id', bill => { bill.issuer.id = 'vp_000000000000'; }],
    ['network', bill => { bill.network = 'valun-pilot-1'; }],
  ]) {
    test(`open bill ${name} tampering fails validation`, async () => {
      const options = baseline(); mutate(options.bills[0]);
      await expectGrade(options, 'misconfigured');
    });
  }

  test('canonical reports recursively sort object keys', () => {
    assert.equal(reportJson({z: [{b: 2, a: 1}], a: true}), '{"a":true,"z":[{"a":1,"b":2}]}');
  });
  test('canonical reports escape Unicode as ASCII including surrogate pairs', () => {
    assert.equal(reportJson({text: '\u00e9\ud83d\ude00'}), '{"text":"\\u00e9\\ud83d\\ude00"}');
  });

  for (const {name, options} of parityInputs()) {
    test(`Python and JavaScript produce byte-identical ${name} reports`, async () => {
      assert.equal(reportJson(await doctorRepository(options)), pythonReport(options));
    });
  }
}
