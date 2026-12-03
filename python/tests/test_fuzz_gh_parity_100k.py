"""Seeded GitHub protocol differential fuzzing, with no network or scratch files.

CI runs 2,500 cases. Reproduce the full sweep from the repository root with:
    PYTHONPATH=python/src python python/tests/test_fuzz_gh_parity_100k.py --cases 100000

Each batch sends one JSON array over stdin to one Node process and reads one
JSON array from stdout (10,000 cases/process for the full sweep). Exceptions
compare by public error code, or by rejection for untyped argument errors;
successful reports and Markdown compare in full, without text normalization.

Python's evaluate_item_claim moved to presentment.py. Its JS equivalent is
gh.claimOfItem; evaluateItemClaim below only adapts their result containers and
claimant options, without implementing either client's claim-selection rules.
"""
import argparse
import copy
import json
import random
import shutil
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
from valun import gh, presentment  # noqa: E402

SEED = 0x46_100_000
CI_CASES = 2_500
BATCH_SIZE = 10_000
DEAL = 'vd_' + 'a' * 16
PRESENTMENT = 'vpr_' + 'b' * 16
URL = 'https://github.com/acme/widgets/issues/7'
T0, T1 = '2026-12-01T12:00:00Z', '2026-12-01T12:00:01Z'

NODE_RUNNER = r"""
import fs from 'node:fs';
import * as gh from './js/src/gh.js';
function evaluateItemClaim(c) {
  const names = c.names ?? [];
  const subject = names.length ? {id: names[0], handle: names[1] ?? names[0]} : null;
  const r = gh.claimOfItem(c.item, c.comments, c.truncated,
    {githubAuthor: c.author, subject});
  const {ambiguous_authors, ...claim} = r;
  return [claim, ambiguous_authors];
}
async function run(c) {
  try {
    let value;
    switch (c.op) {
      case 'claim_marker': value = gh.parseClaimMarker(c.text); break;
      case 'bond_marker': value = gh.parseBondMarker(c.text); break;
      case 'item_claim': value = evaluateItemClaim(c); break;
      case 'gate': {
        const callback = c.check === 'absent' ? null : (kind, id) => {
          if (c.check === 'throw') throw new Error('offline check failed');
          return c.result;
        };
        value = await gh.evaluatePrGate(c.pr, callback, c.allowed, c.min_bond);
        break;
      }
      case 'md_code': value = gh.mdCode(c.text, c.limit); break;
      case 'bounty': value = gh.renderBountyBillMarkdown(c.view, c.url, c.pin); break;
      case 'award': value = gh.renderAwardReceiptMarkdown(c.view, c.url, c.pin); break;
      case 'gate_markdown': value = gh.renderPrGateMarkdown(c.report, c.pin); break;
      case 'init': value = gh.buildRepoInitFiles(c.repo, c.payee,
        {minBondCredits: c.min_bond, counterHandle: c.counter, clientPin: c.pin}); break;
      default: throw new Error(`unknown operation: ${c.op}`);
    }
    return {value};
  } catch (e) {
    return {error: e.code ?? 'invalid_argument'};
  }
}
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const results = [];
for (const c of cases) results.push(await run(c));
process.stdout.write(JSON.stringify(results));
"""


def python_result(c):
    try:
        op = c['op']
        if op == 'claim_marker':
            value = gh.parse_claim_marker(c['text'])
        elif op == 'bond_marker':
            value = gh.parse_bond_marker(c['text'])
        elif op == 'item_claim':
            claim, ambiguous, _expected = presentment.evaluate_item_claim(
                c['item'], c['comments'], github_author=c['author'],
                claimant_names=c['names'], truncated=c['truncated'])
            value = [claim, ambiguous]
        elif op == 'gate':
            def callback(kind, ident):
                if c['check'] == 'throw':
                    raise RuntimeError('offline check failed')
                return c['result']
            value = gh.evaluate_pr_gate(c['pr'], None if c['check'] == 'absent' else callback,
                                        c['allowed'], c['min_bond'])
        elif op == 'md_code':
            value = gh.md_code(c['text'], c['limit'])
        elif op in ('bounty', 'award'):
            fn = gh.render_bounty_bill_markdown if op == 'bounty' else gh.render_award_receipt_markdown
            value = fn(c['view'], c['url'], c['pin'])
        elif op == 'gate_markdown':
            value = gh.render_pr_gate_markdown(c['report'], c['pin'])
        elif op == 'init':
            mb = c['min_bond']
            if isinstance(mb, float) and mb.is_integer():
                mb = int(mb)  # JSON.parse on the Node transport has one IEEE-754 Number type (1.0 === 1)
            value = gh.build_repo_init_files(c['repo'], c['payee'], min_bond_credits=mb,
                                             counter_handle=c['counter'], client_pin=c['pin'])
        else:
            raise AssertionError(f'unknown operation: {op}')
        # Only adapt Python containers to JSON, as the Node transport does.
        return json.loads(json.dumps({'value': value}, ensure_ascii=True))
    except (TypeError, ValueError, gh.vc.ValunError, gh.GitHubError) as exc:
        return {'error': getattr(exc, 'code', 'invalid_argument')}


def comment(login='alice-dev', body='Valun-Claim: alice', *, uid=1, edited=False, bot=False):
    return {'user': {'login': login, 'id': uid, 'type': 'Bot' if bot else 'User'}, 'body': body,
            'created_at': T0, 'updated_at': T1 if edited else T0, 'html_url': URL + '#issuecomment-1'}


def item_case(comments, *, item=None, author=None, names=None, truncated=False):
    return {'op': 'item_claim', 'item': {} if item is None else item, 'comments': comments,
            'author': author, 'names': [] if names is None else names, 'truncated': truncated}


def init_case(**changes):
    return {**dict(op='init', repo='acme/widgets', payee='alice', min_bond=None, counter=None,
                   pin=gh.CLIENT_PIN), **changes}


def regression_cases():
    """Fixed boundary witnesses precede the random corpus in both run sizes."""
    cases = [init_case(min_bond=1.0), init_case(min_bond=True), init_case(repo='../widgets'),
             item_case([comment(edited=True)]),
             item_case([comment(), comment('bob-dev', 'Valun-Claim: bob', uid=2)]),
             item_case([comment('zulu'), comment('alpha', uid=2)]),
             item_case([comment(), comment(body='Valun-Claim: bob')], names=['alice']),
             item_case([comment(body='Valun-Claim: !')]),
             item_case([], author='alice-dev'),
             item_case([comment()], item={'pull_request': None, 'user': {'login': 'bob-dev'}}),
             item_case([comment()], item={'pull_request': {}, 'user': {}}),
             item_case([comment()], truncated=True),
             item_case([comment('alice-dev', 'Valun-Claim: alice'),
                        comment('bob-dev', 'Valun-Claim: bob')]),
             item_case([comment(body='Valun-Claim: alice\nValun-Claim: bob')]),
             item_case([comment('noise', 'ordinary comment')] * 299 + [comment()], truncated=True),
             item_case([comment('noise', 'ordinary comment')] * 299 + [comment()], truncated=False),
             item_case([None, False, [], comment()])]
    for end in ('\n', '\r', '\u2028', '\u2029', '\u200b', '\x00', '\ud800', '\udfff'):
        cases += [init_case(payee='alice' + end), init_case(counter='alice' + end),
                  init_case(pin=gh.CLIENT_PIN + end), init_case(repo='acme/widgets' + end),
                  {'op': 'claim_marker', 'text': 'Valun-Claim: alice' + end},
                  {'op': 'bond_marker', 'text': 'Valun-Bond: ' + DEAL + end}]
    for text in ('Valun-Claim: ALICE', 'Valun-Claim: alice\nValun-Claim: bob',
                 '```\nValun-Claim: alice\n```', '~~~text\nValun-Claim: alice\n~~~',
                 '    Valun-Claim: alice', '\tValun-Claim: alice', '> Valun-Claim: alice',
                 '<!--\nValun-Claim: alice\n-->', '<!--x-->Valun-Claim: alice',
                 '```\n<!--\n```\nValun-Claim: alice',
                 '\U0001f680' * 65_516 + '\nValun-Claim: alice',
                 'x' * 65_536 + '\nValun-Claim: alice',
                 'x' * 65_517 + '\nValun-Claim: aliceX'):
        cases.append({'op': 'claim_marker', 'text': text})
    for text in ('`', '``a```', '\x1b[31m@alice\x00', '\ud800x\udfff', '\U0001f680' * 310):
        cases.append({'op': 'md_code', 'text': text, 'limit': 4})
    cases.append({'op': 'md_code', 'text': '`' * 299 + 'x' + '`' * 300, 'limit': 600})
    for prefix in ('x', '\U0001f680', '\ud800'):
        cases.append({'op': 'bond_marker', 'text': prefix * 65_511 + '\nValun-Bond: ' + DEAL})
    for minimum in (True, False, 0, 1, 1.0, 0.5, -1):
        cases.append({'op': 'gate', 'pr': {'number': 7, 'body': 'Valun-Bond: ' + DEAL},
                      'allowed': [], 'min_bond': minimum, 'check': 'return',
                      'result': {'ok': True, 'amount': minimum, 'reason': '\x1b[31m checked\ud800'}})
    return cases


def make_cases(count):
    rng = random.Random(SEED)
    cases = regression_cases()[:count]
    fixed_count = len(cases)
    vectors = json.loads((ROOT / 'spec' / 'vectors' / 'wave33.json').read_text(encoding='utf-8'))['cases']
    bills = {op: [v['args'] for v in vectors if v['kind'] == kind]
             for op, kind in [('bounty', 'bounty_markdown'), ('award', 'award_markdown')]}
    choose = rng.choice
    edges = [None, False, True, 0, 1, 1.0, -1, 0.5, 1_000_000, 1_000_001, 2**53 - 1, 2**53, '1', [], {}]
    tails = ['', '', '\n', '\r', '\u2028', '\u2029', '\u200b', '\ufeff', '\x00', '\x1b', '\ud800', '\udfff']
    atoms = ['alice', 'bob', '`', '```', '~~~~', '\t', '\n', ' ', '\x1b[31m', '\x00',
             '\u200b', '\u202e', '\u2028', '\ufeff', '\ud800', '\udfff', '\U0001f680', '@all', '<!--', '-->']

    def text():
        return ''.join(choose(atoms) for _ in range(rng.randrange(1, 15)))

    def marker(bond=False):
        key, value = choose([('Valun-Bond:', DEAL), ('Valun-Presentment:', PRESENTMENT)]) if bond else (
            'Valun-Claim:', choose(['alice', 'BOB', 'vp_' + 'a' * 12, 'x', 'a' * 25, 'alice bob', '']))
        key = choose([key, key.lower(), key.upper()])
        line = key + choose([' ', '\t', '']) + value + choose(tails)
        variant = rng.randrange(12)
        if variant == 0:
            return choose([None, False, 7, [], {}])
        if variant == 1:
            return choose(['```', '~~~', '````', '   ~~~text']) + '\n' + line + '\n' + choose(['```', '~~~', '````'])
        if variant == 2:
            return choose(['    ', '\t', '> ', '  > ']) + line
        if variant == 3:
            return '<!--' + choose(['', '\n']) + line + '\n-->'
        if variant == 4:
            return '<!--x-->' + line + '<!--end-->'
        if variant == 5:
            return line + '\n' + key + ' ' + choose([value, 'bob', DEAL, PRESENTMENT])
        return choose(['', '\r\n', 'prose\n', '\ud800\n', '\U0001f680\n']) + line

    # Nine entry points, weighted toward parser and gate inputs to keep CI fast.
    ops = (['claim_marker', 'bond_marker', 'item_claim', 'gate', 'md_code', 'init'] * 3
           + ['bounty', 'award', 'gate_markdown'])
    while len(cases) < count:
        op = ops[(len(cases) - fixed_count) % len(ops)]
        if op in ('claim_marker', 'bond_marker'):
            c = {'op': op, 'text': marker(op == 'bond_marker')}
        elif op == 'md_code':
            c = {'op': op, 'text': choose([text(), text() * 50, None, False, {}]),
                 'limit': choose([1, 2, 3, 40, 300, 1.0, True, 0, -1, 0.5, '3'])}
        elif op == 'item_claim':
            rows = [comment(choose(['alice-dev', 'ALICE-dev', 'bob-dev', 'zulu', 'alpha', 'helper[bot]', 'bad\n']),
                            marker(), uid=choose([1, 2, 3, True, 1.0, None]),
                            edited=rng.randrange(4) == 0, bot=rng.randrange(6) == 0)
                    for _ in range(rng.randrange(6))]
            item = comment(choose(['alice-dev', 'bob-dev']), marker(), edited=True)
            if rng.randrange(2):
                item['pull_request'] = choose([{}, None, False])
            c = item_case(rows, item=item, author=choose([None, None, 'alice-dev', 'helper[bot]']),
                          names=choose([[], [], ['alice'], ['vp_' + 'a' * 12, 'bob']]),
                          truncated=rng.randrange(5) == 0)
        elif op == 'gate':
            pr = {'number': choose([1, 1.0, True, 0, -1, None, 2_147_483_648]),
                  'user': {'login': choose(['alice-dev', 'alice-dev' + choose(tails), None])},
                  'author_association': choose(['OWNER', 'MEMBER', 'COLLABORATOR', 'NONE', 'FIRST_TIMER', 'owner',
                                               'OWNER' + choose(tails)]),
                  'base': {'repo': {'full_name': choose(['acme/widgets', '../repo', 'acme/widgets' + choose(tails)])}},
                  'html_url': 'https://github.com/acme/widgets/pull/7' + choose(tails),
                  'body': choose([marker(True), 'Valun-Bond: ' + DEAL, 'Valun-Claim: alice'])}
            c = {'op': op, 'pr': pr, 'check': choose(['absent', 'return', 'return', 'throw']),
                 'result': choose([None, True, [], {}, {'ok': True, 'amount': choose(edges), 'reason': text()},
                                   {'ok': choose(edges), 'reason': text(), 'amount': choose(edges)}]),
                 'allowed': choose([None, [], ['OWNER', 'MEMBER', 'COLLABORATOR'], ['NONE'], 'OWNER']),
                 'min_bond': choose(edges)}
        elif op == 'init':
            c = init_case()
            key = choose(['repo', 'payee', 'min_bond', 'counter', 'pin'])
            c[key] = choose({'repo': ['acme/widgets', '../widgets', './repo', 'acme/..', 'acme/../x',
                                      'acme\\repo', '/tmp/x', 'acme/widgets' + choose(tails)],
                             'payee': ['alice', 'vp_' + 'a' * 12, 'Alice', '${{ secrets.TOKEN }}', 'alice' + choose(tails)],
                             'min_bond': edges, 'counter': [None, 'alice', 'a', 'alice' + choose(tails)],
                             'pin': [gh.CLIENT_PIN, 'valun[gh]==1.2.3', 'valun==1.2.3' + choose(tails), None]}[key])
        elif op == 'gate_markdown':
            c = {'op': op, 'pin': choose([gh.CLIENT_PIN, gh.CLIENT_PIN + choose(tails)]),
                 'report': {'verdict': choose(list(gh.GATE_VERDICTS) + [None, [], {}]),
                            'author': 'alice-dev' + choose(tails), 'association': 'OWNER' + choose(tails),
                            'min_bond': choose(edges), 'bond': {'kind': 'deal', 'id': text(), 'code': 'ambiguous'},
                            'bond_check': {'amount': choose(edges), 'reason': text()},
                            'claim': {'ok': choose([True, False, 1, [], {}]), 'claim': text()}}}
        else:
            args = copy.deepcopy(choose(bills[op]))
            view = args['view']
            if isinstance(view, dict) and 'bill' in view:
                change = rng.randrange(7)
                if change == 0:
                    view['issuer_handle'] = 'alice' + choose(tails)
                elif change == 1:
                    view['portable_cover'] = {'guarantee_id': 'vg_' + 'a' * 16 + choose(tails),
                                              'backer': {'handle': 'bob' + choose(tails)},
                                              'cap': choose(edges), 'state': 'active' + choose(tails)}
                elif change == 2:
                    view['counter'] = {'active': choose([False, 0, [], True]), 'response_sla_hours': choose(edges),
                                       'honored_presentments': choose(edges), 'dishonored_presentments': choose(edges)}
                elif change == 3:
                    view['award'] = {'deal_id': DEAL + choose(tails), 'claimant_handle': 'alice' + choose(tails),
                                     'claimant_id': 'vp_' + 'a' * 12, 'pr_url': URL + choose(tails),
                                     'merge_sha': 'abcdef1234' + choose(tails), 'awarded_at': choose([T0, T1, 'x'])}
                elif change == 4:
                    view['bill'][choose(['title', 'deliverable', 'verify_hint', 'redeemable_summary'])] = text()
                elif change == 5:
                    view['lifecycle_stage'] = choose([None, [], {}, 'awarded', 'expired'])
            c = {'op': op, 'view': view, 'url': (args.get('url') or '') + choose(tails),
                 'pin': choose([gh.CLIENT_PIN, gh.CLIENT_PIN, gh.CLIENT_PIN + choose(tails)])}
        cases.append(c)
    # JSON combines an explicit UTF-16 surrogate pair into one code point in
    # Python too. Give both clients the same JSON value; lone surrogates remain.
    return json.loads(json.dumps(cases, ensure_ascii=True))


def same_json(left, right):
    """JSON numbers compare by value, but true/false must never equal 1/0."""
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(same_json(left[k], right[k]) for k in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(same_json(a, b) for a, b in zip(left, right))
    return left == right


def run_differential(count, *, progress=False):
    node = shutil.which('node')
    if node is None:
        raise AssertionError('Node is required for the GitHub differential suite')
    cases = make_cases(count)
    counts, splits, batches = Counter(), [], 0
    for start in range(0, count, BATCH_SIZE):
        batch = cases[start:start + BATCH_SIZE]
        proc = subprocess.run([node, '--input-type=module', '-e', NODE_RUNNER], cwd=ROOT,
                              input=json.dumps(batch, ensure_ascii=True).encode('ascii'),
                              capture_output=True, timeout=240)
        if proc.returncode:
            raise AssertionError(proc.stderr.decode('utf-8', errors='replace'))
        actual = json.loads(proc.stdout)
        if len(actual) != len(batch):
            raise AssertionError(f'Node returned {len(actual)} results for {len(batch)} inputs')
        for offset, (case, js_result) in enumerate(zip(batch, actual)):
            py_result = python_result(case)
            counts[case['op']] += 1
            if not same_json(py_result, js_result):
                splits.append((start + offset, case, py_result, js_result))
        batches += 1
        if progress:
            print(f'{start + len(batch):,}/{count:,} cases; {len(splits):,} splits', flush=True)
    if splits:
        samples = []
        seen = Counter()
        for split in splits:
            op = split[1]['op']
            if seen[op] < 3:
                samples.append(split)
            seen[op] += 1
        examples = '\n'.join(json.dumps({'index': i, 'case': c, 'python': p, 'js': j}, ensure_ascii=True)
                             for i, c, p, j in samples)
        raise AssertionError(f'{len(splits)} splits in {count} cases (seed {SEED}); {dict(seen)}; samples:\n{examples}')
    return counts, batches


class GitHubParityFuzzTest(unittest.TestCase):
    def test_2500_deterministic_cases(self):
        counts, batches = run_differential(CI_CASES)
        self.assertEqual(sum(counts.values()), CI_CASES)
        self.assertEqual(set(counts), {'claim_marker', 'bond_marker', 'item_claim', 'gate', 'md_code',
                                     'bounty', 'award', 'gate_markdown', 'init'})
        self.assertEqual(batches, 1)

        # Pin the intended behavior as well as cross-language agreement.
        self.assertFalse(same_json({'ok': True}, {'ok': 1}))
        self.assertIn("min-bond: '1'", python_result(init_case(min_bond=1.0))['value']['files'][gh.INIT_WORKFLOW_PATH])
        self.assertEqual(python_result(init_case(min_bond=True)), {'error': 'bad_arguments'})
        self.assertEqual(python_result(item_case([comment(edited=True)]))['value'][0]['code'], 'edited')
        self.assertEqual(python_result(item_case([comment(), comment(body='Valun-Claim: bob')],
                                                names=['alice']))['value'][0]['code'], 'not_found')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=int, default=CI_CASES)
    args = parser.parse_args()
    if args.cases < CI_CASES:
        parser.error(f'--cases must be at least {CI_CASES}')
    counts, batches = run_differential(args.cases, progress=True)
    print(f'{args.cases:,} cases, 0 splits, {batches} Node processes; seed={SEED}; {dict(counts)}')
