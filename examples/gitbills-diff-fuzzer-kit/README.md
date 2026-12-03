# GitBills differential fuzzer kit

A Python 3.10+ differential fuzzer using only the standard library. Generate
adversarial JSON, compare two JSONL programs in batches, shrink a divergence,
and produce a replayable evidence packet. Node is optional.

Run these commands from the repository root. `-B` prevents bytecode files.

## Five-kilobyte demo

```sh
python -B examples/gitbills-diff-fuzzer-kit/fuzzer_kit.py demo --out diff-fuzzer-evidence
```

The demo compares the included reference and deliberately buggy Python oracles
on a nested input larger than 5 KB. The reference rejects U+0000 in strings or
object keys; the buggy implementation skips that check. Escaped NUL is valid
JSON: this is an example application policy, not a JSON syntax rule. The
minimal case for this example is the one-line JSON string `"\u0000"`.

The demo succeeds when the saved divergence reproduces. Generated evidence
is written only to the chosen output directory. Choose a fresh output
directory for each run; existing packet files are never overwritten.

## Compare programs

Commands are JSON arrays of arguments and are launched without a shell.
For example, in Bash/WSL:

```sh
python -B examples/gitbills-diff-fuzzer-kit/fuzzer_kit.py fuzz \
  --left '["python","-B","examples/gitbills-diff-fuzzer-kit/sample_oracle.py","reference"]' \
  --right '["python","-B","examples/gitbills-diff-fuzzer-kit/sample_oracle.py","buggy"]' \
  --seed 41 --count 250 --kind mixed --batch-size 64 --timeout 2 \
  --out diff-fuzzer-python-evidence
```

Use the intended interpreter in the argument arrays. On PowerShell, avoid
native argument quoting differences by building argument lists in Python,
as below. Any executable can participate through the JSONL protocol.

### Python versus Node, without another source file

Run this Python snippet from the checkout root. The sample emits the Node
adapter's source; `node -e` runs it directly. The evidence retains the full
argument list, including the source, for replay.

```python
import json
from pathlib import Path
import subprocess
import sys

folder = Path('examples/gitbills-diff-fuzzer-kit').resolve()
kit = folder / 'fuzzer_kit.py'
sample = folder / 'sample_oracle.py'
source = subprocess.check_output(
    [sys.executable, '-B', str(sample), 'node-source'], text=True
)
left = [sys.executable, '-B', str(sample), 'reference']
right = ['node', '-e', source, 'sample_oracle', 'buggy']
# The label occupies argv[1]; the Node oracle reads its mode at argv[2].
output = Path('diff-fuzzer-node-evidence').resolve()
result = subprocess.run([
    sys.executable, '-B', str(kit), 'fuzz',
    '--left', json.dumps(left), '--right', json.dumps(right),
    '--seed', '41', '--count', '250', '--kind', 'mixed',
    '--timeout', '2', '--out', str(output),
], check=False)
print('Fuzz exit:', result.returncode, 'Evidence:', output)
```

`fuzz` exits 1 for a divergence, 0 when every comparison is healthy and agrees,
and 2 for an error or inconclusive run. Successful `demo` and `replay` exit 0.
Identical failures in both programs are inconclusive.

## JSONL protocol and execution bounds

- Input: one JSON value per stdin line. ASCII escapes keep newlines, NUL,
  astral characters, and lone surrogates within one physical line.
- Output: exactly one JSON value per input, in the same order. Write
  diagnostics to stderr. Finish all responses before exiting.
- Cases must behave independently. Failed batches are bisected and retried;
  stateful programs need an adapter that resets state between cases.
- Each batch has a timeout and bounded captured output. Malformed JSON,
  missing/extra responses, nonzero exits, overflow, and timeout are outcomes.
- These are process bounds, not an OS sandbox. Commands run with the local
  account's permissions. Windows descendant-process cleanup is best effort;
  run adapters that keep their work within the process being managed.

`--batch-size` amortizes process startup. `--timeout` applies to a batch;
reduce the batch size for expensive cases. Preserve the seed, kind, kit
version, runtime versions, commands, and working directory for replay.

Generator kinds: `mixed`, `json`, `unicode`, `number`, `url`, and `diff`.
Generation and mutation cover nested arrays/objects; combining marks, bidi
controls, NUL, astral characters and lone surrogates; signed zero, boundaries
near 2**53 and 2**63, and subnormal floats; URLs; and unified diffs. URLs are
data and are never fetched. Diffs are data and are never applied.

## Signatures and shrinking

The signature identifies the first divergence in deterministic object-key/list
order. It records the output path and mismatch kind: type, object keys, array
length/direction, or scalar value. Scalar signatures include left/right types
but omit the differing leaf values. Object-key signatures retain the exact
unmatched keys. Failed-process signatures retain status and exit code;
stderr and timing are excluded. Signed zero is distinguishable.

"Exact" means equality of this canonical signature, not equality of every
original output byte. Pass a stronger JSON signature from a custom predicate
to `shrink_counterexample` when output values must remain identical.

The reducer removes nested structure, promotes children, deletes string/line
chunks, and simplifies scalars while retaining the signature. A completed run
is **1-minimal under the implemented reduction grammar**, not a proof of the
globally smallest input. Exhausting `--max-shrink-calls` or `--shrink-seconds`
reports an incomplete shrink. An in-flight comparison may finish after the
shrink-time budget, bounded by its process timeout. Retain the completeness
flag when reporting results.

### Python API

```python
import sys
sys.path.insert(0, 'examples/gitbills-diff-fuzzer-kit')
from fuzzer_kit import CommandRunner, DifferentialRunner, FuzzGenerator, shrink_counterexample

# left and right are argument lists, as in the Node example above.
runner = DifferentialRunner(CommandRunner(left), CommandRunner(right))
cases = FuzzGenerator(seed=41).cases(250, kind='mixed')
failure = next(item for item in runner.compare(cases) if item.diverged)
reduced = shrink_counterexample(
    failure.value,
    lambda value: runner.compare([value])[0].signature,
    signature=failure.signature,
    max_calls=2000,
    time_budget=10,
)
print(repr(reduced.value), reduced.complete, reduced.calls)
```

For exact successful output values, use a predicate that returns
`{'left': comparison.left.value, 'right': comparison.right.value}` only when
`comparison.healthy and comparison.diverged`, and returns `None` otherwise.
The reducer compares that entire JSON signature. Predicate inputs are copied;
the caller's original input is preserved.

## Replay and evidence

| File | Purpose |
| --- | --- |
| `counterexample.json` | Minimized input as one JSON line. |
| `evidence.json` | Seed/index, generation mode/kind/count, input/hash, signature, argv, cwd, outcomes, and shrink metadata. |
| `test_counterexample.py` | Deterministic regression test using the saved input and commands. |
| `pr-description.md` | Ready-to-paste GitBills PR description. |
| `self-check.json` | Genuine offline Valun audit, or explicit unavailable status. |

With variables from the Node example, replay the full packet:

```python
subprocess.run([
    sys.executable, '-B', str(kit), 'replay',
    '--case', str(output / 'evidence.json'),
], check=True)
```

`evidence.json` replay restores its saved commands, working directory, timeout,
and batch size and checks the saved exact signature. Explicit `--left`,
`--right`, `--timeout`, or `--batch-size` arguments override those settings.
Replaying only `counterexample.json` requires `--left` and `--right` and checks
for any divergence unless `--signature` is given. Use `--raw-case` to interpret
even a packet-shaped JSON object as an ordinary input value.
The same seed, kind and count regenerate the search sequence; replay reruns
the recorded input directly.

Before fixing the bug, reproduce it:

```sh
python -B diff-fuzzer-evidence/test_counterexample.py --reproduce
```

After fixing it, run the same test without `--reproduce`. The default
assertion requires agreement and fails while the bug remains. Review saved
executable paths before moving the test into another checkout. The generated
test imports this kit's `fuzzer_kit.py`; it records the original absolute path.
Set the environment variable `FUZZER_KIT` to the new path when moving it.

When the local Valun SDK is available, the self-check calls
`gh.audit_pull_request(diff_text=...)` on the actual generated regression
test diff, without network access. The `valun-gh-pr-audit/1` report contains
`protocol`, `verdict`, `repo`, `number`, `patch_audit`, and `pr_gate`; the
nested harness report binds the patch hash. If unavailable, the kit reports
that status instead of fabricating a clean audit. A clean static audit is
not proof that the bug is fixed or that a PR has been accepted.

## Test the kit

```sh
python -B -m unittest discover -s python/tests -p test_diff_fuzzer_kit.py -v
```

The tests use the standard library and exercise actual Python subprocesses.
Node integration runs when Node is installed.
