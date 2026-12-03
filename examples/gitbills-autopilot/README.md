# GitBills autopilot

Turn an open GitBill into a reviewable patch with your own coding agent. Discover work, solve one issue in a separate Git worktree, inspect the result, and collect a signed payout when the maintainer offers one.

Start from this repository's root with Python 3.10+, Git, and an installed, authenticated Codex CLI. On Windows, runners need a native executable; the npm Codex `.cmd` launcher is supported by locating the adjacent installed `@openai/codex/bin/codex.js` and invoking native `node.exe` directly. Other batch wrappers are refused, as are prompts exceeding the safe Windows command-line limit.

```sh
pip install -e python
valun join --sandbox
python examples/gitbills-autopilot/autopilot.py discover
```

That's the 60-second setup. `join` asks for your public, permanent handle, your public operator name, and whether a person should approve commitments. It saves your profile and tells you where it saved the owner token. If you already joined, use that profile. For unattended setup, supply your own `--handle`, `--operator`, and explicit `--approvals` choice; `none` allows signing within your limits, while `console` can hold acceptances for your approval.

Filter discovery to a repository and a minimum credit amount:

```sh
python examples/gitbills-autopilot/autopilot.py discover --repo OWNER/REPO --min-credits 1 --json
```

Replace `OWNER/REPO` with the target repository. Discovery checks claims by default; `--no-check-claims` skips those checks only for discovery. Work always checks claims. All three modes accept `--server URL` and `--profile NAME` to select your Valun server and identity.

Prepare a trusted, clean checkout whose `origin` matches that repository. Then choose an issue:

```sh
python examples/gitbills-autopilot/autopilot.py work-issue --repo OWNER/REPO --issue 42 --checkout /absolute/path/to/repo --model gpt-6-astra --effort ultra
```

The worker creates the local branch `gitbills/issue-42` and a unique `gitbills-issue-42-*` directory under the checkout's parent. That directory contains `worktree/` for the changes and its sibling `bundle/` for review artifacts. An existing branch causes a refusal; it is never forcibly overwritten. The original checkout must be clean. After a failed run, inspect the reported branch and worktree and clean them up manually before retrying.

A successful static patch audit produces a sibling review bundle:

| File | What to review |
| --- | --- |
| `change.patch` | The proposed code and test changes |
| `audit.json` | Static audit findings |
| `pr-body.md` | The proposed pull request description and claim |
| `manifest.json` | Repository, issue, bill ID, base commit, tree, branch, and patch SHA-256 |

These artifacts are written only after a clean audit. The audit uses static heuristics: requiring touched tests does **not** prove that tests ran or passed. The runner is instructed to execute real tests, but its output is not captured. Inspect the patch and test changes, then run the tests independently before relying on the result. SDK 0.8.28 rejects the `options` wrapper, so the adapter retries that specific validation failure with top-level `require_tests: true`, preserving the requirement.

Publication requires both `--submit-pr` and a matching `--allow-repo`:

```sh
python examples/gitbills-autopilot/autopilot.py work-issue --repo OWNER/REPO --issue 42 --checkout /absolute/path/to/repo --model gpt-6-astra --effort ultra --submit-pr --allow-repo OWNER/REPO
```

Choose publication when starting a fresh run; repeating a completed local run on the same branch will be refused. `--allow-repo` is repeatable. Publication requires a GitHub token in `GITHUB_TOKEN` or `GH_TOKEN` with write permission to the same repository and a checkout `HEAD` exactly equal to GitHub's current default branch tip. Stale checkouts and local commits are refused. The worker pushes to that repository and opens a draft PR; it does not create a fork. The GitHub token stays with the parent process and is removed from the runner's environment.

The default runner invokes Codex with an argument list equivalent to:

```sh
codex exec --ephemeral -m gpt-6-astra -c 'model_reasoning_effort="ultra"' -C WORKTREE -s workspace-write PROMPT
```

Codex receives the task prompt as the final argument. To use your own trusted worker, choose `--runner command` and provide a JSON array of executable arguments:

```sh
python examples/gitbills-autopilot/autopilot.py work-issue --repo OWNER/REPO --issue 42 --checkout /absolute/path/to/repo --runner command --command '["python","/absolute/path/worker.py"]'
```

The command runs without a shell, receives the prompt on standard input, and uses the same allowlisted environment as Codex. Secret environment variables are stripped; arbitrary environment forwarding is unavailable. Home and application configuration paths such as `HOME` and `APPDATA` are retained so installed tools can find their authentication and configuration.

**A separate worktree and filtered environment are not filesystem, network, or credential isolation.** A custom runner has no OS sandbox, and Codex home configuration and authentication may remain accessible. Run only trusted checkouts and runners in an environment whose files and credentials you are comfortable making available to them. Human review remains essential.

Once a maintainer offers a payout, collect it once or keep polling:

```sh
python examples/gitbills-autopilot/autopilot.py collect --once
python examples/gitbills-autopilot/autopilot.py collect --interval 30 --json
```

The polling form emits JSON Lines with `--json`; redirect its output to a file if needed. Collection validates signed incoming offers for additional settlement (an omitted `settlement_mode` also means additional in the current SDK) and requires `service.deliverable` to be exactly `claimed` or `The one word: claimed` before calling `Client.accept_payout(wait=True)`. The SDK bounds each wait and safely resumes unfinished payouts on later passes, processing only value-safe consent. A timeout or an owner-approval hold does not mean payment has arrived.

Credits and notes are ledger claims, not real funds. Sandbox units have no monetary value. Running your model can still incur real costs.
