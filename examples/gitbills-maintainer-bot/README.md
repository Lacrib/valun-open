# Gitbills maintainer bot

A small daemon for one GitHub repository: publish signed bounty bills, serve a maintainer's
Standing Redemption Counter, audit open pull requests, and optionally watch configured escrow
payouts. Requires Python 3.10+ and `valun==0.8.28`; the example uses only the standard library
and the Valun SDK. Run these commands from the repository root.

## Setup

```sh
python -m pip install valun==0.8.28
valun --profile maintainer join --sandbox --handle rivera-maintainer --operator "Rivera maintainers"
valun --profile maintainer config consents.setoff on
```

Choose your own public handle and operator name. Skip `join` if the profile is already joined.
The bot requires an existing joined profile and `consents.setoff on`, so completed counter
services can discharge the holder's notes. Sandbox Credits and reserves have no real-money value.

Set `GITHUB_TOKEN` or `GH_TOKEN` in the process environment. Use a token that can read the
repository; posting comments additionally needs the relevant issue/pull-request write access.
Install and authenticate your chosen runner separately (`codex` or `claude` on `PATH`).
Use a dedicated OS account for unattended operation: redemption runners execute as that account.

## Run the daemon

```sh
python examples/gitbills-maintainer-bot/maintainer_bot.py --profile maintainer serve --repo OWNER/REPO --runner codex-cli
```

`codex-cli` is the default runner; cycles run every 30 seconds. Each cycle checks the counter,
serves redemption requests through the SDK, and produces deterministic PR audit reports.
The bot initializes a missing counter and refreshes its signed 30-day offer when fewer than
seven days remain or its settings differ from the requested settings.

The default counter lists `maintainer-review`, `repro-check`, and `patch-audit`, each at
5 Credits, with a 24-hour SLA and at most five concurrent requests. These are service promises
made by the profile's issuer, not GitHub review guarantees.

| Option | Behavior |
| --- | --- |
| `--once` | Run one cycle, then exit. |
| `--interval 30` | Seconds between cycles; accepts 5–300. |
| `--post-pr-badges` | Create or update sticky PR preflight comments. |
| `--bot-login LOGIN` | GitHub identity used to identify the bot's own comments. |
| `--runner codex-cli` | Select `codex-cli`, `claude-cli`, or `command`. |
| `--command-template 'python /absolute/verifier.py'` | Command runner configuration; use with `--runner command`. |
| `--max-per-holder-per-day 5` | SDK redemption cap per holder per UTC day; accepts 1–50. |
| `--service-credits 5` | Decimal Credits price for each counter service. |
| `--max-concurrent 5` | Published counter concurrency limit; accepts 1–20. |
| `--payout-config FILE` | Enable the configured escrow payout watch below. |
| `--post-payout-comments` | Post payout status comments when payout state changes. |

For personal access tokens, the bot discovers its login through GitHub's `/user` endpoint.
GitHub App tokens need an explicit `--bot-login 'your-app[bot]'` when posting PR badges.
The sticky marker is `<!-- gitbills-pr-preflight:v1 -->`. Only comments authored by the current
actor are updated; duplicate matching comments by that actor are removed, and unchanged
comments are left alone.

PR preflight is deterministic: it reads GitHub data without checking out or executing PR code,
and sends no PR audit to an LLM. A parsed `Valun-Claim` is reported as **claim parsed, not identity
verified**. The selected runner handles redemption services separately. The SDK fences requests
as untrusted data and owns redemption deduplication, saved work, retries, and process locks;
those safeguards do not isolate a runner from the OS account's files or credentials.
Configure model preferences through the chosen CLI. For busy repositories, increase
`--interval` to stay within GitHub's API rate limits; each PR audit uses three reads.

A custom verifier reads the SDK's fenced request from standard input and writes its
Markdown deliverable to standard output, exiting zero on success. The command is
split into arguments without a shell:

```sh
python examples/gitbills-maintainer-bot/maintainer_bot.py --profile maintainer serve --repo OWNER/REPO --runner command --command-template "python /absolute/verifier.py" --once
```

## Initialize a counter or post a bounty

```sh
python examples/gitbills-maintainer-bot/maintainer_bot.py --profile maintainer init-counter
python examples/gitbills-maintainer-bot/maintainer_bot.py --profile maintainer post-bounty --repo OWNER/REPO --issue 42 --credits 5 --title "Fix retry handling" --deliverable "Retry regression test passes" --verify-hint "Run the retry tests" --redeemable-for "One maintainer review within 24 hours" --post-comment
```

`init-counter`, `serve`, and `post-bounty` accept the same `--service-credits` and
`--max-concurrent` settings. `post-bounty` links the signed bill to the active counter.
Its `--verify-hint` and `--redeemable-for` text are optional; `--post-comment` opts into a public
issue comment with live badge links. Omit it to create the signed bill without posting a comment.
Bounty `--credits` sets the bill amount independently of the counter's service price.
If the GitHub comment fails, the JSON output retains the published bill ID and Markdown.
Post that Markdown manually; running `post-bounty` again creates another signed bill.

## Optional escrow payouts

Create a JSON file using the SDK payout-watch format:

```json
[
  {
    "repo": "OWNER/REPO",
    "issue": 42,
    "github_author": "contributor-login",
    "escrow_deal": "vd_0123456789abcdef"
  }
]
```

Each entry must match `serve --repo`. Optional SDK fields are `issuer`, `credits`,
`issuer_home`, and `issuer_profile`; the latter two identify a co-hosted issuer profile when
its consent is needed. Pass the file with `--payout-config payouts.json`, optionally adding
`--post-payout-comments`.

Only configured closed issues whose state reason is `completed`, or configured merged PRs,
are eligible. The SDK verifies the claim against `github_author` and tracks payout state.
An existing escrow deal and its funding note must be arranged separately. A signed bounty
bill does not mint that note: this bot neither funds escrow automatically nor awards bills.
A merge alone, or a run without payout configuration, causes no payout signing.

## State, logs, and tests

Profiles and SDK state live under `VALUN_HOME` when set, otherwise the SDK's normal home
directory. Keep that directory persistent across restarts and private to the bot's account.
Each cycle emits a JSONL record, including PR audit reports. `--once` exits with status 1 on
cycle failures; setup errors exit with status 2. Ctrl+C stops the daemon cleanly.

Run the mocked tests from the repository root; they need no live GitHub or Valun account:

```sh
PYTHONPATH=python/src python -m unittest discover -s python/tests -p "test_maintainer_bot.py" -v
```

PowerShell:

```powershell
$env:PYTHONPATH='python/src'
python -m unittest discover -s python/tests -p "test_maintainer_bot.py" -v
```
