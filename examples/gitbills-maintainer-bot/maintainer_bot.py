#!/usr/bin/env python3
"""Self-hosted GitBills counter and deterministic PR preflight (stdlib + valun).

Run --help for commands. Network mutations happen only from main or explicit
function calls; importing this example never opens a profile or starts a worker.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from valun import client as vc
from valun import counter_daemon as counter
from valun import gh
from valun import home
from valun import payout_watch
from valun import presentment


SITE = "https://valun.tech"
MARKER = "<!-- gitbills-pr-preflight:v1 -->"
PROTOCOL = "gitbills-maintainer-bot/1"
PAGE_SIZE = 100
MAX_PAGES = 100
LOGIN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:\[bot\])?")
SERVICES = (
    ("maintainer-review", "Maintainer review", "Written review of one supplied change within 24 hours"),
    ("repro-check", "Reproduction check", "Assess supplied reproduction evidence and report findings within 24 hours"),
    ("patch-audit", "Patch audit", "Audit one supplied patch and report findings within 24 hours"),
)


class BotError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def repo_name(value):
    if not presentment.repo_ok(value):
        raise argparse.ArgumentTypeError("repository must be OWNER/REPO")
    return value


def integer_between(low, high):
    def parse(value):
        try:
            n = int(value)
        except (ValueError, TypeError):
            raise argparse.ArgumentTypeError("expected a whole number") from None
        if not low <= n <= high:
            raise argparse.ArgumentTypeError(f"expected {low}..{high}")
        return n
    return parse


def credits(value):
    try:
        return presentment.parse_credits(value)
    except (ValueError, TypeError) as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def login_name(value):
    if not isinstance(value, str) or not LOGIN_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a GitHub login, optionally ending in [bot]")
    return value


def utc_now():
    return datetime.now(timezone.utc)


def iso_time(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def error_code(error):
    # Do not put arbitrary remote messages, holder text, or credentials in logs.
    code = getattr(error, "code", None)
    return code if isinstance(code, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", code) else type(error).__name__


def open_client(profile):
    client = vc.Client(home.profile_path(profile))
    if not client.participant_id or not client.store.secret():
        raise BotError("not_joined", "Join this profile with `valun --profile NAME join --sandbox` first.")
    # The profile selects the server; never redirect an existing signing identity.
    client._server_url()
    return client


def service_entries(price):
    return [dict(service=slug, title=title, deliverable=deliverable, price=price)
            for slug, title, deliverable in SERVICES]


def verified_counter(client, signed):
    body, signature = presentment.counter_body_of(signed)
    check = presentment.verify_counter(body, signature, client.network)
    if not check["ok"]:
        raise BotError("bad_counter", "The counter's signed body could not be verified.")
    if body["issuer"] != {"id": client.participant_id, "pubkey": client.pubkey}:
        raise BotError("wrong_counter_issuer", "The counter does not belong to this profile's current key.")
    return body


def init_counter(client, *, service_credits=5_000_000, max_concurrent=5, now=None):
    """Keep a verified counter, or publish a fresh 30-day certificate (<7 days left).

    Changed service prices/capacity also replace it. Old presentments retain their
    original certificate; SDK counter serving continues to handle those requests.
    """
    now = now or utc_now()
    services = service_entries(service_credits)
    # Validate all terms locally before a read or signature.
    client.build_counter(services, response_sla_hours=24,
                         max_concurrent_presentments=max_concurrent, ttl_days=30, now=now)
    view = client.counter_get(client.participant_id)
    if not isinstance(view, dict) or "counter" not in view:
        raise BotError("bad_counter_response", "Counter lookup returned an unreadable response.")
    body = verified_counter(client, view["counter"]) if view["counter"] is not None else None
    matches = body is not None and body["response_sla_hours"] == 24 and body["max_concurrent_presentments"] == max_concurrent
    if matches:
        # SDK adds a network unit to each service in the signed certificate.
        matches = [{k: s[k] for k in ("service", "title", "deliverable", "price")} for s in body["services"]] == services
    if body is not None:
        expires = datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00"))
    if body is not None and view.get("active") is True and matches and expires - now >= timedelta(days=7):
        action = "unchanged"
    else:
        # A new id is essential: counter ids are immutable certificates.
        published = client.counter_publish(services, response_sla_hours=24,
                                           max_concurrent_presentments=max_concurrent, ttl_days=30, now=now)
        # Re-read the active view: the publish response varies across SDK/server versions.
        view = client.counter_get(client.participant_id)
        if not isinstance(view, dict) or view.get("active") is not True:
            raise BotError("counter_not_active", "Published counter is not active; inspect `valun counter show`.")
        body = verified_counter(client, view.get("counter"))
        expected, _ = presentment.counter_body_of(published)
        if expected.get("counter_id") and body["counter_id"] != expected["counter_id"]:
            raise BotError("counter_changed", "Another publisher replaced the counter; run one maintainer bot per profile.")
        if (body["response_sla_hours"] != 24 or body["max_concurrent_presentments"] != max_concurrent
                or [{k: s[k] for k in ("service", "title", "deliverable", "price")} for s in body["services"]] != services
                or datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00")) - now < timedelta(days=7)):
            raise BotError("counter_changed", "Published counter does not have the requested terms.")
        action = "published"
    return {"action": action, "counter_id": body["counter_id"], "expires_at": body["expires_at"],
            "url": f"{SITE}/counter/{client.participant_id}", "response_sla_hours": 24}


class GitHub(gh.GitHubClient):
    """SDK transport for repository calls, plus PAT identity for sticky ownership."""
    def current_login(self):
        if not self.has_token:
            raise BotError("no_token", "Set GITHUB_TOKEN or GH_TOKEN to post comments.")
        request = urllib.request.Request("https://api.github.com/user", headers={
            "Accept": "application/vnd.github+json", "User-Agent": "gitbills-maintainer-bot",
            "X-GitHub-Api-Version": "2022-11-28"})
        request.add_unredirected_header("Authorization", f"Bearer {self._token}")
        try:
            # SDK opener verifies TLS and refuses all redirects.
            with self._opener.open(request, timeout=self.timeout) as response:
                if response.geturl() != "https://api.github.com/user":
                    raise BotError("redirected", "GitHub identity request was redirected.")
                raw = response.read(65_537)
            if len(raw) > 65_536:
                raise ValueError("identity response too large")
            return login_name(json.loads(raw)["login"])
        except urllib.error.HTTPError as e:
            e.close()
            raise BotError("github_identity", "Cannot read token identity; GitHub App tokens need --bot-login APP[bot].") from None
        except (OSError, ValueError, KeyError, TypeError, argparse.ArgumentTypeError):
            raise BotError("github_identity", "Cannot read GitHub identity; check token or set --bot-login.") from None


def pages(fetch):
    """Fail explicitly at the cap instead of silently treating a partial list as complete."""
    for page in range(1, MAX_PAGES + 1):
        rows = fetch(page)
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise BotError("bad_github_response", "Expected a GitHub list of objects.")
        yield from rows
        if len(rows) < PAGE_SIZE:
            return
    raise BotError("pagination_limit", "GitHub pagination limit reached; narrow the repository workload.")


def list_open_prs(github, repo):
    repo_name(repo)
    return list(pages(lambda page: github.request(
        "GET", f"/repos/{repo}/pulls?state=open&sort=created&direction=asc&per_page={PAGE_SIZE}&page={page}")))


def pr_comment(repo, number, report, head_sha):
    """Only bounded machine fields are rendered; no PR text or diff is echoed."""
    gate = report.get("pr_gate") or {}
    claim = gate.get("claim") or {}
    if claim.get("ok") is True:
        claim_status = gh.md_code(claim.get("claim", ""), 64) + " (marker parsed; identity not verified)"
    else:
        claim_status = {"not_found": "missing", "ambiguous": "ambiguous", "malformed": "malformed"}.get(claim.get("code"), "unreadable")
    badge = f"{SITE}/badge/pr/{repo}/{number}.svg"
    return "\n".join((MARKER, "### GitBills PR pre-flight", "",
                       f"[![Live GitBills PR status]({badge})](https://github.com/{repo}/pull/{number})", "",
                       f"Deterministic audit: **{report['verdict']}** (`valun-gh-pr-audit/1`).",
                       f"Patch: **{report['patch_audit']['verdict']}**. Gate: **{gate.get('verdict', 'unavailable')}**.",
                       f"Valun-Claim: {claim_status}", f"Audited head: `{head_sha}`.", "",
                       "Static preflight only; no PR code was executed. A clean result is not approval or payment."))


def upsert_pr_comment(github, repo, number, body, bot_login):
    """Update one owned sticky comment; remove owned duplicates, leave other authors alone."""
    repo_name(repo)
    login_name(bot_login)
    comments = list(pages(lambda page: github.list_issue_comments(repo, number, page=page, per_page=PAGE_SIZE)))
    owned = [c for c in comments if isinstance(c.get("body"), str) and c["body"].startswith(MARKER)
             and isinstance(c.get("user"), dict) and str(c["user"].get("login", "")).lower() == bot_login.lower()]
    if any(type(c.get("id")) is not int or c["id"] < 1 for c in owned):
        raise BotError("bad_comment_id", "GitHub returned an invalid sticky comment id.")
    owned.sort(key=lambda c: c["id"])
    if owned:
        first = owned[0]
        if first["body"] != body:
            github.request("PATCH", f"/repos/{repo}/issues/comments/{first['id']}", {"body": body})
        for duplicate in owned[1:]:
            # DELETE returns an empty 204 response; SDK request() expects JSON.
            github._send("DELETE", f"/repos/{repo}/issues/comments/{duplicate['id']}", gh.JSON_MEDIA_TYPE)
        return "updated" if first["body"] != body or len(owned) > 1 else "unchanged"
    github.post_issue_comment(repo, number, body)
    return "created"


def post_bounty(client, github, args):
    # Validate the bill before publishing/refreshing any counter.
    summary = args.redeemable_for or "Redeemable at par for maintainer-review, repro-check or patch-audit; 24h response SLA."
    fields = dict(repo=args.repo, issue_number=args.issue, amount=args.credits, title=args.title,
                  deliverable=args.deliverable, redeemable_summary=summary, verify_hint=args.verify_hint)
    client.build_bill(**fields)
    if args.post_comment and not github.has_token:
        raise BotError("no_token", "Set GITHUB_TOKEN or GH_TOKEN before posting a bounty comment.")
    active = init_counter(client, service_credits=args.service_credits, max_concurrent=args.max_concurrent)
    view = client.bill_post(**fields, counter_id=active["counter_id"])
    check = presentment.verify_bill(view, expected_network=client.network)
    body, _ = presentment.bill_body_of(view)
    if (not check["ok"] or body.get("issuer") != {"id": client.participant_id, "pubkey": client.pubkey}
            or body.get("counter_id") != active["counter_id"]
            or any(body.get(k) != value for k, value in fields.items())):
        raise BotError("bad_bill", "Posted bill response does not verify or match the requested bounty.")
    bill_id = body["bill_id"]
    url = f"{SITE}/bill/{bill_id}"
    markdown = f"[![Live GitBills bounty]({SITE}/badge/bill/{bill_id}.svg)]({url})\n\n" + gh.render_bounty_bill_markdown(view, url)
    result = {"protocol": PROTOCOL, "bill_id": bill_id, "counter_id": active["counter_id"], "url": url,
              "markdown": markdown, "comment_error": None}
    if args.post_comment:
        try:
            comment = github.post_issue_comment(args.repo, args.issue, markdown)
            result["comment_url"] = comment.get("html_url") if isinstance(comment, dict) else None
        except Exception as e:
            # Keep the bill id visible: retrying post-bounty would create another bill.
            result["comment_error"] = error_code(e)
    return result


def ready_payouts(github, entries):
    """Only explicitly configured merged PRs / completed closed issues may pay."""
    ready, waiting, errors = [], [], []
    for entry in entries:
        repo, number = entry["repo"], entry["issue"]
        try:
            item = github.get_issue(repo, number)
            if not isinstance(item, dict) or item.get("number") != number:
                raise BotError("bad_github_response", "Unrecognized payout issue.")
            if "pull_request" in item:
                pr = github.get_pull_request(repo, number)
                eligible = isinstance(pr, dict) and pr.get("number") == number and pr.get("merged") is True
            else:
                eligible = item.get("state") == "closed" and item.get("state_reason") == "completed"
            (ready if eligible else waiting).append(entry)
        except Exception as e:
            errors.append({"step": "payout_readiness", "issue": number, "code": error_code(e)})
    return ready, waiting, errors


def run_cycle(client, github, args, *, jobs=None, entries=(), issuer_clients=None, bot_login=None,
              consents_ran=None, refresh=lambda: None):
    """Independent stages isolate transient failures; counter jobs always come first."""
    result = {"protocol": PROTOCOL, "at": iso_time(utc_now()), "repo": args.repo,
              "counter": None, "presentments": None, "prs": [], "payouts": None, "errors": []}
    refresh()
    try:
        result["counter"] = init_counter(client, service_credits=args.service_credits, max_concurrent=args.max_concurrent)
    except Exception as e:
        result["errors"].append({"step": "counter_publish", "code": error_code(e)})
    try:
        output = io.StringIO()
        counter.serve_counter(client, once=True, interval=args.interval, json_out=True, out=output,
                              runner=args.runner, jobs=jobs, command_template=args.command_template,
                              max_per_holder_per_day=args.max_per_holder_per_day)
        summaries = [json.loads(line) for line in output.getvalue().splitlines() if line.strip()]
        if len(summaries) != 1:
            raise BotError("bad_counter_summary", "Expected one counter cycle summary.")
        result["presentments"] = summaries[0]
        if any(summaries[0].get(key) for key in ("error", "errors", "needs_operator", "refused")):
            result["errors"].append({"step": "counter_serve", "code": "counter_needs_attention"})
    except Exception as e:
        result["errors"].append({"step": "counter_serve", "code": error_code(e)})
    refresh()
    try:
        pulls = list_open_prs(github, args.repo)
    except Exception as e:
        pulls = []
        result["errors"].append({"step": "list_prs", "code": error_code(e)})
    seen = set()
    for listed in pulls:
        refresh()
        number = listed.get("number")
        try:
            if type(number) is not int or not 1 <= number <= gh.PR_NUMBER_MAX:
                raise BotError("bad_pr_number", "GitHub returned an invalid PR number.")
            if number in seen:
                continue
            seen.add(number)
            pr = github.get_pull_request(args.repo, number)
            if not isinstance(pr, dict) or pr.get("state") != "open":
                continue
            head = pr.get("head", {}).get("sha")
            if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40,64}", head):
                raise BotError("bad_pr_head", "GitHub returned no valid PR head commit.")
            report = gh.audit_pull_request(f"{args.repo}#{number}", pr_data=pr, gh_client=github)
            # Diff is fetched by PR number. Detect a force-push during that fetch.
            latest = github.get_pull_request(args.repo, number)
            if (latest.get("head", {}).get("sha") != head or latest.get("base", {}).get("sha") != pr.get("base", {}).get("sha")
                    or latest.get("body") != pr.get("body") or latest.get("state") != "open"):
                raise BotError("pr_changed", "PR changed during preflight; it will be retried next cycle.")
            row = {"number": number, "head": head, "audit": report}
            result["prs"].append(row)
            if args.post_pr_badges:
                row["comment"] = upsert_pr_comment(github, args.repo, number, pr_comment(args.repo, number, report, head), bot_login)
        except Exception as e:
            result["errors"].append({"step": "pr_preflight", "pr": number if type(number) is int else None, "code": error_code(e)})
    refresh()
    if entries:
        ready, waiting, errors = ready_payouts(github, entries)
        result["errors"].extend(errors)
        result["payouts"] = {"waiting_for_completion": len(waiting), "watch": None}
        if ready:
            try:
                summary = payout_watch.run_payout_watch_cycle(
                    client, github, ready, post_comments=args.post_payout_comments,
                    issuer_clients=issuer_clients, consents_ran=consents_ran)
                result["payouts"]["watch"] = summary
                if payout_watch.cycle_exit_code(summary):
                    result["errors"].append({"step": "payout_watch", "code": "payout_needs_attention"})
            except Exception as e:
                result["errors"].append({"step": "payout_watch", "code": error_code(e)})
    return result


@contextlib.contextmanager
def daemon_lock(path, interval):
    """Refresh during long runner calls, but allow a crashed process's lock to expire."""
    lock = counter.CounterLock(path, stale_s=max(10 * interval, 900)).acquire()
    stop, failures = threading.Event(), []

    def refresh():
        if failures:
            raise failures[0]
        lock.refresh()

    def heartbeat():
        while not stop.wait(30):
            try:
                lock.refresh()
            except Exception as e:
                failures.append(e)
                return

    thread = threading.Thread(target=heartbeat, name="maintainer-lock", daemon=True)
    try:
        thread.start()
        yield refresh
    finally:
        stop.set()
        if thread.ident is not None:
            thread.join(timeout=1)
        lock.release()


def serve(client, github, args, *, out=None, sleep=time.sleep):
    counter.check_options(runner=args.runner, interval=args.interval, max_per_holder_per_day=args.max_per_holder_per_day)
    counter.check_setoff_consent(client)
    jobs = counter.make_jobs(args.runner, command_template=args.command_template,
                             handle=client.store.state.get("handle") or client.participant_id)
    if (args.post_pr_badges or args.post_payout_comments) and not github.has_token:
        raise BotError("no_token", "Set GITHUB_TOKEN or GH_TOKEN to post comments.")
    bot_login = (args.bot_login or github.current_login()) if args.post_pr_badges else None
    entries = payout_watch.load_watch_config(args.payout_config) if args.payout_config else []
    if any(entry["repo"].lower() != args.repo.lower() for entry in entries):
        raise BotError("wrong_payout_repo", "Every payout-config entry must belong to --repo.")
    issuers = payout_watch.open_issuer_clients(entries, client._server_url())
    if any(ic.participant_id == client.participant_id for ic in issuers.values()):
        raise BotError("bad_issuer_profile", "Payout issuer profiles must belong to the escrow issuer, not this bot.")
    # One orchestrator per profile, even if two invocations select different repos.
    digest = hashlib.sha256(client.participant_id.encode()).hexdigest()[:24]
    consents_ran = {}
    try:
        with daemon_lock(os.path.join(home.home_dir(), f"maintainer-bot-{digest}.lock"), args.interval) as refresh:
            while True:
                summary = run_cycle(client, github, args, jobs=jobs, entries=entries, issuer_clients=issuers,
                                    bot_login=bot_login, consents_ran=consents_ran, refresh=refresh)
                print(json.dumps(summary, ensure_ascii=True), file=out or sys.stdout, flush=True)
                if args.once:
                    return 1 if summary["errors"] else 0
                sleep(args.interval)
    except KeyboardInterrupt:
        return 0


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile", default=os.environ.get("VALUN_PROFILE", "default"), help="existing joined Valun profile")
    sub = p.add_subparsers(dest="action", required=True)
    init = sub.add_parser("init-counter", help="publish/refresh a 24h counter")
    bounty = sub.add_parser("post-bounty", help="sign a bounty bill linked to your counter")
    run = sub.add_parser("serve", help="serve presentments, preflight PRs and check configured payouts")
    for command in (init, bounty, run):
        command.add_argument("--service-credits", type=credits, default=5_000_000, help="price per counter service in Credits (default 5)")
        command.add_argument("--max-concurrent", type=integer_between(1, 20), default=5)
    for command in (bounty, run):
        command.add_argument("--repo", required=True, type=repo_name)
    bounty.add_argument("--issue", required=True, type=integer_between(1, 10_000_000))
    bounty.add_argument("--credits", required=True, type=credits)
    bounty.add_argument("--title", required=True)
    bounty.add_argument("--deliverable", required=True)
    bounty.add_argument("--redeemable-for")
    bounty.add_argument("--verify-hint", default="")
    bounty.add_argument("--post-comment", action="store_true")
    run.add_argument("--runner", choices=("codex-cli", "claude-cli", "command"), default="codex-cli")
    run.add_argument("--command-template", help="trusted verifier command; fenced request on stdin, deliverable on stdout")
    run.add_argument("--once", action="store_true")
    run.add_argument("--interval", type=integer_between(5, 300), default=30)
    run.add_argument("--max-per-holder-per-day", type=integer_between(1, 50), default=5)
    run.add_argument("--post-pr-badges", action="store_true")
    run.add_argument("--bot-login", type=login_name, help="comment author (required for GitHub App installation tokens)")
    run.add_argument("--payout-config", help="SDK payout-watch JSON file; closed issues / merged PRs only")
    run.add_argument("--post-payout-comments", action="store_true")
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    if args.action == "serve":
        if (args.runner == "command") != bool(args.command_template):
            p.error("--runner command and --command-template must be used together")
        if args.post_payout_comments and not args.payout_config:
            p.error("--post-payout-comments requires --payout-config")
    try:
        client = open_client(args.profile)
        if args.action == "init-counter":
            result = init_counter(client, service_credits=args.service_credits, max_concurrent=args.max_concurrent)
        elif args.action == "post-bounty":
            result = post_bounty(client, GitHub(), args)
        else:
            return serve(client, GitHub(), args)
        print(json.dumps(result, ensure_ascii=True), flush=True)
        return 1 if result.get("comment_error") else 0
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError, vc.ValunError, gh.GitHubError) as e:
        print(json.dumps({"protocol": PROTOCOL, "error": error_code(e), "message": str(e)}, ensure_ascii=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
