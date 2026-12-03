"""Offline contract tests for the standalone GitBills maintainer bot example.

Counters and bills use the SDK's real builders and signatures; PR preflight uses
the real deterministic audit. Network, profiles, runners and locks are fake.
"""
import sys

sys.dont_write_bytecode = True

import contextlib
import copy
import importlib.util
import io
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from valun import basis, client as vc, counter_daemon, gh, presentment


ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPT = os.path.join(ROOT, "examples", "gitbills-maintainer-bot", "maintainer_bot.py")
SPEC = importlib.util.spec_from_file_location("gitbills_maintainer_bot_example", SCRIPT)
bot = importlib.util.module_from_spec(SPEC)
with mock.patch.object(vc, "Client", side_effect=AssertionError("import opened a profile")), \
        mock.patch.object(counter_daemon, "serve_counter", side_effect=AssertionError("import started a worker")):
    SPEC.loader.exec_module(bot)

NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
REPO = "acme/demo"
PID = "vp_111111111111"
OTHER_PID = "vp_222222222222"
SECRET = (1).to_bytes(32, "big")
OTHER_SECRET = (2).to_bytes(32, "big")
PUBKEY = basis.public_key(SECRET).hex()
OTHER_PUBKEY = basis.public_key(OTHER_SECRET).hex()
HEAD = "a" * 40
CLEAN_DIFF = """diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-Old documentation.
+New documentation.
"""
SECRET_DIFF = """diff --git a/src/config.py b/src/config.py
--- a/src/config.py
+++ b/src/config.py
@@ -1 +1,2 @@
 URL = "https://example.com"
+AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
"""


def signed(body, kind, secret=SECRET):
    statement = (presentment.counter_publish_statement if kind == "counter"
                 else presentment.bill_post_statement)(presentment.body_hash(body))
    return {**copy.deepcopy(body), "signature": basis.sign(statement.encode(), secret).hex()}


def certificate(*, remaining=timedelta(days=30), price=5_000_000, capacity=5,
                issuer=PID, pubkey=PUBKEY, secret=SECRET, cid="vctr_" + "1" * 16):
    body = presentment.build_counter(
        issuer, pubkey, bot.service_entries(price), response_sla_hours=24,
        max_concurrent_presentments=capacity, network=vc.TESTNET, ttl_days=30,
        counter_id=cid, now=NOW + remaining - timedelta(days=30))
    return signed(body, "counter", secret)


class SigningClient:
    """Real SDK construction/signing, with an in-memory HTTP boundary."""
    network, participant_id, pubkey = vc.TESTNET, PID, PUBKEY
    build_counter = vc.Client.build_counter
    counter_publish = vc.Client.counter_publish
    build_bill = vc.Client.build_bill
    bill_post = vc.Client.bill_post

    def __init__(self, current=None, active=True):
        self.current, self.active = copy.deepcopy(current), active
        self.calls, self.published, self.bills = [], [], []
        self.store = SimpleNamespace(state={"handle": "maintainer", "consent_policy": {"setoff": True}},
                                     secret=lambda: SECRET)

    def _require_joined(self):
        pass

    def _server_url(self):
        return "https://test.invalid"

    def _sign(self, text):
        return basis.sign(text.encode(), SECRET).hex()

    def counter_get(self, who):
        self.calls.append(("counter_get", who))
        return {"counter": copy.deepcopy(self.current), "active": self.active}

    def request(self, method, path, payload):
        self.calls.append((method, path, copy.deepcopy(payload)))
        if method == "POST" and path == "/pilot/v1/me/counter":
            self.current = {**payload["counter"], "signature": payload["signature"]}
            self.active = True
            self.published.append(copy.deepcopy(self.current))
            return copy.deepcopy(self.current)
        if method == "POST" and path == "/pilot/v1/bills":
            view = {**payload["bill"], "signature": payload["signature"], "state": "open"}
            self.bills.append(view)
            return copy.deepcopy(view)
        raise AssertionError(f"unexpected SDK request: {method} {path}")


def pull(number=7, body="Valun-Claim: alice", **changes):
    return {"number": number, "state": "open", "body": body, "head": {"sha": HEAD},
            "base": {"sha": "b" * 40, "repo": {"full_name": REPO}},
            "author_association": "OWNER", "user": {"login": "alice-dev"},
            "html_url": f"https://github.com/{REPO}/pull/{number}", **changes}


def comment(cid, body, login="maintainer[bot]"):
    return {"id": cid, "body": body, "user": {"login": login}}


def serve_args(*extra):
    return bot.parser().parse_args(["serve", "--repo", REPO, *extra])


def bounty_args(*extra):
    return bot.parser().parse_args([
        "post-bounty", "--repo", REPO, "--issue", "12", "--credits", "10",
        "--title", "Repair parser", "--deliverable", "A tested patch", *extra])


class OfflineTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        for target in ("socket.create_connection", "urllib.request.OpenerDirector.open", "subprocess.Popen",
                       "subprocess.run", "valun.home.profile_path", "valun.home.home_dir",
                       "valun.counter_daemon.make_jobs", "valun.counter_daemon.serve_counter", "valun.counter_daemon.CounterLock",
                       "valun.payout_watch.load_watch_config",
                       "valun.payout_watch.open_issuer_clients", "valun.payout_watch.run_payout_watch_cycle"):
            self.stack.enter_context(mock.patch(target, side_effect=AssertionError(f"unexpected external access: {target}")))
        self.stack.enter_context(mock.patch.object(bot, "utc_now", return_value=NOW))
        self.client = SigningClient(certificate())
        self.github = mock.Mock()
        self.github.has_token = True
        self.github.current_login.return_value = "maintainer[bot]"
        self.github.request.return_value = []
        self.github.list_issue_comments.return_value = []
        self.github.post_issue_comment.return_value = {"html_url": f"https://github.com/{REPO}/issues/12#issuecomment-3"}

    def assert_bot_error(self, code, operation):
        with self.assertRaises(bot.BotError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def cycle(self, args=None, *, summary=None, **kwargs):
        def serve_counter(*_a, out, **_kw):
            print(json.dumps({"fulfilled": [], "errors": []} if summary is None else summary), file=out)
        with mock.patch.object(bot.counter, "serve_counter", side_effect=serve_counter) as worker:
            result = bot.run_cycle(self.client, self.github, args or serve_args(), **kwargs)
        return result, worker

    @contextlib.contextmanager
    def serving(self, *, entries=(), issuers=None, result=None):
        lock = mock.Mock()
        jobs = object()
        @contextlib.contextmanager
        def held_lock(*_a):
            try:
                yield lock.refresh
            finally:
                lock.release()
        with contextlib.ExitStack() as stack:
            mocks = {"lock": lock, "jobs": jobs}
            for name, value in (("make_jobs", jobs), ("check_setoff_consent", None)):
                mocks[name] = stack.enter_context(mock.patch.object(bot.counter, name, return_value=value))
            mocks["CounterLock"] = stack.enter_context(mock.patch.object(bot, "daemon_lock", side_effect=held_lock))
            stack.enter_context(mock.patch.object(bot.home, "home_dir", return_value=ROOT))
            mocks["load"] = stack.enter_context(mock.patch.object(bot.payout_watch, "load_watch_config", return_value=list(entries)))
            mocks["issuers"] = stack.enter_context(mock.patch.object(bot.payout_watch, "open_issuer_clients", return_value=issuers or {}))
            if result is not None:
                mocks["cycle"] = stack.enter_context(mock.patch.object(bot, "run_cycle", return_value=result))
            yield mocks


class CounterTests(OfflineTest):
    def test_missing_counter_publishes_real_signed_thirty_day_certificate(self):
        client = SigningClient()
        result = bot.init_counter(client, now=NOW)
        self.assertEqual(result["action"], "published")
        body, signature = presentment.counter_body_of(client.current)
        self.assertTrue(presentment.verify_counter(body, signature, vc.TESTNET)["ok"])
        self.assertEqual([s["service"] for s in body["services"]], ["maintainer-review", "repro-check", "patch-audit"])
        self.assertEqual((body["response_sla_hours"], body["max_concurrent_presentments"]), (24, 5))
        self.assertEqual(datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00")), NOW + timedelta(days=30))
        self.assertEqual(result["url"], f"https://valun.tech/counter/{PID}")
        self.assertEqual(len(client.published), 1)

    def test_exactly_seven_days_is_reused_without_signing_or_publishing(self):
        client = SigningClient(certificate(remaining=timedelta(days=7)))
        with mock.patch.object(client, "_sign", side_effect=AssertionError("reused counter must not sign")):
            result = bot.init_counter(client, now=NOW)
        self.assertEqual(result["action"], "unchanged")
        self.assertEqual(client.published, [])

    def test_refreshes_near_expiry_expired_inactive_and_changed_terms(self):
        cases = [("near", certificate(remaining=timedelta(days=7, seconds=-1)), True),
                 ("expired", certificate(remaining=timedelta(seconds=-1)), True),
                 ("inactive", certificate(), False),
                 ("price", certificate(price=4_000_000), True),
                 ("capacity", certificate(capacity=4), True)]
        for name, current, active in cases:
            with self.subTest(name=name):
                client = SigningClient(current, active)
                result = bot.init_counter(client, now=NOW)
                self.assertEqual(result["action"], "published")
                self.assertNotEqual(result["counter_id"], current["counter_id"])
                self.assertEqual(len(client.published), 1)

    def test_bad_signature_and_other_issuer_fail_closed(self):
        damaged = certificate()
        damaged["signature"] = "00" * 64
        other = certificate(issuer=OTHER_PID, pubkey=OTHER_PUBKEY, secret=OTHER_SECRET)
        for value, code in ((damaged, "bad_counter"), (other, "wrong_counter_issuer")):
            with self.subTest(code=code):
                client = SigningClient(value)
                self.assert_bot_error(code, lambda: bot.init_counter(client, now=NOW))
                self.assertFalse(client.published)

    def test_wrong_current_key_is_rejected_even_if_signature_is_valid(self):
        client = SigningClient(certificate(pubkey=OTHER_PUBKEY, secret=OTHER_SECRET))
        self.assert_bot_error("wrong_counter_issuer", lambda: bot.init_counter(client, now=NOW))
        self.assertFalse(client.published)

    def test_invalid_local_terms_are_rejected_before_counter_lookup(self):
        with self.assertRaises(vc.ValunError):
            bot.init_counter(self.client, max_concurrent=0, now=NOW)
        self.assertEqual(self.client.calls, [])

    def test_unreadable_lookup_and_unconfirmed_publish_are_rejected(self):
        with mock.patch.object(self.client, "counter_get", return_value={}):
            self.assert_bot_error("bad_counter_response", lambda: bot.init_counter(self.client, now=NOW))
        client = SigningClient()
        with mock.patch.object(client, "counter_get", side_effect=[{"counter": None}, {"active": False}]):
            self.assert_bot_error("counter_not_active", lambda: bot.init_counter(client, now=NOW))

    def test_another_publish_between_write_and_reread_is_rejected(self):
        client = SigningClient()
        with mock.patch.object(client, "counter_get", side_effect=[{"counter": None}, {"active": True, "counter": certificate()}]):
            self.assert_bot_error("counter_changed", lambda: bot.init_counter(client, now=NOW))


class BountyTests(OfflineTest):
    def test_bill_is_signed_bound_to_active_counter_and_has_live_badge(self):
        result = bot.post_bounty(self.client, self.github, bounty_args())
        body, _ = presentment.bill_body_of(self.client.bills[0])
        self.assertTrue(presentment.verify_bill(self.client.bills[0], expected_network=vc.TESTNET)["ok"])
        self.assertEqual((body["counter_id"], body["repo"], body["issue_number"], body["amount"]),
                         (self.client.current["counter_id"], REPO, 12, 10_000_000))
        self.assertEqual(result["bill_id"], body["bill_id"])
        self.assertIn(f"https://valun.tech/badge/bill/{body['bill_id']}.svg", result["markdown"])
        self.assertIn(f"https://valun.tech/bill/{body['bill_id']}", result["markdown"])
        self.assertIn("Valun-Claim:", result["markdown"])
        self.github.post_issue_comment.assert_not_called()

    def test_no_token_is_rejected_before_counter_or_bill_mutation(self):
        self.github.has_token = False
        self.assert_bot_error("no_token", lambda: bot.post_bounty(self.client, self.github, bounty_args("--post-comment")))
        self.assertEqual(self.client.calls, [])

    def test_invalid_bill_is_rejected_before_counter_publish(self):
        args = bounty_args()
        args.title = ""
        with self.assertRaises(vc.ValunError):
            bot.post_bounty(self.client, self.github, args)
        self.assertEqual(self.client.calls, [])

    def test_comment_failure_retains_signed_bill_id_and_does_not_reissue(self):
        self.github.post_issue_comment.side_effect = gh.GitHubError("rate_limited", "private remote text")
        result = bot.post_bounty(self.client, self.github, bounty_args("--post-comment"))
        self.assertEqual(result["comment_error"], "rate_limited")
        self.assertEqual(result["bill_id"], self.client.bills[0]["bill_id"])
        self.assertEqual(len(self.client.bills), 1)
        self.assertNotIn("private remote text", json.dumps(result))
        self.github.post_issue_comment.assert_called_once_with(REPO, 12, result["markdown"])

    def test_successful_comment_url_is_returned(self):
        result = bot.post_bounty(self.client, self.github, bounty_args("--post-comment"))
        self.assertIsNone(result["comment_error"])
        self.assertEqual(result["comment_url"], self.github.post_issue_comment.return_value["html_url"])

    def test_bad_bill_signature_wrong_issuer_and_signed_binding_changes_are_rejected(self):
        original_post = self.client.bill_post
        for change in ("signature", "issuer", "counter_id", "amount", "issue_number", "repo", "title", "deliverable"):
            with self.subTest(change=change):
                def changed_post(**fields):
                    view = original_post(**fields)
                    body, _ = presentment.bill_body_of(view)
                    if change == "signature":
                        view["signature"] = "00" * 64
                        return view
                    replacements = {"issuer": {"id": OTHER_PID, "pubkey": OTHER_PUBKEY},
                                    "counter_id": "vctr_" + "f" * 16, "amount": 1_000_000,
                                    "issue_number": 99, "repo": "other/repo", "title": "Other task",
                                    "deliverable": "Other deliverable"}
                    body[change] = replacements[change]
                    return signed(body, "bill", OTHER_SECRET if change == "issuer" else SECRET)
                with mock.patch.object(self.client, "bill_post", side_effect=changed_post):
                    self.assert_bot_error("bad_bill", lambda: bot.post_bounty(self.client, self.github, bounty_args("--post-comment")))
        self.github.post_issue_comment.assert_not_called()


class StickyCommentTests(OfflineTest):
    def test_creates_one_owned_marker_and_leaves_foreign_spoof_untouched(self):
        self.github.list_issue_comments.return_value = [comment(1, bot.MARKER + " spoof", "mallory")]
        body = bot.MARKER + " report"
        self.assertEqual(bot.upsert_pr_comment(self.github, REPO, 7, body, "maintainer[bot]"), "created")
        self.github.post_issue_comment.assert_called_once_with(REPO, 7, body)
        self.github.request.assert_not_called()
        self.github._send.assert_not_called()

    def test_updates_oldest_owned_comment_and_removes_only_owned_duplicates(self):
        body = bot.MARKER + " fresh"
        self.github.list_issue_comments.return_value = [comment(9, bot.MARKER + " old"),
            comment(3, bot.MARKER + " older", "Maintainer[Bot]"), comment(1, bot.MARKER, "mallory"),
            comment(2, "prefix " + bot.MARKER)]
        self.assertEqual(bot.upsert_pr_comment(self.github, REPO, 7, body, "maintainer[bot]"), "updated")
        self.github.request.assert_called_once_with("PATCH", f"/repos/{REPO}/issues/comments/3", {"body": body})
        self.github._send.assert_called_once_with("DELETE", f"/repos/{REPO}/issues/comments/9", gh.JSON_MEDIA_TYPE)
        self.github.post_issue_comment.assert_not_called()

    def test_unchanged_owned_comment_is_idempotent(self):
        body = bot.MARKER + " identical"
        self.github.list_issue_comments.return_value = [comment(5, body)]
        self.assertEqual(bot.upsert_pr_comment(self.github, REPO, 7, body, "maintainer[bot]"), "unchanged")
        self.github.request.assert_not_called()
        self.github._send.assert_not_called()
        self.github.post_issue_comment.assert_not_called()

    def test_duplicate_cleanup_does_not_patch_an_identical_first_comment(self):
        body = bot.MARKER + " identical"
        self.github.list_issue_comments.return_value = [comment(4, body), comment(5, body)]
        self.assertEqual(bot.upsert_pr_comment(self.github, REPO, 7, body, "maintainer[bot]"), "updated")
        self.github.request.assert_not_called()
        self.github._send.assert_called_once()

    def test_comments_are_paginated_before_selecting_owned_comment(self):
        body = bot.MARKER + " report"
        self.github.list_issue_comments.side_effect = [[comment(n + 1, "ordinary", "alice") for n in range(100)], [comment(101, body)]]
        self.assertEqual(bot.upsert_pr_comment(self.github, REPO, 7, body, "maintainer[bot]"), "unchanged")
        self.assertEqual(self.github.list_issue_comments.call_args_list,
                         [mock.call(REPO, 7, page=1, per_page=100), mock.call(REPO, 7, page=2, per_page=100)])

    def test_invalid_owned_comment_id_fails_before_any_write(self):
        for cid in (True, 0, -1, "7"):
            with self.subTest(cid=cid):
                self.github.list_issue_comments.return_value = [comment(cid, bot.MARKER)]
                self.assert_bot_error("bad_comment_id", lambda: bot.upsert_pr_comment(self.github, REPO, 7, bot.MARKER, "maintainer[bot]"))
        self.github.request.assert_not_called()
        self.github._send.assert_not_called()

    def test_pr_list_pagination_has_stable_order_and_full_page_then_empty(self):
        self.github.request.side_effect = [[{"number": n + 1} for n in range(100)], []]
        self.assertEqual(len(bot.list_open_prs(self.github, REPO)), 100)
        paths = [call.args[1] for call in self.github.request.call_args_list]
        self.assertEqual(paths, [f"/repos/{REPO}/pulls?state=open&sort=created&direction=asc&per_page=100&page={n}" for n in (1, 2)])

    def test_invalid_or_truncated_pagination_fails_explicitly(self):
        for value in ({}, [None], "bad"):
            with self.subTest(value=value):
                self.assert_bot_error("bad_github_response", lambda: list(bot.pages(lambda page: value)))
        with mock.patch.object(bot, "MAX_PAGES", 2):
            self.assert_bot_error("pagination_limit", lambda: list(bot.pages(lambda page: [{}] * 100)))


class CycleTests(OfflineTest):
    def prepare_prs(self, *prs):
        self.github.request.return_value = [{"number": pr["number"]} for pr in prs]
        mapping = {pr["number"]: pr for pr in prs}
        self.github.get_pull_request.side_effect = lambda repo, number: copy.deepcopy(mapping[number])
        self.github.get_pull_request_diff.return_value = CLEAN_DIFF

    def test_real_audit_clean_flagged_and_missing_or_ambiguous_claims(self):
        for diff, body, patch, claim in ((CLEAN_DIFF, "Valun-Claim: alice", "clean", None),
                                       (SECRET_DIFF, "Valun-Claim: alice", "flagged", None),
                                       (CLEAN_DIFF, "No claim", "clean", "not_found"),
                                       (CLEAN_DIFF, "Valun-Claim: alice\nValun-Claim: bob", "clean", "ambiguous")):
            with self.subTest(patch=patch, claim=claim):
                self.prepare_prs(pull(body=body))
                self.github.get_pull_request_diff.return_value = diff
                result, _ = self.cycle(serve_args("--post-pr-badges"), bot_login="maintainer[bot]")
                self.assertEqual(result["errors"], [])
                report = result["prs"][0]["audit"]
                self.assertEqual(report["patch_audit"]["verdict"], patch)
                self.assertEqual(report["pr_gate"]["claim"]["code"], claim)
                self.assertEqual(report, gh.audit_pull_request(f"{REPO}#7", diff_text=diff, pr_data=pull(body=body)))
                text = self.github.post_issue_comment.call_args.args[2]
                self.assertTrue(text.startswith(bot.MARKER))
                self.assertIn(f"https://valun.tech/badge/pr/{REPO}/7.svg", text)
                self.assertIn(HEAD, text)
                self.assertIn("no PR code was executed", text)
                self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text)
                if claim:
                    self.assertIn("Valun-Claim: " + ("missing" if claim == "not_found" else "ambiguous"), text)

    def test_changed_head_base_body_or_state_never_posts_stale_badge(self):
        original = pull()
        for change in ({"head": {"sha": "c" * 40}}, {"base": {"sha": "c" * 40}},
                       {"body": "Valun-Claim: bob"}, {"state": "closed"}):
            with self.subTest(change=change):
                self.github.request.return_value = [{"number": 7}]
                self.github.get_pull_request.side_effect = [original, {**original, **change}]
                self.github.get_pull_request_diff.return_value = CLEAN_DIFF
                result, _ = self.cycle(serve_args("--post-pr-badges"), bot_login="maintainer[bot]")
                self.assertEqual(result["prs"], [])
                self.assertEqual(result["errors"], [{"step": "pr_preflight", "pr": 7, "code": "pr_changed"}])
        self.github.post_issue_comment.assert_not_called()

    def test_pr_failure_isolated_from_following_pr_and_configured_payout(self):
        self.prepare_prs(pull(7), pull(8))
        self.github.get_pull_request_diff.side_effect = [gh.GitHubError("unreachable", "remote failed"), CLEAN_DIFF]
        self.github.get_issue.return_value = {"number": 12, "state": "closed", "state_reason": "completed"}
        entry = {"repo": REPO, "issue": 12}
        with mock.patch.object(bot.payout_watch, "run_payout_watch_cycle", return_value={"errors": []}) as pay, \
                mock.patch.object(bot.payout_watch, "cycle_exit_code", return_value=0):
            result, worker = self.cycle(entries=[entry], issuer_clients={"escrow": "issuer"}, consents_ran={})
        self.assertEqual([row["number"] for row in result["prs"]], [8])
        self.assertEqual(result["errors"], [{"step": "pr_preflight", "pr": 7, "code": "unreachable"}])
        self.assertEqual(pay.call_args.args, (self.client, self.github, [entry]))
        self.assertEqual(pay.call_args.kwargs["issuer_clients"], {"escrow": "issuer"})
        self.assertFalse(pay.call_args.kwargs["post_comments"])
        worker.assert_called_once()

    def test_counter_publish_failure_does_not_skip_presentments_or_prs(self):
        self.prepare_prs(pull())
        with mock.patch.object(bot, "init_counter", side_effect=bot.BotError("bad_counter", "bad")):
            result, worker = self.cycle()
        self.assertEqual(result["errors"], [{"step": "counter_publish", "code": "bad_counter"}])
        self.assertEqual(len(result["prs"]), 1)
        worker.assert_called_once()

    def test_duplicate_pr_numbers_are_audited_once_and_closed_prs_are_skipped(self):
        self.prepare_prs(pull(7), pull(8, state="closed"))
        self.github.request.return_value.insert(1, {"number": 7})
        result, _ = self.cycle()
        self.assertEqual([row["number"] for row in result["prs"]], [7])
        self.github.get_pull_request_diff.assert_called_once_with(REPO, 7)

    def test_counter_summary_attention_is_reported_for_all_sdk_failure_fields(self):
        for field in ("error", "errors", "needs_operator", "refused"):
            with self.subTest(field=field):
                result, _ = self.cycle(summary={field: ["problem"]})
                self.assertIn({"step": "counter_serve", "code": "counter_needs_attention"}, result["errors"])

    def test_runner_and_limits_are_forwarded_to_single_counter_cycle(self):
        args = serve_args("--runner", "command", "--command-template", "trusted-verifier",
                          "--interval", "17", "--max-per-holder-per-day", "4")
        jobs = object()
        _, worker = self.cycle(args, jobs=jobs)
        self.assertEqual(worker.call_args.args, (self.client,))
        options = worker.call_args.kwargs
        self.assertEqual({k: options[k] for k in ("once", "interval", "json_out", "runner", "jobs", "command_template", "max_per_holder_per_day")},
                         {"once": True, "interval": 17, "json_out": True, "runner": "command", "jobs": jobs,
                          "command_template": "trusted-verifier", "max_per_holder_per_day": 4})


class PayoutTests(OfflineTest):
    def test_only_merged_prs_and_completed_closed_issues_are_ready(self):
        items = {1: {"state": "open"}, 2: {"state": "closed", "state_reason": "completed"},
                 3: {"state": "closed", "state_reason": "not_planned"}, 4: {"state": "closed", "pull_request": {}},
                 5: {"state": "closed", "pull_request": {}}, 6: {"state": "closed"}}
        self.github.get_issue.side_effect = lambda repo, number: {"number": number, **items[number]}
        self.github.get_pull_request.side_effect = lambda repo, number: {"number": number, "merged": number == 4}
        entries = [{"repo": REPO, "issue": n} for n in items]
        ready, waiting, errors = bot.ready_payouts(self.github, entries)
        self.assertEqual([r["issue"] for r in ready], [2, 4])
        self.assertEqual([r["issue"] for r in waiting], [1, 3, 5, 6])
        self.assertEqual(errors, [])
        self.assertEqual(self.github.get_pull_request.call_args_list, [mock.call(REPO, 4), mock.call(REPO, 5)])

    def test_readiness_errors_do_not_skip_other_entries(self):
        self.github.get_issue.side_effect = [gh.GitHubError("unreachable", "bad"), {"number": 2, "state": "closed", "state_reason": "completed"}, {"number": 99}]
        ready, waiting, errors = bot.ready_payouts(self.github, [{"repo": REPO, "issue": n} for n in (1, 2, 3)])
        self.assertEqual([r["issue"] for r in ready], [2])
        self.assertEqual(waiting, [])
        self.assertEqual([e["code"] for e in errors], ["unreachable", "bad_github_response"])

    def test_no_config_or_waiting_entries_never_invokes_payout_watch(self):
        result, _ = self.cycle()
        self.assertIsNone(result["payouts"])
        self.github.get_issue.assert_not_called()
        self.github.get_issue.return_value = {"number": 12, "state": "open"}
        result, _ = self.cycle(entries=[{"repo": REPO, "issue": 12}])
        self.assertEqual(result["payouts"], {"waiting_for_completion": 1, "watch": None})
        bot.payout_watch.run_payout_watch_cycle.assert_not_called()

    def test_wrong_repository_config_is_refused_before_profiles_or_lock(self):
        with self.serving(entries=[{"repo": "other/repo", "issue": 12}]) as fixtures:
            self.assert_bot_error("wrong_payout_repo", lambda: bot.serve(self.client, self.github, serve_args("--payout-config", "unused.json")))
            fixtures["issuers"].assert_not_called()
            fixtures["CounterLock"].assert_not_called()

    def test_bot_identity_cannot_be_a_payout_issuer_profile(self):
        with self.serving(issuers={"bot": self.client}) as fixtures:
            self.assert_bot_error("bad_issuer_profile", lambda: bot.serve(self.client, self.github, serve_args("--payout-config", "unused.json")))
            fixtures["CounterLock"].assert_not_called()


class ServeAndCliTests(OfflineTest):
    def test_once_prints_one_summary_and_releases_lock_without_sleep(self):
        summary = {"protocol": bot.PROTOCOL, "errors": []}
        out, sleep = io.StringIO(), mock.Mock()
        args = serve_args("--once", "--runner", "claude-cli", "--interval", "19")
        with self.serving(result=summary) as f:
            self.assertEqual(bot.serve(self.client, self.github, args, out=out, sleep=sleep), 0)
            f["cycle"].assert_called_once()
            self.assertIs(f["cycle"].call_args.kwargs["jobs"], f["jobs"])
            self.assertEqual(f["cycle"].call_args.kwargs["refresh"], f["lock"].refresh)
            f["make_jobs"].assert_called_once_with("claude-cli", command_template=None, handle="maintainer")
            f["lock"].release.assert_called_once()
        sleep.assert_not_called()
        self.assertEqual([json.loads(line) for line in out.getvalue().splitlines()], [summary])

    def test_continuous_mode_waits_configured_interval_and_ctrl_c_cleans_lock(self):
        sleep = mock.Mock(side_effect=KeyboardInterrupt)
        with self.serving(result={"errors": []}) as f:
            self.assertEqual(bot.serve(self.client, self.github, serve_args("--interval", "23"), out=io.StringIO(), sleep=sleep), 0)
            f["lock"].release.assert_called_once()
        sleep.assert_called_once_with(23)

    def test_keyboard_interrupt_during_cycle_and_unexpected_error_release_lock(self):
        for error in (KeyboardInterrupt(), RuntimeError("failure")):
            with self.subTest(error=type(error).__name__), self.serving(result={"errors": []}) as f:
                f["cycle"].side_effect = error
                if isinstance(error, KeyboardInterrupt):
                    self.assertEqual(bot.serve(self.client, self.github, serve_args("--once"), out=io.StringIO()), 0)
                else:
                    with self.assertRaises(RuntimeError):
                        bot.serve(self.client, self.github, serve_args("--once"), out=io.StringIO())
                f["lock"].release.assert_called_once()

    def test_counter_error_summary_makes_once_exit_nonzero(self):
        def worker(*_a, out, **_kw):
            print(json.dumps({"errors": [{"code": "runner_failed"}]}), file=out)
        out = io.StringIO()
        with self.serving() as f, mock.patch.object(bot.counter, "serve_counter", side_effect=worker):
            self.assertEqual(bot.serve(self.client, self.github, serve_args("--once"), out=out), 1)
            f["lock"].release.assert_called_once()
        self.assertEqual(json.loads(out.getvalue())["errors"], [{"step": "counter_serve", "code": "counter_needs_attention"}])

    def test_bad_counter_summary_is_a_reported_cycle_error(self):
        for output in ("", "{}\n{}\n", "not json\n"):
            with self.subTest(output=output), mock.patch.object(bot.counter, "serve_counter", side_effect=lambda *_a, out, **_kw: out.write(output)):
                result = bot.run_cycle(self.client, self.github, serve_args())
                self.assertEqual(result["errors"][0]["step"], "counter_serve")

    def test_posting_needs_token_and_explicit_bot_login_avoids_identity_request(self):
        self.github.has_token = False
        with self.serving() as f:
            self.assert_bot_error("no_token", lambda: bot.serve(self.client, self.github, serve_args("--post-pr-badges")))
            f["CounterLock"].assert_not_called()
        self.github.has_token = True
        with self.serving(result={"errors": []}) as f:
            bot.serve(self.client, self.github, serve_args("--once", "--post-pr-badges", "--bot-login", "app[bot]"), out=io.StringIO())
            self.assertEqual(f["cycle"].call_args.kwargs["bot_login"], "app[bot]")
        self.github.current_login.assert_not_called()

    def test_command_template_pairing_and_payout_comment_flags_validate_before_profile(self):
        cases = [("--runner", "command"), ("--command-template", "trusted"),
                 ("--runner", "claude-cli", "--command-template", "trusted"), ("--post-payout-comments",)]
        with mock.patch.object(bot, "open_client") as opened:
            for flags in cases:
                with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        bot.main(["serve", "--repo", REPO, *flags])
                    self.assertEqual(caught.exception.code, 2)
            opened.assert_not_called()

    def test_main_accepts_command_template_and_propagates_once_exit(self):
        with mock.patch.object(bot, "open_client", return_value=self.client) as opened, \
                mock.patch.object(bot, "GitHub", return_value=self.github), mock.patch.object(bot, "serve", return_value=1) as served:
            self.assertEqual(bot.main(["--profile", "dedicated", "serve", "--repo", REPO, "--once", "--runner", "command", "--command-template", "trusted --verify"]), 1)
        opened.assert_called_once_with("dedicated")
        self.assertEqual(served.call_args.args[2].command_template, "trusted --verify")

    def test_main_comment_failure_returns_one_with_bill_visible_in_json(self):
        self.github.post_issue_comment.side_effect = gh.GitHubError("forbidden", "bad")
        out = io.StringIO()
        with mock.patch.object(bot, "open_client", return_value=self.client), mock.patch.object(bot, "GitHub", return_value=self.github), contextlib.redirect_stdout(out):
            rc = bot.main(["post-bounty", "--repo", REPO, "--issue", "12", "--credits", "10", "--title", "Fix", "--deliverable", "Patch", "--post-comment"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue())["bill_id"], self.client.bills[0]["bill_id"])

    def test_main_ctrl_c_exits_cleanly(self):
        with mock.patch.object(bot, "open_client", side_effect=KeyboardInterrupt):
            self.assertEqual(bot.main(["init-counter"]), 0)

    def test_invalid_cli_ranges_and_repository_fail_before_profile_access(self):
        for flags in (("--interval", "4"), ("--interval", "301"), ("--max-per-holder-per-day", "0"),
                      ("--max-concurrent", "21"), ("--bot-login", "bad/name"), ("--repo", "../unsafe"),
                      ("--service-credits", "-1")):
            with self.subTest(flags=flags), mock.patch.object(bot, "open_client") as opened, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    bot.main(["serve", "--repo", REPO, *flags])
                opened.assert_not_called()

    def test_payout_profiles_use_bot_server_and_preserve_configuration(self):
        issuer = SimpleNamespace(participant_id=OTHER_PID)
        entry = {"repo": "ACME/DEMO", "issue": 12, "issuer_profile": "escrow-owner"}
        with self.serving(entries=[entry], issuers={"escrow": issuer}, result={"errors": []}) as f:
            bot.serve(self.client, self.github, serve_args("--once", "--payout-config", "watch.json"), out=io.StringIO())
            f["load"].assert_called_once_with("watch.json")
            f["issuers"].assert_called_once_with([entry], "https://test.invalid")
            self.assertEqual(f["cycle"].call_args.kwargs["entries"], [entry])
            self.assertEqual(f["cycle"].call_args.kwargs["issuer_clients"], {"escrow": issuer})


class IdentityAndLockTests(OfflineTest):
    def test_identity_uses_bounded_github_request_with_nonredirected_auth(self):
        opener = mock.Mock()
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = "https://api.github.com/user"
        response.read.return_value = b'{"login":"maintainer[bot]"}'
        opener.open.return_value = response
        github = bot.GitHub(token="test-token", opener=opener)
        self.assertEqual(github.current_login(), "maintainer[bot]")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.github.com/user")
        self.assertEqual(request.unredirected_hdrs["Authorization"], "Bearer test-token")
        self.assertNotIn("Authorization", request.headers)
        response.read.assert_called_once_with(65_537)

    def test_identity_fails_closed_without_token_or_with_bad_response(self):
        opener = mock.Mock()
        self.assert_bot_error("no_token", lambda: bot.GitHub(env={}, opener=opener).current_login())
        opener.open.assert_not_called()
        for raw in (b"bad JSON", b"{}", b'{"login":"bad/name"}', b"x" * 65_537):
            with self.subTest(raw_length=len(raw)):
                response = mock.MagicMock()
                response.__enter__.return_value = response
                response.geturl.return_value = "https://api.github.com/user"
                response.read.return_value = raw
                opener.open.return_value = response
                self.assert_bot_error("github_identity", lambda: bot.GitHub(token="test-token", opener=opener).current_login())

    def test_redirected_identity_is_rejected_before_reading_response(self):
        opener = mock.Mock()
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = "https://other.invalid/user"
        opener.open.return_value = response
        # BotError derives from ValueError, so the public identity error is sanitized.
        self.assert_bot_error("github_identity", lambda: bot.GitHub(token="test-token", opener=opener).current_login())
        response.read.assert_not_called()

    @contextlib.contextmanager
    def heartbeat(self, failure=None):
        lock, stop, thread = mock.Mock(), mock.Mock(), mock.Mock()
        lock.acquire.return_value = lock
        lock.refresh.side_effect = failure
        stop.wait.side_effect = [False, True]
        thread.ident = 123
        def make_thread(*, target, **_kw):
            thread.start.side_effect = target
            return thread
        with mock.patch.object(bot.counter, "CounterLock", return_value=lock) as factory, \
                mock.patch.object(bot.threading, "Event", return_value=stop), \
                mock.patch.object(bot.threading, "Thread", side_effect=make_thread):
            yield lock, stop, thread, factory

    def test_heartbeat_refreshes_long_jobs_and_releases_after_ctrl_c(self):
        with self.heartbeat() as (lock, stop, thread, factory):
            with self.assertRaises(KeyboardInterrupt):
                with bot.daemon_lock("unused.lock", 30) as refresh:
                    refresh()
                    self.assertEqual(lock.refresh.call_count, 2)
                    raise KeyboardInterrupt
            factory.assert_called_once_with("unused.lock", stale_s=900)
            stop.set.assert_called_once()
            thread.join.assert_called_once_with(timeout=1)
            lock.release.assert_called_once()

    def test_heartbeat_loss_is_propagated_on_next_refresh_and_lock_released(self):
        error = counter_daemon.CounterDaemonError("already_running", "ownership lost")
        with self.heartbeat(failure=error) as (lock, stop, thread, factory):
            with bot.daemon_lock("unused.lock", 300) as refresh:
                with self.assertRaises(counter_daemon.CounterDaemonError) as caught:
                    refresh()
                self.assertIs(caught.exception, error)
            factory.assert_called_once_with("unused.lock", stale_s=3000)
            lock.release.assert_called_once()
            stop.set.assert_called_once()


if __name__ == "__main__":
    unittest.main()
