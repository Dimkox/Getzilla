import contextlib
import io
import json
import os
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from scripts import gz_automerge as automerge


SHA = "a" * 40
OTHER = "b" * 40
REVIEWER = "reviewer-account"
OWNER = "owner-account"
CONFIG = {
    "GZ_AUTOMERGE_REVIEWER_ACCOUNT_ID": REVIEWER,
    "GZ_AUTOMERGE_OWNER_ACCOUNT_ID": OWNER,
    "GZ_AUTOMERGE_ALLOW_SHARED_ACCOUNT": "0",
}


def comment(body, author=REVIEWER, created="2026-12-10T12:00:00.000+0000"):
    return {"body": body, "author": {"accountId": author}, "created": created}


def review(number=1, decision="одобрено", tail="", author=REVIEWER):
    return comment(f"Ревью Claude, #{number} на `{SHA}` — {decision}{tail}", author)


UNCERTAIN_STATE = {"1": "# 1: отказ ошибка проверки: RuntimeError",
               "__merge_attempt__:1": {"sha": SHA}}


def run(name, run_id, status="completed", conclusion="success"):
    return {
        "id": run_id,
        "name": name,
        "head_sha": SHA,
        "app": {"slug": "github-actions"},
        "status": status,
        "conclusion": conclusion,
    }


def quote(body):
    return {"type": "doc", "content": [{"type": "blockquote", "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": body}]},
    ]}]}


def threads(head=SHA, *, resolved=(), next_cursor=None):
    return {"data": {"repository": {"pullRequest": {"headRefOid": head, "reviewThreads": {
        "nodes": [{"isResolved": value} for value in resolved],
        "pageInfo": {"hasNextPage": next_cursor is not None, "endCursor": next_cursor},
    }}}}}


class API:
    def __init__(self):
        self.reviews = [review()]
        self.confirmations = [comment(
            f"Подтверждаю слияние PR #{number} на `{SHA}`.", OWNER, "2026-12-10T12:01:00.000+0000")
            for number in (1, 2)]
        self.runs = [run("linux", 1), run("windows", 2)]
        self.paths = [{"filename": "scripts/example.py"}]
        self.base = "main"
        self.base_sha = OTHER
        self.base_tip = OTHER
        self.head = SHA
        self.merges = []
        self.merge_errors = set()
        self.open_numbers = [1, 2]
        self.merge_reply = {"merged": True}
        self.requests = []
        self.thread_pages = {None: threads()}
        self.native_reviews = []

    def jira(self, path):
        comments = self.reviews if "GZDEV-265" in path else self.confirmations
        return {"comments": comments, "total": len(comments)}

    def github(self, path, method="GET", fields=None):
        self.requests.append(path)
        if path == "graphql":
            return self.thread_pages[fields["variables"]["cursor"]]
        if method == "PUT":
            number = int(path.split("/")[-2])
            self.merges.append((number, fields))
            if number in self.merge_errors:
                raise RuntimeError("GitHub API failed: HTTP 405")
            return self.merge_reply
        if "/issues/" in path and "/comments?" in path:
            return self.native_reviews if path.endswith("page=1") else []
        if "/check-runs?" in path:
            return {"check_runs": self.runs}
        if "/files?" in path:
            return self.paths[:100] if path.endswith("page=1") else self.paths[100:]
        if "/pulls?" in path:
            return [{"number": number} for number in self.open_numbers]
        if "/git/ref/heads/" in path:
            return {"ref": "refs/heads/" + self.base, "object": {"type": "commit", "sha": self.base_tip}}
        return {"state": "open", "draft": False, "head": {"sha": self.head}, "base": {"ref": self.base, "sha": self.base_sha}}


class JiraTransportTest(unittest.TestCase):
    def test_jira_refuses_non_https_before_opening_connection(self):
        credentials = {"JIRA_EMAIL": "test@example.com", "JIRA_API_TOKEN": "fixture"}
        with patch.dict(os.environ, credentials), patch("urllib.request.OpenerDirector.open") as open_url:
            for base in ("http://example.com", "file:///example"):
                with patch.object(automerge, "JIRA_BASE", base):
                    for call in (automerge.jira_get, automerge.jira_comment):
                        with self.subTest(base=base, method=call.__name__):
                            with self.assertRaisesRegex(ValueError, "HTTPS"):
                                call("/example")
            open_url.assert_not_called()

    def test_jira_refuses_redirect_before_parsing_another_origin(self):
        response_headers = Message()
        response_headers["Location"] = "https://other.example.com/reviews"
        response = io.BytesIO()
        response.code = 302
        response.msg = "Found"
        response.info = Mock(return_value=response_headers)
        redirected = io.BytesIO(b'{"comments": []}')
        redirected.code = 200
        redirected.msg = "OK"
        redirected.info = Mock(return_value=Message())
        credentials = {"JIRA_EMAIL": "test@example.com", "JIRA_API_TOKEN": "fixture"}
        with (
            patch.dict(os.environ, credentials),
            patch.object(automerge, "JIRA_BASE", "https://jira.example.com"),
            patch("urllib.request.HTTPSHandler.https_open", side_effect=[response, redirected]) as open_https,
        ):
            with self.assertRaises(HTTPError) as error:
                automerge.jira_get("/reviews")
        self.addCleanup(error.exception.close)
        self.assertEqual(error.exception.code, 302)
        open_https.assert_called_once()


class AutoMergeTest(unittest.TestCase):
    def setUp(self):
        self.api = API()
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.state = Path(directory) / "state.json"
        self.enterContext(patch.dict(os.environ, CONFIG))
        self.enterContext(patch.object(automerge, "STATE_FILE", self.state))
        self.enterContext(patch.object(automerge, "jira_get", side_effect=self.api.jira))
        self.enterContext(patch.object(automerge, "gh_api", side_effect=self.api.github))
        self.notification = self.enterContext(patch.object(automerge, "jira_comment"))

    def main(self, *args):
        output = io.StringIO()
        with patch("sys.argv", ["gz_automerge", *args]), contextlib.redirect_stdout(output):
            self.assertEqual(0, automerge.main())
        return output.getvalue()

    def assert_refused(self, reason):
        self.assertIn(reason, self.main("--pr", "1"))
        self.assertEqual([], self.api.merges)

    def test_claude_label_cannot_bypass_distinct_later_owner_confirmation(self):
        self.api.confirmations = []
        for decision in ("одобрено", "одобрено с условиями"):
            with self.subTest(decision=decision):
                self.api.reviews = [review(decision=decision)]
                self.assert_refused("условие требует подтверждения владельца")
        self.api.reviews = [review()]
        self.api.confirmations = [comment(
            f"Подтверждаю слияние PR #1 на `{SHA}`.", REVIEWER, "2026-12-10T12:01:00.000+0000")]
        with patch.dict(os.environ, {"GZ_AUTOMERGE_OWNER_ACCOUNT_ID": REVIEWER}):
            self.assert_refused("условие требует подтверждения владельца")
        self.api.confirmations = [comment(
            f"Подтверждаю слияние PR #1 на `{SHA}`.", OWNER, "2026-12-10T12:01:00.000+0000")]
        self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))

    def test_codex_approval_requires_exact_later_owner_confirmation(self):
        self.api.confirmations = []
        self.api.reviews = [comment(f"Ревью Codex, #1 на `{SHA}` — одобрено")]
        self.assert_refused("условие требует подтверждения владельца")
        later = "2026-12-10T12:01:00.000+0000"
        self.api.confirmations = [
            comment(f"Подтверждаю слияние PR #1 на `{SHA}`.", "other-account", later),
            comment(f"Подтверждаю слияние PR #1 на `{OTHER}`.", OWNER, later),
        ]
        self.assert_refused("условие требует подтверждения владельца")
        self.api.confirmations.insert(0, comment(
            f"Подтверждаю слияние PR #1 на `{SHA}`.", OWNER, later))
        self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))
        self.assertEqual([], self.api.merges)

    def test_same_reviewer_owner_cannot_confirm_own_review(self):
        later = "2026-12-10T12:01:00.000+0000"
        self.api.reviews = [comment(f"Ревью Codex, #1 на `{SHA}` — одобрено")]
        self.api.confirmations = [
            comment(f"Подтверждаю слияние PR #1 на `{SHA}`.", REVIEWER, later),
        ]
        with patch.dict(os.environ, {"GZ_AUTOMERGE_OWNER_ACCOUNT_ID": REVIEWER}):
            self.assert_refused("условие требует подтверждения владельца")

    def test_explicit_shared_account_still_requires_exact_later_owner_confirmation(self):
        self.api.native_reviews = [self.native_review()]
        later = "2026-12-10T12:01:00+00:00"
        shared = {"GZ_AUTOMERGE_OWNER_ACCOUNT_ID": REVIEWER,
                  "GZ_AUTOMERGE_ALLOW_SHARED_ACCOUNT": "1"}
        for reviewer in ("Codex", "Grok", "Claude"):
            with self.subTest(reviewer=reviewer), patch.dict(os.environ, shared):
                self.api.reviews = [comment(f"Ревью {reviewer}, #1 на `{SHA}` — одобрено")]
                self.api.confirmations = []
                self.assert_refused("условие требует подтверждения владельца")
                self.api.confirmations = [
                    comment(f"Подтверждаю слияние PR #1 на `{OTHER}`.", REVIEWER, later),
                    comment(f"Подтверждаю слияние PR #2 на `{SHA}`.", REVIEWER, later),
                    comment(f"Подтверждаю слияние PR #1 на `{SHA}`.", "other-account", later),
                    comment(f"Подтверждаю слияние PR #1 на `{SHA}`.", REVIEWER),
                    comment(f"Ревью {reviewer}, #1 на `{SHA}` — одобрено", REVIEWER, later),
                ]
                self.assert_refused("условие требует подтверждения владельца")
                self.api.confirmations.append(comment(
                    f"Подтверждаю слияние PR #1 на `{SHA}`.", REVIEWER, later))
                self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))
                self.assertEqual([], self.api.merges)
                self.api.runs = [run("linux", 1, conclusion="failure"), run("windows", 2)]
                self.assert_refused("linux=failure")
                self.api.runs = [run("linux", 1), run("windows", 2)]

    def native_review(self, *changes):
        review_state = {"commit_sha": SHA, "has_any_findings": False,
                        "has_unresolved_findings": False, "status": "completed"}
        state = {"code_review": dict(review_state), "security_review": dict(review_state)}
        for kind, field, value in changes:
            state[kind][field] = value
        return {"user": {"id": 199175422, "login": "chatgpt-codex-connector[bot]", "type": "Bot"},
                "performed_via_github_app": {"id": 1144995, "slug": "chatgpt-codex-connector"},
                "updated_at": "2026-12-10T12:00:30Z",
                "body": "<!-- codex-pull-request-review-summary -->\n<!-- codex-review-state:v1 "
                        + json.dumps(state) + " -->"}

    def test_shared_account_opt_in_requires_independently_authenticated_exact_review(self):
        later = "2026-12-10T12:01:00+00:00"
        shared = {"GZ_AUTOMERGE_OWNER_ACCOUNT_ID": REVIEWER,
                  "GZ_AUTOMERGE_ALLOW_SHARED_ACCOUNT": "1"}
        for reviewer in ("Codex", "Grok", "Claude"):
            with self.subTest(reviewer=reviewer), patch.dict(os.environ, shared):
                self.api.reviews = [comment(f"Ревью {reviewer}, #1 на `{SHA}` — одобрено")]
                self.api.confirmations = [comment(
                    f"Подтверждаю слияние PR #1 на `{SHA}`.", REVIEWER, later)]
                spoof = self.native_review()
                spoof["user"]["id"] = 1
                wrong_app = self.native_review()
                wrong_app["performed_via_github_app"]["id"] = 1
                malformed = self.native_review()
                malformed["body"] += "\n<!-- codex-review-state:v1 {} -->"
                for rows in ([], [spoof], [wrong_app], [malformed],
                             [self.native_review(), self.native_review()],
                             [self.native_review(("code_review", "commit_sha", OTHER))],
                             [self.native_review(("code_review", "status", "pending"))],
                             [self.native_review(("code_review", "has_unresolved_findings", True))],
                             [self.native_review(("code_review", "has_any_findings", None))]):
                    self.api.native_reviews = rows
                    self.assert_refused("условие требует подтверждения владельца")
                # An exact independent code review is evidence of independence,
                # not a claim that the optional App security scan ran.
                self.api.native_reviews = [self.native_review(
                    ("code_review", "has_any_findings", True),
                    ("security_review", "commit_sha", None),
                    ("security_review", "status", None),
                    ("security_review", "has_any_findings", None),
                    ("security_review", "has_unresolved_findings", None))]
                self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))
                self.api.native_reviews = [self.native_review(
                    ("security_review", "has_unresolved_findings", True))]
                self.assert_refused("условие требует подтверждения владельца")
                self.api.native_reviews = [self.native_review()]
                self.api.confirmations = [comment(
                    f"Подтверждаю слияние PR #1 на `{SHA}`.", REVIEWER, "2026-12-10T12:00:10+00:00")]
                self.assert_refused("условие требует подтверждения владельца")

    def test_native_receipt_requires_clean_app_not_only_resolved_findings(self):
        self.api.native_reviews=[self.native_review(("code_review","has_any_findings",True))]
        self.assertIsNotNone(automerge.native_codex_review_time(1,SHA))
        self.assertIsNone(automerge.native_codex_review_time(1,SHA,require_clean=True))
        self.api.native_reviews=[self.native_review()]
        self.assertIsNotNone(automerge.native_codex_review_time(1,SHA,require_clean=True))

    def test_same_jira_account_rejected_even_with_clean_native_reviews(self):
        self.api.confirmations = [comment(
            f"Подтверждаю слияние PR #1 на `{SHA}`.", REVIEWER, "2026-12-10T12:01:00+00:00")]
        self.api.native_reviews = [self.native_review()]
        with patch.dict(os.environ, {"GZ_AUTOMERGE_OWNER_ACCOUNT_ID": REVIEWER}):
            for reviewer in ("Codex", "Grok", "Claude"):
                with self.subTest(reviewer=reviewer):
                    self.api.reviews = [comment(f"Ревью {reviewer}, #1 на `{SHA}` — одобрено")]
                    self.assert_refused("условие требует подтверждения владельца")

    def test_grok_approval_requires_exact_later_owner_confirmation(self):
        self.api.confirmations = []
        later = "2026-12-10T12:01:00.000+0000"
        self.api.reviews = [comment(f"Ревью Grok, #1 на `{SHA}` — одобрено")]
        self.assert_refused("условие требует подтверждения владельца")
        self.api.confirmations = [
            comment(f"Подтверждаю слияние PR #1 на `{SHA}`.", OWNER, later),
        ]
        self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))
        self.assertEqual([], self.api.merges)

    def test_codex_latest_denial_or_malformed_review_blocks_old_approval(self):
        for title, reason in (
            (f"Ревью Codex, #1 на `{SHA}` — не одобрено", "ревью не одобрено"),
            ("Ревью Codex, #1 на неверный SHA", "последний вердикт не распознан"),
        ):
            with self.subTest(title=title):
                self.api.reviews = [comment(title), review()]
                self.assert_refused(reason)

    def test_codex_untrusted_author_does_not_authorize(self):
        self.api.reviews = [comment(f"Ревью Codex, #1 на `{SHA}` — одобрено", "other-account")]
        self.assert_refused("вердикт Claude не найден")

    def test_latest_decision_wins_including_unknown_decision(self):
        for decision in ("не одобрено: требует решения владельца", "вердикт отложен"):
            with self.subTest(decision=decision):
                self.api.reviews = [review(decision=decision), review()]
                self.assert_refused("отказ")
        self.api.reviews = [comment("Ревью Claude, #1 на неверный SHA"), review()]
        self.assert_refused("последний вердикт не распознан")

    def test_restrictive_conditional_does_not_fall_back_to_old_approval(self):
        self.api.confirmations = []
        self.api.reviews = [review(decision="одобрено с условиями", tail="\nУсловия: не сливать"), review()]
        self.assert_refused("условие требует подтверждения владельца")

    def test_ambiguous_positive_title_and_unpaired_backticks_are_refused(self):
        approval = review()["body"]
        for title in (
            f"{approval}: требуется отдельное решение",
            f"{approval} с условиями. Требуется отдельное решение",
            approval.replace(f"`{SHA}`", f"`{SHA}"),
            approval.replace(f"`{SHA}`", f"{SHA}`"),
        ):
            with self.subTest(title=title):
                self.api.reviews = [comment(title), review()]
                self.assert_refused("последний вердикт не распознан")

    def test_denial_title_requires_full_match(self):
        self.api.reviews = [review(decision="не одобрено с условиями"), review()]
        self.assert_refused("последний вердикт не распознан")

    def test_untrusted_account_cannot_approve(self):
        self.api.reviews = [review(author="other-account")]
        self.assert_refused("вердикт Claude не найден")

    def test_fails_closed_if_reviewer_is_unconfigured(self):
        with patch.dict(os.environ, {"GZ_AUTOMERGE_REVIEWER_ACCOUNT_ID": ""}):
            self.assert_refused("вердикт Claude не найден")

    def test_linux_only_branch_does_not_require_windows(self):
        self.api.base = "l5/linux-only-20261225"
        for optional in ([], [run("windows", 2, "completed", "failure")],
                         [run("windows", 2, "in_progress", None)]):
            with self.subTest(optional=optional), patch.dict(os.environ, {
                    "GZ_AUTOMERGE_BASE_REF": self.api.base}):
                self.api.runs = [run("linux", 1), *optional]
                self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))
                self.api.runs = optional
                self.assert_refused("linux=missing")
        self.assertEqual([], self.api.merges)

    def test_main_still_requires_windows_and_unknown_base_ref_is_refused(self):
        self.api.runs = [run("linux", 1)]
        with patch.dict(os.environ, {"GZ_AUTOMERGE_BASE_REF": "main"}):
            self.assert_refused("windows=missing")
        with patch.dict(os.environ, {"GZ_AUTOMERGE_BASE_REF": "untrusted"}):
            self.assert_refused("base")

    def test_latest_check_blocks_if_pending_or_failed(self):
        for status, conclusion in (("in_progress", None), ("completed", "failure")):
            with self.subTest(status=status):
                self.api.runs = [run("linux", 3, status, conclusion), run("linux", 1), run("windows", 2)]
                self.assert_refused("linux=")
        self.assertTrue(any("filter=all" in path for path in self.api.requests))

    def test_checks_ignore_other_heads_and_require_completed_status(self):
        wrong_head = {**run("linux", 3), "head_sha": OTHER}
        self.api.runs = [wrong_head, run("windows", 2)]
        self.assert_refused("linux=missing")
        self.api.runs.append(run("linux", 4, status="success"))
        self.assert_refused("linux=not-completed")

    def test_conditional_approval_without_restriction_can_merge(self):
        self.api.reviews = [review(decision="одобрено с условиями.")]
        self.assertIn("слит", self.main("--execute", "--pr", "1"))
        self.assertEqual([(1, {"merge_method": "merge", "sha": SHA})], self.api.merges)

    def test_jira_adf_preserves_review_header_and_restrictive_paragraph(self):
        self.api.confirmations = []
        heading = f"Ревью Claude, #1 на {SHA} — одобрено с условиями"
        self.api.reviews = [comment({
            "type": "doc",
            "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": heading}]},
                {"type": "paragraph", "content": [
                    {"type": "text", "text": "не"},
                    {"type": "hardBreak"},
                    {"type": "text", "text": "сливать"},
                ]},
            ],
        })]
        self.assert_refused("условие требует подтверждения владельца")

    def test_owner_confirmation_is_bound_to_account_pr_sha_and_time(self):
        self.api.reviews = [review(decision="одобрено с условиями", tail="\nпосле подтверждения владельца")]
        confirmation = f"Подтверждаю слияние PR #1 на `{SHA}`."
        later = "2026-12-10T12:01:00.000+0000"
        self.api.confirmations = [
            comment(confirmation, "other-account", later),
            comment(confirmation.replace("#1", "#2"), OWNER, later),
            comment(confirmation.replace(SHA, OTHER), OWNER, later),
            comment(confirmation.replace(f"`{SHA}`", f"`{SHA}"), OWNER, later),
            comment(confirmation.replace(f"`{SHA}`", f"{SHA}`"), OWNER, later),
            comment(confirmation, OWNER, "2026-12-10T11:00:00.000+0000"),
        ]
        self.assert_refused("условие требует подтверждения владельца")
        self.api.confirmations.insert(0, comment(confirmation, OWNER, later))
        self.assertIn("слит", self.main("--execute", "--pr", "1"))

    def test_jira_adf_quote_cannot_replace_a_review(self):
        self.api.reviews = [comment(quote(review()["body"])), review(decision="не одобрено")]
        self.assert_refused("ревью не одобрено")

    def test_jira_adf_quote_cannot_confirm_a_merge(self):
        self.api.reviews = [review(decision="одобрено с условиями", tail="\nне сливать")]
        self.api.confirmations = [comment(
            quote(f"Подтверждаю слияние PR #1 на `{SHA}`."),
            OWNER,
            "2026-12-10T12:01:00.000+0000",
        )]
        self.assert_refused("условие требует подтверждения владельца")

    def test_unresolved_review_thread_on_later_page_blocks_merge(self):
        self.api.thread_pages = {
            None: threads(resolved=(True,), next_cursor="next"),
            "next": threads(resolved=(False,)),
        }
        self.assert_refused("проверка веток обсуждения")
        self.assertEqual(2, self.api.requests.count("graphql"))

    def test_review_thread_lookup_must_be_complete_and_match_exact_head(self):
        for page in (
            threads(OTHER),
            {"errors": [{"message": "Unavailable"}], **threads()},
            threads(resolved=(None,)),
            threads(next_cursor="repeat"),
        ):
            with self.subTest(page=page):
                self.api.thread_pages = {None: page, "repeat": page}
                self.assert_refused("проверка веток обсуждения")

    def test_sensitive_paths_require_direct_approval(self):
        self.api.reviews = [review(decision="одобрено с условиями")]
        for name in (
            ".github/workflows/getzilla.yml",
            "trust-ci/README.md",
            "factory/src/getzilla_factory/m0_actions.py",
            ".getzilla/getzilla/architecture_fitness.py",
            "architecture/rules.yaml",
            ".getzilla/getzilla/cost_guard.py",
            "factory/src/getzilla_factory/pricing.py",
            "factory/src/getzilla_factory/resources/019_usage_token_components.sql",
            "factory/src/getzilla_factory/resources/005_security_accounting_commands.sql",
            "scripts/getzilla_architecture.py",
        ):
            with self.subTest(name=name):
                self.api.paths = [{"filename": "ordinary.py", "previous_filename": name}]
                self.assert_refused("защищённая область")

    def test_sensitive_paths_require_explicit_condition_for_all_reviewers(self):
        self.api.paths = [{"filename": "ordinary.py", "previous_filename": "trust-ci/README.md"}]
        for reviewer in ("Claude", "Codex", "Grok"):
            with self.subTest(reviewer=reviewer):
                conditional = review(decision="одобрено с условиями")["body"].replace("Claude", reviewer)
                self.api.reviews = [comment(conditional)]
                self.assert_refused("защищённая область")
                explicit = review(decision="одобрено с условиями", tail="\nпосле подтверждения владельца")
                explicit["body"] = explicit["body"].replace("Claude", reviewer)
                self.api.reviews = [explicit]
                self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))
                self.assertEqual([], self.api.merges)

    def test_owner_confirmation_allows_protected_conditional_approval(self):
        self.api.reviews = [review(decision="одобрено с условиями", tail="\nпосле подтверждения владельца")]
        self.api.confirmations = [comment(
            f"Подтверждаю слияние PR #1 на `{SHA}`.", OWNER, "2026-12-10T12:01:00.000+0000"
        )]
        self.api.paths = [{"filename": "M0/policy.py"}]
        self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))

    def test_closed_pr_is_refused(self):
        def closed(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            response["state"] = "closed"
            return response
        self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
        self.assert_refused("state=closed")

    def test_empty_incomplete_jira_page_is_refused(self):
        self.enterContext(patch.object(
            automerge, "jira_get", return_value={"comments": [], "total": 1}
        ))
        self.assert_refused("ошибка проверки: RuntimeError")

    def test_file_after_first_page_counts(self):
        self.api.reviews = [review(decision="одобрено с условиями")]
        self.api.paths = [{"filename": f"file{index}"} for index in range(100)]
        self.api.paths.append({"filename": "trust-ci/README.md"})
        self.assert_refused("защищённая область")

    def test_base_head_and_embedded_verdict_fail_closed(self):
        self.api.base = "release"
        self.assert_refused("base не main")
        self.api.base = "main"
        self.api.head = OTHER
        self.assert_refused("head SHA")
        self.api.head = SHA
        self.api.reviews[0]["body"] = "Цитата:\n" + self.api.reviews[0]["body"]
        self.assert_refused("вердикт Claude не найден")

    def test_dry_run_never_merges_or_notifies(self):
        self.assertIn("сухой прогон слияние разрешено", self.main("--dry-run", "--pr", "1"))
        self.assertEqual([], self.api.merges)
        self.notification.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_default_mode_is_dry_run(self):
        self.assertIn("сухой прогон слияние разрешено", self.main("--pr", "1"))
        self.assertEqual([], self.api.merges)
        self.notification.assert_not_called()

    def test_execute_allows_merge(self):
        self.assertIn("слит", self.main("--execute", "--pr", "1"))
        self.assertEqual([(1, {"merge_method": "merge", "sha": SHA})], self.api.merges)

    def test_selected_exact_head_refuses_different_current_verdict(self):
        self.assertIn("expected head", self.main("--execute", "--pr", "1", "--expected-head", OTHER))
        self.assertEqual([], self.api.merges)
        self.assertFalse(self.state.exists())
        self.assertIn("слит", self.main("--execute", "--pr", "1", "--expected-head", SHA))
        self.assertEqual([(1, {"merge_method": "merge", "sha": SHA})], self.api.merges)

    def test_selected_exact_base_rechecked_before_linux_merge(self):
        self.api.base = automerge.LINUX_ONLY_BRANCH
        with patch.dict(os.environ, {automerge.BASE_REF_ENV: self.api.base}):
            args = ("--execute", "--pr", "1", "--expected-head", SHA, "--expected-base-sha", OTHER)
            self.api.base_tip = "c" * 40
            self.assertIn("expected base", self.main(*args))
            self.assertEqual([], self.api.merges)
            self.api.base_tip = OTHER
            self.assertIn("слит", self.main(*args))
        self.assertEqual([(1, {"merge_method": "merge", "sha": SHA})], self.api.merges)

    def test_repeated_execute_does_not_merge_again(self):
        self.assertIn("слит", self.main("--execute", "--pr", "1"))
        self.assertIn("слит", self.main("--execute", "--pr", "1"))
        self.assertEqual([(1, {"merge_method": "merge", "sha": SHA})], self.api.merges)
        self.assertEqual(1, self.notification.call_count)

    def test_merged_pull_is_never_merged_again(self):
        def merged(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            if isinstance(response, dict) and "head" in response:
                response["merged"] = True
            return response

        self.enterContext(patch.object(automerge, "gh_api", side_effect=merged))
        self.assertIn("уже слит", self.main("--execute", "--pr", "1"))
        self.assertEqual([], self.api.merges)

    def test_execute_and_dry_run_conflict(self):
        with patch("sys.argv", ["gz_automerge", "--execute", "--dry-run", "--pr", "1"]):
            with self.assertRaises(SystemExit) as error:
                automerge.main()
        self.assertEqual(2, error.exception.code)

    def test_existing_jira_result_is_not_written_again(self):
        result = f"# 1: слит SHA {SHA}"
        self.api.confirmations.append(comment(result, OWNER))
        self.assertIn("слит", self.main("--execute", "--pr", "1"))
        self.notification.assert_not_called()

    def test_merge_attempt_marker_recovers_closed_pr_without_remerge(self):
        self.state.write_text(json.dumps({"__merge_attempt__:1": {"sha": SHA}}))

        def closed(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            response["state"] = "closed"
            response["merged"] = True
            return response

        self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
        self.assertIn("слит", self.main("--execute", "--pr", "1"))
        self.assertEqual([], self.api.merges)

    def test_open_merge_attempt_stays_blocked_without_remerge(self):
        self.state.write_text(json.dumps({"__merge_attempt__:1": {"sha": SHA}}))
        self.assertIn("незавершённая попытка merge", self.main("--execute", "--pr", "1"))
        self.assertEqual([], self.api.merges)
        self.assertIn("__merge_attempt__:1", json.loads(self.state.read_text()))

    def test_uncertain_merge_keeps_its_marker_and_is_not_repeated(self):
        self.api.merge_errors.add(1)
        self.assertIn("RuntimeError", self.main("--execute", "--pr", "1"))
        self.assertEqual(json.loads(self.state.read_text()),
                         UNCERTAIN_STATE)
        self.assertIn("незавершённая попытка merge", self.main("--execute", "--pr", "1"))
        self.assertEqual([(1, {"merge_method": "merge", "sha": SHA})], self.api.merges)
        self.assertEqual(json.loads(self.state.read_text()),
                         UNCERTAIN_STATE)
        # The refusal is reported once; the second run repeats nothing.
        self.assertEqual([call.args[0] for call in self.notification.call_args_list],
                         ["# 1: отказ ошибка проверки: RuntimeError"])

    def test_unsent_jira_line_of_a_merged_pr_is_sent_by_the_next_batch_run(self):
        first_result = f"# 1: слит SHA {SHA}"
        second_result = f"# 2: слит SHA {SHA}"
        self.api.reviews.append(review(number=2))
        failed = []

        def notify(line):
            if line == first_result and not failed:
                failed.append(line)
                raise OSError("Jira unavailable")

        self.notification.side_effect = notify
        with contextlib.redirect_stderr(io.StringIO()):
            self.main("--execute")
        self.assertIn("__jira_pending__:1", self.state.read_text())
        # The PR is closed now: only its saved line brings it back into the batch.
        self.api.open_numbers = [2]
        self.assertEqual([second_result], self.main("--execute").splitlines())
        self.assertEqual([first_result, second_result, first_result],
                         [call.args[0] for call in self.notification.call_args_list])
        self.assertEqual({"1": first_result, "2": second_result}, json.loads(self.state.read_text()))
        self.assertEqual([1, 2], [number for number, _ in self.api.merges])

    def test_reconciliation_replaces_an_undelivered_refusal_by_the_merge_result(self):
        refusal = "# 1: отказ ошибка проверки: RuntimeError"
        result = f"# 1: слит SHA {SHA}"
        self.state.write_text(json.dumps({"1": refusal, "__merge_attempt__:1": {"sha": SHA},
                                          "__jira_pending__:1": refusal}))

        def closed(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            response["state"] = "closed"
            response["merged"] = True
            return response

        self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
        self.assertIn(result, self.main("--execute", "--pr", "1"))
        self.assertEqual([result], [call.args[0] for call in self.notification.call_args_list])
        self.assertEqual({"1": result}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)

    def test_jira_failure_during_reconciliation_is_delivered_by_the_next_batch_run(self):
        result = f"# 1: слит SHA {SHA}"
        self.state.write_text(json.dumps({"__merge_attempt__:1": {"sha": SHA}}))

        def closed(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            if isinstance(response, dict):
                response["state"] = "closed"
                response["merged"] = True
            return response

        self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
        failed = []

        def notify(line):
            if not failed:
                failed.append(line)
                raise OSError("Jira unavailable")

        self.notification.side_effect = notify
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertIn(result, self.main("--execute", "--pr", "1"))
        self.assertEqual("# 1: ошибка записи в Jira: OSError", errors.getvalue().strip())
        self.assertEqual({"1": result, "__jira_pending__:1": result}, json.loads(self.state.read_text()))
        self.api.open_numbers = [2]
        self.assertEqual([], self.main("--execute").splitlines())
        self.assertEqual([result, result], [call.args[0] for call in self.notification.call_args_list])
        self.assertEqual({"1": result}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)

    def test_a_pr_closed_without_merge_ends_its_attempt_with_a_reported_refusal(self):
        self.state.write_text(json.dumps({"__merge_attempt__:1": {"sha": SHA}}))

        def closed(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            if isinstance(response, dict):
                response["state"] = "closed"
                response["merged"] = False
            return response

        self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
        refusal = "# 1: отказ state=closed"
        self.assertIn(refusal, self.main("--execute", "--pr", "1"))
        self.assertEqual([refusal], [call.args[0] for call in self.notification.call_args_list])
        self.assertEqual({"1": refusal}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)

    def test_a_merge_reply_without_an_explicit_confirmation_is_uncertain(self):
        for reply in ({}, {"merged": "true"}, {"merged": False}, {"message": "Processing"}):
            with self.subTest(reply=reply):
                self.state.write_text("{}")
                self.api.merge_reply = reply
                self.assertIn("RuntimeError", self.main("--execute", "--pr", "1"))
                self.assertIn("__merge_attempt__:1", json.loads(self.state.read_text()))
        self.assertEqual([1, 1, 1, 1], [number for number, _ in self.api.merges])

    def test_a_pr_reply_of_another_shape_keeps_the_attempt_and_still_delivers(self):
        refusal = "# 1: отказ ошибка проверки: RuntimeError"
        for reply in (None, [], {"state": "closed", "merged": True, "head": None}):
            with self.subTest(reply=reply):
                self.notification.reset_mock()
                self.state.write_text(json.dumps({"1": refusal, "__merge_attempt__:1": {"sha": SHA},
                                                  "__jira_pending__:1": refusal}))
                self.enterContext(patch.object(automerge, "gh_api", return_value=reply))
                self.assertIn("незавершённая попытка merge", self.main("--execute", "--pr", "1"))
                self.assertEqual([refusal], [call.args[0] for call in self.notification.call_args_list])
                self.assertEqual({"1": refusal, "__merge_attempt__:1": {"sha": SHA}}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)

    def test_reconciliation_ends_an_attempt_only_on_an_explicit_outcome(self):
        for changes in ({"state": None}, {"state": "closed"}, {"merged": None}):
            with self.subTest(changes=changes):
                self.state.write_text(json.dumps({"__merge_attempt__:1": {"sha": SHA}}))

                def replied(path, method="GET", fields=None):
                    response = API.github(self.api, path, method, fields)
                    if isinstance(response, dict) and "head" in response:
                        response.update(changes)
                    return response

                self.enterContext(patch.object(automerge, "gh_api", side_effect=replied))
                self.assertIn("незавершённая попытка merge", self.main("--execute", "--pr", "1"))
                self.assertEqual({"__merge_attempt__:1": {"sha": SHA}}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)
        self.notification.assert_not_called()

    def test_a_review_without_a_full_sha_is_refused_and_leaves_no_marker(self):
        self.api.reviews = [comment(f"Ревью Claude, #1 на `{SHA[:-1]}` — одобрено")]
        self.assertIn("последний вердикт не распознан", self.main("--execute", "--pr", "1"))
        self.assertEqual({"1": "# 1: отказ последний вердикт не распознан"}, json.loads(self.state.read_text()))
        self.api.reviews = [comment(f"Ревью Claude, #0 на `{SHA}` — одобрено")]
        self.assertIn("вердикт Claude не найден", self.main("--execute", "--pr", "1"))
        # A verdict for PR 0 never enters the batch.
        self.api.open_numbers = [0]
        self.assertEqual([], self.main("--execute").splitlines())
        self.api.open_numbers = [1, 2]
        self.assertEqual([], self.api.merges)

    def test_the_attempt_marker_is_never_saved_with_a_sha_of_another_shape(self):
        self.api.reviews = [comment(f"Ревью Claude, #1 на `{SHA[:-1]}` — одобрено")]
        saved = []
        original = automerge.save_state

        def recording(state):
            saved.append(json.loads(json.dumps(state)))
            original(state)

        self.enterContext(patch.object(automerge, "save_state", side_effect=recording))
        self.main("--execute", "--pr", "1")
        for state in saved:
            for key, value in state.items():
                if key.startswith("__merge_attempt__:"):
                    self.assertRegex(value["sha"], r"^[0-9a-f]{40}$")
        self.assertEqual([], self.api.merges)

    def test_a_state_path_that_is_not_a_file_refuses_the_execute_mode(self):
        self.state.mkdir()
        output = io.StringIO()
        with patch("sys.argv", ["gz_automerge", "--execute", "--pr", "1"]), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, automerge.main())
        self.assertEqual("", output.getvalue())
        self.assertEqual([], self.api.merges)
        self.notification.assert_not_called()

    def test_a_pending_line_of_an_unresolved_attempt_is_delivered_and_the_marker_stays(self):
        refusal = "# 1: отказ ошибка проверки: RuntimeError"
        self.state.write_text(json.dumps({"1": refusal, "__merge_attempt__:1": {"sha": SHA},
                                          "__jira_pending__:1": refusal}))
        self.assertIn("незавершённая попытка merge", self.main("--execute", "--pr", "1"))
        self.assertEqual([refusal], [call.args[0] for call in self.notification.call_args_list])
        self.assertEqual({"1": refusal, "__merge_attempt__:1": {"sha": SHA}}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)

    def test_a_merge_result_equal_to_the_saved_result_is_not_sent_again(self):
        result = f"# 1: слит SHA {SHA}"
        self.state.write_text(json.dumps({"1": result, "__merge_attempt__:1": {"sha": SHA}}))

        def closed(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            if isinstance(response, dict) and "head" in response:
                response["state"] = "closed"
                response["merged"] = True
            return response

        self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertIn(result, self.main("--execute", "--pr", "1"))
        self.assertEqual("", errors.getvalue())
        self.notification.assert_not_called()
        self.assertEqual({"1": result}, json.loads(self.state.read_text()))

    def test_a_confirmed_result_drops_an_older_unsent_refusal(self):
        for merged, line in ((True, f"# 1: слит SHA {SHA}"), (False, "# 1: отказ state=closed")):
            with self.subTest(merged=merged):
                self.notification.reset_mock()
                self.state.write_text(json.dumps({"1": line, "__merge_attempt__:1": {"sha": SHA},
                                                  "__jira_pending__:1": "# 1: отказ ошибка проверки: RuntimeError"}))

                def closed(path, method="GET", fields=None):
                    response = API.github(self.api, path, method, fields)
                    if isinstance(response, dict) and "head" in response:
                        response.update(state="closed", merged=merged)
                    return response

                self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
                self.assertIn(line, self.main("--execute", "--pr", "1"))
                self.notification.assert_not_called()
                self.assertEqual({"1": line}, json.loads(self.state.read_text()))

    def test_a_pending_line_equal_to_the_confirmed_result_is_still_delivered(self):
        for merged, line in ((True, f"# 1: слит SHA {SHA}"), (False, "# 1: отказ state=closed")):
            with self.subTest(merged=merged):
                self.notification.reset_mock()
                self.state.write_text(json.dumps({"1": line, "__merge_attempt__:1": {"sha": SHA},
                                                  "__jira_pending__:1": line}))

                def closed(path, method="GET", fields=None):
                    response = API.github(self.api, path, method, fields)
                    if isinstance(response, dict) and "head" in response:
                        response.update(state="closed", merged=merged)
                    return response

                self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
                self.assertIn(line, self.main("--execute", "--pr", "1"))
                self.assertEqual([line], [call.args[0] for call in self.notification.call_args_list])
                self.assertEqual({"1": line}, json.loads(self.state.read_text()))

    def test_a_closed_pr_refusal_equal_to_the_saved_result_is_not_sent_again(self):
        refusal = "# 1: отказ state=closed"
        self.state.write_text(json.dumps({"1": refusal, "__merge_attempt__:1": {"sha": SHA}}))

        def closed(path, method="GET", fields=None):
            response = API.github(self.api, path, method, fields)
            if isinstance(response, dict) and "head" in response:
                response["state"] = "closed"
                response["merged"] = False
            return response

        self.enterContext(patch.object(automerge, "gh_api", side_effect=closed))
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertIn(refusal, self.main("--execute", "--pr", "1"))
        self.assertEqual("", errors.getvalue())
        self.notification.assert_not_called()
        self.assertEqual({"1": refusal}, json.loads(self.state.read_text()))

    def test_saved_entries_recover_when_the_open_listing_fails(self):
        refusal = "# 1: отказ ошибка проверки: RuntimeError"
        self.state.write_text(json.dumps({"1": refusal, "__merge_attempt__:1": {"sha": SHA},
                                          "__jira_pending__:1": refusal}))

        def failing(path, method="GET", fields=None):
            if "/pulls?" in path:
                raise OSError("GitHub down")
            return API.github(self.api, path, method, fields)

        self.enterContext(patch.object(automerge, "gh_api", side_effect=failing))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIn("незавершённая попытка merge", self.main("--execute"))
        self.assertEqual([refusal], [call.args[0] for call in self.notification.call_args_list])
        self.assertEqual({"1": refusal, "__merge_attempt__:1": {"sha": SHA}}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)

    def test_a_state_path_that_is_a_symlink_refuses_the_execute_mode(self):
        target = self.state.with_name("target.json")
        target.write_text("{}")
        target.chmod(0o600)
        self.state.symlink_to(target)
        output = io.StringIO()
        with patch("sys.argv", ["gz_automerge", "--execute", "--pr", "1"]),                 contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, automerge.main())
        self.assertEqual("", output.getvalue())
        self.assertTrue(self.state.is_symlink())
        self.assertEqual("{}", target.read_text())
        self.assertEqual([], self.api.merges)

    def test_a_refusal_without_a_verdict_is_saved_with_its_jira_line(self):
        for reviews, line in (([], "# 1: отказ вердикт Claude не найден"),):
            with self.subTest(line=line):
                self.api.reviews = reviews
                self.assertIn(line, self.main("--execute", "--pr", "1"))
                self.assertEqual([line], [call.args[0] for call in self.notification.call_args_list])
                self.assertEqual({"1": line}, json.loads(self.state.read_text()))
        self.assertEqual([], self.api.merges)

    def test_abbreviated_options_are_refused(self):
        for arguments in (["--e", "--pr", "1"], ["--exec", "--pr", "1"], ["--execute", "--pr", "01"]):
            with self.subTest(arguments=arguments):
                with patch("sys.argv", ["gz_automerge", *arguments]), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        automerge.main()
                self.assertEqual(2, error.exception.code)
        self.assertEqual([], self.api.merges)
        self.notification.assert_not_called()

    def test_unreadable_state_refuses_the_execute_mode(self):
        for text in ("not json", "[]", '"text"', '{"__merge_attempt__:1": null}',
                     '{"__merge_attempt__:1": {"sha": "x"}}', '{"__merge_attempt__:x": {"sha": "' + SHA + '"}}',
                     '{"__merge_attempt__:1": {"sha": "' + SHA + '", "extra": 1}}',
                     '{"__jira_pending__:1": 5}', '{"__jira_pending__:x": "line"}', '{"1": 5}', '{"other": 1}',
                     '{"__merge_attempt__:001": {"sha": "' + SHA + '"}}', '{"__jira_pending__:01": "line"}',
                     '{"01": "line"}', '{"0": "line"}', '{"unknown:1": "line"}',
                     '{"1": "x", "1": "y"}', '{"__merge_attempt__:1": null, "__merge_attempt__:1": {"sha": "' + SHA + '"}}'):
            with self.subTest(text=text):
                self.state.write_text(text)
                output = io.StringIO()
                with patch("sys.argv", ["gz_automerge", "--execute", "--pr", "1"]), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(1, automerge.main())
                self.assertEqual("", output.getvalue())
                self.assertEqual(text, self.state.read_text())
        self.assertEqual([], self.api.merges)
        self.notification.assert_not_called()

    def test_batch_budget_scales_and_is_bounded(self):
        for count, expected in ((0, 90), (1, 90), (10, 360), (22, 540), (100, 540)):
            with self.subTest(count=count):
                self.assertEqual(expected, automerge.batch_budget_seconds(count))

    def test_batch_budget_defers_only_between_prs_and_resumes(self):
        self.api.reviews.append(review(number=2))
        with patch("time.monotonic", side_effect=[0, 121, 121]):
            output = self.main("--execute")
        self.assertEqual([1], [number for number, _ in self.api.merges])
        self.assertIn("отложено 1 PR", output)
        state = json.loads(self.state.read_text())
        self.assertEqual({"1": f"# 1: слит SHA {SHA}"}, state)
        self.main("--execute")
        self.assertEqual([1, 2], [number for number, _ in self.api.merges])

    def test_merge_and_notification_failures_do_not_stop_the_next_pr(self):
        self.api.reviews.append(review(number=2))
        self.api.merge_errors.add(1)
        observations = []

        def notify(line):
            state_at_notification = self.state.read_text() if self.state.is_file() else "{}"
            observations.append((line, state_at_notification))
            if line.startswith("# 1:"):
                raise OSError("Jira unavailable")

        self.notification.side_effect = notify
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            output = self.main("--execute")
        first_result = "# 1: отказ ошибка проверки: RuntimeError"
        second_result = f"# 2: слит SHA {SHA}"
        self.assertEqual([first_result, second_result], output.splitlines())
        self.assertEqual("# 1: ошибка записи в Jira: OSError", errors.getvalue().strip())
        self.assertEqual(
            [
                (first_result, {"1": first_result, "__merge_attempt__:1": {"sha": SHA},
                                "__jira_pending__:1": first_result}),
                (second_result, {"1": first_result, "2": second_result, "__merge_attempt__:1": {"sha": SHA},
                                 "__jira_pending__:2": second_result, "__jira_pending__:1": first_result}),
            ],
            [(line, json.loads(state)) for line, state in observations],
        )
        self.assertEqual([1, 2], [number for number, _ in self.api.merges])
        self.assertEqual(
            {"1": first_result, "2": second_result, "__merge_attempt__:1": {"sha": SHA},
             "__jira_pending__:1": first_result},
            json.loads(self.state.read_text()),
        )

    def test_jira_failure_after_successful_merge_preserves_state_and_continues(self):
        self.api.reviews.append(review(number=2))
        first_result = f"# 1: слит SHA {SHA}"
        second_result = f"# 2: слит SHA {SHA}"
        observations = []

        def notify(line):
            state_at_notification = self.state.read_text() if self.state.is_file() else "{}"
            observations.append((line, state_at_notification))
            if line == first_result:
                raise OSError("Jira unavailable")

        self.notification.side_effect = notify
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            output = self.main("--execute")
        self.assertEqual([first_result, second_result], output.splitlines())
        self.assertEqual("# 1: ошибка записи в Jira: OSError", errors.getvalue().strip())
        self.assertEqual(
            [
                (first_result, {"1": first_result, "__jira_pending__:1": first_result}),
                (second_result, {"1": first_result, "2": second_result, "__jira_pending__:2": second_result,
                                 "__jira_pending__:1": first_result}),
            ],
            [(line, json.loads(state)) for line, state in observations],
        )
        self.assertEqual([1, 2], [number for number, _ in self.api.merges])
        self.assertEqual(
            {"1": first_result, "2": second_result, "__jira_pending__:1": first_result},
            json.loads(self.state.read_text()),
        )
