"""Inactive trusted-host review port; contract responses only, no real token or network."""

from copy import deepcopy
from dataclasses import replace
import json
import struct
import unittest
from unittest.mock import Mock, patch

from getzilla_factory.release_dispatch import ReleaseIntent
from scripts import getzilla_factory_release_ci_policy as policy
from scripts import getzilla_factory_release_review as review
from getzilla import github_metadata as worker
from scripts.getzilla_factory_release_readback import ReleaseMergeSource
from factory.tests.test_release_ci_policy import selection


SHA = "c1e6683e05a470df98be96a9809047c27608fee5"
TREE = "d7c396658c8e2b4e9898b8bcd79abfbbe50fe312"
HEAD = "71e24f00bdef1ca18a718a9fb5f094c218b1997c"


class ReviewReadbackTests(unittest.TestCase):
    def setUp(self):
        self.intent = ReleaseIntent("9.0.200", SHA, TREE, "getzilla-v9.0.200.zip", "a" * 64, 42)
        self.source = ReleaseMergeSource("Dimkox/Getzilla", 1202, SHA, TREE, HEAD, TREE, "b" * 40)
        self.policy = policy._parse_policy(json.dumps(selection()).encode())
        self.credential = Mock(return_value="synthetic-test-only")
        self.state = dict(
            code_review=dict(commit_sha=HEAD, status="completed", has_any_findings=True,
                             has_unresolved_findings=False),
            security_review=dict(commit_sha=HEAD, has_unresolved_findings=False),
        )
        self.comment = dict(id=8042848963, updated_at="2026-12-24T18:40:24Z",
                            user=dict(id=199175422, login="chatgpt-codex-connector[bot]", type="Bot"),
                            performed_via_github_app=dict(id=1144995, slug="chatgpt-codex-connector"))
        self.calls = []

    def frame(self, value):
        raw = json.dumps(value).encode("utf-8")
        return struct.pack("!II", 200, len(raw)) + raw

    def comments(self, page):
        if page == 1:
            # First complete page contains no trusted review; a later page does.
            return [dict(id=i, user=dict(id=1), body="not a review") for i in range(100)]
        body = "<!-- codex-pull-request-review-summary -->\n<!-- codex-review-state:v1 " + json.dumps(self.state) + " -->"
        return [{**self.comment, "body": body}]

    def threads(self, cursor):
        nodes = [dict(id="thread-first" if cursor is None else "thread-second", isResolved=True)]
        return dict(data=dict(repository=dict(databaseId=1404516308, nameWithOwner="Dimkox/Getzilla",
            pullRequest=dict(number=1202, headRefOid=HEAD, reviewThreads=dict(
                nodes=nodes, pageInfo=dict(hasNextPage=cursor is None, endCursor="next" if cursor is None else None))))))

    def exchange(self, payload, _deadline):
        request = json.loads(payload)
        # Reuse actual worker's closed request builder to exercise scope.
        method, url, body, _headers = worker.review_request_spec(request)
        self.assertEqual(request["number"], 1202)
        self.calls.append((request["operation"], request["page"], request["cursor"]))
        if method == "GET":
            self.assertTrue(url.startswith("https://api.github.com/repos/Dimkox/Getzilla/issues/1202/comments?"))
            return self.frame(self.comments(request["page"]))
        self.assertEqual((method, url), ("POST", "https://api.github.com/graphql"))
        self.assertEqual(json.loads(body)["query"], worker._REVIEW_QUERY)
        self.assertNotIn("mutation", worker._REVIEW_QUERY)
        return self.frame(self.threads(request["cursor"]))

    def observe(self, *, policies=None, sources=None, exchange=None):
        with patch.object(review, "load_release_ci_policy", side_effect=policies or [self.policy, self.policy]), patch.object(
                review, "observe_current_main_merge", side_effect=sources or [self.source, self.source]), patch.object(
                review, "_exchange", side_effect=exchange or self.exchange):
            return review.observe_release_review(self.intent, 1202, credential_provider=self.credential)

    def test_exact_pinned_app_and_threads_complete_and_repeat(self):
        result = self.observe()
        self.assertEqual(result.source, self.source)
        self.assertEqual(result.policy_digest, self.policy.digest)
        self.assertEqual((result.app_id, result.bot_id, result.comment.comment_id), (1144995, 199175422, 8042848963))
        self.assertEqual(result.resolved_thread_ids, ("thread-first", "thread-second"))
        self.assertEqual(self.calls, [
            ("comments", 1, None), ("comments", 2, None),
            ("threads", None, None), ("threads", None, "next"),
        ] * 2)
        self.credential.assert_called_once_with()
        self.assertFalse(hasattr(result, "approved"))
        self.assertFalse(hasattr(result, "allowed"))

    def test_missing_policy_or_source_never_requests_credential(self):
        self.assertIsNone(self.observe(policies=[policy.ReleaseCIPolicyError("missing")]))
        self.assertIsNone(self.observe(sources=[None]))
        self.credential.assert_not_called()
        self.assertFalse(self.calls)

    def test_fake_app_old_head_unresolved_or_conflicting_review_denied(self):
        original = deepcopy(self.comment)
        state = deepcopy(self.state)
        for changes in ({"performed_via_github_app": None},
                        {"performed_via_github_app": {"id": 1, "slug": "chatgpt-codex-connector"}},
                        {"user": {"id": 199175422, "login": "chatgpt-codex-connector[bot]", "type": "User"}}):
            with self.subTest(changes=changes):
                self.comment = {**original, **changes}
                self.assertIsNone(self.observe())
        self.comment = original
        for changes in ({"commit_sha": SHA}, {"has_unresolved_findings": True}, {"status": "in_progress"}):
            self.state = {**state, "code_review": {**state["code_review"], **changes}}
            self.assertIsNone(self.observe())
        self.state = {**state, "security_review": {"commit_sha": HEAD, "has_unresolved_findings": True}}
        self.assertIsNone(self.observe())
        self.state = state
        normal = self.comments
        with patch.object(self, "comments", side_effect=lambda page: normal(page) * 2 if page == 2 else normal(page)):
            self.assertIsNone(self.observe())

    def test_later_thread_unresolved_old_head_and_cursor_cycle_denied(self):
        normal = self.threads
        for variant in ("unresolved", "old-head", "cycle", "foreign", "bad-schema"):
            def changed(cursor, variant=variant):
                result = normal(cursor)
                if cursor:
                    repo = result["data"]["repository"]
                    pull = repo["pullRequest"]
                    threads = pull["reviewThreads"]
                    if variant == "unresolved":
                        threads["nodes"][0]["isResolved"] = False
                    elif variant == "old-head":
                        pull["headRefOid"] = SHA
                    elif variant == "cycle":
                        threads["pageInfo"] = dict(hasNextPage=True, endCursor="next")
                    elif variant == "foreign":
                        repo["databaseId"] = 1
                    else:
                        del threads["pageInfo"]
                return result
            with self.subTest(variant=variant), patch.object(self, "threads", side_effect=changed):
                self.assertIsNone(self.observe())

    def test_changed_observation_or_source_policy_unavailable_denied(self):
        def changed(payload, deadline):
            if self.calls.count(("comments", 2, None)):
                self.comment["updated_at"] = "2026-12-24T18:41:24Z"
            return self.exchange(payload, deadline)
        self.assertIsNone(self.observe(exchange=changed))
        self.assertIsNone(self.observe(policies=[self.policy, replace(self.policy, digest="f" * 64)]))
        self.assertIsNone(self.observe(sources=[self.source, replace(self.source, review_tree="f" * 40)]))
        self.assertIsNone(self.observe(exchange=lambda *args: struct.pack("!II", 401, 0)))

    def test_worker_scope_is_fixed_and_budget_ends(self):
        request = dict(operation="threads", number=1202, page=None, cursor=None,
                       credential="synthetic-test-only", remaining_ns=5_000_000_000, maximum=1048576)
        for changes in ({"query": "mutation {}"}, {"repository": "other/repo"},
                        {"number": True}, {"cursor": "line\nfeed"}, {"credential": "bad credential"},
                        {"remaining_ns": 5_000_000_001}, {"maximum": 1048577}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                worker.review_request_spec({**request, **changes})
        port = review.BoundedReleaseReviewPort("synthetic-test-only")
        with patch.object(review, "_exchange", return_value=self.frame([])) as exchange:
            for _ in range(14):
                self.assertEqual(port.comments(1202, 1), [])
            with self.assertRaises(review.ReviewUnavailable):
                port.comments(1202, 1)
            self.assertEqual(exchange.call_count, 14)
        port = review.BoundedReleaseReviewPort("synthetic-test-only")
        with patch.object(review, "_exchange", return_value=struct.pack("!II", 200, 1048577) + b"x"):
            with self.assertRaises(review.ReviewUnavailable):
                port.comments(1202, 1)
