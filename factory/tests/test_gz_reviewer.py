import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

from getzilla_factory.gz_reviewer import (
    DiffEvidence, ExecutionEvidence, ModelReview, RateLimited, ReviewController, ReviewRequest, main, run_service,
)


class ReviewerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.now = datetime(2026, 12, 9, 21, tzinfo=timezone.utc)
        self.inspect = Mock(side_effect=lambda request: DiffEvidence(
            request.sha, "a" * 40, ("factory/src/planner.py",), True, True,
        ))
        self.execute = Mock(side_effect=lambda request, diff: self.evidence(diff))
        self.model = Mock(return_value=ModelReview("qwen/example:free", "одобрено"))
        self.publish = Mock()
        self.lookup = Mock(return_value=False)
        self.controller = ReviewController(
            Path(directory.name) / "reviews.sqlite3", trusted_authors={"review-requester"},
            allowed_models={"qwen/example:free"}, inspect=self.inspect, execute=self.execute,
            model=self.model, publish=self.publish, lookup=self.lookup,
        )
        self.addCleanup(self.controller.close)

    @staticmethod
    def evidence(diff, *, passed=True, checks=("forbidden_prefix", "leading_dot", "trailing_dot")):
        return ExecutionEvidence(
            ("planner_suite",), checks, passed, True, diff.head, diff.base, "b" * 64,
            4 if passed else 3, 0 if passed else 1,
        )

    def request(self, number=1, author="review-requester"):
        return ReviewRequest.from_comment(
            author, f"Готово к ревью Claude: PR #{number}, SHA: {number:040x}",
            trusted_authors={"review-requester"},
        )

    def test_three_approved_requests_and_no_repeat(self):
        for number in range(1, 4):
            request = self.request(number)
            self.assertEqual(self.controller.review(request, now=self.now), "published")
        self.assertEqual(self.controller.review(self.request(), now=self.now), "duplicate")
        self.assertEqual(self.model.call_count, 3)
        text = self.publish.call_args.args[1]
        self.assertIn("qwen/example:free", text)
        self.assertIn("trailing_dot", text)
        self.assertIn("planner_suite", text)

    def test_escalates_sensitive_and_incomplete_inventories_without_execution(self):
        for number, paths, complete in [(1, (".github/a.yml",), True), (2, (), False), (3, ("src/.env.local",), True)]:
            request = self.request(number)
            self.inspect.side_effect = None
            self.inspect.return_value = DiffEvidence(request.sha, "a" * 40, paths, complete, True)
            self.assertEqual(self.controller.review(request, now=self.now), "published")
            self.assertIn("нужно ревью Claude", self.publish.call_args.args[1])
        self.execute.assert_not_called()
        self.model.assert_not_called()

    def test_trailing_dot_regression_refuses_approval(self):
        self.execute.side_effect = lambda request, diff: self.evidence(diff, passed=False)
        self.controller.review(self.request(), now=self.now)
        self.assertIn("не одобрено", self.publish.call_args.args[1])
        self.model.assert_not_called()

    def test_does_not_accept_unknown_model_or_missing_evidence(self):
        self.model.return_value = ModelReview("openai/gpt:free", "одобрено")
        self.controller.review(self.request(), now=self.now)
        self.assertIn("нужно ревью Claude", self.publish.call_args.args[1])
        self.execute.side_effect = lambda request, diff: self.evidence(diff, checks=("one",))
        self.controller.review(self.request(2), now=self.now)
        self.assertIn("нужно ревью Claude", self.publish.call_args.args[1])
        self.assertEqual(self.model.call_count, 1)

    def test_rate_limit_has_no_publication_and_retries_after_reset(self):
        self.model.side_effect = RateLimited(self.now)
        request = self.request()
        self.assertEqual(self.controller.review(request, now=self.now), "rate_limited")
        self.publish.assert_not_called()
        self.assertEqual(self.controller.review(self.request(2), now=self.now + timedelta(hours=2)), "paused")
        self.model.side_effect = None
        self.assertEqual(self.controller.review(request, now=self.now + timedelta(hours=3)), "published")

    def test_rate_limit_uses_when_model_responded(self):
        started = self.now + timedelta(hours=2, minutes=59)
        finished = started + timedelta(minutes=2)
        self.model.side_effect = RateLimited(finished)
        self.assertEqual(self.controller.review(self.request(), now=started), "rate_limited")
        self.assertEqual(self.controller.review(self.request(2), now=finished), "paused")
        self.publish.assert_not_called()

    def test_no_blind_retry_if_publication_uncertain(self):
        self.publish.side_effect = OSError
        request = self.request()
        self.assertEqual(self.controller.review(request, now=self.now), "publication_uncertain")
        self.assertEqual(self.controller.review(request, now=self.now), "publication_uncertain")
        self.lookup.return_value = True
        self.assertEqual(self.controller.review(request, now=self.now), "duplicate")
        self.assertEqual(self.publish.call_count, 1)

    def test_daily_model_quota(self):
        for number in range(1, 16):
            self.assertEqual(self.controller.review(self.request(number), now=self.now), "published")
        self.assertEqual(self.controller.review(self.request(16), now=self.now), "quota")
        self.assertEqual(self.controller.review(self.request(16), now=self.now + timedelta(hours=2)), "quota")
        self.assertEqual(self.controller.review(self.request(16), now=self.now + timedelta(hours=3)), "published")
        self.assertEqual(self.model.call_count, 16)

    def test_refuses_stale_test_evidence(self):
        wrong_head = DiffEvidence("f" * 40, "a" * 40, ("src/review.py",), True, True)
        self.execute.side_effect = None
        self.execute.return_value = self.evidence(wrong_head)
        self.controller.review(self.request(), now=self.now)
        self.assertIn("нужно ревью Claude", self.publish.call_args.args[1])
        self.model.assert_not_called()

    def test_same_sha_in_another_pr_does_not_repeat_model(self):
        first = self.request()
        second = ReviewRequest(2, first.sha, first.author)
        self.assertEqual(self.controller.review(first, now=self.now), "published")
        self.assertEqual(self.controller.review(second, now=self.now), "published")
        self.assertIn("нужно ревью Claude", self.publish.call_args.args[1])
        self.assertEqual(self.model.call_count, 1)

    def test_preflight_transport_failure_can_be_retried(self):
        inspect = self.inspect.side_effect
        self.inspect.side_effect = OSError
        self.assertEqual(self.controller.review(self.request(), now=self.now), "inspection_unavailable")
        self.inspect.side_effect = inspect
        self.assertEqual(self.controller.review(self.request(), now=self.now), "published")

    def test_refuses_if_main_moves_during_review(self):
        request = self.request()
        self.inspect.side_effect = [
            DiffEvidence(request.sha, base * 40, ("factory/src/planner.py",), True, True)
            for base in ("a", "c")
        ]
        self.controller.review(request, now=self.now)
        self.assertIn("не одобрено", self.publish.call_args.args[1])

    def test_service_loop_uses_trusted_reader_and_stops(self):
        request = self.request()
        stop = Event()
        publish = Mock(side_effect=lambda *_args: stop.set())
        adapters = SimpleNamespace(
            trusted_authors={"review-requester"}, allowed_models={"qwen/example:free"},
            inspect=self.inspect, execute=self.execute, model=self.model, publish=publish, lookup=self.lookup,
            read_comments=lambda: [
                ("imposter", f"Готово к ревью Claude: PR #2, SHA: {2:040x}"),
                (request.author, f"Готово к ревью Claude: PR #1, SHA: {request.sha}"),
            ],
        )
        with tempfile.TemporaryDirectory() as directory:
            run_service(Path(directory) / "service.sqlite3", adapters, stop=stop, now=lambda: self.now)
        self.assertEqual(publish.call_count, 1)

    def test_cli_with_stop_file_does_not_import_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.sqlite3"
            stop = Path(directory) / "STOP"
            stop.touch()
            from unittest.mock import patch
            with patch("getzilla_factory.gz_reviewer.signal.signal"):
                self.assertEqual(main(["--state", str(state), "--stop-file", str(stop),
                                       "--scratch", directory, "--jira-account", "bot",
                                       "--adapter", "a_module_that_does_not_exist"]), 0)
            self.assertFalse(state.exists())

    def test_rejects_untrusted_author_and_abbreviated_sha(self):
        self.assertIsNone(self.request(author="another-user"))
        self.assertIsNone(ReviewRequest.from_comment(
            "review-requester", "Готово к ревью Claude: PR #1, SHA: abcdef0",
            trusted_authors={"review-requester"},
        ))
