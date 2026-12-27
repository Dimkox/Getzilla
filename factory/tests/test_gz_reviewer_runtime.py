import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import httpx

from getzilla_factory.gz_reviewer import DiffEvidence, ExecutionEvidence, ReviewRequest
from getzilla_factory.gz_reviewer_runtime import (
    GitReview, JiraReview, JournalReviewModel, PlannerTests, _PLANNER_PROBES, _PROBE,
)
from getzilla_factory.writer_confine import WriterSpec


def comment(author, text):
    return {"author": {"accountId": author}, "body": {"type": "doc", "version": 1, "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": text}]},
    ]}}


class JiraReviewTests(unittest.TestCase):
    def test_reads_fixed_issue_and_reconciles_only_own_exact_marker(self):
        requests = []
        marker = "gz-reviewer:v1:7:" + "a" * 40

        def response(request):
            requests.append(request)
            entries = [comment("other", marker), comment("bot", marker + "extra")]
            if len(requests) >= 3:
                entries.append(comment("bot", marker))
            return httpx.Response(200, json={"startAt": 0, "total": len(entries), "comments": entries})

        with patch("getzilla_factory.gz_reviewer_runtime.read_private_file",
                   return_value=b'{"email":"bot@example.com","token":"fake_test_token"}'):
            with JiraReview(Path("/test/credential"), publisher_account="bot",
                            transport=httpx.MockTransport(response)) as jira:
                self.assertEqual(len(tuple(jira.read_comments())), 2)
                self.assertFalse(jira.lookup(marker))
                self.assertTrue(jira.lookup(marker))
        for request in requests:
            self.assertEqual(request.url.host, "ii-tonya.atlassian.net")
            self.assertEqual(request.url.path, "/rest/api/3/issue/GZDEV-265/comment")
            self.assertNotIn("fake_test_token", str(request.url))
            self.assertTrue(request.headers["Authorization"].startswith("Basic "))

    def test_ambiguous_post_not_retried_and_has_full_marker(self):
        requests = []
        marker = "gz-reviewer:v1:8:" + "a" * 40

        def response(request):
            requests.append(request)
            raise httpx.ReadTimeout("fake transport failure")

        with patch("getzilla_factory.gz_reviewer_runtime.read_private_file",
                   return_value=b'{"email":"bot@example.com","token":"fake_test_token"}'):
            with JiraReview(Path("/test/credential"), publisher_account="bot",
                            transport=httpx.MockTransport(response)) as jira:
                with self.assertRaisesRegex(OSError, "jira_review_transport_failed"):
                    jira.publish(marker, "Verdict")
        self.assertEqual(len(requests), 1)
        body = json.loads(requests[0].content)["body"]
        self.assertEqual(body["content"][-1]["content"][0]["text"], marker)

    def test_request_first_line_survives_attachment_or_list_paragraphs(self):
        body = comment("owner", "Готово к ревью Claude: PR #7, SHA: " + "a" * 40)
        body["body"]["content"].append({"type": "bulletList", "content": []})
        transport = httpx.MockTransport(lambda _request: httpx.Response(
            200, json={"startAt": 0, "total": 1, "comments": [body]},
        ))
        with patch("getzilla_factory.gz_reviewer_runtime.read_private_file",
                   return_value=b'{"email":"bot@example.com","token":"fake_test_token"}'):
            with JiraReview(Path("/test/credential"), publisher_account="bot", transport=transport) as jira:
                [(author, text)] = list(jira.read_comments())
        self.assertIsNotNone(ReviewRequest.from_comment(author, text, trusted_authors={"owner"}))

    @unittest.skipUnless(os.name == "posix", "systemd credentials require POSIX descriptors")
    def test_accepts_mode_0400_systemd_credential_without_following_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve()
            stored = path / "secret-data"
            stored.write_text('{"email":"bot@example.com","token":"fake_test_token"}')
            stored.chmod(0o400)
            credential = path / "gz-reviewer-jira"
            credential.symlink_to(stored)
            with patch.dict("os.environ", {"CREDENTIALS_DIRECTORY": str(path)}):
                with self.assertRaisesRegex(ValueError, "invalid Jira reviewer credential"):
                    JiraReview(None, publisher_account="bot")
                credential.unlink()
                stored.rename(credential)
                with JiraReview(None, publisher_account="bot"):
                    pass


class GitReviewTests(unittest.TestCase):
    def test_pins_exact_head_and_classifies_both_paths_without_checkout(self):
        request = ReviewRequest(123, "a" * 40, "owner")
        with tempfile.TemporaryDirectory() as path:
            scratch = Path(path)
            run = Mock(side_effect=[
                (0, b""), (0, b""), (0, b"a" * 40 + b"\n"), (0, b"b" * 40 + b"\n"),
                (0, b"c" * 40 + b"\n"),
                (0, b":100644 100644 a b M\0src/file.py\0:100644 000000 a 0 D\0.github/old.yml\0"),
                (0, b"1\t1\tsrc/file.py\0" b"0\t1\t.github/old.yml\0"),
                (0, b"patch"),
                (0, b"d" * 40 + b"\n"),
            ])
            inspector = GitReview(scratch, run=run)
            result = inspector.inspect(request)
        self.assertEqual(result.head, request.sha)
        self.assertEqual(result.paths, ("src/file.py", ".github/old.yml"))
        self.assertTrue(result.complete)
        commands = [args.args[1] for args in run.call_args_list]
        self.assertFalse(any("checkout" in command for command in commands))
        fetch = next(command for command in commands if "fetch" in command)
        self.assertIn("https://github.com/Dimkox/Getzilla.git", fetch)
        self.assertIn("+refs/pull/123/head:refs/gz/head", fetch)
        self.assertIn("--no-recurse-submodules", fetch)

    def test_binary_inventory_fails_closed(self):
        request = ReviewRequest(123, "a" * 40, "owner")
        with tempfile.TemporaryDirectory() as path:
            run = Mock(side_effect=[
                (0, b""), (0, b""), (0, b"a" * 40), (0, b"b" * 40), (0, b"c" * 40),
                (0, b":100644 100644 a b M\0pic.png\0"), (0, b"-\t-\tpic.png\0"),
            ])
            self.assertFalse(GitReview(Path(path), run=run).inspect(request).complete)

    def test_review_checkouts_bind_both_specs_read_only(self):
        request = ReviewRequest(123, "a" * 40, "owner")
        diff = DiffEvidence(request.sha, "b" * 40, ("src/file.py",), True, True)
        head_sha = b"a" * 40
        base_sha = b"b" * 40
        with tempfile.TemporaryDirectory() as path:
            scratch = Path(path)
            run = Mock(side_effect=[
                (0, b""), (0, b""), (0, head_sha + b"\n"), (0, base_sha + b"\n"),
                (0, b""), (0, b""),
            ])
            git = GitReview(scratch, run=run)
            with git.review_checkouts(request, diff) as (head, base):
                for spec in (head, base):
                    self.assertTrue(spec.checking)
                    self.assertTrue(spec.read_only_check)


class ModelJournalTests(unittest.TestCase):
    def test_uses_journal_model_and_bound_identity(self):
        request = ReviewRequest(123, "a" * 40, "owner")
        evidence = ExecutionEvidence(("test",), ("a", "b", "c"), True, True,
                                     request.sha, "b" * 40, "c" * 64, 4, 0)
        lock = Mock(socket_path=Path("/test/model.sock"))
        with (
            patch("getzilla_factory.gz_reviewer_runtime.require_healthy_usage_journal"),
            patch("getzilla_factory.gz_reviewer_runtime.snapshot_usage_journal", side_effect=[
                ((), 9, (1, 2)), (({"model": "qwen/model:free", "complete": True, "status": 200},), 18, (1, 2)),
            ]) as snapshot,
        ):
            model = JournalReviewModel(lock, lambda *_args: "одобрено")
            self.assertEqual(model(request, b"diff", evidence).actual_model, "qwen/model:free")
        self.assertEqual(snapshot.call_args.kwargs, {"expected_identity": (1, 2)})
        self.assertEqual(lock.verify_current.call_count, 2)

    def test_refuses_unattributed_usage(self):
        lock = Mock(socket_path=Path("/test/model.sock"))
        with (
            patch("getzilla_factory.gz_reviewer_runtime.require_healthy_usage_journal"),
            patch("getzilla_factory.gz_reviewer_runtime.snapshot_usage_journal", side_effect=[
                ((), 9, (1, 2)), (({"complete": True, "status": 200},), 18, (1, 2)),
            ]),
        ):
            with self.assertRaisesRegex(OSError, "review_model_identity_unavailable"):
                JournalReviewModel(lock, lambda *_args: "одобрено")(None, b"diff", None)


class PlannerSandboxTests(unittest.TestCase):
    def test_planner_boundary_probe_compiles(self):
        compile(_PROBE, "<planner-boundary-test>", "exec")

    def test_leading_dot_checks_each_side_against_the_canonical_path(self):
        cases = {(forbidden, allowed) for _, forbidden, allowed in _PLANNER_PROBES}
        self.assertIn(("./src/main.py", "src/main.py"), cases)
        self.assertIn(("src/main.py", "./src/main.py"), cases)

    def test_affected_tests_and_three_fixed_probes_run_without_additional_mounts(self):
        request = ReviewRequest(123, "a" * 40, "owner")
        diff = DiffEvidence(request.sha, "b" * 40, ("factory/src/getzilla_factory/planner.py",), True, True)
        git = Mock()
        git.planner_checkouts.return_value.__enter__ = Mock(return_value=tuple(
            WriterSpec(Path("/repo"), Path(f"/{side}"), Path(f"/{side}-home")) for side in ("head", "base")
        ))
        git.planner_checkouts.return_value.__exit__ = Mock()
        confine = Mock()
        confine.command.return_value = ("bwrap", "--unshare-all", "--clearenv", "--")
        run = Mock(side_effect=[
            (0, b"Ran 10 tests in 0.1s\n\nOK\n"),
            (0, b"blocked\n"), (0, b"blocked\n"),
            (0, b"blocked\n"), (0, b"allowed\n"),
            (0, b"blocked\n"), (0, b"allowed\n"),
            (0, b"blocked\n"), (0, b"allowed\n"),
        ])
        result = PlannerTests(git, confine=confine, run=run).execute(request, diff)
        self.assertTrue(result.passed)
        self.assertTrue(result.baseline_failure)
        self.assertEqual(len(result.boundary_checks), 4)
        self.assertEqual(result.passed_cases, 5)
        self.assertEqual(result.failed_cases, 0)
        self.assertEqual(run.call_count, 9)
        for call in confine.command.call_args_list:
            self.assertEqual(call.args[0].bind_paths, ())
            self.assertEqual(call.args[0].ro_paths, ())
        for call in run.call_args_list:
            self.assertEqual(set(call.args[2]), {"PATH", "LANG"})

    def test_unmapped_files_return_no_evidence_without_checkout(self):
        request = ReviewRequest(123, "a" * 40, "owner")
        diff = DiffEvidence(request.sha, "b" * 40, ("src/unmapped.py",), True, True)
        git = Mock()
        evidence = PlannerTests(git).execute(request, diff)
        self.assertFalse(evidence.passed)
        self.assertEqual(evidence.affected_tests, ())
        git.planner_checkouts.assert_not_called()
