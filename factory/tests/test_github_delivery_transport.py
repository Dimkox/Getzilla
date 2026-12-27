"""Closed GitHub CLI transport for the exact T09 draft stage."""
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from getzilla_factory.github_delivery import DeliveryError, GitHubDelivery
from getzilla_factory.github_delivery_transport import GhDraftTransport
from factory.tests.test_github_delivery import MemoryJournal, subject


class Runner:
    def __init__(self, value):
        self.value = value
        self.calls = []
        self.posted = None
        self.base_sha = value.base_sha
        self.default_branch = value.base_ref
        self.head_sha = value.head_sha
        self.proposals = []
        self.details = {}
        self.post_count = 0

    def run(self, **kw):
        self.calls.append(kw)
        argv = kw["argv"]
        if "POST" in argv:
            self.posted = json.loads(kw["stdin"])
            self.post_count += 1
            return SimpleNamespace(returncode=0, stdout=b"{}", stderr=b"")
        if argv[-1].endswith("/git/ref/heads/" + self.value.base_ref):
            data = {"ref": "refs/heads/" + self.value.base_ref, "object": {"type": "commit", "sha": self.base_sha}}
        elif argv[-1].endswith("/git/ref/heads/" + self.value.head_ref):
            data = {"ref": "refs/heads/" + self.value.head_ref, "object": {"type": "commit", "sha": self.head_sha}}
        elif "/pulls/" in argv[-1]:
            data = self.details[int(argv[-1].rsplit("/", 1)[1])]
        elif "/pulls" in " ".join(argv):
            data = self.proposals
        else:
            data = {"full_name": self.value.repository_id, "default_branch": self.default_branch}
        return SimpleNamespace(returncode=0, stdout=json.dumps(data).encode(), stderr=b"")


class GhTransportTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.gh = self.root / ("gh.exe" if os.name == "nt" else "gh")
        self.gh.write_bytes(b"test-pinned-gh")
        self.gh.chmod(0o700)
        self.value = subject()
        self.runner = Runner(self.value)
        self.transport = GhDraftTransport(repository_id=self.value.repository_id,
            base_ref=self.value.base_ref, gh_path=self.gh,
            gh_sha256=sha256(self.gh.read_bytes()).hexdigest(),
            auth_environment=lambda: {"HOME": str(self.root)}, runner=self.runner)

    def test_exact_draft_post_and_marker_only(self):
        observed = self.transport.observe(self.value)
        self.assertEqual(observed.head_sha, self.value.head_sha)
        self.transport.create_draft(self.value, self.value.operation_key)
        self.assertEqual(self.runner.posted["head"], self.value.head_ref)
        self.assertEqual(self.runner.posted["base"], self.value.base_ref)
        self.assertIs(self.runner.posted["draft"], True)
        self.assertIs(self.runner.posted["maintainer_can_modify"], False)
        self.assertIn(self.value.operation_key, self.runner.posted["body"])
        self.assertTrue(all(call["timeout_seconds"] == 30 for call in self.runner.calls))

    def test_exact_linux_profile_observes_nondefault_branch_without_widening_scope(self):
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH

        def configured(value):
            runner = Runner(value)
            runner.default_branch = "main"
            transport = GhDraftTransport(repository_id=value.repository_id, base_ref=value.base_ref,
                gh_path=self.gh, gh_sha256=sha256(self.gh.read_bytes()).hexdigest(),
                auth_environment=lambda: {"HOME": str(self.root)}, runner=runner)
            return transport, runner

        selected = replace(self.value, base_ref=LINUX_ONLY_BRANCH)
        transport, runner = configured(selected)
        observed = transport.observe(selected)
        self.assertEqual((observed.base_ref, observed.base_sha), (LINUX_ONLY_BRANCH, selected.base_sha))
        transport.create_draft(selected, selected.operation_key)
        self.assertEqual(runner.posted["base"], LINUX_ONLY_BRANCH)
        with self.assertRaisesRegex(DeliveryError, "delivery_subject_invalid"):
            replace(selected, repository_id="other/repo")
        forbidden = replace(selected, base_ref="untrusted-branch")
        rejected, rejected_runner = configured(forbidden)
        with self.assertRaisesRegex(DeliveryError, "github_repository_binding"):
            rejected.observe(forbidden)
        self.assertIsNone(rejected_runner.posted)
        runner.default_branch = "another-default"
        with self.assertRaisesRegex(DeliveryError, "github_repository_binding"):
            transport.observe(selected)

    def test_changed_base_refuses_post_even_after_previous_observation(self):
        self.transport.observe(self.value)
        self.runner.base_sha = "c" * 40
        with self.assertRaisesRegex(DeliveryError, "delivery_precondition"):
            self.transport.create_draft(self.value, self.value.operation_key)
        self.assertIsNone(self.runner.posted)

    def test_pinned_executable_and_repository_refused(self):
        with self.assertRaises(DeliveryError):
            self.transport.observe(replace(self.value, repository_id="other/repo"))
        self.gh.write_bytes(b"different")
        with self.assertRaisesRegex(DeliveryError, "github_executable_binding"):
            self.transport.observe(self.value)
        self.assertFalse(self.runner.calls)

    def test_unrelated_operation_marker_remains_conflict(self):
        v = self.value
        self.runner.proposals = [{"number": 7, "state": "open", "draft": True, "maintainer_can_modify": False,
            "body": "<!-- getzilla-delivery:" + "f" * 64 + " -->",
            "head": {"ref": v.head_ref, "sha": v.head_sha, "repo": {"full_name": v.repository_id}},
            "base": {"ref": v.base_ref, "sha": v.base_sha, "repo": {"full_name": v.repository_id}}}]
        self.runner.details[7] = dict(self.runner.proposals[0])
        self.runner.proposals[0].pop("maintainer_can_modify")
        snapshot = self.transport.observe(v)
        self.assertEqual(snapshot.proposals[0].operation_key, "f" * 64)
        with self.assertRaisesRegex(DeliveryError, "delivery_precondition"):
            self.transport.create_draft(v, v.operation_key)
        self.assertIsNone(self.runner.posted)

    def proposal_list_and_detail(self, body):
        v = self.value
        row = {"number": 7, "state": "open", "draft": True, "body": body,
            "head": {"ref": v.head_ref, "sha": v.head_sha, "repo": {"full_name": v.repository_id}},
            "base": {"ref": v.base_ref, "sha": v.base_sha, "repo": {"full_name": v.repository_id}}}
        self.runner.proposals = [row]  # GitHub list does not include maintainer_can_modify.
        self.runner.details[7] = {**row, "maintainer_can_modify": False}

    def test_lost_reply_uses_exact_individual_permission_not_list_omission(self):
        journal = MemoryJournal()
        delivery = GitHubDelivery(journal, self.transport)
        run = self.runner.run
        def lost(**kw):
            returned = run(**kw)
            if "POST" in kw["argv"]:
                self.proposal_list_and_detail(self.runner.posted["body"])
                raise TimeoutError("simulated lost create response")
            return returned
        self.runner.run = lost
        actual = delivery.advance(self.value, authority=lambda *_: True)
        self.assertEqual((actual.state, actual.proposal_number), ("proposal_observed", 7))
        self.assertEqual(delivery.advance(self.value, authority=lambda *_: True), actual)
        self.assertEqual(self.runner.post_count, 1)
        self.assertTrue(any(call["argv"][-1].endswith("/pulls/7") for call in self.runner.calls))

    def test_mismatched_individual_or_missing_permission_refuses_observation(self):
        marker = "<!-- getzilla-delivery:" + self.value.operation_key + " -->"
        for field, altered in (("number", 8), ("state", "closed"), ("draft", False),
                               ("body", "changed"), ("maintainer_can_modify", None)):
            with self.subTest(field=field):
                self.proposal_list_and_detail(marker)
                self.runner.details[7][field] = altered
                with self.assertRaisesRegex(DeliveryError, "github_proposal_observation_invalid"):
                    self.transport.observe(self.value)
        self.proposal_list_and_detail(marker)
        self.runner.details[7]["maintainer_can_modify"] = True
        snapshot = self.transport.observe(self.value)
        self.assertFalse(snapshot.proposals[0].draft)
        self.assertIsNone(self.runner.posted)

    def test_pr_detail_does_not_replace_independent_advanced_base_or_deleted_branch(self):
        import subprocess
        repo = self.root / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(("git", "-C", str(repo), *args), stderr=subprocess.STDOUT, text=True).strip()

        git("init", "-q")
        git("config", "user.name", "test")
        git("config", "user.email", "test@example.invalid")
        for stage in ("base", "head"):
            (repo / "payload").write_text(stage)
            git("add", "payload")
            git("commit", "-qm", stage)
            if stage == "base":
                base = git("rev-parse", "HEAD")
        head = git("rev-parse", "HEAD")
        git("checkout", "-q", "--detach", base)
        git("merge", "--no-ff", "-m", "fixture merge", head)
        merged = git("rev-parse", "HEAD")
        git("commit", "--allow-empty", "-qm", "later")
        tip = git("rev-parse", "HEAD")
        git("merge-base", "--is-ancestor", merged, tip)
        self.value = replace(self.value, base_sha=base, head_sha=head)
        self.runner.value = self.value
        self.runner.base_sha = tip
        self.runner.head_sha = merged
        self.proposal_list_and_detail("<!-- getzilla-delivery:" + self.value.operation_key + " -->")
        self.runner.proposals[0].update(state="closed", draft=False)
        self.runner.details[7].update(state="closed", draft=False)
        observed = self.transport.observe(self.value)
        self.assertEqual((observed.base_sha, observed.head_sha), (tip, merged))
        self.assertEqual((observed.proposals[0].base_sha, observed.proposals[0].head_sha), (base, head))
        run = self.runner.run
        def deleted(**kw):
            if kw["argv"][-1].endswith("/git/ref/heads/" + self.value.head_ref):
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"gh: Not Found (HTTP 404)\n")
            return run(**kw)
        self.runner.run = deleted
        observed = self.transport.observe(self.value)
        self.assertEqual((observed.base_sha, observed.head_sha), (tip, None))
        self.assertEqual((observed.proposals[0].base_sha, observed.proposals[0].head_sha), (base, head))
        delivery = GitHubDelivery(MemoryJournal(), self.transport)
        self.assertEqual(delivery.advance(self.value, authority=lambda *_: True).state, "revalidate")
        self.assertIsNone(self.runner.posted)

    def test_only_exact_http_404_counts_as_missing_native_ref(self):
        real = self.runner.run
        target = "/git/ref/heads/" + self.value.head_ref

        def missing(**kw):
            if kw["argv"][-1].endswith(target):
                return SimpleNamespace(returncode=1,
                    stdout=b'{"message":"Not Found","status":"404"}',
                    stderr=b"gh: Not Found (HTTP 404)\n")
            return real(**kw)

        self.runner.run = missing
        self.assertIsNone(self.transport.observe(self.value).head_sha)

        def forbidden(**kw):
            if kw["argv"][-1].endswith(target):
                return SimpleNamespace(returncode=1, stdout=b"", stderr=b"gh: Forbidden (HTTP 403)\n")
            return real(**kw)

        self.runner.run = forbidden
        with self.assertRaisesRegex(DeliveryError, "github_command_failed"):
            self.transport.observe(self.value)
        self.assertIsNone(self.runner.posted)
