"""Inactive source CI observer: exact provider contracts; no caller PASS or writes."""

from copy import deepcopy
from dataclasses import replace
import json
import struct
import unittest
from unittest.mock import patch

from getzilla import github_metadata
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent
from scripts import getzilla_factory_release_ci_policy as policy
from scripts import getzilla_factory_release_ci_readback as observer
from scripts.getzilla_factory_release_readback import ReleaseMergeSource
from factory.tests.test_release_ci_policy import selection


SHA = "c1e6683e05a470df98be96a9809047c27608fee5"
TREE = "d7c396658c8e2b4e9898b8bcd79abfbbe50fe312"
HEAD = "71e24f00bdef1ca18a718a9fb5f094c218b1997c"


class ReleaseCIEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.intent = ReleaseIntent("9.0.200", SHA, TREE, "getzilla-v9.0.200.zip", "a" * 64, 42)
        self.source = ReleaseMergeSource("Dimkox/Getzilla", 1202, SHA, TREE, HEAD, TREE, "b" * 40)
        self.policy = policy._parse_policy(json.dumps(selection()).encode())
        self.pin = self.policy.required[0]
        self.repo = dict(id=1404516308, full_name="Dimkox/Getzilla")
        self.run = dict(id=111, run_attempt=2, check_suite_id=222, workflow_id=self.pin.workflow_id,
                        path=self.pin.workflow_path, head_sha=SHA, head_branch="main", event="push",
                        status="completed", conclusion="success",
                        repository=self.repo, head_repository=self.repo)
        jobs = []
        checks = {}
        for index, (job, context) in enumerate(self.pin.required, 1):
            check_id = 300 + index
            jobs.append(dict(id=400 + index, name=job, run_id=111, head_sha=SHA, status="completed",
                             conclusion="success", check_run_url=f"https://api.github.com/repos/Dimkox/Getzilla/check-runs/{check_id}"))
            checks[f"/check-runs/{check_id}"] = dict(id=check_id, name=context, head_sha=SHA,
                                                   status="completed", conclusion="success",
                                                   app=dict(id=self.pin.producer_app_id), check_suite=dict(id=222))
        self.blob_path = f"/contents/{self.pin.workflow_path}?ref={SHA}"
        self.runs_path = (f"/actions/workflows/{self.pin.workflow_id}/runs?branch=main&event=push"
                          f"&head_sha={SHA}&per_page=100&page=1")
        self.jobs_path = "/actions/runs/111/attempts/2/jobs?per_page=100&page=1"
        self.responses = {
            self.blob_path: dict(sha=self.pin.workflow_blob_sha, path=self.pin.workflow_path, type="file"),
            self.runs_path: dict(total_count=1, workflow_runs=[deepcopy(self.run)]),
            "/actions/runs/111": deepcopy(self.run),
            "/actions/runs/111/attempts/2": deepcopy(self.run),
            "/check-suites/222": dict(id=222, head_sha=SHA, status="completed", conclusion="success",
                                      app=dict(id=self.pin.producer_app_id)),
            self.jobs_path: dict(total_count=2, jobs=jobs),
            **checks,
        }
        self.calls = []

    def worker(self, payload, _deadline):
        url, _, _ = github_metadata._decode_request(payload)
        prefix = "https://api.github.com/repos/Dimkox/Getzilla"
        self.assertTrue(url.startswith(prefix))
        path = url.removeprefix(prefix)
        self.calls.append(path)
        data = json.dumps(self.responses[path]).encode()
        return struct.pack("!II", 200, len(data)) + data

    def observe(self, *, worker=None, selected=None, source=None):
        with patch.object(observer, "load_release_ci_policy", side_effect=selected or [self.policy, self.policy]), patch.object(
                observer, "observe_current_main_merge", side_effect=source or [self.source, self.source]), patch.object(
                github_metadata, "_run_owned", side_effect=worker or self.worker):
            return observer.observe_source_ci(self.intent, 1202)

    def test_selected_exact_run_attempt_jobs_app_facts_are_repeated(self):
        facts = self.observe()
        self.assertEqual(facts.source, self.source)
        self.assertEqual(facts.policy_digest, self.policy.digest)
        workflow = facts.workflows[0]
        self.assertEqual((workflow.workflow_id, workflow.run_id, workflow.run_attempt, workflow.suite_id),
                         (self.pin.workflow_id, 111, 2, 222))
        self.assertEqual(tuple((item.job, item.context, item.job_id, item.check_id) for item in workflow.jobs),
                         (("linux-core", "linux", 401, 301), ("windows-core", "windows", 402, 302)))
        self.assertEqual(len(self.calls), 14)
        self.assertEqual(self.calls.count("/check-suites/222"), 2)
        self.assertEqual(self.calls.count(self.runs_path), 2)
        self.assertEqual(self.calls.count(self.jobs_path), 2)
        self.assertEqual(self.calls.count("/check-runs/301"), 2)
        self.assertFalse(hasattr(facts, "approved"))
        self.assertFalse(hasattr(facts, "allowed"))

    def test_foreign_pending_ambiguous_stale_or_missing_evidence_refused(self):
        original = deepcopy(self.responses)
        for endpoint, update in (
            (self.blob_path, dict(sha="b" * 40)),
            (self.runs_path, dict(total_count=101)),
            ("/actions/runs/111", dict(head_sha="f" * 40)),
            ("/actions/runs/111/attempts/2", dict(run_attempt=1)),
            ("/check-suites/222", dict(app=dict(id=1))),
            (self.jobs_path, dict(total_count=3)),
            ("/check-runs/301", dict(app=dict(id=1))),
            ("/check-runs/301", dict(conclusion=None, status="queued")),
        ):
            self.responses = deepcopy(original)
            self.responses[endpoint].update(update)
            with self.subTest(endpoint=endpoint, update=update), self.assertRaises(ReleaseDispatchError):
                self.observe()
        self.responses = deepcopy(original)
        self.responses[self.jobs_path]["jobs"][0]["conclusion"] = "skipped"
        with self.assertRaises(ReleaseDispatchError):
            self.observe()

    def test_rerun_or_source_policy_changes_refuse_and_unavailable_is_unknown(self):
        def changed(payload, deadline):
            if self.calls.count("/actions/runs/111") == 1:
                self.responses["/actions/runs/111"]["run_attempt"] = 3
            return self.worker(payload, deadline)
        with self.assertRaises(ReleaseDispatchError):
            self.observe(worker=changed)
        self.responses["/actions/runs/111"]["run_attempt"] = 2
        with self.assertRaises(ReleaseDispatchError):
            self.observe(selected=[self.policy, replace(self.policy, digest="f" * 64)])
        with self.assertRaises(ReleaseDispatchError):
            self.observe(source=[self.source, replace(self.source, review_head="f" * 40)])
        self.assertIsNone(self.observe(worker=lambda *args: struct.pack("!II", 404, 0)))
        self.assertIsNone(self.observe(selected=[policy.ReleaseCIPolicyError("unavailable")]))

    def test_metadata_scope_cannot_be_extended_by_caller(self):
        for repository, operation, argument in (
            ("other/repo", "source_run", 111),
            ("Dimkox/Getzilla", "source_workflow_blob", {"path": "../.github/workflows/getzilla.yml", "sha": SHA}),
            ("Dimkox/Getzilla", "source_workflow_runs", {"workflow": 1, "sha": SHA, "page": 2}),
            ("Dimkox/Getzilla", "source_attempt", {"run": True, "attempt": 2}),
            ("Dimkox/Getzilla", "source_check", "1/../../admin"),
        ):
            with self.subTest(operation=operation), self.assertRaises(github_metadata.MetadataUnavailable):
                github_metadata._url(repository, operation, argument)
