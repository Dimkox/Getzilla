import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import httpx

from getzilla_factory.m0_actions import EvidenceError, verify_actions_evidence


SHA = "a" * 40
RUN = 16
SUBJECT = {
    "schema_version": 1, "repository_id": 1404516308,
    "workflow": ".github/workflows/getzilla.yml", "ref": "refs/heads/main",
    "event": "push", "run_id": RUN, "run_attempt": 2, "sha": SHA,
    "linux": "success", "windows": "success",
}
GITHUB_RUN = {
    "id": RUN, "run_attempt": 2, "head_sha": SHA, "event": "push",
    "path": ".github/workflows/getzilla.yml", "head_branch": "main",
    "status": "completed", "repository": {"id": 1404516308},
    "head_repository": {"id": 1404516308},
}


class ActionsEvidenceTests(unittest.TestCase):
    def verify(self, subject=SUBJECT, run=GITHUB_RUN, *, signature_status=0, sha=SHA):
        calls = []

        def github(request):
            self.assertEqual(str(request.url), "https://api.github.com/repos/Dimkox/Getzilla/actions/runs/16/attempts/2")
            self.assertNotIn("authorization", request.headers)
            return httpx.Response(200, json=run)

        def cosign(command, **kwargs):
            calls.append(command)
            self.assertEqual(command[0:2], ("/usr/bin/cosign", "verify-blob"))
            self.assertIn("https://token.actions.githubusercontent.com", command)
            self.assertIn("https://github.com/Dimkox/Getzilla/.github/workflows/getzilla.yml@refs/heads/main", command)
            return subprocess.CompletedProcess(command, signature_status)

        with (patch("getzilla_factory.m0_actions.subprocess.run", side_effect=cosign),
              patch("getzilla_factory.m0_actions._certificate_values") as values):
            result = verify_actions_evidence(
                json.dumps(subject).encode(), b"bundle", expected_sha=sha,
                transport=httpx.MockTransport(github),
            )
            self.assertEqual(values.call_args.args[1][21], "https://github.com/Dimkox/Getzilla/actions/runs/16/attempts/2")
            self.assertEqual(values.call_args.args[1][15], "1404516308")
            self.assertEqual(values.call_args.args[1][13], SHA)
            return result

    def test_workflow_signing_job_is_isolated_from_pr_code_and_repository_writes(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/getzilla.yml").read_text(encoding="utf-8")
        job = workflow.split("\n  factory-m0-observation:\n", 1)[1]
        for requirement in (
            "needs: [linux, windows]", "github.event_name == 'push'", "github.ref == 'refs/heads/main'",
            "github.repository_id == '1404516308'", "needs.linux.result == 'success'",
            "needs.windows.result == 'success'", "id-token: write",
        ):
            self.assertIn(requirement, job)
        for forbidden in ("pull_request", "actions/checkout", "contents: write", "attestations: write", "secrets."):
            self.assertNotIn(forbidden, job)

    def test_exact_source(self):
        evidence = self.verify()
        self.assertEqual((evidence.sha, evidence.run_id, evidence.run_attempt), (SHA, RUN, 2))

    def test_forgery_or_moved_source_is_rejected(self):
        cases = (
            {"signature_status": 1},
            {"sha": "b" * 40},
            {"subject": dict(SUBJECT, event="pull_request")},
            {"subject": dict(SUBJECT, ref="refs/heads/topic")},
            {"subject": dict(SUBJECT, repository_id=True)},
            {"subject": dict(SUBJECT, windows="skipped")},
            {"run": dict(GITHUB_RUN, head_repository={"id": 30})},
            {"run": dict(GITHUB_RUN, event="pull_request")},
            {"run": dict(GITHUB_RUN, path=".github/workflows/other.yml")},
            {"run": dict(GITHUB_RUN, run_attempt=3)},
            {"run": dict(GITHUB_RUN, head_sha="b" * 40)},
        )
        for kwargs in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(EvidenceError):
                self.verify(**kwargs)
