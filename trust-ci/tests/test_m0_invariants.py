from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "docs/REFERENCE.md"
DECISIONS = ROOT / "decisions.md"
MISTAKES = ROOT / "mistakes.md"
COMPOSE = ROOT / "trust-ci/compose.yaml"
API = ROOT / "trust-ci/src/adaptive_trust_ci/api.py"
WORKER = ROOT / "trust-ci/src/adaptive_trust_ci/worker.py"
CHATGPT_WEBHOOK_URL = "https://trust-ci.ii-tonya.ru/webhooks/github"
CHATGPT_WEBHOOK_HOST = "trust-ci.ii-tonya.ru"


class M0InvariantTests(unittest.TestCase):
    """Invariants of the live Trust CI code and current operator docs.

    The historical M0 spec, plan and activation report were removed from the
    repository; their text stays in Git history.
    """

    def test_operator_docs_do_not_present_chatgpt_webhook_as_live(self) -> None:
        for path in (README, DECISIONS):
            self.assertTrue(path.is_file(), path.as_posix())
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(CHATGPT_WEBHOOK_URL, text, path.as_posix())
            self.assertNotIn(CHATGPT_WEBHOOK_HOST, text, path.as_posix())
            self.assertNotIn("ii-tonya", text, path.as_posix())

    def test_decisions_name_github_app_as_the_application(self) -> None:
        text = DECISIONS.read_text(encoding="utf-8")
        self.assertIn("https://github.com/apps/adaptive-trust-ci", text)

    def test_mistakes_do_not_call_nginx_the_application(self) -> None:
        text = MISTAKES.read_text(encoding="utf-8")
        self.assertNotIn("nginx for the existing app", text)

    def test_github_actions_workflows_tree_holds_only_the_public_gate(self) -> None:
        workflows = ROOT / ".github" / "workflows"
        self.assertEqual(sorted(path.name for path in workflows.iterdir()), ["getzilla-public-producer.yml", "getzilla.yml", "windows-full-suite.yml"])

    def test_api_cannot_hold_github_app_or_client(self) -> None:
        text = API.read_text(encoding="utf-8")
        self.assertNotIn("GitHubClient", text)
        self.assertNotIn("GitHubAppAuth", text)

    def test_worker_uses_github_app_auth(self) -> None:
        text = WORKER.read_text(encoding="utf-8")
        self.assertIn("GitHubAppAuth", text)

    def test_compose_publishes_loopback_not_all_interfaces(self) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        self.assertIn("name: adaptive-trust-ci", text)
        self.assertIn("127.0.0.1:${TRUST_CI_API_HOST_PORT:-18080}:8080", text)
        self.assertNotIn("127.0.0.1:8080:8080", text)
        self.assertNotIn("0.0.0.0:8080", text)
        self.assertIn("http://127.0.0.1:8080/health/ready", text)

    def test_holdout_example_hardens_github_actions(self) -> None:
        holdout = (ROOT / "trust-ci/holdout.example/validate.py").read_text(encoding="utf-8")
        self.assertIn("must pin", holdout)
        self.assertIn("pull_request_target", holdout)
        consumer = (ROOT / "trust-ci/holdout.consumer.example/validate.py").read_text(encoding="utf-8")
        self.assertIn("GitHub Actions workflows are forbidden in a Trust CI-gated private repository", consumer)
        self.assertIn("webhook API must not hold the GitHub App key", holdout)

    def test_decisions_record_the_m0_3_main_binding(self) -> None:
        decisions = DECISIONS.read_text(encoding="utf-8")
        self.assertIn("2026-08-24 — M0.3 bind main", decisions)
        bind = decisions.split("M0.3 bind main", 1)[1][:800]
        self.assertIn("adaptive-trust-ci/verified@6737355947c2", bind)
        self.assertIn("revoke", bind.lower())

    def test_reference_does_not_revive_the_bootstrap_exception(self) -> None:
        readme = README.read_text(encoding="utf-8")
        self.assertNotIn(
            "The App-owned check is not live in this release; merge of PR #2 is a bootstrap exception",
            readme,
        )
        current_state = readme.split("## Current state", 1)[1].split("## Read first", 1)[0].lower()
        self.assertNotIn("main is unprotected", current_state)


if __name__ == "__main__":
    unittest.main()
