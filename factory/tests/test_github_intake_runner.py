"""One invocation of the installed Factory poll command."""
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import httpx

from factory.tests import test_github_intake as feed
from factory.tests import test_github_intake_context as context
from factory.tests.test_contracts import NOW
from getzilla_factory import github_intake_context, github_intake_preparer
from getzilla_factory.github_intake import initialize_admission_state
from scripts import getzilla_factory_intake as runner


class FactoryIntakeRunnerTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.state = self.root / "ledger.sqlite"
        initialize_admission_state(self.state)
        self.config = self.root / "actors.json"
        self.config.touch(mode=0o600)
        tokens = self.root / "tokens"
        tokens.mkdir(mode=0o700)
        key = tokens / "operator.token"
        key.touch(mode=0o600)
        key.write_text("test-only-operator-token\n")
        self.operator = dict(actor_id="claw-operator", kind="operator", scopes=["task:read", "task:submit"],
                             repositories=["Dimkox/Getzilla", "owner/repository"], token_file=str(key))
        self.save_actor()
        self.store = Mock()
        self.requests = []
        self.revoke_on_scan = False
        self.reply = lambda: httpx.Response(200, content=context.answer(context.BASE))
        self.environment = {
            "FACTORY_ACTORS_FILE": str(self.config), "FACTORY_DATABASE_URL": "local-test",
            "FACTORY_INTAKE_CHECKOUT": str(self.root / "checkout"),
            "FACTORY_INTAKE_OWNER_UID": str(os.geteuid() + 1),
            "FACTORY_INTAKE_LEDGER": str(self.state),
        }

    def save_actor(self):
        self.config.write_text(json.dumps({"actors": [self.operator]}))

    def respond(self, request):
        self.requests.append(request.url.path)
        self.assertEqual((request.method, request.url.scheme, request.url.host), ("GET", "https", "api.github.com"))
        self.assertNotIn("Authorization", request.headers)
        if str(request.url) == context.HEADS_URL:
            return self.reply()
        if request.url.path.endswith("/events"):
            return httpx.Response(200, json=[feed.event()])
        if request.url.path.endswith("/42"):
            return httpx.Response(200, json=feed.issue())
        self.assertEqual(request.url.path, "/repos/dimkox/getzilla/issues")
        if self.revoke_on_scan:
            self.operator["scopes"] = ["task:read"]
            self.save_actor()
        return httpx.Response(200, json=[feed.issue()])

    def invoke(self, expected, *, checkout_error=None):
        output = io.StringIO()
        with (
            patch.dict(os.environ, self.environment, clear=True),
            patch.object(github_intake_preparer, "PostgresFactoryStore", return_value=self.store),
            patch.object(runner, "trusted", context.trusted),
            patch.object(github_intake_context, "_checkout", side_effect=checkout_error) as checkout,
            redirect_stdout(output),
        ):
            status = runner.main(transport=httpx.MockTransport(self.respond), clock=lambda: NOW)
        self.assertEqual(status, expected, output.getvalue())
        self.assertNotIn("test-only-operator-token", output.getvalue())
        return checkout, json.loads(output.getvalue())

    def test_submit_with_exact_main_and_replay_with_the_same_identity(self):
        check, result = self.invoke(0)
        self.assertEqual((result["submitted"], result["skipped"]), (1, 0))
        self.store.require_claw_lab_database.assert_called_once_with()
        self.assertEqual(len(self.requests), 6)
        self.assertEqual(self.requests[-2:], ["/repos/Dimkox/Getzilla/git/ref/heads/main"] * 2)
        self.assertEqual(check.call_count, 2)
        check.assert_called_with(self.root / "checkout", context.BASE, os.geteuid() + 1)
        self.store.intake.assert_called_once()
        intake, actor, _ = self.store.intake.call_args.args
        self.assertEqual(actor.scopes, {"task:submit"})
        self.assertEqual(actor.repositories, {"Dimkox/Getzilla"})
        self.assertEqual(intake.exact_base_sha, context.BASE)
        self.assertEqual(intake.source_type, "github_issue_projection")
        self.assertEqual(intake.m0_authority.bootstrap_exception, "claw-lab-dev")
        self.requests.clear()
        check, _ = self.invoke(0)
        check.assert_not_called()
        self.assertEqual(len(self.requests), 4)
        self.assertEqual(self.store.intake.call_args.args[0].idempotency_key, intake.idempotency_key)
        self.revoke_on_scan = True
        self.invoke(2)
        self.assertEqual(self.store.intake.call_count, 2)

    def test_no_submission_on_bad_github_response_or_checkout(self):
        for response in (
            lambda: httpx.Response(302, headers={"location": "https://example.invalid"}),
            lambda: httpx.Response(200, content=context.answer(context.BASE).ljust(65537)),
            lambda: httpx.Response(200, headers={"content-encoding": "deflate"}, content=b""),
            lambda: httpx.Response(200, content=b"{}"),
        ):
            with self.subTest(response=response):
                self.reply = response
                check, _ = self.invoke(1)
                check.assert_not_called()
        self.reply = lambda: httpx.Response(200, content=context.answer(context.BASE))
        self.invoke(1, checkout_error=feed.IssueRejected("checkout rejected"))
        self.store.intake.assert_not_called()

    def test_poll_transport_failure_is_visible_and_stops_the_scan(self):
        def offline(request):
            self.requests.append(request.method)
            raise httpx.ReadTimeout("test-only-operator-token")
        self.respond = offline
        _, counts = self.invoke(1)
        self.assertEqual(counts["rejected"], 1)
        self.assertEqual(self.requests, ["GET"])
        self.store.intake.assert_not_called()

    def test_provisioned_operator_has_no_other_capabilities(self):
        toolkit = Path(__file__).resolve().parents[1] / "runtime/gf_deploy.sh"
        definition = next(line.strip() for line in toolkit.read_text().splitlines()
                          if line.strip().startswith('actor("claw-operator"'))
        self.assertEqual(definition, 'actor("claw-operator", "operator", ["task:submit"], ["Dimkox/Getzilla"]),')

    def test_missing_ledger_and_database_refusal_fail_before_poll(self):
        self.store.require_claw_lab_database.side_effect = feed.AuthorityError("test-only-operator-token")
        self.invoke(2)
        self.store.require_claw_lab_database.side_effect = None
        self.state.unlink()
        self.invoke(2)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.requests, [])
        self.store.intake.assert_not_called()
