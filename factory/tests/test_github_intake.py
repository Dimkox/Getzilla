import json
import unittest
from datetime import timedelta
from threading import Event
from unittest.mock import Mock

import httpx

from factory.tests.test_contracts import NOW, valid_intake
from factory.tests.test_planner import issue
from getzilla_factory.contracts import TaskIntakeV1
from getzilla_factory.github_intake import GitHubIssuePoller, GitHubPollError
from getzilla_factory.models import Actor
from getzilla_factory.service import AuthorizationError, FactoryService


class GitHubIntakeTests(unittest.TestCase):
    def test_polls_factory_issues_and_submits_a_closed_intake(self):
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(200, json=[
                issue(),
                {**issue(), "number": 43, "pull_request": {}},
                {**issue(), "number": 44, "body": "missing plan"},
            ])

        def trusted_fields(projection):
            self.assertEqual(projection.repository, "owner/repository")
            self.assertEqual(projection.plan.files, ("src/module.py",))
            return valid_intake()

        store = Mock()
        service = FactoryService(store)
        actor = Actor("poller", "client", frozenset({"task:submit"}), frozenset({"owner/repository"}))
        with GitHubIssuePoller("owner/repository", "example-token", transport=httpx.MockTransport(respond)) as poller:
            result = poller.poll_into(service, actor=actor, now=NOW, prepare=trusted_fields)
            poller.poll_into(service, actor=actor, now=NOW, prepare=trusted_fields)
        self.assertEqual((result.submitted, result.skipped), (1, 2))
        [first_call, second_call] = store.intake.call_args_list
        intake = first_call.args[0]
        self.assertIsInstance(intake, TaskIntakeV1)
        self.assertEqual(first_call.args[1:], (actor, NOW))
        self.assertEqual(intake, second_call.args[0])
        self.assertEqual(intake.source_type, "github_issue_projection")
        self.assertEqual(intake.source_id, "owner/repository/issues/42")
        self.assertEqual(intake.acceptance_ids, ("AC-001",))
        self.assertEqual(requests[0].url.host, "api.github.com")
        self.assertEqual(requests[0].url.params["labels"], "factory")
        self.assertNotIn("example-token", str(requests[0].url))
        self.assertEqual(requests[0].headers["authorization"], "Bearer example-token")

    def test_refuses_redirect_and_does_not_expose_details(self):
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(302, headers={"Location": "https://other.invalid/example-token"})

        with GitHubIssuePoller("owner/repository", "example-token", transport=httpx.MockTransport(respond)) as poller:
            with self.assertRaisesRegex(GitHubPollError, "^github_poll_status_302$"):
                poller.poll_into(Mock(), actor=object(), now=NOW, prepare=Mock())
        self.assertEqual(len(requests), 1)

    def test_pages_without_trusting_response_links_and_deduplicates(self):
        def respond(request):
            page = int(request.url.params["page"])
            values = [issue()] * 100 if page == 1 else [issue(), {**issue(), "number": 47}]
            return httpx.Response(200, content=json.dumps(values).encode(), headers={
                "Link": '<https://other.invalid/issues>; rel="next"',
            })

        service = Mock()
        with GitHubIssuePoller("owner/repository", transport=httpx.MockTransport(respond)) as poller:
            result = poller.poll_into(service, actor=object(), now=NOW, prepare=lambda _: valid_intake())
        self.assertEqual(result.submitted, 2)
        self.assertEqual(result.skipped, 100)
        self.assertEqual(service.intake.call_count, 2)

    def test_never_submits_without_trusted_contract(self):
        service = Mock()
        transport = httpx.MockTransport(lambda _: httpx.Response(200, json=[issue()]))
        with GitHubIssuePoller("owner/repository", transport=transport) as poller:
            with self.assertRaisesRegex(ValueError, "missing"):
                poller.poll_into(service, actor=object(), now=NOW, prepare=lambda _: {})
        service.intake.assert_not_called()

    def test_existing_service_rejects_an_actor_without_repository_access(self):
        store = Mock()
        service = FactoryService(store)
        actor = Actor("poller", "client", frozenset({"task:submit"}), frozenset({"other/repo"}))
        transport = httpx.MockTransport(lambda _: httpx.Response(200, json=[issue()]))
        with GitHubIssuePoller("owner/repository", transport=transport) as poller:
            with self.assertRaises(AuthorizationError):
                poller.poll_into(service, actor=actor, now=NOW, prepare=lambda _: valid_intake())
        store.intake.assert_not_called()

    def test_refreshed_trusted_fields_preserve_work_identity(self):
        service = Mock()
        refreshed = NOW + timedelta(seconds=1)

        def prepare_refresh(_projection):
            payload = valid_intake()
            payload["m0_authority"]["observed_at"] = refreshed.isoformat()
            return payload

        transport = httpx.MockTransport(lambda _: httpx.Response(200, json=[issue()]))
        with GitHubIssuePoller("owner/repository", transport=transport) as poller:
            poller.poll_into(service, actor=object(), now=NOW, prepare=lambda _: valid_intake())
            poller.poll_into(service, actor=object(), now=refreshed, prepare=prepare_refresh)
        first, second = (call.args[0] for call in service.intake.call_args_list)
        self.assertNotEqual(first.request_id, second.request_id)
        self.assertEqual(first.idempotency_key, second.idempotency_key)

    def test_runs_periodically_retries_read_failure_and_stops_cleanly(self):
        requests = []
        outcome = Mock()
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.side_effect = [False, True]

        def respond(request):
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(503, text="private diagnostic")
            return httpx.Response(200, json=[issue()])

        service = Mock()
        clock = Mock(side_effect=[NOW, NOW + timedelta(seconds=30)])
        with GitHubIssuePoller("owner/repository", transport=httpx.MockTransport(respond)) as poller:
            poller.run(service, actor=object(), stop=stop, interval_seconds=30,
                       prepare=lambda _: valid_intake(), observe=outcome, clock=clock)
        self.assertEqual(outcome.call_args_list[0].args, ("github_poll_status_503",))
        self.assertEqual(outcome.call_args_list[1].args[0].submitted, 1)
        self.assertEqual([call.args for call in stop.wait.call_args_list], [(30,), (30,)])
        self.assertEqual(service.intake.call_args.kwargs["now"], NOW + timedelta(seconds=30))

    def test_runner_propagates_preparer_failure(self):
        observe = Mock()
        stop = Event()
        transport = httpx.MockTransport(lambda _: httpx.Response(200, json=[issue()]))
        with GitHubIssuePoller("owner/repository", transport=transport) as poller:
            with self.assertRaisesRegex(RuntimeError, "^broken preparer$"):
                poller.run(Mock(), actor=object(), stop=stop, interval_seconds=30,
                           prepare=Mock(side_effect=RuntimeError("broken preparer")),
                           observe=observe, clock=lambda: NOW)
        observe.assert_not_called()

    def test_requests_identity_encoding_and_rejects_encoded_page(self):
        def respond(request):
            self.assertEqual(request.headers["accept-encoding"], "identity")
            return httpx.Response(200, stream=httpx.ByteStream(b"compressed"),
                                  headers={"Content-Encoding": "gzip"})

        with GitHubIssuePoller("owner/repository", transport=httpx.MockTransport(respond)) as poller:
            with self.assertRaisesRegex(GitHubPollError, "^github_poll_unsupported_encoding$"):
                poller.poll_into(Mock(), actor=object(), now=NOW, prepare=Mock())
