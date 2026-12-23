import json
import unittest
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock, patch

from factory.tests.test_contracts import NOW, valid_intake
from factory.tests.test_planner import issue as planned_issue
from getzilla_factory.contracts import TaskIntakeV1
from getzilla_factory.github_intake import (
    GitHubIssuePoller, GitHubPollError, IssueRejected, initialize_admission_state,
)
from getzilla_factory import github_transport
from getzilla_factory.models import Actor
from getzilla_factory.service import AuthorizationError, FactoryService
from getzilla_factory.store import AuthorityError, PostgresFactoryStore


MockTransport = github_transport.httpx.MockTransport
Response = github_transport.httpx.Response


def issue(**updates):
    return {
        **planned_issue(), "user": {"login": "Dimkox", "id": 4_751_099}, "state": "open",
        "updated_at": "2026-01-01T00:00:02Z", **updates,
    }


def event(event_id=1, *, login="Dimkox", action="labeled", at="2026-01-01T00:00:02Z"):
    return {"id": event_id, "actor": {"login": login, "id": 4_751_099 if login == "Dimkox" else 10}, "event": action,
            "created_at": at, "label": {"name": "factory"}}


@contextmanager
def public_feed(state, record, label):
    def response(path):
        endpoint = path.partition("?")[0]
        if endpoint.endswith("/events"):
            return json.dumps([label]).encode()
        if endpoint.endswith("/42"):
            return json.dumps(record).encode()
        return json.dumps([record]).encode()

    with patch.object(github_transport, "read_public", side_effect=response), GitHubIssuePoller(
            "Dimkox/Getzilla", admission_state=state, transport=github_transport.PublicGitHubTransport()) as poller:
        yield poller


class GitHubIntakeTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.admission_state = Path(temporary.name).resolve() / "admission.sqlite"
        initialize_admission_state(self.admission_state)

    def poller(self, repository, token=None, *, transport, events=None, details=None):
        def respond(request):
            path = request.url.path
            if path.endswith("/events"):
                return Response(200, json=events if events is not None else [event()])
            if path.rsplit("/", 1)[-1].isdigit():
                number = int(path.rsplit("/", 1)[-1])
                return Response(200, json=details[number] if details is not None else issue(number=number))
            return transport.handle_request(request)

        return GitHubIssuePoller(repository, token, admission_state=self.admission_state,
                                transport=MockTransport(respond))

    def test_missing_ledger_does_not_get_silently_recreated(self):
        self.admission_state.unlink()
        transport = MockTransport(lambda _: Response(200, json=[issue()]))
        with self.assertRaises(FileNotFoundError):
            self.poller("owner/repository", transport=transport)
        self.assertFalse(self.admission_state.exists())

    def test_denies_foreign_issue_author_and_current_foreign_label(self):
        author = issue(user={"login": "other"})
        service = Mock()
        prepare = Mock(return_value=valid_intake())
        for record, events in ((author, [event()]), (issue(), [event(login="other")]),
                (issue(), [event(), event(2, action="unlabeled", at="2026-01-01T00:00:03Z"),
                           event(3, login="other", at="2026-01-01T00:00:04Z")])):
            transport = MockTransport(lambda _: Response(200, json=[record]))
            with self.poller("owner/repository", transport=transport,
                             events=events, details={42: record}) as poller:
                result = poller.poll_into(service, actor=object(), now=NOW, prepare=prepare)
            self.assertEqual((result.submitted, result.skipped), (0, 1))
        prepare.assert_not_called()
        service.intake.assert_not_called()

    def test_pins_digest_across_restart_and_requires_fresh_owner_relabel(self):
        original = issue()
        edited = issue(body=original["body"] + "\nNew note",
                       updated_at="2026-01-01T00:00:04Z")
        relabeled = {**edited, "updated_at": "2026-01-01T00:00:05Z"}
        service = Mock()
        def poll(record, events):
            transport = MockTransport(lambda _: Response(200, json=[record]))
            with self.poller("owner/repository", transport=transport,
                             events=events, details={42: record}) as poller:
                return poller.poll_into(service, actor=object(), now=NOW,
                                        prepare=lambda _: valid_intake())

        self.assertEqual(poll(original, [event()]).submitted, 1)
        self.assertEqual(poll(original, [event()]).submitted, 1)
        self.assertEqual(poll(edited, [event()]).skipped, 1)
        self.assertEqual(poll(edited, [event(), event(2, at="2026-01-01T00:00:03Z")]).skipped, 1)
        self.assertEqual(poll(relabeled, [event(), event(2, action="unlabeled", at="2026-01-01T00:00:04Z"),
                                         event(3, at="2026-01-01T00:00:05Z")]).submitted, 1)
        self.assertEqual(poll(original, [event()]).skipped, 1)
        first, replay, revised = (call.args[0] for call in service.intake.call_args_list)
        self.assertEqual(first, replay)
        self.assertNotEqual(first.source_digest, revised.source_digest)

    def test_foreign_label_identity_cannot_reuse_owner_login(self):
        false_owner = {**event(), "actor": {"login": "Dimkox", "id": 10}}
        transport = MockTransport(lambda _: Response(200, json=[issue()]))
        service = Mock()
        with self.poller("owner/repository", transport=transport, events=[false_owner]) as poller:
            result = poller.poll_into(service, actor=object(), now=NOW, prepare=lambda _: valid_intake())
        self.assertEqual((result.submitted, result.skipped), (0, 1))
        service.intake.assert_not_called()

    def test_factory_side_runner_uses_only_existing_claw_lab_exception(self):
        store = Mock()
        actor = Actor("poller", "client", frozenset({"task:submit"}), frozenset({"Dimkox/Getzilla"}))
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.return_value = True
        fixture = valid_intake()
        fixture["repository_id"] = "Dimkox/Getzilla"
        for field in ("m0_authority", "source_type", "source_id", "source_digest", "acceptance_ids", "request_id"):
            fixture.pop(field)
        with public_feed(self.admission_state, issue(), event()) as poller:
            FactoryService(store).run_claw_lab_github_intake(
                poller, actor=actor, prepare=lambda _: fixture, observe=Mock(),
                clock=lambda: datetime(2027, 1, 31, 20, 59, 59, tzinfo=timezone.utc),
                stop=stop, interval_seconds=60,
            )
        store.require_claw_lab_database.assert_called_once_with()
        intake = store.intake.call_args.args[0]
        self.assertEqual(intake.m0_authority.bootstrap_exception, "claw-lab-dev")
        self.assertEqual(intake.m0_authority.issuer, "Dimkox")
        self.assertEqual(intake.m0_authority.scope, "Dimkox/Getzilla:claw-lab")
        self.assertEqual(intake.m0_authority.expires_at.isoformat(), "2027-01-31T21:00:00+00:00")
        self.assertNotIn("m0_authority", fixture)

    def test_factory_side_runner_rejects_expired_exception_before_polling(self):
        respond = Mock()
        actor = Actor("poller", "client", frozenset({"task:submit"}), frozenset({"Dimkox/Getzilla"}))
        expiry = datetime(2027, 1, 31, 21, 0, tzinfo=timezone.utc)
        store = Mock()
        with patch.object(github_transport, "read_public", respond), GitHubIssuePoller(
                "Dimkox/Getzilla", admission_state=self.admission_state,
                transport=github_transport.PublicGitHubTransport()) as poller:
            for now in (expiry, expiry + timedelta(seconds=1)):
                with self.subTest(now=now), self.assertRaisesRegex(AuthorizationError, "exception unavailable"):
                    FactoryService(store).run_claw_lab_github_intake(
                        poller, actor=actor, prepare=Mock(), observe=Mock(), clock=lambda: now,
                        stop=Event(), interval_seconds=60,
                    )
        respond.assert_not_called()
        store.intake.assert_not_called()

    def test_store_checks_exact_database_name(self):
        cursor = Mock()
        store = Mock()
        store._transaction.return_value = nullcontext(cursor)
        cursor.fetchone.return_value = ("factory_lab",)
        PostgresFactoryStore.require_claw_lab_database(store)
        cursor.execute.assert_called_once_with("SELECT current_database()")
        cursor.fetchone.return_value = ("factory_prod",)
        with self.assertRaisesRegex(AuthorityError, "limited to factory_lab"):
            PostgresFactoryStore.require_claw_lab_database(store)

    def test_explicit_intake_refusal_does_not_stop_later_issue(self):
        service = Mock()
        service.intake.side_effect = [IssueRejected("private rejection"), None]
        transport = MockTransport(lambda _: Response(200, json=[issue(), issue(number=43)]))
        with self.poller("owner/repository", transport=transport) as poller:
            result = poller.poll_into(service, actor=object(), now=NOW, prepare=lambda _: valid_intake())
        self.assertEqual((result.submitted, result.skipped), (1, 1))
        self.assertEqual([call.args[0].source_id for call in service.intake.call_args_list],
                         ["owner/repository/issues/42", "owner/repository/issues/43"])

    def test_explicit_issue_refusal_does_not_stop_later_issue(self):
        service = Mock()
        transport = MockTransport(lambda _: Response(200, json=[issue(), issue(number=43)]))
        prepare = Mock(side_effect=[IssueRejected("private rejection"), valid_intake()])
        observe = Mock()
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.return_value = True
        with self.poller("owner/repository", transport=transport) as poller:
            poller.run(service, actor=object(), stop=stop, interval_seconds=30,
                       prepare=prepare, observe=observe, clock=lambda: NOW)
        rejected = observe.call_args_list[0].args[0]
        self.assertEqual((getattr(rejected, "issue_number", None),
                          getattr(rejected, "stage", None),
                          getattr(rejected, "reason_code", None)), (42, "pin", "other"))
        self.assertNotIn("private rejection", repr(rejected))
        result = observe.call_args_list[1].args[0]
        self.assertEqual((result.submitted, result.skipped), (1, 1))
        self.assertEqual(service.intake.call_args.args[0].source_id, "owner/repository/issues/43")

    def test_multiple_issue_rejections_are_correlated_without_exception_text(self):
        service = Mock()
        transport = MockTransport(lambda _: Response(200, json=[issue(), issue(number=43), issue(number=44)]))
        prepare = Mock(side_effect=[
            IssueRejected("unsupported packet scope"),
            IssueRejected("unsupported packet scope secret fixture"),
            valid_intake(),
        ])
        observe = Mock()
        stop = Mock(spec=Event)
        stop.is_set.return_value = False
        stop.wait.return_value = True
        with self.poller("owner/repository", transport=transport) as poller:
            poller.run(service, actor=object(), stop=stop, interval_seconds=30,
                       prepare=prepare, observe=observe, clock=lambda: NOW)
        records = [call.args[0] for call in observe.call_args_list[:2]]
        self.assertEqual([(r.issue_number, r.stage, r.reason_code) for r in records],
                         [(42, "pin", "unsupported_packet_scope"), (43, "pin", "other")])
        self.assertNotIn("secret fixture", repr(records))
        result = observe.call_args_list[2].args[0]
        self.assertEqual((result.submitted, result.skipped), (1, 2))

    def test_polls_factory_issues_and_submits_a_closed_intake(self):
        requests = []

        def respond(request):
            requests.append(request)
            return Response(200, json=[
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
        with self.poller("owner/repository", "example-token", transport=MockTransport(respond)) as poller:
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
            return Response(302, headers={"Location": "https://other.invalid/example-token"})

        with self.poller("owner/repository", "example-token", transport=MockTransport(respond)) as poller:
            with self.assertRaisesRegex(GitHubPollError, "^github_poll_status_302$"):
                poller.poll_into(Mock(), actor=object(), now=NOW, prepare=Mock())
        self.assertEqual(len(requests), 1)

    def test_pages_without_trusting_response_links_and_deduplicates(self):
        def respond(request):
            page = int(request.url.params["page"])
            values = [issue()] * 100 if page == 1 else [issue(), {**issue(), "number": 47}]
            return Response(200, content=json.dumps(values).encode(), headers={
                "Link": '<https://other.invalid/issues>; rel="next"',
            })

        service = Mock()
        with self.poller("owner/repository", transport=MockTransport(respond)) as poller:
            result = poller.poll_into(service, actor=object(), now=NOW, prepare=lambda _: valid_intake())
        self.assertEqual(result.submitted, 2)
        self.assertEqual(result.skipped, 100)
        self.assertEqual(service.intake.call_count, 2)

    def test_never_submits_without_trusted_contract(self):
        service = Mock()
        transport = MockTransport(lambda _: Response(200, json=[issue()]))
        with self.poller("owner/repository", transport=transport) as poller:
            with self.assertRaisesRegex(ValueError, "missing"):
                poller.poll_into(service, actor=object(), now=NOW, prepare=lambda _: {})
        service.intake.assert_not_called()

    def test_existing_service_rejects_an_actor_without_repository_access(self):
        store = Mock()
        service = FactoryService(store)
        actor = Actor("poller", "client", frozenset({"task:submit"}), frozenset({"other/repo"}))
        transport = MockTransport(lambda _: Response(200, json=[issue()]))
        with self.poller("owner/repository", transport=transport) as poller:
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

        transport = MockTransport(lambda _: Response(200, json=[issue()]))
        with self.poller("owner/repository", transport=transport) as poller:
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
                return Response(503, text="private diagnostic")
            return Response(200, json=[issue()])

        service = Mock()
        clock = Mock(side_effect=[NOW, NOW + timedelta(seconds=30)])
        with self.poller("owner/repository", transport=MockTransport(respond)) as poller:
            poller.run(service, actor=object(), stop=stop, interval_seconds=30,
                       prepare=lambda _: valid_intake(), observe=outcome, clock=clock)
        self.assertEqual(outcome.call_args_list[0].args, ("github_poll_status_503",))
        self.assertEqual(outcome.call_args_list[1].args[0].submitted, 1)
        self.assertEqual([call.args for call in stop.wait.call_args_list], [(30,), (30,)])
        self.assertEqual(service.intake.call_args.kwargs["now"], NOW + timedelta(seconds=30))

    def test_runner_propagates_preparer_failure(self):
        observe = Mock()
        stop = Event()
        transport = MockTransport(lambda _: Response(200, json=[issue()]))
        with self.poller("owner/repository", transport=transport) as poller:
            with self.assertRaisesRegex(RuntimeError, "^broken preparer$"):
                poller.run(Mock(), actor=object(), stop=stop, interval_seconds=30,
                           prepare=Mock(side_effect=RuntimeError("broken preparer")),
                           observe=observe, clock=lambda: NOW)
        observe.assert_not_called()

    def test_requests_identity_encoding_and_rejects_encoded_page(self):
        def respond(request):
            self.assertEqual(request.headers["accept-encoding"], "identity")
            return Response(200, stream=github_transport.httpx.ByteStream(b"compressed"),
                                  headers={"Content-Encoding": "gzip"})

        with self.poller("owner/repository", transport=MockTransport(respond)) as poller:
            with self.assertRaisesRegex(GitHubPollError, "^github_poll_unsupported_encoding$"):
                poller.poll_into(Mock(), actor=object(), now=NOW, prepare=Mock())
