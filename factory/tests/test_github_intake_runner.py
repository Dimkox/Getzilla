"""One invocation of the installed Factory poll command."""
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import subprocess

from factory.tests import test_github_intake as feed
from factory.tests import test_github_intake_context as context
from factory.tests.test_contracts import NOW
from getzilla_factory import github_intake_context, github_intake_preparer, github_reader, github_transport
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
        self.now = NOW
        self.store = Mock()
        self.requests = []
        self.issues = [feed.issue()]
        self.status = 200
        self.encoding = 'identity'
        self.revoke_on_scan = False
        self.reply = lambda: context.answer(context.BASE)
        self.environment = {
            "FACTORY_ACTORS_FILE": str(self.config), "FACTORY_DATABASE_URL": "local-test",
            "FACTORY_INTAKE_CHECKOUT": str(self.root / "checkout"),
            "FACTORY_INTAKE_OWNER_UID": str(os.geteuid() + 1),
            "FACTORY_INTAKE_LEDGER": str(self.state),
        }

    def save_actor(self):
        self.config.write_text(json.dumps({"actors": [self.operator]}))

    def respond(self, argv, **kwargs):
        self.assertEqual(argv[0], "/usr/bin/bwrap")
        self.assertEqual(argv[-3:-1], ["-IB", "/reader.py"])
        self.assertIn("--clearenv", argv)
        self.assertIn("--disable-userns", argv)
        self.assertEqual(kwargs["env"], {})
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(kwargs["close_fds"])
        self.assertNotIn(str(self.config.parent), str(argv))
        path = argv[-1].split("?")[0]
        self.requests.append(path)
        # Drive the actual allowlist and HTTP checks with a local stub.
        with patch.object(github_reader, "HTTPSConnection") as make:
            client = make.return_value
            response = client.getresponse.return_value
            response.status = 200
            response.length = 0
            response.getheader.return_value = "identity"
            if path in (github_reader._MAIN, github_reader._LINUX):
                response.read.return_value = self.reply()
                response.status = self.status
                response.getheader.return_value = self.encoding
            elif path.endswith("/events"):
                number = int(path.split("/")[-2])
                event = getattr(self, "events", {}).get(number, getattr(self, "event", feed.event()))
                response.read.return_value = json.dumps([event]).encode()
            elif path.rsplit("/", 1)[-1].isdigit():
                number = int(path.rsplit("/", 1)[1])
                response.read.return_value = json.dumps(next(i for i in self.issues if i["number"] == number)).encode()
            else:
                self.assertEqual(path, "/repos/dimkox/getzilla/issues")
                if self.revoke_on_scan:
                    self.operator["scopes"] = ["task:read"]
                    self.save_actor()
                response.read.return_value = json.dumps(self.issues).encode()
            if path == getattr(self, "rate_path", None):
                response.status = self.rate_status
                response.getheader.side_effect = lambda name, default=None: self.rate_headers.get(name.lower(), default)
                if self.rate_status != 200:
                    response.read.return_value = b"private-error-body"
            try:
                data = github_reader.wire_response(argv[-1])
            except ValueError:
                raise subprocess.CalledProcessError(1, argv) from None
            make.assert_called_once_with("api.github.com", timeout=10)
            self.assertEqual(client.request.call_args.args, ("GET", argv[-1]))
            self.assertNotIn("Authorization", client.request.call_args.kwargs["headers"])
            return subprocess.CompletedProcess(argv, 0, stdout=data)

    def invoke(self, expected, *, checkout_error=None, scheduled=False):
        output = io.StringIO()
        with (
            patch.dict(os.environ, self.environment, clear=True),
            patch.object(github_intake_preparer, "PostgresFactoryStore", return_value=self.store),
            patch.object(runner, "trusted", context.trusted),
            patch.object(github_intake_context, "_checkout", side_effect=checkout_error) as checkout,
            patch.object(github_transport.subprocess, 'run', side_effect=self.respond),
            patch.object(github_transport, '_public_retry_at', None),
            redirect_stdout(output),
        ):
            status = runner.main(clock=lambda: self.now, scheduled=scheduled, policy=context.GOVERNANCE_DIGEST)
        self.assertEqual(status, expected, output.getvalue())
        self.assertNotIn("test-only-operator-token", output.getvalue())
        return checkout, json.loads(output.getvalue())

    def test_rate_limit_defers_unprocessed_issues_preserving_partial_progress(self):
        self.issues = [feed.issue(number=n) for n in (42, 43, 44, 45)]
        self.rate_path = "/repos/dimkox/getzilla/issues/44/events"
        self.rate_status = 429
        self.rate_headers = {"retry-after": "120"}
        _, result = self.invoke(0)
        self.assertEqual((result["submitted"], result["skipped"], result["rejected"]), (2, 0, 0))
        self.assertEqual(result["deferred"], "github_rate_limited")
        self.assertIs(type(result["retry_at"]), int)
        self.assertEqual(self.requests[-1], self.rate_path)
        self.assertEqual(self.store.intake.call_count, 2)
        accepted = [call.args[0].request_id for call in self.store.intake.call_args_list]
        self.rate_path = None
        self.requests.clear()
        _, resumed = self.invoke(0)
        self.assertEqual(resumed, dict(submitted=4, skipped=0, rejected=0))
        replay = [call.args[0].request_id for call in self.store.intake.call_args_list[2:]]
        self.assertEqual(replay[:2], accepted)
        self.assertEqual(len(set(replay)), 4)

    def test_scheduled_scan_admits_new_issue_before_rate_limited_replay(self):
        from factory.tests import packet_fixture as fixture

        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.events = {857: feed.event(fixture.LABEL[0], at=fixture.LABEL[1]), 963: feed.event(42)}
        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        with patch.object(runner, "schedule_guard"):
            self.invoke(0, scheduled=True)
            original = self.store.intake.call_args.args[0]
            self.store.reset_mock()
            self.requests.clear()
            self.issues.append(feed.issue(number=963, title="Another issue", body=fixture.OTHER_BODY))
            self.rate_path = "/repos/dimkox/getzilla/issues/857/events"
            self.rate_status = 429
            self.rate_headers = {"retry-after": "120"}
            _, result = self.invoke(0, scheduled=True)
            self.assertEqual(result["deferred"], "github_rate_limited")
            self.assertEqual(result["submitted"], 1)
            new = self.store.intake.call_args.args[0]
            self.assertEqual(new.source_id, "dimkox/getzilla/issues/963")
            self.assertEqual(self.requests[-1], self.rate_path)
            self.store.reset_mock()
            self.requests.clear()
            self.rate_path = None
            _, result = self.invoke(0, scheduled=True)
            self.assertEqual(result, dict(submitted=2, skipped=0, rejected=0))
            self.assertEqual([call.args[0] for call in self.store.intake.call_args_list], [original, new])

    def test_scheduled_scan_reserves_replay_turn_with_new_backlog(self):
        from factory.tests import packet_fixture as fixture

        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.events = {857: feed.event(fixture.LABEL[0], at=fixture.LABEL[1]),
                       963: feed.event(42), 964: feed.event(43)}
        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        with patch.object(runner, "schedule_guard"):
            self.invoke(0, scheduled=True)
            original = self.store.intake.call_args.args[0]
            self.store.reset_mock()
            self.issues.extend([feed.issue(number=963, title="Another issue", body=fixture.OTHER_BODY),
                                feed.issue(number=964, title="Third issue", body=fixture.OTHER_BODY)])
            self.rate_path = "/repos/dimkox/getzilla/issues/964/events"
            self.rate_status = 429
            self.rate_headers = {"retry-after": "120"}
            _, result = self.invoke(0, scheduled=True)
            self.assertEqual((result["deferred"], result["submitted"]), ("github_rate_limited", 2))
            new, replay = [call.args[0] for call in self.store.intake.call_args_list]
            self.assertEqual(new.source_id, "dimkox/getzilla/issues/963")
            self.assertEqual(replay, original)

    def test_last_successful_response_with_zero_remaining_stops_before_next_read(self):
        self.rate_path = "/repos/dimkox/getzilla/issues"
        self.rate_status = 200
        self.rate_headers = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1999999999"}
        _, result = self.invoke(0)
        self.assertEqual(result["deferred"], "github_rate_limited")
        self.assertEqual(result["retry_at"], 1999999999)
        self.assertEqual(self.requests, [self.rate_path])
        self.store.intake.assert_not_called()

    def test_ordinary_403_without_rate_metadata_remains_rejected(self):
        self.rate_path = "/repos/Dimkox/Getzilla/git/ref/heads/main"
        self.rate_status = 403
        self.rate_headers = {"x-ratelimit-remaining": "invalid"}
        _, result = self.invoke(1)
        self.assertEqual(result, dict(submitted=0, skipped=1, rejected=1,
            rejections=[dict(issue_number=42, stage="pin", reason_code="trusted_base_unavailable")]))
        self.store.intake.assert_not_called()

    def test_primary_rate_limit_on_verified_base_is_deferred_not_rejected(self):
        self.rate_path = "/repos/Dimkox/Getzilla/git/ref/heads/main"
        self.rate_status = 403
        self.rate_headers = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1999999999"}
        _, result = self.invoke(0)
        self.assertEqual((result["submitted"], result["skipped"], result["rejected"]), (0, 0, 0))
        self.assertEqual(result["deferred"], "github_rate_limited")
        self.assertEqual(result["retry_at"], 1999999999)
        self.assertEqual(self.requests[-1], self.rate_path)
        self.store.intake.assert_not_called()

    def test_sandbox_wire_only_exports_bounded_numeric_metadata(self):
        path = "/repos/dimkox/getzilla/issues/44"
        with patch.object(github_reader, "HTTPSConnection") as make:
            response = make.return_value.getresponse.return_value
            response.status = 429
            response.getheader.side_effect = lambda name, default=None: {
                "X-RateLimit-Reset": "1999999999",
                "Retry-After": "120",
                "X-RateLimit-Remaining": "not-a-number",
            }.get(name, default)
            metadata, body = github_transport.decode_wire(github_reader.wire_response(path))
            self.assertEqual(metadata, {"status": 429, "remaining": None, "reset": 1999999999, "retry_after": 120})
            self.assertEqual(body, b"")
            response.read.assert_not_called()
        for header in (
                b'{"status":429,"remaining":true,"reset":null,"retry_after":null}\n',
                b'{"status":429,"remaining":0,"reset":null,"retry_after":null,"status":200}\n',
                b'{"status":429,"remaining":0,"reset":null,"retry_after":null}\nerror-body',
                b'{"status":429,"remaining":0,"reset":-1,"retry_after":null}\n'):
            with self.subTest(header=header), self.assertRaises(ValueError):
                github_transport.decode_wire(header)

    def test_public_transport_waits_until_retry_epoch_without_more_requests(self):
        path = "/repos/dimkox/getzilla/issues/44"
        limited = b'{"status":429,"remaining":null,"reset":200,"retry_after":null}\n'
        success = b'{"status":200,"remaining":1,"reset":300,"retry_after":null}\n{}'
        with (patch.object(github_transport, "_public_retry_at", None),
              patch.object(github_transport.time, "time", return_value=100) as clock,
              patch.object(github_transport.subprocess, "run", side_effect=[
                  subprocess.CompletedProcess([], 0, stdout=limited),
                  subprocess.CompletedProcess([], 0, stdout=success),
              ]) as run):
            for _ in range(2):
                with self.assertRaises(github_transport.GitHubRateLimited) as caught:
                    github_transport.read_public(path)
                self.assertEqual(caught.exception.retry_at, 200)
            run.assert_called_once()
            clock.return_value = 200
            self.assertEqual(github_transport.read_public(path), b"{}")
            self.assertEqual(run.call_count, 2)

    def test_scheduled_scan_pins_two_distinct_verified_issues(self):
        from factory.tests import packet_fixture as fixture
        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.events = {857: feed.event(38921588843, at="2026-12-10T17:43:20Z"), 963: feed.event(42)}
        self.issues = [
            feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY),
            feed.issue(number=963, title="Another issue", body=fixture.OTHER_BODY),
        ]
        with patch.object(runner, "schedule_guard"):
            for _ in range(2):
                _, result = self.invoke(0, scheduled=True)
                self.assertEqual(result["submitted"], 2)
        first, second, again, replay = (call.args[0] for call in self.store.intake.call_args_list)
        self.assertEqual(first, again)
        self.assertEqual(second, replay)
        self.assertNotEqual(first.spec_digest, second.spec_digest)
        self.assertEqual(second.source_id, "dimkox/getzilla/issues/963")

    def test_historical_issue_stays_skipped_beside_new_admission(self):
        import sqlite3
        from contextlib import closing
        from factory.tests import packet_fixture as fixture

        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.events = {857: feed.event(fixture.LABEL[0], at=fixture.LABEL[1]), 963: feed.event(42)}
        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        self.invoke(0)  # Old releases stored only the verified context.
        self.store.reset_mock()
        self.issues.append(feed.issue(number=963, title="Another issue", body=fixture.OTHER_BODY))
        self.reply = lambda: context.answer("a" * 40)
        self.environment["FACTORY_PACKET_BASE"] = "a" * 40
        with patch.object(runner, "schedule_guard"), closing(sqlite3.connect(self.state)) as db:
            _, result = self.invoke(0, scheduled=True)
            self.assertEqual(result, dict(submitted=1, skipped=1, rejected=0))
            self.assertEqual(self.store.intake.call_args.args[0].source_id, "dimkox/getzilla/issues/963")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM issue_admission").fetchone(), (2,))
            with db:
                db.execute("UPDATE issue_admission SET context=json_set(context,'$.spec_digest','bad') WHERE number=857")
            self.assertEqual(self.invoke(1, scheduled=True)[1]["rejected"], 1)

    def test_old_packet_snapshot_skips_only_second_label_read(self):
        from factory.tests import packet_fixture as fixture
        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.events = {857: feed.event(fixture.LABEL[0], at=fixture.LABEL[1]), 963: feed.event(42)}
        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        with patch.object(runner, "schedule_guard"):
            self.invoke(0, scheduled=True)
            self.requests.clear()
            self.store.reset_mock()
            self.issues.append(feed.issue(number=963, title="Another issue", body=fixture.OTHER_BODY))
            self.reply = lambda: context.answer("a" * 40)
            self.environment["FACTORY_PACKET_BASE"] = "a" * 40
            _, result = self.invoke(0, scheduled=True)
        self.assertEqual(result, dict(submitted=1, skipped=1, rejected=0))
        self.assertEqual([path.rsplit("/", 2)[-2:] for path in self.requests if "/857" in path],
                         [["857", "events"], ["issues", "857"]])
        self.assertEqual([path.rsplit("/", 2)[-2:] for path in self.requests if "/963" in path],
                         [["963", "events"], ["issues", "963"], ["963", "events"]])
        self.assertEqual(self.store.intake.call_args.args[0].source_id, "dimkox/getzilla/issues/963")
        self.store.intake.assert_called_once()

    def test_historical_snapshot_falls_back_for_changed_or_invalid_pin(self):
        import sqlite3
        from contextlib import closing
        from factory.tests import packet_fixture as fixture

        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.events = {857: feed.event(fixture.LABEL[0], at=fixture.LABEL[1])}
        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        original = dict(self.issues[0])
        with patch.object(runner, "schedule_guard"), closing(sqlite3.connect(self.state)) as db:
            self.invoke(0, scheduled=True)
            saved, = db.execute("SELECT context FROM issue_admission").fetchone()
            self.store.reset_mock()
            # Same-base replay still needs all three reads even if the first delivery crashed.
            self.requests.clear()
            self.invoke(0, scheduled=True)
            self.assertEqual(len([path for path in self.requests if "/857" in path]), 3)
            self.store.intake.assert_called_once()
            self.store.reset_mock()
            self.reply = lambda: context.answer("a" * 40)
            self.environment["FACTORY_PACKET_BASE"] = "a" * 40
            for changed in ({"title": "changed"}, {"updated_at": "2026-12-11T00:00:00Z"}):
                self.issues[0] = {**original, **changed}
                self.requests.clear()
                expected = 1 if "title" in changed else 0
                self.invoke(expected, scheduled=True)
                self.assertEqual(len([path for path in self.requests if "/857" in path]), 3)
            self.issues[0] = original
            self.events[857] = feed.event(fixture.LABEL[0] + 1, at="2026-12-11T00:00:00Z")
            self.requests.clear()
            self.assertEqual(self.invoke(1, scheduled=True)[1]["rejections"][0]["reason_code"],
                             "label_older_than_admission")
            self.assertEqual(len([path for path in self.requests if "/857" in path]), 3)
            self.events[857] = feed.event(fixture.LABEL[0], login="foreign", at=fixture.LABEL[1])
            self.requests.clear()
            self.assertEqual(self.invoke(1, scheduled=True)[1]["rejections"][0]["reason_code"], "label_not_owner")
            self.assertEqual(len([path for path in self.requests if "/857" in path]), 1)
            self.events[857] = feed.event(fixture.LABEL[0], at=fixture.LABEL[1])
            with db:
                db.execute("UPDATE issue_admission SET context=json_set(context,'$.context.spec_digest','bad')")
            self.requests.clear()
            self.assertEqual(self.invoke(1, scheduled=True)[1]["rejections"][0]["reason_code"],
                             "historical_packet_invalid")
            self.assertEqual(len([path for path in self.requests if "/857" in path]), 3)
            with db:
                db.execute("UPDATE issue_admission SET context=?", (saved,))
            self.store.intake.assert_not_called()

    def test_public_dns_wait_is_fixed_inside_the_existing_reader_deadline(self):
        with (patch.dict(os.environ, RES_OPTIONS="timeout:30 attempts:5"),
              patch.object(github_transport.subprocess, "run", side_effect=self.respond) as run):
            github_transport.read_public(github_reader._MAIN)
        run.assert_called_once()
        argv, = run.call_args.args
        options = argv.index("--clearenv") + 1
        self.assertEqual(argv[options:options + 3], ["--setenv", "RES_OPTIONS", "timeout:1 attempts:2"])
        self.assertEqual(argv.count("--setenv"), 1)
        self.assertEqual(run.call_args.kwargs["timeout"], 15)

    def test_failed_process_or_invalid_wire_is_not_a_reader_deadline(self):
        for outcome in (subprocess.CalledProcessError(1, ["private"], stderr=b"test-only-operator-token"),
                        subprocess.CompletedProcess([], 0, stdout=b"test-only-operator-token")):
            with self.subTest(kind=type(outcome).__name__):
                self.respond = Mock(side_effect=[outcome])
                self.assertEqual(self.invoke(1)[1], dict(submitted=0, skipped=0, rejected=1))
                self.respond.assert_called_once()
                self.store.intake.assert_not_called()

    def test_initial_page_reader_timeout_hides_process_output(self):
        self.respond = Mock(side_effect=subprocess.TimeoutExpired("private", 15, stderr=b"test-only-operator-token"))
        self.assertEqual(self.invoke(1)[1], dict(submitted=0, skipped=0, rejected=1,
                                                reason_code="github_reader_timeout"))
        self.respond.assert_called_once()
        self.store.intake.assert_not_called()

    def test_interrupted_same_base_pin_still_delivers_after_full_checks(self):
        import sqlite3
        from contextlib import closing
        from factory.tests import packet_fixture as fixture

        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.event = feed.event(fixture.LABEL[0], at=fixture.LABEL[1])
        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        with patch.object(runner, "schedule_guard"), closing(sqlite3.connect(self.state)) as db:
            self.store.intake.side_effect = RuntimeError("delivery interrupted")
            self.invoke(2, scheduled=True)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM issue_admission").fetchone(), (1,))
            self.store.intake.side_effect = None
            self.store.reset_mock()
            self.requests.clear()
            self.assertEqual(self.invoke(0, scheduled=True)[1]["submitted"], 1)
            self.assertEqual(len([path for path in self.requests if "/857" in path]), 3)
            self.store.intake.assert_called_once()

    def test_scheduled_scan_checks_scope_and_authority_on_replay(self):
        from factory.tests import packet_fixture as fixture
        self.issues.append(feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY))
        self.event = feed.event(event_id=38921588843, at="2026-12-10T17:43:20Z")
        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        with patch.object(runner, "schedule_guard") as guard:
            for _ in range(2):
                _, result = self.invoke(0, scheduled=True)
                self.assertEqual((result["submitted"], result["skipped"]), (1, 1))
            self.assertEqual(self.store.intake.call_count, 2)
            self.assertEqual(len({call.args[0].intent_digest for call in self.store.intake.call_args_list}), 1)
            self.assertEqual(self.store.intake.call_args.args[0].source_id, "dimkox/getzilla/issues/857")
            self.assertTrue(all("/857" in path or path.endswith(("/issues", "/main")) for path in self.requests))
            self.assertGreaterEqual(guard.call_count, 4)
            guard.side_effect = [None, RuntimeError("private operator failure")]
            self.invoke(2, scheduled=True)
            guard.side_effect = None
            with patch.dict(self.environment, FACTORY_PACKET_BASE="a" * 40):
                self.assertEqual(self.invoke(0, scheduled=True)[1]["submitted"], 0)
            for other in (feed.event(38921588843, login="foreign", at="2026-12-10T17:43:20Z"),
                          feed.event(38921588844, at="2026-12-11T17:43:20Z")):
                self.event = other
                self.invoke(1, scheduled=True)
            self.event = feed.event(event_id=38921588843, at="2026-12-10T17:43:20Z")
            self.issues[1]["title"] = "changed"
            self.assertEqual(self.invoke(1, scheduled=True)[1]["submitted"], 0)
            self.assertEqual(self.store.intake.call_count, 2)

    def test_invalid_packet_cannot_block_a_valid_issue_or_acquire_a_pin(self):
        from contextlib import closing
        import sqlite3
        from factory.tests import packet_fixture as fixture
        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        self.issues = [
            feed.issue(number=963, body=fixture.BODY.replace("python3 -m unittest", "other")),
            feed.issue(number=964, body=fixture.BODY.replace("landing_renderer.py", "private.key")),
            feed.issue(number=965, body=fixture.BODY.replace("## GREEN", "## RED")),
            feed.issue(number=966, body=fixture.BODY, user={"login": "Dimkox", "id": 13}),
            feed.issue(number=967, body=fixture.BODY),
            feed.issue(number=968, body=fixture.OTHER_BODY),
        ]
        self.events = {967: feed.event(login="other")}
        with patch.object(runner, "schedule_guard"), closing(sqlite3.connect(self.state)) as db:
            _, result = self.invoke(1, scheduled=True)
            self.assertEqual(result, dict(submitted=1, skipped=5, rejected=1,
                rejections=[dict(issue_number=967, stage="label", reason_code="label_not_owner")]))
            self.assertEqual(db.execute("SELECT number FROM issue_admission").fetchall(), [(968,)])
        self.store.intake.assert_called_once()

    def test_scheduled_replay_rejects_modified_context_old_pin_or_worker_change(self):
        import sqlite3
        from contextlib import closing
        from factory.tests import packet_fixture as fixture

        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        self.event = feed.event(event_id=38921588843, at="2026-12-10T17:43:20Z")
        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        with patch.object(runner, "schedule_guard", return_value="one") as guard, \
                closing(sqlite3.connect(self.state)) as db:
            self.invoke(0, scheduled=True)
            saved, = db.execute("SELECT context FROM issue_admission").fetchone()
            source = github_intake_context.RepositoryIntakeContextSource(
                self.root, owner_uid=os.geteuid() + 1, fetch=self.fail, read_git=self.fail,
                trusted=context.trusted, clock=lambda: self.now)
            with patch.object(github_intake_context, "_checkout"):
                runner.check_ledger(db, source, context.BASE, context.GOVERNANCE_DIGEST)
                with db:
                    db.execute("UPDATE issue_admission SET number=858")
                with self.assertRaises(ValueError):
                    runner.check_ledger(db, source, context.BASE, context.GOVERNANCE_DIGEST)
                with db:
                    db.execute("UPDATE issue_admission SET number=857")
            for section, key in (("governance", "governance_evidence_digest"),
                                 ("architecture", "architecture_evidence_digest"), ("limits", "max_events")):
                body = json.loads(saved)
                body["context"][section][key] = body["context"][section][key] - 1 if section == "limits" else "0" * 64
                with db:
                    db.execute("UPDATE issue_admission SET context=?", (json.dumps(body),))
                self.invoke(1, scheduled=True)
            with db:
                db.execute("UPDATE issue_admission SET context=?", (saved,))
            guard.side_effect = ["one", "two"]
            self.invoke(1, scheduled=True)
            guard.side_effect = None
            with db:
                db.execute("UPDATE issue_admission SET event_id=1,labeled_at='2026-12-09T12:00:00Z'")
            self.invoke(1, scheduled=True)
            self.assertEqual(db.execute("SELECT event_id FROM issue_admission").fetchone(), (1,))
            self.store.intake.assert_called_once()

    def test_scheduled_delivery_rechecks_pin_under_lock(self):
        import sqlite3
        from contextlib import closing
        from factory.tests import packet_fixture as fixture

        self.issues = [feed.issue(number=857, title=fixture.TITLE, body=fixture.BODY)]
        self.event = feed.event(event_id=38921588843, at="2026-12-10T17:43:20Z")
        self.environment["FACTORY_PACKET_BASE"] = context.BASE
        pin = runner.GitHubIssuePoller._pin

        def changed(poller, *args, **kwargs):
            intake = pin(poller, *args, **kwargs)
            with closing(sqlite3.connect(self.state)) as db, db:
                db.execute("UPDATE issue_admission SET context='{}'")
            return intake

        with patch.object(runner, "schedule_guard"), patch.object(runner.GitHubIssuePoller, "_pin", changed):
            self.invoke(1, scheduled=True)
        self.store.intake.assert_not_called()

    def test_submit_with_exact_main_and_replay_with_the_same_identity(self):
        check, result = self.invoke(0)
        self.assertEqual((result["submitted"], result["skipped"]), (1, 0))
        self.store.require_claw_lab_database.assert_called_once_with()
        self.assertEqual(len(self.requests), 6)
        self.assertEqual(self.requests[-2:], ["/repos/Dimkox/Getzilla/git/ref/heads/main"] * 2)
        self.assertEqual(check.call_count, 2)
        check.assert_called_with(self.root / "checkout", context.BASE, os.geteuid() + 1, runner.read_git)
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
        good = context.answer(context.BASE)
        for status, encoding, data in (
            (302, "identity", good), (200, "gzip", good), (200, "identity", good.ljust(65537)),
            (200, "identity", good.replace(b"/main", b"/next")),
            (200, "identity", good.replace(b'"ref"', b'"missing"')), (200, "identity", b"{}"),
        ):
            with self.subTest(status=status, encoding=encoding, data=data[:120]):
                self.status, self.encoding = status, encoding
                self.reply = lambda: data
                check, _ = self.invoke(1)
                check.assert_not_called()
        self.reply = lambda: good
        self.invoke(1, checkout_error=feed.IssueRejected("checkout rejected"))
        self.store.intake.assert_not_called()

    def test_poll_transport_failure_is_visible_and_stops_the_scan(self):
        def offline(argv, **kwargs):
            self.requests.append(argv[0])
            raise OSError("test-only-operator-token")
        self.respond = offline
        _, counts = self.invoke(1)
        self.assertEqual(counts["rejected"], 1)
        self.assertEqual(self.requests, ["/usr/bin/bwrap"])
        self.store.intake.assert_not_called()

    def test_provisioned_operator_has_no_other_capabilities(self):
        toolkit = Path(__file__).resolve().parents[1] / "runtime/gf_deploy.sh"
        source = toolkit.read_text(encoding="utf-8")
        definitions = [line.strip() for line in source.splitlines()
                       if line.strip().startswith('actor("claw-')]
        self.assertIn('actor("claw-operator", "operator", ["task:submit"], ["Dimkox/Getzilla"]),', definitions)
        # A separate credential may cancel only Getzilla tasks; never give intake,
        # worker or the wildcard recovery actor this destructive capability.
        self.assertEqual([line for line in definitions if '"task:cancel"' in line], [
            'actor("claw-cancel-operator", "operator", ["task:cancel"], ["Dimkox/Getzilla"]),',
        ])
        self.assertIn('"claw-cancel-operator": "cancel-operator"', source)
        self.assertRegex(source, r"for token in [^\n]*\bcancel-operator\b[^\n]*; do")

    def test_missing_ledger_and_database_refusal_fail_before_poll(self):
        self.store.require_claw_lab_database.side_effect = feed.AuthorityError("test-only-operator-token")
        self.invoke(2)
        self.store.require_claw_lab_database.side_effect = None
        self.state.unlink()
        self.invoke(2)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.requests, [])
        self.store.intake.assert_not_called()

    def test_revocation_after_pin_prevents_first_delivery_and_replay(self):
        original = runner.GitHubIssuePoller._deliver

        def revoke(poller, *args):
            self.operator["scopes"] = ["task:read"]
            self.save_actor()
            return original(poller, *args)

        with patch.object(runner.GitHubIssuePoller, "_deliver", revoke):
            for expected_builds in (2, 0):
                self.operator["scopes"] = ["task:submit"]
                self.save_actor()
                checkout, _ = self.invoke(2)
                self.assertEqual(checkout.call_count, expected_builds)
        self.store.intake.assert_not_called()

    def test_expiry_after_pin_prevents_first_delivery_and_replay(self):
        original = runner.GitHubIssuePoller._deliver

        def expire(poller, *args):
            self.now = NOW.replace(year=2027)
            return original(poller, *args)

        with patch.object(runner.GitHubIssuePoller, "_deliver", expire):
            for expected_builds in (2, 0):
                self.now = NOW
                checkout, _ = self.invoke(2)
                self.assertEqual(checkout.call_count, expected_builds)
        self.store.intake.assert_not_called()

    def test_partial_submission_count_survives_second_store_error(self):
        self.issues.extend([feed.issue(number=43), feed.issue(number=44, user={"login": "other"})])
        self.store.intake.side_effect = [None, RuntimeError("test-only-operator-token")]
        _, counts = self.invoke(2)
        self.assertEqual(counts["submitted"], 1)
        self.assertEqual(counts["skipped"], 1)
        self.assertEqual(self.store.intake.call_count, 2)

    def test_ledger_must_be_private(self):
        self.state.chmod(0o644)
        self.invoke(2)
        self.assertEqual(self.requests, [])
        self.store.intake.assert_not_called()

    def test_trusted_builder_order(self):
        from getzilla.architecture_fitness import architecture_evidence
        from getzilla.governance import build_governance_handoff, load_governance
        self.assertEqual(runner.trusted(), (architecture_evidence, build_governance_handoff, load_governance))

    def test_reader_refuses_other_endpoints_before_connecting(self):
        with patch.object(github_reader, "HTTPSConnection") as make:
            for path in ("/repos/other/repo/issues/42", "/repos/dimkox/getzilla/issues/1?token=x",
                         "/repos/Dimkox/Getzilla/git/ref/heads/dev", "//other.invalid/", "/issues\r\n"):
                with self.assertRaises(ValueError):
                    github_reader.fetch(path)
            make.assert_not_called()

    def test_poller_never_constructs_an_implicit_http_client(self):
        with patch.object(github_transport.httpx, "Client") as client:
            with self.assertRaises(TypeError):
                runner.GitHubIssuePoller("Dimkox/Getzilla", admission_state=self.state)
            with self.assertRaises(ValueError):
                runner.GitHubIssuePoller("Dimkox/Getzilla", admission_state=self.state, transport=None)
            with self.assertRaises(ValueError):
                github_transport.IssueReader({}, None)
            with self.assertRaises(ValueError):
                runner.GitHubIssuePoller("Dimkox/Getzilla", admission_state=self.state, transport=Mock())
            with self.assertRaises(ValueError):
                github_transport.IssueReader({}, object())
            client.assert_not_called()

    def test_lab_requires_an_exact_anonymous_transport_before_access(self):
        from threading import Event
        from getzilla_factory.models import Actor
        from getzilla_factory.service import AuthorizationError, FactoryService

        actor = Actor("claw-operator", "operator", frozenset({"task:submit"}), frozenset({"Dimkox/Getzilla"}))
        for transport, token in ((github_transport.PublicGitHubTransport(), "test-only"),
                                 (github_transport.httpx.MockTransport(Mock()), None)):
            with self.subTest(kind=type(transport)), runner.GitHubIssuePoller(
                    "Dimkox/Getzilla", token, admission_state=self.state, transport=transport) as poller:
                with patch.object(poller, "run") as run, self.assertRaises(AuthorizationError):
                    FactoryService(self.store).run_claw_lab_github_intake(
                        poller, actor=actor, prepare=Mock(), observe=Mock(), clock=lambda: NOW,
                        stop=Event(), interval_seconds=60)
                run.assert_not_called()
        self.assertEqual(self.store.method_calls, [])

    def test_subclass_cannot_override_the_sandbox(self):
        class Other(github_transport.PublicGitHubTransport):
            pass

        with self.assertRaises(ValueError):
            runner.GitHubIssuePoller("Dimkox/Getzilla", admission_state=self.state, transport=Other())

    def test_public_transport_rejects_non_get_authorization_and_foreign_hosts(self):
        with patch.object(github_transport, "read_public") as read:
            for method, authority, headers in (("GET", "api.github.com", {"Authorization": "test"}),
                                               ("POST", "api.github.com", {}), ("GET", "other.invalid", {}),
                                               ("GET", "api.github.com:8443", {})):
                request = github_transport.httpx.Request(method, f"https://{authority}/repos/dimkox/getzilla/issues",
                                                        headers=headers)
                with self.subTest(method=method, host=authority), self.assertRaises(github_transport.httpx.TransportError):
                    github_transport.PublicGitHubTransport().handle_request(request)
            read.assert_not_called()

    def test_reader_bounds_each_resource_and_refuses_truncation(self):
        with patch.object(github_reader, "HTTPSConnection") as make:
            response = make.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = "identity"
            for path, limit in (("/repos/Dimkox/Getzilla/git/ref/heads/main", 65536),
                                ("/repos/dimkox/getzilla/issues/857", 16 * 1024 * 1024)):
                response.length = 0
                response.read.return_value = b"x" * limit
                self.assertEqual(len(github_reader.fetch(path)), limit)
                response.read.assert_called_with(limit + 1)
                for length, size in ((1, 3), (0, limit + 1)):
                    response.length = length
                    response.read.return_value = b"x" * size
                    with self.assertRaisesRegex(ValueError, "response size"):
                        github_reader.fetch(path)
