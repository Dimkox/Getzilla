"""The continuation contract kept in PostgreSQL: one state row, one event per step, over an in-memory store."""

import unittest
from unittest import mock

from factory.tests.cycle_memory import MemoryStore
from getzilla_factory import continuation

NOW = 1_800_000_000
TIP = "a" * 40
OLD = "b" * 40
EVENTS = ("seq", "ts", "task_id", "run_id", "stage", "status", "exact_sha", "previous_sha", "issue", "attempt",
          "evidence_ref", "reason_code", "action", "duration")


def document(**changes):
    base = dict(schema_version=1, stage="qualify", target=TIP, previous=OLD, previous_issue=1331,
                issue=None, attempt=1, since=NOW - 5, reason=None)
    base.update(changes)
    return base


class Result:
    """The shape of one step result the contract reads (scripts.gz_continue.Result has these fields)."""

    def __init__(self, stage, action, outcome, reason):
        self.stage, self.action, self.result, self.reason = stage, action, outcome, reason


def stage_record(stage):
    if stage == "idle":
        return document(stage="idle", target=None, previous=None, previous_issue=None, attempt=0)
    if stage == "blocked":
        return document(stage="blocked", reason="ci_failed")
    return document(stage=stage)


class CheckTests(unittest.TestCase):
    def test_every_active_stage_and_the_idle_document_validate(self):
        for stage in continuation.STAGES:
            with self.subTest(stage=stage):
                checked = continuation.check(stage_record(stage), now=NOW)
                self.assertEqual(checked["stage"], stage)
        self.assertEqual(continuation.check(document(stage="rebind", issue=1148), now=NOW)["issue"], 1148)

    def test_wrong_documents_are_refused(self):
        wrong = [None, [], "text", {}, dict(document(), extra=1),
                 dict(document(), schema_version=2), dict(document(), schema_version=True),
                 dict(document(), stage="done"), dict(document(), target="A" * 40), dict(document(), target=None),
                 dict(document(), previous="short"), dict(document(), previous_issue=0), dict(document(), issue=-1),
                 dict(document(), attempt=0), dict(document(), attempt=4), dict(document(), since=NOW + 1),
                 dict(document(), since="123"), dict(document(), reason="x" * 121), dict(document(), reason="Has Space"),
                 dict(document(), reason=""),
                 dict(document(), stage="idle", issue=1),
                 dict(document(), stage="idle", attempt=1),
                 dict(document(), stage="idle", reason="left"),
                 dict(document(), stage="blocked", reason=None)]
        for candidate in wrong:
            with self.subTest(candidate=str(candidate)[:60]):
                with self.assertRaises(continuation.ContractError):
                    continuation.check(candidate, now=NOW)
        with self.assertRaises(continuation.ContractError):
            continuation.check(document(), now=NOW - 10)


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.connect = self.store.connect


class ReadTests(StoreCase):
    def test_nothing_stored_is_idle_and_a_written_document_reads_back_with_its_sequence(self):
        self.assertEqual(continuation.read(now=NOW, connect=self.connect), (0, None))
        first = continuation.write(stage_record("qualify"), Result("idle", None, "ok", "base_moved"), expected_seq=0,
                                   now=NOW, connect=self.connect)
        self.assertEqual(continuation.read(now=NOW, connect=self.connect), (first, stage_record("qualify")))
        second = continuation.write(stage_record("release"), Result("qualify", None, "ok", "qualified"),
                                    expected_seq=first, now=NOW, connect=self.connect)
        self.assertEqual(second, first + 1)
        self.assertEqual(continuation.read(now=NOW, connect=self.connect)[1]["stage"], "release")

    def test_a_store_that_is_down_or_not_configured_is_an_error_never_idle(self):
        self.store.refuse = True
        with self.assertRaises(continuation.StoreError):
            continuation.read(now=NOW, connect=self.connect)
        self.store.refuse = False
        self.store.seed_raw(1, "done", TIP, OLD, 1331, None, 1, NOW, None)
        with self.assertRaises(continuation.ContractError):
            continuation.read(now=NOW, connect=self.connect)


class HoldTests(StoreCase):
    def test_an_absent_document_holds_nothing(self):
        self.assertIsNone(continuation.hold(now=NOW, connect=self.connect))

    def test_idle_holds_nothing_and_every_other_stage_holds_with_its_name(self):
        self.store.seed(stage_record("idle"))
        self.assertIsNone(self.store.hold(NOW))
        for stage in continuation.ACTIVE_STAGES:
            with self.subTest(stage=stage):
                self.store.seed(stage_record(stage))
                self.assertEqual(self.store.hold(NOW), "continuation_" + stage, stage)

    def test_an_invalid_or_unreadable_document_holds(self):
        self.store.seed_raw(1, "done", TIP, OLD, 1331, None, 1, NOW, None)
        self.assertEqual(self.store.hold(NOW), "continuation_invalid")
        self.assertEqual(self.store.hold(NOW, kind="publication"), "continuation_invalid")
        self.store.refuse = True
        self.assertEqual(self.store.hold(NOW), "continuation_unreadable")

    def test_the_publication_is_held_only_outside_qualify_and_quiesce(self):
        self.assertEqual(continuation.PUBLICATION_OPEN_STAGES, {"idle", "qualify", "quiesce"})
        for stage in continuation.STAGES:
            with self.subTest(stage=stage):
                self.store.seed(stage_record(stage))
                intake = None if stage == "idle" else "continuation_" + stage
                publication = None if stage in continuation.PUBLICATION_OPEN_STAGES else "continuation_" + stage
                self.assertEqual(self.store.hold(NOW, kind="intake"), intake)
                self.assertEqual(self.store.hold(NOW, kind="publication"), publication)
        self.store.seed(stage_record("quiesce"))
        self.assertEqual(self.store.hold(NOW, kind="something"), "continuation_quiesce")


class WriteTests(StoreCase):
    def test_a_stale_or_duplicate_writer_is_refused_and_writes_nothing(self):
        first = continuation.write(stage_record("qualify"), Result("idle", None, "ok", "base_moved"), expected_seq=0,
                                   now=NOW, connect=self.connect)
        for other in (0, first + 7):
            with self.subTest(expected=other):
                with self.assertRaisesRegex(continuation.StoreError, "cycle_seq_mismatch"):
                    continuation.write(stage_record("release"), Result("qualify", None, "ok", "qualified"),
                                       expected_seq=other, now=NOW, connect=self.connect)
        self.assertEqual(len(self.store.events), 1)
        self.assertEqual(self.store.read(NOW)["stage"], "qualify")

    def test_a_wrong_document_or_event_field_is_not_written(self):
        good = ("idle", None, "ok", "base_moved")
        with self.assertRaises(continuation.ContractError):
            continuation.write(dict(stage_record("qualify"), attempt=9), Result(*good), expected_seq=0, now=NOW,
                               connect=self.connect)
        for bad in (("idle", None, "ok", "not a reason"), ("idle", "Do That", "ok", "base_moved")):
            with self.subTest(event=bad), self.assertRaises(continuation.ContractError):
                continuation.write(stage_record("qualify"), Result(*bad), expected_seq=0, now=NOW, connect=self.connect)
        for extra in ({"run_id": 0}, {"evidence_ref": "line\nbreak"}, {"duration": -1}):
            with self.subTest(extra=extra), self.assertRaises(continuation.ContractError):
                continuation.write(stage_record("qualify"), Result(*good), expected_seq=0, now=NOW,
                                   connect=self.connect, **extra)
        self.assertEqual(self.store.events, [])

    def test_the_event_carries_the_task_the_run_the_exact_sha_and_the_evidence_reference(self):
        seq = continuation.write(stage_record("qualify"), Result("idle", None, "ok", "base_moved"), expected_seq=0,
                                 now=NOW, run_id=4935, evidence_ref="github.com/Dimkox/Getzilla/actions/runs/4935/attempts/1",
                                 connect=self.connect)
        continuation.write(document(stage="resume", reason="restarted"), Result("restart", None, "ok", "restarted"),
                           expected_seq=seq, now=NOW + 40, evidence_ref="Factory packet v2 " + TIP + " c" * 32,
                           connect=self.connect)
        continuation.write(document(stage="resume", reason="restarted"),
                           Result("resume", "resume", "ok", "resumed"), expected_seq=seq + 1, now=NOW + 50,
                           duration=55, connect=self.connect)
        first, second, third = reversed(continuation.events(3, connect=self.connect))
        self.assertEqual(first, dict(seq=seq, ts=NOW, task_id="cycle-" + str(NOW - 5) + "-" + TIP[:8], run_id=4935,
                                     stage="qualify", status="PASS", exact_sha=TIP, previous_sha=OLD, issue=None,
                                     attempt=1, evidence_ref="github.com/Dimkox/Getzilla/actions/runs/4935/attempts/1",
                                     reason_code="base_moved", action=None, duration=None))
        self.assertEqual((second["status"], second["reason_code"], second["exact_sha"], second["evidence_ref"]),
                         ("PASS", "restarted", TIP, "Factory packet v2 " + TIP + " c" * 32))
        self.assertEqual((third["status"], third["reason_code"], third["action"], third["duration"], third["seq"]),
                         ("PASS", "resumed", "resume", 55, seq + 2))

    def test_the_events_are_newest_first_and_bounded(self):
        for stage in ("qualify", "quiesce", "intake_off"):
            continuation.write(stage_record(stage), Result("idle", None, "ok", "moved"), expected_seq=self.store.seq,
                               now=NOW, connect=self.connect)
        self.assertEqual([event["stage"] for event in continuation.events(2, connect=self.connect)],
                         ["intake_off", "quiesce"])
        with self.assertRaises(continuation.ContractError):
            continuation.events(0, connect=self.connect)


class ConnectTests(unittest.TestCase):
    """The real connection factory: the runtime login takes factory_runtime itself and reads it back."""

    def connect(self, *, session=("factory_runtime", "pg_catalog, factory"), role_error=None, url="postgresql://x@/db"):
        statements, state = [], {}

        class Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *exception):
                return False

            def execute(self, sql, params=None):
                statements.append(sql)
                if sql == "SET ROLE factory_runtime" and role_error is not None:
                    raise role_error
                return type("Result", (), {"fetchone": lambda self: session})()

        class Connection:
            def cursor(self):
                return Cursor()

            def close(self):
                state["closed"] = True

        environment = {} if url is None else {"FACTORY_DATABASE_URL": url}
        with mock.patch.dict(continuation.os.environ, environment, clear=False):
            with mock.patch.object(continuation.psycopg, "connect", return_value=Connection()) as connect:
                try:
                    state["connection"] = continuation._connect()
                except continuation.StoreError as error:
                    state["error"] = str(error)
        return statements, state, connect.call_args

    def test_the_runtime_login_takes_the_role_and_reads_it_back(self):
        statements, state, call = self.connect()
        self.assertNotIn("error", state)
        self.assertEqual(statements, ["SET search_path=pg_catalog", "SET ROLE factory_runtime",
                                      "SET search_path=pg_catalog,factory",
                                      "SELECT current_user,current_setting('search_path')"])
        self.assertEqual(call.kwargs, {"connect_timeout": 5})
        self.assertNotIn("closed", state)

    def test_a_session_without_the_role_is_closed_and_refused(self):
        for session, error in ((("claw_factory_runtime", "pg_catalog, factory"), None),
                               (("factory_runtime", "pg_catalog, factory"), continuation.psycopg.Error("denied"))):
            with self.subTest(session=session, error=error):
                statements, state, _ = self.connect(session=session, role_error=error)
                self.assertEqual(state["error"], "continuation role unavailable")
                self.assertTrue(state["closed"])

    def test_a_store_that_is_down_or_not_configured_is_an_error(self):
        with mock.patch.object(continuation.psycopg, "connect", side_effect=OSError("down")):
            with mock.patch.dict(continuation.os.environ, {"FACTORY_DATABASE_URL": "postgresql://x@/db"}):
                with self.assertRaises(continuation.StoreError) as raised:
                    continuation._connect()
            self.assertEqual(str(raised.exception), "continuation store unreachable")
        _, state, _ = self.connect(url=None)
        self.assertEqual(state["error"], "continuation store is not configured")


class StatusTests(unittest.TestCase):
    def test_pass_retry_fail_and_blocked_have_one_meaning_each(self):
        cases = (("ok", "qualified", "PASS"), ("wait", "ci_running", "RETRY"), ("hold", "hold", "RETRY"),
                 ("nothing", "up_to_date", "RETRY"))
        for outcome, reason, status in cases:
            with self.subTest(outcome=outcome, reason=reason):
                self.assertEqual(continuation.status_of(outcome, reason), status)
        for reason in sorted(continuation.FAIL_REASONS):
            with self.subTest(reason=reason):
                self.assertEqual(continuation.status_of("blocked", reason), "FAIL")
        # step_locked is a RETRY of the second runner; step_lock_unavailable a state of the stand.
        self.assertEqual(continuation.status_of("wait", "step_locked"), "RETRY")
        for reason in ("rollback_failed", "intake_off_failed", "ci_rerun_refused", "step_lock_unavailable",
                       "step_failed", "store_unavailable", "never_heard_of"):
            with self.subTest(reason=reason):
                self.assertEqual(continuation.status_of("blocked", reason), "BLOCKED")

    def test_the_task_id_names_the_transition_by_its_start_and_target(self):
        self.assertEqual(continuation.task_id(document()), "cycle-" + str(NOW - 5) + "-" + TIP[:8])
        self.assertEqual(continuation.task_id(stage_record("idle")), "cycle-" + str(NOW - 5) + "-none")


if __name__ == "__main__":
    unittest.main()
