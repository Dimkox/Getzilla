from unittest import TestCase

from getzilla_factory.models import RunStatus
from getzilla_factory.product_reporting import project_product_report


def report(*, attempts=(), lifecycle=None, **options):
    source = lifecycle or {
        "phase": "received", "operational_health": "unavailable",
        "last_accepted_release": None,
    }
    return project_product_report(source, attempts, **options)


class ProductMetricsTests(TestCase):
    def test_failed_runs_remain_in_completion_denominator(self):
        result = report(attempts=(RunStatus.FAILED, RunStatus.COMPLETED))
        self.assertEqual(result["attempts"]["total"], 2)
        self.assertEqual(result["attempts"]["completed"], 1)
        self.assertEqual(result["attempts"]["states"], ["failed", "completed"])

    def test_historical_acceptance_does_not_hide_degradation(self):
        result = report(lifecycle={
            "phase": "observing", "operational_health": "degraded",
            "last_accepted_release": "internal-release",
        })
        self.assertTrue(result["accepted_before"])
        self.assertFalse(result["currently_working"])
        self.assertEqual(result["health"], "degraded")

    def test_required_question_is_operator_intervention(self):
        self.assertEqual(report(required_questions=1)["required_questions"], 1)

    def test_voluntary_new_goal_is_separate_event(self):
        result = report(required_questions=0, voluntary_new_goals=1)
        self.assertEqual(result["required_questions"], 0)
        self.assertEqual(result["voluntary_new_goals"], 1)

    def test_zero_completed_products_has_undefined_unit_cost(self):
        self.assertIsNone(report(whole_product_cost_micros=100)["cost_per_working_product_micros"])

    def test_unknown_cost_is_not_zero(self):
        self.assertIsNone(report()["whole_product_cost_micros"])
        self.assertEqual(report(whole_product_cost_micros=0)["whole_product_cost_micros"], 0)

    def test_partial_history_never_claims_an_exact_total(self):
        result = report(attempts=(RunStatus.EXPIRED,), attempts_complete=False)
        self.assertIsNone(result["attempts"]["total"])
        self.assertIsNone(result["attempts"]["completed"])
        self.assertEqual(result["attempts"]["states"], ["expired"])

    def test_service_metadata_not_required_from_user(self):
        result = report(attempts=(RunStatus.COMPLETED,), lifecycle={
            "phase": "ready", "operational_health": "healthy",
            "last_accepted_release": "internal-release",
        })
        self.assertTrue(result["currently_working"])
        self.assertNotIn("internal-", repr(result))
        self.assertIsNone(result["required_questions"])


class ProductReportReadTests(TestCase):
    def test_report_uses_existing_repository_read_permission(self):
        from unittest.mock import Mock
        from getzilla_factory.models import Actor
        from getzilla_factory.service import AuthorizationError, FactoryService

        store = Mock()
        store.product_report.return_value = {"schema_version": 1}
        service = FactoryService(store, product_scope=("repo", "root", "target", ()))
        reader = Actor("reader", "operator", frozenset({"task:read"}), frozenset({"repo"}))
        other = Actor("other", "operator", frozenset({"task:read"}), frozenset({"other"}))
        self.assertEqual(service.product_report("root", actor=reader), {"schema_version": 1})
        store.product_report.assert_called_once_with(
            "root", "repo", "target", attempt_details=False, phase_timing=False, mission_children=None,
        )
        with self.assertRaises(AuthorizationError):
            service.product_report("root", actor=other)
        with self.assertRaises(KeyError):
            service.product_report("other-root", actor=reader)
        store.product_report.assert_called_once()


class ProductAttemptDetailsTests(TestCase):
    def details(self, *states):
        from datetime import datetime, timezone
        from getzilla_factory.models import (
            FactoryAttemptV1, FactoryRunAttemptV1, FactoryRunV1, FailureClass, RunRole,
        )
        from getzilla_factory.product_reporting import project_root_attempt_details

        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        rows = []
        for number, state in enumerate(states, 1):
            run_id = f"internal-run-{number}"
            run = FactoryRunV1(
                run_id, "internal-root", "internal-owner", RunRole.WRITER,
                "internal-digest", number, state, now, now, now, None,
            )
            failed = state in (RunStatus.FAILED, RunStatus.EXPIRED)
            attempt = FactoryAttemptV1(
                f"internal-attempt-{number}", run.task_id, run_id, number,
                FailureClass.WORKER_LOST if failed else None,
                "internal-code" if failed else None, "internal-failure-digest" if failed else None,
                now, None,
            )
            rows.append(FactoryRunAttemptV1(run, attempt))
        return project_root_attempt_details(rows)

    def test_completed_retry_records_follow_up_without_private_fields(self):
        rows = self.details(RunStatus.FAILED, RunStatus.EXPIRED, RunStatus.COMPLETED)
        self.assertEqual([row["number"] for row in rows], [1, 2, 3])
        self.assertEqual([row["retry_outcome"] for row in rows], [
            "later_attempt_completed", "later_attempt_completed", None,
        ])
        self.assertEqual(rows[1]["failure_class"], "worker_lost")
        self.assertNotIn("internal-", repr(rows))

    def test_open_retry_differs_from_absence_of_later_attempt(self):
        rows = self.details(RunStatus.FAILED, RunStatus.FAILED, RunStatus.LEASED)
        self.assertEqual([row["retry_outcome"] for row in rows], [
            "later_attempt_open", "later_attempt_open", None,
        ])
        rows = self.details(RunStatus.FAILED, RunStatus.FAILED, RunStatus.FAILED)
        self.assertEqual([row["retry_outcome"] for row in rows], [
            "later_attempt_not_completed", "later_attempt_not_completed", "no_later_attempt_observed",
        ])

    def test_retry_outcomes_read_at_most_twice_per_attempt(self):
        from collections.abc import Sequence
        from datetime import datetime, timezone

        from getzilla_factory.models import (
            FactoryAttemptV1,
            FactoryRunAttemptV1,
            FactoryRunV1,
            FailureClass,
            RunRole,
        )
        from getzilla_factory.product_reporting import project_root_attempt_details

        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        rows = []
        for number in range(1, 123):
            run_id = f"internal-run-{number}"
            run = FactoryRunV1(
                run_id,
                "internal-root",
                "internal-owner",
                RunRole.WRITER,
                "internal-digest",
                number,
                RunStatus.FAILED if number <= 120 else (
                    RunStatus.LEASED if number == 121 else RunStatus.COMPLETED
                ),
                now,
                now,
                now,
                None,
            )
            failed = number <= 120
            attempt = FactoryAttemptV1(
                f"internal-attempt-{number}",
                run.task_id,
                run_id,
                number,
                FailureClass.WORKER_LOST if failed else None,
                "internal-code" if failed else None,
                "internal-failure-digest" if failed else None,
                now,
                None,
            )
            rows.append(FactoryRunAttemptV1(run, attempt))

        reads = 0

        class CountingSequence(Sequence):
            def __len__(self):
                return len(rows)

            def __getitem__(self, index):
                nonlocal reads
                value = rows[index]
                if isinstance(index, slice):
                    reads += len(value)
                else:
                    reads += 1
                return value

        result = project_root_attempt_details(CountingSequence())
        self.assertEqual(len(result), 122)
        self.assertEqual(result[0]["retry_outcome"], "later_attempt_completed")
        self.assertIsNone(result[121]["retry_outcome"])
        self.assertLessEqual(reads, 244)


class ProductPhaseTimingTests(TestCase):
    def timing(self, *steps, cutoff=20):
        from datetime import UTC, datetime, timedelta

        from getzilla_factory.product_reporting import project_root_phase_timing

        origin = datetime(2026, 12, 1, tzinfo=UTC)
        timeline = [
            (None if at is None else origin + timedelta(seconds=at), phase, health)
            for at, phase, health in steps
        ]
        return project_root_phase_timing(origin, origin + timedelta(seconds=cutoff), timeline)

    def test_accumulates_revisited_phases_and_only_completed_target_recovery(self):
        timing = self.timing(
            (2, "observing", "unavailable"),
            (3, "ready", "healthy"),
            (5, "observing", "degraded"),
            (6, "observing", "degraded"),
            (8, "ready", "healthy"),
            (12, "observing", "degraded"),
        )
        self.assertEqual(timing, {
            "scope": "root_lifecycle",
            "phase_duration_micros": {"received": 2_000_000, "observing": 12_000_000, "ready": 6_000_000},
            "completed_recovery_micros": [3_000_000],
            "recovery_open": True,
        })

    def test_initial_state_accrues_received_time_without_recovery(self):
        timing = self.timing()
        self.assertEqual(timing["phase_duration_micros"], {
            "received": 20_000_000, "observing": 0, "ready": 0,
        })
        self.assertEqual(timing["completed_recovery_micros"], [])
        self.assertFalse(timing["recovery_open"])

    def test_missing_reversed_or_future_journal_times_are_unknown(self):
        for steps in (
            ((None, "observing", "unavailable"),),
            ((-1, "observing", "unavailable"),),
            ((21, "observing", "unavailable"),),
            ((2, "observing", "unavailable"), (1, "ready", "healthy")),
        ):
            with self.subTest(steps=steps):
                timing = self.timing(*steps)
                self.assertIsNone(timing["phase_duration_micros"])
                self.assertIsNone(timing["completed_recovery_micros"])
                self.assertIsNone(timing["recovery_open"])

    def test_unknown_phase_returns_unknown_timing(self):
        for steps in (((2, 'new_phase', 'unavailable'),),
                      ((2, 'new_phase', 'degraded'), (3, 'ready', 'healthy'))):
            with self.subTest(steps=steps):
                self.assertEqual(self.timing(*steps), {
                    'scope': 'root_lifecycle',
                    'phase_duration_micros': None,
                    'completed_recovery_micros': None,
                    'recovery_open': None,
                })

    def test_malformed_timeline_rows_return_unknown_timing(self):
        from datetime import UTC, datetime, timedelta

        from getzilla_factory.product_reporting import project_root_phase_timing

        origin = datetime(2026, 12, 1, tzinfo=UTC)
        cutoff = origin + timedelta(seconds=20)
        unknown = {
            "scope": "root_lifecycle",
            "phase_duration_micros": None,
            "completed_recovery_micros": None,
            "recovery_open": None,
        }
        for timeline in (
            [(2, "observing")],
            [(2, "observing", "unavailable", "extra")],
            [None],
            [(2, "observing", "unavailable"), None],
        ):
            with self.subTest(timeline=timeline):
                self.assertEqual(
                    project_root_phase_timing(origin, cutoff, timeline), unknown
                )

    def test_bad_tzinfo_offset_type_returns_unknown_timing(self):
        from datetime import UTC, datetime, timedelta, tzinfo

        from getzilla_factory.product_reporting import project_root_phase_timing

        class BadOffset(tzinfo):
            def utcoffset(self, dt):
                return "not a timedelta"

        origin = datetime(2026, 12, 1, tzinfo=UTC)
        bad = datetime(2026, 12, 1, tzinfo=BadOffset())
        cutoff = origin + timedelta(seconds=1)
        unknown = {
            "scope": "root_lifecycle",
            "phase_duration_micros": None,
            "completed_recovery_micros": None,
            "recovery_open": None,
        }
        for created, as_of, timeline in (
            (bad, cutoff, []),
            (origin, bad, []),
            (origin, cutoff, [(bad, "ready", "healthy")]),
        ):
            with self.subTest(case=(created, as_of, timeline)):
                self.assertEqual(
                    project_root_phase_timing(created, as_of, timeline), unknown
                )


class InvalidPhaseTimezoneTests(TestCase):
    def test_invalid_offset_is_unknown(self):
        from datetime import UTC, datetime, timedelta, tzinfo
        from getzilla_factory.product_reporting import project_root_phase_timing
        class InvalidOffset(tzinfo):
            def utcoffset(self, dt):
                return timedelta(days=1)
        origin = datetime(2026, 12, 1, tzinfo=UTC)
        invalid = datetime(2026, 12, 1, tzinfo=InvalidOffset())
        expected = dict(scope="root_lifecycle", phase_duration_micros=None,
                        completed_recovery_micros=None, recovery_open=None)
        for created, rows in ((invalid, ()), (origin, ((invalid, "ready", "healthy"),))):
            with self.subTest(case=created is invalid):
                self.assertEqual(project_root_phase_timing(created, origin + timedelta(seconds=1), rows), expected)
        self.assertEqual(project_root_phase_timing(origin, origin + timedelta(seconds=1), ())[
            "phase_duration_micros"], dict(received=1000000, observing=0, ready=0))


class InvalidLifecycleHealthTests(TestCase):
    def test_unknown_health_cannot_produce_recovery_timing(self):
        from datetime import UTC, datetime, timedelta

        from getzilla_factory.product_reporting import project_root_phase_timing

        origin = datetime(2026, 12, 1, tzinfo=UTC)
        def steps(*values):
            return tuple((origin + timedelta(seconds=i), phase, health)
                         for i, (phase, health) in enumerate(values, 1))
        unknown = {"scope": "root_lifecycle", "phase_duration_micros": None,
                   "completed_recovery_micros": None, "recovery_open": None}
        for timeline in (steps(("observing", "unknown")),
                         steps(("observing", "degraded"), ("observing", "unknown"), ("ready", "healthy"))):
            with self.subTest(timeline=timeline):
                self.assertEqual(project_root_phase_timing(origin, origin + timedelta(seconds=4), timeline), unknown)
        known = steps(("observing", "degraded"), ("ready", "healthy"))
        self.assertEqual(project_root_phase_timing(origin, origin + timedelta(seconds=4), known)[
            "completed_recovery_micros"], [1000000])
