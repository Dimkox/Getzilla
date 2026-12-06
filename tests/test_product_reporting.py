"""T15 reporting acceptance criteria over attempts, accounting and recorded interventions.

Plan 2026-12-06-l5-t15-plan.md, section 1 (PR-1..PR-3): failed runs stay in the completion
denominator, an unknown cost is never zero, a required question is a recorded operator
intervention, a voluntary new goal is its own event kind, and the readable external status
carries no internal identifiers. The composed surfaces (counter projection, closed
ProductReportV1 schema, external summary) do not exist on the base, so every test below
imports them inside the test body and fails on the base for that exact reason.
"""
from __future__ import annotations

from datetime import UTC, datetime
from unittest import TestCase

from getzilla_factory.models import (
    FailureClass,
    FactoryAttemptV1,
    FactoryRunAttemptV1,
    FactoryRunV1,
    RunRole,
    RunStatus,
)

ORIGIN = datetime(2026, 12, 1, tzinfo=UTC)


def history(*states):
    """A complete root attempt history whose rows carry opaque internal identifiers."""
    rows = []
    for number, state in enumerate(states, 1):
        run_id = f"internal-run-{number}"
        run = FactoryRunV1(
            run_id, "internal-root", "internal-owner", RunRole.WRITER,
            "internal-digest", number, state, ORIGIN, ORIGIN, ORIGIN, None,
        )
        failed = state in (RunStatus.FAILED, RunStatus.EXPIRED)
        attempt = FactoryAttemptV1(
            f"internal-attempt-{number}", run.task_id, run_id, number,
            FailureClass.WORKER_LOST if failed else None,
            "internal-code" if failed else None, "internal-failure-digest" if failed else None,
            ORIGIN, None,
        )
        rows.append(FactoryRunAttemptV1(run, attempt))
    return rows


def lifecycle(phase="received", health="unavailable", accepted=None):
    return {"phase": phase, "operational_health": health, "last_accepted_release": accepted}


class ProductReportingCriteriaTests(TestCase):
    """Acceptance criteria 1-6 of plan section 1, at the composed report level."""

    def test_failed_runs_remain_in_completion_denominator(self):
        from getzilla_factory.product_reporting import build_product_report

        report = build_product_report(lifecycle(), history(RunStatus.FAILED, RunStatus.COMPLETED))
        self.assertEqual(report["attempts"]["total"], 2)
        self.assertEqual(report["attempts"]["completed"], 1)
        self.assertEqual(report["attempts"]["states"], ["failed", "completed"])

    def test_required_question_is_operator_intervention(self):
        from getzilla_factory.product_reporting import build_product_report, project_interventions

        events = project_interventions([
            {"kind": "operator_intervention", "reference": "manual-acceptance:digest"},
        ])
        self.assertEqual(events["required_questions"], 1)
        report = build_product_report(lifecycle(), history(), interventions=events)
        self.assertEqual(report["interventions"]["required_questions"], 1)

    def test_voluntary_new_goal_is_separate_event(self):
        from getzilla_factory.product_reporting import build_product_report, project_interventions

        events = project_interventions([{"kind": "voluntary_new_goal", "reference": "follow-up-goal"}])
        self.assertEqual(events["required_questions"], 0)
        self.assertEqual(events["voluntary_new_goals"], 1)
        report = build_product_report(lifecycle(), history(), interventions=events)
        self.assertEqual(report["interventions"]["events"][0]["kind"], "voluntary_new_goal")
        # Without a consulted intervention source the count stays unknown, never zero.
        without_source = build_product_report(lifecycle(), history())
        self.assertIsNone(without_source["interventions"]["required_questions"])

    def test_zero_completed_products_has_undefined_unit_cost(self):
        from getzilla_factory.product_reporting import build_product_report

        report = build_product_report(
            lifecycle(), history(RunStatus.EXPIRED),
            usage_observations=2, usage_subtotal_micros=900,
        )
        self.assertIsNone(report["cost_per_completed_product_micros"])
        self.assertEqual(report["cost"]["whole_product_cost_micros"], 900)

    def test_unknown_cost_is_not_zero(self):
        from getzilla_factory.product_reporting import build_product_report

        unknown = build_product_report(lifecycle(), history(RunStatus.COMPLETED))
        self.assertFalse(unknown["cost"]["known"])
        self.assertIsNone(unknown["cost"]["whole_product_cost_micros"])
        # A zero total is legitimate only when accounting recorded observations.
        recorded_zero = build_product_report(
            lifecycle(), history(RunStatus.COMPLETED),
            usage_observations=1, usage_subtotal_micros=0,
        )
        self.assertTrue(recorded_zero["cost"]["known"])
        self.assertEqual(recorded_zero["cost"]["whole_product_cost_micros"], 0)

    def test_service_metadata_not_required_from_user(self):
        from getzilla_factory.product_reporting import build_product_report, product_status_summary

        report = build_product_report(
            lifecycle("ready", "healthy", "internal-release"),
            history(RunStatus.FAILED, RunStatus.COMPLETED),
        )
        summary = product_status_summary(report)
        self.assertTrue(summary["currently_working"])
        self.assertEqual(summary["attempts"], {"complete": True, "total": 2, "completed": 1})
        self.assertNotIn("internal-", repr(summary))

    def test_product_report_schema_is_closed(self):
        from getzilla_factory.product_reporting import build_product_report, validate_product_report_v1

        report = build_product_report(
            lifecycle("ready", "healthy", "release-1"), history(RunStatus.COMPLETED),
        )
        validate_product_report_v1(report)
        with self.assertRaises(ValueError):
            validate_product_report_v1(dict(report, extra=1))
