"""T15 reporting acceptance criteria over attempts, accounting and recorded interventions.

Plan 2026-12-06-l5-t15-plan.md, section 1 (PR-1..PR-3), plus the review deltas of
GZDEV-274 comment 10930: a working product's cost is the whole known cost, partial
accounting never poses as the whole cost, an unpriced subscription keeps the cost
unknown while reporting actual tokens, one root is one product so the completed
product cost is not split per run, and the attempt history completeness is declared
by the caller, never assumed. The composed surfaces do not exist on the base, so
every test imports them inside the test body and fails for that exact reason first.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
import sys
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "factory" / "src"))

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

        report = build_product_report(
            lifecycle(), history(RunStatus.FAILED, RunStatus.COMPLETED),
            attempts_complete=True, priced=True,
        )
        self.assertEqual(report["attempts"]["total"], 2)
        self.assertEqual(report["attempts"]["completed"], 1)
        self.assertEqual(report["attempts"]["states"], ["failed", "completed"])

    def test_required_question_is_operator_intervention(self):
        from getzilla_factory.product_reporting import build_product_report, project_interventions

        events = project_interventions([
            {"kind": "operator_intervention", "reference": "manual-acceptance:digest"},
        ])
        self.assertEqual(events["required_questions"], 1)
        report = build_product_report(
            lifecycle(), history(), attempts_complete=True, priced=True, interventions=events,
        )
        self.assertEqual(report["interventions"]["required_questions"], 1)

    def test_voluntary_new_goal_is_separate_event(self):
        from getzilla_factory.product_reporting import build_product_report, project_interventions

        events = project_interventions([{"kind": "voluntary_new_goal", "reference": "follow-up-goal"}])
        self.assertEqual(events["required_questions"], 0)
        self.assertEqual(events["voluntary_new_goals"], 1)
        report = build_product_report(
            lifecycle(), history(), attempts_complete=True, priced=True, interventions=events,
        )
        self.assertEqual(report["interventions"]["events"][0]["kind"], "voluntary_new_goal")
        # Without a consulted intervention source the count stays unknown, never zero.
        without_source = build_product_report(
            lifecycle(), history(), attempts_complete=True, priced=True,
        )
        self.assertIsNone(without_source["interventions"]["required_questions"])

    def test_zero_completed_products_has_undefined_unit_cost(self):
        from getzilla_factory.product_reporting import build_product_report

        report = build_product_report(
            lifecycle(), history(RunStatus.EXPIRED),
            attempts_complete=True, priced=True,
            usage_observations=2, observed_attempts=1, usage_subtotal_micros=900,
        )
        self.assertIsNone(report["cost_per_completed_product_micros"])
        self.assertEqual(report["cost"]["whole_product_cost_micros"], 900)

    def test_unknown_cost_is_not_zero(self):
        from getzilla_factory.product_reporting import build_product_report

        unknown = build_product_report(
            lifecycle(), history(RunStatus.COMPLETED), attempts_complete=True, priced=True,
        )
        self.assertFalse(unknown["cost"]["known"])
        self.assertIsNone(unknown["cost"]["whole_product_cost_micros"])
        # A zero total is legitimate only when accounting recorded observations.
        recorded_zero = build_product_report(
            lifecycle(), history(RunStatus.COMPLETED),
            attempts_complete=True, priced=True,
            usage_observations=1, observed_attempts=1, usage_subtotal_micros=0,
        )
        self.assertTrue(recorded_zero["cost"]["known"])
        self.assertEqual(recorded_zero["cost"]["whole_product_cost_micros"], 0)

    def test_service_metadata_not_required_from_user(self):
        from getzilla_factory.product_reporting import build_product_report, product_status_summary

        report = build_product_report(
            lifecycle("ready", "healthy", "internal-release"),
            history(RunStatus.FAILED, RunStatus.COMPLETED),
            attempts_complete=True, priced=True,
        )
        summary = product_status_summary(report)
        self.assertTrue(summary["currently_working"])
        self.assertEqual(summary["attempts"], {"complete": True, "total": 2, "completed": 1})
        self.assertNotIn("internal-", repr(summary))

        from getzilla_factory.product_reporting import project_product_report, project_root_phase_timing

        invalid = (("received", "healthy"), ("received", "degraded"),
                   ("ready", "unavailable"), ("ready", "degraded"))
        valid = (("received", "unavailable"), ("observing", "unavailable"),
                 ("observing", "healthy"), ("observing", "degraded"), ("ready", "healthy"))
        cutoff = ORIGIN + timedelta(seconds=30)
        unknown = dict(scope="root_lifecycle", phase_duration_micros=None,
                       completed_recovery_micros=None, recovery_open=None)
        for phase, health in invalid:
            with self.subTest(phase=phase, health=health, projection="timing"):
                self.assertEqual(project_root_phase_timing(
                    ORIGIN, cutoff, [(ORIGIN + timedelta(seconds=10), phase, health)]), unknown)
            with self.subTest(phase=phase, health=health, projection="report"):
                with self.assertRaisesRegex(ValueError, "invalid product lifecycle projection"):
                    project_product_report(lifecycle(phase, health), [])
        for phase, health in valid:
            with self.subTest(phase=phase, health=health):
                value = project_product_report(lifecycle(phase, health), [])
                self.assertEqual((value["phase"], value["health"]), (phase, health))
                self.assertIsNotNone(project_root_phase_timing(
                    ORIGIN, cutoff, [(ORIGIN + timedelta(seconds=10), phase, health)]
                )["phase_duration_micros"])
        # Preserve the exact valid elapsed durations and the completed recovery.
        self.assertEqual(project_root_phase_timing(ORIGIN, cutoff, [
            (ORIGIN + timedelta(seconds=10), "observing", "degraded"),
            (ORIGIN + timedelta(seconds=20), "ready", "healthy"),
        ]), dict(scope="root_lifecycle", phase_duration_micros=dict(
            received=10_000_000, observing=10_000_000, ready=10_000_000),
            completed_recovery_micros=[10_000_000], recovery_open=False))

    def test_product_report_schema_is_closed(self):
        from getzilla_factory.product_reporting import build_product_report, validate_product_report_v1

        report = build_product_report(
            lifecycle("ready", "healthy", "release-1"), history(RunStatus.COMPLETED),
            attempts_complete=True, priced=True,
        )
        validate_product_report_v1(report)
        with self.assertRaises(ValueError):
            validate_product_report_v1(dict(report, extra=1))
        # Interventions must come from project_interventions, not from an ad-hoc mapping.
        with self.assertRaises(ValueError):
            build_product_report(
                lifecycle(), history(), attempts_complete=True, priced=True,
                interventions={"complete": True},
            )


class ProductCostCoverageTests(TestCase):
    """Review deltas of GZDEV-274 comment 10930: unknown never poses as known."""

    def test_working_product_cost_is_the_whole_known_cost(self):
        from getzilla_factory.product_reporting import build_product_report

        report = build_product_report(
            lifecycle("ready", "healthy", "release-1"), history(RunStatus.COMPLETED),
            attempts_complete=True, priced=True,
            usage_observations=1, observed_attempts=1, usage_subtotal_micros=900,
        )
        self.assertEqual(report["cost_per_working_product_micros"], 900)

    def test_partial_accounting_never_poses_as_the_whole_cost(self):
        from getzilla_factory.product_reporting import build_product_report

        # Observations cover one attempt of two: the sum is partial, not the product cost.
        report = build_product_report(
            lifecycle(), history(RunStatus.FAILED, RunStatus.COMPLETED),
            attempts_complete=True, priced=True,
            usage_observations=1, observed_attempts=1, usage_subtotal_micros=900,
        )
        self.assertFalse(report["cost"]["known"])
        self.assertIsNone(report["cost"]["whole_product_cost_micros"])
        self.assertEqual(report["cost"]["known_subtotal_micros"], 900)

    def test_unpriced_subscription_keeps_cost_unknown_and_reports_tokens(self):
        from getzilla_factory.product_reporting import build_product_report

        report = build_product_report(
            lifecycle(), history(RunStatus.COMPLETED),
            attempts_complete=True, priced=False,
            usage_observations=1, observed_attempts=1, usage_subtotal_micros=0,
            usage_token_units=5100,
        )
        self.assertFalse(report["cost"]["known"])
        self.assertFalse(report["cost"]["priced"])
        self.assertIsNone(report["cost"]["whole_product_cost_micros"])
        self.assertIsNone(report["cost"]["known_subtotal_micros"])
        self.assertEqual(report["cost"]["token_units"], 5100)

    def test_completed_product_cost_is_whole_not_split_per_run(self):
        from getzilla_factory.product_reporting import build_product_report

        # One root is one accepted product: two completed runs do not halve the cost.
        report = build_product_report(
            lifecycle("observing", "degraded", "release-1"),
            history(RunStatus.COMPLETED, RunStatus.COMPLETED),
            attempts_complete=True, priced=True,
            usage_observations=2, observed_attempts=2, usage_subtotal_micros=900,
        )
        self.assertEqual(report["cost_per_completed_product_micros"], 900)

    def test_attempt_history_completeness_is_declared_not_assumed(self):
        from getzilla_factory.product_reporting import build_product_report

        report = build_product_report(
            lifecycle(), history(RunStatus.EXPIRED), attempts_complete=False, priced=True,
        )
        self.assertFalse(report["attempts"]["complete"])
        self.assertIsNone(report["attempts"]["total"])
        self.assertFalse(report["cost"]["known"])
        with self.assertRaises(TypeError):
            build_product_report(lifecycle(), history(RunStatus.EXPIRED), priced=True)


def observation(run_id, cost=0, tokens=0):
    """A usage_observations row as the store records it, keyed by run identity."""
    return {"run_id": run_id, "cost_usd_micros": cost, "token_units": tokens}


class StoreCutWiringTests(TestCase):
    """GZDEV-274 review 10933: the read-only wiring of a store cut into the closed report.

    The wiring composes ProductReportV1 from what the store read for one authorized
    product (the lifecycle projection, the declared attempt history, the product's
    usage_observations rows), derives per-attempt coverage from the rows, reports the
    subscription as unpriced (priced=False: unknown cost, actual tokens), and refuses
    an inconsistent cut instead of a known cost.
    """

    def cut(self, attempts=None, **overrides):
        if attempts is None:
            attempts = history(RunStatus.FAILED, RunStatus.COMPLETED)
        base = {
            "lifecycle": lifecycle("observing", "degraded", "release-1"),
            "attempts": attempts,
            "attempts_complete": True,
            "priced": False,
            "usage_observations": [],
        }
        base.update(overrides)
        return base

    def test_store_cut_sums_observations_into_whole_cost_when_declared_priced(self):
        from getzilla_factory.product_reporting import build_product_report_from_store_cut

        attempts = history(RunStatus.FAILED, RunStatus.COMPLETED)
        cut = self.cut(attempts, priced=True, usage_observations=[
            observation(attempts[0].run.run_id, cost=400, tokens=1500),
            observation(attempts[1].run.run_id, cost=500, tokens=3600),
        ])
        report = build_product_report_from_store_cut(cut)
        self.assertTrue(report["cost"]["known"])
        self.assertEqual(report["cost"]["whole_product_cost_micros"], 900)
        self.assertEqual(report["cost"]["token_units"], 5100)
        self.assertEqual(report["attempts"]["states"], ["failed", "completed"])

    def test_unpriced_subscription_store_cost_is_never_a_known_zero(self):
        from getzilla_factory.product_reporting import build_product_report_from_store_cut

        attempts = history(RunStatus.FAILED, RunStatus.COMPLETED)
        cut = self.cut(attempts, usage_observations=[
            observation(attempts[0].run.run_id, cost=0, tokens=1500),
            observation(attempts[1].run.run_id, cost=0, tokens=3600),
        ])
        report = build_product_report_from_store_cut(cut)
        self.assertFalse(report["cost"]["known"])
        self.assertFalse(report["cost"]["priced"])
        self.assertIsNone(report["cost"]["whole_product_cost_micros"])
        self.assertIsNone(report["cost"]["known_subtotal_micros"])
        self.assertEqual(report["cost"]["token_units"], 5100)

    def test_store_observations_without_attempts_are_an_inconsistent_cut(self):
        from getzilla_factory.product_reporting import build_product_report_from_store_cut

        cut = self.cut(history(), usage_observations=[observation("run-elsewhere", tokens=1)])
        with self.assertRaisesRegex(ValueError, "inconsistent store cut"):
            build_product_report_from_store_cut(cut)

    def test_store_observation_outside_the_attempt_cut_is_rejected(self):
        from getzilla_factory.product_reporting import build_product_report_from_store_cut

        cut = self.cut(usage_observations=[observation("run-elsewhere", tokens=1)])
        with self.assertRaisesRegex(ValueError, "inconsistent store cut"):
            build_product_report_from_store_cut(cut)

    def test_store_cut_coverage_is_derived_from_rows_not_assumed(self):
        from getzilla_factory.product_reporting import build_product_report_from_store_cut

        attempts = history(RunStatus.FAILED, RunStatus.COMPLETED)
        # Two rows cover one attempt: the observation count is over rows, coverage over attempts.
        cut = self.cut(attempts, priced=True, usage_observations=[
            observation(attempts[0].run.run_id, cost=250, tokens=800),
            observation(attempts[0].run.run_id, cost=150, tokens=700),
        ])
        report = build_product_report_from_store_cut(cut)
        self.assertFalse(report["cost"]["known"])
        self.assertIsNone(report["cost"]["whole_product_cost_micros"])
        self.assertEqual(report["cost"]["known_subtotal_micros"], 400)

    def test_empty_store_cut_keeps_cost_unknown_without_zero(self):
        from getzilla_factory.product_reporting import build_product_report_from_store_cut

        report = build_product_report_from_store_cut(self.cut(history()))
        self.assertFalse(report["cost"]["known"])
        self.assertIsNone(report["cost"]["whole_product_cost_micros"])
        self.assertIsNone(report["cost"]["token_units"])

    def test_store_cut_schema_is_closed(self):
        from getzilla_factory.product_reporting import build_product_report_from_store_cut

        with self.assertRaisesRegex(ValueError, "invalid store cut shape"):
            build_product_report_from_store_cut(dict(self.cut(), extra=1))
        incomplete = self.cut()
        del incomplete["priced"]
        with self.assertRaisesRegex(ValueError, "invalid store cut shape"):
            build_product_report_from_store_cut(incomplete)
        with self.assertRaisesRegex(ValueError, "invalid store cut flags"):
            build_product_report_from_store_cut(self.cut(priced="no"))
        with self.assertRaisesRegex(ValueError, "invalid usage observation record"):
            build_product_report_from_store_cut(
                self.cut(usage_observations=[{"run_id": "r", "cost_usd_micros": 0}]),
            )
        attempts = history(RunStatus.COMPLETED)
        with self.assertRaisesRegex(ValueError, "invalid usage observation record"):
            build_product_report_from_store_cut(self.cut(
                attempts,
                usage_observations=[observation(attempts[0].run.run_id, cost=-1)],
            ))
class StoreCutPricingTests(TestCase):
    """T15 store read, GZDEV-274 review 10997: the cut's priced flag is derived from the
    recorded pricing of the cut's runs, never from the caller's word. A recorded closed
    price table per observed digest prices the cut; the recorded zero-rate table of the
    no-model writer profile prices the recorded zero; a subscription-style fact without
    recorded pricing keeps the cut unpriced."""

    def test_recorded_table_prices_the_cut(self):
        from getzilla_factory.pricing import PriceTableV1, price_table_digest
        from getzilla_factory.product_reporting import store_cut_priced

        table = PriceTableV1(1, 1_000_000, 2_000_000, 0, 0, 0)
        digest = price_table_digest(table)
        self.assertTrue(store_cut_priced([digest], {digest: table.to_dict()}))

    def test_fact_without_recorded_pricing_keeps_the_cut_unpriced(self):
        from getzilla_factory.product_reporting import store_cut_priced

        self.assertFalse(store_cut_priced(["2" * 64], {}))

    def test_recorded_no_model_writer_profile_prices_the_recorded_zero(self):
        from getzilla_factory.pricing import (
            WRITER_WITHOUT_MODEL_PRICE_TABLE, price_table_digest,
        )
        from getzilla_factory.product_reporting import store_cut_priced

        zero = price_table_digest(WRITER_WITHOUT_MODEL_PRICE_TABLE)
        self.assertTrue(store_cut_priced([zero], {}))

    def test_preimage_must_reproduce_the_recorded_digest(self):
        from getzilla_factory.pricing import PriceTableV1, price_table_digest
        from getzilla_factory.product_reporting import store_cut_priced

        digest = price_table_digest(PriceTableV1(1, 1, 1, 1, 1, 1))
        self.assertFalse(store_cut_priced(
            [digest], {digest: PriceTableV1(1, 2, 2, 2, 2, 2).to_dict()},
        ))
        self.assertFalse(store_cut_priced([digest], {digest: {"schema_version": 1}}))

    def test_one_unpriced_fact_keeps_the_whole_cut_unpriced(self):
        from getzilla_factory.pricing import PriceTableV1, price_table_digest
        from getzilla_factory.product_reporting import store_cut_priced

        table = PriceTableV1(1, 1_000_000, 2_000_000, 0, 0, 0)
        digest = price_table_digest(table)
        self.assertFalse(store_cut_priced([digest, "2" * 64], {digest: table.to_dict()}))

    def test_unobserved_cut_records_no_pricing(self):
        from getzilla_factory.product_reporting import store_cut_priced

        self.assertFalse(store_cut_priced([], {}))


class ProductStatusServiceTests(TestCase):
    """T15 store read: the status surface authorizes exactly like the neighbor report -
    the task:read scope for the actor and for the product repository, and only the
    configured root - and serves the readable summary of the one store cut."""

    def cut(self):
        return {
            "lifecycle": lifecycle("observing", "degraded", "release-1"),
            "attempts": history(RunStatus.FAILED, RunStatus.COMPLETED),
            "attempts_complete": True,
            "priced": False,
            "usage_observations": [],
        }

    def service(self, cut, scope=("owner/repository", "root-task", "fixture-target", ())):
        from getzilla_factory.service import FactoryService

        class RecordingStore:
            def __init__(self):
                self.calls = []

            def product_store_cut(self, root, repository, target):
                self.calls.append((root, repository, target))
                return cut

        store = RecordingStore()
        return FactoryService(store, product_scope=scope), store

    def reader(self, repository="owner/repository", scopes=("task:read",)):
        from getzilla_factory.models import Actor

        return Actor("reader", "operator", frozenset(scopes), frozenset({repository}))

    def test_serves_the_summary_of_the_store_cut_for_the_configured_root(self):
        from getzilla_factory.product_reporting import (
            build_product_report_from_store_cut, product_status_summary,
        )

        service, store = self.service(self.cut())
        summary = service.product_status("root-task", actor=self.reader())
        self.assertEqual(
            summary, product_status_summary(build_product_report_from_store_cut(self.cut())),
        )
        self.assertEqual(store.calls, [("root-task", "owner/repository", "fixture-target")])

    def test_requires_the_read_scope_of_the_product_repository(self):
        from getzilla_factory.service import AuthorizationError

        service, store = self.service(self.cut())
        with self.assertRaises(AuthorizationError):
            service.product_status("root-task", actor=self.reader(scopes=()))
        with self.assertRaises(AuthorizationError):
            service.product_status("root-task", actor=self.reader("owner/other"))
        self.assertEqual(store.calls, [])

    def test_answers_only_for_the_configured_root(self):
        from getzilla_factory.service import FactoryService

        service, store = self.service(self.cut())
        with self.assertRaises(KeyError):
            service.product_status("other-task", actor=self.reader())
        self.assertEqual(store.calls, [])
        plain = FactoryService(object())
        with self.assertRaises(KeyError):
            plain.product_status("root-task", actor=self.reader())
