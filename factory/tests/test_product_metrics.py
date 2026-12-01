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
        store.product_report.assert_called_once_with("root", "repo", "target")
        with self.assertRaises(AuthorizationError):
            service.product_report("root", actor=other)
        with self.assertRaises(KeyError):
            service.product_report("other-root", actor=reader)
        store.product_report.assert_called_once()
