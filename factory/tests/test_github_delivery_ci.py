"""Exact GitHub CI observation; green does not grant merge."""
from dataclasses import replace
import unittest

from factory.tests.test_github_delivery import subject
from getzilla_factory.github_delivery_ci import (
    CheckRequirement, CheckRun, CIObservation, evaluate_ci, select_checks,
    DeliveryError,
)


REQUIRED = (CheckRequirement("github-actions", "linux"), CheckRequirement("github-actions", "windows"))


def observation(value=None):
    v = value or subject()
    return CIObservation(v.repository_id, 42, v.base_ref, v.base_sha, v.head_ref, v.head_sha,
        v.operation_key, "open", False, True, (
            CheckRun(11, "github-actions", "linux", v.head_sha, "completed", "success"),
            CheckRun(12, "github-actions", "windows", v.head_sha, "completed", "success")))


class DeliveryCITests(unittest.TestCase):
    def test_exact_green_only_requests_independent_gate(self):
        value = subject()
        self.assertEqual(evaluate_ci(value, observation(value), REQUIRED), "gate_required")

    def test_red_ci_enters_repair_not_merge(self):
        value = subject()
        observed = observation(value)
        red = replace(observed.checks[0], conclusion="failure")
        self.assertEqual(evaluate_ci(value, replace(observed, checks=(red, observed.checks[1])), REQUIRED),
                         "repair_required")

    def test_changed_base_revalidates_and_changed_head_conflicts(self):
        value = subject()
        observed = observation(value)
        self.assertEqual(evaluate_ci(value, replace(observed, base_sha="c" * 40), REQUIRED), "revalidate")
        self.assertEqual(evaluate_ci(value, replace(observed, head_sha="c" * 40), REQUIRED), "conflict")

    def test_changed_review_threads_prevent_stale_merge(self):
        value = subject()
        observed = observation(value)
        self.assertEqual(evaluate_ci(value, replace(observed, review_threads_resolved=False), REQUIRED),
                         "awaiting_review")
        self.assertEqual(evaluate_ci(value, replace(observed, draft=True), REQUIRED), "awaiting_ready")

    def test_wrong_app_or_head_never_satisfies_check_new_attempt_wins(self):
        value = subject()
        observed = observation(value)
        same_name_other_app = replace(observed.checks[0], app="untrusted", check_id=99)
        other_sha = replace(observed.checks[1], head_sha="f" * 40, check_id=90)
        latest_pending = replace(observed.checks[0], check_id=15, status="in_progress", conclusion=None)
        runs = (*observed.checks, same_name_other_app, other_sha, latest_pending)
        self.assertEqual(select_checks(value.head_sha, REQUIRED, runs), (latest_pending, observed.checks[1]))
        self.assertEqual(evaluate_ci(value, replace(observed, checks=runs), REQUIRED), "awaiting_ci")
        self.assertEqual(evaluate_ci(value, replace(observed, checks=(same_name_other_app, other_sha)), REQUIRED),
                         "awaiting_ci")


    def test_conflicting_duplicate_run_and_malformed_conclusion_refused(self):
        value = subject()
        observed = observation(value)
        conflicting = replace(observed.checks[0], conclusion="failure")
        with self.assertRaisesRegex(DeliveryError, "ci_check_inventory_ambiguous"):
            select_checks(value.head_sha, REQUIRED, (*observed.checks, conflicting))
        with self.assertRaisesRegex(DeliveryError, "ci_check_run_invalid"):
            replace(observed.checks[0], conclusion=[])
