#!/usr/bin/env python3
"""Run the deterministic L5 composition fixtures without claiming live acceptance."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_STAGES = {
    "source_graph": (
        "tests.test_intake_publication.PublicationTests.test_verified_text_product_intake_preserves_source_in_native_trace",
    ),
    "claim": (
        "factory.tests.test_workflow_claim.AtomicClaimTests.test_compile_to_real_atomic_claim_and_packet",
        "factory.tests.test_workflow_claim.AtomicClaimTests.test_competing_claims_create_one_lease",
        "factory.tests.test_workflow_claim.AtomicClaimTests.test_replay_after_cancellation_and_stale_fence_refuse",
    ),
    "lifecycle_recovery": (
        "factory.tests.test_product_lifecycle.ProductLifecycleTests.test_ready_requires_current_acceptance_and_target",
        "factory.tests.test_product_lifecycle.ProductLifecycleTests.test_ready_becomes_degraded_on_product_failure",
        "factory.tests.test_product_lifecycle.ProductLifecycleTests.test_recovery_requires_fresh_acceptance_and_observation",
    ),
    "telemetry": (
        "factory.tests.test_product_metrics.ProductMetricsTests.test_failed_runs_remain_in_completion_denominator",
        "factory.tests.test_product_metrics.ProductMetricsTests.test_partial_history_never_claims_an_exact_total",
        "factory.tests.test_product_metrics.ProductMetricsTests.test_required_question_is_operator_intervention",
    ),
}


def measure_fixture_stage(name, suite, expected):
    """Count actual executions, including subtest failures, without retaining exception text."""
    result = unittest.TestResult()
    declared = suite.countTestCases()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        suite.run(result)
    problems = {
        "failures": len(result.failures), "errors": len(result.errors),
        "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses),
    }
    complete = expected > 0 and declared == expected == result.testsRun
    passed = complete and result.wasSuccessful() and not any(problems.values())
    return {
        "stage": name, "evidence": "deterministic_fixture", "status": "pass" if passed else "fail",
        "expected": expected, "declared": declared, "executed": result.testsRun, **problems,
    }


def fixture_report(stages, *, expected_stages=tuple(FIXTURE_STAGES)):
    names = [stage["stage"] for stage in stages]
    complete = bool(expected_stages) and len(names) == len(set(names)) and set(names) == set(expected_stages)
    passed = complete and all(stage["status"] == "pass" for stage in stages)
    return {
        "schema_version": 1, "mode": "fixture_only", "qualified": False,
        "fixture_status": "pass" if passed else "fail", "stages": stages,
        "live": {"status": "not_run", "reason": "actual_delivery_not_observed"},
    }


def exit_code(report, *, fixture_only):
    if report["fixture_status"] != "pass":
        return 1
    return 0 if fixture_only else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-only", action="store_true",
                        help="Return success for complete fixture evidence only; never full L5.")
    args = parser.parse_args(argv)
    sys.path[:0] = [str(ROOT), str(ROOT / ".getzilla"), str(ROOT / "factory" / "src")]
    stages = []
    for name, selectors in FIXTURE_STAGES.items():
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromNames(selectors)
        stages.append(measure_fixture_stage(name, suite, len(selectors)))
    report = fixture_report(stages)
    print(json.dumps(report, sort_keys=True))
    return exit_code(report, fixture_only=args.fixture_only)


if __name__ == "__main__":
    raise SystemExit(main())
