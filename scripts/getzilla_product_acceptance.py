#!/usr/bin/env python3
"""Run the deterministic L5 composition fixtures without claiming live acceptance."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_STAGES = {
    "source_graph": (
        "factory.tests.test_product_source_fixture.InstalledSourceGraphTests.test_verified_text_product_intake_preserves_source_in_native_trace",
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


def read_local_delivery(root: Path):
    """Independently re-read a private local observer result, never grant L5 authority."""
    from getzilla import fsx
    from scripts import getzilla_local_delivery as delivery
    from scripts import getzilla_local_delivery_observer as observer
    from scripts import install_into, package_stack

    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("untrusted_delivery_root")
    observer._private_dir(root)
    selected, started, receipt = (observer._read(root / name) for name in
                                  ("selected.json", "started.json", "result.json"))
    if (type(selected) is not dict or set(selected) not in
            ({"number", "head", "base"}, {"number", "head", "base", "issue", "run_id"})
            or type(started) is not dict or set(started) != set(selected) | {"merge", "tree"}
            or any(started[key] != value for key, value in selected.items())):
        raise ValueError("delivery_binding_mismatch")
    merge, tree = observer._oid(started["merge"]), observer._oid(started["tree"])
    observer._validate_receipt(receipt, merge, tree)
    checkout = root / "checkout"
    if checkout.resolve(strict=True) != checkout or not checkout.is_dir():
        raise ValueError("untrusted_delivery_checkout")
    parents = subprocess.run(["git", "--no-replace-objects", "cat-file", "-p", merge],
        cwd=checkout, capture_output=True, check=True, timeout=10).stdout
    if len(parents) > 1_048_576:
        raise ValueError("delivery_commit_too_large")
    header = parents.split(b"\n\n", 1)[0].splitlines()
    observed_parents = [line[7:].decode("ascii") for line in header if line.startswith(b"parent ")]
    if observed_parents != [observer._oid(selected["base"]), observer._oid(selected["head"])]:
        raise ValueError("delivery_parent_binding_mismatch")
    snapshot = package_stack._release_snapshot_from_tracked_head(checkout)
    if (snapshot.head_oid, snapshot.tree_oid) != (merge, tree):
        raise ValueError("delivery_source_mismatch")
    lab = Path(receipt["lab_path"])
    observer._private_dir(root / "labs")
    observer._private_dir(lab)
    if lab.parent != root / "labs" or not 0 < receipt["artifact_size"] <= 134_217_728:
        raise ValueError("delivery_lab_mismatch")
    with fsx.ReadOnlyBoundRoot(lab) as bound:
        archive = bound.read("candidate.zip", limit=receipt["artifact_size"])
        if (archive is None or archive.sha256 != receipt["artifact_sha256"]
                or len(archive.content) != receipt["artifact_size"]):
            raise ValueError("delivery_artifact_mismatch")
        bound.check()
        with tempfile.TemporaryDirectory(prefix="getzilla-qualification-readback-") as temp:
            scratch = Path(temp)
            archive_path, source = scratch / "candidate.zip", scratch / "source"
            archive_path.write_bytes(archive.content)
            source.mkdir(mode=0o700)
            # Reuse the exact Git snapshot/archive validator; extraction occurs
            # only in fresh scratch, not the original delivery lab.
            delivery._extract_verified(archive_path, source, snapshot)
            selection = install_into.PayloadSelection((), engine_archive=True)
            entries = install_into.with_fresh_sync_record(
                install_into.build_payload(source, selection=selection), selection)
            plan = {"entries": [entry.manifest() for entry in entries]}
            count = delivery.verify_target(lab / "app", plan,
                                            empty_directories=install_into.EMPTY_DIRECTORIES)
        current = bound.read("candidate.zip", limit=receipt["artifact_size"])
        if current is None or current.sha256 != archive.sha256:
            raise ValueError("delivery_artifact_changed")
        bound.check()
    if (count != receipt["target_files"] or observer._read(root / "selected.json") != selected
            or observer._read(root / "started.json") != started
            or observer._read(root / "result.json") != receipt):
        raise ValueError("delivery_changed_during_readback")
    return {"scope": receipt["scope"], "source_commit": merge, "source_tree": tree,
            "artifact_sha256": hashlib.sha256(archive.content).hexdigest(),
            "artifact_size": receipt["artifact_size"], "target_files": count}


def fixture_report(stages, *, expected_stages=tuple(FIXTURE_STAGES), delivery_root=None):
    names = [stage["stage"] for stage in stages]
    complete = bool(expected_stages) and len(names) == len(set(names)) and set(names) == set(expected_stages)
    passed = complete and all(stage["status"] == "pass" for stage in stages)
    live = {"status": "not_run", "reason": "actual_delivery_not_observed"}
    if delivery_root is not None:
        try:
            observed = read_local_delivery(delivery_root)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, ImportError, subprocess.SubprocessError):
            live = {"status": "refused", "reason": "local_delivery_readback_unverified"}
        else:
            live = {"status": "partial_observation", "reason": "only_local_delivery_verified",
                    "delivery": observed, "operator_interventions": None,
                    "factory_qualification": "not_run"}
    return {
        "schema_version": 1, "mode": "fixture_only" if delivery_root is None else "local_readback",
        "qualified": False, "fixture_status": "pass" if passed else "fail", "stages": stages,
        "live": live,
    }


def exit_code(report, *, fixture_only):
    if report["fixture_status"] != "pass" or report["live"]["status"] == "refused":
        return 1
    return 0 if fixture_only else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-only", action="store_true",
                        help="Return success for complete fixture evidence only; never full L5.")
    parser.add_argument("--local-delivery-root", type=Path,
                        help="Re-read a private local delivery observer receipt and installed app; partial evidence only.")
    args = parser.parse_args(argv)
    sys.path[:0] = [str(ROOT), str(ROOT / ".getzilla"), str(ROOT / "factory" / "src")]
    stages = []
    for name, selectors in FIXTURE_STAGES.items():
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromNames(selectors)
        stages.append(measure_fixture_stage(name, suite, len(selectors)))
    report = fixture_report(stages, delivery_root=args.local_delivery_root)
    print(json.dumps(report, sort_keys=True))
    return exit_code(report, fixture_only=args.fixture_only)


if __name__ == "__main__":
    raise SystemExit(main())
