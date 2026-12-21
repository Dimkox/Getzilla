#!/usr/bin/env python3
"""Fail-closed aggregation for the existing required linux status."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / ".getzilla"), str(ROOT)]
from getzilla.ci_admission import (BOUNDARY, CELL_CHECKS, _changed_files_secret_scan,
                                   _git, admission_result, load_records, security_envelope)
from scripts.ci_artifact_attempt import select_artifact

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--artifacts", type=Path)
    parser.add_argument("--security-envelope", action="store_true")
    parser.add_argument("--checker", type=Path)
    parser.add_argument("--checker-ref")
    parser.add_argument("--checker-selection")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.security_envelope:
        return 0 if security_envelope(args.root, args.checker, args.checker_ref, args.checker_selection, args.report, args.output) else 1
    try:
        raw_needs = json.loads(os.environ["GETZILLA_NEEDS"])
        needs = {name: value.get("result") for name, value in raw_needs.items()}
        head, tree = _git(args.root, "rev-parse", "HEAD"), _git(args.root, "rev-parse", "HEAD^{tree}")
        if head != os.environ["GETZILLA_EXPECTED_HEAD"] or _git(args.root, "status", "--porcelain"):
            raise ValueError("Aggregator source head is wrong or the worktree is not clean")
        run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
        selected = {
            name: select_artifact(args.artifacts, f"getzilla-live-{name}-evidence", run_id, attempt)
            for name in CELL_CHECKS
        }
        selected["linux-core"] = select_artifact(args.artifacts, "getzilla-linux-core-evidence", run_id, attempt)
        producer_attempts = {name: binding[1] for name, binding in selected.items()}
        records = load_records(args.artifacts, os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"],
                               root=args.root, include_security=False, selected=selected)
        result = admission_result(needs, records, head=head, tree=tree, run_id=os.environ["GITHUB_RUN_ID"],
                                  attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                                  secret_scan_passed=_changed_files_secret_scan(args.root, head),
                                  producer_attempts=producer_attempts)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        result = {"status": "fail", "security-expanded": "informational", "secret-scan": "unavailable", "problems": ["Required CI evidence unavailable: " + type(exc).__name__],
                  "authority": BOUNDARY}
    print(json.dumps(result, indent=2))
    return int(result["status"] == "fail")


if __name__ == "__main__":
    raise SystemExit(main())
