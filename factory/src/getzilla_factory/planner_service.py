"""Factory planner service: polls GitHub issues with 'factory' label and builds DAGs."""

from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from .planner import PlanNode, PlannerError, build_dag


@dataclass(frozen=True)
class FactoryIssue:
    """GitHub issue from Dimkox/Getzilla with 'factory' label."""
    number: int
    title: str
    body: str
    labels: tuple[str, ...]


@dataclass(frozen=True)
class PlannerResult:
    """Result of processing a factory issue."""
    issue_number: int
    nodes: tuple[PlanNode, ...]
    published: bool
    error: str | None = None


class PlannerServiceError(RuntimeError):
    pass


def _fetch_factory_issues(github_token: str) -> list[FactoryIssue]:
    """Fetch open issues with 'factory' label from Dimkox/Getzilla."""
    cmd = [
        "gh", "api", "/repos/Dimkox/Getzilla/issues",
        "-H", f"Authorization: Bearer {github_token}",
        "-H", "Accept: application/vnd.github+json",
        "-f", "state=open",
        "-f", "labels=factory",
        "--paginate",
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as exc:
        raise PlannerServiceError(f"gh api failed: {exc.stderr}") from exc

    issues_data = json.loads(result.stdout)
    return [
        FactoryIssue(
            number=issue["number"],
            title=issue["title"],
            body=issue["body"] or "",
            labels=tuple(label["name"] for label in issue["labels"]),
        )
        for issue in issues_data
    ]


def _issue_to_dict(issue: FactoryIssue) -> dict[str, Any]:
    """Convert FactoryIssue to dict for build_dag."""
    return {
        "number": issue.number,
        "title": issue.title,
        "labels": [{"name": label} for label in issue.labels],
        "body": issue.body,
    }


def _publish_dag_via_intake(nodes: list[PlanNode], issue_number: int, github_token: str) -> bool:
    """Publish DAG nodes via standard intake from claw-worker route with M0 exception.

    Uses the M0 exception 'claw-lab-dev' (D-dev-M0) as specified.
    """
    # The intake publication is done via the factory CLI intake command.
    # We construct a minimal TaskIntakeV1 for each node and submit via CLI.
    for node in nodes:
        intake_data = {
            "contract_version": 1,
            "request_id": f"factory-planner-{issue_number}-{node.node_key}",
            "repository_id": "Dimkox/Getzilla",
            "source_type": "github_issue_projection",
            "source_id": str(issue_number),
            "source_digest": "pending",
            "route_id": "claw-worker",
            "change_id": node.node_key,
            "exact_base_sha": "HEAD",
            "spec_digest": "pending",
            "architecture": {
                "contract_version": 1,
                "architecture_digest": "pending",
                "exact_base_sha": "HEAD",
                "exact_head_sha": "HEAD",
            },
            "governance": {
                "contract_version": 1,
                "architecture_digest": "pending",
                "exact_base_sha": "HEAD",
                "exact_head_sha": "HEAD",
            },
            "policy_digest": "pending",
            "m0_authority": {
                "contract_version": 1,
                "issuer": "Dimkox",
                "exact_head_sha": "HEAD",
                "check_name": "claw-lab-dev@D-dev-M0",
            },
            "acceptance_ids": list(node.acceptance_ids),
            "limits": {
                "max_tokens": 50000,
                "max_wall_seconds": 180,
                "max_cost_usd": 0.0,
            },
            "intent_digest": "pending",
        }

        # Write intake to temp file and call CLI
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(intake_data, f)
            temp_path = f.name

        try:
            env = os.environ.copy()
            env["GH_TOKEN"] = github_token
            # Call factory CLI intake command
            cmd = ["getzilla-factory", "intake", temp_path]
            result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
            if result.returncode != 0:
                raise PlannerServiceError(f"intake failed for {node.node_key}: {result.stderr}")
        finally:
            os.unlink(temp_path)

    return True


def _comment_on_issue(issue_number: int, body: str, github_token: str) -> None:
    """Post a comment on a GitHub issue."""
    cmd = [
        "gh", "api", f"/repos/Dimkox/Getzilla/issues/{issue_number}/comments",
        "-H", f"Authorization: Bearer {github_token}",
        "-H", "Accept: application/vnd.github+json",
        "-f", f"body={body}",
    ]
    subprocess.run(cmd, capture_output=True, text=True, check=True)


def _add_label(issue_number: int, label: str, github_token: str) -> None:
    """Add a label to a GitHub issue."""
    cmd = [
        "gh", "api", f"/repos/Dimkox/Getzilla/issues/{issue_number}/labels",
        "-H", f"Authorization: Bearer {github_token}",
        "-H", "Accept: application/vnd.github+json",
        "-f", f"labels[]={label}",
    ]
    subprocess.run(cmd, capture_output=True, text=True, check=True)


def _close_issue(issue_number: int, github_token: str) -> None:
    """Close a GitHub issue."""
    cmd = [
        "gh", "api", f"/repos/Dimkox/Getzilla/issues/{issue_number}",
        "-H", f"Authorization: Bearer {github_token}",
        "-H", "Accept: application/vnd.github+json",
        "-X", "PATCH",
        "-f", "state=closed",
    ]
    subprocess.run(cmd, capture_output=True, text=True, check=True)


def run_planner_cycle(github_token: str, *, dry_run: bool = False) -> list[PlannerResult]:
    """Run one planner cycle: fetch issues, build DAGs, publish, manage lifecycle.

    Args:
        github_token: GitHub API token with repo access
        dry_run: If True, don't publish or modify issues

    Returns:
        List of PlannerResult for each processed issue.
    """
    issues = _fetch_factory_issues(github_token)
    results = []

    for issue in issues:
        try:
            issue_dict = _issue_to_dict(issue)
            nodes = build_dag(issue_dict)

            if dry_run:
                results.append(PlannerResult(
                    issue_number=issue.number,
                    nodes=tuple(nodes),
                    published=False,
                ))
                continue

            # Publish via standard intake (claw-worker route with M0 exception)
            _publish_dag_via_intake(nodes, issue.number, github_token)

            # On success: close issue
            _close_issue(issue.number, github_token)

            results.append(PlannerResult(
                issue_number=issue.number,
                nodes=tuple(nodes),
                published=True,
            ))

        except PlannerError as exc:
            error_msg = f"Planner error: {exc}"
            if not dry_run:
                _comment_on_issue(issue.number, f"⚠️ Planner failed: {error_msg}", github_token)
                _add_label(issue.number, "needs_human", github_token)
            results.append(PlannerResult(
                issue_number=issue.number,
                nodes=(),
                published=False,
                error=error_msg,
            ))
        except PlannerServiceError as exc:
            error_msg = f"Service error: {exc}"
            if not dry_run:
                _comment_on_issue(issue.number, f"⚠️ Service error: {error_msg}", github_token)
                _add_label(issue.number, "needs_human", github_token)
            results.append(PlannerResult(
                issue_number=issue.number,
                nodes=(),
                published=False,
                error=error_msg,
            ))

    return results


def main() -> int:
    """CLI entry point for getzilla-factory-planner."""
    import argparse
    parser = argparse.ArgumentParser(prog="getzilla-factory-planner")
    parser.add_argument("--dry-run", action="store_true", help="Don't publish or modify issues")
    parser.add_argument("--once", action="store_true", help="Run one cycle and exit")
    parser.add_argument("--interval", type=int, default=300, help="Polling interval in seconds")
    args = parser.parse_args()

    github_token = os.environ.get("GH_TOKEN")
    if not github_token:
        print("GH_TOKEN environment variable required")
        return 1

    if args.once:
        results = run_planner_cycle(github_token, dry_run=args.dry_run)
        for r in results:
            status = "published" if r.published else ("dry-run" if args.dry_run else "failed")
            print(f"Issue #{r.issue_number}: {status}, nodes={len(r.nodes)}, error={r.error or 'none'}")
        return 0

    # Continuous polling mode
    print(f"Starting factory planner (interval={args.interval}s)...")
    while True:
        try:
            results = run_planner_cycle(github_token, dry_run=args.dry_run)
            for r in results:
                status = "published" if r.published else ("dry-run" if args.dry_run else "failed")
                print(f"[{time.strftime('%H:%M:%S')}] Issue #{r.issue_number}: {status}, nodes={len(r.nodes)}")
        except Exception as exc:
            print(f"Cycle error: {exc}")
        time.sleep(args.interval)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())