"""Shared helpers for execution recovery fixtures."""

from getzilla_factory.recovery import ExecutionRecoveryCandidate, ExecutionRecoveryPage


def recovery_candidate_for_run(page: ExecutionRecoveryPage, run_id: str) -> ExecutionRecoveryCandidate:
    return next(candidate for candidate in page.candidates if candidate.run_id == run_id)
