"""Prepare the selected product workspace with the native adoption operations."""

from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import re

from .contracts import ContractError
from .product_intake import ProductIntent


@dataclass(frozen=True)
class WorkspaceAdoption:
    plan_source: Callable
    run_adoption: Callable
    resume_adoption: Callable
    adoption_status: Callable
    inspect_existing: Callable


def prepare_product_workspace(
    intent: ProductIntent,
    target: Path,
    *,
    source: Path,
    policy,
    adoption: WorkspaceAdoption,
    home: Path,
    state_root: Path,
    quiesced: bool,
    existing_repository: Path | None = None,
    expected_digest: str | None = None,
    operation_id: str | None = None,
):
    """Plan a new workspace, apply an approved plan, or inspect a selected repository."""
    target = Path(os.path.abspath(target))
    source = Path(os.path.abspath(source))
    if intent.to_dict()["delivery_target"] != target.name:
        raise ContractError("workspace_delivery_target_mismatch")

    if existing_repository is not None:
        if Path(os.path.abspath(existing_repository)) != target or operation_id is not None:
            raise ContractError("workspace_existing_repository_mismatch")
        baseline = adoption.inspect_existing(target, policy)
        if baseline.required_action is not None:
            raise ContractError("workspace_existing_repository_not_ready", baseline.required_action)
        return baseline

    if operation_id is not None:
        if not isinstance(expected_digest, str) or re.fullmatch(r"[a-f0-9]{64}", expected_digest) is None:
            raise ContractError("workspace_plan_mismatch")
        if operation_id != "op-" + expected_digest[:32]:
            raise ContractError("workspace_operation_mismatch")
        state = adoption.adoption_status(operation_id, state_root=state_root)
        if (state["plan_id"], state["source"], state["target"]) != (expected_digest, str(source), str(target)):
            raise ContractError("workspace_operation_mismatch")
        return adoption.resume_adoption(operation_id, quiesced=quiesced, home=home, state_root=state_root)

    plan = adoption.plan_source(source, target, policy)
    if expected_digest is None:
        return plan
    if plan.plan_id != expected_digest:
        raise ContractError("workspace_plan_mismatch")
    return adoption.run_adoption(plan, expected_digest, quiesced=quiesced, home=home, state_root=state_root)
