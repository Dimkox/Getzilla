"""Reconcile and hand an exact authorized repair proposal into existing Factory intake."""

from datetime import datetime, timezone

from .contracts import TaskIntakeV1
from .execution_contracts import ExecutionContractError, RunManifestV1, TaskPacketV1, WorkspaceResultV1
from .semantic_repair import RepairChildProposalV1, RepairChildTaskBindingV1
from .service import REPAIR_CHILD_BROKER_ACTOR_ID, REPAIR_CHILD_BROKER_ACTOR_KIND, AuthorizationError


class FactoryRepairChildBroker:
    """The prepare port must supply freshly authorized intake material, never mint M0 authority."""

    def __init__(self, service, *, actor, prepare, clock=lambda: datetime.now(timezone.utc)):
        if (actor.actor_id != REPAIR_CHILD_BROKER_ACTOR_ID or actor.kind != REPAIR_CHILD_BROKER_ACTOR_KIND
                or "task:submit" not in actor.scopes):
            raise AuthorizationError("repair child broker identity is invalid")
        self.service, self.actor, self.prepare, self.clock = service, actor, prepare, clock

    def propose_repair_child(self, proposal, *, idempotency_key):
        if (not isinstance(proposal, RepairChildProposalV1)
                or proposal != RepairChildProposalV1.from_dict(proposal.to_dict())
                or idempotency_key != proposal.digest):
            raise ExecutionContractError("repair_child_proposal_mismatch")
        service = self.service
        parent = service.store.get_task(proposal.parent_task_id)
        repository = parent.repository_id
        service._require(self.actor, "task:submit", repository)

        def observed():
            return service.store.repair_child_binding(proposal, repository_id=repository)

        prior = observed()
        if prior is not None:
            return prior
        now = self.clock()
        if not isinstance(now, datetime) or now.utcoffset() is None or now >= proposal.deadline_at:
            raise ExecutionContractError("repair_child_deadline")
        if service.semantic_store is None:
            raise ExecutionContractError("repair_child_material_unavailable")
        material = service.semantic_store.execution_material(
            proposal.parent_task_id, proposal.parent_workspace_result_digest)
        packet, manifest, result = material["packet"], material["manifest"], material["result"]
        if (not isinstance(packet, TaskPacketV1) or not isinstance(manifest, RunManifestV1)
                or not isinstance(result, WorkspaceResultV1) or packet.repository_id != repository
                or packet.task_id != proposal.parent_task_id or packet.run_id != proposal.parent_run_id
                or packet.fence != proposal.parent_fence or packet.owner != proposal.writer_id
                or packet.packet_digest != proposal.parent_task_packet_digest
                or manifest.manifest_digest != proposal.parent_run_manifest_digest
                or result.workspace_result_digest != proposal.parent_workspace_result_digest
                or result.exact_head_sha != proposal.parent_exact_head_sha or result.terminal_stage != "completed"):
            raise ExecutionContractError("repair_child_material_mismatch")
        intake = TaskIntakeV1.from_dict(self.prepare(proposal, packet, now), now=now)
        authority, limits = packet.authority, intake.limits
        if (intake.request_id != proposal.digest or intake.source_type != "api"
                or intake.source_id != proposal.digest or intake.source_digest != proposal.digest
                or intake.repository_id != repository or intake.route_id != authority.route_id
                or intake.change_id != authority.change_id or intake.spec_digest != authority.spec_digest
                or intake.acceptance_ids != packet.acceptance_ids
                or intake.exact_base_sha != proposal.exact_base_sha
                or intake.governance.exact_head_sha != proposal.parent_exact_head_sha
                or intake.architecture.architecture_digest != authority.architecture_digest
                or intake.governance.governance_digest != authority.governance_digest
                or intake.policy_digest != authority.policy_digest):
            raise ExecutionContractError("repair_child_intake_mismatch")
        caps = {
            "max_cost_usd_micros": proposal.max_cost_usd_micros,
            "max_token_units": proposal.max_token_units,
            "max_output_bytes": proposal.max_output_bytes,
            "max_events": proposal.max_events,
            "infrastructure_retries": proposal.infrastructure_retries_remaining,
            "semantic_repairs": proposal.budget_remaining_units,
            "wall_seconds": int((proposal.deadline_at - now).total_seconds()) - 1,
        }
        if any(getattr(limits, key) > min(cap, getattr(packet.limits, key)) for key, cap in caps.items()):
            raise ExecutionContractError("repair_child_budget_expanded")
        admitted = service.intake(intake, actor=self.actor, now=now).task
        binding = RepairChildTaskBindingV1.from_dict({
            "schema_version": 1, "child_proposal_digest": proposal.digest,
            "child_task_id": admitted.task_id, "child_intent_digest": intake.intent_digest,
        })
        if (admitted.intent_digest != intake.intent_digest or admitted.repository_id != repository
                or admitted.deadline_at > proposal.deadline_at or observed() != binding):
            raise ExecutionContractError("repair_child_intake_not_observed")
        return binding
