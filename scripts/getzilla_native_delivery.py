"""Dedicated trusted-host native delivery composition.

This module is a programmatic, disabled-by-default operator operation. It
provides no CLI, API route, credentials, grant authoring, merge or worker hook.
The existing product intake/serve path does not import it.
"""
from pathlib import Path


class NativeDeliveryHost:
    def __init__(self, repository_root):
        self.root = Path(repository_root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("native delivery repository root must be a directory")

    def _checked_native(self, service, enabled):
        from getzilla.workflow_factory_port import NativeWorkflowPort
        from getzilla_factory.github_delivery import DeliveryError
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import PostgresFactoryStore
        from getzilla_factory.workflow import NativeWorkflowBoundary

        if enabled is not True:
            raise DeliveryError('native_delivery_disabled')
        if type(service) is not FactoryService or type(service.store) is not PostgresFactoryStore:
            raise DeliveryError('native_delivery_host_binding')
        boundary = service.store.workflow_boundary
        if (type(boundary) is not NativeWorkflowBoundary or boundary.root != self.root
                or type(boundary.native_port) is not NativeWorkflowPort
                or boundary.native_port.root != self.root or not boundary.product_root):
            raise DeliveryError('native_delivery_host_binding')
        return boundary

    def _checked_host(self, service, transport, stage, enabled, reconcile_only):
        from getzilla_factory.github_delivery import DeliveryError
        from getzilla_factory.github_delivery_transport import GhBranchTransport

        boundary = self._checked_native(service, enabled)
        if (type(reconcile_only) is not bool or stage not in ('branch', 'draft')
                or type(transport) is not GhBranchTransport or transport.repository_root != self.root
                or boundary.repository_id != transport.repository_id):
            raise DeliveryError('native_delivery_host_binding')
        return boundary

    def deliver_verified(self, service, result, subject_digest, actor, transport, stage, *,
                         enabled=False, reconcile_only=True):
        """Explicit trusted-host composition; not a CLI option or default server behavior.

        The trusted caller provisions the pinned transport and existing grants. The
        native package never constructs credentials, grants or merge authority here.
        """
        from getzilla_factory.github_delivery import (
            DeliveryError, DeliverySubject, GitHubBranchDelivery, GitHubDelivery,
            NativeDeliveryGrantReader, PostgresDeliveryJournal, VerifiedDeliveryAuthority,
        )

        boundary = self._checked_host(service, transport, stage, enabled, reconcile_only)
        subject = DeliverySubject.from_verified(service, result, subject_digest,
            base_ref=transport.base_ref, actor=actor)
        if subject.repository_id != boundary.repository_id:
            raise DeliveryError('native_delivery_host_binding')
        journal = PostgresDeliveryJournal(service.store, actor)
        authority = VerifiedDeliveryAuthority(service, result, actor,
            NativeDeliveryGrantReader(service, result, actor))
        delivery = (GitHubBranchDelivery if stage == 'branch' else GitHubDelivery)(journal, transport)
        operation = delivery.reconcile if reconcile_only else delivery.advance
        return operation(subject, authority=authority)

    def deliver_accepted(self, service, task_id, verdict, actor, transport, stage, *,
                         enabled=False, reconcile_only=True):
        """Select the immutable result of an exact, persisted verification verdict.

        The trusted caller is the independently composed verifier/controller,
        which supplies its typed verdict, never execution-result JSON. This
        selector cannot attest who performed the external verification session.
        It re-reads the existing accepted material, then runs the exact grant
        checks of deliver_verified. No job is scheduled or enabled by default.
        """
        boundary = self._checked_host(service, transport, stage, enabled, reconcile_only)
        result, _, _ = self._select_persisted(service, task_id, verdict, actor, boundary, 'pass')
        return self.deliver_verified(service, result, verdict.subject_digest, actor, transport, stage,
                                     enabled=True, reconcile_only=reconcile_only)

    @staticmethod
    def _select_persisted(service, task_id, verdict, actor, boundary, decision):
        from uuid import UUID

        from getzilla_factory.github_delivery import DeliveryError
        from getzilla_factory.models import Actor
        from getzilla_factory.semantic_contracts import SemanticVerdictV1

        try:
            if (type(task_id) is not str or str(UUID(task_id)) != task_id
                    or type(verdict) is not SemanticVerdictV1
                    or SemanticVerdictV1.from_dict(verdict.to_dict()) != verdict
                    or verdict.decision != decision
                    or type(actor) is not Actor or actor.kind != 'operator'
                    or not {'task:read', 'semantic:read'} <= actor.scopes
                    or boundary.repository_id not in actor.repositories):
                raise ValueError('invalid accepted selection')
            record = service.get_semantic_subject(task_id, verdict.subject_digest, actor=actor)
            binding = record.binding
            verdict.validate_for(record.subject)
            current = service.get_semantic_verdict(task_id, verdict.subject_digest, actor=actor)
            if (current['verdict_digest'] != verdict.digest
                    or current['subject_digest'] != verdict.subject_digest
                    or current['verdict'] != verdict.to_dict()
                    or binding.task_id != task_id or binding.repository_id != boundary.repository_id):
                raise ValueError('selected verdict mismatch')
            material = service.get_workspace_result(task_id, binding.workspace_result_digest, actor=actor)
            result, packet = material['result'], material['packet']
            if ((result.task_id, result.run_id, result.workspace_result_digest, result.exact_head_sha,
                    result.task_packet_digest, result.workspace_snapshot_digest, result.run_manifest_digest)
                    != (binding.task_id, binding.run_id, binding.workspace_result_digest, binding.exact_head_sha,
                        binding.task_packet_digest, binding.workspace_snapshot_digest, binding.run_manifest_digest)
                    or (packet.task_id, packet.run_id, packet.fence, packet.owner, packet.repository_id, packet.packet_digest)
                    != (binding.task_id, binding.run_id, binding.fence, binding.owner, binding.repository_id, binding.task_packet_digest)
                    or (packet.authority.exact_base_sha, packet.authority.exact_head_sha)
                    != (binding.exact_base_sha, binding.input_head_sha)):
                raise ValueError('selected result mismatch')
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise DeliveryError('native_delivery_accepted_candidate_unavailable') from exc
        return result, record, current

    def verify_and_deliver(self, service, result, scratch, plan_path, plan_digest, *,
                           coordinator_actor, validator_actor, adjudicator_actor, delivery_actor,
                           transport, stage, enabled=False, reconcile_only=True):
        """One explicit independent verification -> guarded delivery step.

        A repair/needs-human verdict is returned without even observing the
        transport. No repair is scheduled and no grant is issued here. The
        existing root-qualified T07 host supplies the exact typed verdict,
        and deliver_accepted re-reads the immutable result and grant.
        """
        from getzilla_factory.github_delivery import DeliveryError
        from getzilla_factory.models import Actor
        from getzilla_factory.native_verification_host import verify_qualified_native_result

        boundary = self._checked_host(service, transport, stage, enabled, reconcile_only)
        actors = (coordinator_actor, validator_actor, adjudicator_actor, delivery_actor)
        if (any(type(actor) is not Actor for actor in actors)
                or len({actor.actor_id for actor in actors}) != 4
                or delivery_actor.kind != 'operator'
                or delivery_actor.scopes != frozenset({'task:read', 'semantic:read'})
                or delivery_actor.repositories != frozenset({boundary.repository_id})):
            raise DeliveryError('native_delivery_role_binding')
        verdict = verify_qualified_native_result(service, result, self.root, scratch, plan_path, plan_digest,
            actor=coordinator_actor, validator_actor=validator_actor, adjudicator_actor=adjudicator_actor,
            enabled=True)
        if verdict.decision != 'pass':
            return verdict, None
        return verdict, self.deliver_accepted(service, result.task_id, verdict, delivery_actor, transport, stage,
                                              enabled=True, reconcile_only=reconcile_only)


    def repair_accepted(self, service, task_id, verdict, read_actor, repair_actor, *, enabled=False):
        """First repair from the independently persisted T07 verdict; no delivery.

        The trusted host must already compose the reserved repair broker and
        existing semantic:repair operator. The broker reads a fresh exact-head
        M0 observation; missing authority is a refusal, never created here.
        This method does not claim or execute a child as a native workflow node.
        """
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory.github_delivery import DeliveryError
        from getzilla_factory.models import Actor
        from getzilla_factory.repair_child_broker import FactoryRepairChildBroker
        from getzilla_factory.semantic_repair import SemanticRepairRequestV1

        boundary = self._checked_native(service, enabled)
        broker = service.repair_child_broker
        if (type(read_actor) is not Actor or type(repair_actor) is not Actor
                or repair_actor.kind != 'operator' or repair_actor.actor_id == read_actor.actor_id
                or repair_actor.scopes != frozenset({'semantic:repair'})
                or repair_actor.repositories != frozenset({boundary.repository_id})):
            raise DeliveryError('native_repair_role_binding')
        if (type(broker) is not FactoryRepairChildBroker or broker.service is not service
                or broker.prepare != service.store.prepare_repair_child_intake
                or broker.actor.repositories != frozenset({boundary.repository_id})):
            raise DeliveryError('native_repair_broker_unavailable')
        result, record, current = self._select_persisted(service, task_id, verdict, read_actor, boundary, 'repair')
        subject = record.subject
        # The fresh context is an identity of the actual persisted independent
        # evidence, specification and parent binding, not caller/model text.
        context_digest = canonical_digest({
            'contract': 'factory.native.first-repair-context/v1',
            'subject': subject.to_dict(), 'binding': record.binding.to_dict(),
            'validation_inputs': record.validation_inputs.to_dict(), 'verdict': verdict.to_dict(),
            'evidence_set_digest': current['evidence_set_digest'],
        })
        request = SemanticRepairRequestV1.from_dict({
            'schema_version': 1, 'subject_digest': subject.digest, 'verdict_digest': verdict.digest,
            'requested_cycle': 1, 'previous_child_proposal_digest': None,
            'writer_id': subject.original_writer_id, 'context_digest': context_digest,
            'expected_workspace_result_digest': result.workspace_result_digest, 'expected_fence': record.binding.fence,
            'expected_head_sha': subject.exact_head_sha, 'expected_base_sha': subject.exact_base_sha,
            'expected_architecture_digest': subject.architecture_digest, 'expected_authority_digest': subject.authority_digest,
            'expected_diff_digest': subject.diff_digest, 'expected_risk_level': subject.risk_level,
        })
        return service.request_semantic_repair(task_id, request, actor=repair_actor,
            idempotency_key=canonical_digest({'contract': 'factory.native.first-repair/v1',
                                              'task_id': task_id, 'request': request.to_dict()}))
