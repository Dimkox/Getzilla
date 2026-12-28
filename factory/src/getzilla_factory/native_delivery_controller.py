"""Trusted native delivery consumer: exact verified result, existing journal and CI gate.

This component does not merge or mint authority. The host supplies role-separated
service, authorized transport and the existing operational grant consumer.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import selectors
import signal
import subprocess
from tempfile import TemporaryFile
from time import monotonic

from .github_delivery import (DeliveryError, DeliveryStepResult, DeliverySubject, GitHubBranchDelivery,
    GitHubDelivery, PublicationSnapshot, VerifiedDeliveryAuthority, _exact_proposal)
from .github_delivery_ci import evaluate_ci


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class BoundedGitHubRunner:
    """Real host process runner; no shell, ambient env, or unbounded output."""
    def run(self, *, argv, cwd, environment, stdin, timeout_seconds, max_output_bytes):
        if (type(argv) is not tuple or not argv or any(not isinstance(x, str) or '\x00' in x for x in argv)
                or not Path(argv[0]).is_absolute() or not isinstance(cwd, Path) or not cwd.is_absolute()
                or not isinstance(stdin, bytes) or len(stdin) > 1_048_576
                or type(max_output_bytes) is not int or not 1 <= max_output_bytes <= 1_048_576
                or type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 30):
            raise DeliveryError('github_runner_configuration')
        output, error = bytearray(), bytearray()
        with TemporaryFile() as input_file:
            input_file.write(stdin)
            input_file.seek(0)
            with subprocess.Popen(argv, cwd=cwd, env=environment, stdin=input_file, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, start_new_session=True) as process:
                try:
                    deadline = monotonic() + timeout_seconds
                    with selectors.DefaultSelector() as selector:
                        selector.register(process.stdout, selectors.EVENT_READ, output)
                        selector.register(process.stderr, selectors.EVENT_READ, error)
                        while selector.get_map():
                            remaining = deadline - monotonic()
                            if remaining <= 0 or not (events := selector.select(remaining)):
                                raise DeliveryError('github_runner_timeout')
                            for key, _ in events:
                                chunk = os.read(key.fd, 65536)
                                if not chunk:
                                    selector.unregister(key.fileobj)
                                else:
                                    if len(output) + len(error) + len(chunk) > max_output_bytes:
                                        raise DeliveryError('github_runner_output_limit')
                                    key.data.extend(chunk)
                    return CommandResult(process.wait(timeout=max(0.01, deadline - monotonic())),
                                         bytes(output), bytes(error))
                except (DeliveryError, OSError, subprocess.TimeoutExpired) as exc:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        # The observed child already exited.
                        process.poll()
                    if isinstance(exc, DeliveryError):
                        raise
                    raise DeliveryError('github_runner_failed') from None


class NativeDeliveryController:
    """Resume the existing branch/draft/ready journal, then observe exact CI."""
    def __init__(self, service, transport, ci_observer, journal, *, actor, external_grant, required_checks, review_requester=None, review_external_grant=None, owner_gate=None, owner_external_grant=None, codex_receipt_grant=None, merge_consumer=None, merge_external_grant=None):
        self.service, self.transport, self.ci, self.journal = service, transport, ci_observer, journal
        self.actor, self.external_grant, self.required = actor, external_grant, required_checks
        self.review_requester=review_requester
        self.review_external_grant=review_external_grant
        self.owner_gate,self.owner_external_grant=owner_gate,owner_external_grant
        self.codex_receipt_grant=codex_receipt_grant
        self.merge_consumer,self.merge_external_grant=merge_consumer,merge_external_grant

    def observe_closed_verified(self,task_id,workspace_result_digest,subject_digest):
        """Resume only an independently observed closed effect; never publish or merge here."""
        if self.merge_consumer is None:
            return None
        material=self.service.get_workspace_result(task_id,workspace_result_digest,actor=self.actor)
        subject=DeliverySubject.from_verified(self.service,material['result'],subject_digest,
            base_ref=self.transport.base_ref,actor=self.actor)
        current=self.transport.observe(subject)
        if (not isinstance(current,PublicationSnapshot) or len(current.proposals)!=1
                or (current.repository_id,current.base_ref,current.head_ref)!=(subject.repository_id,subject.base_ref,subject.head_ref)):
            return None
        proposal=current.proposals[0]
        if (proposal.state!='CLOSED' or (proposal.repository_id,proposal.base_ref,proposal.base_sha,
                proposal.head_ref,proposal.head_sha,proposal.operation_key)!=(subject.repository_id,subject.base_ref,
                subject.base_sha,subject.head_ref,subject.head_sha,subject.operation_key)):
            return None
        return self.merge_consumer.observe(subject,proposal.number)

    def advance_verified(self, task_id, workspace_result_digest, subject_digest):
        material = self.service.get_workspace_result(task_id, workspace_result_digest, actor=self.actor)
        execution = material['result']
        subject = DeliverySubject.from_verified(self.service, execution, subject_digest,
            base_ref=self.transport.base_ref, actor=self.actor)
        if subject.repository_id != self.transport.repository_id:
            raise DeliveryError('delivery_repository_binding')
        authority = VerifiedDeliveryAuthority(self.service, execution, self.actor, self.external_grant)
        delivery = GitHubDelivery(self.journal, self.transport)

        def outcome(state, number=None):
            return DeliveryStepResult(state, subject.operation_key, subject.repository_id,
                subject.base_sha, subject.head_sha, number)

        try:
            current = self.transport.observe(subject)
        except Exception:
            return outcome('unknown')
        if (not isinstance(current, PublicationSnapshot) or type(current.proposals) is not tuple
                or (current.repository_id, current.base_ref, current.head_ref)
                != (subject.repository_id, subject.base_ref, subject.head_ref) or len(current.proposals) > 1):
            return outcome('conflict')
        proposal = current.proposals[0] if current.proposals else None
        if proposal is not None and proposal.state == 'CLOSED':
            # A closed proposal is not itself proof of a merged effect.
            if (proposal.repository_id, proposal.base_ref, proposal.base_sha, proposal.head_ref,
                proposal.head_sha, proposal.operation_key) == (subject.repository_id, subject.base_ref,
                    subject.base_sha, subject.head_ref, subject.head_sha, subject.operation_key):
                if self.merge_consumer is not None:
                    return self.merge_consumer.observe(subject,proposal.number)
                return outcome('merge_observation_required', proposal.number)
            return outcome('conflict')
        if current.base_sha != subject.base_sha:
            return outcome('revalidate')
        if proposal is not None and _exact_proposal(subject, proposal, draft=False):
            # Ready already observed: never re-enter earlier draft-only stages.
            ready_authority = VerifiedDeliveryAuthority(self.service, execution, self.actor,
                self.external_grant, proposal_number=proposal.number)
            ready = delivery.reconcile_ready(subject, proposal.number, authority=ready_authority)
        else:
            branch = GitHubBranchDelivery(self.journal, self.transport).advance(subject, authority=authority)
            if branch.state != 'branch_observed':
                return branch
            draft = delivery.advance(subject, authority=authority)
            if draft.state != 'proposal_observed':
                return draft
            ready_authority = VerifiedDeliveryAuthority(self.service, execution, self.actor,
                self.external_grant, proposal_number=draft.proposal_number)
            ready = delivery.promote(subject, draft.proposal_number, authority=ready_authority)
        if ready.state != 'ready_observed':
            return ready
        if self.review_requester is not None:
            if self.review_external_grant is None:
                raise DeliveryError('review_request_authority_required')
            from .native_review_request import VerifiedNativeReviewAuthority
            review_authority=VerifiedNativeReviewAuthority(self.service,execution,self.actor,
                self.review_external_grant,ready.proposal_number)
            review=self.review_requester.advance(subject,ready.proposal_number,authority=review_authority)
            if review!='review_requested':
                return outcome(review,ready.proposal_number)
        try:
            ci = self.ci.observe_ci(subject, ready.proposal_number, self.required)
            if ci.proposal_number != ready.proposal_number:
                return outcome('conflict', ready.proposal_number)
            state=evaluate_ci(subject,ci,self.required)
            if state=='gate_required' and self.owner_gate is not None:
                if self.owner_external_grant is None:
                    raise DeliveryError('native_owner_gate_authority_required')
                def owner_grant(value,key):
                    current=DeliverySubject.from_verified(self.service,execution,value.subject_digest,
                        base_ref=value.base_ref,actor=self.actor)
                    return current==subject and value==subject and self.owner_external_grant(value,key) is True
                def reviewer_grant(value,key):
                    current=DeliverySubject.from_verified(self.service,execution,value.subject_digest,
                        base_ref=value.base_ref,actor=self.actor)
                    return (self.codex_receipt_grant is not None and current==subject and value==subject
                            and self.codex_receipt_grant(value,key) is True)
                state=self.owner_gate.advance(subject,ready.proposal_number,authorize=owner_grant,
                    authorize_review=reviewer_grant)
            if state=='awaiting_merge' and self.merge_consumer is not None:
                if self.merge_external_grant is None:
                    raise DeliveryError('native_merge_authority_required')
                def merge_grant(value,key):
                    current=DeliverySubject.from_verified(self.service,execution,value.subject_digest,
                        base_ref=value.base_ref,actor=self.actor)
                    return current==subject and value==subject and self.merge_external_grant(value,key) is True
                return self.merge_consumer.advance(subject,ready.proposal_number,authorize=merge_grant)
            return outcome(state,ready.proposal_number)
        except (DeliveryError, OSError, AttributeError, TypeError):
            return outcome('unknown', ready.proposal_number)


def verify_pinned_verdict_readback(service, subject, stored, document, verifier):
    """Reconstruct pinned evidence from the independent adjudicator role, not runtime receipts."""
    from .contracts import HEX64, ContractError, canonical_digest
    from .semantic_contracts import SemanticVerdictV1
    from .semantic_adjudication import adjudicate
    material=service.semantic_adjudicator_store.adjudication_material(document.task_id,subject.digest)
    coverage=material['coverages']
    assignment={'schema_version':1,'subject_digest':subject.digest,'validator':verifier.to_dict()}
    assignment_digest=canonical_digest(assignment)
    if (material['subject']!=subject or material['evidence_set_digest']!=stored['evidence_set_digest']
            or material['assignment_bodies']!={assignment_digest:assignment}
            or len(coverage)!=1 or coverage[0].validator!=verifier
            or subject.risk_level!=document.risk_level or subject.diff_limit!=document.diff_limit):
        raise ContractError('native_holdout_replay_authority_mismatch')
    coverage[0].validate_for(subject)
    entries={entry.requirement.key:entry for entry in coverage[0].entries}
    plan=[]
    evidence=[]
    for binding in document.bindings:
        entry=entries.get(binding.requirement.key)
        if (entry is None or len(entry.evidence_refs)!=1
                or not entry.evidence_refs[0].startswith('native-holdout:')):
            raise ContractError('native_holdout_replay_authority_mismatch')
        digest=entry.evidence_refs[0].removeprefix('native-holdout:')
        if not HEX64.fullmatch(digest):
            raise ContractError('native_holdout_replay_authority_mismatch')
        plan.append({'requirement':binding.requirement.key,'source':binding.source_digest,'probe':binding.probe.digest})
        evidence.append(digest)
    evidence_digest=canonical_digest(evidence)
    review_digest=canonical_digest({'plan':canonical_digest(plan),'evidence':evidence_digest,
                                   'holdout_document_digest':document.document_digest})
    verdict=SemanticVerdictV1.from_dict(stored['verdict'])
    if (subject.holdout_evidence_digest!=evidence_digest or subject.review_evidence_digest!=review_digest
            or adjudicate(subject,material['findings'],coverage)!=verdict):
        raise ContractError('native_holdout_replay_authority_mismatch')


def _pinned_request(result,document,verifier,validator_actor,adjudicator_actor):
    return {'contract': 'factory.native.delivery-verification/v1', 'task_id': result.task_id,
        'workspace_result_digest': result.workspace_result_digest, 'head_sha': result.exact_head_sha,
        'holdout_digest': document.document_digest, 'verifier': verifier.to_dict(),
        'validator': validator_actor.actor_id, 'adjudicator': adjudicator_actor.actor_id}


def _pinned_receipt_readback(service,result,document,verifier,actor,receipt):
    from .semantic_contracts import SemanticVerdictV1
    if (type(receipt) is not dict or set(receipt) != {'subject_digest', 'verdict_digest', 'decision'}):
        raise DeliveryError('native_verification_receipt_invalid')
    stored = service.get_semantic_verdict(result.task_id, receipt['subject_digest'], actor=actor)
    verdict = SemanticVerdictV1.from_dict(stored['verdict'])
    record = service.get_semantic_subject(result.task_id, receipt['subject_digest'], actor=actor)
    verdict.validate_for(record.subject)
    if (record.binding.task_id != result.task_id or record.binding.run_id != result.run_id
            or record.binding.workspace_result_digest != result.workspace_result_digest
            or record.binding.exact_head_sha != result.exact_head_sha
            or record.binding.repository_id != document.repository_id
            or record.binding.exact_base_sha != document.input_head_sha
            or verdict.subject_digest != receipt['subject_digest']
            or verdict.digest != receipt['verdict_digest'] or verdict.digest != stored['verdict_digest']
            or verdict.decision != receipt['decision']):
        raise DeliveryError('native_verification_receipt_invalid')
    verify_pinned_verdict_readback(service,record.subject,stored,document,verifier)
    return verdict



def verify_or_reuse_pinned(service, result, path, digest, scratch, *, verifier, validator_actor,
                           adjudicator_actor, actor):
    """Use the existing immutable command journal; never reuse unbound evidence."""
    from .contracts import canonical_digest
    from .native_holdout_document import read_native_holdout_source, verify_pinned_native_holdout

    qualified = read_native_holdout_source(service, result, path, digest, actor=actor, enabled=True)
    request = _pinned_request(result,qualified.document,verifier,validator_actor,adjudicator_actor)
    key, action = canonical_digest(request), 'native.delivery.verification/v1'
    def readback(receipt):
        return _pinned_receipt_readback(service,result,qualified.document,verifier,actor,receipt)

    with service.store._transaction() as cursor:
        replay, receipt, _ = service.store._command_replay(cursor, key, actor, action, request)
    if replay:
        return readback(receipt)
    verdict = verify_pinned_native_holdout(service, result, path, digest, scratch, verifier=verifier,
        validator_actor=validator_actor, adjudicator_actor=adjudicator_actor, actor=actor, enabled=True)
    receipt = {'subject_digest': verdict.subject_digest, 'verdict_digest': verdict.digest, 'decision': verdict.decision}
    observed = readback(receipt)
    with service.store._transaction() as cursor:
        replay, prior, request_digest = service.store._command_replay(cursor, key, actor, action, request)
        if replay and prior != receipt:
            raise DeliveryError('native_verification_receipt_conflict')
        if not replay:
            service.store._record_command(cursor, key, actor, action, request_digest, key, receipt)
    return observed


def tick_native_candidate(service, controller, holdout_path, holdout_digest, scratch, *, verifier,
                          validator_actor, adjudicator_actor, actor, holdout_version=None):
    """One host tick for an independently pinned task or two-node plan, not a second scheduler."""
    from dataclasses import asdict
    from .models import TaskStatus
    from .native_holdout_document import NativeHoldoutPlan, read_pinned_native_holdout, resolve_native_holdout
    from .contracts import HEX64

    pinned = read_pinned_native_holdout(holdout_path, holdout_digest, enabled=True)
    if holdout_version is not None and (holdout_version != (2 if type(pinned) is NativeHoldoutPlan else 1)):
        raise DeliveryError('native_delivery_holdout_version')
    document,closed_recovery = resolve_native_holdout(service,pinned,actor=actor,allow_closed_recovery=True)
    task = service.get_task(document.task_id, actor=actor)
    if (task.repository_id != document.repository_id
            or (type(pinned) is NativeHoldoutPlan and task.intent_digest != document.intent_digest)):
        raise DeliveryError('native_delivery_task_binding')
    if task.status != TaskStatus.READY_FOR_HUMAN:
        return {'state': 'waiting_result', 'task_id': document.task_id}
    rows = service.list_task_results(document.task_id, actor=actor)
    candidates = [row for row in rows if row.get('terminal_stage') == 'completed'
                  and isinstance(row.get('workspace_result_digest'), str)
                  and HEX64.fullmatch(row['workspace_result_digest'])]
    if len(candidates) != 1:
        return {'state': 'ambiguous_result' if candidates else 'waiting_result', 'task_id': document.task_id}
    result = service.get_workspace_result(document.task_id, candidates[0]['workspace_result_digest'], actor=actor)['result']
    # A prior protected merge may already have advanced the dedicated root
    # before the successor transaction committed. Resume only the exact closed
    # effect from independently stored, pinned semantic evidence. Open proposals
    # still require the current original-source verification below.
    if isinstance(controller,NativeDeliveryController) and controller.merge_consumer is not None:
        from .contracts import canonical_digest
        if task.intent_digest!=document.intent_digest:
            raise DeliveryError('native_delivery_task_binding')
        request=_pinned_request(result,document,verifier,validator_actor,adjudicator_actor)
        with service.store._transaction() as cursor:
            replay,receipt,_=service.store._command_replay(cursor,canonical_digest(request),actor,
                'native.delivery.verification/v1',request)
        if replay:
            pinned=_pinned_receipt_readback(service,result,document,verifier,actor,receipt)
            if pinned.decision=='pass':
                observed=controller.observe_closed_verified(document.task_id,result.workspace_result_digest,pinned.subject_digest)
                if observed is not None:
                    return {'task_id':document.task_id,'workspace_result_digest':result.workspace_result_digest,
                            'subject_digest':pinned.subject_digest,**asdict(observed)}
    if closed_recovery:
        # A stale native snapshot may reconcile a previously proven exact
        # closed merge; it must not start new probes, publish or advance PRs.
        return {'state':'continuation_waiting_reconciliation','task_id':document.task_id}
    verdict = verify_or_reuse_pinned(service, result, holdout_path, holdout_digest, scratch, verifier=verifier,
        validator_actor=validator_actor, adjudicator_actor=adjudicator_actor, actor=actor)
    if verdict.decision != 'pass':
        return {'state': 'repair_required' if verdict.decision == 'repair' else 'verification_refused',
                'task_id': document.task_id, 'subject_digest': verdict.subject_digest}
    delivery = controller.advance_verified(document.task_id, result.workspace_result_digest, verdict.subject_digest)
    return {'task_id': document.task_id, 'workspace_result_digest': result.workspace_result_digest,
            'subject_digest': verdict.subject_digest, **asdict(delivery)}
