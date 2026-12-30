"""Consume the existing normal merger and independently observe its exact effect."""
from dataclasses import asdict, dataclass

from .contracts import HEX40, canonical_digest
from .github_delivery import DeliveryError, DeliveryStepResult, DeliverySubject
from .github_delivery_merge import GhMergeObserver, MergeExpectation, VerifiedMergeAuthority


@dataclass(frozen=True)
class NativeMergedResult(DeliveryStepResult):
    merge_sha: str | None = None
    merge_tree: str | None = None
    merge_operation_key: str | None = None
    observed_base_tip: str | None = None
    continuation_state: str | None = None
    successor_task_id: str | None = None
    delivery: dict | None = None


class NativeMergeConsumer:
    def __init__(self,service,actor,transport,gate_port,owner,continuation=None,terminal=None):
        self.service,self.actor,self.transport,self.gate_port,self.owner=service,actor,transport,gate_port,owner
        self.continuation,self.terminal=continuation,terminal

    def _result(self,subject,number,state):
        return DeliveryStepResult(state,subject.operation_key,subject.repository_id,subject.base_sha,subject.head_sha,number)

    def advance(self,subject,number,*,authorize):
        subject.ready_request(number)
        proof=self.gate_port.inspect(subject,number,self.owner)
        if proof is None or proof.get('confirmed') is not True:
            return self._result(subject,number,'awaiting_owner_gate')
        request={'contract':'factory.github.native-normal-merge/v1','subject':asdict(subject),
                 'proposal_number':number,'review_digest':proof['review_digest']}
        if authorize(subject,canonical_digest(request)) is not True:
            raise DeliveryError('native_merge_authority_refused')
        # The protected service owns its durable reservation, exact owner
        # confirmation and normal endpoint. A success exit is NOT merge proof.
        self.gate_port.execute(subject,number,self.owner,proof)
        return self.observe(subject,number,waiting=True)

    def resume_terminal(self):
        pending=self.terminal.pending() if self.terminal is not None else None
        if pending is None:
            return None
        return self.observe(pending.subject,pending.proposal_number)

    def observe(self,subject,number,*,waiting=False):
        if not isinstance(subject,DeliverySubject) or subject.repository_id not in self.actor.repositories:
            raise DeliveryError('native_merge_subject_invalid')
        subject.ready_request(number)
        receipt=self.gate_port.receipt(subject,number)
        if receipt is None and self.gate_port.reconcile_closed(subject,number) is True:
            receipt=self.gate_port.receipt(subject,number)
        if receipt is None:
            return self._result(subject,number,'awaiting_merge' if waiting else 'merge_observation_required')
        if (type(receipt) is not dict or set(receipt)!={'merge_sha','merge_tree'}
                or any(not isinstance(value,str) or not HEX40.fullmatch(value) for value in receipt.values())):
            raise DeliveryError('native_merge_receipt_invalid')
        expectation=MergeExpectation(subject,number,receipt['merge_sha'],receipt['merge_tree'])
        authority=VerifiedMergeAuthority(self.service,self.actor,lambda value,key:
            value==expectation and key==expectation.operation_key and self.gate_port.receipt(subject,number)==receipt)
        if authority(expectation) is not True:
            raise DeliveryError('native_merge_receipt_refused')
        self.transport.fetch_merge_object(subject,expectation.merge_sha)
        observer=GhMergeObserver(self.transport)
        effect=observer.observe_merged(expectation,authority=authority)
        pending=self.terminal.pending() if self.terminal is not None else None
        if pending is not None and pending!=expectation:
            raise DeliveryError('terminal_merge_receipt_conflict')
        continuation_state,successor=('continuation_terminal_required',None) if pending else (
            self.continuation.advance(expectation,effect,observer,authority) if self.continuation is not None else (None,None))
        delivery=None
        if continuation_state=='continuation_terminal_required' and self.terminal is not None:
            delivery=self.terminal.advance(expectation,effect,observer,authority)
        return NativeMergedResult('merge_observed',subject.operation_key,subject.repository_id,subject.base_sha,
            subject.head_sha,number,expectation.merge_sha,expectation.merge_tree,expectation.operation_key,effect.observed_base_tip,continuation_state,successor,delivery)
