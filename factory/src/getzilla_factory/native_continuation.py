"""After a real merged effect, consume fresh independent handoffs and T10's existing transaction."""
from datetime import datetime, timedelta, timezone

from .contracts import HEX64, canonical_digest
from .github_delivery import DeliveryError
from .github_delivery_merge import GhMergeObserver, MergeExpectation, MergedEffectObservation
from .workflow import NativeWorkflowBoundary, WorkflowRejected
from .models import Actor


class NativeContinuation:
    def __init__(self,service,actor,transport,source,root_id,owner,external_grant):
        self.service,self.actor,self.transport,self.source=service,actor,transport,source
        self.root_id,self.owner,self.external_grant=root_id,owner,external_grant

    def _m0(self,repository,sha,policy,now):
        if not isinstance(policy,str) or not HEX64.fullmatch(policy):
            raise DeliveryError('continuation_policy_invalid')
        # Only read an existing exact trusted observation; never create or
        # infer one from GitHub Actions, a local test or an owner comment.
        with self.service.store._transaction() as cursor:
            cursor.execute('''SELECT observed_at,check_name,trim(exact_head_sha)
                FROM factory.m0_authority_observations
                WHERE repository_id=%s AND policy_digest=%s AND exact_head_sha=%s
                  AND observed_at BETWEEN %s AND %s AND revoked_at IS NULL
                  AND factory.m0_observation_valid(observed_at,check_name,exact_head_sha,repository_id,policy_digest) IS TRUE
                ORDER BY observed_at DESC LIMIT 1''',(repository,policy,sha,now-timedelta(seconds=300),now))
            row=cursor.fetchone()
        if row is None:
            return None
        return {'observed_at':row[0].astimezone(timezone.utc).isoformat().replace('+00:00','Z'),
                'check_name':row[1],'exact_head_sha':row[2]}

    def advance(self,expectation,effect,observer,merge_authority):
        boundary=self.service.store.workflow_boundary
        if (type(boundary) is not NativeWorkflowBoundary or type(expectation) is not MergeExpectation
                or type(effect) is not MergedEffectObservation or effect.expectation!=expectation
                or type(observer) is not GhMergeObserver or observer.transport is not self.transport
                or boundary.root!=self.transport.repository_root or boundary.product_root!=self.root_id
                or boundary.repository_id!=expectation.subject.repository_id
                or not isinstance(self.actor,Actor) or self.actor.kind!='operator'
                or boundary.repository_id not in self.actor.repositories
                or not {'task:submit','task:read','semantic:read'}<=self.actor.scopes):
            raise DeliveryError('continuation_native_authority_required')
        if effect.observed_base_tip!=expectation.merge_sha:
            return 'continuation_advanced_base',None
        if merge_authority(expectation) is not True:
            raise DeliveryError('continuation_merge_authority_refused')
        root=self.service.get_task(self.root_id,actor=self.actor)
        if root.repository_id!=boundary.repository_id:
            raise DeliveryError('continuation_root_mismatch')
        # A restart may already have the exact protected successor. Verify its
        # actual native context instead of minting another command or M0 cut.
        with boundary.locked(), self.service.store._transaction() as cursor:
            if boundary.native_port.owner()!=self.owner:
                raise DeliveryError('continuation_owner_mismatch')
            try:
                snapshot,_=boundary._snapshot(cursor)
            except WorkflowRejected:
                snapshot=None
            if snapshot is not None:
                observed=snapshot['context'].get('observed_integration')
                if (observed is not None and observed.get('operation_key')==expectation.operation_key
                        and observed.get('current_head_sha')==expectation.merge_sha
                        and snapshot.get('permission')=='allow'):
                    remaining=[v for v in snapshot['bindings'].values() if v!=expectation.subject.task_id]
                    if len(remaining)==1:
                        return 'continuation_observed',remaining[0]
        try:
            fresh=self.source.handoffs(expectation.merge_sha)
        except (OSError,ValueError,RuntimeError):
            return 'continuation_waiting_handoffs',None
        if (type(fresh) is not dict or set(fresh)!={'architecture','governance'}
                or fresh['architecture']['exact_head_sha']!=expectation.merge_sha
                or fresh['governance']['exact_head_sha']!=expectation.merge_sha):
            raise DeliveryError('continuation_handoff_invalid')
        now=datetime.now(timezone.utc)
        observed=self._m0(boundary.repository_id,expectation.merge_sha,fresh['governance']['governance_digest'],now)
        if observed is None:
            return 'continuation_waiting_m0',None
        handoffs={**fresh,'m0_authority':observed}
        digest=canonical_digest(handoffs)
        key=canonical_digest({'contract':'factory.native.continuation/v1','operation':expectation.operation_key,
                              'root':self.root_id,'handoffs':digest})
        if self.external_grant(expectation.subject,key) is not True:
            raise DeliveryError('continuation_authority_refused')
        with boundary.locked():
            if boundary.native_port.owner()!=self.owner:
                raise DeliveryError('continuation_owner_mismatch')
            if merge_authority(expectation) is not True:
                raise DeliveryError('continuation_merge_authority_refused')
            self.transport.advance_workflow_root(expectation.subject,expectation.merge_sha)
        # Store owns independent repeated merge observation, native lock,
        # original intent and successor-spent checks, M0 validation and CAS.
        response=self.service.store.refresh_workflow_after_integration(self.root_id,expectation,
            expected_intent_digest=root.intent_digest,observer=observer,
            authority=lambda value,proof:value==expectation and proof==digest, handoffs=handoffs,actor=self.actor,now=now)
        if response['operation_key']!=expectation.operation_key or response['root_task_id']!=self.root_id:
            raise DeliveryError('continuation_response_invalid')
        remaining=[v for v in response['nodes'].values() if v!=expectation.subject.task_id]
        if len(remaining)!=1:
            raise DeliveryError('continuation_response_invalid')
        return 'continuation_observed',remaining[0]
