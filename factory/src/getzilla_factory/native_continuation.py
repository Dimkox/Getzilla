"""After a real merged effect, consume fresh independent handoffs and T10's existing transaction."""
from datetime import datetime, timedelta, timezone

from .contracts import ContractError, HEX64, M0AuthorityV1, canonical_digest
from .github_delivery import DeliveryError
from .github_delivery_merge import GhMergeObserver, MergeExpectation, MergedEffectObservation
from .workflow import (
    NativeWorkflowBoundary, WorkflowRejected, predecessor_workflow_inputs, verify_historical_merge_identity,
)
from .models import Actor


class NativeContinuation:
    def __init__(self,service,actor,transport,source,root_id,owner,external_grant,*,recheck_grant):
        self.service,self.actor,self.transport,self.source=service,actor,transport,source
        self.root_id,self.owner,self.external_grant=root_id,owner,external_grant
        self.recheck_grant=recheck_grant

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

    def _precondition(self,boundary,cursor,expectation,effect,observer,merge_authority):
        """Only the admitted first node may move the native checkout."""
        try:
            snapshot,nodes=boundary._snapshot(cursor)
        except WorkflowRejected:
            # Crash after the exact FF: the store owns revalidation of the
            # original publication and successor, and no new FF is allowed.
            if self.transport._git('rev-parse','--verify','HEAD')!=expectation.merge_sha.encode('ascii'):
                raise DeliveryError('continuation_first_node_required') from None
            return None
        integration=snapshot['context'].get('observed_integration')
        if integration is not None:
            if integration.get('operation_key')!=expectation.operation_key:
                return 'continuation_terminal_required',None
            remaining=[v for v in snapshot['bindings'].values() if v!=expectation.subject.task_id]
            if (integration.get('current_head_sha')!=expectation.merge_sha or len(remaining)!=1
                    or snapshot.get('permission')!='allow' or expectation.subject.task_id not in snapshot['bindings'].values()):
                raise DeliveryError('continuation_first_node_required')
            if (observer.observe_merged(expectation,authority=merge_authority)!=effect
                    or merge_authority(expectation) is not True):
                raise DeliveryError('continuation_merge_observation_changed')
            return 'continuation_observed',remaining[0]
        if (len(nodes)!=2 or snapshot.get('permission')!='allow'
                or snapshot['context']['head_sha']!=expectation.subject.base_sha):
            raise DeliveryError('continuation_first_node_required')
        first=[key for key,node in nodes.items() if not node['depends_on']]
        if len(first)!=1 or snapshot['bindings'].get(first[0])!=expectation.subject.task_id:
            raise DeliveryError('continuation_first_node_required')
        other=next(key for key in nodes if key!=first[0])
        if nodes[other]['depends_on']!=[first[0]]:
            raise DeliveryError('continuation_first_node_required')
        subject=expectation.subject
        proof=snapshot.get('accepted',{}).get(first[0],{}).get('evidence',{})
        if ((proof.get('run_id'),proof.get('fence'),proof.get('result_digest'),proof.get('verdict_digest'))
                !=(subject.run_id,subject.fence,subject.workspace_result_digest,subject.verdict_digest)
                or not verify_historical_merge_identity(cursor,subject)):
            raise DeliveryError('continuation_first_run_evidence_unavailable')
        cursor.execute('''SELECT 1 FROM factory.tasks t JOIN factory.runs r ON r.task_id=t.task_id
            WHERE t.task_id=%s AND t.repository_id=%s AND t.state='ready_for_human' AND t.current_run_id IS NULL
              AND r.run_id=%s AND r.fence=%s AND r.state='completed' AND r.released_at IS NOT NULL
            FOR SHARE OF t,r''',(subject.task_id,subject.repository_id,subject.run_id,subject.fence))
        if cursor.fetchone() is None:
            raise DeliveryError('continuation_first_run_not_finalized')
        cursor.execute('''SELECT 1 FROM factory.tasks t WHERE t.task_id=%s AND t.repository_id=%s
            AND t.state='queued' AND t.current_run_id IS NULL AND t.deadline_at>clock_timestamp()
            AND t.cost_reserved_micros=0 AND t.cost_observed_micros=0 AND t.tokens_reserved=0
            AND t.tokens_observed=0 AND NOT t.accounting_blocked
            AND NOT EXISTS (SELECT 1 FROM factory.runs r WHERE r.task_id=t.task_id)
            FOR SHARE OF t''',(snapshot['bindings'][other],expectation.subject.repository_id))
        if cursor.fetchone() is None:
            raise DeliveryError('continuation_successor_already_spent')
        return None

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
            prior=self._precondition(boundary,cursor,expectation,effect,observer,merge_authority)
            if prior is not None:
                return prior
            # The checkout may already have advanced when resuming after a crash.
            # The admitted predecessor still owns the policy for its successor.
            current=boundary._native_inputs()
            base=expectation.subject.base_sha
            if current['head'] not in (base,expectation.merge_sha):
                raise DeliveryError('continuation_root_mismatch')
            previous=predecessor_workflow_inputs(current,base)
            admitted=boundary.admitted_root(cursor,previous,actor=self.actor,live=False,verify=False)
            if (admitted.repository_id!=boundary.repository_id or admitted.intent_digest!=root.intent_digest
                    or admitted.exact_base_sha!=base or admitted.governance.exact_head_sha!=base):
                raise DeliveryError('continuation_root_mismatch')
        try:
            fresh=self.source.handoffs(expectation.merge_sha)
        except (OSError,ValueError,RuntimeError):
            return 'continuation_waiting_handoffs',None
        if (type(fresh) is not dict or set(fresh)!={'architecture','governance'}
                or fresh['architecture']['exact_head_sha']!=expectation.merge_sha
                or fresh['governance']['exact_head_sha']!=expectation.merge_sha
                or fresh['governance'].get('governance_digest')!=admitted.governance.governance_digest):
            raise DeliveryError('continuation_handoff_invalid')
        now=datetime.now(timezone.utc)
        observed=self._m0(boundary.repository_id,expectation.merge_sha,admitted.policy_digest,now)
        if observed is None:
            return 'continuation_waiting_m0',None
        handoffs={**fresh,'m0_authority':observed}
        digest=canonical_digest(handoffs)
        key=canonical_digest({'contract':'factory.native.continuation/v1','operation':expectation.operation_key,
                              'root':self.root_id,'handoffs':digest})
        def live_authority(value,proof):
            return (value==expectation and proof==digest
                    and merge_authority(expectation) is True
                    and self.recheck_grant(expectation.subject,key) is True)

        if self.external_grant(expectation.subject,key) is not True:
            raise DeliveryError('continuation_authority_refused')
        with boundary.locked(), self.service.store._transaction() as cursor:
            if boundary.native_port.owner()!=self.owner:
                raise DeliveryError('continuation_owner_mismatch')
            prior=self._precondition(boundary,cursor,expectation,effect,observer,merge_authority)
            if prior is not None:
                return prior
            if not live_authority(expectation,digest):
                raise DeliveryError('continuation_authority_refused')
            # The observer independently verifies the current provider tip and
            # exact local two-parent commit/tree. Do this under the native lock
            # before touching the checkout, not just at the later SQL cut.
            if observer.observe_merged(expectation,authority=merge_authority)!=effect:
                raise DeliveryError('continuation_merge_observation_changed')
            if not live_authority(expectation,digest):
                raise DeliveryError('continuation_authority_refused')
            try:
                self.service.store._preflight_workflow_after_integration(cursor,self.root_id,expectation,
                    expected_intent_digest=root.intent_digest,observation=effect,handoffs=handoffs,
                    actor=self.actor,now=datetime.now(timezone.utc))
                if not live_authority(expectation,digest):
                    raise DeliveryError('continuation_authority_refused')
                # The preflight can wait for locks. Recheck the same observation
                # immediately before the checkout, without changing its digest.
                M0AuthorityV1.from_dict(observed,datetime.now(timezone.utc))
            except ContractError as exc:
                if exc.code!='stale_m0':
                    raise
                return 'continuation_waiting_m0',None
            self.transport.advance_workflow_root(expectation.subject,expectation.merge_sha)
        # Author the new-head grant outside the native transition lock. The
        # store callback only rechecks it in-process (the authoring CLI needs
        # this same lock in its own process).
        if self.external_grant(expectation.subject,key) is not True:
            raise DeliveryError('continuation_authority_refused')
        # Store owns independent repeated merge observation, native lock,
        # original intent and successor-spent checks, M0 validation and CAS.
        try:
            response=self.service.store.refresh_workflow_after_integration(self.root_id,expectation,
                expected_intent_digest=root.intent_digest,observer=observer,
                authority=live_authority,handoffs=handoffs,actor=self.actor,now=datetime.now(timezone.utc))
        except ContractError as exc:
            if exc.code!='stale_m0':
                raise
            # The next attempt revalidates the existing checkout at the merge.
            return 'continuation_waiting_m0',None
        if response['operation_key']!=expectation.operation_key or response['root_task_id']!=self.root_id:
            raise DeliveryError('continuation_response_invalid')
        remaining=[v for v in response['nodes'].values() if v!=expectation.subject.task_id]
        if len(remaining)!=1:
            raise DeliveryError('continuation_response_invalid')
        return 'continuation_observed',remaining[0]
