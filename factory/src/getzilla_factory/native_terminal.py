"""One exact terminal integration receipt; no new scheduler or release authority."""
from .contracts import HEX40,HEX64,canonical_digest
from .github_delivery import DeliveryError,DeliverySubject
from .github_delivery_merge import GhMergeObserver,MergeExpectation,MergedEffectObservation
from .workflow import NativeWorkflowBoundary,verify_historical_merge_identity


def verify_terminal_root_actor(cursor,root_id,repository_id,actor):
    cursor.execute('''SELECT t.intake_actor_kind,t.intake_actor_id FROM factory.tasks t
        JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
        WHERE t.task_id=%s AND t.repository_id=%s AND i.source_type='manual'
          AND t.state NOT IN ('cancelled','superseded','dead') FOR SHARE OF t''',(root_id,repository_id))
    if cursor.fetchone()!=(actor.kind,actor.actor_id):
        raise DeliveryError('terminal_merge_root_actor_mismatch')


class NativeTerminal:
    def __init__(self,service,actor,transport,root_id,owner,grant,recheck):
        self.service,self.actor,self.transport=service,actor,transport
        self.root_id,self.owner,self.grant,self.recheck=root_id,owner,grant,recheck
        self.key=canonical_digest({'contract':'factory.native.terminal-merge/v1','root_task_id':root_id})
        self.action='workflow.terminal-merge/v1'
        self.boundary=service.store.workflow_boundary
        if (type(self.boundary) is not NativeWorkflowBoundary or self.boundary.product_root!=root_id
                or self.boundary.root!=transport.repository_root or actor.kind!='operator'
                or self.boundary.repository_id not in actor.repositories):
            raise DeliveryError('terminal_merge_authority_required')

    def _loaded(self,cursor):
        cursor.execute('''SELECT actor_id,trim(request_digest),result FROM factory.command_results
            WHERE idempotency_key=%s AND action=%s''',(self.key,self.action))
        row=cursor.fetchone()
        if row is None:
            return None
        try:
            actor,digest,record=row
            request={k:v for k,v in record.items() if k!='state'}
            if (actor!=self.actor.actor_id or digest!=canonical_digest(request)
                    or set(record)!={'state','root_task_id','previous_operation_key','observation'}
                    or record['state']!='terminal_merge_observed' or record['root_task_id']!=self.root_id
                    or not HEX64.fullmatch(record['previous_operation_key'])):
                raise ValueError()
            self.expectation(record)
        except (ValueError,TypeError,KeyError,AttributeError) as exc:
            raise DeliveryError('terminal_merge_receipt_invalid') from exc
        return record

    @staticmethod
    def expectation(record):
        observed=record['observation']
        expectation=MergeExpectation(DeliverySubject(**observed['subject']),observed['proposal_number'],
                                     observed['merge_sha'],observed['merge_tree'])
        effect=MergedEffectObservation(expectation,observed['observed_base_tip'])
        if effect.to_dict()!=observed or effect.observed_base_tip!=expectation.merge_sha:
            raise DeliveryError('terminal_merge_receipt_invalid')
        return expectation

    def pending(self):
        with self.service.store._transaction() as cursor:
            return self._loaded(cursor)

    def _validate_final(self,cursor,subject):
        if not verify_historical_merge_identity(cursor,subject):
            raise DeliveryError('terminal_merge_evidence_unavailable')
        cursor.execute('''SELECT 1 FROM factory.tasks t JOIN factory.runs r ON r.task_id=t.task_id
            WHERE t.task_id=%s AND t.repository_id=%s AND t.state='ready_for_human' AND t.current_run_id IS NULL
              AND r.run_id=%s AND r.fence=%s AND r.state='completed' AND r.released_at IS NOT NULL
            FOR SHARE OF t,r''',(subject.task_id,subject.repository_id,subject.run_id,subject.fence))
        if cursor.fetchone() is None:
            raise DeliveryError('terminal_merge_not_finalized')

    def capture(self,expectation,effect,observer,authority):
        if (type(expectation) is not MergeExpectation or type(effect) is not MergedEffectObservation
                or effect.expectation!=expectation or effect.observed_base_tip!=expectation.merge_sha
                or type(observer) is not GhMergeObserver or observer.transport is not self.transport
                or authority(expectation) is not True):
            raise DeliveryError('terminal_merge_authority_required')
        subject=expectation.subject
        with self.boundary.locked():
            if self.boundary.native_port.owner()!=self.owner or observer.observe_merged(expectation,authority=authority)!=effect:
                raise DeliveryError('terminal_merge_observation_changed')
            with self.service.store._transaction() as cursor:
                existing=self._loaded(cursor)
                if existing is not None:
                    if self.expectation(existing)!=expectation:
                        raise DeliveryError('terminal_merge_receipt_conflict')
                    verify_terminal_root_actor(cursor,self.root_id,subject.repository_id,self.actor)
                    self._validate_final(cursor,subject)
                    return existing
                snapshot,nodes=self.boundary._snapshot(cursor)
                integration=snapshot['context'].get('observed_integration',{})
                first=integration.get('merged_node')
                others=[key for key,task in snapshot['bindings'].items() if task==subject.task_id]
                if (len(nodes)!=2 or first not in nodes or len(others)!=1 or others[0]==first
                        or nodes[first]['depends_on'] or nodes[others[0]]['depends_on']!=[first]
                        or integration.get('current_head_sha')!=subject.base_sha
                        or snapshot['context']['head_sha']!=subject.base_sha
                        or not HEX64.fullmatch(integration.get('operation_key',''))
                        or not self.boundary._satisfied_dependency(snapshot,first)
                        or not self.boundary._satisfied_dependency(snapshot,others[0])):
                    raise DeliveryError('terminal_merge_evidence_unavailable')
                proof=snapshot['accepted'][others[0]].get('evidence',{})
                if (proof.get('run_id'),proof.get('fence'),proof.get('result_digest'),proof.get('verdict_digest')) != (
                        subject.run_id,subject.fence,subject.workspace_result_digest,subject.verdict_digest):
                    raise DeliveryError('terminal_merge_evidence_unavailable')
                verify_terminal_root_actor(cursor,self.root_id,subject.repository_id,self.actor)
                self._validate_final(cursor,subject)
                proposal_key=canonical_digest({'contract':'github.delivery.observed/v1','operation_key':subject.operation_key})
                cursor.execute("""SELECT result FROM factory.command_results WHERE idempotency_key=%s
                    AND action='github.delivery.observed/v1'""",(proposal_key,))
                proposal=cursor.fetchone()
                expected=dict(number=expectation.proposal_number,repository_id=subject.repository_id,base_ref=subject.base_ref,
                    base_sha=subject.base_sha,head_ref=subject.head_ref,head_sha=subject.head_sha,
                    operation_key=subject.operation_key,state='OPEN',draft=True)
                if not proposal or proposal[0]!=dict(state='proposal_observed',observation=expected):
                    raise DeliveryError('terminal_merge_proposal_unavailable')
                request={'root_task_id':self.root_id,'previous_operation_key':integration['operation_key'],
                         'observation':effect.to_dict()}
                store=self.service.store
                def authorize():
                    if authority(expectation) is not True:
                        raise DeliveryError('terminal_merge_authority_refused')
                replay,prior,digest=store._command_replay(cursor,self.key,self.actor,self.action,request,authorize=authorize)
                receipt={'state':'terminal_merge_observed',**request}
                if replay and prior!=receipt:
                    raise DeliveryError('terminal_merge_receipt_conflict')
                if not replay:
                    store._record_command(cursor,self.key,self.actor,self.action,digest,self.key,receipt)
                return receipt

    def advance_root(self,expectation,effect,observer,authority):
        # Terminal proof is durable before even authoring checkout authority.
        record=self.capture(expectation,effect,observer,authority)
        subject=expectation.subject
        grant_key=canonical_digest({'contract':'factory.native.terminal-root/v1','operation':expectation.operation_key})
        if self.transport._git('rev-parse','--verify','HEAD')==expectation.merge_sha.encode():
            return record
        if self.grant(subject,grant_key) is not True:
            raise DeliveryError('terminal_root_authority_refused')
        with self.boundary.locked():
            if (self.boundary.native_port.owner()!=self.owner or authority(expectation) is not True
                    or self.recheck(subject,grant_key) is not True
                    or observer.observe_merged(expectation,authority=authority)!=effect):
                raise DeliveryError('terminal_root_authority_refused')
            with self.service.store._transaction() as cursor:
                if self._loaded(cursor)!=record or self.recheck(subject,grant_key) is not True:
                    raise DeliveryError('terminal_root_authority_refused')
                verify_terminal_root_actor(cursor,self.root_id,subject.repository_id,self.actor)
                self._validate_final(cursor,subject)
                self.transport.advance_workflow_root(subject,expectation.merge_sha)
        return record
