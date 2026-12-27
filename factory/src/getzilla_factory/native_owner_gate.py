"""Translate standing, root-custodied delegation into exact ordinary owner confirmation.

Only the existing protected automerge service can execute the merge. A current
independent review, current mandatory CI and resolved threads are prerequisites.
"""
from dataclasses import asdict
from datetime import datetime
import re

from .contracts import canonical_digest
from .github_delivery import DeliveryError, DeliverySubject
from .native_review_request import dispatch_comment


class NativeOwnerGate:
    def __init__(self,store,actor,transport,owner,policy_id,reviewer=None):
        self.store,self.actor,self.transport,self.owner,self.policy_id=store,actor,transport,owner,policy_id
        self.reviewer=reviewer

    def advance(self,subject,number,*,authorize,authorize_review=None):
        if (not isinstance(subject,DeliverySubject) or subject.repository_id not in self.actor.repositories
                or self.actor.kind!='operator' or 'semantic:read' not in self.actor.scopes):
            raise DeliveryError('native_owner_gate_subject_invalid')
        subject.ready_request(number)
        if self.reviewer is not None:
            if authorize_review is None:
                raise DeliveryError('native_codex_receipt_authority_required')
            review=self.transport.app_review(subject,number,self.reviewer)
            if review is None:
                return 'awaiting_independent_review'
            if (type(review) is not dict or set(review)!={'app_created','formal_exists'}
                    or type(review['formal_exists']) is not bool):
                raise DeliveryError('native_codex_receipt_proof_invalid')
            if not review['formal_exists']:
                app_created=datetime.fromisoformat(review['app_created'])
                if app_created.tzinfo is None or app_created.utcoffset() is None:
                    raise DeliveryError('native_codex_receipt_proof_invalid')
                receipt={'contract':'factory.jira.native-codex-receipt/v1','subject':asdict(subject),
                         'proposal_number':number,'app_created':review['app_created'],'reviewer':self.reviewer}
                text=f'Ревью Codex, #{number} на {subject.head_sha} — одобрено.\nНезависимый GitHub Codex App 1144995 (bot 199175422), completed/no findings на точный SHA, {review["app_created"]}. Это запись фактического результата App, не самостоятельное ревью исполнителя.'
                def review_authority(key):
                    return self.transport.app_review(subject,number,self.reviewer)==review and authorize_review(subject,key) is True
                status=dispatch_comment(self.store,self.actor,self.transport.for_review_receipt(),self.reviewer,
                    receipt,text,authority=review_authority,prefix='factory.jira.codex')
                if status!='review_requested':
                    return 'codex_receipt_unknown' if status=='review_request_unknown' else 'codex_receipt_conflict'
        proof=self.transport.inspect(subject,number,self.owner)
        if proof is None:
            return 'awaiting_owner_gate'
        if (type(proof) is not dict or set(proof)!={'review_digest','review_created','app_created','confirmed'}
                or not isinstance(proof['review_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',proof['review_digest'])
                or type(proof['confirmed']) is not bool):
            raise DeliveryError('native_owner_gate_proof_invalid')
        if proof['confirmed']:
            return 'awaiting_merge'
        after=max(datetime.fromisoformat(proof['review_created']),datetime.fromisoformat(proof['app_created']))
        if after.tzinfo is None or after.utcoffset() is None:
            raise DeliveryError('native_owner_gate_proof_invalid')
        root={'contract':'factory.jira.owner-confirmation/v1','subject':asdict(subject),'proposal_number':number,
              'review_digest':proof['review_digest'],'review_created':proof['review_created'],
              'app_created':proof['app_created'],'owner':self.owner,'policy_id':self.policy_id}
        bound_key=canonical_digest(root)
        provenance=f'Делегированное подтверждение owner-policy {self.policy_id}; PR #{number}, SHA {subject.head_sha}, review {proof["review_digest"]}, operation {bound_key}. Действие по политике владельца, не личное сообщение владельца.'
        confirmation=f'Подтверждаю слияние PR #{number} на {subject.head_sha}.'
        transport=self.transport.for_confirmation(after)
        def current_authority(key):
            return self.transport.inspect(subject,number,self.owner)==proof and authorize(subject,key) is True
        for stage,text in (('provenance',provenance),('confirmation',confirmation)):
            request={**root,'stage':stage,'body':text}
            status=dispatch_comment(self.store,self.actor,transport,self.owner,request,text,
                authority=current_authority,prefix='factory.jira.owner')
            if status!='review_requested':
                return 'owner_confirmation_unknown' if status=='review_request_unknown' else 'owner_confirmation_conflict'
        observed=self.transport.inspect(subject,number,self.owner)
        return 'awaiting_merge' if observed is not None and observed.get('confirmed') is True else 'owner_confirmation_unknown'
