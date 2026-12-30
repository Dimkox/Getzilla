"""Request the existing independent reviewer once for an exact ready proposal."""
from dataclasses import asdict
import re

from .contracts import canonical_digest
from .github_delivery import DeliveryError, DeliverySubject
from .models import Actor


def review_request(subject, number):
    subject.ready_request(number)
    return {'contract':'factory.jira.review-request/v1','subject':asdict(subject),
            'proposal_number':number}


class VerifiedNativeReviewAuthority:
    def __init__(self,service,result,actor,external_grant,number):
        self.service,self.result,self.actor,self.grant,self.number=service,result,actor,external_grant,number

    def __call__(self,subject,key):
        current=DeliverySubject.from_verified(self.service,self.result,subject.subject_digest,
            base_ref=subject.base_ref,actor=self.actor)
        if current!=subject or key!=canonical_digest(review_request(subject,self.number)):
            raise DeliveryError('review_request_subject_stale')
        return self.grant(subject,key) is True


class NativeReviewRequester:
    def __init__(self,store,actor,transport,author):
        if not isinstance(actor,Actor) or actor.kind!='operator' or 'semantic:read' not in actor.scopes or not isinstance(author,str) or not author:
            raise DeliveryError('review_request_authority_invalid')
        self.store,self.actor,self.transport,self.author=store,actor,transport,author

    def advance(self,subject,number,*,authority):
        if not isinstance(subject,DeliverySubject) or subject.repository_id not in self.actor.repositories:
            raise DeliveryError('review_request_subject_invalid')
        request=review_request(subject,number)
        text=f'Готово к ревью Claude: PR #{number}, SHA: {subject.head_sha}'
        return dispatch_comment(self.store,self.actor,self.transport,self.author,request,text,
            authority=lambda key:authority(subject,key),prefix='factory.jira.review')


def dispatch_comment(store,actor,transport,author,request,text,*,authority,prefix):
    key=canonical_digest(request)
    if authority(key) is not True:
        raise DeliveryError('review_request_authority_refused')
    done_key=canonical_digest({'contract':prefix+'-observed/v1','operation_key':key})

    def observe():
        result=transport.observe(text,author)
        if result is not None and (not isinstance(result,str) or not re.fullmatch(r'[1-9][0-9]{0,20}',result)):
            raise DeliveryError('review_request_observation_invalid')
        return result

    try:
        observation=observe()
    except (DeliveryError,OSError,RuntimeError,ValueError,TypeError,KeyError):
        return 'review_request_unknown'
    with store._transaction() as cursor:
        prepared,_,digest=store._command_replay(cursor,key,actor,prefix+'-prepare/v1',request)
        if not prepared:
            if observation is not None:
                return 'review_request_conflict'
            store._record_command(cursor,key,actor,prefix+'-prepare/v1',digest,key,{'state':'prepared'})
    if observation is None and not prepared:
        try:
            if authority(key) is not True:
                return 'review_request_unknown'
            observation=observe()
            if observation is None:
                transport.request(text)
                observation=observe()
        except (DeliveryError,OSError,RuntimeError,ValueError,TypeError,KeyError):
            return 'review_request_unknown'
    if observation is None:
        return 'review_request_unknown'
    data={'request':request,'comment_id':observation,'author':author}
    with store._transaction() as cursor:
        replay,prior,digest=store._command_replay(cursor,done_key,actor,prefix+'-observed/v1',data)
        result={'state':'review_requested','comment_id':observation}
        if replay:
            if prior!=result:
                raise DeliveryError('review_request_observation_conflict')
        else:
            store._record_command(cursor,done_key,actor,prefix+'-observed/v1',digest,key,result)
    return 'review_requested'
