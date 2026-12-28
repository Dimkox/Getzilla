"""Opt-in host composition for the first native Linux Factory delivery profile.

Only an independently installed root-owned profile and existing role credentials
may authorize this consumer. No writer/model receives the GitHub credentials.
"""
import json
from pathlib import Path
import re
import stat
import sys
import os
from uuid import UUID

from .contracts import HEX64
from .github_intake_context import LINUX_ONLY_BRANCH
from .github_delivery import DeliveryError, PostgresDeliveryJournal, selected_linux_delivery_base
from .github_delivery_ci import CheckRequirement, GhCIObserver
from .github_delivery_transport import GhBranchTransport
from .native_delivery_controller import BoundedGitHubRunner, NativeDeliveryController, tick_native_candidate
from .native_install import _read, _verify_directory
from .native_verification import _strict_json
from .semantic_contracts import ValidatorIdentityV1
from .service import FactoryService
from .settings import FactorySettings
from .store import (PostgresFactoryStore, PostgresSemanticCoordinatorStore,
                    PostgresSemanticValidatorStore, PostgresSemanticAdjudicatorStore)


PROFILE = Path('/etc/getzilla/native-delivery.json')
PACKET_SELECTOR = Path('/etc/systemd/system/getzilla-packet.conf')
_FIELDS = {'version', 'repository', 'base_ref', 'workflow_root', 'product_root', 'holdout_path',
    'holdout_digest', 'scratch', 'operator_id', 'validator', 'adjudicator_id', 'gh_path', 'gh_sha256',
    'git_path', 'git_sha256', 'auth_environment', 'policy_id', 'session_id','review_request_author','owner_account','reviewer_account','review_mode'}
_PATHS = ('workflow_root', 'holdout_path', 'scratch', 'gh_path', 'git_path')


def parse_profile(raw):
    value = _strict_json(raw)
    if (type(value) is not dict or set(value) != _FIELDS or type(value['version']) is not int
            or value['version'] not in (1,2) or not selected_linux_delivery_base(value['repository'],value['base_ref'])):
        raise DeliveryError('native_delivery_profile_invalid')
    for key in _PATHS:
        item = value[key]
        if not isinstance(item,str) or not item or not Path(item).is_absolute() or '..' in Path(item).parts:
            raise DeliveryError('native_delivery_profile_invalid')
    if any(not isinstance(value[k],str) or not HEX64.fullmatch(value[k])
           for k in ('holdout_digest','gh_sha256','git_sha256')):
        raise DeliveryError('native_delivery_profile_invalid')
    if (not isinstance(value['product_root'],str) or str(UUID(value['product_root'])) != value['product_root']
            or any(not isinstance(value[k],str) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}', value[k])
                   for k in ('operator_id','adjudicator_id','policy_id','session_id','review_request_author','owner_account','reviewer_account'))):
        raise DeliveryError('native_delivery_profile_invalid')
    if value['review_mode'] not in ('native_app','jira_queue'):
        raise DeliveryError('native_delivery_profile_invalid')
    env=value['auth_environment']
    if (type(env) is not dict or 'HOME' not in env or set(env)-{'HOME','GH_CONFIG_DIR','XDG_CONFIG_HOME'}
            or any(not isinstance(x,str) or not Path(x).is_absolute() for x in env.values())):
        raise DeliveryError('native_delivery_profile_invalid')
    ValidatorIdentityV1.from_dict(value['validator'])
    return value


def read_profile(path=PROFILE):
    if not isinstance(path,Path) or not path.is_absolute() or path.resolve(strict=True)!=path:
        raise DeliveryError('native_delivery_profile_custody')
    _verify_directory(path.parent)
    raw,info=_read(path,'native_delivery_profile_custody')
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) not in (0o444,0o644) or len(raw)>65_536:
        raise DeliveryError('native_delivery_profile_custody')
    return parse_profile(raw)


def _actor(actors, actor_id, kind, repository, scopes):
    if not isinstance(actors,dict):
        raise DeliveryError('native_delivery_actor_registry_unavailable')
    found={a for a in actors.values() if a.actor_id==actor_id}
    if len(found)!=1:
        raise DeliveryError('native_delivery_actor_invalid')
    actor=found.pop()
    if (actor.kind!=kind or actor.repositories!=frozenset({repository}) or not scopes<=actor.scopes):
        raise DeliveryError('native_delivery_actor_invalid')
    return actor


def _role_session(store, expected):
    with store._connect() as connection,connection.cursor() as cursor:
        cursor.execute('SELECT session_user,current_user')
        session,role=cursor.fetchone()
        if role!=expected or not isinstance(session,str) or not session:
            raise DeliveryError('native_delivery_role_unavailable')
        return session


def _grant(authority_port, root, policy_id, subject, key):
    if key==subject.branch_operation_key:
        resource='mcp__github__native_branch_push'
    elif key==subject.operation_key:
        resource='mcp__github__native_draft_create'
    else:
        # VerifiedDeliveryAuthority has bound the ready key to one exact proposal.
        resource='mcp__github__native_ready'
    return authority_port.grant(root,policy_id,resource,key)


def run_host_tick(profile, settings, *, authority_port, review_transport, owner_gate_transport, release_factory=None):
    from .native_owner_gate import NativeOwnerGate
    from .native_merge_consumer import NativeMergeConsumer
    from .native_continuation import NativeContinuation
    from .native_review_request import NativeReviewRequester
    from .server import load_actors, _runtime_readiness

    repo,root=profile['repository'],Path(profile['workflow_root'])
    if not root.is_dir() or root.resolve(strict=True)!=root:
        raise DeliveryError('native_delivery_root_binding')
    authority_port.bind_session(profile['session_id'])
    store=PostgresFactoryStore(settings.database_url,workflow_root=root,workflow_repository=repo,
                              workflow_product_root=profile['product_root'])
    store.require_claw_lab_database()
    runtime=_runtime_readiness(store)
    coordinator=PostgresSemanticCoordinatorStore(settings.semantic_coordinator_database_url)
    validator=PostgresSemanticValidatorStore(settings.semantic_validator_database_url)
    adjudicator=PostgresSemanticAdjudicatorStore(settings.semantic_adjudicator_database_url)
    sessions={runtime['session_user'],_role_session(coordinator,'factory_semantic_coordinator'),
        _role_session(validator,'factory_semantic_validator'),_role_session(adjudicator,'factory_semantic_adjudicator')}
    if len(sessions)!=4:
        raise DeliveryError('native_delivery_role_conflict')
    actors=load_actors(settings.actors_file)
    identity=ValidatorIdentityV1.from_dict(profile['validator'])
    actor=_actor(actors,profile['operator_id'],'operator',repo,
                 {'task:read','task:submit','semantic:read','semantic:publish','semantic:assign'})
    validator_actor=_actor(actors,identity.validator_id,'validator',repo,{'semantic:validate'})
    adjudicator_actor=_actor(actors,profile['adjudicator_id'],'adjudicator',repo,{'semantic:adjudicate'})
    if len({actor.actor_id,validator_actor.actor_id,adjudicator_actor.actor_id})!=3:
        raise DeliveryError('native_delivery_actor_conflict')
    service=FactoryService(store,semantic_store=coordinator,semantic_validator_store=validator,
                           semantic_adjudicator_store=adjudicator)
    runner=BoundedGitHubRunner()
    common=dict(repository_id=repo,base_ref=profile['base_ref'],gh_path=Path(profile['gh_path']),
                gh_sha256=profile['gh_sha256'],auth_environment=lambda: dict(profile['auth_environment']),runner=runner)
    transport=GhBranchTransport(repository_root=root,git_path=Path(profile['git_path']),git_sha256=profile['git_sha256'],**common)
    ci=GhCIObserver(**common)
    terminal=(release_factory(profile,service,actor,transport,authority_port,runner) if release_factory is not None else None)
    checks=(CheckRequirement('github-actions','linux'),CheckRequirement('gitguardian','GitGuardian Security Checks'))
    controller=NativeDeliveryController(service,transport,ci,PostgresDeliveryJournal(store,actor),actor=actor,
        external_grant=lambda subject,key:_grant(authority_port,root,profile['policy_id'],subject,key),required_checks=checks,
        review_requester=(NativeReviewRequester(store,actor,review_transport,profile['review_request_author'])
                          if profile['review_mode']=='jira_queue' else None),
        review_external_grant=lambda subject,key:authority_port.grant(root,profile['policy_id'],'mcp__jira__native_review_request',key),
        owner_gate=NativeOwnerGate(store,actor,owner_gate_transport,profile['owner_account'],profile['policy_id'],
            reviewer=profile['reviewer_account'] if profile['review_mode']=='native_app' else None),
        owner_external_grant=lambda subject,key:authority_port.grant(root,profile['policy_id'],'mcp__jira__native_owner_merge_confirmation',key),
        codex_receipt_grant=lambda subject,key:authority_port.grant(root,profile['policy_id'],'mcp__jira__native_codex_review_receipt',key),
        merge_consumer=NativeMergeConsumer(service,actor,transport,owner_gate_transport,profile['owner_account'],
            continuation=NativeContinuation(service,actor,transport,owner_gate_transport,profile['product_root'],
                profile['session_id'],lambda subject,key:authority_port.grant(root,profile['policy_id'],'mcp__factory__native_continuation',key),
                recheck_grant=lambda subject,key:authority_port.recheck(root,profile['policy_id'],'mcp__factory__native_continuation',key)),terminal=terminal),
        merge_external_grant=lambda subject,key:authority_port.grant(root,profile['policy_id'],'mcp__github__native_merge',key))
    if terminal is not None:
        from dataclasses import asdict
        resumed=controller.merge_consumer.resume_terminal()
        if resumed is not None:
            return asdict(resumed)
    return tick_native_candidate(service,controller,Path(profile['holdout_path']),profile['holdout_digest'],
        Path(profile['scratch']),verifier=identity,validator_actor=validator_actor,adjudicator_actor=adjudicator_actor,actor=actor,
        holdout_version=profile['version'])


def _packet_inactive():
    """Distinguish the installed packet-worker-off marker from an active packet."""
    if 'FACTORY_PACKET_BASE' in os.environ or 'FACTORY_LINUX_ONLY_ISSUE' in os.environ:
        return False
    if 'FACTORY_NATIVE_PACKET_SELECTOR' not in os.environ:
        return 'FACTORY_PACKET_BASE_REF' not in os.environ
    if (os.environ['FACTORY_NATIVE_PACKET_SELECTOR'] != 'off'
            or 'FACTORY_WORKER_PROFILE_FILE' in os.environ or 'FACTORY_WORKER_REPOSITORY' in os.environ
            or os.environ.get('FACTORY_PACKET_BASE_REF') != 'main'
            or os.environ.get('GZ_AUTOMERGE_BASE_REF') != LINUX_ONLY_BRANCH):
        return False
    # gf_deploy.sh retains this one line only after removing both packet drop-ins.
    system = PACKET_SELECTOR.parent
    _verify_directory(system)
    raw, info = _read(PACKET_SELECTOR, 'native_packet_selector_unavailable')
    if (info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o644
            or raw != b'FACTORY_PACKET_BASE_REF=main\n'):
        return False
    for service in ('getzilla-factory.service', 'getzilla-factory-worker.service'):
        directory = system / (service + '.d')
        try:
            directory.lstat()
        except FileNotFoundError:
            continue
        _verify_directory(directory)
        try:
            (directory / '99-packet-worker.conf').lstat()
        except FileNotFoundError:
            continue
        return False
    return True


def main(*,authority_port=None,review_transport=None,owner_gate_transport=None,release_factory=None):
    try:
        if os.environ.get('FACTORY_NATIVE_DELIVERY_ENABLED')!='true' or not _packet_inactive():
            raise DeliveryError('native_delivery_profile_not_enabled_or_packet_conflict')
        if authority_port is None or review_transport is None or owner_gate_transport is None:
            raise DeliveryError('native_delivery_authority_port_required')
        report=run_host_tick(read_profile(),FactorySettings.from_environment(),authority_port=authority_port,review_transport=review_transport,owner_gate_transport=owner_gate_transport,release_factory=release_factory)
        print(json.dumps(report,sort_keys=True))
        return 0
    except Exception as exc:
        # No raw provider response, credential, source document or exception message.
        print('Native delivery refused',type(exc).__name__,file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
