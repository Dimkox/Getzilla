"""Root-owned Linux lab release/application profile and exact terminal host composition."""
from dataclasses import asdict
import os
from pathlib import Path
import re
import stat
import sys
sys.dont_write_bytecode = True
from uuid import UUID

from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.github_release_observer import GhReleaseObserver
from getzilla_factory.native_install import _read,_verify_directory
from getzilla_factory.native_release_cycle import GhReleaseAssetReader,GhReleaseWriter,NativeReleaseCycle,verify_package
from getzilla_factory.native_terminal import NativeTerminal
from getzilla_factory.native_verification import _strict_json
from getzilla_factory.release_dispatch import ReleaseDispatchJournal,ReleaseIntent
from scripts.getzilla_native_release_package import prepare_native_release

PROFILE=Path('/etc/getzilla/native-release.json')
_FIELDS={'schema_version','repository','product_root','expected_version','target_root','port',
         'application_prefix','entrypoint','database'}
RESOURCES={'tag':'mcp__github__native_release_tag','release':'mcp__github__native_release_publish',
           'activate':'mcp__factory__native_application_activate'}


def parse_release_profile(raw,*,product_root):
    value=_strict_json(raw)
    if (type(value) is not dict or set(value)!=_FIELDS or type(value['schema_version']) is not int
            or value['schema_version']!=1 or value['repository']!='Dimkox/Getzilla'
            or value['product_root']!=product_root or str(UUID(product_root))!=product_root
            or value['application_prefix']!='getzilla/examples/l5-lab-app' or value['entrypoint']!='app.py'
            or value['database']!='state.db' or type(value['expected_version']) is not str
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',value['expected_version'])
            or len(value['expected_version'])>40 or type(value['port']) is not int or not 1<=value['port']<=65535):
        raise DeliveryError('native_release_profile_invalid')
    target=value['target_root']
    if (type(target) is not str or not Path(target).is_absolute() or '..' in Path(target).parts
            or target=='/' or Path(target).name!='getzilla-l5-lab-app'):
        raise DeliveryError('native_release_profile_invalid')
    return value


def read_release_profile(*,product_root,path=PROFILE):
    if not isinstance(path,Path) or not path.is_absolute() or path.resolve(strict=True)!=path:
        raise DeliveryError('native_release_profile_custody')
    _verify_directory(path.parent)
    raw,info=_read(path,'native_release_profile_custody')
    if info.st_uid!=0 or stat.S_IMODE(info.st_mode) not in (0o444,0o644) or len(raw)>65536:
        raise DeliveryError('native_release_profile_custody')
    return parse_release_profile(raw,product_root=product_root)


class NativeReleaseHost:
    def __init__(self,profile,release,service,actor,transport,authority_port,runner):
        self.profile,self.release,self.service,self.actor=profile,release,service,actor
        self.transport,self.authority_port,self.runner=transport,authority_port,runner
        self.root=transport.repository_root
        self.policy_id=profile['policy_id']
        target=Path(release['target_root'])
        scratch=Path(profile['scratch'])
        if (target==self.root or target in self.root.parents or self.root in target.parents
                or target==scratch or target in scratch.parents or scratch in target.parents):
            raise DeliveryError('native_release_target_overlap')
        self.terminal=NativeTerminal(service,actor,transport,profile['product_root'],profile['session_id'],
            lambda _,key:authority_port.grant(self.root,self.policy_id,'mcp__factory__native_continuation',key),
            lambda _,key:authority_port.recheck(self.root,self.policy_id,'mcp__factory__native_continuation',key))

    def pending(self):
        record=self.terminal.pending()
        return self.terminal.expectation(record) if record is not None else None

    def advance(self,expectation,effect,observer,merge_authority):
        from getzilla_delivery.application_target import ApplicationRelease,ApplicationTarget
        from getzilla_delivery.application_recovery import SQLiteApplicationGuard
        from factory.runtime.getzilla_application_runtime import SystemdApplicationRuntime
        self.terminal.advance_root(expectation,effect,observer,merge_authority)
        # All new external grants bind the actual final merged checkout, not
        # the previous admitted root. A tag must be a new version, never latest.
        def exact():
            return (self.transport._git('rev-parse','--verify','HEAD')==expectation.merge_sha.encode()
                    and self.transport._git('rev-parse','--verify','HEAD^{tree}')==expectation.merge_tree.encode()
                    and merge_authority(expectation) is True)
        if not exact():
            raise DeliveryError('native_release_source_changed')
        release_observer=GhReleaseObserver.for_operator(gh_path=self.transport.gh_path,
            gh_sha256=self.transport.gh_sha256,auth_environment=self.transport.auth_environment)
        with prepare_native_release(self.root,merge_sha=expectation.merge_sha,merge_tree=expectation.merge_tree,
                 scratch=Path(self.profile['scratch']),expected_version=self.release['expected_version']) as (intent,path):
            # A tag consumes the version. Reject an unusable application before any release grant.
            release=ApplicationRelease(**asdict(intent))
            release.require_entrypoint(verify_package(intent,path,load_bytes=True),
                application_prefix=self.release['application_prefix'],entrypoint=self.release['entrypoint'])

            def permitted(value,stage):
                return (value==intent and stage in ('tag','release') and exact()
                        and self.authority_port.recheck(self.root,self.policy_id,RESOURCES[stage],intent.key(stage)) is True)
            for stage in ('tag','release'):
                if self.authority_port.grant(self.root,self.policy_id,RESOURCES[stage],intent.key(stage)) is not True:
                    raise DeliveryError('native_release_authority_refused')
            journal=ReleaseDispatchJournal(self.service.store,self.actor,authority=permitted,
                observe_tag=release_observer.observe_tag,observe_release=release_observer.observe_release)
            cycle=NativeReleaseCycle(journal,GhReleaseWriter(self.transport,permitted),
                                     GhReleaseAssetReader(release_observer,self.runner))
            state,raw=cycle.advance(intent,path)
            if state!='release_observed':
                return {'state':state,'source_commit':intent.source_commit}
            # Installation still requires the independently observed and downloaded asset.
            exact_release=journal.verified_observation(intent)
            def verify_release(value):
                checked=ReleaseIntent(**asdict(value))
                observed=journal.verified_observation(checked)
                return observed==exact_release if checked==intent else observed is not None
            target=ApplicationTarget(Path(self.release['target_root']),verify_release=verify_release,
                runtime=SystemdApplicationRuntime(port=self.release['port'],entrypoint=self.release['entrypoint']),
                data_guard=SQLiteApplicationGuard(self.release['database']),application_prefix=self.release['application_prefix'])
            operation=intent.key('asset_verified')
            request=target.prepare(operation,release,raw)
            def activate_authority(value):
                key=value.request_digest
                if (not exact() or self.authority_port.grant(self.root,self.policy_id,RESOURCES['activate'],key) is not True
                        or self.authority_port.recheck(self.root,self.policy_id,RESOURCES['activate'],key) is not True):
                    raise DeliveryError('native_application_authority_refused')
                return self.authority_port.proof(self.root,self.policy_id,RESOURCES['activate'],key)
            result=target.activate_with_recovery(request.request_digest,authority=activate_authority)
            return {'state':result['state'],'release_tag':intent.tag,'source_commit':intent.source_commit,
                    'artifact_sha256':intent.artifact_sha256,'application_request_digest':request.request_digest,
                    'application':result}


def compose_native_release(profile,service,actor,transport,authority_port,runner):
    if os.environ.get('FACTORY_NATIVE_RELEASE_ENABLED')!='true':
        return None
    if profile['version']!=2:
        raise DeliveryError('native_release_profile_requires_two_node_plan')
    release=read_release_profile(product_root=profile['product_root'])
    return NativeReleaseHost(profile,release,service,actor,transport,authority_port,runner)
