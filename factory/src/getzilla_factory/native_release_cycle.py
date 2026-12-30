"""One host-side exact release cycle over the existing immutable release journal.

Reservations are one-shot. A transport timeout only allows independent readback;
no retry can publish a second tag or release. The host supplies the exact
terminal-merge authorization, artifact producer, and separate readback ports.
"""
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import stat

from .github_delivery import DeliveryError
from .release_dispatch import ReleaseDispatchError, ReleaseIntent, ReleaseTagObservation


MAX_ARTIFACT=128*1024*1024


def verify_package(intent,path,*,load_bytes=False):
    """Optionally retain the exact bounded bytes checked on the same descriptor."""
    if (type(intent) is not ReleaseIntent or not isinstance(path,Path) or not path.is_absolute()
            or path.name!=intent.artifact_name or intent.artifact_size>MAX_ARTIFACT):
        raise ReleaseDispatchError('release_local_package_invalid')
    try:
        if path.resolve(strict=True)!=path:
            raise ValueError()
        parent=path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid()
                or stat.S_IMODE(parent.st_mode)!=0o700):
            raise ValueError()
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),'rb') as stream:
            before=os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_nlink!=1
                    or stat.S_IMODE(before.st_mode)!=0o400 or before.st_size!=intent.artifact_size):
                raise ValueError()
            digest=sha256()
            chunks=[] if load_bytes else None
            remaining=intent.artifact_size
            while remaining:
                chunk=stream.read(min(remaining,1048576))
                if not chunk:
                    raise ValueError()
                digest.update(chunk)
                if chunks is not None:
                    chunks.append(chunk)
                remaining-=len(chunk)
            if stream.read(1) or digest.hexdigest()!=intent.artifact_sha256:
                raise ValueError()
            after=os.fstat(stream.fileno())
            named=path.lstat()
            def identity(info):
                return (info.st_dev,info.st_ino,info.st_size,info.st_ctime_ns,info.st_mode)
            if identity(before)!=identity(after) or identity(after)!=identity(named):
                raise ValueError()
            if chunks is not None:
                return b''.join(chunks)
    except (OSError,ValueError) as exc:
        raise ReleaseDispatchError('release_local_package_invalid') from exc


class NativeReleaseCycle:
    def __init__(self,journal,writer,read_asset):
        self.journal,self.writer,self.read_asset=journal,writer,read_asset

    def _dispatch_stage(self,intent,stage,preflight):
        state=self.journal.reservation_state(intent,stage)
        if state=='unknown':
            return True  # Never prepare or redispatch a reserved effect.
        if state!='absent':
            raise ReleaseDispatchError('release_reservation_invalid')
        try:
            # Provider checks and private artifact staging can fail safely
            # before the one-shot dispatch reservation exists.
            with preflight() as dispatch:
                state=self.journal.reserve(intent,stage)
                if state=='reserved':
                    try:
                        dispatch()  # last live grant check, then exact mutation
                    except DeliveryError:
                        pass  # actual dispatch uncertainty: independent readback only
                elif state!='unknown':
                    raise ReleaseDispatchError('release_reservation_invalid')
        except DeliveryError:
            return False  # preflight failed before a write reservation
        except ReleaseDispatchError as exc:
            if str(exc)!='release_readback_unavailable':
                raise
            return False
        return True

    def advance(self,intent,path):
        verify_package(intent,path)
        if not self._dispatch_stage(intent,'tag',lambda:self.writer.preflight_tag(intent)):
            return 'release_waiting_tag_preflight',None
        try:
            tag=self.journal.observe_tag(intent)
        except ReleaseDispatchError as exc:
            if str(exc)!='release_readback_unavailable':
                raise
            return 'release_waiting_tag',None
        if tag is None:
            return 'release_waiting_tag',None
        if type(tag) is not ReleaseTagObservation or not tag.matches(intent):
            raise ReleaseDispatchError('release_tag_readback_invalid')
        if not self._dispatch_stage(intent,'release',lambda:self.writer.preflight_release(intent,path)):
            return 'release_waiting_release_preflight',None
        try:
            observed,raw=self.journal.complete_bytes(intent,self.read_asset)
        except ReleaseDispatchError as exc:
            if str(exc)!='release_readback_unavailable':
                raise
            return 'release_waiting_readback',None
        if observed!='observed':
            return 'release_waiting_readback',None
        if raw is None:
            return 'release_waiting_asset',None
        if type(raw) is not bytes or len(raw)!=intent.artifact_size or sha256(raw).hexdigest()!=intent.artifact_sha256:
            raise ReleaseDispatchError('release_asset_bytes_mismatch')
        return 'release_observed',raw


class GhReleaseWriter:
    """Exact laboratory GitHub publication, never an update or latest release.

    This is the write port; only construct it behind a separately authorized
    ReleaseDispatchJournal, whose one-shot reservations precede these calls.
    """
    def __init__(self,transport,authority):
        from .github_delivery import selected_linux_delivery_base
        from .github_delivery_transport import GhBranchTransport
        if (not isinstance(transport,GhBranchTransport)
                or not selected_linux_delivery_base(transport.repository_id,transport.base_ref)):
            raise ReleaseDispatchError('release_writer_scope_invalid')
        if not callable(authority):
            raise ReleaseDispatchError('release_authority_required')
        self.transport,self.authority=transport,authority
        self.endpoint='repos/'+transport.repository_id+'/'

    def _base(self,intent):
        if type(intent) is not ReleaseIntent:
            raise ReleaseDispatchError('release_intent_invalid')
        transport=self.transport
        ref='refs/heads/'+transport.base_ref
        current=transport._run('GET',self.endpoint+'git/ref/heads/'+transport.base_ref)
        commit=transport._run('GET',self.endpoint+'git/commits/'+intent.source_commit)
        if (current.get('ref')!=ref
                or (current.get('object',{}).get('type'),current.get('object',{}).get('sha'))!=('commit',intent.source_commit)
                or commit.get('sha')!=intent.source_commit or commit.get('tree',{}).get('sha')!=intent.source_tree):
            raise ReleaseDispatchError('release_source_changed')

    def _authorize(self,intent,stage):
        if self.authority(intent,stage) is not True:
            raise ReleaseDispatchError('release_authority_refused')

    def _existing(self,intent):
        return self.transport._run('GET',self.endpoint+'releases/tags/'+intent.tag,optional=True)

    @staticmethod
    def _one_shot(operation):
        called=False
        def dispatch():
            nonlocal called
            if called:
                raise ReleaseDispatchError('release_dispatch_reused')
            called=True
            return operation()
        return dispatch

    @contextmanager
    def preflight_tag(self,intent):
        self._base(intent)
        if (self.transport._run('GET',self.endpoint+'git/ref/tags/'+intent.tag,optional=True) is not None
                or self._existing(intent) is not None):
            raise ReleaseDispatchError('release_version_already_exists')
        def publish():
            self._authorize(intent,'tag')
            self.transport._run('POST',self.endpoint+'git/refs',payload={'ref':'refs/tags/'+intent.tag,
                                                                        'sha':intent.source_commit})
        yield self._one_shot(publish)

    def tag(self,intent):
        with self.preflight_tag(intent) as dispatch:
            dispatch()

    @contextmanager
    def preflight_release(self,intent,path):
        verify_package(intent,path)
        self._base(intent)
        ref=self.transport._run('GET',self.endpoint+'git/ref/tags/'+intent.tag)
        if (ref.get('ref')!='refs/tags/'+intent.tag
                or (ref.get('object',{}).get('type'),ref.get('object',{}).get('sha'))!=('commit',intent.source_commit)
                or self._existing(intent) is not None):
            raise ReleaseDispatchError('release_version_already_exists_or_tag_changed')
        self.transport._verify_pin()
        from tempfile import TemporaryDirectory,gettempdir
        # Never pass a source path supplied by another component to gh. Copy
        # verified bytes into an unpredictable private staging directory. The
        # host's temporary root and each ancestor must have trusted custody.
        temp_root=Path(gettempdir())
        try:
            if not temp_root.is_absolute() or temp_root.resolve(strict=True)!=temp_root:
                raise ValueError()
            for directory in (temp_root,*temp_root.parents):
                parent=directory.lstat()
                if (not stat.S_ISDIR(parent.st_mode) or not (
                        parent.st_uid==0 and parent.st_mode&stat.S_ISVTX
                        or parent.st_uid in (0,os.geteuid()) and not parent.st_mode&0o022)):
                    raise ValueError()
        except (OSError,ValueError) as exc:
            raise ReleaseDispatchError('release_stage_custody_invalid') from exc
        with TemporaryDirectory(prefix='getzilla-release-upload-',dir=temp_root) as directory:
            staged=Path(directory)/intent.artifact_name
            try:
                with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),'rb') as original, \
                        staged.open('xb') as copy:
                    remaining=intent.artifact_size
                    while remaining:
                        chunk=original.read(min(remaining,1048576))
                        if not chunk:
                            raise ValueError()
                        copy.write(chunk)
                        remaining-=len(chunk)
                    if original.read(1):
                        raise ValueError()
                    copy.flush()
                    os.fsync(copy.fileno())
                staged.chmod(0o400)
                verify_package(intent,staged)
            except (OSError,ValueError) as exc:
                raise ReleaseDispatchError('release_stage_custody_invalid') from exc
            def publish():
                self._authorize(intent,'release')
                verify_package(intent,staged)
                self.transport._verify_pin()
                result=self.transport.runner.run(argv=(str(self.transport.gh_path),'release','create',intent.tag,str(staged),
                    '--repo',self.transport.repository_id,'--verify-tag','--latest=false','--title',intent.tag,
                    '--notes','Exact Linux Factory laboratory release.'),cwd=Path('/'),
                    environment=self.transport._environment(),stdin=b'',timeout_seconds=30,max_output_bytes=1048576)
                if type(result.returncode) is not int or result.returncode!=0:
                    raise DeliveryError('release_dispatch_uncertain')
            yield self._one_shot(publish)

    def release(self,intent,path):
        with self.preflight_release(intent,path) as dispatch:
            dispatch()



class GhReleaseAssetReader:
    """Independent exact GitHub GET observation, download and repeated readback."""
    def __init__(self,observer,runner):
        from .github_release_observer import GhReleaseObserver
        if not isinstance(observer,GhReleaseObserver):
            raise ReleaseDispatchError('release_asset_observer_required')
        self.observer,self.runner=observer,runner

    def __call__(self,intent,expected):
        from tempfile import TemporaryDirectory
        if type(intent) is not ReleaseIntent or intent.artifact_size>MAX_ARTIFACT:
            raise ReleaseDispatchError('release_intent_invalid')
        before=self.observer.observe_release(intent)
        if before!=expected:
            raise ReleaseDispatchError('release_asset_observation_changed')
        transport=self.observer.transport
        transport._verify_pin()
        with TemporaryDirectory(prefix='getzilla-release-readback-') as name:
            folder=Path(name)
            result=self.runner.run(argv=(str(transport.gh_path),'release','download',intent.tag,'--repo',
                transport.repository_id,'--pattern',intent.artifact_name,'--dir',str(folder)),cwd=Path('/'),
                environment=transport._environment(),stdin=b'',timeout_seconds=30,max_output_bytes=1048576)
            if type(result.returncode) is not int or result.returncode!=0:
                return None
            path=folder/intent.artifact_name
            try:
                with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),'rb') as stream:
                    info=os.fstat(stream.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
                            or info.st_size!=intent.artifact_size):
                        raise ValueError()
                    raw=stream.read(intent.artifact_size+1)
                    if len(raw)!=intent.artifact_size or sha256(raw).hexdigest()!=intent.artifact_sha256:
                        raise ValueError()
            except (OSError,ValueError) as exc:
                raise ReleaseDispatchError('release_asset_bytes_mismatch') from exc
        if self.observer.observe_release(intent)!=before:
            raise ReleaseDispatchError('release_asset_observation_changed')
        return raw
