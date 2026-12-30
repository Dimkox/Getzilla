"""Linux application artifact target, using the existing durable publication ledger.

The host supplies an independent release observer and exact activation grant. The
adapter owns only its private target root, never the Factory install or user data
outside that root. Active artifact readback is not a process/ingress qualification.
"""
import hashlib
import io
import os
import re
import stat
import tempfile
import unicodedata
import uuid
import zipfile
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from .application_recovery import SQLiteApplicationGuard
from .landing_filesystem import owned_lock, private_root
from .landing_publication import PublicationStore
from .landing_publication_contracts import (
    PublicationError,
    canonical,
    decode,
    digest,
    member_path,
    require_digest,
)

_MAX_ARCHIVE = 128 * 1024 * 1024
_MAX_EXPANDED = 512 * 1024 * 1024
_MAX_FILES = 4096
# Metadata-only scan cap for a complete source package; extracted application
# file count and expanded byte budgets remain unchanged.
_MAX_PACKAGE_MEMBERS = 16384
_MAX_PRIOR_RECORDS = 4096
_META = '.getzilla-release.json'
_HEX40 = re.compile(r'[a-f0-9]{40}')


@dataclass(frozen=True)
class ApplicationRelease:
    version: str
    source_commit: str
    source_tree: str
    artifact_name: str
    artifact_sha256: str
    artifact_size: int

    def __post_init__(self):
        if (not isinstance(self.version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', self.version)
                or len(self.version) > 40 or self.artifact_name != f'getzilla-v{self.version}.zip'
                or any(not isinstance(value, str) or not _HEX40.fullmatch(value)
                       for value in (self.source_commit, self.source_tree))
                or type(self.artifact_size) is not int or not 0 < self.artifact_size <= _MAX_ARCHIVE):
            raise PublicationError('application_release_identity')
        require_digest(self.artifact_sha256)

    def require_entrypoint(self, raw, *, application_prefix, entrypoint):
        """Check the same archive and member selection as prepare, without installing."""
        members, _ = _members(self, raw, application_prefix)
        if not members.get(entrypoint):
            raise PublicationError('application_entrypoint_missing')


@dataclass(frozen=True)
class ApplicationActivation:
    request_id: str
    target_digest: str
    release: dict
    manifest_digest: str
    baseline_release: str | None
    baseline_manifest: str | None
    backup: dict | None = None
    recovery_from: str | None = None
    recovery_data_digest: str | None = None
    baseline_activation: str | None = None

    def __post_init__(self):
        if (not isinstance(self.request_id, str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,128}', self.request_id)
                or (self.baseline_release is None) != (self.baseline_manifest is None)):
            raise PublicationError('application_request_identity')
        ApplicationRelease(**self.release)
        if self.backup is not None:
            if not isinstance(self.backup, dict) or set(self.backup) != {'schema_digest', 'data_digest', 'backup_digest'}:
                raise PublicationError('application_backup_identity')
            for item in self.backup.values():
                require_digest(item)
        if (self.recovery_from is None) != (self.recovery_data_digest is None):
            raise PublicationError('application_recovery_identity')
        if self.recovery_from is not None:
            require_digest(self.recovery_from)
            require_digest(self.recovery_data_digest)
        if self.baseline_activation is not None:
            require_digest(self.baseline_activation)
            if self.baseline_release is None:
                raise PublicationError('application_recovery_lineage')
        for value in (self.target_digest, self.manifest_digest, self.baseline_release, self.baseline_manifest):
            if value is not None:
                require_digest(value)

    def _body(self):
        body=asdict(self)
        # Preserve the exact digest/wire shape of existing journal requests.
        # An absent baseline receipt is not enough for autonomous recovery.
        if self.baseline_activation is None:
            body.pop('baseline_activation')
        return body

    @property
    def request_digest(self):
        return digest('application-activation', self._body())

    def to_dict(self):
        return {**self._body(), 'request_digest': self.request_digest}

    @classmethod
    def from_dict(cls, value):
        try:
            data = dict(value)
            expected = data.pop('request_digest')
            result = cls(**data)
        except (TypeError, KeyError, ValueError) as exc:
            raise PublicationError('application_request_identity') from exc
        if result.request_digest != expected:
            raise PublicationError('application_request_digest')
        return result


class ApplicationPublicationStore(PublicationStore):
    request_type = ApplicationActivation
    scope = 'private-linux-application-target'


def _archive_path(name):
    """Validate complete package paths, including unextracted Unicode source files."""
    if (not isinstance(name, str) or not name or len(name.encode('utf-8')) > 1024
            or '\\' in name or ':' in name or unicodedata.normalize('NFC', name) != name
            or any(unicodedata.category(char).startswith('C') for char in name)):
        raise PublicationError('application_archive_member')
    parts = tuple(name.split('/'))
    if (len(parts) > 32 or any(part in ('', '.', '..') or len(part.encode('utf-8')) > 255 for part in parts)):
        raise PublicationError('application_archive_member')
    return parts


def _members(release, raw, application_prefix=None):
    if (type(raw) is not bytes or len(raw) != release.artifact_size
            or hashlib.sha256(raw).hexdigest() != release.artifact_sha256):
        raise PublicationError('application_artifact_mismatch')
    prefix = () if application_prefix is None else member_path(application_prefix)
    if application_prefix is not None and not prefix:
        raise PublicationError('application_prefix_invalid')
    members = {}
    entries = {}
    folded = {}
    expanded = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            limit = 2 * _MAX_FILES if application_prefix is None else _MAX_PACKAGE_MEMBERS
            if not 1 <= len(infos) <= limit:
                raise PublicationError('application_archive_inventory')
            selected = []
            for info in infos:
                name = info.filename[:-1] if info.is_dir() else info.filename
                parts = (member_path(name) if application_prefix is None else _archive_path(name))
                kind = stat.S_IFMT(info.external_attr >> 16)
                if (not parts or info.orig_filename != info.filename or info.flag_bits & 1
                        or kind not in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG)
                        or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        or not 0 <= info.compress_size <= len(raw) or info.file_size < 0
                        or info.is_dir() and info.file_size != 0):
                    raise PublicationError('application_archive_member')
                if name in entries:
                    raise PublicationError('application_archive_inventory')
                entries[name] = info.is_dir()
                # Reject case collisions on implied ancestor directories as well
                # as explicit file and directory names, even outside the prefix.
                for count in range(1, len(parts) + 1):
                    ancestor = '/'.join(parts[:count])
                    if folded.setdefault(ancestor.casefold(), ancestor) != ancestor:
                        raise PublicationError('application_archive_inventory')
                expanded += info.file_size
                if expanded > _MAX_EXPANDED:
                    raise PublicationError('application_archive_limit')
                if parts[:len(prefix)] != prefix or len(parts) <= len(prefix):
                    continue
                relative = '/'.join(parts[len(prefix):])
                app_parts = member_path(relative)
                if not app_parts or app_parts[0].casefold() in ('data', 'config', _META.casefold()):
                    raise PublicationError('application_archive_member')
                if not info.is_dir():
                    selected.append((relative, info))
            # Files may not act as ancestors anywhere in the complete archive.
            for name in entries:
                parts = name.split('/')
                if any(entries.get('/'.join(parts[:count])) is False for count in range(1, len(parts))):
                    raise PublicationError('application_archive_inventory')
            if not 1 <= len(selected) <= _MAX_FILES:
                raise PublicationError('application_archive_inventory')
            for relative, info in selected:
                members[relative] = archive.read(info)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        raise PublicationError('application_archive_invalid') from exc
    record = {'schema_version': 1 if application_prefix is None else 2, 'release': asdict(release), 'files': [
        {'path': name, 'size': len(body), 'sha256': hashlib.sha256(body).hexdigest()}
        for name, body in sorted(members.items())]}
    if application_prefix is not None:
        record['application_prefix'] = application_prefix
    return members, canonical(record)


class ApplicationTarget:
    """Artifact preparation and one-shot pointer activation in an explicit private root."""
    def __init__(self, root, *, verify_release, runtime=None, data_guard=None, application_prefix=None):
        self.root = Path(root)
        if application_prefix is not None and not member_path(application_prefix):
            raise PublicationError('application_prefix_invalid')
        self.application_prefix = application_prefix
        if not callable(verify_release):
            raise PublicationError('application_release_observer_required')
        self.verify_release = verify_release
        if runtime is not None:
            if not all(callable(getattr(runtime, name, None)) for name in ('start', 'observe')):
                raise PublicationError('application_runtime_profile')
            require_digest(runtime.profile_digest)
        self.runtime = runtime
        if data_guard is not None and type(data_guard) is not SQLiteApplicationGuard:
            raise PublicationError("application_database_profile")
        self.data_guard = data_guard
        fd = private_root(self.root)
        try:
            info = os.fstat(fd)
            self.identity = (info.st_uid, info.st_dev, info.st_ino)
            profile = {'root': str(self.root), 'identity': self.identity,
                       'runtime': None if runtime is None else runtime.profile_digest,
                       'data_guard': None if data_guard is None else data_guard.profile_digest}
            if application_prefix is not None:
                profile['application_prefix'] = application_prefix
            self.target_digest = digest('application-target', profile)
            for name in ('releases', 'data', 'config', 'state'):
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                self._private_directory(self.root / name)
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _private_directory(path):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PublicationError('application_target_directory')

    @contextmanager
    def _locked(self):
        fd = private_root(self.root)
        lock = None
        try:
            info = os.fstat(fd)
            if (info.st_uid, info.st_dev, info.st_ino) != self.identity:
                raise PublicationError('application_target_replaced')
            lock = owned_lock(fd, '.application.lock', create=True, exclusive=True)
            for name in ('releases', 'data', 'config', 'state'):
                self._private_directory(self.root / name)
            yield fd
        finally:
            if lock is not None:
                os.close(lock)
            os.close(fd)

    @staticmethod
    def _regular(path, limit):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                    or info.st_mode & 0o022 or not 0 <= info.st_size <= limit):
                raise PublicationError('application_release_file')
            raw = stream.read(limit + 1)
            if len(raw) != info.st_size:
                raise PublicationError('application_release_file')
        return raw

    def _readback(self, release_id):
        require_digest(release_id)
        path = self.root / 'releases' / release_id
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PublicationError('application_release_directory')
        manifest = self._regular(path / _META, 2 * 1024 * 1024)
        record = decode(manifest)
        fields = {'schema_version', 'release', 'files'}
        schema = 1
        if self.application_prefix is not None:
            fields.add('application_prefix')
            schema = 2
        if (not isinstance(record, dict) or set(record) != fields
                or record['schema_version'] != schema or record.get('application_prefix') != self.application_prefix
                or ApplicationRelease(**record['release']).artifact_sha256 != release_id
                or not isinstance(record['files'], list) or not 1 <= len(record['files']) <= _MAX_FILES):
            raise PublicationError('application_release_manifest')
        expected = {_META}
        total = 0
        for row in record['files']:
            if not isinstance(row, dict) or set(row) != {'path', 'size', 'sha256'}:
                raise PublicationError('application_release_manifest')
            name = row['path']
            member_path(name)
            if name in expected or type(row['size']) is not int or not 0 <= row['size'] <= _MAX_EXPANDED:
                raise PublicationError('application_release_manifest')
            expected.add(name)
            total += row['size']
            if total > _MAX_EXPANDED:
                raise PublicationError('application_release_manifest')
            source = path / name
            if source.resolve(strict=True) != source:
                raise PublicationError('application_release_file')
            raw = self._regular(source, row['size'])
            if len(raw) != row['size'] or hashlib.sha256(raw).hexdigest() != row['sha256']:
                raise PublicationError('application_release_file')
        actual = set()
        for directory, dirs, files in os.walk(path, followlinks=False):
            for child in dirs:
                info = (Path(directory) / child).lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    raise PublicationError('application_release_directory')
            actual.update(str((Path(directory) / child).relative_to(path)) for child in files)
        if actual != expected:
            raise PublicationError('application_release_inventory')
        return {'release_id': release_id, 'manifest_digest': hashlib.sha256(manifest).hexdigest()}

    def _observe(self):
        try:
            current = os.readlink(self.root / 'current')
        except FileNotFoundError:
            return {'release_id': None, 'manifest_digest': None}
        except OSError as exc:
            raise PublicationError('application_current_link') from exc
        if not current.startswith('releases/') or current.count('/') != 1:
            raise PublicationError('application_current_link')
        return self._readback(current.split('/')[1])

    def observe(self):
        with self._locked():
            return self._observe()

    def health(self, probe=None):
        """Only the configured owned-runtime observer can assert process identity."""
        if probe is not None and not callable(getattr(probe, 'read', None)):
            raise PublicationError('application_probe_type')
        with self._locked():
            current = self._observe()
            exact = (self.runtime is not None and current['release_id'] is not None
                     and self.runtime.observe(self.target_digest,current) is True and self._observe()==current)
            return {**current, 'process_verified': exact, 'qualification': 'not_run'}

    def _activated_record(self, receipt, candidate):
        observed=receipt['observation']
        if (receipt['phase']!='activated' or candidate.target_digest!=self.target_digest
                or not isinstance(observed,dict)
                or observed.get('release_id')!=candidate.release['artifact_sha256']
                or observed.get('manifest_digest')!=candidate.manifest_digest
                or self.runtime is not None and observed.get('process_verified') is not True
                or candidate.recovery_from is not None and observed.get('recovery_data_verified') is not True
                or receipt['reason'] not in ('already_observed','effect_observed')):
            raise PublicationError('application_prior_receipt_invalid')
        if receipt['reason']=='effect_observed' or receipt['grant_digest'] is not None:
            require_digest(receipt['grant_digest'])

    def _baseline_tip(self,store,baseline):
        if baseline['release_id'] is None:
            return None
        rows=store._connection.execute('SELECT request_digest FROM publication_intents ORDER BY request_digest LIMIT ?',
                                       (_MAX_PRIOR_RECORDS+1,)).fetchall()
        if len(rows)>_MAX_PRIOR_RECORDS:
            raise PublicationError('application_prior_inventory_limit')
        activated={}
        for (key,) in rows:
            receipt=store.get(key)
            candidate=ApplicationActivation.from_dict(receipt['request'])
            if candidate.target_digest==self.target_digest and receipt['phase']=='activated':
                self._activated_record(receipt,candidate)
                activated[key]=candidate
        # No timestamp or row-order guessing: each new activated receipt
        # names its exact prior activated receipt. A linked successor retires
        # its predecessor even when the artifact is identical (code rollback).
        retired=set()
        for candidate in activated.values():
            parent=candidate.baseline_activation
            if parent is None:
                continue
            if parent not in activated:
                raise PublicationError('application_prior_receipt_invalid')
            previous=activated[parent]
            expected=(candidate.baseline_release,candidate.baseline_manifest) if candidate.recovery_from is None else (
                candidate.release['artifact_sha256'],candidate.manifest_digest)
            if (previous.release['artifact_sha256'],previous.manifest_digest)!=expected:
                raise PublicationError('application_prior_receipt_invalid')
            retired.add(parent)
        tips=[key for key,record in activated.items() if key not in retired and
              (record.release['artifact_sha256'],record.manifest_digest)==(baseline['release_id'],baseline['manifest_digest'])]
        if len(tips)>1:
            raise PublicationError('application_prior_ambiguous')
        return tips[0] if tips else None

    def prepare(self, operation_key, release, raw):
        if type(release) is not ApplicationRelease or self.verify_release(release) is not True:
            raise PublicationError('application_release_unobserved')
        members, manifest = _members(release, raw, self.application_prefix)
        manifest_digest = hashlib.sha256(manifest).hexdigest()
        with self._locked():
            store = ApplicationPublicationStore(self.root / 'state')
            try:
                prior = store.find_id(operation_key)
                if prior:
                    request = ApplicationActivation.from_dict(prior['request'])
                    if (request.target_digest, request.release, request.manifest_digest) != (
                            self.target_digest, asdict(release), manifest_digest):
                        raise PublicationError('application_idempotency_conflict')
                    return request
                baseline = self._observe()
                baseline_activation=self._baseline_tip(store,baseline)
                backup = (self.data_guard.capture(self.root, operation_key)
                          if self.data_guard is not None and baseline['release_id'] is not None else None)
                request = ApplicationActivation(operation_key, self.target_digest, asdict(release), manifest_digest,
                                                baseline['release_id'], baseline['manifest_digest'], backup, baseline_activation=baseline_activation)
                destination = self.root / 'releases' / release.artifact_sha256
                if not os.path.lexists(destination):
                    with tempfile.TemporaryDirectory(prefix='.stage-', dir=destination.parent) as stage:
                        directory = Path(stage) / 'release'
                        directory.mkdir(mode=0o700)
                        for name, body in members.items():
                            file = directory / name
                            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                            with file.open('xb') as stream:
                                stream.write(body)
                                stream.flush()
                                os.fsync(stream.fileno())
                            file.chmod(0o400)
                        with (directory / _META).open('xb') as stream:
                            stream.write(manifest)
                            stream.flush()
                            os.fsync(stream.fileno())
                        (directory / _META).chmod(0o400)
                        for parent, subdirs, _ in os.walk(directory, topdown=False):
                            for subdir in subdirs:
                                (Path(parent) / subdir).chmod(0o500)
                            fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                            try:
                                os.fsync(fd)
                            finally:
                                os.close(fd)
                        os.rename(directory, destination)
                        destination.chmod(0o500)
                    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                if self._readback(release.artifact_sha256)['manifest_digest'] != manifest_digest:
                    raise PublicationError('application_staged_mismatch')
                store.prepare(request)
                return request
            finally:
                store.close()

    def _switch(self, request):
        temp = self.root / ('.current-' + uuid.uuid4().hex)
        os.symlink('releases/' + request.release['artifact_sha256'], temp)
        try:
            os.replace(temp, self.root / 'current')
            fd = private_root(self.root)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if temp.is_symlink():
                temp.unlink()

    def _effect_observation(self, desired, request=None):
        actual = self._observe()
        if self.runtime is None:
            return actual, actual == desired
        ready = (actual == desired and self.runtime.observe(self.target_digest, desired) is True
                 and self._observe()==actual)
        observed={**actual, 'process_verified': ready}
        if request is not None and request.recovery_from is not None:
            data=self.data_guard.observe(self.root)
            verified=(data['schema_digest']==request.backup['schema_digest']
                      and data['data_digest']==request.recovery_data_digest)
            observed.update({'recovery_data_verified':verified, 'data':data})
            ready=ready and verified
        return observed, ready

    def activate(self, request_digest, *, authority):
        with self._locked():
            store = ApplicationPublicationStore(self.root / 'state')
            try:
                saved = store.get(request_digest)
                request = ApplicationActivation.from_dict(saved['request'])
                if request.target_digest != self.target_digest:
                    raise PublicationError('application_target_replaced')
                release = ApplicationRelease(**request.release)
                desired = {'release_id': release.artifact_sha256, 'manifest_digest': request.manifest_digest}
                if saved['phase'] not in ('prepared', 'inflight'):
                    if saved['phase']=='activated':
                        try:
                            _, verified = self._effect_observation(desired, request)
                            verified=verified and self._baseline_tip(store,desired)==request.request_digest
                        except (OSError,ValueError,TypeError,PublicationError):
                            verified=False
                        return {**saved,'current_verified':verified}
                    return saved
                if saved['phase'] == 'prepared':
                    actual = self._observe()
                    baseline={'release_id':request.baseline_release,'manifest_digest':request.baseline_manifest}
                    if request.recovery_from is not None:
                        # Recheck under the actual effect lock, not only while
                        # preparing the recovery request in an earlier cut.
                        if actual!=baseline or self._recovery_superseded(store,baseline):
                            return store.transition(request,'prepared','needs_human',observation=actual,
                                                    reason='recovery_superseded')
                    elif (actual==baseline and self._baseline_tip(store,baseline)!=request.baseline_activation
                            or actual!=baseline and actual==desired and self._baseline_tip(store,desired) is not None):
                        return store.transition(request,'prepared','needs_human',observation=actual,reason='baseline_lineage_drift')
                    observed, achieved = self._effect_observation(desired, request)
                    if achieved:
                        return {**store.transition(request, 'prepared', 'activated', observation=observed, reason='already_observed'),
                                'current_verified':True}
                    if actual != {'release_id': request.baseline_release, 'manifest_digest': request.baseline_manifest}:
                        return store.transition(request, 'prepared', 'needs_human', observation=actual, reason='baseline_drift')
                    if self._readback(release.artifact_sha256) != desired or self.verify_release(release) is not True:
                        raise PublicationError('application_staged_mismatch')
                    grant = require_digest(authority(request))
                    store.transition(request, 'prepared', 'inflight', observation=actual, grant_digest=grant,
                                     reason='effect_intent_persisted')
                    try:
                        if request.recovery_from is not None:
                            if self.data_guard is None or self.runtime is None or request.backup is None:
                                raise PublicationError('application_recovery_authority')
                            if self._recovery_superseded(store,baseline):
                                raise PublicationError('application_recovery_superseded')
                            self.runtime.stop(self.target_digest)
                            fenced=self.data_guard.observe(self.root)
                            if (fenced['schema_digest'] != request.backup['schema_digest']
                                    or fenced['data_digest'] != request.recovery_data_digest):
                                raise PublicationError('application_recovery_data_drift')
                        if actual != desired:
                            self._switch(request)
                        if self.runtime is not None:
                            self.runtime.start(self.root, self.target_digest, request)
                    except (OSError, TimeoutError, PublicationError):
                        pass  # The outcome may be committed; observe only, never dispatch twice.
                try:
                    actual, achieved = self._effect_observation(desired, request)
                except (OSError, ValueError, TypeError, PublicationError):
                    return store.transition(request, 'inflight', 'needs_human', reason='observation_unavailable_no_replay')
                if achieved:
                    # A different successful receipt may have reconciled the
                    # same artifact while this request was interrupted. Only
                    # the original predecessor (same-artifact restart/rollback)
                    # may remain the matching active tip. Never mint a sibling
                    # activated receipt or redispatch on this stale replay.
                    try:
                        tip=self._baseline_tip(store,desired)
                    except PublicationError:
                        return store.transition(request,'inflight','needs_human',observation=actual,
                                                reason='inflight_lineage_unavailable')
                    if tip is not None and tip!=request.baseline_activation:
                        return store.transition(request,'inflight','needs_human',observation=actual,
                                                reason='inflight_lineage_superseded')
                receipt=store.transition(request, 'inflight', 'activated' if achieved else 'needs_human',
                                        observation=actual, reason='effect_observed' if achieved else 'effect_ambiguous_no_replay')
                return {**receipt,'current_verified':True} if achieved else receipt
            finally:
                store.close()

    def _previous_activation(self,store,request):
        if request.baseline_activation is None or request.recovery_from is not None:
            return None
        try:
            receipt=store.get(request.baseline_activation)
        except PublicationError as exc:
            if str(exc)=='publication_request_unavailable':
                return None
            raise
        candidate=ApplicationActivation.from_dict(receipt['request'])
        self._activated_record(receipt,candidate)
        if ((candidate.release['artifact_sha256'],candidate.manifest_digest)!=(request.baseline_release,request.baseline_manifest)
                or self._readback(request.baseline_release)!={'release_id':request.baseline_release,
                                                            'manifest_digest':request.baseline_manifest}):
            raise PublicationError('application_prior_receipt_invalid')
        return request.baseline_activation

    def previous_activation(self, request_digest):
        """Read the exact receipt selected and persisted before the failed upgrade."""
        with self._locked():
            store=ApplicationPublicationStore(self.root/'state',readonly=True)
            try:
                request=ApplicationActivation.from_dict(store.get(request_digest)['request'])
                if request.target_digest!=self.target_digest:
                    raise PublicationError('application_target_replaced')
                return self._previous_activation(store,request)
            finally:
                store.close()

    def _recovery_superseded(self,store,broken_release):
        _,healthy=self._effect_observation(broken_release)
        return healthy or self._baseline_tip(store,broken_release) is not None

    def recover(self, previous_digest, failed_digest, *, authority):
        """Code-only rollback under the existing exact journal, never overwrite current data."""
        if self.data_guard is None or self.runtime is None:
            raise PublicationError('application_recovery_unconfigured')
        with self._locked():
            store = ApplicationPublicationStore(self.root / 'state')
            try:
                previous, failed = store.get(previous_digest), store.get(failed_digest)
                prior = ApplicationActivation.from_dict(previous['request'])
                broken = ApplicationActivation.from_dict(failed['request'])
                if (previous['phase'] != 'activated' or failed['phase'] != 'needs_human'
                        or prior.target_digest != self.target_digest or broken.target_digest != self.target_digest
                        or broken.baseline_release != prior.release['artifact_sha256']
                        or broken.baseline_manifest != prior.manifest_digest or broken.backup is None
                        or broken.recovery_from is not None
                        or self._previous_activation(store,broken)!=previous_digest):
                    raise PublicationError('application_recovery_lineage')
                if not self.data_guard.verify_backup(self.root, broken.request_id, broken.backup):
                    raise PublicationError('application_recovery_backup_mismatch')
                before = self.data_guard.observe(self.root)
                if before['schema_digest'] != broken.backup['schema_digest']:
                    return {'state': 'forward_required', 'data': before}
                operation = 'recover-' + broken.request_digest
                desired = {'release_id': prior.release['artifact_sha256'], 'manifest_digest': prior.manifest_digest}
                existing = store.find_id(operation)
                if existing:
                    request = ApplicationActivation.from_dict(existing['request'])
                    if (request.target_digest != self.target_digest or request.recovery_from != broken.request_digest
                            or request.release != prior.release or request.manifest_digest != prior.manifest_digest
                            or request.baseline_activation!=previous_digest):
                        raise PublicationError('application_recovery_lineage')
                    if existing['phase'] == 'activated':
                        if (not isinstance(existing.get('observation'),dict)
                                or existing['observation'].get('recovery_data_verified') is not True):
                            raise PublicationError('application_recovery_receipt_invalid')
                        # The saved activation is historical. Check the recovery's
                        # exact data again, including changes during the health probe.
                        current, healthy = self._effect_observation(desired, request)
                        verified = (healthy and current['data'] == before
                                    and self._baseline_tip(store, desired) == request.request_digest)
                        return {'state': 'already_recovered' if verified else 'recovery_unknown',
                                'data': current['data'], 'receipt': {**existing, 'current_verified': verified}}
                else:
                    broken_release={'release_id':broken.release['artifact_sha256'],'manifest_digest':broken.manifest_digest}
                    if self._observe()!=broken_release:
                        raise PublicationError('application_recovery_target_drift')
                    # A lost reply can later turn into a healthy activation; a
                    # different activated receipt for the same artifact also
                    # retires this old failure. Neither may be rolled back.
                    if self._recovery_superseded(store,broken_release):
                        return {'state':'delivery_unverified','data':before}
                    request = ApplicationActivation(operation, self.target_digest, prior.release, prior.manifest_digest,
                                                    broken.release['artifact_sha256'], broken.manifest_digest,
                                                    broken.backup, broken.request_digest, before['data_digest'], baseline_activation=previous_digest)
                    store.prepare(request)
            finally:
                store.close()
        receipt = self.activate(request.request_digest, authority=authority)
        after = self.data_guard.observe(self.root)
        verified = (receipt['phase'] == 'activated' and receipt.get('current_verified') is True
                    and after == before and after['data_digest'] == request.recovery_data_digest)
        return {'state': 'recovered' if verified else 'recovery_unknown',
                'data': after, 'receipt': {**receipt, 'current_verified': verified}}

    def activate_with_recovery(self, request_digest, *, previous_digest=None, authority):
        """One autonomous bounded target cycle; unknown data needs forward recovery, never blind restore."""
        delivery = self.activate(request_digest, authority=authority)
        if delivery['phase'] == 'activated':
            return {'state': 'activated' if delivery.get('current_verified') is True else 'delivery_unverified',
                    'delivery': delivery, 'recovery': None}
        if delivery['phase'] != 'needs_human' or self.data_guard is None:
            return {'state': 'delivery_unverified', 'delivery': delivery, 'recovery': None}
        if previous_digest is None:
            previous_digest = self.previous_activation(request_digest)
        if previous_digest is None:
            return {'state': 'delivery_unverified', 'delivery': delivery, 'recovery': None}
        recovery = self.recover(previous_digest, request_digest, authority=authority)
        return {'state': recovery['state'], 'delivery': delivery, 'recovery': recovery}
