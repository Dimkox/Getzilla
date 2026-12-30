"""Trusted security snapshot cache (GZDEV-422).

A pull request run downloaded the OSV, KEV and EPSS snapshots and the Trivy database again on
every run. The cache service of GitHub Actions keeps an entry in the scope of the branch of the
run that wrote it: a pull request run reads the scope of its base branch and writes only its own.
The push run of the base branch is the producer: it refreshes the store from the sources, collects
the valid snapshots into one bundle directory, and the save step of the workflow uploads it. A
pull request run restores the newest bundle with the restore step of the workflow before its own
refresh, and reuses a snapshot without a download only when this process imported it from a
verified bundle and the snapshot lies inside the reuse window. The producer never restores, so
the base branch keeps its own refresh interval.

A restored bundle is untrusted data until its manifest names the pinned producer and every listed
file matches its size and digest. Every imported snapshot keeps its original acquisition time, so
the freshness rules of each source stay in force. A store that somebody placed on disk before the
run grants no reuse. No signature, secret or permission is involved: the scope of the cache service
is the trust boundary, and the evidence names the run that published the bundle. The transport
belongs to the pinned cache actions of the workflow; this module never addresses the service.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import datetime
from pathlib import Path

from .security_data import (OSV_ECOSYSTEMS, SecurityDataError, _clock, _timestamp, copy_snapshot,
                            read_snapshot)

PUBLISHER_FILE = '.getzilla/config/security-snapshot-publisher.json'
PUBLISHER_ID = 'getzilla-security-snapshots-v1'
MANIFEST_NAME = 'publisher-manifest.json'
SCHEMA_VERSION = 1
# The cache key names the push run of the base branch that wrote the entry; the workflow uses the same prefix.
CACHE_KEY_PREFIX = 'getzilla-security-snapshots-v1-'
# Bounds of one bundle and of the bytes that its manifest may list.
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_FILES = 64
MAX_TOTAL_BYTES = 512 * 1024 * 1024
# The service accepts at most this many bytes in one upload request.
# A verified snapshot inside this window is reused without a new download.
REUSE_WINDOW_SECONDS = 24 * 3600
CLOCK_SKEW_SECONDS = 300
CACHE_STATUS = ('imported', 'absent', 'unconfigured', 'untrusted')
IDENTITY = ('publisher_id', 'repository', 'branch', 'workflow', 'producer')
PUBLISHER_KEYS = frozenset({'schema_version', *IDENTITY})
MANIFEST_KEYS = frozenset({'schema_version', *IDENTITY, 'created_at_utc', 'event', 'ref', 'run_id', 'run_attempt', 'head_sha',
                           'checker_commit', 'snapshots', 'trivy_db', 'files'})
SNAPSHOT_KEYS = frozenset({'manifest_sha256', 'content_sha256', 'payload_size', 'last_verified_sync_utc',
                           'source_published_at'})
TRIVY_KEYS = frozenset({'sha256', 'size', 'metadata_sha256', 'metadata_size', 'downloaded_at', 'updated_at'})
FILE_KEYS = frozenset({'path', 'size', 'sha256'})
_CACHEABLE = frozenset({*(f'osv:{name}' for name in OSV_ECOSYSTEMS), 'kev', 'epss'})
_PATH = re.compile('[A-Za-z0-9._/-]{1,160}')
_NAME = re.compile('[A-Za-z0-9._/-]{1,120}')
_HEX64 = re.compile('[0-9a-f]{64}')
_HEX40 = re.compile('[0-9a-f]{40}')
_DIGITS = re.compile('[1-9][0-9]{0,19}')
TRIVY_FILES = ('trivy/cache/db/trivy.db', 'trivy/cache/db/metadata.json')
# The fields of a manifest that name the run which published the bundle; the evidence repeats them.
RUN_IDENTITY = ('event', 'ref', 'run_id', 'run_attempt', 'head_sha', 'checker_commit', 'created_at_utc')


class SnapshotCacheError(SecurityDataError):
    """The restored bundle is not a verified bundle of the pinned producer."""


def source_folder(source_id: str) -> str:
    """The directory of one source inside a store; the bundle keeps the layout of the store."""
    return source_id.removeprefix('osv:') if source_id.startswith('osv:') else f'feeds/{source_id}'


def _required_scope(source_id: str) -> set[str]:
    """The coverage scope that every reader of this source requires; the import proves the same one."""
    return {source_id.removeprefix('osv:')} if source_id.startswith('osv:') else {'CVE'}


def load_publisher(root: Path) -> dict | None:
    """Read the pinned producer of trusted snapshots; absent or malformed disables the cache."""
    try:
        raw = (Path(root) / PUBLISHER_FILE).read_bytes()
    except OSError:
        return None
    if len(raw) > 65536:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    if (not isinstance(value, dict) or set(value) != PUBLISHER_KEYS or type(value['schema_version']) is not int
            or value['schema_version'] != SCHEMA_VERSION or value['publisher_id'] != PUBLISHER_ID
            or any(not isinstance(value[name], str) or not _NAME.fullmatch(value[name])
                   or value[name].startswith('/') for name in ('repository', 'branch', 'workflow', 'producer'))):
        return None
    return value


def _instant(value, label):
    try:
        return _timestamp(value)
    except (SecurityDataError, ValueError, TypeError, AttributeError):
        raise SnapshotCacheError(f'{label} is not a timestamp') from None


def _closed_pairs(pairs):
    document = dict(pairs)
    if len(document) != len(pairs):
        raise SnapshotCacheError('a publisher document repeats a key')
    return document


def _json(raw: bytes, label: str):
    """Parse one publisher document; a repeated key or invalid JSON is refused."""
    try:
        return json.loads(raw, object_pairs_hook=_closed_pairs)
    except ValueError:
        raise SnapshotCacheError(f'{label} is not JSON') from None


def verify_manifest(raw: bytes, publisher: dict, *, now: datetime) -> dict:
    """Verify the producer, the schema, the publishing run, the age and the closed file list of one bundle."""
    if len(raw) > MAX_MANIFEST_BYTES:
        raise SnapshotCacheError('publisher manifest exceeds its bound')
    manifest = _json(raw, 'publisher manifest')
    if (not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS
            or type(manifest['schema_version']) is not int or manifest['schema_version'] != SCHEMA_VERSION):
        raise SnapshotCacheError('unsupported publisher manifest schema')
    if any(manifest[name] != publisher[name] for name in IDENTITY):
        raise SnapshotCacheError('publisher manifest was not issued by the pinned producer')
    # Only a push run of the pinned branch writes into the scope that pull request runs read.
    if (manifest['event'] != 'push' or manifest['ref'] != 'refs/heads/' + publisher['branch']
            or not isinstance(manifest['run_id'], str) or not _DIGITS.fullmatch(manifest['run_id'])
            or not isinstance(manifest['run_attempt'], str) or not _DIGITS.fullmatch(manifest['run_attempt'])
            or not isinstance(manifest['head_sha'], str) or not _HEX40.fullmatch(manifest['head_sha'])
            or not isinstance(manifest['checker_commit'], str) or not _HEX40.fullmatch(manifest['checker_commit'])):
        raise SnapshotCacheError('publisher manifest does not name the push run of the base branch')
    age = (now - _instant(manifest['created_at_utc'], 'created_at_utc')).total_seconds()
    if age < -CLOCK_SKEW_SECONDS or age > REUSE_WINDOW_SECONDS:
        raise SnapshotCacheError('publisher manifest is future-dated or older than the reuse window')
    files = manifest['files']
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise SnapshotCacheError('publisher manifest file list is missing or unbounded')
    listed, total = {}, 0
    for row in files:
        if (not isinstance(row, dict) or set(row) != FILE_KEYS or not isinstance(row['path'], str)
                or not _PATH.fullmatch(row['path']) or row['path'].startswith('/')
                or any(part in ('', '.', '..') for part in row['path'].split('/')) or row['path'] in listed
                or type(row['size']) is not int or not 0 <= row['size'] <= MAX_TOTAL_BYTES
                or not isinstance(row['sha256'], str) or not _HEX64.fullmatch(row['sha256'])):
            raise SnapshotCacheError('publisher manifest file entry is malformed')
        listed[row['path']] = row
        total += row['size']
    if total > MAX_TOTAL_BYTES:
        raise SnapshotCacheError('publisher manifest exceeds the bundle byte bound')
    snapshots = manifest['snapshots']
    if not isinstance(snapshots, dict) or not snapshots or not set(snapshots) <= _CACHEABLE:
        raise SnapshotCacheError('publisher manifest snapshots are malformed')
    for source_id, row in snapshots.items():
        if not isinstance(row, dict) or set(row) != SNAPSHOT_KEYS:
            raise SnapshotCacheError('publisher manifest snapshot entry is malformed')
        _instant(row['last_verified_sync_utc'], f'{source_id} last_verified_sync_utc')
        if row['source_published_at'] is not None:
            _instant(row['source_published_at'], f'{source_id} source_published_at')
        pointer, obj = f'data/{source_folder(source_id)}/snapshot.json', f'data/.snapshots/sha256/{row["content_sha256"]}'
        if (not isinstance(row['manifest_sha256'], str) or not _HEX64.fullmatch(row['manifest_sha256'])
                or not isinstance(row['content_sha256'], str) or not _HEX64.fullmatch(row['content_sha256'])
                or type(row['payload_size']) is not int or not 0 < row['payload_size'] <= MAX_TOTAL_BYTES
                or pointer not in listed or obj not in listed or listed[obj]['size'] != row['payload_size']
                or listed[pointer]['sha256'] != row['manifest_sha256']):
            raise SnapshotCacheError('publisher manifest snapshot lacks its pointer or object file')
    trivy = manifest['trivy_db']
    if trivy is not None:
        if (not isinstance(trivy, dict) or set(trivy) != TRIVY_KEYS
                or any(name not in listed for name in TRIVY_FILES)
                or not isinstance(trivy['sha256'], str) or not _HEX64.fullmatch(trivy['sha256'])
                or not isinstance(trivy['metadata_sha256'], str) or not _HEX64.fullmatch(trivy['metadata_sha256'])
                or listed[TRIVY_FILES[0]]['sha256'] != trivy['sha256'] or listed[TRIVY_FILES[1]]['sha256'] != trivy['metadata_sha256']
                or listed[TRIVY_FILES[0]]['size'] != trivy['size'] or listed[TRIVY_FILES[1]]['size'] != trivy['metadata_size']
                or type(trivy['size']) is not int or not 0 < trivy['size'] <= MAX_TOTAL_BYTES
                or type(trivy['metadata_size']) is not int or not 0 < trivy['metadata_size'] <= MAX_TOTAL_BYTES):
            raise SnapshotCacheError('publisher manifest Trivy database entry is malformed')
        _instant(trivy['downloaded_at'], 'downloaded_at')
        _instant(trivy['updated_at'], 'updated_at')
    return manifest


def _read_member(directory: Path, row: dict) -> bytes:
    """Read one listed file without links; size and digest must match the manifest."""
    path = directory / row['path']
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size != row['size'] or opened.st_nlink != 1:
            raise SnapshotCacheError('bundle file is not the listed regular file')
        chunks, remaining = [], row['size'] + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        body = b''.join(chunks)
    except OSError:
        raise SnapshotCacheError('bundle file is missing or unreadable') from None
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if len(body) != row['size'] or hashlib.sha256(body).hexdigest() != row['sha256']:
        raise SnapshotCacheError('bundle file differs from the publisher manifest')
    return body


def _rebuild(directory: Path, manifest: dict, scratch: Path) -> None:
    """Write the verified bytes as a private store: directories 0700, files 0600, no links."""
    for row in manifest['files']:
        body = _read_member(directory, row)
        target = scratch / row['path']
        _private_directory(target.parent)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(body)


def _private_directory(path: Path) -> None:
    """Make one directory level by level, 0700 at every level whatever the umask of the job is.

    mkdir(parents=True) gives the intermediate levels the default mode; under umask 002 they are
    writable by the group, and the store reader refuses such a directory.
    """
    path = Path(path)
    missing, level = [], path
    while not level.exists():
        missing.append(level)
        level = level.parent
    for level in reversed(missing):
        try:
            os.mkdir(level, 0o700)
        except FileExistsError:
            pass


class Trusted:
    """In-process proof that these snapshots came from a verified bundle in this run."""

    def __init__(self, seal, sources: dict, trivy: dict | None, manifest: dict):
        if seal is not _SEAL:
            raise SnapshotCacheError('trusted snapshot proof cannot be made by a caller')
        self._sources = sources
        self._trivy = trivy
        self.manifest = {name: manifest[name] for name in RUN_IDENTITY}

    def source(self, source_id: str) -> dict | None:
        return self._sources.get(source_id)

    @property
    def trivy(self) -> dict | None:
        return self._trivy

    def window(self, evidence: dict | None, now: datetime) -> bool:
        """True while an imported snapshot lies inside the reuse window."""
        if evidence is None:
            return False
        age = (now - _instant(evidence['last_verified_sync_utc'], 'last_verified_sync_utc')).total_seconds()
        return 0 <= age <= REUSE_WINDOW_SECONDS

    def current(self, database: Path, source_id: str, now: datetime) -> dict | None:
        """Evidence of an imported snapshot that is still unchanged and valid in the store of this run."""
        row = self._sources.get(source_id)
        if row is None:
            return None
        try:
            _, evidence = read_snapshot(database, source_id, now=now, required_scope=_required_scope(source_id))
        except (SecurityDataError, OSError, ValueError, TypeError, KeyError):
            return None
        return evidence if evidence.get('manifest_sha256') == row['manifest_sha256'] else None

    def current_trivy(self, tools: Path, now: datetime) -> dict | None:
        """Evidence of an imported Trivy database that is still unchanged and valid in the tools cache."""
        if self._trivy is None:
            return None
        from .security_tools import trivy_database_source
        try:
            evidence = trivy_database_source(tools, now=now)
        except (SecurityDataError, OSError, ValueError, TypeError, KeyError):
            return None
        return evidence if evidence.get('content_sha256') == self._trivy['sha256'] else None


_SEAL = object()


def _absent(status: str, reason: str | None = None) -> dict:
    record = {'kind': 'trusted-snapshot-cache', 'status': 'pass', 'cache': status, 'sources': []}
    if reason is not None:
        record['reason'] = reason[:160]
    return record


def import_bundle(root: Path, database: Path, tools: Path, directory: Path | None, *, now: datetime | None = None) -> tuple:
    """Verify a restored bundle and copy its snapshots into the stores of this run.

    Returns the in-process proof (None when nothing was imported) and a closed
    record for the acquisition list. A defective bundle leaves the stores untouched;
    a source that this run cannot receive is skipped and named in the record.
    """
    if directory is None:
        return None, _absent('absent')
    directory = Path(directory)
    try:
        opened = os.lstat(directory)
    except OSError:
        return None, _absent('absent')
    # A link in place of the restored directory is not the bundle that the restore step wrote.
    if not stat.S_ISDIR(opened.st_mode):
        return None, _absent('untrusted', 'the restored bundle is not a directory')
    current = _clock(now)
    publisher = load_publisher(root)
    if publisher is None:
        return None, _absent('unconfigured')
    try:
        raw = (directory / MANIFEST_NAME).read_bytes()
    except OSError:
        return None, _absent('absent')
    try:
        manifest = verify_manifest(raw, publisher, now=current)
        _private_directory(tools)
        with tempfile.TemporaryDirectory(prefix='snapshot-import-', dir=tools) as temporary:
            scratch = Path(temporary)
            imported, trivy, skipped = _import(directory, manifest, scratch, database, tools, current)
    except (SnapshotCacheError, SecurityDataError, ValueError, TypeError) as exc:
        return None, _absent('untrusted', str(exc))
    except OSError:
        # The stores of this run cannot receive the bundle; the ordinary acquisition reports its own fault.
        return None, _absent('absent', 'the store of this run cannot receive the bundle')
    record = {'kind': 'trusted-snapshot-cache', 'status': 'pass', 'cache': 'imported' if imported or trivy else 'absent',
              'sources': sorted(imported), 'trivy_db': trivy is not None,
              **{name: manifest[name] for name in RUN_IDENTITY}}
    if skipped:
        record['skipped'] = skipped
    return Trusted(_SEAL, imported, trivy, manifest), record


def _closed(directory: Path, manifest: dict) -> None:
    """The bundle directory holds exactly the listed files and the manifest: no link and no extra file."""
    expected = {row['path'] for row in manifest['files']} | {MANIFEST_NAME}
    seen = set()
    for parent, directories, names in os.walk(directory, followlinks=False):
        for name in directories:
            if (Path(parent) / name).is_symlink():
                raise SnapshotCacheError('bundle directory holds a link')
        for name in names:
            path = Path(parent) / name
            if path.is_symlink() or not path.is_file():
                raise SnapshotCacheError('bundle directory holds a link or a special file')
            seen.add(path.relative_to(directory).as_posix())
    if seen != expected:
        raise SnapshotCacheError('bundle directory differs from the publisher manifest')


def _import(directory: Path, manifest: dict, scratch: Path, database: Path, tools: Path, current: datetime) -> tuple:
    """Verify the rebuilt bundle completely, then copy each snapshot that is valid for this run.

    Every check runs before the first write, so a defective bundle leaves the stores untouched.
    """
    _closed(directory, manifest)
    _rebuild(directory, manifest, scratch)
    for source_id, row in manifest['snapshots'].items():
        raw = (scratch / 'data' / source_folder(source_id) / 'snapshot.json').read_bytes()
        document = _json(raw, 'snapshot manifest')
        # The manifest restates the pointer; both must agree before the store accepts the snapshot.
        if (hashlib.sha256(raw).hexdigest() != row['manifest_sha256']
                or any(document.get(name) != row[name] for name in ('content_sha256', 'payload_size'))
                or document.get('acquisition', {}).get('last_verified_sync_utc') != row['last_verified_sync_utc']):
            raise SnapshotCacheError('snapshot manifest differs from the publisher manifest')
    if manifest['trivy_db'] is not None:
        metadata = _json((scratch / TRIVY_FILES[1]).read_bytes(), 'Trivy database metadata')
        if (metadata.get('DownloadedAt') != manifest['trivy_db']['downloaded_at']
                or metadata.get('UpdatedAt') != manifest['trivy_db']['updated_at']):
            raise SnapshotCacheError('Trivy database metadata differs from the publisher manifest')
    imported, skipped = {}, {}
    for source_id in manifest['snapshots']:
        try:
            copy_snapshot(scratch / 'data', database, source_id, now=current,
                          required_scope=_required_scope(source_id))
        except (SecurityDataError, OSError, ValueError, TypeError) as exc:
            # Stale or short of a required scope for this run: the ordinary acquisition covers it, and the record says so.
            skipped[source_id] = (str(exc) or type(exc).__name__)[:80]
            continue
        imported[source_id] = manifest['snapshots'][source_id]
    trivy = None
    if manifest['trivy_db'] is not None:
        # The database is imported only while it is valid for this run; a stale one is downloaded again.
        from .security_tools import trivy_database_source
        try:
            evidence = trivy_database_source(scratch / 'trivy', now=current)
        except (SecurityDataError, OSError, ValueError, TypeError, KeyError):
            evidence = None
        if evidence is not None and evidence.get('content_sha256') == manifest['trivy_db']['sha256']:
            try:
                _install_trivy(scratch, tools)
                trivy = manifest['trivy_db']
            except OSError as exc:
                skipped['trivy-db'] = (str(exc) or 'OSError')[:80]
    return imported, trivy, skipped


def _install_trivy(scratch: Path, tools: Path) -> None:
    """Place the verified Trivy database and its metadata into the tools store: both or neither.

    The files get the modes of an ordinary download, so the scanner reads them under its own user.
    """
    destination = tools / 'cache' / 'db'
    destination.mkdir(mode=0o755, parents=True, exist_ok=True)
    staged = []
    try:
        for name in TRIVY_FILES:
            temporary = destination / ('.' + Path(name).name + '.import')
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
            staged.append(temporary)
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write((scratch / name).read_bytes())
        for temporary in staged:
            # A failed second move leaves a database and a metadata that disagree; the next refresh downloads again.
            os.replace(temporary, destination / temporary.name.removeprefix('.').removesuffix('.import'))
    except OSError:
        for temporary in staged:
            try:
                temporary.unlink()
            except OSError:
                pass
        raise


def _copy(source: Path, relative: str, destination: Path, files: dict) -> bytes:
    """Copy one store file into the bundle and record its size and digest."""
    body = source.read_bytes()
    target = destination / relative
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    target.write_bytes(body)
    os.chmod(target, 0o644)
    files[relative] = {'path': relative, 'size': len(body), 'sha256': hashlib.sha256(body).hexdigest()}
    return body


def build_bundle(database: Path, tools: Path, root: Path, destination: Path, *, job: dict, now: datetime | None = None) -> dict:
    """Collect the valid snapshots of a refreshed store into a bundle directory with its manifest.

    job names the running workflow: event, ref, run_id, run_attempt, head_sha and the commit of
    the checker that refreshed the store. Only a push run of the pinned branch publishes.
    """
    publisher = load_publisher(root)
    if publisher is None:
        raise SnapshotCacheError('the producer of trusted snapshots is not configured')
    if job.get('event') != 'push' or job.get('ref') != 'refs/heads/' + publisher['branch']:
        raise SnapshotCacheError('only a push run of the base branch publishes trusted snapshots')
    if (not isinstance(job.get('run_id'), str) or not _DIGITS.fullmatch(job['run_id'])
            or not isinstance(job.get('run_attempt'), str) or not _DIGITS.fullmatch(job['run_attempt'])
            or not isinstance(job.get('head_sha'), str) or not _HEX40.fullmatch(job['head_sha'])
            or not isinstance(job.get('checker_commit'), str) or not _HEX40.fullmatch(job['checker_commit'])):
        raise SnapshotCacheError('the identity of the publishing run is incomplete')
    current = _clock(now)
    destination = Path(destination)
    if destination.exists():
        raise SnapshotCacheError('the bundle directory already exists')
    files, snapshots = {}, {}
    for source_id in sorted(_CACHEABLE):
        try:
            read_snapshot(database, source_id, now=current, required_scope=_required_scope(source_id))
        except (SecurityDataError, OSError, ValueError, TypeError, KeyError):
            continue  # stale, absent or short of a required scope: nothing is published for the source
        pointer = Path(database) / source_folder(source_id) / 'snapshot.json'
        raw = pointer.read_bytes()
        document = json.loads(raw)
        _copy(pointer, f'data/{source_folder(source_id)}/snapshot.json', destination, files)
        _copy(Path(database) / '.snapshots' / 'sha256' / document['content_sha256'],
              f'data/.snapshots/sha256/{document["content_sha256"]}', destination, files)
        snapshots[source_id] = {'manifest_sha256': hashlib.sha256(raw).hexdigest(),
                                'content_sha256': document['content_sha256'], 'payload_size': document['payload_size'],
                                'last_verified_sync_utc': document['acquisition']['last_verified_sync_utc'],
                                'source_published_at': document['acquisition'].get('source_published_at')}
    trivy = None
    try:
        from .security_tools import trivy_database_source
        evidence = trivy_database_source(tools, now=current)
        metadata = tools / 'cache/db/metadata.json'
        document = json.loads(metadata.read_bytes())
        for name in TRIVY_FILES:
            _copy(tools / Path(name).relative_to('trivy'), name, destination, files)
        trivy = {'sha256': evidence['content_sha256'], 'size': evidence['payload_size'],
                 'metadata_sha256': files[TRIVY_FILES[1]]['sha256'], 'metadata_size': files[TRIVY_FILES[1]]['size'],
                 'downloaded_at': document['DownloadedAt'], 'updated_at': document['UpdatedAt']}
    except (SecurityDataError, OSError, ValueError, TypeError, KeyError):
        pass  # absent or stale for this run: the ordinary acquisition downloads the database
    if not snapshots and trivy is None:
        raise SnapshotCacheError('the refreshed store holds no valid snapshot')
    manifest = {'schema_version': SCHEMA_VERSION, **{name: publisher[name] for name in IDENTITY},
                'created_at_utc': current.isoformat(), **job, 'snapshots': snapshots, 'trivy_db': trivy,
                'files': [files[name] for name in sorted(files)]}
    raw = json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
    (destination / MANIFEST_NAME).write_bytes(raw)
    os.chmod(destination / MANIFEST_NAME, 0o644)
    return manifest


def read_bundle(directory: Path) -> dict:
    """Read the manifest of a bundle directory."""
    return _json((Path(directory) / MANIFEST_NAME).read_bytes(), 'publisher manifest')


def release_bundle(directory: Path, uid: int, gid: int) -> int:
    """Hand a built bundle to the user of the job: directories 0755, files 0644, owned by uid and gid.

    The save step of the workflow reads the bundle as that user; the checker that built it ran
    as root. Returns the size of the bundle in bytes.
    """
    if type(uid) is not int or type(gid) is not int or uid <= 0 or gid <= 0:
        raise SnapshotCacheError('the user of the job is unknown')
    directory = Path(directory)
    expected = {row['path'] for row in read_bundle(directory)['files']} | {MANIFEST_NAME}
    total = 0
    for parent, directories, names in os.walk(directory, followlinks=False):
        for name in directories:
            path = Path(parent) / name
            if path.is_symlink():
                raise SnapshotCacheError('bundle directory holds a link')
            os.chown(path, uid, gid)
            os.chmod(path, 0o755)
        for name in names:
            path = Path(parent) / name
            if path.is_symlink() or path.relative_to(directory).as_posix() not in expected:
                raise SnapshotCacheError('bundle directory differs from the publisher manifest')
            os.chown(path, uid, gid)
            os.chmod(path, 0o644)
            total += path.stat().st_size
    os.chown(directory, uid, gid)
    os.chmod(directory, 0o755)
    return total


