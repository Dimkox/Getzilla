"""Trusted security snapshot cache (GZDEV-422).

A pull request run downloads the OSV, KEV and EPSS snapshots and the Trivy database again on
every run. The cache service of GitHub Actions keeps an entry in the scope of the branch of the
run that wrote it: a pull request run reads the scope of its base branch and writes only its own
scope. The push run of the base branch publishes one bundle after its ordinary refresh; a pull
request run restores the newest bundle and reuses a snapshot without a download only when this
process imported it from a verified bundle and it lies inside the reuse window.

A restored bundle is untrusted data until its manifest names the pinned producer and every listed
file matches its size and digest. Every imported snapshot keeps its original acquisition time, so
the freshness rules of each source stay in force. A store that somebody placed on disk before the
run grants no reuse. No signature, secret or permission is involved: the scope of the cache service
is the trust boundary, and the evidence names the run that published the bundle.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime
from pathlib import Path

from .security_data import (OSV_ECOSYSTEMS, SecurityDataError, _clock, _timestamp, copy_snapshot,
                            read_snapshot)

PUBLISHER_FILE = '.getzilla/config/security-snapshot-publisher.json'
PUBLISHER_ID = 'getzilla-security-snapshots-v1'
MANIFEST_NAME = 'publisher-manifest.json'
SCHEMA_VERSION = 1
# The key names the push run of the base branch that wrote the entry; the version closes the namespace.
CACHE_KEY_PREFIX = 'getzilla-security-snapshots-v1-'
CACHE_VERSION = 'getzilla-security-snapshots-v1'
# Bounds of one bundle, of its archive and of the unpacked bytes.
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_FILES = 64
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
# The service accepts at most this many bytes in one upload request.
UPLOAD_CHUNK_BYTES = 32 * 1024 * 1024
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
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(body)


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
    record for the acquisition list. Any defect leaves the stores untouched.
    """
    current = _clock(now)
    publisher = load_publisher(root)
    if publisher is None:
        return None, _absent('unconfigured')
    if directory is None:
        return None, _absent('absent')
    directory = Path(directory)
    try:
        raw = (directory / MANIFEST_NAME).read_bytes()
    except OSError:
        return None, _absent('absent')
    try:
        manifest = verify_manifest(raw, publisher, now=current)
        tools.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='snapshot-import-', dir=tools) as temporary:
            scratch = Path(temporary)
            imported = _import(directory, manifest, scratch, database, tools, current)
    except (SnapshotCacheError, SecurityDataError, ValueError, TypeError) as exc:
        return None, _absent('untrusted', str(exc))
    imported, trivy = imported
    record = {'kind': 'trusted-snapshot-cache', 'status': 'pass', 'cache': 'imported' if imported or trivy else 'absent',
              'sources': sorted(imported), 'trivy_db': trivy is not None,
              **{name: manifest[name] for name in RUN_IDENTITY}}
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
    imported = {}
    for source_id in manifest['snapshots']:
        try:
            copy_snapshot(scratch / 'data', database, source_id, now=current,
                          required_scope=_required_scope(source_id))
        except (SecurityDataError, OSError, ValueError, TypeError):
            continue  # stale or short of a required scope for this run: the ordinary acquisition covers it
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
            destination = tools / 'cache' / 'db'
            destination.mkdir(mode=0o700, parents=True, exist_ok=True)
            for name in TRIVY_FILES:
                target = destination / Path(name).name
                descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write((scratch / name).read_bytes())
            trivy = manifest['trivy_db']
    return imported, trivy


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


def build_archive(directory: Path) -> bytes:
    """Pack a bundle directory into one deterministic gzip archive of regular files with relative paths."""
    manifest = read_bundle(directory)
    buffer = io.BytesIO()
    # A fixed time keeps the archive of one bundle identical across runs, so its digest is evidence.
    with gzip.GzipFile(fileobj=buffer, mode='wb', mtime=0) as compressed, \
            tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
        for row in manifest['files']:
            path = Path(directory) / row['path']
            info = tarfile.TarInfo(row['path'])
            info.size, info.mode, info.type, info.mtime = row['size'], 0o644, tarfile.REGTYPE, 0
            with path.open('rb') as stream:
                archive.addfile(info, stream)
        info = tarfile.TarInfo(MANIFEST_NAME)
        raw = (Path(directory) / MANIFEST_NAME).read_bytes()
        info.size, info.mode, info.type, info.mtime = len(raw), 0o644, tarfile.REGTYPE, 0
        archive.addfile(info, io.BytesIO(raw))
    data = buffer.getvalue()
    if len(data) > MAX_ARCHIVE_BYTES:
        raise SnapshotCacheError('bundle archive exceeds its bound')
    return data


def _unpack(data: bytes) -> bytes:
    """Decompress one gzip archive completely inside the bound; a damaged stream or a tail is refused."""
    engine = zlib.decompressobj(wbits=31)
    try:
        raw = engine.decompress(data, MAX_TOTAL_BYTES + 1)
        raw += engine.flush()
    except zlib.error:
        raise SnapshotCacheError('bundle archive is damaged') from None
    if len(raw) > MAX_TOTAL_BYTES or not engine.eof or engine.unused_data or engine.unconsumed_tail:
        raise SnapshotCacheError('bundle archive is damaged or exceeds the bundle bound')
    return raw


def extract_archive(data: bytes, destination: Path) -> dict:
    """Unpack a bundle archive into a new directory: regular files only, relative closed paths, bounded."""
    if len(data) > MAX_ARCHIVE_BYTES:
        raise SnapshotCacheError('bundle archive exceeds its bound')
    destination = Path(destination)
    raw = _unpack(data)
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        total, seen = 0, set()
        for member in archive:
            if (member.name in seen or not (member.isdir() or member.isreg())
                    or member.name.startswith('/') or any(part in ('', '.', '..') for part in member.name.rstrip('/').split('/'))
                    or not _PATH.fullmatch(member.name.rstrip('/'))):
                raise SnapshotCacheError('bundle archive holds a link, a device or an unsafe path')
            seen.add(member.name)
            if member.isdir():
                continue
            total += member.size
            if member.size > MAX_TOTAL_BYTES or total > MAX_TOTAL_BYTES or len(seen) > MAX_FILES + 8:
                raise SnapshotCacheError('bundle archive exceeds the bundle bound')
            # The pipeline reads the bundle after it dropped its privileges: ordinary modes, no write for others.
            target = destination / member.name
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open('wb') as stream:
                stream.write(source.read(member.size + 1))
            target.chmod(0o644)
    if not (destination / MANIFEST_NAME).is_file():
        raise SnapshotCacheError('bundle archive holds no publisher manifest')
    return read_bundle(destination)


class CacheService:
    """The cache service of the job: lookup, download, reserve, upload and commit (replaceable adapter).

    The service is addressed as the runner exposes it to this job. Its token never appears in a
    message, a record or an exception.
    """

    def __init__(self, url: str | None, token: str | None, *, timeout: float = 120.0, opener=None):
        if not url or not token or not url.startswith('https://'):
            raise SnapshotCacheError('the cache service of the job is not configured')
        self.url = url if url.endswith('/') else url + '/'
        self.token = token
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen

    @classmethod
    def from_environment(cls, environ=None, **options):
        environ = os.environ if environ is None else environ
        try:
            return cls(environ.get('ACTIONS_CACHE_URL'), environ.get('ACTIONS_RUNTIME_TOKEN'), **options)
        except SnapshotCacheError:
            return None

    def _call(self, method: str, resource: str, *, body: bytes | None = None, headers: dict | None = None):
        request = urllib.request.Request(self.url + '_apis/artifactcache/' + resource, data=body, method=method)
        request.add_header('Authorization', 'Bearer ' + self.token)
        request.add_header('Accept', 'application/json;api-version=6.0-preview.1')
        if body is not None:
            request.add_header('Content-Type', 'application/json')
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            return self._open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            return exc
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            raise SnapshotCacheError('the cache service is unreachable') from None

    def lookup(self, keys: list[str]) -> dict | None:
        """Return the newest entry that matches the keys, or None when the service has none."""
        query = urllib.parse.urlencode({'keys': ','.join(keys), 'version': CACHE_VERSION})
        response = self._call('GET', 'cache?' + query)
        with response:
            status = getattr(response, 'status', getattr(response, 'code', None))
            if status == 204:
                return None
            if status != 200:
                raise SnapshotCacheError(f'the cache service answered {status} to the lookup')
            document = json.loads(response.read(MAX_MANIFEST_BYTES + 1))
        location = document.get('archiveLocation')
        if not isinstance(location, str) or not location.startswith('https://'):
            raise SnapshotCacheError('the cache service named no archive location')
        return {'key': document.get('cacheKey'), 'archive_location': location}

    def download(self, location: str) -> bytes:
        """Download one archive; the signed location authorizes the read, the bound closes it."""
        request = urllib.request.Request(location, method='GET')
        try:
            with self._open(request, timeout=self.timeout) as response:
                status = getattr(response, 'status', getattr(response, 'code', None))
                data = response.read(MAX_ARCHIVE_BYTES + 1)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            raise SnapshotCacheError('the bundle archive is unreachable') from None
        if status != 200:
            raise SnapshotCacheError(f'the cache service answered {status} to the archive download')
        if len(data) > MAX_ARCHIVE_BYTES:
            raise SnapshotCacheError('bundle archive exceeds its bound')
        return data

    def reserve(self, key: str, size: int) -> int | None:
        """Reserve one entry; None when the key exists already (the service keeps the first entry)."""
        body = json.dumps({'key': key, 'version': CACHE_VERSION, 'cacheSize': size}).encode('ascii')
        response = self._call('POST', 'caches', body=body)
        with response:
            status = getattr(response, 'status', getattr(response, 'code', None))
            raw = response.read(MAX_MANIFEST_BYTES)
        if status == 409:
            return None
        if status != 201:
            raise SnapshotCacheError(f'the cache service answered {status} to the reservation')
        identifier = json.loads(raw).get('cacheId')
        if type(identifier) is not int or identifier <= 0:
            raise SnapshotCacheError('the cache service named no entry')
        return identifier

    def upload(self, identifier: int, data: bytes) -> None:
        """Upload the archive in bounded chunks and commit the entry."""
        resource = f'caches/{identifier}'
        for start in range(0, len(data), UPLOAD_CHUNK_BYTES):
            chunk = data[start:start + UPLOAD_CHUNK_BYTES]
            response = self._call('PATCH', resource, body=chunk, headers={
                'Content-Type': 'application/octet-stream',
                'Content-Range': f'bytes {start}-{start + len(chunk) - 1}/*'})
            with response:
                status = getattr(response, 'status', getattr(response, 'code', None))
            if status not in (200, 201, 204):
                raise SnapshotCacheError(f'the cache service answered {status} during the upload')
        response = self._call('POST', resource, body=json.dumps({'size': len(data)}).encode('ascii'))
        with response:
            status = getattr(response, 'status', getattr(response, 'code', None))
        if status != 201:
            raise SnapshotCacheError(f'the cache service answered {status} to the commit')


def cache_key(run_id: str) -> str:
    if not isinstance(run_id, str) or not _DIGITS.fullmatch(run_id):
        raise SnapshotCacheError('the run id of the job is missing')
    return CACHE_KEY_PREFIX + run_id


def restore(service: CacheService, run_id: str, destination: Path) -> dict:
    """Restore the newest bundle of the base scope; a miss, a defect or an unreachable service is a plain miss."""
    record = {'kind': 'trusted-snapshot-cache-restore', 'status': 'pass', 'cache': 'absent'}
    if service is None:
        record.update(cache='unconfigured', reason='the job exposes no cache service')
        return record
    destination = Path(destination)
    created = False
    try:
        entry = service.lookup([cache_key(run_id), CACHE_KEY_PREFIX])
        if entry is None:
            return record
        data = service.download(entry['archive_location'])
        if destination.exists():
            raise SnapshotCacheError('the restore directory already exists')
        destination.mkdir(mode=0o755, parents=True)
        created = True
        manifest = extract_archive(data, destination)
    except (SnapshotCacheError, SecurityDataError, ValueError, TypeError, OSError, tarfile.TarError) as exc:
        # A defective archive leaves nothing behind; a directory that existed before is not touched.
        if created:
            shutil.rmtree(destination, ignore_errors=True)
        record.update(cache='untrusted', reason=str(exc)[:160] if isinstance(exc, SnapshotCacheError) else type(exc).__name__)
        return record
    record.update(cache='restored', **{name: manifest[name] for name in RUN_IDENTITY})
    return record


def publish(service: CacheService, database: Path, tools: Path, root: Path, scratch: Path, *, job: dict,
            now: datetime | None = None) -> dict:
    """Build the bundle of a refreshed store and save it as one entry; the first entry of a key stays."""
    if service is None:
        raise SnapshotCacheError('the job exposes no cache service')
    scratch = Path(scratch)
    bundle = scratch / 'bundle'
    manifest = build_bundle(database, tools, root, bundle, job=job, now=now)
    data = build_archive(bundle)
    key = cache_key(job['run_id'])
    record = {'kind': 'trusted-snapshot-cache-publish', 'status': 'pass', 'key': key, 'archive_bytes': len(data),
              'archive_sha256': hashlib.sha256(data).hexdigest(), 'sources': sorted(manifest['snapshots']),
              'trivy_db': manifest['trivy_db'] is not None, **{name: manifest[name] for name in RUN_IDENTITY}}
    identifier = service.reserve(key, len(data))
    if identifier is None:
        return {**record, 'cache': 'kept'}
    service.upload(identifier, data)
    return {**record, 'cache': 'saved'}
