"""Bounded local OCI image inputs. No registry, daemon, extraction or execution.

OCI and standard Docker2 graph bytes retain their original media and digests.
Only OCI tar/gzip and Docker2 gzip layers are supported; foreign layers refuse.
Selected index graphs must be locally complete. A private singleton layout
prevents the pinned scanner's nested-index first-child selection behavior.
The private staging directory is a trusted workflow boundary, not isolation
from a hostile process with the same operating-system identity.
"""
from contextlib import contextmanager, nullcontext
import gzip
import hashlib
from . import security_image_authority as authority
from .security_image_authority import CI_BYTES as CI_BYTES, CI_MEMORY as CI_MEMORY
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import tarfile
import tempfile
import time
from typing import NamedTuple

INDEX = 'application/vnd.oci.image.index.v1+json'
MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
CONFIG = 'application/vnd.oci.image.config.v1+json'
TAR = 'application/vnd.oci.image.layer.v1.tar'
GZIP = TAR + '+gzip'
DOCKER_INDEX = 'application/vnd.docker.distribution.manifest.list.v2+json'
DOCKER_MANIFEST = 'application/vnd.docker.distribution.manifest.v2+json'
DOCKER_CONFIG = 'application/vnd.docker.container.image.v1+json'
DOCKER_GZIP = 'application/vnd.docker.image.rootfs.diff.tar.gzip'
INDEX_MEDIA = frozenset({INDEX, DOCKER_INDEX})
MANIFEST_MEDIA = frozenset({MANIFEST, DOCKER_MANIFEST})
LAYER_MEDIA = frozenset({TAR, GZIP, DOCKER_GZIP})
OPAQUE_ATTESTATION = 'application/vnd.in-toto+json'
LIMITS = {'max_images': 512, 'max_compressed_bytes': 512 * 1024 * 1024,
          'max_unpacked_bytes': 512 * 1024 * 1024, 'max_storage_bytes': 512 * 1024 * 1024,
          'max_manifest_bytes': 16 * 1024 * 1024, 'max_layers': 10000, 'deadline_seconds': 1500}
_MAX_TAR_ENTRIES = 100000
_MEASUREMENT_CEILING = 1_000_000
# The worker fault line is nested into the fault line of the supervisor; both share
# one 4096-byte IPC bound with the rest of the fault. The measurement keeps a fixed
# share of it and carries no layer content.
_MEASUREMENT_BYTES = 2048
_MEASUREMENT_KEYS = frozenset({'status', 'prior', 'images', 'omitted'})
_IMPORT_STAGES = frozenset({'base', 'import', 'declare', 'refresh', 'evaluate', 'reimport'})
_ENTRY_STAGES = _IMPORT_STAGES | {'member-read', 'component-read'}


def active_limits():
    """JSON is a declaration; only the existing measured native job raises bounds."""
    limits = dict(LIMITS)
    if authority.measured_ci_profile():
        for key in ('max_compressed_bytes', 'max_unpacked_bytes', 'max_storage_bytes'):
            limits[key] = CI_BYTES
    return limits

HEX = re.compile(r'sha256:[0-9a-f]{64}\Z')
REFERENCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}\Z')
_PROOF = object()
_LAYER_FACT_SEAL = object()
_LAYER_CACHE_MAX = 1024


class OCIError(ValueError):
    """Fixed local diagnostics contain no raw image/config/private path values."""
    def __init__(self, *args, detail=None):
        super().__init__(*args)
        self.detail = _bound_detail(detail) if detail is not None else {}


_BOUND_LIMITS = {'compressed': 'max_compressed_bytes', 'unpacked': 'max_unpacked_bytes',
                 'storage': 'max_storage_bytes', 'layers': 'max_layers',
                 'expanded': 'max_unpacked_bytes', 'entries': 'max_tar_entries'}
_BOUND_PHASES = {'compressed': {'budget-charge', 'layout-json', 'blob-compressed', 'member-read', 'component-read'},
                 'unpacked': {'budget-charge', 'layer-decoded', 'attestation-bytes', 'layer-cached-unpacked'},
                 'storage': {'budget-charge', 'blob-storage', 'scanner-entrypoint'},
                 'layers': {'budget-charge', 'layer-count', 'attestation-count'},
                 'entries': {'budget-charge', 'tar-entries'},
                 'expanded': {'budget-charge', 'tar-expanded', 'layer-cached-expanded'}}
_BOUND_KEYS = {'dimension', 'oci_phase', 'limit_name', 'before', 'charge', 'attempted', 'limit',
               'profile_compressed', 'profile_unpacked', 'profile_storage', 'image_ordinal'}


def _unpacked_detail(base, report):
    """Only accepted bytes from the failing ledger. No source paths or free text."""
    invalid = OCIError('Invalid OCI unpacked measurement')
    if (base['dimension'] != 'unpacked' or type(report) is not dict
            or set(report) != {'origin', 'stage', 'stages', 'phases', 'images', 'omitted', 'omitted_bytes'}
            or type(report['origin']) is not str or report['origin'] not in _IMPORT_STAGES
            or type(report['stage']) is not str or report['stage'] not in {report['origin'], 'member-read', 'component-read'}
            or type(report['omitted']) is not int or not 0 <= report['omitted'] <= LIMITS['max_layers']
            or type(report['omitted_bytes']) is not int or not 0 <= report['omitted_bytes'] <= base['before']
            or not report['omitted'] and report['omitted_bytes']):
        raise invalid
    for name, keys in (('stages', _ENTRY_STAGES), ('phases', _BOUND_PHASES['unpacked'])):
        counts = report[name]
        if (type(counts) is not dict or not counts.keys() <= keys
                or any(type(n) is not int or n < 0 for n in counts.values())
                or sum(counts.values()) != base['before']):
            raise invalid
    rows = report['images']
    if type(rows) is not list or not 1 <= len(rows) <= LIMITS['max_images']:
        raise invalid
    seen, amounts = set(), {}
    for row in rows:
        if (type(row) is not list or len(row) != 6 or type(row[0]) is not str or row[0] not in _IMPORT_STAGES
                or type(row[1]) is not int or not 0 <= row[1] < LIMITS['max_images']
                or type(row[2]) is not str or not HEX.fullmatch(row[2])
                or any(type(n) is not int or n < 0 for n in row[3:]) or tuple(row[:3]) in seen):
            raise invalid
        seen.add(tuple(row[:3]))
        for stage, count in zip((row[0], 'member-read', 'component-read'), row[3:]):
            amounts[stage] = amounts.get(stage, 0) + count
    if (rows[0][:2] != [report['origin'], base['image_ordinal']]
            or any(count > report['stages'].get(stage, 0) for stage, count in amounts.items())
            or sum(amounts.values()) + report['omitted_bytes'] != base['before']
            or len(canonical(report)) > _MEASUREMENT_BYTES):
        raise invalid
    return dict(base, unpacked_measurement=report)


class _Unpacked:
    """One per byte ledger. The base and catalog can both have ordinal zero."""
    def __init__(self):
        self.context = None
        self.images = {}
        self.stages = {}
        self.phases = {}

    def begin(self, origin, stage, digests):
        previous = self.context
        self.context = origin, stage, digests
        return previous

    def _row(self, ordinal):
        origin, stage, digests = self.context
        key = (origin, ordinal, digests[ordinal])
        return self.images.setdefault(key, [*key, 0, 0, 0])

    def accept(self, ordinal, phase, size):
        if self.context is None or not size:
            return
        origin, stage, _ = self.context
        self._row(ordinal)[3 if stage == origin else 4 if stage == 'member-read' else 5] += size
        self.stages[stage] = self.stages.get(stage, 0) + size
        self.phases[phase] = self.phases.get(phase, 0) + size

    def report(self, ordinal, before):
        origin, stage, _ = self.context
        crossing = self._row(ordinal)
        result = dict(origin=origin, stage=stage, stages=dict(self.stages), phases=dict(self.phases),
                      images=[], omitted=len(self.images), omitted_bytes=before)
        # Keep the crossing row even if it has no accepted bytes. Leave room
        # for JSON whitespace, preparation metadata and both IPC envelopes.
        for row in [crossing, *(r for r in self.images.values() if r is not crossing)]:
            if len(canonical(result)) + len(canonical(row)) + 1 > _MEASUREMENT_BYTES - 256:
                break
            result['images'].append(row.copy())
            result['omitted'] -= 1
            result['omitted_bytes'] -= sum(row[3:])
        return result


def _bound_detail(value):
    """Validate refusal-only observations; these fields grant no profile authority."""
    if type(value) is dict and set(value) == _BOUND_KEYS | {'unpacked_measurement'}:
        base = _bound_detail({k: v for k, v in value.items() if k != 'unpacked_measurement'})
        return _unpacked_detail(base, value['unpacked_measurement'])
    if type(value) is dict and set(value) == _BOUND_KEYS | {'entry_measurement'}:
        base = _bound_detail({k: v for k, v in value.items() if k != 'entry_measurement'})
        observation = value['entry_measurement']
        job = type(observation) is dict and 'stages' in observation
        keys = _MEASUREMENT_KEYS | {'stages', 'stage', 'omitted_entries'} if job else _MEASUREMENT_KEYS
        if (base['dimension'] != 'entries' or type(observation) is not dict
                or set(observation) != keys
                or observation['status'] not in ('complete', 'partial')
                or type(observation['prior']) is not int or not 0 <= observation['prior'] <= _MAX_TAR_ENTRIES
                or type(observation['omitted']) is not int or not 0 <= observation['omitted'] <= LIMITS['max_images']
                or len(canonical(observation)) > _MEASUREMENT_BYTES):
            raise OCIError('Invalid OCI entry measurement')
        rows = observation['images']
        if (type(rows) is not list or not 1 <= len(rows) <= LIMITS['max_images']
                or len(rows) + observation['omitted'] > LIMITS['max_images']
                or any(type(row) is not list or len(row) != 3 or type(row[0]) is not str
                       or not re.fullmatch(r'python|postgres|docker|other|build-[0-9a-f]{16}', row[0])
                       or type(row[1]) is not str
                       or not re.fullmatch(r'sha256:[0-9a-f]{64}', row[1])
                       or type(row[2]) is not int or row[2] < 0 for row in rows)):
            raise OCIError('Invalid OCI entry measurement')
        count = sum(row[2] for row in rows)
        if job:
            stages, stage = observation['stages'], observation['stage']
            omitted = observation['omitted_entries']
            if (type(stages) is not dict or not stages.keys() <= _ENTRY_STAGES
                    or type(stage) is not str or stage not in _IMPORT_STAGES or stage not in stages
                    or any(type(n) is not int or n < 0 for n in stages.values()) or not stages[stage]
                    or type(omitted) is not int or omitted < 0 or omitted and not observation['omitted']
                    or observation['prior'] + count + omitted != sum(stages.values())):
                raise OCIError('Invalid OCI entry measurement')
            count += omitted
        if not _MAX_TAR_ENTRIES < observation['prior'] + count <= _MEASUREMENT_CEILING:
            raise OCIError('Invalid OCI entry measurement')
        return dict(base, entry_measurement=observation)
    if type(value) is not dict or set(value) != _BOUND_KEYS:
        raise OCIError('Invalid OCI bound diagnostic')
    dimension = value['dimension']
    if (type(dimension) is not str or dimension not in _BOUND_LIMITS
            or type(value['oci_phase']) is not str or value['oci_phase'] not in _BOUND_PHASES[dimension]
            or type(value['limit_name']) is not str or value['limit_name'] != _BOUND_LIMITS[dimension]):
        raise OCIError('Invalid OCI bound diagnostic')
    numbers = ('before', 'charge', 'attempted', 'limit', 'profile_compressed', 'profile_unpacked', 'profile_storage')
    if (any(type(value[key]) is not int or not 0 <= value[key] < 2 ** 63 for key in numbers)
            or any(not 0 < value[key] <= CI_BYTES for key in numbers[4:])
            or type(value['image_ordinal']) is not int or not -1 <= value['image_ordinal'] < 512
            or not 0 <= value['before'] <= value['limit'] < value['attempted']
            or value['before'] + value['charge'] != value['attempted']):
        raise OCIError('Invalid OCI bound diagnostic')
    expected = (value['profile_' + ('unpacked' if dimension == 'expanded' else dimension)]
                if dimension in {'compressed', 'unpacked', 'storage', 'expanded'} else
                _MAX_TAR_ENTRIES if dimension == 'entries' else value['limit'])
    if value['limit'] != expected or not 0 < value['limit'] <= (10000 if dimension == 'layers' else 2 ** 63 - 1):
        raise OCIError('Invalid OCI bound diagnostic')
    return dict(value)


def _cause(error):
    """Class name of a fault with its errno and, for an HTTP error, its status; no text of the cause."""
    cause = type(error).__name__
    if isinstance(error, OSError) and error.errno is not None:
        cause += ' errno ' + str(error.errno)
    status = getattr(error, 'code', None)
    if type(status) is int and 100 <= status <= 599:
        cause += ' code ' + str(status)
    return cause


def bound_fault(error):
    if type(error) is not OCIError:
        return {}
    try:
        return _bound_detail(error.detail)
    except (OCIError, AttributeError, TypeError):
        return {}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _pairs(values):
    result = {}
    for key, value in values:
        if key in result:
            raise OCIError('Duplicate OCI JSON key')
        result[key] = value
    return result


def document(raw):
    try:
        result = json.loads(raw, object_pairs_hook=_pairs,
                            parse_constant=lambda _: (_ for _ in ()).throw(OCIError('Nonfinite OCI JSON')))
        if not isinstance(result, dict):
            raise OCIError('OCI object required')
        return result
    except (UnicodeError, ValueError, RecursionError):
        raise OCIError('Invalid OCI JSON') from None


def _profile(profile):
    ceiling = active_limits()
    if (not isinstance(profile, dict) or set(profile) != set(LIMITS) | {'images', 'platform'}
            or profile['platform'] not in {'linux/amd64', 'linux/arm64'}
            or any(type(profile[k]) is not int or not 0 < profile[k] <= n for k, n in ceiling.items())):
        raise OCIError('Unsupported or oversized OCI profile')


class _Budget:
    def __init__(self, profile):
        _profile(profile)
        self.profile = profile
        self._native = None
        self._guard = None
        if any(profile[key] > LIMITS[key] for key in LIMITS):
            self._native = authority
            self._guard = self._native._GUARD
        self.entry_measurement = None
        self.entry_refusal = None
        self._job = None
        # A diagnostic of the completed job or standalone import, never authority.
        self.entry_report = None
        self.image_ordinal = -1
        self._layer_facts = {}
        self._component_proof_bytes = 0
        self.unpacked = _Unpacked()
        self.deadline = time.monotonic() + profile['deadline_seconds']
        self.totals = dict(compressed=0, unpacked=0, storage=0, layers=0, entries=0, expanded=0)

    def tick(self):
        if self._native is not None and self._native._GUARD is not self._guard:
            raise OCIError('CI image profile lifetime ended')
        if time.monotonic() >= self.deadline:
            raise OCIError('OCI deadline exceeded')

    def charge(self, key, size, *, phase='budget-charge'):
        self.tick()
        limit = {'compressed': 'max_compressed_bytes', 'unpacked': 'max_unpacked_bytes',
                 'storage': 'max_storage_bytes', 'layers': 'max_layers', 'expanded': 'max_unpacked_bytes'}.get(key)
        ceiling = self.profile[limit] if limit else _MAX_TAR_ENTRIES
        if type(size) is not int or size < 0:
            raise OCIError('Aggregate OCI resource bound exceeded')
        totals = self._job.totals if self._job is not None and key == 'entries' else self.totals
        measuring = self.entry_measurement is not None and key == 'entries' and phase == 'tar-entries' and size == 1
        if measuring and self.entry_refusal is not None:
            if totals[key] >= _MEASUREMENT_CEILING:
                raise OCIError('OCI diagnostic entry ceiling reached')
            ceiling = _MEASUREMENT_CEILING
        if totals[key] + size > ceiling:
            detail = dict(dimension=key, oci_phase=phase, limit_name=_BOUND_LIMITS[key],
                          before=totals[key], charge=size, attempted=totals[key] + size, limit=ceiling,
                          profile_compressed=self.profile['max_compressed_bytes'],
                          profile_unpacked=self.profile['max_unpacked_bytes'],
                          profile_storage=self.profile['max_storage_bytes'], image_ordinal=self.image_ordinal)
            if key == 'unpacked' and self.unpacked.context is not None:
                detail['unpacked_measurement'] = self.unpacked.report(self.image_ordinal, totals[key])
            try:
                detail = _bound_detail(detail)
            except OCIError:
                raise OCIError('Aggregate OCI resource bound exceeded') from None
            refusal = OCIError(f'Aggregate OCI resource bound exceeded: {key} {detail["attempted"]}>{ceiling} ({phase})',
                           detail=detail)
            if not measuring:
                # Site-package probes and scanners can catch ValueError. Keep
                # the first job limit refusal through the end of the context.
                # An earlier TAR refusal is still collecting its partial measurement.
                if (key == 'unpacked' and self.entry_refusal is None
                        and self._job is not None and self._job.refusal is None):
                    self._job.refusal = refusal
                raise refusal
            self.entry_refusal = refusal
        if measuring:
            self.entry_measurement['images'][self.image_ordinal][2] += 1
        if key == 'unpacked':
            self.unpacked.accept(self.image_ordinal, phase, size)
        totals[key] += size


class _EntryJob:
    """Only TAR facts and the entry counter span independent import ledgers."""

    def __init__(self, budget):
        self.totals = budget.totals
        self.unverified = set()
        self.proof_bytes = 0
        self.images = {}
        self.stages = {}
        self.status = 'complete'
        self.refusal = None

    def register_stage(self, stage):
        if self.refusal is not None:
            raise self.refusal
        if stage not in _IMPORT_STAGES:
            raise OCIError('Unknown OCI import stage')
        self.stages.setdefault(stage, 0)

    def report(self):
        return dict(status=self.status, prior=0, images=list(self.images.values()), omitted=0,
                    stages=dict(self.stages))


@contextmanager
def _entry_job(budget):
    job = budget._job = _EntryJob(budget)
    try:
        yield
        if job.refusal is None:
            budget.entry_report = job.report()
    finally:
        budget._layer_facts.clear()
        job.unverified.clear()
        budget._job = None
        # A scanner can turn ValueError into a gap. It cannot admit an over-budget job.
        if job.refusal is not None:
            raise job.refusal


def _bounded_observation(observation, crossing=None):
    """Keep the first offending image and all stage totals in a large job fault."""
    rows = observation['images']
    kept = [row for row in rows if row[2]]
    result = dict(observation, images=kept, omitted=len(rows) - len(kept))
    if len(canonical(result)) <= _MEASUREMENT_BYTES:
        return result
    if crossing is not None:
        return dict(result, images=[crossing], omitted=len(rows) - 1,
                    omitted_entries=sum(row[2] for row in rows) - crossing[2])
    return None


@contextmanager
def _measure_import_entries(budget, records, enabled, stage='import'):
    # Finish bounded diagnostics, then raise before yielding any verified images.
    job = budget._job
    if job is not None:
        job.register_stage(stage)
    elif not enabled or not 1 <= len(records) <= LIMITS['max_images']:
        yield None
        return
    rows = []
    for record in records:
        name, digest = record['reference'].rsplit('@', 1)
        name = name.removeprefix('getzilla.local/').split(':', 1)[0]
        if re.fullmatch(r'build-[0-9a-f]{64}', name):
            name = name[:22]  # the recipe prefix; the digest column keeps the full identity
        label = name if re.fullmatch(r'python|postgres|docker|build-[0-9a-f]{16}', name) else 'other'
        rows.append([label, digest, 0])
    totals = budget.totals if job is None else job.totals
    observation = dict(status='partial', prior=totals['entries'], images=rows, omitted=0)
    budget.entry_measurement = observation
    previous = budget.unpacked.begin(stage, stage, [row[1] for row in rows])
    try:
        yield observation
        observation['status'] = 'complete'
    finally:
        budget.unpacked.context = previous
        refusal = budget.entry_refusal
        budget.entry_refusal = budget.entry_measurement = None
        if job is not None:
            # A scanner may catch an interrupted import. Later imports cannot complete its measurement.
            if observation['status'] == 'partial':
                job.status = 'partial'
            job.stages[stage] += totals['entries'] - observation['prior']
            for record, row in zip(records, rows):
                summary = job.images.setdefault(record['reference'], [row[0], row[1], 0])
                summary[2] += row[2]
        if refusal is not None:
            detail = dict(refusal.detail)
            crossing = None
            if job is not None:
                # Ordinals and the 512-row bound apply to this import. Earlier imports
                # contribute to prior and stages, even for a full catalog plus observer.
                crossing = rows[detail['image_ordinal']]
                observation.update(status=job.status, stages=dict(job.stages), stage=stage, omitted_entries=0)
            bounded = _bounded_observation(observation, crossing)
            if bounded is not None:
                detail['entry_measurement'] = bounded
            error = OCIError(str(refusal), detail=detail)
            if job is not None and job.refusal is None:
                job.refusal = error
            raise error from refusal
        if job is None and observation['status'] == 'complete':
            # A complete measurement travels with the worker result, never with a fault.
            budget.entry_report = dict(observation)


class _Root:
    def __init__(self, path):
        path = Path(path)
        if path.anchor != '/' or '..' in path.parts:
            raise OCIError('OCI layout path must be absolute and normalized')
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open('/', flags)
        try:
            for name in path.parts[1:]:
                child = os.open(name, flags, dir_fd=fd)
                os.close(fd)
                fd = child
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd

    def close(self):
        os.close(self.fd)

    @contextmanager
    def file(self, relative, maximum):
        parts = PurePosixPath(relative).parts
        if not parts or relative.startswith('/') or any(p in {'.', '..'} for p in parts):
            raise OCIError('Unsafe OCI member path')
        fd = os.dup(self.fd)
        try:
            for name in parts[:-1]:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(leaf, 'rb') as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
                    raise OCIError('OCI input is not a bounded regular file')
                yield stream, before.st_size
                after = os.fstat(stream.fileno())
                if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                    raise OCIError('OCI input changed during read')
        finally:
            os.close(fd)

    def json(self, name, budget):
        with self.file(name, budget.profile['max_manifest_bytes']) as (stream, _):
            raw = stream.read(budget.profile['max_manifest_bytes'] + 1)
        budget.charge('compressed', len(raw), phase='layout-json')
        if len(raw) > budget.profile['max_manifest_bytes']:
            raise OCIError('OCI metadata exceeds bound')
        return document(raw)


class _Decoded:
    def __init__(self, stream, budget):
        self.stream, self.budget = stream, budget
        self.digest = hashlib.sha256()
        self._decoded_bytes = 0

    def read(self, size=-1):
        # tarfile streaming requests are bounded; never accept an unbounded read.
        size = 65536 if size < 0 else min(size, 65536)
        value = self.stream.read(size)
        self.budget.charge('unpacked', len(value), phase='layer-decoded')
        self._decoded_bytes += len(value)
        self.digest.update(value)
        return value

    def chunks(self, member):
        """Advance only forward, hashing and charging skipped bytes too."""
        if self._decoded_bytes > member.offset_data:
            raise OCIError('OCI member offsets overlap')
        while self._decoded_bytes < member.offset_data:
            if not self.read(member.offset_data - self._decoded_bytes):
                raise OCIError('OCI member offset exceeds layer')
        remaining = member.size
        while remaining:
            chunk = self.read(remaining)
            if not chunk:
                raise OCIError('OCI member body is truncated')
            remaining -= len(chunk)
            yield chunk


@contextmanager
def _decoded_layer(raw, media, expected, budget):
    with (gzip.GzipFile(fileobj=raw) if media in {GZIP, DOCKER_GZIP} else nullcontext(raw)) as decoded:
        stream = _Decoded(decoded, budget)
        yield stream
        while stream.read(65536):
            pass
        if 'sha256:' + stream.digest.hexdigest() != expected:
            raise OCIError('OCI uncompressed layer digest differs')


def _component_path(path):
    leaf = path.rsplit("/", 1)[-1].lower()
    return (
        path in {"var/lib/dpkg/status", "lib/apk/db/installed"}
        or path.startswith("var/lib/dpkg/info/")
        or path.startswith(("usr/share/doc/", "usr/share/common-licenses/"))
        and (leaf == "copyright" or path.startswith("usr/share/common-licenses/"))
        or ".dist-info/" in path
        and leaf in {"metadata", "record", "wheel"}
        or leaf in {"vendor.txt", "license.txt", "license", "copying", "notice", "notice.txt"}
        or "license" in leaf
        or ".dist-info/licenses/" in path
    )


_PROOF_MEMBER = 8 * 1024 * 1024
_PROOF_TOTAL = 512 * 1024 * 1024


class _FileFact(NamedTuple):
    sha256: str
    sha1: str
    elf: bool
    go_binary: bool
    body: bytes | None


def _file_fact(budget, size, chunks, selected):
    measured, count, head = hashlib.sha256(), 0, b''
    # SHA1 is legacy APK declaration correlation only; SHA256 remains custody.
    legacy = hashlib.sha1(usedforsecurity=False)
    parts, window, go_binary = [], b'', False
    for chunk in chunks:
        budget.tick()
        count += len(chunk)
        if count > size:
            raise OCIError('Component observation member exceeds declared size')
        measured.update(chunk)
        legacy.update(chunk)
        if len(head) < 4:
            head = (head + chunk)[:4]
        window = window[-16:] + chunk
        go_binary = go_binary or b'\xff Go buildinf:' in window
        if selected:
            parts.append(chunk)
    if count != size:
        raise OCIError('Component observation member truncated')
    return _FileFact(measured.hexdigest(), legacy.hexdigest(), head == b'\x7fELF', go_binary, b''.join(parts) if selected else None)


class _Member(NamedTuple):
    name: str
    type: bytes
    linkname: str
    mode: int
    size: int
    offset_data: int
    file: _FileFact | None = None

    def isfile(self):
        return self.type in tarfile.REGULAR_TYPES

    def isdir(self):
        return self.type == tarfile.DIRTYPE

    def issym(self):
        return self.type == tarfile.SYMTYPE

    def islnk(self):
        return self.type == tarfile.LNKTYPE


class _LayerFact(NamedTuple):
    seal: object
    key: tuple
    unpacked: int
    expanded: int
    members: tuple


def _layer_fact(budget, key):
    index = key[0] if budget._job is not None else key
    fact = budget._layer_facts.get(index)
    if fact is None:
        return None
    if (type(fact) is _LayerFact and fact.seal is _LAYER_FACT_SEAL and fact.key == key
            and type(fact.members) is tuple and len(fact.members) <= _MAX_TAR_ENTRIES
            and all(type(n) is int and n >= 0 for n in (fact.unpacked, fact.expanded))):
        return fact
    if budget._job is not None:
        raise OCIError('Conflicting verified OCI layer identity')
    budget._layer_facts.pop(index)
    return None


def _hash_blob(raw, size, budget):
    digest, total = hashlib.sha256(), 0
    while True:
        budget.tick()
        chunk = raw.read(min(65536, size - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > size:
            raise OCIError('OCI layer changed during content hashing')
        digest.update(chunk)
    if total != size:
        raise OCIError('OCI layer changed during content hashing')
    return digest.hexdigest()


def _layer(path, media, expected, budget, *, descriptor_size=None):
    budget.charge('layers', 1, phase='layer-count')
    if media not in LAYER_MEDIA or not isinstance(expected, str) or not HEX.fullmatch(expected):
        raise OCIError('Unsupported OCI layer or diff ID')
    path = Path(path)
    source = _Root(path.parent)
    complete = None
    try:
        # This descriptor stays open for BOTH fresh content hashing and miss
        # parsing. _Root.file checks the same regular FD's identity afterward.
        with source.file(path.name, budget.profile['max_storage_bytes']) as (raw, size):
            digest = _hash_blob(raw, size, budget)
            if descriptor_size is not None and descriptor_size != size:
                raise OCIError('OCI layer descriptor size differs')
            if (descriptor_size is not None or re.fullmatch('[0-9a-f]{64}', path.name)) and digest != path.name:
                raise OCIError('OCI layer descriptor digest differs')
            key = (digest, size, media, expected)
            fact = _layer_fact(budget, key)
            if fact is not None:
                # No gzip/TAR parser runs here. Preserve conservative byte
                # weights and every layer occurrence; only NEW headers count.
                budget.charge('unpacked', fact.unpacked, phase='layer-cached-unpacked')
                budget.charge('expanded', fact.expanded, phase='layer-cached-expanded')
            else:
                raw.seek(0)
                if budget._job is not None:
                    # A failed parse or final stability check leaves this digest reserved.
                    unverified = budget._job.unverified
                    if digest in unverified:
                        raise OCIError('OCI layer validation already attempted')
                    if len(budget._layer_facts) + len(unverified) >= LIMITS['max_layers']:
                        raise OCIError('OCI job layer index exceeds bound')
                    unverified.add(digest)
                complete = _LayerFact(_LAYER_FACT_SEAL, key, *_parse_layer(raw, media, expected, budget))
    finally:
        source.close()
    # Insert only AFTER the held FD's final identity/stability check succeeds.
    if complete is not None:
        if budget._job is not None:
            budget._layer_facts[digest] = complete
            budget._job.unverified.remove(digest)
        elif len(budget._layer_facts) < _LAYER_CACHE_MAX:
            budget._layer_facts[key] = complete


def _charge_member(budget, declared, size):
    if size < 0 or declared + size > budget.profile['max_unpacked_bytes']:
        raise OCIError('OCI logical layer size exceeds bound')
    budget.charge('expanded', size, phase='tar-expanded')
    return declared + size


def _archive_chunks(archive, member):
    with archive.extractfile(member) as source:
        while chunk := source.read(65536):
            yield chunk


def _parse_layer(raw, media, expected, budget, *, visit=None):
    declared, members = 0, []
    with _decoded_layer(raw, media, expected, budget) as stream:
        with tarfile.open(fileobj=stream, mode='r|') as archive:
            for member in archive:
                budget.charge('entries', 1, phase='tar-entries')
                name = member.name
                if (not name or len(name) > 4096 or '\\' in name or name.startswith('/')
                        or '..' in PurePosixPath(name).parts
                        or member.sparse is not None
                        or not (member.isfile() or member.isdir() or member.issym() or member.islnk())):
                    raise OCIError('Unsupported or unsafe OCI layer member')
                if member.issym() or member.islnk():
                    target = member.linkname
                    joined = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
                    if (not target or '\\' in target or len(target) > 4096 or joined == '..'
                            or joined.startswith('../') or member.islnk() and target.startswith('/')):
                        raise OCIError('OCI link escapes image root')
                declared = _charge_member(budget, declared, member.size)
                if visit is not None:
                    visit(member, _archive_chunks(archive, member))
                elif budget.entry_refusal is None:
                    link = member.linkname if member.issym() or member.islnk() else ''
                    file = None
                    if budget._job is not None and member.isfile():
                        # Only the fixed component policy can retain bodies. A sibling
                        # platform need not supply evidence for the selected image.
                        selected = (_component_path(name.removeprefix('./').rstrip('/'))
                                    and member.size <= _PROOF_MEMBER
                                    and budget._job.proof_bytes + member.size <= _PROOF_TOTAL)
                        if selected:
                            budget._job.proof_bytes += member.size
                        file = _file_fact(budget, member.size, _archive_chunks(archive, member), selected)
                    members.append(_Member(name, member.type, link, member.mode, member.size, member.offset_data, file))
    return stream._decoded_bytes, declared, tuple(members)


def _visit_layer(raw, size, layer, diff, budget, visit, *, components=False):
    media, digest, declared_size = _descriptor(layer)
    if media not in LAYER_MEDIA or declared_size != size or not HEX.fullmatch(diff):
        raise OCIError('Verified OCI layer descriptor differs')
    fact = _layer_fact(budget, (digest[7:], size, media, diff))
    if fact is None:
        if budget._job is not None:
            raise OCIError('Verified OCI job layer index missing')
        # A standalone import may have filled its small cache. Charge every new parse.
        _parse_layer(raw, media, diff, budget, visit=visit)
        return
    if components and budget._job is not None:
        # The caller just hashed the held blob. Replay facts, never resolved
        # paths or inodes, so lower layers and whiteouts remain image-specific.
        for indexed in fact.members:
            budget.tick()
            if indexed.isfile() and indexed.file is None:
                raise OCIError('Missing verified component facts')
            visit(indexed, indexed.file)
        return
    declared = 0
    with _decoded_layer(raw, media, diff, budget) as stream:
        for indexed in fact.members:
            declared = _charge_member(budget, declared, indexed.size)
            visit(indexed, stream.chunks(indexed))
    if stream._decoded_bytes != fact.unpacked or declared != fact.expanded:
        raise OCIError('Verified OCI layer size differs')


class VerifiedOCIImage:
    __slots__ = ('reference', 'platform', 'layout', 'manifest_digest', 'config_digest', '_proof', '_files',
                 '_budget', '_ordinal', '_origin')

    def __init__(self, reference, platform, layout, manifest_digest, config_digest, proof, budget, files):
        if proof is not _PROOF:
            raise OCIError('Verified OCI identity requires import')
        self.reference, self.platform, self.layout = reference, platform, layout
        self.manifest_digest, self.config_digest = manifest_digest, config_digest
        self._proof = proof
        self._budget = budget
        self._ordinal = budget.image_ordinal
        self._origin = budget.unpacked.context[0] if budget.unpacked.context else None
        self._files = files

    def remaining_seconds(self):
        if self._proof is not _PROOF:
            raise OCIError('OCI import lifetime ended')
        self._budget.tick()
        return self._budget.deadline - time.monotonic()

    def _begin_read(self, stage):
        if self._budget._job is not None:
            self._budget._job.stages.setdefault(stage, 0)
        previous = self._budget.image_ordinal, self._budget.unpacked.context
        self._budget.image_ordinal = self._ordinal
        if self._origin:
            self._budget.unpacked.begin(self._origin, stage, {self._ordinal: self.reference.rsplit('@', 1)[1]})
        return previous


@contextmanager
def _verified_blob(root, image, digest):
    name = 'blobs/sha256/' + digest[7:]
    expected, size = image._files[name]
    with root.file(name, size) as (stream, actual):
        if (actual != size or digest != 'sha256:' + expected
                or _hash_blob(stream, size, image._budget) != expected):
            raise OCIError('Verified OCI evidence blob changed')
        stream.seek(0)
        yield stream, size


def read_members(image, paths, *, member_limit=2 * 1024 * 1024, total_limit=16 * 1024 * 1024):
    """Read only requested regular installation evidence from a live verified image.

    No root filesystem is extracted. Selected links refuse instead of resolving
    arbitrary image paths. Every additional layer read retains the same ledger.
    """
    if (type(image) is not VerifiedOCIImage or image._proof is not _PROOF
            or type(paths) is not list or not 1 <= len(paths) <= 1024
            or any(type(p) is not str or not p or p.startswith('/') or '\\' in p
                   or any(v in {'', '.', '..'} for v in p.split('/')) for p in paths)
            or len(set(paths)) != len(paths)
            or type(member_limit) is not int or not 0 < member_limit <= 2 * 1024 * 1024
            or type(total_limit) is not int or not 0 < total_limit <= 16 * 1024 * 1024):
        raise OCIError('Invalid requested OCI installation evidence')
    image._budget.tick()
    selected, retained = {}, 0
    root = _Root(image.layout)
    previous = image._begin_read('member-read')
    def blob(digest):
        with _verified_blob(root, image, digest) as (stream, size):
            if size > image._budget.profile['max_manifest_bytes']:
                raise OCIError('Requested OCI metadata exceeds bound')
            return stream.read(size + 1)
    try:
        manifest = document(blob(image.manifest_digest))
        config = document(blob(image.config_digest))
        if len(manifest['layers']) != len(config['rootfs']['diff_ids']):
            raise OCIError('OCI evidence layer identity differs')
        for layer, diff in zip(manifest['layers'], config['rootfs']['diff_ids']):
            changes, removed, seen = {}, set(), set()
            def visit(member, chunks):
                nonlocal retained
                name = member.name.removeprefix('./').rstrip('/')
                parent, _, leaf = name.rpartition('/')
                if leaf.startswith('.wh.'):
                    if not member.isfile() or member.size:
                        raise OCIError('Invalid OCI evidence whiteout')
                    target = parent if leaf == '.wh..wh..opq' else (parent + '/' if parent else '') + leaf[4:]
                    removed.update(p for p in paths if p == target or p.startswith(target + '/') or not target)
                    return
                relevant = [p for p in paths if p == name or p.startswith(name + '/')]
                if not relevant:
                    return
                if member.issym() or member.islnk():
                    raise OCIError('Selected OCI installation evidence has a link')
                if member.isdir():
                    return
                if name not in paths:
                    raise OCIError('Requested OCI evidence ancestor is not a directory')
                removed.update(p for p in relevant if p != name)
                if name in seen or not member.isfile() or member.size > member_limit:
                    raise OCIError('Duplicate or oversized requested OCI member')
                seen.add(name)
                retained += member.size
                if retained > total_limit:
                    raise OCIError('Requested OCI evidence exceeds aggregate bound')
                body = b''.join(chunks)
                if len(body) != member.size:
                    raise OCIError('Requested OCI evidence is truncated')
                changes[name] = body
            with _verified_blob(root, image, layer['digest']) as (stream, size):
                image._budget.charge('compressed', size, phase='member-read')
                _visit_layer(stream, size, layer, diff, image._budget, visit)
            for path in removed:
                selected.pop(path, None)
            selected.update(changes)
        if set(selected) != set(paths):
            raise OCIError('Requested OCI installation evidence is missing')
        image._budget.tick()
        return selected
    except (OSError, KeyError, TypeError, EOFError, tarfile.TarError, gzip.BadGzipFile):
        raise OCIError('Requested OCI installation evidence unavailable') from None
    finally:
        image._budget.image_ordinal, image._budget.unpacked.context = previous
        root.close()


def observe_final_files(image, retain):
    """Visit final installed files in a LIVE graph and retain only bounded data.

    This is component inventory, not extraction or runtime integrity. File bodies
    are hashed during the first job decode, links remain image data, and historical paths
    removed by whiteouts do not become installed software. All layer reads use
    the importer's existing shared ledger and verify the retained blob anew.
    """
    if type(image) is not VerifiedOCIImage or image._proof is not _PROOF or not callable(retain):
        raise OCIError('Component observation requires a live verified OCI image')
    image._budget.tick()
    root, final = _Root(image.layout), {}
    previous = image._begin_read('component-read')
    def blob(digest):
        with _verified_blob(root, image, digest) as (stream, size):
            if size > image._budget.profile['max_manifest_bytes']:
                raise OCIError('Component observation metadata exceeds bound')
            return document(stream.read(size + 1))
    try:
        manifest, config = blob(image.manifest_digest), blob(image.config_digest)
        if len(manifest['layers']) != len(config['rootfs']['diff_ids']):
            raise OCIError('Component observation layer identity differs')
        for layer, diff in zip(manifest['layers'], config['rootfs']['diff_ids']):
            changes, removals = {}, []
            def visit(member, body):
                name = member.name.removeprefix('./').rstrip('/')
                parent, _, leaf = name.rpartition('/')
                if leaf.startswith('.wh.'):
                    if not member.isfile() or member.size:
                        raise OCIError('Invalid component observation whiteout')
                    target = parent if leaf == '.wh..wh..opq' else (parent + '/' if parent else '') + leaf[4:]
                    removals.append((target, leaf == '.wh..wh..opq'))
                    return
                if name in changes:
                    raise OCIError('Duplicate component observation member')
                row = dict(path=name, layer=layer['digest'], mode=member.mode, bytes=member.size)
                if member.isdir():
                    row['kind'] = 'directory'
                elif member.islnk():
                    # TAR hardlinks name an already materialized inode, not a
                    # future dynamic path alias. A later overwrite of that path
                    # must not replace this link's component/license bytes.
                    target = posixpath.normpath(member.linkname)
                    source = changes.get(target, final.get(target))
                    if target.startswith(('/', '../')) or source is None or source['kind'] != 'file':
                        raise OCIError('Unproved component hardlink target')
                    row = dict(source, path=name, layer=layer['digest'], hardlink_source=dict(
                        path=target, layer=source['layer'], sha256=source['sha256'], from_lower=target not in changes))
                elif member.issym():
                    row.update(kind='symlink', target=member.linkname)
                else:
                    row['kind'] = 'file'
                    selected = bool(retain(name))
                    if selected:
                        if member.size > _PROOF_MEMBER or image._budget._component_proof_bytes + member.size > _PROOF_TOTAL:
                            raise OCIError('Component package proof exceeds bound')
                        image._budget._component_proof_bytes += member.size
                    file = body if type(body) is _FileFact else _file_fact(image._budget, member.size, body, selected)
                    row.update(sha256=file.sha256, apk_legacy_sha1=file.sha1, elf=file.elf, executable=bool(member.mode & 0o111), go_binary=file.go_binary)
                    if selected:
                        if file.body is None or len(file.body) != member.size:
                            raise OCIError('Component package proof unavailable within bound')
                        row['body'] = file.body
                changes[name] = row
            with _verified_blob(root, image, layer['digest']) as (stream, size):
                image._budget.charge('compressed', size, phase='component-read')
                _visit_layer(stream, size, layer, diff, image._budget, visit, components=retain is _component_path)
            removed_paths = {path for path, opaque in removals if not opaque}
            opaque_paths = {path for path, opaque in removals if opaque}
            for row in changes.values():
                source = row.get('hardlink_source', {})
                if source.get('from_lower'):
                    parts = source['path'].split('/')
                    ancestors = ['/'.join(parts[:i]) for i in range(1, len(parts))]
                    if ('' in opaque_paths or source['path'] in removed_paths or
                            any(p in removed_paths or p in opaque_paths for p in ancestors)):
                        raise OCIError('Whiteout removed component hardlink source before layer application')
            for path in list(final):
                image._budget.tick()
                parts = path.split('/')
                ancestors = ['/'.join(parts[:i]) for i in range(1, len(parts))]
                if ('' in opaque_paths or path in removed_paths or
                        any(p in removed_paths or p in opaque_paths for p in ancestors)):
                    final.pop(path)
            blocked = {path for path, row in changes.items() if row['kind'] != 'directory'}
            for old in list(final):
                parts = old.split('/')
                if any('/'.join(parts[:i]) in blocked for i in range(1, len(parts))):
                    final.pop(old)
            final.update(changes)
        for path in final:
            image._budget.tick()
            parts = path.split('/')
            for i in range(1, len(parts)):
                ancestor = final.get('/'.join(parts[:i]))
                if ancestor and ancestor['kind'] != 'directory':
                    raise OCIError('Component overlay has an unsupported non-directory ancestor')
        image._budget.tick()
        return final
    except (OSError, KeyError, TypeError, EOFError, tarfile.TarError, gzip.BadGzipFile):
        raise OCIError('Component observation bytes unavailable') from None
    finally:
        image._budget.image_ordinal, image._budget.unpacked.context = previous
        root.close()


def scanner_identity(report, image):
    """OCI archive scanning reports ConfigName as ID and no RepoDigests."""
    if (type(image) is not VerifiedOCIImage or image._proof is not _PROOF
            or not isinstance(report, dict) or not isinstance(report.get('Metadata'), dict)
            or report['Metadata'].get('ImageID') != image.config_digest):
        raise OCIError('Scanner OCI config identity differs from verified graph')
    # The context remains live across scanner execution. Refuse mutation of
    # every retained graph member, not just the config named in scanner JSON.
    root = _Root(image.layout)
    try:
        for name, (expected, size) in image._files.items():
            digest = hashlib.sha256()
            with root.file(name, size) as (stream, actual):
                if actual != size:
                    raise OCIError('Private OCI graph changed during scanning')
                while True:
                    image._budget.tick()
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    digest.update(chunk)
            if digest.hexdigest() != expected:
                raise OCIError('Private OCI graph changed during scanning')
    except OSError:
        raise OCIError('Private OCI graph unavailable after scanning') from None
    finally:
        root.close()


def _platform_variant(value):
    variant = value.get('variant')
    if variant in (None, ''):
        return None
    architecture = value.get('architecture')
    allowed = {'arm': ('v6', 'v7'), 'arm64': ('v8',)}
    if (not isinstance(architecture, str) or not isinstance(variant, str)
            or variant not in allowed.get(architecture, ())):
        raise OCIError('Unsupported OCI architecture/variant combination')
    return variant


def _descriptor(value, *, opaque_attestation=False):
    if (not isinstance(value, dict) or not {'mediaType', 'digest', 'size'} <= value.keys()
            or (value['mediaType'] not in INDEX_MEDIA | MANIFEST_MEDIA | LAYER_MEDIA | {CONFIG, DOCKER_CONFIG}
                and not (opaque_attestation is True and value['mediaType'] == OPAQUE_ATTESTATION))
            or not isinstance(value['digest'], str) or not HEX.fullmatch(value['digest'])
            or type(value['size']) is not int or value['size'] < 0 or value.get('urls')
            or value.get('data') is not None):
        raise OCIError('Unsupported OCI descriptor')
    return value['mediaType'], value['digest'], value['size']


def _index_children(children):
    """Only a linked same-index legacy BuildKit role admits opaque provenance."""
    if not isinstance(children, list) or not 1 <= len(children) <= 512:
        raise OCIError('OCI nested index is incomplete or excessive')
    ordinary, attestations, digests = {}, [], set()
    for child in children:
        media, digest, _ = _descriptor(child)
        if digest in digests:
            raise OCIError('Duplicate or conflicting OCI index role')
        digests.add(digest)
        annotations = child.get('annotations', {})
        if type(annotations) is not dict or any(type(k) is not str or type(v) is not str
                                              for k, v in annotations.items()):
            raise OCIError('Unsupported OCI annotations')
        platform = child.get('platform', {})
        role = annotations.get('vnd.docker.reference.type')
        link = annotations.get('vnd.docker.reference.digest')
        if role is not None or link is not None or platform == {'os': 'unknown', 'architecture': 'unknown'}:
            if (media != MANIFEST or platform != {'os': 'unknown', 'architecture': 'unknown'}
                    or role != 'attestation-manifest' or type(link) is not str or not HEX.fullmatch(link)):
                raise OCIError('Unsupported OCI attestation role')
            attestations.append((digest, link))
        else:
            ordinary[digest] = child
    for digest, link in attestations:
        target = ordinary.get(link)
        platform = target.get('platform') if target else None
        if (link == digest or target is None or _descriptor(target)[0] not in MANIFEST_MEDIA
                or type(platform) is not dict or not all(type(platform.get(k)) is str
                    and platform[k] not in {'', 'unknown'} for k in ('os', 'architecture'))):
            raise OCIError('OCI attestation target is not one runnable sibling')
    roles = {digest for digest, _ in attestations}
    return [(child, child['digest'] in roles) for child in children]


def _import_one(record, profile, stage, budget):
    source = _Root(record['layout'])
    try:
        if source.json('oci-layout', budget) != {'imageLayoutVersion': '1.0.0'}:
            raise OCIError('Unsupported OCI layout version')
        index = source.json('index.json', budget)
        if index.get('schemaVersion') != 2 or not isinstance(index.get('manifests'), list):
            raise OCIError('OCI index entrypoint missing')
        root_digest = record['reference'].rsplit('@', 1)[1]
        roots = [d for d in index['manifests'] if isinstance(d, dict) and d.get('digest') == root_digest]
        if len(roots) != 1:
            raise OCIError('Selected OCI root is missing or ambiguous')
        (stage / 'blobs').mkdir(mode=0o700)
        (stage / 'blobs/sha256').mkdir(mode=0o700)
        seen, active, candidates, roles = {}, set(), [], {}

        def blob(desc, *, opaque=False):
            media, digest, size = _descriptor(desc, opaque_attestation=opaque)
            old = seen.get(digest)
            if old is not None:
                if old != (media, size):
                    raise OCIError('Conflicting OCI descriptor identity')
                return stage / 'blobs/sha256' / digest[7:]
            if size > profile['max_storage_bytes'] or media not in LAYER_MEDIA and size > profile['max_manifest_bytes']:
                raise OCIError('OCI descriptor exceeds selected bound')
            budget.charge('storage', size, phase='blob-storage')
            budget.charge('compressed', size, phase='blob-compressed')
            destination = stage / 'blobs/sha256' / digest[7:]
            measured = hashlib.sha256()
            with source.file('blobs/sha256/' + digest[7:], size) as (stream, actual):
                if actual != size:
                    raise OCIError('OCI descriptor size differs')
                fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'wb') as output:
                    total = 0
                    while True:
                        budget.tick()
                        chunk = stream.read(min(65536, size - total + 1))
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > size:
                            raise OCIError('OCI blob exceeds descriptor size')
                        measured.update(chunk)
                        output.write(chunk)
            if total != size or 'sha256:' + measured.hexdigest() != digest:
                raise OCIError('OCI descriptor digest differs')
            seen[digest] = (media, size)
            return destination

        def walk(desc, depth=0, *, attestation=False):
            budget.tick()
            media, digest, _ = _descriptor(desc)
            role = ('attestation', attestation) if attestation else ('ordinary', None)
            if digest in roles and roles[digest] != role:
                raise OCIError('Conflicting OCI graph roles')
            roles[digest] = role
            if depth > 32 or len(seen) > 10000 or digest in active:
                raise OCIError('OCI graph depth, nodes or cycle unsupported')
            path = blob(desc)
            if media not in INDEX_MEDIA | MANIFEST_MEDIA:
                raise OCIError('OCI entry is not an image/index')
            active.add(digest)
            value = document(path.read_bytes())
            if value.get('schemaVersion') != 2 or value.get('mediaType', media) != media or value.get('subject') or value.get('artifactType'):
                raise OCIError('Unsupported OCI image document')
            if media in INDEX_MEDIA:
                children = value.get('manifests')
                for child, child_attestation in _index_children(children):
                    walk(child, depth + 1, attestation=child['annotations']['vnd.docker.reference.digest'] if child_attestation else False)
            else:
                config_desc = value.get('config')
                if _descriptor(config_desc)[0] != (CONFIG if media == MANIFEST else DOCKER_CONFIG):
                    raise OCIError('OCI image config is unsupported')
                config_path = blob(config_desc)
                config = document(config_path.read_bytes())
                config_variant = _platform_variant(config)
                platform = config.get('os', '') + '/' + config.get('architecture', '')
                claim = desc.get('platform')
                if claim is not None and (not isinstance(claim, dict)
                        or claim.get('os', '') + '/' + claim.get('architecture', '') != platform
                        or claim.get('os.features') or claim.get('features')):
                    raise OCIError('OCI descriptor/config platform differs')
                if claim is not None:
                    claim_variant = _platform_variant(claim)
                    if config_variant is not None and config_variant != claim_variant:
                        raise OCIError('OCI descriptor/config variant differs')
                layers = value.get('layers')
                rootfs = config.get('rootfs')
                if (not isinstance(layers, list) or not layers or not isinstance(rootfs, dict)
                        or rootfs.get('type') != 'layers' or not isinstance(rootfs.get('diff_ids'), list)
                        or len(rootfs['diff_ids']) != len(layers)):
                    raise OCIError('OCI rootfs/layer accounting missing')
                if attestation and (platform != 'unknown/unknown' or config.get('config') != {}
                        or set(config) != {'architecture', 'os', 'config', 'rootfs'}
                        or any(key in value for key in ('subject', 'artifactType'))):
                    raise OCIError('Unsupported OCI attestation configuration')
                for layer, diff_id in zip(layers, rootfs['diff_ids']):
                    if attestation:
                        layer_media, layer_digest, layer_size = _descriptor(layer, opaque_attestation=True)
                        if layer_media != OPAQUE_ATTESTATION or diff_id != layer_digest:
                            raise OCIError('Opaque OCI attestation digest accounting differs')
                        blob(layer, opaque=True)
                        budget.charge('layers', 1, phase='attestation-count')
                        budget.charge('unpacked', layer_size, phase='attestation-bytes')
                        continue
                    layer_media = _descriptor(layer)[0]
                    allowed_layers = {TAR, GZIP} if media == MANIFEST else {DOCKER_GZIP}
                    if layer_media not in allowed_layers or not isinstance(diff_id, str) or not HEX.fullmatch(diff_id):
                        raise OCIError('Unsupported OCI layer or diff ID')
                    _layer(blob(layer), layer_media, diff_id, budget, descriptor_size=layer['size'])
                if not attestation and platform == profile['platform']:
                    candidates.append((desc, config_desc['digest']))
            active.remove(digest)

        walk(roots[0])
        if len(candidates) != 1:
            raise OCIError('Selected OCI platform is missing or ambiguous')
        manifest, config_digest = candidates[0]
        # Drop annotations, subjects, extra indexes and alternate manifests from
        # the scanner entrypoint. Only this verified selected graph is reachable.
        descriptor = {k: manifest[k] for k in ('mediaType', 'digest', 'size')}
        descriptor['platform'] = dict(zip(('os', 'architecture'), profile['platform'].split('/')))
        files = {'blobs/sha256/' + digest[7:]: (digest[7:], size) for digest, (_media, size) in seen.items()}
        for name, value in (('oci-layout', {'imageLayoutVersion': '1.0.0'}),
                            ('index.json', {'schemaVersion': 2, 'mediaType': INDEX, 'manifests': [descriptor]})):
            raw = canonical(value)
            budget.charge('storage', len(raw), phase='scanner-entrypoint')
            fd = os.open(stage / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
            files[name] = (hashlib.sha256(raw).hexdigest(), len(raw))
        return VerifiedOCIImage(record['reference'], profile['platform'], stage,
                                descriptor['digest'], config_digest, _PROOF, budget, files)
    finally:
        source.close()


def source_bindings(catalog):
    """Explicit source-use selections; no assertion about registry/deployment state."""
    if catalog is None or 'source_bindings' not in catalog:
        return None
    rows = catalog['source_bindings']
    if not isinstance(rows, list) or not 1 <= len(rows) <= 512:
        raise OCIError('Image source-use selection count is unavailable or excessive')
    records = catalog.get('records')
    if not isinstance(records, list):
        raise OCIError('Selected OCI artifacts are unavailable')
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {'manifest', 'line', 'source_sha256',
                'source_reference', 'reference', 'platform'}
                or not any(isinstance(record, dict) and record.get('reference') == row['reference']
                           and record.get('platform') == row['platform'] for record in records)):
            raise OCIError('Source use has no corresponding selected OCI artifact')
    return rows


def _selection(catalog, inventory, profile):
    """Bind an explicit catalog to every current immutable source image use."""
    _profile(profile)
    references = profile['images']
    if (not isinstance(inventory, dict) or not isinstance(catalog, dict)
            or set(catalog) - {'source_catalog_sha256'} not in ({'schema_version', 'inventory_sha256', 'records'},
                                   {'schema_version', 'inventory_sha256', 'records', 'source_bindings'})
            or ('source_catalog_sha256' in catalog and (not isinstance(catalog['source_catalog_sha256'], str)
                or re.fullmatch('[0-9a-f]{64}', catalog['source_catalog_sha256']) is None))
            or type(catalog['schema_version']) is not int or catalog['schema_version'] != 1
            or inventory.get('complete') is not True or inventory.get('gaps') != []
            or not isinstance(inventory.get('digest'), str)
            or not re.fullmatch('[0-9a-f]{64}', inventory['digest'])
            or catalog['inventory_sha256'] != inventory['digest']
            or not isinstance(references, list) or not references or len(references) > profile['max_images']
            or len(set(references)) != len(references)
            or any(not isinstance(v, str) or not REFERENCE.fullmatch(v) for v in references)
            or not isinstance(inventory.get('images'), list) or len(inventory['images']) > 512
            or set(references) != {v['reference'] for v in inventory['images']}
            or any(v.get('platform') != profile['platform'] for v in inventory['images'])
            or not isinstance(catalog['records'], list) or len(catalog['records']) != len(references)):
        raise OCIError('OCI catalog differs from complete immutable inventory/profile')
    records = catalog['records']
    if (any(not isinstance(r, dict) or set(r) != {'reference', 'platform', 'layout'}
            or r['platform'] != profile['platform'] or not isinstance(r['layout'], str)
            or Path(r['layout']).anchor != '/' or '..' in Path(r['layout']).parts for r in records)
            or {r['reference'] for r in records} != set(references)):
        raise OCIError('OCI selected artifact records differ')
    for binding in source_bindings(catalog) or []:
        if not any(all(item.get(key) == binding[key] for key in ('manifest', 'line', 'source_sha256',
                'source_reference', 'reference', 'platform'))
                and item.get('source_selection_sha256') == hashlib.sha256(canonical(binding)).hexdigest()
                for item in inventory['images']):
            raise OCIError('Selected source use differs from current inventory')
    return records


def validate_selection(catalog, inventory, profile):
    try:
        return _selection(catalog, inventory, profile)
    except (KeyError, TypeError, AttributeError):
        raise OCIError('Malformed OCI inventory/profile/catalog') from None


@contextmanager
def import_layouts(catalog, inventory, profile, workspace, *, _budget=None, measure_entries=False, _stage='reimport'):
    """Import every selected image under ONE shared aggregate ledger.

    All returned paths exist only during this context. Inputs are revalidated
    per consumption; a retained JSON declaration never grants scan credit.
    """
    owner = _budget
    if _budget is not None:
        if type(_budget) is not _Budget:
            raise OCIError('Shared OCI ledger differs from selected profile')
        _stage = 'import' if measure_entries else 'base'
    elif authority._LIVE is not None and 'entry_budget' in authority._LIVE:
        owner = authority._LIVE['entry_budget']
        if type(owner) is not _Budget or owner._job is None:
            raise OCIError('OCI entry job lifetime ended')
    job = owner._job if owner is not None else None
    if job is not None:
        job.register_stage(_stage)
    budget = _budget
    imported = False
    consumer = False
    try:
        if budget is None:
            budget = _Budget(profile)
            if owner is not None:
                if authority._LIVE.get('native_guard') is not authority._GUARD:
                    raise OCIError('OCI entry job lifetime ended')
                owner.tick()
                budget.deadline = min(owner.deadline, budget.deadline)
                budget._job, budget._layer_facts = job, owner._layer_facts
        elif any(budget.profile[key] != profile[key] for key in (*LIMITS, 'platform')):
            raise OCIError('Shared OCI ledger differs from selected profile')
        if budget._guard is not None:
            # CI image copies must share the measured physical store.
            workspace = budget._guard[0]
        records = validate_selection(catalog, inventory, profile)
        with tempfile.TemporaryDirectory(prefix='verified-oci-', dir=workspace) as owned:
            images = []
            records = sorted(records, key=lambda r: r['reference'])
            with _measure_import_entries(budget, records, measure_entries, _stage):
                for index, record in enumerate(records):
                    budget.image_ordinal = index
                    stage = Path(owned) / str(index)
                    stage.mkdir(mode=0o700)
                    image = _import_one(record, profile, stage, budget)
                    wanted = {v.get('image_id') for v in inventory['images'] if v['reference'] == image.reference}
                    if any(value is not None and value != image.config_digest for value in wanted):
                        raise OCIError('Selected source config pin differs from OCI graph')
                    images.append(image)
            imported = True
            budget.image_ordinal = -1
            try:
                yield images
                budget.tick()
            except BaseException:
                # The consumer of the verified images failed, not the local input: its own class and
                # its preparation step reach the evidence unchanged.
                consumer = True
                raise
            finally:
                for image in images:
                    image._proof = None
    except (OSError, KeyError, TypeError, AttributeError, EOFError, tarfile.TarError) as error:
        if consumer:
            raise
        # The class of the cause and its errno separate a full volume or a dropped connection from a
        # malformed input; no path, no content and no source text leaves with the fault.
        raise OCIError('Local OCI input unavailable, malformed or unsafe: ' + _cause(error)) from None
    finally:
        if job is not None and not imported and job.refusal is None:
            job.status = 'partial'
        if budget is not None:
            budget.image_ordinal = -1
            if job is None:
                budget._layer_facts.clear()
            elif _budget is None:
                budget._job, budget._layer_facts = None, {}
