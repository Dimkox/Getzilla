"""Machine-readable release state, the exact-source release gate and artifact receipts.

`RELEASE_STATE.json` keeps the source candidate and the published release apart: a source
version is never a published artifact by being in VERSION. `decide_release` allows the next,
separately authorised publish step only for the exact commit and tree whose required checks and
source-bound review are green; it publishes nothing. An artifact receipt binds an artifact digest
to that source and lives outside the artifact, so no file ever hashes itself.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .github_metadata import AnonymousGitHubMetadata, MetadataUnavailable

SCHEMA = 'release-state-v1'
OID = re.compile(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$')
SHA256 = re.compile(r'^[0-9a-f]{64}$')
VERSION = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+$')
SOURCE_STATES = frozenset({'source_candidate', 'released'})
PASSING = frozenset({'success'})


class ReleaseStateError(ValueError):
    pass


@dataclass(frozen=True)
class ReleaseState:
    source_version: str
    source_state: str
    published: Mapping[str, Any] | None

    @property
    def published_version(self) -> str | None:
        return None if self.published is None else self.published['version']


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    errors: tuple[str, ...] = ()


def _check(condition: bool, message: str, errors: list[str]) -> None:
    if not condition:
        errors.append(message)


def parse_release_state(data: Mapping[str, Any]) -> ReleaseState:
    errors: list[str] = []
    _check(data.get('schema_version') == SCHEMA, 'unknown schema_version', errors)
    source = data.get('source') or {}
    _check(bool(VERSION.fullmatch(str(source.get('version', '')))), 'source.version must be X.Y.Z', errors)
    _check(source.get('state') in SOURCE_STATES, 'source.state must be source_candidate or released', errors)
    published = data.get('published')
    if published is not None:
        _check(bool(VERSION.fullmatch(str(published.get('version', '')))), 'published.version must be X.Y.Z', errors)
        _check(published.get('tag') == f"v{published.get('version')}", 'published.tag must be v<version>', errors)
        for name in ('tag_object', 'commit', 'tree'):
            _check(bool(OID.fullmatch(str(published.get(name, '')))), f'published.{name} must be a Git object id', errors)
        artifact = published.get('artifact') or {}
        _check(bool(SHA256.fullmatch(str(artifact.get('sha256', '')))), 'published.artifact.sha256 must be SHA-256', errors)
        if source.get('state') == 'released':
            _check(source.get('version') == published.get('version'), 'a released source equals the published version', errors)
    else:
        _check(source.get('state') != 'released', 'a released source needs a published record', errors)
    if errors:
        raise ReleaseStateError('; '.join(errors))
    return ReleaseState(source_version=source['version'], source_state=source['state'], published=published)


def load_release_state(path: Path) -> ReleaseState:
    return parse_release_state(json.loads(path.read_text(encoding='utf-8')))


def validate_release_consistency(state: ReleaseState, root: Path) -> ValidationResult:
    """RELEASE_STATE agrees with VERSION, PROJECT_STATE and the README release line."""
    errors: list[str] = []
    version = (root / 'VERSION').read_text(encoding='utf-8').strip()
    _check(version == state.source_version, f'VERSION {version} != release state source {state.source_version}', errors)
    project = json.loads((root / 'PROJECT_STATE.json').read_text(encoding='utf-8'))
    _check(project.get('product_version') == state.source_version, 'PROJECT_STATE.product_version differs', errors)
    if state.published is not None:
        recorded = project.get('published_release') or {}
        for key, project_key in (('tag', 'tag'), ('tag_object', 'tag_object'), ('commit', 'merge_commit'), ('tree', 'tree')):
            _check(recorded.get(project_key) == state.published.get(key), f'PROJECT_STATE published_release.{project_key} differs', errors)
        _check((recorded.get('artifact') or {}).get('sha256') == state.published['artifact']['sha256'],
               'PROJECT_STATE published artifact digest differs', errors)
        readme = (root / 'README.md').read_text(encoding='utf-8')
        _check(f"Latest published: [{state.published['tag']}]" in readme, 'README does not name the published tag', errors)
        if state.source_state == 'source_candidate':
            _check(f'Current source: **{state.source_version} source candidate**' in readme,
                   'README does not call the source a candidate', errors)
    return ValidationResult(not errors, tuple(errors))


@dataclass(frozen=True)
class CheckRun:
    name: str
    conclusion: str | None  # success, failure, skipped, cancelled, neutral, None (pending/unknown)
    head_sha: str


@dataclass(frozen=True)
class ReleaseDecision:
    allowed: bool
    reasons: tuple[str, ...]
    source_commit: str
    source_tree: str
    version: str

    def to_dict(self) -> dict[str, Any]:
        return {'allowed': self.allowed, 'reasons': list(self.reasons), 'source_commit': self.source_commit,
                'source_tree': self.source_tree, 'version': self.version}


def decide_release(state: ReleaseState, *, source_commit: str, source_tree: str, required_checks: Iterable[str],
                   checks: Iterable[CheckRun], review: Mapping[str, Any] | None,
                   existing_tags: Mapping[str, str], metadata_tree_after_checks: str | None = None) -> ReleaseDecision:
    """Allow the separately authorised publish step only for this exact source; never publishes."""
    reasons: list[str] = []
    tag = f'v{state.source_version}'
    if not (OID.fullmatch(source_commit) and OID.fullmatch(source_tree)):
        reasons.append('SOURCE_IDENTITY_MALFORMED')
    by_name: dict[str, list[CheckRun]] = {}
    for run in checks:
        by_name.setdefault(run.name, []).append(run)
    for name in sorted(set(required_checks)):
        runs = [run for run in by_name.get(name, []) if run.head_sha == source_commit]
        if not runs:
            other = by_name.get(name, [])
            reasons.append(f'REQUIRED_CHECK_FOR_OTHER_HEAD:{name}' if other else f'REQUIRED_CHECK_MISSING:{name}')
        elif any(run.conclusion not in PASSING for run in runs):
            worst = sorted({str(run.conclusion) for run in runs if run.conclusion not in PASSING})
            reasons.append(f'REQUIRED_CHECK_NOT_SUCCESS:{name}:{",".join(worst)}')
    if review is None:
        reasons.append('REVIEW_MISSING')
    else:
        if review.get('tree') != source_tree or review.get('status') != 'pass':
            reasons.append('REVIEW_NOT_BOUND_TO_SOURCE_TREE')
    if metadata_tree_after_checks is not None and metadata_tree_after_checks != source_tree:
        reasons.append('SOURCE_CHANGED_AFTER_CHECKS')
    existing = existing_tags.get(tag)
    if existing is not None and existing != source_commit:
        reasons.append('TAG_POINTS_TO_OTHER_SOURCE')
    if state.published is not None and state.published['version'] == state.source_version \
            and state.published['commit'] != source_commit:
        reasons.append('VERSION_ALREADY_PUBLISHED_FROM_OTHER_SOURCE')
    return ReleaseDecision(allowed=not reasons, reasons=tuple(reasons), source_commit=source_commit,
                           source_tree=source_tree, version=state.source_version)


@dataclass(frozen=True)
class ReleaseArtifactReceipt:
    version: str
    source_commit: str
    source_tree: str
    artifact_name: str
    artifact_sha256: str
    toolchain: Mapping[str, str]
    publication_status: str = 'built'  # built, published, failed
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {'schema_version': 'release-artifact-receipt-v1', 'version': self.version,
                'source_commit': self.source_commit, 'source_tree': self.source_tree,
                'artifact_name': self.artifact_name, 'artifact_sha256': self.artifact_sha256,
                'toolchain': dict(self.toolchain), 'publication_status': self.publication_status,
                'details': dict(self.details)}


def artifact_receipt(decision: ReleaseDecision, artifact: Path, *, built_from_tree: str,
                     toolchain: Mapping[str, str]) -> ReleaseArtifactReceipt:
    if not decision.allowed:
        raise ReleaseStateError('release decision does not allow building a release artifact')
    if built_from_tree != decision.source_tree:
        raise ReleaseStateError('artifact was built from another tree than the decided source')
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    return ReleaseArtifactReceipt(version=decision.version, source_commit=decision.source_commit,
                                  source_tree=decision.source_tree, artifact_name=artifact.name,
                                  artifact_sha256=digest, toolchain=toolchain)


def record_artifact(receipts: Path, receipt: ReleaseArtifactReceipt) -> Path:
    """Store the receipt beside, never inside, the artifact; refuse another digest for one release."""
    receipts.mkdir(parents=True, exist_ok=True)
    path = receipts / f'release-{receipt.version}.json'
    if path.exists():
        existing = json.loads(path.read_text(encoding='utf-8'))
        if existing['artifact_sha256'] != receipt.artifact_sha256 or existing['source_commit'] != receipt.source_commit:
            raise ReleaseStateError('a different artifact is already recorded for this release')
        if existing.get('publication_status') == 'published' and receipt.publication_status != 'published':
            return path
    path.write_text(json.dumps(receipt.to_dict(), sort_keys=True, indent=2) + '\n', encoding='utf-8', newline='\n')
    return path


_PUBLIC_RELEASE_REPOSITORY = 'Dimkox/Getzilla'


def _readback_refused() -> ReleaseStateError:
    return ReleaseStateError('exact release publication was not observed')


def _tag_object(value: Any) -> tuple[str, str]:
    if (type(value) is not dict or value.get('type') not in ('tag', 'commit')
            or type(value.get('sha')) is not str or not re.fullmatch(r'[0-9a-f]{40}', value['sha'])):
        raise _readback_refused()
    return value['type'], value['sha']


def _tag_ref(metadata: AnonymousGitHubMetadata, tag: str) -> tuple[str, str]:
    result = metadata.tag_ref(tag)
    if result.get('ref') != 'refs/tags/' + tag:
        raise _readback_refused()
    return _tag_object(result.get('object'))


def _release_asset(value: Any, name: str, digest: str, size: int | None) -> tuple[int, int]:
    if (type(value) is not dict or value.get('name') != name or value.get('state') != 'uploaded'
            or value.get('digest') != 'sha256:' + digest
            or type(value.get('id')) is not int or not 0 < value['id'] <= 2**63 - 1
            or type(value.get('size')) is not int or not 0 < value['size'] <= 2**63 - 1
            or (size is not None and value['size'] != size)):
        raise _readback_refused()
    return value['id'], value['size']


def _release_identity(value: Mapping[str, Any], tag: str, name: str,
                      digest: str, size: int | None) -> tuple[int, int, int]:
    if (value.get('tag_name') != tag or value.get('draft') is not False or value.get('prerelease') is not False
            or type(value.get('id')) is not int or not 0 < value['id'] <= 2**63 - 1
            or type(value.get('assets')) is not list
            or any(type(asset) is not dict for asset in value['assets'])):
        raise _readback_refused()
    matches = [asset for asset in value['assets'] if asset.get('name') == name]
    if len(matches) != 1:
        raise _readback_refused()
    return value['id'], *_release_asset(matches[0], name, digest, size)


def observe_release(version: str, *, source_commit: str, source_tree: str, artifact_name: str,
                    artifact_sha256: str, artifact_size: int | None = None) -> dict[str, Any]:
    """Read the exact current public Getzilla release; never upload or authorize an effect."""
    if (type(version) is not str or not VERSION.fullmatch(version)
            or any(type(oid) is not str or not re.fullmatch(r'[0-9a-f]{40}', oid)
                   for oid in (source_commit, source_tree))
            or type(artifact_name) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', artifact_name)
            or type(artifact_sha256) is not str or not SHA256.fullmatch(artifact_sha256)
            or (artifact_size is not None and (type(artifact_size) is not int or artifact_size <= 0))):
        raise _readback_refused()
    tag = 'v' + version
    metadata = AnonymousGitHubMetadata(_PUBLIC_RELEASE_REPOSITORY)
    try:
        original = _tag_ref(metadata, tag)
        kind, oid = original
        # A Git ref can name an annotated tag. Peel only bounded immutable objects.
        for _ in range(4):
            if kind == 'commit':
                break
            annotated = metadata.tag_object(oid)
            if annotated.get('sha') != oid:
                raise _readback_refused()
            kind, oid = _tag_object(annotated.get('object'))
        if kind != 'commit' or oid != source_commit:
            raise _readback_refused()
        commit = metadata.commit(source_commit)
        if (commit.get('sha') != source_commit or type(commit.get('tree')) is not dict
                or commit['tree'].get('sha') != source_tree):
            raise _readback_refused()
        release_id, asset_id, size = identity = _release_identity(
            metadata.release(tag), tag, artifact_name, artifact_sha256, artifact_size)
        if _release_asset(metadata.release_asset(asset_id), artifact_name, artifact_sha256, size) != (asset_id, size):
            raise _readback_refused()
        # A mutable tag/release may change while observing the asset.
        if (_release_identity(metadata.release(tag), tag, artifact_name, artifact_sha256, size) != identity
                or _tag_ref(metadata, tag) != original):
            raise _readback_refused()
    except MetadataUnavailable:
        raise _readback_refused() from None
    return {'repository': _PUBLIC_RELEASE_REPOSITORY, 'tag': tag, 'tag_object': original[1],
            'source_commit': source_commit, 'source_tree': source_tree, 'release_id': release_id,
            'asset_id': asset_id, 'artifact_name': artifact_name, 'artifact_sha256': artifact_sha256,
            'artifact_size': size, 'url': f'https://github.com/{_PUBLIC_RELEASE_REPOSITORY}/releases/tag/{tag}'}


# Local observation is additionally bounded. This is not a trusted writer
# custody mechanism, nor does it read legacy publication-status receipts.
_LOCAL_ARTIFACT_LIMIT = 64 * 1024 * 1024


def observe_local_release_artifact(version: str, *, source_commit: str, source_tree: str,
                                   artifact: Path, artifact_sha256: str, artifact_size: int) -> dict[str, Any]:
    """Observe exact local bytes and public asset; never write a receipt or grant.

    Source identity and expected digest must come from the independent source
    decision. This read-only point-in-time proof is NOT an operator approval,
    source-provenance builder, or safe custody for legacy receipt writers.
    No caller publication flag or local receipt status is consumed.
    """
    from . import fsx

    if (os.name != 'posix' or not all(isinstance(getattr(os, name, None), int)
                                     for name in ('O_NOFOLLOW', 'O_NONBLOCK'))
            or not isinstance(artifact, Path) or type(version) is not str or not VERSION.fullmatch(version)
            or type(artifact_sha256) is not str or not SHA256.fullmatch(artifact_sha256)
            or type(artifact_size) is not int or not 0 < artifact_size <= _LOCAL_ARTIFACT_LIMIT
            or any(type(oid) is not str or not re.fullmatch(r'[0-9a-f]{40}', oid)
                   for oid in (source_commit, source_tree))):
        raise _readback_refused()

    def parent_identity(binding):
        info = fsx.fstat_dir(binding.handle)
        # Never observe through a group/other-writable final artifact directory.
        # Even exclusive-looking mode bits do not grant publication rights.
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022):
            raise _readback_refused()
        return info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_mtime_ns, info.st_ctime_ns

    try:
        with fsx.ReadOnlyBoundRoot(artifact.parent) as binding:
            parent = parent_identity(binding)
            before = binding.read(artifact.name, limit=_LOCAL_ARTIFACT_LIMIT)
            if before is None or before.sha256 != artifact_sha256 or len(before.content) != artifact_size:
                raise _readback_refused()
            observed = observe_release(version, source_commit=source_commit, source_tree=source_tree,
                        artifact_name=artifact.name, artifact_sha256=artifact_sha256, artifact_size=artifact_size)
            if binding.read(artifact.name, limit=_LOCAL_ARTIFACT_LIMIT) != before or parent_identity(binding) != parent:
                raise _readback_refused()
            return observed
    except (OSError, ValueError, AttributeError):
        raise _readback_refused() from None


# Legacy compatibility only. New independent observers never call this writer;
# its custody/publication authorization is a separate unresolved boundary.
def mark_publication(receipts: Path, version: str, *, published: bool, url: str | None = None) -> dict[str, Any]:
    path = receipts / f'release-{version}.json'
    record = json.loads(path.read_text(encoding='utf-8'))
    record['publication_status'] = 'published' if published else 'failed'
    if url:
        record.setdefault('details', {})['url'] = url
    path.write_text(json.dumps(record, sort_keys=True, indent=2) + '\n', encoding='utf-8', newline='\n')
    return record
