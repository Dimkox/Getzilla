"""IntakeContextSource built from verified data on the exact base of `main`.

The module owns no network client. The head of `main` arrives through an injected `fetch`;
the handoffs are built by trusted Getzilla functions from a local clone that this process
cannot write to and that is exactly at the verified base. Those functions arrive as an
injected dependency: production code of the Factory does not import the governance modules.
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .contracts import HEX40, HEX64, ArchitectureHandoffV1, GovernanceHandoffV1, TaskLimitsV1, canonical_digest
from .github_intake import GitHubIssueProjection, IssueRejected
from .github_intake_preparer import IntakeContext
from .github_transport import GitHubRateLimited, GitHubReaderTimeout

REPOSITORY = 'Dimkox/Getzilla'
HEADS_URL = 'https://api.github.com/repos/Dimkox/Getzilla/git/ref/heads/main'
LINUX_ONLY_BRANCH = 'l5/linux-only-20261225'
LINUX_HEADS_URL = 'https://api.github.com/repos/Dimkox/Getzilla/git/ref/heads/' + LINUX_ONLY_BRANCH


def checked_base_ref(base_ref):
    if base_ref not in ('main', LINUX_ONLY_BRANCH):
        raise ValueError('unsupported trusted intake base')
    return base_ref
# The context plans a task on the base. It is not a handoff of a candidate change.
# The marker is bound into spec_digest, so the digest of a base-planned context can
# never equal the digest of a context that was built for another purpose.
PLANNING_MARKER = 'planning-on-exact-base'
MAX_ANSWER_BYTES = 65536
_ORIGIN = re.compile(r'(?:https://github\.com/|git@github\.com:)Dimkox/Getzilla(?:\.git)?/?', re.IGNORECASE)
MAX_CHECKOUT_ENTRIES = 250000


def planning_digest(projection, base, *, base_ref='main'):
    checked_base_ref(base_ref)
    facts = dict(planning=PLANNING_MARKER, exact_base_sha=base, source_digest=projection.source_digest,
                 plan=asdict(projection.plan))
    # The historical main digest is unchanged; other refs are separate planning domains.
    if base_ref != 'main':
        facts['base_ref'] = base_ref
    if projection.owner_label is not None:
        facts.update(packet_version=2, owner_label=projection.owner_label)
    return canonical_digest(facts)


def _refused(message: str) -> IssueRejected:
    return IssueRejected(message)


def _git(read_git, root: Path, *arguments: str) -> str:
    # The installed read view copies only inert metadata. Never pass the clone's config to Git.
    try:
        code, output, _ = read_git(root, list(arguments), timeout=30)
        if code:
            raise _refused('trusted checkout does not answer a required Git question')
        return output.decode('utf-8').removesuffix('\n')
    except IssueRejected:
        raise
    except Exception as exc:
        raise _refused('trusted checkout is unreadable') from exc


def _writable_by_worker(info: os.stat_result) -> bool:
    """True when the account of this process can write through owner, group or other bits.

    Root writes regardless of the bits, so root can never be the intake worker here.
    """
    if os.geteuid() == 0:
        return True
    mode = info.st_mode
    try:
        groups = os.getgroups()
    except OSError:
        groups = []
    return (info.st_uid == os.geteuid() or bool(mode & stat.S_IWOTH)
            or bool(mode & stat.S_IWGRP) and (info.st_gid == os.getegid() or info.st_gid in groups))


def _no_writable_descendant(root: Path, owner_uid: int) -> None:
    """No entry below the clone may be a link, belong to another account or be writable here.

    Dimkox/Getzilla tracks no symlink. A link could lead a handoff builder to data outside
    the verified tree, so any link is a refusal.
    """
    seen = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                seen += 1
                if seen > MAX_CHECKOUT_ENTRIES:
                    raise _refused('trusted checkout is larger than the checked bound')
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise _refused('trusted checkout is unreadable') from exc
                if info.st_uid != owner_uid:
                    raise _refused('trusted checkout is not owned by the expected account')
                if stat.S_ISLNK(info.st_mode):
                    raise _refused('trusted checkout must not contain links')
                if _writable_by_worker(info):
                    raise _refused('trusted checkout must not be writable by the intake worker')
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(entry.path))


def _checkout(root: Path, base: str, owner_uid: int, read_git) -> None:
    """The clone is exactly at the base, clean, whole, bound to Dimkox/Getzilla, owned by the
    expected account and not writable here.
    """
    if not root.is_dir() or root.is_symlink() or root.resolve() != root.absolute():
        raise _refused('trusted checkout is missing or is a link')
    git_directory = root / '.git'
    if not git_directory.is_dir() or git_directory.is_symlink():
        raise _refused('trusted checkout must be a clone, not a worktree or a link')
    try:
        # Every Git call admits the configuration of the clone, so the clone must be the one
        # of the expected account, not any clone of an account other than the worker.
        if any(info.st_uid != owner_uid for info in (root.stat(), git_directory.stat())):
            raise _refused('trusted checkout is not owned by the expected account')
        if _writable_by_worker(git_directory.stat()) or _writable_by_worker(root.stat()):
            raise _refused('trusted checkout must not be writable by the intake worker')
        _no_writable_descendant(root, owner_uid)
        if (git_directory / 'info' / 'grafts').exists() or (git_directory / 'shallow').exists():
            raise _refused('trusted checkout must have no grafts and must not be shallow')
        # Objects of the base must come from this clone, not from a store outside it.
        if (git_directory / 'objects' / 'info' / 'alternates').exists():
            raise _refused('trusted checkout must not use object alternates')
    except OSError as exc:
        raise _refused('trusted checkout is unreadable') from exc
    if not _ORIGIN.fullmatch(_git(read_git, root, 'config', '--get-all', 'remote.origin.url')):
        raise _refused('trusted checkout origin is not Dimkox/Getzilla')
    _git(read_git, root, 'cat-file', '-e', base + '^{commit}')
    if _git(read_git, root, 'rev-parse', 'HEAD') != base:
        raise _refused('trusted checkout is not at the verified base')
    if _git(read_git, root, 'status', '--porcelain', '--untracked-files=all'):
        raise _refused('trusted checkout is not clean')
    replaced = _git(read_git, root, 'rev-parse', base + '^{commit}')
    if replaced != base:
        raise _refused('trusted checkout replaces the verified base')


def branch_sha(raw, *, base_ref):
    checked_base_ref(base_ref)
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_ANSWER_BYTES:
        raise _refused('trusted GitHub base is unavailable')
    try:
        answer = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _refused('trusted GitHub base is unavailable') from exc
    head = answer.get('object') if isinstance(answer, dict) else None
    if (not isinstance(head, dict) or answer.get('ref') != 'refs/heads/' + base_ref or head.get('type') != 'commit'
            or not isinstance(head.get('sha'), str) or not HEX40.fullmatch(head['sha'])):
        raise _refused('trusted GitHub base is unavailable')
    return head['sha']


def main_sha(raw):
    return branch_sha(raw, base_ref='main')


class RepositoryIntakeContextSource:
    """Read verified repository state and handoffs bound to the exact base (IntakeContextSource)."""

    def __init__(self, root: Path, *, owner_uid, fetch, trusted, read_git, clock=None, base_ref="main"):
        """`owner_uid` owns every entry of the clone and is not the worker.

        `trusted()` returns (architecture_evidence, build_governance_handoff, load_governance).
        """
        if type(owner_uid) is not int or not owner_uid > 0:
            raise ValueError('the uid of the account that owns the clone is required')
        if owner_uid == os.geteuid():
            # The owner of the clone can change it; the worker that reads it never owns it.
            raise ValueError('the intake worker must not own the clone')
        self._owner_uid = owner_uid
        self.base_ref = checked_base_ref(base_ref)
        if not callable(fetch) or not callable(trusted) or not callable(read_git):
            raise ValueError('an injected fetch, isolated Git reader and trusted handoff builders are required')
        self.root = Path(root)
        self.fetch = fetch
        self._read_git = read_git
        self._trusted = trusted
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def verified_base(self, repository: str) -> str:
        if not isinstance(repository, str) or repository.lower() != REPOSITORY.lower():
            raise _refused('verified base is read only for Dimkox/Getzilla')
        try:
            raw = self.fetch(HEADS_URL if self.base_ref == "main" else LINUX_HEADS_URL)
        except (GitHubRateLimited, GitHubReaderTimeout):
            raise
        except Exception as exc:  # any transport failure is a refusal, never a fallback
            raise _refused('trusted GitHub base is unavailable') from exc
        return branch_sha(raw, base_ref=self.base_ref)

    def build_context(self, projection: GitHubIssueProjection, exact_base_sha: str) -> IntakeContext | None:
        if (type(projection) is not GitHubIssueProjection or not isinstance(exact_base_sha, str)
                or not HEX40.fullmatch(exact_base_sha)
                # The context is bound to one repository, whatever created the projection.
                or not isinstance(projection.repository, str)
                or projection.repository.lower() != REPOSITORY.lower()):
            raise _refused('issue projection or exact base is outside the trusted intake')
        # The base is bound to GitHub at build time: it must still be the head of main.
        # A caller cannot pass a local commit that GitHub did not name.
        if self.verified_base(REPOSITORY) != exact_base_sha:
            raise _refused('exact base is not the head of main read from GitHub')
        return self._local_context(projection, exact_base_sha)

    def build_native_handoffs(
        self, exact_base_sha: str,
    ) -> tuple[ArchitectureHandoffV1, GovernanceHandoffV1]:
        """Build the exact current main handoffs for trusted native continuation.

        This does not grant M0 authority or qualify an issue admission.
        """
        if not isinstance(exact_base_sha, str) or not HEX40.fullmatch(exact_base_sha):
            raise _refused('exact base is outside the trusted intake')
        if self.verified_base(REPOSITORY) != exact_base_sha:
            raise _refused('exact base is not the head of main read from GitHub')
        architecture, governance = self._local_handoffs(exact_base_sha)
        if self.verified_base(REPOSITORY) != exact_base_sha:
            raise _refused('exact base is not the head of main read from GitHub')
        return architecture, governance

    def _local_context(self, projection: GitHubIssueProjection, exact_base_sha: str) -> IntakeContext:
        """Rebuild the local evidence. Only build_context qualifies a new admission."""
        architecture, governance = self._local_handoffs(exact_base_sha)
        try:
            spec_digest = planning_digest(projection, exact_base_sha, base_ref=self.base_ref)
            source_digest = projection.source_digest
            namespace = ''
            if self.base_ref != 'main':
                source_digest = canonical_digest({'base_ref': self.base_ref, 'source_digest': source_digest})
                namespace = 'ref-'
        except Exception as exc:
            raise _refused('trusted intake handoffs are unavailable') from exc
        return IntakeContext(
            route_id='github-' + namespace + source_digest[:12],
            change_id=f'issue-{projection.number}-{namespace}{source_digest[:8]}',
            spec_digest=spec_digest,
            architecture=architecture, governance=governance,
            policy_digest=governance.governance_digest, limits=TaskLimitsV1())

    def _local_handoffs(
        self, exact_base_sha: str,
    ) -> tuple[ArchitectureHandoffV1, GovernanceHandoffV1]:
        _checkout(self.root, exact_base_sha, self._owner_uid, self._read_git)
        try:
            try:
                evidence, handoff, snapshot_loader = self._trusted()
            except Exception as exc:  # an unavailable trusted component is a refusal
                raise _refused('trusted Getzilla components are unavailable') from exc
            if not all(callable(item) for item in (evidence, handoff, snapshot_loader)):
                raise _refused('trusted Getzilla components are unavailable')
            evidence_document = evidence(self.root, base_sha=exact_base_sha, head_sha=exact_base_sha, pre_risk='red')
            if (not isinstance(evidence_document, dict)
                    or evidence_document.get('exact_base_sha') != exact_base_sha
                    or evidence_document.get('exact_head_sha') != exact_base_sha
                    or evidence_document.get('head_kind') != 'commit'
                    or evidence_document.get('fitness_status') != 'pass'
                    or evidence_document.get('overall_status') != 'pass'
                    or any(not isinstance(evidence_document.get(key), str) or not HEX64.fullmatch(evidence_document[key])
                           for key in ('architecture_digest', 'architecture_evidence_digest'))):
                raise _refused('architecture evidence does not qualify the exact base')
            governance = handoff(snapshot_loader(self.root), architecture=evidence_document,
                                 base_sha=exact_base_sha, head_sha=exact_base_sha, now=self._clock())
            try:
                # The trusted builder returns the handoff class of its own module. The Factory
                # contract is read from the document of the handoff, so a handoff of the Getzilla
                # governance module and one of the Factory contract are both accepted, and a
                # document outside the closed contract is a refusal.
                governance = GovernanceHandoffV1.from_dict(asdict(governance))
            except Exception as exc:
                raise _refused('governance handoff does not match the exact base') from exc
            if (governance.exact_base_sha != exact_base_sha
                    or governance.exact_head_sha != exact_base_sha
                    or governance.architecture_digest != evidence_document['architecture_digest']
                    or not HEX64.fullmatch(governance.governance_digest)):
                raise _refused('governance handoff does not match the exact base')
            # The builders read the clone for some time. A change of the clone during that time
            # is a refusal, so the clone is checked again on the same base.
            _checkout(self.root, exact_base_sha, self._owner_uid, self._read_git)
            architecture = ArchitectureHandoffV1(
                architecture_contract_version=1,
                architecture_digest=evidence_document['architecture_digest'],
                architecture_evidence_digest=evidence_document['architecture_evidence_digest'],
                exact_base_sha=exact_base_sha, exact_head_sha=exact_base_sha)
        except IssueRejected:
            raise
        except Exception as exc:  # any failure of a trusted component is a refusal, never a partial handoff
            raise _refused('trusted intake handoffs are unavailable') from exc
        return architecture, governance
