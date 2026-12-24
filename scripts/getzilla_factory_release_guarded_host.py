"""Explicit, disabled-by-default composition of the existing release journal.

No release writer, grant author, credential reader, config installation or
public endpoint is provided. Only trusted host composition can select the
fixed checkout/receipt roots, PR and existing credential provider.
"""

from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import time

from getzilla.release_state import ReleaseDecision
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseDispatchJournal, ReleaseIntent, ReleaseTagObservation
from scripts.getzilla_factory_release_artifact_grant import ArtifactGrantObservation, observe_artifact_grant
from scripts.getzilla_factory_release_ci_readback import ReleaseCIFacts
from scripts.getzilla_factory_release_qualification import ReleaseQualification, qualify_release
from scripts.getzilla_factory_release_readback import ReleaseTagAbsence, observe_exact_release, observe_exact_tag
from scripts.getzilla_factory_release_review import ReleaseReviewFacts


def _grant_matches(intent, stage, grant):
    if type(grant) is not ArtifactGrantObservation or grant.intent != intent or grant.stage != stage:
        return False
    action, resource = (("git-push-tag", intent.tag) if stage == "tag" else
                        ("github-release", f"dimkox/getzilla@{intent.tag}"))
    return (stage in ("tag", "release") and grant.action == action and grant.resource == resource
            and type(grant.expires_at) is datetime and grant.expires_at.utcoffset() is not None
            and grant.expires_at > datetime.now(timezone.utc))


def _matches_qualification(intent, stage, grant, qualified):
    if (type(intent) is not ReleaseIntent or not _grant_matches(intent, stage, grant)
            or type(qualified) is not ReleaseQualification or type(qualified.decision) is not ReleaseDecision
            or qualified.decision.allowed is not True or qualified.decision.reasons
            or (qualified.decision.version, qualified.decision.source_commit, qualified.decision.source_tree)
            != (intent.version, intent.source_commit, intent.source_tree)
            or (qualified.artifact_sha256, qualified.artifact_size, qualified.receipt_sha256)
            != (intent.artifact_sha256, intent.artifact_size, grant.receipt_sha256)
            or type(qualified.ci) is not ReleaseCIFacts or type(qualified.review) is not ReleaseReviewFacts
            or qualified.ci.policy_digest != qualified.policy_digest or qualified.review.policy_digest != qualified.policy_digest
            or qualified.ci.source != qualified.review.source or not qualified.ci.workflows):
        return False
    source = qualified.ci.source
    if (source.repository, source.source_commit, source.source_tree, source.review_tree) != (
            "Dimkox/Getzilla", intent.source_commit, intent.source_tree, intent.source_tree):
        return False
    tag = qualified.tag_observation
    if stage == "tag":
        return (type(tag) is ReleaseTagAbsence and tag.repository_id == 1404516308
                and (tag.repository, tag.tag, tag.source_commit, tag.source_tree)
                == ("Dimkox/Getzilla", intent.tag, intent.source_commit, intent.source_tree))
    return type(tag) is ReleaseTagObservation and tag.matches(intent)


@dataclass
class _ReservationScope:
    intent: ReleaseIntent
    stage: str
    deadline: float
    facts: tuple[ArtifactGrantObservation, ReleaseQualification] | None = None


class _GuardedReleaseJournal(ReleaseDispatchJournal):
    """Keep exact observations pinned for one existing journal reserve operation."""

    def __init__(self, store, actor, *, root, artifact_root, pr_number, credential_provider, enabled):
        if (type(enabled) is not bool or not isinstance(root, Path) or not isinstance(artifact_root, Path)
                or type(pr_number) is not int or not 1 <= pr_number < 2**63
                or enabled and not callable(credential_provider)):
            raise ReleaseDispatchError("release_guarded_host_invalid")
        self._root, self._artifact_root = root, artifact_root
        self._pr_number, self._credential_provider, self._enabled = pr_number, credential_provider, enabled
        self._scope = ContextVar("release-reservation-observations", default=None)
        super().__init__(store, actor, authority=self._observe_authority,
                         observe_tag=self._observe_pinned_tag if enabled else None,
                         observe_release=observe_exact_release if enabled else None)

    def reserve(self, intent, stage):
        if self._scope.get() is not None:
            raise ReleaseDispatchError("release_guarded_host_busy")
        token = self._scope.set(_ReservationScope(intent, stage, time.monotonic()+240))
        try:
            return super().reserve(intent, stage)
        finally:
            self._scope.reset(token)

    def _observe_authority(self, intent, stage):
        scope = self._scope.get()
        if (not self._enabled or scope is None or scope.intent != intent or scope.stage != stage
                or time.monotonic() >= scope.deadline):
            return False
        # First require independently observed existing operator file / exact
        # named Core grant. Missing grants never open a credential or provider.
        first = observe_artifact_grant(self._root, self._artifact_root, intent, stage)
        if not _grant_matches(intent, stage, first):
            return False
        qualified = qualify_release(self._root, self._artifact_root, intent, self._pr_number,
                                    credential_provider=self._credential_provider)
        if (not _matches_qualification(intent, stage, first, qualified)
                or qualified.ci.source.pr_number != self._pr_number):
            return False
        again = observe_artifact_grant(self._root, self._artifact_root, intent, stage)
        if (again != first or not _grant_matches(intent, stage, again)
                or time.monotonic() >= scope.deadline):
            return False
        facts = (again, qualified)
        if scope.facts is None:
            scope.facts = facts
        # Existing journal calls authority again under its idempotency lock and
        # after tag readback. A changed grant epoch, receipt, CI, review, source
        # or ref observation cannot transfer to this reservation.
        return scope.facts == facts

    def _observe_pinned_tag(self, intent):
        scope = self._scope.get()
        if (scope is None or scope.intent != intent or scope.stage != "release" or scope.facts is None
                or time.monotonic() >= scope.deadline):
            return None
        tag = observe_exact_tag(intent)
        return tag if type(tag) is ReleaseTagObservation and tag == scope.facts[1].tag_observation else None


def build_guarded_release_journal(store, actor, *, root: Path, artifact_root: Path, pr_number: int,
                                  credential_provider=None, enabled=False):
    """No default activation or writer. Explicitly composed host only.

    A known exact tag allows reconciliation into the journal's existing release
    reservation path, which already requires the prior exact tag reservation.
    An unqualified/unknown tag or missing operator record can never reserve.
    """
    return _GuardedReleaseJournal(store, actor, root=root, artifact_root=artifact_root, pr_number=pr_number,
                                 credential_provider=credential_provider, enabled=enabled)
