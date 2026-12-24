"""Trusted read-only release readback ports; no publication or grant issuance."""

from getzilla.github_metadata import AnonymousGitHubMetadata, MetadataUnavailable
from getzilla.release_state import ReleaseStateError, _tag_object, _tag_ref, observe_release

from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseDispatchJournal, ReleaseIntent, ReleaseTagObservation


_REPOSITORY = "Dimkox/Getzilla"


def observe_exact_tag(intent: ReleaseIntent) -> ReleaseTagObservation | None:
    """Observe an exact existing tag using the closed, bounded public metadata reader.

    An unavailable provider is unknown, never evidence that a tag is absent.
    The immutable objects and current ref must agree with the exact source.
    """
    if type(intent) is not ReleaseIntent:
        raise ReleaseDispatchError("release_intent_invalid")
    metadata = AnonymousGitHubMetadata(_REPOSITORY)
    try:
        original = _tag_ref(metadata, intent.tag)
        kind, oid = original
        # Same bounded annotated-tag peeling as the final release readback.
        for _ in range(4):
            if kind == "commit":
                break
            annotated = metadata.tag_object(oid)
            if annotated.get("sha") != oid:
                raise ReleaseDispatchError("release_tag_readback_conflict")
            kind, oid = _tag_object(annotated.get("object"))
        if kind != "commit" or oid != intent.source_commit:
            raise ReleaseDispatchError("release_tag_readback_conflict")
        commit = metadata.commit(oid)
        if (commit.get("sha") != oid or type(commit.get("tree")) is not dict
                or commit["tree"].get("sha") != intent.source_tree
                or _tag_ref(metadata, intent.tag) != original):
            raise ReleaseDispatchError("release_tag_readback_conflict")
    except MetadataUnavailable:
        return None
    except ReleaseStateError as exc:
        raise ReleaseDispatchError("release_tag_readback_conflict") from exc
    return ReleaseTagObservation(_REPOSITORY, intent.tag, original[1], oid, intent.source_tree)


def observe_exact_release(intent: ReleaseIntent) -> dict | None:
    """Reuse the existing independent public release/asset digest observer."""
    if type(intent) is not ReleaseIntent:
        raise ReleaseDispatchError("release_intent_invalid")
    try:
        return observe_release(intent.version, source_commit=intent.source_commit,
                               source_tree=intent.source_tree, artifact_name=intent.artifact_name,
                               artifact_sha256=intent.artifact_sha256, artifact_size=intent.artifact_size)
    except ReleaseStateError:
        # The existing observer deliberately cannot distinguish absent from
        # incomplete/conflicting provider state. Never treat this as no effect.
        return None


def build_readback_journal(store, actor, *, authority) -> ReleaseDispatchJournal:
    """Compose the actual read-only ports, requiring a separate trusted authority.

    No caller-controlled URL, observation payload, approval or writer is accepted.
    """
    return ReleaseDispatchJournal(store, actor, authority=authority,
                                  observe_tag=observe_exact_tag, observe_release=observe_exact_release)
