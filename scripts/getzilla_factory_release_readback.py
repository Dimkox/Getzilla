"""Trusted read-only release readback ports; no publication or grant issuance."""

from dataclasses import dataclass
import time

from getzilla.github_metadata import AnonymousGitHubMetadata, MetadataUnavailable
from getzilla.release_state import ReleaseStateError, _tag_object, _tag_ref, observe_release

from getzilla_factory.contracts import HEX40
from getzilla_factory.github_intake_context import HEADS_URL, main_sha
from scripts.getzilla_factory_intake import read_main

from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseDispatchJournal, ReleaseIntent, ReleaseTagObservation


_REPOSITORY = "Dimkox/Getzilla"
_REPOSITORY_ID = 1404516308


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


@dataclass(frozen=True)
class ReleaseMergeSource:
    """Observed tree equivalence, NOT a reviewer verdict or release authority."""

    repository: str
    pr_number: int
    source_commit: str
    source_tree: str
    review_head: str
    review_tree: str
    first_parent: str


def _merged_pull_identity(value, intent, number):
    if (type(value) is not dict or type(value.get("number")) is not int or value["number"] != number
            or value.get("state") != "closed" or value.get("merged") is not True
            or value.get("merge_commit_sha") != intent.source_commit):
        raise ReleaseDispatchError("release_merge_source_conflict")
    base, head = value.get("base"), value.get("head")
    if type(base) is not dict or type(head) is not dict or base.get("ref") != "main":
        raise ReleaseDispatchError("release_merge_source_conflict")
    for item in (base, head):
        repo, sha = item.get("repo"), item.get("sha")
        if (type(repo) is not dict or type(repo.get("id")) is not int or repo["id"] != _REPOSITORY_ID
                or repo.get("full_name") != _REPOSITORY or type(sha) is not str or not HEX40.fullmatch(sha)):
            raise ReleaseDispatchError("release_merge_source_conflict")
    return base["sha"], head["sha"]


def _tree(value, sha):
    if (type(value) is not dict or value.get("sha") != sha or type(value.get("tree")) is not dict
            or type(value["tree"].get("sha")) is not str or not HEX40.fullmatch(value["tree"]["sha"])):
        raise ReleaseDispatchError("release_merge_source_conflict")
    return value["tree"]["sha"]


def _current_main():
    try:
        return main_sha(read_main(HEADS_URL))
    except Exception:
        # The existing reader may refuse or be rate limited. Unknown never
        # means the supplied commit is the current head of main.
        return None


def observe_current_main_merge(intent: ReleaseIntent, pr_number: int) -> ReleaseMergeSource | None:
    """Observe exact normal-merge source equivalence for one current Getzilla main.

    The reviewed head is derived from the provider, never supplied by a caller.
    Squash/rebase, changed parent or changed tree refuse; no reviewer decision,
    CI result, approval epoch, or artifact provenance is inferred here.
    """
    if type(intent) is not ReleaseIntent or type(pr_number) is not int or not 1 <= pr_number < 2**63:
        raise ReleaseDispatchError("release_merge_source_invalid")
    before = _current_main()
    if before is None:
        return None
    if before != intent.source_commit:
        raise ReleaseDispatchError("release_merge_source_conflict")
    metadata = AnonymousGitHubMetadata(_REPOSITORY)
    try:
        base, head = _merged_pull_identity(metadata.pull(pr_number), intent, pr_number)
        merge = metadata.commit(intent.source_commit)
        parents = merge.get("parents") if type(merge) is dict else None
        if (type(parents) is not list or len(parents) != 2 or any(type(item) is not dict for item in parents)
                or [item.get("sha") for item in parents] != [base, head] or base == head):
            raise ReleaseDispatchError("release_merge_source_conflict")
        merged_tree = _tree(merge, intent.source_commit)
        review_tree = _tree(metadata.commit(head), head)
        if merged_tree != intent.source_tree or review_tree != merged_tree:
            raise ReleaseDispatchError("release_merge_source_conflict")
        if _merged_pull_identity(metadata.pull(pr_number), intent, pr_number) != (base, head):
            raise ReleaseDispatchError("release_merge_source_conflict")
    except MetadataUnavailable:
        return None
    after = _current_main()
    if after is None:
        return None
    if after != before:
        raise ReleaseDispatchError("release_merge_source_conflict")
    return ReleaseMergeSource(_REPOSITORY, pr_number, intent.source_commit, merged_tree,
                              head, review_tree, base)


@dataclass(frozen=True)
class ReleaseTagAbsence:
    """Two observed absent responses bracketed by public repo and source facts.

    Point-in-time readback only: no tag reservation, grant or dispatch authority.
    """
    repository: str
    repository_id: int
    tag: str
    source_commit: str
    source_tree: str


def _public_repository(value):
    return (type(value) is dict and type(value.get("id")) is int and value["id"] == _REPOSITORY_ID
            and value.get("full_name") == _REPOSITORY and value.get("private") is False
            and value.get("visibility") == "public" and value.get("fork") is False
            and value.get("default_branch") == "main")


def observe_absent_tag(intent: ReleaseIntent, pr_number: int) -> ReleaseTagAbsence | None:
    """Exact public Getzilla ref absence, never infer from MetadataUnavailable.

    Two actual closed 404 observations must agree while repository identity,
    public visibility, current main and the reviewed merge source stay exact.
    This is not an immutable lock on a provider ref.
    """
    if type(intent) is not ReleaseIntent:
        raise ReleaseDispatchError("release_intent_invalid")
    started = time.monotonic()
    try:
        source = observe_current_main_merge(intent, pr_number)
        metadata = AnonymousGitHubMetadata(_REPOSITORY)
        if source is None or not _public_repository(metadata.repository()):
            return None
        if metadata.source_tag_absent(intent.tag) is not True or metadata.source_tag_absent(intent.tag) is not True:
            return None
        if not _public_repository(metadata.repository()):
            return None
        if observe_current_main_merge(intent, pr_number) != source or time.monotonic() - started > 60:
            return None
    except (MetadataUnavailable, ReleaseDispatchError):
        return None
    return ReleaseTagAbsence(_REPOSITORY, _REPOSITORY_ID, intent.tag, intent.source_commit, intent.source_tree)
