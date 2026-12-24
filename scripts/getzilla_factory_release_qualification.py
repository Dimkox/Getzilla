"""Inactive, read-only exact-source release qualification; not a publication grant.

A receipt alone is not provenance: verify the actual contents against immutable
Git blobs and the exact source tree before combining independent observations.
Unknown tag state is never absence. No configuration or writer is installed.
"""

from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import stat
import time
import zipfile

from getzilla.architecture_diff import run_git_read
from getzilla.fsx import ReadOnlyBoundRoot
from getzilla.release_state import CheckRun, ReleaseDecision, decide_release, parse_release_state
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent, ReleaseTagObservation
from scripts.getzilla_factory_release_ci_policy import load_release_ci_policy
from scripts.getzilla_factory_release_ci_readback import ReleaseCIFacts, observe_source_ci
from scripts.getzilla_factory_release_readback import (ReleaseTagAbsence, observe_absent_tag,
                                                      observe_current_main_merge, observe_exact_tag)
from scripts.getzilla_factory_release_review import ReleaseReviewFacts, observe_release_review


_MAX_ZIP = 64 * 1024 * 1024
_MAX_UNPACKED = 128 * 1024 * 1024
_MAX_ENTRIES = 20000


@dataclass(frozen=True)
class ReleaseQualification:
    decision: ReleaseDecision
    policy_digest: str
    ci: ReleaseCIFacts
    review: ReleaseReviewFacts
    artifact_sha256: str
    artifact_size: int
    receipt_sha256: str
    tag_observation: ReleaseTagAbsence | ReleaseTagObservation

    @property
    def tag_disposition(self):
        return ("tag_absence_observed" if type(self.tag_observation) is ReleaseTagAbsence else "reconcile_only")

    # An observed decision is not grant issuance, and creates no reservation.


def _refuse(code):
    return ReleaseDispatchError(code)


def _git(root, *args):
    code, output, _ = run_git_read(root, list(args), timeout=30)
    if code:
        raise _refuse("release_source_unavailable")
    return output


def _source(root, intent):
    if (_git(root, "rev-parse", "HEAD").strip().decode("ascii") != intent.source_commit
            or _git(root, "rev-parse", intent.source_commit + "^{tree}").strip().decode("ascii") != intent.source_tree):
        raise _refuse("release_source_conflict")
    version = _git(root, "show", intent.source_commit + ":VERSION").strip().decode("ascii")
    state = parse_release_state(json.loads(_git(root, "show", intent.source_commit + ":RELEASE_STATE.json")))
    if version != intent.version or state.source_version != version:
        raise _refuse("release_version_conflict")
    if state.published is not None and state.published_version == version:
        raise _refuse("VERSION_ALREADY_PUBLISHED_FROM_OTHER_SOURCE" if state.published["commit"] != intent.source_commit
                      else "release_version_already_published")
    if state.source_state != "source_candidate":
        raise _refuse("release_version_conflict")
    return state


def _artifact(root, artifact_root, intent):
    # The host provides fixed roots, never paths from the public request. Read
    # bounded single-link snapshots and prove the ZIP from source, not a flag.
    with ReadOnlyBoundRoot(artifact_root) as bound:
        artifact = bound.read(intent.artifact_name, limit=_MAX_ZIP)
        receipt = bound.read(f"release-{intent.version}.json", limit=65536)
    if artifact is None or receipt is None:
        raise _refuse("release_artifact_unavailable")
    expected = dict(schema_version="release-artifact-receipt-v1", version=intent.version,
                    source_commit=intent.source_commit, source_tree=intent.source_tree,
                    artifact_name=intent.artifact_name, artifact_sha256=intent.artifact_sha256,
                    publication_status="built")
    record = json.loads(receipt.content)
    if (type(record) is not dict or any(type(record.get(key)) is not type(value) or record[key] != value
                                      for key, value in expected.items())
            or artifact.sha256 != intent.artifact_sha256 or len(artifact.content) != intent.artifact_size):
        raise _refuse("release_artifact_conflict")
    entries = _git(root, "ls-tree", "-r", "-lz", intent.source_commit).split(b"\0")
    blobs = {}
    for row in entries[:-1]:
        fields, path = row.split(b"\t", 1)
        mode, kind, oid, size = fields.split()
        if kind != b"blob" or mode not in (b"100644", b"100755") or len(oid) != 40:
            raise _refuse("release_artifact_tree_unsupported")
        blobs[path.decode("utf-8")] = (mode, oid, int(size))
    if not blobs or len(blobs) > _MAX_ENTRIES or sum(item[2] for item in blobs.values()) > _MAX_UNPACKED:
        raise _refuse("release_artifact_tree_unsupported")
    with zipfile.ZipFile(io.BytesIO(artifact.content)) as archive:
        members = archive.infolist()
        if len(members) > _MAX_ENTRIES or len({item.filename for item in members}) != len(members):
            raise _refuse("release_artifact_conflict")
        files = {item.filename: item for item in members if not item.is_dir()}
        directories = {name[:index+1] for name in blobs for index, character in enumerate(name) if character == "/"}
        if set(files) != set(blobs) or any(item.filename not in directories for item in members if item.is_dir()):
            raise _refuse("release_artifact_conflict")
        for name, (mode, oid, size) in blobs.items():
            item = files[name]
            # Git archive uses DOS mode zero for regular nonexecutables, and
            # Unix permissions for executable files. Reject other encodings.
            permissions = item.external_attr >> 16
            regular = (item.create_system == 0 and item.external_attr == 0 and mode == b"100644"
                       or item.create_system == 3 and stat.S_ISREG(permissions)
                       and bool(permissions & 0o111) == (mode == b"100755"))
            if not regular or item.file_size != size:
                raise _refuse("release_artifact_conflict")
            data = archive.read(item)
            digest = hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\x00" + data,
                                  usedforsecurity=False).hexdigest().encode("ascii")
            if len(data) != size or digest != oid:
                raise _refuse("release_artifact_conflict")
    return (artifact.sha256, len(artifact.content), receipt.sha256)


def _matches_absence(observation, intent):
    return (type(observation) is ReleaseTagAbsence and type(observation.repository_id) is int
            and observation.repository_id == 1404516308
            and (observation.repository, observation.tag, observation.source_commit, observation.source_tree)
            == ("Dimkox/Getzilla", intent.tag, intent.source_commit, intent.source_tree))


def _observe_tag(intent, pr_number):
    existing = observe_exact_tag(intent)
    if existing is not None:
        if type(existing) is not ReleaseTagObservation or not existing.matches(intent):
            raise _refuse("release_tag_state_unknown")
        return existing
    # An unavailable first read is NOT absence. Only the dedicated observer's
    # repeated actual 404 and exact public/source identity can prove this state.
    absent = observe_absent_tag(intent, pr_number)
    if not _matches_absence(absent, intent):
        raise _refuse("release_tag_state_unknown")
    return absent


def _repeat_tag(intent, pr_number, original):
    if type(original) is ReleaseTagAbsence:
        return observe_absent_tag(intent, pr_number)
    return observe_exact_tag(intent)


def qualify_release(root: Path, artifact_root: Path, intent: ReleaseIntent, pr_number: int, *, credential_provider):
    """Produce source/artifact/CI/review facts only; fail closed on missing tag proof."""
    if type(intent) is not ReleaseIntent:
        raise _refuse("release_intent_invalid")
    started = time.monotonic()
    state = _source(root, intent)
    artifact = _artifact(root, artifact_root, intent)
    policy = load_release_ci_policy()
    ci = observe_source_ci(intent, pr_number)
    review = observe_release_review(intent, pr_number, credential_provider=credential_provider)
    source = observe_current_main_merge(intent, pr_number)
    if (type(ci) is not ReleaseCIFacts or type(review) is not ReleaseReviewFacts or source is None
            or ci.source != source or review.source != source or ci.policy_digest != policy.digest
            or review.policy_digest != policy.digest or review.app_id != policy.reviewer_app_id
            or review.bot_id != policy.reviewer_bot_id):
        raise _refuse("release_qualification_evidence_unavailable")
    required = tuple(context for pin in policy.required for _, context in pin.required)
    actual = tuple((workflow.workflow_id, workflow.workflow_blob_sha, workflow.app_id,
                    tuple((job.job, job.context) for job in workflow.jobs)) for workflow in ci.workflows)
    selected = tuple((pin.workflow_id, pin.workflow_blob_sha, pin.producer_app_id, pin.required) for pin in policy.required)
    if not required or actual != selected:
        raise _refuse("release_qualification_evidence_conflict")
    tag = _observe_tag(intent, pr_number)
    if (load_release_ci_policy() != policy or _source(root, intent) != state
            or _artifact(root, artifact_root, intent) != artifact
            or _repeat_tag(intent, pr_number, tag) != tag
            or observe_current_main_merge(intent, pr_number) != source
            or load_release_ci_policy() != policy or time.monotonic() - started > 120):
        raise _refuse("release_qualification_stale")
    decision = decide_release(state, source_commit=intent.source_commit, source_tree=intent.source_tree,
                              required_checks=required,
                              checks=[CheckRun(name, "success", source.source_commit) for name in required],
                              review={"tree": review.source.review_tree, "status": "pass"},
                              existing_tags={intent.tag: tag.source_commit} if type(tag) is ReleaseTagObservation else {},
                              metadata_tree_after_checks=source.source_tree)
    return ReleaseQualification(decision, policy.digest, ci, review, artifact[0], artifact[1], artifact[2], tag)
