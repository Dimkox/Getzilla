"""Bounded product source projection. Adapters only see already owned bytes."""

import json
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from itertools import islice

from .workflow_inputs import MAX_SOURCE_BYTES

MAX_SOURCES = 256


@dataclass(frozen=True)
class SourceInput:
    source_id: str
    media_type: str
    payload: bytes | None
    start: int
    end: int
    expected_digest: str | None = None
    declared_version: str | None = None


def _digest(payload: bytes) -> str:
    return sha256(payload).hexdigest()


def observe_native_sources(root, data, requirements, relative):
    """Validate the native source cut and hold any supplemental source bytes."""
    from .requirements_intake import IntakeError

    for source in data["sources"]:
        if source["uri"] != "native:" + relative or source["locator"]["path"] != relative:
            raise IntakeError("unsupported_source_acl")
        if source["sha256"] != _digest(requirements) or source["locator"]["end"] > len(requirements.splitlines()):
            raise IntakeError("stale_source")
    if any(row["operation"] != "develop" or row["resource"] != "repository" for row in data["permissions"]):
        raise IntakeError("unsupported_permission_contract")
    if "supplemental_source" not in data:
        return None

    from ._policy_legacy import (
        DEFAULT_CONTROL_PLANE, DEFAULT_PROTECTED, DEFAULT_SECRET_READ,
        _configured_patterns, _secret_path_match,
    )
    from .architecture import ArchitectureError
    from .architecture_diff import _GitOperation, _git_blob, _git_blob_entry, _head_commit
    from .source_admission import sensitive_class
    from .workflow_inputs import _read_regular
    from .workflow_storage import _strict_json

    source = data["supplemental_source"]
    path = source["path"]
    raw = _read_regular(root, '.getzilla/config/policy.json', limit=262144)
    if _digest(raw) != data["policy"]["digest"]:
        raise IntakeError("stale_policy")
    config = _strict_json(raw, limit=262144)
    policies = (("control_plane_paths", DEFAULT_CONTROL_PLANE),
                ("protected_paths", DEFAULT_PROTECTED), ("secret_read_paths", DEFAULT_SECRET_READ))
    for key, defaults in policies:
        if _secret_path_match(path, defaults + _configured_patterns(config, key, defaults)):
            raise IntakeError("unsupported_source_acl")
    if sensitive_class(path, allow_examples=False) is not None:
        raise IntakeError("unsupported_source_acl")

    try:
        with _GitOperation(root) as scope:
            head = _head_commit(root, _scope=scope)
            pinned = _git_blob_entry(root, source["commit"], path, _scope=scope)
            if (pinned is None or pinned[1] > MAX_SOURCE_BYTES or
                    _git_blob_entry(root, head, path, _scope=scope) != pinned):
                raise IntakeError("stale_supplemental_source")
            payload = _git_blob(root, head, path, required=True, _scope=scope)
            if _digest(payload) != source["sha256"] or _head_commit(root, _scope=scope) != head:
                raise IntakeError("stale_supplemental_source")
    except ArchitectureError:
        raise IntakeError("stale_supplemental_source") from None
    return payload


def _line_locator(source):
    return [{"kind": "lines", "start": source.start, "end": source.end}]


def _reference(source, digest, locators):
    revision = digest
    if digest is not None and source.declared_version is not None:
        revision = _digest(f"source-v2\0{source.declared_version}\0{digest}".encode("utf-8"))
    return {
        "source_id": source.source_id,
        "revision": revision,
        "snapshot_digest": digest,
        "media_type": source.media_type,
        "locators": locators,
        "permitted_use": "product-intake-read",
    }


def _result(original, status, *, gaps=(), content=None, derived=()):
    return {
        "original_ref": original,
        "extracted_content": content,
        "derived_refs": list(derived),
        "read_status": status,
        "gaps": list(gaps),
        "mapping_current": status == "complete",
        "authority": False,
    }


def _source_change(before, current, *, compare_locators=True):
    if before is None or before["revision"] is None or current["revision"] is None:
        return None
    if before["revision"] != current["revision"]:
        return "source_revision_changed"
    if compare_locators and before["locators"] != current["locators"]:
        return "source_locator_changed"
    return None


class NativeTextAdapter:
    media_types = frozenset({"text/markdown", "text/plain"})

    def read(self, source, digest):
        try:
            source.payload.decode("utf-8")
            lines = source.payload.splitlines(keepends=True)
        except UnicodeDecodeError:
            return _result(_reference(source, digest, []), "unavailable", gaps=("invalid_utf8",))
        if not 1 <= source.start <= source.end <= len(lines):
            return _result(_reference(source, digest, []), "partial", gaps=("locator_outside_snapshot",))
        original = _reference(source, digest, _line_locator(source))
        selected = b"".join(lines[source.start - 1:source.end])
        derived_digest = _digest(selected)
        origin = original["revision"]
        derived_revision = _digest(f"text-v1\0{origin}\0{source.start}\0{source.end}\0{derived_digest}".encode())
        derived = {
            **original,
            "revision": derived_revision,
            "snapshot_digest": derived_digest, "media_type": "text/plain",
            "original_revision": origin,
        }
        return _result(original, "complete", content=selected.decode("utf-8"), derived=(derived,))


def _read(source, adapters):
    if source.payload is None:
        return _result(_reference(source, None, []), "unavailable", gaps=("snapshot_unavailable",))
    if len(source.payload) > MAX_SOURCE_BYTES:
        return _result(_reference(source, None, []), "partial", gaps=("snapshot_exceeds_limit",))
    digest = _digest(source.payload)
    if source.expected_digest is not None and digest != source.expected_digest:
        return _result(_reference(source, digest, []), "changed", gaps=("snapshot_digest_mismatch",))
    adapter = next((item for item in adapters if source.media_type in item.media_types), None)
    if adapter is None:
        original = _reference(source, digest, [])
        result = _result(original, "unsupported", gaps=("adapter_unavailable",))
        if source.expected_digest is not None:
            identity = {field: original[field] for field in ("source_id", "revision", "snapshot_digest", "media_type")}
            encoded = json.dumps(["source-adapter-candidate-v1", *identity.values()], separators=(",", ":"))
            result["adapter_candidate"] = {
                "candidate_id": _digest(encoded.encode("utf-8")),
                **identity,
                "authority": False,
                "receipt_eligible": False,
            }
        return result
    return adapter.read(source, digest)


def collect_product_sources(original_goal, inputs, adapters=(NativeTextAdapter(),), *,
                            previous_bundle=None, previous_refs=None, include_content=True):
    """Preserve advisory source lineage without granting access to any input."""
    previous = previous_refs or {}
    if previous_bundle is not None:
        original_goal = previous_bundle["original_goal"]
        previous = {entry["original_ref"]["source_id"]: entry["original_ref"]
                    for entry in previous_bundle["sources"]}
    inputs = tuple(islice(inputs, MAX_SOURCES + 1))
    if len(inputs) > MAX_SOURCES:
        raise ValueError("product source limit exceeded")
    if len({source.source_id for source in inputs}) != len(inputs):
        raise ValueError("duplicate product source identity")
    results = []
    remaining_content = MAX_SOURCE_BYTES
    for source in inputs:
        result = _read(source, adapters)
        before = previous.get(source.source_id)
        change = _source_change(before, result["original_ref"], compare_locators=previous_bundle is None)
        if change == "source_revision_changed":
            result["previous_revision"] = before["revision"]
        if change is not None:
            if result["read_status"] == "complete":
                result["read_status"] = "changed"
                result["gaps"].append(change)
            result["mapping_current"] = False
        if not include_content:
            del result["extracted_content"]
        elif result["extracted_content"] is not None:
            size = len(result["extracted_content"].encode("utf-8"))
            if size > remaining_content:
                result = _result(result["original_ref"], "partial", gaps=("bundle_content_limit",))
                if change == "source_revision_changed":
                    result["previous_revision"] = before["revision"]
            else:
                remaining_content -= size
        results.append(result)
    return {"schema_version": 2, "original_goal": original_goal, "sources": results}


def _native_input(source, requirements=None):
    return SourceInput(source["id"], "text/markdown", requirements, source["locator"]["start"],
                       source["locator"]["end"], source["sha256"], source["version"])


def _native_refs(sources):
    refs = {}
    for source in sources:
        native = _native_input(source)
        refs[native.source_id] = _reference(native, native.expected_digest, _line_locator(native))
    return refs


def _history_link_guard(root, package, cleanup):
    """Check that the only extra link is in the selected native CAS recovery directory."""
    from . import fsx
    from .requirements_intake import IntakeError

    recovery_path = ".getzilla/runtime/workflow-cas/" + package.name
    directories = []
    aliases = {}

    def check(info):
        if info.st_nlink == 1:
            return
        if info.st_nlink != 2:
            raise IntakeError("intake_source_history_unavailable")
        if not directories:
            directories.append(fsx.open_dir(root))
            cleanup.callback(fsx.close_dir, directories[-1])
            for component in recovery_path.split("/"):
                directories.append(fsx.open_dir_at(directories[-1], component))
                cleanup.callback(fsx.close_dir, directories[-1])
            with fsx.scandir(directories[-1]) as entries:
                for position, entry in enumerate(entries, 1):
                    if position > 20_000:
                        raise IntakeError("intake_source_history_unavailable")
                    if re.fullmatch(r"\.agb-recovery-[0-9a-f]{24}", entry.name):
                        alias = fsx.lstat_at(directories[-1], entry.name)
                        if stat.S_ISREG(alias.st_mode) and not fsx.is_link(alias):
                            aliases[(alias.st_dev, alias.st_ino)] = entry.name

        identity = (info.st_dev, info.st_ino)
        name = aliases.get(identity)
        if name is None:
            raise IntakeError("intake_source_history_unavailable")
        alias = fsx.lstat_at(directories[-1], name)
        if (fsx.is_link(alias) or not stat.S_ISREG(alias.st_mode) or alias.st_nlink != 2 or
                (alias.st_dev, alias.st_ino) != identity):
            raise IntakeError("intake_source_history_unavailable")
        fsx.validate_directory_path(root, recovery_path, directories[-1], opened_ancestors=tuple(directories))

    return check


def _previous_native_refs(root, package, route, stored, cut, sources):
    if cut["generation"] == 1:
        return {}
    from . import intake_publication as publication
    from .package_status import read_package_file
    from .requirements_intake import IntakeError

    unavailable = "intake_source_history_unavailable"
    unresolved = _native_refs(sources)
    previous = {}
    remaining = publication.MAX_RETAINED_BYTES
    with ExitStack() as cleanup:
        link_guard = _history_link_guard(root, package, cleanup)
        try:
            while unresolved and cut["generation"] > 1:
                transaction = stored["publication_id"]
                if not publication._hex(transaction):
                    raise IntakeError(unavailable)
                path = publication.BASE + f"publications/{transaction}.json"
                relative = (package / path).relative_to(root).as_posix()
                raw = read_package_file(root, relative, limit=remaining, link_guard=link_guard)
                saved = publication._strict_json(raw, limit=remaining)
                remaining -= len(raw)
                core = saved["core"]
                version = saved["version"]
                if (type(version) is not int or version != 1 or saved["publication_id"] != transaction or
                        publication.digest(core, "publication-v1") != transaction or
                        core["route_id"] != route["route_id"] or core["identity"] != stored["identity"] or
                        any(core[key] != cut[key] for key in ("D", "S", "R"))):
                    raise IntakeError(unavailable)

                old, old_cut = saved["old_state"], core["old_cut"]
                if (not publication._cut(old_cut) or old_cut["generation"] != cut["generation"] - 1 or
                        core["old_generation"] != old_cut["generation"] or core["expected_state"] != old_cut["M"] or
                        publication._result(old)["cut"] != old_cut or
                        (old["identity"] != stored["identity"] and
                         not publication.earlier_task_epoch(old["identity"], stored["identity"]))):
                    raise IntakeError(unavailable)

                # Keep looking past publications that retained the same source reference.
                prior = _native_refs(old["projection"]["input"]["sources"])
                for source_id, reference in tuple(unresolved.items()):
                    before = prior.get(source_id)
                    if before is None:
                        del unresolved[source_id]
                    elif _source_change(before, reference):
                        previous[source_id] = before
                        del unresolved[source_id]
                stored, cut = old, old_cut
        except (ValueError, OSError, KeyError, TypeError):
            raise IntakeError(unavailable) from None
    return previous


def project_supplemental_source(original_goal, source, obligations, payload):
    """Project already validated supplemental bytes as advisory metadata only."""
    end = max(1, len(payload.splitlines())) if source["media_type"] in NativeTextAdapter.media_types else 1
    candidate = SourceInput(source["id"], source["media_type"], payload, 1, end,
                            source["sha256"], source["commit"])
    projection = collect_product_sources(original_goal, [candidate], include_content=False)["sources"][0]
    projection["mapping_current"] = False
    criteria = {criterion for requirement in obligations
                if requirement["id"] in source["requirement_ids"]
                for criterion in requirement["criterion_ids"]}
    return {
        "path": source["path"], "commit": source["commit"], "projection": projection,
        "requirement_ids": source["requirement_ids"], "criterion_ids": sorted(criteria),
    }


def project_committed_product_sources(root, package, route, stored, cut, data, requirements, supplemental=None):
    """Project source changes from the current state and its authenticated predecessors."""
    previous = _previous_native_refs(root, package, route, stored, cut, data["sources"])
    bundle = project_native_product_sources(route["task"], data["sources"], data["requirements"], requirements,
                                            previous_refs=previous)
    if supplemental is not None:
        bundle["supplemental_source"] = project_supplemental_source(
            route["task"], data["supplemental_source"], data["requirements"], supplemental)
    return bundle


def project_native_product_sources(original_goal, sources, obligations, requirements, *, previous_refs=None):
    """Project the exact bytes already validated and held by native intake."""
    inputs = (_native_input(source, requirements) for source in sources)
    bundle = collect_product_sources(original_goal, inputs, previous_refs=previous_refs, include_content=False)
    bindings = {result["original_ref"]["source_id"]: result for result in bundle["sources"]}
    bundle["requirements"] = [
        {"requirement_id": row["id"], "source_id": row["source_id"],
         "source_revision": bindings[row["source_id"]]["original_ref"]["revision"],
         "mapping_current": bindings[row["source_id"]]["mapping_current"]}
        for row in obligations
    ]
    return bundle


def project_native_requirement_trace(data, assessment, requirements, original_goal, requirement_id, cut):
    """Project one requirement and its source from an already validated cut."""
    from .requirements_intake import IntakeError

    requirement = next((row for row in data["requirements"] if row["id"] == requirement_id), None)
    if requirement is None:
        raise IntakeError("requirement_unmapped")
    source = next((row for row in data["sources"] if row["id"] == requirement["source_id"]), None)
    if source is None:
        raise IntakeError("source_trace_unavailable")
    bundle = project_native_product_sources(original_goal, (source,), (requirement,), requirements)
    read = bundle["sources"][0]
    if not read["mapping_current"]:
        raise IntakeError("source_trace_unavailable")
    field = f"requirements.{requirement_id}.criterion_ids"
    return {
        "report_version": 2, "requirement_id": requirement_id, "criterion_ids": requirement["criterion_ids"],
        "source_ref": read["original_ref"], "source_version": source["version"],
        "draft_digest": cut["D"], "spec_digest": cut["S"],
        "readiness_findings": [row for row in assessment["missing"]
                               if row["field"] == field and row["reason"] == "requirement_unmapped"],
        "accepted": False, "authority": False, "receipt_eligible": False,
    }


def project_adapter_task_binding(observed, candidate_id, criterion_ids, expected_cut_digest):
    """Project advisory binding data; caller must independently obtain a current owned cut.

    This function never reads the repository, publishes a graph or grants execution.
    A stale or caller-supplied snapshot cannot establish authority through this helper.
    """
    from .requirements_intake import IntakeError

    def sha64(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    def unique_strings(values):
        return (type(values) in (list, tuple) and bool(values)
                and all(type(value) is str and value for value in values)
                and len(set(values)) == len(values))

    try:
        if (not sha64(candidate_id) or not sha64(expected_cut_digest) or not unique_strings(criterion_ids)
                or observed["status"] != "observed" or observed["cut_digest"] != expected_cut_digest):
            raise IntakeError("adapter_source_binding")
        source = observed["product_sources"]["supplemental_source"]
        projection = source["projection"]
        candidate = projection["adapter_candidate"]
        if (candidate["candidate_id"] != candidate_id or projection["authority"] is not False
                or candidate["authority"] is not False or candidate["receipt_eligible"] is not False
                or not sha64(candidate["snapshot_digest"]) or not unique_strings(source["requirement_ids"])
                or not unique_strings(source["criterion_ids"]) or set(criterion_ids) != set(source["criterion_ids"])
                or not isinstance(source["commit"], str)
                or re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", source["commit"]) is None):
            raise IntakeError("adapter_source_binding")
        return {"binding": {"candidate_id": candidate_id, "source_commit": source["commit"],
                            "source_sha256": candidate["snapshot_digest"], "cut_digest": expected_cut_digest,
                            "requirement_ids": list(source["requirement_ids"])},
                "authority": False, "receipt_eligible": False}
    except (KeyError, TypeError, AttributeError) as error:
        raise IntakeError("adapter_source_binding") from error
