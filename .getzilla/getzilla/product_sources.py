"""Bounded product source projection. Adapters only see already owned bytes."""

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
        locators = [{"kind": "lines", "start": source.start, "end": source.end}]
        original = _reference(source, digest, locators)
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
        return _result(_reference(source, digest, []), "unsupported", gaps=("adapter_unavailable",))
    return adapter.read(source, digest)


def collect_product_sources(original_goal, inputs, adapters=(NativeTextAdapter(),), *,
                            previous_bundle=None, include_content=True):
    """Preserve advisory source lineage without granting access to any input."""
    previous = {}
    if previous_bundle is not None:
        original_goal = previous_bundle["original_goal"]
        previous = {entry["original_ref"]["source_id"]: entry["original_ref"]["revision"]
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
        now = result["original_ref"]["revision"]
        if before is not None and now is not None and before != now:
            result["previous_revision"] = before
            if result["read_status"] == "complete":
                result["read_status"] = "changed"
                result["gaps"].append("source_revision_changed")
            result["mapping_current"] = False
        if not include_content:
            del result["extracted_content"]
        elif result["extracted_content"] is not None:
            size = len(result["extracted_content"].encode("utf-8"))
            if size > remaining_content:
                result = _result(result["original_ref"], "partial", gaps=("bundle_content_limit",))
                if before is not None and before != now:
                    result["previous_revision"] = before
            else:
                remaining_content -= size
        results.append(result)
    return {"schema_version": 2, "original_goal": original_goal, "sources": results}


def project_native_product_sources(original_goal, sources, obligations, requirements):
    """Project the exact bytes already validated and held by native intake."""
    inputs = (SourceInput(source["id"], "text/markdown", requirements,
                         source["locator"]["start"], source["locator"]["end"], source["sha256"], source["version"])
              for source in sources)
    bundle = collect_product_sources(original_goal, inputs, include_content=False)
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
