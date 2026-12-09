"""Normalize fixture-supplied product intent and retain original source evidence."""

from dataclasses import dataclass
import hashlib
import json
import re

from .contracts import ContractError, ID, canonical_json


_GROUPS = {"AC": "acceptance_criteria", "INV": "invariants", "FORBID": "forbidden_outcomes"}
_FACT_ID = re.compile(r"(?:FACT|AC|INV|FORBID)-[0-9]{2,6}")
_LOCATOR = re.compile(r"L([1-9][0-9]{0,6})")
_MAX_DOCUMENTS = 32
_MAX_ITEMS = 512
_MAX_SOURCE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class ProductIntent:
    """An immutable normalized snapshot for later independent comparison."""

    _snapshot: bytes

    def to_dict(self):
        return json.loads(self._snapshot)

    @property
    def digest(self) -> str:
        return hashlib.sha256(b"product-intent-v1\0" + self._snapshot).hexdigest()


def _record(value, fields, label):
    if not isinstance(value, dict) or set(value) != fields:
        raise ContractError("invalid_intake_record", label)
    return value


def _text(value, label, maximum=4096):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ContractError("invalid_intake_text", label)
    try:
        if len(value.encode("utf-8")) > maximum:
            raise ContractError("invalid_intake_text", label)
    except UnicodeEncodeError as error:
        raise ContractError("invalid_intake_text", label) from error
    return value


def _id(value, label):
    if not ID.fullmatch(_text(value, label, 128)):
        raise ContractError("invalid_intake_id", label)
    return value


def _items(value, label, maximum=_MAX_ITEMS, *, required=False):
    if not isinstance(value, list) or len(value) > maximum or (required and not value):
        raise ContractError("invalid_intake_items", label)
    return value


def _unique_add(index, key, value, code):
    if key in index:
        raise ContractError(code, key)
    index[key] = value


def _documents(rows):
    documents = {}
    total = 0
    for row in _items(rows, "documents", _MAX_DOCUMENTS, required=True):
        _record(row, {"id", "version", "content", "sha256"}, "document")
        document_id = _id(row["id"], "document")
        version = _id(row["version"], "version")
        content = _text(row["content"], "document content", _MAX_SOURCE_BYTES).encode("utf-8")
        total += len(content)
        if total > _MAX_SOURCE_BYTES:
            raise ContractError("source_bundle_limit")
        digest = hashlib.sha256(content).hexdigest()
        if row["sha256"] != digest:
            raise ContractError("source_digest_mismatch", document_id)
        metadata = {"document_id": document_id, "version": version, "sha256": digest}
        _unique_add(documents, document_id, (metadata, content.decode("utf-8").splitlines()), "duplicate_document")
    return documents


def _facts(rows, documents):
    facts = {}
    for row in _items(rows, "facts", required=True):
        _record(row, {"id", "document_id", "locator"}, "fact")
        fact_id = _id(row["id"], "fact")
        if not _FACT_ID.fullmatch(fact_id):
            raise ContractError("invalid_fact_id", fact_id)
        document = documents.get(_id(row["document_id"], "document"))
        if document is None:
            raise ContractError("unknown_fact_document", fact_id)
        metadata, lines = document
        locator = _LOCATOR.fullmatch(_text(row["locator"], "locator", 8))
        if locator is None or int(locator[1]) > len(lines):
            raise ContractError("invalid_fact_locator", fact_id)
        statement = _text(lines[int(locator[1]) - 1], "source statement")
        fact = {"id": fact_id, "statement": statement, "source": {**metadata, "locator": row["locator"]}}
        _unique_add(facts, fact_id, fact, "duplicate_fact")
    return facts


def _descriptions(rows, label, extra=frozenset(), *, required=False, optional=frozenset()):
    result = {}
    for row in _items(rows, label, required=required):
        expected = {"id", "statement"} | extra
        if isinstance(row, dict):
            expected |= optional & row.keys()
        _record(row, expected, label)
        key = _id(row["id"], label)
        _text(row["statement"], label)
        _unique_add(result, key, row.copy(), "duplicate_intake_id")
    return list(result.values())


def normalize_product_intent(bundle, context, *, previous: ProductIntent | None = None) -> ProductIntent:
    """Normalize a fact inventory. Independent comparison must qualify its completeness."""
    _record(bundle, {"goal", "documents", "facts"}, "bundle")
    _record(context, {"outcome", "users", "scenarios", "delivery_target", "assumptions"}, "context")
    documents = _documents(bundle["documents"])
    facts = _facts(bundle["facts"], documents)
    groups = {name: [] for name in _GROUPS.values()}
    for key, fact in facts.items():
        group = _GROUPS.get(key.split("-", 1)[0])
        if group is not None:
            groups[group].append(fact)
    if previous is not None:
        if not isinstance(previous, ProductIntent):
            raise ContractError("invalid_previous_intent")
        earlier = previous.to_dict()
        for name, retained in groups.items():
            statements = {row["id"]: row["statement"] for row in retained}
            missing = {row["id"] for row in earlier[name] if statements.get(row["id"]) != row["statement"]}
            if missing:
                raise ContractError("missing_hard_requirement", ",".join(sorted(missing)))

    assumptions = _descriptions(context["assumptions"], "assumptions", {"fact_id", "reversal"})
    for assumption in assumptions:
        fact_id = _id(assumption["fact_id"], "assumption fact")
        if fact_id not in facts:
            raise ContractError("unknown_assumption_fact", fact_id)
        if not fact_id.startswith("FACT-"):
            raise ContractError("assumption_on_hard_requirement", fact_id)
        _text(assumption["reversal"], "assumption reversal")

    scenarios = _descriptions(
        context["scenarios"], "scenarios", required=True, optional={"criterion_ids"},
    )
    criteria = {row["id"] for row in groups["acceptance_criteria"]}
    for scenario in scenarios:
        if "criterion_ids" in scenario:
            links = _items(scenario["criterion_ids"], "scenario criteria", required=True)
            ids = {_id(link, "scenario criterion") for link in links}
            if len(ids) != len(links) or not ids <= criteria:
                raise ContractError("invalid_scenario_criteria", scenario["id"])

    result = {
        "goal": _text(bundle["goal"], "goal"),
        "outcome": _text(context["outcome"], "outcome"),
        "users": [_text(user, "user") for user in _items(context["users"], "users", required=True)],
        "scenarios": scenarios,
        "delivery_target": _text(context["delivery_target"], "delivery target"),
        "facts": list(facts.values()),
        "source_refs": [metadata for metadata, _ in documents.values()],
        "assumptions": assumptions,
        "owner_decisions": [],
        **groups,
    }
    return ProductIntent(canonical_json(result))


def verify_source_inventory(intent: ProductIntent, observed_documents, observed_facts) -> None:
    """Compare with retained source bytes and an independently captured fact inventory."""
    snapshot = intent.to_dict()
    documents = _documents(observed_documents)
    retained_refs = {source["document_id"]: source for source in snapshot["source_refs"]}
    observed_refs = {key: metadata for key, (metadata, _) in documents.items()}
    if observed_refs != retained_refs:
        raise ContractError("source_inventory_documents_mismatch")

    expected_facts = _facts(observed_facts, documents)
    actual_facts = {row["id"]: row for row in snapshot["facts"]}
    mismatches = sorted(
        key for key in expected_facts.keys() | actual_facts.keys()
        if expected_facts.get(key) != actual_facts.get(key)
    )
    if mismatches:
        raise ContractError("source_inventory_mismatch", ",".join(mismatches))


def verified_native_intake_request(
    intent: ProductIntent, observed_documents, observed_facts, snapshot, *,
    observed_requirements, observed_hard_bindings, path: str, event_id: str,
) -> dict:
    """Bind one independently observed text source to a native record request."""
    verify_source_inventory(intent, observed_documents, observed_facts)
    if len(observed_documents) != 1:
        raise ContractError("native_intake_requires_one_text_document")

    document = observed_documents[0]
    draft = json.loads(canonical_json(snapshot))
    normalized = intent.to_dict()
    expected_requirements = sorted(canonical_json(row) for row in _items(
        observed_requirements, "observed native requirements", required=True,
    ))
    if sorted(canonical_json(row) for row in draft["requirements"]) != expected_requirements:
        raise ContractError("native_structured_requirements_mismatch")

    for group in _GROUPS.values():
        actual = [(row["id"], row["statement"]) for row in draft["spec"][group]]
        expected = [(row["id"], row["statement"]) for row in normalized[group]]
        if sorted(actual) != sorted(expected):
            raise ContractError("native_requirement_projection_mismatch", group)

    sources = {row["id"]: row for row in draft["sources"]}
    requirements = {row["id"]: row for row in draft["requirements"]}
    hard_facts = {row["id"]: row for group in _GROUPS.values() for row in normalized[group]}
    if set(observed_hard_bindings) != hard_facts.keys():
        raise ContractError("native_hard_requirement_binding_mismatch")

    def verify_source(requirement, fact_id):
        line = int(hard_facts[fact_id]["source"]["locator"][1:])
        source = sources.get(requirement["source_id"])
        if (
            source is None or source["uri"] != "native:" + path
            or source["version"] != document["version"] or source["sha256"] != document["sha256"]
            or source["locator"] != {"kind": "lines", "path": path, "start": line, "end": line}
        ):
            raise ContractError("native_hard_requirement_source_mismatch", fact_id)

    for fact_id, requirement_id in observed_hard_bindings.items():
        requirement = requirements.get(requirement_id)
        if requirement is None or (fact_id.startswith("AC-") and fact_id not in requirement["criterion_ids"]):
            raise ContractError("native_hard_requirement_binding_mismatch", fact_id)
        verify_source(requirement, fact_id)

    directly_observed = set(observed_hard_bindings.values())
    for requirement_id in sorted(requirements.keys() - directly_observed):
        requirement = requirements[requirement_id]
        for criterion_id in requirement["criterion_ids"]:
            if criterion_id in hard_facts and criterion_id.startswith("AC-"):
                verify_source(requirement, criterion_id)

    draft["product_intent_digest"] = intent.digest
    return {
        "snapshot": draft,
        "requirements": document["content"],
        "event": {"kind": "record", "id": _id(event_id, "event")},
    }


def publish_product_intake(
    root, intent: ProductIntent, proposed_snapshot, *, observe_sources, native_publish,
    expected_cut, expected_state, path: str, event_id: str,
) -> dict:
    """Publish a record after an independent source observation at the native boundary."""
    observed = observe_sources(root)
    request = verified_native_intake_request(
        intent, observed["documents"], observed["facts"], proposed_snapshot,
        observed_requirements=observed["requirements"], observed_hard_bindings=observed["hard_bindings"],
        path=path, event_id=event_id,
    )
    publication = native_publish(root, request, expected_cut, expected_state)
    return {"publication": publication, "verified_draft": publication["cut"]["D"]}
