"""The first approved packet. Pin the reviewed request, never interpret its commands."""

from contextlib import nullcontext
from dataclasses import asdict
import hashlib

from .contracts import HEX40, HEX64, canonical_digest
from .execution_contracts import TaskPacketV1
from . import packet_client
from .planner import build_dag
from .workflow import WorkflowBoundary, WorkflowRejected

TITLE = "Give generated landing sections accessible names"
BODY = """Generated content sections have visible headings but no explicit accessible names. Use each section's existing heading to name the section, following the pattern already used for the hero.

## AC
AC-001 Each generated content section has an aria-labelledby value that points to the unique ID of its own h2. Preserve section anchors and escaped heading text.

## FILES
factory/src/getzilla_factory/landing_renderer.py
factory/tests/test_landing_renderer.py

## FORBID
Do not edit .github/, architecture/, trust-ci/, or files outside FILES. Do not change M0, FIT, security policy, or cost accounting.

## RED
Add assertions to test_renderer_escapes_spec_and_preserves_source_indexing_jsonld_and_csp_facts that require the generated section to reference its own h2. Run `PYTHONPATH=factory/src python3 -m unittest factory.tests.test_landing_renderer.LandingRendererTests.test_renderer_escapes_spec_and_preserves_source_indexing_jsonld_and_csp_facts` and observe failure on the existing renderer.

## GREEN
With the renderer change in place, run `PYTHONPATH=factory/src python3 -m unittest factory.tests.test_landing_renderer`. The assertions and existing renderer tests must pass."""
NODE, = build_dag(dict(number=857, title=TITLE, body=BODY, labels=[{"name": "factory"}]))
SOURCE = canonical_digest(dict(repository="dimkox/getzilla", number=857, title=TITLE, body=BODY))
PROMPT = (TITLE + "\n\n" + BODY).encode()
PROMPT_DIGEST = hashlib.sha256(PROMPT).hexdigest()


def expected(base):
    if not isinstance(base, str) or not HEX40.fullmatch(base):
        raise WorkflowRejected("packet-base-unavailable")
    return dict(repository_id="Dimkox/Getzilla", source_type="github_issue_projection",
                source_id="dimkox/getzilla/issues/857", source_digest=SOURCE,
                route_id="github-" + SOURCE[:12], change_id="issue-857-" + SOURCE[:8],
                acceptance_ids=sorted(NODE.acceptance), exact_base_sha=base, exact_head_sha=base,
                spec_digest=canonical_digest(dict(planning="planning-on-exact-base", exact_base_sha=base,
                                                  source_digest=SOURCE, plan=asdict(NODE))))


def _verified(context, task_id):
    packet = context.get("github_packet")
    intent = packet.get("intent_digest") if isinstance(packet, dict) else None
    revision = expected(context.get("base_sha"))
    if (not isinstance(intent, str) or not HEX64.fullmatch(intent)
            or context.get("head_sha") != revision["exact_head_sha"]
            or packet != dict(revision, task_id=task_id, intent_digest=intent)):
        raise WorkflowRejected("packet-scope-mismatch")
    return revision, intent


class PacketBoundary(WorkflowBoundary):
    """Only for the trusted database loader. It locks the accepted intake on the store cursor."""

    repository_id = "Dimkox/Getzilla"

    def locked(self):
        # All mutable authority lives in the transaction, with no native file locks.
        return nullcontext()

    def _snapshot(self, cursor):
        state, nodes = super()._snapshot(cursor)
        if (set(nodes) != {NODE.node_key} or nodes[NODE.node_key]["files"] != sorted(NODE.files)
                or nodes[NODE.node_key]["covers"] != sorted(NODE.acceptance)):
            raise WorkflowRejected("packet-scope-mismatch")
        # The store calls validate() in the claim transaction before replay or lease allocation.
        _verified(state["context"], state["bindings"][NODE.node_key])
        return state, nodes


def bind(material, candidate, grant, context):
    # The registry template holds no file grants. Derive them only after the store
    # verifies a fenced claim against the same approved workflow snapshot.
    revision, intent = _verified(context, grant.task_id)
    if (candidate.node_key != NODE.node_key or candidate.factory_task_id != grant.task_id
            or intent != grant.packet_digest or material.get("legacy_intent_digest") != intent
            or any(material.get(k) != v for k, v in revision.items() if not k.startswith("source_"))):
        raise WorkflowRejected("packet-scope-mismatch")
    return sorted(NODE.files)


def verify_packet(packet, prompt):
    authority = packet.authority
    revision = expected(authority.exact_base_sha)
    if (TaskPacketV1.from_dict(packet.to_dict(include_digest=False)) != packet
            or packet.role != "writer" or packet.repository_id != revision["repository_id"]
            or packet.provider.adapter_id != packet_client.CLIENT or packet.provider.model_id != packet_client.MODEL
            or prompt.encode() != PROMPT or authority.prompt_template_digest != PROMPT_DIGEST
            or tuple(sorted(NODE.files)) != packet.capability_policy.allowed_paths
            or tuple(revision["acceptance_ids"]) != packet.acceptance_ids
            or any(getattr(authority, key) != revision[key] for key in
                   ("spec_digest", "route_id", "change_id", "exact_head_sha"))):
        raise WorkflowRejected("packet-scope-mismatch")
