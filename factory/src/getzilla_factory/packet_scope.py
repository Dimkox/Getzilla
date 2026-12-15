"""The first approved packet. Pin the reviewed request, never interpret its commands."""

from contextlib import nullcontext
from dataclasses import asdict
import hashlib

from .contracts import HEX40, HEX64, TaskIntakeV1, TaskLimitsV1, canonical_digest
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


class PacketBusy(WorkflowRejected):
    """Contention on the intake identity is temporary, including after a lease."""


class PacketBoundary(WorkflowBoundary):
    """Only for the trusted database loader. It locks the accepted intake on the store cursor."""

    repository_id = "Dimkox/Getzilla"

    def describe(self):
        raise WorkflowRejected("packet-intake-already-admitted")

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


def _accepted(cursor, revision):
    # Match the intake lock. A fenced continuation may already hold a task lock,
    # so never wait behind an intake that could be waiting to supersede us.
    identity = tuple(revision[k] for k in ("repository_id", "source_type", "source_id"))
    cursor.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(%s,0))", ("\x1f".join(identity),))
    if cursor.fetchone() != (True,):
        raise PacketBusy("packet-intake-busy")
    # Keep capacity before task locks. claim() revalidates after locking the exact
    # row. Never filter cancelled or expired revisions out of the latest lookup.
    cursor.execute(
        """WITH latest AS (
               SELECT t.task_id,t.state,t.intake_actor_id,t.packet_digest,t.intent_id,t.intake_actor_kind,
                      t.deadline_at,t.repository_id,t.source_id,t.source_type FROM factory.tasks t
               WHERE t.repository_id=%s AND t.source_type=%s AND t.source_id=%s
               ORDER BY t.generation DESC LIMIT 1
           )
           SELECT t.task_id,t.state,t.intake_actor_id,t.packet_digest,i.intent_digest,
                  i.idempotency_key,i.body,clock_timestamp()
           FROM latest t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
           WHERE current_database()='factory_lab' AND t.intake_actor_kind='operator'
             AND t.deadline_at>clock_timestamp() AND i.repository_id=t.repository_id
             AND i.source_id=t.source_id AND i.source_type=t.source_type
             AND i.source_digest=%s AND i.exact_base_sha=%s AND i.spec_digest=%s
             AND i.policy_digest=i.body->>'policy_digest'
             AND i.governance_digest=i.body->'governance'->>'governance_digest'
             AND i.architecture_digest=i.body->'architecture'->>'architecture_digest'""",
        (*identity, revision["source_digest"], revision["exact_base_sha"], revision["spec_digest"]),
    )
    row = cursor.fetchone()
    if not row:
        raise WorkflowRejected("packet-unavailable")
    task, state, actor, digest, intent, key, body, now = row
    if state not in {"queued", "retry", "leased", "analyzing", "implementing", "verifying", "reviewing"}:
        raise WorkflowRejected("packet-inactive")
    try:
        raw = {k: v for k, v in body.items() if k not in {"intent_digest", "idempotency_key"}}
        raw["m0_authority"] = {k: v for k, v in raw["m0_authority"].items() if v is not None}
        intake = TaskIntakeV1.from_dict(raw, now=now)
        raw.pop("request_id")
        raw["m0_authority"]["expires_at"] = intake.m0_authority.expires_at.isoformat()
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise WorkflowRejected("packet-intent-invalid") from exc
    fields = dict(body, exact_head_sha=intake.governance.exact_head_sha)
    if (actor != "claw-operator" or intake.request_id != "github-" + canonical_digest(raw)
            or intake.to_dict() != body or digest != intent
            or intake.intent_digest != intent or intake.idempotency_key != key
            or intake.policy_digest != intake.governance.governance_digest or intake.limits != TaskLimitsV1()
            or intake.governance.exact_base_sha != revision["exact_base_sha"]
            or any(fields.get(k) != v for k, v in revision.items())):
        raise WorkflowRejected("packet-intent-mismatch")
    return str(task), intake


def lab_boundary(base, verify_authority, actors_file):
    """Use only the projection for this release. The compiled node owns the file list."""
    from .service import _CLAW_LAB_EXCEPTION_EXPIRY
    revision = expected(base)

    def load(cursor):
        from .server import load_actors, ServerError
        from .settings import SettingsError

        task, intake = _accepted(cursor, revision)
        try:
            actors = load_actors(actors_file)
        except (ServerError, SettingsError, OSError, ValueError) as exc:
            raise WorkflowRejected("packet-operator-unavailable") from exc
        operators = ([a for a in actors.values() if a.actor_id == "claw-operator"]
                     if isinstance(actors, dict) else [])
        if (len(operators) != 1 or operators[0].kind != "operator" or "task:submit" not in operators[0].scopes
                or revision["repository_id"] not in operators[0].repositories):
            raise WorkflowRejected("packet-operator-unavailable")
        authority = intake.m0_authority
        if (authority.bootstrap_exception != "claw-lab-dev" or authority.issuer != "Dimkox"
                or authority.scope != "Dimkox/Getzilla:claw-lab"
                or authority.expires_at != _CLAW_LAB_EXCEPTION_EXPIRY or not verify_authority(cursor, intake)):
            raise WorkflowRejected("packet-authority-unavailable")
        node = dict(key=NODE.node_key, depends_on=list(NODE.depends_on), covers=sorted(NODE.acceptance),
                    files=sorted(NODE.files), interfaces=[revision["source_id"]], red=NODE.red_check,
                    green=NODE.green_check, source_sha256=SOURCE)
        context = dict(goal=TITLE, specification=BODY, decisions=[], requirements=dict.fromkeys(NODE.acceptance, BODY),
                       base_sha=base, head_sha=base, verification=[NODE.red_check, NODE.green_check],
                       limits=asdict(intake.limits), github_packet=dict(revision, task_id=task,
                                                                      intent_digest=intake.intent_digest))
        return dict(owner="claw-worker", permission="allow", source_current=True, convergence="pass",
                    authority_digest=intake.intent_digest, graph_digest=intake.spec_digest, nodes=[node],
                    bindings={NODE.node_key: task}, accepted={}, context=context)

    return PacketBoundary(load)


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
