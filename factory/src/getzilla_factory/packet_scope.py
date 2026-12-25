"""Bind a verified owner issue to its accepted intake and one fenced writer."""

from contextlib import closing, nullcontext
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

from .contracts import HEX40, HEX64, TaskIntakeV1, TaskLimitsV1, canonical_digest
from .execution_contracts import TaskPacketV1, _path_list, _sorted_unique
from . import packet_client
from .workflow import WorkflowBoundary, WorkflowRejected

LEDGER = Path("/var/lib/getzilla-factory-intake/admission.sqlite")
TEMPLATE = b"Factory verified owner issue packet v2"
TEMPLATE_DIGEST = hashlib.sha256(TEMPLATE).hexdigest()
NODE_KEY = re.compile(r"factory-issue-([1-9][0-9]{0,18})")
_PROTECTED_PREFIXES = (".github/", "architecture/", "trust-ci/", ".getzilla/", "factory/runtime/", "scripts/gz_",
                       "scripts/getzilla_factory_")
_PROTECTED_MODULES = frozenset({"packet_client.py", "packet_scope.py", "workspace.py", "local_writer.py",
                               "model_proxy.py"})
# A check is one literal unittest selector. Descriptive text can surround the
# backticks as in #857. No issue-provided program, flags, or environment.
_COMMAND = re.compile(
    r"(?:PYTHONPATH=factory/src +)?python3 +-m +unittest +"
    r"((?:[A-Za-z_][A-Za-z_0-9]*\.)*test_[A-Za-z_0-9]+(?:\.[A-Za-z_][A-Za-z_0-9]*){0,2})"
)


def checks(plan):
    # FILES grants model access even when a file never appears in the diff.
    for path in plan.files:
        normalized = path.casefold()
        name = normalized.rsplit("/", 1)[-1]
        if (normalized.startswith(_PROTECTED_PREFIXES) or name in _PROTECTED_MODULES
                or name.startswith(("security_", "m0_"))):
            raise WorkflowRejected("packet-path-protected")
    packet_client.validate_names(_path_list(sorted(plan.files)))
    commands = []
    for section in (plan.red_check, plan.green_check):
        parts = section.split("`")
        command = parts[0] if len(parts) == 1 else parts[1] if len(parts) == 3 else ""
        match = _COMMAND.fullmatch(command.strip())
        if not match:
            raise WorkflowRejected("packet-check-unsupported")
        selector = match[1]
        if not any(path.endswith(".py") and path.rsplit("/", 1)[-1].startswith("test_")
                   and (selector + ".").startswith(path[:-3].replace("/", ".") + ".")
                   for path in plan.files):
            raise WorkflowRejected("packet-check-outside-files")
        commands.append(("/usr/bin/env", "PYTHONPATH=factory/src", "/usr/bin/python3", "-B", "-m",
                         "unittest", selector))
    return tuple(commands)


def prompt(projection):
    return projection.plan.title + "\n\n" + projection.body


def projection_for(number, title, body, event, labeled_at):
    """Rebuild the plan from the private pin, never from supplied file grants."""
    from .github_intake import IssueRejected, _github_time, project_content
    if (type(number) is not int or not 1 <= number <= 2**63 - 1
            or type(event) is not int or not 1 <= event <= 2**63 - 1
            or not isinstance(title, str) or not title or not isinstance(body, str)):
        raise WorkflowRejected("packet-scope-mismatch")
    projection = project_content("dimkox/getzilla", number, title, body, [{"name": "factory"}])
    if not projection or len(prompt(projection).encode()) > 262144:
        raise WorkflowRejected("packet-scope-mismatch")
    checks(projection.plan)
    try:
        return replace(projection, owner_label=(event, _github_time(labeled_at)))
    except IssueRejected as exc:
        raise WorkflowRejected("packet-label-invalid") from exc


def configured_base_ref():
    from .github_intake_context import checked_base_ref
    return checked_base_ref(os.environ.get("FACTORY_PACKET_BASE_REF", "main"))


def checked_issue(base_ref, number):
    from .github_intake_context import checked_base_ref
    if checked_base_ref(base_ref) == "main":
        if number is not None:
            raise ValueError("unexpected main issue scope")
    elif type(number) is not int or not 1 <= number <= 2**63 - 1:
        raise ValueError("Linux issue scope required")
    return number


def configured_issue(base_ref):
    raw = os.environ.get("FACTORY_LINUX_ONLY_ISSUE")
    if raw is not None and not re.fullmatch(r"[1-9][0-9]{0,18}", raw):
        raise ValueError("invalid issue scope")
    return checked_issue(base_ref, int(raw) if raw is not None else None)


def worker_status(base, invocation, *, base_ref="main", issue_number=None):
    checked_issue(base_ref, issue_number)
    suffix = "" if base_ref == "main" else f" {base_ref} issue={issue_number}"
    return f"Factory packet v2 {base} {invocation}{suffix}"


def ledger_for(base_ref):
    from .github_intake_context import checked_base_ref
    return LEDGER if checked_base_ref(base_ref) == "main" else LEDGER.with_name("admission-linux-only-20261225.sqlite")


def source_id(projection, *, base_ref="main"):
    from .github_intake_context import checked_base_ref
    checked_base_ref(base_ref)
    prefix = projection.repository if base_ref == "main" else f"{projection.repository}/refs/heads/{base_ref}"
    return f"{prefix}/issues/{projection.number}"


def expected(base, projection, *, base_ref="main"):
    from .github_intake_context import checked_base_ref, planning_digest
    checked_base_ref(base_ref)
    if not isinstance(base, str) or not HEX40.fullmatch(base):
        raise WorkflowRejected("packet-base-unavailable")
    if projection.repository != "dimkox/getzilla" or projection.owner_label is None:
        raise WorkflowRejected("packet-scope-mismatch")
    source = projection.source_digest
    identity = source if base_ref == "main" else canonical_digest({"base_ref": base_ref, "source_digest": source})
    marker = "" if base_ref == "main" else "ref-"
    return dict(repository_id="Dimkox/Getzilla", source_type="github_issue_projection",
                source_id=source_id(projection, base_ref=base_ref), source_digest=source,
                route_id="github-" + marker + identity[:12], change_id=f"issue-{projection.number}-{marker}{identity[:8]}",
                acceptance_ids=sorted(projection.plan.acceptance), exact_base_sha=base, exact_head_sha=base,
                spec_digest=planning_digest(projection, base, base_ref=base_ref))


def _workflow_context(issue, revision, task, intake):
    base = revision["exact_base_sha"]
    return dict(goal=issue.plan.title, specification=issue.body, number=issue.number,
                owner_label=issue.owner_label, decisions=[],
                requirements={key: "specification#" + key for key in issue.plan.acceptance},
                base_sha=base, head_sha=base, verification=[issue.plan.red_check, issue.plan.green_check],
                limits=asdict(intake.limits), github_packet=dict(revision, task_id=task,
                                                               intent_digest=intake.intent_digest))


def check_admission_size(issue, intake, *, base_ref="main"):
    """Measure the same closed packet and mandatory context before reserving work."""
    revision = expected(intake.exact_base_sha, issue, base_ref=base_ref)
    if base_ref != "main":
        fields = dict(intake.to_dict(), exact_head_sha=intake.governance.exact_head_sha)
        if any(fields.get(k) != v for k, v in revision.items()):
            raise WorkflowRejected("packet-scope-mismatch")
    _sorted_unique(revision["acceptance_ids"], "acceptance_ids")
    # PostgreSQL assigns a UUID after admission. Its serialized width is fixed.
    context = _workflow_context(issue, revision, " " * 36, intake)
    if (len(prompt(issue).encode()) > 262144
            or len(json.dumps(context, ensure_ascii=True).encode()) > WorkflowBoundary.MAX_SCOPE_BYTES):
        raise WorkflowRejected("scope-limit")


def _validate_context(context):
    from .contracts import ArchitectureHandoffV1, GovernanceHandoffV1
    from .service import _GITHUB_ADMISSION_CONTEXT
    if not isinstance(context, dict) or context.keys() != _GITHUB_ADMISSION_CONTEXT:
        raise WorkflowRejected("packet-ledger-invalid")
    architecture = ArchitectureHandoffV1.from_dict(context["architecture"])
    governance = GovernanceHandoffV1.from_dict(context["governance"])
    if (context["repository_id"] != "Dimkox/Getzilla" or context["contract_version"] != 1
            or context["policy_digest"] != governance.governance_digest
            or architecture.architecture_digest != governance.architecture_digest
            or not (architecture.exact_base_sha == architecture.exact_head_sha ==
                    governance.exact_base_sha == governance.exact_head_sha == context["exact_base_sha"])
            or TaskLimitsV1.from_dict(context["limits"]) != TaskLimitsV1()):
        raise WorkflowRejected("packet-ledger-invalid")


def historical_pin(saved, issue, base, *, base_ref="main"):
    """Unchanged old pins protect against duplicates. They never authorize a new base."""
    from .github_intake import packet_envelope
    from .github_intake_context import planning_digest
    legacy = "packet_version" not in saved
    if legacy and base_ref != "main":
        raise WorkflowRejected("packet-ledger-invalid")
    context = saved if legacy else saved["context"]
    _validate_context(context)
    if not legacy and saved != packet_envelope(issue, context):
        raise WorkflowRejected("packet-ledger-invalid")
    revision = expected(context["exact_base_sha"], issue, base_ref=base_ref)
    if legacy:
        revision["spec_digest"] = planning_digest(replace(issue, owner_label=None), context["exact_base_sha"])
    if any(context[k] != revision[k] for k in revision.keys() & context.keys()):
        raise WorkflowRejected("packet-ledger-mismatch")
    return legacy or context["exact_base_sha"] != base


def _admission(row, *, base_ref="main"):
    from .service import _GITHUB_ADMISSION_CONTEXT
    repo, number, event, labeled_at, digest, raw = row
    data = json.loads(raw or "null")
    if repo != "dimkox/getzilla" or not isinstance(data, dict):
        raise WorkflowRejected("packet-ledger-invalid")
    # A previous release recorded only context. Retain the pin for duplicate
    # protection, but never turn it into executable input.
    if data.keys() == _GITHUB_ADMISSION_CONTEXT:
        if base_ref != "main":
            raise WorkflowRejected("packet-ledger-invalid")
        _validate_context(data)
        return None
    if (set(data) != {"packet_version", "title", "body", "context"} or data["packet_version"] != 2
            or not isinstance(data["context"], dict) or data["context"].keys() != _GITHUB_ADMISSION_CONTEXT):
        raise WorkflowRejected("packet-ledger-invalid")
    issue = projection_for(number, data["title"], data["body"], event, labeled_at)
    context = data["context"]
    _validate_context(context)
    revision = expected(context["exact_base_sha"], issue, base_ref=base_ref)
    if digest != issue.source_digest or any(context[k] != revision[k] for k in revision.keys() & context.keys()):
        raise WorkflowRejected("packet-ledger-mismatch")
    return issue, context


def admissions(db, *, number=None, on_invalid=None, base_ref="main"):
    query = "SELECT repository,number,event_id,labeled_at,digest,context FROM issue_admission"
    if number is not None:
        query += " WHERE number=?"
    for row in db.execute(query + " ORDER BY rowid", (number,) if number is not None else ()):
        try:
            admission = _admission(row, base_ref=base_ref)
        except (TypeError, KeyError, ValueError, RecursionError):
            if on_invalid is None:
                raise
            on_invalid()
            continue
        if admission is not None:
            yield admission


def read_admissions(*, number=None, on_invalid=None, base_ref="main"):
    from .github_intake import _open_admission_state
    try:
        with closing(_open_admission_state(ledger_for(base_ref), readonly=True)) as db:
            return tuple(admissions(db, number=number, on_invalid=on_invalid, base_ref=base_ref))
    except (OSError, sqlite3.Error, TypeError, KeyError, ValueError, RecursionError) as exc:
        raise WorkflowRejected("packet-ledger-unavailable") from exc


def _verified(context, task_id, *, base_ref="main"):
    packet = context.get("github_packet")
    intent = packet.get("intent_digest") if isinstance(packet, dict) else None
    try:
        issue = projection_for(context["number"], context["goal"], context["specification"],
                               *context["owner_label"])
    except (KeyError, TypeError, ValueError) as exc:
        raise WorkflowRejected("packet-scope-mismatch") from exc
    revision = expected(context.get("base_sha"), issue, base_ref=base_ref)
    if (not isinstance(intent, str) or not HEX64.fullmatch(intent)
            or context.get("head_sha") != revision["exact_head_sha"]
            or context.get("verification") != [issue.plan.red_check, issue.plan.green_check]
            or packet != dict(revision, task_id=task_id, intent_digest=intent)):
        raise WorkflowRejected("packet-scope-mismatch")
    return issue, revision, intent


def _node(issue):
    plan = issue.plan
    return dict(key=plan.node_key, depends_on=list(plan.depends_on), covers=sorted(plan.acceptance),
                files=sorted(plan.files), interfaces=[f"{issue.repository}/issues/{issue.number}"],
                red=plan.red_check, green=plan.green_check, source_sha256=issue.source_digest)


class PacketBusy(WorkflowRejected):
    """Contention on the intake identity is temporary, including after a lease."""


class PacketBoundary(WorkflowBoundary):
    """Only for the trusted database loader. It locks the accepted intake on the store cursor."""

    repository_id = "Dimkox/Getzilla"

    def __init__(self, load_current, *, base_ref="main", issue_number=None):
        self.issue_number = checked_issue(base_ref, issue_number)
        self.base_ref = base_ref
        super().__init__(load_current)

    def describe(self):
        raise WorkflowRejected("packet-intake-already-admitted")

    def locked(self):
        # All mutable authority lives in the transaction, with no native file locks.
        return nullcontext()

    def _snapshot(self, cursor):
        state, nodes = super()._snapshot(cursor)
        if len(nodes) != 1:
            raise WorkflowRejected("packet-scope-mismatch")
        key, = nodes
        issue, revision, intent = _verified(state["context"], state["bindings"][key], base_ref=self.base_ref)
        if ((self.issue_number is not None and issue.number != self.issue_number)
                or nodes != {issue.plan.node_key: _node(issue)} or state["authority_digest"] != intent
                or state["graph_digest"] != revision["spec_digest"]):
            raise WorkflowRejected("packet-scope-mismatch")
        return state, nodes


def _latest(cursor, revision, identity):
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
    return cursor.fetchone()


def _accepted(cursor, revision, context):
    identity = tuple(revision[k] for k in ("repository_id", "source_type", "source_id"))
    # Historical terminal pins never grant execution. A read-only precheck avoids
    # taking their advisory locks, which can starve independent queued sources.
    # This snapshot is only a negative filter: authorization always uses a fresh
    # lookup after locking the intake identity, including superseded revisions.
    active = {"queued", "retry", "leased", "analyzing", "implementing", "verifying", "reviewing"}
    observed = _latest(cursor, revision, identity)
    if not observed or observed[1] not in active:
        return None
    # Match the intake lock. A fenced continuation may already hold a task lock,
    # so never wait behind an intake that could be waiting to supersede us.
    cursor.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(%s,0))", ("\x1f".join(identity),))
    if cursor.fetchone() != (True,):
        raise PacketBusy("packet-intake-busy")
    # Keep capacity before task locks. claim() revalidates after locking the exact
    # row. Never filter cancelled or expired revisions out of the latest lookup.
    row = _latest(cursor, revision, identity)
    if not row:
        return None
    task, state, actor, digest, intent, key, body, now = row
    if state not in active:
        return None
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
            or canonical_digest({k: fields.get(k) for k in context}) != canonical_digest(context)
            or any(fields.get(k) != v for k, v in revision.items())):
        raise WorkflowRejected("packet-intent-mismatch")
    return str(task), intake, state


def lab_boundary(base, verify_authority, actors_file, *, base_ref="main", issue_number=None):
    """Select the oldest live pin for this release, including a leased continuation."""
    from .service import _CLAW_LAB_EXCEPTION_EXPIRY
    checked_issue(base_ref, issue_number)
    if not isinstance(base, str) or not HEX40.fullmatch(base):
        raise WorkflowRejected("packet-base-unavailable")

    def load(cursor):
        from .server import load_actors, ServerError
        from .settings import SettingsError

        selected = None
        for issue, context in read_admissions(base_ref=base_ref, number=issue_number):
            if context["exact_base_sha"] != base:
                continue
            revision = expected(base, issue, base_ref=base_ref)
            accepted = _accepted(cursor, revision, context)
            if accepted is None:
                continue
            task, intake, state = accepted
            # A previously pending admission can become queued during a run.
            # Keep its new work behind the fenced continuation.
            active = state not in {"queued", "retry"}
            if selected is None or active:
                selected = issue, revision, task, intake
            if active:
                break
        if selected is None:
            raise WorkflowRejected("packet-unavailable")
        issue, revision, task, intake = selected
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
        node = _node(issue)
        context = _workflow_context(issue, revision, task, intake)
        return dict(owner="claw-worker", permission="allow", source_current=True, convergence="pass",
                    authority_digest=intake.intent_digest, graph_digest=intake.spec_digest, nodes=[node],
                    bindings={issue.plan.node_key: task}, accepted={}, context=context)

    return PacketBoundary(load, base_ref=base_ref, issue_number=issue_number)


def bind(material, candidate, grant, context, *, base_ref="main"):
    # The registry template holds no file grants. Derive them only after the store
    # verifies a fenced claim against the same approved workflow snapshot.
    issue, revision, intent = _verified(context, grant.task_id, base_ref=base_ref)
    if (candidate.node_key != issue.plan.node_key or candidate.factory_task_id != grant.task_id
            or intent != grant.packet_digest or material.get("legacy_intent_digest") != intent
            or any(material.get(k) != v for k, v in revision.items() if not k.startswith("source_"))):
        raise WorkflowRejected("packet-scope-mismatch")
    return issue


def verify_packet(packet, text=None, *, number=None, base_ref=None):
    """Use the installed profile by default; only the matching private admission supplies grants."""
    if base_ref is None:
        base_ref = configured_base_ref()
        selected = configured_issue(base_ref)
        if selected is not None:
            if number not in (None, selected):
                raise WorkflowRejected("packet-scope-mismatch")
            number = selected
    matches = [(issue, context) for issue, context in read_admissions(number=number, base_ref=base_ref)
               if context["change_id"] == packet.authority.change_id]
    if len(matches) != 1:
        raise WorkflowRejected("packet-scope-mismatch")
    issue, context = matches[0]
    authority = packet.authority
    revision = expected(authority.exact_base_sha, issue, base_ref=base_ref)
    if (TaskPacketV1.from_dict(packet.to_dict(include_digest=False)) != packet
            or packet.role != "writer" or packet.repository_id != revision["repository_id"]
            or packet.provider.adapter_id != packet_client.CLIENT or packet.provider.model_id != packet_client.MODEL
            or packet.owner != "claw-worker" or (text is not None and text != prompt(issue))
            or hashlib.sha256(prompt(issue).encode()).hexdigest() != authority.prompt_template_digest
            or context["spec_digest"] != authority.spec_digest
            or context["architecture"]["architecture_digest"] != authority.architecture_digest
            or context["governance"]["governance_digest"] != authority.governance_digest
            or context["policy_digest"] != authority.policy_digest
            or packet.limits != TaskLimitsV1()
            or tuple(sorted(issue.plan.files)) != packet.capability_policy.allowed_paths
            or tuple(revision["acceptance_ids"]) != packet.acceptance_ids
            or any(getattr(authority, key) != revision[key] for key in
                   ("spec_digest", "route_id", "change_id", "exact_head_sha"))):
        raise WorkflowRejected("packet-scope-mismatch")
    return issue
