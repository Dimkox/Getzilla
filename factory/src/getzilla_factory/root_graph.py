"""Bind a compiled native graph to its admitted Factory root and publish its nodes.

T04 compiles the graph from the package of the change under the route of the root. The graph
lives in files; Factory learns it through one intake per node. This module holds the rule that
binds every node to the root on the database state of the root, and the construction of the
intake body of a node from the intake body of the root.

The trust of the M0 authority of each node is not decided here: the store checks it on intake.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

WORKFLOW_SOURCE_PREFIX = "workflow:v1:"
# The fields that a node shares with its root. A difference is a node of another change.
BINDING_FIELDS = ("repository_id", "route_id", "change_id", "policy_digest")
# The handoff names the same commit as base and head: the specification sources are the head.
HANDOFF_COMMITS = ("exact_base_sha", "exact_head_sha")
MAX_NODES = 64
CLOSED_ROOT_STATES = frozenset({"cancelled", "superseded", "dead"})


class RootGraphError(Exception):
    """A node is not bound to the root, or the graph is not publishable. The text names the rule."""


def node_key(source_id: str, change_id: str) -> str:
    if not source_id.startswith(WORKFLOW_SOURCE_PREFIX + change_id + ":"):
        raise RootGraphError("source-id: not a workflow node of the change of the root")
    return source_id[len(WORKFLOW_SOURCE_PREFIX) + len(change_id) + 1:]


def check_binding(root: Mapping[str, Any], nodes: list[Mapping[str, Any]], *, root_state: str) -> list[str]:
    """Check every node body against the intake body of the root; return the sorted node keys."""
    if root_state in CLOSED_ROOT_STATES:
        raise RootGraphError(f"root-closed: the root is {root_state}")
    if not nodes:
        raise RootGraphError("graph-empty: the graph has no node")
    if len(nodes) > MAX_NODES:
        raise RootGraphError(f"graph-limit: more than {MAX_NODES} nodes")
    keys = []
    for body in nodes:
        key = node_key(body.get("source_id", ""), root["change_id"])
        if body.get("source_type") != "api":
            raise RootGraphError(f"source-type: node {key} is not an API source")
        for field in BINDING_FIELDS:
            if body.get(field) != root[field]:
                raise RootGraphError(f"root-{field.replace('_', '-')}: node {key} is not bound to the root")
        governance = body.get("governance") or {}
        authority = body.get("m0_authority") or {}
        if authority.get("exact_head_sha") is not None and (
            authority["exact_head_sha"] != governance.get("exact_head_sha")
        ):
            raise RootGraphError(f"head: the M0 authority of node {key} names another head")
        keys.append(key)
    if len(set(keys)) != len(keys):
        raise RootGraphError("duplicate-node: two nodes have one key")
    return sorted(keys)


def build_node_intakes(workflow_root, root: Mapping[str, Any], m0_authority: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Bodies of the nodes of the compiled graph under `workflow_root`, one per node key.

    `root` is the accepted intake body of the root task. The handoff and the limits of a node
    are those of the root at the head of the graph. `m0_authority` is one closed form; in the
    observed form the head is the head of the graph.
    """
    from .workflow import NativeWorkflowBoundary

    boundary = NativeWorkflowBoundary(
        workflow_root, root["repository_id"], verify_authority=lambda cursor, intake: True
    )
    described = boundary.describe()
    bodies = []
    for node in sorted(described["nodes"], key=lambda item: item["node_key"]):
        body = {field: deepcopy(root[field]) for field in (*BINDING_FIELDS[1:], "limits")}
        body.update(repository_id=root["repository_id"])
        for section in ("architecture", "governance"):
            body[section] = deepcopy(root[section])
            for name in HANDOFF_COMMITS:
                body[section][name] = node["exact_head_sha"]
        authority = deepcopy(dict(m0_authority))
        if "observed_at" in authority:
            # The observed form names the head; the exception form is closed without it.
            authority["exact_head_sha"] = node["exact_head_sha"]
        body.update(
            contract_version=1,
            request_id="00000000-0000-0000-0000-000000000000",
            source_type="api",
            source_id=node["source_id"],
            source_digest=node["source_digest"],
            exact_base_sha=node["exact_head_sha"],
            spec_digest=node["spec_digest"],
            m0_authority=authority,
            acceptance_ids=list(node["acceptance_ids"]),
        )
        body["request_id"] = node_request_id(body)
        bodies.append(body)
    return bodies


def node_request_id(body: Mapping[str, Any]) -> str:
    """A request identifier that is stable for one body and changes with the M0 authority.

    A retry of the publication sends the same body and receives the same task. A new observation
    of the authority is a new request: the command key of the intake binds the request digest.
    """
    from uuid import NAMESPACE_URL, uuid5

    from .contracts import canonical_digest

    identity = canonical_digest({name: body[name] for name in ("source_id", "source_digest", "m0_authority")})
    return str(uuid5(NAMESPACE_URL, "https://factory.local/root-graph/" + identity))


def publish(service, store, root_task_id: str, nodes: list[Mapping[str, Any]], *, actor, now, correlation_id=None):
    """Check the binding of each node on the state of the root, then intake the nodes by key.

    One intake is one transaction. A publication that stops in the middle leaves a part of the
    graph; the workflow boundary refuses an incomplete graph (`task-mapping-unavailable`), and
    a retry completes it, because the request identifier of a node is stable.
    """
    from .contracts import TaskIntakeV1

    root_task = service.get_task(root_task_id, actor=actor)
    service._require(actor, "task:submit", root_task.repository_id)
    root_state, root_body = store.task_intake(root_task_id)
    root = {field: root_body[field] for field in BINDING_FIELDS}
    root["repository_id"] = root_task.repository_id
    if root_body.get("repository_id") != root_task.repository_id or root_state != root_task.status.value:
        raise RootGraphError("root-changed: the root changed during the publication, repeat the command")
    check_binding(root, nodes, root_state=root_state)
    ordered = sorted(nodes, key=lambda body: node_key(body["source_id"], root["change_id"]))
    published = []
    for body in ordered:
        intake = TaskIntakeV1.from_dict(body, now=now)
        result = store.intake(intake, actor, now, correlation_id=correlation_id or body["request_id"],
                              root_task_id=root_task_id)
        published.append(dict(node_key=node_key(body["source_id"], root["change_id"]),
                              task_id=result.task.task_id, status=result.task.status.value,
                              generation=result.task.generation, created=result.created))
    return dict(root_task_id=root_task_id, root_state=root_state, nodes=published)


__all__ = ["BINDING_FIELDS", "CLOSED_ROOT_STATES", "MAX_NODES", "RootGraphError", "build_node_intakes",
           "check_binding", "node_key", "node_request_id", "publish"]
