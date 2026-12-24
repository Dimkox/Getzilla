"""Bind product scenarios and delivery to the native task graph."""

from functools import partial
from hashlib import sha256

from .contracts import ContractError
from .product_intake import ProductIntent, publish_product_intake
from .workflow import NativeWorkflowBoundary, WorkflowRejected


def compile_product_delivery(
    intent: ProductIntent,
    root,
    change_id,
    bundle,
    route,
    *,
    target: str,
    current_fingerprint: str,
    receipt_errors: list[str],
    compile_graph,
    converge,
    read_intake,
    expected_intake_cut: str,
    verified_intake_draft: str,
) -> dict:
    product = intent.to_dict()
    if product["delivery_target"] != target:
        raise ContractError("product_delivery_target_mismatch")
    intake = read_intake(root, include_product_sources=True)
    if intake.get("status") != "observed" or intake["cut_digest"] != expected_intake_cut:
        raise ContractError("product_intake_cut_mismatch")
    if intake.get("assessment", {}).get("status") != "ready":
        raise ContractError("product_intake_not_ready")
    sources = product["source_refs"]
    if len(sources) != 1 or sources[0]["sha256"] != intake["cut"]["R"]:
        raise ContractError("product_intake_source_mismatch")
    source = sources[0]
    # Match the native SourceRefV2 identity derived from version and retained bytes.
    revision = sha256(f"source-v2\0{source['version']}\0{source['sha256']}".encode()).hexdigest()
    references = {
        row["original_ref"]["revision"] for row in intake["product_sources"]["sources"]
    }
    if references != {revision}:
        raise ContractError("product_intake_source_mismatch")
    if intake["cut"]["D"] != verified_intake_draft:
        raise ContractError("product_intake_draft_mismatch")
    if intake.get("product_intent_digest") != intent.digest:
        raise ContractError("product_intent_binding_mismatch")
    graph = compile_graph(root, change_id, bundle, route)
    report = converge(
        root, change_id, bundle, graph, route,
        current_fingerprint=current_fingerprint, receipt_errors=receipt_errors,
    )
    if report["status"] != "pass":
        raise ContractError("product_graph_not_converged")

    tasks_by_fact: dict[str, set[str]] = {}
    for task in graph["tasks"]:
        for fact_id in task["covers"]:
            tasks_by_fact.setdefault(fact_id, set()).add(task["task_id"])
    hard_requirements = {
        row["id"]
        for group in ("acceptance_criteria", "invariants", "forbidden_outcomes")
        for row in product[group]
    }
    missing = hard_requirements - tasks_by_fact.keys()
    if missing:
        raise ContractError("product_graph_requirements_uncovered", ",".join(sorted(missing)))

    scenario_tasks = {}
    for scenario in product["scenarios"]:
        criteria = scenario.get("criterion_ids")
        if not criteria:
            raise ContractError("product_scenario_unmapped", scenario["id"])
        scenario_tasks[scenario["id"]] = sorted({task for key in criteria for task in tasks_by_fact[key]})
    if read_intake(root, include_product_sources=True) != intake:
        raise ContractError("product_intake_changed_during_compile")
    return {
        "target": target, "intake_cut_digest": expected_intake_cut, "graph": graph,
        "convergence": report, "scenario_tasks": scenario_tasks,
    }


def publish_product_workflow(
    native, repository_id: str, root_task_id: str, intent: ProductIntent, proposed_snapshot, *,
    target: str, observe_sources, publish_root, expected_cut, expected_state, event_id: str,
) -> dict:
    """Record one intent, store its native task graph, and publish it under the admitted product root.

    `native` is a trusted host port, not request data: the real operations of the current native task,
    which `scripts/getzilla_product_publish.py` supplies. The native command records the intake under its
    own task transition. The compiler and graph CAS then run under one more transition, and they accept
    only the exact cut of that intake. `publish_root(graph_digest, authority_digest)` runs after that lock
    is free: the Factory derives both digests again under its own locks and refuses a graph that changed.
    The same event is safe to repeat after an interruption. Every durable step keeps its own identity, so
    a repeat adds no state.
    """
    boundary = NativeWorkflowBoundary(
        native.root, repository_id, verify_authority=lambda _cursor, _intake: False, product_root=root_task_id,
        native_port=native,
    )
    change_id, requirements_path = native.package()
    intake = publish_product_intake(
        native.root, intent, proposed_snapshot, observe_sources=observe_sources,
        native_publish=native.prepare_intake, expected_cut=expected_cut, expected_state=expected_state,
        path=requirements_path, event_id=event_id,
    )
    with native.transition():
        stored, stored_digest = native.stored_graph(change_id)
        delivery = compile_product_delivery(
            intent, native.root, change_id, native.source_bundle(change_id), native.route(), target=target,
            current_fingerprint=native.fingerprint(),
            # Imported status never grants completion; the Factory accepts each node on its own evidence.
            receipt_errors=["Factory semantic acceptance is required per node"],
            compile_graph=partial(native.compile_graph, stored_graph=stored),
            converge=native.converge, read_intake=native.read_intake,
            expected_intake_cut=native.cut_digest(intake["publication"]["cut"]),
            verified_intake_draft=intake["verified_draft"],
        )
        graph = delivery["graph"]
        uncovered = sorted(
            task["key"] for task in graph["tasks"] if not any(item.startswith("AC-") for item in task["covers"])
        )
        if uncovered:
            # The Factory intake of a node needs an acceptance criterion. Refuse before the graph is stored.
            raise ContractError("product_graph_node_without_acceptance", ",".join(uncovered))
        if stored != graph:
            native.store_graph(change_id, graph, stored_digest)
        with boundary.locked():
            plan = boundary.describe()
    if plan["graph_digest"] != graph["graph_digest"]:
        raise WorkflowRejected("stale-graph-publication")
    return {
        **delivery, "authority_digest": plan["authority_digest"],
        "publication": publish_root(plan["graph_digest"], plan["authority_digest"]),
    }
