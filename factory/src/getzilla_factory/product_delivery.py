"""Bind product scenarios and delivery to the native task graph."""

from .contracts import ContractError
from .product_intake import ProductIntent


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
) -> dict:
    product = intent.to_dict()
    if product["delivery_target"] != target:
        raise ContractError("product_delivery_target_mismatch")
    intake = read_intake(root)
    if intake.get("status") != "observed" or intake["cut_digest"] != expected_intake_cut:
        raise ContractError("product_intake_cut_mismatch")
    sources = product["source_refs"]
    if len(sources) != 1 or sources[0]["sha256"] != intake["cut"]["R"]:
        raise ContractError("product_intake_source_mismatch")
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
    if read_intake(root) != intake:
        raise ContractError("product_intake_changed_during_compile")
    return {
        "target": target, "intake_cut_digest": expected_intake_cut, "graph": graph,
        "convergence": report, "scenario_tasks": scenario_tasks,
    }
