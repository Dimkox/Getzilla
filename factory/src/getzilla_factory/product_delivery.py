"""Bind product scenarios and delivery to the native task graph."""

import ast
from functools import partial
from hashlib import sha1, sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from uuid import UUID

from .contracts import ContractError, HEX40, canonical_digest
from .product_intake import ProductIntent, publish_product_intake
from .workflow import NativeWorkflowBoundary, WorkflowRejected



_CLAW_SOURCE_FILES = (
    "factory/runtime/gf_deploy.sh",
    "factory/runtime/gf_deploy_next.py",
    "factory/runtime/getzilla-factory.service.in",
    "factory/runtime/getzilla-factory-worker.service.in",
    "factory/pyproject.toml",
    "factory/src/getzilla_factory/server.py",
)
_CLAW_LAYOUT = {
    "releases": "/opt/getzilla-factory/releases",
    "current": "/opt/getzilla-factory/current",
    "persistent_data": "/var/lib/getzilla-factory",
    "configuration": "/etc/getzilla-factory",
    "runtime": "/run/getzilla-factory",
    "database_volume": "getzilla-factory-pgdata",
}


def _claw_profile(profile):
    try:
        if type(profile) is not tuple or len(profile) != 5 or any(not isinstance(item, str) for item in profile):
            raise ValueError
        directory, repository, task_id, target, child_ids = profile
        root = Path(directory)
        children = child_ids.split(",") if child_ids else []
        if (repository != "Dimkox/Getzilla" or target != "claw"
                or not root.is_absolute() or str(root) != directory or root.resolve(strict=True) != root
                or not (root / ".git").is_dir() or (root / ".git").is_symlink()
                or len(children) > 500 or len(set(children)) != len(children) or task_id in children
                or any(str(UUID(value)) != value for value in (task_id, *children))):
            raise ValueError
    except (OSError, ValueError, RuntimeError) as exc:
        raise ContractError("native_target_profile") from exc
    return root


def _claw_source_blobs(root, expected_sha, expected_tree):
    if any(not isinstance(value, str) or not HEX40.fullmatch(value) for value in (expected_sha, expected_tree)):
        raise ContractError("native_target_source_identity")
    executable = shutil.which("git")
    if executable is None:
        raise ContractError("native_target_source_unavailable")
    environment = {
        "HOME": str(root), "PATH": os.defpath, "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
    }
    if os.name == "nt" and "SYSTEMROOT" in os.environ:
        environment["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

    def git(*args):
        try:
            result = subprocess.run((executable, *args), cwd=root, env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ContractError("native_target_source_unavailable") from exc
        if result.returncode or len(result.stdout) > 262144:
            raise ContractError("native_target_source_unavailable")
        return result.stdout

    def fingerprint():
        return (git("rev-parse", "HEAD").strip(), git("rev-parse", "HEAD^{tree}").strip())

    before = fingerprint()
    if before != (expected_sha.encode("ascii"), expected_tree.encode("ascii")):
        raise ContractError("native_target_source_mismatch")
    facts, documents = {}, {}
    try:
        for path in _CLAW_SOURCE_FILES:
            entry = git("ls-tree", expected_sha, "--", path).decode("ascii").strip()
            metadata, selected = entry.split("\t", 1)
            mode, kind, object_name = metadata.split()
            if (selected != path or mode not in {"100644", "100755"} or kind != "blob"
                    or not HEX40.fullmatch(object_name)):
                raise ValueError
            size = int(git("cat-file", "-s", object_name))
            if not 0 < size <= 262144:
                raise ValueError
            body = git("cat-file", "blob", object_name)
            if (len(body) != size or sha1(f"blob {size}\0".encode() + body,
                                        usedforsecurity=False).hexdigest() != object_name):
                raise ValueError
            documents[path] = body.decode("utf-8")
            facts[path] = {"object_id": object_name, "sha256": sha256(body).hexdigest(), "mode": mode}
    except (UnicodeError, ValueError) as exc:
        raise ContractError("native_target_source_unavailable") from exc
    if fingerprint() != before:
        raise ContractError("native_target_source_mismatch")
    return documents, facts


def _unit_service(text):
    section, values = None, {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line
        elif section == "[Service]" and line and not line.startswith(("#", ";")):
            key, separator, value = line.partition("=")
            if not separator:
                raise ContractError("native_target_layout_unsupported")
            values.setdefault(key, []).append(value)
    return values


def _check_claw_source_layout(documents):
    deployment = documents[_CLAW_SOURCE_FILES[0]]
    shell_facts = {
        "release_root": "/opt/getzilla-factory", "state": _CLAW_LAYOUT["persistent_data"],
        "etc": _CLAW_LAYOUT["configuration"], "service_user": "getzilla-factory",
        "pg_volume": _CLAW_LAYOUT["database_volume"], "repository": "Dimkox/Getzilla",
    }
    if any(re.findall(rf"^{key}=(.*)$", deployment, re.MULTILINE) != [value]
           for key, value in shell_facts.items()):
        raise ContractError("native_target_layout_unsupported")
    for path, executable, environments, runtime in (
        (_CLAW_SOURCE_FILES[2], "python -m getzilla_factory.server", ["factory.env"], ["getzilla-factory"]),
        (_CLAW_SOURCE_FILES[3], "getzilla-factory run-worker", ["factory.env", "worker.env"], None),
    ):
        service = _unit_service(documents[path])
        expected = {
            "User": ["getzilla-factory"], "Group": ["getzilla-factory"],
            "StateDirectory": ["getzilla-factory"], "WorkingDirectory": [_CLAW_LAYOUT["persistent_data"]],
            "ExecStart": ["/opt/getzilla-factory/current/venv/bin/" + executable],
            "EnvironmentFile": ["/etc/getzilla-factory/" + value for value in environments],
            "ProtectSystem": ["strict"], "ProtectHome": ["true"], "NoNewPrivileges": ["true"],
        }
        if (any(service.get(key) != value for key, value in expected.items())
                or service.get("RuntimeDirectory") != runtime
                or {"RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths", "ReadWritePaths"} & service.keys()):
            raise ContractError("native_target_layout_unsupported")
    try:
        coordinator = ast.parse(documents[_CLAW_SOURCE_FILES[1]])
        constants = {node.targets[0].id: node.value for node in coordinator.body
                     if isinstance(node, ast.Assign) and len(node.targets) == 1
                     and isinstance(node.targets[0], ast.Name)}
        if any(ast.dump(constants.get(name)) != ast.dump(ast.parse(value, mode="eval").body)
               for name, value in {
                   "ROOT": 'Path("/opt/getzilla-factory")',
                   "CLONE": 'Path("/var/lib/getzilla-factory/repo")',
                   "SERVER": '"getzilla-factory.service"',
                   "WORKER": '"getzilla-factory-worker.service"',
               }.items()):
            raise ValueError
        deploy = next(node for node in coordinator.body if isinstance(node, ast.FunctionDef) and node.name == "deploy")
        # Recognize the actual unconditional p1-4 packet path, not a mention
        # of its name in an unreachable branch, docstring or fallback.
        staged_effects = [
            tuple(stmt.value.func.attr for stmt in block.body
                  if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                  and isinstance(stmt.value.func, ast.Attribute)
                  and isinstance(stmt.value.func.value, ast.Name) and stmt.value.func.value.id == "ops")
            for block in deploy.body if isinstance(block, ast.Try)
        ]
        scripts = tomllib.loads(documents[_CLAW_SOURCE_FILES[4]])["project"]["scripts"]
        server = ast.parse(documents[_CLAW_SOURCE_FILES[5]])
        main = next(node for node in server.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        expected_profile = ast.parse(
            'profile = tuple(os.environ.get(f"FACTORY_PRODUCT_{name}", "") for name in '
            '("REPOSITORY_ROOT", "REPOSITORY", "ROOT_TASK", "TARGET", "CHILD_TASKS"))'
        ).body[0]
        field_contract = any(ast.dump(node) == ast.dump(expected_profile) for node in main.body)
    except (ValueError, KeyError, TypeError, SyntaxError, StopIteration) as exc:
        raise ContractError("native_target_layout_unsupported") from exc
    if (("preflight", "backup") not in staged_effects
            or ("release", "import_bundle", "packet_worker", "units", "restart", "verify") not in staged_effects
            or scripts.get("getzilla-factory") != "getzilla_factory.cli:main"
            or scripts.get("getzilla-factory-server") != "getzilla_factory.server:main"
            or not field_contract):
        raise ContractError("native_target_layout_unsupported")


def describe_claw_target_source(profile, expected_sha, expected_tree):
    """Disabled source discovery for Claw; never a deployment or authority producer."""
    root = _claw_profile(profile)
    documents, facts = _claw_source_blobs(root, expected_sha, expected_tree)
    _check_claw_source_layout(documents)
    return {
        "schema_version": 1, "state": "blocked_native_authority",
        "adapter": "fixed-claw-factory-release", "source_mode": "packet-worker",
        "repository": profile[1], "target": profile[3],
        "product_profile_digest": canonical_digest({"contract": "factory.claw.source-profile/v1", "fields": profile}),
        "source_sha": expected_sha, "source_tree": expected_tree, "source_files": facts,
        "layout": dict(_CLAW_LAYOUT),
        "reasons": ["native_product_deploy_profile_not_proven", "runtime_target_authority_unverified"],
        "qualified": False, "activation_enabled": False, "host_verified": False, "runtime_profile_verified": False,
        "remote_ref_verified": False, "worktree_verified": False,
    }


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
