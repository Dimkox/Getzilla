"""Bind product scenarios and delivery to the native task graph."""

import ast
from functools import partial
from hashlib import sha1, sha256
import os
from pathlib import Path
import re
import stat
import subprocess
import tomllib
from uuid import UUID

from .contracts import ContractError, HEX40, canonical_digest, canonical_json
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


def _trusted_host_git():
    """Only the fixed, canonical root-owned host executable can inspect Claw source."""
    if os.name != "posix":
        raise ContractError("native_target_source_unavailable")
    executable = Path("/usr/bin/git")
    try:
        # Never select an executable through the caller's PATH or repository.
        if executable.resolve(strict=True) != executable:
            raise ValueError
        for parent in executable.parents:
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError
        info = executable.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not info.st_mode & 0o111):
            raise ValueError
    except (OSError, ValueError, RuntimeError) as exc:
        raise ContractError("native_target_source_unavailable") from exc
    return str(executable)


def _claw_source_blobs(root, expected_sha, expected_tree):
    if any(not isinstance(value, str) or not HEX40.fullmatch(value) for value in (expected_sha, expected_tree)):
        raise ContractError("native_target_source_identity")
    executable = _trusted_host_git()
    environment = {
        "HOME": str(root), "PATH": os.defpath, "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
    }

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

    def object_bytes(kind, oid):
        if not HEX40.fullmatch(oid):
            raise ValueError
        size = int(git("cat-file", "-s", oid))
        if not 0 < size <= 262144:
            raise ValueError
        raw = git("cat-file", kind, oid)
        if (len(raw) != size or sha1(f"{kind} {size}\0".encode() + raw,
                                    usedforsecurity=False).hexdigest() != oid):
            raise ValueError
        return raw

    trees = {}

    def tree_entries(oid):
        if oid not in trees:
            raw = object_bytes("tree", oid)
            entries = {}
            offset = 0
            while offset < len(raw):
                space = raw.find(b" ", offset)
                nul = raw.find(b"\0", space + 1)
                if space < 0 or nul < 0 or nul + 21 > len(raw):
                    raise ValueError
                mode, name = raw[offset:space], raw[space + 1:nul]
                if (mode not in {b"40000", b"100644", b"100755", b"120000", b"160000"}
                        or not name or name in {b".", b".."} or b"/" in name or name in entries):
                    raise ValueError
                entries[name] = (mode, raw[nul + 1:nul + 21].hex())
                offset = nul + 21
            trees[oid] = entries
        return trees[oid]

    before = fingerprint()
    if before != (expected_sha.encode("ascii"), expected_tree.encode("ascii")):
        raise ContractError("native_target_source_mismatch")
    facts, documents = {}, {}
    try:
        headers = object_bytes("commit", expected_sha).split(b"\n\n", 1)[0].splitlines()
        tree_header = b"tree " + expected_tree.encode("ascii")
        if not headers or headers[0] != tree_header or sum(line.startswith(b"tree ") for line in headers) != 1:
            raise ValueError
        for path in _CLAW_SOURCE_FILES:
            # Follow and hash every raw Git tree on the fixed path. A blob's
            # own digest alone cannot establish membership under this commit.
            directory = expected_tree
            parts = path.encode("ascii").split(b"/")
            for part in parts[:-1]:
                mode, directory = tree_entries(directory)[part]
                if mode != b"40000":
                    raise ValueError
            mode, object_name = tree_entries(directory)[parts[-1]]
            if mode not in {b"100644", b"100755"}:
                raise ValueError
            body = object_bytes("blob", object_name)
            documents[path] = body.decode("utf-8")
            facts[path] = {"object_id": object_name, "sha256": sha256(body).hexdigest(), "mode": mode.decode("ascii")}
    except (UnicodeError, ValueError, KeyError) as exc:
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


def _source_intent_binding(profile, sha, intent, store):
    """Observe, not authorize, the target committed by the existing root and native cut.

    The normalized intent is only a proposed preimage. Its digest must be
    read back independently from the existing accepted root and native intake.
    No plaintext target, owner claim or configured UUID is evidence by itself.
    """
    contract = "factory.claw.source-intent-binding/v1"

    def denied(reason):
        return {"contract": contract, "state": "unqualified", "reason": reason}

    if type(intent) is not ProductIntent:
        return denied("source_preimage_unavailable")
    boundary = getattr(store, "workflow_boundary", None)
    if (type(boundary) is not NativeWorkflowBoundary or str(boundary.root) != profile[0]
            or boundary.repository_id != profile[1] or boundary.product_root != profile[2]):
        return denied("source_root_unavailable")
    try:
        # Reuse the native task/graph lock and the existing SQL prerequisite
        # validation. SQL row locks are reads; this observer writes no records.
        with boundary.locked(), store._transaction() as cursor:
            current = boundary._native_inputs()
            intake = boundary.native_port.read_product_intake()
            cut = intake["cut"]
            if (intake.get("status") != "observed" or intake.get("product_intent_digest") != intent.digest
                    or current["head"] != sha or cut["S"] != current["authority"]["spec_digest"]):
                return denied("source_cut_mismatch")
            decision = intake.get("native_decision")
            route = current["route"]
            if (intake.get("assessment", {}).get("status") != "ready" or not isinstance(decision, dict)
                    or decision.get("event", {}).get("decision") != "accept"
                    or decision.get("principal") != route["session_id"]
                    or decision.get("identity", {}).get("logical_task_id") != route["logical_task_id"]
                    or decision.get("identity", {}).get("authority_epoch") != route["authority_epoch"]
                    or any(decision.get(key) != cut[key] for key in ("D", "R", "C"))):
                return denied("source_owner_decision_unavailable")
            root = boundary.admitted_root(cursor, current, live=False)
            if (root.source_digest != intent.digest or root.spec_digest != cut["S"]
                    or root.exact_base_sha != sha or root.governance.exact_head_sha != sha):
                return denied("source_root_mismatch")
            product = intent.to_dict()
            if (sha256(b"product-intent-v1\0" + canonical_json(product)).hexdigest() != intent.digest
                    or product["delivery_target"] != profile[3] or product["owner_decisions"] != []):
                return denied("source_target_mismatch")
            refs = product["source_refs"]
            if len(refs) != 1 or refs[0]["sha256"] != cut["R"]:
                return denied("source_target_mismatch")
            revision = sha256(f"source-v2\0{refs[0]['version']}\0{refs[0]['sha256']}".encode()).hexdigest()
            sources = intake["product_sources"]["sources"]
            if (not sources or any(row["original_ref"]["revision"] != revision
                    or row["original_ref"]["snapshot_digest"] != cut["R"]
                    or row["read_status"] != "complete" or row["mapping_current"] is not True
                    for row in sources)):
                return denied("source_target_mismatch")
            for group in ("acceptance_criteria", "invariants", "forbidden_outcomes"):
                if sorted((row["id"], row["statement"]) for row in product[group]) != sorted(
                        (row["id"], row["statement"]) for row in current["native"][group]):
                    return denied("source_target_mismatch")
            if tuple(sorted(row["id"] for row in product["acceptance_criteria"])) != root.acceptance_ids:
                return denied("source_root_mismatch")
            state, _ = boundary._snapshot(cursor)
            roster = profile[4].split(",") if profile[4] else []
            if (set(roster) != set(state["bindings"].values())
                    or state["graph_digest"] != current["graph"]["graph_digest"]
                    or state["authority_digest"] != current["authority_digest"]
                    or intake != boundary.native_port.read_product_intake()):
                return denied("source_roster_or_cut_mismatch")
            return {
                "contract": contract, "state": "verified_source_only", "repository": profile[1],
                "root": profile[2], "target": profile[3], "product_intent_digest": intent.digest,
                "root_intent_digest": root.intent_digest, "intake_draft_digest": cut["D"],
                "intake_cut_digest": intake["cut_digest"], "spec_digest": cut["S"],
                "graph_digest": state["graph_digest"], "source_sha": sha,
                "roster_digest": canonical_digest(sorted(roster)),
            }
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return denied("source_binding_unavailable")


def describe_claw_target_source(profile, expected_sha, expected_tree, *, source_intent=None, store=None):
    """Disabled source discovery for Claw; never a deployment or authority producer."""
    root = _claw_profile(profile)
    documents, facts = _claw_source_blobs(root, expected_sha, expected_tree)
    _check_claw_source_layout(documents)
    descriptor = {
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
    # Explicit trusted-host opt-in. The packet-worker descriptor is never
    # promoted by a source binding, even when the exact commitment is verified.
    if source_intent is not None or store is not None:
        descriptor["source_intent_binding"] = _source_intent_binding(profile, expected_sha, source_intent, store)
    return descriptor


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
    supplemental = intake["product_sources"].get("supplemental_source")
    if supplemental is not None and not supplemental["projection"]["mapping_current"]:
        candidate = supplemental["projection"].get("adapter_candidate")
        if candidate is None or graph.get("schema_version") != 2:
            raise ContractError("product_source_adapter_required")
        expected = {"candidate_id": candidate["candidate_id"], "source_commit": supplemental["commit"],
                    "source_sha256": candidate["snapshot_digest"], "cut_digest": intake["cut_digest"],
                    "requirement_ids": supplemental["requirement_ids"]}
        bindings = [node for node in graph["tasks"] if "adapter_source" in node]
        if (len(bindings) != 1 or bindings[0]["adapter_source"] != expected
                or set(bindings[0]["covers"]) != set(supplemental["criterion_ids"])):
            raise ContractError("product_source_adapter_required")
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
        if graph["schema_version"] == 2:
            raise ContractError("source_adapter_qualification_not_composed")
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
