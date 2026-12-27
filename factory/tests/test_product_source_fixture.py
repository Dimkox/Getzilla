"""Shared real native intake/source-graph fixture for source and installed Factory tests."""
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from getzilla import continuity, state
from getzilla.change import start_change
from getzilla.intake_publication import prepare_intake, read_intake_cut, native_identity, native_policy, cut_digest
from getzilla.spec import dump_canonical_spec

ROOT = Path(__file__).resolve().parents[2]


def snapshot():
    return {'version': 1, 'identity': {'repository': 'fixture/repo', 'logical_task_id': 'task:one', 'authority_epoch': 0},
            'policy': {'version': 'local-v1', 'digest': 'a' * 64, 'decision_required': False,'question_limits':{'max_questions_per_round':5,'max_question_rounds':3}},
            'spec': {'schema_version': 2, 'change_id': '20261105-fixture',
                     'objective': {'id': 'OBJ-001', 'statement': 'Retain records.', 'success_metric': 'retention days', 'target': '7'},
                     'risk': {'tier': 'green', 'domains': []},
                     'acceptance_criteria': [{'id': 'AC-001', 'statement': 'Keep records for seven days.', 'evidence': [{'test': 'tests/test_requirements_intake.py'}]}],
                     'invariants': [], 'forbidden_outcomes': [], 'contracts': {'openapi': [], 'json_schema': [], 'events': []},
                     'observability': [], 'rollback': {'strategy': 'forward_fix', 'maximum_steps': 1}, 'approvals': {'required_scopes': []}},
            'scope': ['src/retention.py'], 'dependencies': [],
            'permissions': [{'operation': 'develop', 'resource': 'repository', 'status': 'required'}],
            'sources': [{'id': 'source-one', 'uri': 'native:requirements.md', 'version': '1', 'sha256': 'b' * 64,
                         'locator': {'kind': 'lines', 'path': 'requirements.md', 'start': 1, 'end': 2}, 'imported_status': 'done approve'}],
            'requirements': [{'id': 'REQ-001', 'source_id': 'source-one', 'criterion_ids': ['AC-001'], 'action_key': 'retain-records',
                              'facts': [{'subject': 'records', 'scope': 'project', 'facet': 'retention', 'operator': 'equals', 'value': 7, 'unit': 'days'}],
                              'interpretations': [], 'proposals': [], 'assumptions': [], 'owner_ref': None}]}



@contextmanager
def source_project_copy():
    """Use only the current payload's public native files, never the outer route or Git metadata."""
    token = state._SESSION.set(None)
    try:
        with patch.dict(os.environ), tempfile.TemporaryDirectory(prefix="getzilla-source-graph-") as temporary:
            for key in ("GETZILLA_SESSION_ID", "CLAUDE_CODE_SESSION_ID", "CODEX_SESSION_ID", "CODEX_THREAD_ID",
                        "GETZILLA_OSV_DB", "GETZILLA_OSV_ONLINE"):
                os.environ.pop(key, None)
            root = Path(temporary).resolve() / "project"
            root.mkdir()

            def ignore(directory, names):
                omitted = set(shutil.ignore_patterns("__pycache__", "*.pyc")(directory, names))
                if Path(directory) == ROOT / ".getzilla":
                    omitted.add("runtime")
                return omitted

            for relative in (".grok", ".agents", ".getzilla", ".superpowers"):
                source = ROOT / relative
                if source.is_dir():
                    shutil.copytree(source, root / relative, ignore=ignore)
            runtime = root / ".getzilla/runtime"
            runtime.mkdir(parents=True)
            (runtime / ".gitkeep").touch()
            runtime_ignore = ROOT / ".getzilla/runtime/.gitignore"
            if runtime_ignore.is_file() and not runtime_ignore.is_symlink():
                shutil.copyfile(runtime_ignore, runtime / ".gitignore")
            for relative in ("AGENTS.md", "VERSION", "ruff.toml", "bandit.yaml", ".coveragerc"):
                source = ROOT / relative
                if source.is_file():
                    shutil.copyfile(source, root / relative)
            for relative in ("engineering/changes", "engineering/adr", "engineering/runbooks", "engineering/reviews"):
                (root / relative).mkdir(parents=True, exist_ok=True)
            for args in (("init", "-q"), ("config", "user.name", "Test"), ("config", "user.email", "test@example.invalid"),
                         ("config", "maintenance.auto", "false"), ("config", "gc.auto", "0"),
                         ("add", "."), ("commit", "-qm", "initial")):
                subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
            yield root
    finally:
        state._SESSION.reset(token)


class SourceGraphFixture:
    """A mixin shared with the existing source publication suite, not a second implementation."""
    def fixture(self, root):
        # Actual hook subprocesses load the installed root's schema files, not
        # the test runner's imported package schema directory.
        source=ROOT / 'schemas'
        (root/'schemas').mkdir(exist_ok=True)
        for name in ('change-spec.schema.json','requirement-intake-v1.schema.json','intake-readiness-v1.schema.json'):
            shutil.copyfile(source/name,root/'schemas'/name)
        continuity.submit(root, 'Implement a bounded record-retention feature and preserve source requirements.', 'fixture-owner', event_id='initial')
        start_change(root)
        route = state.require_route_owner(root)
        package = root / state.get_active_change(root)['path']
        data = snapshot()
        data['identity'] = native_identity(root, route)
        data['policy'] = native_policy(root)
        data['spec']['change_id'] = route['change_id']
        (root/'tests').mkdir(exist_ok=True)
        (root/'tests/test_requirements_intake.py').write_text('# inert native evidence target\n')
        (package/'change-spec.yaml').write_text(dump_canonical_spec(data['spec']))
        requirements = 'Retain records for seven days.\n'
        (package/'requirements.md').write_text(requirements)
        relative = (package/'requirements.md').relative_to(root).as_posix()
        data['sources'][0].update(uri='native:'+relative, sha256=hashlib.sha256(requirements.encode()).hexdigest(),
                                  locator={'kind':'lines','path':relative,'start':1,'end':1})
        return package, {'snapshot':data, 'requirements':requirements, 'event': {'id':'event-one','kind':'record'}}

    def exercise_verified_text_product_intake(self, root, *, adopted_requirements=None, supplemental=False):
        from getzilla.intake_publication import trace_requirement
        from getzilla.workflow_artifacts import canonical_json, cas_write, compile_task_graph, load_source_manifest
        factory_source = ROOT / "factory" / "src"
        with patch.object(sys, "path", [str(factory_source), *sys.path]):
            from getzilla_factory.product_intake import normalize_product_intent, publish_product_intake
            from getzilla_factory.contracts import ContractError
            from getzilla_factory.product_delivery import compile_product_delivery

        package, record = self.fixture(root)
        source = record['snapshot']['sources'][0]
        retention = record['snapshot']['spec']['acceptance_criteria'][0]
        retention['statement'] = record['requirements'].strip()
        snapshot = record['snapshot']
        if supplemental:
            path = "source.diagram"
            content = b"fixture diagram with no native adapter"
            (root / path).write_bytes(content)
            snapshot["version"] = 2
            snapshot["scope"].append(path)
            snapshot["supplemental_source"] = {
                "id": "diagram", "path": path, "commit": self.commit_source(root, path),
                "sha256": hashlib.sha256(content).hexdigest(),
                "media_type": "application/x-fixture-diagram", "requirement_ids": ["REQ-001"],
            }
        for line, kind, fact_id, statement in (
            (2, 'invariants', 'INV-001', 'Preserve the record identity.'),
            (3, 'forbidden_outcomes', 'FORBID-001', 'Never restore a deleted record.'),
        ):
            record['requirements'] += statement + '\n'
            snapshot['spec'][kind] = [{**retention, 'id': fact_id, 'statement': statement}]
            source_id = f'source-{line}'
            snapshot['sources'].append({
                **source, 'id': source_id, 'locator': {**source['locator'], 'start': line, 'end': line},
            })
            requirement = copy.deepcopy(snapshot['requirements'][0])
            requirement.update(id=f'REQ-00{line}', source_id=source_id, action_key=f'retain-{line}')
            requirement['facts'][0]['facet'] = kind
            snapshot['requirements'].append(requirement)
        (package / 'requirements.md').write_text(record['requirements'])
        for row in snapshot['sources']:
            row['sha256'] = hashlib.sha256(record['requirements'].encode()).hexdigest()
        (package / 'change-spec.yaml').write_text(dump_canonical_spec(snapshot['spec']))
        document = {
            'id': 'requirements', 'version': source['version'], 'sha256': source['sha256'],
            'content': record['requirements'],
        }
        facts = [
            {'id': fact_id, 'document_id': 'requirements', 'locator': f'L{line}'}
            for line, fact_id in enumerate(('AC-001', 'INV-001', 'FORBID-001'), start=1)
        ]
        intent = normalize_product_intent(
            {'goal': 'Retain records.', 'documents': [document], 'facts': facts},
            {'outcome': 'Preserve the retention period.', 'users': ['Operator'],
             'scenarios': [{'id': 'retention', 'statement': 'Check record retention.',
                            'criterion_ids': [retention['id']]}],
             'delivery_target': root.name, 'assumptions': []},
        )
        hard_bindings = {'AC-001': 'REQ-001', 'INV-001': 'REQ-002', 'FORBID-001': 'REQ-003'}
        requirements_path = (package / 'requirements.md').relative_to(root).as_posix()
        observed_document = document
        if adopted_requirements is not None:
            content = adopted_requirements.read_bytes()
            observed_document = {**document, 'content': content.decode(), 'sha256': hashlib.sha256(content).hexdigest()}
        observed = {
            'documents': [observed_document], 'facts': facts, 'hard_bindings': hard_bindings,
            'requirements': copy.deepcopy(snapshot['requirements']),
        }
        published = publish_product_intake(
            root, intent, snapshot, observe_sources=lambda _root: copy.deepcopy(observed),
            native_publish=prepare_intake, expected_cut=None, expected_state='0' * 64,
            path=requirements_path, event_id='record-text',
        )
        first = published["publication"]
        request = copy.deepcopy(record)
        observation = read_intake_cut(root, include_product_sources=True)
        self.assertEqual(observation["product_intent_digest"], intent.digest)
        self.assertEqual(observation['assessment']['status'], 'ready')
        workflow_dir = package / "workflow"
        workflow_dir.mkdir(exist_ok=True)
        tasks_path = root / ".specify" / "specs" / "tasks.md"
        tasks_path.parent.mkdir(parents=True, exist_ok=True)
        task = {
            "key": "retention", "title": "Retain records", "depends_on": [],
            "covers": [retention["id"]], "files": ["src/retention.py"], "interfaces": ["retain_records()"],
            "red": ["python3", "-m", "unittest", "tests.test_requirements_intake"],
            "green": ["python3", "-m", "unittest", "tests.test_requirements_intake"],
            "status": "pending",
        }
        delivery_task = {
            **task, "key": "delivery", "title": "Check record identity", "covers": ["INV-001"],
            "depends_on": ["retention"], "files": ["src/delivery.py"], "interfaces": ["check_identity()"],
        }
        audit_task = {
            **task, "key": "audit", "title": "Check the deletion rule", "covers": ["FORBID-001"],
            "files": ["src/audit.py"], "interfaces": ["check_deletion()"],
        }

        def write_tasks(retention_task):
            tasks_path.write_text("".join(
                f"<!-- AGB-TASK {json.dumps(item)} -->\n" for item in (retention_task, delivery_task, audit_task)
            ), encoding="utf-8")

        write_tasks(task)
        manifest = workflow_dir / "manifest.json"
        manifest.write_text(json.dumps({"schema_version": 1, "sources": [{
            "source_type": "spec-kit", "source_version": "1", "role": "tasks",
            "path": tasks_path.relative_to(root).as_posix(),
        }]}))
        route = state.require_route_owner(root)
        graph = compile_task_graph(root, route["change_id"], load_source_manifest(root, manifest), route)
        stored_graph = workflow_dir / "task-graph.json"
        legacy = compile_task_graph(root, route["change_id"], load_source_manifest(root, manifest), route,
                                    _legacy_identity=True)
        stored_graph.write_text(json.dumps(legacy))
        self.assertEqual(trace_requirement(root, retention["id"])["task_ids"], [next(row["task_id"] for row in legacy["tasks"] if row["key"] == "retention")])
        stored_graph.write_text(json.dumps(graph))

        scenario, = intent.to_dict()['scenarios']
        self.assertEqual(scenario['id'], 'retention')
        criterion_id, = scenario['criterion_ids']
        trace = trace_requirement(root, criterion_id)
        task_ids = {row["key"]: row["task_id"] for row in graph["tasks"]}
        self.assertEqual(trace['task_ids'], [task_ids["retention"]])
        self.assertEqual(trace['task_graph_status'], 'observed')
        self.assertEqual(trace['requirement_ids'], ['REQ-001', 'REQ-002', 'REQ-003'])
        self.assertEqual(trace['source_refs'][0]['sha256'], document['sha256'])
        self.assertCountEqual([row['locator'] for row in trace['source_refs']],
                              [row['locator'] for row in snapshot['sources']])

        from getzilla.workflow_artifacts import converge

        def compile_delivery(product, expected_cut, verified_draft):
            return compile_product_delivery(
                product, root, route["change_id"], load_source_manifest(root, manifest),
                state.require_route_owner(root), target=root.name, current_fingerprint="a" * 64,
                receipt_errors=[], compile_graph=compile_task_graph, converge=converge,
                read_intake=read_intake_cut, expected_intake_cut=expected_cut,
                verified_intake_draft=verified_draft,
            )

        if supplemental:
            with self.assertRaisesRegex(ContractError, "product_source_adapter_required"):
                compile_delivery(intent, cut_digest(first["cut"]), published["verified_draft"])
            return

        self.assertEqual(
            compile_delivery(intent, cut_digest(first["cut"]), published["verified_draft"])["scenario_tasks"],
            {"retention": trace["task_ids"]},
        )
        revised_text = document["content"] + "Review retention evidence after delivery.\n"
        revised_hash = hashlib.sha256(revised_text.encode()).hexdigest()
        request["requirements"] = revised_text
        for row in request["snapshot"]["sources"]:
            row.update(version="2", sha256=revised_hash)
        request["event"]["id"] = "record-text-amended"
        latest = prepare_intake(root, request, cut_digest(first["cut"]), first["cut"]["M"])
        with self.assertRaisesRegex(ContractError, "product_intake_cut_mismatch"):
            compile_delivery(intent, cut_digest(first["cut"]), first["cut"]["D"])
        with self.assertRaisesRegex(ContractError, "product_intake_source_mismatch"):
            compile_delivery(intent, cut_digest(latest["cut"]), latest["cut"]["D"])
        amended_document = {**document, "content": revised_text, "sha256": revised_hash, "version": "2"}
        amended = normalize_product_intent(
            {"goal": intent.to_dict()["goal"], "documents": [amended_document], "facts": facts},
            {"outcome": "Preserve the retention period.", "users": ["Operator"],
             "scenarios": [{"id": "retention", "statement": "Review retention evidence after delivery.",
                            "criterion_ids": [retention["id"]]}],
             "delivery_target": root.name, "assumptions": []},
            previous=intent,
        )
        with self.assertRaisesRegex(ContractError, "product_intent_binding_mismatch"):
            compile_delivery(amended, cut_digest(latest["cut"]), latest["cut"]["D"])
        latest = publish_product_intake(
            root, amended, request["snapshot"],
            observe_sources=lambda _root: {
                "documents": [amended_document], "facts": facts,
                "requirements": record["snapshot"]["requirements"],
                "hard_bindings": {"AC-001": "REQ-001", "INV-001": "REQ-002", "FORBID-001": "REQ-003"},
            },
            native_publish=prepare_intake, expected_cut=cut_digest(latest["cut"]), expected_state=latest["cut"]["M"],
            path=(package / "requirements.md").relative_to(root).as_posix(), event_id="record-text-verified-amendment",
        )["publication"]
        write_tasks({**task, "interfaces": ["retain_with_review()"]})
        after = compile_delivery(amended, cut_digest(latest["cut"]), latest["cut"]["D"])
        self.assertEqual(after["intake_cut_digest"], cut_digest(latest["cut"]), latest["cut"]["D"])
        amended_ids = {row["key"]: row["task_id"] for row in after["graph"]["tasks"]}
        self.assertEqual(after["scenario_tasks"], {"retention": [amended_ids["retention"]]})
        self.assertNotEqual(amended_ids["retention"], task_ids["retention"])
        self.assertEqual(amended_ids["audit"], task_ids["audit"])
        downstream = next(row for row in after["graph"]["tasks"] if row["key"] == "delivery")
        self.assertEqual(downstream["depends_on"], [amended_ids["retention"]])
        old_graph_digest = hashlib.sha256(stored_graph.read_bytes()).hexdigest()
        cas_write(root, route["change_id"], "task-graph.json", canonical_json(after["graph"]), old_graph_digest)
        self.assertEqual(trace_requirement(root, criterion_id)["task_ids"], [amended_ids["retention"]])
        request["snapshot"]["sources"][0]["version"] = "3"
        request["event"]["id"] = "record-text-version-only"
        version_only = prepare_intake(root, request, cut_digest(latest["cut"]), latest["cut"]["M"])
        with self.assertRaisesRegex(ContractError, "product_intake_source_mismatch"):
            compile_delivery(amended, cut_digest(version_only["cut"]), version_only["cut"]["D"])
        request["snapshot"]["sources"][0]["version"] = "2"
        request["snapshot"]["spec"]["acceptance_criteria"][0]["statement"] = "Delete records immediately."
        request["event"]["id"] = "record-text-unverified-interpretation"
        changed = prepare_intake(root, request, cut_digest(version_only["cut"]), version_only["cut"]["M"])
        with self.assertRaisesRegex(ContractError, "product_intake_draft_mismatch"):
            compile_delivery(amended, cut_digest(changed["cut"]), latest["cut"]["D"])


class InstalledSourceGraphTests(SourceGraphFixture, unittest.TestCase):
    def test_verified_text_product_intake_preserves_source_in_native_trace(self):
        with source_project_copy() as root:
            self.exercise_verified_text_product_intake(root)
