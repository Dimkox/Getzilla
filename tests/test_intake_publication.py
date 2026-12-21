"""Native publication uses real package CAS, canonical routes and actual scope ACK."""
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

from tests._support import project_copy
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))
from getzilla import state, continuity
from getzilla.change import start_change
from getzilla.intake_publication import (prepare_intake, recover_intake, read_intake_cut,
                                       native_policy, native_identity, cut_digest, require_intake_ready)
from getzilla.requirements_intake import IntakeError
from getzilla.spec import dump_canonical_spec
from tests.test_requirements_intake import snapshot


class PublicationTests(unittest.TestCase):
    def fixture(self, root):
        # Actual hook subprocesses load the installed root's schema files, not
        # the test runner's imported package schema directory.
        source=Path(__file__).resolve().parents[1]/'schemas'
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

    def publish(self, root, intent):
        return prepare_intake(root, intent, expected_cut_digest=None, expected_state_digest='0'*64)

    def test_verified_text_product_intake_preserves_source_in_native_trace(self):
        with project_copy(git=True) as root:
            self.exercise_verified_text_product_intake(root)

    def exercise_verified_text_product_intake(self, root, *, adopted_requirements=None):
        from getzilla.intake_publication import trace_requirement
        from getzilla.workflow_artifacts import canonical_json, cas_write, compile_task_graph, load_source_manifest
        factory_source = Path(__file__).resolve().parents[1] / "factory" / "src"
        with patch.object(sys, "path", [str(factory_source), *sys.path]):
            from getzilla_factory.product_intake import normalize_product_intent, publish_product_intake
            from getzilla_factory.contracts import ContractError
            from getzilla_factory.product_delivery import compile_product_delivery

        package, record = self.fixture(root)
        source = record['snapshot']['sources'][0]
        retention = record['snapshot']['spec']['acceptance_criteria'][0]
        retention['statement'] = record['requirements'].strip()
        snapshot = record['snapshot']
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


    def supplemental_fixture(self, root, path='source.diagram'):
        package, intent = self.fixture(root)
        content = b'fixture diagram with no native adapter'
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(content)
        commit = self.commit_source(root, path)
        data = intent['snapshot']
        data['version'] = 2
        data['scope'] = [*data['scope'], path]
        data['supplemental_source'] = {
            'id': 'diagram-fixture', 'path': path, 'commit': commit,
            'sha256': hashlib.sha256(content).hexdigest(),
            'media_type': 'application/x-fixture-diagram',
            'requirement_ids': [data['requirements'][0]['id']],
        }
        return package, intent

    @staticmethod
    def commit_source(root, path):
        subprocess.run(['git', 'add', '--', path], cwd=root, check=True)
        subprocess.run(['git', 'commit', '-qm', 'Commit scoped source'], cwd=root, check=True)
        return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()

    def test_supplemental_source_publication_cli_returns_advisory_metadata(self):
        from tests.test_workflow_artifacts_cli import _run_cli_process
        with project_copy(git=True) as root:
            package, intent = self.supplemental_fixture(root)
            descriptor = intent['snapshot']['supplemental_source']
            request = package / 'request.json'
            request.write_text(json.dumps(intent))
            args = ['intake', 'apply', '--request', request.relative_to(root).as_posix(),
                    '--expected-cut', 'none', '--expected-state', '0' * 64]
            code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 0, output)
            published = json.loads(output)
            code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 0, output)
            self.assertEqual(json.loads(output), published)
            code, output = _run_cli_process(str(root), ['intake', 'inspect', '--product-sources'])
            self.assertEqual(code, 0, output)
            supplemental = json.loads(output)['product_sources']['supplemental_source']
            self.assertEqual(supplemental['path'], descriptor['path'])
            self.assertEqual(supplemental['commit'], descriptor['commit'])
            self.assertEqual(supplemental['requirement_ids'], descriptor['requirement_ids'])
            self.assertEqual(supplemental['criterion_ids'], intent['snapshot']['requirements'][0]['criterion_ids'])
            projection = supplemental['projection']
            self.assertEqual(projection['read_status'], 'unsupported')
            self.assertFalse(projection['authority'])
            self.assertFalse(projection['adapter_candidate']['receipt_eligible'])
            self.assertEqual(projection['adapter_candidate']['snapshot_digest'], descriptor['sha256'])
            self.assertNotIn('extracted_content', projection)
            self.assertNotIn('fixture diagram with no native adapter', output)

    def test_supplemental_adapter_task_compiles_replays_and_traces(self):
        from tests.test_workflow_artifacts_cli import ARTIFACTS as artifacts, _run_cli_process
        with project_copy(git=True, source_only_runtime=True) as root:
            package, intent = self.supplemental_fixture(root, path='specs/advisory.md')
            extra = copy.deepcopy(intent['snapshot']['spec']['acceptance_criteria'][0])
            extra.update(id='AC-002', statement='Keep diagrams readable.')
            intent['snapshot']['spec']['acceptance_criteria'].append(extra)
            intent['snapshot']['requirements'][0]['criterion_ids'].append('AC-002')
            (package / 'change-spec.yaml').write_text(dump_canonical_spec(intent['snapshot']['spec']))
            self.publish(root, intent)
            source = read_intake_cut(root, include_product_sources=True)
            supplemental = source['product_sources']['supplemental_source']
            candidate = supplemental['projection']['adapter_candidate']
            task = dict(key='diagram-adapter', title='Read diagrams', depends_on=[],
                        covers=supplemental['criterion_ids'], files=['src/diagram.py'],
                        interfaces=['read_diagram'], red=['python3', '-m', 'unittest', 'tests.test_diagram'],
                        green=['python3', '-m', 'unittest', 'tests.test_diagram'], status='pending',
                        adapter_candidate_id=candidate['candidate_id'])
            task_path = root / '.specify/tasks.md'
            task_path.parent.mkdir(exist_ok=True)

            def write_tasks(*rows):
                task_path.write_text(''.join(f'<!-- AGB-TASK {json.dumps(row)} -->\n' for row in rows))

            workflow = package / 'workflow'
            workflow.mkdir(exist_ok=True)
            (workflow / 'manifest.json').write_text(json.dumps({'schema_version': 1, 'sources': [
                dict(source_type='spec-kit', role='tasks', source_version='1', path='.specify/tasks.md'),
            ]}))
            compile_args = ['compile', '--change-id', package.name]
            legacy = {key: value for key, value in task.items() if key != 'adapter_candidate_id'}
            write_tasks(legacy)
            code, legacy_output = _run_cli_process(str(root), compile_args)
            self.assertEqual(code, 0, legacy_output)
            self.assertEqual(json.loads(legacy_output)["graph"]["schema_version"], 1)
            self.assertNotIn('adapter_source', json.loads(legacy_output)['graph']['tasks'][0])
            write_tasks(task)
            args = [*compile_args, '--write', '--expected-digest', '0' * 64]
            graph_file = workflow / 'task-graph.json'
            requirements = package / 'requirements.md'
            original_requirements = requirements.read_bytes()
            observe = artifacts._adapter_source

            def change_after_derive(*args):
                result = observe(*args)
                requirements.write_bytes(original_requirements + b'Changed after compilation.\n')
                return result

            with patch.object(artifacts, '_adapter_source', side_effect=change_after_derive):
                code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'adapter-source')
            self.assertFalse(graph_file.exists())
            requirements.write_bytes(original_requirements)

            def replace_staged_inode(*args):
                result = observe(*args)
                staged = sorted(workflow.glob('.agb-stage-*'))
                if staged:
                    replacement = workflow / 'competing-stage.json'
                    replacement.write_bytes(staged[0].read_bytes())
                    os.replace(replacement, staged[0])
                return result

            with patch.object(artifacts, '_adapter_source', side_effect=replace_staged_inode):
                code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'race')
            self.assertFalse(graph_file.exists())
            link = artifacts.fsx.link_at
            competing = b'Concurrent graph file.\n'

            def replace_installed_inode(source_dir, source, target_dir, target):
                link(source_dir, source, target_dir, target)
                if target == graph_file.name:
                    replacement = workflow / 'competing-graph.json'
                    replacement.write_bytes(competing)
                    os.replace(replacement, graph_file)

            def create_competing_inode(source_dir, source, target_dir, target):
                if target == graph_file.name:
                    graph_file.write_bytes(competing)
                link(source_dir, source, target_dir, target)

            for interpose in (create_competing_inode, replace_installed_inode):
                with self.subTest(interpose=interpose.__name__):
                    with patch.object(artifacts.fsx, 'link_at', side_effect=interpose):
                        code, output = _run_cli_process(str(root), args)
                    self.assertEqual(code, 1, output)
                    self.assertEqual(json.loads(output)['code'], 'race')
                    self.assertEqual(graph_file.read_bytes(), competing)
                    graph_file.unlink()
            code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 0, output)
            graph = json.loads(output)['graph']
            self.assertEqual(graph["schema_version"], 2)
            node, = graph['tasks']
            binding = node['adapter_source']
            self.assertEqual(binding['candidate_id'], candidate['candidate_id'])
            self.assertEqual(binding['source_commit'], supplemental['commit'])
            self.assertEqual(binding['source_sha256'], candidate['snapshot_digest'])
            self.assertEqual(binding['cut_digest'], source['cut_digest'])
            self.assertEqual(binding['requirement_ids'], supplemental['requirement_ids'])
            self.assertEqual(node['source_status'], 'pending')
            self.assertEqual(node['red'], task['red'])
            before = graph_file.read_bytes()
            inode = graph_file.stat().st_ino
            self.assertEqual(_run_cli_process(str(root), args), (code, output))
            self.assertEqual(graph_file.read_bytes(), before)
            self.assertEqual(graph_file.stat().st_ino, inode)

            route = state.require_route_owner(root)
            bundle = artifacts.load_source_manifest(root, workflow / 'manifest.json')
            with self.assertRaisesRegex(artifacts.WorkflowArtifactError, 'cut is unavailable'):
                artifacts.compile_task_graph(root, package.name, bundle, dict(route, session_id='different-owner'))
            factory_path = str(Path(__file__).resolve().parents[1] / 'factory/src')
            with patch.object(sys, 'path', [factory_path, *sys.path]):
                from getzilla_factory.workflow import NativeWorkflowBoundary, WorkflowRejected

            owner_session = state.current_session()
            boundary = NativeWorkflowBoundary(root, 'fixture-repo', verify_authority=None)
            try:
                state.bind_session(None)
                with self.assertRaises(IntakeError):
                    read_intake_cut(root, include_product_sources=True)
                # The boundary keeps the full-scope rule: a v2 supplemental source
                # stays out of scope until the separate workflow.py change lands.
                with self.assertRaisesRegex(WorkflowRejected, 'scope-sync-required'):
                    boundary._native_inputs()
                with self.assertRaisesRegex(ValueError, 'task owner required'):
                    artifacts.cas_write(root, package.name, 'task-graph.json', before, '0' * 64)
            finally:
                state.bind_session(owner_session)

            code, output = _run_cli_process(str(root), ['intake', 'trace', '--criterion-id', task['covers'][0]])
            self.assertEqual(code, 0, output)
            trace = json.loads(output)
            self.assertEqual(trace['task_ids'], [node['task_id']])
            self.assertFalse(trace['accepted'])
            replay = args
            args = args[:-3]
            for rows in ((task, dict(task, key='duplicate', files=['src/second.py'])),
                         (dict(task, covers=['AC-999']),),
                         (dict(task, adapter_candidate_id='f' * 64),)):
                write_tasks(*rows)
                code, output = _run_cli_process(str(root), args)
                self.assertEqual(code, 1, output)
                self.assertEqual(json.loads(output)['code'], 'adapter-source')
                self.assertEqual(graph_file.read_bytes(), before)
            write_tasks(task)
            path = root / supplemental['path']
            committed = path.read_bytes()
            before_manifest = (workflow / 'manifest.json').read_text()
            write_tasks(dict(task, covers=['AC-001']),
                        dict(legacy, key='ordinary', covers=['AC-002'], files=['src/other.py']))
            code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'adapter-source')
            write_tasks(task)
            copy_path = root / '.specify/advisory.md'
            copy_path.write_bytes(committed)
            manifest = json.loads(before_manifest)
            manifest['sources'].append(dict(source_type='spec-kit', role='spec', source_version='1',
                                            path='.specify/advisory.md'))
            (workflow / 'manifest.json').write_text(json.dumps(manifest))
            code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'adapter-source')
            manifest['sources'][-1]['path'] = supplemental['path']
            path.write_bytes(b'Edited worktree copy with a different digest.')
            (workflow / 'manifest.json').write_text(json.dumps(manifest))
            code, output = _run_cli_process(str(root), args)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'adapter-source')
            path.write_bytes(committed)
            (workflow / 'manifest.json').write_text(before_manifest)

            stable_task = task_path.read_bytes()
            observations = 0

            def edit_after_cas_derivation(*args):
                nonlocal observations
                result = observe(*args)
                observations += 1
                if observations == 2:
                    task_path.write_bytes(stable_task + b'Changed by another editor.\n')
                return result

            with patch.object(artifacts, '_adapter_source', side_effect=edit_after_cas_derivation):
                code, output = _run_cli_process(str(root), replay)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'adapter-source')
            self.assertEqual(graph_file.stat().st_ino, inode)
            task_path.write_bytes(stable_task)
            path.write_bytes(b'a different committed diagram')
            self.commit_source(root, supplemental['path'])
            code, output = _run_cli_process(str(root), replay)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'adapter-source')
            self.assertEqual(graph_file.read_bytes(), before)
            path.write_bytes(committed)
            self.commit_source(root, supplemental['path'])
            self.assertEqual(_run_cli_process(str(root), replay)[0], 0)
            intent['event'] = {'id': 'new-intake-cut', 'kind': 'record'}
            intent['snapshot']['dependencies'].append({'id': 'diagram-format', 'status': 'unknown'})
            updated = prepare_intake(root, intent, source['cut_digest'], source['cut']['M'])
            self.assertNotEqual(updated['cut']['M'], source['cut']['M'])
            code, output = _run_cli_process(str(root), replay)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'cas')
            self.assertEqual(graph_file.read_bytes(), before)
            previous_digest = hashlib.sha256(before).hexdigest()
            replace = [*compile_args, '--write', '--expected-digest', previous_digest]
            exchange = artifacts._rename_exchange
            retain = artifacts._rename_noreplace
            rename = os.rename

            def skip_retention(source_dir, source, target, target_dir=None):
                if target.startswith('.agb-recovery-'):
                    raise OSError('stopped before the recovery name was published')
                return retain(source_dir, source, target, target_dir)

            def stop_before_windows_backup_move(src, dst, *args, **kwargs):
                if os.fspath(src).endswith('.displaced'):
                    raise OSError('stopped after ReplaceFileW')
                return rename(src, dst, *args, **kwargs)

            def lose_acknowledgment(*args):
                if artifacts.fsx.WINDOWS:
                    with patch.object(os, 'rename', side_effect=stop_before_windows_backup_move):
                        exchange(*args)
                else:
                    exchange(*args)
                raise OSError('lost acknowledgment after the atomic exchange')

            with (
                patch.object(artifacts, '_rename_exchange', side_effect=lose_acknowledgment),
                patch.object(artifacts, '_rename_noreplace', side_effect=skip_retention),
            ):
                code, output = _run_cli_process(str(root), replace)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'io')
            replaced = graph_file.read_bytes()
            replaced_inode = graph_file.stat().st_ino
            self.assertNotEqual(replaced, before)
            for _ in range(2):
                code, output = _run_cli_process(str(root), replace)
                self.assertEqual(code, 0, output)
                self.assertEqual(graph_file.read_bytes(), replaced)
                self.assertEqual(graph_file.stat().st_ino, replaced_inode)
            for wrong in ('f' * 64, '0' * 64):
                code, output = _run_cli_process(str(root), [*replace[:-1], wrong])
                self.assertEqual(code, 1, output)
                self.assertEqual(json.loads(output)['code'], 'cas')
                self.assertEqual(graph_file.stat().st_ino, replaced_inode)

            write_tasks(dict(task, title='Alternative adapter work'))
            alternative = [*replace[:-1], hashlib.sha256(replaced).hexdigest()]

            def replace_target_before_exchange(parent_fd, temporary, target, *identities):
                # Another editor installs a different graph after our CAS read.
                other = workflow / 'other-graph.json'
                other.write_bytes(before)
                os.replace(other, graph_file)
                exchange(parent_fd, temporary, target, *identities)

            with patch.object(artifacts, '_rename_exchange', side_effect=replace_target_before_exchange):
                code, output = _run_cli_process(str(root), alternative)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'race')
            self.assertEqual(graph_file.read_bytes(), before)
            different = _run_cli_process(str(root), replace)
            self.assertEqual(different[0], 0, different[1])
            self.assertNotEqual(graph_file.read_bytes(), replaced)
            intermediate = json.loads(different[1])['written_digest']
            write_tasks(task)
            current_replace = [*replace[:-1], intermediate]
            successful = _run_cli_process(str(root), current_replace)
            self.assertEqual(successful[0], 0, successful[1])
            self.assertEqual(graph_file.read_bytes(), replaced)
            new_inode = graph_file.stat().st_ino
            self.assertEqual(_run_cli_process(str(root), current_replace), successful)
            self.assertEqual(graph_file.stat().st_ino, new_inode)
            code, output = _run_cli_process(str(root), replace)
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['code'], 'cas')
            code, output = _run_cli_process(str(root), ['converge', '--change-id', package.name])
            self.assertEqual(code, 1, output)
            self.assertIn('intake-not-ready', [row['code'] for row in json.loads(output)['report']['findings']])
            write_tasks(legacy)
            self.assertEqual(_run_cli_process(str(root), compile_args), (0, legacy_output))
            write_tasks(task)
            continuity.submit(root, 'Also convert the extracted lines to plain text.', owner_session, event_id='new-scope')
            self.assertTrue(state.require_route_owner(root)['context']['pending'])
            try:
                state.bind_session(None)
                # Same full-scope rule: the pending scope change is a gap until
                # the separate workflow.py change lands.
                with self.assertRaisesRegex(WorkflowRejected, 'scope-sync-required'):
                    boundary._native_inputs()
            finally:
                state.bind_session(owner_session)
            self.assertEqual(graph_file.read_bytes(), replaced)

    def test_supplemental_source_recovers_once_and_rejects_changed_replays(self):
        from getzilla import intake_publication as publisher
        from tests.test_workflow_artifacts_cli import _run_cli_process
        with project_copy(git=True) as root:
            _, intent = self.supplemental_fixture(root)
            source = intent['snapshot']['supplemental_source']

            def interrupt(point):
                if point == 'pending':
                    raise RuntimeError('interrupted')

            with patch.object(publisher, '_boundary', side_effect=interrupt), self.assertRaises(RuntimeError):
                self.publish(root, intent)
            pending = state.require_route_owner(root)['context']['intake']['pending']
            (root / 'unrelated.txt').write_text('Unrelated commit')
            self.commit_source(root, 'unrelated.txt')
            recovered = recover_intake(root, pending['publication_id'])
            self.assertEqual(self.publish(root, intent), recovered)
            first = read_intake_cut(root)
            self.assertEqual(first['cut'], recovered['cut'])
            changed = copy.deepcopy(intent)
            changed['snapshot']['supplemental_source']['media_type'] = 'application/x-different'
            with self.assertRaisesRegex(IntakeError, 'event_collision'):
                self.publish(root, changed)
            changed = copy.deepcopy(intent)
            changed['snapshot']['identity']['authority_epoch'] += 1
            with self.assertRaisesRegex(IntakeError, 'intake_task_epoch_mismatch'):
                self.publish(root, changed)
            new_bytes = b'Changed committed bytes'
            (root / source['path']).write_bytes(new_bytes)
            new_commit = self.commit_source(root, source['path'])
            with self.assertRaisesRegex(IntakeError, 'stale_supplemental_source'):
                recover_intake(root, pending['publication_id'])
            code, output = _run_cli_process(str(root), ['intake', 'inspect', '--product-sources'])
            self.assertEqual(code, 1, output)
            self.assertEqual(json.loads(output)['error'], 'stale_supplemental_source')
            replacement = copy.deepcopy(intent)
            replacement['event']['id'] = 'updated-source'
            replacement['snapshot']['supplemental_source'].update(
                commit=new_commit, sha256=hashlib.sha256(new_bytes).hexdigest(),
            )
            result = prepare_intake(root, replacement, first['cut_digest'], recovered['cut']['M'])
            code, output = _run_cli_process(str(root), ['intake', 'inspect', '--product-sources'])
            self.assertEqual(code, 0, output)
            updated = json.loads(output)
            self.assertEqual(updated['cut'], result['cut'])
            supplemental = updated['product_sources']['supplemental_source']
            self.assertEqual(supplemental['commit'], new_commit)
            self.assertEqual(supplemental['projection']['adapter_candidate']['snapshot_digest'],
                             replacement['snapshot']['supplemental_source']['sha256'])

    def test_supplemental_source_rejects_unscoped_or_unsafe_paths_before_git(self):
        with project_copy(git=True) as root:
            _, intent = self.supplemental_fixture(root)
            with patch('getzilla.architecture_diff._git_blob_entry') as entry:
                for path, scoped in (('not-in-scope.txt', False), ('secrets/fixture.txt', True),
                                     ('.getzilla/config/policy.json', True)):
                    with self.subTest(path=path):
                        changed = copy.deepcopy(intent)
                        data = changed['snapshot']
                        data['supplemental_source']['path'] = path
                        if scoped:
                            data['scope'].append(path)
                        with self.assertRaisesRegex(IntakeError, 'unsupported_source_acl'):
                            self.publish(root, changed)
                changed = copy.deepcopy(intent)
                changed['snapshot']['supplemental_source']['requirement_ids'] = ['REQ-999']
                with self.assertRaisesRegex(IntakeError, 'unresolved_reference'):
                    self.publish(root, changed)
                changed = copy.deepcopy(intent)
                changed['snapshot']['version'] = 1
                with self.assertRaisesRegex(IntakeError, 'invalid_intake'):
                    self.publish(root, changed)
                changed = copy.deepcopy(intent)
                del changed['snapshot']['supplemental_source']
                with self.assertRaisesRegex(IntakeError, 'invalid_supplemental_source'):
                    self.publish(root, changed)
                entry.assert_not_called()
            self.assertEqual(read_intake_cut(root)['status'], 'not_run')

    def test_supplemental_source_requires_exact_digest_and_regular_git_blob(self):
        with project_copy(git=True) as root:
            _, intent = self.supplemental_fixture(root)
            wrong = copy.deepcopy(intent)
            wrong['snapshot']['supplemental_source']['sha256'] = '0' * 64
            with self.assertRaisesRegex(IntakeError, 'stale_supplemental_source'):
                self.publish(root, wrong)
            source = intent['snapshot']['supplemental_source']
            target = b'source.diagram'
            blob = subprocess.check_output(['git', 'hash-object', '-w', '--stdin'], cwd=root, input=target).decode().strip()
            subprocess.run(['git', 'update-index', '--add', '--cacheinfo', f'120000,{blob},link.diagram'],
                           cwd=root, check=True)
            subprocess.run(['git', 'commit', '-qm', 'Commit a Git symlink'], cwd=root, check=True)
            commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            source.update(path='link.diagram', commit=commit, sha256=hashlib.sha256(target).hexdigest())
            intent['snapshot']['scope'].append('link.diagram')
            with patch('getzilla.architecture_diff._git_blob') as blob_read:
                with self.assertRaisesRegex(IntakeError, 'stale_supplemental_source'):
                    self.publish(root, intent)
                blob_read.assert_not_called()
            self.assertEqual(read_intake_cut(root)['status'], 'not_run')

    def test_real_native_ack_and_committed_cut_recompute_ready(self):
        with project_copy() as root:
            package, intent = self.fixture(root)
            result = self.publish(root, intent)
            route = state.require_route_owner(root)
            self.assertEqual(route['context']['version'], 2)
            self.assertEqual(route['context']['revision'], 1)
            self.assertEqual(route['context']['intake']['committed'], result['cut'])
            self.assertIsNone(route['context']['intake']['pending'])
            self.assertEqual(json.loads((package/'state.json').read_text())['scope_ack'], route['context']['last_ack'])
            self.assertEqual(require_intake_ready(root)['assessment']['status'], 'ready')
            self.assertEqual(result, self.publish(root, intent))

    def test_staged_retry_cannot_substitute_committed_previous_state(self):
        from getzilla import intake_publication as publisher
        for change in ('control','withdrawn','events','rounds','null','expected_raw_files'):
            with self.subTest(change=change),project_copy() as root:
                package,intent=self.fixture(root)
                first=self.publish(root,intent)
                intent['event']={'id':'withdraw-two','kind':'withdraw'}
                second=prepare_intake(root,intent,cut_digest(first['cut']),first['cut']['M'])
                intent['event']={'id':'record-three','kind':'record'}
                expected=cut_digest(second['cut'])
                with patch.object(publisher,'_boundary',side_effect=lambda p: (_ for _ in ()).throw(RuntimeError()) if p=='staged' else None):
                    with self.assertRaises(RuntimeError):
                        prepare_intake(root,intent,expected,second['cut']['M'])
                transaction=publisher.publication_id(root,intent,expected,second['cut']['M'])
                path=package/(publisher.BASE+'publications/'+transaction+'.json')
                saved=json.loads(path.read_text())
                if change=='withdrawn':
                    saved['old_state']['withdrawn']=False
                elif change=='events':
                    saved['old_state']['events']=[]
                elif change=='rounds':
                    saved['old_state']['rounds']+=1
                elif change=='null':
                    saved['old_state']=None
                elif change=='expected_raw_files':
                    saved['old_files']['requirements.md']='0'*64
                path.write_bytes(publisher.canonical_json(saved))
                retained=path.read_bytes()
                before_route=state.require_route_owner(root)
                before=(package/publisher.ACTIVE).read_bytes()
                inode=(package/publisher.ACTIVE).stat().st_ino
                if change=='control':
                    third=prepare_intake(root,intent,expected,second['cut']['M'])
                    self.assertEqual(third['cut']['generation'],3)
                    current=json.loads((package/publisher.ACTIVE).read_text())
                    self.assertTrue(current['withdrawn'])
                    self.assertEqual([event['id'] for event in current['events']],['event-one','withdraw-two','record-three'])
                else:
                    with self.assertRaises(IntakeError):
                        prepare_intake(root,intent,expected,second['cut']['M'])
                    self.assertEqual(state.require_route_owner(root),before_route)
                    self.assertEqual((package/publisher.ACTIVE).read_bytes(),before)
                    self.assertEqual((package/publisher.ACTIVE).stat().st_ino,inode)
                self.assertEqual(path.read_bytes(),retained)
                with self.assertRaisesRegex(IntakeError,'intake_withdrawn'):
                    require_intake_ready(root)

    def test_initial_staged_retry_requires_null_previous_state(self):
        from getzilla import intake_publication as publisher
        with project_copy() as root:
            package,intent=self.fixture(root)
            with patch.object(publisher,'_boundary',side_effect=lambda p: (_ for _ in ()).throw(RuntimeError()) if p=='staged' else None):
                with self.assertRaises(RuntimeError):
                    self.publish(root,intent)
            transaction=publisher.publication_id(root,intent,None,'0'*64)
            path=package/(publisher.BASE+'publications/'+transaction+'.json')
            saved=json.loads(path.read_text())
            saved['old_state']={'withdrawn':False}
            path.write_bytes(publisher.canonical_json(saved))
            before=state.require_route_owner(root)
            with self.assertRaises(IntakeError):
                self.publish(root,intent)
            self.assertEqual(state.require_route_owner(root),before)

    def test_native_orphan_and_unresolved_constraint_deny_admission(self):
        with project_copy() as root:
            _, intent = self.fixture(root)
            first = self.publish(root, intent)['cut']
            self.assertEqual(require_intake_ready(root)['assessment']['status'], 'ready')
            intent['event'] = {'id': 'mark-incomplete', 'kind': 'record'}
            data = intent['snapshot']
            data['requirements'].append(dict(data['requirements'][0], id='REQ-002', criterion_ids=[], action_key='second'))
            data['spec']['invariants'] = [{'id': 'INV-001', 'statement': 'UNKNOWN', 'evidence': []}]
            from getzilla import intake_publication as publisher
            previous = cut_digest(first)
            def interrupt(point):
                if point == 'pending':
                    raise RuntimeError('interrupted')
            with patch.object(publisher, '_boundary', side_effect=interrupt), self.assertRaisesRegex(RuntimeError, 'interrupted'):
                prepare_intake(root, intent, previous, first['M'])
            with self.assertRaises(IntakeError):
                require_intake_ready(root)
            published = recover_intake(root, publisher.publication_id(root, intent, previous, first['M']))
            observed = read_intake_cut(root)
            self.assertEqual(observed['cut'], published['cut'])
            assessment = observed['assessment']
            self.assertEqual({row['field'] for row in assessment['missing']},
                             {'requirements.REQ-002.criterion_ids', 'invariants.INV-001.statement', 'invariants.INV-001.evidence'})
            with self.assertRaisesRegex(IntakeError, 'intake_not_ready'):
                require_intake_ready(root)
            cut = observed['cut']
            intent['event'] = {'id': 'remap', 'kind': 'record'}
            data['requirements'][-1]['criterion_ids'] = ['AC-001']
            remapped = prepare_intake(root, intent, cut_digest(cut), cut['M'])['cut']
            remaining = read_intake_cut(root)['assessment']['missing']
            self.assertEqual({row['field'] for row in remaining}, {'invariants.INV-001.statement', 'invariants.INV-001.evidence'})
            self.assertNotEqual(cut['D'], remapped['D'])
            intent['event'] = {'id': 'define-invariant', 'kind': 'record'}
            data['spec']['invariants'][0].update(statement='Retain records.', evidence=data['spec']['acceptance_criteria'][0]['evidence'])
            fixed = prepare_intake(root, intent, cut_digest(remapped), remapped['M'])['cut']
            self.assertEqual(require_intake_ready(root)['cut'], fixed)
            self.assertNotEqual(fixed['D'], remapped['D'])

    def test_native_mixed_scalar_bound_and_alias_versions_cannot_admit(self):
        for case in ('mixed','alias'):
            with self.subTest(case=case),project_copy() as root:
                _,intent=self.fixture(root)
                data=intent['snapshot']
                other=copy.deepcopy(data['requirements'][0])
                other.update(id='REQ-002',action_key='second')
                if case=='mixed':
                    data['requirements'][0]['facts'][0]['value']='seven'
                    other['facts'][0].update(operator='at_least',value=10)
                else:
                    alias=copy.deepcopy(data['sources'][0])
                    alias.update(id='source-two',version='2')
                    data['sources'].append(alias)
                    other['source_id']='source-two'
                data['requirements'].append(other)
                self.publish(root,intent)
                observed=read_intake_cut(root)
                self.assertEqual(observed['assessment']['status'],'missing')
                reasons={row['reason'] for row in observed['assessment']['missing']}
                self.assertIn('incomparable_values' if case=='mixed' else 'ambiguous_source_version',reasons)
                with self.assertRaisesRegex(IntakeError,'intake_not_ready'):
                    require_intake_ready(root)

    def test_vague_native_draft_commits_missing_questions_without_coding_admission(self):
        with project_copy() as root:
            _,intent=self.fixture(root)
            intent['snapshot']['spec']['objective']['target']='UNKNOWN'
            result=self.publish(root,intent)
            observed=read_intake_cut(root)
            self.assertEqual(observed['cut'],result['cut'])
            self.assertEqual(observed['assessment']['status'],'missing')
            self.assertEqual(observed['assessment']['questions'][0]['field'],'objective.target')
            with self.assertRaises(IntakeError):
                require_intake_ready(root)

    def test_supported_ingress_bootstraps_a_native_incomplete_spec(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            intent['snapshot']['spec']['objective']['target']='UNKNOWN'
            (package/'change-spec.yaml').write_text(dump_canonical_spec(intent['snapshot']['spec']))
            result=self.publish(root,intent)
            self.assertEqual(read_intake_cut(root)['cut'],result['cut'])
            self.assertEqual(read_intake_cut(root)['assessment']['status'],'missing')
            self.assertTrue(state.require_route_owner(root)['context']['intake']['required'])

    def test_crashes_after_each_durable_boundary_recover_exactly_once(self):
        for point in ('staged', 'pending', 'spec', 'requirements', 'ack', 'target_state', 'state', 'commit'):
            with self.subTest(point=point), project_copy() as root:
                _, intent = self.fixture(root)
                from getzilla import intake_publication as publisher
                def interrupt(boundary):
                    if boundary == point:
                        raise RuntimeError('inert interruption')
                with patch.object(publisher, '_boundary', interrupt), self.assertRaises(RuntimeError):
                    self.publish(root, intent)
                if point not in {'staged','commit'}:
                    with self.assertRaises(IntakeError):
                        require_intake_ready(root)
                recovered = self.publish(root, intent) if point == 'staged' else recover_intake(root, publisher.publication_id(root, intent, None, '0'*64))
                self.assertEqual(recovered['cut'], require_intake_ready(root)['cut'])
                self.assertEqual(state.require_route_owner(root)['context']['revision'], 1)

    def test_third_value_human_edits_preserved_and_pending(self):
        for target in ('change-spec.yaml','requirements.md','workflow/projections/intake.json'):
            with self.subTest(target=target), project_copy() as root:
                package, intent = self.fixture(root)
                from getzilla import intake_publication as publisher
                with patch.object(publisher, '_boundary', side_effect=lambda point: (_ for _ in ()).throw(RuntimeError()) if point=='pending' else None):
                    with self.assertRaises(RuntimeError):
                        self.publish(root,intent)
                path = package/target
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(b'human private sentinel\n')
                inode = path.stat().st_ino
                transaction = state.require_route_owner(root)['context']['intake']['pending']['publication_id']
                with self.assertRaises(IntakeError):
                    recover_intake(root,transaction)
                self.assertEqual(path.read_bytes(), b'human private sentinel\n')
                self.assertEqual(path.stat().st_ino,inode)
                self.assertIsNotNone(state.require_route_owner(root)['context']['intake']['pending'])

    def test_mutable_event_updates_mk_without_rewriting_dsrc(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            first=self.publish(root,intent)
            route=state.require_route_owner(root)
            identities={name:(package/name).stat().st_ino for name in ('change-spec.yaml','requirements.md')}
            intent['event']={'id':'event-two','kind':'question_round'}
            second=prepare_intake(root,intent,cut_digest(first['cut']),first['cut']['M'])
            for key in ('D','S','R','A','C'):
                self.assertEqual(first['cut'][key],second['cut'][key])
            self.assertNotEqual(first['cut']['M'],second['cut']['M'])
            self.assertEqual(state.require_route_owner(root)['context']['revision'],route['context']['revision'])
            self.assertEqual(identities,{name:(package/name).stat().st_ino for name in identities})

    def test_bookkeeping_preserves_equivalent_human_spec_formatting(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            first=self.publish(root,intent)
            path=package/'change-spec.yaml'
            path.write_bytes(path.read_bytes()+b'\n')
            before=path.read_bytes()
            inode=path.stat().st_ino
            intent['event']={'id':'bookkeeping-two','kind':'record'}
            prepare_intake(root,intent,cut_digest(first['cut']),first['cut']['M'])
            self.assertEqual(path.read_bytes(),before)
            self.assertEqual(path.stat().st_ino,inode)

    def test_event_collision_old_epoch_and_forged_approval_are_refused(self):
        with project_copy() as root:
            _,intent=self.fixture(root)
            first=self.publish(root,intent)
            for mutate in (lambda d:d['event'].update(kind='question_round'),
                           lambda d:d['snapshot']['identity'].update(authority_epoch=9),
                           lambda d:d['event'].update(approved=True,principal='owner')):
                changed=copy.deepcopy(intent)
                mutate(changed)
                with self.assertRaises(IntakeError):
                    prepare_intake(root,changed,cut_digest(first['cut']),first['cut']['M'])

    def test_enabled_mode_cannot_be_disabled_and_missing_input_refuses(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            first=self.publish(root,intent)
            route=state.require_route_owner(root)
            changed=copy.deepcopy(route)
            changed['context'].pop('intake')
            changed['context']['version']=1
            changed['state_revision']+=1
            with self.assertRaises(ValueError):
                state._commit_route(root,changed,expected=route)
            path=package/f"workflow/projections/intake/versions/{first['cut']['D']}.json"
            path.unlink()
            with self.assertRaises(IntakeError):
                require_intake_ready(root)

    def test_current_source_and_policy_changes_refuse_stored_ready(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            self.publish(root,intent)
            (package/'requirements.md').write_text('Human changed requirements.\n')
            with self.assertRaises(IntakeError):
                require_intake_ready(root)

    def test_pending_bookkeeping_never_reuses_previous_ready(self):
        with project_copy() as root:
            _,intent=self.fixture(root)
            first=self.publish(root,intent)
            intent['event']={'id':'bookkeeping-two','kind':'record'}
            from getzilla import intake_publication as publisher
            with patch.object(publisher,'_boundary',side_effect=lambda p: (_ for _ in ()).throw(RuntimeError()) if p=='pending' else None):
                with self.assertRaises(RuntimeError):
                    prepare_intake(root,intent,cut_digest(first['cut']),first['cut']['M'])
            with self.assertRaises(IntakeError):
                require_intake_ready(root)

    def test_projection_bytes_and_original_epoch_are_rederived(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            invalid=copy.deepcopy(intent)
            invalid['snapshot']['identity']['authority_epoch']=1
            with self.assertRaises(IntakeError):
                self.publish(root,invalid)
            self.publish(root,intent)
            path=package/'workflow/projections/intake.json'
            forged=json.loads(path.read_text())
            forged['assessment']['status']='ready'
            forged['assessment']['authority']=True
            path.write_text(json.dumps(forged))
            with self.assertRaises(IntakeError):
                require_intake_ready(root)

    def test_undeclared_task_is_explicit_not_run_without_writes(self):
        with project_copy() as root:
            self.fixture(root)
            route=state.require_route_owner(root)
            self.assertEqual(require_intake_ready(root)['status'],'not_run')
            self.assertEqual(state.require_route_owner(root),route)

    def test_real_package_first_ack_crash_replays_same_request(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            commit=state._commit_route
            def fail_ack(root,route,**kwargs):
                if route['context']['last_ack'] is not None:
                    raise OSError('inert crash before route ACK')
                return commit(root,route,**kwargs)
            with patch.object(state,'_commit_route',fail_ack), self.assertRaises(IntakeError):
                self.publish(root,intent)
            route=state.require_route_owner(root)
            self.assertEqual(route['context']['revision'],0)
            mirror=json.loads((package/'state.json').read_text())['scope_ack']
            self.assertEqual(mirror['revision'],1)
            result=recover_intake(root,route['context']['intake']['pending']['publication_id'])
            self.assertEqual(state.require_route_owner(root)['context']['last_ack'],mirror)
            self.assertEqual(result['cut'],require_intake_ready(root)['cut'])

    def test_busy_writer_latches_pending_before_any_document_edit(self):
        with project_copy() as root:
            package,intent=self.fixture(root)
            from getzilla.agent_lifecycle import start_agent
            route=state.require_route_owner(root)
            start_agent(root,'fixture-writer',route['write_agent'])
            before=(package/'change-spec.yaml').read_bytes()
            with self.assertRaisesRegex(IntakeError,'writer_quiescence_required'):
                self.publish(root,intent)
            self.assertEqual((package/'change-spec.yaml').read_bytes(),before)
            self.assertIsNotNone(state.require_route_owner(root)['context']['intake']['pending'])

    def test_budget_reserves_recovery_space_before_required_latch(self):
        with project_copy() as root:
            _,intent=self.fixture(root)
            from getzilla import intake_publication as publisher
            before=state.require_route_owner(root)
            with patch.object(publisher,'MAX_RETAINED_BYTES',30000), self.assertRaisesRegex(IntakeError,'budget_exhausted'):
                self.publish(root,intent)
            self.assertEqual(state.require_route_owner(root),before)

    def test_existing_native_cas_recovery_bytes_count_toward_retained_bound(self):
        with project_copy() as root:
            _,intent=self.fixture(root)
            route=state.require_route_owner(root)
            recovery=root/'.getzilla/runtime/workflow-cas'/route['change_id']
            recovery.mkdir(parents=True,exist_ok=True)
            (recovery/'retained-recovery').write_bytes(b'x'*1_000_000)
            with self.assertRaisesRegex(IntakeError,'budget_exhausted'):
                self.publish(root,intent)
            self.assertEqual(state.require_route_owner(root),route)

    def test_revision_and_event_ceiling_never_evict_unresolved_identity(self):
        from getzilla.requirements_intake import reduce_intake,NativeIntakeContext
        trusted=NativeIntakeContext({'logical_task_id':'fixture','authority_epoch':0},'a'*64,'b'*64,'2026-11-05T00:00:00Z')
        previous={'identity':trusted.identity,'events':[{'id':f'old-{i}','request_digest':'a'*64,'event_digest':'c'*64} for i in range(4096)],'rounds':3,'withdrawn':False}
        before=copy.deepcopy(previous)
        with self.assertRaisesRegex(IntakeError,'budget_exhausted'):
            reduce_intake(previous,{'id':'new','kind':'record'},trusted)
        self.assertEqual(previous,before)
        with project_copy() as root:
            package,intent=self.fixture(root)
            versions=package/'workflow/projections/intake/versions'
            versions.mkdir(parents=True)
            for number in range(64):
                (versions/f'{number:064x}.json').write_text('{}\n')
            before=state.require_route_owner(root)
            with self.assertRaisesRegex(IntakeError,'budget_exhausted'):
                self.publish(root,intent)
            self.assertEqual(state.require_route_owner(root),before)

    def test_public_cas_cannot_escape_to_native_documents(self):
        with project_copy() as root:
            package,_=self.fixture(root)
            from getzilla.workflow_artifacts import cas_write,WorkflowArtifactError
            before=(package/'change-spec.yaml').read_bytes()
            for target in ('../change-spec.yaml','change-spec.yaml'):
                with self.assertRaises(WorkflowArtifactError):
                    cas_write(root,state.require_route_owner(root)['change_id'],target,b'overwrite','0'*64)
            self.assertEqual((package/'change-spec.yaml').read_bytes(),before)

    def test_reducer_replay_collision_and_untrusted_context(self):
        from getzilla.requirements_intake import reduce_intake, NativeIntakeContext
        trusted=NativeIntakeContext(identity={'logical_task_id':'fixture','authority_epoch':0},
                                   request_digest='a'*64,publication_id='b'*64,at='2026-11-05T00:00:00Z',max_rounds=3)
        event={'id':'question-one','kind':'question_round'}
        first=reduce_intake(None,event,trusted)
        self.assertEqual(first['rounds'],1)
        self.assertEqual(reduce_intake(first,event,trusted),first)
        with self.assertRaises(IntakeError):
            reduce_intake(first,{**event,'kind':'record'},trusted)
        with self.assertRaises(IntakeError):
            reduce_intake(None,event,{'principal':'owner','approved':True})

    def test_actual_cli_inspect_is_read_only_and_apply_requires_exact_cas(self):
        from tests.test_workflow_artifacts_cli import _run_cli_process
        with project_copy() as root:
            package,intent=self.fixture(root)
            request=package/'request.json'
            request.write_text(json.dumps(intent))
            relative=request.relative_to(root).as_posix()
            before=state.require_route_owner(root)
            code,output=_run_cli_process(str(root),['intake','inspect'])
            self.assertEqual(code,0,output)
            self.assertEqual(json.loads(output)['status'],'not_run')
            self.assertEqual(state.require_route_owner(root),before)
            code,output=_run_cli_process(str(root),['intake','apply','--request',relative,'--expected-cut','none','--expected-state','0'*64])
            self.assertEqual(code,0,output)
            self.assertEqual(json.loads(output)['cut'],read_intake_cut(root)['cut'])
