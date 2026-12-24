"""Actual native cut, PostgreSQL root and Git source; never deployment authority."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
import unittest
from uuid import uuid4

from factory.tests.test_claw_target_source import FILES, SOURCE, commit, git, qualified_fixture_git
from factory.tests.test_contracts import valid_intake
from factory.tests import test_postgres_integration as pg
from getzilla_factory.contracts import TaskIntakeV1
from getzilla_factory.product_delivery import describe_claw_target_source
from getzilla_factory.product_intake import normalize_product_intent, publish_product_intake
from getzilla_factory.workflow import NativeWorkflowBoundary


@unittest.skipUnless(os.environ.get("FACTORY_TEST_DATABASE_URL"), "requires disposable Factory PostgreSQL")
class NativeTargetBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg.PostgresFactoryTests.setUpClass()
        cls.addClassCleanup(pg.PostgresFactoryTests.tearDownClass)

    def test_retained_native_decision_and_accepted_root_are_required_for_source_only_binding(self):
        from getzilla import state, workflow_artifacts as artifacts
        from getzilla.intake_publication import cut_digest, decide_intake, prepare_intake, read_intake_cut
        from getzilla.workflow_factory_port import NativeWorkflowPort
        from tests._support import project_copy
        from tests.test_intake_publication import PublicationTests

        self.enterContext(qualified_fixture_git())
        fixture = pg.PostgresFactoryTests()
        fixture.setUp()
        store = fixture.runtime_store()
        with project_copy(git=True) as root:
            for name in FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(git(SOURCE, "show", f"HEAD:{name}"))
            sha, tree = commit(root)
            package, record = PublicationTests.fixture(self, root)
            source = record["snapshot"]["sources"][0]
            text = record["requirements"]
            record["snapshot"]["spec"]["acceptance_criteria"][0]["statement"] = text.strip()
            record["snapshot"]["policy"]["decision_required"] = True
            document = dict(id="requirements", version=source["version"], content=text,
                            sha256=sha256(text.encode()).hexdigest())
            facts = [dict(id="AC-001", document_id="requirements", locator="L1")]
            bundle = dict(goal="Retain records.", documents=[document], facts=facts)
            context = dict(outcome="Retain records.", users=["Operator"],
                scenarios=[dict(id="retention", statement="Verify retention.", criterion_ids=["AC-001"])],
                delivery_target="claw", assumptions=[])
            intent = normalize_product_intent(bundle, context)
            other = normalize_product_intent(bundle, dict(context, delivery_target="elsewhere"))
            published = publish_product_intake(root, intent, record["snapshot"],
                observe_sources=lambda _: dict(documents=[document], facts=facts,
                    requirements=record["snapshot"]["requirements"], hard_bindings={"AC-001": "REQ-001"}),
                native_publish=prepare_intake, expected_cut=None, expected_state="0" * 64,
                path=(package / "requirements.md").relative_to(root).as_posix(), event_id="record-target")
            before = read_intake_cut(root, include_product_sources=True)
            self.assertEqual(before["product_intent_digest"], intent.digest)
            self.assertIsNone(before["native_decision"])
            self.assertEqual(before["assessment"]["status"], "needs_decision")
            cut = published["publication"]["cut"]
            decide_intake(root, decision="accept", event_id="fixture-native-owner-accept",
                expected_cut_digest=cut_digest(cut), expected_state_digest=cut["M"],
                expected_draft_digest=cut["D"], expected_source_digest=cut["R"])
            observed = read_intake_cut(root, include_product_sources=True)
            self.assertEqual(observed["native_decision"]["event"]["decision"], "accept")
            self.assertFalse(observed["native_decision"]["human_attestation"])
            route = state.require_route_owner(root)
            workflows = package / "workflow"
            workflows.mkdir(exist_ok=True)
            tasks = root / ".specify/specs/tasks.md"
            tasks.parent.mkdir(parents=True, exist_ok=True)
            task = dict(key="retention", title="Retain records", depends_on=[], covers=["AC-001"],
                files=["src/retention.py"], interfaces=["retain_records"],
                red=["python3", "-m", "unittest", "tests.test_requirements_intake"],
                green=["python3", "-m", "unittest", "tests.test_requirements_intake"], status="pending")
            tasks.write_text("<!-- AGB-TASK " + json.dumps(task) + " -->\n")
            manifest = workflows / "manifest.json"
            manifest.write_text(json.dumps(dict(schema_version=1, sources=[dict(source_type="spec-kit",
                source_version="1", role="tasks", path=tasks.relative_to(root).as_posix())])))
            graph = artifacts.compile_task_graph(root, route["change_id"], artifacts.load_source_manifest(root, manifest), route)
            (workflows / "task-graph.json").write_text(json.dumps(graph))

            now = datetime.now(timezone.utc)
            payload = valid_intake()
            payload.update(repository_id="Dimkox/Getzilla", source_digest=intent.digest,
                route_id=route["route_id"], change_id=route["change_id"], exact_base_sha=sha,
                spec_digest=observed["cut"]["S"], acceptance_ids=["AC-001"])
            for name in ("architecture", "governance"):
                payload[name].update(exact_base_sha=sha, exact_head_sha=sha)
            payload["m0_authority"].update(observed_at=now.isoformat(), exact_head_sha=sha)
            fixture.record_authority(payload)
            root_id = store.intake(TaskIntakeV1.from_dict(payload, now=now), pg.OPERATOR, now).task.task_id
            boundary = NativeWorkflowBoundary(root, "Dimkox/Getzilla", product_root=root_id,
                native_port=NativeWorkflowPort(root), verify_authority=store._verify_m0_authority)
            store.workflow_boundary = boundary
            plan = boundary.describe()
            publication = store.publish_root_workflow(root_id, plan["graph_digest"], plan["authority_digest"],
                payload["m0_authority"], actor=pg.OPERATOR, now=now)
            roster = ",".join(publication["nodes"].values())
            profile = (str(root), "Dimkox/Getzilla", root_id, "claw", roster)
            # Default never consumes a source preimage or emits a new binding.
            initial = describe_claw_target_source(profile, sha, tree)
            self.assertNotIn("source_intent_binding", initial)
            positive = describe_claw_target_source(profile, sha, tree, source_intent=intent, store=store)
            self.assertEqual(positive["state"], "blocked_native_authority")
            self.assertFalse(positive["qualified"])
            self.assertFalse(positive["runtime_profile_verified"])
            self.assertEqual(positive["source_intent_binding"]["state"], "verified_source_only")
            self.assertEqual(positive["source_intent_binding"]["product_intent_digest"], intent.digest)
            self.assertEqual(positive["source_intent_binding"]["intake_draft_digest"], observed["cut"]["D"])
            for variant, preimage, reason in ((profile, other, "source_cut_mismatch"),
                    (profile, None, "source_preimage_unavailable"),
                    ((*profile[:4], str(uuid4())), intent, "source_roster_or_cut_mismatch")):
                denied = describe_claw_target_source(variant, sha, tree, source_intent=preimage, store=store)
                self.assertEqual(denied["state"], "blocked_native_authority")
                self.assertEqual(denied["source_intent_binding"]["state"], "unqualified")
                self.assertEqual(denied["source_intent_binding"]["reason"], reason)
                self.assertFalse(denied["qualified"])

            # The generic root admission permits a different source commitment
            # even under the same current native graph. It must not pass binding.
            for field, malformed in (("source_digest", "f" * 64), ("spec_digest", "e" * 64)):
                invalid = dict(payload, request_id="other-" + field, source_id="other-" + field, **{field: malformed})
                wrong_root = store.intake(TaskIntakeV1.from_dict(invalid, now=now), pg.OPERATOR, now).task.task_id
                wrong_boundary = NativeWorkflowBoundary(root, "Dimkox/Getzilla", product_root=wrong_root,
                    native_port=NativeWorkflowPort(root), verify_authority=store._verify_m0_authority)
                store.workflow_boundary = wrong_boundary
                wrong_plan = wrong_boundary.describe()
                wrong_publication = store.publish_root_workflow(wrong_root, wrong_plan["graph_digest"],
                    wrong_plan["authority_digest"], payload["m0_authority"], actor=pg.OPERATOR, now=now)
                wrong_profile = (str(root), "Dimkox/Getzilla", wrong_root, "claw",
                                 ",".join(wrong_publication["nodes"].values()))
                denied = describe_claw_target_source(wrong_profile, sha, tree, source_intent=intent, store=store)
                self.assertEqual(denied["source_intent_binding"]["reason"], "source_root_mismatch")
            store.workflow_boundary = boundary

            # A later real owner rejection supersedes the earlier accept.
            cut = read_intake_cut(root)["cut"]
            decide_intake(root, decision="reject", event_id="fixture-native-owner-reject",
                expected_cut_digest=cut_digest(cut), expected_state_digest=cut["M"],
                expected_draft_digest=cut["D"], expected_source_digest=cut["R"])
            denied = describe_claw_target_source(profile, sha, tree, source_intent=intent, store=store)
            self.assertEqual(denied["source_intent_binding"]["reason"], "source_owner_decision_unavailable")
            # Source bytes drift after the owner approved the cut.
            (package / "requirements.md").write_text(text + "unapproved amendment\n")
            denied = describe_claw_target_source(profile, sha, tree, source_intent=intent, store=store)
            self.assertEqual(denied["source_intent_binding"]["state"], "unqualified")
