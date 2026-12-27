"""The native half of the product publication: intake, compiler, stored graph and refusals."""
import json
import unittest
import uuid

# The Factory test package puts the Factory sources of this checkout on the import path.
from factory.tests.product_workflow_fixture import TASKS, product_host
from getzilla_factory.contracts import ContractError


ROOT_TASK = str(uuid.UUID(int=1))


class ProductWorkflowTests(unittest.TestCase):
    def setUp(self):
        context = product_host()
        self.host = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.published = []

    def publish_root(self, graph_digest, authority_digest):
        self.published.append((graph_digest, authority_digest))
        return {"accepted": len(self.published)}

    def publish(self, **options):
        return self.host.publish(ROOT_TASK, self.publish_root, **options)

    def test_intent_becomes_one_stored_graph_that_the_boundary_recomputes(self):
        from getzilla.intake_publication import read_intake_cut
        from getzilla_factory.workflow import NativeWorkflowBoundary

        result = self.publish()
        stored = json.loads(self.host.graph_path.read_bytes())
        self.assertEqual(stored, result["graph"])
        self.assertEqual({task["key"] for task in stored["tasks"]}, {"retention", "report"})
        self.assertEqual(result["scenario_tasks"], {"retention": sorted(task["task_id"] for task in stored["tasks"])})
        self.assertEqual(read_intake_cut(self.host.root)["cut_digest"], result["intake_cut_digest"])
        # A fresh boundary, as after a restart of the Factory, derives the same publication.
        boundary = NativeWorkflowBoundary(self.host.root, "owner/repository", product_root=ROOT_TASK,
                                          verify_authority=lambda _cursor, _intake: False)
        with boundary.locked():
            plan = boundary.describe()
        self.assertEqual(self.published, [(plan["graph_digest"], plan["authority_digest"])])
        self.assertEqual(result["publication"], {"accepted": 1})

    def test_interrupted_publication_repeats_with_the_same_event_and_adds_no_state(self):
        from getzilla.intake_publication import read_intake_cut

        def interrupted(_graph, _authority):
            raise RuntimeError("controller stopped")

        with self.assertRaisesRegex(RuntimeError, "controller stopped"):
            self.host.publish(ROOT_TASK, interrupted)
        saved, cut = self.host.graph_path.read_bytes(), read_intake_cut(self.host.root)
        identity = self.host.graph_path.stat().st_ino
        first, second = self.publish(), self.publish()
        self.assertEqual(self.published[0], self.published[1])
        self.assertEqual(first["graph"], second["graph"])
        self.assertEqual(self.host.graph_path.read_bytes(), saved)
        self.assertEqual(self.host.graph_path.stat().st_ino, identity)
        self.assertEqual(read_intake_cut(self.host.root), cut)

    def test_changed_source_target_and_old_intake_are_refused_before_the_root(self):
        text = self.host.source.read_text(encoding="utf-8")
        self.host.source.write_text(text.replace("seven", "nine"), encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(ContractError, "source_inventory_documents_mismatch"):
            self.publish()
        self.host.source.write_text(text, encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(ContractError, "product_delivery_target_mismatch"):
            self.publish(target="another-target")
        self.assertFalse(self.host.graph_path.exists())
        old = self.host.request
        self.publish()
        request, observation = self.host.amended()
        self.host.observation = observation
        self.publish(request=request)
        accepted = list(self.published)
        # The first event is still in the history. It cannot bring back the replaced cut.
        self.host.request, self.host.observation = self.host.describe(old["snapshot"], text)
        with self.assertRaisesRegex(ContractError, "product_intake_cut_mismatch"):
            self.publish()
        self.assertEqual(self.published, accepted)

    def test_changed_stored_graph_is_never_replaced_or_published(self):
        self.publish()
        graph = json.loads(self.host.graph_path.read_bytes())
        graph["tasks"][0]["files"] = ["src/other.py"]
        self.host.graph_path.write_text(json.dumps(graph), encoding="utf-8", newline="\n")
        changed = self.host.graph_path.read_bytes()
        with self.assertRaisesRegex(ValueError, "stored task graph digest does not match"):
            self.publish()
        self.assertEqual(self.host.graph_path.read_bytes(), changed)
        self.assertEqual(len(self.published), 1)

    def test_node_without_acceptance_is_refused_before_the_graph_is_stored(self):
        retention, report = TASKS
        self.host.write_tasks((retention[:2] + (["AC-001", "AC-002", "INV-001"],), report[:2] + (["FORBID-001"],)))
        with self.assertRaisesRegex(ContractError, "product_graph_node_without_acceptance: report"):
            self.publish()
        self.assertFalse(self.host.graph_path.exists())
        self.assertEqual(self.published, [])

    def test_another_session_cannot_publish_the_product(self):
        from getzilla import state

        token = state._SESSION.set("another-owner")
        self.addCleanup(state._SESSION.reset, token)
        with self.assertRaisesRegex(ValueError, "native_intake_refused: intake_owner_required"):
            self.publish()
        self.assertFalse(self.host.graph_path.exists())
        self.assertEqual(self.published, [])


if __name__ == "__main__":
    unittest.main()
