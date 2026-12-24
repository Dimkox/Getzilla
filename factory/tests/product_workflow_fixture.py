"""One owned native host with a product intent that has not reached the Factory yet."""
from contextlib import contextmanager
import copy
import hashlib
import json
from pathlib import Path
import shutil

from getzilla_factory.product_intake import normalize_product_intent


OWNER = "fixture-owner"
# The last column is the acceptance criterion that proves the requirement.
FACTS = (("AC-001", "acceptance_criteria", "Retain records for seven days.", "AC-001"),
         ("AC-002", "acceptance_criteria", "Report the retention period.", "AC-002"),
         ("INV-001", "invariants", "Preserve the record identity.", "AC-001"),
         ("FORBID-001", "forbidden_outcomes", "Never restore a deleted record.", "AC-002"))
TASKS = (("retention", [], ["AC-001", "INV-001"]), ("report", ["retention"], ["AC-002", "FORBID-001"]))


class ProductHost:
    def __init__(self, root):
        from getzilla import state
        from getzilla.util import git_head
        from getzilla.workflow_factory_port import NativeWorkflowPort
        from getzilla_factory.workflow import configure_native_workflow_port
        configure_native_workflow_port(NativeWorkflowPort)
        from tests.test_intake_publication import PublicationTests

        self.root = root
        project = Path(__file__).resolve().parents[2]
        (root / "scripts").mkdir()
        for name in ("getzilla_artifacts.py", "getzilla_product_publish.py"):
            shutil.copyfile(project / "scripts" / name, root / "scripts" / name)
        self.package, record = PublicationTests().fixture(root)
        self.route = state.require_route_owner(root)
        self.head = git_head(root)
        self.graph_path = self.package / "workflow/task-graph.json"
        self.tasks_path = root / ".specify/specs/tasks.md"
        self.tasks_path.parent.mkdir(parents=True, exist_ok=True)
        self.write_tasks(TASKS)
        (self.package / "workflow").mkdir(exist_ok=True)
        (self.package / "workflow/manifest.json").write_text(json.dumps({"schema_version": 1, "sources": [{
            "source_type": "spec-kit", "source_version": "1", "role": "tasks", "path": ".specify/specs/tasks.md"}]}),
                                                              encoding="utf-8")
        self.source = root.parent / "original.md"
        self.request, self.observation = self.describe(record["snapshot"], "".join(row[2] + "\n" for row in FACTS))

    def write_tasks(self, tasks):
        command = ["python3", "-m", "unittest", "tests.test_requirements_intake"]
        self.tasks_path.write_text("".join("<!-- AGB-TASK " + json.dumps({
            "key": key, "title": "Deliver " + key, "depends_on": depends_on, "covers": covers,
            "files": [f"src/{key}.py"], "interfaces": [key + "()"], "red": command, "green": command,
            "status": "pending"}) + " -->\n" for key, depends_on, covers in tasks), encoding="utf-8")

    def describe(self, snapshot, text, *, version="1", event_id="record-product"):
        """The request of the operator and a separate inventory of the same original document."""
        self.source.write_bytes(text.encode())
        digest = hashlib.sha256(text.encode()).hexdigest()
        snapshot = copy.deepcopy(snapshot)
        source, requirement = snapshot["sources"][0], snapshot["requirements"][0]
        statement = snapshot["spec"]["acceptance_criteria"][0]
        snapshot["sources"], snapshot["requirements"] = [], []
        for group in {row[1] for row in FACTS}:
            snapshot["spec"][group] = []
        facts, bindings = [], {}
        for line, (fact_id, group, value, criterion) in enumerate(FACTS, start=1):
            snapshot["spec"][group].append({**statement, "id": fact_id, "statement": value})
            snapshot["sources"].append({**source, "id": f"source-{line}", "version": version, "sha256": digest,
                                        "locator": {**source["locator"], "start": line, "end": line}})
            row = copy.deepcopy(requirement)
            row.update(id=f"REQ-00{line}", source_id=f"source-{line}", action_key=f"action-{line}",
                       criterion_ids=[criterion])
            row["facts"][0]["facet"] = f"facet-{line}"
            snapshot["requirements"].append(row)
            facts.append({"id": fact_id, "document_id": "requirements", "locator": f"L{line}"})
            bindings[fact_id] = row["id"]
        document = {"id": "requirements", "version": version, "content": text, "sha256": digest}
        request = {
            "bundle": {"goal": "Retain records.", "documents": [document], "facts": facts},
            "context": {"outcome": "Keep the retention period.", "users": ["Operator"], "assumptions": [],
                        "scenarios": [{"id": "retention", "statement": "Check the retention.",
                                       "criterion_ids": ["AC-001", "AC-002"]}],
                        "delivery_target": "fixture-target"},
            "snapshot": snapshot, "expected_cut": None, "expected_state": "0" * 64, "event_id": event_id,
        }
        observation = {"document_id": "requirements", "version": version, "facts": facts,
                       "requirements": copy.deepcopy(snapshot["requirements"]), "hard_bindings": bindings}
        return copy.deepcopy(request), copy.deepcopy(observation)

    def amended(self):
        """A later version of the same document, chained to the intake that is committed now."""
        from getzilla.intake_publication import read_intake_cut

        current = read_intake_cut(self.root)
        text = self.source.read_text(encoding="utf-8") + "Review the evidence after delivery.\n"
        request, observation = self.describe(self.request["snapshot"], text, version="2", event_id="record-amended")
        return dict(request, expected_cut=current["cut_digest"], expected_state=current["cut"]["M"]), observation

    def observe(self, _root):
        raw = self.source.read_bytes()
        document = {"id": "requirements", "version": self.observation["version"], "content": raw.decode(),
                    "sha256": hashlib.sha256(raw).hexdigest()}
        return {"documents": [document], **{key: copy.deepcopy(self.observation[key])
                                            for key in ("facts", "requirements", "hard_bindings")}}

    def publish(self, root_task_id, publish_root, *, request=None, target="fixture-target"):
        from getzilla_factory.product_delivery import publish_product_workflow
        from scripts.getzilla_product_publish import NativeProduct

        request = request or self.request
        return publish_product_workflow(
            NativeProduct(self.root), "owner/repository", root_task_id,
            normalize_product_intent(request["bundle"], request["context"]), request["snapshot"],
            target=target, observe_sources=self.observe, publish_root=publish_root,
            expected_cut=request["expected_cut"], expected_state=request["expected_state"],
            event_id=request["event_id"],
        )


@contextmanager
def product_host():
    from tests._support import project_copy

    with project_copy(git=True) as root:
        yield ProductHost(root)
