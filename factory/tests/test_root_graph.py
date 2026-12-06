"""The root graph publication: the binding rule, the intake body of a node, the two operations."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from types import SimpleNamespace
import unittest
from uuid import NAMESPACE_URL, uuid4, uuid5

from fastapi.testclient import TestClient

from getzilla_factory import cli
from getzilla_factory.api import Authenticator, create_app
from getzilla_factory.models import Actor, TaskStatus
from getzilla_factory.root_graph import (
    RootGraphError, build_node_intakes, check_binding, node_key, node_request_id,
)
from getzilla_factory.service import FactoryService
from factory.tests.test_contracts import valid_intake
from factory.tests.test_workflow_claim import NativeBoundaryTests

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
ROOT = str(uuid4())
REPOSITORY = frozenset({"owner/repository"})
SCOPES = frozenset({"task:read", "task:submit"})
ROOT_BODY = valid_intake()
EXCEPTION = {"bootstrap_exception": "root-graph-unit", "issuer": "test-issuer", "scope": "test-scope",
            "expires_at": "2126-01-01T00:00:00+00:00"}
NODES = [
    dict(valid_intake(), request_id=f"node-{index}", source_type="api",
         source_id=f"workflow:v1:{ROOT_BODY['change_id']}:{key}", acceptance_ids=["AC-001"],
         m0_authority=dict(EXCEPTION))
    for index, key in enumerate(("a", "b"))
]


class BindingRuleTests(unittest.TestCase):
    def test_the_rule_returns_the_keys_and_names_the_broken_one(self):
        self.assertEqual(check_binding(ROOT_BODY, NODES, root_state="queued"), ["a", "b"])
        for state in ("cancelled", "superseded", "dead"):
            with self.subTest(state=state), self.assertRaisesRegex(RootGraphError, "root-closed"):
                check_binding(ROOT_BODY, NODES, root_state=state)
        with self.assertRaisesRegex(RootGraphError, "graph-empty"):
            check_binding(ROOT_BODY, [], root_state="queued")

    def test_every_binding_field_and_the_identity_are_checked_before_any_intake(self):
        def broken(name, change, expected):
            nodes = deepcopy(NODES)
            change(nodes[1])
            with self.subTest(name=name), self.assertRaisesRegex(RootGraphError, expected):
                check_binding(ROOT_BODY, nodes, root_state="queued")

        broken("repository", lambda node: node.update(repository_id="other/repository"), "root-repository-id")
        broken("route", lambda node: node.update(route_id="another-route"), "root-route-id")
        broken("change", lambda node: node.update(change_id="another-change"), "root-change-id")
        broken("policy", lambda node: node.update(policy_digest="f" * 64), "root-policy-digest")
        broken("type", lambda node: node.update(source_type="manual"), "source-type")
        broken("head", lambda node: node["m0_authority"].update(exact_head_sha="0" * 40), "head")
        duplicate = [deepcopy(NODES[0]), deepcopy(NODES[0])]
        with self.assertRaisesRegex(RootGraphError, "duplicate-node"):
            check_binding(ROOT_BODY, duplicate, root_state="queued")
        self.assertEqual(node_key(NODES[0]["source_id"], ROOT_BODY["change_id"]), "a")


class Store:
    def __init__(self):
        self.intakes = []

    def get_task(self, task_id):
        if task_id != ROOT:
            raise KeyError(task_id)
        return SimpleNamespace(task_id=ROOT, repository_id="owner/repository", status=TaskStatus.QUEUED)

    def task_intake(self, task_id):
        self.get_task(task_id)
        return "queued", deepcopy(ROOT_BODY)

    def intake(self, intake, actor, now, *, correlation_id=None, root_task_id=None):
        created = all(prior[0].idempotency_key != intake.idempotency_key for prior in self.intakes)
        self.intakes.append((intake, root_task_id))
        # One intake identity gives one task identity, as the database does.
        task_id = str(uuid5(NAMESPACE_URL, intake.idempotency_key))
        return SimpleNamespace(task=SimpleNamespace(task_id=task_id, status=TaskStatus.QUEUED, generation=1),
                               created=created)


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.service = FactoryService(self.store)
        self.actor = Actor("operator", "operator", SCOPES, REPOSITORY)

    def publish(self, nodes, actor=None):
        return self.service.publish_root_graph(ROOT, {"nodes": nodes}, actor=actor or self.actor, now=NOW)

    def test_nodes_go_by_key_with_the_root_in_their_intake(self):
        result = self.publish(deepcopy(list(reversed(NODES))))
        self.assertEqual([item["node_key"] for item in result["nodes"]], ["a", "b"])
        self.assertEqual([root for _, root in self.store.intakes], [ROOT, ROOT])
        self.assertTrue(all(item["created"] for item in result["nodes"]))

    def test_a_broken_node_stops_the_publication_before_the_first_intake(self):
        nodes = deepcopy(NODES)
        nodes[1]["route_id"] = "another-route"
        with self.assertRaisesRegex(RootGraphError, "root-route-id: node b"):
            self.publish(nodes)
        self.assertEqual(self.store.intakes, [])

    def test_scopes_and_payload(self):
        reader = Actor("reader", "operator", frozenset({"task:read"}), REPOSITORY)
        from getzilla_factory.service import AuthorizationError

        with self.assertRaisesRegex(AuthorizationError, "missing scope"):
            self.publish(deepcopy(NODES), actor=reader)
        for payload in ({}, {"nodes": {}}, {"nodes": [1]}, {"nodes": [], "extra": 1}):
            with self.subTest(payload=payload), self.assertRaises(RootGraphError):
                self.service.publish_root_graph(ROOT, payload, actor=self.actor, now=NOW)
        self.assertEqual(self.store.intakes, [])


class NodeBodyTests(unittest.TestCase):
    def test_bodies_follow_the_described_graph_and_the_root(self):
        fixture = NativeBoundaryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.route["session_id"] = "owner-session"
        (fixture.root / ".getzilla/runtime/active-route.json").write_text(json.dumps(fixture.route))
        root = deepcopy(ROOT_BODY)
        root.update(route_id=fixture.route["route_id"], change_id="change")
        bodies = build_node_intakes(fixture.root, root, valid_intake()["m0_authority"])
        described = {node["source_id"]: node for node in fixture.boundary.describe()["nodes"]}
        self.assertEqual(sorted(body["source_id"] for body in bodies), sorted(described))
        for body in bodies:
            node = described[body["source_id"]]
            self.assertEqual(body["source_digest"], node["source_digest"])
            self.assertEqual(body["spec_digest"], node["spec_digest"])
            self.assertEqual(body["acceptance_ids"], node["acceptance_ids"])
            self.assertEqual(body["policy_digest"], root["policy_digest"])
            self.assertEqual(body["limits"], root["limits"])
            self.assertEqual(body["architecture"]["architecture_digest"], root["architecture"]["architecture_digest"])
            for section in ("architecture", "governance"):
                self.assertEqual((body[section]["exact_base_sha"], body[section]["exact_head_sha"]),
                                 (node["exact_head_sha"], node["exact_head_sha"]))
            self.assertEqual(body["m0_authority"]["exact_head_sha"], node["exact_head_sha"])

    def test_the_request_identifier_is_stable_and_follows_the_authority(self):
        first = dict(NODES[0], m0_authority=dict(NODES[0]["m0_authority"]))
        self.assertEqual(node_request_id(first), node_request_id(dict(first)))
        moved = deepcopy(first)
        moved["m0_authority"]["expires_at"] = "2127-01-01T00:00:00+00:00"
        self.assertNotEqual(node_request_id(first), node_request_id(moved))


class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        token = uuid4().hex
        actor = Actor("operator", "operator", SCOPES, REPOSITORY)
        self.reader = uuid4().hex
        self.client = TestClient(create_app(FactoryService(self.store), Authenticator({
            token: actor, self.reader: Actor("reader", "operator", frozenset({"task:read"}), REPOSITORY)})))
        self.headers = {"Authorization": f"Bearer {token}", "X-Correlation-ID": "graph-1"}

    def test_intake_read_and_graph_publication(self):
        read = self.client.get(f"/v1/tasks/{ROOT}/intake", headers={"Authorization": f"Bearer {self.reader}"})
        self.assertEqual(read.status_code, 200, read.text)
        self.assertEqual((read.json()["state"], read.json()["intake"]["source_id"]), ("queued", ROOT_BODY["source_id"]))
        published = self.client.post(f"/v1/tasks/{ROOT}/graph", headers=self.headers, json={"nodes": NODES})
        self.assertEqual(published.status_code, 200, published.text)
        self.assertEqual([item["node_key"] for item in published.json()["nodes"]], ["a", "b"])
        again = self.client.post(f"/v1/tasks/{ROOT}/graph", headers=self.headers, json={"nodes": NODES})
        self.assertEqual([item["task_id"] for item in again.json()["nodes"]],
                         [item["task_id"] for item in published.json()["nodes"]])

    def test_rejections(self):
        headers = {**self.headers, "Authorization": f"Bearer {self.reader}"}
        self.assertEqual(self.client.post(f"/v1/tasks/{ROOT}/graph", headers=headers, json={"nodes": NODES}).status_code, 403)
        broken = deepcopy(NODES)
        broken[0]["route_id"] = "another-route"
        response = self.client.post(f"/v1/tasks/{ROOT}/graph", headers=self.headers, json={"nodes": broken})
        self.assertEqual(response.status_code, 422, response.text)
        self.assertIn("root-route-id", response.text)
        no_correlation = {name: value for name, value in self.headers.items() if name != "X-Correlation-ID"}
        self.assertEqual(self.client.post(f"/v1/tasks/{ROOT}/graph", headers=no_correlation,
                                          json={"nodes": NODES}).status_code, 400)
        self.assertEqual(self.client.post(f"/v1/tasks/{ROOT}/graph", headers=self.headers, json={"nodes": {}}).status_code, 422)
        self.assertEqual(self.store.intakes, [])

    def test_command_builds_the_bodies_and_sends_them(self):
        import tempfile
        from pathlib import Path
        from unittest import mock

        import httpx

        fixture = NativeBoundaryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.route["session_id"] = "owner-session"
        (fixture.root / ".getzilla/runtime/active-route.json").write_text(json.dumps(fixture.route))
        root = deepcopy(ROOT_BODY)
        root.update(route_id=fixture.route["route_id"], change_id="change")
        bodies = build_node_intakes(fixture.root, root, valid_intake()["m0_authority"])
        seen = {}

        def respond(request):
            if request.method == "GET":
                return httpx.Response(200, json={"task_id": ROOT, "state": "queued", "intake": root})
            seen["nodes"] = json.loads(request.content)["nodes"]
            return httpx.Response(200, json={"root_task_id": ROOT, "root_state": "queued", "nodes": [
                dict(node_key=node_key(body["source_id"], "change"), task_id=str(uuid4()), status="queued",
                     generation=1, created=True) for body in seen["nodes"]]})

        with tempfile.TemporaryDirectory() as directory:
            authority = Path(directory) / "m0.json"
            authority.write_text(json.dumps(valid_intake()["m0_authority"]), encoding="utf-8")
            with (mock.patch.object(cli, "read_token_file", return_value="test-token"),
                  mock.patch.object(cli.httpx, "HTTPTransport", return_value=httpx.MockTransport(respond))):
                status = cli.main(["publish-root-graph", ROOT, "--workflow-root", str(fixture.root),
                                   "--m0-authority-file", str(authority), "--token-file", "token"])
        self.assertEqual(status, 0)
        self.assertEqual(seen["nodes"], bodies)
