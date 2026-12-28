
"""Local free landing transport controls; no real providers or credentials."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socketserver
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from factory.tests.test_landing_normalizer import draft
from factory.tests.test_landing_renderer import sealed_target
from getzilla_factory.landing_runtime import create_landing_artifact_builder, implemented_live_binding
from getzilla_factory.factory_stop import FactoryStopSnapshot
from getzilla_factory.landing_intake import PrivateLandingBlobStore
from getzilla_factory.landing_renderer import TARGET_REPOSITORY_ID
from getzilla_factory.landing_service import LandingApplicationService
from getzilla_factory.landing_sqlite_store import SQLiteLandingJobStore
from getzilla_factory.models import Actor
from getzilla_factory.service import FactoryService
from getzilla_factory.store import PostgresFactoryStore

NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
MODEL = "fixture/one:free"
OTHER = "fixture/two:free"


@unittest.skipUnless(os.name == "posix", "requires Unix socket")
class FreeProxyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.socket = self.root / "isolated.sock"
        self.socket.with_suffix(".sock.lock").touch(mode=0o600)
        self.journal = self.socket.with_suffix(".sock.usage.jsonl")
        self.journal.write_text('{"kind":"proxy_start"}\n')
        self.answer = {"model": OTHER, "choices": [{"finish_reason": "stop",
                       "message": {"content": draft().decode()}}],
                       "usage": {"prompt_tokens": 12, "completion_tokens": 34}}
        self.received = []
        self.after_post = lambda: None
        self.journal_model = OTHER
        self.journal_count = 1
        self.raw_answer = None
        self.content_length_extra = 0
        self.stopped = False
        fixture = self

        class Endpoint(socketserver.StreamRequestHandler):
            def handle(self):
                request = self.rfile.readline().decode().strip()
                headers = {}
                while line := self.rfile.readline().strip():
                    key, value = line.decode().split(":", 1)
                    headers[key.lower()] = value.strip()
                if request.startswith("OPTIONS "):
                    body = b'{"error":{"code":"model_proxy_not_allowed"}}'
                    status = b"403 Forbidden"
                else:
                    fixture.received.append(json.loads(self.rfile.read(int(headers["content-length"]))))
                    body = fixture.raw_answer if fixture.raw_answer is not None else json.dumps(fixture.answer).encode()
                    status = b"200 OK"
                    record = {"received_at": NOW.isoformat(), "method": "POST",
                              "path": "/chat/completions", "status": 200, "complete": True,
                              "model": fixture.journal_model,
                              "usage": {"input_tokens": 12, "output_tokens": 34,
                                        "reasoning_tokens": 0, "cached_input_tokens": 0,
                                        "cache_write_tokens": 0}}
                    with fixture.journal.open("a") as journal:
                        for _ in range(fixture.journal_count):
                            journal.write(json.dumps(record) + "\n")
                    fixture.after_post()
                self.wfile.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n"
                                 + f"Content-Length: {len(body) + (fixture.content_length_extra if status == b'200 OK' else 0)}\r\n".encode() + b"Connection: close\r\n\r\n" + body)

        self.server = socketserver.UnixStreamServer(str(self.socket), Endpoint)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.shutdown)
        (self.root / "control").mkdir()
        self.blobs = PrivateLandingBlobStore(self.root / "quarantine",
                                              repository_root=self.root / "control", clock=lambda: NOW)
        self.store = SQLiteLandingJobStore(self.root / "state", repository_root=self.root / "control")
        self.addCleanup(self.store.close)
        self.actor = Actor("local-fixture", "client", frozenset({"task:submit", "task:read", "landing:submit"}),
                           frozenset({TARGET_REPOSITORY_ID}))

    def submit(self, *, factory_bound=True):
        from getzilla_factory.landing_free import FreeProxyLandingProfile, FreeProxyLandingNormalizer
        profile = FreeProxyLandingProfile(self.socket, (MODEL, OTHER))
        provider = FreeProxyLandingNormalizer(profile, clock=lambda: NOW)
        self.addCleanup(provider.close)
        service = FactoryService(PostgresFactoryStore("dbname=fixture-never-connected"))

        async def snapshot(source, actor):
            return FactoryStopSnapshot("synthetic-task", "a" * 64, source.repository_id,
                                       actor.actor_id, actor.kind, source.job_id, source.input_digest,
                                       source.content_sha256, source.exact_base_sha, source.exact_base_tree,
                                       int(self.stopped), 0, self.stopped)

        with sealed_target() as (target, base_sha, base_tree), patch.multiple(
            "getzilla_factory.landing_renderer", TARGET_BASE_SHA=base_sha, TARGET_BASE_TREE=base_tree,
        ), patch.multiple(
            "getzilla_factory.landing_service", TARGET_BASE_SHA=base_sha, TARGET_BASE_TREE=base_tree,
        ), patch.object(service.store, "landing_stop_snapshot", side_effect=snapshot):
            scratch, artifacts = self.root / "scratch", self.root / "artifacts"
            scratch.mkdir(mode=0o700)
            artifacts.mkdir(mode=0o700)
            real_builder = create_landing_artifact_builder(
                binding=implemented_live_binding(enabled=True), source_repository=target,
                scratch_root=scratch, output_directory=artifacts, clock=lambda: NOW)
            self.builder = Mock(wraps=real_builder)
            app = LandingApplicationService(self.store, self.blobs, provider,
                                            profile_digest=profile.profile_digest, artifact_builder=self.builder,
                                            clock=lambda: NOW, factory_service=service if factory_bound else None)
            return app.submit(job_id="free-landing-fixture", repository_id=TARGET_REPOSITORY_ID,
                              exact_base_sha=base_sha, exact_base_tree=base_tree,
                              media_type="text/plain", chunks=(b"Build a bounded landing candidate",),
                              actor=self.actor).job

    def test_existing_application_consumes_real_draft_and_observed_model(self):
        from importlib.util import find_spec
        self.assertIsNotNone(find_spec("getzilla_factory.landing_free"))
        job = self.submit()
        self.assertEqual(job.state, "artifact_ready")
        self.assertEqual(job.observation.evidence.model_id, OTHER)
        self.assertEqual(job.observation.usage_input_units, 12)
        self.assertEqual(job.observation.usage_output_units, 34)
        self.assertEqual(self.builder.build.call_count, 1)
        self.assertEqual(len(self.received), 1)
        self.assertEqual(self.received[0]["model"], MODEL)
        self.assertIs(self.received[0]["stream"], False)
        sent = self.received[0]
        self.assertEqual(set(sent), {"model", "stream", "max_tokens", "messages"})
        self.assertEqual([message["role"] for message in sent["messages"]], ["system", "user"])
        self.assertTrue(all(set(message) == {"role", "content"} for message in sent["messages"]))
        payload = json.loads(sent["messages"][1]["content"])
        self.assertEqual(set(payload), {"protocol_version", "profile_digest", "input_digest",
                                        "source_payload", "source_content_sha256"})
        self.assertIn("Build a bounded landing candidate", str(payload["source_payload"]))

    def test_paid_return_is_refused_even_when_proxy_reports_usage(self):
        self.answer["model"] = "fixture/paid"
        self.journal_model = "fixture/paid"
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(self.builder.build.call_count, 0)
        self.assertEqual(job.observation.usage_status, "unavailable")

    def test_missing_stop_never_dispatches(self):
        job = self.submit(factory_bound=False)
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(self.received, [])
        self.assertEqual(self.builder.build.call_count, 0)

    def test_stop_after_dispatch_never_reaches_artifact_builder(self):
        self.after_post = lambda: setattr(self, "stopped", True)
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(len(self.received), 1)
        self.assertEqual(self.builder.build.call_count, 0)

    def test_indeterminate_or_mismatched_usage_refused(self):
        self.journal_count = 2
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(job.observation.usage_status, "unavailable")
        self.assertEqual(self.builder.build.call_count, 0)

    def test_non_stop_refuses_valid_draft(self):
        self.answer["choices"][0]["finish_reason"] = "length"
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(self.builder.build.call_count, 0)

    def test_unknown_free_model_refused(self):
        self.answer["model"] = "fixture/unknown:free"
        self.journal_model = "fixture/unknown:free"
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(self.builder.build.call_count, 0)

    def test_complete_wrong_model_in_journal_refused(self):
        self.journal_model = MODEL
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(job.observation.usage_status, "unavailable")

    def test_duplicate_response_model_key_refused(self):
        self.raw_answer = json.dumps(self.answer).replace(
            '"model":', '"model":"fixture/paid","model":', 1).encode()
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(self.builder.build.call_count, 0)

    def test_truncated_response_refused(self):
        self.content_length_extra = 10
        job = self.submit()
        self.assertEqual(len(self.received), 1)
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(job.observation.usage_status, "unavailable")

    def test_replaced_journal_refused(self):
        def replace_journal():
            copy = self.journal.with_suffix(".replacement")
            copy.write_bytes(self.journal.read_bytes())
            copy.replace(self.journal)
        self.after_post = replace_journal
        job = self.submit()
        self.assertNotEqual(job.state, "artifact_ready")
        self.assertEqual(job.observation.usage_status, "unavailable")

    def test_server_explicit_free_profile_composes_without_paid_authority(self):
        from getzilla_factory.landing_server import compose_server_landing
        from getzilla_factory.settings import FactorySettings
        self.assertIn("free_landing_models_path", FactorySettings.__dataclass_fields__)
        catalog = self.root / "qualified-models.txt"
        catalog.write_text(f"{MODEL}\n{OTHER}\n")
        catalog.chmod(0o600)
        service = FactoryService(PostgresFactoryStore("dbname=fixture-never-connected"))
        async def snapshot(source, actor):
            return FactoryStopSnapshot("synthetic-task", "a" * 64, source.repository_id,
                                       actor.actor_id, actor.kind, source.job_id, source.input_digest,
                                       source.content_sha256, source.exact_base_sha, source.exact_base_tree,
                                       0, 0, False)
        with sealed_target() as (target, base_sha, base_tree), patch.multiple(
            "getzilla_factory.landing_renderer", TARGET_BASE_SHA=base_sha, TARGET_BASE_TREE=base_tree,
        ), patch.multiple(
            "getzilla_factory.landing_service", TARGET_BASE_SHA=base_sha, TARGET_BASE_TREE=base_tree,
        ), patch.object(service.store, "landing_stop_snapshot", side_effect=snapshot):
            for name in ("server-state", "server-blobs", "server-scratch", "server-output"):
                (self.root / name).mkdir(mode=0o700)
            settings = FactorySettings(
                database_url="", socket_path=self.root / "control.sock", actors_file=self.root / "actors.json",
                landing_provider="openrouter-free", landing_live_enabled=True,
                landing_state_path=self.root / "server-state", landing_quarantine_path=self.root / "server-blobs",
                landing_source_path=target, landing_scratch_path=self.root / "server-scratch",
                landing_output_path=self.root / "server-output", free_landing_socket_path=self.socket,
                free_landing_models_path=catalog,
            )
            with patch("getzilla_factory.landing_live_executors.provider_api_key",
                       side_effect=AssertionError("paid credentials forbidden")):
                owned = compose_server_landing(settings, repository_root=self.root / "control",
                                               factory_service=service)
                self.addCleanup(owned.close)
                job = owned.service.submit(
                    job_id="actual-free-composed-job", repository_id=TARGET_REPOSITORY_ID,
                    exact_base_sha=base_sha, exact_base_tree=base_tree, media_type="text/plain",
                    chunks=(b"Build a bounded landing candidate",), actor=self.actor).job
                self.assertEqual(job.state, "artifact_ready")
                self.assertEqual(job.observation.evidence.model_id, OTHER)
                self.assertEqual(len(self.received), 1)
                # Changed rotator cache must not silently authorize another model list.
                catalog.write_text(f"{MODEL}\n")
                next_job = owned.service.submit(
                    job_id="catalog-change-job", repository_id=TARGET_REPOSITORY_ID,
                    exact_base_sha=base_sha, exact_base_tree=base_tree, media_type="text/plain",
                    chunks=(b"Build a bounded landing candidate",), actor=self.actor).job
                self.assertNotEqual(next_job.state, "artifact_ready")
                self.assertEqual(len(self.received), 1)

    def test_profile_rejects_noncanonical_paid_and_shared_socket(self):
        from getzilla_factory.landing_free import FreeProxyLandingProfile
        for models in (("fixture/paid",), ("fixture/one:free:free",), (MODEL, MODEL)):
            with self.subTest(models=models), self.assertRaises(ValueError):
                FreeProxyLandingProfile(self.socket, models)
        with self.assertRaises(ValueError):
            FreeProxyLandingProfile(Path("/run/getzilla-factory-model-proxy/model.sock"), (MODEL,))


if __name__ == "__main__":
    unittest.main()
