"""First application target: real files, durable exact activation, no simulated deployment."""
import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from getzilla_delivery.application_target import ApplicationRelease, ApplicationTarget
from getzilla_delivery.landing_publication_contracts import PublicationError


def bundle(value):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('app.py', f'value = {value}\n')
    raw = out.getvalue()
    return ApplicationRelease('1.0.' + str(value), 'a' * 40, 'b' * 40,
                              f'getzilla-v1.0.{value}.zip', hashlib.sha256(raw).hexdigest(), len(raw)), raw


class ApplicationTargetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = ApplicationTarget(self.root, verify_release=lambda release: release.version in ('1.0.1', '1.0.2'))

    def test_wrong_artifact_cannot_be_ready(self):
        release, raw = bundle(1)
        with self.assertRaises(PublicationError):
            self.target.prepare('operation-one', release, raw + b'altered')
        self.assertIsNone(self.target.observe()['release_id'])
        self.assertEqual(list((self.root / 'releases').iterdir()), [])

    def test_activation_timeout_reconciles_target_without_replay(self):
        release, raw = bundle(1)
        candidate = self.target.prepare('operation-one', release, raw)
        original = self.target._switch

        def lost_reply(request):
            original(request)
            raise TimeoutError('response lost after pointer switch')

        with patch.object(self.target, '_switch', side_effect=lost_reply) as switch:
            record = self.target.activate(candidate.request_digest, authority=lambda request: 'c' * 64)
            self.assertEqual(record['phase'], 'activated')
            self.assertEqual(self.target.activate(candidate.request_digest, authority=lambda request: 'c' * 64), record)
            switch.assert_called_once()
        self.assertEqual(self.target.observe()['release_id'], release.artifact_sha256)
        self.assertEqual((self.root / 'current' / 'app.py').read_text(), 'value = 1\n')

    def test_updates_keep_data_and_configuration_outside_release(self):
        (self.root / 'data' / 'records').write_text('record survives')
        (self.root / 'config' / 'settings').write_text('settings survive')
        for value in (1, 2):
            release, raw = bundle(value)
            candidate = self.target.prepare(f'operation-{value}', release, raw)
            self.assertEqual(self.target.activate(candidate.request_digest, authority=lambda request: 'c' * 64)['phase'], 'activated')
        self.assertEqual((self.root / 'data' / 'records').read_text(), 'record survives')
        self.assertEqual((self.root / 'config' / 'settings').read_text(), 'settings survive')
        self.assertEqual((self.root / 'current' / 'app.py').read_text(), 'value = 2\n')
        self.assertFalse((self.root / 'current' / 'data').exists())

    def test_restart_replays_exact_receipt_and_refuses_corrupted_stage(self):
        release, raw = bundle(1)
        candidate = self.target.prepare('operation-one', release, raw)
        restarted = ApplicationTarget(self.root, verify_release=lambda _: True)
        artifact = self.root / 'releases' / release.artifact_sha256 / 'app.py'
        artifact.chmod(0o600)
        artifact.write_text('corrupted')
        with self.assertRaises(PublicationError):
            restarted.activate(candidate.request_digest, authority=lambda _: 'c' * 64)
        self.assertIsNone(restarted.observe()['release_id'])

    def test_real_loopback_probe_rejects_stale_process_after_pointer_switch(self):
        import http.server
        import json
        import threading

        from factory.runtime.getzilla_application_runtime import LoopbackApplicationProbe

        release, raw = bundle(1)
        candidate = self.target.prepare('operation-one', release, raw)
        self.target.activate(candidate.request_digest, authority=lambda _: 'c' * 64)
        response = {'release_id': release.artifact_sha256, 'manifest_digest': candidate.manifest_digest, 'healthy': True}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                content = json.dumps(response).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, *_):
                pass

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)
        probe = LoopbackApplicationProbe(server.server_port)
        self.assertFalse(self.target.health(probe)['process_verified'])  # no configured owned-process observer
        second, raw = bundle(2)
        self.target.activate(self.target.prepare('operation-two', second, raw).request_digest, authority=lambda _: 'c'*64)
        self.assertFalse(self.target.health(probe)['process_verified'])

    def test_health_uses_configured_runtime_not_arbitrary_probe(self):
        from unittest.mock import Mock

        from factory.runtime.getzilla_application_runtime import SystemdApplicationRuntime
        root=self.root/'health-runtime'
        root.mkdir(mode=0o700)
        runtime=SystemdApplicationRuntime(port=18121)
        target=ApplicationTarget(root,verify_release=lambda _:True,runtime=runtime)
        release,raw=bundle(1)
        request=target.prepare('health',release,raw)
        with patch.object(runtime,'start'),patch.object(runtime,'observe',return_value=True):
            target.activate(request.request_digest,authority=lambda _:'c'*64)
        probe=Mock()
        probe.read.return_value={**target.observe(),'healthy':True}
        with patch.object(runtime,'observe',return_value=False):
            self.assertFalse(target.health(probe)['process_verified'])
        with patch.object(runtime,'observe',return_value=True):
            self.assertTrue(target.health(probe)['process_verified'])
        probe.read.assert_not_called()

    def test_runtime_failure_cannot_claim_activation_from_pointer_only(self):
        from factory.runtime.getzilla_application_runtime import SystemdApplicationRuntime

        root = self.root / 'supervised'
        root.mkdir(mode=0o700)
        runtime = SystemdApplicationRuntime(port=18121)
        target = ApplicationTarget(root, verify_release=lambda _: True, runtime=runtime)
        release, raw = bundle(1)
        candidate = target.prepare('runtime-one', release, raw)
        with patch.object(runtime, 'start', side_effect=TimeoutError), patch.object(runtime, 'observe', return_value=False):
            record = target.activate(candidate.request_digest, authority=lambda _: 'c' * 64)
            self.assertEqual(record['phase'], 'needs_human')
            self.assertEqual(target.observe()['release_id'], release.artifact_sha256)
        self.assertFalse(record['observation']['process_verified'])

    def test_runtime_effect_lost_reply_is_read_back_not_launched_twice(self):
        from factory.runtime.getzilla_application_runtime import SystemdApplicationRuntime

        root = self.root / 'supervised'
        root.mkdir(mode=0o700)
        runtime = SystemdApplicationRuntime(port=18122)
        target = ApplicationTarget(root, verify_release=lambda _: True, runtime=runtime)
        release, raw = bundle(1)
        candidate = target.prepare('runtime-one', release, raw)
        with patch.object(runtime, 'start', side_effect=TimeoutError) as launch, patch.object(runtime, 'observe', return_value=True):
            record = target.activate(candidate.request_digest, authority=lambda _: 'c' * 64)
            self.assertTrue(record['observation']['process_verified'])
            self.assertEqual(record['phase'], 'activated')
            self.assertEqual(target.activate(candidate.request_digest, authority=lambda _: 'c' * 64), record)
            launch.assert_called_once()

    def test_unobserved_release_and_path_traversal_are_refused(self):
        release, raw = bundle(3)
        with self.assertRaises(PublicationError):
            self.target.prepare('operation-three', release, raw)
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr('../outside', 'forbidden')
        raw = out.getvalue()
        release = ApplicationRelease('1.0.1', 'a' * 40, 'b' * 40, 'getzilla-v1.0.1.zip', hashlib.sha256(raw).hexdigest(), len(raw))
        with self.assertRaises(PublicationError):
            self.target.prepare('operation-one', release, raw)
        self.assertIsNone(self.target.observe()['release_id'])
