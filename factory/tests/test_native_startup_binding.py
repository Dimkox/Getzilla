"""The native lab worker verifies the staged client against the profile snapshot that it loaded, before any claim."""
import json
import os
import unittest
from unittest.mock import patch

from factory.tests.test_launcher import model_worker_profile_data, write_profile
from factory.tests.test_native_install import CLIENT, DIGEST, MODEL, NativeInstallCase
from factory.tests.test_native_profile import TEMPLATE, graph
from getzilla_factory import execution_contracts, launcher, native_install, packet_install
from getzilla_factory.packet_client import PROXY

LATER = "reached_the_check_after_the_binding"


class NativeStartupBindingTests(NativeInstallCase):
    def setUp(self):
        super().setUp()
        native_install.stage_client()
        binding = patch.object(execution_contracts, "NATIVE_WRITER_TEMPLATE", TEMPLATE, create=True)
        binding.start()
        self.addCleanup(binding.stop)
        data = model_worker_profile_data(self.root, allowed_roles=["writer"],
                                         checks=[["python3", "-m", "unittest", "tests.test_retention"]])
        data["selection"]["provider"].update(
            adapter_id="getzilla-native", adapter_version="1.0.0", adapter_digest=DIGEST,
            native_version="1.0.0", native_digest=DIGEST, model_id=MODEL)
        data["selection"]["capability_policy"]["allowed_paths"] = ["src", "tests"]
        data["model"].update(
            client_id="getzilla-native", client_version="1.0.0", model_id=MODEL, proxy_socket=PROXY,
            sandbox_ro_paths=[str(self.tool)],
            client_command=["/usr/bin/python3", "-IBS", str(self.tool), "{model_proxy_socket}", "{files}"],
            price_table={"schema_version": 1, **{name + "_usd_micros_per_million": 0 for name in (
                "input", "output", "reasoning", "cached_input", "cache_write")}})
        self.data = data
        self.profile = self.root / "native.json"
        token = self.root / "worker.token"
        token.write_text("t" * 32)
        token.chmod(0o600)
        self.environment = {
            "FACTORY_DATABASE_URL": "postgresql://factory_runtime@localhost/factory_lab",
            "FACTORY_ACTORS_FILE": str(self.root / "actors.json"), "FACTORY_WORKER_ID": "writer-01",
            "FACTORY_WORKER_REPOSITORY": "owner/repository", "FACTORY_WORKER_RECOVERY_ACTOR": "reconcile-01",
            "FACTORY_WORKFLOW_REPOSITORY": "owner/repository",
            "FACTORY_WORKER_PROFILE_FILE": str(self.profile), "FACTORY_WORKER_WORKFLOW_ROOT": str(self.root),
            "FACTORY_WORKER_TOKEN_FILE": str(token),
            "FACTORY_WORKFLOW_ROOT_TASK": "00000000-0000-0000-0000-000000000001"}

    def install(self, change=None):
        data = json.loads(json.dumps(self.data))
        if change is not None:
            change(data)
        source = write_profile(self.root, data)
        graphs = self.root / "task-graph.json"
        graphs.write_text(json.dumps(graph(("retention", ["python3", "-m", "unittest", "tests.test_retention"]))))
        if self.profile.exists():
            self.profile.unlink()
            self.profile.with_suffix(".prompt").unlink()
        packet_install.install_native_profile(source, self.profile, graphs)
        return data

    def start(self, actors=None):
        """Start the real worker composition. The first step after the binding stops with a marker."""
        def later(*arguments, **keywords):
            raise launcher.LauncherError(LATER)

        actors = actors or (lambda settings: ({}, None, self.root / "worker.token", "t" * 32))
        with patch.dict(os.environ, self.environment, clear=True), \
                patch.object(launcher, "configured_writer_confine",
                             return_value=object.__new__(launcher.BubblewrapConfine)), \
                patch.object(launcher, "_worker_actor", side_effect=actors), \
                patch.object(launcher, "private_runtime_root", side_effect=later):
            launcher.worker_from_environment()

    def refused(self, code, **keywords):
        with self.assertRaisesRegex(launcher.LauncherError, f"^{code}$"):
            self.start(**keywords)

    def test_the_exact_staged_client_and_profile_pass_the_startup_binding(self):
        self.install()
        self.refused(LATER)

    def test_native_worker_refuses_different_repository_before_actor_lookup(self):
        self.install()
        for repository in ("Dimkox/Getzilla", None):
            with self.subTest(repository=repository):
                if repository is None:
                    self.environment.pop("FACTORY_WORKFLOW_REPOSITORY")
                else:
                    self.environment["FACTORY_WORKFLOW_REPOSITORY"] = repository
                self.refused("native_worker_repository_mismatch",
                             actors=lambda _: self.fail("actor lookup preceded repository validation"))

    def test_changed_staged_bytes_stop_the_worker_at_startup(self):
        self.install()
        self.tool.write_bytes(CLIENT + b"#")
        self.refused("native_client_bytes_mismatch")

    def test_a_missing_staged_client_stops_the_worker_at_startup(self):
        self.install()
        self.tool.unlink()
        self.refused("native_client_not_staged")

    def test_another_digest_stops_the_worker_at_startup(self):
        self.install(lambda data: data["selection"]["provider"].update(native_digest="0" * 64))
        self.refused("native_client_digest_mismatch")

    def test_another_command_stops_the_worker_at_startup(self):
        self.install(lambda data: data["model"].update(
            client_command=["/usr/bin/python3", "-B", str(self.tool), "{model_proxy_socket}", "{files}"]))
        self.refused("native_client_command_mismatch")

    def test_another_client_stops_the_worker_at_startup(self):
        self.install(lambda data: (data["model"].update(client_id="probe-cli"),
                                   data["selection"]["provider"].update(adapter_id="probe-cli")))
        self.refused("native_client_identity_mismatch")

    def test_the_binding_reads_the_loaded_snapshot_and_not_the_file_again(self):
        self.install()
        original = launcher.load_worker_profile
        reads = []

        def load(path):
            loaded = original(path)
            reads.append(path)
            # After the load, the file on disk names another command. A second read would refuse it.
            changed = json.loads(self.profile.read_text())
            changed["model"]["client_command"][1] = "-B"
            self.profile.write_text(json.dumps(changed))
            return loaded

        with patch.object(launcher, "load_worker_profile", side_effect=load), \
                patch.object(native_install, "load_worker_profile", side_effect=AssertionError("second read")):
            self.refused(LATER)
        self.assertEqual(reads, [self.profile])

    def test_a_snapshot_that_differs_from_the_staged_client_is_refused_even_if_the_file_is_repaired(self):
        self.install(lambda data: data["selection"]["provider"].update(adapter_digest="0" * 64))
        original = launcher.load_worker_profile

        def load(path):
            loaded = original(path)
            repaired = json.loads(self.profile.read_text())
            repaired["selection"]["provider"]["adapter_digest"] = DIGEST
            self.profile.write_text(json.dumps(repaired))
            return loaded

        with patch.object(launcher, "load_worker_profile", side_effect=load):
            self.refused("native_client_digest_mismatch")

    def test_a_profile_that_is_not_native_is_not_bound(self):
        write_profile(self.root, model_worker_profile_data(self.root))
        self.environment["FACTORY_WORKER_PROFILE_FILE"] = str(self.root / "profile.json")
        self.tool.unlink()
        self.refused(LATER)


if __name__ == "__main__":
    unittest.main()
