"""The staged native client: which bytes and custody it needs, and which trusted profile may run it."""
import contextlib
import hashlib
import io
import json
import os
from unittest.mock import patch

from factory.tests.test_launcher import TemporaryRoot, model_worker_profile_data, write_profile
from getzilla_factory import native_install
from getzilla_factory.launcher import LauncherError
from getzilla_factory.packet_client import PROXY

MODEL = "vendor/example:free"
CLIENT = b"raise SystemExit(0)\n"
DIGEST = hashlib.sha256(CLIENT).hexdigest()


class NativeInstallCase(TemporaryRoot):
    def setUp(self):
        super().setUp()
        self.root = self.root.resolve()
        self.tools = self.root / "libexec"
        self.tools.mkdir(mode=0o755)
        self.source = self.root / "native_client.py"
        self.source.write_bytes(CLIENT)
        self.tool = self.tools / f"getzilla-native-{DIGEST}.py"
        for name, value in (("TOOLS", self.tools), ("SOURCE", self.source), ("OWNER", os.getuid())):
            change = patch.object(native_install, name, value)
            change.start()
            self.addCleanup(change.stop)

    def refuse(self, code, call, *arguments):
        with self.assertRaisesRegex(ValueError, f"^{code}$"):
            call(*arguments)


class StagedClientTests(NativeInstallCase):
    def test_the_staged_file_holds_the_exact_release_bytes_under_their_digest(self):
        mask = os.umask(0o077)
        self.addCleanup(os.umask, mask)
        self.assertEqual(native_install.stage_client(), (self.tool, DIGEST))
        self.assertEqual(self.tool.read_bytes(), CLIENT)
        info = self.tool.stat()
        self.assertEqual((info.st_mode & 0o7777, info.st_nlink), (0o644, 1))
        self.assertEqual(native_install.stage_client(), (self.tool, DIGEST))
        self.assertEqual(self.tool.stat().st_ino, info.st_ino)
        self.assertEqual(list(self.tools.iterdir()), [self.tool])

    def test_changed_staged_bytes_are_refused_and_never_repaired(self):
        native_install.stage_client()
        for raw in (CLIENT + b"#", CLIENT.replace(b"0", b"1"), CLIENT[:-1]):
            self.tool.write_bytes(raw)
            for call in (native_install.verify_client, native_install.stage_client):
                with self.subTest(raw=raw, call=call.__name__):
                    self.refuse("native_client_bytes_mismatch", call)
            self.assertEqual(self.tool.read_bytes(), raw)

    def test_a_link_or_another_file_type_is_refused(self):
        native_install.stage_client()
        other = self.root / "other"
        os.link(self.tool, other)
        self.refuse("native_client_not_staged", native_install.verify_client)
        self.tool.unlink()
        self.tool.symlink_to(other)
        for call in (native_install.verify_client, native_install.stage_client):
            self.refuse("native_client_not_staged", call)
        self.tool.unlink()
        self.refuse("native_client_not_staged", native_install.verify_client)
        os.mkfifo(self.tool)
        self.refuse("native_client_not_staged", native_install.verify_client)

    def test_other_permissions_or_another_owner_are_refused(self):
        native_install.stage_client()
        for mode in (0o666, 0o664, 0o755, 0o600):
            self.tool.chmod(mode)
            with self.subTest(mode=oct(mode)):
                self.refuse("native_client_custody_invalid", native_install.verify_client)
        self.tool.chmod(0o644)
        real = native_install._read

        def foreign(path, code):
            raw, info = real(path, code)
            return raw, os.stat_result((*info[:4], info.st_uid + 1, *info[5:]))
        with patch.object(native_install, "_read", foreign):
            self.refuse("native_client_custody_invalid", native_install.verify_client)

    def test_a_directory_that_others_can_change_is_refused(self):
        native_install.stage_client()
        self.tools.chmod(0o777)
        for call in (native_install.verify_client, native_install.stage_client):
            self.refuse("native_client_directory_untrusted", call)
        self.tools.chmod(0o755)
        link = self.root / "link"
        link.symlink_to(self.tools)
        with patch.object(native_install, "TOOLS", link):
            self.refuse("native_client_directory_untrusted", native_install.verify_client)

    def test_an_absent_or_linked_release_client_stages_nothing(self):
        self.source.rename(self.root / "moved.py")
        self.refuse("native_client_source_unavailable", native_install.stage_client)
        self.source.symlink_to(self.root / "moved.py")
        self.refuse("native_client_source_unavailable", native_install.stage_client)
        self.assertEqual(list(self.tools.iterdir()), [])


class ProfileBindingTests(NativeInstallCase):
    def setUp(self):
        super().setUp()
        native_install.stage_client()

    def data(self):
        data = model_worker_profile_data(self.root, allowed_roles=["writer"])
        data["selection"]["provider"].update(
            adapter_id="getzilla-native", adapter_version="1.0.0", adapter_digest=DIGEST,
            native_version="1.0.0", native_digest=DIGEST, model_id=MODEL)
        data["model"].update(
            client_id="getzilla-native", client_version="1.0.0", model_id=MODEL, proxy_socket=PROXY,
            sandbox_ro_paths=[str(self.tool)],
            client_command=["/usr/bin/python3", "-IBS", str(self.tool), "{model_proxy_socket}", "{files}"],
            price_table={"schema_version": 1, **{name + "_usd_micros_per_million": 0 for name in (
                "input", "output", "reasoning", "cached_input", "cache_write")}})
        return data

    def verify(self, data):
        return native_install.verify_binding(write_profile(self.root, data))

    def refuse_change(self, code, section, **change):
        data = self.data()
        target = data["model"] if section == "model" else data["selection"]["provider"]
        target.update(change)
        with self.subTest(change=change):
            self.refuse(code, self.verify, data)

    def test_the_exact_profile_is_accepted_and_nothing_is_written(self):
        profile = write_profile(self.root, self.data())
        before = {path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            native_install.main(["verify", str(profile)])
        self.assertEqual(json.loads(output.getvalue()), {"client": str(self.tool), "sha256": DIGEST})
        self.assertEqual({path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}, before)

    def test_another_command_is_refused(self):
        python, flags, tool, proxy, files = self.data()["model"]["client_command"]
        copy = self.root / self.tool.name
        copy.write_bytes(CLIENT)
        for command in (
                [python, flags, str(copy), proxy, files],
                [python, "-B", tool, proxy, files],
                [python, flags, "-u", tool, proxy, files],
                [python, flags, tool, proxy, "--debug", files],
                [python, flags, tool, "--socket=" + proxy, files],
                ["/usr/bin/python3.13", flags, tool, proxy, files],
                ["/usr/bin/env", python, flags, tool, proxy, files],
                ["/bin/sh", "-c", f"{python} {flags} {tool} {proxy}", files],
                [python, flags, tool, proxy]):
            self.refuse_change("native_client_command_mismatch", "model", client_command=command)

    def test_the_profile_loader_refuses_a_missing_socket_and_misplaced_files(self):
        python, flags, tool, proxy, files = self.data()["model"]["client_command"]
        for command in ([python, flags, tool, files], [python, flags, tool, files, proxy]):
            data = self.data()
            data["model"]["client_command"] = command
            with self.subTest(command=command), self.assertRaisesRegex(
                    LauncherError, "^worker_model_profile_invalid$"):
                self.verify(data)

    def test_another_identity_or_digest_is_refused(self):
        for name, value in (("adapter_id", "getzilla-other"), ("adapter_version", "1.0.1"), ("native_version", "1.0.1")):
            self.refuse_change("native_client_identity_mismatch", "provider", **{name: value})
        for name, value in (("client_id", "getzilla-other"), ("client_version", "1.0.1")):
            self.refuse_change("native_client_identity_mismatch", "model", **{name: value})
        for name in ("adapter_digest", "native_digest"):
            self.refuse_change("native_client_digest_mismatch", "provider", **{name: "0" * 64})
        data = self.data()
        data["allowed_roles"] = ["reader", "writer"]
        self.refuse("native_client_identity_mismatch", self.verify, data)

    def test_another_mount_or_socket_is_refused(self):
        for paths in ([], [str(self.tools)], [str(self.tool), "/usr/local/libexec/other"]):
            self.refuse_change("native_client_mount_mismatch", "model", sandbox_ro_paths=paths)
        self.refuse_change("native_client_mount_mismatch", "model", proxy_socket=str(self.root / "other.sock"))

    def test_local_model_requires_its_separate_proxy_socket(self):
        data = self.data()
        model = "local/qwen2.5-coder-7b-q4-k-m"
        data["model"]["model_id"] = data["selection"]["provider"]["model_id"] = model
        self.refuse("native_client_mount_mismatch", self.verify, data)
        data["model"]["proxy_socket"] = "/run/getzilla-factory-local-model-proxy/model.sock"
        self.assertEqual(self.verify(data), (self.tool, DIGEST))

    def test_a_paid_or_different_model_is_refused(self):
        self.refuse_change("native_client_model_not_free", "model", model_id="vendor/other:free")
        data = self.data()
        data["model"]["model_id"] = data["selection"]["provider"]["model_id"] = "vendor/example"
        self.refuse("native_client_model_not_free", self.verify, data)
        for name in self.data()["model"]["price_table"]:
            if name != "schema_version":
                data = self.data()
                data["model"]["price_table"][name] = 1
                with self.subTest(price=name):
                    self.refuse("native_client_model_not_free", self.verify, data)

    def test_a_new_release_client_needs_a_new_stage_and_a_new_profile(self):
        self.source.write_bytes(CLIENT + b"# next\n")
        self.refuse("native_client_not_staged", self.verify, self.data())
        native_install.stage_client()
        self.refuse("native_client_digest_mismatch", self.verify, self.data())
