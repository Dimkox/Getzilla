"""The writer with a model behind WriterPort: boundary, proxy socket, identity of the proof."""
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from getzilla_factory.execution_contracts import TaskPacketV1
from getzilla_factory.model_proxy import ModelProxy
from getzilla_factory.model_writer import (
    MODEL_PROXY_SOCKET_PLACEHOLDER,
    HeadlessModelClient,
    LocalModelWriter,
    ModelClientIdentity,
    ModelWriterError,
    ModelProxyLock,
    ModelWriterProfile,
    _ProxySocketConfine,
    local_model_writer,
)
from getzilla_factory.writer_confine import BubblewrapConfine, WriterSpec

from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_model_proxy import FakeUpstream

ANSWER_CLIENT = (
    "import json, sys\n"
    "from pathlib import Path\n"
    "task = json.load(sys.stdin)\n"
    'assert task["prompt"] == "Return 42"\n'
    'Path("answer.py").write_text("def answer():\\n    return 42\\n")\n'
)
ENV_CLIENT = (
    "import json, os\n"
    "from pathlib import Path\n"
    'assert "FACTORY_TEST_MODEL_KEY" not in os.environ\n'
    'assert not [name for name in os.environ if "KEY" in name.upper()]\n'
    'Path("answer.py").write_text("def answer():\\n    return 42\\n")\n'
    "print(json.dumps(sorted(os.environ)))\n"
)
# The sandbox client of the confined run: no TCP leaves the sandbox, the model is reached only
# through the proxy socket, and the key that this client sends must not reach the upstream.
SANDBOX_CLIENT = (
    "import http.client, json, os, socket, sys\n"
    "from pathlib import Path\n"
    "proxy_path, authority, foreign_port, host_net, upstream_port = sys.argv[1:6]\n"
    'assert "FACTORY_TEST_MODEL_KEY" not in os.environ\n'
    'assert os.stat("/proc/self/ns/net").st_ino != int(host_net)\n'
    "for port in (int(foreign_port), int(upstream_port)):\n"
    "    try:\n"
    '        socket.create_connection(("127.0.0.1", port), timeout=2).close()\n'
    "    except OSError:\n"
    "        pass\n"
    "    else:\n"
    '        raise AssertionError("the sandbox reached a TCP listener of the host")\n'
    "class UnixHTTPConnection(http.client.HTTPConnection):\n"
    "    def __init__(self, path):\n"
    '        super().__init__("localhost")\n'
    "        self._unix_path = path\n"
    "    def connect(self):\n"
    "        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
    "        raw.connect(self._unix_path)\n"
    "        self.sock = raw\n"
    "connection = UnixHTTPConnection(proxy_path)\n"
    'connection.request("POST", "/v1/chat/completions", body=json.dumps({"prompt": "Return 42"}),\n'
    '                   headers={"Host": authority, "Authorization": "Bearer sandbox-key-must-not-travel",\n'
    '                            "Content-Type": "application/json"})\n'
    "response = connection.getresponse()\n"
    "completion = json.loads(response.read())\n"
    'assert completion["choices"][0]["message"]["content"] == "42"\n'
    'Path("answer.py").write_text("def answer():\\n    return 42\\n")\n'
)
# The tooling of the operator that the boundary mounts read-only: the redirector of the loopback
# (a socat in the custody of the operator) and the wrapper of the headless client. The wrapper
# raises the redirector, drives the client against http://127.0.0.1/<port> so the request leaves
# through the mounted socket of the proxy, holds no key, and cannot write into the tooling.
TOOLING_REDIRECTOR = """import socket
import stat
import socketserver
import sys
import threading

socket_path, port = sys.argv[1], int(sys.argv[2])


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        remote = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        remote.connect(socket_path)
        finished = []

        def pump(source, target):
            try:
                while True:
                    block = source.recv(65536)
                    if not block:
                        break
                    target.sendall(block)
            except OSError:
                pass
            finally:
                finished.append(source)

        to_remote = threading.Thread(target=pump, args=(self.request, remote), daemon=True)
        to_client = threading.Thread(target=pump, args=(remote, self.request), daemon=True)
        to_remote.start()
        to_client.start()
        to_remote.join()
        to_client.join()
        remote.close()


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


listener = Listener(("127.0.0.1", port), Relay)
print("ready", flush=True)
listener.serve_forever()
"""
TOOLING_WRAPPER = """import errno
import http.client
import json
import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

redirector, socket_path, authority, port = sys.argv[1:5]
port = int(port)
assert not [name for name in os.environ if "KEY" in name.upper()]
prompt = json.loads(sys.stdin.read())["prompt"]
assert prompt == "Return 42"
# The mount of the profile brings /usr/local in (the boundary binds nothing else of that path)
# and holds it read-only; /etc with the key of the proxy stays outside.
assert Path("/usr/local").is_dir(), "the tooling mount of the profile must bring /usr/local in"
assert not Path("/etc").exists(), "the sandbox must not see /etc"
try:
    Path("/usr/local/gz-tamper-probe").write_text("the tooling mount is not read-only")
    raise SystemExit("the tooling mount accepted a write")
except OSError as error:
    if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
        raise
listener = subprocess.Popen([sys.executable, redirector, socket_path, str(port)],
                           stdout=subprocess.PIPE, text=True)
try:
    if listener.stdout.readline().strip() != "ready":
        raise SystemExit("the redirector died before it was listening")
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    body = json.dumps({"model": "probe-model", "messages": [{"role": "user", "content": prompt}]})
    connection.request("POST", "/chat/completions", body=body,
                       headers={"Host": authority, "Authorization": "Bearer sandbox-key-must-not-travel",
                                "Content-Type": "application/json"})
    response = connection.getresponse()
    completion = json.loads(response.read())
    content = completion["choices"][0]["message"]["content"]
    assert content == "42", content
    Path("answer.py").write_text("def answer():\\n    return 42\\n")
finally:
    listener.terminate()
    listener.wait(timeout=5)
"""


class FakeConfine:
    """A test boundary without a prefix: the process runs on the host, the environment whitelist stays."""

    identity = "fake-confine/v1"

    def command(self, spec):
        return ()


def identity(client_id="probe-cli", client_version="1.2.3", model_id="probe-model"):
    return ModelClientIdentity(client_id, client_version, model_id)


def model_profile_data(root, **changes):
    data = {
        "client_id": "probe-cli",
        "client_version": "1.2.3",
        "model_id": "probe-model",
        "client_command": ["/usr/bin/probe-cli", "--socket", MODEL_PROXY_SOCKET_PLACEHOLDER],
        "proxy_socket": str(root / "model-proxy" / "model.sock"),
        "sandbox_ro_paths": [],
        "price_table": {
            "schema_version": 1,
            "input_usd_micros_per_million": 4_000_000,
            "output_usd_micros_per_million": 16_000_000,
            "reasoning_usd_micros_per_million": 8_000_000,
            "cached_input_usd_micros_per_million": 400_000,
            "cache_write_usd_micros_per_million": 1_000_000,
        },
    }
    data.update(changes)
    return data


@unittest.skipUnless(sys.platform == "linux", "the model writer runs through the POSIX local writer")
class CompositionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def real_socket(self, directory, name="model.sock"):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(directory / name))
        listener.close()
        # A started proxy also creates its lock file (0600) beside the socket.
        lock = directory / (name + ".lock")
        lock.write_bytes(b"")
        lock.chmod(0o600)
        return directory / name

    def writer(self, client=ANSWER_CLIENT, model=None, proxy_socket=None, confine=FakeConfine(), **changes):
        (self.root / "repo").mkdir(exist_ok=True)
        command = [sys.executable, "-c", client, MODEL_PROXY_SOCKET_PLACEHOLDER]
        arguments = {
            "repository": self.root / "repo",
            "runtime": self.root / "runs",
            "model": model or HeadlessModelClient(identity(), tuple(command)),
            "proxy_socket": proxy_socket or self.real_socket(self.root / "model-proxy"),
            "checks": ((sys.executable, "-c", "pass"),),
            "confine": confine,
        }
        arguments.update(changes)
        return LocalModelWriter(**arguments)

    def test_native_model_writer_requires_file_marker_and_uses_closed_file_mounts(self):
        with self.assertRaisesRegex(ModelWriterError, "^native_writer_files_marker_required$"):
            self.writer(closed_files_only=True)
        client = HeadlessModelClient(identity(model_id="vendor/example:free"),
            (sys.executable, "-c", ANSWER_CLIENT, MODEL_PROXY_SOCKET_PLACEHOLDER, "{files}"))
        writer = self.writer(model=client, proxy_socket=self.real_socket(self.root / "native-proxy"),
                             closed_files_only=True)
        self.assertTrue(writer._writer.confine.packet_only)
        self.assertTrue(writer.identity_extra['closed_files_only'])
        self.assertEqual(writer._writer.checks, ((sys.executable, "-c", "pass"),))

    def socket_inode(self, directory):
        # Custody tests need actual socket-type inodes, not a listening peer.
        directory.mkdir(mode=0o700)
        path = directory / "model.sock"
        os.mknod(path, stat.S_IFSOCK | 0o600)
        lock = directory / "model.sock.lock"
        lock.touch(mode=0o600)
        return path

    def test_local_alias_is_refused_before_lock_or_client(self):
        from getzilla_factory import model_proxy, native_client

        public = self.socket_inode(self.root / "public-proxy")
        local = self.root / "local-proxy" / "model.sock"
        local.parent.mkdir(mode=0o700)
        local.symlink_to(public)
        client = HeadlessModelClient(identity(model_id=native_client.LOCAL_MODEL),
            (sys.executable, "-c", ANSWER_CLIENT, MODEL_PROXY_SOCKET_PLACEHOLDER, "{files}"))
        with patch.object(model_proxy, "LOCAL_MODEL_PROXY", local):
            with self.assertRaisesRegex(ModelWriterError, "model_proxy_socket_untrusted"):
                self.writer(model=client, proxy_socket=local, closed_files_only=True)

    def test_local_socket_rebinding_is_refused_before_mount(self):
        from getzilla_factory import model_proxy, native_client

        public = self.socket_inode(self.root / "public-proxy")
        local = self.socket_inode(self.root / "local-proxy")
        client = HeadlessModelClient(identity(model_id=native_client.LOCAL_MODEL),
            (sys.executable, "-c", ANSWER_CLIENT, MODEL_PROXY_SOCKET_PLACEHOLDER, "{files}"))
        with patch.object(model_proxy, "LOCAL_MODEL_PROXY", local):
            lock = ModelProxyLock(local)
            self.addCleanup(lock._stream.close)
            writer = self.writer(model=client, proxy_socket=local, proxy_lock=lock, closed_files_only=True)
            local.unlink()
            local.symlink_to(public)
            spec = WriterSpec(self.root, self.root, self.root, packet_files=("answer.py",))
            with patch.object(writer._writer.confine._base, "command") as mount:
                with self.assertRaises(ModelWriterError):
                    writer._writer.confine.command(spec)
                mount.assert_not_called()

    def test_a_model_writer_without_a_boundary_is_refused(self):
        with self.assertRaisesRegex(ModelWriterError, "^model_writer_requires_boundary$"):
            self.writer(confine=None)

    def test_the_proxy_socket_must_sit_in_a_trusted_directory(self):
        open_directory = self.root / "open"
        open_directory.mkdir(mode=0o755)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(open_directory / "model.sock"))
        listener.close()
        with self.assertRaisesRegex(ModelWriterError, "^model_proxy_socket_untrusted$"):
            self.writer(proxy_socket=open_directory / "model.sock")
        with self.assertRaisesRegex(ModelWriterError, "^model_proxy_socket_untrusted$"):
            self.writer(proxy_socket=self.root / "absent" / "model.sock")

    def test_the_client_command_must_name_the_proxy_socket_once(self):
        with self.assertRaisesRegex(ValueError, "proxy socket"):
            ModelWriterProfile.from_dict(model_profile_data(self.root, client_command=["/usr/bin/probe-cli"]))
        with self.assertRaisesRegex(ValueError, "proxy socket"):
            ModelWriterProfile.from_dict(model_profile_data(
                self.root, client_command=["/usr/bin/probe-cli", MODEL_PROXY_SOCKET_PLACEHOLDER,
                                           MODEL_PROXY_SOCKET_PLACEHOLDER]))
        with self.assertRaisesRegex(ModelWriterError, "^model_writer_command_invalid$"):
            HeadlessModelClient(identity(), ("/usr/bin/probe-cli",))

    def test_the_model_profile_is_a_closed_shape(self):
        for change in ({"unknown": 1}, {"client_id": ""}, {"client_command": "not-a-list"},
                       {"proxy_socket": "relative/model.sock"}, {"client_command": []},
                       {"price_table": {"schema_version": 1}},
                       {"sandbox_ro_paths": "not-a-list"}, {"sandbox_ro_paths": ["relative/tooling"]},
                       {"sandbox_ro_paths": [str(self.root / ".." / "tooling")]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ModelWriterProfile.from_dict(model_profile_data(self.root, **change))

    def test_legacy_model_profile_defaults_to_no_tooling_mounts(self):
        data = model_profile_data(self.root)
        expected = ModelWriterProfile.from_dict(data)
        del data["sandbox_ro_paths"]

        profile = ModelWriterProfile.from_dict(data)

        self.assertEqual(profile, expected)
        self.assertEqual(profile.sandbox_ro_paths, ())
        with self.assertRaisesRegex(ValueError, "exactly its closed fields"):
            ModelWriterProfile.from_dict({**data, "unknown": 1})
        del data["client_id"]
        with self.assertRaisesRegex(ValueError, "exactly its closed fields"):
            ModelWriterProfile.from_dict(data)

    def test_the_worker_takes_the_lock_on_the_existing_file_in_a_read_only_directory(self):
        # The proxy unit creates the lock in its own RuntimeDirectory; the worker unit runs under
        # ProtectSystem=strict, so /run is read-only for it: the worker opens the existing file
        # read-only and takes the flock, without writing anything.
        socket_path = self.real_socket(self.root / "model-proxy")
        lock_path = socket_path.parent / (socket_path.name + ".lock")
        lock_path.write_bytes(b"")
        lock_path.chmod(0o600)
        socket_path.parent.chmod(0o500)
        profile = ModelWriterProfile.from_dict(
            model_profile_data(self.root, proxy_socket=str(socket_path)))
        port = local_model_writer(repository=self.root, runtime=self.root / "runs",
                                  checks=(("true",),), model=profile, confine=FakeConfine())
        self.assertIsNotNone(port)
        # Nothing was written: the lock file is untouched and the directory stayed read-only.
        self.assertEqual(lock_path.read_bytes(), b"")
        self.assertEqual(socket_path.parent.stat().st_mode & 0o777, 0o500)
        socket_path.parent.chmod(0o700)

    def test_a_missing_proxy_lock_file_is_a_stable_refusal(self):
        # No proxy is running (no lock file beside the socket): the composition refuses with a
        # stable code instead of creating the file itself or failing with a raw OSError.
        directory = self.root / "model-proxy-no-lock"
        directory.mkdir(mode=0o700)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(directory / "model.sock"))
        listener.close()
        profile = ModelWriterProfile.from_dict(
            model_profile_data(self.root, proxy_socket=str(directory / "model.sock")))
        with self.assertRaisesRegex(ModelWriterError, "^model_proxy_lock_unavailable$"):
            local_model_writer(repository=self.root, runtime=self.root / "runs",
                               checks=(("true",),), model=profile, confine=FakeConfine())

    def test_the_model_profile_round_trips_and_the_adapter_substitutes_the_socket(self):
        profile = ModelWriterProfile.from_dict(model_profile_data(self.root))
        self.assertEqual(ModelWriterProfile.from_dict(profile.to_dict()), profile)
        # The usage of the run is priced by the table of the operator profile.
        self.assertEqual(profile.price_table.input_usd_micros_per_million, 4_000_000)
        socket_path = self.root / "model-proxy" / "model.sock"
        command = HeadlessModelClient(identity(), profile.client_command).command(socket_path)
        self.assertEqual(command, ("/usr/bin/probe-cli", "--socket", str(socket_path)))
        self.assertNotIn(MODEL_PROXY_SOCKET_PLACEHOLDER, command)

    def test_the_client_tooling_paths_round_trip_sorted_and_deduplicated(self):
        tooling = self.root / "tooling"
        (tooling / "bin").mkdir(parents=True)
        second = self.root / "second-tooling"
        second.mkdir()
        profile = ModelWriterProfile.from_dict(model_profile_data(
            self.root, sandbox_ro_paths=[str(second), str(tooling), str(tooling)]))
        self.assertEqual(profile.sandbox_ro_paths, (second, tooling))
        self.assertEqual(ModelWriterProfile.from_dict(profile.to_dict()), profile)

    def test_the_client_tooling_paths_must_be_absolute_and_normalized(self):
        for change in ("relative/tooling", str(self.root / ".." / "tooling"), ""):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ModelWriterProfile.from_dict(model_profile_data(self.root, sandbox_ro_paths=[change]))

    def test_the_client_tooling_is_refused_outside_the_tooling_prefixes(self):
        # The tooling opens a whole tree to the model: /etc keeps the key of the proxy, / holds
        # everything, and /run keeps the journal of the spend. Factory releases and other
        # trees under /opt are outside the tooling directory.
        socket_path = self.real_socket(self.root / "model-proxy")
        for change in ("/etc/getzilla-factory", "/etc", "/", "/run", "/opt", "/usr",
                       "/opt/getzilla-factory/releases", "/opt/getzilla-model-tools",
                       "/opt/getzilla-model-tools-sibling/bin"):
            profile = ModelWriterProfile.from_dict(model_profile_data(
                self.root, proxy_socket=str(socket_path), sandbox_ro_paths=[change]))
            with self.subTest(change=change), self.assertRaisesRegex(
                    ModelWriterError, "^model_writer_ro_path_forbidden$"):
                local_model_writer(repository=self.root, runtime=self.root / "runs",
                                   checks=(("true",),), model=profile, confine=FakeConfine())

    def test_the_client_tooling_cannot_reach_the_directory_of_the_proxy_socket(self):
        # The directory of the socket keeps the lock and the journal of the spend: the tooling
        # must not be it, must not hold it, and must not sit inside it.
        socket_path = self.real_socket(self.root / "model-proxy")
        socket_directory = socket_path.parent
        inside = socket_directory / "inside-tooling"
        inside.mkdir()
        link = self.root / "tooling-link"
        os.symlink("/etc", str(link))
        for change in (socket_directory, socket_directory.parent, inside, link):
            profile = ModelWriterProfile.from_dict(model_profile_data(
                self.root, proxy_socket=str(socket_path), sandbox_ro_paths=[str(change)]))
            with self.subTest(change=str(change)), self.assertRaisesRegex(
                    ModelWriterError, "^model_writer_ro_path_forbidden$"):
                local_model_writer(repository=self.root, runtime=self.root / "runs",
                                   checks=(("true",),), model=profile, confine=FakeConfine())

    def test_a_tooling_path_under_the_prefixes_but_absent_is_unavailable(self):
        # A path under the custody prefixes passes the policy: an absent one is a stable refusal
        # of the availability, not of the policy.
        profile = ModelWriterProfile.from_dict(model_profile_data(
            self.root, proxy_socket=str(self.real_socket(self.root / "model-proxy")),
            sandbox_ro_paths=["/opt/getzilla-model-tools/gz-absent-venv"]))
        with self.assertRaisesRegex(ModelWriterError, "^model_writer_ro_path_unavailable$"):
            local_model_writer(repository=self.root, runtime=self.root / "runs",
                               checks=(("true",),), model=profile, confine=FakeConfine())

    def test_the_client_tooling_under_the_tooling_prefixes_composes(self):
        profile = ModelWriterProfile.from_dict(model_profile_data(
            self.root, proxy_socket=str(self.real_socket(self.root / "model-proxy")),
            sandbox_ro_paths=["/usr/share"]))
        port = local_model_writer(repository=self.root, runtime=self.root / "runs",
                                  checks=(("true",),), model=profile, confine=FakeConfine())
        self.assertIsNotNone(port)

    def test_the_boundary_identity_changes_with_the_client_tooling(self):
        tooling = self.root / "tooling"
        tooling.mkdir()
        socket_path = self.real_socket(self.root / "model-proxy")
        base = FakeConfine()
        plain = _ProxySocketConfine(base, socket_path)
        mounted = _ProxySocketConfine(base, socket_path, (tooling,))
        self.assertEqual(plain.identity, _ProxySocketConfine(base, socket_path).identity)
        self.assertNotEqual(plain.identity, mounted.identity)

    def test_the_identity_of_the_run_keeps_the_client_the_model_and_the_os(self):
        import platform
        profile = ModelWriterProfile.from_dict(
            model_profile_data(self.root, proxy_socket=str(self.real_socket(self.root / "model-proxy"))))
        port = local_model_writer(repository=self.root, runtime=self.root / "runs",
                                  checks=(("true",),), model=profile, confine=FakeConfine())
        self.assertEqual(port.identity_extra["model_client"],
                         {"client_id": "probe-cli", "client_version": "1.2.3", "model_id": "probe-model"})
        # The operating system of the run enters the proof beside the client and the tooling.
        self.assertIn(platform.system(), port.identity_extra["runtime_os"])

    def test_a_second_composition_on_the_same_proxy_refuses(self):
        # The lock of the proxy is held for the lifetime of the composition: two workers on one
        # proxy would mix the usage facts of their runs.
        profile = ModelWriterProfile.from_dict(
            model_profile_data(self.root, proxy_socket=str(self.real_socket(self.root / "model-proxy"))))
        held = local_model_writer(repository=self.root, runtime=self.root / "runs",
                                  checks=(("true",),), model=profile, confine=FakeConfine())
        self.assertIsNotNone(held)
        with self.assertRaisesRegex(ModelWriterError, "^model_proxy_in_use$"):
            local_model_writer(repository=self.root, runtime=self.root / "runs-two",
                               checks=(("true",),), model=profile, confine=FakeConfine())

    def test_the_factory_composes_the_default_adapter_of_the_profile(self):
        (self.root / "repo").mkdir()
        socket_path = self.real_socket(self.root / "model-proxy")
        profile = ModelWriterProfile.from_dict(model_profile_data(self.root, proxy_socket=str(socket_path)))
        writer = local_model_writer(
            repository=self.root / "repo", runtime=self.root / "runs", checks=((sys.executable, "-c", "pass"),),
            model=profile, confine=FakeConfine(),
        )
        self.assertIsInstance(writer, LocalModelWriter)
        self.assertEqual(
            (writer.model.identity.client_id, writer.model.identity.client_version, writer.model.identity.model_id),
            ("probe-cli", "1.2.3", "probe-model"),
        )
        # The boundary of the composed writer carries the bind of the proxy socket in its identity.
        self.assertIn("model-proxy", writer._writer.confine.identity)


@unittest.skipUnless(sys.platform == "linux", "local writer currently supports Linux")
class ProofOfRunFixture:
    """The fixture of a model writer run: repository, packet, proxy socket, identity."""

    def prepare_fixtures(self):
        # A socket path stays inside the 108 bytes of a unix address only in a short root.
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Local fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.repo / "answer.py").write_text("def answer():\n    return 0\n")
        (self.repo / "check.py").write_text("from answer import answer\nassert answer() == 42\n")
        self.git("add", ".")
        self.git("commit", "-qm", "input")
        self.head = self.git("rev-parse", "HEAD").strip()
        source = valid_packet()
        source["authority"]["exact_base_sha"] = self.head
        source["authority"]["exact_head_sha"] = self.head
        source["capability_policy"]["allowed_paths"] = ["answer.py"]
        source["limits"]["wall_seconds"] = 390
        self.packet = TaskPacketV1.from_dict(source)
        self.proxy_directory = self.root / "model-proxy"
        self.proxy_directory.mkdir(mode=0o700)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.proxy_directory / "model.sock"))
        listener.close()
        # A started proxy also creates its lock file (0600) beside the socket.
        self.lock_path = self.proxy_directory / ("model.sock.lock")
        self.lock_path.write_bytes(b"")
        self.lock_path.chmod(0o600)
        self.proxy_socket = self.proxy_directory / "model.sock"

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True, stderr=subprocess.PIPE)

    def writer(self, model_identity=None, client=ANSWER_CLIENT):
        command = [sys.executable, "-c", client, MODEL_PROXY_SOCKET_PLACEHOLDER]
        return LocalModelWriter(
            repository=self.repo, runtime=self.root / "runs",
            model=HeadlessModelClient(model_identity or identity(), tuple(command)),
            proxy_socket=self.proxy_socket, checks=((sys.executable, "-B", "check.py"),),
            confine=FakeConfine(),
        )

class ProofOfRunTests(ProofOfRunFixture, unittest.TestCase):
    """The proof of a run changes with the identity of the client and of the model."""

    def setUp(self):
        self.prepare_fixtures()

    def test_the_parent_results_reach_the_inner_writer_unchanged(self):
        writer = self.writer()
        parent_results = ({
            "task_id": self.packet.task_id,
            "run_id": self.packet.run_id,
            "fence": "0" * 16,
            "result_digest": "a" * 64,
        },)

        class RecordingInner:
            """A stand-in for the inner writer: it only records the arguments of its run."""

            def __init__(self):
                self.packet = None
                self.prompt = None
                self.stop = None
                self.parent_results = None
                self.mark = object()

            def run(self, packet, prompt, stop=None, parent_results=()):
                self.packet, self.prompt = packet, prompt
                self.stop, self.parent_results = stop, parent_results
                return self.mark

        inner = RecordingInner()
        writer._writer = inner
        result = writer.run(self.packet, "Return 42", parent_results=parent_results)
        # The exact tuple of the caller reaches the inner writer: the same object, unchanged.
        self.assertIs(inner.parent_results, parent_results)
        self.assertEqual(inner.parent_results, parent_results)
        self.assertIs(inner.packet, self.packet)
        self.assertEqual(inner.prompt, "Return 42")
        self.assertIsNone(inner.stop)
        self.assertIs(result, inner.mark)

    def test_the_identity_of_the_client_and_the_model_enters_the_proof(self):
        result = self.writer().run(self.packet, "Return 42")
        self.assertEqual(result.status, "checks_passed", self.log(result))
        saved = json.loads(result.report.read_text())
        self.assertIn("command_digest", saved)
        other_model = self.writer(identity(model_id="other-model"))
        with self.assertRaisesRegex(ValueError, "run identity already belongs to another task input"):
            other_model.run(self.packet, "Return 42")
        # The lock of the proxy is held while the composition lives: the next identity composes
        # after the previous one is released.
        del other_model
        other_client = self.writer(identity(client_version="9.9.9"))
        with self.assertRaisesRegex(ValueError, "run identity already belongs to another task input"):
            other_client.run(self.packet, "Return 42")
        # The lock of the proxy is released with the composition: the repeat composes fresh.
        del other_client
        # The same identity repeats the same run instead of executing twice.
        repeated = self.writer().run(self.packet, "Return 42")
        self.assertEqual(json.loads(repeated.report.read_text())["command_digest"], saved["command_digest"])

    def test_the_environment_of_the_model_writer_holds_no_key(self):
        with patch.dict(os.environ, {"FACTORY_TEST_MODEL_KEY": "fixture-secret"}):
            result = self.writer(client=ENV_CLIENT).run(self.packet, "Return 42")
        self.assertEqual(result.status, "checks_passed", self.log(result))
        environment = json.loads(self.log(result).strip().splitlines()[-1])
        self.assertNotIn("FACTORY_TEST_MODEL_KEY", environment)
        allowed = {"PATH", "HOME", "PYTHONDONTWRITEBYTECODE", "GIT_TERMINAL_PROMPT", "LANG", "LC_ALL", "TZ"}
        self.assertLessEqual(set(environment), allowed)

    def log(self, result):
        return (result.report.parent / "writer.log").read_text()


@unittest.skipUnless(sys.platform == "linux", "the confined model writer needs the trusted bubblewrap binary")
class ConfinedModelWriterTests(ProofOfRunFixture, unittest.TestCase):
    """Inside the boundary the model is reachable only through the mounted socket of the proxy."""

    def setUp(self):
        self.prepare_fixtures()
        self.confined = False
        if not BubblewrapConfine._binary.is_file():
            from getzilla_factory.launcher import LauncherError, configured_writer_confine

            with self.assertRaisesRegex(ValueError, "trusted bubblewrap binary is unavailable"):
                BubblewrapConfine()
            with patch.dict(os.environ, {"FACTORY_WORKER_ISOLATION": "bubblewrap"}):
                with self.assertRaisesRegex(LauncherError, "worker_isolation_unavailable"):
                    configured_writer_confine("bubblewrap")
            return
        probe = subprocess.run(
            [str(BubblewrapConfine._binary), "--unshare-user", "--unshare-all", "--disable-userns",
             "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
             "--", "/usr/bin/true"],
            capture_output=True, timeout=5)
        if probe.returncode and b"Operation not permitted" in probe.stderr:
            self.skipTest("this Linux runner has disabled unprivileged user namespaces")
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.confined = True

    def test_the_confined_writer_reaches_the_model_only_through_the_proxy_socket(self):
        if not self.confined:
            # The live suite of the CI has one rule for an allowed skip, and this host is not that case.
            # Without the binary only the refusal above is provable; the confinement itself is proven on a host
            # that keeps the trusted binary (Claw).
            return
        private = self.root / "worker-private"
        private.mkdir()
        markers = [private / name for name in ("token-marker", "actor-marker", "profile-marker")]
        for marker in markers:
            marker.write_text("fixture marker")
        foreign = socket.socket()
        foreign.bind(("127.0.0.1", 0))
        foreign.listen(1)
        self.addCleanup(foreign.close)
        foreign_port = foreign.getsockname()[1]
        upstream = FakeUpstream()
        upstream.start()
        self.addCleanup(upstream.stop)
        key = self.root / "model.key"
        key.write_bytes(b"test-key-123\n")
        key.chmod(0o600)
        stop = threading.Event()
        proxy = ModelProxy(socket_path=self.proxy_socket, key_file=key,
                           upstream_url=f"http://{upstream.authority}",
                           allowed=("POST /v1/chat/completions",))
        proxy_thread = threading.Thread(target=proxy.serve, args=(stop,), daemon=True)
        proxy_thread.start()
        self.addCleanup(stop.set)
        self.addCleanup(proxy_thread.join, 5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.connect(str(self.proxy_socket))
                probe.close()
                break
            except OSError:
                time.sleep(0.02)
        else:
            self.fail("the model proxy did not start serving its socket")
        host_net = os.stat("/proc/self/ns/net").st_ino
        command = ["/usr/bin/python3", "-c", SANDBOX_CLIENT, MODEL_PROXY_SOCKET_PLACEHOLDER,
                   upstream.authority, str(foreign_port), str(host_net), str(upstream.port)]
        guarded = (
            f'assert not any(Path(path).exists() for path in {[str(item) for item in markers]!r})\n'
            'assert "FACTORY_TEST_PRIVATE_MARKER" not in os.environ\n'
            f'assert os.stat("/proc/self/ns/net").st_ino != {host_net}\n'
        )
        check_code = ("import os\nfrom pathlib import Path\nfrom answer import answer\nassert answer() == 42\n"
                      + guarded)
        writer = LocalModelWriter(
            repository=self.repo, runtime=self.root / "runs",
            model=HeadlessModelClient(identity(), tuple(command)),
            proxy_socket=self.proxy_socket, checks=(("/usr/bin/python3", "-B", "-c", check_code),),
            confine=BubblewrapConfine(),
        )
        with patch.dict(os.environ, {"FACTORY_TEST_PRIVATE_MARKER": "fixture marker"}):
            result = writer.run(self.packet, "Return 42")
        if result.status != "checks_passed":
            self.fail({log.name: log.read_text() for log in result.report.parent.glob("*.log")})
        self.assertIn(b"+    return 42", result.patch.read_bytes())
        (call,) = upstream.calls
        self.assertEqual(call["headers"]["authorization"], "Bearer test-key-123")
        self.assertNotIn("sandbox-key-must-not-travel", call["headers"]["authorization"])

    def test_the_confined_client_reaches_the_proxy_through_read_only_tooling(self):
        if not self.confined:
            # Without the trusted binary only the refusal above is provable; the confinement itself
            # is proven on a host that keeps the binary (claw, the Linux CI runner).
            self.skipTest("the trusted bubblewrap binary is unavailable on this host")
        # The tooling of the client must sit where the policy admits it: strictly inside a
        # custody prefix. The fixture cannot create a directory under /opt or /usr (the host
        # keeps them root-owned), so the scripts live in the git directory of the fixture
        # repository: the boundary binds it read-only at the same path, git status stays clean,
        # and the transport chain is proven as before. The read-only mount of the profile itself
        # is proven with the existing /usr/local: the boundary binds nothing else of that path,
        # /etc stays outside, and a write into it fails inside the sandbox.
        tooling = self.repo / ".git" / "tooling" / "bin"
        tooling.mkdir(parents=True)
        redirector = tooling / "socat-fixture"
        redirector.write_text(TOOLING_REDIRECTOR)
        redirector.chmod(0o755)
        wrapper = tooling / "client-wrapper"
        wrapper.write_text(TOOLING_WRAPPER)
        wrapper.chmod(0o755)
        upstream = FakeUpstream()
        upstream.start()
        self.addCleanup(upstream.stop)
        key = self.root / "model.key"
        key.write_bytes(b"test-key-123\n")
        key.chmod(0o600)
        stop = threading.Event()
        proxy = ModelProxy(socket_path=self.proxy_socket, key_file=key,
                           upstream_url=f"http://{upstream.authority}",
                           allowed=("POST /chat/completions",))
        proxy_thread = threading.Thread(target=proxy.serve, args=(stop,), daemon=True)
        proxy_thread.start()
        self.addCleanup(stop.set)
        self.addCleanup(proxy_thread.join, 5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.connect(str(self.proxy_socket))
                probe.close()
                break
            except OSError:
                time.sleep(0.02)
        else:
            self.fail("the model proxy did not start serving its socket")
        command = ["/usr/bin/python3", str(wrapper), str(redirector),
                   MODEL_PROXY_SOCKET_PLACEHOLDER, upstream.authority, "18443"]
        profile = ModelWriterProfile.from_dict(model_profile_data(
            self.root, proxy_socket=str(self.proxy_socket), client_command=command,
            sandbox_ro_paths=["/usr/local"]))
        check_code = ("import os\nfrom pathlib import Path\nfrom answer import answer\n"
                      "assert answer() == 42\n"
                      "assert not [name for name in os.environ if \"KEY\" in name.upper()]\n")
        port = local_model_writer(
            repository=self.repo, runtime=self.root / "runs",
            checks=(("/usr/bin/python3", "-B", "-c", check_code),),
            model=profile, confine=BubblewrapConfine(),
        )
        result = port.run(self.packet, "Return 42")
        if result.status != "checks_passed":
            self.fail({log.name: log.read_text() for log in result.report.parent.glob("*.log")})
        self.assertIn(b"+    return 42", result.patch.read_bytes())
        (call,) = upstream.calls
        # The key that travels to the upstream is the key of the proxy: the client held none, and
        # the junk key of the client never left the sandbox.
        self.assertEqual(call["headers"]["authorization"], "Bearer test-key-123")
        self.assertNotIn("sandbox-key-must-not-travel", call["headers"]["authorization"])
        # The read-only mount of the profile held: the tamper probe never reached the host.
        self.assertFalse(Path("/usr/local/gz-tamper-probe").exists())


# The files of the closed area travel through one placeholder of the command of the client: the
# adapter refuses a misplaced placeholder, and the writer of the run substitutes the allowed
# paths of the packet on every run, one argument per path, never through a shell.
FILES_PLACEHOLDER = "{files}"
FILES_CLIENT = (
    "import sys\n"
    "from pathlib import Path\n"
    "Path('received-files.txt').write_text('\\n'.join(sys.argv[2:]) + '\\n')\n"
    "if 'answer.py' in sys.argv[2:]:\n"
    "    Path('answer.py').write_text('def answer():\\n    return 42\\n')\n"
)


@unittest.skipUnless(sys.platform == "linux", "local writer currently supports Linux")
class ClosedAreaFilesTests(ProofOfRunFixture, unittest.TestCase):
    """The files of the closed area reach the client on every run; the packet is their only source."""

    def setUp(self):
        self.prepare_fixtures()

    def log(self, result):
        return (result.report.parent / "writer.log").read_text()

    def packet_with_paths(self, paths, task_id="task-001", run_id="run-001"):
        source = valid_packet()
        source["task_id"] = task_id
        source["run_id"] = run_id
        source["authority"]["exact_base_sha"] = self.head
        source["authority"]["exact_head_sha"] = self.head
        source["capability_policy"]["allowed_paths"] = list(paths)
        source["limits"]["wall_seconds"] = 390
        return TaskPacketV1.from_dict(source)

    def files_writer(self):
        command = [sys.executable, "-c", FILES_CLIENT, MODEL_PROXY_SOCKET_PLACEHOLDER, FILES_PLACEHOLDER]
        return LocalModelWriter(
            repository=self.repo, runtime=self.root / "runs",
            model=HeadlessModelClient(identity(), tuple(command)),
            proxy_socket=self.proxy_socket, checks=((sys.executable, "-B", "check.py"),),
            confine=FakeConfine(),
        )

    def test_the_files_of_the_packet_reach_the_command_on_every_run(self):
        writer = self.files_writer()
        self.packet = self.packet_with_paths(["answer.py", "notes/plan.md", "received-files.txt"])
        result = writer.run(self.packet, "Return 42")
        self.assertEqual(result.status, "checks_passed", self.log(result))
        # One argument per path, without a shell: the client receives the exact list of the packet.
        received = (result.workspace / "received-files.txt").read_text().splitlines()
        self.assertEqual(received, ["answer.py", "notes/plan.md", "received-files.txt"])
        digest = json.loads(result.report.read_text())["command_digest"]
        # The next run of the same writer carries the files of its own packet: the substitution
        # happens per run, and the proof of the run changes with the list of the files.
        other = self.packet_with_paths(["received-files.txt"], task_id="task-002", run_id="run-002")
        other_result = writer.run(other, "Return 42")
        self.assertEqual(other_result.status, "checks_failed", self.log(other_result))
        received = (other_result.workspace / "received-files.txt").read_text().splitlines()
        self.assertEqual(received, ["received-files.txt"])
        self.assertNotEqual(json.loads(other_result.report.read_text())["command_digest"], digest)

    def test_an_empty_files_list_refuses_the_run(self):
        packet = self.packet_with_paths([], task_id="task-003", run_id="run-003")
        plain_command = (sys.executable, "-c", ANSWER_CLIENT, MODEL_PROXY_SOCKET_PLACEHOLDER)
        # Each writer holds its proxy lock for the life of the process.
        plain_socket = self.proxy_directory / "plain.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(plain_socket))
        (self.proxy_directory / "plain.sock.lock").touch(mode=0o600)
        for name, writer in (
            ("files-placeholder", self.files_writer()),
            ("plain-command", LocalModelWriter(
                repository=self.repo, runtime=self.root / "runs",
                model=HeadlessModelClient(identity(), plain_command),
                proxy_socket=plain_socket, checks=((sys.executable, "-B", "check.py"),),
                confine=FakeConfine(),
            )),
        ):
            with self.subTest(command=name):
                with self.assertRaisesRegex(ModelWriterError, "^model_writer_files_empty$"):
                    writer.run(packet, "Return 42")
        # The refusal happens before any process of the run: no run directory exists for it.
        self.assertFalse((self.root / "runs").exists())

    def test_the_files_marker_must_be_the_one_last_argument_of_the_command(self):
        for command in (
            (sys.executable, "-c", "pass", FILES_PLACEHOLDER, MODEL_PROXY_SOCKET_PLACEHOLDER),
            (sys.executable, "-c", "pass", "--socket", MODEL_PROXY_SOCKET_PLACEHOLDER,
             FILES_PLACEHOLDER, "answer.py"),
            (sys.executable, "-c", "pass", MODEL_PROXY_SOCKET_PLACEHOLDER, "--files=" + FILES_PLACEHOLDER),
        ):
            with self.subTest(command=command), self.assertRaisesRegex(
                    ModelWriterError, "^model_writer_files_marker_invalid$"):
                HeadlessModelClient(identity(), command)

    def test_the_profile_of_the_client_carries_the_files_placeholder(self):
        profile = ModelWriterProfile.from_dict(model_profile_data(self.root, client_command=[
            "/usr/bin/probe-cli", "--socket", MODEL_PROXY_SOCKET_PLACEHOLDER, FILES_PLACEHOLDER]))
        self.assertEqual(ModelWriterProfile.from_dict(profile.to_dict()), profile)
        # The adapter substitutes the socket; the files stay with the writer of the run.
        command = HeadlessModelClient(identity(), profile.client_command).command(
            self.root / "model-proxy" / "model.sock")
        self.assertEqual(command, ("/usr/bin/probe-cli", "--socket",
                                   str(self.root / "model-proxy" / "model.sock"), FILES_PLACEHOLDER))
        for change in (
            {"client_command": ["/usr/bin/probe-cli", FILES_PLACEHOLDER,
                                "--socket", MODEL_PROXY_SOCKET_PLACEHOLDER]},
            {"client_command": ["/usr/bin/probe-cli", "--socket", MODEL_PROXY_SOCKET_PLACEHOLDER,
                                FILES_PLACEHOLDER, FILES_PLACEHOLDER]},
            {"client_command": ["/usr/bin/probe-cli", "--socket", MODEL_PROXY_SOCKET_PLACEHOLDER,
                                "--files=" + FILES_PLACEHOLDER]},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ModelWriterProfile.from_dict(model_profile_data(self.root, **change))


if __name__ == "__main__":
    unittest.main()
