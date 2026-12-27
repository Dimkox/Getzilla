"""The native writer client: full contents of the listed files only, from the one bound :free model."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from factory.tests.test_model_proxy import FakeUpstream
from getzilla_factory import native_client, packet_client
from getzilla_factory.model_proxy import ModelProxy
from getzilla_factory.model_writer import _ProxySocketConfine
from getzilla_factory.writer_confine import BubblewrapConfine, WriterSpec

MODEL = "vendor/example:free"
KEY = "key-of-the-local-upstream"
BEFORE, AFTER = "value = 1\n", "value = 2\n# a longer second line\n"


class NativeClientCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="gz-nc-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.repo, self.tree, self.home = (self.root / name for name in ("repo", "tree", "home"))
        for path in (self.repo / ".git", self.tree / "src", self.home, self.root / "proxy"):
            path.mkdir(parents=True, mode=0o700)
        (self.tree / ".git").touch()
        self.names = ["src/answer.py", "src/other.py"]
        self.answer, self.other = (self.tree / name for name in self.names)
        self.answer.write_text(BEFORE, encoding="utf-8")
        self.other.write_text("other = 1\n", encoding="utf-8")
        self.private = self.tree / "private.py"
        self.private.write_text("private text", encoding="utf-8")
        self.task = {"prompt": "Increase the value", "parent_results": [{"value": "parent text"}], "packet": {
            "role": "writer", "capability_policy": {"allowed_paths": list(self.names)},
            "provider": {"model_id": MODEL, "adapter_id": native_client.CLIENT},
            "limits": {"max_output_bytes": 4096}}}

    def reply(self, files=None, **changes):
        content = json.dumps({"files": {self.names[0]: AFTER, self.names[1]: "other = 1\n"} if files is None else files})
        value = {"model": MODEL, "usage": {"cost": 0},
                 "choices": [{"finish_reason": "stop", "message": {"content": content}}]}
        value.update(changes)
        return value

    def content(self, text):
        return self.reply(choices=[{"finish_reason": "stop", "message": {"content": text}}])

    def apply(self, reply=None, names=None):
        data = reply if isinstance(reply, bytes) else json.dumps(self.reply() if reply is None else reply).encode()
        with patch.object(native_client, "request", return_value=data) as call:
            native_client.apply(self.task, Path("/unused"), self.names if names is None else names, root=self.tree)
        return call

    def refuse(self, code, reply=None, names=None, *, called=True):
        with patch.object(native_client, "write_files") as write, \
                self.assertRaisesRegex(native_client.Refusal, f"^{code}$"):
            data = json.dumps(self.reply() if reply is None else reply).encode()
            with patch.object(native_client, "request", return_value=data) as request:
                try:
                    native_client.apply(self.task, Path("/unused"), self.names if names is None else names,
                                        root=self.tree)
                finally:
                    self.assertEqual(request.called, called)
        write.assert_not_called()


class NativeClientTests(NativeClientCase):
    def test_native_closed_refusals_are_recovered_from_hash_only(self):
        import hashlib
        from types import SimpleNamespace
        from getzilla_factory.local_writer import LocalWriter

        native_only = {
            "answer_incomplete", "answer_invalid", "answer_scope_mismatch",
            "answer_unchanged", "client_failed", "file_unavailable", "input_too_large",
            "model_not_free", "overlapping_edits", "path_forbidden", "response_not_free",
            "response_unavailable", "write_failed",
        }
        writer = object.__new__(LocalWriter)
        writer.confine = SimpleNamespace(packet_only=True)
        writer.native_regression = True
        shared = {"scope_mismatch", "proxy_unavailable", "response_timeout", "response_transport_failed",
                  "response_invalid", "edit_target_invalid", "non_unique_edit", "output_too_large",
                  "model_id_mismatch"}
        codes = native_only | shared | {f"response_http_{n}" for n in range(201, 600)}
        self.assertEqual(native_client.REFUSAL_CODES, codes)
        for code in codes:
            with self.subTest(code=code):
                record = {"status": "completed", "returncode": 1,
                          "log_sha256": hashlib.sha256((code + "\n").encode()).hexdigest()}
                self.assertEqual(writer._result_detail("writer_failed", record, None), code)
        record["log_sha256"] = hashlib.sha256(b"unknown private output\n").hexdigest()
        self.assertEqual(writer._result_detail("writer_failed", record, "untrusted"), "packet_process_failed")
        writer.native_regression = False
        record["log_sha256"] = hashlib.sha256(b"answer_invalid\n").hexdigest()
        self.assertEqual(writer._result_detail("writer_failed", record, None), "packet_process_failed")

    def test_native_cli_refuses_to_print_unrecognized_diagnostic(self):
        import io
        import sys
        with patch.object(sys, "stdin", io.StringIO(json.dumps(self.task))), \
                patch.object(sys, "argv", ["native", "/unused", *self.names]), \
                patch.object(native_client, "apply", side_effect=native_client.Refusal("private text")), \
                patch.object(sys, "stderr", io.StringIO()) as stderr:
            self.assertEqual(native_client.main(), 1)
        self.assertEqual(stderr.getvalue(), "client_failed\n")

    def test_socket_budget_tracks_serialized_bytes_at_each_bound(self):
        import stat
        from unittest.mock import Mock

        proxy = Mock(spec=Path)
        proxy.is_absolute.return_value = True
        proxy.lstat.return_value.st_mode = stat.S_IFSOCK
        sources = {"src/answer.py": "non-ASCII: \u0436".encode("utf-8")}
        with patch.object(native_client.socket, "socket") as sock:
            client = sock.return_value.__enter__.return_value
            client.makefile.return_value.__enter__.return_value.read.return_value = (
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
            )

            def wire_size(task):
                self.assertEqual(native_client.request(proxy, MODEL, task, sources), b"{}")
                return len(client.sendall.call_args.args[0].split(b"\r\n\r\n", 1)[1])

            overhead = wire_size("")
            self.assertEqual(client.settimeout.call_args.args[0], 330)
            for size, seconds in ((16384, 330), (16385, 450), (32768, 450), (32769, 570),
                                  (43 * 1024, 570), (65536, 570), (524288, 570)):
                with self.subTest(size=size):
                    self.assertEqual(wire_size("x" * (size - overhead)), size)
                    self.assertEqual(client.settimeout.call_args.args[0], seconds)

    def test_native_client_reports_all_closed_http_statuses_without_response_body(self):
        import stat
        from unittest.mock import Mock
        proxy = Mock(spec=Path)
        proxy.is_absolute.return_value = True
        proxy.lstat.return_value.st_mode = stat.S_IFSOCK
        statuses = (201, 202, 206, 300, 301, 302, 307, 308, 400, 401, 403, 404, 408,
                    410, 411, 412, 413, 414, 415, 429, 500, 502, 503, 504, 599)
        with patch.object(native_client.socket, "socket") as sock:
            client = sock.return_value.__enter__.return_value
            stream = client.makefile.return_value.__enter__.return_value
            for status in statuses:
                with self.subTest(status=status):
                    stream.read.return_value = (
                        f"HTTP/1.1 {status} private status\r\nContent-Length: 18\r\n\r\nprivate diagnostic".encode()
                    )
                    with self.assertRaisesRegex(native_client.Refusal, f"^response_http_{status}$"):
                        native_client.request(proxy, MODEL, "task", {"src/answer.py": b"v=1"})
            stream.read.return_value = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}"
            with self.assertRaisesRegex(native_client.Refusal, "^response_invalid$"):
                native_client.request(proxy, MODEL, "task", {"src/answer.py": b"v=1"})
            stream.read.side_effect = TimeoutError("private")
            with self.assertRaisesRegex(native_client.Refusal, "^response_timeout$"):
                native_client.request(proxy, MODEL, "task", {"src/answer.py": b"v=1"})

    def test_native_prompt_requests_only_exact_edits(self):
        import stat
        from unittest.mock import Mock
        proxy = Mock(spec=Path)
        proxy.is_absolute.return_value = True
        proxy.lstat.return_value.st_mode = stat.S_IFSOCK
        with patch.object(native_client.socket, "socket") as sock:
            client = sock.return_value.__enter__.return_value
            client.makefile.return_value.__enter__.return_value.read.return_value = (
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
            )
            native_client.request(proxy, MODEL, "task", {"src/answer.py": b"v=1"})
            body = json.loads(client.sendall.call_args.args[0].split(b"\r\n\r\n", 1)[1])
        self.assertIn("edits", body["messages"][0]["content"])
        self.assertIn("unchanged", body["messages"][0]["content"])
        self.assertNotIn("occurrence", body["messages"][0]["content"])
        self.assertEqual(body["response_format"]["type"], "json_schema")
        self.assertIn("start_line", body["messages"][0]["content"])
        self.assertEqual(json.loads(body["messages"][1]["content"])["files"], {"src/answer.py": "1|v=1"})
        self.assertNotIn("complete new text", body["messages"][0]["content"])

    def test_exact_edits_change_only_listed_changed_paths(self):
        unchanged = self.other.stat().st_mtime_ns
        self.apply(self.content(json.dumps({"edits": [
            {"path": self.names[0], "old": "value = 1", "new": "value = 2"}
        ]})))
        self.assertEqual(self.answer.read_text(), "value = 2\n")
        self.assertEqual(self.other.read_text(), "other = 1\n")
        self.assertEqual(self.other.stat().st_mtime_ns, unchanged)

    def test_multiple_nonoverlapping_edits_are_bound_to_original(self):
        self.answer.write_text("a = 1\nb = 2\n")
        self.apply(self.content(json.dumps({"edits": [
            {"path": self.names[0], "old": "b = 2", "new": "b = 3"},
            {"path": self.names[0], "old": "a = 1", "new": "a = 4"}
        ]})))
        self.assertEqual(self.answer.read_text(), "a = 4\nb = 3\n")
        self.answer.write_bytes("ж=1\r\nvalue=1\r\nvalue=1\r\nend".encode())
        self.apply(self.content(json.dumps({"edits": [
            {"path": self.names[0], "start_line": 3, "end_line": 3, "new": "value=2\r\n"},
            {"path": self.names[0], "start_line": 4, "end_line": 4, "new": "finish"},
        ]})))
        self.assertEqual(self.answer.read_bytes(), "ж=1\r\nvalue=1\r\nvalue=2\r\nfinish".encode())
        # A positional edit replaces a whole line; omission of its terminator
        # must not join an untouched or separately edited following line.
        for terminator in (b"\n", b"\r\n"):
            with self.subTest(terminator=terminator):
                self.answer.write_bytes(terminator.join((b"old=1", b"old=2", b"keep=3", b"end")))
                self.apply(self.content(json.dumps({"edits": [
                    {"path": self.names[0], "start_line": 1, "end_line": 1, "new": "new=1"},
                    {"path": self.names[0], "start_line": 2, "end_line": 2, "new": "new=2"},
                    {"path": self.names[0], "start_line": 3, "end_line": 3, "new": ""},
                    {"path": self.names[0], "start_line": 4, "end_line": 4, "new": "finish"},
                ]})))
                self.assertEqual(self.answer.read_bytes(), terminator.join((b"new=1", b"new=2", b"finish")))


    def test_explicit_occurrence_disambiguates_repeated_exact_original_text(self):
        self.answer.write_text("ж=1\nvalue=1\nvalue=1\nvalue=1\n", encoding="utf-8")
        self.apply(self.content(json.dumps({"edits": [
            {"path": self.names[0], "old": "value=1", "new": "value=2", "occurrence": 2},
            {"path": self.names[0], "old": "value=1", "new": "value=3", "occurrence": 3},
        ]})))
        self.assertEqual(self.answer.read_text(), "ж=1\nvalue=1\nvalue=2\nvalue=3\n")
        self.assertEqual(self.other.read_text(), "other = 1\n")

    def test_occurrence_validates_type_range_scope_and_overlap_before_any_write(self):
        self.answer.write_text("aaa\naaa\n")
        def edit(occurrence, **kw):
            return {"path": self.names[0], "old": "aa", "new": "bb",
                    "occurrence": occurrence, **kw}
        for val in (False, True, 0, -1, 1.0, "1", None, 10**10):
            with self.subTest(occurrence=val):
                self.refuse("edit_target_invalid", self.content(json.dumps({"edits": [edit(val)]})))
        self.refuse("non_unique_edit", self.content(json.dumps({"edits": [edit(5)]})))
        self.refuse("overlapping_edits", self.content(json.dumps({"edits": [edit(1), edit(2)]})))
        self.refuse("answer_invalid", self.content(json.dumps({"edits": [edit(1, extra="x")]})))
        denied = dict(edit(1), path="private.py")
        self.refuse("answer_scope_mismatch", self.content(json.dumps({"edits": [denied]})))
        self.assertEqual(self.answer.read_text(), "aaa\naaa\n")

    def test_occurrence_search_is_bounded_even_with_many_matches(self):
        self.answer.write_text("a" * 5000, encoding="utf-8")
        self.task["packet"]["limits"]["max_output_bytes"] = 8192
        self.refuse("edit_target_invalid", self.content(json.dumps({"edits": [
            {"path": self.names[0], "old": "a", "new": "b", "occurrence": 4097},
        ]})))
        self.assertEqual(self.answer.read_text(), "a" * 5000)

    def test_edit_validation_refuses_before_writing(self):
        def edit(old, new, path=None):
            return {"path": path or self.names[0], "old": old, "new": new}
        for code, edits in (
                ("answer_invalid", []),
                ("answer_invalid", [{"path": self.names[0], "old": "value"}]),
                ("answer_scope_mismatch", [edit("private", "x", "private.py")]),
                ("edit_target_invalid", [edit("", "x")]),
                ("edit_target_invalid", [edit("value", "value")]),
                ("edit_target_invalid", [edit("value", "x\0")]),
                ("non_unique_edit", [edit("absent", "x")]),
                ("overlapping_edits", [edit("value = 1", "v=2"), edit("= 1", "= 2")]),
                ("overlapping_edits", [edit("value", "x"), edit("value", "y")]),
                ("answer_invalid", [edit(BEFORE, "")]),
                ("output_too_large", [edit("value", "x" * 4097)])):
            with self.subTest(code=code, edits=edits):
                self.refuse(code, self.content(json.dumps({"edits": edits})))
                self.assertEqual(self.answer.read_text(), BEFORE)
        self.answer.write_text("value=1\nvalue=1\n")
        self.refuse("non_unique_edit", self.content(json.dumps({"edits": [edit("value", "x")]})))
        def lines(start, end, new="changed\n", path=None):
            return {"path": path or self.names[0], "start_line": start, "end_line": end, "new": new}
        for start, end in ((False, 1), (1, True), (0, 1), (2, 1), (1, 3), ("1", 1), (1, 1.0)):
            self.refuse("edit_target_invalid", self.content(json.dumps({"edits": [lines(start, end)]})))
        self.refuse("answer_scope_mismatch", self.content(json.dumps({"edits": [lines(1, 1, path="private.py")]})))
        self.refuse("edit_target_invalid", self.content(json.dumps({"edits": [lines(1, 1, "value=1\n")]})))
        self.refuse("overlapping_edits", self.content(json.dumps({"edits": [lines(1, 2), edit("value=1\nvalue=1", "x")]})))
        self.refuse("answer_invalid", self.content(json.dumps({"edits": [dict(lines(1, 1), old="value")]})))
        self.assertEqual(self.answer.read_text(), "value=1\nvalue=1\n")


    def test_a_complete_answer_replaces_only_the_changed_file(self):
        self.answer.chmod(0o755)
        inode, untouched = self.answer.stat().st_ino, self.other.stat().st_mtime_ns
        call = self.apply()
        self.assertEqual(self.answer.read_text(encoding="utf-8"), AFTER)
        self.assertEqual((self.answer.stat().st_ino, self.answer.stat().st_mode & 0o777), (inode, 0o755))
        self.assertEqual(self.other.stat().st_mtime_ns, untouched)
        _, model, prompt, sources = call.call_args.args
        self.assertEqual((model, prompt), (MODEL, "Increase the value"))
        self.assertEqual(sources, {self.names[0]: BEFORE.encode(), self.names[1]: b"other = 1\n"})
        call.assert_called_once()

    def test_a_shorter_file_and_a_fenced_answer_leave_no_old_bytes(self):
        content = json.dumps({"files": {self.names[0]: "v=2", self.names[1]: "other = 1\n"}})
        self.apply(self.content("```json\n" + content + "\n```"))
        self.assertEqual(self.answer.read_bytes(), b"v=2")

    def test_only_the_bound_free_model_is_asked(self):
        for model in ("vendor/example", "vendor/example:paid", "example:free", "Vendor/example:free",
                      "vendor/example:free\n", "a/" + "b" * 128 + ":free", None):
            self.task["packet"]["provider"]["model_id"] = model
            with self.subTest(model=model):
                self.refuse("model_not_free", called=False)

    def test_pinned_local_model_accepts_only_exact_response(self):
        model = "local/qwen2.5-coder-7b-q4-k-m"
        self.task["packet"]["provider"]["model_id"] = model
        self.apply(self.reply(model=model, usage={"prompt_tokens": 9, "completion_tokens": 4}))
        self.assertEqual(self.answer.read_text(), AFTER)

    def test_the_answer_of_another_or_a_paid_model_is_refused(self):
        for model in ("vendor/other:free", "vendor/example", None):
            with self.subTest(model=model):
                self.refuse("model_id_mismatch", self.reply(model=model))
        self.refuse("response_not_free", self.reply(usage={"cost": 0.0001}))

    def test_a_packet_for_another_client_role_or_scope_is_refused(self):
        def role(packet):
            packet["role"] = "reader"

        def adapter(packet):
            packet["provider"]["adapter_id"] = packet_client.CLIENT

        def scope(packet):
            packet["capability_policy"]["allowed_paths"] = ["src"]

        def limits(packet):
            del packet["limits"]

        original = json.dumps(self.task)
        for change in (role, adapter, scope, limits):
            self.task = json.loads(original)
            change(self.task["packet"])
            with self.subTest(change=change.__name__):
                self.refuse("scope_mismatch", called=False)

    def test_secret_open_and_escaping_paths_are_refused_like_in_the_packet_client(self):
        for name in ("../home/x", "/etc/passwd", ".git/config", ".env", "a/.env.local", "a/.ENV", "prod.env",
                     "key.pem", "a/secrets/b.py", "id_rsa", "./a.py", "a//b.py", "", "."):
            with self.subTest(name=name):
                self.task["packet"]["capability_policy"]["allowed_paths"] = [name]
                self.refuse("path_forbidden", names=[name], called=False)
                if name != ".":
                    with self.assertRaises(ValueError):
                        packet_client.validate_names([name])
        for names in ([], ["b", "a"], ["a", "a"]):
            with self.subTest(names=names):
                self.refuse("scope_mismatch", names=names, called=False)

    def test_links_directories_and_missing_files_are_refused_before_the_request(self):
        (self.tree / "link.py").symlink_to(self.private)
        (self.tree / "alias").symlink_to(self.tree / "src")
        (self.tree / "hard.py").hardlink_to(self.private)
        os.mkfifo(self.tree / "pipe.py")
        for name in ("link.py", "alias/answer.py", "hard.py", "pipe.py", "src", "absent.py"):
            self.task["packet"]["capability_policy"]["allowed_paths"] = [name]
            with self.subTest(name=name):
                self.refuse("file_unavailable", names=[name], called=False)
        self.assertFalse((self.tree / "absent.py").exists())
        self.assertEqual(self.private.read_text(encoding="utf-8"), "private text")

    def test_an_answer_outside_or_short_of_the_listed_files_is_refused(self):
        whole = {self.names[0]: AFTER, self.names[1]: "other = 1\n"}
        for files in ({self.names[0]: AFTER}, {**whole, "private.py": "x"}, {**whole, "../home/x": "x"}, {}):
            with self.subTest(files=files):
                self.refuse("answer_scope_mismatch", self.reply(files))

    def test_a_partial_or_ambiguous_answer_is_refused(self):
        whole = {self.names[0]: AFTER, self.names[1]: "other = 1\n"}
        complete = json.dumps({"files": whole})
        cut = self.reply()
        cut["choices"][0]["finish_reason"] = "length"
        self.refuse("answer_incomplete", cut)
        for reply in (self.content("Here is the file: " + complete), self.content(complete[:-3]),
                      self.content('{"files": {}, "files": ' + json.dumps(whole) + "}"),
                      self.content(json.dumps({"files": whole, "command": "id"})), self.content(None),
                      self.reply({**whole, self.names[0]: ""}), self.reply({**whole, self.names[0]: 1}),
                      self.reply({**whole, self.names[0]: "a\0b"}), self.reply({**whole, self.names[0]: "\ud800"})):
            with self.subTest(reply=reply):
                self.refuse("answer_invalid", reply)
        self.refuse("answer_unchanged", self.reply({**whole, self.names[0]: BEFORE}))
        self.refuse("response_unavailable", self.reply(choices=[]))
        self.refuse("output_too_large", self.reply({**whole, self.names[0]: "x" * 4097}))

    def test_a_failed_write_restores_every_original_file(self):
        original = os.pwrite
        failed = []

        def pwrite(descriptor, data, offset):
            if bytes(data[:5]) == b"other" and not failed:
                failed.append(original(descriptor, data[:3], offset))
                raise OSError("disk full")
            return original(descriptor, data, offset)

        with patch.object(os, "pwrite", pwrite), self.assertRaisesRegex(native_client.Refusal, "^write_failed$"):
            self.apply(self.reply({self.names[0]: AFTER, self.names[1]: "other = 2\n"}))
        self.assertEqual(failed, [3])
        self.assertEqual(self.answer.read_text(encoding="utf-8"), BEFORE)
        self.assertEqual(self.other.read_text(encoding="utf-8"), "other = 1\n")


class NativeClientProxyTests(NativeClientCase):
    """The file runs as its own process against the real proxy. Only the answer of the upstream is fixed."""

    def setUp(self):
        super().setUp()
        self.upstream = FakeUpstream()
        self.upstream.start()
        self.addCleanup(self.upstream.stop)
        key = self.root / "model.key"
        key.write_text(KEY, encoding="utf-8")
        key.chmod(0o600)
        self.socket = self.root / "proxy" / "model.sock"
        stop = threading.Event()
        proxy = ModelProxy(socket_path=self.socket, key_file=key, upstream_url=f"http://{self.upstream.authority}",
                           allowed=("POST /chat/completions",), client_host=native_client.HOST)
        thread = threading.Thread(target=proxy.serve, args=(stop,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        deadline = time.monotonic() + 5
        while not self.socket.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)

    def boundary(self):
        """Require confinement; only known unavailable host capabilities can skip."""
        if not BubblewrapConfine._binary.is_file():
            self.skipTest("bubblewrap unavailable")
        boundary = BubblewrapConfine()
        prerequisite = subprocess.run([str(boundary._binary), "--unshare-user", "--ro-bind", "/usr", "/usr",
                                       "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                                       "--", "/usr/bin/true"], capture_output=True, timeout=10)
        if prerequisite.returncode and b"Operation not permitted" in prerequisite.stderr:
            self.assertIn(b"bwrap:", prerequisite.stderr)
            self.skipTest("user namespaces unavailable")
        self.assertEqual(prerequisite.returncode, 0, prerequisite.stderr)
        spec = WriterSpec(self.repo, self.tree, self.home, packet_files=tuple(self.names))
        prefix = _ProxySocketConfine(boundary, self.socket, packet_only=True).command(spec)
        self.assertTrue(prefix)
        probe = subprocess.run([*prefix, "/usr/bin/true"], capture_output=True, timeout=10)
        self.assertEqual(probe.returncode, 0, probe.stderr)
        return prefix

    def test_bad_boundary_probe_cannot_return_unconfined_prefix(self):
        with patch.object(BubblewrapConfine, "_binary", Path("/usr/bin/true")), patch.object(
                _ProxySocketConfine, "command", return_value=("/usr/bin/false",)), patch.object(
                subprocess, "run", side_effect=[subprocess.CompletedProcess([], 0, b"", b""),
                                                   subprocess.CompletedProcess([], 1, b"", b"bad mount")]):
            with self.assertRaises(AssertionError):
                self.boundary()

    def run_client(self, reply, prefix=()):
        self.upstream.payload = json.dumps(reply).encode()
        source = Path(native_client.__file__).read_text(encoding="utf-8")
        return subprocess.run([*prefix, "/usr/bin/python3", "-IBS", "-c", source, str(self.socket), *self.names],
                              cwd=self.tree, input=json.dumps(self.task).encode(), capture_output=True, timeout=30)

    def test_the_client_writes_through_the_real_proxy(self):
        self.assert_proxy_round_trip(())

    def test_the_client_writes_through_the_real_proxy_inside_the_boundary(self):
        self.assert_proxy_round_trip(self.boundary())

    def assert_proxy_round_trip(self, prefix):
        done = self.run_client(self.reply(), prefix)
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, b"", b""))
        self.assertEqual(self.answer.read_text(encoding="utf-8"), AFTER)
        self.assertEqual(self.private.read_text(encoding="utf-8"), "private text")
        (call,) = self.upstream.calls
        self.assertEqual(call["path"], "/chat/completions")
        sent = json.loads(call["body"])
        self.assertEqual((sent["model"], sent["stream"]), (MODEL, False))
        self.assertIn("response_format", sent)
        self.assertEqual(sent["response_format"]["type"], "json_schema")
        schema = sent["response_format"]["json_schema"]
        self.assertIs(schema["strict"], True)
        edit = schema["schema"]["properties"]["edits"]["items"]
        self.assertEqual(set(edit["required"]), {"path", "start_line", "end_line", "new"})
        self.assertIs(edit["additionalProperties"], False)
        self.assertNotIn("Alternatively", sent["messages"][0]["content"])
        self.assertEqual(json.loads(sent["messages"][1]["content"]), {
            "task": "Increase the value", "files": {self.names[0]: "1|" + BEFORE, self.names[1]: "1|other = 1\n"}})
        for hidden in (KEY, "private text", "parent text"):
            self.assertNotIn(hidden, call["body"].decode())

    def test_explicit_occurrence_works_through_the_real_proxy_inside_boundary(self):
        self.answer.write_text("value=1\nvalue=1\n", encoding="utf-8")
        done = self.run_client(self.content(json.dumps({"edits": [
            {"path": self.names[0], "old": "value=1", "new": "value=2", "occurrence": 2},
        ]})), self.boundary())
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, b"", b""))
        self.assertEqual(self.answer.read_text(), "value=1\nvalue=2\n")
        self.assertEqual(self.other.read_text(), "other = 1\n")
        self.assertEqual(self.private.read_text(), "private text")
        self.assertEqual(len(self.upstream.calls), 1)
        self.answer.write_text("value=1\nvalue=1\n", encoding="utf-8")
        done = self.run_client(self.content(json.dumps({"edits": [
            {"path": self.names[0], "start_line": 2, "end_line": 2, "new": "value=3\n"},
        ]})), self.boundary())
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, b"", b""))
        self.assertEqual(self.answer.read_text(), "value=1\nvalue=3\n")
        self.assertEqual(self.other.read_text(), "other = 1\n")
        self.assertEqual(self.private.read_text(), "private text")
        self.assertEqual(len(self.upstream.calls), 2)

    def test_a_refusal_prints_only_its_code_and_changes_nothing(self):
        done = self.run_client(self.content("TEXT OF THE MODEL"))
        self.assertEqual((done.returncode, done.stdout, done.stderr), (1, b"", b"answer_invalid\n"))
        self.assertEqual(self.answer.read_text(encoding="utf-8"), BEFORE)
        self.assertEqual(len(self.upstream.calls), 1)

    def test_a_path_that_is_not_the_proxy_socket_is_refused(self):
        for proxy in (self.private, self.root / "absent.sock", Path("proxy/model.sock")):
            with self.subTest(proxy=proxy), self.assertRaisesRegex(native_client.Refusal, "^proxy_unavailable$"):
                native_client.apply(self.task, proxy, self.names, root=self.tree)
        self.assertEqual(self.upstream.calls, [])


if __name__ == "__main__":
    unittest.main()
