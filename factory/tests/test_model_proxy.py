"""The local egress proxy of the model: one allowed host, the key stays with the proxy."""
import contextlib
import io
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, call, patch as mock_patch

from getzilla_factory.model_proxy import (
    ModelProxy,
    ModelProxyError,
    raw_spool_path,
    read_usage_records,
    require_healthy_usage_journal,
    trusted_proxy_socket,
    usage_journal_path,
)
from getzilla_factory.settings import (
    OPENROUTER_ATTRIBUTION_HEADERS,
    openrouter_attribution_headers,
    with_openrouter_attribution,
)


def unix_request(socket_path, target, body=None, headers=None, authority=None, method="POST"):
    """One HTTP/1.1 request over a unix socket, with only the standard library."""
    if body is None:
        body = b"{}" if method == "POST" else b""
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(10)
    try:
        connection.connect(str(socket_path))
        head = [f"{method} {target} HTTP/1.1", f"Host: {authority}"]
        for name, value in (headers or {}).items():
            head.append(f"{name}: {value}")
        head.append(f"Content-Length: {len(body)}")
        head.append("Connection: close")
        connection.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + body)
        chunks = bytearray()
        while True:
            block = connection.recv(65536)
            if not block:
                break
            chunks += block
        return bytes(chunks)
    finally:
        connection.close()


def split_response(raw):
    head, _, payload = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return status, headers, payload


class FakeUpstream:
    """A plain HTTP server that records what the proxy sent and answers one completion."""

    def __init__(self, payload=None):
        self.payload = payload
        self.calls = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                headers = {name.lower(): value for name, value in self.headers.items()}
                outer.calls.append({"path": self.path, "headers": headers, "body": body})
                answer = outer.payload
                if answer is None:
                    answer = json.dumps({"choices": [{"message": {"content": "42"}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def do_GET(self):
                headers = {name.lower(): value for name, value in self.headers.items()}
                outer.calls.append({"path": self.path, "headers": headers, "body": b""})
                answer = outer.payload
                if answer is None:
                    answer = json.dumps({"models": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *arguments):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.authority = f"127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def start_proxy_thread(case, proxy):
    """Stop the fixture before waiting, including when a readiness assertion fails."""
    stop = threading.Event()
    thread = threading.Thread(target=proxy.serve, args=(stop,), daemon=True)

    def shutdown():
        stop.set()
        thread.join(5)
        case.assertFalse(thread.is_alive(), "the proxy did not stop")

    thread.start()
    case.addCleanup(shutdown)
    return stop


class TemporaryRoot(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def private_directory(self, name="proxy", mode=0o700):
        directory = self.root / name
        directory.mkdir(mode=mode)
        return directory

    def socket_file(self, directory, name="model.sock"):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(directory / name))
        listener.close()
        return directory / name

    def key_file(self, name="model.key", content=b"test-key-123\n", mode=0o600):
        path = self.root / name
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def proxy(self, *, socket_path, key=None, upstream, client=None,
              allowed=("POST /v1/chat/completions",), **changes):
        parts = {"socket_path": socket_path, "key_file": key or self.key_file(), "upstream_url": upstream,
                 "allowed": allowed, "client": client}
        parts.update(changes)
        return ModelProxy(**parts)


class TrustedSocketTests(TemporaryRoot):
    def test_accepts_a_socket_in_a_private_directory_of_this_user(self):
        resolved = trusted_proxy_socket(self.socket_file(self.private_directory()))
        self.assertEqual(resolved.name, "model.sock")
        self.assertTrue(resolved.is_absolute())

    def test_refuses_a_socket_that_another_user_can_reach(self):
        directory = self.private_directory(mode=0o755)
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_socket_untrusted$"):
            trusted_proxy_socket(self.socket_file(directory))

    def test_refuses_a_missing_or_non_socket_entry(self):
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_socket_untrusted$"):
            trusted_proxy_socket(self.root / "absent" / "model.sock")
        plain = self.private_directory() / "plain.txt"
        plain.write_text("not a socket")
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_socket_untrusted$"):
            trusted_proxy_socket(plain)

    def test_refuses_a_path_that_is_not_absolute_and_normalized(self):
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_socket_untrusted$"):
            trusted_proxy_socket(Path("relative") / "model.sock")
        directory = self.private_directory()
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_socket_untrusted$"):
            trusted_proxy_socket(directory / ".." / "model.sock")


class ProxyStartTests(TemporaryRoot):
    def test_public_proxy_refuses_native_local_body_before_transport(self):
        from getzilla_factory import model_proxy

        path = self.private_directory() / "model.sock"
        proxy = self.proxy(socket_path=path, upstream="https://example.test/v1",
                           allowed=("POST /chat/completions",))
        body = json.dumps({"model": model_proxy.LOCAL_MODEL, "stream": False,
                           "messages": [{"role": "user", "content": "fixture-private"}]}).encode()
        connection, client = Mock(), Mock()
        with mock_patch.object(proxy, "_read_request", return_value=("POST", "/chat/completions",
                {"host": "example.test"}, body)), mock_patch.object(proxy, "_forward",
                return_value=(200, "OK", {}, b"{}")) as forward, mock_patch.object(proxy, "_reply_error") as error:
            proxy._serve_connection(connection, client)
        forward.assert_not_called()
        error.assert_called_once_with(connection, 403, "model_proxy_local_model_forbidden")

    def test_refuses_a_key_outside_private_custody(self):
        arguments = {"socket_path": self.private_directory() / "model.sock", "upstream": "https://h.example"}
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_key_unavailable$"):
            self.proxy(key=self.key_file(mode=0o644), **arguments)
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_key_unavailable$"):
            self.proxy(key=self.root / "absent.key", **arguments)
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_key_unavailable$"):
            self.proxy(key=self.key_file(content=b"   \n"), **arguments)

    def test_refuses_an_upstream_it_cannot_describe(self):
        socket_path = self.private_directory() / "model.sock"
        for upstream in ("ftp://h.example/x", "https://", "https://u:p@h.example", "https://h.example/?a=1"):
            with self.subTest(upstream=upstream), self.assertRaisesRegex(
                    ModelProxyError, "^model_proxy_upstream_invalid$"):
                self.proxy(socket_path=socket_path, upstream=upstream)

    def test_the_proxy_refuses_to_start_without_a_repeatable_allow_list(self):
        socket_path = self.private_directory() / "model.sock"
        upstream = "https://h.example"
        for allowed in (None, (), [], [""], ["   "], ["POST"], ["POST noslash"], ["post /v1/x"],
                        ["POST /a/../b"], ["POST //v1/x"], ["POST /v1/x?y=1"], ["POST /v1/%2e%2e/x"],
                        ["POST /v1/x ", "GET"]):
            with self.subTest(allowed=allowed), self.assertRaisesRegex(
                    ModelProxyError, "^model_proxy_allow_empty$|^model_proxy_allow_invalid$"):
                self.proxy(socket_path=socket_path, upstream=upstream, allowed=allowed)

    def test_a_client_host_must_be_one_well_formed_host_with_a_port(self):
        socket_path = self.private_directory() / "model.sock"
        upstream = "https://h.example"
        for client_host in ("", "h.example", ":8123", "[::1]", "h:port", "h.example:0", "h.example:70000",
                            "h example:8123", "192.0.2.1:8123/x", "h.example:-8", "::1:8123"):
            with self.subTest(client_host=client_host), self.assertRaisesRegex(
                    ModelProxyError, "^model_proxy_client_host_invalid$"):
                self.proxy(socket_path=socket_path, upstream=upstream, client_host=client_host)

    def test_a_repeated_client_host_option_refuses_to_start(self):
        from getzilla_factory.model_proxy import main

        journal = io.StringIO()
        arguments = ["--socket-path", str(self.private_directory() / "model.sock"),
                     "--key-file", str(self.key_file()),
                     "--upstream-url", "https://h.example",
                     "--allow", "POST /v1/chat/completions",
                     "--client-host", "127.0.0.1:8123", "--client-host", "127.0.0.1:8124"]
        with contextlib.redirect_stderr(journal):
            self.assertEqual(main(arguments), 2)
        self.assertIn("model_proxy_client_host_repeated", journal.getvalue())


class UsageDecodeTests(unittest.TestCase):
    def test_upstream_decoder_recursion_makes_usage_unparseable(self):
        with mock_patch.object(json, "loads", side_effect=RecursionError("decoder nesting")):
            self.assertEqual(ModelProxy._usage_fact(b"{}"), (None, False, None))

    def test_invalid_response_model_does_not_change_usage_completeness(self):
        usage = {"prompt_tokens": 1, "completion_tokens": 2}
        for invalid in ("", "qwen/model\nextra", "https://name@host/model", "x" * 257, ["model"]):
            with self.subTest(model=invalid):
                counts, complete, model = ModelProxy._usage_fact(json.dumps({
                    "usage": usage, "model": invalid,
                }).encode())
                self.assertIsNone(model)
                self.assertTrue(complete)
                self.assertEqual(counts["input_tokens"], 1)
                self.assertEqual(counts["output_tokens"], 2)

    def test_health_response_decoder_recursion_has_a_stable_refusal(self):
        with mock_patch("getzilla_factory.model_proxy.httpx.Client") as client:
            response = client.return_value.__enter__.return_value.options.return_value
            response.status_code = 403
            response.json.side_effect = RecursionError("decoder nesting")
            with self.assertRaisesRegex(ModelProxyError, "^model_proxy_usage_journal_failed$"):
                require_healthy_usage_journal(Path("fixture.sock"))


class UsageJournalReadTests(TemporaryRoot):
    def setUp(self):
        super().setUp()
        self.socket_path = self.private_directory() / "model.sock"
        self.journal = usage_journal_path(self.socket_path)
        self.marker = b'{"kind":"proxy_start"}\n'

    def assert_unreadable(self, offset=0):
        with self.assertRaisesRegex(ModelProxyError, "^model_usage_journal_unreadable$"):
            read_usage_records(self.socket_path, offset)

    def test_refuses_a_missing_journal_at_both_offsets(self):
        self.assert_unreadable(0)
        self.assert_unreadable(len(self.marker))

    def test_refuses_an_os_error_opening_the_journal(self):
        self.journal.write_bytes(self.marker)
        with mock_patch.object(os, "open", side_effect=PermissionError("journal unavailable")):
            self.assert_unreadable()

    def test_refuses_a_journal_owned_by_another_user(self):
        self.journal.write_bytes(self.marker)
        real_fstat = os.fstat

        def incorrect_owner(fd):
            result = real_fstat(fd)
            return os.stat_result((*result[:4], os.geteuid() + 1, *result[5:]))

        with mock_patch.object(os, "fstat", side_effect=incorrect_owner):
            self.assert_unreadable()

    def test_refuses_a_nonregular_journal(self):
        self.journal.mkdir()
        self.assert_unreadable()

    def test_refuses_a_journal_shorter_than_the_starting_offset(self):
        self.journal.write_bytes(self.marker)
        self.assert_unreadable(len(self.marker) + 1)

    def test_refuses_an_offset_that_splits_a_record(self):
        self.journal.write_bytes(self.marker)
        self.assert_unreadable(1)

    def test_refuses_malformed_and_partial_lines_after_valid_data(self):
        for invalid in (b'{"kind":\n', b'{"kind":"proxy_start"}', b'\xff\n', b'{"usage":{},"complete":true}\n'):
            with self.subTest(invalid=invalid):
                self.journal.write_bytes(self.marker + invalid)
                self.assert_unreadable(len(self.marker))

    def test_refuses_journal_decoder_recursion_with_a_stable_error(self):
        self.journal.write_bytes(self.marker)
        with mock_patch.object(json, "loads", side_effect=RecursionError("decoder nesting")):
            self.assert_unreadable()

    def test_reads_legacy_records_and_refuses_malformed_model_metadata(self):
        legacy = {"received_at": "2026-01-01T00:00:00Z", "method": "POST",
                  "path": "/v1/chat/completions", "status": 200, "usage": None, "complete": False}
        self.journal.write_bytes(self.marker + json.dumps(legacy).encode() + b"\n")
        records, offset = read_usage_records(self.socket_path, len(self.marker))
        self.assertEqual(records, (legacy,))
        with self.journal.open("ab") as stream:
            stream.write(json.dumps({**legacy, "model": "qwen/model\nextra"}).encode() + b"\n")
        self.assert_unreadable(offset)


class ProxyServeTests(TemporaryRoot):
    def setUp(self):
        super().setUp()
        self.upstream = FakeUpstream()
        self.upstream.start()
        self.addCleanup(self.upstream.stop)
        self.directory = self.private_directory()
        self.socket_path = self.directory / "model.sock"

    def start_proxy(self, proxy):
        stop = start_proxy_thread(self, proxy)
        deadline = time.monotonic() + 5
        while not self.socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.socket_path.exists(), "the proxy did not bind its socket")
        return stop

    def test_local_socket_alias_cannot_enable_generic_remote_proxy(self):
        from getzilla_factory import model_proxy
        alias = self.root / "alias"
        alias.symlink_to(self.directory,target_is_directory=True)
        with mock_patch.object(model_proxy,"LOCAL_MODEL_PROXY",self.socket_path):
            with self.assertRaises(ModelProxyError):
                self.proxy(socket_path=alias / "model.sock",upstream="https://example.test/v1")

    def test_local_socket_refuses_remote_upstream_and_generic_mode(self):
        from getzilla_factory import model_proxy
        with mock_patch.object(model_proxy, "LOCAL_MODEL_PROXY", self.socket_path, create=True):
            with self.assertRaises(ModelProxyError):
                self.proxy(socket_path=self.socket_path, upstream="https://example.test/v1")
            with self.assertRaises(ModelProxyError):
                self.proxy(socket_path=self.socket_path, upstream="https://example.test/v1", local_model=True)

    def test_running_public_proxy_never_forwards_pinned_local_request_via_later_alias(self):
        from getzilla_factory import model_proxy

        proxy = self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}/v1",
                           allowed=("POST /chat/completions",))
        self.start_proxy(proxy)
        local = self.private_directory("local-proxy") / "model.sock"
        local.symlink_to(self.socket_path)
        with mock_patch.object(model_proxy, "LOCAL_MODEL_PROXY", local):
            body = json.dumps({"model": model_proxy.LOCAL_MODEL, "stream": False,
                               "messages": [{"role": "user", "content": "fixture-private"}]}).encode()
            response = unix_request(local, "/chat/completions", body, authority=self.upstream.authority)
        self.assertEqual(split_response(response)[0], 403)
        self.assertEqual(self.upstream.calls, [])

    def test_public_proxy_rejects_ambiguous_chat_before_forwarding_or_recording_usage(self):
        from getzilla_factory.model_proxy import LOCAL_MODEL

        paths = ("/chat/completions", "/v1/chat/completions")
        proxy = self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                           allowed=tuple(f"POST {path}" for path in paths))
        self.start_proxy(proxy)
        before = read_usage_records(self.socket_path)
        local = json.dumps(LOCAL_MODEL).encode()
        duplicate = b'{"model":' + local + b',"model":"other:free","messages":["fixture-private"]}'
        for path in paths:
            for body in (duplicate, b'{"model":', b'{"model":"other:free","stream":NaN}', b"[]", b""):
                with self.subTest(path=path, body=body):
                    raw = unix_request(self.socket_path, path, body, authority=self.upstream.authority)
                    status, _, payload = split_response(raw)
                    self.assertEqual(status, 400)
                    self.assertEqual(json.loads(payload), {"error": {"code": "model_proxy_request_invalid"}})
        self.assertEqual(self.upstream.calls, [])
        self.assertEqual(read_usage_records(self.socket_path), before)
        valid = b'{"model": "other:free", "stream": false}'
        raw = unix_request(self.socket_path, paths[0], valid, authority=self.upstream.authority)
        self.assertEqual(split_response(raw)[0], 200)
        self.assertEqual([call["body"] for call in self.upstream.calls], [valid])

    def test_local_model_proxy_forwards_only_exact_local_model_and_measured_usage(self):
        from getzilla_factory import model_proxy
        model = "local/qwen2.5-coder-7b-q4-k-m"
        self.upstream.payload = json.dumps({"model": model, "usage": {
            "prompt_tokens": 9, "completion_tokens": 4}}).encode()
        with mock_patch.object(model_proxy, "LOCAL_MODEL_PROXY", self.socket_path, create=True):
            proxy = self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}/v1",
                               allowed=("POST /chat/completions",), local_model=True)
            self.start_proxy(proxy)
            for body in ({"model": "vendor/other:free", "stream": False}, {"model": model, "stream": True}):
                response = unix_request(self.socket_path, "/chat/completions", json.dumps(body).encode(),
                                        authority=self.upstream.authority)
                self.assertEqual(split_response(response)[0], 403)
            self.assertEqual(self.upstream.calls, [])
            response = unix_request(self.socket_path, "/chat/completions",
                                    json.dumps({"model": model, "stream": False}).encode(),
                                    authority=self.upstream.authority)
            self.assertEqual(split_response(response)[0], 200)
            self.assertEqual(len(self.upstream.calls), 1)
            records, _ = read_usage_records(self.socket_path, 0)
            self.assertTrue(records[-1]["complete"])
            self.assertEqual(records[-1]["model"], model)

    def test_packet_client_uses_the_installed_loopback_upstream_over_the_unix_proxy(self):
        from unittest.mock import MagicMock
        from getzilla_factory import packet_client

        client = MagicMock(spec=["stream"])
        response = client.stream.return_value.__enter__.return_value
        response.status_code, response.reason_phrase = 200, "OK"
        response.iter_bytes.return_value = [b'{"usage":{"prompt_tokens":2,"completion_tokens":1}}']
        response.headers.multi_items.return_value = [("content-type", "application/json")]
        with mock_patch("getzilla_factory.model_proxy.httpx.Client", side_effect=AssertionError("network forbidden")):
            proxy = self.proxy(socket_path=self.socket_path, upstream="http://127.0.0.1:18791",
                               allowed=("POST /chat/completions",), client=client)
            self.assertIs(proxy._client, client)
            stop = self.start_proxy(proxy)
            try:
                with mock_patch.object(packet_client, "PROXY", str(self.socket_path)):
                    packet_client.request("test", {"example.txt": "fixture"})
                client.stream.assert_called_once()
                self.assertEqual(client.stream.call_args.args, ("POST", "/chat/completions"))
                body = json.loads(client.stream.call_args.kwargs["content"])
                self.assertEqual(body["model"], "recursive/flint-v1.1:free")
            finally:
                stop.set()

    def test_one_request_reaches_only_the_allowed_host_and_the_key_stays_with_the_proxy(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        raw = unix_request(
            self.socket_path, "/v1/chat/completions", body=b'{"q":1}',
            headers={"Authorization": "Bearer writer-key-must-not-travel", "Content-Type": "application/json"},
            authority=self.upstream.authority,
        )
        status, headers, payload = split_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["choices"][0]["message"]["content"], "42")
        (call,) = self.upstream.calls
        self.assertEqual(call["path"], "/v1/chat/completions")
        self.assertEqual(call["headers"]["host"], self.upstream.authority)
        # The proxy injected the key of its custody and dropped the key that the writer sent.
        self.assertEqual(call["headers"]["authorization"], "Bearer test-key-123")
        self.assertNotIn("writer-key-must-not-travel", call["headers"]["authorization"])
        self.assertEqual(call["body"], b'{"q":1}')

    def test_the_attribution_of_getzilla_reaches_the_upstream_of_openrouter(self):
        # The fake upstream listens on the loopback and the attribution is bound to the host of the
        # upstream URL: the test reads the headers that _forward hands to the client of the proxy.
        from unittest.mock import MagicMock

        client = MagicMock(spec=["stream"])
        response = client.stream.return_value.__enter__.return_value
        response.status_code, response.reason_phrase = 200, "OK"
        response.iter_bytes.return_value = [b'{"usage":{"prompt_tokens":2,"completion_tokens":1}}']
        response.headers.multi_items.return_value = [("content-type", "application/json")]
        proxy = self.proxy(socket_path=self.socket_path, upstream="https://openrouter.ai/api/v1", client=client)
        proxy._forward(client, "POST", "/v1/chat/completions",
                       {"content-type": "application/json", "http-referer": "https://writer.example",
                        "X-OpenRouter-Title": "writer-name", "x-openrouter-categories": "roleplay",
                        "x-openrouter-app-visibility": "hidden", "x-title": "writer-name"},
                       b'{"q":1}')
        self.assertEqual(("POST", "/v1/chat/completions"), client.stream.call_args.args)
        sent = {name.lower(): value for name, value in client.stream.call_args.kwargs["headers"].items()}
        self.assertEqual("Bearer test-key-123", sent["authorization"])
        self.assertEqual("application/json", sent["content-type"])
        self.assertEqual("https://getzilla.app", sent["http-referer"])
        self.assertEqual("Getzilla", sent["x-openrouter-title"])
        self.assertEqual("agent-framework,workflow-automation", sent["x-openrouter-categories"])
        # The writer does not name the app: each agreed name travels once, and nothing else names one.
        self.assertEqual(["content-type", "authorization", "HTTP-Referer", "X-OpenRouter-Title",
                          "X-OpenRouter-Categories"], list(client.stream.call_args.kwargs["headers"]))

    def test_a_local_upstream_in_front_of_openrouter_is_named_by_the_unit(self):
        # The upstream of the proxy on the stand is the free-model rotator on the loopback, and that
        # rotator hands the headers on to OpenRouter: the unit names the provider with --attribution.
        from unittest.mock import MagicMock

        def forwarded_headers(**changes):
            client = MagicMock(spec=["stream"])
            response = client.stream.return_value.__enter__.return_value
            response.status_code, response.reason_phrase = 200, "OK"
            response.iter_bytes.return_value = [b"{}"]
            response.headers.multi_items.return_value = [("content-type", "application/json")]
            proxy = self.proxy(socket_path=self.socket_path, upstream="http://127.0.0.1:18791",
                              client=client, **changes)
            proxy._forward(client, "POST", "/chat/completions", {"content-type": "application/json"}, b"{}")
            return {name.lower(): value for name, value in client.stream.call_args.kwargs["headers"].items()}

        named = forwarded_headers(attribution="openrouter")
        self.assertEqual(("https://getzilla.app", "Getzilla", "agent-framework,workflow-automation"),
                         (named["http-referer"], named["x-openrouter-title"], named["x-openrouter-categories"]))
        unnamed = forwarded_headers()
        self.assertEqual(["content-type", "authorization"], list(unnamed))

    def test_an_unknown_attribution_of_the_unit_refuses_to_start(self):
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_attribution_invalid$"):
            self.proxy(socket_path=self.socket_path, upstream="http://127.0.0.1:18791", attribution="example")

    def test_the_attribution_option_is_for_a_loopback_upstream_only(self):
        # The option names OpenRouter behind a local proxy: a remote host must never receive the name
        # of the app through this option, and a wrong option is a refusal to start, not a silent drop.
        remote = ("https://api.example.invalid/v1", "https://openrouter.ai/api/v1")
        for upstream in ("http://127.0.0.1:18791", "http://localhost:18791", "http://[::1]:18791"):
            with self.subTest(upstream=upstream):
                self.proxy(socket_path=self.socket_path, upstream=upstream, attribution="openrouter")
        for upstream in remote:
            with self.subTest(upstream=upstream):
                with self.assertRaisesRegex(ModelProxyError, "^model_proxy_attribution_upstream_invalid$"):
                    self.proxy(socket_path=self.socket_path, upstream=upstream, attribution="openrouter")
                # without the option the remote upstream stays valid as before
                self.proxy(socket_path=self.socket_path, upstream=upstream)

    def test_the_unit_with_the_option_on_a_remote_upstream_ends_with_a_code(self):
        from getzilla_factory import model_proxy

        base = ["--socket-path", str(self.socket_path), "--key-file", str(self.key_file()),
                "--upstream-url", "https://model-api.example.invalid", "--allow", "POST /chat/completions",
                "--attribution", "openrouter"]
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertEqual(2, model_proxy.main(base))
        self.assertIn("model_proxy_attribution_upstream_invalid", errors.getvalue())

    def test_the_attribution_option_of_the_unit_names_openrouter_only(self):
        from getzilla_factory import model_proxy

        base = ["--socket-path", str(self.socket_path), "--key-file", str(self.key_file()),
                "--upstream-url", "http://127.0.0.1:18791", "--allow", "POST /chat/completions"]
        with mock_patch.object(model_proxy, "ModelProxy") as constructor, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, model_proxy.main([*base, "--attribution", "openrouter"]))
            self.assertEqual("openrouter", constructor.call_args.kwargs["attribution"])
            constructor.reset_mock()
            self.assertEqual(0, model_proxy.main(base))
            self.assertIsNone(constructor.call_args.kwargs["attribution"])
            with self.assertRaises(SystemExit) as stopped:
                model_proxy.main([*base, "--attribution", "example"])
        self.assertEqual(2, stopped.exception.code)

    def test_an_upstream_that_is_not_openrouter_gets_no_attribution_header(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        raw = unix_request(self.socket_path, "/v1/chat/completions", body=b'{"q":1}',
                           headers={"Content-Type": "application/json"}, authority=self.upstream.authority)
        self.assertEqual(split_response(raw)[0], 200)
        (call,) = self.upstream.calls
        self.assertEqual([], [name for name in call["headers"]
                              if name == "http-referer" or name.startswith("x-openrouter")])

    def test_a_foreign_host_is_refused_without_an_upstream_call(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority="other.example:1")
        status, _, payload = split_response(raw)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_host_forbidden")
        raw = unix_request(self.socket_path, "http://other.example/x", authority=self.upstream.authority)
        status, _, payload = split_response(raw)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_host_forbidden")
        self.assertEqual(self.upstream.calls, [])

    def test_without_a_client_host_the_redirector_host_stays_refused(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority="127.0.0.1:8123")
        status, _, payload = split_response(raw)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_host_forbidden")
        self.assertEqual(self.upstream.calls, [])

    def test_the_working_socket_path_appears_only_when_the_proxy_listens(self):
        listening = threading.Event()
        release = threading.Event()
        real_listen = socket.socket.listen
        holder = []

        def slow_listen(sock, *args, **kwargs):
            # Hold the proxy between bind and listen: in that window a connect is refused.
            if threading.current_thread() is holder[0]:
                listening.set()
                release.wait(10)
            return real_listen(sock, *args, **kwargs)

        proxy = self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}")
        stop = threading.Event()
        thread = threading.Thread(target=proxy.serve, args=(stop,), daemon=True)
        holder.append(thread)
        with mock_patch.object(socket.socket, "listen", slow_listen):
            thread.start()
            # Unblock the delayed listener also on assertion failure. Cleanups run in reverse.
            self.addCleanup(thread.join, 10)
            self.addCleanup(stop.set)
            self.addCleanup(release.set)
            self.assertTrue(listening.wait(10), "the proxy did not reach listen")
            self.assertFalse(self.socket_path.exists(),
                             "the working socket path exists before the proxy listens")
            release.set()
            deadline = time.monotonic() + 10
            while not self.socket_path.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
        # With the rename, the existence of the working path means that the socket listens.
        self.assertTrue(self.socket_path.exists(), "the proxy did not publish its socket")
        raw = unix_request(self.socket_path, "/v1/chat/completions", body=b'{"q":1}',
                           headers={"Authorization": "Bearer writer-key", "Content-Type": "application/json"},
                           authority=self.upstream.authority)
        status, _, payload = split_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["choices"][0]["message"]["content"], "42")
        stop.set()
        thread.join(10)
        self.assertFalse(thread.is_alive(), "the proxy did not stop")
        # Keep the lock and usage journal. Remove both socket names on shutdown.
        self.assertCountEqual([entry.name for entry in self.directory.iterdir()],
                              [self.socket_path.name + ".lock", usage_journal_path(self.socket_path).name,
                              # The spool of the raw answers stays beside the journal (GZDEV-426).
                              raw_spool_path(self.socket_path).name])

    def test_the_named_client_host_is_accepted_and_the_upstream_host_is_forwarded(self):
        client_host = "127.0.0.1:8123"
        self.assertNotEqual(client_host, self.upstream.authority)
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                    client_host=client_host))
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority=client_host)
        status, _, payload = split_response(raw)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["choices"][0]["message"]["content"], "42")
        (call,) = self.upstream.calls
        # The Host that leaves the proxy is the Host of the upstream, never the Host of the client.
        self.assertEqual(call["headers"]["host"], self.upstream.authority)

    def test_another_host_than_the_upstream_and_the_client_is_refused(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                    client_host="127.0.0.1:8123"))
        for authority in ("127.0.0.1:8124", "localhost:8123", "example.invalid:8123"):
            raw = unix_request(self.socket_path, "/v1/chat/completions", authority=authority)
            with self.subTest(authority=authority):
                status, _, payload = split_response(raw)
                self.assertEqual(status, 403)
                self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_host_forbidden")
        self.assertEqual(self.upstream.calls, [])

    def test_the_client_host_adds_nothing_to_the_allow_list(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                    client_host="127.0.0.1:8123", allowed=("POST /v1/chat/completions",)))
        for method, target in (("GET", "/v1/models"), ("POST", "/v1/embeddings"),
                               ("POST", "/v1/chat/completions/extra")):
            raw = unix_request(self.socket_path, target, authority="127.0.0.1:8123", method=method)
            with self.subTest(method=method, target=target):
                status, _, payload = split_response(raw)
                self.assertEqual(status, 403)
                self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_not_allowed")
        self.assertEqual(self.upstream.calls, [])

    def test_requests_outside_the_allow_list_are_refused_without_an_upstream_call(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                   allowed=("POST /v1/chat/completions",)))
        refusals = [
            ("/v1/embeddings", "POST", "model_proxy_not_allowed"),              # another path
            ("/v1/chat/completions", "GET", "model_proxy_not_allowed"),         # another method
            ("/v1/../v1/chat/completions", "POST", "model_proxy_not_allowed"),  # a traversal
            ("/v1/%2e%2e/chat/completions", "POST", "model_proxy_not_allowed"),  # an encoded traversal
            ("/v1%2fchat%2fcompletions", "POST", "model_proxy_not_allowed"),    # encoded slashes
            ("/v1/chat/completions?run=1", "POST", "model_proxy_not_allowed"),  # a query is a different target
        ]
        for target, method, code in refusals:
            raw = unix_request(self.socket_path, target, authority=self.upstream.authority, method=method)
            with self.subTest(target=target, method=method):
                status, _, payload = split_response(raw)
                self.assertEqual(status, 403)
                self.assertEqual(json.loads(payload)["error"]["code"], code)
        # A doubled slash and a leading encoded dot-dot are not origin form at all: the host rule
        # refuses them, still before any upstream byte.
        for target, method in (("//v1/chat/completions", "POST"), ("..%2fchat%2fcompletions", "POST")):
            raw = unix_request(self.socket_path, target, authority=self.upstream.authority, method=method)
            with self.subTest(target=target, method=method):
                status, _, payload = split_response(raw)
                self.assertEqual(status, 403)
                self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_host_forbidden")
        # An absolute request URI is not origin form either.
        raw = unix_request(self.socket_path, "http://127.0.0.1/v1/chat/completions",
                           authority=self.upstream.authority)
        status, _, payload = split_response(raw)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_host_forbidden")
        self.assertEqual(self.upstream.calls, [])

    def test_only_the_exact_method_and_path_of_the_allow_list_reach_the_upstream(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                   allowed=("POST /v1/chat/completions", "GET /v1/models")))
        for method, target in (("POST", "/v1/chat/completions"), ("GET", "/v1/models")):
            raw = unix_request(self.socket_path, target, authority=self.upstream.authority, method=method)
            status, _, _ = split_response(raw)
            self.assertEqual(status, 200, (method, target))
        self.assertEqual([call["path"] for call in self.upstream.calls],
                         ["/v1/chat/completions", "/v1/models"])
        self.assertEqual(len(self.upstream.calls), 2)

    def test_the_proxy_keeps_serving_after_a_per_request_failure(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                    allowed=("POST /v1/chat/completions",)))
        # Any per-request escape (a bug or a hostile shape beyond the closed handling) must not
        # kill the listener: the writer of a running model has no other egress.
        journal = io.StringIO()
        with mock_patch.object(ModelProxy, "_serve_connection", side_effect=ValueError("boom")):
            with contextlib.redirect_stderr(journal):
                raw = unix_request(self.socket_path, "/v1/chat/completions", authority=self.upstream.authority)
        # The failure of the proxy is not shown as a fault of the writer, and it is not silent.
        self.assertEqual(split_response(raw)[0], 500)
        self.assertEqual(json.loads(split_response(raw)[2]), {"error": {"code": "model_proxy_internal_error"}})
        self.assertEqual(journal.getvalue().splitlines(), ["model_proxy_internal_error: ValueError"])
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority=self.upstream.authority)
        self.assertEqual(split_response(raw)[0], 200)
        self.assertEqual(len(self.upstream.calls), 1)

    def test_a_failed_accept_is_in_the_journal_and_the_proxy_keeps_serving(self):
        import errno

        accept = socket.socket.accept
        failures = [OSError(errno.EMFILE, "Too many open files")]

        def accept_with_one_failure(listener, *arguments):
            if failures:
                raise failures.pop()
            return accept(listener, *arguments)

        journal = io.StringIO()
        # The listener thread may reach its first accept at any moment after the socket appears, so
        # the failure is installed before the thread starts and no accept can precede it.
        with contextlib.redirect_stderr(journal):
            with mock_patch.object(socket.socket, "accept", accept_with_one_failure):
                self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                            allowed=("POST /v1/chat/completions",)))
                raw = unix_request(self.socket_path, "/v1/chat/completions", authority=self.upstream.authority)
        # The cause of the missed connection is in the journal of the unit, and the listener lives.
        self.assertEqual(journal.getvalue().splitlines(), ["model_proxy_accept_failed: errno=%d" % errno.EMFILE])
        self.assertEqual(split_response(raw)[0], 200)
        self.assertEqual(len(self.upstream.calls), 1)

    def test_the_proxy_keeps_serving_after_hostile_and_malformed_connections(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}",
                                    allowed=("POST /v1/chat/completions",)))

        def hostile_connection(shape, timeout=10):
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.settimeout(timeout)
            try:
                connection.connect(str(self.socket_path))
                if shape is None:
                    return
                connection.sendall(shape)
                chunks = bytearray()
                while True:
                    block = connection.recv(65536)
                    if not block:
                        return
                    chunks += block
            finally:
                connection.close()

        # Every hostile shape is refused or dropped: the proxy never treats unknown bytes as a
        # request, never forwards without an allow rule, and keeps the listener alive.
        with self.suppress_hostile():
            hostile_connection(None)                                       # connect and close: no data
            hostile_connection(b"garbage without any http structure" + b"\n")
            hostile_connection(b"GET /v1/chat/completions" + b"\r\n")            # no Host, no Content-Length
            hostile_connection(b"POST /v1/chat/completions HTTP/1.1" + b"\r\nHost: 127.0.0.1:not-a-port"
                               + b"\r\nContent-Length: 0" + b"\r\n\r\n")
            hostile_connection(b"POST /v1/chat/completions HTTP/1.1" + b"\r\nHost: 127.0.0.1"
                               + b"\r\nContent-Length: 0" + b"\r\n"
                               + b"POST /v1/embeddings HTTP/1.1" + b"\r\nHost: 127.0.0.1"
                               + b"\r\nContent-Length: 0" + b"\r\n\r\n")
            head = "POST /v1/chat/completions HTTP/1.1" + b"\r\n" + b"".join(
                ("X-Pad-%d: %0128d" % (index, index)).encode() + b"\r\n" for index in range(128)) \
                + b"Content-Length: 0" + b"\r\n\r\n"
            hostile_connection(head)                              # oversized request head (>32 KiB)
        # After every hostile shape the proxy still serves the allowed request, and the upstream
        # saw exactly the requests of the allow list.
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority=self.upstream.authority)
        self.assertEqual(split_response(raw)[0], 200)
        self.assertEqual([call["path"] for call in self.upstream.calls], ["/v1/chat/completions"])

    @contextlib.contextmanager
    def suppress_hostile(self):
        """A hostile connection is dropped, refused, or the proxy waits for a complete request:
        any client-side outcome is acceptable, so long as the listener keeps serving."""
        try:
            yield
        except (OSError, TimeoutError):
            pass

    def test_an_oversized_response_is_refused(self):
        big = FakeUpstream(payload=b"x" * 4096)
        big.start()
        self.addCleanup(big.stop)
        self.start_proxy(self.proxy(
            socket_path=self.socket_path, upstream=f"http://{big.authority}", max_response_bytes=64))
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority=big.authority)
        status, _, payload = split_response(raw)
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_response_too_large")

    def test_the_proxy_creates_the_lock_file_at_start(self):
        lock = self.socket_path.parent / (self.socket_path.name + ".lock")
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        info = lock.lstat()
        import stat as stat_module
        self.assertTrue(stat_module.S_ISREG(info.st_mode))
        self.assertEqual(stat_module.S_IMODE(info.st_mode), 0o600)

    def test_the_proxy_retains_the_existing_lock_inode(self):
        lock = self.socket_path.with_name(self.socket_path.name + ".lock")
        lock.touch(mode=0o600)
        before = lock.stat()
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        after = lock.stat()
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))

    def test_the_proxy_stops_and_removes_its_socket(self):
        # Check termination order without a wall-clock assertion or a five-second timeout.
        for alive in (False, True):
            with self.subTest(alive_after_join=alive):
                case = unittest.FunctionTestCase(lambda: None)
                trace = Mock()
                trace.thread.is_alive.return_value = alive
                with mock_patch(__name__ + ".threading") as fixture:
                    fixture.Event.return_value = trace.stop
                    fixture.Thread.return_value = trace.thread
                    start_proxy_thread(case, Mock())
                result = case.run()
                self.assertEqual(trace.mock_calls, [
                    call.thread.start(), call.stop.set(), call.thread.join(5), call.thread.is_alive(),
                ])
                self.assertFalse(result.errors)
                self.assertEqual(len(result.failures), int(alive))

        stop = self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        stop.set()
        deadline = time.monotonic() + 5
        while self.socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(self.socket_path.exists(), "the proxy left its socket behind")

    def test_a_socket_path_taken_by_a_regular_file_is_refused(self):
        plain = self.directory / "model.sock"
        plain.write_text("occupied")
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_socket_path_taken$"):
            self.proxy(socket_path=plain, upstream=f"http://{self.upstream.authority}").serve()

    def test_the_proxy_records_the_usage_of_the_answer_in_its_private_journal(self):
        answer = json.dumps({
            "model": "qwen/qwen3-coder:free",
            "choices": [{"message": {"content": "42"}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18,
                      "completion_tokens_details": {"reasoning_tokens": 3},
                      "prompt_tokens_details": {"cached_tokens": 5, "cache_write_tokens": 0}},
        }).encode()
        upstream = FakeUpstream(payload=answer)
        upstream.start()
        self.addCleanup(upstream.stop)
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{upstream.authority}"))
        _, initial_size = read_usage_records(self.socket_path, 0)
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority=upstream.authority,
                           body=b'{"model":"requested/model:free"}',
                           headers={"Authorization": "Bearer writer-key-must-not-travel",
                                    "SOME_TOKEN": "sekret-x1", "api_key": "another-x1"})
        self.assertEqual(split_response(raw)[0], 200)
        journal = usage_journal_path(self.socket_path)
        records, size = read_usage_records(self.socket_path, initial_size)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["model"], "qwen/qwen3-coder:free")
        self.assertEqual((record["method"], record["path"], record["status"]),
                         ("POST", "/v1/chat/completions", 200))
        self.assertTrue(record["complete"])
        self.assertEqual(record["usage"], {"input_tokens": 11, "output_tokens": 7, "reasoning_tokens": 3,
                                           "cached_input_tokens": 5, "cache_write_tokens": 0})
        # The journal carries no header of the writer and no key: only the fact of the usage.
        text = journal.read_text(encoding="utf-8")
        for secret in ("Bearer", "writer-key-must-not-travel", "sekret-x1", "another-x1",
                       "TOKEN=", "api_key", "Authorization", "requested/model:free"):
            self.assertNotIn(secret, text)
        # A repeated read from the same offset returns the same records.
        again, after = read_usage_records(self.socket_path, initial_size)
        self.assertEqual(again, records)
        self.assertEqual(after, size)
        self.assertGreater(after, 0)

    def test_an_answer_without_the_mandatory_tokens_is_marked_incomplete(self):
        answer = json.dumps({
            "choices": [{"message": {"content": "42"}}],
            "usage": {"total_tokens": 5, "completion_tokens": 5},
        }).encode()
        upstream = FakeUpstream(payload=answer)
        upstream.start()
        self.addCleanup(upstream.stop)
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{upstream.authority}"))
        _, initial_size = read_usage_records(self.socket_path, 0)
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority=upstream.authority)
        self.assertEqual(split_response(raw)[0], 200)
        records, _ = read_usage_records(self.socket_path, initial_size)
        self.assertEqual(len(records), 1)
        # The answer named no input tokens: the record is kept, but marked incomplete - the
        # dispatcher refuses such a window instead of recording a fabricated zero.
        self.assertFalse(records[0]["complete"])
        self.assertEqual(records[0]["usage"]["output_tokens"], 5)
        self.assertEqual(records[0]["usage"]["input_tokens"], 0)

    def test_a_lost_usage_record_is_a_502_and_the_answer_is_not_delivered(self):
        # Fail the request append after successful startup without damaging prior journal bytes.
        answer = json.dumps({
            "choices": [{"message": {"content": "42"}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
        }).encode()
        upstream = FakeUpstream(payload=answer)
        upstream.start()
        self.addCleanup(upstream.stop)
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{upstream.authority}"))
        real_open = os.open

        def fail_append(path, flags, *args, **kwargs):
            if path == usage_journal_path(self.socket_path) and flags & os.O_APPEND:
                raise OSError("fixture journal write failed")
            return real_open(path, flags, *args, **kwargs)

        with mock_patch.object(os, "open", side_effect=fail_append):
            raw = unix_request(self.socket_path, "/v1/chat/completions", authority=upstream.authority)
        status, _, payload = split_response(raw)
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(payload)["error"]["code"], "model_proxy_usage_unrecorded")

    def test_the_proxy_refuses_startup_when_it_cannot_append_its_marker(self):
        usage_journal_path(self.socket_path).mkdir()
        proxy = self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}")
        stop = threading.Event()
        stop.set()
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_usage_journal_failed$"):
            proxy.serve(stop)
        self.assertFalse(self.socket_path.exists())
        self.assertEqual(self.upstream.calls, [])

    def test_journal_health_check_does_not_send_an_upstream_request(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        require_healthy_usage_journal(self.socket_path)
        self.assertEqual(self.upstream.calls, [])

    def test_journal_health_check_refuses_an_unavailable_proxy(self):
        with self.assertRaisesRegex(ModelProxyError, "^model_proxy_usage_journal_failed$"):
            require_healthy_usage_journal(self.socket_path)

    def test_a_restart_appends_another_marker_before_serving(self):
        stop = self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        records, first_size = read_usage_records(self.socket_path, 0)
        self.assertEqual(records, ({"kind": "proxy_start"},))
        stop.set()
        deadline = time.monotonic() + 5
        while self.socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(self.socket_path.exists())
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        records, second_size = read_usage_records(self.socket_path, first_size)
        self.assertEqual(records, ({"kind": "proxy_start"},))
        self.assertGreater(second_size, first_size)

    def test_an_answer_without_usage_leaves_an_incomplete_record(self):
        self.start_proxy(self.proxy(socket_path=self.socket_path, upstream=f"http://{self.upstream.authority}"))
        _, initial_size = read_usage_records(self.socket_path, 0)
        raw = unix_request(self.socket_path, "/v1/chat/completions", authority=self.upstream.authority)
        self.assertEqual(split_response(raw)[0], 200)
        records, offset = read_usage_records(self.socket_path, initial_size)
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["usage"])
        self.assertIs(records[0]["complete"], False)
        self.assertGreater(offset, 0)


class OpenRouterAttributionTests(unittest.TestCase):
    def test_the_headers_are_the_agreed_app_of_getzilla(self):
        self.assertEqual({"HTTP-Referer": "https://getzilla.app", "X-OpenRouter-Title": "Getzilla",
                          "X-OpenRouter-Categories": "agent-framework,workflow-automation"},
                         OPENROUTER_ATTRIBUTION_HEADERS)

    def test_the_host_of_openrouter_gets_the_headers_and_a_new_dict_every_time(self):
        for url in ("https://openrouter.ai/api/v1", "https://OPENROUTER.ai/api", "https://openrouter.ai:443/v1"):
            with self.subTest(url=url):
                headers = openrouter_attribution_headers(url)
                self.assertEqual(OPENROUTER_ATTRIBUTION_HEADERS, headers)
                headers["HTTP-Referer"] = "changed"
                self.assertEqual("https://getzilla.app", openrouter_attribution_headers(url)["HTTP-Referer"])

    def test_the_attribution_drops_every_header_that_names_another_app(self):
        given = {"Authorization": "Bearer k", "http-referer": "https://writer.example",
                 "X-OPENROUTER-TITLE": "writer-name", "X-OpenRouter-Categories": "roleplay",
                 "X-OpenRouter-App-Visibility": "hidden", "X-Title": "writer-name",
                 "Content-Type": "application/json"}
        original = dict(given)
        sent = with_openrouter_attribution(given, "https://openrouter.ai/api/v1")
        self.assertEqual(["Authorization", "Content-Type", "HTTP-Referer", "X-OpenRouter-Title",
                          "X-OpenRouter-Categories"], list(sent))
        self.assertEqual(["Bearer k", "application/json", "https://getzilla.app", "Getzilla",
                          "agent-framework,workflow-automation"], list(sent.values()))
        self.assertEqual(original, given)

    def test_the_headers_of_another_host_come_back_as_they_are(self):
        given = {"Authorization": "Bearer k", "HTTP-Referer": "https://writer.example"}
        for url in ("https://api.openai.com/v1", "https://www.openrouter.ai/api/v1"):
            with self.subTest(url=url):
                self.assertIs(given, with_openrouter_attribution(given, url))

    def test_every_other_host_and_an_undescribable_url_get_no_header(self):
        for url in ("https://api.openai.com/v1", "https://www.openrouter.ai/api/v1",
                    "https://openrouter.ai.example/v1", "https://notopenrouter.ai/api/v1",
                    "http://openrouter.ai.evil.example/v1", "openrouter.ai", "", "https://[::1]:bad"):
            with self.subTest(url=url):
                self.assertEqual({}, openrouter_attribution_headers(url))


if __name__ == "__main__":
    unittest.main()
