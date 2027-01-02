"""Regression tests for the ordinary model writer."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from factory.tests import packet_fixture as fixture
from getzilla_factory import packet_client
from getzilla_factory.writer_confine import BubblewrapConfine, WriterSpec
from getzilla_factory.model_writer import _ProxySocketConfine


class PacketClientTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo, self.tree, self.home = (self.root / p for p in ("repo", "tree", "home"))
        for path in (self.repo, self.tree, self.home):
            path.mkdir()
        (self.repo / ".git").mkdir()
        (self.tree / ".git").touch()
        (self.tree / "answer.py").write_text("value = 1\n")
        (self.tree / "private").write_text("private other file")
        self.paths = ["answer.py"]
        self.task = {"prompt": "Increase the value", "parent_results": [{"value": "private parent"}],
                     "packet": {"role": "writer", "repository_id": "Dimkox/Getzilla",
                                "capability_policy": {"allowed_paths": self.paths},
                                "provider": {"model_id": packet_client.MODEL, "adapter_id": packet_client.CLIENT},
                                "limits": {"max_output_bytes": 4096}}}
        self.reply = {"model": packet_client.MODEL, "choices": [{"finish_reason": "stop",
                      "message": {"content": json.dumps({"edits": [
                          {"path": "answer.py", "old": "value = 1", "new": "value = 2"}]})}}]}

    def run_client(self, paths=None):
        with patch.object(packet_client, "request", return_value=self.reply) as call:
            packet_client.apply(self.task, self.paths if paths is None else paths, root=self.tree)
            return call

    def retry_task(self, seconds=500):
        import time

        self.task["packet"]["limits"]["wall_seconds"] = 600
        self.task["packet"]["plan"] = {"stages": [
            {"name": "prepare", "wall_seconds": 30},
            {"name": "invoke", "wall_seconds": 510},
            {"name": "collect", "wall_seconds": 30},
            {"name": "finalize", "wall_seconds": 30},
        ]}
        self.task["deadline_monotonic"] = time.monotonic() + seconds

    def bad_json_reply(self):
        return dict(self.reply, choices=[dict(finish_reason="stop",
                    message=dict(content="INCORRECT RESPONSE NOT TO ECHO"))])

    def test_json_refusal_retries_once_and_applies_valid_reply(self):
        self.retry_task()
        with patch.object(packet_client, "request", side_effect=[self.bad_json_reply(), self.reply]) as call:
            packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(call.call_args_list[0].args, call.call_args_list[1].args)
        self.assertEqual(call.call_args_list[0].kwargs, {})
        self.assertEqual(call.call_args_list[1].kwargs, {"retry": "json"})
        self.assertNotIn("INCORRECT RESPONSE", str(call.call_args_list))
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 2\n")

    def test_explicit_refusal_field_is_reported_without_format_retry(self):
        self.retry_task()
        refused = dict(self.reply, choices=[dict(finish_reason="stop",
                       message=dict(content=None, refusal="private refusal"))])
        with patch.object(packet_client, "request", side_effect=[refused, self.reply]) as call:
            with self.assertRaises(packet_client.Refusal) as failure:
                packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(failure.exception.wire_code, "answer_not_json_refusal_field")
        call.assert_called_once()
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_two_non_json_answers_refuse_without_edit(self):
        self.retry_task()
        bad = self.bad_json_reply()
        with patch.object(packet_client, "request", side_effect=[bad, bad]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^answer_not_json$"):
                packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def semantic_reply(self, old=" ", new="number"):
        return dict(self.reply, choices=[dict(finish_reason="stop", message=dict(content=json.dumps(
            {"edits": [{"path": "answer.py", "old": old, "new": new}]})))])

    def test_an_edit_that_does_not_apply_is_asked_once_again_and_then_applied(self):
        # The first answer is valid JSON, but its old text occurs twice (the file is "value = 1"):
        # the model is asked once more with the fixed hint, the second answer is applied in full.
        self.retry_task()
        with patch.object(packet_client, "request", side_effect=[self.semantic_reply(), self.reply]) as call:
            packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(call.call_args_list[1].kwargs, {"retry": "semantic"})
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 2\n")

    def test_a_missing_old_text_is_asked_once_again_too(self):
        self.retry_task()
        with patch.object(packet_client, "request", side_effect=[self.semantic_reply(old="absent"), self.reply]) as call:
            packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 2\n")

    def test_two_answers_whose_edits_do_not_apply_refuse_without_a_write(self):
        self.retry_task()
        with patch.object(packet_client, "request", side_effect=[self.semantic_reply(), self.semantic_reply("no")]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^non_unique_edit$"):
                packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_json_and_semantic_failures_share_one_retry(self):
        self.retry_task()
        bad = self.bad_json_reply()
        for first, second, expected in ((bad, self.semantic_reply(), "non_unique_edit"),
                                        (self.semantic_reply(), bad, "non_unique_edit"),
                                        (self.semantic_reply(), dict(self.reply, model="vendor/other:free"),
                                         "model_id_mismatch")):
            with self.subTest(expected=expected), patch.object(packet_client, "request",
                                                               side_effect=[first, second]) as call:
                with self.assertRaisesRegex(packet_client.Refusal, "^" + expected + "$"):
                    packet_client.apply(self.task, self.paths, root=self.tree)
                self.assertEqual(call.call_count, 2)
                self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_a_valid_first_answer_is_one_call(self):
        self.retry_task()
        self.assertEqual(len(self.run_client().call_args_list), 1)

    def test_the_semantic_retry_needs_the_time_of_its_own_request(self):
        self.retry_task(seconds=359)
        with patch.object(packet_client, "request", side_effect=[self.semantic_reply()]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^non_unique_edit$"):
                packet_client.apply(self.task, self.paths, root=self.tree)
        call.assert_called_once()
        sources = {"answer.py": "a" * 70000}
        self.retry_task(seconds=599)
        with patch.object(packet_client, "request", side_effect=[self.semantic_reply()]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^non_unique_edit$"):
                packet_client._request_edits(self.task, sources)
        self.assertEqual(call.call_count, 1)

    def test_the_semantic_hint_is_one_fixed_sentence_and_nothing_of_the_answer(self):
        import socket

        raw = json.dumps(self.reply).encode()
        response = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(raw)).encode() + b"\r\n\r\n" + raw
        with patch.object(socket, "socket") as sock:
            client = sock.return_value.__enter__.return_value
            client.makefile.return_value.__enter__.return_value.read.return_value = response
            packet_client.request("same task", {"answer.py": "value = 1"})
            packet_client.request("same task", {"answer.py": "value = 1"}, retry="semantic")
            sent = [json.loads(c.args[0].split(b"\r\n\r\n", 1)[1]) for c in client.sendall.call_args_list]
        self.assertEqual(sent[0]["model"], sent[1]["model"])
        self.assertEqual(sent[0]["messages"][1], sent[1]["messages"][1])
        hint = sent[1]["messages"][0]["content"]
        self.assertEqual(hint, sent[0]["messages"][0]["content"] + packet_client.RETRY_HINTS["semantic"])
        self.assertNotIn("value", hint.split("listed files.")[1])
        # The live refusal of #1337 (2027-01-02): the task showed its code with four extra leading
        # spaces and the model copied that indentation into its old texts. Both the first request
        # and the retry name the rule: the indentation of the listed file contents decides.
        for content in (sent[0]["messages"][0]["content"], hint):
            self.assertIn("extra indentation", content)
            self.assertIn("listed file contents", content)
        # The live refusal of generation 6 of #1337 (2027-01-02, read from the archived raw answer):
        # the model wrote every newline of an old text as the two characters backslash and n, so
        # the old text did not occur in the file. The first request names the JSON escape.
        first = sent[0]["messages"][0]["content"]
        self.assertIn("A newline inside old or new is the JSON escape \\n (one backslash, then n)", first)
        self.assertIn("Do not write backslash backslash n for a newline", first)

    def test_one_bad_edit_among_several_refuses_the_whole_answer_until_it_applies(self):
        (self.tree / "other.py").write_text("alpha\n")
        self.paths = ["answer.py", "other.py"]
        self.task["packet"]["capability_policy"]["allowed_paths"] = self.paths
        both = dict(self.reply, choices=[dict(finish_reason="stop", message=dict(content=json.dumps({"edits": [
            {"path": "answer.py", "old": "value = 1", "new": "value = 2"},
            {"path": "other.py", "old": "omega", "new": "beta"}]})))])

        def good(new):
            return dict(both, choices=[dict(finish_reason="stop", message=dict(content=json.dumps({"edits": [
                {"path": "answer.py", "old": "value = 1", "new": new},
                {"path": "other.py", "old": "alpha", "new": "beta"}]})))])
        self.retry_task()
        with patch.object(packet_client, "request", side_effect=[both, good("value = 3")]) as call:
            packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(((self.tree / "answer.py").read_text(), (self.tree / "other.py").read_text()),
                         ("value = 3\n", "beta\n"))
        (self.tree / "answer.py").write_text("value = 1\n")
        (self.tree / "other.py").write_text("alpha\n")
        for second in (both, good("x" * 5000)):
            with self.subTest(second=second), patch.object(packet_client, "request", side_effect=[both, second]) as call:
                with self.assertRaisesRegex(packet_client.Refusal, "^non_unique_edit$|^output_too_large$"):
                    packet_client.apply(self.task, self.paths, root=self.tree)
                self.assertEqual(call.call_count, 2)
                self.assertEqual(((self.tree / "answer.py").read_text(), (self.tree / "other.py").read_text()),
                                 ("value = 1\n", "alpha\n"))

    def test_retry_transport_failure_preserves_first_refusal(self):
        self.retry_task()
        with patch.object(packet_client, "request", side_effect=[self.bad_json_reply(), OSError("private")]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^answer_not_json$") as caught:
                packet_client.apply(self.task, self.paths, root=self.tree)
            self.assertEqual(caught.exception.wire_code, "answer_not_json_retry_transport")
        self.assertEqual(call.call_count, 2)
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_retry_keeps_only_known_response_diagnostics(self):
        self.retry_task()
        for detail in ("response_http_504", "response_timeout", "response_invalid",
                       "response_transport_failed", "response_http_600", "private", "invalid_edits"):
            expected = ("answer_not_json_retry_transport"
                        if detail in {"response_http_600", "private", "invalid_edits"} else detail)
            failure = packet_client.Refusal(detail)
            with self.subTest(detail=detail), patch.object(
                    packet_client, "request", side_effect=[self.bad_json_reply(), failure]) as call:
                with self.assertRaisesRegex(packet_client.Refusal, "^answer_not_json$") as caught:
                    packet_client.apply(self.task, self.paths, root=self.tree)
                self.assertEqual(call.call_count, 2)
                self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")
                self.assertEqual(caught.exception.wire_code, expected)

    def test_retry_error_envelope_preserves_first_refusal(self):
        self.retry_task()
        for second in ({"error": {"message": "private transport output"}}, None):
            with self.subTest(second=second), patch.object(
                    packet_client, "request", side_effect=[self.bad_json_reply(), second]) as call:
                with self.assertRaisesRegex(packet_client.Refusal, "^answer_not_json$") as caught:
                    packet_client.apply(self.task, self.paths, root=self.tree)
                self.assertEqual(caught.exception.wire_code, "answer_not_json_retry_envelope")
            self.assertEqual(call.call_count, 2)
            self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_retry_request_changes_only_fixed_system_sentence(self):
        import socket

        raw = json.dumps(self.reply).encode()
        response = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(raw)).encode() + b"\r\n\r\n" + raw
        with patch.object(socket, "socket") as sock:
            client = sock.return_value.__enter__.return_value
            client.makefile.return_value.__enter__.return_value.read.return_value = response
            packet_client.request("same task", {"answer.py": "value = 1"})
            packet_client.request("same task", {"answer.py": "value = 1"}, retry=True)
            sent = [json.loads(c.args[0].split(b"\r\n\r\n", 1)[1]) for c in client.sendall.call_args_list]
            self.assertEqual(client.settimeout.call_count, 2)
            self.assertEqual(client.connect.call_count, 2)
        self.assertEqual(sent[0]["model"], sent[1]["model"])
        self.assertEqual(sent[0]["messages"][1], sent[1]["messages"][1])
        self.assertEqual(sent[1]["messages"][0]["content"], sent[0]["messages"][0]["content"]
                         + " The response must be a JSON object only, without explanation.")

    def test_socket_budget_scales_with_serialized_request_size(self):
        import socket

        raw = json.dumps(self.reply).encode()
        response = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(raw)).encode() + b"\r\n\r\n" + raw
        with patch.object(socket, "socket") as sock:
            client = sock.return_value.__enter__.return_value
            client.makefile.return_value.__enter__.return_value.read.return_value = response
            packet_client.request("task", {"answer.py": ""})
            baseline = len(client.sendall.call_args.args[0].split(b"\r\n\r\n", 1)[1])
            for size, expected in ((16384, 330), (16385, 450), (32768, 450), (32769, 570),
                                   (43 * 1024, 570), (65536, 570), (400000, 570)):
                with self.subTest(size=size):
                    packet_client.request("task", {"answer.py": "a" * (size - baseline)})
                    body = client.sendall.call_args.args[0].split(b"\r\n\r\n", 1)[1]
                    self.assertEqual(len(body), size)
                    self.assertEqual(client.settimeout.call_args.args, (expected,))

    def test_packet_client_http_statuses_cross_only_closed_writer_boundary(self):
        import hashlib
        import socket
        from getzilla_factory import local_writer
        with patch.object(socket, "socket") as sock:
            client = sock.return_value.__enter__.return_value
            stream = client.makefile.return_value.__enter__.return_value
            for status in (201, 206, 301, 307, 400, 401, 403, 410, 411, 412, 413, 414, 415,
                           429, 500, 502, 503, 504, 599):
                with self.subTest(status=status):
                    stream.read.return_value = (
                        f"HTTP/1.1 {status} private status\r\nContent-Length: 18\r\n\r\nprivate diagnostic".encode()
                    )
                    code = f"response_http_{status}"
                    with self.assertRaisesRegex(packet_client.Refusal, f"^{code}$"):
                        packet_client.request("task", {"answer.py": ""})
                    self.assertIn(code, packet_client.REFUSAL_CODES)
                    digest = hashlib.sha256((code + "\n").encode()).hexdigest()
                    self.assertEqual(local_writer._PACKET_REFUSALS.get(digest), code)
            stream.read.return_value = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}"
            with self.assertRaisesRegex(packet_client.Refusal, "^response_invalid$"):
                packet_client.request("task", {"answer.py": ""})
            stream.read.side_effect = TimeoutError("private")
            with self.assertRaisesRegex(packet_client.Refusal, "^response_timeout$"):
                packet_client.request("task", {"answer.py": ""})

    def test_retry_reserves_exact_larger_request_budget_and_finalization(self):
        sources = {"answer.py": "a" * 70000}
        self.retry_task(seconds=599)
        with patch.object(packet_client, "request", side_effect=[self.bad_json_reply(), self.reply]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^answer_not_json$"):
                packet_client._request_edits(self.task, sources)
        call.assert_called_once()
        self.retry_task(seconds=631)
        self.task["packet"]["limits"]["wall_seconds"] = 700
        self.task["packet"]["plan"]["stages"][1]["wall_seconds"] = 610
        # The second answer must apply to these sources: "ba" occurs once in the file of 70 000 letters.
        sources = {"answer.py": "b" + "a" * 69999}
        self.task["packet"]["limits"]["max_output_bytes"] = 100000
        fitting = dict(self.reply, choices=[dict(finish_reason="stop", message=dict(content=json.dumps({"edits": [
            {"path": "answer.py", "old": "ba", "new": "ca"}]})))])
        with patch.object(packet_client, "request", side_effect=[self.bad_json_reply(), fitting]) as call:
            self.assertEqual(len(packet_client._request_edits(self.task, sources)), 1)
        self.assertEqual(call.call_count, 2)

    def test_retry_rejects_different_actual_free_model(self):
        self.retry_task()
        other = dict(self.reply, model="nvidia/nemotron-3.5-super-vl:free")
        with patch.object(packet_client, "request", side_effect=[self.bad_json_reply(), other]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^model_id_mismatch$"):
                packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_retry_uses_second_edit_refusal_without_third_request(self):
        self.retry_task()
        second = dict(self.reply, choices=[dict(finish_reason="stop",
                    message=dict(content='{"edits":[]}'))])
        with patch.object(packet_client, "request", side_effect=[self.bad_json_reply(), second]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^invalid_edits$"):
                packet_client.apply(self.task, self.paths, root=self.tree)
        self.assertEqual(call.call_count, 2)
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_retry_needs_remaining_wall_and_check_budget(self):
        self.retry_task(seconds=359)
        with patch.object(packet_client, "request", side_effect=[self.bad_json_reply()]) as call:
            with self.assertRaisesRegex(packet_client.Refusal, "^answer_not_json$"):
                packet_client.apply(self.task, self.paths, root=self.tree)
        call.assert_called_once()

    def test_other_refusals_do_not_retry_even_with_time(self):
        self.retry_task()

        def choices(content, reason="stop"):
            return [dict(finish_reason=reason, message=dict(content=content))]

        for expected, response in (
            ("model_id_mismatch", dict(self.reply, model="vendor/model")),
            ("finish_reason_not_stop", dict(self.reply, choices=choices("{}", "length"))),
            ("invalid_edits", dict(self.reply, choices=choices('{"edits":[]}'))),
            ("edit_target_invalid", dict(self.reply, choices=choices('{"edits":[{"path":"private","old":"x","new":"y"}]}'))),
            ("model_response_unavailable", OSError("transport")),
        ):
            with self.subTest(expected=expected), patch.object(packet_client, "request", side_effect=[response]) as call:
                with self.assertRaisesRegex(packet_client.Refusal, "^" + expected + "$"):
                    packet_client.apply(self.task, self.paths, root=self.tree)
                call.assert_called_once()
                self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")

    def test_only_named_file_and_task_prompt_reach_model(self):
        call = self.run_client()
        call.assert_called_once()
        self.assertIn("value = 1", str(call.call_args))
        self.assertNotIn("private", str(call.call_args))
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 2\n")

    def test_free_response_model_and_one_optional_json_fence(self):
        message = self.reply["choices"][0]["message"]
        raw = message["content"]
        for model in (packet_client.MODEL, "nvidia/nemotron-3.5-super-vl:free", "a/" + "b" * 121 + ":free"):
            for content in (raw, f"```json\n{raw}\n```", f"\n```\r\n{raw}\r\n```\n"):
                with self.subTest(model=model, content=content):
                    self.reply["model"] = model
                    message["content"] = content
                    (self.tree / "answer.py").write_text("value = 1\n", encoding="utf-8")
                    self.run_client().assert_called_once()
                    self.assertEqual((self.tree / "answer.py").read_bytes(), b"value = 2\n")

    def test_rejects_prose_multiple_blocks_and_model_variants(self):
        message = self.reply["choices"][0]["message"]
        raw = message["content"]
        block = f"```json\n{raw}\n```"
        for content in ("prefix\n" + block, block + "\nextra", block + "\n" + block,
                        f"```js\n{raw}\n```", f"```\n{raw} extra\n```", raw + raw, f"```{raw}```"):
            message["content"] = content
            with self.subTest(content=content), self.assertRaisesRegex(ValueError, "^answer_not_json$"):
                self.run_client()
        message["content"] = raw
        for model in (packet_client.MODEL.removesuffix(":free"), "a/B:free", "recursive/flint-v1.1:paid",
                      "missing-provider:free", "a/b/c:free", "a/_b:free", "a/b:free\n", "a/b x:free",
                      "a/" + "b" * 122 + ":free", None, ["a/b:free"]):
            self.reply["model"] = model
            with self.subTest(model=model), self.assertRaisesRegex(ValueError, "^model_id_mismatch$"):
                self.run_client()
        self.assertEqual((self.tree / "answer.py").read_bytes(), b"value = 1\n")

    def test_raw_and_fenced_json_reject_duplicate_keys_and_nonstandard_constants(self):
        message = self.reply["choices"][0]["message"]
        raw = message["content"]
        for invalid in ('{"edits":[],' + raw[1:], raw.replace('"path":', '"path":"private","path":'),
                        '{"edits":[NaN]}', '{"edits":[Infinity]}', '{"edits":[-Infinity]}'):
            for content in (invalid, f"```json\n{invalid}\n```", f"```\n{invalid}\n```"):
                message["content"] = content
                with self.subTest(content=content), self.assertRaisesRegex(ValueError, "^answer_not_json$"):
                    self.run_client()
        self.assertEqual((self.tree / "answer.py").read_bytes(), b"value = 1\n")

    def test_closed_json_diagnostics_keep_generic_refusal_and_exact_wire_codes(self):
        import hashlib
        from getzilla_factory import local_writer

        for reason, message in (
            ("content_missing", None),
            ("content_missing", {"content": 42}),
            ("content_empty", {"content": " \t\r\n"}),
            ("refusal_field", {"content": None, "refusal": "private text"}),
            ("reasoning_only", {"reasoning": "private text"}),
            ("bad_fence", {"content": '```js\n{}\n```'}),
            ("syntax", {"content": "private text"}),
            ("duplicate_key", {"content": '{"edits":[],"edits":[]}'}),
            ("invalid_constant", {"content": '{"edits":[NaN]}'}),
            ("recursion", {"content": "[" * 10000 + "]" * 10000}),
        ):
            with self.subTest(reason=reason):
                response = dict(self.reply, choices=[dict(finish_reason="stop", message=message)])
                with self.assertRaisesRegex(packet_client.Refusal, "^answer_not_json$") as caught:
                    packet_client._edits(response)
                code = "answer_not_json_" + reason
                self.assertEqual(caught.exception.wire_code, code)
                digest = hashlib.sha256((code + "\n").encode()).hexdigest()
                self.assertEqual(local_writer._PACKET_REFUSALS[digest], code)
        legacy_digest = hashlib.sha256(b"answer_not_json\n").hexdigest()
        self.assertEqual(local_writer._PACKET_REFUSALS[legacy_digest], "answer_not_json")

    def test_cli_writes_only_the_fixed_refusal_code(self):
        import io
        import sys

        def reply(content):
            return dict(self.reply, choices=[dict(finish_reason="stop", message=dict(content=content))])

        def edit(**changes):
            item = dict(path="answer.py", old="value", new="updated")
            return reply(json.dumps({"edits": [dict(item, **changes)]}))

        for reason, response in (
            ("model_response_unavailable", OSError("private output")),
            ("model_id_mismatch", dict(self.reply, model="private output")),
            ("finish_reason_not_stop", dict(self.reply, choices=[dict(finish_reason="private output")])),
            ("answer_not_json_syntax", reply("private output")),
            ("invalid_edits", reply('{"edits":["private output"]}')),
            ("edit_target_invalid", edit(path="private")),
            ("non_unique_edit", edit(old="private output")),
            ("output_too_large", edit(new="x" * 4097)),
            ("scope_mismatch", self.reply),
        ):
            proxy = "private output" if reason == "scope_mismatch" else packet_client.PROXY
            with self.subTest(reason=reason), patch.object(sys, "argv", ["client", proxy, *self.paths]), \
                    patch.object(Path, "cwd", return_value=self.tree), \
                    patch.object(sys, "stdin", io.StringIO(json.dumps(self.task))), \
                    patch.object(sys, "stderr", io.StringIO()) as stderr, \
                    patch.object(packet_client, "request", side_effect=[response]) as request:
                self.assertEqual(packet_client.main(), 1)
                self.assertEqual(stderr.getvalue(), reason + "\n")
                self.assertEqual(request.call_count, int(reason != "scope_mismatch"))
                self.assertEqual((self.tree / "answer.py").read_bytes(), b"value = 1\n")

    def test_cli_names_packet_read_and_size_errors_with_their_own_codes(self):
        import io
        import sys

        def refuse(paths):
            self.task["packet"]["capability_policy"]["allowed_paths"] = paths
            with patch.object(sys, "argv", ["client", packet_client.PROXY, *paths]), \
                    patch.object(Path, "cwd", return_value=self.tree), \
                    patch.object(sys, "stdin", io.StringIO(json.dumps(self.task))), \
                    patch.object(sys, "stderr", io.StringIO()) as stderr, \
                    patch.object(packet_client, "request") as request:
                self.assertEqual(packet_client.main(), 1)
                request.assert_not_called()
            # One line: the code alone reaches the writer log.
            self.assertEqual(stderr.getvalue().count("\n"), 1)
            return stderr.getvalue().removesuffix("\n")

        (self.tree / "second.py").write_text("x" * packet_client.LIMIT)
        (self.tree / "third.py").write_text("x" * packet_client.LIMIT)
        (self.tree / "big.py").write_text("x" * (packet_client.LIMIT + 1))
        (self.tree / "binary.py").write_bytes(b"\xff\xfe\x00")
        (self.tree / "dir").mkdir()
        (self.tree / "link.py").symlink_to("answer.py")
        (self.tree / "alias.py").hardlink_to(self.tree / "answer.py")
        for paths, code in (
            (["absent"], "packet_file_unavailable"),
            (["dir"], "packet_file_unavailable"),
            (["link.py"], "packet_file_unavailable"),
            (["alias.py"], "packet_file_unavailable"),
            (["binary.py"], "packet_file_unavailable"),
            (["big.py"], "packet_too_large"),
            (["second.py", "third.py"], "packet_too_large"),
        ):
            with self.subTest(paths=paths):
                self.assertEqual(refuse(paths), code)
        (self.tree / "alias.py").unlink()
        self.assertEqual((self.tree / "answer.py").read_bytes(), b"value = 1\n")

    def test_oversized_request_is_refused_before_the_socket_opens(self):
        import io
        import socket
        import sys
        task = dict(self.task, prompt="x" * (4 * packet_client.LIMIT + 1))
        with patch.object(socket, "socket", side_effect=AssertionError("socket opened")) as connect, \
                patch.object(sys, "argv", ["client", packet_client.PROXY, *self.paths]), \
                patch.object(Path, "cwd", return_value=self.tree), \
                patch.object(sys, "stdin", io.StringIO(json.dumps(task))), \
                patch.object(sys, "stderr", io.StringIO()) as stderr:
            self.assertEqual(packet_client.main(), 1)
        # The size check comes first: nothing is sent, and the fixed code alone reaches the writer log.
        connect.assert_not_called()
        self.assertEqual(stderr.getvalue(), "request_too_large\n")
        self.assertEqual((self.tree / "answer.py").read_bytes(), b"value = 1\n")

    def test_file_lost_after_validation_is_packet_file_unavailable(self):
        import io
        import sys
        real_stat = Path.stat

        def lost_after_check(path, *args, **kwargs):
            # files() checks the file through lstat(); the size sum of apply() uses stat().
            if kwargs.get("follow_symlinks") is False:
                return real_stat(path, *args, **kwargs)
            raise FileNotFoundError("gone")

        with patch.object(Path, "stat", lost_after_check), \
                patch.object(sys, "argv", ["client", packet_client.PROXY, *self.paths]), \
                patch.object(Path, "cwd", return_value=self.tree), \
                patch.object(sys, "stdin", io.StringIO(json.dumps(self.task))), \
                patch.object(sys, "stderr", io.StringIO()) as stderr, \
                patch.object(packet_client, "request") as request:
            self.assertEqual(packet_client.main(), 1)
            request.assert_not_called()
        self.assertEqual(stderr.getvalue(), "packet_file_unavailable\n")

    def test_every_refusal_code_crosses_the_writer_boundary(self):
        from getzilla_factory import local_writer
        self.assertEqual(set(local_writer._PACKET_REFUSALS.values()), set(packet_client.REFUSAL_CODES))

    def test_broken_reply_or_second_unauthorized_change_leaves_files_untouched(self):
        edits = json.loads(self.reply["choices"][0]["message"]["content"])["edits"]
        for bad in (edits + [dict(edits[0], path="private")], [dict(edits[0], old="missing")], [], edits * 2):
            self.reply["choices"][0]["message"]["content"] = json.dumps({"edits": bad})
            with self.assertRaises(ValueError):
                self.run_client()
            self.assertEqual((self.tree / "answer.py").read_text(), "value = 1\n")
            self.assertEqual((self.tree / "private").read_text(), "private other file")

    def test_packet_budget_and_overlapping_matches(self):
        self.task["packet"]["limits"]["max_output_bytes"] = 2
        with self.assertRaises(ValueError):
            self.run_client()
        self.task["packet"]["limits"]["max_output_bytes"] = 4096
        (self.tree / "answer.py").write_text("aaa")
        self.reply["choices"][0]["message"]["content"] = json.dumps({
            "edits": [{"path": "answer.py", "old": "aa", "new": "X"}]})
        with self.assertRaises(ValueError):
            self.run_client()
        self.assertEqual((self.tree / "answer.py").read_text(), "aaa")

    def test_no_sensitive_file_can_enter_a_mount(self):
        for path in ("secrets/sample.txt", "app/credentials/x", "service.env", "id_rsa", "c/.kube/config"):
            (self.tree / path).parent.mkdir(exist_ok=True, parents=True)
            (self.tree / path).touch()
            with self.subTest(path=path), self.assertRaises(ValueError):
                packet_client.files(self.tree, [path])

    def test_wrong_file_list_role_or_model_is_refused(self):
        with patch.object(packet_client, "request") as call:
            for names in (["private"], [], ["answer.py", "private"]):
                with self.assertRaises(ValueError):
                    packet_client.apply(self.task, names, root=self.tree)
            for bad in ({"role": "reader"}, {"repository_id": "unapproved"}, {"provider": {"model_id": "paid"}},
                        {"provider": {"model_id": packet_client.MODEL.removesuffix(":free"),
                                      "adapter_id": packet_client.CLIENT}},
                        {"provider": {"model_id": "nvidia/nemotron-3.5-super-vl:free",
                                      "adapter_id": packet_client.CLIENT}},
                        {"provider": {"model_id": packet_client.MODEL, "adapter_id": "other"}}):
                with patch.dict(self.task["packet"], bad), self.assertRaises(ValueError):
                    packet_client.apply(self.task, self.paths, root=self.tree)
            call.assert_not_called()
        self.reply["model"] = "paid"
        with self.assertRaises(ValueError):
            self.run_client()

    def test_confined_files_are_exact_and_checks_have_no_socket(self):
        spec = WriterSpec(self.repo, self.tree, self.home, packet_files=tuple(self.paths))
        proxy = self.root / "proxy"
        tool = self.root / "client"
        proxy.touch()
        tool.touch()
        base = object.__new__(BubblewrapConfine)
        base.identity = "fixture"
        boundary = _ProxySocketConfine(base, proxy, (tool,), packet_only=True)
        args = boundary.command(spec)
        self.assertIn(str(proxy), args)
        self.assertIn(str(tool), args)
        self.assertIn(str(self.tree / "answer.py"), args)
        self.assertNotIn(str(self.repo / ".git"), args)
        self.assertNotIn(str(self.tree), args)
        self.assertNotIn(str(self.home), args)
        checks = boundary.command(WriterSpec(self.repo, self.tree, self.home, checking=True))
        self.assertNotIn(str(proxy), checks)
        self.assertNotIn(str(tool), checks)
        self.assertEqual(checks[checks.index(str(self.tree)) - 1], "--ro-bind")
        self.assertNotIn(str(self.home), checks)
        self.assertNotIn(str(self.repo / ".git"), checks)

    def test_packet_checker_dependency_mount_is_read_only_and_not_in_writer(self):
        proxy = self.root / "proxy"
        proxy.touch()
        dep = self.root / "dependency"
        dep.mkdir()
        dest = Path("/usr/local/lib/python3.12/dist-packages/example")
        base = object.__new__(BubblewrapConfine)
        base.identity = "fixture"
        base._checker_mounts = ((dep, dest),)
        boundary = _ProxySocketConfine(base, proxy, packet_only=True)
        writer = boundary.command(WriterSpec(self.repo, self.tree, self.home, packet_files=tuple(self.paths)))
        self.assertNotIn(str(dep), writer)
        checks = boundary.command(WriterSpec(self.repo, self.tree, self.home, checking=True))
        index = checks.index(str(dep))
        self.assertEqual(("--ro-bind", str(dep), str(dest)), checks[index - 1:index + 2])
        self.assertNotIn(str(proxy), checks)
        self.assertNotIn(str(self.home), checks)
        self.assertLess(checks.index(str(dest)), checks.index("--remount-ro"))
        base._checker_mounts = ((self.tree, dest),)
        with self.assertRaises(ValueError):
            boundary.command(WriterSpec(self.repo, self.tree, self.home, checking=True))

    def test_boundary_refuses_missing_directory_link_and_traversal(self):
        (self.tree / "link").symlink_to("private")
        (self.tree / "dir").mkdir()
        (self.tree / "alias").hardlink_to(self.tree / "private")
        (self.tree / ".env").touch()
        (self.tree / "key.pem").touch()
        for paths in ((), ("dir",), ("link",), ("alias",), ("../home",), (".git",), ("absent",), ("/etc",),
                      (".env",), ("key.pem",)):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                packet_client.files(self.tree, paths)

    def test_confined_client_reads_only_named_input_on_linux(self):
        import subprocess
        if not BubblewrapConfine._binary.is_file():
            with self.assertRaises(ValueError):
                BubblewrapConfine()
            self.skipTest("bubblewrap unavailable")
        boundary = BubblewrapConfine()
        prerequisite = subprocess.run([str(boundary._binary), "--unshare-user", "--ro-bind", "/usr", "/usr",
                                       "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                                       "--", "/usr/bin/true"], capture_output=True, timeout=10)
        if prerequisite.returncode and b"Operation not permitted" in prerequisite.stderr:
            self.assertIn(b"bwrap:", prerequisite.stderr)
            self.skipTest("user namespaces unavailable")
        self.assertEqual(prerequisite.returncode, 0, prerequisite.stderr)
        nested = self.tree / "src/pkg"
        nested.mkdir(parents=True)
        (nested / "visible.py").write_text("yes")
        (nested / "private.py").write_text("no")
        spec = WriterSpec(self.repo, self.tree, self.home, packet_files=(*self.paths, "src/pkg/visible.py"))
        probe = subprocess.run([*boundary.command(spec), "/usr/bin/python3", "-IBS", "-"], cwd=self.tree,
                               capture_output=True, timeout=10, input=b"""
from pathlib import Path
assert Path.cwd() == Path('/work')
assert not Path('private').exists() and not Path('.git').exists()
assert not Path('/proc/1/root/work/private').exists()
assert Path('src/pkg/visible.py').read_text() == 'yes'
assert not Path('src/pkg/private.py').exists()
assert Path('answer.py').read_text().strip() == 'value = 1'
Path('answer.py').write_text('value = 2')
""")
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertEqual((self.tree / "answer.py").read_text(), "value = 2")
        self._round_trip(boundary, WriterSpec(self.repo, self.tree, self.home, packet_files=tuple(self.paths)))

    def _round_trip(self, boundary, spec):
        import socket
        import subprocess
        from concurrent.futures import ThreadPoolExecutor
        from factory.tests.test_execution_contracts import valid_packet
        from getzilla_factory.execution_contracts import TaskPacketV1

        packet = valid_packet()
        packet["provider"].update(model_id=packet_client.MODEL, adapter_id=packet_client.CLIENT)
        packet["repository_id"] = "Dimkox/Getzilla"
        packet["capability_policy"]["allowed_paths"] = self.paths
        self.task["packet"] = TaskPacketV1.from_dict(packet).to_dict()
        (self.tree / "answer.py").write_text("value = 1")
        tool = Path(packet_client.__file__).resolve()
        proxy = self.root / "fixture.sock"
        wrapper = _ProxySocketConfine(boundary, proxy, (tool,), packet_only=True)

        def respond(server):
            conn, _ = server.accept()
            with conn, conn.makefile("rb") as stream:
                conn.settimeout(5)
                self.assertEqual(stream.readline(), b"POST /chat/completions HTTP/1.1\r\n")
                headers = dict(line.split(b": ", 1) for line in iter(stream.readline, b"\r\n"))
                self.assertEqual(headers[b"Host"], b"127.0.0.1:18791\r\n")
                question = json.loads(stream.read(int(headers[b"Content-Length"])))
                body = json.dumps(dict(self.reply, model="nvidia/nemotron-3.5-super-vl:free")).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                return question

        with socket.socket(socket.AF_UNIX) as server, ThreadPoolExecutor(1) as pool:
            server.bind(str(proxy))
            server.listen(1)
            server.settimeout(5)
            request = pool.submit(respond, server)
            args = list(wrapper.command(spec))
            # Mount only the test socket at the in-sandbox endpoint.
            args[args.index(str(proxy)) + 1] = packet_client.PROXY
            result = subprocess.run([*args, "/usr/bin/python3", "-IBS", str(tool), packet_client.PROXY, *self.paths],
                                    cwd=self.tree, input=json.dumps(self.task).encode(), capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("private", str(request.result()))
            self.assertEqual(request.result()["model"], "recursive/flint-v1.1:free")
        checks = wrapper.command(WriterSpec(self.repo, self.tree, self.home, checking=True))
        result = subprocess.run([*checks, "/usr/bin/python3", "-IBS", "-"], cwd=self.tree, capture_output=True,
                                timeout=10, input=b"""
from pathlib import Path
assert not Path('/run/getzilla-factory-model-proxy/model.sock').exists()
assert Path('answer.py').read_text() == 'value = 2'
try:
    Path('private').write_text('changed')
except OSError:
    pass
else:
    raise AssertionError('check has write access')
""")
        self.assertEqual(result.returncode, 0, result.stderr)

    def _intake(self):
        from dataclasses import asdict, replace
        from getzilla_factory import packet_scope
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory.github_intake import _project
        from getzilla_factory.github_intake_context import PLANNING_MARKER

        projection = _project("dimkox/getzilla", dict(number=857, title=fixture.TITLE, body=fixture.BODY,
                              labels=[dict(name="factory")], user=dict(login="Dimkox", id=4751099), state="open"))
        digest = projection.source_digest
        base = "1" * 40
        self.issue = replace(projection, owner_label=fixture.LABEL)
        revision = dict(repository_id="Dimkox/Getzilla", source_type="github_issue_projection",
                    source_id="dimkox/getzilla/issues/857", source_digest=digest,
                    route_id="github-" + digest[:12], change_id="issue-857-" + digest[:8],
                    acceptance_ids=sorted(projection.plan.acceptance), exact_base_sha=base, exact_head_sha=base,
                    spec_digest=canonical_digest(dict(planning=PLANNING_MARKER, exact_base_sha=base,
                                                     source_digest=digest, plan=asdict(projection.plan),
                                                     packet_version=2, owner_label=fixture.LABEL)))
        saved = dict(revision, architecture=dict(architecture_digest="4" * 64),
                     governance=dict(governance_digest="5" * 64), policy_digest="6" * 64)
        self.enterContext(patch.object(packet_scope, "read_admissions", return_value=((self.issue, saved),)))
        return revision

    def test_rejected_patch_keeps_the_usage_proposal_and_fails_the_run(self):
        from factory.tests.test_launcher import EXECUTION, PACKET, FakeWriter, ModelUsageTests

        usage_case = ModelUsageTests()
        self.addCleanup(usage_case.doCleanups)
        usage_case.setUp()
        dispatch = usage_case.dispatch(journal_records=[usage_case.record(input_tokens=11, output_tokens=7)])
        self.addCleanup(dispatch.proxy_lock._stream.close)
        with patch.object(FakeWriter, "status", "patch_limit_exceeded"):
            dispatch(EXECUTION, PACKET, usage_case.renew)
        commits = usage_case.usage_commits()
        self.assertEqual(len(commits), 1)
        usage = commits[0][2]["payload"]
        self.assertEqual((usage["input_tokens"], usage["output_tokens"]), (11, 7))
        self.assertEqual(usage_case.service.commit_execution_proposal.call_args.kwargs["event_type"], "run.failed")
        self.assertEqual(usage_case.admit.call_args.args[1].outcome, "rejected")

    def test_packet_refusal_preserves_one_usage_and_one_validation_failure(self):
        from dataclasses import replace
        from factory.tests.test_launcher import EXECUTION, PACKET, FakeWriter, ModelUsageTests

        usage_case = ModelUsageTests()
        self.addCleanup(usage_case.doCleanups)
        usage_case.setUp()
        model = replace(usage_case.profile.model, client_id=packet_client.CLIENT)
        usage_case.profile = replace(usage_case.profile, model=model)
        actual = "nvidia/nemotron-3.5-super-vl:free"
        record = dict(usage_case.record(input_tokens=11, output_tokens=7), model=actual)
        dispatch = usage_case.dispatch(journal_records=[record])
        self.addCleanup(dispatch.proxy_lock._stream.close)
        with patch.object(FakeWriter, "status", "writer_failed"), \
                patch.object(FakeWriter, "failure_detail", "answer_not_json"):
            dispatch(EXECUTION, PACKET, usage_case.renew)
        self.assertIsNone(dispatch.last_error)
        proposals = [call[2] for call in usage_case.service.method_calls if call[0] == "commit_execution_proposal"]
        self.assertEqual([item["event_type"] for item in proposals], ["usage.reported", "run.failed"])
        self.assertEqual(proposals[1]["payload"], {
            "failure_class": "validation",
            "diagnostic": f"local writer result writer_failed: answer_not_json (model={actual})",
        })
        self.assertEqual((dispatch.outcome.status, dispatch.outcome.anchored_ref), ("rejected", None))

    def test_only_a_valid_packet_response_model_is_included_in_the_run_summary(self):
        from dataclasses import replace
        from factory.tests.test_launcher import EXECUTION, PACKET, ModelUsageTests
        from getzilla_factory.model_writer import ModelProxyLock

        usage_case = ModelUsageTests()
        self.addCleanup(usage_case.doCleanups)
        usage_case.setUp()
        actual = "nvidia/nemotron-3.5-super-vl:free"
        client = packet_client.CLIENT
        proxy_lock = ModelProxyLock(usage_case.profile.model.proxy_socket)
        self.addCleanup(proxy_lock._stream.close)
        for writer, model, suffix in (
            (client, actual, f" (model={actual})"),
            (client, "other/unqualified", ""),
            (client, "other/BAD:free", ""),
            (usage_case.profile.model.client_id, actual, ""),
        ):
            with self.subTest(writer=writer, model=model):
                usage_case.service.reset_mock()
                profile = replace(usage_case.profile.model, client_id=writer)
                usage_case.profile = replace(usage_case.profile, model=profile)
                record = dict(usage_case.record(input_tokens=2, output_tokens=1), model=model)
                dispatch = usage_case.dispatch(journal_records=[record], proxy_lock=proxy_lock)
                dispatch(EXECUTION, PACKET, usage_case.renew)
                self.assertIsNone(dispatch.last_error)
                proposals = [call[2] for call in usage_case.service.method_calls
                             if call[0] == "commit_execution_proposal"]
                self.assertEqual([item["event_type"] for item in proposals], ["usage.reported", "run.completed"])
                self.assertEqual(proposals[1]["payload"], {"summary": "local writer checks passed" + suffix})

    def test_only_one_literal_unittest_target_in_files_is_accepted_per_check(self):
        from dataclasses import replace
        from getzilla_factory import packet_scope
        red, green = packet_scope.checks(fixture.NODE)
        self.assertIn("LandingRendererTests.test_renderer", red[-1])
        self.assertEqual(green[-1], "factory.tests.test_landing_renderer")
        for bad in ("python3 -m unittest tests.test_elsewhere", "pytest",
                    "python3 -m unittest factory.tests.test_landing_renderer && other",
                    "python3 -m unittest factory.tests.test_landing_renderer --verbose",
                    fixture.NODE.red_check + " `other`"):
            for field in ("red_check", "green_check"):
                with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                    packet_scope.checks(replace(fixture.NODE, **{field: bad}))

    def test_protected_files_refuse_the_whole_packet_even_without_forbid(self):
        from dataclasses import replace
        from getzilla_factory import packet_scope
        from getzilla_factory.workflow import WorkflowRejected

        plan = replace(fixture.NODE, forbidden_files=())
        paths = (
            ".github/workflows/build.yml", "architecture/system.yaml", "trust-ci/src/policy.py",
            ".getzilla/hooks/check.py", "factory/runtime/service.in", "scripts/gz_publish.py",
            "scripts/getzilla_factory_publish.py", "scripts/getzilla_factory_intake.py",
            "factory/src/getzilla_factory/packet_client.py", "factory/src/getzilla_factory/packet_scope.py",
            "factory/src/getzilla_factory/workspace.py", "factory/src/getzilla_factory/local_writer.py",
            "factory/src/getzilla_factory/model_proxy.py", "src/security_policy.py", "src/m0_authority.py",
            ".GITHUB/workflows/build.yml", "Architecture/System.yaml", "Trust-CI/policy.py",
            "Factory/Runtime/service.in", "factory/src/getzilla_factory/PACKET_CLIENT.py",
            "src/Security_Policy.py", "src/M0_Authority.py",
        )
        for path in paths:
            with self.subTest(path=path), self.assertRaisesRegex(WorkflowRejected, "^packet-path-protected$"):
                packet_scope.checks(replace(plan, files=(*plan.files, path)))
        safe = ("architecture_notes.md", "factory/runtime_notes.py", "scripts/gzip.py", "tests/test_workspace.py",
                "scripts/getzilla-factory-notes.py")
        self.assertEqual(packet_scope.checks(replace(plan, files=(*plan.files, *safe))), packet_scope.checks(plan))

    def test_linux_packet_scope_is_separate_at_identical_sha(self):
        from getzilla_factory import packet_scope
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
        from getzilla_factory.github_intake import GitHubIssuePoller

        main = self._intake()
        linux = packet_scope.expected(main["exact_base_sha"], self.issue, base_ref=LINUX_ONLY_BRANCH)
        self.assertEqual(main, packet_scope.expected(main["exact_base_sha"], self.issue))
        for key in ("source_id", "route_id", "change_id", "spec_digest"):
            self.assertNotEqual(main[key], linux[key])
        self.assertEqual(linux["source_id"], "dimkox/getzilla/refs/heads/l5/linux-only-20261225/issues/857")
        self.assertNotEqual(packet_scope.ledger_for("main"), packet_scope.ledger_for(LINUX_ONLY_BRANCH))
        with self.assertRaises(ValueError):
            packet_scope.ledger_for("arbitrary")
        with self.assertRaises(ValueError):
            GitHubIssuePoller("Dimkox/Getzilla", admission_state=packet_scope.ledger_for("main"),
                              transport=None, packet_only=True, base_ref=LINUX_ONLY_BRANCH)

    def test_only_a_verified_packet_can_bind_the_installed_template(self):
        from dataclasses import replace
        from contextlib import nullcontext
        from unittest.mock import Mock
        from factory.tests.test_workflow_claim import snapshot
        from getzilla_factory.store import PostgresFactoryStore
        from factory.tests.test_execution_service import GRANT, NOW, WORKER, FakeExecutionStore, selection, trusted_registry
        from getzilla_factory import packet_scope
        from getzilla_factory.service import FactoryService
        from getzilla_factory.worker import FactoryWorker
        from getzilla_factory.workflow import WorkflowBoundary, WorkflowRejected
        from getzilla_factory.models import RunRole

        from getzilla_factory.contracts import TaskLimitsV1
        from dataclasses import asdict
        GRANT = replace(GRANT, owner="claw-worker")
        actor = replace(WORKER, actor_id=GRANT.owner, repositories=frozenset({"Dimkox/Getzilla"}))
        template = selection()
        template["provider"].update(adapter_id=packet_client.CLIENT, model_id=packet_client.MODEL)
        template["capability_policy"]["allowed_paths"] = []
        template["prompt_template_digest"] = packet_scope.TEMPLATE_DIGEST
        store = FakeExecutionStore(grant=GRANT)
        material = store.execution_material(GRANT)
        revision = self._intake()
        self.assertEqual(revision, packet_scope.expected("1" * 40, self.issue))
        material.update(revision, limits=asdict(TaskLimitsV1()))
        for field in ("source_type", "source_id", "source_digest"):
            del material[field]
        state = snapshot()
        key = "factory-issue-857"
        node = packet_scope._node(self.issue)
        state.update(owner=GRANT.owner, nodes=[node], bindings={key: GRANT.task_id},
                     graph_digest=revision["spec_digest"], authority_digest=GRANT.packet_digest)
        context = state["context"]
        context.update(base_sha="1" * 40, head_sha="1" * 40, number=857, owner_label=fixture.LABEL,
                       verification=[fixture.NODE.red_check, fixture.NODE.green_check],
                       goal=fixture.TITLE, specification=fixture.BODY,
                       github_packet=dict(revision, task_id=GRANT.task_id, intent_digest=GRANT.packet_digest))
        store.workflow_context = lambda grant: context
        store.get_task = lambda task_id: replace(FakeExecutionStore.get_task(store, task_id), repository_id="Dimkox/Getzilla")
        store.execution_material = lambda *a, **kw: material
        store.workflow_boundary = WorkflowBoundary(lambda cursor: state)
        store.workflow_boundary.repository_id = "Dimkox/Getzilla"
        store.workflow_ready = lambda *, owner, node_key=None: (
            store.workflow_boundary.candidate(None, node_key) if node_key else store.workflow_boundary.ready(None))
        service = FactoryService(store, execution_registry=trusted_registry(template))
        worker = FactoryWorker(service, actor=actor, repository="Dimkox/Getzilla", role=RunRole.WRITER,
                               selection=template, lease_seconds=300)
        store.calls.clear()
        self.assertEqual(worker.step(NOW).transition, "idle")
        self.assertEqual(store.calls, [])
        store.workflow_boundary = packet_scope.PacketBoundary(lambda cursor: state)
        postgres = PostgresFactoryStore("unused", workflow_boundary=store.workflow_boundary)
        cursor = Mock()
        postgres._transaction = lambda: nullcontext(cursor)
        # Return a valid candidate and change the source only inside the claim transaction.
        original_loader = store.workflow_boundary._load_current
        def reloaded(transaction):
            if transaction is cursor:
                github = dict(context["github_packet"], source_type="api")
                return dict(state, context=dict(context, github_packet=github))
            return state
        with patch.object(store, "claim", postgres.claim), patch.object(store.workflow_boundary, "_load_current", reloaded):
            self.assertEqual(worker.step(NOW).reason, "packet-scope-mismatch")
        self.assertIs(store.workflow_boundary._load_current, original_loader)
        with patch.object(store, "claim", postgres.claim):
            for field in ("source_type", "source_id", "source_digest", "task_id", "intent_digest", "spec_digest"):
                with self.subTest(field=field), patch.dict(context["github_packet"], {field: "api"}):
                    self.assertEqual(worker.step(NOW).reason, "packet-scope-mismatch")
            with patch.dict(node, files=["private"]):
                self.assertEqual(worker.step(NOW).reason, "packet-scope-mismatch")
        self.assertEqual(cursor.mock_calls, [])
        self.assertEqual(store.calls, [])
        candidate = store.workflow_boundary.candidate(None, key)
        with patch.dict(material, spec_digest="f" * 64):
            self.assertEqual(worker.step(NOW).reason, "packet-scope-mismatch")
        self.assertFalse(any(row[0] == "start" for row in store.calls))
        self.assertEqual(worker.step(NOW).transition, "prepared")
        packet = next(row[2] for row in store.calls if row[0] == "start")
        self.assertEqual(packet.capability_policy.allowed_paths,
                         ("factory/src/getzilla_factory/landing_renderer.py", "factory/tests/test_landing_renderer.py"))
        self.assertEqual(template["capability_policy"]["allowed_paths"], [])
        packet_scope.verify_packet(packet, fixture.PROMPT.decode())
        with self.assertRaises(WorkflowRejected):
            packet_scope.verify_packet(packet, "different")
        policy = replace(packet.capability_policy, allowed_paths=("private",))
        with self.assertRaises(WorkflowRejected):
            packet_scope.verify_packet(replace(packet, capability_policy=policy), fixture.PROMPT.decode())
        for field in ("legacy_intent_digest", "spec_digest", "exact_head_sha", "repository_id"):
            with self.subTest(field=field), patch.dict(material, {field: "different"}), self.assertRaises(WorkflowRejected):
                packet_scope.bind(material, candidate, GRANT, context)
        with self.assertRaises(WorkflowRejected):
            packet_scope.bind(material, replace(candidate, factory_task_id="unrelated"), GRANT, context)
        with self.assertRaises(WorkflowRejected):
            packet_scope.bind(material, candidate, GRANT, dict(context, head_sha="different"))
        with self.assertRaises(WorkflowRejected):
            packet_scope.bind(material, candidate, replace(GRANT, packet_digest="different"), context)
        with patch.dict(context, verification=["other"]):
            with self.assertRaises(WorkflowRejected):
                packet_scope._verified(context, GRANT.task_id)
            with self.assertRaisesRegex(WorkflowRejected, "^packet-scope-mismatch$"):
                store.workflow_boundary.candidate(None, key)

    def test_execution_claim_refuses_packet_boundary_subclasses(self):
        from dataclasses import replace
        from types import SimpleNamespace
        from factory.tests.test_execution_service import NOW, WORKER, selection, trusted_registry
        from getzilla_factory import packet_scope
        from getzilla_factory.service import FactoryService
        from getzilla_factory.models import RunRole
        from getzilla_factory.workflow import WorkflowRejected

        class Loose(packet_scope.PacketBoundary):
            pass

        template = selection()
        template["provider"].update(adapter_id=packet_client.CLIENT, model_id=packet_client.MODEL)
        service = FactoryService(SimpleNamespace(workflow_boundary=Loose(lambda cursor: None)),
                                 execution_registry=trusted_registry(template))
        actor = replace(WORKER, repositories=frozenset({"Dimkox/Getzilla"}))
        with self.assertRaisesRegex(WorkflowRejected, "^packet-workflow-required$"):
            service.claim_execution(owner=actor.actor_id, role=RunRole.WRITER, repositories=("Dimkox/Getzilla",),
                                    lease_seconds=300, selection=template, actor=actor, now=NOW)

    def test_install_separate_empty_profile_and_retain_original(self):
        from factory.tests.test_launcher import model_worker_profile_data, write_profile
        from getzilla_factory.launcher import LauncherError, load_worker_profile
        from getzilla_factory.packet_install import install_profile
        from getzilla_factory.worker import FactoryWorker
        from unittest.mock import Mock
        from factory.tests.test_worker import NOW, WORKER
        from getzilla_factory.models import RunRole

        profile = model_worker_profile_data(self.root)
        profile["model"].update(model_id=packet_client.MODEL, proxy_socket=packet_client.PROXY)
        profile["selection"]["provider"]["model_id"] = packet_client.MODEL
        source = write_profile(self.root, profile)
        before = source.read_bytes()
        destination = self.root / "ordinary.json"
        source.write_text(json.dumps(dict(profile, policy_version="")))
        with self.assertRaises(LauncherError):
            install_profile(source, destination)
        self.assertFalse(destination.exists())
        self.assertFalse(destination.with_suffix(".prompt").exists())
        source.write_bytes(before)
        install_profile(source, destination)
        self.assertEqual(source.read_bytes(), before)
        loaded = load_worker_profile(destination)
        self.assertEqual(loaded.selection.capability_policy.allowed_paths, ())
        self.assertEqual(loaded.model.client_id, packet_client.CLIENT)
        self.assertEqual(loaded.model.model_id, "recursive/flint-v1.1:free")
        self._compose(loaded)
        self.assertEqual(loaded.model.client_command[-1], "{files}")
        self.assertEqual(loaded.model.price_table.to_dict(), profile["model"]["price_table"])
        self.assertFalse(any("spike" in arg for arg in loaded.model.client_command))
        self.assertEqual(loaded.selection.provider.adapter_digest, loaded.selection.provider.native_digest)
        marker = destination.stat().st_ino
        install_profile(source, destination)
        self.assertEqual(marker, destination.stat().st_ino)
        service = Mock()
        service.workflow_ready.return_value = {"ready": ["unrelated"], "blocked": {}}
        for selection in (loaded.selection, loaded.selection.to_dict()):
            worker = FactoryWorker(service, actor=WORKER, repository="Dimkox/Getzilla", role=RunRole.WRITER,
                                   selection=selection, lease_seconds=300)
            self.assertEqual(worker.step(NOW).reason, "packet-files-required")
        service.claim_execution.assert_not_called()
        for unsafe in ("other-client", "unapproved-paths", "wrong-digest"):
            altered = json.loads(destination.read_bytes())
            if unsafe == "other-client":
                altered["model"]["client_id"] = "other"
            elif unsafe == "unapproved-paths":
                altered["selection"]["capability_policy"]["allowed_paths"] = ["answer.py"]
            else:
                altered["selection"]["provider"]["adapter_digest"] = "a" * 64
            destination.write_text(json.dumps(altered))
            with self.subTest(unsafe=unsafe), self.assertRaises(LauncherError):
                load_worker_profile(destination)
        destination.write_text("unrelated")
        with self.assertRaises(ValueError):
            install_profile(source, destination)
        self.assertEqual(destination.read_text(), "unrelated")

    def test_install_replaces_only_the_profile_of_an_earlier_packet_client(self):
        import hashlib
        from factory.tests.test_launcher import model_worker_profile_data, write_profile
        from getzilla_factory import packet_install, packet_scope
        from getzilla_factory.packet_install import install_profile

        profile = model_worker_profile_data(self.root)
        profile["model"].update(model_id=packet_client.MODEL, proxy_socket=packet_client.PROXY)
        profile["selection"]["provider"]["model_id"] = packet_client.MODEL
        source = write_profile(self.root, profile)
        destination = self.root / "ordinary.json"
        prompt_file = destination.with_suffix(".prompt")
        tools = self.root / "libexec"
        tools.mkdir()
        data = json.loads(source.read_bytes())
        digest = hashlib.sha256(Path(packet_client.__file__).read_bytes()).hexdigest()
        earlier = b"# the packet client of the earlier release\n"
        old_digest = hashlib.sha256(earlier).hexdigest()
        tool = tools / f"getzilla-packet-{old_digest}.py"
        with patch.object(packet_install, "TOOLS", tools):
            current = packet_install._installed(data, digest, prompt_file)
            old_raw = packet_install._installed(data, old_digest, prompt_file)
            other_source = packet_install._installed(dict(data, policy_version="earlier"), old_digest, prompt_file)
        for case, raw, tool_bytes, replaced in (
                ("earlier client", old_raw, earlier, True),
                ("edited", json.dumps(json.loads(old_raw), sort_keys=True).encode(), earlier, False),
                ("other source", other_source, earlier, False),
                ("tool missing", old_raw, None, False),
                ("tool replaced", old_raw, b"# another file under the name of the tool\n", False),
                ("not utf-8", old_raw[:-2] + b"\xff\n", earlier, False),
                ("tool symlink", old_raw, "symlink", False),
                ("unrelated", b"unrelated", earlier, False)):
            with self.subTest(case=case), patch.object(packet_install, "TOOLS", tools):
                # The link of one case must not carry over: a write through it leaves the next case a link.
                tool.unlink(missing_ok=True)
                if tool_bytes == "symlink":
                    other = tools / "other.py"
                    other.write_bytes(earlier)
                    tool.symlink_to(other)
                elif tool_bytes is not None:
                    tool.write_bytes(tool_bytes)
                destination.write_bytes(raw)
                destination.chmod(0o600)
                prompt_file.write_bytes(packet_scope.TEMPLATE)
                prompt_file.chmod(0o600)
                inode = destination.stat().st_ino
                if replaced:
                    install_profile(source, destination)
                    self.assertEqual(destination.read_bytes(), current)
                    self.assertNotEqual(destination.stat().st_ino, inode)
                else:
                    with self.assertRaisesRegex(ValueError, "^conflicting packet profile$"):
                        install_profile(source, destination)
                    self.assertEqual(destination.read_bytes(), raw)
                    self.assertEqual(destination.stat().st_ino, inode)

        # A prompt that is not the template refuses the migration before the profile is touched.
        with patch.object(packet_install, "TOOLS", tools), self.subTest(case="conflicting prompt"):
            tool.write_bytes(earlier)
            destination.write_bytes(old_raw)
            destination.chmod(0o600)
            prompt_file.write_bytes(b"another prompt")
            prompt_file.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "^conflicting packet profile$"):
                install_profile(source, destination)
            self.assertEqual(destination.read_bytes(), old_raw)
            self.assertEqual(prompt_file.read_bytes(), b"another prompt")

        # A prompt that cannot be written leaves the earlier profile complete; a missing prompt is written.
        with patch.object(packet_install, "TOOLS", tools):
            tool.write_bytes(earlier)
            for case in ("prompt cannot be written", "prompt missing"):
                with self.subTest(case=case):
                    destination.write_bytes(old_raw)
                    destination.chmod(0o600)
                    if case == "prompt missing":
                        prompt_file.unlink()
                        install_profile(source, destination)
                        self.assertEqual(destination.read_bytes(), current)
                        self.assertEqual(prompt_file.read_bytes(), packet_scope.TEMPLATE)
                        continue
                    prompt_file.write_bytes(packet_scope.TEMPLATE)
                    prompt_file.chmod(0o600)
                    create = packet_install._create

                    def failing(path, raw):
                        if path == prompt_file:
                            raise OSError("disk full")
                        return create(path, raw)

                    with patch.object(packet_install, "_create", failing), self.assertRaises(OSError):
                        install_profile(source, destination)
                    self.assertEqual(destination.read_bytes(), old_raw)
                    self.assertEqual(prompt_file.read_bytes(), packet_scope.TEMPLATE)

    def _compose(self, profile):
        from getzilla_factory.launcher import LauncherError, default_writer_port
        from getzilla_factory.local_writer import LocalWriter
        from getzilla_factory.execution_contracts import TaskPacketV1
        from getzilla_factory import packet_scope
        from getzilla_factory.workflow import WorkflowRejected
        from factory.tests.test_execution_contracts import valid_packet
        from unittest.mock import Mock
        import os
        import stat

        tool = profile.model.sandbox_ro_paths[0]
        proxy = Path(packet_client.PROXY)
        boundary = object.__new__(BubblewrapConfine)
        boundary.identity = "fixture"
        original_stat, original_resolve, original_read = Path.stat, Path.resolve, Path.read_bytes
        fake = os.stat_result((stat.S_IFREG | 0o644, 1, 1, 1, 0, 0, 100, 0, 0, 0))
        with patch.object(Path, "resolve", lambda p, **kw: p if p in (tool, proxy) else original_resolve(p, **kw)), \
                patch.object(Path, "stat", lambda p, **kw: fake if p in (tool, proxy) else original_stat(p, **kw)), \
                patch.object(Path, "read_bytes", lambda p: original_read(Path(packet_client.__file__) if p == tool else p)):
            writer = default_writer_port(profile, boundary, proxy_lock=Mock(socket_path=proxy))
            with patch.object(Path, "read_bytes", lambda p: b"bad" if p == tool else original_read(p)), \
                    self.assertRaisesRegex(LauncherError, "model_writer_packet_client_invalid"):
                default_writer_port(profile, boundary, proxy_lock=Mock(socket_path=proxy))
            data = valid_packet()
            revision = self._intake()
            data.update(repository_id=revision["repository_id"], acceptance_ids=revision["acceptance_ids"],
                        provider=profile.selection.to_dict()["provider"])
            data["authority"].update({key: value for key, value in revision.items() if key in data["authority"]})
            from dataclasses import asdict
            import hashlib
            from getzilla_factory.contracts import TaskLimitsV1
            data.update(owner="claw-worker", limits=asdict(TaskLimitsV1()))
            data["authority"]["prompt_template_digest"] = hashlib.sha256(fixture.PROMPT).hexdigest()
            data["capability_policy"]["allowed_paths"] = sorted(fixture.NODE.files)
            packet = TaskPacketV1.from_dict(data)
            with patch.object(LocalWriter, "run", autospec=True) as execute:
                with self.assertRaises(WorkflowRejected):
                    writer.run(packet, "different")
                execute.assert_not_called()
                prompt = fixture.PROMPT.decode()
                self.assertIs(writer.run(packet, prompt), execute.return_value)
                execute.assert_called_once()
                self.assertEqual(execute.call_args.args[0].command[-2:], packet.capability_policy.allowed_paths)
                red, green = packet_scope.checks(fixture.NODE)
                self.assertEqual(execute.call_args.args[0].checks, (red, red, green))
            confine = writer._writer.confine
            self.assertTrue(confine.packet_only)
            args = confine.command(WriterSpec(self.repo, self.tree, self.home, packet_files=tuple(self.paths)))
            self.assertIn(str(tool), args)
            self.assertIn(str(proxy), args)
            self.assertNotIn(str(self.tree), args)
            checks = confine.command(WriterSpec(self.repo, self.tree, self.home, checking=True))
            self.assertNotIn(str(proxy), checks)
            self.assertNotIn(str(tool), checks)
