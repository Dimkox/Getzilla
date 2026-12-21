import json
import unittest

from getzilla_factory.protocol import CanonicalEvent, EventStreamParser, ProtocolError, ProtocolLimits


TASK = "task-001"
RUN = "run-001"
PACKET = "a" * 64


def event(sequence, event_type, payload):
    return {
        "protocol_version": "adaptive-factory.execution/v1",
        "task_id": TASK,
        "run_id": RUN,
        "packet_digest": PACKET,
        "sequence": sequence,
        "event_type": event_type,
        "payload": payload,
    }


def line(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


def parser(**limit_overrides):
    return EventStreamParser(
        task_id=TASK,
        run_id=RUN,
        packet_digest=PACKET,
        declared_capabilities=("notes", "structured_output", "usage"),
        limits=ProtocolLimits(**limit_overrides),
    )


class ProtocolTests(unittest.TestCase):
    def test_complete_stream_returns_only_canonical_events(self):
        stream = parser()
        values = [
            event(1, "adapter.ready", {"capabilities": ["notes", "structured_output", "usage"], "provider_id": "codex"}),
            event(2, "run.started", {"stage": "invoke"}),
            event(3, "note.proposed", {"note_type": "conclusion", "body": "bounded", "evidence": ["factory/src/a.py"]}),
            event(4, "usage.reported", {"provider_call_id": "call-1", "price_table_digest": "b" * 64, "input_tokens": 10, "output_tokens": 4, "reasoning_tokens": 2, "cost_usd_micros": 30, "output_bytes": 20}),
            event(5, "run.completed", {"summary": "fixture complete"}),
        ]
        for value in values:
            stream.feed(line(value))
        result = stream.finish()
        self.assertEqual(tuple(item.event_type for item in result), ("adapter.ready", "run.started", "note.proposed", "usage.reported", "run.completed"))
        self.assertEqual(result[2].payload["body"], "bounded")

    def test_duplicate_keys_nonfinite_and_invalid_utf8_fail(self):
        duplicate = b'{"protocol_version":"adaptive-factory.execution/v1","task_id":"task-001","task_id":"other"}\n'
        nonfinite = line(event(1, "run.completed", {"summary": float("nan")}))
        invalid_utf8 = b"\xff\n"
        for raw, code in ((duplicate, "duplicate_key"), (nonfinite, "nonfinite_number"), (invalid_utf8, "invalid_utf8")):
            with self.subTest(code=code), self.assertRaisesRegex(ProtocolError, code):
                parser().feed(raw)

    def test_oversized_json_number_is_rejected_as_invalid_json(self):
        # The refusal is asserted, so the test also fails when the parser accepts the number (review of #924).
        with self.assertRaisesRegex(ProtocolError, "invalid_json"):
            parser().feed(b'{"n":' + b"9" * 5000 + b"}\n")

    def test_identity_sequence_terminal_and_capability_violations_fail(self):
        cases = []
        wrong = event(1, "run.completed", {"summary": "x"})
        wrong["run_id"] = "other"
        cases.append(([wrong], "identity_mismatch"))
        cases.append(([event(2, "run.completed", {"summary": "x"})], "invalid_sequence"))
        cases.append(([event(1, "artifact.proposed", {"artifact_class": "report", "path": "a", "sha256": "b" * 64, "size_bytes": 1, "media_type": "text/plain"})], "undeclared_capability"))
        cases.append(([event(1, "run.completed", {"summary": "x"}), event(2, "note.proposed", {"note_type": "finding", "body": "x", "evidence": []})], "after_terminal"))
        for values, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(ProtocolError, code):
                stream = parser()
                for value in values:
                    stream.feed(line(value))

    def test_reasoning_or_raw_output_keys_never_cross_boundary(self):
        for key in ("reasoning", "scratchpad", "chain_of_thought", "analysis", "raw_prompt", "stdout", "stderr", "native_stream"):
            with self.subTest(key=key), self.assertRaisesRegex(ProtocolError, "forbidden_content"):
                parser().feed(line(event(1, "run.completed", {"summary": "safe", key: "secret"})))

    def test_forbidden_note_categories_cannot_become_durable_metadata(self):
        for note_type in (
            "analysis", "Reasoning", "scratch-pad", " raw prompt ",
            "model_analysis", "private-reasoning", "raw_prompt_dump",
            "private_thoughts", "hidden_cot", "raw_response",
            "internal_deliberation", "late", "x",
        ):
            with self.subTest(note_type=note_type), self.assertRaisesRegex(
                ProtocolError, "forbidden_content"
            ):
                parser().feed(line(event(
                    1, "note.proposed",
                    {"note_type": note_type, "body": "safe", "evidence": []},
                )))
        for note_type in ("finding", "conclusion", "decision.record"):
            stream = parser()
            stream.feed(line(event(
                1, "note.proposed",
                {"note_type": note_type, "body": "safe", "evidence": []},
            )))

    def test_every_payload_field_is_closed_and_scalar_typed(self):
        cases = (
            ("run.completed", {"summary": {"value": "not text"}}),
            ("run.failed", {"failure_class": "protocol", "diagnostic": ["not", "text"]}),
            ("run.needs_human", {"reason": "operator", "diagnostic": {"value": "not text"}}),
            ("note.proposed", {"note_type": "finding", "body": "safe", "evidence": [1]}),
            (
                "artifact.proposed",
                {
                    "artifact_class": "report", "path": "report.json", "sha256": "b" * 64,
                    "size_bytes": 1.5, "media_type": "application/json",
                },
            ),
        )
        capabilities = ("artifacts", "notes", "structured_output", "usage")
        for event_type, payload in cases:
            with self.subTest(event_type=event_type), self.assertRaisesRegex(
                ProtocolError, "payload_fields"
            ):
                EventStreamParser(TASK, RUN, PACKET, capabilities).feed(
                    line(event(1, event_type, payload))
                )

    def test_v1_usage_reported_rejects_a_negative_number_in_every_numeric_field(self):
        payload = {
            "provider_call_id": "call-1", "price_table_digest": "b" * 64,
            "input_tokens": 10, "output_tokens": 4, "reasoning_tokens": 2,
            "cost_usd_micros": 30, "output_bytes": 20,
        }
        fields = ("input_tokens", "output_tokens", "reasoning_tokens", "cost_usd_micros", "output_bytes")
        for name in fields:
            with self.subTest(field=name, value=-1), self.assertRaisesRegex(ProtocolError, "payload_fields"):
                parser().feed(line(event(1, "usage.reported", {**payload, name: -1})))
            # Zero is a valid count: only a negative number is refused.
            stream = parser()
            stream.feed(line(event(1, "usage.reported", {**payload, name: 0})))
            stream.feed(line(event(2, "run.completed", {"summary": "done"})))
            usage = [item.payload[name] for item in stream.finish() if item.event_type == "usage.reported"]
            self.assertEqual(usage, [0])

    def test_event_type_is_a_known_scalar_before_membership_or_payload_lookup(self):
        for event_type in ({}, []):
            with self.subTest(event_type=event_type), self.assertRaisesRegex(
                ProtocolError, "unknown_event"
            ):
                EventStreamParser(TASK, RUN, PACKET, ("structured_output",)).feed(
                    line(event(1, event_type, {"summary": "done"}))
                )
            with self.subTest(direct=event_type), self.assertRaisesRegex(
                ProtocolError, "unknown_event"
            ):
                CanonicalEvent.from_payload(
                    task_id=TASK, run_id=RUN, packet_digest=PACKET, sequence=1,
                    event_type=event_type, payload={"summary": "done"},
                )

    def test_line_stream_event_depth_and_node_limits_fail_before_retention(self):
        cases = [
            (ProtocolLimits(max_line_bytes=64), line(event(1, "run.completed", {"summary": "x" * 100})), "line_too_large"),
            (ProtocolLimits(max_stream_bytes=64), line(event(1, "run.completed", {"summary": "x" * 100})), "stream_too_large"),
            (ProtocolLimits(max_depth=2), line(event(1, "run.completed", {"summary": {"a": {"b": "x"}}})), "structure_too_deep"),
            (ProtocolLimits(max_nodes=4), line(event(1, "run.completed", {"summary": "x"})), "structure_too_large"),
        ]
        for limits, raw, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(ProtocolError, code):
                EventStreamParser(TASK, RUN, PACKET, ("structured_output",), limits).feed(raw)
        stream = parser(max_events=1)
        stream.feed(line(event(1, "run.started", {"stage": "invoke"})))
        with self.assertRaisesRegex(ProtocolError, "event_limit"):
            stream.feed(line(event(2, "run.completed", {"summary": "x"})))

    def test_finish_requires_exactly_one_terminal_and_no_partial_line(self):
        stream = parser()
        stream.feed(line(event(1, "run.started", {"stage": "invoke"})))
        with self.assertRaisesRegex(ProtocolError, "missing_terminal"):
            stream.finish()
        partial = parser()
        partial.feed(line(event(1, "run.completed", {"summary": "x"}))[:-1])
        with self.assertRaisesRegex(ProtocolError, "partial_line"):
            partial.finish()

    def test_adapter_ready_without_capabilities_with_other_fields_fails_closed(self):
        stream = parser()
        try:
            stream.feed(line(event(1, "adapter.ready", {"provider_id": "codex", "adapter_id": "cli"})))
        except ProtocolError as exc:
            self.assertEqual(exc.code, "payload_fields")
        except KeyError as exc:
            self.fail(f"KeyError escaped as {exc}")
        else:
            self.fail("adapter.ready accepted without the required provider_id and capabilities")


class StrictJsonDepthTests(unittest.TestCase):
    def test_deeply_nested_json_is_rejected_as_invalid_json(self):
        from getzilla_factory.protocol import strict_json_object

        try:
            strict_json_object(b"[" * 100000 + b"]" * 100000)
        except ProtocolError as exc:
            self.assertEqual(exc.code, "invalid_json")
        except Exception:
            # No chained context: the printed failure starts with the frame of this method.
            raise AssertionError("strict_json_object did not raise ProtocolError") from None
        else:
            raise AssertionError("strict_json_object did not raise")


class ProtocolVersionValueTests(unittest.TestCase):
    def test_unhashable_protocol_version_is_refused_with_protocol_error(self):
        for version in ([], {}):
            document = event(1, "run.started", {"stage": "invoke"})
            document["protocol_version"] = version
            try:
                parser().feed(line(document))
            except ProtocolError as exc:
                self.assertEqual(str(exc), "unsupported_version")
            except Exception:
                # No chained context: the printed failure starts with the frame of this test method.
                raise AssertionError("feed did not raise ProtocolError") from None
            else:
                raise AssertionError("feed did not raise")
            try:
                CanonicalEvent.from_payload(
                    task_id=TASK, run_id=RUN, packet_digest=PACKET, sequence=1,
                    event_type="run.started", payload={"stage": "invoke"}, protocol_version=version,
                )
            except ProtocolError as exc:
                self.assertEqual(str(exc), "unsupported_version")
            except Exception:
                # No chained context: the printed failure starts with the frame of this test method.
                raise AssertionError("from_payload did not raise ProtocolError") from None
            else:
                raise AssertionError("from_payload did not raise")


if __name__ == "__main__":
    unittest.main()
