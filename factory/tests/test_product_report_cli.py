"""Read-only CLI coverage of the existing product report HTTP contract."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from getzilla_factory import cli


class ProductReportCLITests(unittest.TestCase):
    def invoke(self, flags, expected_query, response, *, status_code=200):
        # The CLI unit test observes its existing HTTP port, never opens a
        # client or socket of its own. API tests cover actual query decoding.
        reply = Mock(is_success=status_code < 300)
        reply.json.return_value = response
        output = io.StringIO()
        with (
            patch.object(cli, "read_token_file", return_value="reader-token") as token,
            patch.object(cli.httpx, "HTTPTransport") as transport,
            patch.object(cli.httpx, "Client") as factory,
            redirect_stdout(output),
        ):
            client = factory.return_value.__enter__.return_value
            client.get.return_value = reply
            status = cli.main([
                "--socket", "/tmp/report-test.sock", "--token-file", "reader.token",
                "product-report", "root-id", *flags,
            ])
        token.assert_called_once_with(Path("reader.token"))
        transport.assert_called_once_with(uds="/tmp/report-test.sock")
        factory.assert_called_once_with(transport=transport.return_value,
                                        base_url="http://factory.local", timeout=5.0)
        client.get.assert_called_once()
        (path,), kwargs = client.get.call_args
        self.assertEqual(path, "/v1/tasks/root-id/product-report")
        self.assertEqual(kwargs["params"], expected_query)
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer reader-token")
        client.post.assert_not_called()
        self.assertEqual(status, 0 if status_code < 300 else 1)
        self.assertEqual(json.loads(output.getvalue()), response)

    def test_existing_default_and_mission_only_queries_are_unchanged(self):
        for flags, query in (
            ([], {"mission_attempts": False}),
            (["--mission-attempts"], {"mission_attempts": True}),
        ):
            with self.subTest(flags=flags):
                self.invoke(flags, query, {"currently_working": False})

    def test_new_flags_individually_forward_exact_query(self):
        for flag, key in (
            ("--attempt-details", "attempt_details"),
            ("--phase-timing", "phase_timing"),
            ("--provider-usage", "provider_usage"),
        ):
            with self.subTest(flag=flag):
                self.invoke([flag], {"mission_attempts": False, key: True}, {})

    def test_all_flags_preserve_incomplete_authoritative_report_as_unknown(self):
        self.invoke(
            ["--mission-attempts", "--attempt-details", "--phase-timing", "--provider-usage"],
            {"mission_attempts": True, "attempt_details": True,
             "phase_timing": True, "provider_usage": True},
            {"currently_working": False, "required_questions": None,
             "voluntary_new_goals": None, "whole_product_cost_micros": None,
             "mission_attempts": {"complete": False, "total": None, "completed": None},
             "provider_usage": {"known_subtotal_usd_micros": None},
             "root_timing": {"recovery_open": None}},
        )

    def test_server_refusal_is_not_qualification(self):
        self.invoke(
            ["--provider-usage"], {"mission_attempts": False, "provider_usage": True},
            {"detail": "product not found"}, status_code=404,
        )
