import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from getzilla_factory.contracts import canonical_digest
from getzilla_factory.local_writer import (
    LOCAL_WRITER_SOURCE_OPERATION,
    MAX_LOCAL_RESULT_FILE_BYTES,
    LocalWriterResult,
    local_result_envelope,
)
from getzilla_factory.result_contracts import ResultEnvelopeV2
from getzilla_factory.v15_contracts import ContractError

PATCH = b"diff --git a/a b/a\n--- a/a\n+++ b/a\n"
REPORT = b'{"status":"checks_passed"}\n'
IDENTITY = dict(
    repository_id="owner/repository", task_id=str(uuid4()), run_id=str(uuid4()), fence=1,
    packet_digest="b" * 64, attempt_id=str(uuid4()), policy_version="factory-result-v2",
)


class LocalResultEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="local-result-envelope-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.patch, self.report, self.workspace = root / "patch.diff", root / "report.json", root / "worktree"
        self.patch.write_bytes(PATCH)
        self.report.write_bytes(REPORT)
        self.workspace.mkdir()
        info = root.stat()
        self.run_identity = (info.st_dev, info.st_ino)

    def result(self, status="checks_passed", **changes):
        facts = dict(
            status=status, packet_digest=IDENTITY["packet_digest"], input_head_sha="1" * 40,
            result_head_sha="2" * 40, patch=self.patch, report=self.report, workspace=self.workspace, run_identity=self.run_identity,
        )
        facts.update(changes)
        return LocalWriterResult(**facts)

    def envelope(self, result=None, **changes):
        return local_result_envelope(result or self.result(), **{**IDENTITY, **changes})

    def test_passed_run_is_an_allowed_external_cli_result_without_paths_or_content(self):
        envelope = self.envelope()
        data = envelope.to_dict()
        self.assertEqual(ResultEnvelopeV2.from_dict(data).to_dict(), data)
        self.assertEqual({name: data[name] for name in IDENTITY}, IDENTITY)
        self.assertEqual(
            (data["schema_version"], data["channel"], data["content_type"], data["outcome"], data["reason_code"],
             data["completeness"], data["source_operation"], data["source_digest"]),
            (2, "external_cli", "application/json", "allow", "checks_passed", "complete",
             LOCAL_WRITER_SOURCE_OPERATION, hashlib.sha256(REPORT).hexdigest()),
        )
        payload = json.loads(data["sanitized_payload"])
        self.assertEqual(payload, {
            "input_head_sha": "1" * 40, "packet_digest": IDENTITY["packet_digest"],
            "patch": {"sha256": hashlib.sha256(PATCH).hexdigest(), "bytes": len(PATCH)},
            "report": {"sha256": hashlib.sha256(REPORT).hexdigest(), "bytes": len(REPORT)},
            "result_head_sha": "2" * 40, "status": "checks_passed",
        })
        self.assertEqual(data["sanitized_payload_digest"], canonical_digest(data["sanitized_payload"]))
        self.assertNotIn("/", data["sanitized_payload"])
        for private in (str(self.temp.name), PATCH.decode(), REPORT.decode().strip()):
            self.assertNotIn(private, data["sanitized_payload"])

    def test_report_digest_comes_from_one_observation(self):
        from getzilla_factory import local_writer

        with patch.object(local_writer, "_file_facts", wraps=local_writer._file_facts) as observe:
            envelope = self.envelope().to_dict()
        self.assertEqual(sum(call.args[1] == self.report.name for call in observe.call_args_list), 1)
        self.assertEqual(envelope["source_digest"], json.loads(envelope["sanitized_payload"])["report"]["sha256"])

    def test_same_run_gives_the_same_envelope(self):
        self.assertEqual(self.envelope().to_dict(), self.envelope().to_dict())

    def test_failed_run_is_rejected_without_a_payload(self):
        for status in ("checks_failed", "writer_failed"):
            with self.subTest(status=status):
                data = self.envelope(self.result(status)).to_dict()
                self.assertEqual(
                    (data["outcome"], data["reason_code"], data["completeness"], data["sanitized_payload"]),
                    ("rejected", status, "missing", None),
                )
                self.assertEqual(data["sanitized_payload_digest"], canonical_digest(None))

    def test_status_that_cannot_be_a_reason_code_gets_a_fixed_one(self):
        data = self.envelope(self.result("Failed: /bin/sh exited 1")).to_dict()
        self.assertEqual((data["outcome"], data["reason_code"]), ("rejected", "local_writer_failed"))

    def test_result_of_another_packet_is_refused(self):
        with self.assertRaisesRegex(ValueError, "another packet"):
            self.envelope(self.result(packet_digest="c" * 64))

    def test_contract_refuses_identity_that_is_not_valid(self):
        for changes in ({"fence": 0}, {"fence": True}, {"task_id": "not-a-uuid"}, {"run_id": "not-a-uuid"},
                        {"policy_version": ""}, {"attempt_id": "not-a-uuid"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                self.envelope(**changes)

    def test_oversized_result_file_is_refused(self):
        with self.patch.open("ab") as target:
            target.truncate(MAX_LOCAL_RESULT_FILE_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "too large"):
            self.envelope()

    def test_report_changed_during_read_is_refused(self):
        target = self.report.stat()
        real_fstat = os.fstat
        observations = 0

        def observe(descriptor):
            nonlocal observations
            info = real_fstat(descriptor)
            if info.st_ino == target.st_ino:
                observations += 1
                if observations == 2:
                    return SimpleNamespace(
                        st_size=info.st_size, st_mtime_ns=info.st_mtime_ns + 1, st_ctime_ns=info.st_ctime_ns
                    )
            return info

        with patch("getzilla_factory.local_writer.os.fstat", side_effect=observe):
            with self.assertRaisesRegex(ValueError, "changed during reading"):
                self.envelope()

    def test_result_with_stale_run_identity_is_refused(self):
        with self.assertRaisesRegex(ValueError, "run directory identity changed"):
            self.envelope(self.result(run_identity=(0, 0)))

    def test_result_outside_run_directory_is_refused(self):
        with self.assertRaisesRegex(ValueError, "inside the run directory"):
            self.envelope(self.result(report=self.workspace / self.report.name))

    def test_absent_result_file_is_an_error_not_an_envelope(self):
        self.report.unlink()
        with self.assertRaises(OSError):
            self.envelope()

    def test_changed_envelope_is_not_accepted_by_the_contract(self):
        data = self.envelope().to_dict()
        for change in ({"outcome": "rejected"}, {"result_head": "3" * 40}):
            with self.subTest(change=change):
                tampered = {**data, **({"sanitized_payload": json.dumps(
                    {**json.loads(data["sanitized_payload"]), "result_head_sha": "3" * 40})}
                    if "result_head" in change else change)}
                with self.assertRaises(ContractError):
                    ResultEnvelopeV2.from_dict(tampered)


if __name__ == "__main__":
    unittest.main()
