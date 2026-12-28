"""Repository-only operator report tests, including its systemd templates."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "factory" / "src"))
from getzilla_factory.contracts import canonical_digest
from scripts import getzilla_factory_report as report


NOW = datetime(2026, 12, 21, 20, 7, tzinfo=timezone.utc)


USAGE_FAILURE = canonical_digest({
    "failure": "protocol",
    "reason": "model_writer_usage_unavailable: no completed model call",
})


class FactoryTaskReportTests(unittest.TestCase):
    def test_quarantined_usage_has_a_separate_outcome_without_a_model_or_proposal(self):
        rows = [(1297, 1, "needs_human", NOW, code, None, None)
                for code in ("model_writer_usage_unavailable", "protocol", "untrusted")]
        data = report.project(rows)
        self.assertEqual([x["failure_detail"] for x in data],
                         ["model_writer_usage_unavailable", "unclassified_failure", "unclassified_failure"])
        self.assertTrue(all(x["model"] is None for x in data))

    def test_only_approved_fields_leave_the_projection(self):
        rows = [
            (1071, 2, "needs_human", NOW, "validation",
             "local writer result writer_failed: answer_not_json (model=vendor/example:free)", None),
            (1070, 1, "ready_for_human", NOW, None, None,
             "local writer checks passed (model=vendor/example:free)"),
            (1069, 1, "needs_human", NOW, "/tmp/not-a-code",
             "checks failed in /home/worker/worktree; private contents (model=vendor/untrusted:free)", None),
            (1068, 1, "queued", NOW, None, None, None),
        ]
        data = report.project(rows)
        self.assertEqual(data[0], {
            "issue": 1071, "generation": 2, "state": "needs_human",
            "failure_detail": "answer_not_json", "model": "vendor/example:free",
            "time": "2026-12-21T20:07:00Z",
        })
        self.assertEqual(data[1]["model"], "vendor/example:free")
        self.assertIsNone(data[1]["failure_detail"])
        self.assertEqual(data[2]["failure_detail"], "unclassified_failure")
        self.assertIsNone(data[2]["model"])
        self.assertIsNone(data[3]["failure_detail"])
        for row in data:
            self.assertEqual(set(row), set(data[0]))
        self.assertNotIn("/home/", json.dumps(data))
        self.assertNotIn("private contents", json.dumps(data))

    def test_json_subreason_is_closed_and_legacy_code_remains_supported(self):
        rows = [
            (1196, 2, "needs_human", NOW, "validation",
             "local writer result writer_failed: answer_not_json_reasoning_only (model=vendor/example:free)", None),
            (1194, 1, "needs_human", NOW, "validation",
             "local writer result writer_failed: answer_not_json (model=vendor/example:free)", None),
            (1193, 1, "needs_human", NOW, None,
             "local writer result writer_failed: answer_not_json_arbitrary_text (model=vendor/example:free)", None),
        ]
        data = report.project(rows)
        self.assertEqual([x["failure_detail"] for x in data],
                         ["answer_not_json_reasoning_only", "answer_not_json", "unclassified_failure"])
        self.assertEqual(data[0]["model"], "vendor/example:free")
        self.assertIsNone(data[2]["model"])

    def test_http_diagnostics_require_an_exact_registered_error(self):
        rows = [(1290, 1, "needs_human", NOW, None,
                 f"local writer result writer_failed: {code} (model=vendor/example:free)", None)
                for code in ("response_http_504", "response_http_200", "response_http_600",
                             "response_http_502 private", "response_http_429")]
        data = report.project(rows)
        self.assertEqual([x["failure_detail"] for x in data],
                         ["response_http_504"] + ["unclassified_failure"] * 3 + ["response_http_429"])
        self.assertEqual([x["model"] for x in data], ["vendor/example:free"] + [None] * 3 + ["vendor/example:free"])

    def test_projection_is_bounded_even_if_given_more_than_twenty_rows(self):
        rows = [(n, 1, "queued", NOW, None, None, None) for n in range(25, 0, -1)]
        self.assertEqual([x["issue"] for x in report.project(rows)], list(range(25, 5, -1)))

    def test_write_replaces_complete_file_with_mode_0644(self):
        with TemporaryDirectory() as root:
            out = Path(root) / "report.json"
            out.write_text("previous report", encoding="utf-8")
            out.chmod(0o600)
            report.write_report(out, [])
            self.assertEqual(json.loads(out.read_bytes()), [])
            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o644)
            self.assertEqual(list(out.parent.iterdir()), [out])

    def test_read_uses_local_repeatable_read_transaction_and_bounds(self):
        cursor = Mock()
        cursor.fetchall.return_value = []
        with patch.object(report, "lab_transaction") as tx:
            tx.return_value.__enter__.return_value = cursor
            self.assertEqual(report.read_report(), [])
        self.assertTrue(tx.call_args.kwargs["consistent_read"])
        self.assertEqual(tx.call_args.kwargs["statement_timeout"], "5s")
        statement, values = cursor.execute.call_args.args
        self.assertIn("transaction_read_only", statement)
        self.assertIn("current_database()='factory_lab'", statement)
        sql = " ".join(statement.split())
        for clause in ("t.repository_id='Dimkox/Getzilla'", "t.source_type='github_issue_projection'",
                       "t.intake_actor_kind='operator'", "t.intake_actor_id='claw-operator'",
                       "CASE WHEN selector.linux_source IS NULL THEN t.source_id ~ "
                       "'^dimkox/getzilla/issues/[1-9][0-9]{0,8}$' ELSE t.source_id = selector.linux_source END",
                       "role='writer' ORDER BY fence DESC LIMIT 1", "run_id=r.run_id ORDER BY attempt_no DESC LIMIT 1",
                       "split_part(t.source_id,'/',-1)::bigint", "LIMIT %s",
                       "a.failure_code='protocol' AND a.failure_digest=%s",
                       "WHEN a.failure_code='model_writer_usage_unavailable' THEN 'unclassified_failure'",
                       "SELECT failure_code, failure_digest FROM factory.attempts"):
            self.assertIn(clause, sql)
        self.assertEqual(values, (None, 20, USAGE_FAILURE))

    def test_linux_report_is_separate_and_selects_only_the_bound_issue(self):
        ref = "l5/linux-only-20261225"
        env = {"FACTORY_PACKET_BASE_REF": ref, "FACTORY_LINUX_ONLY_ISSUE": "1297"}
        cursor = Mock()
        cursor.fetchall.side_effect = [
            [(1297, 1, "queued", NOW, None, None, None)],
            [(1297, 1, "needs_human", NOW, None, "local writer result writer_failed: response_http_504", None)],
        ]
        with patch.dict(os.environ, env, clear=True), patch.object(report, "lab_transaction") as tx, \
                patch.object(report, "write_report") as write:
            tx.return_value.__enter__.return_value = cursor
            self.assertEqual(report.main(), 0)
        self.assertEqual([c.args[1] for c in cursor.execute.call_args_list], [
            (None, 20, USAGE_FAILURE), (f"dimkox/getzilla/refs/heads/{ref}/issues/1297", 20, USAGE_FAILURE)])
        main, linux = write.call_args_list
        self.assertEqual(main.args[0], report.REPORT)
        self.assertEqual(main.args[1][0]["state"], "queued")
        self.assertEqual(linux.args[0], report.REPORT.with_name("report-linux-only.json"))
        self.assertEqual(linux.args[1][0]["failure_detail"], "response_http_504")

    def test_invalid_selector_does_not_replace_reports_or_query_the_lab(self):
        for ref, issue in (("l5/linux-only-20261225", None), ("other", "1297"),
                           ("main", "1297"), ("l5/linux-only-20261225", "01297")):
            env = {"FACTORY_PACKET_BASE_REF": ref}
            if issue is not None:
                env["FACTORY_LINUX_ONLY_ISSUE"] = issue
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True), \
                    patch.object(report, "lab_transaction") as tx, patch.object(report, "write_report") as write, \
                    patch("sys.stderr"):
                self.assertEqual(report.main(), 1)
                tx.assert_not_called()
                write.assert_not_called()

    def test_main_clears_previous_linux_selection(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(report, "read_report", return_value=[]) as read, \
                patch.object(report, "write_report") as write:
            self.assertEqual(report.main(), 0)
        read.assert_called_once_with()
        write.assert_called_with(report.REPORT.with_name("report-linux-only.json"), [])

    def test_read_failure_leaves_previous_report_and_redacts_error(self):
        with (
            patch.object(report, "read_report", side_effect=ValueError("/private/driver-information")),
            patch.object(report, "write_report") as write,
            patch("sys.stderr") as stderr,
        ):
            self.assertEqual(report.main(), 1)
        write.assert_not_called()
        self.assertNotIn("/private/", str(stderr.mock_calls))

    def test_report_state_directory_is_distinct_from_publication(self):
        root = ROOT / "factory" / "runtime"

        def state_directory(unit):
            config = (root / f"getzilla-factory-{unit}.service.in").read_text(encoding="utf-8")
            return next(line.partition("=")[2] for line in config.splitlines()
                        if line.startswith("StateDirectory="))

        report_dir = state_directory("report")
        self.assertNotIn(report_dir, {state_directory("publish-export"),
                                      state_directory("publish-select")})
        self.assertEqual(report_dir, "getzilla-factory-report")
        self.assertEqual(report.REPORT, Path("/var/lib") / report_dir / "report.json")

    def test_timer_and_service_keep_reads_local(self):
        root = ROOT / "factory" / "runtime"
        service = (root / "getzilla-factory-report.service.in").read_text(encoding="utf-8")
        timer = (root / "getzilla-factory-report.timer.in").read_text(encoding="utf-8")
        for value in ("Type=oneshot", "User=getzilla-factory", "IPAddressDeny=any",
                      "IPAddressAllow=localhost", "StateDirectoryMode=0755", "ProtectSystem=strict"):
            self.assertIn(value + "\n", service)
        self.assertIn("OnCalendar=*:0/5\n", timer)
        self.assertIn("EnvironmentFile=-/etc/systemd/system/getzilla-packet.conf\n", service)
        removed = next(line.split("=", 1)[1].split() for line in service.splitlines()
                       if line.startswith("UnsetEnvironment="))
        for name in ("FACTORY_EXECUTION_ENABLED", "FACTORY_WORKER_PROFILE_FILE",
                     "FACTORY_WORKER_REPOSITORY", "FACTORY_PACKET_BASE"):
            self.assertIn(name, removed)
        self.assertIn("Unit=getzilla-factory-report.service\n", timer)
