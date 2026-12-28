"""Complete deployment idle state, unlike the bounded operator report."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "factory" / "src"))
from scripts import getzilla_factory_report as report


class DeployIdleTests(unittest.TestCase):
    def test_idle_witness_counts_every_task_and_unreleased_run(self):
        cursor = Mock()
        cursor.fetchall.return_value = [(True, 1, 2, 3)]
        with patch.object(report, "lab_transaction") as tx:
            tx.return_value.__enter__.return_value = cursor
            self.assertEqual(report.read_deployment_idle(), {
                "schema_version": 1, "active_tasks": 1,
                "unreleased_runs": 2, "paused_tasks": 3,
            })
        self.assertTrue(tx.call_args.kwargs["consistent_read"])
        statement = cursor.execute.call_args.args[0]
        for required in ("current_database()", "transaction_read_only", "row_security_active", "factory.tasks", "factory.runs", "released_at IS NULL"):
            self.assertIn(required, statement)
        self.assertNotIn("LIMIT", statement.upper())
        self.assertNotIn("repository_id", statement)

    def test_malformed_or_partial_visibility_refuses(self):
        for rows in ([], [(False, 0, 0, 0)], [(True, -1, 0, 0)], [(True, False, 0, 0)], [(True, 0, None, 0)], [(True, 0, 0, 0)] * 2):
            with self.subTest(rows=rows), patch.object(report, "lab_transaction") as tx:
                tx.return_value.__enter__.return_value.fetchall.return_value = rows
                with self.assertRaises(ValueError):
                    report.read_deployment_idle()

    def test_cli_only_emits_counts_and_never_touches_report(self):
        result = {"schema_version": 1, "active_tasks": 0, "unreleased_runs": 0, "paused_tasks": 16}
        with patch.object(report, "read_deployment_idle", return_value=result), patch.object(report, "write_report") as write, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(report.main(["--deployment-idle"]), 0)
        self.assertEqual(json.loads(out.getvalue()), result)
        write.assert_not_called()

    def test_cli_failed_observation_emits_no_approval(self):
        with patch.object(report, "read_deployment_idle", side_effect=ValueError("private driver details")), contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(report.main(["--deployment-idle"]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private driver", err.getvalue())
