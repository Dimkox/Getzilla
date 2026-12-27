"""Contract checks for the L5 composition harness; never live qualification."""
import unittest

from scripts import getzilla_product_acceptance as harness


class ProductLoopHarnessTests(unittest.TestCase):
    def test_complete_fixture_cases_do_not_qualify_live_delivery(self):
        class Passing(unittest.TestCase):
            def runTest(self):
                self.assertEqual(1, 1)

        result = harness.measure_fixture_stage("source", unittest.TestSuite([Passing()]), 1)
        self.assertEqual(result["status"], "pass")
        report = harness.fixture_report([result], expected_stages=("source",))
        self.assertEqual(report["fixture_status"], "pass")
        self.assertEqual(report["live"]["status"], "not_run")
        self.assertIs(report["qualified"], False)
        self.assertEqual(harness.exit_code(report, fixture_only=True), 0)
        self.assertEqual(harness.exit_code(report, fixture_only=False), 2)

    def test_current_delivery_readback_is_partial_not_l5_qualification(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from unittest.mock import patch

        stage = {"stage": "test", "status": "pass"}
        delivery = {"scope": "disposable_linux_lab", "source_commit": "a" * 40,
                    "source_tree": "b" * 40, "artifact_sha256": "c" * 64,
                    "artifact_size": 42, "target_files": 2}
        with TemporaryDirectory() as temp, patch.object(harness, "read_local_delivery", return_value=delivery):
            report = harness.fixture_report([stage], expected_stages=("test",),
                                            delivery_root=Path(temp))
        self.assertEqual(report["live"]["status"], "partial_observation")
        self.assertEqual(report["live"]["delivery"], delivery)
        self.assertIs(report["qualified"], False)
        self.assertEqual(harness.exit_code(report, fixture_only=False), 2)

    def test_missing_source_readback_tools_refuse_live_qualification(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from unittest.mock import patch

        stage = {"stage": "test", "status": "pass"}
        with TemporaryDirectory() as temp, patch.object(harness, "read_local_delivery",
                                                        side_effect=ImportError("source tools unavailable")):
            report = harness.fixture_report([stage], expected_stages=("test",), delivery_root=Path(temp))
        self.assertEqual(report["live"]["status"], "refused")
        self.assertIs(report["qualified"], False)

    def test_missing_skipped_failed_or_partial_stage_is_not_pass(self):
        class Passing(unittest.TestCase):
            def runTest(self):
                self.assertTrue(True)

        class Skipped(unittest.TestCase):
            @unittest.skip("fixture skip")
            def runTest(self):
                pass

        class Failing(unittest.TestCase):
            def runTest(self):
                self.fail("synthetic failing case")

        for cases, expected in (([], 1), ([Passing()], 2), ([Skipped()], 1), ([Failing()], 1)):
            with self.subTest(cases=len(cases), expected=expected):
                stage = harness.measure_fixture_stage("claim", unittest.TestSuite(cases), expected)
                report = harness.fixture_report([stage], expected_stages=("claim",))
                self.assertNotEqual(stage["status"], "pass")
                self.assertEqual(report["fixture_status"], "fail")
                self.assertIs(report["qualified"], False)
                self.assertEqual(harness.exit_code(report, fixture_only=True), 1)

    def test_no_fixture_stage_cannot_be_a_success(self):
        report = harness.fixture_report([])
        self.assertEqual(report["fixture_status"], "fail")
        self.assertIs(report["qualified"], False)

    def test_missing_planned_stage_cannot_be_a_success(self):
        class Passing(unittest.TestCase):
            def runTest(self):
                self.assertTrue(True)

        stage = harness.measure_fixture_stage("source_graph", unittest.TestSuite([Passing()]), 1)
        report = harness.fixture_report([stage])
        self.assertEqual(report["fixture_status"], "fail")
        self.assertIs(report["qualified"], False)

    def test_declared_fixture_selectors_are_unique_and_cover_chain(self):
        stages = harness.FIXTURE_STAGES
        self.assertEqual(set(stages), {"source_graph", "claim", "lifecycle_recovery", "telemetry"})
        names = [name for cases in stages.values() for name in cases]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(cases for cases in stages.values()))
