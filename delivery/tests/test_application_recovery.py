"""Non-authorizing data recovery planning, not live target acceptance."""
import unittest
from dataclasses import replace

from delivery.tests.synthetic_fixtures import (
    SYNTHETIC_DECISION_TIME,
    synthetic_denied_decision,
    synthetic_plan,
    synthetic_promotion,
)

from getzilla_delivery import recovery
from getzilla_delivery.contracts import ContractError, canonical_digest


class ApplicationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.promotion = synthetic_promotion(
            plan=synthetic_plan(allowed_recovery_actions=("restore_previous",)))
        self.failed = synthetic_denied_decision(self.promotion)

    def inputs(self):
        obs = recovery.DataObservationV1
        common = {
            "repository_id": self.promotion.repository_id,
            "environment": self.failed.environment,
            "environment_set_digest": self.promotion.environment_set_digest,
            "target_digest": "a" * 64, "database_digest": "b" * 64,
            "schema_digest": "c" * 64, "generation": 0, "data_digest": "d" * 64,
        }
        baseline = obs(**common, artifact_digest=self.promotion.previous_signed_artifact.artifact_digest,
                       snapshot_digest="e" * 64, observed_at="2026-09-02T09:10:00Z")
        current = obs(**common, artifact_digest=self.promotion.artifact.artifact_digest,
                      snapshot_digest="f" * 64, observed_at=SYNTHETIC_DECISION_TIME)
        shadow = replace(baseline, database_digest="0" * 64, snapshot_digest="1" * 64,
                         observed_at="2026-09-02T09:21:30Z")
        backup = recovery.BackupObservationV1(baseline, "2" * 64, shadow, "2" * 64)
        return current, backup

    def select(self, current, backup):
        return recovery.plan_data_recovery(
            self.promotion, self.failed, SYNTHETIC_DECISION_TIME, current=current, backup=backup)

    def test_equal_qualified_records_are_only_a_review_candidate_not_authority(self):
        self.assertTrue(hasattr(recovery, "plan_data_recovery"), "V2 evidence planner missing")
        current, backup = self.inputs()
        plan = self.select(current, backup)
        self.assertIsInstance(plan, recovery.RecoveryPlanV2)
        self.assertEqual(plan.disposition, "restore_review_required")
        self.assertEqual(plan.recovery.action, "restore_previous")
        self.assertEqual(plan.current_digest, canonical_digest(current))
        self.assertEqual(plan.backup_digest, canonical_digest(backup))
        self.assertEqual(plan, self.select(current, backup))

    def test_stale_generation_or_data_digest_requires_forward(self):
        current, backup = self.inputs()
        for changed in (
            replace(current, generation=3, data_digest="3" * 64),
            replace(current, generation=3),
            replace(current, data_digest="3" * 64),
            replace(current, schema_digest="4" * 64),
        ):
            with self.subTest(changed=changed):
                self.assertEqual(self.select(changed, backup).disposition, "forward_required")

    def test_unknown_wrong_target_stale_observation_or_shadow_mismatch_blocks(self):
        current, backup = self.inputs()
        cases = (
            (None, backup), (current, None),
            (replace(current, target_digest="5" * 64), backup),
            (replace(current, database_digest="5" * 64), backup),
            (replace(current, generation=0, observed_at="2026-09-02T09:10:00Z"), backup),
            (current, replace(backup, restored_archive_digest="5" * 64)),
            (current, replace(backup, restored=replace(backup.restored, data_digest="5" * 64))),
            (current, replace(backup, restored=replace(backup.restored,
                                                        database_digest=backup.baseline.database_digest))),
        )
        for live, copy in cases:
            with self.subTest(live=live, copy=copy):
                self.assertEqual(self.select(live, copy).disposition, "blocked")

    def test_invalid_data_contract_and_unchanged_existing_authority(self):
        current, backup = self.inputs()
        with self.assertRaises(ContractError):
            replace(current, generation=True)
        with self.assertRaises(ContractError):
            replace(current, data_digest="unknown")
        with self.assertRaises(recovery.RecoverySelectionError):
            recovery.plan_data_recovery(
                self.promotion, self.failed, "2026-09-02T13:00:00Z", current=current, backup=backup)

    def test_v1_halt_remains_default_and_never_promoted_to_data_rollback(self):
        current, backup = self.inputs()
        promotion = synthetic_promotion()
        denied = synthetic_denied_decision(promotion)
        old = recovery.choose_recovery(promotion, denied, SYNTHETIC_DECISION_TIME)
        plan = recovery.plan_data_recovery(
            promotion, denied, SYNTHETIC_DECISION_TIME, current=current, backup=backup)
        self.assertEqual(old.action, "halt")
        self.assertEqual(plan.recovery, old)
        self.assertEqual(plan.disposition, "blocked")
