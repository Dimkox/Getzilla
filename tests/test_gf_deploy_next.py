"""Deployment coordinator contract; never runs host commands or root operations."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call

from factory.runtime import gf_deploy_next as module


NOW = 1_800_000_000
BEFORE = "b" * 40
HEAD = "a" * 40


def qualification():
    return dict(schema_version=1, previous_sha=BEFORE, main_sha=HEAD,
                tree="c" * 40, bundle_sha256="d" * 64, deploy_sha256="e" * 64,
                bootstrap_sha256="f" * 64, constraints_sha256="1" * 64,
                wheels_sha256="2" * 64, verified_at=NOW - 5, expires_at=NOW + 100,
                ci_run=123456, required_checks={"linux": "success", "windows": "success"},
                approvals=[dict(pr=77, head_sha="3" * 40, merge_sha=HEAD, verdict_id=1234)],
                active_tasks=0, merge_quiesced=True, intake_quiesced=True)


class DeployNextTests(unittest.TestCase):
    def manifest(self, **updates):
        data = qualification()
        data.update(updates)
        return module.Qualification.decode(json.dumps(data).encode(), now=NOW)

    def test_exact_fresh_qualified_batch_only(self):
        manifest = self.manifest()
        self.assertEqual((manifest.previous_sha, manifest.main_sha), (BEFORE, HEAD))
        for changes in ({"main_sha": "../main"}, {"ci_run": True},
                        {"expires_at": NOW - 1}, {"expires_at": NOW + 1000},
                        {"required_checks": {"windows": "success", "linux": "failure"}},
                        {"approvals": []}, {"approvals": [dict(pr=77, head_sha="3" * 40,
                                                             merge_sha="d" * 40, verdict_id=1234)]},
                        {"active_tasks": 1}, {"active_tasks": False}, {"merge_quiesced": False},
                        {"intake_quiesced": False}, {"arbitrary_command": "sh"}):
            with self.subTest(changes=changes), self.assertRaises(module.DeployRefused):
                self.manifest(**changes)

    def test_qualification_rejects_duplicate_keys(self):
        raw = json.dumps(qualification()).replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1')
        with self.assertRaises(module.DeployRefused):
            module.Qualification.decode(raw.encode(), now=NOW)

    @unittest.skipUnless(os.name == "posix", "POSIX file ownership")
    def test_caller_writable_or_symlink_input_refused(self):
        with TemporaryDirectory() as directory:
            p = Path(directory) / "manifest"
            p.write_text("{}")
            p.chmod(0o666)
            with self.assertRaises(module.DeployRefused):
                module.root_regular(p)
            link = Path(directory) / "link"
            link.symlink_to(p)
            with self.assertRaises(module.DeployRefused):
                module.root_regular(link)

    @unittest.skipUnless(os.name == "posix", "POSIX fixed root command")
    def test_repo_copy_cannot_be_executed_as_privileged_command(self):
        from unittest.mock import patch
        with patch.object(module.os, "geteuid", return_value=0), patch.object(module.sys, "argv", ["test"]):
            with self.assertRaisesRegex(module.DeployRefused, "^root_fixed_command_required$"):
                module.main()

    def test_successful_transaction_uses_ordered_p0_to_p4(self):
        ops = Mock()
        manifest = self.manifest()
        module.deploy(ops, manifest)
        self.assertEqual(ops.method_calls, [
            call.preflight(manifest), call.backup(manifest),
            call.release(manifest), call.import_bundle(manifest),
            call.packet_worker(manifest), call.units(manifest),
            call.restart(manifest.main_sha), call.verify(manifest.main_sha),
        ])

    def test_each_mutating_failure_rolls_back_once_and_verifies_previous(self):
        for name in ("release", "import_bundle", "packet_worker", "units", "restart", "verify"):
            with self.subTest(stage=name):
                ops = Mock()
                getattr(ops, name).side_effect = [OSError("private detail"), None]
                with self.assertRaisesRegex(module.DeployRefused, "deployment_rolled_back"):
                    module.deploy(ops, self.manifest())
                ops.rollback.assert_called_once_with(self.manifest())
                self.assertEqual(ops.method_calls[-1], call.verify(BEFORE))

    def test_preflight_or_backup_failure_never_changes_live_state(self):
        for name in ("preflight", "backup"):
            with self.subTest(stage=name):
                ops = Mock()
                getattr(ops, name).side_effect = module.DeployRefused("not_ready")
                with self.assertRaises(module.DeployRefused):
                    module.deploy(ops, self.manifest())
                ops.release.assert_not_called()
                ops.rollback.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "POSIX atomic link restore")
    def test_pre_restart_rollback_does_not_stop_existing_worker(self):
        from unittest.mock import patch
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "releases").mkdir()
            (root / "releases" / BEFORE).mkdir()
            (root / "releases" / HEAD).mkdir()
            (root / "current").symlink_to(root / "releases" / HEAD)
            ops = module.HostOps()
            with (patch.object(module, "ROOT", root), patch.object(module, "FILES", ()),
                  patch.object(module, "systemctl") as ctl):
                ops.rollback(self.manifest())
                ctl.assert_called_once_with("daemon-reload")
            self.assertEqual((root / "current").resolve(), root / "releases" / BEFORE)

    def test_failed_rollback_is_a_distinct_stop(self):
        ops = Mock()
        ops.release.side_effect = OSError("private failure")
        ops.rollback.side_effect = OSError("private rollback")
        with self.assertRaisesRegex(module.DeployRefused, "^rollback_failed$"):
            module.deploy(ops, self.manifest())
        ops.rollback.assert_called_once()


if __name__ == "__main__":
    unittest.main()
