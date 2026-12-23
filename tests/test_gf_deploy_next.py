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

    @unittest.skipUnless(os.name == "posix", "POSIX filesystem semantics")
    def test_backup_restore_real_profile_and_untrusted_restore_name(self):
        from unittest.mock import patch
        import stat
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "releases" / BEFORE).mkdir(parents=True)
            (root / "releases" / HEAD).mkdir()
            (root / "current").symlink_to(root / "releases" / HEAD)
            profile_dir = root / "profiles"
            profile_dir.mkdir(mode=0o700)
            profile = profile_dir / "profile"
            profile.write_bytes(b"old")
            profile.chmod(0o640)
            original = profile.stat()
            victim = root / "unrelated"
            victim.write_bytes(b"unrelated")
            victim_info = victim.stat()
            ops = module.HostOps()
            with (patch.object(module, "ROOT", root),
                  patch.object(module, "BACKUPS", root / "backups"),
                  patch.object(module, "FILES", (profile,)),
                  patch.object(module, "root_directory"),
                  patch.object(ops, "check_quiet"),
                  patch.object(module, "systemctl")):
                ops.backup(self.manifest())
                profile.write_bytes(b"new")
                profile.chmod(0o600)
                (profile_dir / "profile.deploy-restore").symlink_to(victim)
                ops.rollback(self.manifest())
            self.assertEqual(profile.read_bytes(), b"old")
            restored = profile.stat()
            self.assertEqual((restored.st_uid, restored.st_gid, stat.S_IMODE(restored.st_mode)),
                             (original.st_uid, original.st_gid, stat.S_IMODE(original.st_mode)))
            self.assertEqual(victim.read_bytes(), b"unrelated")
            self.assertEqual((victim.stat().st_uid, victim.stat().st_gid),
                             (victim_info.st_uid, victim_info.st_gid))
            self.assertEqual((root / "current").resolve(), root / "releases" / BEFORE)

    @unittest.skipUnless(os.name == "posix", "POSIX filesystem semantics")
    def test_stop_failure_does_not_prevent_file_and_current_restore(self):
        from unittest.mock import patch
        import subprocess
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "releases" / BEFORE).mkdir(parents=True)
            (root / "releases" / HEAD).mkdir()
            (root / "current").symlink_to(root / "releases" / HEAD)
            profile = root / "profile"
            profile.write_bytes(b"old")
            ops = module.HostOps()
            with (patch.object(module, "ROOT", root),
                  patch.object(module, "BACKUPS", root / "backups"),
                  patch.object(module, "FILES", (profile,)),
                  patch.object(module, "root_directory"),
                  patch.object(ops, "check_quiet"),
                  patch.object(module, "systemctl") as ctl):
                ops.backup(self.manifest())
                profile.write_bytes(b"new")
                ops.restart_started = True
                ctl.side_effect = lambda *a: (_ for _ in ()).throw(subprocess.TimeoutExpired(a, 150)) if a[0] == "stop" else b""
                with self.assertRaises((module.DeployRefused, subprocess.TimeoutExpired)):
                    ops.rollback(self.manifest())
            self.assertEqual(profile.read_bytes(), b"old")
            self.assertEqual((root / "current").resolve(), root / "releases" / BEFORE)

    @unittest.skipUnless(os.name == "posix", "POSIX filesystem semantics")
    def test_early_backup_refusal_does_not_poison_next_attempt(self):
        from unittest.mock import patch
        with TemporaryDirectory() as directory:
            root = Path(directory)
            profile = root / "profile"
            profile.symlink_to(root / "missing")
            with (patch.object(module, "BACKUPS", root / "backups"),
                  patch.object(module, "FILES", (profile,)),
                  patch.object(module, "root_directory")):
                ops = module.HostOps()
                with patch.object(ops, "check_quiet"):
                    with self.assertRaises(module.DeployRefused):
                        ops.backup(self.manifest())
                profile.unlink()
                profile.write_bytes(b"old")
                next_ops = module.HostOps()
                with patch.object(next_ops, "check_quiet"):
                    next_ops.backup(self.manifest())
                self.assertEqual((next_ops.backup_dir / "0").read_bytes(), b"old")

    def test_systemctl_stop_has_margin_over_unit_timeout(self):
        from unittest.mock import patch
        with patch.object(module, "command", return_value=b"") as cmd:
            module.systemctl("stop", module.WORKER)
            self.assertGreater(cmd.call_args.kwargs.get("timeout", 60), 60)

    @unittest.skipUnless(os.name == "posix", "POSIX signals")
    def test_sighup_interrupts_and_second_signal_cannot_interrupt_rollback(self):
        import signal
        original = {s: signal.getsignal(s) for s in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT)}
        # No signal is sent to any external process; invoke installed callbacks.
        ops = Mock()
        def interrupted(_manifest):
            handler = signal.getsignal(signal.SIGHUP)
            self.assertTrue(callable(handler))
            handler(signal.SIGHUP, None)
        def rollback(_manifest):
            for signum in original:
                self.assertEqual(signal.getsignal(signum), signal.SIG_IGN)
        ops.release.side_effect = interrupted
        ops.rollback.side_effect = rollback
        try:
            with module.deployment_signals():
                with self.assertRaisesRegex(module.DeployRefused, "deployment_rolled_back"):
                    module.deploy(ops, self.manifest())
        finally:
            for signum, handler in original.items():
                signal.signal(signum, handler)
        ops.rollback.assert_called_once()

    @unittest.skipUnless(os.name == "posix", "POSIX deployment staging")
    def test_preflight_bad_digest_and_unqualified_history_on_real_bundle(self):
        import dataclasses
        import hashlib
        import subprocess
        import time
        from unittest.mock import patch
        with TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL).decode().strip()
            git("init", "-b", "main")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "Test")
            runtime = repo / "factory/runtime"
            runtime.mkdir(parents=True)
            script = runtime / "gf_deploy.sh"
            script.write_bytes(b"fixture\n")
            git("add", ".")
            git("commit", "-m", "base")
            before = git("rev-parse", "HEAD")
            git("checkout", "-b", "review")
            (repo / "review").write_text("approved")
            git("add", ".")
            git("commit", "-m", "review")
            reviewed = git("rev-parse", "HEAD")
            git("checkout", "main")
            git("merge", "--no-ff", "review", "-m", "merge")
            merge = git("rev-parse", "HEAD")
            (root / "releases" / before).mkdir(parents=True)
            (root / "releases" / before / "RELEASE_SHA").write_text(before + "\n")
            (root / "current").symlink_to(root / "releases" / before)
            inbox = root / "inbox"
            inbox.mkdir()
            git("bundle", "create", str(inbox / "release.bundle"), "main")
            (inbox / "gf_deploy.sh").write_bytes(script.read_bytes())
            for name in ("gf_bootstrap.py", "constraints"):
                (inbox / name).write_bytes(b"fixture\n")
            (inbox / "wheels").mkdir()
            (inbox / "wheels" / "test.whl").write_bytes(b"fixture wheel")
            def digest(path):
                return hashlib.sha256(path.read_bytes()).hexdigest()
            (inbox / "wheels.sha256").write_text(digest(inbox / "wheels/test.whl") + "  test.whl\n")
            q = dataclasses.replace(self.manifest(), previous_sha=before, main_sha=merge,
                tree=git("rev-parse", "HEAD^{tree}"), bundle_sha256=digest(inbox / "release.bundle"),
                deploy_sha256=digest(inbox / "gf_deploy.sh"), bootstrap_sha256=digest(inbox / "gf_bootstrap.py"),
                constraints_sha256=digest(inbox / "constraints"), wheels_sha256=digest(inbox / "wheels.sha256"),
                expires_at=int(time.time())+60, approvals=[dict(pr=77, head_sha=reviewed, merge_sha=merge, verdict_id=1234)])
            with (patch.object(module, "ROOT", root), patch.object(module, "INBOX", inbox),
                  patch.object(module, "root_directory"),
                  patch.object(module, "root_regular", side_effect=lambda path: path.lstat())):
                op = module.HostOps()
                with patch.object(op, "check_quiet"):
                    with self.assertRaisesRegex(module.DeployRefused, "digest_mismatch"):
                        op.preflight(dataclasses.replace(q, bundle_sha256="0"*64))
                    op.preflight(q)
                op.discard_preflight()
                git("checkout", "-b", "unapproved")
                git("commit", "--allow-empty", "-m", "unapproved extra review")
                git("checkout", "main")
                git("merge", "--no-ff", "unapproved", "-m", "unapproved extra merge")
                (inbox / "release.bundle").unlink()
                git("bundle", "create", str(inbox / "release.bundle"), "main")
                q = dataclasses.replace(q, main_sha=git("rev-parse", "HEAD"),
                    tree=git("rev-parse", "HEAD^{tree}"), bundle_sha256=digest(inbox / "release.bundle"))
                next_op = module.HostOps()
                with patch.object(next_op, "check_quiet"):
                    with self.assertRaisesRegex(module.DeployRefused, "unqualified_history"):
                        next_op.preflight(q)
                next_op.discard_preflight()

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor validation")
    def test_backup_rejects_source_symlink_swap_before_open(self):
        from unittest.mock import patch
        with TemporaryDirectory() as directory:
            root = Path(directory)
            profile = root / "profile"
            profile.write_bytes(b"old")
            unrelated = root / "unrelated"
            unrelated.write_bytes(b"unrelated")
            real_open = os.open
            def swap(path, flags, *args, **kwargs):
                if path == profile.name and kwargs.get("dir_fd") is not None:
                    profile.unlink()
                    profile.symlink_to(unrelated)
                return real_open(path, flags, *args, **kwargs)
            with (patch.object(module, "BACKUPS", root / "backups"),
                  patch.object(module, "FILES", (profile,)),
                  patch.object(module, "root_directory"),
                  patch.object(module.os, "open", side_effect=swap)):
                op = module.HostOps()
                with patch.object(op, "check_quiet"):
                    with self.assertRaisesRegex(module.DeployRefused, "backup_source_invalid"):
                        op.backup(self.manifest())
                self.assertFalse((op.backup_dir / "0").exists())
            self.assertEqual(unrelated.read_bytes(), b"unrelated")


if __name__ == "__main__":
    unittest.main()
