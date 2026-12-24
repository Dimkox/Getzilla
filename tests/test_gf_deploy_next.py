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

    def native_scope(self):
        return dict(repository="Dimkox/Getzilla", root="11111111-1111-4111-8111-111111111111",
                    intent="22222222-2222-4222-8222-222222222222",
                    source_digest="4"*64, spec_digest="5"*64, revision=3, target="claw")

    def test_qualification_native_scope_is_strict_opt_in(self):
        scope = self.native_scope()
        self.assertIsNone(self.manifest().native_scope)
        self.assertEqual(self.manifest(schema_version=2,native_scope=scope).native_scope,scope)
        for changes in (dict(schema_version=1,native_scope=scope), dict(schema_version=2),
                        dict(schema_version=2,native_scope={**scope,"target":"foreign"}),
                        dict(schema_version=2,native_scope={**scope,"revision":True}),
                        dict(schema_version=2,native_scope={**scope,"root":"not-uuid"}),
                        dict(schema_version=2,native_scope={**scope,"passed":True}),
                        dict(schema_version=2,native_scope={**scope,"source_digest":""})):
            with self.subTest(changes=changes), self.assertRaises(module.DeployRefused):
                self.manifest(**changes)

    def test_native_terminal_publication_is_after_successful_p0_to_p4(self):
        ops = Mock()
        q = self.manifest(schema_version=2,native_scope=self.native_scope())
        module.deploy(ops,q,qualification_digest="6"*64)
        self.assertEqual(ops.method_calls[-2:],
                         [call.verify(q.main_sha),call.publish_native_effect(q,"6"*64)])
        for stage in ("preflight","backup","release","import_bundle","packet_worker","units","restart","verify"):
            with self.subTest(stage=stage):
                ops=Mock()
                getattr(ops,stage).side_effect=[OSError("private"),None]
                with self.assertRaises((OSError,module.DeployRefused)):
                    module.deploy(ops,q,qualification_digest="6"*64)
                ops.publish_native_effect.assert_not_called()
        ops=Mock()
        ops.publish_native_effect.side_effect=OSError("private")
        with self.assertRaisesRegex(module.DeployRefused,"deployment_effect_unavailable"):
            module.deploy(ops,q,qualification_digest="6"*64)
        ops.rollback.assert_not_called()

    @unittest.skipUnless(os.name=="posix","POSIX atomic effect publication")
    def test_native_effect_uses_real_immutable_file_and_refuses_duplicate(self):
        from hashlib import sha256
        from unittest.mock import patch

        with TemporaryDirectory() as directory:
            effects=Path(directory)
            q=self.manifest(schema_version=2,native_scope=self.native_scope())
            ops=module.HostOps()
            with (patch.object(module,"NATIVE_EFFECTS",effects),
                  patch.object(module,"root_directory"),
                  patch.object(ops,"_native_identity",return_value=("7"*32,"8"*32)) as identity,
                  patch.object(ops,"_native_health") as health):
                ref=ops.publish_native_effect(q,"6"*64)
                actual=effects/(ref+".json")
                self.assertEqual(sha256(actual.read_bytes()).hexdigest(),ref)
                self.assertEqual(actual.stat().st_mode & 0o777,0o444)
                self.assertEqual(actual.stat().st_nlink,1)
                self.assertEqual(len(list(effects.iterdir())),1)
                record=json.loads(actual.read_bytes())
                self.assertEqual(record["scope"],q.native_scope)
                self.assertEqual(record["qualification_digest"],"6"*64)
                self.assertEqual(record["worker_invocation"],"7"*32)
                self.assertEqual(identity.call_count,2)
                health.assert_called_once()
                with self.assertRaises(FileExistsError):
                    ops.publish_native_effect(q,"6"*64)
                self.assertEqual(len(list(effects.iterdir())),1)
                identity.side_effect=[("7"*32,"8"*32),("9"*32,"8"*32)]
                with self.assertRaises(module.DeployRefused):
                    ops.publish_native_effect(q,"7"*64)
                self.assertEqual(len(list(effects.iterdir())),1)

    @unittest.skipUnless(os.name=="posix","POSIX exact release identity")
    def test_native_identity_reads_exact_marker_and_systemd_invocations(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        with TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            release=root/"releases"/HEAD
            release.mkdir(parents=True)
            marker=release/"RELEASE_SHA"
            marker.write_bytes(HEAD.encode("ascii")+b"\n")
            current=root/"current"
            current.symlink_to(release)
            original=Path.lstat
            def owned_link(path,*args,**kwargs):
                info=original(path,*args,**kwargs)
                if path==current:
                    return SimpleNamespace(st_mode=info.st_mode,st_uid=0)
                return info
            worker=dict(ActiveState="active",SubState="running",NRestarts="0",
                        StatusText=f"Factory packet v2 {HEAD} "+"7"*32,InvocationID="7"*32)
            server=dict(ActiveState="active",SubState="running",NRestarts="0",InvocationID="8"*32)
            ops=module.HostOps()
            with (patch.object(module,"ROOT",root),
                  patch.object(module,"root_directory"),
                  patch.object(module,"root_regular",lambda p:p.stat()),
                  patch.object(Path,"lstat",owned_link),
                  patch.object(ops,"_native_properties",side_effect=lambda unit,*fields:
                      {k:(worker if unit==module.WORKER else server)[k] for k in fields})):
                self.assertEqual(ops._native_identity(HEAD),("7"*32,"8"*32))
                server["InvocationID"]=""
                with self.assertRaises(module.DeployRefused):
                    ops._native_identity(HEAD)
                server["InvocationID"]="8"*32
                marker.write_bytes(BEFORE.encode("ascii"))
                with self.assertRaises(module.DeployRefused):
                    ops._native_identity(HEAD)

    def test_native_systemd_and_readiness_reads_are_bounded(self):
        from unittest.mock import patch
        ops=module.HostOps()
        with patch.object(module,"command",return_value=b"InvocationID="+b"a"*32) as command:
            self.assertEqual(ops._native_properties(module.SERVER,"InvocationID"),{"InvocationID":"a"*32})
            command.assert_called_once_with(["/usr/bin/systemctl","show",module.SERVER,"-p","InvocationID"],
                                            timeout=3)
        with patch.object(module,"command",return_value=b"InvocationID=one\nInvocationID=two"):
            with self.assertRaises(module.DeployRefused):
                ops._native_properties(module.SERVER,"InvocationID")
        with patch.object(module,"command",return_value=b"503"):
            with self.assertRaises(module.DeployRefused):
                ops._native_health()

    def test_native_without_qualification_digest_refuses_before_mutation(self):
        ops=Mock()
        q=self.manifest(schema_version=2,native_scope=self.native_scope())
        with self.assertRaises(module.DeployRefused):
            module.deploy(ops,q)
        self.assertEqual(ops.method_calls,[])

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

    @unittest.skipUnless(os.name=="posix","POSIX private bundle staging")
    def test_import_bundle_private_installation_parent_real_git_and_cleanup(self):
        import dataclasses
        import pwd
        import subprocess
        from types import SimpleNamespace
        from unittest.mock import patch

        with TemporaryDirectory() as directory:
            base=Path(directory).resolve()
            root=base/"installation"
            root.mkdir(mode=0o755)
            inbox=root/"inbox"
            inbox.mkdir()
            unrelated=root/"gf-deploy-next-existing"
            unrelated.mkdir()
            witness=unrelated/"keep"
            witness.write_bytes(b"untouched")
            source=base/"source"
            source.mkdir()
            clone=base/"clone"
            def git(repo,*args):
                return subprocess.check_output(["/usr/bin/git","-C",str(repo),*args],stderr=subprocess.DEVNULL)
            git(source,"init","-b","main")
            git(source,"config","user.email","test@example.invalid")
            git(source,"config","user.name","Test")
            git(source,"commit","--allow-empty","-m","base")
            subprocess.check_call(["/usr/bin/git","clone","-q",str(source),str(clone)])
            old=(git(clone,"rev-parse","HEAD"),git(clone,"show-ref"))
            git(source,"commit","--allow-empty","-m","next")
            sha=git(source,"rev-parse","HEAD").decode().strip()
            git(source,"bundle","create",str(inbox/"release.bundle"),"main")
            q=dataclasses.replace(self.manifest(),main_sha=sha)
            stages=[]
            fail=False
            real_lstat=Path.lstat

            def simulated_parent_owner(path,*args,**kwargs):
                info=real_lstat(path,*args,**kwargs)
                if path==root:
                    # Executor lacks root; retain the real file type/mode
                    # and simulate only the privileged installation owner.
                    return SimpleNamespace(st_mode=info.st_mode,st_uid=0)
                return info

            def worker_command(argv,*,timeout):
                self.assertEqual(argv[:7],["/usr/sbin/runuser","-u","getzilla-factory","--",
                                         "/usr/bin/git","-C",str(clone)])
                self.assertEqual(timeout,120)
                args=argv[7:]
                if args[:2]==["bundle","verify"]:
                    path=Path(args[2])
                    self.assertEqual(path.parent.parent,root)
                    self.assertEqual(path.parent.stat().st_mode & 0o777,0o700)
                    self.assertEqual(path.stat().st_mode & 0o777,0o600)
                    self.assertEqual(path.read_bytes(),(inbox/"release.bundle").read_bytes())
                    stages.append(path.parent)
                    if fail:
                        raise subprocess.CalledProcessError(1,argv)
                return git(clone,*args)

            with (patch.object(module,"ROOT",root),patch.object(module,"INBOX",inbox),
                  patch.object(module,"CLONE",clone),
                  patch.object(Path,"lstat",simulated_parent_owner),
                  patch.object(pwd,"getpwnam",return_value=SimpleNamespace(pw_uid=os.getuid(),pw_gid=os.getgid())),
                  patch.object(module.os,"chown",side_effect=lambda path,uid,gid:
                        self.assertEqual((uid,gid),(os.getuid(),os.getgid()))) as ownership,
                  patch.object(module,"command",side_effect=worker_command) as commands):
                op=module.HostOps()
                op.import_bundle(q)
                self.assertEqual((git(clone,"rev-parse","HEAD"),git(clone,"show-ref")),old)
                git(clone,"cat-file","-e",sha+"^{commit}")
                self.assertEqual([item.args[0] for item in ownership.call_args_list],
                                 [stages[0]/"release.bundle",stages[0]])
                self.assertFalse(stages[0].exists())
                fail=True
                with self.assertRaises(subprocess.CalledProcessError):
                    op.import_bundle(q)
                self.assertFalse(stages[1].exists())
                root.chmod(0o777)
                commands.reset_mock()
                try:
                    with self.assertRaisesRegex(module.DeployRefused,"untrusted_input"):
                        op.import_bundle(q)
                    commands.assert_not_called()
                    self.assertEqual(list(root.glob("gf-deploy-next-*")),[unrelated])
                    self.assertEqual(witness.read_bytes(),b"untouched")
                finally:
                    root.chmod(0o755)
                alias=base/"installation-alias"
                alias.symlink_to(root)
                with patch.object(module,"ROOT",alias):
                    with self.assertRaisesRegex(module.DeployRefused,"untrusted_input"):
                        op.import_bundle(q)
                    commands.assert_not_called()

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
