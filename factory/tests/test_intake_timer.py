"""Exercise the system service without a live system manager, PostgreSQL, repo or GitHub."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from factory.tests.cycle_memory import MemoryStore
from getzilla_factory import continuation
from scripts import getzilla_factory_intake as runner


@unittest.skipUnless(sys.platform == "linux", "the system timer uses Linux")
class IntakeTimerTests(unittest.TestCase):
    def setUp(self):
        # The intake reads its hold from the continuation store.
        patcher = patch.object(continuation, "connection_factory", MemoryStore().connect)
        patcher.start()
        self.addCleanup(patcher.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.reload = Mock()
        self.units = self.root / "units"
        self.state = self.root / "intake"
        self.ledger = self.state / "admission.sqlite"
        self.legacy = self.root / "legacy" / "admission.sqlite"

    def install(self):
        from factory.runtime import intake_units
        intake_units.install(self.units, self.state, sync_uid=993,
                             ledger_check=lambda state, existing: intake_units.prepare_ledger(
                                 state, existing, self.legacy), reload=self.reload)

    def remove(self):
        from factory.runtime import intake_units
        intake_units.remove(self.units, sync_uid=993, reload=self.reload)

    def test_legacy_ledger_moves_once_and_rejects_sidecars_or_multiple_links(self):
        from getzilla_factory.github_intake import initialize_admission_state
        self.legacy.parent.mkdir(mode=0o700)
        initialize_admission_state(self.legacy)
        inode = self.legacy.stat().st_ino
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(self.legacy) + suffix)
            sidecar.touch()
            with self.assertRaises(ValueError):
                self.install()
            sidecar.unlink()
            self.assertFalse(self.state.exists())
        alias = self.root / "alias"
        os.link(self.legacy, alias)
        with self.assertRaises(ValueError):
            self.install()
        alias.unlink()
        self.legacy.chmod(0o644)
        with self.assertRaises(ValueError):
            self.install()
        self.legacy.chmod(0o600)
        self.reload.side_effect = [OSError("reload failed"), None]
        with self.assertRaises(OSError):
            self.install()
        self.assertTrue(self.legacy.exists())
        self.assertFalse(self.state.exists())
        self.reload.side_effect = None
        self.install()
        self.assertFalse(self.legacy.exists())
        self.assertEqual(self.ledger.stat().st_ino, inode)
        self.install()
        self.assertEqual(self.ledger.stat().st_ino, inode)

    def test_provision_failure_does_not_leave_an_empty_ledger_or_units(self):
        def fail(path):
            path.touch(mode=0o600)
            raise OSError("incomplete schema")

        with patch("getzilla_factory.github_intake.initialize_admission_state", side_effect=fail):
            with self.assertRaises(OSError):
                self.install()
        self.assertFalse(self.state.exists())
        self.assertFalse(list(self.units.iterdir()))

    def test_sync_uid_excludes_factory_root_and_pall(self):
        from factory.runtime import intake_units
        account = Mock(pw_name="getzilla-intake-sync", pw_uid=993, pw_shell="/usr/sbin/nologin")
        with (patch.object(intake_units.pwd, "getpwnam", side_effect=lambda name:
                           Mock(pw_uid=1000) if name == "pall" else account),
              patch.object(intake_units.pwd, "getpwuid", return_value=account),
              patch.object(os, "geteuid", return_value=0)):
            self.assertEqual(intake_units.checked_sync_uid(), 993)
            for uid in (0, 994, 1000):
                account.pw_uid = uid
                with self.assertRaises(ValueError):
                    intake_units.checked_sync_uid()

    def test_missing_legacy_ledger_never_reinitialized(self):
        self.legacy.parent.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.ledger.exists())

    def test_linux_ledger_never_replaces_main_or_recreates_missing_state(self):
        from factory.runtime import intake_units
        self.install()
        original = self.ledger.read_bytes()
        main_inode = self.ledger.stat().st_ino
        selector = self.units / "getzilla-packet.conf"
        self.assertEqual(intake_units.selected_ref(self.units), "main")
        main = ("FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2.json\n"
                "FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\nFACTORY_PACKET_BASE=" + "a" * 40 + "\n")
        selector.write_text(main + "FACTORY_PACKET_BASE_REF=main\n")
        selector.chmod(0o644)
        self.assertEqual(intake_units.selected_ref(self.units), "main")
        selector.write_text("FACTORY_PACKET_BASE_REF=main\n")
        self.assertEqual(intake_units.selected_ref(self.units), "main")
        dropin = self.units / "getzilla-factory-worker.service.d/99-packet-worker.conf"
        dropin.parent.mkdir()
        dropin.touch()
        with self.assertRaises(ValueError):
            intake_units.selected_ref(self.units)
        selector.unlink()
        with self.assertRaises(ValueError):
            intake_units.selected_ref(self.units)
        dropin.unlink()
        dropin.parent.rmdir()
        branch = main + "FACTORY_PACKET_BASE_REF=l5/linux-only-20261225\n"
        selector.write_text(branch + "FACTORY_LINUX_ONLY_ISSUE=321\n")
        selector.chmod(0o644)
        self.assertEqual(intake_units.selected_ref(self.units), intake_units.LINUX_BASE_REF)
        for value in (branch, branch + "FACTORY_LINUX_ONLY_ISSUE=0\n", branch + "FACTORY_LINUX_ONLY_ISSUE=01\n",
                      branch + "FACTORY_LINUX_ONLY_ISSUE=9223372036854775808\n",
                      main + "FACTORY_PACKET_BASE_REF=other/branch\n",
                      "FACTORY_PACKET_BASE_REF=main\nFACTORY_LINUX_ONLY_ISSUE=321\n"):
            selector.write_text(value)
            with self.assertRaises(ValueError):
                intake_units.selected_ref(self.units)
        with self.assertRaises((ValueError, FileNotFoundError)):
            intake_units.prepare_linux_ledger(self.state, provision=False)
        linux = self.state / "admission-linux-only-20261225.sqlite"
        self.assertFalse(linux.exists())
        intake_units.prepare_linux_ledger(self.state, provision=True)
        linux_inode = linux.stat().st_ino
        intake_units.prepare_linux_ledger(self.state, provision=True)
        intake_units.prepare_linux_ledger(self.state, provision=False)
        self.assertEqual(linux.stat().st_ino, linux_inode)
        self.assertEqual(linux.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.ledger.stat().st_ino, main_inode)
        self.assertEqual(self.ledger.read_bytes(), original)
        linux.unlink()
        for provision in (False, True):
            with self.assertRaises((ValueError, FileNotFoundError)):
                intake_units.prepare_linux_ledger(self.state, provision=provision)
            self.assertFalse(linux.exists())
        self.assertEqual(self.ledger.read_bytes(), original)

    def test_failed_reload_removes_only_new_units(self):
        self.install()
        timer = self.units / "getzilla-factory-intake.timer"
        timer.unlink()
        original = set(self.units.iterdir())
        self.reload.side_effect = [OSError("reload failed"), None]
        with self.assertRaises(OSError):
            self.install()
        self.assertEqual(set(self.units.iterdir()), original)
        self.assertTrue(self.ledger.is_file())

    def test_disabled_install_is_repeatable_and_preserves_the_pin_on_removal(self):
        self.install()
        inode = self.ledger.stat().st_ino
        self.assertEqual(self.ledger.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        service = self.units / "getzilla-factory-intake.service"
        timer = service.with_suffix(".timer")
        fetch = self.units / "getzilla-factory-intake-sync.service"
        path = service.with_suffix(".path")
        self.assertEqual(set(self.units.iterdir()), {service, timer, fetch, path})
        self.assertIn("PathModified=/etc/systemd/system/getzilla-packet.conf\n", path.read_text())
        self.assertIn("Unit=getzilla-factory-intake.service\n", path.read_text())
        self.assertIn("ExecStartPost=+/usr/bin/python3 -ISB ", fetch.read_text())
        self.assertIn("intake_credentials.py", fetch.read_text())
        self.assertIn("StateDirectory=getzilla-factory-intake", service.read_text())
        self.assertIn("LoadCredential=actors:/run/getzilla-intake-credentials/actors", service.read_text())
        self.assertNotRegex(service.read_text(), r"(?m)^\s*Exec\w+\s*=\s*[-:@|]*[+!]")
        self.assertIn("FACTORY_INTAKE_OWNER_UID=993", service.read_text())
        self.assertIn("User=getzilla-intake-sync", fetch.read_text())
        self.assertIn("OnActiveSec=1h", timer.read_text())
        self.assertIn("StateDirectoryMode=0700", service.read_text())
        for unit in (service, fetch):
            self.assertIn("ProtectHome=true", unit.read_text())
            self.assertNotIn("PrivateUsers", unit.read_text())
            self.assertNotIn("IPAddressDeny", unit.read_text())
            self.assertIn("ProtectSystem=strict", unit.read_text())
            self.assertIn("NoNewPrivileges=yes", unit.read_text())
            self.assertNotIn("TemporaryFileSystem=/etc", unit.read_text())
            self.assertNotIn("/home/pall", unit.read_text())
            self.assertNotIn("UID=1000", unit.read_text())
        self.assertIn("StateDirectory=getzilla-intake-sync", fetch.read_text())
        self.assertIn("StateDirectoryMode=0755", fetch.read_text())
        self.assertIn("RefuseManualStart=yes", fetch.read_text())
        self.assertIn("EnvironmentFile=/etc/systemd/system/getzilla-packet.conf", fetch.read_text())
        self.assertNotIn("factory.env", fetch.read_text())
        self.assertIn("StateDirectory=getzilla-intake-sync getzilla-intake-sync-linux-only-20261225", fetch.read_text())
        self.assertIn("ReadOnlyPaths=/var/lib/getzilla-intake-sync /var/lib/getzilla-intake-sync-linux-only-20261225", service.read_text())
        self.assertNotIn("Environment=FACTORY_INTAKE_LEDGER=", service.read_text())
        runtime = Path(__file__).resolve().parents[1] / "runtime"
        for name, state in (("getzilla-factory-publish-select", "getzilla-factory-publish-select-linux-only"),
                            ("getzilla-factory-publish-export", "getzilla-factory-publish-linux-only"),
                            ("gz-publish", None)):
            unit = (runtime / (name + ".service.in")).read_text()
            self.assertIn("EnvironmentFile=/etc/systemd/system/getzilla-packet.conf", unit)
            if state:
                self.assertIn(state, unit)
        self.assertNotIn("factory.env", (runtime / "getzilla-factory-publish-export.service.in").read_text())
        self.assertIn("-IB -m getzilla_factory.intake_clone", fetch.read_text())
        self.assertIn("Requires=" + fetch.name, service.read_text())
        self.assertIn("After=" + fetch.name, service.read_text())
        self.assertIn("ReadOnlyPaths=/var/lib/getzilla-intake-sync", service.read_text())
        self.assertIn(" --check", service.read_text())
        self.assertIn("OnUnitInactiveSec=1h", timer.read_text())
        for part in ("Type=oneshot", "UMask=0077", "User=getzilla-factory",
                     "ReadOnlyPaths=/opt/getzilla-factory", "-IB", "--scheduled"):
            self.assertIn(part, service.read_text())
        removed = {key for line in service.read_text().splitlines() if line.startswith("UnsetEnvironment=")
                   for key in line.split("=", 1)[1].split()}
        for role in ("ARTIFACT_ATTESTOR", "SEMANTIC_ADJUDICATOR", "SEMANTIC_COORDINATOR", "SEMANTIC_VALIDATOR"):
            self.assertIn(f"FACTORY_{role}_DATABASE_URL", removed)
        self.assertNotIn("FACTORY_DATABASE_URL", removed)
        self.assertIn("FACTORY_WORKER_REPOSITORY", removed)
        self.install()
        self.assertEqual(inode, self.ledger.stat().st_ino)
        timer.write_text("foreign")
        for operation in (self.install, self.remove):
            with self.assertRaises(ValueError):
                operation()
            self.assertEqual(timer.read_text(), "foreign")
            self.assertTrue(service.exists())
        timer.unlink()
        self.install()
        self.remove()
        self.assertFalse(list(self.units.iterdir()))
        self.assertEqual(inode, self.ledger.stat().st_ino)
        self.ledger.unlink()
        with self.assertRaises(FileNotFoundError):
            self.install()
        self.assertFalse(self.ledger.exists())

    def test_reject_enablement_lost_state_and_invalid_ledger(self):
        wants = self.units / "timers.target.wants"
        self.units.mkdir(mode=0o700)
        wants.mkdir(mode=0o700)
        link = wants / "getzilla-factory-intake.timer"
        link.symlink_to(self.units / link.name)
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.state.exists())
        link.unlink()
        self.install()
        self.state.rename(self.root / "backup")
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.state.exists())
        self.state.mkdir(mode=0o700)
        self.ledger.touch(mode=0o600)
        with self.assertRaises(ValueError), runner.scan_lock(self.ledger):
            self.fail("empty ledger")

    def test_missing_ledger_or_overlap_refuses_before_poll(self):
        self.install()
        with patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.ledger)), patch.object(runner, "main") as main:
            with runner.scan_lock(self.ledger):
                with self.assertRaises(BlockingIOError), runner.scan_lock(self.ledger):
                    self.fail("overlapping scan")
            self.ledger.unlink()
            self.assertEqual(runner.scheduled(), 2)
            main.assert_not_called()

    def seed_retry(self):
        from factory.tests import packet_fixture as fixture

        self.install()
        row = ("dimkox/getzilla", 857, *fixture.LABEL, fixture.SOURCE,
               json.dumps({"exact_base_sha": "b" * 40}))
        rows = [row, (row[0], 858, *row[2:])]
        with runner.scan_lock(self.ledger) as db, db:
            db.executemany("INSERT INTO issue_admission VALUES (?,?,?,?,?,?)", rows)
        return rows

    @staticmethod
    def admissions(path):
        with runner.scan_lock(path) as db:
            return db.execute("SELECT * FROM issue_admission ORDER BY number").fetchall()

    def test_retry_packet_locks_through_check_and_removes_only_backed_up_row(self):
        rows = self.seed_retry()

        def verify():
            with self.assertRaises(BlockingIOError), runner.scan_lock(self.ledger):
                self.fail("unlocked during database check")
            return "b" * 40

        with runner.scan_lock(self.ledger), self.assertRaises(BlockingIOError):
            runner.retry_packet(self.ledger, Mock(side_effect=AssertionError))
        backup = runner.retry_packet(self.ledger, verify)
        self.assertEqual(self.admissions(backup), rows)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.admissions(self.ledger), rows[1:])
        with self.assertRaises(ValueError):
            runner.retry_packet(self.ledger, verify)
        self.assertEqual(self.admissions(self.ledger), rows[1:])

    def test_retry_packet_requires_matching_base_and_verified_backup(self):
        rows = self.seed_retry()
        with self.assertRaises(ValueError):
            runner.retry_packet(self.ledger, lambda: "c" * 40)
        with patch.object(runner, "backup_packet", side_effect=OSError), self.assertRaises(OSError):
            runner.retry_packet(self.ledger, lambda: "b" * 40)
        self.assertEqual(self.admissions(self.ledger), rows)

    def test_retry_issue_releases_one_issue_once_after_the_proof_under_the_lock(self):
        rows = self.seed_retry()

        def verify():
            with self.assertRaises(BlockingIOError), runner.scan_lock(self.ledger):
                self.fail("unlocked during the proof")
            return "b" * 40

        with self.assertRaises(ValueError):
            runner.retry_issue(self.ledger, 999, verify)
        self.assertEqual(self.admissions(self.ledger), rows)
        backup = runner.retry_issue(self.ledger, 858, verify)
        self.assertEqual(self.admissions(backup), rows)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.admissions(self.ledger), rows[:1])
        with self.assertRaises(ValueError):
            runner.retry_issue(self.ledger, 858, verify)
        with patch.object(runner, "backup_packet", side_effect=OSError), self.assertRaises(OSError):
            runner.retry_issue(self.ledger, 857, verify)
        self.assertEqual(self.admissions(self.ledger), rows[:1])

    def test_retry_issue_rolls_back_if_delete_fails(self):
        rows = self.seed_retry()
        scan = runner.scan_lock

        @contextmanager
        def refuse(path):
            with scan(path) as db:
                db.execute("""CREATE TEMP TRIGGER fail AFTER DELETE ON issue_admission
                              BEGIN SELECT RAISE(FAIL, 'rollback required'); END""")
                yield db

        with patch.object(runner, "scan_lock", refuse), self.assertRaises(sqlite3.IntegrityError):
            runner.retry_issue(self.ledger, 858, lambda: "b" * 40)
        self.assertEqual(self.admissions(self.ledger), rows)

    def test_prepare_ledger_refuses_a_damaged_ledger_and_keeps_the_legacy_ledger(self):
        from getzilla_factory import github_intake
        from getzilla_factory.github_intake import initialize_admission_state

        class StubCursor:
            def __init__(self, rows):
                self.rows = rows

            def fetchall(self):
                return self.rows

        class Damaged:
            # Delegate to the real connection; only quick_check reports damage.
            def __init__(self, db):
                self.db = db

            def execute(self, sql, *args):
                cursor = self.db.execute(sql, *args)
                if "quick_check" in sql:
                    return StubCursor([("damaged",)])
                return cursor

            def __getattr__(self, name):
                return getattr(self.db, name)

            def __enter__(self):
                self.db.__enter__()
                return self

            def __exit__(self, *args):
                return self.db.__exit__(*args)

        real_open = github_intake._open_admission_state

        def opened(path, **kwargs):
            return Damaged(real_open(path, **kwargs))

        self.legacy.parent.mkdir(mode=0o700)
        initialize_admission_state(self.legacy)
        with patch("getzilla_factory.github_intake._open_admission_state", opened):
            with self.assertRaises(ValueError):
                self.install()
        self.assertTrue(self.legacy.exists())
        self.assertFalse(self.ledger.exists())
        self.assertFalse(self.state.exists())

    def test_retry_packet_verifies_the_backup_copy_before_removing_the_pin(self):
        from getzilla_factory import github_intake

        class StubCursor:
            def __init__(self, rows):
                self.rows = rows

            def fetchall(self):
                return self.rows

            def fetchone(self):
                return self.rows[0]

        class FaultyBackup:
            # Delegate to the real copy connection and fault one statement.
            def __init__(self, db, fault, original):
                self.db, self.fault, self.original = db, fault, original

            def execute(self, sql, *args):
                cursor = self.db.execute(sql, *args)
                if self.fault == "quick_check" and "quick_check" in sql:
                    return StubCursor([("damaged",)])
                if self.fault == "packet_row" and "FROM issue_admission" in sql:
                    return StubCursor([("tampered",) + self.original[1:]])
                return cursor

            def __getattr__(self, name):
                return getattr(self.db, name)

            def __enter__(self):
                self.db.__enter__()
                return self

            def __exit__(self, *args):
                return self.db.__exit__(*args)

        rows = self.seed_retry()
        original = rows[0][2:]
        real_open = github_intake._open_admission_state

        def opened(fault):
            def _open(path, **kwargs):
                db = real_open(path, **kwargs)
                if Path(path).name.startswith("admission-857-"):
                    return FaultyBackup(db, fault, original)
                return db
            return _open

        for fault in ("quick_check", "packet_row"):
            with self.subTest(fault=fault):
                with patch("getzilla_factory.github_intake._open_admission_state", opened(fault)):
                    with self.assertRaises(ValueError):
                        runner.retry_packet(self.ledger, lambda: "b" * 40)
        self.assertEqual(self.admissions(self.ledger), rows)

    def test_retry_packet_rolls_back_if_delete_fails(self):
        rows = self.seed_retry()
        scan = runner.scan_lock

        @contextmanager
        def refuse(path):
            with scan(path) as db:
                db.execute("""CREATE TEMP TRIGGER fail AFTER DELETE ON issue_admission
                              BEGIN SELECT RAISE(FAIL, 'rollback required'); END""")
                yield db

        with patch.object(runner, "scan_lock", refuse), self.assertRaises(sqlite3.IntegrityError):
            runner.retry_packet(self.ledger, lambda: "b" * 40)
        self.assertEqual(self.admissions(self.ledger), rows)

    def test_retry_packet_requires_latest_failed_lab_generation_read_only(self):
        from factory.tests import packet_fixture as fixture
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("ATTACH ':memory:' AS factory")
            db.create_function("current_database", 0, lambda: "factory_lab")
            db.execute("CREATE TABLE factory.tasks(repository_id,source_type,source_id,generation,state,intent_id)")
            db.execute("CREATE TABLE factory.accepted_intents(intent_id,exact_base_sha,source_digest)")
            db.execute("INSERT INTO factory.accepted_intents VALUES(1,?,?)", ("b" * 40, fixture.SOURCE))

            @contextmanager
            def lab(**options):
                self.assertTrue(options["consistent_read"])
                cursor = Mock()
                def execute(sql, args):
                    self.assertTrue(sql.lstrip().startswith("SELECT"))
                    cursor.fetchone.return_value = db.execute(sql.replace("%s", "?"), args).fetchone()
                cursor.execute.side_effect = execute
                yield cursor

            with patch.object(runner, "lab_transaction", lab):
                with self.assertRaises(ValueError):
                    runner.failed_packet_base()
                for generation, state in enumerate(("needs_human", "dead", "cancelled", "superseded",
                                                    "queued", "leased", "ready_for_human")):
                    db.execute("INSERT INTO factory.tasks VALUES(?,?,?,?,?,1)", (
                        "Dimkox/Getzilla", "github_issue_projection", "dimkox/getzilla/issues/857", generation, state))
                    with self.subTest(state=state):
                        if state in ("queued", "leased", "ready_for_human"):
                            with self.assertRaises(ValueError):
                                runner.failed_packet_base()
                        else:
                            self.assertEqual(runner.failed_packet_base(), "b" * 40)
                db.execute("UPDATE factory.tasks SET state='dead'")
                db.create_function("current_database", 0, lambda: "other")
                with self.assertRaises(ValueError):
                    runner.failed_packet_base()

    def test_operator_checks_lab_only_after_locked_and_sends_only_a_distinct_base(self):
        from factory.runtime import intake_units

        release = self.root / ("a" * 40)
        with (patch.object(os, "geteuid", return_value=0),
              patch.object(intake_units.pwd, "getpwnam", return_value=Mock(pw_uid=994)),
              patch.object(intake_units, "selected_ref", return_value="main") as selected,
              patch.object(intake_units.subprocess, "Popen") as start,
              patch.object(intake_units.subprocess, "run") as query):
            def launch(argv, *, stdin, **kwargs):
                self.assertEqual(argv[:4], ["/usr/sbin/runuser", "-u", "getzilla-factory", "--"])
                self.assertEqual(argv[-1], "--retry-packet")
                query.assert_not_called()
                self.channel = self.enterContext(stdin.dup())
                self.channel.settimeout(1)
                self.channel.sendall(message)
                return start.return_value

            start.side_effect = launch
            selected.return_value = intake_units.LINUX_BASE_REF
            with self.assertRaises(ValueError):
                intake_units.retry_packet(release)
            start.assert_not_called()
            query.assert_not_called()
            selected.return_value = "main"
            start.return_value.__enter__.return_value.wait.return_value = 0
            message = b"unlocked"
            with self.assertRaises(ValueError):
                intake_units.retry_packet(release)
            query.assert_not_called()
            message = b"locked"
            for output in (b"", b"a" * 40 + b"\n", b"prefix" + b"b" * 40 + b"\n", b"b" * 40 + b"\n"):
                query.reset_mock()
                query.return_value.stdout = output
                if output == b"b" * 40 + b"\n":
                    intake_units.retry_packet(release)
                    self.assertEqual(self.channel.recv(41), output[:-1])
                else:
                    with self.assertRaises(ValueError):
                        intake_units.retry_packet(release)
                    self.assertEqual(self.channel.recv(41), b"")
                argv, = query.call_args.args
                self.assertIn("--uid=getzilla-factory", argv)
                self.assertIn("--property=EnvironmentFile=/etc/getzilla-factory/factory.env", argv)
                self.assertTrue(any(x.startswith("--property=UnsetEnvironment=") for x in argv))
                self.assertEqual(argv[-1], "--failed-packet-base")
                self.assertTrue(query.call_args.kwargs["check"])

    def test_issue_retry_reads_the_selector_and_needs_a_newer_release(self):
        from factory.runtime import intake_units

        release = self.root / ("a" * 40)
        with (patch.object(os, "geteuid", return_value=0),
              patch.object(intake_units.pwd, "getpwnam", return_value=Mock(pw_uid=994)),
              patch.object(intake_units, "_selector", return_value=("main", None)) as selector,
              patch.object(intake_units.subprocess, "Popen") as start,
              patch.object(intake_units.subprocess, "run") as query):

            def launch(argv, *, stdin, **kwargs):
                self.assertEqual(argv[-3:], ["--retry-issue", intake_units.LINUX_BASE_REF, "858"])
                query.assert_not_called()
                self.channel = self.enterContext(stdin.dup())
                self.channel.settimeout(1)
                self.channel.sendall(b"locked")
                return start.return_value

            start.side_effect = launch
            start.return_value.__enter__.return_value.wait.return_value = 0
            with self.assertRaises(ValueError):
                intake_units.retry_issue(release)
            start.assert_not_called()
            selector.return_value = (intake_units.LINUX_BASE_REF, None)
            with self.assertRaises(ValueError):
                intake_units.retry_issue(release)
            start.assert_not_called()
            selector.return_value = (intake_units.LINUX_BASE_REF, 858)
            for output, accepted in ((b"b" * 40 + b"\n", True), (release.name.encode() + b"\n", False),
                                     (b"", False), (b"prefix" + b"b" * 40 + b"\n", False)):
                query.reset_mock()
                query.return_value.stdout = output
                if accepted:
                    intake_units.retry_issue(release)
                    self.assertEqual(self.channel.recv(41), output[:-1])
                else:
                    with self.assertRaises(ValueError):
                        intake_units.retry_issue(release)
                argv, = query.call_args.args
                self.assertEqual(argv[-3:], ["--failed-issue-base", intake_units.LINUX_BASE_REF, "858"])
                self.assertIn("--uid=getzilla-factory", argv)
                self.assertIn("--property=EnvironmentFile=/etc/getzilla-factory/factory.env", argv)

    def test_the_selector_is_one_read_of_branch_and_issue(self):
        from factory.runtime import intake_units

        units = self.root / "etc-systemd"
        units.mkdir(mode=0o700)
        self.assertEqual(intake_units._selector(units), ("main", None))
        self.assertEqual(intake_units.selected_ref(units), "main")
        conf = units / "getzilla-packet.conf"
        good = (b"FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2.json\n"
                b"FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\nFACTORY_PACKET_BASE=" + b"a" * 40 + b"\n"
                b"FACTORY_PACKET_BASE_REF=l5/linux-only-20261225\nFACTORY_LINUX_ONLY_ISSUE=1337\n")
        for data, expected in ((good, 1337), (good.replace(b"=1337", b"=0"), ValueError),
                               (good.replace(b"=1337", b"=x"), ValueError),
                               (good.replace(b"l5/linux-only-20261225", b"main"), ValueError)):
            with self.subTest(data=data[-40:]):
                conf.write_bytes(data)
                conf.chmod(0o644)
                if expected is ValueError:
                    with self.assertRaises(ValueError):
                        intake_units._selector(units)
                else:
                    self.assertEqual(intake_units._selector(units), (intake_units.LINUX_BASE_REF, expected))
                    self.assertEqual(intake_units.selected_ref(units), intake_units.LINUX_BASE_REF)
                conf.write_bytes(b"FACTORY_PACKET_BASE_REF=main\n")
                conf.chmod(0o644)
                self.assertEqual(intake_units._selector(units), ("main", None))
                self.assertEqual(intake_units.selected_ref(units), "main")
        conf.unlink()

    def test_failed_issue_base_requires_the_issue_in_needs_human(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("ATTACH ':memory:' AS factory")
            db.create_function("current_database", 0, lambda: "factory_lab")
            db.execute("CREATE TABLE factory.tasks(repository_id,source_type,source_id,generation,state,intent_id)")
            db.execute("CREATE TABLE factory.accepted_intents(intent_id,exact_base_sha,source_digest)")
            db.execute("INSERT INTO factory.accepted_intents VALUES(1,?,?)", ("b" * 40, "digest"))

            @contextmanager
            def lab(**options):
                self.assertTrue(options["consistent_read"])
                cursor = Mock()

                def execute(sql, args):
                    self.assertTrue(sql.lstrip().startswith("SELECT"))
                    cursor.fetchone.return_value = db.execute(sql.replace("%s", "?"), args).fetchone()
                cursor.execute.side_effect = execute
                yield cursor

            with patch.object(runner, "lab_transaction", lab):
                with self.assertRaises(ValueError):
                    runner.failed_issue_base(858)
                # A task of the main profile with the same number is not the task of the issue.
                db.execute("INSERT INTO factory.tasks VALUES(?,?,?,?,?,1)", (
                    "Dimkox/Getzilla", "github_issue_projection", "dimkox/getzilla/issues/858", 9, "needs_human"))
                with self.assertRaises(ValueError):
                    runner.failed_issue_base(858)
                db.execute("UPDATE factory.tasks SET source_id='dimkox/getzilla/issues/999'")
                for generation, state in enumerate(("needs_human", "dead", "queued")):
                    db.execute("INSERT INTO factory.tasks VALUES(?,?,?,?,?,1)", (
                        "Dimkox/Getzilla", "github_issue_projection",
                        "dimkox/getzilla/refs/heads/l5/linux-only-20261225/issues/858", generation, state))
                    with self.subTest(state=state):
                        if state != "needs_human":
                            with self.assertRaises(ValueError):
                                runner.failed_issue_base(858)
                        else:
                            self.assertEqual(runner.failed_issue_base(858), "b" * 40)
                for number in (None, 0, "858"):
                    with self.subTest(number=number), self.assertRaises(ValueError):
                        runner.failed_issue_base(number)
                db.execute("UPDATE factory.tasks SET source_id=? WHERE source_id LIKE '%/refs/heads/%'",
                           ("dimkox/getzilla/issues/858",))
                with self.assertRaises(ValueError):
                    runner.failed_issue_base(858)

    def test_retry_cli_requires_service_account_and_root_supervisor(self):
        import pwd
        import socket
        import struct

        rows = self.seed_retry()
        retry_packet = runner.retry_packet
        account = os.geteuid()

        def retry_fixture(path, check):
            with patch.object(os, "geteuid", return_value=account):
                return retry_packet(self.ledger, check)

        with (patch.object(os, "geteuid", return_value=0) as uid,
              patch.object(pwd, "getpwuid", return_value=Mock(pw_name="getzilla-factory")),
              patch.object(socket, "socket") as connect,
              patch.object(runner, "retry_packet", side_effect=retry_fixture) as retry):
            self.assertEqual(runner.cli(["--retry-packet"]), 2)
            retry.assert_not_called()
            uid.return_value = 994
            channel = connect.return_value.__enter__.return_value
            for family, kind in ((None, socket.SOCK_SEQPACKET), (socket.AF_UNIX, socket.SOCK_STREAM)):
                channel.family, channel.type = family, kind
                self.assertEqual(runner.cli(["--retry-packet"]), 2)
            channel.getsockopt.assert_not_called()
            channel.family, channel.type = socket.AF_UNIX, socket.SOCK_SEQPACKET
            channel.getsockopt.return_value = struct.pack("3i", 1, 994, 994)
            self.assertEqual(runner.cli(["--retry-packet"]), 2)
            channel.sendall.assert_not_called()
            channel.getsockopt.return_value = struct.pack("3i", 1, 0, 0)
            channel.recv.return_value = b""
            self.assertEqual(runner.cli(["--retry-packet"]), 2)
            channel.sendall.assert_called_once_with(b"locked")
            channel.recv.return_value = b"b" * 40
            with patch("builtins.print", side_effect=BrokenPipeError):
                self.assertEqual(runner.cli(["--retry-packet"]), 0)
        self.assertEqual(self.admissions(self.ledger), rows[1:])
        backup, = self.state.glob("admission-857-*.sqlite")
        self.assertEqual(self.admissions(backup), rows)

    def test_cli_executes_only_scheduled_mode(self):
        with patch.object(runner, "scheduled", return_value=7) as schedule:
            self.assertEqual(runner.cli(["--scheduled"]), 7)
            schedule.assert_called_once_with(check=False)
            self.assertEqual(runner.cli(["--check"]), 7)
            schedule.assert_called_with(check=True)
            self.assertEqual(runner.cli(["--unknown"]), 2)
            self.assertEqual(schedule.call_count, 2)

    def test_sync_must_use_a_different_owner_and_hide_home(self):
        from getzilla_factory import intake_clone
        root = Mock()
        root.resolve.return_value = root
        root.stat.return_value.st_uid = 993
        root.stat.return_value.st_mode = 0o40755
        with (patch.object(intake_clone, "sync_uid", return_value=993),
              patch.object(Path, "lstat", side_effect=FileNotFoundError) as home):
            intake_clone.check_state(root)
            home.side_effect = None
            with self.assertRaises(ValueError):
                intake_clone.check_state(root)
            home.side_effect = PermissionError
            for owner, mode in ((994, 0o40755), (993, 0o40775)):
                root.stat.return_value.st_uid = owner
                root.stat.return_value.st_mode = mode
                with self.assertRaises(ValueError):
                    intake_clone.check_state(root)

    def sync_refused(self, *, native_handoffs=False):
        from contextlib import redirect_stderr
        import io
        from getzilla_factory import intake_clone
        output = io.StringIO()
        with redirect_stderr(output):
            status = intake_clone.main(native_handoffs=native_handoffs)
        self.assertEqual(status, 2, output.getvalue())
        return json.loads(output.getvalue())

    def test_fetch_distinguishes_changed_commit_from_invalid_output_before_checkout(self):
        from factory.tests.test_github_intake_context import answer
        from getzilla_factory import intake_clone

        self.addCleanup(os.umask, os.umask(0o022))
        base = "b" * 40
        release = self.root / base
        release.mkdir()
        (release / "RELEASE_SHA").write_text(base)
        root = self.root / "clone"
        meta = root / ".git"
        meta.mkdir(parents=True)
        (meta / "config").write_bytes(intake_clone._CONFIG)
        (meta / "HEAD").write_text(base + "\n")
        with (patch.dict(os.environ, STATE_DIRECTORY=str(self.root), clear=True),
              patch.object(sys, "prefix", str(release / "venv")),
              patch.object(intake_clone, "STATE", self.root),
              patch.object(intake_clone, "sync_uid", return_value=os.geteuid()),
              patch.object(intake_clone, "check_state"),
              patch.object(intake_clone, "read_public", return_value=answer(base)),
              patch.object(intake_clone, "_git") as git):
            for value, stage in (("bad", "clone_unavailable"), ("c" * 40, "main_changed")):
                git.reset_mock()
                git.side_effect = ["", value]
                self.assertEqual(self.sync_refused(), dict(error="checkout_unavailable", stage=stage))
                self.assertEqual([c.args[1] for c in git.call_args_list], ["fetch", "rev-parse"])
                self.assertEqual((meta / "HEAD").read_text(), base + "\n")

    def test_prepare_requires_exact_release_and_exclusive_access(self):
        from getzilla_factory import intake_clone
        from factory.tests.test_github_intake_context import answer
        base = "b" * 40
        release = self.root / base
        release.mkdir()
        (release / "RELEASE_SHA").write_text(base)
        with (patch.dict(os.environ, STATE_DIRECTORY=str(self.root), clear=True),
              patch.object(sys, "prefix", str(release / "venv")),
              patch.object(intake_clone, "STATE", self.root),
              patch.object(intake_clone, "sync_uid", return_value=os.geteuid()),
              patch.object(intake_clone, "check_state"),
              patch.object(intake_clone, "read_public", return_value=answer("c" * 40)) as ref,
              patch.object(intake_clone, "prepare") as refresh):
            refused = {"error": "checkout_unavailable"}
            with patch.dict(os.environ, STATE_DIRECTORY="/elsewhere"):
                self.assertEqual(self.sync_refused(), dict(refused, stage="state_rejected"))
            with patch.object(intake_clone, "check_state", side_effect=ValueError("test-only-operator-token")):
                self.assertEqual(self.sync_refused(), dict(refused, stage="state_invalid"))
            self.assertEqual(self.sync_refused(), dict(refused, stage="main_changed"))
            ref.return_value = b"{}"
            self.assertEqual(self.sync_refused(), dict(refused, stage="trusted_base_unavailable"))
            from getzilla_factory.github_transport import GitHubReaderTimeout
            ref.side_effect = GitHubReaderTimeout()
            self.assertEqual(self.sync_refused(), dict(refused, stage="github_reader_timeout"))
            ref.side_effect = None
            refresh.assert_not_called()
            ref.return_value = answer(base)
            with patch.object(sys, "prefix", str(self.root / ("c" * 40) / "venv")):
                self.assertEqual(self.sync_refused(), dict(refused, stage="release_mismatch"))
            with runner.locked_clone(self.root):
                self.assertEqual(self.sync_refused(), dict(refused, stage="busy"))
            refresh.assert_not_called()
            self.assertEqual(intake_clone.main(), 0)
            refresh.assert_called_once_with(self.root, base)
            refresh.side_effect = OSError("offline")
            self.assertEqual(self.sync_refused(), dict(refused, stage="clone_unavailable"))

    def test_explicit_profile_cannot_use_another_admission_ledger(self):
        from getzilla_factory import packet_scope
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH

        with patch.object(packet_scope, "LEDGER", self.ledger), patch.dict(os.environ, {}, clear=True):
            linux = packet_scope.ledger_for(LINUX_ONLY_BRANCH)
            self.assertEqual(runner.selected_ledger("main", scheduled=True), self.ledger)
            with patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.legacy)):
                self.assertEqual(runner.selected_ledger("main", scheduled=True), self.legacy)
                with patch.dict(os.environ, FACTORY_PACKET_BASE_REF="main"), self.assertRaises(ValueError):
                    runner.selected_ledger("main", scheduled=True)
            with patch.dict(os.environ, FACTORY_PACKET_BASE_REF=LINUX_ONLY_BRANCH):
                self.assertEqual(runner.selected_ledger(LINUX_ONLY_BRANCH, scheduled=True), linux)
                with patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.ledger)), self.assertRaises(ValueError):
                    runner.selected_ledger(LINUX_ONLY_BRANCH, scheduled=True)
            with patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(linux)), self.assertRaises(ValueError):
                runner.selected_ledger("main", scheduled=True)
            self.assertIsNone(packet_scope.configured_issue("main"))
            with self.assertRaises(ValueError):
                packet_scope.configured_issue(LINUX_ONLY_BRANCH)
            for raw in ("", "0", "0857", "-1", "1.0", "857 ", "9223372036854775808", "٨٥٧"):
                with self.subTest(raw=raw), patch.dict(os.environ, FACTORY_LINUX_ONLY_ISSUE=raw):
                    with self.assertRaises(ValueError):
                        packet_scope.configured_issue(LINUX_ONLY_BRANCH)
            with patch.dict(os.environ, FACTORY_LINUX_ONLY_ISSUE="857"):
                self.assertEqual(packet_scope.configured_issue(LINUX_ONLY_BRANCH), 857)
                with self.assertRaises(ValueError):
                    packet_scope.configured_issue("main")

    def test_native_handoff_sync_advances_exact_protected_tip_without_packet_release(self):
        from getzilla_factory import intake_clone
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
        state=self.root / "native-handoff-sync"
        state.mkdir()
        base="c"*40
        payload=json.dumps({"ref":"refs/heads/"+LINUX_ONLY_BRANCH,
                            "object":{"type":"commit","sha":base}}).encode()
        with (patch.dict(os.environ,STATE_DIRECTORY=str(state),clear=True),
              patch.object(sys,"prefix",str(self.root / "obsolete-release" / "venv")),
              patch.object(intake_clone,"NATIVE_HANDOFF_STATE",state,create=True),
              patch.object(intake_clone,"sync_uid",return_value=os.geteuid()),
              patch.object(intake_clone,"check_state"),
              patch.object(intake_clone,"read_public",return_value=payload),
              patch.object(intake_clone,"configured_issue") as packet,
              patch.object(intake_clone,"prepare") as refresh):
            self.assertEqual(intake_clone.main(native_handoffs=True),0)
            refresh.assert_called_once_with(state,base,base_ref=LINUX_ONLY_BRANCH)
            packet.assert_not_called()
            with patch.dict(os.environ,FACTORY_LINUX_ONLY_ISSUE="857"):
                self.assertEqual(intake_clone.main(native_handoffs=True),2)
            refresh.assert_called_once()

    @contextmanager
    def native_sync(self, base):
        from getzilla_factory import intake_clone
        self.addCleanup(os.umask, os.umask(0o022))
        state = self.root / "native"
        meta = state / "clone" / ".git"
        meta.mkdir(parents=True)
        (meta / "config").write_bytes(intake_clone._CONFIG)
        (meta / "HEAD").write_text(base + "\n")
        with (patch.dict(os.environ, STATE_DIRECTORY=str(state), clear=True),
              patch.object(intake_clone, "NATIVE_HANDOFF_STATE", state),
              patch.object(intake_clone, "sync_uid", return_value=os.geteuid()),
              patch.object(intake_clone, "check_state"),
              patch.object(intake_clone, "read_public") as rest,
              patch.object(intake_clone, "prepare") as refresh):
            yield intake_clone, rest, refresh

    def test_idle_native_sync_checks_only_one_public_git_ref_without_rest(self):
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
        base = "c" * 40
        ref = "refs/heads/" + LINUX_ONLY_BRANCH
        with self.native_sync(base) as (clone, rest, refresh), patch.object(clone.subprocess, "run") as run:
            run.side_effect = [Mock(stdout=f"{base}\t{ref}\n".encode()), Mock(stdout=base.encode()), Mock(stdout=b"")]
            self.assertEqual(clone.main(native_handoffs=True), 0)
            probe, verify, status = run.call_args_list
            command, = probe.args
            self.assertEqual(command[-5:], ["ls-remote", "--refs", "--exit-code", clone.URL, ref])
            self.assertNotIn(str(clone.NATIVE_HANDOFF_STATE / "clone"), command)
            for flag in ("--clearenv", "--share-net", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT",
                         "GIT_ALLOW_PROTOCOL", "https", "credential.helper=", "http.followRedirects=false"):
                self.assertIn(flag, command)
            self.assertEqual(probe.kwargs["env"], {})
            self.assertTrue(probe.kwargs["check"])
            self.assertIn("rev-parse", verify.args[0])
            self.assertIn("status", status.args[0])
            self.assertNotIn("--share-net", status.args[0])
            rest.assert_not_called()
            refresh.assert_not_called()
            with self.assertRaises(ValueError):
                clone._git(self.root, "ls-remote", "--refs", "--exit-code", clone.URL, "refs/heads/main")
            self.assertEqual(run.call_count, 3)

    def test_changed_native_sync_requires_the_same_public_commit_before_fetch(self):
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
        changed = "d" * 40
        ref = "refs/heads/" + LINUX_ONLY_BRANCH
        with self.native_sync("c" * 40) as (clone, rest, refresh), patch.object(clone, "_git") as git:
            git.return_value = f"{changed}\t{ref}"
            from getzilla_factory.github_transport import GitHubReaderTimeout
            rest.side_effect = GitHubReaderTimeout()
            self.assertEqual(self.sync_refused(native_handoffs=True)["stage"], "github_reader_timeout")
            rest.side_effect = None
            for remote, sha, stage in ((ref, "e" * 40, "main_changed"),
                                       ("refs/heads/main", changed, "trusted_base_unavailable")):
                rest.return_value = json.dumps({"ref": remote, "object": {"type": "commit", "sha": sha}}).encode()
                self.assertEqual(self.sync_refused(native_handoffs=True)["stage"], stage)
                refresh.assert_not_called()
            rest.return_value = json.dumps({"ref": ref, "object": {"type": "commit", "sha": changed}}).encode()
            self.assertEqual(clone.main(native_handoffs=True), 0)
            rest.assert_called_with("/repos/Dimkox/Getzilla/git/ref/heads/" + LINUX_ONLY_BRANCH)
            refresh.assert_called_once_with(clone.NATIVE_HANDOFF_STATE, changed, base_ref=LINUX_ONLY_BRANCH)

    def test_native_sync_rejects_bad_probe_or_dirty_checkout_without_rest(self):
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
        base = "c" * 40
        line = f"{base}\trefs/heads/{LINUX_ONLY_BRANCH}"
        with self.native_sync(base) as (clone, rest, refresh), patch.object(clone, "_git") as git:
            for output in ("", "bad\trefs/heads/" + LINUX_ONLY_BRANCH, f"{base}\trefs/heads/main",
                           line + "\n" + line, line + " ", OSError("offline")):
                git.reset_mock()
                git.side_effect = [output]
                self.assertEqual(clone.main(native_handoffs=True), 2)
                git.assert_called_once()
            git.side_effect = [line, "e" * 40]
            self.assertEqual(clone.main(native_handoffs=True), 2)
            git.side_effect = [line, base, " M tracked"]
            self.assertEqual(clone.main(native_handoffs=True), 2)
            git.reset_mock()
            (clone.NATIVE_HANDOFF_STATE / "clone" / ".git/config").write_bytes(b"bad")
            self.assertEqual(clone.main(native_handoffs=True), 2)
            git.assert_not_called()
            rest.assert_not_called()
            refresh.assert_not_called()

    def test_linux_sync_requires_exact_selected_state_and_ref(self):
        from getzilla_factory import intake_clone
        from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH

        base = "b" * 40
        release = self.root / base
        release.mkdir()
        (release / "RELEASE_SHA").write_text(base)
        main = self.root / "getzilla-intake-sync"
        main.mkdir()
        with patch.object(intake_clone, "STATE", main):
            linux = intake_clone.state_for(LINUX_ONLY_BRANCH)
            linux.mkdir()
            dual = str(main) + ":" + str(linux)
            with (patch.dict(os.environ, FACTORY_PACKET_BASE_REF=LINUX_ONLY_BRANCH, FACTORY_LINUX_ONLY_ISSUE="857",
                             STATE_DIRECTORY=dual, clear=True),
                  patch.object(sys, "prefix", str(release / "venv")),
                  patch.object(intake_clone, "sync_uid", return_value=os.geteuid()),
                  patch.object(intake_clone, "check_state") as check,
                  patch.object(intake_clone, "read_public", return_value=json.dumps(
                      {"ref": "refs/heads/" + LINUX_ONLY_BRANCH,
                       "object": {"type": "commit", "sha": base}}).encode()) as read,
                  patch.object(intake_clone, "prepare") as refresh):
                with patch.dict(os.environ, STATE_DIRECTORY=str(main)):
                    self.assertEqual(self.sync_refused()["stage"], "state_rejected")
                with patch.dict(os.environ, STATE_DIRECTORY=dual + ":/unexpected"):
                    self.assertEqual(self.sync_refused()["stage"], "state_rejected")
                self.assertEqual(intake_clone.main(), 0)
                check.assert_called_once_with(linux)
                read.assert_called_once_with("/repos/Dimkox/Getzilla/git/ref/heads/" + LINUX_ONLY_BRANCH)
                refresh.assert_called_once_with(linux, base, base_ref=LINUX_ONLY_BRANCH)

    def test_only_read_only_checkout_for_current_release_can_run(self):
        self.install()
        base = "b" * 40
        release = self.root / "releases" / base
        release.mkdir(parents=True)
        stamp = release / "RELEASE_SHA"
        stamp.write_text(base)
        (self.root / "current").symlink_to(release)
        checkout = self.root / "private" / "clone"
        checkout.mkdir(parents=True, mode=0o700)
        with (patch.object(runner, "RELEASE_ROOT", self.root),
              patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.ledger), FACTORY_PACKET_BASE=base,
                         FACTORY_INTAKE_OWNER_UID=str(os.geteuid()+1), clear=True),
              patch("getzilla_factory.intake_clone.sync_uid", return_value=os.geteuid()+1),
              patch.object(runner, "scheduled_actors", return_value=b"snapshot"),
              patch("getzilla_factory.intake_clone.STATE", checkout.parent),
              patch("getzilla_factory.intake_clone.check_state"),
              patch.object(runner, "read_main", return_value=json.dumps(
                  {"ref": "refs/heads/main", "object": {"type": "commit", "sha": base}}).encode()),
              patch("getzilla.governance.load_governance"), patch("getzilla.governance.governance_digests",
                  return_value={"governance_digest": "a" * 64}),
              patch.object(runner, "main", return_value=0) as main, patch.object(os, "statvfs") as vfs):
            vfs.return_value.f_flag = 0
            self.assertEqual(runner.scheduled(), 2)
            main.assert_not_called()
            vfs.return_value.f_flag = os.ST_RDONLY
            stamp.write_text("a" * 40)
            self.assertEqual(runner.scheduled(), 2)
            main.assert_not_called()
            stamp.write_text(base)
            with patch.object(runner, "read_main", return_value=b"{}"):
                self.assertEqual(runner.scheduled(), 2)
                main.assert_not_called()
            with patch.object(runner, "schedule_guard") as guard, \
                    patch("getzilla_factory.github_intake_context._checkout") as verify:
                self.assertEqual(runner.scheduled(check=True), 0)
                verify.assert_called_once_with(checkout, base, os.geteuid()+1, runner.read_git)
                guard.assert_called_once_with("a" * 64, wait=True)
                main.assert_not_called()
            self.assertEqual(runner.scheduled(), 0)
            source = main.call_args.kwargs["source"]
            self.assertEqual(source.root, checkout)
            main.assert_called_once_with(scheduled=True, policy="a" * 64, source=source, actors=b"snapshot")
            with patch.dict(os.environ, FACTORY_SEMANTIC_VALIDATOR_DATABASE_URL="unused"):
                self.assertEqual(runner.scheduled(), 2)
            from contextlib import closing
            import sqlite3
            from factory.tests import packet_fixture as fixture
            with closing(sqlite3.connect(self.ledger)) as db, db:
                db.execute("INSERT INTO issue_admission VALUES (?,?,?,?,?,?)",
                           ("dimkox/getzilla", 857, 38921588843, "2026-12-10T17:43:20Z", fixture.SOURCE, "{}"))
            with patch.object(runner, "schedule_guard"), patch("getzilla_factory.github_intake_context._checkout"):
                self.assertEqual(runner.scheduled(check=True), 2)
            self.assertEqual(main.call_count, 1)

    def test_scheduled_refusal_prints_one_fixed_stage_and_no_data(self):
        import fcntl
        import io
        import sqlite3
        from contextlib import closing, redirect_stdout
        from factory.tests import packet_fixture as fixture
        self.install()
        base = "b" * 40
        release = self.root / "releases" / base
        release.mkdir(parents=True)
        (release / "RELEASE_SHA").write_text(base)
        (self.root / "current").symlink_to(release)
        checkout = self.root / "private" / "clone"
        checkout.mkdir(parents=True, mode=0o700)
        head = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": base}}

        def refused():
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(runner.scheduled(), 2)
            return json.loads(output.getvalue())

        with (patch.object(runner, "RELEASE_ROOT", self.root),
              patch.dict(os.environ, FACTORY_INTAKE_LEDGER=str(self.ledger), FACTORY_PACKET_BASE=base,
                         FACTORY_INTAKE_OWNER_UID=str(os.geteuid()+1), clear=True),
              patch("getzilla_factory.intake_clone.sync_uid", return_value=os.geteuid()+1) as sync_uid,
              patch.object(runner, "scheduled_actors", return_value=b"snapshot"),
              patch("getzilla_factory.intake_clone.STATE", checkout.parent),
              patch("getzilla_factory.intake_clone.check_state") as check_state,
              patch.object(runner, "read_main", return_value=json.dumps(head).encode()),
              patch("getzilla.governance.load_governance") as load_governance,
              patch("getzilla.governance.governance_digests", return_value={"governance_digest": "a" * 64}),
              patch.object(runner, "main", return_value=0) as main, patch.object(os, "statvfs") as vfs):
            vfs.return_value.f_flag = os.ST_RDONLY
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(runner.scheduled(), 0)
            self.assertEqual(output.getvalue(), "")

            def expect(stage):
                # The whole line is the fixed pair: no exception text, path or credential can ride along.
                self.assertEqual(refused(), {"error": "intake_schedule_unavailable", "stage": stage})

            vfs.return_value.f_flag = 0
            expect("release_mismatch")
            vfs.return_value.f_flag = os.ST_RDONLY
            (release / "RELEASE_SHA").write_text("a" * 40)
            expect("release_mismatch")
            (release / "RELEASE_SHA").write_text(base)
            with patch.dict(os.environ, FACTORY_UNLISTED_SETTING="unlisted"):
                expect("settings_rejected")
            with patch.dict(os.environ, FACTORY_PACKET_BASE="invalid"):
                expect("base_invalid")
            sync_uid.return_value = os.geteuid() + 2
            expect("sync_uid_rejected")
            sync_uid.return_value = os.geteuid() + 1
            with patch.object(runner, "scheduled_actors", side_effect=ValueError("test-only-operator-token")):
                expect("actors_unavailable")
            check_state.side_effect = ValueError("test-only-operator-token")
            expect("checkout_unavailable")
            check_state.side_effect = None
            fd = os.open(checkout.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                # The sync service holds this lock exclusively while it prepares the clone.
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                expect("checkout_unavailable")
            finally:
                os.close(fd)
            with patch.object(runner, "RepositoryIntakeContextSource",
                              side_effect=ValueError("test-only-operator-token")):
                expect("context_unavailable")
            load_governance.side_effect = OSError("test-only-operator-token")
            expect("governance_unavailable")
            load_governance.side_effect = None
            with patch.object(runner, "read_main", return_value=json.dumps(
                    {"ref": "refs/heads/main", "object": {"type": "commit", "sha": "c" * 40}}).encode()):
                expect("main_changed")
            with patch.object(runner, "read_main", return_value=b"{}"):
                expect("trusted_base_unavailable")
            from getzilla_factory.github_transport import GitHubRateLimited, GitHubReaderTimeout
            with patch.object(runner, "read_main", side_effect=GitHubReaderTimeout()):
                expect("github_reader_timeout")
            with patch.object(runner, "read_main", side_effect=GitHubRateLimited(1999999999)):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(runner.scheduled(), 0)
                self.assertEqual(json.loads(output.getvalue()), {
                    "submitted": 0, "skipped": 0, "rejected": 0,
                    "deferred": "github_rate_limited", "retry_at": 1999999999,
                })
            with closing(sqlite3.connect(self.ledger)) as db, db:
                db.execute("INSERT INTO issue_admission VALUES (?,?,?,?,?,?)",
                           ("dimkox/getzilla", 857, 38921588843, "2026-12-10T17:43:20Z", fixture.SOURCE, "{}"))
            expect("ledger_context_mismatch")
            with runner.scan_lock(self.ledger):
                expect("ledger_unavailable")
            self.ledger.unlink()
            expect("ledger_unavailable")
            # Only the accepted scan at the start reached main().
            self.assertEqual(main.call_count, 1)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(runner.schedule_refused("test-only-operator-token"), 2)
            self.assertEqual(output.getvalue(), '{"error": "intake_schedule_unavailable", "stage": "unknown"}\n')

    def test_packet_worker_reports_running_release_to_its_manager(self):
        from getzilla_factory import worker, packet_client, packet_scope
        import socket
        import uuid
        process = Mock()
        process.worker.selection.provider.adapter_id = packet_client.CLIENT
        process.worker.service.store.workflow_boundary = packet_scope.PacketBoundary(lambda _: None)
        address = "factory-test-" + uuid.uuid4().hex
        release = self.root / ("a" * 40)
        release.mkdir()
        stamp = release / "RELEASE_SHA"
        stamp.write_text("a" * 40)
        with (socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver,
              patch.object(worker, "_RELEASES", self.root, create=True),
              patch.object(worker, "_WORKER_PATH", release / "venv/lib/getzilla_factory/worker.py", create=True),
              patch.dict(os.environ, FACTORY_PACKET_BASE="a" * 40, INVOCATION_ID="b" * 32,
                         NOTIFY_SOCKET="@" + address)):
            receiver.settimeout(1)
            receiver.bind("\0" + address)
            with patch.dict(os.environ, FACTORY_PACKET_BASE="invalid"), self.assertRaises(worker.WorkerCompositionError):
                worker.run_worker_foreground(process)
            with patch.object(worker, "_WORKER_PATH", self.root / "other/venv/worker.py"), \
                    self.assertRaises(worker.WorkerCompositionError):
                worker.run_worker_foreground(process)
            stamp.write_text("d" * 40)
            with self.assertRaises(worker.WorkerCompositionError):
                worker.run_worker_foreground(process)
            stamp.write_text("a" * 40)
            process.run.assert_not_called()
            worker.run_worker_foreground(process)
            expected = "STATUS=Factory packet v2 " + "a" * 40 + " " + "b" * 32
            self.assertEqual(receiver.recv(512), expected.encode())
            from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
            with patch.dict(os.environ, FACTORY_PACKET_BASE_REF=LINUX_ONLY_BRANCH, FACTORY_LINUX_ONLY_ISSUE="857"):
                with self.assertRaises(worker.WorkerCompositionError):
                    worker.run_worker_foreground(process)
                process.worker.service.store.workflow_boundary = packet_scope.PacketBoundary(
                    lambda _: None, base_ref=LINUX_ONLY_BRANCH, issue_number=857)
                worker.run_worker_foreground(process)
                self.assertEqual(receiver.recv(512), (expected + " " + LINUX_ONLY_BRANCH + " issue=857").encode())


    def test_guard_rechecks_worker_and_registered_exception(self):
        self.enterContext(patch.dict(os.environ, FACTORY_PACKET_BASE="a" * 40))
        info = {"ActiveState": "active", "SubState": "running", "MainPID": "130",
                "StatusText": "Factory packet v2 " + "a" * 40 + " " + "a" * 32, "NeedDaemonReload": "no",
                "ExecMainStartTimestampMonotonic": "1000000", "InvocationID": "a" * 32,
                "DropInPaths": "/etc/systemd/system/getzilla-factory-worker.service.d/99-packet-worker.conf"}
        cursor = Mock()
        cursor.fetchall.return_value = [(True,)]
        @contextmanager
        def db(**kwargs):
            self.assertTrue(kwargs["consistent_read"])
            yield cursor

        with patch.object(runner, "worker_properties", return_value=info), \
                patch.object(runner, "lab_transaction", db), patch("time.monotonic", return_value=602):
            self.assertEqual(runner.schedule_guard("b" * 64), ("130", "a" * 32, 1000000))
            sql, params = cursor.execute.call_args.args
            self.assertIn("revoked_at IS NULL", sql)
            self.assertIn("expires_at>clock_timestamp()", sql)
            self.assertIn("factory_lab", sql)
            self.assertIn("b" * 64, params)
            import sqlite3
            from contextlib import closing
            with closing(sqlite3.connect(":memory:")) as db:
                db.execute("ATTACH ':memory:' AS factory")
                db.create_function("current_database", 0, lambda: "factory_lab")
                db.create_function("clock_timestamp", 0, lambda: 10)
                db.execute("""CREATE TABLE factory.m0_bootstrap_exceptions(
                             exception_id,issuer,scope,action,repository_id,revoked_at,expires_at,policy_digest)""")
                db.execute("""INSERT INTO factory.m0_bootstrap_exceptions VALUES(
                           'claw-lab-dev','Dimkox','Dimkox/Getzilla:claw-lab','task:intake','Dimkox/Getzilla',
                           NULL,20,?)""", (params[1],))
                query = sql.replace("%s", "?")
                self.assertEqual(db.execute(query, (20, params[1])).fetchall(), [(1,)])
                self.assertEqual(db.execute(query, (20, "c" * 64)).fetchall(), [])
                db.execute("UPDATE factory.m0_bootstrap_exceptions SET issuer='other'")
                self.assertEqual(db.execute(query, (20, params[1])).fetchall(), [])
                db.execute("UPDATE factory.m0_bootstrap_exceptions SET issuer='Dimkox'")
                db.execute("UPDATE factory.m0_bootstrap_exceptions SET expires_at=21")
                self.assertEqual(db.execute(query, (20, params[1])).fetchall(), [])
            cursor.fetchall.return_value = []
            with self.assertRaises(ValueError):
                runner.schedule_guard("b" * 64)
            cursor.fetchall.return_value = [(True,)]
            for name, value in (("MainPID", "0"), ("SubState", "auto-restart"), ("DropInPaths", ""),
                                ("ActiveState", "failed"), ("ExecMainStartTimestampMonotonic", "2000000"),
                                ("StatusText", ""), ("NeedDaemonReload", "yes"), ("InvocationID", "b" * 32)):
                with patch.dict(info, {name: value}), self.assertRaises(ValueError):
                    runner.schedule_guard("b" * 64)
