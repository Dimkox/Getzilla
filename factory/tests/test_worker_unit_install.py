"""Exercise the Linux units stage without access to the host service manager."""
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import venv
from pathlib import Path


@unittest.skipUnless(sys.platform == "linux", "the release toolkit uses Linux systemd")
class WorkerUnitInstallTests(unittest.TestCase):
    def release_fixture(self, *, native):
        source = self.root / "source"
        (source / "factory").mkdir(parents=True)
        (source / "factory/pyproject.toml").touch()
        if native:
            (source / "scripts").mkdir()
            (source / "scripts/getzilla_native_release_host.py").touch()
            package = source / "delivery/getzilla_delivery"
            package.mkdir(parents=True)
            (package / "application_target.py").write_text("ApplicationRelease = ApplicationTarget = object\n")
            (package / "application_recovery.py").write_text("SQLiteApplicationGuard = object\n")
        subprocess.run(["git", "init", "-q"], cwd=source, check=True)
        subprocess.run(["git", "add", "."], cwd=source, check=True)
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "release"], cwd=source, check=True)
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
        target = self.root / "releases" / sha
        environment = target / "venv"
        venv.create(environment, with_pip=False)
        # Exercise the actual isolated interpreter. Fake pip installs only the checkout
        # directories requested by the release stage and never contacts a package index.
        site = next((environment / "lib").glob("python*/site-packages"))
        (site / "pip.py").write_text(
            "from pathlib import Path\nimport shutil, sys\n"
            "if sys.argv[1] == 'install':\n"
            "    repo = Path(sys.prefix).parent / 'repository'\n"
            "    if str(repo / 'factory') in sys.argv:\n"
            "        cli = Path(sys.prefix) / 'bin/getzilla-factory'\n"
            "        cli.touch()\n        cli.chmod(0o755)\n"
            "    if str(repo / 'delivery') in sys.argv and not (repo.parent / 'partial').exists():\n"
            "        shutil.copytree(repo / 'delivery/getzilla_delivery', Path(__file__).parent / 'getzilla_delivery')\n"
            "elif sys.argv[1] == 'list':\n    print('getzilla-factory 0.1.0')\n"
            "elif sys.argv[1] != 'check':\n    sys.exit(2)\n"
        )
        creator = self.root / "python3"
        creator.write_text('#!/bin/sh\ntest "$1 $2" = "-m venv" && test -x "$3/bin/python"\n')
        creator.chmod(0o700)
        (self.root / "gf_bootstrap.py").touch()
        (self.root / "constraints").touch()
        current = self.root / "current"
        previous = self.root / "releases" / self.sha
        current.symlink_to(previous)

        def release():
            return subprocess.run(
                ["bash", str(self.script), "release", sha], cwd=self.root, capture_output=True,
                env={"PATH": f"{self.root}:/usr/bin:/bin", "GF_SOURCE": str(source),
                     "GF_CONSTRAINTS": str(self.root / "constraints"), "PIP_NO_INDEX": "1"}, timeout=15,
            )

        return release, target, site, current, previous

    def test_legacy_release_does_not_require_the_native_host_packages(self):
        release, target, site, current, _ = self.release_fixture(native=False)
        result = release()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(current.resolve(), target)
        self.assertFalse((site / "getzilla_delivery").exists())

    def test_release_checks_native_delivery_before_switching_current_even_on_retry(self):
        release, target, site, current, previous = self.release_fixture(native=True)
        # A partial installer may leave an executable even though activation cannot work.
        partial = target / "partial"
        partial.touch()
        self.assertNotEqual(release().returncode, 0)
        self.assertEqual(current.resolve(), previous)
        self.assertFalse((target / "RELEASE_SHA").exists())
        self.assertTrue((target / "venv/bin/getzilla-factory").is_file())
        partial.unlink()
        result = release()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(current.resolve(), target)
        installed = site / "getzilla_delivery/application_recovery.py"
        self.assertTrue(installed.is_file())
        self.assertEqual(release().returncode, 0)
        current.unlink()
        current.symlink_to(previous)
        (target / "RELEASE_SHA").write_text(self.sha)
        self.assertNotEqual(release().returncode, 0)
        self.assertEqual(current.resolve(), previous)
        (target / "RELEASE_SHA").write_text(target.name)
        installed.unlink()
        self.assertNotEqual(release().returncode, 0)
        self.assertEqual(current.resolve(), previous)

    def test_issue_retry_uses_the_installed_release_only(self):
        release = self.root / "releases" / self.sha
        installer = release / "repository/factory/runtime/intake_units.py"
        installer.write_text("import sys\nassert sys.argv[1:] == ['retry-issue']\n", encoding="utf-8")
        (self.root / "current").symlink_to(release)
        command = ["bash", str(self.script), "retry-issue", self.sha]
        stamp = release / "RELEASE_SHA"
        stamp.write_text("b" * 40, encoding="utf-8")
        self.assertNotEqual(subprocess.run(command, cwd=self.root, timeout=5).returncode, 0)
        stamp.write_text(self.sha, encoding="utf-8")
        self.assertEqual(subprocess.run(command, cwd=self.root, timeout=5).returncode, 0)

    def test_retry_uses_the_installed_release_only(self):
        release = self.root / "releases" / self.sha
        installer = release / "repository/factory/runtime/intake_units.py"
        installer.write_text("import sys\nassert sys.argv[1:] == ['retry-packet']\n", encoding="utf-8")
        (self.root / "current").symlink_to(release)
        command = ["bash", str(self.script), "retry-packet", self.sha]
        stamp = release / "RELEASE_SHA"
        stamp.write_text("b" * 40, encoding="utf-8")
        self.assertNotEqual(subprocess.run(command, cwd=self.root, timeout=5).returncode, 0)
        stamp.write_text(self.sha, encoding="utf-8")
        self.assertEqual(subprocess.run(command, cwd=self.root, timeout=5).returncode, 0)
        installer.write_text("raise SystemExit(2)\n", encoding="utf-8")
        self.assertNotEqual(subprocess.run(command, cwd=self.root, timeout=5).returncode, 0)

    def test_intake_stage_installs_disabled_system_units_and_rolls_back(self):
        self.units.chmod(0o755)
        runtime = Path(__file__).resolve().parents[1] / "runtime"
        release = self.root / "releases" / self.sha
        (self.root / "current").symlink_to(release)
        (release / "RELEASE_SHA").write_text(self.sha)
        templates = release / "repository/factory/runtime"
        for path in runtime.glob("getzilla-factory-intake*.in"):
            shutil.copy(path, templates)
        # Keep the actual installer, redirect only account and host boundaries.
        installer = (runtime / "intake_units.py").read_text()
        installer = installer.replace("/etc/systemd/system", str(self.units))
        installer = installer.replace("/var/lib/getzilla-intake-sync", str(self.root / "sync"))
        installer = installer.replace("sync_uid=checked_sync_uid()", "sync_uid=993")
        installer = installer.replace("ledger_check=_service_ledger", "ledger_check=lambda *_: None")
        (templates / "intake_units.py").write_text(installer)
        for name, body in {
            "getent": "exit 2",
            "userdel": 'echo "$@" > rolled-back',
            "useradd": 'echo "$@" > account',
            "systemctl": 'echo "$@" >> actions; test ! -f fail',
        }.items():
            script = self.root / name
            script.write_text("#!/bin/sh\n" + body + "\n")
            script.chmod(0o700)

        def invoke(stage):
            return subprocess.run(
                ["bash", str(self.script), stage, self.sha], cwd=self.root, capture_output=True,
                env={"PATH": f"{self.root}:/usr/bin:/bin"}, timeout=15,
            )

        failure = self.root / "fail"
        failure.touch()
        self.assertNotEqual(invoke("intake").returncode, 0)
        self.assertFalse(list(self.units.iterdir()))
        self.assertEqual((self.root / "rolled-back").read_text().strip(), "getzilla-intake-sync")
        failure.unlink()
        shallow = self.root / "sync/clone/.git/shallow"
        shallow.parent.mkdir(parents=True)
        shallow.touch()
        self.assertNotEqual(invoke("intake").returncode, 0)
        self.assertFalse(list(self.units.iterdir()))
        shallow.unlink()
        result = invoke("intake")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--shell /usr/sbin/nologin getzilla-intake-sync", (self.root / "account").read_text())
        self.assertEqual(len(list(self.units.iterdir())), 4)
        self.assertEqual(invoke("intake-off").returncode, 0)
        self.assertFalse(list(self.units.iterdir()))
        self.assertEqual(set((self.root / "actions").read_text().splitlines()), {"daemon-reload"})

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        runtime = Path(__file__).resolve().parents[1] / "runtime"
        self.sha = "a" * 40
        templates = self.root / "releases" / self.sha / "repository/factory/runtime"
        templates.mkdir(parents=True)
        for unit in ("getzilla-factory", "getzilla-factory-worker", "getzilla-factory-model-proxy"):
            shutil.copy(runtime / f"{unit}.service.in", templates)
        self.units = self.root / "units"
        self.units.mkdir()
        self.boundary = self.units / "getzilla-factory-worker.service.d/99-model-boundary.conf"
        self.script = self.root / "deploy.sh"
        # Redirect the fixed deployment paths in this private copy only.
        script = (runtime / "gf_deploy.sh").read_text(encoding="utf-8")
        script = script.replace("/opt/getzilla-factory", "$PWD")
        self.script.write_text(script.replace("/etc/systemd/system", "$PWD/units"), encoding="utf-8")
        systemctl = self.root / "systemctl"
        systemctl.write_text(
            '#!/bin/sh\nif [ "$1" = daemon-reload ]; then\n'
            '  cat units/getzilla-factory-worker.service.d/99-model-boundary.conf > reloaded\nfi\n',
            encoding="utf-8",
        )
        systemctl.chmod(0o700)

    def install_units(self):
        return subprocess.run(
            ["bash", str(self.script), "units", self.sha], cwd=self.root, capture_output=True,
            env={"PATH": f"{self.root}:/usr/bin:/bin"}, timeout=15,
        )

    def check_installed(self):
        expected = b"[Service]\nEnvironment=FACTORY_WORKER_ISOLATION=bubblewrap\n"
        result = self.install_units()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "reloaded").read_bytes(), expected)
        self.assertEqual(self.boundary.read_bytes(), expected)
        self.assertEqual(stat.S_IMODE(self.boundary.stat().st_mode), 0o644)
        before = self.boundary.stat().st_ino
        self.assertEqual(self.install_units().returncode, 0)
        self.assertEqual(self.boundary.stat().st_ino, before)

    def install_restart_tools(self, states, journal="", messages=""):
        """A service manager with the given state and facts of each unit; the journal of the service holds the
        given lines and the journal of the manager the given messages; no wait."""
        for unit, (state, facts) in states.items():
            (self.root / f"{unit}-state").write_text(state)
            (self.root / f"{unit}-facts").write_text(facts)
        tools = {
            "systemctl": '#!/bin/sh\necho "$@" >> actions\n'
                         'if [ "$1" = show ]; then\n'
                         '  name=$(printf %s "$2" | cut -d. -f1)\n'
                         '  case "$*" in *Result*) cat "$name-facts" ;; *) cat "$name-state" ;; esac\n'
                         '  exit 0\nfi\n',
            # The journal of the manager is another query than the journal of the service.
            "journalctl": '#!/bin/sh\necho "$@" >> actions\n'
                          'case " $* " in *" _PID=1 "*) cat journal-manager ;; *) cat journal-service ;; esac\n',
            "sleep": '#!/bin/sh\n',
        }
        for name, body in tools.items():
            script = self.root / name
            script.write_text(body)
            script.chmod(0o700)
        (self.root / "journal-service").write_text(journal)
        (self.root / "journal-manager").write_text(messages)

    def service_stage(self, stage):
        return subprocess.run(
            ["bash", str(self.script), stage], cwd=self.root, capture_output=True,
            env={"PATH": f"{self.root}:/usr/bin:/bin", "GF_RUN_DIR": str(self.root / "absent-run")}, timeout=15,
        )

    # Lines of the service with credentials in several shapes: none of them may leave the stage.
    SERVICE_JOURNAL = (
        "postgres://factory:S3CRET-PASS@127.0.0.1:55432/factory_lab refused\n"
        "FACTORY_WORKER_TOKEN=abcd1234abcd1234abcd1234\n"
        "Authorization: Bearer ef5678ef5678ef5678\n"
        "config={\"password\":\"LEAK-PASS\",\"token\":\"LEAK-TOKEN\",\"api_key\":\"LEAK-KEY\"}\n"
        "password=LEAK PASS\n"
        "secret phrase = my secret phrase\n")
    MANAGER_MESSAGES = (
        "getzilla-factory.service: Main process exited, code=exited, status=1/FAILURE\n"
        "getzilla-factory.service: Failed with result 'exit-code'.\n")

    def assert_no_credential(self, output):
        for secret in ("S3CRET-PASS", "abcd1234abcd1234abcd1234", "ef5678ef5678ef5678", "LEAK-PASS",
                       "LEAK-TOKEN", "LEAK-KEY", "LEAK PASS", "my secret phrase"):
            self.assertNotIn(secret, output)

    def test_restart_names_a_unit_that_is_not_running_and_prints_the_manager_only(self):
        self.install_restart_tools(
            {"getzilla-factory": ("failed\nfailed\n", "exit-code\n1\n0\n"),
             "getzilla-factory-worker": ("active\nrunning\n", "success\n0\n0\n")},
            journal=self.SERVICE_JOURNAL, messages=self.MANAGER_MESSAGES)
        result = self.service_stage("restart")
        output = (result.stdout + result.stderr).decode("utf-8", "replace")
        actions = (self.root / "actions").read_text()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unit getzilla-factory.service is not active and running: failed failed; "
                      "result, exit status, restarts: exit-code 1 0", output)
        self.assertIn(self.MANAGER_MESSAGES, output)
        self.assertIn("journalctl --unit getzilla-factory.service --lines 20", output)
        self.assert_no_credential(output)
        self.assertIn("--unit getzilla-factory.service _PID=1 --lines 8 --no-pager --output cat", actions)
        self.assertIn("restart getzilla-factory.service", actions)
        self.assertIn("restart getzilla-factory-worker.service", actions)
        # The worker runs: its journal is not read and it is not named.
        self.assertNotIn("--unit getzilla-factory-worker.service _PID=1", actions)
        self.assertNotIn("unit getzilla-factory-worker.service is not", output)

    def test_restart_names_the_worker_when_it_is_not_running(self):
        self.install_restart_tools(
            {"getzilla-factory": ("active\nrunning\n", "success\n0\n0\n"),
             "getzilla-factory-worker": ("failed\nfailed\n", "exit-code\n1\n3\n")},
            journal="WorkerError: model profile is unreadable\n",
            messages="getzilla-factory-worker.service: Start request repeated too quickly.\n")
        result = self.service_stage("restart")
        output = (result.stdout + result.stderr).decode("utf-8", "replace")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unit getzilla-factory-worker.service is not active and running: failed failed; "
                      "result, exit status, restarts: exit-code 1 3", output)
        self.assertIn("Start request repeated too quickly.", output)
        self.assertNotIn("model profile is unreadable", output)
        self.assertNotIn("unit getzilla-factory.service is not", output)
        self.assertNotIn("--unit getzilla-factory.service _PID=1", (self.root / "actions").read_text())

    def test_restart_passes_when_the_units_run_and_the_runtime_directory_is_absent(self):
        self.install_restart_tools(
            {"getzilla-factory": ("active\nrunning\n", "success\n0\n0\n"),
             "getzilla-factory-worker": ("active\nrunning\n", "success\n0\n0\n")})
        result = self.service_stage("restart")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "absent-run").exists())

    def test_stop_does_not_demand_running_units(self):
        self.install_restart_tools(
            {"getzilla-factory": ("inactive\ndead\n", "success\n0\n0\n"),
             "getzilla-factory-worker": ("inactive\ndead\n", "success\n0\n0\n")})
        result = self.service_stage("stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--unit", (self.root / "actions").read_text())

    def test_installs_missing_worker_boundary(self):
        self.check_installed()

    def test_repairs_empty_worker_boundary_and_preserves_siblings(self):
        self.boundary.parent.mkdir(mode=0o755)
        self.boundary.touch()
        other = self.boundary.with_name("90-local.conf")
        other.write_bytes(b"[Service]\n")
        self.check_installed()
        self.assertEqual(other.read_bytes(), b"[Service]\n")

    def test_conflicting_worker_boundary_stops_before_reload(self):
        self.boundary.parent.mkdir(mode=0o755)
        self.boundary.write_bytes(b"[Service]\nRestart=no\n")
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertEqual(self.boundary.read_bytes(), b"[Service]\nRestart=no\n")
        self.assertFalse((self.root / "reloaded").exists())

    def test_refuses_linked_worker_boundary(self):
        self.boundary.parent.mkdir(mode=0o755)
        target = self.root / "outside"
        target.touch()
        self.boundary.symlink_to(target)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertTrue(self.boundary.is_symlink())
        self.boundary.unlink()
        self.boundary.hardlink_to(target)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertTrue(self.boundary.samefile(target))
        self.assertEqual(target.read_bytes(), b"")
        self.assertFalse((self.root / "reloaded").exists())

    def test_refuses_unsafe_drop_in_directory(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o755)
        self.boundary.parent.symlink_to(outside, target_is_directory=True)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertEqual(list(outside.iterdir()), [])
        self.boundary.parent.unlink()
        self.boundary.parent.mkdir()
        self.boundary.parent.chmod(0o770)
        self.assertNotEqual(self.install_units().returncode, 0)
        self.assertFalse(self.boundary.exists())
        self.assertFalse((self.root / "reloaded").exists())

    def test_packet_stage_preserves_the_prototype_and_can_be_reversed(self):
        self.units.chmod(0o755)
        target = self.root / "releases" / self.sha
        client = target / "repository/factory/src/getzilla_factory/packet_client.py"
        client.parent.mkdir(parents=True)
        client.write_text("# fixture client\n")
        (target / "RELEASE_SHA").write_text(self.sha + "\n")
        (self.root / "current").symlink_to(target)
        tool = self.root / "libexec"
        self.script.write_text(self.script.read_text().replace("/usr/local/libexec", "$PWD/libexec"))
        helper = self.root / "runuser"
        helper.write_text('#!/bin/sh\n[ "$2" = getzilla-factory ] && [ "$7" = getzilla_factory.packet_install ]\n')
        helper.chmod(0o700)
        self.boundary.parent.mkdir(mode=0o755)
        prototype = self.boundary.parent / "90-spike-dag.conf"
        prototype.write_text("[Service]\nEnvironmentFile=/etc/getzilla-factory/worker-spike-dag.env\n")
        before = prototype.read_bytes()
        self.check_installed()
        def stage(stage, *args):
            return subprocess.run(["bash", str(self.script), stage, self.sha, *args], cwd=self.root,
                                  env={"PATH": f"{self.root}:/usr/bin:/bin"}, capture_output=True, timeout=15)

        systemctl = self.root / "systemctl"
        original = systemctl.read_bytes()
        systemctl.write_text("#!/bin/sh\nexit 1\n")
        self.assertNotEqual(stage("packet-worker").returncode, 0)
        selectors = (self.boundary.parent / "99-packet-worker.conf",
                     self.units / "getzilla-factory.service.d/99-packet-worker.conf",
                     self.units / "getzilla-packet.conf")
        self.assertFalse(any(path.exists() for path in selectors))
        systemctl.write_bytes(original)
        installer = helper.read_bytes()
        helper.write_text("#!/bin/sh\nexit 42\n")
        self.assertEqual(stage("packet-worker").returncode, 42)
        self.assertFalse(any(path.exists() for path in selectors))
        helper.write_bytes(installer)
        installed = stage("packet-worker")
        self.assertEqual(installed.returncode, 0, installed.stderr)
        self.assertEqual(next(tool.iterdir()).read_bytes(), client.read_bytes())
        selector = self.boundary.parent / "99-packet-worker.conf"
        self.assertIn("EnvironmentFile=\n", selector.read_text())
        self.assertIn("worker-profile-packet-v2.json", (self.units / "getzilla-packet.conf").read_text())
        settings = (self.units / "getzilla-packet.conf").read_text().splitlines()
        self.assertIn("FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla", settings)
        self.assertIn("FACTORY_PACKET_BASE=" + self.sha, settings)
        self.assertEqual(before, prototype.read_bytes())
        profile = selectors[-1]
        current = profile.read_bytes()
        legacy = current.replace(b"packet-v2", b"packet-v1").replace(b"FACTORY_PACKET_BASE_REF=main\n", b"")
        for previous in (legacy.splitlines(keepends=True)[0], legacy.replace(self.sha.encode(), b"b" * 40),
                         current.replace(self.sha.encode(), b"b" * 40),
                         current.replace(b"FACTORY_PACKET_BASE_REF=main\n", b"")):
            profile.write_bytes(previous)
            systemctl.write_text("#!/bin/sh\nexit 1\n")
            self.assertNotEqual(stage("packet-worker").returncode, 0)
            self.assertEqual(profile.read_bytes(), previous)
            systemctl.write_bytes(original)
            self.assertEqual(stage("packet-worker").returncode, 0)
            self.assertEqual(profile.read_bytes(), current)
        profile.write_bytes(current + b"UNKNOWN=1\n")
        self.assertNotEqual(stage("packet-worker").returncode, 0)
        self.assertNotEqual(stage("packet-worker-off").returncode, 0)
        self.assertEqual(profile.read_bytes(), current + b"UNKNOWN=1\n")
        profile.write_bytes(current)
        self.assertEqual(stage("packet-worker").returncode, 0)
        branch = "l5/linux-only-20261225"
        mission = "321"
        # Simulate the real unit-state queries, without touching host systemd.
        quiet = ('#!/bin/sh\ncase " $* " in\n'
                 ' *" show "*) active=inactive; enabled=disabled; '
                 'if [ -f active-unit ]; then active=active; fi; '
                 'case " $* " in *" gz-automerge.service "*) '
                 'if [ -f active-automerge ]; then active=active; fi;; '
                 '*" gz-automerge.timer "*) '
                 'if [ -f enabled-automerge ]; then enabled=enabled; fi;; esac; '
                 'echo ActiveState=$active; echo LoadState=loaded; echo UnitFileState=$enabled; exit 0;;\n'
                 ' *" daemon-reload "*) test ! -f fail-reload;;\n'
                 ' *) exit 2;;\nesac\n')
        systemctl.write_text(quiet)
        self.assertNotEqual(stage("packet-worker", "other/branch").returncode, 0)
        for args in ((branch,), (branch, "0"), (branch, "01"), (branch, "9223372036854775808"), ("main", mission)):
            self.assertNotEqual(stage("packet-worker", *args).returncode, 0)
        self.assertEqual(profile.read_bytes(), current)
        (self.root / "active-unit").touch()
        self.assertNotEqual(stage("packet-worker", branch, mission).returncode, 0)
        (self.root / "active-unit").unlink()
        for flag in ("active-automerge", "enabled-automerge"):
            (self.root / flag).touch()
            self.assertNotEqual(stage("packet-worker", branch, mission).returncode, 0)
            self.assertEqual(profile.read_bytes(), current)
            (self.root / flag).unlink()
        old = self.units / "getzilla-factory-intake.service"
        old.touch()
        self.assertNotEqual(stage("packet-worker", branch, mission).returncode, 0)
        old.unlink()
        self.assertEqual(profile.read_bytes(), current)
        self.assertEqual(stage("packet-worker", branch, mission).returncode, 0)
        linux = profile.read_bytes()
        self.assertEqual(linux, current.replace(b"FACTORY_PACKET_BASE_REF=main\n",
            b"FACTORY_PACKET_BASE_REF=l5/linux-only-20261225\nFACTORY_LINUX_ONLY_ISSUE=321\n"))
        profile.unlink()
        self.assertNotEqual(stage("packet-worker-off").returncode, 0)
        self.assertFalse(profile.exists())
        profile.write_bytes(linux)
        profile.chmod(0o644)
        self.assertNotEqual(stage("packet-worker").returncode, 0)
        self.assertNotEqual(stage("packet-worker-off", branch, "322").returncode, 0)
        self.assertEqual(profile.read_bytes(), linux)
        (self.root / "active-unit").touch()
        self.assertNotEqual(stage("packet-worker", branch, "322").returncode, 0)
        (self.root / "active-unit").unlink()
        (self.root / "fail-reload").touch()
        self.assertNotEqual(stage("packet-worker", "main").returncode, 0)
        self.assertEqual(profile.read_bytes(), linux)
        (self.root / "fail-reload").unlink()
        self.assertEqual(stage("packet-worker-off", branch, mission).returncode, 0)
        self.assertFalse(selector.exists())
        self.assertFalse(selectors[1].exists())
        self.assertEqual(profile.read_bytes(), b"FACTORY_PACKET_BASE_REF=main\n")
        self.assertEqual(stage("packet-worker", "main").returncode, 0)
        self.assertEqual(profile.read_bytes(), current)
        tool.rename(self.root / "missing-tools")
        self.assertEqual(stage("packet-worker-off").returncode, 0)
        self.assertFalse(selector.exists())
        self.assertFalse(selectors[1].exists())
        self.assertEqual(profile.read_bytes(), b"FACTORY_PACKET_BASE_REF=main\n")
        self.assertEqual(before, prototype.read_bytes())
