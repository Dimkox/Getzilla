"""Install disabled system units. Stop and disable before removal."""
from contextlib import closing
import os
import pwd
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile


def _directory(path):
    if (path.resolve(strict=True) != path or not path.is_dir() or path.stat().st_uid != os.geteuid()
            or path.stat().st_mode & 0o022):
        raise ValueError("untrusted intake directory")


LINUX_BASE_REF = "l5/linux-only-20261225"


def selected_ref(units):
    """The root-owned, nonsecret packet selector is the only host branch authority."""
    _directory(units)
    dropins = tuple(units / (name + ".d/99-packet-worker.conf") for name in
                    ("getzilla-factory.service", "getzilla-factory-worker.service"))
    try:
        fd = os.open(units / "getzilla-packet.conf", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if any(os.path.lexists(path) for path in dropins):
            raise ValueError("packet selector missing") from None
        return "main"
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1):
            raise ValueError("untrusted packet selector")
        data = stream.read(321)
        if os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns:
            raise ValueError("packet selector changed")
    prefix = rb"FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v[12]\.json\n"
    if data == b"FACTORY_PACKET_BASE_REF=main\n":
        if any(os.path.lexists(path) for path in dropins):
            raise ValueError("packet selector inconsistent")
        return "main"
    if (re.fullmatch(prefix + rb"(?:FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\nFACTORY_PACKET_BASE=[0-9a-f]{40}\n)?", data)
            or re.fullmatch(rb"FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2\.json\n"
                            rb"FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\nFACTORY_PACKET_BASE=[0-9a-f]{40}\n"
                            rb"FACTORY_PACKET_BASE_REF=main\n", data)):
        return "main"
    linux = re.fullmatch(rb"FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2\.json\n"
                         rb"FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla\nFACTORY_PACKET_BASE=[0-9a-f]{40}\n"
                         rb"FACTORY_PACKET_BASE_REF=l5/linux-only-20261225\n"
                         rb"FACTORY_LINUX_ONLY_ISSUE=([1-9][0-9]{0,18})\n", data)
    if linux is not None and int(linux[1]) <= 2**63 - 1:
        return LINUX_BASE_REF
    raise ValueError("unknown packet selector")


def selected_issue(units):
    """The issue the root-owned selector names for the Linux-only profile (None on main)."""
    _directory(units)
    try:
        fd = os.open(units / "getzilla-packet.conf", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(321)
    linux = re.fullmatch(rb".*FACTORY_PACKET_BASE_REF=l5/linux-only-20261225\n"
                         rb"FACTORY_LINUX_ONLY_ISSUE=([1-9][0-9]{0,18})\n", data, re.DOTALL)
    if linux is None or int(linux[1]) > 2**63 - 1:
        raise ValueError("no selected issue")
    return int(linux[1])


def _targets(units, sync_uid):
    _directory(units)
    pending = {}
    for suffix in ("-sync.service", ".service", ".timer", ".path"):
        path = units / ("getzilla-factory-intake" + suffix)
        if (any(units.glob("*.wants/" + path.name)) or any(units.glob("*.requires/" + path.name))
                or os.path.lexists(path.with_name(path.name + ".d"))):
            raise ValueError("disable intake units and remove overrides first")
        template = Path(__file__).with_name(path.name + ".in").read_bytes()
        template = template.replace(b"@SYNC_UID@", str(sync_uid).encode("ascii"))
        if os.path.lexists(path):
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022 or info.st_size != len(template) or path.read_bytes() != template):
                raise ValueError("conflicting intake unit")
        pending[path] = template
    return pending


def prepare_ledger(state, existing, legacy, *, created=None):
    """Run all SQLite operations as the service account. Never replace a lost ledger."""
    import fcntl
    from getzilla_factory.github_intake import _open_admission_state, initialize_admission_state
    ledger = state / "admission.sqlite"
    if created is None:
        created = not os.path.lexists(state)
        if created:
            state.mkdir(mode=0o700)
    try:
        _directory(state)
        if stat.S_IMODE(state.stat().st_mode) != 0o700:
            raise ValueError("private intake state required")
        try:
            legacy.parent.lstat()
        except FileNotFoundError:
            old_directory = False
        else:
            _directory(legacy.parent)
            old_directory = True
        found = os.path.lexists(legacy)
        if created and (existing or (not found and old_directory)):
            raise ValueError("restore the existing admission ledger")
        if found and (not created or os.path.lexists(ledger)):
            raise ValueError("ambiguous admission ledger")
        for path in (legacy, ledger):
            if any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")):
                raise ValueError("stop intake and recover SQLite sidecars before installing")
        if created and not found:
            # Publish only a complete database. A failed initialization leaves no empty file.
            with tempfile.TemporaryDirectory(dir=state) as work:
                staged = Path(work) / ledger.name
                initialize_admission_state(staged)
                os.link(staged, ledger)
            return
        source = legacy if found else ledger
        info = source.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("untrusted admission ledger")
        with source.open("rb") as stream, closing(_open_admission_state(source)) as db:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise ValueError("recover admission ledger before migration")
            db.execute("BEGIN EXCLUSIVE")
            if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ValueError("damaged admission ledger")
            if found:
                if not os.path.samestat(os.fstat(stream.fileno()), source.lstat()):
                    raise ValueError("admission ledger changed")
                if os.path.lexists(ledger):
                    raise ValueError("admission ledger already exists")
                source.rename(ledger)
    except Exception:
        if created and not any(state.iterdir()):
            state.rmdir()
        raise


def prepare_linux_ledger(state, *, provision=False):
    """A separate, explicitly provisioned branch ledger; never reset or migrate main."""
    import fcntl
    from getzilla_factory.github_intake import _open_admission_state, initialize_admission_state
    _directory(state)
    if stat.S_IMODE(state.stat().st_mode) != 0o700:
        raise ValueError("private intake state required")
    ledger = state / "admission-linux-only-20261225.sqlite"
    initialized = state / "admission-linux-only-20261225.initialized"
    stamp = b"getzilla-linux-only-20261225\n"
    fd = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any(os.path.lexists(str(ledger) + suffix) for suffix in ("-wal", "-shm", "-journal")):
            raise ValueError("stop intake and recover SQLite sidecars before installing")
        # Publish only a complete database. A durable marker before the database
        # link means even an interrupted provisioning requires recovery, not a reset.
        if not os.path.lexists(initialized) and not os.path.lexists(ledger) and provision:
            with tempfile.TemporaryDirectory(dir=state) as work:
                staged = Path(work) / ledger.name
                initialize_admission_state(staged)
                marker = Path(work) / initialized.name
                with marker.open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(stamp)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(marker, initialized)
                os.fsync(fd)
                os.link(staged, ledger)
                os.fsync(fd)
        info = initialized.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or initialized.read_bytes() != stamp):
            raise ValueError("untrusted Linux ledger stamp")
        info = ledger.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("untrusted admission ledger")
        with ledger.open("rb") as stream, closing(_open_admission_state(ledger)) as db:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise ValueError("recover admission ledger before installing")
            db.execute("BEGIN EXCLUSIVE")
            if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ValueError("damaged admission ledger")
    finally:
        os.close(fd)


def install(units, state, *, sync_uid, ledger_check, reload):
    units.mkdir(mode=0o755, parents=True, exist_ok=True)
    pending = _targets(units, sync_uid)
    existing = any(os.path.lexists(path) for path in pending)
    created = []
    try:
        for path, data in pending.items():
            if not os.path.lexists(path):
                with tempfile.NamedTemporaryFile(dir=units) as stage:
                    stage.write(data)
                    stage.flush()
                    os.fchmod(stage.fileno(), 0o644)
                    os.link(stage.name, path)
                    created.append(path)
        reload()
        # Last operation. If reload fails, the original ledger has not moved.
        ledger_check(state, existing)
    except Exception:
        for path in created:
            path.unlink()
        reload()
        raise


def remove(units, *, sync_uid, reload):
    for path in reversed(_targets(units, sync_uid)):
        path.unlink(missing_ok=True)
    reload()


def _reload():
    subprocess.run(["systemctl", "daemon-reload"], check=True)


def _service_ledger(state, existing):
    if pwd.getpwnam("getzilla-factory").pw_uid != 994:
        raise ValueError("unexpected service UID")
    if selected_ref(Path("/etc/systemd/system")) == LINUX_BASE_REF:
        if not os.path.lexists(state):
            raise ValueError("provision the Linux intake ledger first")
        subprocess.run(["runuser", "-u", "getzilla-factory", "--",
                        "/opt/getzilla-factory/current/venv/bin/python", "-IB", __file__,
                        "check-linux"], check=True)
        return
    created = not os.path.lexists(state)
    if created:
        if existing:
            raise ValueError("restore missing admission state")
        state.mkdir(mode=0o700)
    try:
        if created:
            os.chown(state, 994, pwd.getpwnam("getzilla-factory").pw_gid)
        subprocess.run(["runuser", "-u", "getzilla-factory", "--",
                        "/opt/getzilla-factory/current/venv/bin/python", "-IB", __file__,
                        "provision" if created else "check"], check=True)
    except Exception:
        if created and state.exists() and not any(state.iterdir()):
            state.rmdir()
        raise


def provision_linux_state(units, state):
    if (os.geteuid() != 0 or pwd.getpwnam("getzilla-factory").pw_uid != 994
            or selected_ref(units) != LINUX_BASE_REF):
        raise ValueError("explicit Linux packet selection required")
    for suffix in ("-sync.service", ".service", ".timer"):
        path = units / ("getzilla-factory-intake" + suffix)
        if (any(units.glob("*.wants/" + path.name)) or any(units.glob("*.requires/" + path.name))
                or os.path.lexists(path.with_name(path.name + ".d"))):
            raise ValueError("disable intake units and remove overrides first")
    created = not os.path.lexists(state)
    if created:
        if any(units.glob("getzilla-factory-intake*")):
            raise ValueError("restore missing admission state")
        state.mkdir(mode=0o700)
    try:
        if created:
            os.chown(state, 994, pwd.getpwnam("getzilla-factory").pw_gid)
        subprocess.run(["runuser", "-u", "getzilla-factory", "--",
                        "/opt/getzilla-factory/current/venv/bin/python", "-IB", __file__,
                        "provision-linux"], check=True)
    except Exception:
        if created and state.exists() and not any(state.iterdir()):
            state.rmdir()
        raise


def checked_sync_uid():
    account = pwd.getpwnam("getzilla-intake-sync")
    if (os.geteuid() != 0 or account.pw_uid in (0, 994, pwd.getpwnam("pall").pw_uid)
            or account.pw_shell != "/usr/sbin/nologin"
            or pwd.getpwuid(account.pw_uid).pw_name != account.pw_name):
        raise ValueError("unexpected sync account")
    return account.pw_uid


def _retry(release, worker_args, probe_args, *, needs_new_release=True):
    """Keep both the ledger and the service environment out of the root process.

    The service account runs the script without the service environment and holds the scan
    lock; only the read-only lab probe gets the environment. The probe answers 40 hex digits
    (the exact base of the failed generation); the retry is allowed only when a newer release
    is installed than that base.
    """
    if os.geteuid() != 0 or pwd.getpwnam("getzilla-factory").pw_uid != 994:
        raise ValueError("unexpected retry account")
    command = [str(release / "venv/bin/python"), "-IB",
               str(release / "repository/scripts/getzilla_factory_intake.py")]
    service = Path(__file__).with_name("getzilla-factory-intake.service.in")
    unset = next(line for line in service.read_text(encoding="utf-8").splitlines()
                 if line.startswith("UnsetEnvironment="))
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent, child, subprocess.Popen(
        ["/usr/sbin/runuser", "-u", "getzilla-factory", "--", *command, *worker_args],
        stdin=child, stderr=subprocess.DEVNULL,
    ) as worker:
        child.close()
        try:
            parent.settimeout(15)
            if parent.recv(16) != b"locked":
                raise ValueError("ledger unavailable")
            # Only the read-only lab probe gets the service environment.
            result = subprocess.run([
                "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--uid=getzilla-factory",
                "--property=EnvironmentFile=/etc/getzilla-factory/factory.env",
                "--property=" + unset,
                "--property=NoNewPrivileges=yes", "--property=ProtectHome=true",
                "--property=ProtectSystem=strict", "--property=RuntimeMaxSec=15s",
                *command, *probe_args,
            ], check=True, timeout=20, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if not re.fullmatch(rb"[0-9a-f]{40}\n", result.stdout):
                raise ValueError("probe refused")
            if needs_new_release and result.stdout[:-1] == release.name.encode():
                raise ValueError("new release required")
            parent.sendall(result.stdout[:-1])
        finally:
            parent.close()
        if worker.wait(timeout=15):
            raise ValueError("retry refused")


def retry_packet(release):
    if selected_ref(Path("/etc/systemd/system")) != "main":
        raise ValueError("unexpected retry account or branch")
    _retry(release, ["--retry-packet"], ["--failed-packet-base"])


def retry_issue(release):
    """The Linux-only profile: the selected issue is admitted again after its task stopped."""
    units = Path("/etc/systemd/system")
    if selected_ref(units) != LINUX_BASE_REF:
        raise ValueError("no selected issue on this branch")
    number = selected_issue(units)
    if number is None:
        raise ValueError("no selected issue")
    scope = [LINUX_BASE_REF, str(number)]
    _retry(release, ["--retry-issue", *scope], ["--failed-issue-base", *scope])


if __name__ == "__main__":
    state = Path("/var/lib/getzilla-factory-intake")
    units = Path("/etc/systemd/system")
    action, = sys.argv[1:]
    if action == "retry-packet":
        try:
            retry_packet(Path(__file__).resolve().parents[3])
        except Exception:
            raise SystemExit("packet retry unavailable") from None
    elif action == "retry-issue":
        try:
            retry_issue(Path(__file__).resolve().parents[3])
        except Exception:
            raise SystemExit("issue retry unavailable") from None
    elif action == "provision-linux-ledger":
        provision_linux_state(units, state)
    elif action in ("provision-linux", "check-linux"):
        if os.geteuid() != 994 or pwd.getpwuid(994).pw_name != "getzilla-factory":
            raise SystemExit(2)
        prepare_linux_ledger(state, provision=action == "provision-linux")
    elif action in ("provision", "check"):
        if os.geteuid() != 994 or pwd.getpwuid(994).pw_name != "getzilla-factory":
            raise SystemExit(2)
        legacy = Path("/var/lib/getzilla-factory/intake/admission.sqlite")
        _directory(legacy.parent.parent)
        prepare_ledger(state, action == "check", legacy, created=action == "provision")
    elif action == "install":
        state_clone = ("/var/lib/getzilla-intake-sync-linux-only-20261225" if selected_ref(units) == LINUX_BASE_REF
                       else "/var/lib/getzilla-intake-sync")
        if os.path.lexists(state_clone + "/clone/.git/shallow"):
            raise ValueError("shallow checkout is not permitted")
        install(units, state, sync_uid=checked_sync_uid(), ledger_check=_service_ledger, reload=_reload)
    elif action == "remove":
        remove(units, sync_uid=checked_sync_uid(), reload=_reload)
    else:
        raise SystemExit(2)
