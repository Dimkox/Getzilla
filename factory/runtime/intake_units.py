"""Install disabled system units. Stop and disable before removal."""
from contextlib import closing
import os
import pwd
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def _directory(path):
    if (path.resolve(strict=True) != path or not path.is_dir() or path.stat().st_uid != os.geteuid()
            or path.stat().st_mode & 0o022):
        raise ValueError("untrusted intake directory")


def _targets(units, sync_uid):
    _directory(units)
    pending = {}
    for suffix in ("-sync.service", ".service", ".timer"):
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


def checked_sync_uid():
    account = pwd.getpwnam("getzilla-intake-sync")
    if (os.geteuid() != 0 or account.pw_uid in (0, 994, pwd.getpwnam("pall").pw_uid)
            or account.pw_shell != "/usr/sbin/nologin"
            or pwd.getpwuid(account.pw_uid).pw_name != account.pw_name):
        raise ValueError("unexpected sync account")
    return account.pw_uid


if __name__ == "__main__":
    state = Path("/var/lib/getzilla-factory-intake")
    units = Path("/etc/systemd/system")
    action, = sys.argv[1:]
    if action in ("provision", "check"):
        if os.geteuid() != 994 or pwd.getpwuid(994).pw_name != "getzilla-factory":
            raise SystemExit(2)
        legacy = Path("/var/lib/getzilla-factory/intake/admission.sqlite")
        _directory(legacy.parent.parent)
        prepare_ledger(state, action == "check", legacy, created=action == "provision")
    elif action == "install":
        if os.path.lexists("/var/lib/getzilla-intake-sync/clone/.git/shallow"):
            raise ValueError("shallow checkout is not permitted")
        install(units, state, sync_uid=checked_sync_uid(), ledger_check=_service_ledger, reload=_reload)
    elif action == "remove":
        remove(units, sync_uid=checked_sync_uid(), reload=_reload)
    else:
        raise SystemExit(2)
