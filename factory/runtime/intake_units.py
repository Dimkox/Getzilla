"""Install disabled system units. Stop and disable before removal."""
from contextlib import closing
import os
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
    for suffix in ("-credentials.service", "-sync.service", ".service", ".timer"):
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


def prepare_ledger(state, existing):
    from getzilla_factory.github_intake import _open_admission_state, initialize_admission_state
    ledger = state / "admission.sqlite"
    if not os.path.lexists(state):
        if existing:
            raise ValueError("restore the existing admission ledger")
        state.mkdir(mode=0o700)
        initialize_admission_state(ledger)
    _directory(state)
    with closing(_open_admission_state(ledger)) as db:
        db.execute("SELECT event_id,labeled_at,digest,context FROM issue_admission LIMIT 0")


def install(units, state, *, sync_uid, ledger_check, reload):
    units.mkdir(mode=0o755, parents=True, exist_ok=True)
    pending = _targets(units, sync_uid)
    ledger_check(state, any(os.path.lexists(path) for path in pending))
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
    subprocess.run(["runuser", "-u", "getzilla-factory", "--",
                    "/opt/getzilla-factory/current/venv/bin/python", "-IB", __file__,
                    "check" if existing else "initialize"], check=True)


if __name__ == "__main__":
    import pwd
    state = Path("/var/lib/getzilla-factory/intake")
    units = Path("/etc/systemd/system")
    action, = sys.argv[1:]
    if action in ("initialize", "check"):
        if pwd.getpwuid(os.geteuid()).pw_name != "getzilla-factory":
            raise SystemExit(2)
        _directory(state.parent)
        prepare_ledger(state, action == "check")
    else:
        account = pwd.getpwnam("getzilla-intake-sync")
        if (os.geteuid() != 0 or account.pw_uid <= 0 or account.pw_shell != "/usr/sbin/nologin"
                or pwd.getpwuid(account.pw_uid).pw_name != account.pw_name):
            raise SystemExit(2)
        if action == "install":
            install(units, state, sync_uid=account.pw_uid, ledger_check=_service_ledger, reload=_reload)
        elif action == "remove":
            remove(units, sync_uid=account.pw_uid, reload=_reload)
        else:
            raise SystemExit(2)
