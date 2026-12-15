"""Install disabled user units as getzilla-factory. Stop and disable before removal."""
from contextlib import closing
import os
from pathlib import Path
import stat
import sys
import tempfile

from getzilla_factory.github_intake import _open_admission_state, initialize_admission_state


def _directory(path):
    if (path.resolve(strict=True) != path or not path.is_dir() or path.stat().st_uid != os.geteuid()
            or path.stat().st_mode & 0o022):
        raise ValueError("untrusted intake directory")


def _targets(units):
    _directory(units)
    pending = {}
    for suffix in ("-fetch.service", ".service", ".timer"):
        path = units / ("getzilla-factory-intake" + suffix)
        if (any(units.glob("*.wants/" + path.name)) or any(units.glob("*.requires/" + path.name))
                or os.path.lexists(path.with_name(path.name + ".d"))):
            raise ValueError("disable intake units and remove overrides first")
        template = Path(__file__).with_name(path.name + ".in").read_bytes()
        if os.path.lexists(path):
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022 or info.st_size != len(template) or path.read_bytes() != template):
                raise ValueError("conflicting intake unit")
        pending[path] = template
    return pending


def install(units, state):
    units.mkdir(mode=0o700, parents=True, exist_ok=True)
    pending = _targets(units)
    ledger = state / "admission.sqlite"
    if not os.path.lexists(state):
        if any(os.path.lexists(path) for path in pending):
            raise ValueError("restore the existing admission ledger")
        state.mkdir(mode=0o700)
        initialize_admission_state(ledger)
    _directory(state)
    with closing(_open_admission_state(ledger)) as db:
        db.execute("SELECT event_id,labeled_at,digest,context FROM issue_admission LIMIT 0")
    created = []
    try:
        for path, data in pending.items():
            if not os.path.lexists(path):
                with tempfile.NamedTemporaryFile(dir=units) as stage:
                    stage.write(data)
                    stage.flush()
                    os.link(stage.name, path)
                    created.append(path)
    except OSError:
        for path in created:
            path.unlink()
        raise


def remove(units, state):
    for path in reversed(_targets(units)):
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    import pwd
    home = Path("/var/lib/getzilla-factory")
    if pwd.getpwuid(os.geteuid()).pw_name != "getzilla-factory" or len(sys.argv) != 2:
        raise SystemExit(2)
    _directory(home)
    {"install": install, "remove": remove}[sys.argv[1]](home / ".config/systemd/user", home / "intake")
