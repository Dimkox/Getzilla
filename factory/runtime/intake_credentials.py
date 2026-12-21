"""Validate the installed actor file outside the intake sandbox."""
import os
import stat


def read_actors(directory, owner_uid):
    """Read from the checked descriptor. Production uses the fixed /etc/getzilla-factory directory."""
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        if info.st_uid != owner_uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("untrusted actors directory")
        fd = os.open("actors.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("untrusted actors file")
        data = os.read(fd, 65_537)
        if not data or len(data) > 65_536 or os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
            raise ValueError("invalid or changing actors file")
        return data
    finally:
        os.close(fd)


def prepare():
    import pwd
    from pathlib import Path
    from tempfile import NamedTemporaryFile

    directory = Path("/run/getzilla-intake-credentials")
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if (os.geteuid() != 0 or info.st_uid != 0 or not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("untrusted runtime directory")
    uid = pwd.getpwnam("getzilla-factory").pw_uid
    if uid != 994:
        raise ValueError("invalid service account")
    data = read_actors("/etc/getzilla-factory", uid)
    with NamedTemporaryFile(dir=directory, delete=False) as stage:
        try:
            stage.write(data)
            stage.flush()
            os.replace(stage.name, directory / "actors")
        finally:
            Path(stage.name).unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        prepare()
    except Exception:
        raise SystemExit("actor custody unavailable") from None
