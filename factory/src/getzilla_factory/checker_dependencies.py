"""Select only recorded third-party release files for the packet checker."""

import csv
from pathlib import Path, PurePosixPath


def _excluded(name: str) -> bool:
    lowered = name.casefold()
    return (lowered == "__pycache__" or lowered == "pip" or lowered.startswith("pip-")
            or lowered.startswith(("getzilla_", "getzilla-")))


def dependency_entries(root: Path) -> tuple[Path, ...]:
    """Return dependency-only top-level paths; RECORD does not grant mounts outside root."""
    records = set()
    for info in sorted(root.glob("*.dist-info")):
        if _excluded(info.name):
            continue
        record = info / "RECORD"
        if info.is_symlink() or record.is_symlink() or not record.is_file():
            raise ValueError("checker_dependency_record_invalid")
        with record.open(newline="", encoding="utf-8") as stream:
            for row in csv.reader(stream):
                if len(row) != 3 or not row[0]:
                    raise ValueError("checker_dependency_record_invalid")
                path = PurePosixPath(row[0])
                if path.is_absolute():
                    raise ValueError("checker_dependency_record_invalid")
                # Wheel entry-point scripts outside site-packages never enter the checker.
                if ".." in path.parts:
                    continue
                if not path.parts:
                    raise ValueError("checker_dependency_record_invalid")
                if _excluded(path.parts[0]):
                    if path.parts[0] == "__pycache__":
                        continue
                    raise ValueError("checker_dependency_project_fallback")
                if path.suffix == ".pth" or path.parts[0] in {"sitecustomize", "sitecustomize.py", "usercustomize", "usercustomize.py"}:
                    raise ValueError("checker_dependency_autoexec")
                records.add(path.as_posix())
    names = {PurePosixPath(record).parts[0] for record in records}
    if not names or {p.name for p in root.iterdir() if not _excluded(p.name)} != names:
        raise ValueError("checker_dependency_unrecorded_entry")
    entries = tuple(root / name for name in sorted(names))
    observed = set()
    for entry in entries:
        for path in (entry, *entry.rglob("*")):
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise ValueError("checker_dependency_unsafe_entry")
            if path.is_file():
                observed.add(path.relative_to(root).as_posix())
    if observed != records:
        raise ValueError("checker_dependency_unrecorded_file")
    return entries


def release_dependency_mounts(prefix: Path | None = None):
    """Use only the immutable, root-owned Factory release, never an arbitrary venv."""
    import hashlib
    import re
    import stat
    import sys

    releases = Path("/opt/getzilla-factory/releases")
    venv = Path(sys.prefix if prefix is None else prefix).resolve(strict=True)
    if not venv.is_relative_to(releases):
        return None, ()
    release = venv.parent
    if (release.parent != releases or venv.name != "venv"
            or not re.fullmatch(r"[0-9a-f]{40}", release.name)):
        raise ValueError("checker_dependency_release_invalid")

    def custody(path):
        info = path.lstat()
        if (info.st_uid != 0 or info.st_mode & 0o022 or
                not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
            raise ValueError("checker_dependency_custody_invalid")
        return info

    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    root = venv / "lib" / version / "site-packages"
    for path in (root, *root.parents):
        custody(path)
    marker = release / "RELEASE_SHA"
    custody(marker)
    if marker.read_text(encoding="ascii").strip() != release.name:
        raise ValueError("checker_dependency_release_invalid")
    entries = dependency_entries(root)
    digest = hashlib.sha256(release.name.encode("ascii"))
    for entry in entries:
        for path in sorted((entry, *entry.rglob("*"))):
            info = custody(path)
            if stat.S_ISREG(info.st_mode):
                digest.update(b"\0" + path.relative_to(root).as_posix().encode("utf-8") + b"\0")
                with path.open("rb") as stream:
                    digest.update(hashlib.file_digest(stream, "sha256").digest())
    destination = Path("/usr/local/lib") / version / "dist-packages"
    return digest.hexdigest(), tuple((entry, destination / entry.name) for entry in entries)
