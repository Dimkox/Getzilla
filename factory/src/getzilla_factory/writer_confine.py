"""The opt-in Linux boundary for a Factory writer and its checks."""

import configparser
import csv
from dataclasses import dataclass
from hashlib import sha256
from itertools import combinations
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Protocol


def _excluded(name: str) -> bool:
    lowered = name.casefold()
    return (lowered == "__pycache__" or lowered == "pip" or lowered.startswith("pip-")
            or lowered.startswith(("getzilla_", "getzilla-")))


def _registered_console_script(info: Path, path: PurePosixPath) -> bool:
    # pip RECORD includes platform-installed console scripts, not dependencies
    # to mount. Only the canonical venv/bin form and exact entry point qualify.
    if (len(path.parts) != 5 or path.parts[:4] != ("..", "..", "..", "bin")
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", path.name)):
        return False
    metadata = info / "entry_points.txt"
    if metadata.is_symlink() or not metadata.is_file():
        return False
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    try:
        with metadata.open(encoding="utf-8") as stream:
            parser.read_file(stream)
    except (OSError, UnicodeError, configparser.Error):
        return False
    return parser.has_option("console_scripts", path.name)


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
                if path.is_absolute() or path.as_posix() != row[0]:
                    raise ValueError("checker_dependency_record_invalid")
                if ".." in path.parts:
                    if not _registered_console_script(info, path):
                        raise ValueError("checker_dependency_record_invalid")
                    continue  # registered scripts are never mounted or executed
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

@dataclass(frozen=True)
class WriterSpec:
    repository: Path
    workspace: Path
    home: Path
    # Extra files that the boundary mounts beside the roots above: today, the file socket of the
    # model proxy (T06-3). The bind of one socket file needs no mount of its directory.
    bind_paths: tuple[Path, ...] = ()
    # Extra directories and files that the boundary mounts read-only: the tooling of the operator
    # that the client of the model needs inside (a virtual environment, a redirector). The client
    # can read and run them, and no process of the run can change them.
    ro_paths: tuple[Path, ...] = ()
    packet_files: tuple[str, ...] | None = None
    checking: bool = False
    read_only_check: bool = False


class WriterConfine(Protocol):
    identity: str

    def command(self, spec: WriterSpec) -> tuple[str, ...]: ...


class BubblewrapConfine:
    _binary = Path('/usr/bin/bwrap')
    _checker_mounts = ()
    _system_paths = ('/usr/bin', '/usr/lib', '/usr/lib64', '/usr/share', '/bin', '/lib', '/lib64')

    def __init__(self):
        if sys.platform != 'linux':
            raise ValueError('writer confinement requires Linux')
        try:
            binary_stat = self._binary.lstat()
            if (not stat.S_ISREG(binary_stat.st_mode) or binary_stat.st_uid != 0
                    or binary_stat.st_mode & 0o6022 or not binary_stat.st_mode & 0o111):
                raise ValueError('bubblewrap binary is outside trusted system custody')
            self.identity = 'bubblewrap/v1:' + sha256(self._binary.read_bytes()).hexdigest()
            dependency_digest, self._checker_mounts = release_dependency_mounts()
            if dependency_digest is not None:
                self.identity += ':checker-deps:' + dependency_digest
        except OSError as exc:
            raise ValueError('trusted bubblewrap binary is unavailable') from exc

    @staticmethod
    def _directory(path: Path) -> Path:
        if not path.is_absolute() or path != path.resolve(strict=True) or not path.is_dir() or path == path.parent:
            raise ValueError('writer confinement requires a canonical directory')
        return path

    def command(self, spec: WriterSpec) -> tuple[str, ...]:
        repository = self._directory(spec.repository)
        git_state = self._directory(repository / '.git')
        workspace = self._directory(spec.workspace)
        home = self._directory(spec.home)
        binds = tuple(self._file(path) for path in spec.bind_paths)
        for path in binds:
            if any(path.is_relative_to(root) or root.is_relative_to(path)
                   for root in (repository, workspace, home)):
                raise ValueError('writer confinement mount roots overlap')
        ro_mounts = tuple(self._ro_path(path) for path in spec.ro_paths)
        for path in ro_mounts:
            if any(path.is_relative_to(root) or root.is_relative_to(path)
                   for root in (repository, workspace, home)):
                raise ValueError('writer confinement mount roots overlap')
        for left, right in combinations(ro_mounts, 2):
            if left.is_relative_to(right) or right.is_relative_to(left):
                raise ValueError('writer confinement mount roots overlap')
        worktree_link = workspace / '.git'
        if not stat.S_ISREG(worktree_link.lstat().st_mode):
            raise ValueError('writer confinement requires a regular worktree link')
        if any(left.is_relative_to(right) or right.is_relative_to(left)
               for left, right in combinations((repository, workspace, home), 2)):
            raise ValueError('writer confinement mount roots overlap')
        args = [str(self._binary), '--unshare-all', '--unshare-user', '--disable-userns',
                '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
                # A private tmpfs inside the sandbox is a mount point, not a temporary file.
                '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',  # nosec B108
                '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'HOME', '/home/writer',
                '--setenv', 'PYTHONDONTWRITEBYTECODE', '1', '--setenv', 'GIT_TERMINAL_PROMPT', '0']
        for path in self._system_paths:
            args.extend(('--ro-bind-try', path, path))
        # The tooling mounts go first: they hold no mount root and never shadow the workspace.
        for path in ro_mounts:
            args.extend(('--ro-bind', str(path), str(path)))
        if spec.read_only_check:
            if not spec.checking or binds or ro_mounts or spec.packet_files is not None:
                raise ValueError('unexpected packet check mount')
            for source, target in self._checker_mounts:
                if any(source.is_relative_to(root) or root.is_relative_to(source)
                       for root in (repository, workspace, home)):
                    raise ValueError('checker dependency mount roots overlap')
                args.extend(('--ro-bind', str(source), str(target)))
            args.extend(('--dir', '/home/writer', '--ro-bind', str(workspace), '/work',
                         '--remount-ro', '/', '--chdir', '/work', '--'))
            return tuple(args)
        if spec.packet_files is not None:
            from .packet_client import files

            # Never mount the repository, its Git data, the full worktree or persistent home.
            args.extend(('--dir', '/home/writer', '--dir', '/work'))
            for name, path in files(workspace, spec.packet_files).items():
                args.extend(('--bind', str(path), '/work/' + name))
            for path in binds:
                args.extend(('--bind', str(path), str(path)))
            args.extend(('--remount-ro', '/', '--chdir', '/work', '--'))
            return tuple(args)
        args.extend(('--ro-bind', str(git_state), str(git_state),
                     '--bind', str(workspace), str(workspace),
                     '--ro-bind', str(worktree_link), str(worktree_link), '--bind', str(home), '/home/writer'))
        for path in binds:
            args.extend(('--bind', str(path), str(path)))
        args.extend(('--chdir', str(workspace), '--'))
        return tuple(args)

    @staticmethod
    def _ro_path(path: Path) -> Path:
        """One canonical directory or file of the tooling that the boundary mounts read-only."""
        if not path.is_absolute() or path != path.resolve(strict=True):
            raise ValueError('writer confinement mounts canonical read-only paths')
        if not path.is_dir() and not path.is_file():
            raise ValueError('writer confinement mounts canonical read-only paths')
        return path

    @staticmethod
    def _file(path: Path) -> Path:
        """One canonical file or socket that the boundary mounts beside the mount roots."""
        if not path.is_absolute() or path != path.resolve(strict=True) or path.is_dir():
            raise ValueError('writer confinement binds a canonical file')
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) and not stat.S_ISSOCK(info.st_mode):
            raise ValueError('writer confinement binds a regular file or a socket')
        return path
