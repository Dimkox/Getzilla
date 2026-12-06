"""The opt-in Linux boundary for a Factory writer and its checks."""

from dataclasses import dataclass
from hashlib import sha256
from itertools import combinations
from pathlib import Path
import stat
import sys
from typing import Protocol


@dataclass(frozen=True)
class WriterSpec:
    repository: Path
    workspace: Path
    home: Path


class WriterConfine(Protocol):
    identity: str

    def command(self, spec: WriterSpec) -> tuple[str, ...]: ...


class BubblewrapConfine:
    _binary = Path('/usr/bin/bwrap')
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
        args.extend(('--ro-bind', str(git_state), str(git_state),
                     '--bind', str(workspace), str(workspace),
                     '--ro-bind', str(worktree_link), str(worktree_link), '--bind', str(home), '/home/writer',
                     '--chdir', str(workspace), '--'))
        return tuple(args)
