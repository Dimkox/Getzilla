"""Read the operator's effective policy path within an explicitly owned lifetime."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat
from typing import Iterator

from .public_admission import read_file


def _directory_id(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_uid, info.st_mode


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as opened:
        parent = None
        chain = []
        for index, part in enumerate(path.parts):
            fd = os.open(part, flags, dir_fd=parent)
            opened.callback(os.close, fd)
            info = os.fstat(fd)
            sticky_ancestor = index < len(path.parts) - 1 and info.st_mode & stat.S_ISVTX
            if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not sticky_ancestor):
                raise ValueError('unsafe operator directory')
            chain.append((parent, part, _directory_id(info)))
            parent = fd
        yield fd
        for parent, part, expected in chain:
            named = os.stat(part, dir_fd=parent, follow_symlinks=False)
            if _directory_id(named) != expected:
                raise ValueError('operator directory changed')


class OperatorPolicyFile:
    def __init__(self, path: Path):
        self._path = path
        self._pinned: tuple[int, ...] | None = None

    @classmethod
    @contextmanager
    def open(cls, path: Path) -> Iterator['OperatorPolicyFile']:
        if os.name != 'posix' or not path.is_absolute() or not path.name or '..' in path.parts:
            raise ValueError('absolute POSIX operator policy path required')
        with ExitStack() as lifetime:
            with _directory(path.parent) as fd:
                # Retain the inode even if the operator unlinks its name.
                lifetime.callback(os.close, os.dup(fd))
                source = cls(path)
                source._pinned = _directory_id(os.fstat(fd))
            try:
                yield source
            finally:
                source._pinned = None

    def read(self) -> bytes:
        if self._pinned is None:
            raise ValueError('operator policy file closed')
        with _directory(self._path.parent) as fd:
            if self._pinned != _directory_id(os.fstat(fd)):
                raise ValueError('operator directory binding unavailable')
            contents = read_file(self._path.name, 1 << 20, operator_directory=fd)
        if self._pinned is None:
            raise ValueError('operator policy file closed')
        return contents
