"""Uninstalled, read-only local cleanup facts. Not a settlement authority."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
from uuid import UUID

from getzilla_factory.launcher import _git, result_ref
from getzilla_factory.workspace import WorkspaceError


@dataclass(frozen=True)
class LocalCleanupObservation:
    identity_digest: str
    task_id: str
    run_id: str
    input_head_sha: str
    result_head_sha: str
    retained_ref: str


def _trusted_directory(path: Path) -> bool:
    """The caller must additionally supply fixed, independently trusted custody."""
    info=path.lstat()
    return (path.is_absolute() and path.resolve(strict=True)==path
            and stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid()
            and info.st_mode & 0o022 == 0)


def _absent(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def _direct_owned_ref(repository,ref,expected):
    # Require a loose direct ref (packed or symbolic refs are conservatively unknown).
    path=repository/".git"/ref
    for directory in path.parents:
        if directory==repository:
            break
        if not _trusted_directory(directory):
            return False
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
                or info.st_mode & 0o022 or info.st_size!=41):
            return False
        raw=stream.read(42)
        after=os.fstat(stream.fileno())
    def identity(value):
        return (value.st_dev,value.st_ino,value.st_uid,value.st_mode,value.st_nlink,
                value.st_size,value.st_mtime_ns,value.st_ctime_ns)
    return raw==expected.encode("ascii")+b"\n" and identity(info)==identity(after)==identity(path.lstat())


def observe_local_cleanup(*, repository: Path, runtime_root: Path, task_id: str, run_id: str,
                          identity_digest: str, input_head_sha: str,
                          result_head_sha: str) -> LocalCleanupObservation | None:
    """Only a factual probe of a caller-configured local repo. No deletion/ref writes.

    This cannot authenticate its own inputs, establish actual process exclusion,
    or close a durable cleanup obligation. A separate qualified custody port
    must provide the authoritative DB-bound identity and hold effect ownership.
    """
    try:
        if (str(UUID(task_id))!=task_id or str(UUID(run_id))!=run_id
                or not re.fullmatch(r"[0-9a-f]{64}",identity_digest)
                or any(not re.fullmatch(r"[0-9a-f]{40}",head)
                       for head in (input_head_sha,result_head_sha))):
            return None
        if not (_trusted_directory(repository) and _trusted_directory(repository/".git")
                and _trusted_directory(runtime_root)):
            return None
        if os.fsdecode(_git(repository,"rev-parse","--show-toplevel",timeout=3)).strip()!=str(repository):
            return None
        identity=hashlib.sha256((task_id+"\0"+run_id).encode()).hexdigest()
        run=runtime_root/identity
        quarantine=runtime_root/"quarantine"
        ref=result_ref(task_id,run_id)

        def facts() -> tuple[bytes,bytes] | None:
            if not _absent(run):
                return None
            if not _absent(quarantine) and (not _trusted_directory(quarantine)
                                          or not _absent(quarantine/identity)):
                return None
            worktrees=_git(repository,"worktree","list","--porcelain","-z",timeout=3)
            paths=[Path(os.fsdecode(value[len(b"worktree "):])) for value in worktrees.split(b"\0")
                   if value.startswith(b"worktree ")]
            if not paths or repository not in paths or any(not p.is_absolute() or p.is_relative_to(run) for p in paths):
                return None
            for head in (input_head_sha,result_head_sha):
                if _git(repository,"cat-file","-t",head,timeout=3).strip()!=b"commit":
                    return None
            # Conservative even for unchanged/failed results: if no exact ref
            # exists then this probe cannot establish retained-result custody.
            if not _direct_owned_ref(repository,ref,result_head_sha):
                return None
            retained=_git(repository,"rev-parse","--verify",ref,timeout=3).strip()
            if retained!=result_head_sha.encode("ascii"):
                return None
            return worktrees,retained
        before=facts()
        if before is None or facts()!=before:
            return None
        return LocalCleanupObservation(identity_digest,task_id,run_id,input_head_sha,result_head_sha,ref)
    except (AttributeError,TypeError,ValueError,OSError,subprocess.SubprocessError,WorkspaceError):
        return None
