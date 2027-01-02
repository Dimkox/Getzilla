"""The raw answers of the model calls of one packet, kept locally after the run of the writer.

GZDEV-426, FR01 and FR02. The proxy of the model spools the raw answer of every upstream answer
before the writer receives one byte of it and names the file in its usage record
(``model_proxy``). The launcher of the worker moves the spooled files of one run here: below the
private runtime root of the worker profile, mode 0700, owned by the service account, outside the
repository and outside /home. Nothing of a payload reaches a log, a report or PostgreSQL; the
metadata of an answer stands in a second file without the payload.

Retention:

* a task that reached its authoritative terminal success (``ready_for_human``) loses every raw
  answer and every metadata file of every run at once;
* a raw answer whose recording is older than ``RETENTION_SECONDS`` is deleted whatever the state
  of its task; the sweep runs at the start of every dispatch, so it catches up after downtime, and
  it is idempotent;
* a file of the store is a regular private file; a symlink is never followed.

An operator with the rights of the service account reads a refused answer through these files;
no other path exposes them.
"""

from __future__ import annotations

from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat

STORE_DIRECTORY = "model-attempts"
TERMINAL_SUCCESS = "ready_for_human"
RETENTION_SECONDS = 14 * 24 * 60 * 60
# A temporary copy of an archive that was killed before its publish goes after this time.
TEMPORARY_SECONDS = 60 * 60
# A task id and a run id are UUID strings; nothing else becomes a path component here.
_COMPONENT = re.compile(r"[A-Za-z0-9_-]{1,64}")
_RAW_NAME = re.compile(r"[0-9]{19,30}\.raw")


class AttemptStoreError(RuntimeError):
    """The store could not keep, read or remove a raw answer; its text carries no payload."""


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="milliseconds")


def _component(value: object) -> str:
    if not isinstance(value, str) or not _COMPONENT.fullmatch(value):
        raise AttemptStoreError("identity_invalid")
    return value


class ModelAttemptStore:
    def __init__(self, runtime_root: Path, *, now=None) -> None:
        self.root = Path(runtime_root) / STORE_DIRECTORY
        self._now = now or (lambda: datetime.now(timezone.utc))

    def _root(self, *, create: bool) -> Path:
        if create:
            try:
                self.root.mkdir(mode=0o700, exist_ok=True)
            except OSError as exc:
                raise AttemptStoreError("store_unavailable") from exc
        try:
            metadata = self.root.lstat()
        except FileNotFoundError:
            return self.root
        except OSError as exc:
            raise AttemptStoreError("store_unavailable") from exc
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700):
            raise AttemptStoreError("store_not_private")
        return self.root

    def archive(self, spool: Path, records: list[dict], *, task_id: str, run_id: str,
                repository_id: str) -> list[dict]:
        """Move the spooled raw answers that the usage records of one run name into the store.

        A record without ``raw`` (a transport failure) names no file. A record that names a file
        the spool no longer holds is an incomplete attempt: it is refused, so the dispatcher can end
        the run with that reason instead of offering a result without its evidence.
        """
        task_directory = self._root(create=True) / _component(task_id)
        directory = task_directory / _component(run_id)
        try:
            for level in (task_directory, directory):
                # One level at a time: mkdir(parents=True) would give an intermediate level the
                # default mode of the process, not the private one.
                level.mkdir(mode=0o700, exist_ok=True)
                # Every level below the root is a private real directory of this account: a
                # symlink put there by anything else is never followed.
                info = level.lstat()
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700):
                    raise AttemptStoreError("store_not_private")
            metadata_path = directory / "attempts.json"
            if metadata_path.exists():
                # The task and the run of one repository: a directory that already belongs to
                # another repository is never written.
                kept = json.loads(metadata_path.read_text(encoding="utf-8"))
                if not isinstance(kept, dict) or kept.get("repository_id") != repository_id:
                    raise AttemptStoreError("identity_invalid")
        except OSError as exc:
            raise AttemptStoreError("store_unavailable") from exc
        except ValueError as exc:
            raise AttemptStoreError("identity_invalid") from exc
        archived = []
        for index, record in enumerate(records):
            # The number of an attempt is its position among all answers of the run; a transport
            # failure names no file and keeps its number in the metadata alone.
            raw = record.get("raw")
            if not isinstance(raw, dict) or raw.get("name") is None:
                archived.append({"attempt": index + 1, "record": _public(record)})
                continue
            name = raw["name"]
            if not isinstance(name, str) or not _RAW_NAME.fullmatch(name):
                raise AttemptStoreError("raw_name_invalid")
            source = Path(spool) / name
            target = directory / f"attempt-{index + 1}.raw"
            try:
                if source.is_symlink() or not (source.is_file() or target.exists()):
                    raise AttemptStoreError("raw_answer_missing")
                if not source.exists():
                    # The same run archived twice (a repeated dispatch): the first copy stays.
                    if _digest(target) != raw["sha256"]:
                        raise AttemptStoreError("raw_answer_conflict")
                else:
                    # The answer is verified where it lies before anything moves: a changed answer
                    # is refused and stays in the spool as it is.
                    if _digest(source) != raw["sha256"]:
                        raise AttemptStoreError("raw_answer_conflict")
                    if target.exists():
                        if _digest(target) != raw["sha256"]:
                            raise AttemptStoreError("raw_answer_conflict")
                        source.unlink()
                    else:
                        self._move(source, target)
                        # A mismatch here is refused and nothing is deleted: the evidence stays.
                        if _digest(target) != raw["sha256"]:
                            raise AttemptStoreError("raw_answer_conflict")
            except OSError as exc:
                raise AttemptStoreError("store_unavailable") from exc
            metadata = target.lstat()
            archived.append({"attempt": index + 1, "bytes": metadata.st_size,
                             "sha256": raw["sha256"], "whole": raw["whole"],
                             "recorded_at": metadata.st_mtime, "record": _public(record)})
        self._write(directory, "attempts.json", {"task_id": task_id, "run_id": run_id,
                                                 "repository_id": repository_id,
                                                 "archived_at": _iso(self._now().timestamp()),
                                                 "attempts": [{"attempt": item["attempt"], **item["record"]}
                                                              for item in archived]})
        return archived

    @classmethod
    def _move(cls, source: Path, target: Path) -> None:
        """Put the answer into the store without ever replacing an earlier one.

        A hard link is exclusive: when the target exists the call refuses instead of overwriting
        the copy of a concurrent archive. When the spool is another filesystem than the store the
        answer is copied under a temporary name, fsynced and published by a link of that copy;
        the source stays until the copy is complete.
        """
        try:
            os.link(source, target)
        except FileExistsError as exc:
            raise AttemptStoreError("raw_answer_conflict") from exc
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
            cls._copy(source, target)
            return
        source.unlink()

    @classmethod
    def _copy(cls, source: Path, target: Path) -> None:
        temporary = target.with_name(target.name + ".copy")
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(descriptor, "wb") as handle, open(source, "rb") as origin:
                    # The source was checked by the caller: a regular file of the spool, not a symlink.
                    while chunk := origin.read(1 << 20):
                        handle.write(chunk)
                    handle.flush()
                    os.fsync(handle.fileno())
                    # The recording time is the clock of the retention: the copy keeps it.
                    info = os.fstat(origin.fileno())
                    os.utime(temporary, ns=(info.st_atime_ns, info.st_mtime_ns))
                os.link(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
        except FileExistsError as exc:
            raise AttemptStoreError("raw_answer_conflict") from exc
        source.unlink()

    def _write(self, directory: Path, name: str, document: dict) -> None:
        temporary = directory / (name + ".tmp")
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(document, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, directory / name)
        except OSError as exc:
            raise AttemptStoreError("store_unavailable") from exc

    def forget(self, task_id: str) -> bool:
        """Remove every raw answer and every metadata file of one task (its terminal success)."""
        directory = self._root(create=False) / _component(task_id)
        if directory.is_symlink() or not directory.is_dir():
            return False
        info = directory.lstat()
        # Only a private real directory of this account is removed as a whole.
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise AttemptStoreError("store_not_private")
        try:
            shutil.rmtree(directory)
        except OSError as exc:
            raise AttemptStoreError("store_unavailable") from exc
        return True

    def sweep(self, status_of=None) -> dict[str, int]:
        """Delete what the retention rule forbids to keep; safe to repeat at any time."""
        removed = {"tasks": 0, "expired": 0, "temporary": 0}
        root = self._root(create=False)
        if not root.is_dir():
            return removed
        now = self._now().timestamp()
        deadline = now - RETENTION_SECONDS
        for task_directory in _directories(root):
            task_id = task_directory.name
            if status_of is not None:
                try:
                    if status_of(task_id) == TERMINAL_SUCCESS:
                        shutil.rmtree(task_directory)
                        removed["tasks"] += 1
                        continue
                except (AttemptStoreError, OSError):
                    # The status is unknown: the task is not removed as a whole; the retention of
                    # the payloads below does not depend on the status.
                    pass
            for run_directory in _directories(task_directory):
                # The metadata of an answer stays; only its payload is bound by the retention.
                for path in _files(run_directory):
                    if path.name.endswith(".copy") and path.stat().st_mtime < now - TEMPORARY_SECONDS:
                        # The copy of an archive that was killed between its write and its publish.
                        path.unlink()
                        removed["temporary"] += 1
                    elif path.name.endswith(".raw") and path.stat().st_mtime < deadline:
                        path.unlink()
                        removed["expired"] += 1
        return removed


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _public(record: dict) -> dict:
    """The part of a usage record that carries no payload: time, status, model, usage, size, digest."""
    raw = record.get("raw") or {}
    return {"received_at": record.get("received_at"), "http_status": record.get("status"),
            "model": record.get("model"), "usage": record.get("usage"), "complete": record.get("complete"),
            "bytes": raw.get("bytes"), "sha256": raw.get("sha256"), "whole": raw.get("whole")}


def _directories(root: Path):
    for path in sorted(root.iterdir()):
        if path.is_dir() and not path.is_symlink():
            yield path


def _files(root: Path):
    for path in sorted(root.iterdir()):
        if not path.is_dir() and not path.is_symlink() and not path.name.endswith(".tmp"):
            yield path
