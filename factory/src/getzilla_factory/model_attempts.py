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
        directory = self._root(create=True) / _component(task_id) / _component(run_id)
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise AttemptStoreError("store_unavailable") from exc
        archived = []
        for index, record in enumerate(record for record in records if "raw" in record):
            name = record["raw"]["name"]
            if name is None:
                archived.append({"attempt": index + 1, **record["raw"], "record": _public(record)})
                continue
            if not isinstance(name, str) or not _RAW_NAME.fullmatch(name):
                raise AttemptStoreError("raw_name_invalid")
            source = Path(spool) / name
            target = directory / f"attempt-{index + 1}.raw"
            try:
                if source.is_symlink() or not (source.is_file() or target.exists()):
                    raise AttemptStoreError("raw_answer_missing")
                if target.exists():
                    # The same run archived twice (a repeated dispatch): the first copy stays.
                    if hashlib.sha256(target.read_bytes()).hexdigest() != record["raw"]["sha256"]:
                        raise AttemptStoreError("raw_answer_conflict")
                    source.unlink(missing_ok=True)
                else:
                    os.rename(source, target)
                    if hashlib.sha256(target.read_bytes()).hexdigest() != record["raw"]["sha256"]:
                        target.unlink()
                        raise AttemptStoreError("raw_answer_conflict")
            except OSError as exc:
                raise AttemptStoreError("store_unavailable") from exc
            metadata = target.lstat()
            archived.append({"attempt": index + 1, "bytes": metadata.st_size,
                             "sha256": record["raw"]["sha256"], "whole": record["raw"]["whole"],
                             "recorded_at": metadata.st_mtime, "record": _public(record)})
        self._write(directory, "attempts.json", {"task_id": task_id, "run_id": run_id,
                                                 "repository_id": repository_id,
                                                 "archived_at": _iso(self._now().timestamp()),
                                                 "attempts": [{"attempt": item["attempt"], **item["record"]}
                                                              for item in archived]})
        return archived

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
        try:
            shutil.rmtree(directory)
        except OSError as exc:
            raise AttemptStoreError("store_unavailable") from exc
        return True

    def sweep(self, status_of=None) -> dict[str, int]:
        """Delete what the retention rule forbids to keep; safe to repeat at any time."""
        removed = {"tasks": 0, "expired": 0}
        root = self._root(create=False)
        if not root.is_dir():
            return removed
        deadline = self._now().timestamp() - RETENTION_SECONDS
        for task_directory in _directories(root):
            task_id = task_directory.name
            if status_of is not None:
                try:
                    if status_of(task_id) == TERMINAL_SUCCESS:
                        shutil.rmtree(task_directory)
                        removed["tasks"] += 1
                        continue
                except (AttemptStoreError, OSError):
                    pass
            for run_directory in _directories(task_directory):
                # The metadata of an answer stays; only its payload is bound by the retention.
                for path in _files(run_directory):
                    if path.name.endswith(".raw") and path.stat().st_mtime < deadline:
                        path.unlink()
                        removed["expired"] += 1
        return removed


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
