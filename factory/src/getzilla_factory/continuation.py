"""Continuation state contract of the Factory cycle (GZDEV-425, GZDEV-426).

One document says whether a release transition holds the intake and the publication. Only the
continuation coordinator writes it. The intake, the publish selector and the publisher read it
and refuse while the document holds their kind: the intake from every stage other than idle, the
publication from intake_off on (a finished result still leaves the stand while its base is
qualified or the stand waits for its work). An absent document is idle; an invalid or unreadable
document holds everything. The journal is appendix-only: one line per transition.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path

STAGES = ("idle", "qualify", "quiesce", "intake_off", "release", "rebind", "restart", "resume", "blocked")
ACTIVE_STAGES = frozenset(STAGES) - {"idle"}
# Stages in which the publication is open: nothing of the stand is stopped or moved yet.
PUBLICATION_OPEN_STAGES = frozenset({"idle", "qualify", "quiesce"})
SCHEMA_VERSION = 1
MAX_ATTEMPTS = 3
MAX_BYTES = 4096
MAX_REASON = 120
STATE_PATH = Path("/var/lib/getzilla-factory-continuation/continuation.json")
JOURNAL_PATH = Path("/var/lib/getzilla-factory-continuation/journal.jsonl")
_KEYS = frozenset({"schema_version", "stage", "target", "previous", "previous_issue", "issue", "attempt", "since", "reason"})
_HEX40 = re.compile(r"[a-f0-9]{40}")
_REASON = re.compile(r"[a-z0-9_]+")


class ContractError(ValueError):
    """The document or the journal line is not of this contract."""


def _pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ContractError("duplicate key")
    return result


def _positive(value):
    return type(value) is int and 1 <= value <= 2**63 - 1


def decode(raw, *, now):
    """Validate one document and return a copy; now is the current UNIX time in seconds."""
    try:
        if type(raw) is not bytes or not raw or len(raw) > MAX_BYTES:
            raise ValueError
        document = json.loads(raw, object_pairs_hook=_pairs)
        if type(document) is not dict or set(document) != _KEYS:
            raise ValueError
        if type(document["schema_version"]) is not int or document["schema_version"] != SCHEMA_VERSION:
            raise ValueError
        stage = document["stage"]
        if stage not in STAGES:
            raise ValueError
        for key in ("target", "previous"):
            value = document[key]
            if value is not None and (type(value) is not str or not _HEX40.fullmatch(value)):
                raise ValueError
        for key in ("previous_issue", "issue"):
            value = document[key]
            if value is not None and not _positive(value):
                raise ValueError
        attempt, since, reason = document["attempt"], document["since"], document["reason"]
        if type(since) is not int or not 0 <= since <= now:
            raise ValueError
        if reason is not None and (type(reason) is not str or not 1 <= len(reason) <= MAX_REASON
                                   or not _REASON.fullmatch(reason)):
            raise ValueError
        if stage == "idle":
            if (document["target"] is not None or document["previous"] is not None
                    or document["previous_issue"] is not None or document["issue"] is not None
                    or type(attempt) is not int or attempt != 0 or reason is not None):
                raise ValueError
        else:
            if (document["target"] is None or document["previous"] is None
                    or type(attempt) is not int or not 1 <= attempt <= MAX_ATTEMPTS):
                raise ValueError
            if stage == "blocked" and reason is None:
                raise ValueError
        return dict(document)
    except ContractError:
        raise
    except (ValueError, TypeError, RecursionError) as error:
        raise ContractError("continuation document invalid") from error


def read_state(path, *, now):
    """The document at the path; a missing or damaged document is an error for a writer or an auditor."""
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise ContractError("continuation document missing") from error
    return decode(raw, now=now)


def hold(path=STATE_PATH, *, now=None, kind="intake"):
    """None when nothing holds the cycle, else a fixed code of the hold. Never raises.

    kind "intake" (the default) holds in every stage other than idle. kind "publication" holds
    only outside PUBLICATION_OPEN_STAGES. Any other kind holds like the intake.
    """
    path = Path(path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        return "continuation_unreadable"
    try:
        document = decode(raw, now=int(time.time()) if now is None else now)
    except ContractError:
        return "continuation_invalid"
    stage = document["stage"]
    if stage == "idle" or (kind == "publication" and stage in PUBLICATION_OPEN_STAGES):
        return None
    return "continuation_" + stage


def write_state(path, document, *, now):
    """Replace the document atomically with a validated copy; mode 0644 for every reader."""
    raw = json.dumps(decode(json.dumps(document, sort_keys=True).encode(), now=now),
                     sort_keys=True, separators=(",", ":")).encode()
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".continuation-")
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return raw


def _line(record):
    if type(record) is not dict:
        raise ContractError("journal record invalid")
    try:
        raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    except (TypeError, ValueError) as error:
        raise ContractError("journal record invalid") from error
    if not raw or len(raw) > MAX_BYTES or b"\n" in raw:
        raise ContractError("journal record invalid")
    return raw + b"\n"


def append_journal(path, record):
    """Append one validated record as one line; an interrupted write leaves a refused line."""
    line = _line(record)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(descriptor, 0o644)
        # A write may be shorter than the line: the rest follows at once, or the error stops here.
        while line:
            line = line[os.write(descriptor, line):]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_journal(path):
    """Every record in order; a damaged journal is refused, never skipped."""
    lines = Path(path).read_bytes().split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    records = []
    for line in lines:
        try:
            if not line or len(line) > MAX_BYTES:
                raise ValueError
            record = json.loads(line, object_pairs_hook=_pairs)
            if type(record) is not dict:
                raise ValueError
        except (ValueError, TypeError, RecursionError) as error:
            raise ContractError("journal line invalid") from error
        records.append(record)
    return records
