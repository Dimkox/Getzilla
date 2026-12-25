"""Optional root-owned selection of exact release-source CI/review policy.

No config is generated, no runtime calls this loader, no CI or reviewer
observations are made here. A parsed policy selects evidence, never authority.
"""

import sys
sys.dont_write_bytecode = True

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

from getzilla_factory.contracts import HEX40, canonical_digest


_POLICY_PATH = Path("/etc/getzilla-factory/release-ci-policy.json")
_MAX_BYTES = 65536
_REPOSITORY = "Dimkox/Getzilla"
_REPOSITORY_ID = 1404516308
_REVIEWER = {
    "profile": "github-codex-app-v1",
    "app_id": 1144995,
    "app_slug": "chatgpt-codex-connector",
    "bot_id": 199175422,
    "bot_login": "chatgpt-codex-connector[bot]",
}
_WORKFLOW = re.compile(r"\.github/workflows/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.ya?ml")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()/:,+-]{0,159}")


class ReleaseCIPolicyError(ValueError):
    pass


@dataclass(frozen=True)
class WorkflowPolicy:
    workflow_id: int
    workflow_path: str
    workflow_blob_sha: str
    producer_app_id: int
    required: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ReleaseCIPolicy:
    repository: str
    repository_id: int
    target_ref: str
    event: str
    required: tuple[WorkflowPolicy, ...]
    reviewer_profile: str
    reviewer_app_id: int
    reviewer_bot_id: int
    digest: str


def _positive_id(value):
    return type(value) is int and 0 < value < 2**63


def _unique_pairs(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ReleaseCIPolicyError("release_ci_policy_invalid")
    return value


def _reject_constant(_value):
    raise ReleaseCIPolicyError("release_ci_policy_invalid")


def _parse_policy(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BYTES:
        raise ReleaseCIPolicyError("release_ci_policy_invalid")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ReleaseCIPolicyError("release_ci_policy_invalid") from exc
    if (type(value) is not dict or set(value) != {
            "schema_version", "repository", "repository_id", "target_ref", "event", "workflows", "reviewer"}
            or type(value["schema_version"]) is not int or value["schema_version"] != 1
            or value["repository"] != _REPOSITORY or value["repository_id"] != _REPOSITORY_ID
            or type(value["repository_id"]) is not int
            or value["target_ref"] != "refs/heads/main" or value["event"] != "push"
            or type(value["reviewer"]) is not dict or value["reviewer"] != _REVIEWER
            or any(type(value["reviewer"][key]) is not type(expected) for key, expected in _REVIEWER.items())
            or type(value["workflows"]) is not list or not 1 <= len(value["workflows"]) <= 8):
        raise ReleaseCIPolicyError("release_ci_policy_invalid")
    result, ids, paths, contexts = [], set(), set(), set()
    for workflow in value["workflows"]:
        if (type(workflow) is not dict or set(workflow) != {
                "workflow_id", "workflow_path", "workflow_blob_sha", "producer_app_id", "required"}
                or not _positive_id(workflow["workflow_id"]) or not _positive_id(workflow["producer_app_id"])
                or type(workflow["workflow_path"]) is not str or not _WORKFLOW.fullmatch(workflow["workflow_path"])
                or type(workflow["workflow_blob_sha"]) is not str or not HEX40.fullmatch(workflow["workflow_blob_sha"])
                or type(workflow["required"]) is not list or not 1 <= len(workflow["required"]) <= 100
                or workflow["workflow_id"] in ids or workflow["workflow_path"] in paths):
            raise ReleaseCIPolicyError("release_ci_policy_invalid")
        jobs, required = set(), []
        for binding in workflow["required"]:
            if (type(binding) is not dict or set(binding) != {"job", "check"}
                    or any(type(name) is not str or name != name.strip() or not _NAME.fullmatch(name)
                           for name in binding.values())
                    or binding["job"] in jobs or binding["check"] in contexts):
                raise ReleaseCIPolicyError("release_ci_policy_invalid")
            jobs.add(binding["job"])
            contexts.add(binding["check"])
            required.append((binding["job"], binding["check"]))
        ids.add(workflow["workflow_id"])
        paths.add(workflow["workflow_path"])
        result.append(WorkflowPolicy(workflow["workflow_id"], workflow["workflow_path"],
                                     workflow["workflow_blob_sha"], workflow["producer_app_id"], tuple(required)))
    return ReleaseCIPolicy(_REPOSITORY, _REPOSITORY_ID, value["target_ref"], value["event"], tuple(result),
                           _REVIEWER["profile"], _REVIEWER["app_id"], _REVIEWER["bot_id"], canonical_digest(value))


def _trusted_directory(info):
    return stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_root_policy(path: Path) -> bytes:
    """Read a root-owned policy without following any path link or writable ancestor."""
    if path.anchor != "/" or ".." in path.parts or not path.name:
        raise ReleaseCIPolicyError("release_ci_policy_unavailable")
    descriptors = []
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptors.append(os.open("/", flags))
        if not _trusted_directory(os.fstat(descriptors[-1])):
            raise ReleaseCIPolicyError("release_ci_policy_unavailable")
        for component in path.parent.parts[1:]:
            descriptors.append(os.open(component, flags, dir_fd=descriptors[-1]))
            if not _trusted_directory(os.fstat(descriptors[-1])):
                raise ReleaseCIPolicyError("release_ci_policy_unavailable")
        parent = descriptors[-1]
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        descriptors.append(fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1
                or before.st_mode & 0o133 or not 0 < before.st_size <= _MAX_BYTES):
            raise ReleaseCIPolicyError("release_ci_policy_unavailable")
        data = bytearray()
        while len(data) <= _MAX_BYTES:
            chunk = os.read(fd, _MAX_BYTES + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (len(data) != before.st_size or len(data) > _MAX_BYTES
                or _identity(before) != _identity(after) or _identity(before) != _identity(current)):
            raise ReleaseCIPolicyError("release_ci_policy_unavailable")
        return bytes(data)
    except (OSError, AttributeError) as exc:
        raise ReleaseCIPolicyError("release_ci_policy_unavailable") from exc
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def load_release_ci_policy() -> ReleaseCIPolicy:
    """Explicit optional host read; there is no fallback or default selection."""
    return _parse_policy(_read_root_policy(_POLICY_PATH))
