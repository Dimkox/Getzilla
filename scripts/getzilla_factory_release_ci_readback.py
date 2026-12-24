"""Inactive exact source CI observation. No release authorization or review verdict."""

from dataclasses import dataclass
import re

from getzilla.github_metadata import AnonymousGitHubMetadata, MetadataUnavailable
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent
from scripts.getzilla_factory_release_ci_policy import ReleaseCIPolicyError, load_release_ci_policy
from scripts.getzilla_factory_release_readback import ReleaseMergeSource, observe_current_main_merge


_REPOSITORY = "Dimkox/Getzilla"
_REPOSITORY_ID = 1404516308
_CHECK_URL = re.compile(r"https://api.github.com/repos/Dimkox/Getzilla/check-runs/([1-9][0-9]{0,18})")


@dataclass(frozen=True)
class JobObservation:
    job_id: int
    check_id: int
    job: str
    context: str


@dataclass(frozen=True)
class WorkflowObservation:
    workflow_id: int
    workflow_blob_sha: str
    run_id: int
    run_attempt: int
    suite_id: int
    app_id: int
    jobs: tuple[JobObservation, ...]


@dataclass(frozen=True)
class ReleaseCIFacts:
    source: ReleaseMergeSource
    policy_digest: str
    workflows: tuple[WorkflowObservation, ...]


def _conflict():
    return ReleaseDispatchError("release_source_ci_conflict")


def _identifier(value):
    return type(value) is int and 0 < value < 2**63


def _repository(value):
    return (type(value) is dict and type(value.get("id")) is int and value["id"] == _REPOSITORY_ID
            and value.get("full_name") == _REPOSITORY)


def _app(value, expected):
    return type(value) is dict and type(value.get("id")) is int and value["id"] == expected


def _success(value):
    if value.get("status") != "completed" or value.get("conclusion") != "success":
        raise ReleaseDispatchError("release_source_ci_not_success")


def _run(value, pin, sha):
    if (type(value) is not dict or any(not _identifier(value.get(name))
                                      for name in ("id", "run_attempt", "check_suite_id", "workflow_id"))
            or value["workflow_id"] != pin.workflow_id or value.get("path") != pin.workflow_path
            or value.get("head_sha") != sha or value.get("head_branch") != "main" or value.get("event") != "push"
            or not _repository(value.get("repository")) or not _repository(value.get("head_repository"))):
        raise _conflict()
    _success(value)
    return value["id"], value["run_attempt"], value["check_suite_id"]


def _selected_run(metadata, pin, sha):
    record = metadata.source_workflow_runs(pin.workflow_id, sha)
    if type(record.get("total_count")) is not int or record["total_count"] != 1:
        raise _conflict()
    rows = record.get("workflow_runs")
    if type(rows) is not list or len(rows) != 1:
        raise _conflict()
    return _run(rows[0], pin, sha)


def _suite(metadata, suite_id, sha, pin):
    value = metadata.source_suite(suite_id)
    if (type(value.get("id")) is not int or value["id"] != suite_id or value.get("head_sha") != sha
            or not _app(value.get("app"), pin.producer_app_id)):
        raise _conflict()
    _success(value)


def _jobs(metadata, run_id, attempt, suite_id, sha, pin):
    response = metadata.source_jobs(run_id, attempt)
    rows, total = response.get("jobs"), response.get("total_count")
    if (type(rows) is not list or type(total) is not int or not 1 <= total <= 100 or len(rows) != total
            or any(type(row) is not dict for row in rows)):
        raise _conflict()
    observed = []
    for job, context in pin.required:
        matches = [row for row in rows if row.get("name") == job]
        if len(matches) != 1:
            raise _conflict()
        row = matches[0]
        if (not _identifier(row.get("id")) or type(row.get("run_id")) is not int or row["run_id"] != run_id
                or row.get("head_sha") != sha):
            raise _conflict()
        _success(row)
        url = row.get("check_run_url")
        match = _CHECK_URL.fullmatch(url) if type(url) is str else None
        if not match or not _identifier(int(match[1])):
            raise _conflict()
        check_id = int(match[1])
        check = metadata.source_check(check_id)
        suite = check.get("check_suite")
        if (type(check.get("id")) is not int or check["id"] != check_id or check.get("head_sha") != sha
                or check.get("name") != context or not _app(check.get("app"), pin.producer_app_id)
                or type(suite) is not dict or type(suite.get("id")) is not int or suite["id"] != suite_id):
            raise _conflict()
        _success(check)
        observed.append(JobObservation(row["id"], check_id, job, context))
    if (len({item.job_id for item in observed}) != len(observed)
            or len({item.check_id for item in observed}) != len(observed)):
        raise _conflict()
    return tuple(observed)


def _workflow(pin, sha):
    # Existing metadata worker owns 14 GETs / 20 seconds total. With two
    # required checks the full observation and repeat reads need 14 GETs.
    if not 1 <= len(pin.required) <= 2:
        raise ReleaseDispatchError("release_source_ci_scope_unavailable")
    metadata = AnonymousGitHubMetadata(_REPOSITORY)
    blob = metadata.source_workflow_blob(pin.workflow_path, sha)
    if blob.get("sha") != pin.workflow_blob_sha or blob.get("path") != pin.workflow_path or blob.get("type") != "file":
        raise _conflict()
    run_id, attempt, suite_id = identity = _selected_run(metadata, pin, sha)
    if (_run(metadata.source_run(run_id), pin, sha) != identity
            or _run(metadata.source_attempt(run_id, attempt), pin, sha) != identity):
        raise _conflict()
    _suite(metadata, suite_id, sha, pin)
    jobs = _jobs(metadata, run_id, attempt, suite_id, sha, pin)
    if (_run(metadata.source_run(run_id), pin, sha) != identity
            or _jobs(metadata, run_id, attempt, suite_id, sha, pin) != jobs
            or _selected_run(metadata, pin, sha) != identity):
        raise _conflict()
    _suite(metadata, suite_id, sha, pin)
    return WorkflowObservation(pin.workflow_id, pin.workflow_blob_sha, run_id, attempt, suite_id,
                               pin.producer_app_id, jobs)


def observe_source_ci(intent: ReleaseIntent, pr_number: int) -> ReleaseCIFacts | None:
    """Observe exact selected CI facts only: no reviewer verdict or release authority."""
    try:
        policy = load_release_ci_policy()
    except ReleaseCIPolicyError:
        return None
    if not 1 <= len(policy.required) <= 2:
        raise ReleaseDispatchError("release_source_ci_scope_unavailable")
    source = observe_current_main_merge(intent, pr_number)
    if source is None:
        return None
    try:
        workflows = tuple(_workflow(pin, source.source_commit) for pin in policy.required)
        current = load_release_ci_policy()
    except (MetadataUnavailable, ReleaseCIPolicyError):
        return None
    if current != policy:
        raise _conflict()
    after = observe_current_main_merge(intent, pr_number)
    if after is None:
        return None
    if after != source:
        raise _conflict()
    return ReleaseCIFacts(source, policy.digest, workflows)
