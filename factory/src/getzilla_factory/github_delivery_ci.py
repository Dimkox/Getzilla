"""Read-only, exact GitHub CI and review-thread observation for T09.

A green observation is only input to an independent merge gate. It cannot
authorize a merge or substitute for the protected atomic backend.
"""
from dataclasses import dataclass
import re

from .contracts import HEX40
from .github_delivery import DeliveryError, DeliverySubject
from .github_delivery_transport import GhDraftTransport, _MARKER


_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _./():-]{0,127}")
_STATUSES = {"queued", "in_progress", "completed", "requested", "waiting", "pending"}
_CONCLUSIONS = {"success", "failure", "neutral", "cancelled", "skipped", "timed_out",
                "action_required", "stale", "startup_failure"}
_THREAD_QUERY = """query($owner: String!, $name: String!, $number: Int!, $cursor: String) {
 repository(owner: $owner, name: $name) {
  pullRequest(number: $number) {
   headRefOid baseRefOid
   reviewThreads(first: 100, after: $cursor) {
    nodes { isResolved }
    pageInfo { hasNextPage endCursor }
   }
  }
 }
}"""


@dataclass(frozen=True)
class CheckRequirement:
    app: str
    name: str

    def __post_init__(self):
        if any(not isinstance(value, str) or not _LABEL.fullmatch(value) for value in (self.app, self.name)):
            raise DeliveryError("ci_check_requirement_invalid")


@dataclass(frozen=True)
class CheckRun:
    check_id: int
    app: str
    name: str
    head_sha: str
    status: str
    conclusion: str | None

    def __post_init__(self):
        CheckRequirement(self.app, self.name)
        if (type(self.check_id) is not int or self.check_id <= 0
                or not isinstance(self.head_sha, str) or not HEX40.fullmatch(self.head_sha)
                or not isinstance(self.status, str) or self.status not in _STATUSES
                or (self.status == "completed" and (not isinstance(self.conclusion, str) or self.conclusion not in _CONCLUSIONS))
                or (self.status != "completed" and self.conclusion is not None)):
            raise DeliveryError("ci_check_run_invalid")


@dataclass(frozen=True)
class CIObservation:
    repository_id: str
    proposal_number: int
    base_ref: str
    base_sha: str
    head_ref: str
    head_sha: str
    operation_key: str
    state: str
    draft: bool
    review_threads_resolved: bool
    checks: tuple[CheckRun, ...]


def select_checks(head_sha, required, runs):
    if (type(required) is not tuple or not required or not all(isinstance(item, CheckRequirement) for item in required)
            or len(set(required)) != len(required) or type(runs) is not tuple
            or not isinstance(head_sha, str) or not HEX40.fullmatch(head_sha)):
        raise DeliveryError("ci_check_inventory_invalid")
    latest = {}
    seen = {}
    wanted = {(item.app, item.name) for item in required}
    for run in runs:
        if not isinstance(run, CheckRun):
            raise DeliveryError("ci_check_inventory_invalid")
        if run.check_id in seen and seen[run.check_id] != run:
            raise DeliveryError("ci_check_inventory_ambiguous")
        seen[run.check_id] = run
        key = (run.app, run.name)
        if run.head_sha == head_sha and key in wanted and (key not in latest or run.check_id > latest[key].check_id):
            latest[key] = run
    return tuple(latest.get((item.app, item.name)) for item in required)


def evaluate_ci(subject, observed, required):
    if (not isinstance(subject, DeliverySubject) or not isinstance(observed, CIObservation)
            or type(observed.proposal_number) is not int or observed.proposal_number <= 0
            or (observed.repository_id, observed.base_ref, observed.head_ref, observed.head_sha, observed.operation_key)
            != (subject.repository_id, subject.base_ref, subject.head_ref, subject.head_sha, subject.operation_key)
            or observed.state != "open" or type(observed.draft) is not bool
            or type(observed.review_threads_resolved) is not bool):
        return "conflict"
    if observed.base_sha != subject.base_sha:
        return "revalidate"
    checks = select_checks(subject.head_sha, required, observed.checks)
    if any(run is not None and run.status == "completed" and run.conclusion == "failure" for run in checks):
        return "repair_required"
    if any(run is not None and run.status == "completed" and run.conclusion != "success" for run in checks):
        return "ci_refused"
    if any(run is None or run.status != "completed" for run in checks):
        return "awaiting_ci"
    if not observed.review_threads_resolved:
        return "awaiting_review"
    if observed.draft:
        return "awaiting_ready"
    return "gate_required"


class GhCIObserver(GhDraftTransport):
    """Bounded GitHub observation; only fixed read queries, never merge."""
    def observe_checks(self, subject, required):
        value = self._subject(subject)
        select_checks(value.head_sha, required, ())
        wanted = {(item.app, item.name) for item in required}
        runs, total, count, ids = [], None, 0, set()
        for page in range(1, 20):
            data = self._run("GET", f"repos/{value.repository_id}/commits/{value.head_sha}/check-runs",
                fields=("filter=all", "per_page=100", f"page={page}"))
            if not isinstance(data, dict) or type(data.get("total_count")) is not int or not isinstance(data.get("check_runs"), list):
                raise DeliveryError("ci_check_inventory_invalid")
            if total is None:
                total = data["total_count"]
            if total != data["total_count"] or total < 0 or total > 1900:
                raise DeliveryError("ci_check_inventory_ambiguous")
            items = data["check_runs"]
            if len(items) > 100:
                raise DeliveryError("ci_check_inventory_invalid")
            count += len(items)
            for item in items:
                try:
                    check_id = item["id"]
                    if type(check_id) is not int or check_id <= 0 or check_id in ids:
                        raise DeliveryError("ci_check_inventory_ambiguous")
                    ids.add(check_id)
                    app = item["app"]["slug"]
                    name = item["name"]
                    if (app, name) in wanted:
                        runs.append(CheckRun(item["id"], app, name, item["head_sha"], item["status"], item["conclusion"]))
                except (KeyError, TypeError, ValueError) as exc:
                    raise DeliveryError("ci_check_inventory_invalid") from exc
            if len(items) < 100:
                if count != total:
                    raise DeliveryError("ci_check_inventory_incomplete")
                return tuple(run for run in select_checks(value.head_sha, required, tuple(runs)) if run is not None)
        raise DeliveryError("ci_check_inventory_incomplete")

    def _threads(self, value, number):
        owner, name = value.repository_id.split("/")
        cursor, seen = None, set()
        for _ in range(19):
            response = self._run("POST", "graphql", payload={"query": _THREAD_QUERY,
                "variables": {"owner": owner, "name": name, "number": number, "cursor": cursor}})
            try:
                if response.get("errors"):
                    return False
                pr = response["data"]["repository"]["pullRequest"]
                if pr["headRefOid"] != value.head_sha or pr["baseRefOid"] != value.base_sha:
                    return False
                threads = pr["reviewThreads"]
                if not isinstance(threads["nodes"], list) or any(t["isResolved"] is not True for t in threads["nodes"]):
                    return False
                page = threads["pageInfo"]
                if page["hasNextPage"] is False:
                    return True
                cursor = page["endCursor"]
                if page["hasNextPage"] is not True or not isinstance(cursor, str) or not cursor or cursor in seen:
                    return False
                seen.add(cursor)
            except (KeyError, TypeError, ValueError, AttributeError):
                return False
        return False

    def observe_ci(self, subject, proposal_number, required):
        value = self._subject(subject)
        if type(proposal_number) is not int or proposal_number <= 0:
            raise DeliveryError("ci_proposal_invalid")
        pr = self._run("GET", f"repos/{value.repository_id}/pulls/{proposal_number}")
        try:
            base, head = pr["base"], pr["head"]
            marks = _MARKER.findall(pr["body"]) if isinstance(pr.get("body"), str) else []
            if (pr["number"] != proposal_number or base["repo"]["full_name"] != value.repository_id
                    or head["repo"]["full_name"] != value.repository_id):
                raise DeliveryError("ci_proposal_invalid")
            marker = marks[0] if len(marks) == 1 else ""
            binding = (base["ref"], base["sha"], head["ref"], head["sha"], marker)
            expected = (value.base_ref, value.base_sha, value.head_ref, value.head_sha, value.operation_key)
            exact = binding == expected and pr["state"] == "open"
            checks = self.observe_checks(value, required) if exact else ()
            threads = self._threads(value, proposal_number) if exact else False
            return CIObservation(value.repository_id, proposal_number, *binding, pr["state"], pr["draft"], threads, checks)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise DeliveryError("ci_proposal_invalid") from exc
