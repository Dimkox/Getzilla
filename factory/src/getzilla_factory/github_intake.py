"""Poll GitHub issues and hand their plans to trusted Factory intake."""

import json
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from itertools import zip_longest
from pathlib import Path
from threading import Event
from typing import Any

from .contracts import ACCEPTANCE_ID, TaskIntakeV1, canonical_digest
from .github_transport import GitHubPollError, GitHubRateLimited, GitHubReaderTimeout, IssueReader
from .models import Actor
from .planner import PlanNode, PlannerError, build_dag
from .service import FactoryService, _GITHUB_ADMISSION_CONTEXT


_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_PAGE_SIZE = 100
_MAX_PAGES = 10
_OWNER = "dimkox"
_OWNER_ID = 4_751_099
_GITHUB_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


class IssueRejected(RuntimeError):
    """The trusted preparer or intake declined this issue alone."""


def _is_owner(account: object) -> bool:
    if not isinstance(account, dict):
        return False
    login = account.get("login")
    return account.get("id") == _OWNER_ID and isinstance(login, str) and login.lower() == _OWNER


def _github_time(value: object) -> str:
    if isinstance(value, str) and _GITHUB_TIME.fullmatch(value):
        try:
            datetime.fromisoformat(value)
        except ValueError:
            pass
        else:
            return value
    raise IssueRejected("invalid GitHub timestamp")


@dataclass(frozen=True)
class _LabelEvent:
    id: int
    created_at: str
    action: str
    by_owner: bool


@dataclass(frozen=True)
class GitHubIssueProjection:
    repository: str
    number: int
    source_digest: str
    plan: PlanNode
    body: str = ""
    owner_label: tuple[int, str] | None = None


# Map only exact, fixed internal rejection messages to public reason codes.
# Unknown messages (including user-controlled exception text) never leave this process.
_REJECTION_CODES = {
    "invalid GitHub timestamp": "invalid_timestamp",
    "invalid event record": "invalid_event_record",
    "invalid label event": "invalid_label_event",
    "invalid label identity": "invalid_label_identity",
    "inconsistent label event": "inconsistent_label_event",
    "factory label has no history": "label_history_missing",
    "ambiguous factory label order": "label_order_ambiguous",
    "factory label not applied by owner": "label_not_owner",
    "issue changed after admission": "issue_changed_after_admission",
    "admission context mode changed": "admission_context_mode_changed",
    "invalid historical packet": "historical_packet_invalid",
    "packet context changed": "packet_context_changed",
    "factory label is older than admitted revision": "label_older_than_admission",
    "issue updated after owner label": "issue_updated_after_label",
    "admission context contains M0 authority": "admission_context_authority_invalid",
    "issue admission changed concurrently": "admission_changed_concurrently",
    "packet context changed concurrently": "packet_context_changed_concurrently",
    "issue changed during scan": "issue_changed_during_scan",
    "factory label changed during scan": "label_changed_during_scan",
    "unsupported packet scope": "unsupported_packet_scope",
    "issue projection is outside the owner repository feed": "projection_outside_feed",
    "trusted GitHub base is unavailable": "trusted_base_unavailable",
    "trusted intake handoffs do not match the candidate": "handoff_candidate_mismatch",
    "stale packet": "stale_packet",
    "packet worker changed": "packet_worker_changed",
    "trusted checkout does not answer a required Git question": "checkout_git_query_failed",
    "trusted checkout is unreadable": "checkout_unreadable",
    "trusted checkout is larger than the checked bound": "checkout_too_large",
    "trusted checkout is not owned by the expected account": "checkout_owner_mismatch",
    "trusted checkout must not contain links": "checkout_contains_links",
    "trusted checkout must not be writable by the intake worker": "checkout_writable_by_worker",
    "trusted checkout is missing or is a link": "checkout_missing_or_link",
    "trusted checkout must be a clone, not a worktree or a link": "checkout_not_clone",
    "trusted checkout must have no grafts and must not be shallow": "checkout_grafts_or_shallow",
    "trusted checkout must not use object alternates": "checkout_object_alternates",
    "trusted checkout origin is not Dimkox/Getzilla": "checkout_origin_mismatch",
    "trusted checkout is not at the verified base": "checkout_base_mismatch",
    "trusted checkout is not clean": "checkout_dirty",
    "trusted checkout replaces the verified base": "checkout_replaces_base",
    "verified base is read only for Dimkox/Getzilla": "base_outside_feed",
    "issue projection or exact base is outside the trusted intake": "projection_or_base_outside_intake",
    "exact base is not the head of main read from GitHub": "base_not_main_head",
    "trusted Getzilla components are unavailable": "trusted_components_unavailable",
    "architecture evidence does not qualify the exact base": "architecture_evidence_invalid",
    "governance handoff does not match the exact base": "governance_handoff_mismatch",
    "trusted intake handoffs are unavailable": "trusted_handoffs_unavailable",
}
_TRANSPORT_CODES = frozenset({
    "github_poll_invalid_page", "github_poll_page_limit", "github_poll_unsupported_encoding",
    "github_poll_page_too_large", "github_poll_transport_failed",
})


@dataclass(frozen=True)
class GitHubIssueRejection:
    issue_number: int
    stage: str
    reason_code: str


def _rejection_reason(exc):
    if type(exc) is GitHubReaderTimeout:
        return GitHubReaderTimeout.code
    if len(exc.args) != 1 or type(exc.args[0]) is not str:
        return "other"
    message = exc.args[0]
    if type(exc) is IssueRejected:
        return _REJECTION_CODES.get(message, "other")
    if type(exc) is GitHubPollError:
        if message in _TRANSPORT_CODES or re.fullmatch(r"github_poll_status_[1-5][0-9]{2}", message):
            return message
    return "other"


@dataclass(frozen=True)
class GitHubPollResult:
    submitted: int
    skipped: int
    deferred_until: int | None = None


def _project(repository: str, issue: object) -> GitHubIssueProjection | None:
    if (not isinstance(issue, dict) or "pull_request" in issue
            or issue.get("state") != "open" or not _is_owner(issue.get("user"))):
        return None
    number, title, body, labels = (issue.get(key) for key in ("number", "title", "body", "labels"))
    if (
        type(number) is not int or not 1 <= number <= 2**63 - 1
        or not isinstance(title, str) or not title
        or not isinstance(body, str)
        or not isinstance(labels, list)
        or any(not isinstance(label, dict) or not isinstance(label.get("name"), str) for label in labels)
    ):
        return None
    return project_content(repository, number, title, body, labels)


def project_content(repository, number, title, body, labels):
    try:
        [plan] = build_dag({"number": number, "title": title, "body": body, "labels": labels})
    except PlannerError:
        return None
    if not all(ACCEPTANCE_ID.fullmatch(item) for item in plan.acceptance):
        return None
    if any(
        "\\" in path or ":" in path or any(part in {"", ".", ".."} for part in path.split("/"))
        for path in plan.files
    ):
        return None
    digest = canonical_digest({"repository": repository, "number": number, "title": title, "body": body})
    return GitHubIssueProjection(repository, number, digest, plan, body)


def _check_state_parent(path: Path) -> None:
    if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("admission state must have a canonical private parent")
    parent = path.parent.stat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o077):
        raise ValueError("admission state parent must be private and operator-owned")


_SCHEMA = """
    CREATE TABLE issue_admission (
        repository TEXT NOT NULL, number INTEGER NOT NULL,
        event_id INTEGER NOT NULL, labeled_at TEXT NOT NULL, digest TEXT NOT NULL,
        context TEXT,
        PRIMARY KEY (repository, number)
    )
"""


def initialize_admission_state(path: Path) -> None:
    """Provision one new ledger explicitly. Runtime never recreates missing state."""
    _check_state_parent(path)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    with closing(_connect_admission_state(path)) as db, db:
        db.execute(_SCHEMA)


def _connect_admission_state(path: Path, *, readonly=False) -> sqlite3.Connection:
    _check_state_parent(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise ValueError("admission state must be a private operator-owned file")
    return sqlite3.connect(path.as_uri() + ("?mode=ro" if readonly else "?mode=rw"), uri=True)


def _open_admission_state(path: Path, *, readonly=False) -> sqlite3.Connection:
    db = _connect_admission_state(path, readonly=readonly)
    try:
        rows = db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL").fetchall()
        if len(rows) != 1 or rows[0][0].split() != _SCHEMA.split():
            raise ValueError("invalid admission schema")
        return db
    except BaseException:
        db.close()
        raise


def owner_label(records) -> _LabelEvent:
    events = {}
    for record in records:
        if not isinstance(record, dict):
            raise IssueRejected("invalid event record")
        action = record.get("event")
        if action not in ("labeled", "unlabeled"):
            continue
        label = record.get("label")
        if not isinstance(label, dict) or not isinstance(label.get("name"), str):
            raise IssueRejected("invalid label event")
        if label["name"].lower() != "factory":
            continue
        event_id = record.get("id")
        if type(event_id) is not int or not 1 <= event_id <= 2**63 - 1:
            raise IssueRejected("invalid label identity")
        event = _LabelEvent(event_id, _github_time(record.get("created_at")), action,
                            _is_owner(record.get("actor")))
        if event_id in events and events[event_id] != event:
            raise IssueRejected("inconsistent label event")
        events[event_id] = event
    if not events:
        raise IssueRejected("factory label has no history")
    latest = max(events.values(), key=lambda event: event.created_at)
    if sum(event.created_at == latest.created_at for event in events.values()) != 1:
        raise IssueRejected("ambiguous factory label order")
    if latest.action != "labeled" or not latest.by_owner:
        raise IssueRejected("factory label not applied by owner")
    return latest


def packet_envelope(projection, context):
    return dict(packet_version=2, title=projection.plan.title, body=projection.body, context=context)


class GitHubIssuePoller:
    """Read one bounded snapshot of open Factory issues per poll.

    The caller supplies an in-process admission preparer. It must build trusted
    Factory handoffs for the exact projection. Issue content supplies only the
    source and plan. FactoryService still checks the actor and intake authority.
    All instances for this feed must share one durable, private admission state.
    """

    def __init__(
        self, repository: str, token: str | None = None, *,
        admission_state: Path, transport, packet_only=False, base_ref="main", issue_number=None,
    ):
        if not _REPOSITORY.fullmatch(repository) or repository.rsplit("/", 1)[1] in {".", ".."}:
            raise ValueError("invalid GitHub repository")
        from .github_intake_context import checked_base_ref, LINUX_ONLY_BRANCH
        from .packet_scope import checked_issue, ledger_for
        self.base_ref = checked_base_ref(base_ref)
        self.issue_number = checked_issue(base_ref, issue_number)
        if ((base_ref != "main" and (not packet_only or repository.lower() != "dimkox/getzilla"
                                     or admission_state != ledger_for(base_ref)))
                or (base_ref == "main" and admission_state == ledger_for(LINUX_ONLY_BRANCH))):
            raise ValueError("unexpected branch admission ledger")
        self._repository = repository.lower()
        self.packet_only = packet_only
        self.packet_base = None
        self.before_delivery = None
        headers = {"Accept": "application/vnd.github+json", "Accept-Encoding": "identity"}
        if token is not None:
            if not _TOKEN.fullmatch(token):
                raise ValueError("invalid GitHub token")
            headers["Authorization"] = f"Bearer {token}"
        with closing(_open_admission_state(admission_state)) as db:
            db.execute("SELECT event_id, labeled_at, digest, context FROM issue_admission LIMIT 0")
        self._state = admission_state
        self._client = IssueReader(headers, transport)
        self.progress = GitHubPollResult(0, 0)

    @property
    def repository(self) -> str:
        return self._repository

    @property
    def anonymous_public(self) -> bool:
        return type(self._client) is IssueReader and self._client.anonymous_public

    def __enter__(self) -> "GitHubIssuePoller":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._client.close()

    def _get_json(self, suffix: str, params: dict | None = None) -> object:
        url = f"https://api.github.com/repos/{self._repository}/issues{suffix}"
        return self._client.get_json(url, params)

    def _pages(self, suffix: str = "", **filters):
        for number in range(1, _MAX_PAGES + 1):
            items = self._get_json(suffix, {**filters, "per_page": _PAGE_SIZE, "page": number})
            if not isinstance(items, list) or len(items) > _PAGE_SIZE:
                raise GitHubPollError("github_poll_invalid_page")
            yield from items
            if len(items) < _PAGE_SIZE:
                return
        raise GitHubPollError("github_poll_page_limit")

    def _label(self, projection: GitHubIssueProjection) -> _LabelEvent:
        return owner_label(self._pages(f"/{projection.number}/events"))

    def _historical_snapshot(self, projection, owner_label, updated_at):
        """Only skip an already verified old-base snapshot; never admit a task.

        The current detail and owner event must match the pin. A label recheck
        is still mandatory on every path that could deliver or update a pin.
        """
        if (not self.packet_only or not isinstance(self.packet_base, str)
                or not re.fullmatch(r"[0-9a-f]{40}", self.packet_base)
                or updated_at > owner_label.created_at):
            return False
        from .packet_scope import historical_pin
        try:
            with closing(_open_admission_state(self._state, readonly=True)) as db:
                prior = db.execute(
                    "SELECT event_id, labeled_at, digest, context FROM issue_admission WHERE repository=? AND number=?",
                    (projection.repository, projection.number),
                ).fetchone()
            if not prior or prior[:3] != (owner_label.id, owner_label.created_at, projection.source_digest):
                return False
            saved = json.loads(prior[3])
            if (not isinstance(saved, dict) or type(saved.get("packet_version")) is not int
                    or saved["packet_version"] != 2):
                return False
            return historical_pin(saved, projection, self.packet_base, base_ref=self.base_ref)
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RecursionError):
            # Missing/legacy/corrupt pins retain the original checked path.
            return False

    def _pin(self, projection, owner_label, updated_at, build_intake, prepare_context=None):
        if self.issue_number is not None and projection.number != self.issue_number:
            raise IssueRejected("issue outside selected scope")
        key = (projection.repository, projection.number)
        with closing(_open_admission_state(self._state)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT event_id, labeled_at, digest, context FROM issue_admission WHERE repository=? AND number=?", key
            ).fetchone()
            if prior is not None:
                event_id, labeled_at, digest, context = prior
                if owner_label.id == event_id and owner_label.created_at == labeled_at:
                    if projection.source_digest != digest:
                        raise IssueRejected("issue changed after admission")
                    if (prepare_context is None) != (context is None):
                        raise IssueRejected("admission context mode changed")
                    saved = json.loads(context) if context is not None else None
                    if self.packet_only:
                        from .packet_scope import historical_pin
                        try:
                            if historical_pin(saved, projection, self.packet_base, base_ref=self.base_ref):
                                return None
                        except (ValueError, KeyError, TypeError) as exc:
                            raise IssueRejected("invalid historical packet") from exc
                        if prepare_context is None or canonical_digest(saved) != canonical_digest(
                                packet_envelope(projection, prepare_context(projection))):
                            raise IssueRejected("packet context changed")
                        saved = saved["context"]
                    return build_intake(saved)
                if self.packet_only or owner_label.id == event_id or owner_label.created_at <= labeled_at:
                    raise IssueRejected("factory label is older than admitted revision")
            if updated_at > owner_label.created_at:
                raise IssueRejected("issue updated after owner label")
            context = None
            if prepare_context is not None:
                context = dict(prepare_context(projection))
                if "m0_authority" in context:
                    raise IssueRejected("admission context contains M0 authority")
            intake = build_intake(context)
            if self.packet_only:
                context = packet_envelope(projection, context)
            # Commit before the Factory write so retries use the same context.
            db.execute(
                """INSERT INTO issue_admission VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(repository, number) DO UPDATE SET
                   event_id=excluded.event_id, labeled_at=excluded.labeled_at, digest=excluded.digest,
                   context=excluded.context""",
                (*key, owner_label.id, owner_label.created_at, projection.source_digest,
                 json.dumps(context, allow_nan=False) if context is not None else None),
            )
            return intake

    def _deliver(
        self, service: FactoryService, intake: TaskIntakeV1, actor: Actor, now: datetime,
        projection: GitHubIssueProjection, owner_label: _LabelEvent,
    ) -> None:
        # Serialize writes across pollers that share the same admission state.
        # If a newer owner label superseded the pin, the earlier write cannot follow it.
        with closing(_open_admission_state(self._state)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            pin = db.execute(
                "SELECT event_id, labeled_at, digest, context FROM issue_admission WHERE repository=? AND number=?",
                (projection.repository, projection.number),
            ).fetchone()
            if not pin or pin[:3] != (owner_label.id, owner_label.created_at, projection.source_digest):
                raise IssueRejected("issue admission changed concurrently")
            if self.packet_only:
                body = intake.to_dict()
                expected = {key: body[key] for key in _GITHUB_ADMISSION_CONTEXT}
                if not pin[3] or canonical_digest(json.loads(pin[3])) != canonical_digest(
                        packet_envelope(projection, expected)):
                    raise IssueRejected("packet context changed concurrently")
                self.before_delivery(intake, projection)
            service.intake(intake, actor=actor, now=now)

    def _poll(self) -> tuple[dict[int, GitHubIssueProjection], int]:
        projections: dict[int, GitHubIssueProjection] = {}
        skipped = 0
        self.progress = GitHubPollResult(0, 0)
        items = (self._get_json(f"/{self.issue_number}"),) if self.issue_number is not None else self._pages(
            state="open", labels="factory", sort="created", direction="asc")
        for item in items:
            projection = _project(self._repository, item)
            if (projection is not None and self.issue_number is not None and projection.number != self.issue_number):
                projection = None
            if self.packet_only and projection is not None:
                from .packet_scope import checks
                try:
                    checks(projection.plan)
                except ValueError:
                    projection = None
            if projection is None or projection.number in projections:
                skipped += 1
                self.progress = GitHubPollResult(0, skipped)
            else:
                projections[projection.number] = projection
        return projections, skipped

    def _admission_order(self, projections):
        """Share the bounded HTTP budget between fresh work and replay recovery.

        Membership is only a scheduling hint: every item still needs both label
        reads, exact issue detail, pin validation and the regular delivery path.
        """
        if not self.packet_only or len(projections) < 2:
            yield from projections.values()
            return
        fresh, replay = [], []
        with closing(_open_admission_state(self._state, readonly=True)) as db:
            db.execute("BEGIN")
            for projection in projections.values():
                pinned = db.execute(
                    "SELECT 1 FROM issue_admission WHERE repository=? AND number=?",
                    (projection.repository, projection.number),
                ).fetchone()
                (replay if pinned else fresh).append(projection)
        for pair in zip_longest(fresh, replay):
            yield from (projection for projection in pair if projection is not None)

    def _submit(
        self,
        service: FactoryService,
        actor: Actor,
        now: datetime,
        prepare: Callable[[GitHubIssueProjection], Mapping[str, Any]],
        projections: dict[int, GitHubIssueProjection],
        skipped: int,
        observe: Callable[[GitHubPollResult | GitHubIssueRejection | str], None] | None = None,
        complete_context: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    ) -> GitHubPollResult:
        submitted = 0
        for projection in self._admission_order(projections):
            stage = "label"
            try:
                owner_label = self._label(projection)
                stage = "current"
                current = self._get_json(f"/{projection.number}")
                if _project(self._repository, current) != projection:
                    raise IssueRejected("issue changed during scan")
                updated_at = _github_time(current.get("updated_at"))
                if self.packet_only:
                    projection = replace(projection, owner_label=(owner_label.id, owner_label.created_at))
                    if complete_context is not None and self._historical_snapshot(projection, owner_label, updated_at):
                        skipped += 1
                        self.progress = GitHubPollResult(submitted, skipped)
                        continue
                stage = "label_recheck"
                if self._label(projection) != owner_label:
                    raise IssueRejected("factory label changed during scan")

                def build_intake(context):
                    from .packet_scope import source_id
                    payload = dict(complete_context(context) if complete_context else prepare(projection))
                    payload.update(
                        source_type="github_issue_projection",
                        source_id=source_id(projection, base_ref=self.base_ref),
                        source_digest=projection.source_digest,
                        acceptance_ids=sorted(set(projection.plan.acceptance)),
                    )
                    payload.pop("request_id", None)
                    payload["request_id"] = "github-" + canonical_digest(payload)
                    intake = TaskIntakeV1.from_dict(payload, now=now)
                    if self.packet_only:
                        from .packet_scope import check_admission_size
                        try:
                            check_admission_size(projection, intake, base_ref=self.base_ref)
                        except ValueError as exc:
                            raise IssueRejected("unsupported packet scope") from exc
                    return intake

                stage = "pin"
                intake = self._pin(
                    projection, owner_label, updated_at, build_intake,
                    prepare_context=prepare if complete_context else None,
                )
                if intake is None:
                    skipped += 1
                    self.progress = GitHubPollResult(submitted, skipped)
                    continue
                stage = "delivery"
                self._deliver(service, intake, actor, now, projection, owner_label)
            except GitHubRateLimited as exc:
                self.progress = GitHubPollResult(submitted, skipped, exc.retry_at)
                return self.progress
            except (IssueRejected, GitHubPollError) as exc:
                if observe is not None:
                    observe(GitHubIssueRejection(projection.number, stage, _rejection_reason(exc)))
                skipped += 1
            else:
                submitted += 1
            self.progress = GitHubPollResult(submitted, skipped)
        return self.progress

    def poll_into(
        self,
        service: FactoryService,
        *,
        actor: Actor,
        now: datetime,
        prepare: Callable[[GitHubIssueProjection], Mapping[str, Any]],
    ) -> GitHubPollResult:
        """Submit through the regular intake path. Repeat safely after interruption."""
        try:
            projections, skipped = self._poll()
        except GitHubRateLimited as exc:
            self.progress = replace(self.progress, deferred_until=exc.retry_at)
            return self.progress
        return self._submit(service, actor, now, prepare, projections, skipped)

    def run(
        self,
        service: FactoryService,
        *,
        actor: Actor,
        prepare: Callable[[GitHubIssueProjection], Mapping[str, Any]],
        observe: Callable[[GitHubPollResult | GitHubIssueRejection | str], None],
        clock: Callable[[], datetime],
        stop: Event,
        interval_seconds: int,
        complete_context: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    ) -> None:
        """Run until stopped. Observe read errors as safe codes and retry next interval."""
        if type(interval_seconds) is not int or not 1 <= interval_seconds <= 86400:
            raise ValueError("invalid GitHub poll interval")
        while not stop.is_set():
            now = clock()
            delay = interval_seconds
            try:
                projections, skipped = self._poll()
            except GitHubRateLimited as exc:
                self.progress = replace(self.progress, deferred_until=exc.retry_at)
                observe(self.progress)
                delay = max(delay, exc.retry_at - int(time.time()))
            except GitHubReaderTimeout:
                if self.issue_number is None:
                    observe(GitHubReaderTimeout.code)
                else:
                    observe(GitHubIssueRejection(self.issue_number, "scan", GitHubReaderTimeout.code))
            except GitHubPollError as exc:
                observe(str(exc))
            else:
                if stop.is_set():
                    return
                result = self._submit(service, actor, now, prepare, projections, skipped, observe, complete_context)
                observe(result)
                if result.deferred_until is not None:
                    delay = max(delay, result.deferred_until - int(time.time()))
            if stop.wait(delay):
                return
