"""Poll GitHub issues and hand their plans to trusted Factory intake."""

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from threading import Event
from typing import Any

import httpx

from .contracts import ACCEPTANCE_ID, TaskIntakeV1, canonical_digest
from .models import Actor
from .planner import PlanNode, PlannerError, build_dag
from .service import FactoryService


_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_PAGE_SIZE = 100
_MAX_PAGES = 10
_MAX_PAGE_BYTES = 16 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024


class GitHubPollError(RuntimeError):
    """The poll could not complete its bounded GitHub read."""


@dataclass(frozen=True)
class GitHubIssueProjection:
    repository: str
    number: int
    source_digest: str
    plan: PlanNode


@dataclass(frozen=True)
class GitHubPollResult:
    submitted: int
    skipped: int


def _project(repository: str, issue: object) -> GitHubIssueProjection | None:
    if not isinstance(issue, dict) or "pull_request" in issue:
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
    return GitHubIssueProjection(repository, number, digest, plan)


class GitHubIssuePoller:
    """Read one bounded snapshot of open Factory issues per poll.

    The caller supplies an in-process admission preparer. It must build trusted
    Factory handoffs for the exact projection. Issue content supplies only the
    source and plan. FactoryService still checks the actor and intake authority.
    """

    def __init__(
        self, repository: str, token: str | None = None, *, transport: httpx.BaseTransport | None = None
    ):
        if not _REPOSITORY.fullmatch(repository) or repository.rsplit("/", 1)[1] in {".", ".."}:
            raise ValueError("invalid GitHub repository")
        self._repository = repository.lower()
        headers = {"Accept": "application/vnd.github+json", "Accept-Encoding": "identity"}
        if token is not None:
            if not _TOKEN.fullmatch(token):
                raise ValueError("invalid GitHub token")
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.Client(
            headers=headers, trust_env=False, follow_redirects=False, timeout=10.0, transport=transport
        )

    def __enter__(self) -> "GitHubIssuePoller":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._client.close()

    def _page(self, number: int) -> list:
        url = f"https://api.github.com/repos/{self._repository}/issues"
        params = {"state": "open", "labels": "factory", "sort": "created", "direction": "asc",
                  "per_page": _PAGE_SIZE, "page": number}
        try:
            with self._client.stream("GET", url, params=params) as response:
                if response.status_code != 200:
                    raise GitHubPollError(f"github_poll_status_{response.status_code}")
                if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
                    raise GitHubPollError("github_poll_unsupported_encoding")
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=_READ_CHUNK_BYTES):
                    if len(body) + len(chunk) > _MAX_PAGE_BYTES:
                        raise GitHubPollError("github_poll_page_too_large")
                    body.extend(chunk)
            items = json.loads(body)
        except httpx.HTTPError:
            raise GitHubPollError("github_poll_transport_failed") from None
        except (ValueError, RecursionError):
            raise GitHubPollError("github_poll_invalid_page") from None
        if not isinstance(items, list) or len(items) > _PAGE_SIZE:
            raise GitHubPollError("github_poll_invalid_page")
        return items

    def _poll(self) -> tuple[dict[int, GitHubIssueProjection], int]:
        projections: dict[int, GitHubIssueProjection] = {}
        skipped = 0
        for number in range(1, _MAX_PAGES + 1):
            items = self._page(number)
            for item in items:
                projection = _project(self._repository, item)
                if projection is None or projection.number in projections:
                    skipped += 1
                else:
                    projections[projection.number] = projection
            if len(items) < _PAGE_SIZE:
                break
        else:
            raise GitHubPollError("github_poll_page_limit")
        return projections, skipped

    @staticmethod
    def _submit(
        service: FactoryService,
        actor: Actor,
        now: datetime,
        prepare: Callable[[GitHubIssueProjection], Mapping[str, Any]],
        projections: dict[int, GitHubIssueProjection],
        skipped: int,
    ) -> GitHubPollResult:
        for projection in projections.values():
            payload = dict(prepare(projection))
            payload.update(
                source_type="github_issue_projection",
                source_id=f"{projection.repository}/issues/{projection.number}",
                source_digest=projection.source_digest,
                acceptance_ids=sorted(set(projection.plan.acceptance)),
            )
            # The same exact intake reuses its request ID. Fresh authority can
            # change the request ID while Factory retains its work identity.
            payload.pop("request_id", None)
            payload["request_id"] = "github-" + canonical_digest(payload)
            intake = TaskIntakeV1.from_dict(payload, now=now)
            service.intake(intake, actor=actor, now=now)
        return GitHubPollResult(len(projections), skipped)

    def poll_into(
        self,
        service: FactoryService,
        *,
        actor: Actor,
        now: datetime,
        prepare: Callable[[GitHubIssueProjection], Mapping[str, Any]],
    ) -> GitHubPollResult:
        """Submit through the regular intake path. Repeat safely after interruption."""
        projections, skipped = self._poll()
        return self._submit(service, actor, now, prepare, projections, skipped)

    def run(
        self,
        service: FactoryService,
        *,
        actor: Actor,
        prepare: Callable[[GitHubIssueProjection], Mapping[str, Any]],
        observe: Callable[[GitHubPollResult | str], None],
        clock: Callable[[], datetime],
        stop: Event,
        interval_seconds: int,
    ) -> None:
        """Run until stopped. Observe read errors as safe codes and retry next interval."""
        if type(interval_seconds) is not int or not 1 <= interval_seconds <= 86400:
            raise ValueError("invalid GitHub poll interval")
        while not stop.is_set():
            now = clock()
            try:
                projections, skipped = self._poll()
            except GitHubPollError as exc:
                observe(str(exc))
            else:
                if stop.is_set():
                    return
                observe(self._submit(service, actor, now, prepare, projections, skipped))
            if stop.wait(interval_seconds):
                return
