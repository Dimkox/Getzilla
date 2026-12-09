"""Coordinate defensive PR reviews over trusted inspection and execution adapters."""

import argparse
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from importlib import import_module
import logging
from pathlib import Path, PurePosixPath
import re
import signal
import sqlite3
from threading import Event
from typing import Protocol

_SHA = re.compile(r"[a-f0-9]{40}")
_REQUEST = re.compile(r"Готово к ревью Claude: PR #([1-9][0-9]{0,9}), SHA: ([a-f0-9]{40})")
_MODEL = re.compile(r"[a-z0-9][a-z0-9._/-]{0,247}:free", re.IGNORECASE | re.ASCII)
_EVIDENCE_ID = re.compile(r"[A-Za-z0-9_.:/-]{1,120}")
_EVIDENCE_DIGEST = re.compile(r"[a-f0-9]{64}")
_SENSITIVE = re.compile(
    r"security|m0.authority|trust.ci|credential|secret|token|budget|pricing|"
    r"quota|permission|auth|usage|spend|governance|(^|[_./-])(fit|m0|gate|gates)([_./-]|$)",
    re.IGNORECASE,
)
_MOSCOW = timezone(timedelta(hours=3))
_VERDICTS = frozenset({"одобрено", "одобрено с условиями", "не одобрено", "нужно ревью Claude"})
_ESCALATE = "нужно ревью Claude"
_LOG = logging.getLogger(__name__)


class RateLimited(RuntimeError):
    """The trusted model adapter observed a rate limit."""

    def __init__(self, observed_at: datetime):
        if observed_at.tzinfo is None or observed_at.utcoffset() is None:
            raise ValueError("model rate limit requires an observed time with timezone")
        super().__init__("review_model_rate_limited")
        self.observed_at = observed_at


@dataclass(frozen=True)
class ReviewRequest:
    """A trusted Jira comment about one exact head in the configured repository."""

    number: int
    sha: str
    author: str

    @classmethod
    def from_comment(cls, author: str, body: str, *, trusted_authors) -> "ReviewRequest | None":
        match = _REQUEST.fullmatch(body.partition("\n")[0].rstrip("\r"))
        if author not in trusted_authors or match is None:
            return None
        return cls(int(match[1]), match[2], author)

    @property
    def marker(self) -> str:
        return f"gz-reviewer:v1:{self.number}:{self.sha}"


@dataclass(frozen=True)
class DiffEvidence:
    """Inspection of both sides of the diff, including renames and sensitive content."""

    head: str
    base: str
    paths: tuple[str, ...]
    complete: bool
    mergeable: bool
    sensitive_content: bool = False


@dataclass(frozen=True)
class ExecutionEvidence:
    """Results captured by a trusted no-network, credential-free sandbox adapter."""

    affected_tests: tuple[str, ...]
    boundary_checks: tuple[str, ...]
    passed: bool
    baseline_failure: bool
    head: str
    base: str
    log_sha256: str
    passed_cases: int
    failed_cases: int


@dataclass(frozen=True)
class ModelReview:
    """The response model must come from the trusted transport, outside model text."""

    actual_model: str
    verdict: str


class ServiceAdapters(Protocol):
    """Interface of a trusted installed adapter module supplied by the operator.

    read_comments reads only GZDEV-265 and returns Jira account IDs with comment
    bodies. inspect fetches the PR into a private checkout and pins the exact
    head and base. It marks incomplete inventories and secret content.
    execute keeps secrets, network, and the model socket out of the sandbox.
    model returns the identity attested by the dedicated free-model transport.
    publish and lookup target only GZDEV-265. An ambiguous publish raises OSError.
    """

    trusted_authors: frozenset[str]
    allowed_models: frozenset[str]

    def read_comments(self): ...
    def inspect(self, request: ReviewRequest) -> DiffEvidence: ...
    def execute(self, request: ReviewRequest, diff: DiffEvidence) -> ExecutionEvidence: ...
    def model(self, request: ReviewRequest, diff: DiffEvidence, evidence: ExecutionEvidence) -> ModelReview: ...
    def publish(self, marker: str, report: str) -> None: ...
    def lookup(self, marker: str) -> bool: ...


def _safe_diff(diff: DiffEvidence, request: ReviewRequest) -> bool:
    if (diff.head != request.sha or not _SHA.fullmatch(diff.base)
            or not diff.complete or diff.sensitive_content or not diff.paths):
        return False
    for raw in diff.paths:
        path = PurePosixPath(raw)
        if (not path.parts or path.is_absolute() or path.as_posix() != raw or ".." in path.parts
                or "\\" in raw or ":" in raw or any(ord(char) < 32 or ord(char) == 127 for char in raw)
                or _SENSITIVE.search(raw) or path.parts[0].lower() in {".github", ".getzilla", ".agents", ".codex"}
                or path.name.lower() in {"agents.md", "decisions.md", "rules.yaml", ".gitmodules", ".gitattributes"}
                or path.name.lower().startswith(".env")
                or path.suffix.lower() in {".pem", ".key", ".token"}):
            return False
    return True


def _has_evidence(evidence: ExecutionEvidence, diff: DiffEvidence) -> bool:
    return (
        evidence.head == diff.head and evidence.base == diff.base
        and _EVIDENCE_DIGEST.fullmatch(evidence.log_sha256) is not None
        and 1 <= len(evidence.affected_tests) <= 100 and 3 <= len(evidence.boundary_checks) <= 100
        and len(set(evidence.boundary_checks)) >= 3
        and type(evidence.passed_cases) is int and type(evidence.failed_cases) is int
        and 0 <= evidence.passed_cases <= 100_000 and 0 <= evidence.failed_cases <= 100_000
        and evidence.passed_cases + evidence.failed_cases >= len(set(evidence.affected_tests + evidence.boundary_checks))
        and evidence.passed is (evidence.failed_cases == 0)
        and all(_EVIDENCE_ID.fullmatch(item) for item in (*evidence.affected_tests, *evidence.boundary_checks))
    )


class ReviewController:
    """Poll a single repository and Jira issue through operator-owned adapters.

    The state database must be in a private operator directory. The inspection
    adapter checks the exact detached head against main and fails closed on
    unclassified input. Only the trusted execution adapter can attest test
    outcomes. The model callback cannot execute commands or publish comments.
    """

    def __init__(self, state: Path, *, trusted_authors, allowed_models, inspect, execute, model, publish, lookup):
        self._authors = frozenset(trusted_authors)
        self._models = frozenset(allowed_models)
        if not self._authors or not self._models or any(
            not _MODEL.fullmatch(name) or "gpt" in name.lower() or name.lower().startswith("openai/")
            for name in self._models
        ):
            raise ValueError("reviewer requires trusted authors and free non-GPT models")
        self._inspect, self._execute, self._model = inspect, execute, model
        self._publish, self._lookup = publish, lookup
        self._db = sqlite3.connect(state, isolation_level=None)
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS reviews (
                marker TEXT PRIMARY KEY, phase TEXT NOT NULL, report TEXT
            );
            CREATE TABLE IF NOT EXISTS attempts (
                day TEXT NOT NULL, marker TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS reviewer_attempts_day ON attempts (day);
            CREATE TABLE IF NOT EXISTS modeled (
                sha TEXT PRIMARY KEY, marker TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pause (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), until_utc TEXT NOT NULL
            );
        """)

    def close(self) -> None:
        self._db.close()

    def _reserve(self, marker: str, now: datetime) -> str:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            row = self._db.execute("SELECT phase FROM reviews WHERE marker=?", (marker,)).fetchone()
            if row is not None:
                return row[0]
            pause = self._db.execute("SELECT until_utc FROM pause WHERE singleton=1").fetchone()
            if pause is not None and now < datetime.fromisoformat(pause[0]):
                return "paused"
            self._db.execute("INSERT INTO reviews (marker, phase) VALUES (?, 'running')", (marker,))
            return "reserved"
        finally:
            self._db.commit()

    def _reserve_model(self, request: ReviewRequest, now: datetime) -> str:
        day = now.astimezone(timezone.utc).date().isoformat()
        self._db.execute("BEGIN IMMEDIATE")
        try:
            count = self._db.execute("SELECT COUNT(*) FROM attempts WHERE day=?", (day,)).fetchone()[0]
            pause = self._db.execute("SELECT until_utc FROM pause WHERE singleton=1").fetchone()
            modeled = self._db.execute("SELECT 1 FROM modeled WHERE sha=?", (request.sha,)).fetchone()
            if modeled is not None:
                return "duplicate_model"
            if pause is not None and now < datetime.fromisoformat(pause[0]):
                refusal = "paused"
            elif count >= 15:
                refusal = "quota"
            else:
                self._db.execute("INSERT INTO attempts VALUES (?, ?)", (day, request.marker))
                self._db.execute("INSERT INTO modeled VALUES (?, ?)", (request.sha, request.marker))
                return "reserved"
            self._release_preflight(request.marker)
            return refusal
        finally:
            self._db.commit()

    def _pause_after_limit(self, marker: str, now: datetime) -> None:
        reset = datetime.combine(now.date(), time(3), tzinfo=_MOSCOW)
        if reset <= now:
            reset += timedelta(days=1)
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.execute("INSERT OR REPLACE INTO pause VALUES (1, ?)", (reset.isoformat(),))
            self._db.execute("DELETE FROM modeled WHERE marker=?", (marker,))
            self._release_preflight(marker)
        finally:
            self._db.commit()

    def _release_preflight(self, marker: str) -> None:
        self._db.execute("DELETE FROM reviews WHERE marker=? AND phase='running'", (marker,))

    def _publish_once(self, request: ReviewRequest, report: str) -> str:
        # Persist before the external call. A crash or uncertain reply only allows lookup.
        self._db.execute(
            "UPDATE reviews SET phase='publishing', report=? WHERE marker=?", (report, request.marker),
        )
        try:
            self._publish(request.marker, report)
        except OSError:
            return "publication_uncertain"
        self._mark_published(request.marker)
        return "published"

    def _mark_published(self, marker: str) -> None:
        self._db.execute("UPDATE reviews SET phase='published' WHERE marker=?", (marker,))

    def review(self, request: ReviewRequest, *, now: datetime) -> str:
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("review time must include a timezone")
        if (request.author not in self._authors or not 1 <= request.number <= 9_999_999_999
                or not _SHA.fullmatch(request.sha)):
            return "invalid_request"
        now = now.astimezone(_MOSCOW)
        state = self._reserve(request.marker, now)
        if state == "publishing":
            try:
                published = self._lookup(request.marker)
            except OSError:
                return "publication_uncertain"
            if published:
                self._mark_published(request.marker)
                return "duplicate"
            return "publication_uncertain"
        if state != "reserved":
            return "paused" if state == "paused" else "duplicate"

        try:
            diff = self._inspect(request)
        except OSError:
            self._release_preflight(request.marker)
            return "inspection_unavailable"
        model_name, verdict, detail = "без модели", _ESCALATE, "Изменения требуют ручной проверки."
        if diff.head != request.sha:
            verdict, detail = "не одобрено", "Голова PR не совпадает с SHA запроса."
        elif _safe_diff(diff, request):
            if diff.mergeable:
                try:
                    evidence = self._execute(request, diff)
                except OSError:
                    self._release_preflight(request.marker)
                    return "test_runner_unavailable"
                if _has_evidence(evidence, diff):
                    outcome = "Тесты прошли." if evidence.passed else "Тесты упали."
                    detail = (
                        f"{outcome} Тесты: {', '.join(evidence.affected_tests)}\n"
                        f"Граничные проверки: {', '.join(evidence.boundary_checks)}\n"
                        f"Результат запуска: {evidence.passed_cases} прошли, {evidence.failed_cases} упали.\n"
                        f"SHA-256 журнала тестов: `{evidence.log_sha256}`."
                    )
                    if not evidence.passed:
                        verdict = "не одобрено"
                    elif evidence.baseline_failure:
                        reservation = self._reserve_model(request, now)
                        if reservation == "duplicate_model":
                            detail = "Этот SHA уже прошёл проверку модели по другому запросу."
                        elif reservation != "reserved":
                            return reservation
                        else:
                            try:
                                result = self._model(request, diff, evidence)
                            except RateLimited as exc:
                                observed = max(now, exc.observed_at.astimezone(_MOSCOW))
                                self._pause_after_limit(request.marker, observed)
                                return "rate_limited"
                            except OSError:
                                detail += "\nОтвет доверенного транспорта модели не получен."
                            else:
                                if result.actual_model in self._models and result.verdict in _VERDICTS:
                                    model_name, verdict = result.actual_model, result.verdict
            else:
                verdict, detail = "не одобрено", "Обнаружен конфликт с main."
        try:
            current_diff = self._inspect(request)
        except OSError:
            current_diff = None
        if current_diff != diff:
            model_name, verdict, detail = "без модели", "не одобрено", "Голова PR или база ревью изменилась."
        report = (
            f"**Ревью бота ({model_name}), #{request.number} на** `{request.sha}` — {verdict}.\n\n"
            f"**Проверено**\n{detail}\n\n**Замечания**\nВердикт относится к SHA в заголовке.\n\n"
            "**Слияние**\nДействует правило ревью Claude.\n\n"
            f"<!-- {request.marker} -->"
        )
        return self._publish_once(request, report)

    def run(self, read_comments, *, stop, now, interval_seconds: int = 600) -> None:
        """Run periodic polling. The injected reader is restricted to GZDEV-265."""
        if not 600 <= interval_seconds <= 900:
            raise ValueError("review interval must be 10 to 15 minutes")
        while not stop.is_set():
            for author, body in read_comments():
                if stop.is_set():
                    return
                request = ReviewRequest.from_comment(author, body, trusted_authors=self._authors)
                if request is None:
                    continue
                result = self.review(request, now=now())
                if result in {"inspection_unavailable", "test_runner_unavailable", "publication_uncertain"}:
                    _LOG.warning("review request %d: %s", request.number, result)
                if result in {"rate_limited", "paused", "quota"}:
                    break
            if stop.wait(interval_seconds):
                return


def run_service(state: Path, adapters: ServiceAdapters, *, stop, now, interval_seconds: int = 600) -> None:
    """Run the periodic controller with the operator's installed adapters."""
    controller = ReviewController(
        state, trusted_authors=adapters.trusted_authors, allowed_models=adapters.allowed_models,
        inspect=adapters.inspect, execute=adapters.execute, model=adapters.model,
        publish=adapters.publish, lookup=adapters.lookup,
    )
    try:
        controller.run(adapters.read_comments, stop=stop, now=now, interval_seconds=interval_seconds)
    finally:
        controller.close()


class _ServiceStop:
    def __init__(self, path: Path):
        self._event = Event()
        self._path = path

    def request(self, *_args) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set() or self._path.exists()

    def wait(self, seconds: int) -> bool:
        return self._event.wait(seconds) or self.is_set()


def main(argv: list[str] | None = None) -> int:
    """Run from a trusted installation, never with candidate code on the import path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", required=True, help="trusted installed module with test and model runners")
    parser.add_argument("--state", required=True, type=Path, help="SQLite path inside private service directory")
    parser.add_argument("--stop-file", required=True, type=Path)
    parser.add_argument("--scratch", required=True, type=Path, help="operator-owned private Git scratch directory")
    parser.add_argument("--jira-account", required=True, help="Jira account ID of this service's publisher")
    parser.add_argument("--jira-credential", type=Path, help="private file if the unit does not use LoadCredential")
    parser.add_argument("--interval", type=int, choices=range(600, 901), metavar="600..900", default=600)
    args = parser.parse_args(argv)
    if not all(path.is_absolute() for path in (args.state, args.stop_file, args.scratch)):
        parser.error("--state, --stop-file and --scratch must be absolute")
    stop = _ServiceStop(args.stop_file)
    signal.signal(signal.SIGTERM, stop.request)
    signal.signal(signal.SIGINT, stop.request)
    if not stop.is_set():
        from .gz_reviewer_runtime import ConfiguredReview, GitReview, JiraReview

        runner = import_module(args.adapter)
        with JiraReview(args.jira_credential, publisher_account=args.jira_account) as jira:
            run_service(
                args.state, ConfiguredReview(jira, GitReview(args.scratch), runner), stop=stop,
                now=lambda: datetime.now(timezone.utc), interval_seconds=args.interval,
            )
    return 0


if __name__ == "__main__":
    # Keep exception identities shared with installed adapters that import this package.
    from getzilla_factory.gz_reviewer import main as package_main

    raise SystemExit(package_main())
