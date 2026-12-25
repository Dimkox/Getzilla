"""Compose trusted context for the owner-labelled Factory issue feed."""

from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

from fastapi import HTTPException

from .api import Authenticator
from .contracts import HEX40, HEX64, ArchitectureHandoffV1, GovernanceHandoffV1, TaskLimitsV1
from .github_intake import GitHubIssueProjection, IssueRejected
from .models import Actor
from .server import ServerError, load_actors
from .service import AuthorizationError, FactoryService
from .settings import FactorySettings, SettingsError, read_private_file, read_token_file
from .store import PostgresFactoryStore

_REPOSITORY = "Dimkox/Getzilla"
_REPOSITORY_ID = _REPOSITORY.lower()
_OPERATOR = "claw-operator"
_SUBMIT = "task:submit"


@dataclass(frozen=True)
class IntakeContext:
    """Handoffs supplied by installed trusted components, never by issue fields."""

    route_id: str
    change_id: str
    spec_digest: str
    architecture: ArchitectureHandoffV1
    governance: GovernanceHandoffV1
    policy_digest: str
    limits: TaskLimitsV1


class IntakeContextSource(Protocol):
    """Read verified repository state and handoffs bound to that exact base."""

    def verified_base(self, repository: str) -> str: ...

    def build_context(
        self, projection: GitHubIssueProjection, exact_base_sha: str
    ) -> IntakeContext | None: ...


def _authorized_operator(resolve_actor: Callable[[], Actor]) -> Actor:
    actor = resolve_actor()
    if (type(actor) is not Actor or actor.actor_id != _OPERATOR or actor.kind != "operator"
            or _SUBMIT not in actor.scopes or _REPOSITORY not in actor.repositories):
        raise AuthorizationError("installed claw-operator lacks Dimkox/Getzilla submission access")
    return Actor(actor.actor_id, actor.kind, frozenset({_SUBMIT}), frozenset({_REPOSITORY}))


def installed_actor_resolver(actors_file: Path, credential_file: Path, *, snapshot=None) -> Callable[[], Actor]:
    """Reauthenticate the installed operator before every admission or replay."""
    def verify_snapshot():
        if snapshot is None:
            return None
        if read_private_file(actors_file, 65_536, single_link=True) != snapshot:
            raise AuthorizationError("actor configuration changed")
        info = actors_file.lstat()
        return info.st_dev, info.st_ino, info.st_ctime_ns

    def authenticate() -> Actor:
        try:
            identity = verify_snapshot()
            authenticator = Authenticator(load_actors(actors_file))
            credential = read_token_file(credential_file)
            if verify_snapshot() != identity:
                raise AuthorizationError("actor configuration changed during authentication")
            return authenticator.authenticate(f"Bearer {credential}", _SUBMIT)
        except (HTTPException, ServerError, SettingsError, OSError) as exc:
            raise AuthorizationError("installed operator authentication failed") from exc

    return lambda: _authorized_operator(authenticate)


def configure(resolve_actor: Callable[[], Actor], source: IntakeContextSource):
    """Return a restricted actor and callback for the verified GitHub poller."""
    if not callable(resolve_actor) or not all(
        callable(getattr(source, method, None)) for method in ("verified_base", "build_context")
    ):
        raise ValueError("installed actor resolver and trusted intake context source are required")
    # The installed poller and its private admission pin currently identify GitHub
    # issues by repository + number, with a main-only packet authority. A verified
    # non-main source can build read-only context but must not replay or replace
    # that existing identity until branch-aware admission is independently wired.
    base_ref = getattr(source, "base_ref", "main")
    if isinstance(base_ref, str) and base_ref != "main":
        raise ValueError("branch-aware admission is not configured")
    actor = _authorized_operator(resolve_actor)

    def prepare(projection: GitHubIssueProjection) -> dict:
        _authorized_operator(resolve_actor)
        if (type(projection) is not GitHubIssueProjection or projection.repository != _REPOSITORY_ID
                or type(projection.number) is not int or projection.number <= 0
                or type(projection.source_digest) is not str or not HEX64.fullmatch(projection.source_digest)):
            raise IssueRejected("issue projection is outside the owner repository feed")
        base = source.verified_base(_REPOSITORY)
        if type(base) is not str or not HEX40.fullmatch(base):
            raise IssueRejected("trusted GitHub base is unavailable")
        context = source.build_context(projection, base)
        if (type(context) is not IntakeContext
                or type(context.architecture) is not ArchitectureHandoffV1
                or type(context.governance) is not GovernanceHandoffV1
                or type(context.limits) is not TaskLimitsV1
                or context.architecture.exact_base_sha != base
                or context.governance.exact_base_sha != base
                or context.architecture.exact_head_sha != context.governance.exact_head_sha
                or context.architecture.architecture_digest != context.governance.architecture_digest):
            raise IssueRejected("trusted intake handoffs do not match the candidate")
        return {
            **asdict(context),
            "contract_version": 1,
            "repository_id": _REPOSITORY,
            "exact_base_sha": base,
        }

    return actor, prepare


def run(service, poller, *, resolve_actor, source, observe, clock, stop, interval_seconds: int) -> None:
    """Run only when the operator supplies authenticated, trusted dependencies."""
    actor, prepare = configure(resolve_actor, source)
    service.run_claw_lab_github_intake(
        poller, actor=actor, prepare=prepare, observe=observe, clock=clock,
        stop=stop, interval_seconds=interval_seconds,
        authorize=lambda: _authorized_operator(resolve_actor),
    )


def run_installed(poller, *, actor_snapshot=None, source, observe, clock, stop) -> None:
    """Keep the installed credentials inside Factory. Only the restricted actor reaches the poller."""
    settings = FactorySettings.from_environment()
    actors = settings.actors_file
    resolve = installed_actor_resolver(actors, actors.parent / "tokens/operator.token", snapshot=actor_snapshot)
    service = FactoryService(PostgresFactoryStore(settings.database_url))
    run(service, poller, resolve_actor=resolve, source=source, observe=observe, clock=clock,
        stop=stop, interval_seconds=1)
