"""Bounded scheduling over Factory's existing graph and fenced claim."""

from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from math import isfinite
from pathlib import Path
import signal
import sys
from threading import Event

from .execution_contracts import ExecutionSelectionV1, TaskPacketV1
from .models import Actor, ExecutionGrant, LeaseGrant, RunRole
from . import packet_client, packet_scope
from .recovery import ExecutionRecovery, ExecutionRecoveryCursor
from .service import FactoryService
from .store import FenceError
from .workflow import WorkflowRejected


_RELEASES = Path("/opt/getzilla-factory/releases")
_WORKER_PATH = Path(__file__).resolve()


@dataclass(frozen=True)
class WorkerStep:
    transition: str
    task_id: str | None = None
    run_id: str | None = None
    next_due_at: datetime | None = None
    reason: str | None = None
    grant: ExecutionGrant | None = None


class FactoryWorker:
    """Prepare execution packets for tasks admitted by the bound graph."""

    def __init__(
        self,
        service: FactoryService,
        *,
        actor: Actor,
        repository: str,
        role: RunRole,
        selection: ExecutionSelectionV1 | Mapping,
        lease_seconds: int,
        idle_seconds: float = 1,
        max_steps: int = 32,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if type(max_steps) is not int or max_steps < 1:
            raise ValueError('max_steps must be a positive integer')
        if not isfinite(idle_seconds) or idle_seconds < timedelta.resolution.total_seconds():
            raise ValueError('idle_seconds must be finite and at least one microsecond')
        self.service = service
        self.actor = actor
        self.repository = repository
        self.role = role
        self.selection = selection
        self.lease_seconds = lease_seconds
        self.idle_delay = timedelta(seconds=idle_seconds)
        self.max_steps = max_steps
        self.clock = clock

    def step(self, now: datetime) -> WorkerStep:
        """Try the ready nodes in graph order and prepare at most one run."""
        due = now + self.idle_delay
        task_id = None
        selected = self.selection
        if isinstance(selected, Mapping):
            selected = ExecutionSelectionV1.from_dict(selected)
        try:
            readiness = self.service.workflow_ready(actor=self.actor)
            if selected.provider.adapter_id == packet_client.CLIENT:
                if (selected.capability_policy.allowed_paths or len(readiness['ready']) != 1
                        or not packet_scope.NODE_KEY.fullmatch(readiness['ready'][0])):
                    return WorkerStep('idle', next_due_at=due, reason='packet-files-required')
            for node_key in readiness['ready']:
                candidate = self.service.workflow_ready(node_key=node_key, actor=self.actor)
                task_id = candidate.factory_task_id
                if candidate.snapshot_digest != readiness['snapshot_digest']:
                    return WorkerStep('idle', task_id=task_id, next_due_at=due, reason='stale-candidate')
                grant = self.service.claim_execution(
                    owner=self.actor.actor_id,
                    role=self.role,
                    repositories=(self.repository,),
                    lease_seconds=self.lease_seconds,
                    selection=self.selection,
                    actor=self.actor,
                    now=now,
                    workflow_candidate=candidate,
                )
                if grant is not None:
                    return WorkerStep('prepared', grant.lease.task_id, grant.lease.run_id, now, grant=grant)
        except WorkflowRejected as exc:
            return WorkerStep('idle', task_id=task_id, next_due_at=due, reason=str(exc))

        if readiness['ready']:
            return WorkerStep('idle', task_id=task_id, next_due_at=due, reason='no-grant')
        reasons = sorted({reason for blocked in readiness['blocked'].values() for reason in blocked})
        return WorkerStep('idle', next_due_at=due, reason=', '.join(reasons) or 'no-ready-task')

    def run_until_idle(
        self,
        stop_event: Event,
        *,
        dispatch: Callable[[ExecutionGrant, TaskPacketV1], bool | None] | None = None,
    ) -> tuple[WorkerStep, ...]:
        """Drain ready work. A dispatch returning False reports a lost pre-handoff claim."""
        results = []
        waited = False
        for index in range(self.max_steps):
            if stop_event.is_set():
                break
            result = self.step(self.clock())
            results.append(result)
            if result.grant is not None:
                if dispatch is not None:
                    try:
                        packet = self.service.execution_packet(result.grant, actor=self.actor)
                    except FenceError:
                        handed_off = False
                    else:
                        handed_off = dispatch(result.grant, packet)
                    if handed_off is False:
                        results[-1] = replace(
                            result, transition='claim-lost', grant=None, reason='lease-lost-before-handoff',
                        )
                waited = False
                continue
            if waited or index == self.max_steps - 1:
                break
            delay = max(0.0, (result.next_due_at - self.clock()).total_seconds())
            if stop_event.wait(delay):
                break
            waited = True
        return tuple(results)


class WorkerProcess:
    """Run bounded scheduling cycles with the existing recovery runner and lease renewal."""

    def __init__(
        self,
        worker: FactoryWorker,
        recovery: ExecutionRecovery,
        dispatch: Callable[[ExecutionGrant, TaskPacketV1, Callable[[], LeaseGrant], Event | None], None],
    ):
        self.worker = worker
        self.recovery = recovery
        self.dispatch = dispatch
        self.cursor: ExecutionRecoveryCursor | None = None
        # The stop event of the running cycle: the dispatch hands it to the writer of a run, so a
        # worker that is asked to stop does not leave its writer running.
        self.stop_event: Event | None = None

    def _dispatch(self, grant: ExecutionGrant, packet: TaskPacketV1) -> bool:
        lease = grant.lease

        def renew() -> LeaseGrant:
            nonlocal lease
            lease = self.worker.service.heartbeat(
                lease, actor=self.worker.actor, now=self.worker.clock(),
            )
            return lease

        try:
            renewed_grant = replace(grant, lease=renew())
        except FenceError:
            return False
        self.dispatch(renewed_grant, packet, renew, self.stop_event)
        return True

    def cycle(self, stop_event: Event) -> tuple[WorkerStep, ...]:
        if stop_event.is_set():
            return ()
        FactoryService.require_heartbeat_scope(self.worker.actor, self.worker.repository)
        self.stop_event = stop_event
        self.cursor = self.recovery.reconcile(cursor=self.cursor).cursor
        return self.worker.run_until_idle(stop_event, dispatch=self._dispatch)

    def run(self, stop_event: Event) -> None:
        # A worker that waits writes nothing by itself. The journal holds why it waits: a rejected
        # graph boundary at once, and any time without work after IDLE_NOTICE_SECONDS.
        noticed: tuple[str, datetime] | None = None
        idle_since: datetime | None = None
        while not stop_event.is_set():
            steps = self.cycle(stop_event)
            now = self.worker.clock()
            if steps and steps[-1].transition == 'idle':
                reason = steps[-1].reason or 'no-ready-task'
                idle_since = idle_since or now
                changed = noticed is None or noticed[0] != reason
                if changed or (now - noticed[1]).total_seconds() >= IDLE_NOTICE_SECONDS:
                    print(f"factory worker: no work: {reason}" + (
                        "" if changed else f", without work since {idle_since.isoformat()}"), file=sys.stderr)
                    noticed = (reason, now)
                delay = max(0.0, (steps[-1].next_due_at - now).total_seconds())
                stop_event.wait(delay)
            elif steps and all(step.transition == 'claim-lost' for step in steps):
                # A cycle that lost every claim before handoff delivered no lease. Back off for the
                # configured idle delay instead of looping immediately or logging a false resume.
                stop_event.wait(self.worker.idle_delay.total_seconds())
            elif noticed is not None and not (
                steps and all(step.transition in ('idle', 'claim-lost') for step in steps)
            ):
                print(f"factory worker: work resumed after {noticed[0]}", file=sys.stderr)
                noticed = None
                idle_since = None


def run_worker_foreground(process: WorkerProcess) -> int:
    """Run the configured consumer until the process receives a stop signal."""
    import os
    import re
    import socket

    address = os.environ.get("NOTIFY_SOCKET")
    if address and process.worker.selection.provider.adapter_id == packet_client.CLIENT:
        base = os.environ.get("FACTORY_PACKET_BASE", "")
        invocation = os.environ.get("INVOCATION_ID", "")
        release = _RELEASES / base
        base_ref = packet_scope.configured_base_ref()
        issue_number = packet_scope.configured_issue(base_ref)
        if (type(process.worker.service.store.workflow_boundary) is not packet_scope.PacketBoundary
                or process.worker.service.store.workflow_boundary.base_ref != base_ref
                or process.worker.service.store.workflow_boundary.issue_number != issue_number
                or not re.fullmatch("[a-f0-9]{40}", base) or not re.fullmatch("[a-f0-9]{32}", invocation)
                or release.resolve() != release or not _WORKER_PATH.is_relative_to(release / "venv")
                or (release / "RELEASE_SHA").read_text(encoding="ascii").strip() != base):
            raise WorkerCompositionError("packet_identity_required")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.settimeout(2)
            endpoint = "\0" + address[1:] if address.startswith("@") else address
            notify.sendto(("STATUS=" + packet_scope.worker_status(
                base, invocation, base_ref=base_ref, issue_number=issue_number)).encode(), endpoint)
    stop_event = Event()

    def request_stop(_signum, _frame):
        stop_event.set()

    with ExitStack() as cleanup:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, request_stop)
            cleanup.callback(signal.signal, signum, previous)
        process.run(stop_event)
    return 0


# --- Trusted composition -----------------------------------------------------------------------
# An idle reason reaches the journal when it changes, and then after this time without work.
IDLE_NOTICE_SECONDS = 600.0
WORKER_SCOPES = frozenset({"task:claim", "task:execute", "task:heartbeat", "task:release"})


class WorkerCompositionError(ValueError):
    """The launcher was asked to compose a worker from parts that cannot be trusted."""


def compose_worker(
    service: FactoryService,
    *,
    actor: Actor,
    repository: str,
    recovery_actor: Actor,
    workspace_releaser,
    dispatch: Callable[[ExecutionGrant, TaskPacketV1, Callable[[], LeaseGrant], Event | None], None],
    selection: ExecutionSelectionV1 | Mapping,
    role: RunRole = RunRole.WRITER,
    lease_seconds: int = 300,
    idle_seconds: float = 1,
    max_steps: int = 32,
    clock: Callable[[], datetime] | None = None,
) -> WorkerProcess:
    """Compose the production worker from trusted parts, or refuse before anything runs.

    A trusted launcher calls this and hands the result to ``getzilla-factory run-worker``. The
    function refuses, before any cycle runs, a service without an execution registry, a service
    that still holds a fake broker of this package, a worker actor that lacks a scope or holds the
    wildcard repository, and parts that are not usable. It grants nothing: each claim, packet and
    result keeps its own check in the service and in the store.
    """
    from .service import AuthorizationError
    from .workspace import FakeGitBroker, FakeWorkspaceBroker

    registry = getattr(service, "execution_registry", None)
    if not callable(getattr(registry, "resolve", None)):
        raise WorkerCompositionError("execution_disabled")
    for name, method in (("artifact_broker", "attest_artifact"), ("snapshot_broker", "snapshot")):
        broker = getattr(service, name, None)
        if isinstance(broker, (FakeWorkspaceBroker, FakeGitBroker)):
            raise WorkerCompositionError("fake_broker_forbidden")
        if not callable(getattr(broker, method, None)):
            raise WorkerCompositionError("execution_broker_required")
    if not isinstance(actor, Actor) or actor.kind != "worker" or not WORKER_SCOPES <= actor.scopes:
        raise WorkerCompositionError("worker_scopes_required")
    if "*" in actor.repositories or repository not in actor.repositories:
        raise WorkerCompositionError("worker_repository_required")
    try:
        FactoryService.require_heartbeat_scope(actor, repository)
    except AuthorizationError as exc:
        raise WorkerCompositionError("heartbeat_scope_required") from exc
    if type(lease_seconds) is not int or not 30 <= lease_seconds <= 300:
        raise WorkerCompositionError("lease_seconds_invalid")
    if not callable(dispatch):
        raise WorkerCompositionError("dispatch_required")
    if not callable(getattr(workspace_releaser, "release", None)):
        raise WorkerCompositionError("workspace_releaser_required")
    options = {"clock": clock} if clock is not None else {}
    worker = FactoryWorker(
        service, actor=actor, repository=repository, role=role, selection=selection,
        lease_seconds=lease_seconds, idle_seconds=idle_seconds, max_steps=max_steps, **options,
    )
    try:
        recovery = ExecutionRecovery(service.store, workspace_releaser, recovery_actor)
    except ValueError as exc:
        raise WorkerCompositionError("recovery_actor_required") from exc
    return WorkerProcess(worker, recovery, dispatch)




# --- Worker that the settings describe -----------------------------------------------------------
def compose_worker_from_environment(
    settings,
    service,
    *,
    actors,
    dispatch,
    workspace_releaser,
    selection,
    role: RunRole = RunRole.WRITER,
    clock=None,
) -> WorkerProcess:
    """Compose the worker that ``FactorySettings`` describes, or refuse.

    The settings name the worker actor and the recovery actor by their identifier in the actor
    file. The composition refuses a name that the actor file does not hold, so an unknown name
    cannot select an actor with wider scopes. ``dispatch``, ``workspace_releaser`` and
    ``selection`` stay arguments of the trusted parent: the environment does not select a
    provider, a plan, or code that runs outside the process.
    """
    from .settings import SettingsError

    if settings.execution_enabled is not True:
        raise WorkerCompositionError("execution_disabled")
    try:
        settings.validate_worker()
    except SettingsError as exc:
        raise WorkerCompositionError("worker_settings_invalid") from exc
    try:
        worker_actor = actors[settings.worker_id]
        recovery_actor = actors[settings.worker_recovery_actor_id]
    except (KeyError, TypeError) as exc:
        raise WorkerCompositionError("worker_actor_unknown") from exc
    if (
        not isinstance(worker_actor, Actor)
        or worker_actor.actor_id != settings.worker_id
        or not isinstance(recovery_actor, Actor)
        or recovery_actor.actor_id != settings.worker_recovery_actor_id
    ):
        raise WorkerCompositionError("worker_actor_unknown")
    return compose_worker(
        service,
        actor=worker_actor,
        repository=settings.worker_repository,
        recovery_actor=recovery_actor,
        workspace_releaser=workspace_releaser,
        dispatch=dispatch,
        selection=selection,
        role=role,
        lease_seconds=settings.worker_lease_seconds,
        idle_seconds=settings.worker_idle_seconds,
        max_steps=settings.worker_max_steps,
        clock=clock,
    )
