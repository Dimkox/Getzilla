from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
from uuid import UUID
from pathlib import Path
import socket
import stat

import uvicorn

from .api import TEXT_ID, Authenticator, create_app
from .access_authority import AccessAuthority
from .access_release import AccessReleaseService
from .landing_server import compose_server_landing
from .migrations import discover_migrations
from .models import Actor
from .service import FactoryService
from .worker import WorkerProcess, run_worker_foreground
from .settings import FactorySettings, SettingsError, read_private_file, read_token_file
from .store import (
    PostgresArtifactAttestationStore,
    PostgresFactoryStore,
    PostgresSemanticAdjudicatorStore,
    PostgresSemanticCoordinatorStore,
    PostgresSemanticValidatorStore,
)


class ServerError(RuntimeError):
    pass


def _runtime_readiness(store: PostgresFactoryStore) -> dict[str, object]:
    try:
        readiness = store.readiness()
    except Exception as exc:
        raise ServerError("database capabilities are not ready") from exc
    session = readiness.get("session_user")
    if (
        readiness.get("status") != "ready"
        or readiness.get("schema_version") != len(discover_migrations())
        or readiness.get("database_role") != "factory_runtime"
        or readiness.get("capacity_consistent") is not True
        or readiness.get("accounting_consistent") is not True
        or not isinstance(session, str)
        or not session
        or len(session) > 63
    ):
        raise ServerError("database capabilities are not ready")
    return readiness


def _read_private_file(path: Path, maximum: int) -> bytes:
    try:
        return read_private_file(path, maximum, single_link=True)
    except SettingsError as exc:
        raise ServerError("configuration file cannot be opened safely") from exc


def load_actors(path: Path) -> dict[str, Actor] | AccessAuthority:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ServerError('actor configuration custody is unavailable')
    except OSError:
        raise ServerError('actor configuration custody is unavailable') from None
    try:
        raw = _read_private_file(path, 1_048_576)
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ServerError("actor configuration must be valid JSON") from exc
    if isinstance(payload, dict) and payload.get('schema_version') == 2:
        from .access_authority import AccessAuthority, AccessError
        try:
            return AccessAuthority.load(path)
        except AccessError:
            raise ServerError('actor authority configuration is unavailable') from None
    if len(raw) > 65_536:
        raise ServerError('actor configuration is too large')
    if not isinstance(payload, dict) or set(payload) != {"actors"} or not isinstance(payload["actors"], list):
        raise ServerError("closed actor configuration required")
    tokens: dict[str, Actor] = {}
    for record in payload["actors"]:
        expected = {"actor_id", "kind", "scopes", "repositories", "token_file"}
        if not isinstance(record, dict) or set(record) != expected:
            raise ServerError("closed actor record required")
        actor_id = record["actor_id"]
        if not isinstance(actor_id, str) or not TEXT_ID.fullmatch(actor_id):
            raise ServerError("invalid actor identifier")
        if record["kind"] not in {
            "client", "worker", "operator", "validator", "adjudicator"
        }:
            raise ServerError("invalid actor kind")
        if not all(isinstance(item, str) and item for item in record["scopes"] + record["repositories"]):
            raise ServerError("invalid actor authorization")
        try:
            token = read_token_file(Path(record["token_file"]))
        except SettingsError as exc:
            raise ServerError("actor token cannot be loaded safely") from exc
        if token in tokens:
            raise ServerError("duplicate actor token")
        tokens[token] = Actor(
            actor_id,
            record["kind"],
            frozenset(record["scopes"]),
            frozenset(record["repositories"]),
        )
    if not tokens:
        raise ServerError("at least one actor is required")
    return tokens


def prepare_unix_socket(path: Path) -> socket.socket:
    if not path.is_absolute():
        raise ServerError("socket path must be absolute")
    parent = path.parent
    metadata = parent.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) & 0o022:
        raise ServerError("socket parent must be owned and not group/world writable")
    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != os.geteuid():
            raise ServerError("refusing to replace non-owned socket path")
        path.unlink()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(str(path))
        # Group access is the explicit contract after owner/private-parent validation above.
        os.chmod(path, 0o660, follow_symlinks=False)  # nosec B103
        listener.listen(128)
        return listener
    except Exception:
        listener.close()
        if path.exists() and stat.S_ISSOCK(path.lstat().st_mode):
            path.unlink()
        raise


def build_app(
    settings: FactorySettings,
    *,
    execution_registry=None,
    artifact_broker=None,
    snapshot_broker=None,
    landing_service=None,
    workflow_root=None,
    workflow_repository=None,
    workflow_product_root=None,
    native_workflow_port=None,
    product_evidence=None,
    product_profile=None,
    access_sources=None,
    access_destinations=None,
    access_payload_profile=None,
    worker_factory=None,
    worker_store=None,
    packet_boundary=None,
    t03_pdf_bytes: bytes | None = None,
    t03_session_id: UUID | None = None,
):
    settings.validate_landing()
    if (workflow_root is None) != (native_workflow_port is None):
        raise ServerError("native workflow runtime unavailable")
    if packet_boundary is not None:
        from .packet_scope import PacketBoundary
        if (type(packet_boundary) is not PacketBoundary or not settings.execution_enabled
                or any(item is not None for item in (worker_factory, worker_store, product_profile, workflow_root,
                                                     workflow_repository, workflow_product_root, native_workflow_port, t03_pdf_bytes))):
            raise ServerError("invalid packet worker configuration")
    if (t03_pdf_bytes is None) != (t03_session_id is None) or (
        t03_pdf_bytes is not None and (worker_store is not None or not t03_pdf_bytes.startswith(b"%PDF-"))
    ):
        raise ServerError("invalid isolated T03 PDF configuration")
    if worker_factory is not None and (not callable(worker_factory) or not settings.execution_enabled):
        raise ServerError("trusted worker composition requires execution support")
    if worker_factory is not None and (
        not isinstance(worker_store, PostgresFactoryStore)
        or worker_store.database_url != settings.database_url
        or worker_store.workflow_boundary is None
        or workflow_root is not None
        or workflow_repository is not None
        or workflow_product_root is not None
        or native_workflow_port is not None
    ):
        raise ServerError("worker requires a workflow-bound runtime store")
    if worker_store is not None and worker_factory is None:
        raise ServerError("worker store requires trusted worker composition")
    if settings.execution_enabled and (
        execution_registry is None
        or not callable(getattr(execution_registry, "resolve", None))
        or artifact_broker is None
        or not callable(getattr(artifact_broker, "attest_artifact", None))
        or snapshot_broker is None
        or not callable(getattr(snapshot_broker, "snapshot", None))
    ):
        raise ServerError("trusted execution dependencies are unavailable")

    try:
        workflow_options = (
            {"workflow_root": workflow_root, "workflow_repository": workflow_repository,
             "workflow_product_root": workflow_product_root, "native_workflow_port": native_workflow_port}
            if workflow_root is not None else {}
        )
        if t03_session_id is not None:
            workflow_options.update(t03_pdf_bytes=t03_pdf_bytes, t03_session_id=t03_session_id)
        if packet_boundary is not None:
            workflow_options["workflow_boundary"] = packet_boundary
        store = worker_store if worker_store is not None else PostgresFactoryStore(
            settings.database_url, **workflow_options
        )
        if packet_boundary is not None:
            store.require_claw_lab_database()
        runtime_readiness = _runtime_readiness(store)
        if t03_session_id is not None and runtime_readiness["session_user"] != "t03_runtime":
            raise ServerError("T03 bootstrap requires the dedicated Claw runtime login")
    except Exception as exc:
        raise ServerError("database capabilities are not ready") from exc

    semantic_store = (
        PostgresSemanticCoordinatorStore(settings.semantic_coordinator_database_url)
        if settings.semantic_coordinator_database_url else None
    )
    semantic_validator_store = (
        PostgresSemanticValidatorStore(settings.semantic_validator_database_url)
        if settings.semantic_validator_database_url else None
    )
    semantic_adjudicator_store = (
        PostgresSemanticAdjudicatorStore(settings.semantic_adjudicator_database_url)
        if settings.semantic_adjudicator_database_url else None
    )

    attestation_store = None
    if settings.execution_enabled:
        try:
            attestation_store = PostgresArtifactAttestationStore(
                settings.artifact_attestor_database_url
            )
            attestor_readiness = attestation_store.readiness()
        except Exception as exc:
            raise ServerError("database capabilities are not ready") from exc
        runtime_session = runtime_readiness.get("session_user")
        attestor_session = attestor_readiness.get("session_user")
        if (
            attestor_readiness.get("database_role") != "factory_artifact_attestor"
            or not isinstance(attestor_session, str)
            or not attestor_session
            or len(attestor_session) > 63
            or runtime_session == attestor_session
        ):
            raise ServerError("database capabilities are not ready")

    product = {}
    if product_profile:
        from functools import partial
        from uuid import UUID
        from .product_lifecycle import verify_native_product_grant

        root, repository, task_id, target, child_ids = product_profile
        children = child_ids.split(",") if child_ids else []
        if (len(children) > 500 or len(set(children)) != len(children) or task_id in children
                or any(str(UUID(value)) != value for value in (task_id, *children))):
            raise ServerError("invalid Factory product lifecycle membership")
        product = dict(product_grant_check=partial(verify_native_product_grant, Path(root).resolve()),
                       product_scope=(repository, task_id, target, tuple(children)))
    factory_service = FactoryService(
        store,
        execution_registry=execution_registry if settings.execution_enabled else None,
        artifact_broker=artifact_broker if settings.execution_enabled else None,
        artifact_attestation_store=attestation_store,
        snapshot_broker=snapshot_broker if settings.execution_enabled else None,
        semantic_store=semantic_store,
        semantic_validator_store=semantic_validator_store,
        semantic_adjudicator_store=semantic_adjudicator_store,
        product_evidence=product_evidence,
        **product,
    )
    owned_landing = None
    owned_access = None
    try:
        if landing_service is None:
            owned_landing = compose_server_landing(
                settings, repository_root=Path(__file__).resolve().parents[3],
                factory_service=factory_service,
            )
            if owned_landing is not None:
                landing_service = owned_landing.service
        authenticator = Authenticator(load_actors(settings.actors_file))
        if access_sources is not None or access_destinations is not None or access_payload_profile is not None:
            # Trusted parent composition only; requests cannot register a source or sink.
            owned_access = AccessReleaseService(store, authenticator.access_authority,
                                               access_sources, access_destinations,
                                               payload_profile=access_payload_profile)
        app = create_app(
            factory_service,
            authenticator,
            execution_enabled=settings.execution_enabled,
            landing_service=landing_service,
            access_service=owned_access,
        )
        if worker_factory is not None:
            worker = worker_factory(factory_service)
            if (not isinstance(worker, WorkerProcess) or worker.worker.service is not factory_service
                    or worker.recovery.store is not store):
                raise ServerError("worker must share the configured Factory service and store")
            app.state.worker_process = worker
        if owned_landing is not None or owned_access is not None:
            previous_lifespan = app.router.lifespan_context

            @asynccontextmanager
            async def lifespan(application):
                try:
                    if owned_access is not None:
                        owned_access.start()
                    async with previous_lifespan(application) as state:
                        yield state
                finally:
                    if owned_access is not None:
                        owned_access.close()
                    if owned_landing is not None:
                        owned_landing.close()

            app.router.lifespan_context = lifespan
            app.state.owned_landing_runtime = owned_landing
            app.state.owned_access_runtime = owned_access
        return app
    except BaseException:
        if owned_access is not None:
            owned_access.close()
        if owned_landing is not None:
            owned_landing.close()
        raise


def main(
    *,
    execution_registry=None,
    artifact_broker=None,
    snapshot_broker=None,
    landing_service=None,
    product_evidence=None,
    access_sources=None,
    access_destinations=None,
    worker_factory=None,
    worker_store=None,
    native_workflow_port_factory=None,
) -> int:
    settings = FactorySettings.from_environment()
    packet_boundary = None
    if (settings.execution_enabled and worker_factory is None
            and execution_registry is None and artifact_broker is None and snapshot_broker is None):
        # A server that enables execution holds the trusted brokers. No fake broker serves a request.
        from .launcher import LauncherError, trusted_dependencies_from_environment
        try:
            execution_registry, artifact_broker, snapshot_broker, packet_boundary = (
                trusted_dependencies_from_environment(server_settings=settings)
            )
        except LauncherError as exc:
            raise ServerError(f"trusted execution dependencies are unavailable: {exc}") from exc
    profile = tuple(os.environ.get(f"FACTORY_PRODUCT_{name}", "") for name in
                    ("REPOSITORY_ROOT", "REPOSITORY", "ROOT_TASK", "TARGET", "CHILD_TASKS"))
    if any(profile) and not all(profile[:4]):
        raise ServerError("incomplete Factory product lifecycle profile")
    workflow = tuple(os.environ.get(f"FACTORY_WORKFLOW_{name}", "") for name in
                     ("ROOT", "REPOSITORY", "ROOT_TASK"))
    if any(workflow) and (not all(workflow) or not Path(workflow[0]).is_absolute()):
        raise ServerError("incomplete Factory root workflow profile")
    if all(workflow) and not callable(native_workflow_port_factory):
        raise ServerError("native workflow runtime unavailable")
    t03_pdf = os.environ.get("FACTORY_CLAW_T03_BOOTSTRAP_PDF")
    t03_session = os.environ.get("FACTORY_CLAW_T03_BOOTSTRAP_SESSION")
    if bool(t03_pdf) != bool(t03_session):
        raise ServerError("incomplete isolated T03 PDF configuration")
    try:
        t03_session_id = UUID(t03_session) if t03_session else None
    except ValueError as exc:
        raise ServerError("invalid isolated T03 session ID") from exc
    app = build_app(
        settings,
        **({"t03_pdf_bytes": _read_private_file(Path(t03_pdf), 4_194_304),
            "t03_session_id": t03_session_id} if t03_pdf else {}),
        execution_registry=execution_registry,
        artifact_broker=artifact_broker,
        snapshot_broker=snapshot_broker,
        landing_service=landing_service,
        **({"packet_boundary": packet_boundary} if packet_boundary is not None else {}),
        **({"workflow_root": Path(workflow[0]), "workflow_repository": workflow[1],
            "workflow_product_root": workflow[2],
            "native_workflow_port": native_workflow_port_factory(Path(workflow[0]))} if all(workflow) else {}),
        **({"worker_factory": worker_factory, "worker_store": worker_store}
           if worker_factory is not None or worker_store is not None else {}),
        **({"product_profile": profile, "product_evidence": product_evidence} if any(profile) else {}),
        **({'access_sources': access_sources, 'access_destinations': access_destinations}
           if access_sources is not None or access_destinations is not None else {}),
    )
    listener = None
    try:
        if worker_factory is not None:
            return run_worker_foreground(app.state.worker_process)
        listener = prepare_unix_socket(settings.socket_path)
        config = uvicorn.Config(app, access_log=False, log_config=None, server_header=False)
        uvicorn.Server(config).run(sockets=[listener])
    finally:
        try:
            if listener is not None:
                listener.close()
        finally:
            try:
                # Cleanup must not depend on the application object being a FastAPI instance: an
                # unguarded app.state lookup here raised AttributeError inside `finally` and replaced the
                # real startup outcome with a teardown error.
                owned_landing = getattr(getattr(app, "state", None), "owned_landing_runtime", None)
                owned_access = getattr(getattr(app, "state", None), "owned_access_runtime", None)
                if owned_access is not None:
                    owned_access.close()
                if owned_landing is not None:
                    owned_landing.close()
            finally:
                try:
                    if listener is not None and stat.S_ISSOCK(settings.socket_path.lstat().st_mode):
                        settings.socket_path.unlink()
                except FileNotFoundError:
                    pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
