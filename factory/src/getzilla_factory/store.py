from __future__ import annotations

from contextlib import contextmanager, nullcontext
import asyncio
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import time
import uuid

from .contracts import HEX64, ContractError, M0AuthorityV1, TaskIntakeV1, canonical_digest, canonical_json
from .decision_contracts import DecisionRecordV1
from .result_contracts import ResultEnvelopeV2, ordinary_result_wire
from .result_dispatch import DispatchClaim, DispatchOutcome
from .brokers import (
    ArtifactProposal,
    BrokerError,
    NoteProposal,
    ProposalBroker,
    ProposalContext,
    TerminalProposal,
    UsageProposal,
    UsageProposalV2,
    proposal_idempotency_key,
)
from .execution_contracts import RunManifestV1, TaskPacketV1, WorkspaceResultV1, workspace_evidence_digest
from .migrations import AppliedMigration, MigrationError, discover_migrations, plan_migrations
from .models import (
    Actor,
    ExecutionGrant,
    ExecutionStage,
    FactoryAttemptV1,
    FactoryEventHistoryPageV1,
    FactoryEventV1,
    FactoryRunAttemptV1,
    FactoryRunHistoryPageV1,
    FactoryRunV1,
    FailureClass,
    LeaseGrant,
    RunRole,
    RunStatus,
    TaskProjection,
    TaskStatus,
)
from .protocol import CanonicalEvent, PROTOCOL_VERSION, PROTOCOL_VERSION_V2
from .pricing import PriceTableV1
from .recovery import (
    ExecutionRecoveryCandidate,
    ExecutionRecoveryClaim,
    ExecutionRecoveryCursor,
    ExecutionRecoveryNotDue,
    ExecutionRecoveryPage,
)
from .semantic_bridge import (
    SemanticBridgeResult,
    SemanticExecutionBindingV1,
    SemanticValidationInputsV1,
)
from .semantic_adjudication import adjudicate
from .semantic_contracts import (
    MAX_ITEMS,
    SemanticCoverageV1,
    SemanticFindingV1,
    SemanticSubjectV1,
    SemanticVerdictV1,
    ValidatorIdentityV1,
)
from .semantic_repair import (
    RepairChildProposalV1,
    RepairChildTaskBindingV1,
    RepairLifecycleResult,
    SemanticRepairRequestV1,
    repair_child_rejection_reason,
    repair_plan_rejection_reason,
)
from .state import (
    TransitionCommand,
    TransitionOperation,
    authorize_transition,
    classify_retry,
)
from .workspace import (
    ArtifactAttestationUnavailable,
    ArtifactAttestationV1,
    WorkspaceSnapshotRequest,
    WorkspaceSnapshotV1,
)


class StoreError(RuntimeError):
    pass


class ResultReadUnavailable(StoreError):
    """Protected/unknown source facts cannot enter the legacy read DTO."""


class FenceError(StoreError):
    pass


class BudgetError(StoreError):
    pass


class AuthorityError(StoreError):
    pass


class MetricsUnavailable(StoreError):
    pass


class StoreUnavailable(StoreError):
    pass


class TransitionError(StoreError):
    pass


class IntegrityError(StoreError):
    pass


# SQLSTATE values by which PostgreSQL itself says "later": no server answer at all (the sqlstate
# is None: refused, timeout), the system is starting up, a connection failed, or the server has no
# free connection. A statement that the server canceled (57014) is not one of them: the readiness
# statements are short reads, so their timeout is a fault that no restart corrects. Every other
# answer of the server, and every fault that is not a database error, is a permanent state.
DATABASE_LATER_SQLSTATES = frozenset({"57P03", "08000", "08003", "08006", "08001", "08004", "53300"})


def database_fault(cause: BaseException | None) -> tuple[BaseException | None, bool]:
    """The database error below the wrappers of the store, and whether it says "later".

    The store answers connection faults with StoreUnavailable; that wrapper alone does not tell
    whether the environment becomes valid by itself. The decision reads the psycopg error below
    the wrappers: both ``__cause__`` and ``__context__`` of every link are followed, nearest
    first. No database error, or one that is not an OperationalError, means a permanent state.
    The text of the error is never returned.
    """
    import psycopg

    pending = [cause]
    error = None
    seen: set[int] = set()
    while pending and len(seen) < 16:
        current = pending.pop(0)
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, psycopg.Error):
            error = current
            break
        pending.extend((current.__cause__, current.__context__))
    sqlstate = getattr(error, "sqlstate", None)
    transient = isinstance(error, psycopg.OperationalError) and (
        sqlstate is None or str(sqlstate) in DATABASE_LATER_SQLSTATES)
    return error, transient


@dataclass(frozen=True)
class ResultAdmission:
    envelope_digest: str
    created: bool
    outbox_created: bool


def _validate_capability_session(cursor, capability_role: str, label: str) -> None:
    checks = _capability_session_checks(cursor.connection.info.server_version, capability_role, label)
    rows = None
    while True:
        try:
            query, parameters = checks.send(rows)
        except StopIteration:
            return
        cursor.execute(query, parameters)
        rows = cursor.fetchall()


async def _validate_capability_session_async(cursor, capability_role: str, label: str) -> None:
    checks = _capability_session_checks(cursor.connection.info.server_version, capability_role, label)
    rows = None
    while True:
        try:
            query, parameters = checks.send(rows)
        except StopIteration:
            return
        await cursor.execute(query, parameters)
        rows = await cursor.fetchall()


def _capability_session_checks(server_version, capability_role: str, label: str):
    rows = yield (
        """SELECT rolcanlogin,rolinherit,rolsuper,rolcreaterole,rolcreatedb,
        rolreplication,rolbypassrls,COALESCE(rolconfig,ARRAY[]::text[])
        FROM pg_roles WHERE rolname=session_user""",
        None,
    )
    identity = (rows[0] if rows else None)
    if identity is None or identity[:7] != (True, False, False, False, False, False, False) \
            or tuple(identity[7]) != ():
        raise StoreError(f"{label} login is not least privilege")
    if server_version >= 160000:
        rows = yield (
            """SELECT r.rolname,m.admin_option,m.inherit_option,m.set_option
            FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid
            JOIN pg_roles u ON u.oid=m.member WHERE u.rolname=session_user""",
            None,
        )
        membership = rows
        expected_membership = [(capability_role, False, False, True)]
    else:
        rows = yield (
            """SELECT r.rolname,m.admin_option FROM pg_auth_members m
            JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member
            WHERE u.rolname=session_user""",
            None,
        )
        membership = rows
        expected_membership = [(capability_role, False)]
    if membership != expected_membership:
        raise StoreError(f"{label} login has excess role membership")
    rows = yield (
        """SELECT rolcanlogin,rolinherit,rolsuper,rolcreaterole,rolcreatedb,
        rolreplication,rolbypassrls,COALESCE(rolconfig,ARRAY[]::text[])
        FROM pg_roles WHERE rolname=%s""",
        (capability_role,),
    )
    capability = (rows[0] if rows else None)
    expected_config = (
        ("search_path=factory, pg_catalog",) if capability_role == "factory_runtime" else ()
    )
    if capability is None or capability[:7] != (False, False, False, False, False, False, False) \
            or tuple(capability[7]) != expected_config:
        raise StoreError(f"{label} capability role is not isolated")
    rows = yield (
        """SELECT
        EXISTS(SELECT 1 FROM pg_auth_members membership
          JOIN pg_roles member ON member.oid=membership.member
          WHERE member.rolname=%s),
        ARRAY(SELECT member.rolname FROM pg_auth_members membership
          JOIN pg_roles role ON role.oid=membership.roleid
          JOIN pg_roles member ON member.oid=membership.member
          WHERE role.rolname=%s ORDER BY member.rolname),
        session_user""",
        (capability_role, capability_role),
    )
    outbound_membership, inbound_members, session_user = (rows[0] if rows else None)
    if outbound_membership or tuple(inbound_members) != (session_user,):
        raise StoreError(f"{label} capability role is not isolated")
    rows = yield (
        """WITH login AS (SELECT oid FROM pg_roles WHERE rolname=session_user)
        SELECT
          (SELECT datdba=(SELECT oid FROM login) FROM pg_database WHERE datname=current_database())
          OR EXISTS(SELECT 1 FROM pg_namespace WHERE nspowner=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_class WHERE relowner=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_proc WHERE proowner=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_type WHERE typowner=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_database d
            CROSS JOIN LATERAL aclexplode(d.datacl) a
            WHERE d.datacl IS NOT NULL AND a.grantee=(SELECT oid FROM login)
              AND NOT (
                d.datname=current_database() AND a.privilege_type='CONNECT'
                AND NOT a.is_grantable
              ))
          OR EXISTS(SELECT 1 FROM pg_namespace n
            CROSS JOIN LATERAL aclexplode(n.nspacl) a
            WHERE n.nspacl IS NOT NULL AND a.grantee=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_class c
            CROSS JOIN LATERAL aclexplode(c.relacl) a
            WHERE c.relacl IS NOT NULL AND a.grantee=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_attribute c
            CROSS JOIN LATERAL aclexplode(c.attacl) a
            WHERE c.attacl IS NOT NULL AND a.grantee=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_proc p
            CROSS JOIN LATERAL aclexplode(p.proacl) a
            WHERE p.proacl IS NOT NULL AND a.grantee=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_type t
            CROSS JOIN LATERAL aclexplode(t.typacl) a
            WHERE t.typacl IS NOT NULL AND a.grantee=(SELECT oid FROM login))
          OR EXISTS(SELECT 1 FROM pg_default_acl d
            CROSS JOIN LATERAL aclexplode(d.defaclacl) a
            WHERE d.defaclrole=(SELECT oid FROM login) OR a.grantee=(SELECT oid FROM login))""",
        None,
    )
    if (rows[0] if rows else None)[0]:
        raise StoreError(f"{label} login has direct database authority")


@dataclass(frozen=True)
class IntakeResult:
    task: TaskProjection
    created: bool


@dataclass(frozen=True)
class ReconcileResult:
    candidates: int
    repaired: int
    cursor: str | None


@dataclass(frozen=True)
class UsageResult:
    observation_id: str
    created: bool


@dataclass(frozen=True)
class TerminalizationResult:
    changed: bool
    accounting_quarantined: bool
    from_state: TaskStatus | None = None
    operation: TransitionOperation | None = None


class PostgresArtifactAttestationStore:
    """Dedicated capability boundary; its login must not inherit factory_runtime."""

    def __init__(self, database_url: str) -> None:
        if not database_url:
            raise StoreError("artifact attestor database URL is required")
        self.database_url = database_url

    def _connect(self):
        import psycopg

        connection = psycopg.connect(self.database_url, connect_timeout=5)
        try:
            with connection.cursor() as cursor:
                cursor.execute("SET search_path=pg_catalog")
                cursor.execute("SET lock_timeout='5s'; SET statement_timeout='5s'")
                _validate_capability_session(
                    cursor, "factory_artifact_attestor", "artifact attestor"
                )
                cursor.execute("SET ROLE factory_artifact_attestor")
                cursor.execute("SET search_path=pg_catalog,factory")
                cursor.execute("SELECT current_user,current_setting('search_path')")
                if cursor.fetchone() != ("factory_artifact_attestor", "pg_catalog, factory"):
                    raise StoreError("artifact attestor capability unavailable")
            return connection
        except Exception:
            connection.close()
            raise

    def readiness(self) -> dict[str, str]:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT session_user,current_user")
            session_user, current_user = cursor.fetchone()
            return {"session_user": session_user, "database_role": current_user}

    def record_artifact_attestation(
        self, attestation: ArtifactAttestationV1
    ) -> ArtifactAttestationV1 | ArtifactAttestationUnavailable:
        import psycopg

        try:
            with self._connect() as connection, connection.transaction(), connection.cursor() as cursor:
                cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
                cursor.execute(
                    "SELECT factory.execution_record_artifact_attestation(%s::jsonb)",
                    (json.dumps(attestation.to_dict(), sort_keys=True, separators=(",", ":")),),
                )
                value = cursor.fetchone()[0]
        except (psycopg.DataError, psycopg.IntegrityError) as exc:
            raise IntegrityError("database integrity violation") from exc
        except psycopg.Error:
            return ArtifactAttestationUnavailable(reason="trusted_artifact_attestation_unavailable")
        if value is None:
            return ArtifactAttestationUnavailable(reason="trusted_artifact_attestation_rejected")
        if isinstance(value, str):
            value = json.loads(value)
        try:
            return ArtifactAttestationV1.from_dict(value)
        except (TypeError, ValueError) as exc:
            raise StoreError("corrupt artifact attestation envelope") from exc


class PostgresSemanticCoordinatorStore:
    """Subject-only M6 coordinator capability with no execution or evidence writes."""

    def __init__(self, database_url: str) -> None:
        if not database_url:
            raise StoreError("semantic coordinator database URL is required")
        self.database_url = database_url

    def _connect(self):
        import psycopg

        connection = psycopg.connect(self.database_url, connect_timeout=5)
        try:
            with connection.cursor() as cursor:
                cursor.execute("SET search_path=pg_catalog")
                cursor.execute("SET lock_timeout='5s'; SET statement_timeout='5s'")
                _validate_capability_session(
                    cursor, "factory_semantic_coordinator", "semantic coordinator"
                )
                cursor.execute("SET ROLE factory_semantic_coordinator")
                cursor.execute("SET search_path=pg_catalog,factory")
                cursor.execute("SELECT current_user,current_setting('search_path')")
                if cursor.fetchone() != (
                    "factory_semantic_coordinator",
                    "pg_catalog, factory",
                ):
                    raise StoreError("semantic coordinator capability unavailable")
            return connection
        except Exception:
            connection.close()
            raise

    def readiness(self) -> dict[str, str]:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT session_user,current_user")
            session_user, current_user = cursor.fetchone()
            return {"session_user": session_user, "database_role": current_user}

    @staticmethod
    def _material(value) -> dict[str, object] | None:
        if value is None:
            return None
        if isinstance(value, str):
            value = json.loads(value)
        if not isinstance(value, dict) or set(value) != {
            "result",
            "snapshot",
            "packet",
            "manifest",
            "terminal_proposal",
            "artifact_proposals",
            "artifact_attestations",
        }:
            raise StoreError("stored semantic execution material is corrupt")
        try:
            packet_wire = dict(value["packet"])
            packet_digest = packet_wire.pop("packet_digest")
            packet = TaskPacketV1.from_dict(packet_wire)
            if packet.packet_digest != packet_digest:
                raise StoreError("stored semantic packet digest mismatch")
            manifest_wire = dict(value["manifest"])
            manifest_digest = manifest_wire.pop("manifest_digest")
            manifest = RunManifestV1.from_packet(packet, deadline=manifest_wire["deadline"])
            if manifest.to_dict() != {**manifest_wire, "manifest_digest": manifest_digest}:
                raise StoreError("stored semantic manifest mismatch")
            result = WorkspaceResultV1.from_dict(value["result"])
            snapshot = WorkspaceSnapshotV1.from_dict(value["snapshot"])
            terminal = TerminalProposal(**value["terminal_proposal"])
            artifacts = tuple(ArtifactProposal(**item) for item in value["artifact_proposals"])
            attestations = tuple(
                ArtifactAttestationV1.from_dict(item)
                for item in value["artifact_attestations"]
            )
            if (
                result.task_id != packet.task_id
                or result.run_id != packet.run_id
                or result.task_packet_digest != packet.packet_digest
                or result.run_manifest_digest != manifest.manifest_digest
                or snapshot.repository_id != packet.repository_id
                or snapshot.workspace_handle != packet.workspace_handle
                or snapshot.input_head_sha != packet.authority.exact_head_sha
                or snapshot.result_head_sha != result.exact_head_sha
                or snapshot.workspace_snapshot_digest != result.workspace_snapshot_digest
                or terminal.idempotency_key != proposal_idempotency_key(terminal)
                or terminal.idempotency_key != result.terminal_proposal_digest
            ):
                raise StoreError("stored semantic execution material binding mismatch")
            return {
                "packet": packet,
                "manifest": manifest,
                "snapshot": snapshot,
                "result": result,
                "terminal_proposal": terminal,
                "artifact_proposals": artifacts,
                "artifact_attestations": attestations,
            }
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, StoreError):
                raise
            raise StoreError("stored semantic execution material is corrupt") from exc

    def execution_material(
        self, task_id: str, workspace_result_digest: str
    ) -> dict[str, object]:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("SET statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_execution_material(%s,%s)",
                (task_id, workspace_result_digest),
            )
            material = self._material(cursor.fetchone()[0])
        if material is None:
            raise KeyError(workspace_result_digest)
        result = material["result"]
        if not isinstance(result, WorkspaceResultV1) or (
            result.task_id != task_id
            or result.workspace_result_digest != workspace_result_digest
        ):
            raise StoreError("requested semantic execution material mismatch")
        return material

    @staticmethod
    def _record(value) -> SemanticBridgeResult | None:
        if value is None:
            return None
        if isinstance(value, str):
            value = json.loads(value)
        expected = {
            "envelope_digest",
            "binding_digest",
            "validation_inputs_digest",
            "subject_digest",
            "binding",
            "validation_inputs",
            "subject",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise StoreError("stored semantic subject record is corrupt")
        try:
            binding = SemanticExecutionBindingV1.from_dict(value["binding"])
            validation_inputs = SemanticValidationInputsV1.from_dict(
                value["validation_inputs"]
            )
            subject = SemanticSubjectV1.from_dict(value["subject"])
            record = SemanticBridgeResult(binding, validation_inputs, subject)
        except (TypeError, ValueError) as exc:
            raise StoreError("stored semantic subject record is corrupt") from exc
        if (
            value["binding_digest"] != binding.digest
            or value["validation_inputs_digest"] != validation_inputs.digest
            or value["subject_digest"] != subject.digest
            or value["envelope_digest"] != record.envelope_digest
            or validation_inputs.workspace_result_digest
            != binding.workspace_result_digest
            or subject.deterministic_evidence_digest != binding.digest
            or subject.holdout_evidence_digest
            != validation_inputs.holdout_evidence_digest
            or subject.review_evidence_digest
            != validation_inputs.review_evidence_digest
            or subject.original_writer_id != binding.owner
            or subject.original_writer_context_digest
            != validation_inputs.original_writer_context_digest
        ):
            raise StoreError("stored semantic subject digest mismatch")
        return record

    def publish_subject(
        self,
        material: dict[str, object],
        record: SemanticBridgeResult,
        *,
        idempotency_key: str,
    ) -> SemanticBridgeResult:
        packet = material.get("packet")
        if not isinstance(packet, TaskPacketV1) or not isinstance(
            record, SemanticBridgeResult
        ):
            raise StoreError("semantic publication material is invalid")
        binding_document = {
            "contract": "adaptive-factory.semantic-execution-binding/v1",
            **record.binding.to_dict(),
        }
        inputs_document = {
            "contract": "adaptive-factory.semantic-validation-inputs/v1",
            **record.validation_inputs.to_dict(),
        }
        envelope_document = {
            "contract": "adaptive-factory.semantic-subject-envelope/v1",
            "binding_digest": record.binding.digest,
            "validation_inputs_digest": record.validation_inputs.digest,
            "subject_digest": record.subject.digest,
        }
        authority_document = {
            "contract": "adaptive-factory.semantic-authority-binding/v1",
            "authority": packet.to_dict(include_digest=False)["authority"],
        }
        authority_digest = canonical_digest(authority_document)
        if (
            record.subject.authority_digest != authority_digest
            or record.binding.task_packet_digest != packet.packet_digest
        ):
            raise StoreError("semantic publication authority mismatch")
        request_document = {
            "contract": "adaptive-factory.semantic-subject-publication/v1",
            "idempotency_key": idempotency_key,
            "binding_digest": record.binding.digest,
            "validation_inputs_digest": record.validation_inputs.digest,
            "subject_digest": record.subject.digest,
            "envelope_digest": record.envelope_digest,
        }

        def encoded(document: dict[str, object]) -> str:
            return canonical_json(document).decode("utf-8")

        request_canonical = encoded(request_document)
        binding_canonical = encoded(binding_document)
        inputs_canonical = encoded(inputs_document)
        subject_canonical = encoded(record.subject.to_dict())
        envelope_canonical = encoded(envelope_document)
        authority_canonical = encoded(authority_document)
        with self._connect() as connection, connection.transaction(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_publish_subject(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    idempotency_key,
                    canonical_digest(request_document),
                    request_canonical,
                    record.binding.digest,
                    binding_canonical,
                    record.validation_inputs.digest,
                    inputs_canonical,
                    record.subject.digest,
                    subject_canonical,
                    record.envelope_digest,
                    envelope_canonical,
                    authority_digest,
                    authority_canonical,
                ),
            )
            response = cursor.fetchone()[0]
        if isinstance(response, str):
            response = json.loads(response)
        if response != envelope_document:
            raise StoreError("semantic subject publication rejected")
        return record

    def subject_by_digest(
        self, task_id: str, subject_digest: str
    ) -> SemanticBridgeResult:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("SET statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_subject_by_digest(%s,%s)",
                (task_id, subject_digest),
            )
            record = self._record(cursor.fetchone()[0])
        if record is None:
            raise KeyError(subject_digest)
        if (
            record.binding.task_id != task_id
            or record.subject.digest != subject_digest
        ):
            raise StoreError("requested semantic subject mismatch")
        return record

    def create_assignment(
        self,
        subject: SemanticSubjectV1,
        validator: ValidatorIdentityV1,
        *,
        idempotency_key: str,
    ) -> dict[str, str]:
        if not isinstance(subject, SemanticSubjectV1) or not isinstance(
            validator, ValidatorIdentityV1
        ):
            raise StoreError("semantic assignment input is invalid")
        validator.validate_for(subject)
        assignment_document = {
            "schema_version": 1,
            "subject_digest": subject.digest,
            "validator": validator.to_dict(),
        }
        assignment_digest = canonical_digest(assignment_document)
        request_document = {
            "contract": "adaptive-factory.semantic-assignment-command/v1",
            "idempotency_key": idempotency_key,
            "assignment_digest": assignment_digest,
            "subject_digest": subject.digest,
        }
        request_canonical = canonical_json(request_document).decode("utf-8")
        assignment_canonical = canonical_json(assignment_document).decode("utf-8")
        with self._connect() as connection, connection.transaction(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_create_assignment(%s,%s,%s,%s,%s)",
                (
                    idempotency_key,
                    canonical_digest(request_document),
                    request_canonical,
                    assignment_digest,
                    assignment_canonical,
                ),
            )
            response = cursor.fetchone()[0]
        if isinstance(response, str):
            response = json.loads(response)
        expected = {
            "assignment_digest": assignment_digest,
            "subject_digest": subject.digest,
            "validator_id": validator.validator_id,
        }
        if response != expected:
            raise StoreError("semantic assignment rejected")
        return expected

    @staticmethod
    def _verdict_record(value) -> dict[str, object] | None:
        if value is None:
            return None
        if isinstance(value, str):
            value = json.loads(value)
        expected_keys = {
            "verdict_digest",
            "evidence_set_digest",
            "subject_digest",
            "verdict",
        }
        if not isinstance(value, dict) or set(value) != expected_keys:
            raise StoreError("stored semantic verdict is corrupt")
        try:
            verdict = SemanticVerdictV1.from_dict(value["verdict"])
        except (TypeError, ValueError) as exc:
            raise StoreError("stored semantic verdict is corrupt") from exc
        if (
            value["verdict_digest"] != verdict.digest
            or value["subject_digest"] != verdict.subject_digest
            or not isinstance(value["evidence_set_digest"], str)
            or not HEX64.fullmatch(value["evidence_set_digest"])
        ):
            raise StoreError("stored semantic verdict digest mismatch")
        return {
            "verdict_digest": verdict.digest,
            "evidence_set_digest": value["evidence_set_digest"],
            "subject_digest": verdict.subject_digest,
            "verdict": verdict.to_dict(),
        }

    def verdict_by_subject(
        self, task_id: str, subject_digest: str
    ) -> dict[str, object]:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("SET statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_verdict_by_subject(%s,%s)",
                (task_id, subject_digest),
            )
            record = self._verdict_record(cursor.fetchone()[0])
        if record is None:
            raise KeyError(subject_digest)
        if record["subject_digest"] != subject_digest:
            raise StoreError("requested semantic verdict mismatch")
        return record

    def request_repair(
        self,
        task_id: str,
        repair_request: SemanticRepairRequestV1,
        *,
        idempotency_key: str,
    ) -> RepairLifecycleResult:
        if not isinstance(repair_request, SemanticRepairRequestV1):
            raise StoreError("semantic repair request is invalid")
        request_document = {
            "contract": "adaptive-factory.semantic-repair-command/v1",
            "idempotency_key": idempotency_key,
            "task_id": task_id,
            "repair_request": repair_request.to_dict(),
        }
        request_digest = canonical_digest(request_document)
        request_canonical = canonical_json(request_document).decode("utf-8")
        with self._connect() as connection, connection.transaction(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_plan_repair(%s,%s,%s,%s)",
                (idempotency_key, request_digest, request_canonical, task_id),
            )
            response = cursor.fetchone()[0]
        if isinstance(response, str):
            try:
                response = json.loads(response)
            except json.JSONDecodeError as exc:
                raise StoreError("stored semantic repair result is corrupt") from exc
        rejection = repair_plan_rejection_reason(response)
        if rejection is not None:
            raise StoreError(f"semantic repair plan rejected: {rejection}")
        if response is None:
            # A pre-022 database still uses SQL NULL for planning refusals.
            raise StoreError("semantic repair plan rejected: store_returned_null")
        try:
            result = RepairLifecycleResult.from_dict(response)
        except (TypeError, ValueError) as exc:
            raise StoreError("stored semantic repair result is corrupt") from exc
        if (
            result.subject_digest != repair_request.subject_digest
            or result.verdict_digest != repair_request.verdict_digest
            or result.cycle != repair_request.requested_cycle
        ):
            raise StoreError("stored semantic repair result binding mismatch")
        if result.decision == "repair":
            child = result.child_proposal
            directive = result.directive
            if (
                child is None
                or directive is None
                or child.parent_task_id != task_id
                or child.parent_workspace_result_digest
                != repair_request.expected_workspace_result_digest
                or child.parent_fence != repair_request.expected_fence
                or child.parent_exact_head_sha != repair_request.expected_head_sha
                or child.writer_id != repair_request.writer_id
                or child.context_digest != repair_request.context_digest
                or child.exact_base_sha != repair_request.expected_base_sha
                or child.architecture_digest
                != repair_request.expected_architecture_digest
                or child.authority_digest != repair_request.expected_authority_digest
                or child.diff_digest != repair_request.expected_diff_digest
                or child.previous_child_proposal_digest
                != repair_request.previous_child_proposal_digest
                or directive.exact_head_sha != repair_request.expected_head_sha
            ):
                raise StoreError("stored semantic repair child binding mismatch")
        elif (
            result.escalation is None
            or result.escalation.request_digest != request_digest
        ):
            raise StoreError("stored semantic repair escalation binding mismatch")
        return result

    def bind_repair_child(
        self, binding: RepairChildTaskBindingV1
    ) -> RepairChildTaskBindingV1:
        if not isinstance(binding, RepairChildTaskBindingV1):
            raise StoreError("semantic repair child binding is invalid")
        canonical = canonical_json(binding.to_dict()).decode("utf-8")
        with self._connect() as connection, connection.transaction(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_bind_repair_child(%s,%s)",
                (binding.digest, canonical),
            )
            response = cursor.fetchone()[0]
        if isinstance(response, str):
            response = json.loads(response)
        rejection = repair_child_rejection_reason(response)
        if rejection is not None:
            # The guard in factory.semantic_bind_repair_child that refused this bind is
            # named by resource 021, so a deadline, freshness or precondition refusal is
            # no longer reported as a data-shape failure.
            raise StoreError(f"semantic repair child binding rejected: {rejection}")
        if response is None:
            # Only a store whose schema predates resource 021 can still answer a
            # refusal with a bare SQL NULL. The payload is not at fault there, and
            # calling it malformed would repeat the misdiagnosis #155 removes.
            raise StoreError(
                "semantic repair child binding rejected: store_returned_null"
            )
        try:
            persisted = RepairChildTaskBindingV1.from_dict(response)
        except (TypeError, ValueError) as exc:
            raise StoreError(
                "semantic repair child binding payload is malformed"
            ) from exc
        if persisted != binding or persisted.digest != binding.digest:
            raise StoreError("semantic repair child binding mismatch")
        return persisted


class _PostgresSemanticRoleStore:
    capability_role = ""
    capability_label = "semantic"

    def __init__(self, database_url: str) -> None:
        if not database_url:
            raise StoreError(f"{self.capability_label} database URL is required")
        self.database_url = database_url

    def _connect(self):
        import psycopg

        connection = psycopg.connect(self.database_url, connect_timeout=5)
        try:
            with connection.cursor() as cursor:
                cursor.execute("SET search_path=pg_catalog")
                cursor.execute("SET lock_timeout='5s'; SET statement_timeout='5s'")
                _validate_capability_session(
                    cursor, self.capability_role, self.capability_label
                )
                cursor.execute(f"SET ROLE {self.capability_role}")
                cursor.execute("SET search_path=pg_catalog,factory")
                cursor.execute("SELECT current_user,current_setting('search_path')")
                if cursor.fetchone() != (
                    self.capability_role,
                    "pg_catalog, factory",
                ):
                    raise StoreError(f"{self.capability_label} capability unavailable")
            return connection
        except Exception:
            connection.close()
            raise


class PostgresSemanticValidatorStore(_PostgresSemanticRoleStore):
    capability_role = "factory_semantic_validator"
    capability_label = "semantic validator"

    @staticmethod
    def _identity_document(finding: SemanticFindingV1) -> dict[str, object]:
        return {
            "contract": "adaptive-factory.semantic-finding-identity/v1",
            "requirement": finding.requirement.to_dict(),
            "severity": finding.severity,
            "category": finding.category,
            "rule_id": finding.rule_id,
        }

    def append_evidence(
        self,
        subject_digest: str,
        assignment_digest: str,
        findings: tuple[SemanticFindingV1, ...],
        coverage: SemanticCoverageV1,
        *,
        idempotency_key: str,
    ) -> dict[str, object]:
        if (
            not isinstance(findings, tuple)
            or len(findings) > MAX_ITEMS
            or not isinstance(coverage, SemanticCoverageV1)
            or coverage.subject_digest != subject_digest
            or any(
                not isinstance(value, SemanticFindingV1)
                or value.subject_digest != subject_digest
                or value.validator != coverage.validator
                for value in findings
            )
        ):
            raise StoreError("semantic evidence input is invalid")
        finding_values = tuple(sorted(findings, key=lambda value: value.digest))
        if len({value.digest for value in finding_values}) != len(finding_values):
            raise StoreError("semantic finding digest is duplicated")
        evidence_document = {
            "contract": "adaptive-factory.semantic-evidence-submission/v1",
            "subject_digest": subject_digest,
            "assignment_digest": assignment_digest,
            "findings": [
                {
                    "finding_digest": value.digest,
                    "identity_digest": value.identity_digest,
                    "canonical": canonical_json(value.to_dict()).decode("utf-8"),
                    "identity_canonical": canonical_json(
                        self._identity_document(value)
                    ).decode("utf-8"),
                }
                for value in finding_values
            ],
            "coverage": {
                "coverage_digest": coverage.digest,
                "canonical": canonical_json(coverage.to_dict()).decode("utf-8"),
            },
        }
        evidence_set_digest = canonical_digest(evidence_document)
        request_document = {
            "contract": "adaptive-factory.semantic-evidence-command/v1",
            "idempotency_key": idempotency_key,
            "assignment_digest": assignment_digest,
            "evidence_set_digest": evidence_set_digest,
        }
        request_canonical = canonical_json(request_document).decode("utf-8")
        evidence_canonical = canonical_json(evidence_document).decode("utf-8")
        with self._connect() as connection, connection.transaction(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_append_evidence(%s,%s,%s,%s,%s,%s,%s)",
                (
                    idempotency_key,
                    canonical_digest(request_document),
                    request_canonical,
                    subject_digest,
                    assignment_digest,
                    evidence_set_digest,
                    evidence_canonical,
                ),
            )
            response = cursor.fetchone()[0]
        if isinstance(response, str):
            response = json.loads(response)
        expected = {
            "evidence_set_digest": evidence_set_digest,
            "subject_digest": subject_digest,
            "assignment_digest": assignment_digest,
            "finding_digests": [value.digest for value in finding_values],
            "coverage_digest": coverage.digest,
        }
        if response != expected:
            raise StoreError("semantic evidence publication rejected")
        return expected


class PostgresSemanticAdjudicatorStore(_PostgresSemanticRoleStore):
    capability_role = "factory_semantic_adjudicator"
    capability_label = "semantic adjudicator"

    @staticmethod
    def _material(value) -> dict[str, object] | None:
        if value is None:
            return None
        if isinstance(value, str):
            value = json.loads(value)
        if not isinstance(value, dict) or set(value) != {
            "subject_digest",
            "subject",
            "assignments",
            "findings",
            "coverages",
        }:
            raise StoreError("stored semantic adjudication material is corrupt")
        try:
            root = SemanticSubjectV1.from_dict(value["subject"])
            if value["subject_digest"] != root.digest:
                raise StoreError("stored semantic subject digest mismatch")
            assignment_records = value["assignments"]
            finding_records = value["findings"]
            coverage_records = value["coverages"]
            if (
                not isinstance(assignment_records, list)
                or not 1 <= len(assignment_records) <= MAX_ITEMS
                or not isinstance(finding_records, list)
                or len(finding_records) > MAX_ITEMS
                or not isinstance(coverage_records, list)
                or len(coverage_records) > MAX_ITEMS
            ):
                raise StoreError("stored semantic evidence set is invalid")

            assignment_bodies: dict[str, dict[str, object]] = {}
            assignment_validators: dict[str, ValidatorIdentityV1] = {}
            assignment_order: list[str] = []
            for record in assignment_records:
                if not isinstance(record, dict) or set(record) != {
                    "assignment_digest",
                    "body",
                }:
                    raise StoreError("stored semantic assignment is corrupt")
                digest = record["assignment_digest"]
                body = record["body"]
                if (
                    not isinstance(digest, str)
                    or not HEX64.fullmatch(digest)
                    or not isinstance(body, dict)
                    or set(body) != {"schema_version", "subject_digest", "validator"}
                    or body["schema_version"] != 1
                    or body["subject_digest"] != root.digest
                    or canonical_digest(body) != digest
                    or digest in assignment_bodies
                ):
                    raise StoreError("stored semantic assignment digest mismatch")
                proof = ValidatorIdentityV1.from_dict(body["validator"])
                proof.validate_for(root)
                assignment_order.append(digest)
                assignment_bodies[digest] = body
                assignment_validators[digest] = proof
            if assignment_order != sorted(assignment_order):
                raise StoreError("stored semantic assignments are not canonical")

            findings_by_assignment = {digest: [] for digest in assignment_order}
            finding_values: list[SemanticFindingV1] = []
            finding_order: list[str] = []
            for record in finding_records:
                if not isinstance(record, dict) or set(record) != {
                    "finding_digest",
                    "assignment_digest",
                    "body",
                }:
                    raise StoreError("stored semantic finding is corrupt")
                digest = record["finding_digest"]
                assignment_digest = record["assignment_digest"]
                finding = SemanticFindingV1.from_dict(record["body"])
                finding.validate_for(root)
                if (
                    digest != finding.digest
                    or assignment_digest not in assignment_bodies
                    or finding.validator != assignment_validators[assignment_digest]
                    or digest in finding_order
                ):
                    raise StoreError("stored semantic finding digest mismatch")
                finding_order.append(digest)
                finding_values.append(finding)
                findings_by_assignment[assignment_digest].append(digest)
            if finding_order != sorted(finding_order):
                raise StoreError("stored semantic findings are not canonical")

            coverage_by_assignment: dict[str, str] = {}
            coverage_values: list[SemanticCoverageV1] = []
            coverage_order: list[str] = []
            for record in coverage_records:
                if not isinstance(record, dict) or set(record) != {
                    "coverage_digest",
                    "assignment_digest",
                    "body",
                }:
                    raise StoreError("stored semantic coverage is corrupt")
                digest = record["coverage_digest"]
                assignment_digest = record["assignment_digest"]
                coverage = SemanticCoverageV1.from_dict(record["body"])
                coverage.validate_for(root)
                if (
                    digest != coverage.digest
                    or assignment_digest not in assignment_bodies
                    or coverage.validator != assignment_validators[assignment_digest]
                    or assignment_digest in coverage_by_assignment
                ):
                    raise StoreError("stored semantic coverage digest mismatch")
                coverage_order.append(digest)
                coverage_values.append(coverage)
                coverage_by_assignment[assignment_digest] = digest
            if coverage_order != sorted(coverage_order) or set(coverage_by_assignment) != set(
                assignment_bodies
            ):
                raise StoreError("stored semantic coverage set is incomplete")

            evidence_set = {
                "contract": "adaptive-factory.semantic-adjudication-evidence-set/v1",
                "subject_digest": root.digest,
                "assignments": [
                    {
                        "assignment_digest": digest,
                        "finding_digests": findings_by_assignment[digest],
                        "coverage_digest": coverage_by_assignment[digest],
                    }
                    for digest in assignment_order
                ],
            }
            return {
                "subject": root,
                "findings": tuple(finding_values),
                "coverages": tuple(coverage_values),
                "evidence_set": evidence_set,
                "evidence_set_digest": canonical_digest(evidence_set),
                "assignment_bodies": assignment_bodies,
            }
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, StoreError):
                raise
            raise StoreError("stored semantic adjudication material is corrupt") from exc

    def adjudication_material(
        self, task_id: str, subject_digest: str
    ) -> dict[str, object]:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("SET statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_adjudication_material(%s,%s)",
                (task_id, subject_digest),
            )
            material = self._material(cursor.fetchone()[0])
        if material is None:
            raise KeyError(subject_digest)
        root = material["subject"]
        if not isinstance(root, SemanticSubjectV1) or root.digest != subject_digest:
            raise StoreError("requested semantic adjudication material mismatch")
        return material

    def append_verdict(
        self,
        material: dict[str, object],
        verdict: SemanticVerdictV1,
        *,
        idempotency_key: str,
    ) -> dict[str, object]:
        root = material.get("subject")
        findings = material.get("findings")
        coverages = material.get("coverages")
        evidence_set = material.get("evidence_set")
        evidence_set_digest = material.get("evidence_set_digest")
        if (
            not isinstance(root, SemanticSubjectV1)
            or not isinstance(findings, tuple)
            or not isinstance(coverages, tuple)
            or not isinstance(evidence_set, dict)
            or evidence_set_digest != canonical_digest(evidence_set)
            or not isinstance(verdict, SemanticVerdictV1)
            or verdict != adjudicate(root, findings, coverages)
        ):
            raise StoreError("semantic verdict input is invalid")
        request_document = {
            "contract": "adaptive-factory.semantic-adjudication-command/v1",
            "idempotency_key": idempotency_key,
            "subject_digest": root.digest,
            "evidence_set_digest": evidence_set_digest,
            "verdict_digest": verdict.digest,
        }
        request_canonical = canonical_json(request_document).decode("utf-8")
        evidence_canonical = canonical_json(evidence_set).decode("utf-8")
        verdict_canonical = canonical_json(verdict.to_dict()).decode("utf-8")
        with self._connect() as connection, connection.transaction(), connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.semantic_append_verdict(%s,%s,%s,%s,%s,%s,%s)",
                (
                    idempotency_key,
                    canonical_digest(request_document),
                    request_canonical,
                    evidence_set_digest,
                    evidence_canonical,
                    verdict.digest,
                    verdict_canonical,
                ),
            )
            response = PostgresSemanticCoordinatorStore._verdict_record(
                cursor.fetchone()[0]
            )
        expected = {
            "verdict_digest": verdict.digest,
            "evidence_set_digest": evidence_set_digest,
            "subject_digest": root.digest,
            "verdict": verdict.to_dict(),
        }
        if response != expected:
            raise StoreError("semantic verdict publication rejected")
        return expected


class PostgresFactoryStore:
    _CONNECT_TIMEOUT_SECONDS = 5
    _MUTATION_LOCK_TIMEOUT = "5s"
    _MUTATION_STATEMENT_TIMEOUT = "5s"
    _CAPABILITY_ROLE = "factory_runtime"
    _CAPABILITY_LABEL = "runtime"
    _RECONCILIATION_TIMEOUT_SECONDS = 5.0
    _RECONCILIATION_COMMIT_RESERVE_SECONDS = 0.1

    @staticmethod
    def _apply_task_transition(
        cursor,
        task_id: str,
        current: TaskStatus,
        target: TaskStatus,
        command: TransitionCommand,
        *,
        clear_current: bool = False,
        current_run_id: str | None = None,
        current_fence: int | None = None,
        terminal: bool = False,
        accounting_blocked: bool | None = None,
    ) -> TaskStatus:
        """Authorize and mutate a task row already locked by the caller.

        Lease-closing callers must keep the global capacity-to-task lock order, so
        this primitive deliberately does not acquire a lock of its own.
        """
        set_current = current_run_id is not None or current_fence is not None
        if clear_current and set_current:
            raise StoreError("task transition cannot clear and set a lease")
        if set_current and (current_run_id is None or current_fence is None):
            raise StoreError("task transition requires a complete lease pointer")
        decision = authorize_transition(current, target, command)
        if decision.code != "allowed":
            raise TransitionError("task transition denied")
        update_accounting = accounting_blocked is not None
        cursor.execute(
            """UPDATE factory.tasks SET state=%s,
            current_run_id=CASE WHEN %s::boolean THEN NULL::uuid
              WHEN %s::boolean THEN %s::uuid ELSE current_run_id END,
            current_fence=CASE WHEN %s::boolean THEN NULL::bigint
              WHEN %s::boolean THEN %s::bigint ELSE current_fence END,
            terminal_at=CASE WHEN %s::boolean THEN clock_timestamp() ELSE terminal_at END,
            accounting_blocked=CASE WHEN %s::boolean THEN %s::boolean ELSE accounting_blocked END,
            updated_at=clock_timestamp()
            WHERE task_id=%s AND state=%s RETURNING state""",
            (
                target.value,
                clear_current,
                set_current,
                current_run_id,
                clear_current,
                set_current,
                current_fence,
                terminal,
                update_accounting,
                accounting_blocked if accounting_blocked is not None else False,
                task_id,
                current.value,
            ),
        )
        row = cursor.fetchone()
        if row is None:
            raise StoreError("locked task state changed during transition")
        return current

    def __init__(self, database_url: str, *, workflow_boundary=None, workflow_root=None, workflow_repository=None,
                 workflow_product_root=None, t03_pdf_bytes: bytes | None = None,
                 t03_session_id: uuid.UUID | None = None) -> None:
        if not database_url:
            raise StoreError("database URL is required")
        self.database_url = database_url
        if workflow_root is not None:
            from .workflow import NativeWorkflowBoundary
            if workflow_boundary is not None or not workflow_repository:
                raise StoreError("workflow native configuration is ambiguous")
            workflow_boundary = NativeWorkflowBoundary(
                workflow_root, workflow_repository, verify_authority=self._verify_m0_authority,
                product_root=workflow_product_root,
            )
        elif workflow_product_root is not None:
            raise StoreError("workflow product root requires native configuration")
        self.workflow_boundary = workflow_boundary
        self._t03_session_id = t03_session_id
        self._t03_pdf_sha256 = (
            hashlib.sha256(t03_pdf_bytes).hexdigest()
            if t03_pdf_bytes and t03_pdf_bytes.startswith(b"%PDF-")
            else None
        )

    def _connect(
        self,
        *,
        connect_timeout: int | None = None,
        lock_timeout: str | None = None,
        statement_timeout: str | None = None,
        transaction_timeout: str | None = None,
    ):
        import psycopg

        connect_timeout = connect_timeout or self._CONNECT_TIMEOUT_SECONDS
        lock_timeout = lock_timeout or self._MUTATION_LOCK_TIMEOUT
        statement_timeout = statement_timeout or self._MUTATION_STATEMENT_TIMEOUT
        connection = None
        try:
            options = (
                f"-c lock_timeout={lock_timeout} "
                f"-c statement_timeout={statement_timeout}"
            )
            connection = psycopg.connect(
                self.database_url,
                connect_timeout=connect_timeout,
                options=options,
            )
            if transaction_timeout is not None:
                if connection.info.server_version < 170000:
                    raise StoreError("execution recovery requires PostgreSQL 17")
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT set_config('transaction_timeout',%s,false)",
                        (transaction_timeout,),
                    )
            with connection.cursor() as cursor:
                cursor.execute("SET search_path=pg_catalog")
                _validate_capability_session(
                    cursor, self._CAPABILITY_ROLE, self._CAPABILITY_LABEL
                )
                if self._CAPABILITY_ROLE == "factory_runtime":
                    cursor.execute("SET ROLE factory_runtime")
                elif self._CAPABILITY_ROLE == "factory_result_dispatcher":
                    cursor.execute("SET ROLE factory_result_dispatcher")
                else:
                    raise StoreError("unknown database capability")
                cursor.execute("SET search_path=pg_catalog,factory")
                cursor.execute("SELECT current_user,current_setting('search_path')")
                if cursor.fetchone() != (self._CAPABILITY_ROLE, "pg_catalog, factory"):
                    raise StoreError(f"{self._CAPABILITY_LABEL} capability unavailable")
        except (
            psycopg.InterfaceError,
            psycopg.OperationalError,
            psycopg.errors.LockNotAvailable,
            psycopg.errors.QueryCanceled,
            psycopg.errors.TransactionTimeout,
        ) as exc:
            if connection is not None:
                connection.close()
            raise StoreUnavailable("database unavailable") from exc
        except Exception:
            if connection is not None:
                connection.close()
            raise
        return connection

    def _set_transaction_bounds(
        self,
        cursor,
        *,
        lock_timeout: str | None = None,
        statement_timeout: str | None = None,
        transaction_timeout: str | None = None,
    ) -> None:
        bounds = (
            lock_timeout or self._MUTATION_LOCK_TIMEOUT,
            statement_timeout or self._MUTATION_STATEMENT_TIMEOUT,
        )
        if transaction_timeout is None:
            cursor.execute(
                "SELECT set_config('lock_timeout',%s,true),"
                "set_config('statement_timeout',%s,true)",
                bounds,
            )
        else:
            cursor.execute(
                "SELECT set_config('lock_timeout',%s,true),"
                "set_config('statement_timeout',%s,true),"
                "set_config('transaction_timeout',%s,true)",
                (*bounds, transaction_timeout),
            )

    @contextmanager
    def _transaction(
        self,
        *,
        connect_timeout: int | None = None,
        lock_timeout: str | None = None,
        statement_timeout: str | None = None,
        transaction_timeout: str | None = None,
        consistent_read: bool = False,
    ):
        import psycopg

        try:
            with self._connect(
                connect_timeout=connect_timeout,
                lock_timeout=lock_timeout,
                statement_timeout=statement_timeout,
                transaction_timeout=transaction_timeout,
            ) as connection:
                if consistent_read:
                    # Preserve the session role but end its setup transaction.
                    connection.commit()
                with connection.transaction(), connection.cursor() as cursor:
                    if consistent_read:
                        cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    self._set_transaction_bounds(
                        cursor,
                        lock_timeout=lock_timeout,
                        statement_timeout=statement_timeout,
                        transaction_timeout=transaction_timeout,
                    )
                    yield cursor
        except (StoreUnavailable, IntegrityError):
            raise
        except (psycopg.DataError, psycopg.IntegrityError) as exc:
            raise IntegrityError("database integrity violation") from exc
        except (
            psycopg.InterfaceError,
            psycopg.OperationalError,
            psycopg.errors.LockNotAvailable,
            psycopg.errors.QueryCanceled,
            psycopg.errors.TransactionTimeout,
        ) as exc:
            raise StoreUnavailable("database unavailable") from exc

    def readiness(self) -> dict[str, object]:
        available = discover_migrations()
        with self._transaction(consistent_read=True) as cursor:
            cursor.execute("SELECT session_user,current_user")
            session_user, role = cursor.fetchone()
            # Bound the migration ledger read and reuse the exact migrator's
            # immutable contiguous name/checksum contract, not just its maximum.
            cursor.execute(
                "SELECT version,name,sha256 FROM factory.schema_migrations ORDER BY version DESC LIMIT %s",
                (len(available) + 1,),
            )
            applied = tuple(AppliedMigration(*row) for row in reversed(cursor.fetchall()))
            version = applied[-1].version if applied else 0
            try:
                schema_complete = not plan_migrations(available, applied)
            except MigrationError:
                schema_complete = False
            capacity_consistent = self._capacity_consistent(cursor)
            accounting_consistent = self._accounting_consistent(cursor)
            return {
                "status": "ready" if schema_complete and capacity_consistent and accounting_consistent else "not_ready",
                "session_user": session_user,
                "database_role": role,
                "schema_version": version,
                "capacity_consistent": capacity_consistent,
                "accounting_consistent": accounting_consistent,
            }

    @staticmethod
    def _require_recovery_actor(actor: Actor) -> None:
        if (
            not isinstance(actor, Actor)
            or actor.kind != "operator"
            or "factory:reconcile" not in actor.scopes
            or "*" not in actor.repositories
        ):
            raise AuthorityError("global recovery authority is required")

    @staticmethod
    def _recovery_timeouts(timeout_seconds: float) -> tuple[int, str, str, str]:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < 3.0
        ):
            raise StoreError("invalid execution recovery timeout")
        bounded_seconds = min(5.0, float(timeout_seconds))
        connect_timeout = 2
        statement_milliseconds = max(
            1, int((bounded_seconds - connect_timeout) * 1000)
        )
        lock_milliseconds = min(500, statement_milliseconds)
        return (
            connect_timeout,
            f"{lock_milliseconds}ms",
            f"{statement_milliseconds}ms",
            f"{statement_milliseconds}ms",
        )

    def _require_single_host_recovery_url(self) -> None:
        from psycopg.conninfo import conninfo_to_dict

        try:
            values = conninfo_to_dict(self.database_url)
        except Exception as exc:
            raise StoreError("invalid execution recovery database URL") from exc
        if values.get("service") or not (
            values.get("host") or values.get("hostaddr")
        ) or any(
            value and "," in value
            for value in (
                values.get("host", ""),
                values.get("hostaddr", ""),
                values.get("port", ""),
            )
        ):
            raise StoreError("execution recovery requires a single database host")

    @staticmethod
    def _recovery_candidate(value) -> ExecutionRecoveryCandidate:
        expected = {
            "task_id",
            "run_id",
            "manifest_digest",
            "workspace_handle",
            "updated_at",
            "source",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise IntegrityError("database recovery candidate shape is invalid")
        return ExecutionRecoveryCandidate(
            value["task_id"],
            value["run_id"],
            value["manifest_digest"].strip(),
            value["workspace_handle"],
            datetime.fromisoformat(value["updated_at"].replace("Z", "+00:00")),
            value["source"],
        )

    @classmethod
    def _recovery_claim(cls, value) -> ExecutionRecoveryClaim:
        if isinstance(value, str):
            value = json.loads(value)
        expected_keys = {
            "task_id",
            "run_id",
            "manifest_digest",
            "workspace_handle",
            "updated_at",
            "claim_token",
            "claim_fence",
            "claim_expires_at",
            "transition",
            "advances_discovery_cursor",
            "source",
        }
        if not isinstance(value, dict) or set(value) != expected_keys:
            raise IntegrityError("database recovery claim shape is invalid")
        candidate = ExecutionRecoveryCandidate(
            value["task_id"],
            value["run_id"],
            value["manifest_digest"],
            value["workspace_handle"],
            datetime.fromisoformat(value["updated_at"].replace("Z", "+00:00")),
            value["source"],
        )
        return ExecutionRecoveryClaim(
            candidate,
            value["claim_token"],
            value["claim_fence"],
            datetime.fromisoformat(
                value["claim_expires_at"].replace("Z", "+00:00")
            ),
            value["transition"],
            value["advances_discovery_cursor"],
        )

    def execution_recovery_candidates(
        self, *, limit: int, cursor: ExecutionRecoveryCursor | None
    ) -> ExecutionRecoveryPage:
        if type(limit) is not int or not 2 <= limit <= 100:
            raise StoreError("invalid execution recovery limit")
        if cursor is not None and not isinstance(cursor, ExecutionRecoveryCursor):
            raise StoreError("invalid execution recovery cursor")
        self._require_single_host_recovery_url()
        with self._transaction(
            connect_timeout=2,
            lock_timeout="500ms",
            statement_timeout="3s",
            transaction_timeout="3s",
        ) as db:
            db.execute(
                "SELECT factory.execution_recovery_candidates(%s,%s,%s)",
                (
                    limit,
                    None if cursor is None else cursor.updated_at,
                    None if cursor is None else cursor.run_id,
                ),
            )
            value = db.fetchone()[0]
            if isinstance(value, str):
                value = json.loads(value)
            if not isinstance(value, dict) or set(value) != {
                "candidates",
                "scanned_through",
                "exhausted",
            }:
                raise IntegrityError("database recovery page shape is invalid")
            raw_cursor = value["scanned_through"]
            scanned_through = None
            if raw_cursor is not None:
                if not isinstance(raw_cursor, dict) or set(raw_cursor) != {
                    "updated_at",
                    "run_id",
                }:
                    raise IntegrityError("database recovery cursor shape is invalid")
                scanned_through = ExecutionRecoveryCursor(
                    datetime.fromisoformat(
                        raw_cursor["updated_at"].replace("Z", "+00:00")
                    ),
                    raw_cursor["run_id"],
                )
            if (
                not isinstance(value["candidates"], list)
                or len(value["candidates"]) > limit
                or type(value["exhausted"]) is not bool
            ):
                raise IntegrityError("database recovery candidates are invalid")
            candidates = tuple(
                self._recovery_candidate(candidate)
                for candidate in value["candidates"]
            )
            if (
                len({candidate.run_id for candidate in candidates})
                != len(candidates)
                or len({candidate.manifest_digest for candidate in candidates})
                != len(candidates)
            ):
                raise IntegrityError("database recovery candidates are duplicated")
            fresh_cursors = tuple(
                candidate.cursor
                for candidate in candidates
                if candidate.source == "fresh"
            )
            if fresh_cursors != tuple(sorted(fresh_cursors)) or (
                cursor is not None
                and any(candidate_cursor <= cursor for candidate_cursor in fresh_cursors)
            ):
                raise IntegrityError("database recovery candidates are unordered")
            return ExecutionRecoveryPage(
                candidates,
                scanned_through,
                value["exhausted"],
            )

    def claim_execution_recovery(
        self,
        candidate: ExecutionRecoveryCandidate,
        actor: Actor,
        *,
        timeout_seconds: float = 5.0,
    ) -> ExecutionRecoveryClaim | ExecutionRecoveryNotDue | None:
        if not isinstance(candidate, ExecutionRecoveryCandidate):
            raise StoreError("invalid execution recovery candidate")
        self._require_recovery_actor(actor)
        self._require_single_host_recovery_url()
        (
            connect_timeout,
            lock_timeout,
            statement_timeout,
            transaction_timeout,
        ) = self._recovery_timeouts(timeout_seconds)
        released_here = False
        with self._transaction(
            connect_timeout=connect_timeout,
            lock_timeout=lock_timeout,
            statement_timeout=statement_timeout,
            transaction_timeout=transaction_timeout,
        ) as db:
            db.execute(
                "SELECT factory.execution_recovery_context(%s,%s,%s,%s,%s)",
                (
                    candidate.task_id,
                    candidate.run_id,
                    candidate.manifest_digest,
                    candidate.workspace_handle,
                    candidate.updated_at,
                ),
            )
            context = db.fetchone()[0]
            if context is None:
                return None
            if isinstance(context, str):
                context = json.loads(context)
            if context in ({"released": True}, {"existing_job": True}):
                context = None
            expected_context = {
                "task_state",
                "current_run_id",
                "current_fence",
                "repair_count",
                "repair_limit",
                "owner",
                "role",
                "fence",
                "expires_at",
                "packet_digest",
                "run_state",
                "run_released",
                "allocation_released",
                "recovery_due",
                "released",
            }
            if context is not None and (
                not isinstance(context, dict) or set(context) != expected_context
            ):
                raise IntegrityError("database recovery context shape is invalid")
            if context is not None and (
                context["released"]
                or context["run_released"]
                or context["allocation_released"]
            ):
                raise IntegrityError("execution recovery release state is inconsistent")
            if context is not None:
                if (
                    context["task_state"] != "leased"
                    or context["current_run_id"] != candidate.run_id
                    or context["current_fence"] != context["fence"]
                    or context["run_state"] != "leased"
                ):
                    return None
                if not context["recovery_due"]:
                    if candidate.source != "fresh":
                        return None
                    return ExecutionRecoveryNotDue(candidate)
                grant = LeaseGrant(
                    candidate.task_id,
                    candidate.run_id,
                    context["owner"],
                    RunRole(context["role"]),
                    context["fence"],
                    datetime.fromisoformat(
                        context["expires_at"].replace("Z", "+00:00")
                    ),
                    context["packet_digest"].strip(),
                )
                failure = (
                    FailureClass.PROVIDER_QUALITY
                    if context["repair_count"] >= context["repair_limit"]
                    else FailureClass.WORKER_LOST
                )
                self._release_locked(
                    db,
                    grant,
                    failure,
                    actor,
                    allow_expired=True,
                )
                db.execute(
                    "UPDATE factory.runs SET state='expired' WHERE run_id=%s",
                    (candidate.run_id,),
                )
                if context["repair_count"] < context["repair_limit"]:
                    db.execute(
                        "UPDATE factory.tasks SET repair_count=repair_count+1 WHERE task_id=%s",
                        (candidate.task_id,),
                    )
                released_here = True
            db.execute(
                "SELECT factory.execution_recovery_claim(%s,%s,%s,%s,%s,%s)",
                (
                    candidate.task_id,
                    candidate.run_id,
                    candidate.manifest_digest,
                    candidate.workspace_handle,
                    candidate.updated_at,
                    30,
                ),
            )
            value = db.fetchone()[0]
            if value is None:
                if released_here:
                    raise StoreError("recovery claim lost after canonical release")
                return None
            claim = self._recovery_claim(value)
            if claim.candidate != candidate:
                raise IntegrityError("database recovery authority mismatch")
            return claim

    def record_execution_cleanup_success(
        self, claim: ExecutionRecoveryClaim, *, timeout_seconds: float = 5.0
    ) -> None:
        if not isinstance(claim, ExecutionRecoveryClaim):
            raise StoreError("invalid execution recovery claim")
        self._require_single_host_recovery_url()
        (
            connect_timeout,
            lock_timeout,
            statement_timeout,
            transaction_timeout,
        ) = self._recovery_timeouts(timeout_seconds)
        with self._transaction(
            connect_timeout=connect_timeout,
            lock_timeout=lock_timeout,
            statement_timeout=statement_timeout,
            transaction_timeout=transaction_timeout,
        ) as db:
            db.execute(
                "SELECT factory.execution_recovery_cleanup_succeeded("
                "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    claim.candidate.task_id,
                    claim.candidate.run_id,
                    claim.candidate.manifest_digest,
                    claim.candidate.workspace_handle,
                    claim.candidate.updated_at,
                    claim.candidate.source,
                    claim.claim_token,
                    claim.claim_fence,
                    claim.transition,
                    claim.advances_discovery_cursor,
                ),
            )
            if not db.fetchone()[0]:
                raise FenceError("stale execution cleanup claim")

    def record_execution_cleanup_failure(
        self, claim: ExecutionRecoveryClaim, *, timeout_seconds: float = 5.0
    ) -> None:
        if not isinstance(claim, ExecutionRecoveryClaim):
            raise StoreError("invalid execution recovery claim")
        self._require_single_host_recovery_url()
        (
            connect_timeout,
            lock_timeout,
            statement_timeout,
            transaction_timeout,
        ) = self._recovery_timeouts(timeout_seconds)
        with self._transaction(
            connect_timeout=connect_timeout,
            lock_timeout=lock_timeout,
            statement_timeout=statement_timeout,
            transaction_timeout=transaction_timeout,
        ) as db:
            db.execute(
                "SELECT factory.execution_recovery_cleanup_failed("
                "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    claim.candidate.task_id,
                    claim.candidate.run_id,
                    claim.candidate.manifest_digest,
                    claim.candidate.workspace_handle,
                    claim.candidate.updated_at,
                    claim.candidate.source,
                    claim.claim_token,
                    claim.claim_fence,
                    claim.transition,
                    claim.advances_discovery_cursor,
                ),
            )
            if not db.fetchone()[0]:
                raise FenceError("stale execution cleanup claim")

    @staticmethod
    def _accounting_consistent(cursor) -> bool:
        cursor.execute(
            """SELECT NOT EXISTS (
            SELECT 1 FROM factory.tasks t
            WHERE (
              t.state IN ('queued','retry','ready_for_human') AND (
                t.accounting_blocked OR t.cost_reserved_micros<>0 OR t.tokens_reserved<>0
                OR t.wall_reserved_seconds<>0 OR EXISTS (
                  SELECT 1 FROM factory.budget_reservations b
                  WHERE b.task_id=t.task_id AND b.released_at IS NULL
                )
              )
            ) OR (
              t.state IN ('superseded','cancelled','dead','needs_human')
              AND NOT t.accounting_blocked AND (
                t.cost_reserved_micros<>0 OR t.tokens_reserved<>0
                OR t.wall_reserved_seconds<>0 OR EXISTS (
                  SELECT 1 FROM factory.budget_reservations b
                  WHERE b.task_id=t.task_id AND b.released_at IS NULL
                )
              )
            ))"""
        )
        return bool(cursor.fetchone()[0])

    @staticmethod
    def _capacity_consistent(cursor) -> bool:
        cursor.execute(
            """SELECT count(*) FILTER (WHERE scope_key IN ('global:reader','global:writer'))=2
            AND bool_and(active_count = CASE
              WHEN scope_key='global:reader' THEN (SELECT count(*) FROM factory.capacity_allocations WHERE role='reader' AND released_at IS NULL)
              WHEN scope_key='global:writer' THEN (SELECT count(*) FROM factory.capacity_allocations WHERE role='writer' AND released_at IS NULL)
              ELSE (SELECT count(*) FROM factory.capacity_allocations
                    WHERE role='reader' AND released_at IS NULL
                    AND repository_id=substring(c.scope_key FROM 12 FOR char_length(c.scope_key)-18))
            END) FROM factory.capacity_counters c"""
        )
        return bool(cursor.fetchone()[0])

    def metrics(self) -> dict[str, dict[str, int]]:
        try:
            with self._connect(
                connect_timeout=2,
                lock_timeout="500ms",
                statement_timeout="3s",
                transaction_timeout="3s",
            ) as connection, connection.cursor() as cursor:
                cursor.execute("SET LOCAL statement_timeout='5s'")
                cursor.execute("SET LOCAL lock_timeout='500ms'")
                cursor.execute("SET LOCAL transaction_timeout='3s'")
                cursor.execute("SELECT factory.read_combined_metrics_snapshot()")
                snapshot = cursor.fetchone()[0]
                legacy = snapshot["legacy"]
                execution = snapshot["execution"]
                if set(legacy) != {
                    "singleton", "accepted", "superseded", "queued", "retry", "dead",
                    "transition_events", "live_leases", "reclaimed", "fence_rejected",
                    "active_capacity", "cost_reserved_micros", "cost_observed_micros",
                    "tokens_reserved", "tokens_observed", "wall_reserved_seconds",
                    "output_observed_bytes", "accounting_blocked", "active_kills",
                    "reconciliation_runs", "reconciliation_candidates", "repaired",
                } or set(execution) != {
                    "singleton", "execution_claimed", "stage_prepared", "stage_running",
                    "stage_collecting", "stage_completed", "stage_failed",
                    "stage_needs_human", "stage_cancelled", "stage_orphaned",
                    "proposal_note", "proposal_artifact", "proposal_usage",
                    "proposal_terminal", "recovery_claimed", "recovery_orphaned",
                    "recovery_cancelled", "cleanup_succeeded", "cleanup_failed",
                }:
                    raise ValueError("metrics snapshot shape is invalid")
        except Exception as exc:
            raise MetricsUnavailable("metrics snapshot unavailable") from exc
        intake, superseded, queued, retry, dead = (
            legacy["accepted"], legacy["superseded"], legacy["queued"],
            legacy["retry"], legacy["dead"],
        )
        transition_events = legacy["transition_events"]
        live_leases, reclaimed, fence_rejected = (
            legacy["live_leases"], legacy["reclaimed"], legacy["fence_rejected"],
        )
        active_capacity = legacy["active_capacity"]
        reserved_cost, observed_cost = (
            legacy["cost_reserved_micros"], legacy["cost_observed_micros"],
        )
        reserved_tokens, observed_tokens = (
            legacy["tokens_reserved"], legacy["tokens_observed"],
        )
        reserved_wall = legacy["wall_reserved_seconds"]
        observed_output = legacy["output_observed_bytes"]
        blocked, kills = legacy["accounting_blocked"], legacy["active_kills"]
        reconciliation_runs = legacy["reconciliation_runs"]
        reconciliation_candidates = legacy["reconciliation_candidates"]
        repaired = legacy["repaired"]
        execution_claimed = execution["execution_claimed"]
        stage_prepared, stage_running = execution["stage_prepared"], execution["stage_running"]
        stage_collecting, stage_completed = (
            execution["stage_collecting"], execution["stage_completed"],
        )
        stage_failed = execution["stage_failed"]
        stage_needs_human = execution["stage_needs_human"]
        stage_cancelled, stage_orphaned = (
            execution["stage_cancelled"], execution["stage_orphaned"],
        )
        proposal_note, proposal_artifact = (
            execution["proposal_note"], execution["proposal_artifact"],
        )
        proposal_usage, proposal_terminal = (
            execution["proposal_usage"], execution["proposal_terminal"],
        )
        recovery_claimed, recovery_orphaned, recovery_cancelled = (
            execution["recovery_claimed"], execution["recovery_orphaned"],
            execution["recovery_cancelled"],
        )
        cleanup_succeeded, cleanup_failed = (
            execution["cleanup_succeeded"], execution["cleanup_failed"],
        )
        return {
            "factory_intake_and_rejection_outcomes_total": {
                "accepted": intake, "superseded": superseded, "queued": queued, "retry": retry,
                "dead": dead, "transition_events": transition_events,
            },
            "factory_lease_reclaim_and_fence_rejection_total": {
                "live_leases": live_leases, "reclaimed": reclaimed, "fence_rejected": fence_rejected,
            },
            "factory_capacity_budget_kill_and_reconcile_outcomes_total": {
                "active_capacity": active_capacity, "cost_reserved_micros": reserved_cost,
                "cost_observed_micros": observed_cost, "tokens_reserved": reserved_tokens,
                "tokens_observed": observed_tokens, "wall_reserved_seconds": reserved_wall,
                "output_observed_bytes": observed_output, "accounting_blocked": blocked,
                "active_kills": kills, "reconciliation_runs": reconciliation_runs,
                "reconciliation_candidates": reconciliation_candidates, "repaired": repaired,
            },
            "factory_execution_claim_and_stage_outcomes_total": {
                "claimed": execution_claimed,
                "prepared": stage_prepared,
                "running": stage_running,
                "collecting": stage_collecting,
                "completed": stage_completed,
                "failed": stage_failed,
                "needs_human": stage_needs_human,
                "cancelled": stage_cancelled,
                "orphaned": stage_orphaned,
            },
            "factory_execution_protocol_and_proposal_outcomes_total": {
                "note": proposal_note,
                "artifact": proposal_artifact,
                "usage": proposal_usage,
                "terminal": proposal_terminal,
            },
            "factory_execution_orphan_and_cleanup_outcomes_total": {
                "claimed": recovery_claimed,
                "orphaned": recovery_orphaned,
                "cancelled": recovery_cancelled,
                "workspace_released": cleanup_succeeded,
                "cleanup_failed": cleanup_failed,
            },
        }

    def record_fence_rejection(self) -> None:
        with self._transaction(
            connect_timeout=1,
            lock_timeout="100ms",
            statement_timeout="250ms",
        ) as cursor:
            cursor.execute("SELECT factory.increment_fence_rejected()")

    def _command_replay(self, cursor, key: str | None, actor: Actor, action: str, request: dict, *, authorize=None):
        if key is None:
            return False, None, canonical_digest(request)
        digest = canonical_digest(request)
        cursor.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (key,))
        if authorize is not None:
            authorize()
        cursor.execute(
            "SELECT actor_id,action,request_digest,result FROM factory.command_results WHERE idempotency_key=%s",
            (key,),
        )
        row = cursor.fetchone()
        if row is None:
            return False, None, digest
        if (row[0], row[1], row[2].strip()) != (actor.actor_id, action, digest):
            raise StoreError("idempotency key reused with different command")
        return True, row[3], digest

    @staticmethod
    def _record_command(cursor, key: str | None, actor: Actor, action: str, digest: str, correlation: str | None, result: dict) -> None:
        if key is None:
            return
        cursor.execute(
            "INSERT INTO factory.command_results(idempotency_key,actor_id,action,request_digest,correlation_id,result) VALUES (%s,%s,%s,%s,%s,%s::jsonb)",
            (key, actor.actor_id, action, digest, correlation or key, json.dumps(result, sort_keys=True, separators=(",", ":"))),
        )

    @staticmethod
    def _verify_m0_authority(cursor, intake: TaskIntakeV1) -> bool:
        authority = intake.m0_authority
        if authority.observed_at is not None:
            cursor.execute(
                "SELECT factory.m0_observation_valid(%s,%s,%s,%s,%s)",
                (
                    authority.observed_at,
                    authority.check_name,
                    authority.exact_head_sha,
                    intake.repository_id,
                    intake.policy_digest,
                ),
            )
        elif authority.bootstrap_exception == "claw-t03-synthetic-pdf-bootstrap":
            cursor.execute(
                """SELECT EXISTS (
                    SELECT 1 FROM factory.m0_bootstrap_exceptions
                    WHERE exception_id=%s AND approved_intent_digest=%s AND consumed_at IS NOT NULL
                ) AND factory.m0_exception_valid(%s,%s,%s,%s,%s,%s)""",
                (authority.bootstrap_exception, intake.intent_digest, authority.bootstrap_exception,
                 authority.issuer, authority.scope, authority.expires_at,
                 intake.repository_id, intake.policy_digest),
            )
        else:
            cursor.execute(
                "SELECT factory.m0_exception_valid(%s,%s,%s,%s,%s,%s)",
                (
                    authority.bootstrap_exception,
                    authority.issuer,
                    authority.scope,
                    authority.expires_at,
                    intake.repository_id,
                    intake.policy_digest,
                ),
            )
        return bool(cursor.fetchone()[0])

    @staticmethod
    def _projection(row) -> TaskProjection:
        return TaskProjection(str(row[0]), row[1], TaskStatus(row[2]), row[3], row[4].strip(), row[5].strip(), row[6])

    @staticmethod
    def _task_select() -> str:
        return "SELECT t.task_id,t.repository_id,t.state,t.generation,i.intent_digest,t.packet_digest,t.deadline_at FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id"

    @staticmethod
    def _intake_command_key(request_id: str) -> str:
        return canonical_digest(
            {
                "contract": "adaptive-factory.intake-command/v1",
                "request_id": request_id,
            }
        )

    @staticmethod
    def _intake_command_result(result: IntakeResult) -> dict:
        return {
            "task_id": result.task.task_id,
            "repository_id": result.task.repository_id,
            "status": result.task.status.value,
            "generation": result.task.generation,
            "intent_digest": result.task.intent_digest,
            "packet_digest": result.task.packet_digest,
            "deadline_at": result.task.deadline_at.isoformat().replace("+00:00", "Z"),
            "created": result.created,
        }

    @staticmethod
    def _intake_result_from_command(result: dict) -> IntakeResult:
        expected = {
            "task_id",
            "repository_id",
            "status",
            "generation",
            "intent_digest",
            "packet_digest",
            "deadline_at",
            "created",
        }
        try:
            if set(result) != expected or type(result["created"]) is not bool:
                raise ValueError("invalid shape")
            if type(result["generation"]) is not int or result["generation"] < 1:
                raise ValueError("invalid generation")
            if not HEX64.fullmatch(result["intent_digest"]) or not HEX64.fullmatch(
                result["packet_digest"]
            ):
                raise ValueError("invalid digest")
            deadline = datetime.fromisoformat(result["deadline_at"].replace("Z", "+00:00"))
            if deadline.tzinfo is None:
                raise ValueError("invalid deadline")
            task = TaskProjection(
                str(uuid.UUID(result["task_id"])),
                result["repository_id"],
                TaskStatus(result["status"]),
                result["generation"],
                result["intent_digest"],
                result["packet_digest"],
                deadline,
            )
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise StoreError("stored intake command result is invalid") from exc
        return IntakeResult(task, result["created"])

    def _event(
        self, cursor, task_id: str, actor: Actor, action: str, idempotency_key: str,
        metadata: dict | None = None, *, mandatory_cleanup: bool = False,
    ) -> None:
        cursor.execute(
            """SELECT t.event_limit,
            count(e.event_id) FILTER (WHERE NOT e.mandatory_cleanup),
            COALESCE(max(e.event_sequence),0)
            FROM factory.tasks t LEFT JOIN factory.task_events e ON e.task_id=t.task_id
            WHERE t.task_id=%s GROUP BY t.event_limit""",
            (task_id,),
        )
        event_limit, ordinary_count, previous_sequence = cursor.fetchone()
        if not mandatory_cleanup and ordinary_count >= event_limit:
            raise BudgetError("event budget exceeded")
        sequence = previous_sequence + 1
        cursor.execute(
            "INSERT INTO factory.task_events(event_id,task_id,event_sequence,idempotency_key,actor_id,action,metadata,mandatory_cleanup) VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s) ON CONFLICT(task_id,idempotency_key) DO NOTHING",
            (
                uuid.uuid4(),
                task_id,
                sequence,
                idempotency_key,
                actor.actor_id,
                action,
                json.dumps(metadata or {}, separators=(",", ":")),
                mandatory_cleanup,
            ),
        )

    @staticmethod
    def _ordinary_event_capacity_available(cursor, task_id: str) -> bool:
        cursor.execute(
            """SELECT count(e.event_id) FILTER (WHERE NOT e.mandatory_cleanup) < t.event_limit
            FROM factory.tasks t LEFT JOIN factory.task_events e ON e.task_id=t.task_id
            WHERE t.task_id=%s GROUP BY t.event_limit""",
            (task_id,),
        )
        row = cursor.fetchone()
        return bool(row and row[0])

    def _audit(
        self,
        cursor,
        task_id: str,
        actor: Actor,
        action: str,
        resource: str,
        reason: str,
        correlation_id: str,
        metadata: dict | None = None,
        run_id: str | None = None,
        received_at: datetime | None = None,
    ) -> datetime:
        cursor.execute("SELECT last_digest FROM factory.audit_heads WHERE task_id=%s FOR UPDATE", (task_id,))
        row = cursor.fetchone()
        previous = row[0].strip() if row else "0" * 64
        if row is None:
            cursor.execute("INSERT INTO factory.audit_heads(task_id,last_digest) VALUES (%s,%s)", (task_id, previous))
        if received_at is None:
            cursor.execute("SELECT clock_timestamp()")
            received_at = cursor.fetchone()[0]
        bounded = metadata or {}
        digest = canonical_digest(
            {
                "digest_version": 2,
                "previous_digest": previous,
                "task_id": task_id,
                "run_id": run_id,
                "correlation_id": correlation_id,
                "actor": actor.actor_id,
                "action": action,
                "resource": resource,
                "reason": reason,
                "received_at": received_at,
                "metadata_digest": canonical_digest(bounded),
            }
        )
        cursor.execute(
            "INSERT INTO factory.audit_log(task_id,run_id,previous_digest,current_digest,actor_id,action,resource,reason,correlation_id,metadata,created_at,digest_version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,2)",
            (
                task_id,
                run_id,
                previous,
                digest,
                actor.actor_id,
                action,
                resource,
                reason,
                correlation_id,
                json.dumps(bounded, separators=(",", ":")),
                received_at,
            ),
        )
        cursor.execute("UPDATE factory.audit_heads SET last_digest=%s WHERE task_id=%s", (digest, task_id))
        return received_at

    def require_claw_lab_database(self) -> None:
        """Fence the local GitHub runner to the owner's approved database."""
        with self._transaction() as cursor:
            cursor.execute("SELECT current_database()")
            if cursor.fetchone() != ("factory_lab",):
                raise AuthorityError("claw lab intake is limited to factory_lab")

    def intake(
        self,
        intake: TaskIntakeV1,
        actor: Actor,
        now: datetime,
        *,
        correlation_id: str | None = None,
    ) -> IntakeResult:
        from .workflow import WorkflowRejected, is_root_workflow_source

        if intake.source_type == 'api' and is_root_workflow_source(intake.source_id):
            raise WorkflowRejected('root-workflow-publication-required')
        return self._intake_transaction(intake, actor, correlation_id=correlation_id)

    def prepare_repair_child_intake(
        self, proposal: RepairChildProposalV1, packet: TaskPacketV1, now: datetime,
    ) -> dict:
        """Read frozen parent handoff lineage and a fresh exact-head M0 observation.

        The repair binding contract preserves parent architecture/governance evidence
        except for the head pin. It is not a new verification claim; T07 re-verifies
        the produced child. This method cannot mint an observation or alter lineage.
        """
        from datetime import timedelta

        if (not isinstance(proposal, RepairChildProposalV1)
                or not isinstance(packet, TaskPacketV1)
                or packet.task_id != proposal.parent_task_id
                or packet.run_id != proposal.parent_run_id
                or packet.fence != proposal.parent_fence
                or packet.packet_digest != proposal.parent_task_packet_digest
                or now.utcoffset() is None):
            raise StoreError("repair child parent mismatch")
        authority = packet.authority
        with self._transaction() as cursor:
            cursor.execute(
                """SELECT i.body, o.issuer, o.check_name
                   FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                   JOIN factory.m0_authority_observations o
                     ON o.observed_at=(i.body#>>'{m0_authority,observed_at}')::timestamptz
                     AND o.check_name=i.body#>>'{m0_authority,check_name}'
                     AND o.exact_head_sha=(i.body#>>'{m0_authority,exact_head_sha}')::char(40)
                     AND o.repository_id=i.repository_id AND o.policy_digest=i.policy_digest
                   WHERE t.task_id=%s AND t.repository_id=%s AND i.repository_id=t.repository_id
                     AND i.intent_digest=%s AND o.revoked_at IS NULL""",
                (proposal.parent_task_id, packet.repository_id, packet.legacy_intent_digest),
            )
            parent = cursor.fetchone()
            if parent is None:
                raise StoreError("repair child parent unavailable")
            body, issuer, check_name = parent
            cursor.execute(
                """SELECT observed_at,check_name,trim(exact_head_sha)
                   FROM factory.m0_authority_observations
                   WHERE repository_id=%s AND policy_digest=%s AND exact_head_sha=%s
                     AND issuer=%s AND check_name=%s
                     AND observed_at BETWEEN %s AND %s AND revoked_at IS NULL
                     AND factory.m0_observation_valid(observed_at,check_name,exact_head_sha,
                                                     repository_id,policy_digest) IS TRUE
                   ORDER BY observed_at DESC LIMIT 1""",
                (packet.repository_id, authority.policy_digest, proposal.parent_exact_head_sha,
                 issuer, check_name, now - timedelta(seconds=300), now),
            )
            observation = cursor.fetchone()
        if observation is None:
            raise StoreError("repair child authority unavailable")
        if (body["route_id"] != authority.route_id or body["change_id"] != authority.change_id
                or body["spec_digest"] != authority.spec_digest
                or body["policy_digest"] != authority.policy_digest
                or tuple(body["acceptance_ids"]) != packet.acceptance_ids
                or body["exact_base_sha"] != proposal.exact_base_sha
                or body["architecture"]["architecture_digest"] != authority.architecture_digest
                or body["governance"]["governance_digest"] != authority.governance_digest):
            raise StoreError("repair child parent mismatch")
        caps = {
            "max_cost_usd_micros": proposal.max_cost_usd_micros,
            "max_token_units": proposal.max_token_units,
            "max_output_bytes": proposal.max_output_bytes,
            "max_events": proposal.max_events,
            "infrastructure_retries": proposal.infrastructure_retries_remaining,
            "semantic_repairs": proposal.budget_remaining_units,
            "wall_seconds": int((proposal.deadline_at - now).total_seconds()) - 120,
        }
        if caps["wall_seconds"] <= 0:
            raise StoreError("repair child deadline unavailable")
        body.pop("intent_digest")
        body.pop("idempotency_key")
        body["architecture"]["exact_head_sha"] = proposal.parent_exact_head_sha
        body["governance"]["exact_head_sha"] = proposal.parent_exact_head_sha
        body.update(request_id=proposal.digest, source_type="api", source_id=proposal.digest,
                    source_digest=proposal.digest,
                    m0_authority={"observed_at": observation[0].isoformat(),
                                  "check_name": observation[1], "exact_head_sha": observation[2]},
                    limits={key: min(value, getattr(packet.limits, key), caps[key])
                            for key, value in body["limits"].items()})
        return body

    def repair_child_binding(self, proposal: RepairChildProposalV1, *, repository_id: str):
        """Observe an existing repair-child intake; never reserve or create another task."""
        if not isinstance(proposal, RepairChildProposalV1) or proposal != RepairChildProposalV1.from_dict(
                proposal.to_dict()):
            raise StoreError("repair child proposal is invalid")
        with self._transaction() as cursor:
            cursor.execute("SELECT repository_id FROM factory.tasks WHERE task_id=%s", (proposal.parent_task_id,))
            parent = cursor.fetchone()
            if parent is None or parent[0] != repository_id:
                raise StoreError("repair child repository mismatch")
            cursor.execute(
                """SELECT t.task_id::text,trim(i.intent_digest),trim(i.source_digest),
                         t.intake_actor_kind,t.intake_actor_id,i.body->'governance'->>'exact_head_sha'
                   FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                   WHERE t.repository_id=%s AND i.repository_id=t.repository_id
                     AND i.source_type='api' AND i.source_id=%s
                   ORDER BY t.task_id LIMIT 2""",
                (repository_id, proposal.digest),
            )
            rows = cursor.fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise StoreError("repair child intake ambiguous")
        task_id, intent_digest, source_digest, kind, actor_id, head = rows[0]
        if (source_digest != proposal.digest or kind != "repair_broker"
                or actor_id != "semantic-repair-child-broker" or head != proposal.parent_exact_head_sha):
            raise StoreError("repair child intake proof mismatch")
        return RepairChildTaskBindingV1.from_dict({
            "schema_version": 1, "child_proposal_digest": proposal.digest,
            "child_task_id": task_id, "child_intent_digest": intent_digest,
        })

    def _intake_transaction(self, intake, actor, *, correlation_id, shared_cursor=None) -> IntakeResult:
        with self._transaction() if shared_cursor is None else nullcontext(shared_cursor) as cursor:
            audit_correlation = correlation_id or intake.request_id
            command_key = self._intake_command_key(intake.request_id)
            replay, prior, request_digest = self._command_replay(
                cursor,
                command_key,
                actor,
                "intake",
                intake.to_dict(),
            )
            if replay:
                return self._intake_result_from_command(prior)
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (f"{intake.repository_id}\x1f{intake.source_type}\x1f{intake.source_id}",),
            )
            repair_source_candidate = (
                intake.source_type == "api"
                and HEX64.fullmatch(intake.source_id) is not None
            )
            repair_intake_status = "ordinary"
            if repair_source_candidate:
                cursor.execute(
                    """SELECT factory.semantic_repair_intake_status(
                    %s,%s,%s,%s,%s,%s,%s)""",
                    (
                        intake.repository_id,
                        intake.source_type,
                        intake.source_id,
                        intake.source_digest,
                        intake.governance.exact_head_sha,
                        actor.kind,
                        actor.actor_id,
                    ),
                )
                repair_intake_status = cursor.fetchone()[0]
                if repair_intake_status == "digest_mismatch":
                    raise StoreError("repair proposal source digest mismatch")
                if repair_intake_status == "actor_mismatch":
                    raise StoreError(
                        "repair proposal source requires the exact repair child broker"
                    )
                if repair_intake_status == "not_pending":
                    raise StoreError(
                        "repair child broker source is not a pending proposal"
                    )
                if repair_intake_status == "head_mismatch":
                    raise StoreError(
                        "repair child intake head does not match proposal parent head"
                    )
                if repair_intake_status not in {"allowed", "bound"}:
                    if repair_intake_status != "ordinary":
                        raise StoreError("repair child intake is not authorized")
                if repair_intake_status in {"allowed", "bound"} and (
                    intake.m0_authority.exact_head_sha
                    != intake.governance.exact_head_sha
                ):
                    raise StoreError(
                        "repair child intake head does not match proposal parent head"
                    )
            one_shot = intake.m0_authority.bootstrap_exception == "claw-t03-synthetic-pdf-bootstrap"
            if not one_shot and not self._verify_m0_authority(cursor, intake):
                raise AuthorityError("M0 authority is not trusted for repository/policy/action")
            cursor.execute(
                "INSERT INTO factory.intake_identities(repository_id,source_type,source_id) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                (intake.repository_id, intake.source_type, intake.source_id),
            )
            cursor.execute(
                self._task_select() + " WHERE i.idempotency_key=%s ORDER BY t.generation DESC LIMIT 1",
                (intake.idempotency_key,),
            )
            duplicate = cursor.fetchone()
            if duplicate:
                if one_shot and not self._verify_m0_authority(cursor, intake):
                    raise AuthorityError("T03 bootstrap authority is not trusted")
                result = IntakeResult(self._projection(duplicate), False)
                self._record_command(
                    cursor,
                    command_key,
                    actor,
                    "intake",
                    request_digest,
                    audit_correlation,
                    self._intake_command_result(result),
                )
                return result
            if repair_intake_status == "bound":
                raise StoreError("bound repair proposal source cannot be superseded")
            # A new base can replace failed packets only. Check every generation
            # under the source lock before the usual audited supersession.
            identity = (intake.repository_id, intake.source_type, intake.source_id)
            if identity[:2] == ("Dimkox/Getzilla", "github_issue_projection"):
                cursor.execute(
                    """SELECT 1 FROM factory.tasks WHERE repository_id=%s AND source_type=%s AND source_id=%s
                       AND state NOT IN ('needs_human','dead','cancelled','superseded') LIMIT 1""",
                    identity,
                )
                if cursor.fetchone() is not None:
                    raise StoreError("packet already admitted with another identity")
            cursor.execute(
                "SELECT task_id FROM factory.tasks WHERE repository_id=%s AND source_type=%s AND source_id=%s AND state NOT IN ('ready_for_human','dead','cancelled','superseded')",
                (intake.repository_id, intake.source_type, intake.source_id),
            )
            old_ids = [str(row[0]) for row in cursor.fetchall()]
            for old_id in old_ids:
                terminalization = self._terminalize_task(cursor, old_id, TaskStatus.SUPERSEDED)
                if not terminalization.changed:
                    continue
                cursor.execute("SET LOCAL lock_timeout='500ms'")
                cursor.execute("SET LOCAL transaction_timeout='3s'")
                cursor.execute(
                    "SELECT factory.execution_recovery_cancel_task(%s)", (old_id,)
                )
                execution_projection = cursor.fetchone()[0]
                if execution_projection not in {
                    "cancelled",
                    "no_execution",
                    "already_terminal",
                }:
                    raise StoreError("execution supersede projection failed")
                key = canonical_digest({"action": "superseded", "replacement": intake.intent_digest})
                metadata = {
                    "replacement_intent_digest": intake.intent_digest,
                    "accounting_quarantined": terminalization.accounting_quarantined,
                    "from_state": terminalization.from_state.value,
                    "target": TaskStatus.SUPERSEDED.value,
                    "operation": terminalization.operation.value,
                }
                self._event(
                    cursor, old_id, actor, "superseded", key,
                    metadata, mandatory_cleanup=True,
                )
                self._audit(
                    cursor,
                    old_id,
                    actor,
                    "superseded",
                    f"task:{old_id}",
                    "frozen_input_changed",
                    audit_correlation,
                    metadata,
                )
            cursor.execute(
                "SELECT COALESCE(max(generation),0)+1 FROM factory.tasks WHERE repository_id=%s AND source_type=%s AND source_id=%s",
                (intake.repository_id, intake.source_type, intake.source_id),
            )
            generation = cursor.fetchone()[0]
            intent_id, task_id = uuid.uuid4(), uuid.uuid4()
            body = json.dumps(intake.to_dict(), sort_keys=True, separators=(",", ":"))
            cursor.execute(
                """INSERT INTO factory.accepted_intents(intent_id,intent_digest,idempotency_key,repository_id,source_type,source_id,source_digest,exact_base_sha,spec_digest,architecture_digest,governance_digest,policy_digest,body)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)""",
                (
                    intent_id,
                    intake.intent_digest,
                    intake.idempotency_key,
                    intake.repository_id,
                    intake.source_type,
                    intake.source_id,
                    intake.source_digest,
                    intake.exact_base_sha,
                    intake.spec_digest,
                    intake.architecture.architecture_digest,
                    intake.governance.governance_digest,
                    intake.policy_digest,
                    body,
                ),
            )
            cursor.execute(
                """INSERT INTO factory.tasks(
                task_id,intent_id,repository_id,source_type,source_id,state,generation,
                packet_digest,deadline_at,cost_limit_micros,token_limit,
                output_limit_bytes,event_limit,repair_limit,wall_limit_seconds,
                infrastructure_retries,intake_actor_kind,intake_actor_id)
                VALUES (%s,%s,%s,%s,%s,'queued',%s,%s,
                now()+(%s * interval '1 second'),%s,%s,%s,%s,%s,%s,%s,%s,%s)
                RETURNING deadline_at""",
                (
                    task_id,
                    intent_id,
                    intake.repository_id,
                    intake.source_type,
                    intake.source_id,
                    generation,
                    intake.intent_digest,
                    intake.limits.wall_seconds,
                    intake.limits.max_cost_usd_micros,
                    intake.limits.max_token_units,
                    intake.limits.max_output_bytes,
                    intake.limits.max_events,
                    intake.limits.semantic_repairs,
                    intake.limits.wall_seconds,
                    intake.limits.infrastructure_retries,
                    actor.kind,
                    actor.actor_id,
                ),
            )
            deadline = cursor.fetchone()[0]
            self._event(
                cursor, str(task_id), actor, "intake_queued", intake.idempotency_key, {"generation": generation}
            )
            self._audit(
                cursor,
                str(task_id),
                actor,
                "intake",
                f"task:{task_id}",
                "accepted",
                audit_correlation,
                {"intent_digest": intake.intent_digest,
                 **({"t03_pdf_sha256": self._t03_pdf_sha256,
                     "t03_session_id": str(self._t03_session_id)} if one_shot else {})},
            )
            if one_shot:
                authority = intake.m0_authority
                cursor.execute(
                    "SELECT factory.consume_t03_pdf_bootstrap(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (authority.issuer, authority.scope, authority.expires_at,
                     intake.repository_id, intake.policy_digest,
                     self._t03_pdf_sha256, intake.intent_digest, task_id, self._t03_session_id),
                )
                if not cursor.fetchone()[0]:
                    raise AuthorityError("T03 bootstrap authority is not trusted")
            result = IntakeResult(
                TaskProjection(
                    str(task_id),
                    intake.repository_id,
                    TaskStatus.QUEUED,
                    generation,
                    intake.intent_digest,
                    intake.intent_digest,
                    deadline,
                ),
                True,
            )
            self._record_command(
                cursor,
                command_key,
                actor,
                "intake",
                request_digest,
                audit_correlation,
                self._intake_command_result(result),
            )
            return result

    def get_task(self, task_id: str) -> TaskProjection:
        with self._transaction() as cursor:
            return self._get_task(cursor, task_id)

    def _get_task(self, cursor, task_id: str) -> TaskProjection:
        cursor.execute(self._task_select() + " WHERE t.task_id=%s", (task_id,))
        row = cursor.fetchone()
        if not row:
            raise KeyError(task_id)
        return self._projection(row)

    def list_tasks(
        self, *, repository_id: str | None = None, limit: int = 100, cursor_task_id: str | None = None
    ) -> tuple[TaskProjection, ...]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be 1..100")
        conditions, params = [], []
        if repository_id:
            conditions.append("t.repository_id=%s")
            params.append(repository_id)
        if cursor_task_id:
            conditions.append("t.task_id>%s")
            params.append(cursor_task_id)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with self._transaction() as db:
            db.execute(self._task_select() + where + " ORDER BY t.task_id LIMIT %s", (*params, limit))
            return tuple(self._projection(row) for row in db.fetchall())

    def list_task_runs(
        self,
        task_id: str,
        *,
        limit: int,
        cursor_run_id: str | None,
        authorize_repository: Callable[[str], None] | None = None,
    ) -> FactoryRunHistoryPageV1:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be 1..100")
        if cursor_run_id is not None:
            try:
                cursor_run_id = self._history_uuid(cursor_run_id)
            except (TypeError, ValueError) as exc:
                raise ValueError("invalid run cursor") from exc
        with self._transaction() as cursor:
            task = self._get_task(cursor, task_id)
            if authorize_repository is not None:
                authorize_repository(task.repository_id)
            cursor_fence = 0
            if cursor_run_id is not None:
                cursor.execute(
                    "SELECT fence FROM factory.runs WHERE task_id=%s AND run_id=%s",
                    (task_id, cursor_run_id),
                )
                cursor_row = cursor.fetchone()
                if cursor_row is None:
                    raise ValueError("invalid run cursor")
                cursor_fence = cursor_row[0]
            all_items = self._load_task_run_attempts(cursor, task_id, cursor_fence, limit + 1)

        has_more = len(all_items) > limit
        items = all_items[:limit]
        next_cursor = items[-1].run.run_id if has_more else None
        return FactoryRunHistoryPageV1(items, next_cursor)

    def _load_task_run_attempts(self, cursor, task_id: str, after_fence: int, limit: int):
        cursor.execute(
            """WITH page AS MATERIALIZED (
                  SELECT run_id,task_id,owner_id,role,packet_digest,fence,state,
                    lease_expires_at,deadline_at,created_at,released_at
                  FROM factory.runs
                  WHERE task_id=%s AND fence>%s
                  ORDER BY fence
                  LIMIT %s
                )
                SELECT p.run_id,p.task_id,p.owner_id,p.role,p.packet_digest,p.fence,p.state,
                  p.lease_expires_at,p.deadline_at,p.created_at,p.released_at,
                  a.attempt_id,a.task_id,a.run_id,a.attempt_no,a.failure_class,
                  a.failure_code,a.failure_digest,a.created_at,a.finished_at
                FROM page p LEFT JOIN factory.attempts a ON a.run_id=p.run_id
                ORDER BY p.fence,a.attempt_no,a.attempt_id""",
            (task_id, after_fence, limit),
        )

        try:
            grouped: dict[str, list] = {}
            order: list[str] = []
            for row in cursor.fetchall():
                run_id = self._history_uuid(row[0])
                if run_id not in grouped:
                    grouped[run_id] = []
                    order.append(run_id)
                grouped[run_id].append(row)
            if any(
                len(grouped[run_id]) != 1 or grouped[run_id][0][11] is None
                for run_id in order
            ):
                raise ValueError("one attempt per run required")

            return tuple(
                self._run_attempt_snapshot(grouped[run_id][0], task_id)
                for run_id in order
            )
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise StoreUnavailable("run attempt history invariant failed") from exc

    def list_task_events(
        self,
        task_id: str,
        *,
        limit: int,
        cursor_sequence: int | None,
        authorize_repository: Callable[[str], None] | None = None,
    ) -> FactoryEventHistoryPageV1:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be 1..100")
        if (
            cursor_sequence is not None
            and (
                type(cursor_sequence) is not int
                or not 0 <= cursor_sequence <= 9_223_372_036_854_775_807
            )
        ):
            raise ValueError("cursor must be nonnegative")
        with self._transaction() as cursor:
            task = self._get_task(cursor, task_id)
            if authorize_repository is not None:
                authorize_repository(task.repository_id)
            cursor.execute(
                """SELECT event_id,task_id,event_sequence,idempotency_key,actor_id,action,
                  metadata,mandatory_cleanup,created_at
                FROM factory.task_events
                WHERE task_id=%s AND event_sequence>%s
                ORDER BY event_sequence
                LIMIT %s""",
                (task_id, cursor_sequence or 0, limit + 1),
            )
            rows = cursor.fetchall()
        try:
            all_items = tuple(
                self._event_snapshot(row, task_id)
                for row in rows
            )
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise StoreUnavailable("event history invariant failed") from exc
        has_more = len(all_items) > limit
        items = all_items[:limit]
        next_cursor = items[-1].event_sequence if has_more else None
        return FactoryEventHistoryPageV1(items, next_cursor)

    @staticmethod
    def _history_uuid(value) -> str:
        parsed = str(uuid.UUID(str(value)))
        if str(value) != parsed:
            raise ValueError("noncanonical UUID")
        return parsed

    @staticmethod
    def _history_datetime(value, *, nullable: bool = False) -> datetime | None:
        if value is None and nullable:
            return None
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timezone-aware timestamp required")
        return value

    @staticmethod
    def _history_text(value, *, maximum: int = 128) -> str:
        if (
            not isinstance(value, str)
            or not value
            or len(value.encode("utf-8")) > maximum
            or any(ord(character) < 32 for character in value)
        ):
            raise ValueError("invalid history text")
        return value

    @staticmethod
    def _history_digest(value) -> str:
        if not isinstance(value, str):
            raise ValueError("invalid history digest")
        value = value.strip()
        if not HEX64.fullmatch(value):
            raise ValueError("invalid history digest")
        return value

    @classmethod
    def _run_attempt_snapshot(cls, row, requested_task_id: str) -> FactoryRunAttemptV1:
        run_id = cls._history_uuid(row[0])
        run_task_id = cls._history_uuid(row[1])
        attempt_id = cls._history_uuid(row[11])
        attempt_task_id = cls._history_uuid(row[12])
        attempt_run_id = cls._history_uuid(row[13])
        if (
            run_task_id != requested_task_id
            or attempt_task_id != requested_task_id
            or attempt_run_id != run_id
        ):
            raise ValueError("history identity mismatch")
        fence, attempt_no = row[5], row[14]
        if type(fence) is not int or not 1 <= fence <= 9_223_372_036_854_775_807:
            raise ValueError("invalid run fence")
        if type(attempt_no) is not int or not 1 <= attempt_no <= 3:
            raise ValueError("invalid attempt number")
        failure_evidence = row[15:18]
        if not (all(value is None for value in failure_evidence) or all(value is not None for value in failure_evidence)):
            raise ValueError("partial attempt failure evidence")
        failure_class = FailureClass(row[15]) if row[15] is not None else None
        failure_code = cls._history_text(row[16]) if row[16] is not None else None
        failure_digest = cls._history_digest(row[17]) if row[17] is not None else None
        run = FactoryRunV1(
            run_id=run_id,
            task_id=run_task_id,
            owner=cls._history_text(row[2]),
            role=RunRole(row[3]),
            packet_digest=cls._history_digest(row[4]),
            fence=fence,
            state=RunStatus(row[6]),
            lease_expires_at=cls._history_datetime(row[7]),
            deadline_at=cls._history_datetime(row[8]),
            created_at=cls._history_datetime(row[9]),
            released_at=cls._history_datetime(row[10], nullable=True),
        )
        attempt = FactoryAttemptV1(
            attempt_id=attempt_id,
            task_id=attempt_task_id,
            run_id=attempt_run_id,
            attempt_no=attempt_no,
            failure_class=failure_class,
            failure_code=failure_code,
            failure_digest=failure_digest,
            created_at=cls._history_datetime(row[18]),
            finished_at=cls._history_datetime(row[19], nullable=True),
        )
        return FactoryRunAttemptV1(run, attempt)

    @classmethod
    def _validate_event_metadata(cls, metadata: Mapping[str, object]) -> None:
        allowed = {
            "generation",
            "run_id",
            "fence",
            "role",
            "attempts",
            "infrastructure_retries",
            "replacement_intent_digest",
            "accounting_quarantined",
            "from_state",
            "target",
            "reason",
            "operation",
        }
        if set(metadata) - allowed:
            raise ValueError("event metadata contains an unknown field")
        if "generation" in metadata and (
            type(metadata["generation"]) is not int
            or not 1 <= metadata["generation"] <= 2_147_483_647
        ):
            raise ValueError("invalid event generation")
        if "run_id" in metadata:
            cls._history_uuid(metadata["run_id"])
        if "fence" in metadata and (
            type(metadata["fence"]) is not int
            or not 1 <= metadata["fence"] <= 9_223_372_036_854_775_807
        ):
            raise ValueError("invalid event fence")
        if "role" in metadata:
            RunRole(metadata["role"])
        for name, maximum in (("attempts", 3), ("infrastructure_retries", 2)):
            if name in metadata and (
                type(metadata[name]) is not int
                or not 0 <= metadata[name] <= maximum
            ):
                raise ValueError(f"invalid event {name}")
        if "replacement_intent_digest" in metadata:
            cls._history_digest(metadata["replacement_intent_digest"])
        if "accounting_quarantined" in metadata and type(
            metadata["accounting_quarantined"]
        ) is not bool:
            raise ValueError("invalid accounting quarantine marker")
        for name in ("from_state", "target"):
            if name in metadata:
                TaskStatus(metadata[name])
        if "reason" in metadata:
            cls._history_text(metadata["reason"])
        if "operation" in metadata:
            TransitionOperation(metadata["operation"])

    @classmethod
    def _event_snapshot(cls, row, requested_task_id: str) -> FactoryEventV1:
        event_id = cls._history_uuid(row[0])
        event_task_id = cls._history_uuid(row[1])
        if event_task_id != requested_task_id:
            raise ValueError("event task mismatch")
        sequence = row[2]
        if type(sequence) is not int or not 1 <= sequence <= 9_223_372_036_854_775_807:
            raise ValueError("invalid event sequence")
        action = cls._history_text(row[5])
        metadata = row[6]
        if not isinstance(metadata, Mapping):
            raise ValueError("event metadata must be an object")
        if type(row[7]) is not bool:
            raise ValueError("invalid mandatory cleanup marker")
        if action == "released" and row[7] and set(metadata) == {"target", "workspace_result_digest"}:
            # The old finalize writer included the result digest in this private event row.
            cls._history_digest(metadata["workspace_result_digest"])
            metadata = {"target": metadata["target"]}
        cls._validate_event_metadata(metadata)
        return FactoryEventV1(
            event_id=event_id,
            task_id=event_task_id,
            event_sequence=sequence,
            idempotency_key=cls._history_digest(row[3]),
            actor_id=cls._history_text(row[4]),
            action=action,
            metadata=metadata,
            mandatory_cleanup=row[7],
            created_at=cls._history_datetime(row[8]),
        )

    def verify_audit_chain(self, task_id: str) -> bool:
        with self._transaction() as cursor:
            cursor.execute(
                """SELECT previous_digest,current_digest,task_id,run_id,correlation_id,actor_id,action,resource,reason,created_at,metadata,digest_version
                FROM factory.audit_log WHERE task_id=%s ORDER BY audit_id LIMIT 100001""",
                (task_id,),
            )
            rows = cursor.fetchall()
            if not rows or len(rows) > 100_000:
                return False
            previous = "0" * 64
            for row in rows:
                recorded_previous, recorded_current, stored_task_id, run_id, correlation_id, actor, action, resource, reason, received_at, metadata, digest_version = row
                if recorded_previous.strip() != previous:
                    return False
                envelope = {
                    "previous_digest": previous,
                    "actor": actor,
                    "action": action,
                    "resource": resource,
                    "reason": reason,
                    "received_at": received_at,
                    "metadata_digest": canonical_digest(metadata),
                }
                if digest_version == 2:
                    envelope.update(
                        {
                            "digest_version": 2,
                            "task_id": str(stored_task_id),
                            "run_id": str(run_id) if run_id is not None else None,
                            "correlation_id": correlation_id,
                        }
                    )
                expected = canonical_digest(envelope)
                if recorded_current.strip() != expected:
                    return False
                previous = expected
            cursor.execute("SELECT last_digest FROM factory.audit_heads WHERE task_id=%s", (task_id,))
            head = cursor.fetchone()
            return bool(head and head[0].strip() == previous)

    def _is_killed(self, cursor, repositories: tuple[str, ...]) -> bool:
        scopes = ("global",) + tuple(f"repository:{item}" for item in repositories)
        cursor.execute(
            "SELECT bool_or(enabled) FROM (SELECT DISTINCT ON (scope_key) scope_key,enabled FROM factory.kill_switches WHERE scope_key=ANY(%s) ORDER BY scope_key,revision DESC) current",
            (list(scopes),),
        )
        return bool(cursor.fetchone()[0])

    async def landing_stop_snapshot(self, source, actor):
        """Bound connect, role checks and the canonical snapshot by one deadline."""
        import psycopg
        connection = None
        async def observe():
            nonlocal connection
            connection = await psycopg.AsyncConnection.connect(
                self.database_url, connect_timeout=1, autocommit=True,
                options='-c lock_timeout=200ms -c statement_timeout=200ms',
            )
            if connection.info.server_version < 170000:
                raise StoreError('Factory stop observation requires PostgreSQL 17')
            async with connection.cursor() as cursor:
                await cursor.execute('SET search_path=pg_catalog')
                await _validate_capability_session_async(cursor, self._CAPABILITY_ROLE, self._CAPABILITY_LABEL)
                if self._CAPABILITY_ROLE != 'factory_runtime':
                    raise StoreError('unknown database capability')
                await cursor.execute('SET ROLE factory_runtime')
                await cursor.execute('SET search_path=pg_catalog,factory')
                await cursor.execute("SELECT current_user,current_setting('search_path')")
                if await cursor.fetchone() != (self._CAPABILITY_ROLE, 'pg_catalog, factory'):
                    raise StoreError('Factory stop capability unavailable')
                return await self._landing_stop_snapshot_query(cursor, source, actor)
        task = asyncio.create_task(observe())
        try:
            done, _ = await asyncio.wait((task,), timeout=.75)
            if task not in done:
                raise StoreUnavailable('database unavailable')
            return task.result()
        finally:
            # Close before cancellation: psycopg otherwise tries a separate
            # server cancellation request, which itself can wait on an outage.
            if connection is not None:
                await connection.close()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _landing_stop_snapshot_query(self, cursor, source, actor):
        """One statement reads the actual task/creator and both canonical heads."""
        from .factory_stop import FactoryStopError, FactoryStopSnapshot, landing_source_id
        repository_scope = f"repository:{source.repository_id}"
        await cursor.execute(
                """WITH heads AS (
                  SELECT DISTINCT ON (scope_key) scope_key,enabled,revision
                  FROM factory.kill_switches WHERE scope_key=ANY(%s)
                  ORDER BY scope_key,revision DESC
                )
                SELECT t.task_id::text,t.packet_digest,t.repository_id,t.intake_actor_id,t.intake_actor_kind,
                  COALESCE((SELECT revision FROM heads WHERE scope_key='global'),0),
                  COALESCE((SELECT revision FROM heads WHERE scope_key=%s),0),
                  COALESCE((SELECT enabled FROM heads WHERE scope_key='global'),false)
                    OR COALESCE((SELECT enabled FROM heads WHERE scope_key=%s),false)
                FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                WHERE t.repository_id=%s AND i.repository_id=t.repository_id
                  AND t.source_type='api' AND i.source_type=t.source_type AND i.source_id=t.source_id
                  AND t.source_id=%s AND i.source_digest=%s AND i.exact_base_sha=%s
                  AND t.intake_actor_id=%s AND t.intake_actor_kind=%s
                  AND t.deadline_at>clock_timestamp()
                  AND t.state IN ('queued','retry','leased','analyzing','implementing','verifying','reviewing')
                ORDER BY t.generation DESC LIMIT 2""",
                (['global', repository_scope], repository_scope, repository_scope, source.repository_id,
                 landing_source_id(source.job_id), source.content_sha256, source.exact_base_sha,
                 actor.actor_id, actor.kind),
            )
        rows = await cursor.fetchall()
        if len(rows) != 1:
            raise FactoryStopError('factory_stop_binding_required')
        task, packet, repository, owner, kind, global_revision, repository_revision, stopped = rows[0]
        return FactoryStopSnapshot(task, packet, repository, owner, kind, source.job_id, source.input_digest,
                                   source.content_sha256, source.exact_base_sha, source.exact_base_tree,
                                   global_revision, repository_revision, stopped)

    def claim(self, request, actor: Actor, now: datetime, *, idempotency_key: str | None = None, correlation_id: str | None = None, workflow_candidate=None) -> LeaseGrant | None:
        if actor.kind != "worker" or request.owner != actor.actor_id:
            raise StoreError("claim owner must match worker actor")
        from .workflow import WorkflowCandidate, WorkflowRejected
        if workflow_candidate is not None and not isinstance(workflow_candidate, WorkflowCandidate):
            raise WorkflowRejected("candidate-invalid")
        if workflow_candidate is not None and self.workflow_boundary is None:
            raise WorkflowRejected("workflow-boundary-unavailable")
        from contextlib import nullcontext
        authority_lock = (self.workflow_boundary.locked() if workflow_candidate is not None
                          and hasattr(self.workflow_boundary, 'locked') else nullcontext())
        with authority_lock, self._transaction() as cursor:
            if workflow_candidate is not None:
                # The trusted boundary locks current authority and prerequisites here.
                # This is before replay, so a handoff also invalidates cached grants.
                self.workflow_boundary.validate(
                    cursor, workflow_candidate, request.owner, workflow_candidate.factory_task_id
                )
            command = {
                "owner": request.owner,
                "role": request.role.value,
                "repositories": list(request.repositories),
                "lease_seconds": request.lease_seconds,
                **({"workflow_candidate": workflow_candidate.to_dict()} if workflow_candidate is not None else {}),
            }
            replay, prior, request_digest = self._command_replay(cursor, idempotency_key, actor, "claim", command)
            if replay:
                value = prior["grant"]
                if value is None:
                    return None
                grant = LeaseGrant(
                    value["task_id"], value["run_id"], value["owner"], RunRole(value["role"]), value["fence"],
                    datetime.fromisoformat(value["expires_at"].replace("Z", "+00:00")), value["packet_digest"]
                )
                if workflow_candidate is not None:
                    self._lock_grant(cursor, grant)
                return grant
            def no_grant() -> None:
                self._record_command(
                    cursor, idempotency_key, actor, "claim", request_digest, correlation_id, {"grant": None}
                )
                return None
            if self._is_killed(cursor, request.repositories):
                return no_grant()
            cursor.execute(
                "SELECT * FROM factory.capacity_eligible_repositories(%s,%s)",
                (request.role.value, list(request.repositories)),
            )
            eligible_repositories = tuple(row[0] for row in cursor.fetchall())
            if not eligible_repositories:
                return no_grant()
            # Keep the approved projection reserved even after a worker profile rollback.
            from .packet_scope import PacketBoundary
            cursor.execute(
                """SELECT t.task_id,t.repository_id,t.packet_digest,t.deadline_at,t.infrastructure_retries,t.state
                FROM factory.tasks t WHERE t.state IN ('queued','retry') AND t.repository_id=ANY(%s)
                AND (%s::uuid IS NULL OR t.task_id=%s::uuid)
                AND (%s OR NOT EXISTS (SELECT 1 FROM factory.accepted_intents wi
                    WHERE wi.intent_id=t.intent_id AND wi.source_id LIKE 'workflow:v1:%%'))
                AND (%s OR (t.repository_id,t.source_type) <> ('Dimkox/Getzilla','github_issue_projection'))
                AND t.deadline_at>clock_timestamp() AND NOT t.accounting_blocked
                AND t.cost_reserved_micros=0 AND t.tokens_reserved=0 AND t.wall_reserved_seconds=0
                AND NOT EXISTS (SELECT 1 FROM factory.budget_reservations b
                  WHERE b.task_id=t.task_id AND b.released_at IS NULL)
                AND factory.semantic_task_claimable(
                  t.task_id,t.intent_id,t.intake_actor_kind,t.intake_actor_id,
                  %s,%s
                )
                ORDER BY t.created_at,t.task_id FOR UPDATE SKIP LOCKED LIMIT 1""",
                (list(eligible_repositories),
                 workflow_candidate.factory_task_id if workflow_candidate else None,
                 workflow_candidate.factory_task_id if workflow_candidate else None,
                 workflow_candidate is not None,
                 workflow_candidate is not None and type(self.workflow_boundary) is PacketBoundary,
                 request.owner, request.role.value),
            )
            row = cursor.fetchone()
            if not row:
                return no_grant()
            task_id, repository_id, packet_digest, deadline, infrastructure_retries, task_state = row
            if workflow_candidate is not None:
                self.workflow_boundary.validate(cursor, workflow_candidate, request.owner, str(task_id))
            current = TaskStatus(task_state)
            cursor.execute("SELECT COALESCE(max(attempt_no),0)+1 FROM factory.attempts WHERE task_id=%s", (task_id,))
            attempt_no = cursor.fetchone()[0]
            if attempt_no > infrastructure_retries + 1:
                completed_attempts = attempt_no - 1
                evidence = {
                    "attempts": completed_attempts,
                    "infrastructure_retries": infrastructure_retries,
                    "from_state": current.value,
                    "target": TaskStatus.DEAD.value,
                    "operation": TransitionOperation.RETRY_EXHAUSTED.value,
                }
                key = canonical_digest(
                    {
                        "action": "retry_exhausted",
                        "task_id": str(task_id),
                        **evidence,
                    }
                )
                self._apply_task_transition(
                    cursor,
                    str(task_id),
                    current,
                    TaskStatus.DEAD,
                    TransitionCommand(
                        "control_plane",
                        TaskStatus.DEAD,
                        TransitionOperation.RETRY_EXHAUSTED,
                    ),
                    terminal=True,
                )
                self._event(
                    cursor,
                    str(task_id),
                    actor,
                    "retry_exhausted",
                    key,
                    evidence,
                    mandatory_cleanup=True,
                )
                self._audit(
                    cursor,
                    str(task_id),
                    actor,
                    "claim",
                    f"task:{task_id}",
                    "retry_exhausted",
                    correlation_id or idempotency_key or key,
                    evidence,
                )
                return no_grant()
            cursor.execute(
                "INSERT INTO factory.lease_sequences(task_id,last_fence) VALUES (%s,1) ON CONFLICT(task_id) DO UPDATE SET last_fence=factory.lease_sequences.last_fence+1 RETURNING last_fence",
                (task_id,),
            )
            fence = cursor.fetchone()[0]
            run_id = uuid.uuid4()
            cursor.execute(
                "SELECT LEAST(clock_timestamp()+(%s * interval '1 second'),%s)", (request.lease_seconds, deadline)
            )
            expires = cursor.fetchone()[0]
            cursor.execute(
                "INSERT INTO factory.runs(run_id,task_id,owner_id,role,packet_digest,fence,state,lease_expires_at,deadline_at) VALUES (%s,%s,%s,%s,%s,%s,'leased',%s,%s)",
                (run_id, task_id, request.owner, request.role.value, packet_digest, fence, expires, deadline),
            )
            cursor.execute(
                "INSERT INTO factory.attempts(attempt_id,task_id,run_id,attempt_no) VALUES (%s,%s,%s,%s)",
                (uuid.uuid4(), task_id, run_id, attempt_no),
            )
            cursor.execute(
                "SELECT factory.capacity_allocate(%s,%s,%s,%s,%s)",
                (uuid.uuid4(), run_id, task_id, repository_id, request.role.value),
            )
            if not cursor.fetchone()[0]:
                raise StoreError("capacity changed during claim")
            self._apply_task_transition(
                cursor,
                str(task_id),
                current,
                TaskStatus.LEASED,
                TransitionCommand(
                    "control_plane", TaskStatus.LEASED, TransitionOperation.CLAIM
                ),
                current_run_id=str(run_id),
                current_fence=fence,
            )
            key = canonical_digest({"action": "claim", "run_id": str(run_id), "fence": fence})
            metadata = {
                "from_state": current.value,
                "target": TaskStatus.LEASED.value,
                "operation": TransitionOperation.CLAIM.value,
                "run_id": str(run_id),
                "fence": fence,
                "role": request.role.value,
            }
            self._event(
                cursor,
                str(task_id),
                actor,
                "claimed",
                key,
                metadata,
            )
            self._audit(
                cursor,
                str(task_id),
                actor,
                "claim",
                f"run:{run_id}",
                "scheduled",
                correlation_id or idempotency_key or key,
                metadata,
                str(run_id),
            )
            grant = LeaseGrant(
                str(task_id), str(run_id), request.owner, request.role, fence, expires, packet_digest.strip()
            )
            self._record_command(
                cursor, idempotency_key, actor, "claim", request_digest, correlation_id,
                {"grant": {
                    "task_id": grant.task_id, "run_id": grant.run_id, "owner": grant.owner,
                    "role": grant.role.value, "fence": grant.fence,
                    "expires_at": grant.expires_at.isoformat().replace("+00:00", "Z"),
                    "packet_digest": grant.packet_digest,
                }},
            )
            return grant

    def workflow_intake_bindings(self, *, owner: str):
        from .workflow import WorkflowRejected
        if self.workflow_boundary is None:
            raise WorkflowRejected("workflow-boundary-unavailable")
        with self.workflow_boundary.locked():
            result = self.workflow_boundary.describe()
            if result['owner'] != owner:
                raise WorkflowRejected("owner")
            return result

    def publish_root_workflow(self, task_id, expected_graph, expected_authority, observation, *, actor, now):
        from .workflow import (
            NativeWorkflowBoundary, WorkflowRejected, build_root_workflow_intakes, root_workflow_publication_key,
        )

        boundary = self.workflow_boundary
        if not isinstance(boundary, NativeWorkflowBoundary) or task_id != boundary.product_root:
            raise WorkflowRejected('root-unavailable')
        with boundary.locked(), self._transaction() as cursor:
            current = boundary._native_inputs()
            plan = boundary.describe(current)
            if (plan['graph_digest'], plan['authority_digest']) != (expected_graph, expected_authority):
                raise WorkflowRejected('stale-graph-publication')
            if current['report']['status'] != 'pass':
                raise WorkflowRejected('requirements-conflict')
            root = boundary.admitted_root(cursor, current, actor=actor)
            intakes = build_root_workflow_intakes(root, task_id, plan, observation, now=now)
            if not self._verify_m0_authority(cursor, intakes[0][1]):
                raise AuthorityError('M0 authority is not trusted for node publication')
            request = {'root_task_id': task_id, 'graph_digest': expected_graph,
                       'authority_digest': expected_authority}
            action = 'workflow.publish/v1'
            key = root_workflow_publication_key(task_id)
            replay, prior, request_digest = self._command_replay(cursor, key, actor, action, request)
            if replay:
                return prior
            tasks = {}
            for node_key, intake in sorted(intakes, key=lambda pair: pair[1].source_id):
                result = self._intake_transaction(intake, actor, correlation_id=key, shared_cursor=cursor)
                tasks[node_key] = result.task.task_id
            response = dict(request, nodes=tasks)
            self._record_command(cursor, key, actor, action, request_digest, key, response)
            return response

    @staticmethod
    def _continuation_handoffs(handoffs):
        """Canonicalize a copy of the exact evidence shared by both admission cuts."""
        from copy import deepcopy
        from .workflow import WorkflowRejected
        if not isinstance(handoffs, dict) or set(handoffs) != {'architecture', 'governance', 'm0_authority'}:
            raise WorkflowRejected('continuation-authority-required')
        try:
            value = deepcopy(handoffs)
            observed = datetime.fromisoformat(value['m0_authority']['observed_at'])
            if observed.tzinfo is None:
                raise ValueError()
            value['m0_authority']['observed_at'] = observed.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
            return value, canonical_digest(value)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise WorkflowRejected('continuation-authority-required') from exc

    def _prepare_workflow_continuation(self, cursor, task_id, expectation, *, current,
                                       expected_intent_digest, observation, request, handoffs,
                                       handoffs_digest, actor, now):
        """One read/lock-only admission predicate, shared before and after checkout FF.

        The caller owns the native lock and SQL transaction. Preview inputs may
        project only the new head; the final transaction always reads the actual
        native inputs again. This method neither creates a task nor writes a
        receipt, and must not consult network/authorization callbacks.
        """
        from .workflow import (
            WorkflowRejected, build_rebound_workflow_intake, predecessor_workflow_inputs,
            root_workflow_continuation_key, root_workflow_publication_key,
            verify_historical_merge_identity,
        )
        boundary, subject = self.workflow_boundary, expectation.subject
        key, action = root_workflow_continuation_key(task_id), 'workflow.continue/v1'
        if current['head'] != expectation.merge_sha or current['report']['status'] != 'pass':
            raise WorkflowRejected('continuation-native-mismatch')
        previous = predecessor_workflow_inputs(current, subject.base_sha)
        root = boundary.admitted_root(cursor, previous, actor=actor, live=False, verify=False)
        if (root.intent_digest != expected_intent_digest or root.exact_base_sha != subject.base_sha or root.governance.exact_head_sha != subject.base_sha):
            raise WorkflowRejected('continuation-original-intent-mismatch')
        replay, prior, digest = self._command_replay(cursor, key, actor, action, request)
        if replay:
            observed, _ = boundary._snapshot(cursor)
            integration = observed['context'].get('observed_integration')
            if (not isinstance(prior, dict) or not isinstance(integration, dict)
                    or integration.get('operation_key') != observation.operation_key
                    or integration.get('current_head_sha') != expectation.merge_sha
                    or prior.get('nodes') != observed['bindings']):
                raise WorkflowRejected('continuation-publication-mismatch')
            return True, prior, digest, None
        cursor.execute("""SELECT result FROM factory.command_results
            WHERE idempotency_key=%s AND action='workflow.publish/v1'""",
            (root_workflow_publication_key(task_id),))
        publication_row = cursor.fetchone()
        publication = publication_row[0] if publication_row else None
        if (not isinstance(publication, dict) or set(publication) !=
                {'root_task_id', 'nodes', 'graph_digest', 'authority_digest'}
                or publication['root_task_id'] != task_id
                or publication['graph_digest'] != current['graph']['graph_digest']
                or publication['authority_digest'] != previous['authority_digest']):
            raise WorkflowRejected('continuation-original-publication-mismatch')
        plan = boundary.describe(current)
        nodes = {node['node_key']: node for node in plan['nodes']}
        graph = {node['key']: node for node in current['graph']['tasks']}
        bindings = publication['nodes']
        merged = [k for k, task in bindings.items() if task == subject.task_id]
        if (len(nodes) != 2 or set(nodes) != set(bindings) or len(merged) != 1):
            raise WorkflowRejected('continuation-first-chain-required')
        a = merged[0]
        b = next(k for k in nodes if k != a)
        if graph[a]['depends_on'] or graph[b]['depends_on'] != [graph[a]['task_id']]:
            raise WorkflowRejected('continuation-first-chain-required')
        # The exact draft proposal was durably observed by T09 before merge.
        proposal_key = canonical_digest({'contract': 'github.delivery.observed/v1',
                                          'operation_key': subject.operation_key})
        cursor.execute("""SELECT result FROM factory.command_results
            WHERE idempotency_key=%s AND action='github.delivery.observed/v1'""", (proposal_key,))
        proposal_row = cursor.fetchone()
        expected_proposal = dict(number=expectation.proposal_number, repository_id=subject.repository_id,
            base_ref=subject.base_ref, base_sha=subject.base_sha, head_ref=subject.head_ref,
            head_sha=subject.head_sha, operation_key=subject.operation_key, state='OPEN', draft=True)
        if not proposal_row or proposal_row[0] != dict(state='proposal_observed', observation=expected_proposal):
            raise WorkflowRejected('continuation-proposal-unavailable')
        # Use the same source lock ordering as native admission/claim.
        for source_id in sorted(node['source_id'] for node in nodes.values()):
            cursor.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',
                           (f'{boundary.repository_id}\x1fapi\x1f{source_id}',))
        rows = {}
        for name in sorted(nodes, key=lambda item: nodes[item]['source_id']):
            node = nodes[name]
            cursor.execute("""SELECT t.state,t.current_run_id,i.body,t.created_at,
                    floor(extract(epoch FROM t.deadline_at-clock_timestamp()))::int,
                    EXISTS (SELECT 1 FROM factory.runs r WHERE r.task_id=t.task_id),
                    (t.cost_reserved_micros=0 AND t.cost_observed_micros=0
                     AND t.tokens_reserved=0 AND t.tokens_observed=0 AND NOT t.accounting_blocked)
                FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                WHERE t.task_id=%s AND t.repository_id=%s AND t.source_type='api' AND t.source_id=%s
                AND t.generation=(SELECT max(newer.generation) FROM factory.tasks newer
                    WHERE newer.repository_id=t.repository_id AND newer.source_type=t.source_type
                    AND newer.source_id=t.source_id)
                FOR UPDATE OF t""", (bindings[name], boundary.repository_id, node['source_id']))
            row = cursor.fetchone()
            if not row:
                raise WorkflowRejected('continuation-task-mapping')
            body = row[2]
            if (body['source_digest'] != boundary.intent_source_digest(
                    publication['graph_digest'], previous['authority_digest'], name)
                    or body['spec_digest'] != current['authority']['spec_digest']
                    or body['governance']['exact_head_sha'] != subject.base_sha
                    or body['exact_base_sha'] != subject.base_sha
                    or body['policy_digest'] != root.policy_digest
                    or body['acceptance_ids'] != node['acceptance_ids']):
                raise WorkflowRejected('continuation-task-mapping')
            rows[name] = row
        if rows[a][0] != 'ready_for_human' or rows[a][1] is not None or not rows[a][5]:
            raise WorkflowRejected('continuation-merged-evidence-unavailable')
        if rows[b][0] != 'queued' or rows[b][1] is not None or rows[b][5] or not rows[b][6]:
            raise WorkflowRejected('continuation-successor-already-spent')
        cursor.execute('SELECT factory.workflow_prerequisite_evidence_v1(%s,%s,%s,%s,%s)',
            (bindings[a], boundary.repository_id, rows[a][2]['source_digest'],
             current['authority']['spec_digest'], subject.base_sha))
        proof_row = cursor.fetchone()
        proof = proof_row[0].get('proof') if proof_row and isinstance(proof_row[0], dict) else None
        if not isinstance(proof, dict) or (proof.get('run_id'), proof.get('fence'),
                proof.get('result_digest'), proof.get('verdict_digest')) != (
                subject.run_id, subject.fence, subject.workspace_result_digest, subject.verdict_digest):
            raise WorkflowRejected('continuation-merged-evidence-unavailable')
        if not verify_historical_merge_identity(cursor, subject):
            raise WorkflowRejected('continuation-merged-evidence-unavailable')
        body = {k: v for k, v in rows[b][2].items() if k not in {'intent_digest', 'idempotency_key'}}
        body['m0_authority'] = {k: v for k, v in body['m0_authority'].items() if v is not None}
        prior_intake = TaskIntakeV1.from_dict(body, now=rows[b][3])
        if prior_intake.intent_digest != rows[b][2]['intent_digest']:
            raise WorkflowRejected('continuation-task-mapping')
        replacement = build_rebound_workflow_intake(prior_intake, task_id, node=nodes[b],
            handoffs=handoffs, remaining_seconds=rows[b][4], operation_key=observation.operation_key, now=now)
        material = replacement.to_dict()
        actual_handoffs = {name: material[name] for name in ('architecture', 'governance', 'm0_authority')}
        actual_handoffs['m0_authority'] = {k: v for k, v in actual_handoffs['m0_authority'].items() if v is not None}
        if canonical_digest(actual_handoffs) != handoffs_digest:
            raise WorkflowRejected('continuation-authority-required')
        if not self._verify_m0_authority(cursor, replacement):
            raise AuthorityError('M0 authority is not trusted for continuation')
        return False, None, digest, (replacement, root, publication, bindings, a, b, proof)

    def _preflight_workflow_after_integration(self, cursor, task_id, expectation, *,
                                              expected_intent_digest, observation, handoffs, actor, now):
        """Before FF, validate the eventual rebound without changing SQL or Git.

        Caller holds both locks and independently observes/authorizes the effect.
        A recovery already at the exact merge uses actual current inputs, never
        a new forward checkout mutation. No other HEAD is admissible.
        """
        from .github_delivery_merge import MergeExpectation, MergedEffectObservation
        from .workflow import NativeWorkflowBoundary, WorkflowRejected, predecessor_workflow_inputs
        boundary = self.workflow_boundary
        if (type(boundary) is not NativeWorkflowBoundary or task_id != boundary.product_root
                or type(expectation) is not MergeExpectation or type(observation) is not MergedEffectObservation
                or observation.expectation != expectation or observation.observed_base_tip != expectation.merge_sha
                or actor.kind != 'operator' or not {'task:submit', 'semantic:read'} <= actor.scopes
                or boundary.repository_id not in actor.repositories
                or expectation.subject.repository_id != boundary.repository_id):
            raise WorkflowRejected('continuation-authority-required')
        handoffs, handoffs_digest = self._continuation_handoffs(handoffs)
        request = dict(root_task_id=task_id, expected_intent_digest=expected_intent_digest,
                       observation=observation.to_dict(), handoffs=handoffs)
        current = boundary._native_inputs()
        original_head = current['head']
        if original_head == expectation.subject.base_sha:
            verify_sources = getattr(boundary.native_port, 'verify_continuation_sources', None)
            if not callable(verify_sources) or verify_sources(current, expectation.merge_sha) is not True:
                raise WorkflowRejected('continuation-native-source-changed')
            current = predecessor_workflow_inputs(current, expectation.merge_sha)
        elif original_head != expectation.merge_sha:
            raise WorkflowRejected('continuation-native-mismatch')
        replay, _, _, _ = self._prepare_workflow_continuation(cursor, task_id, expectation, current=current,
            expected_intent_digest=expected_intent_digest, observation=observation, request=request,
            handoffs=handoffs, handoffs_digest=handoffs_digest, actor=actor, now=now)
        if replay and original_head != expectation.merge_sha:
            raise WorkflowRejected('continuation-publication-mismatch')

    def refresh_workflow_after_integration(self, task_id, expectation, *, expected_intent_digest,
                                           observer, authority, handoffs, actor, now):
        """First exact two-node integration; no new root, queue, or fresh budget.

        This is a trusted host port, not an HTTP endpoint. The actual merged
        effect is observed before the transaction; only a verified observation
        and independently admitted new-head handoffs can replace the successor.
        The configured host authority checks (MergeExpectation, handoffs_digest)
        against independently obtained handoffs; a callback is not that producer.
        """
        from .github_delivery_merge import GhMergeObserver, MergeExpectation
        from .workflow import (
            NativeWorkflowBoundary, WorkflowRejected, root_workflow_continuation_key,
        )

        boundary = self.workflow_boundary
        if (type(boundary) is not NativeWorkflowBoundary or task_id != boundary.product_root
                or type(observer) is not GhMergeObserver or type(expectation) is not MergeExpectation
                or actor.kind != 'operator' or not {'task:submit', 'semantic:read'} <= actor.scopes
                or boundary.repository_id not in actor.repositories
                or expectation.subject.repository_id != boundary.repository_id
                or not isinstance(handoffs, dict)
                or set(handoffs) != {'architecture', 'governance', 'm0_authority'}):
            raise WorkflowRejected('continuation-authority-required')
        key = root_workflow_continuation_key(task_id)
        action = 'workflow.continue/v1'
        request_handoffs, handoffs_digest = self._continuation_handoffs(handoffs)

        def bound_authority(value):
            # The existing trusted host authority must authorize this exact
            # merge AND the canonical fresh handoff evidence, not either alone.
            return value == expectation and authority(value, handoffs_digest) is True

        observation = observer.observe_merged(expectation, authority=bound_authority)
        if observation.observed_base_tip != expectation.merge_sha:
            raise WorkflowRejected('continuation-advanced-base')
        request = dict(root_task_id=task_id, expected_intent_digest=expected_intent_digest,
                       observation=observation.to_dict(), handoffs=request_handoffs)

        @contextmanager
        def observed_native_lock():
            with boundary.locked():
                # Repeat the exact remote observation after entering the native
                # lock, before the SQL transaction. No network read is held in SQL.
                fresh = observer.observe_merged(expectation, authority=bound_authority)
                if fresh != observation or fresh.observed_base_tip != expectation.merge_sha:
                    raise WorkflowRejected('continuation-advanced-base')
                yield

        with observed_native_lock(), self._transaction() as cursor:
            current = boundary._native_inputs()
            if bound_authority(expectation) is not True:
                raise WorkflowRejected('continuation-authority-required')
            replay, prior, digest, prepared = self._prepare_workflow_continuation(cursor, task_id, expectation,
                current=current, expected_intent_digest=expected_intent_digest, observation=observation,
                request=request, handoffs=request_handoffs, handoffs_digest=handoffs_digest, actor=actor, now=now)
            if replay:
                return prior
            replacement, root, publication, bindings, a, b, proof = prepared
            if bound_authority(expectation) is not True:
                raise WorkflowRejected('continuation-authority-required')
            # Readers validate against tasks.created_at (transaction start).
            # The observation must also still be fresh after acquiring the locks.
            m0 = request_handoffs['m0_authority']
            cursor.execute("SELECT transaction_timestamp(), clock_timestamp()")
            created_at, checked_at = cursor.fetchone()
            M0AuthorityV1.from_dict(m0, now=created_at)
            M0AuthorityV1.from_dict(m0, now=checked_at)
            result = self._intake_transaction(replacement, actor, correlation_id=key, shared_cursor=cursor)
            if not result.created or result.task.task_id == bindings[b]:
                raise WorkflowRejected('continuation-successor-not-rebound')
            response = dict(root_task_id=task_id, graph_digest=publication['graph_digest'],
                authority_digest=current['authority_digest'], nodes={a: bindings[a], b: result.task.task_id},
                predecessor=publication, root_intent_digest=root.intent_digest, merged_node=a,
                merged_evidence=proof, operation_key=observation.operation_key, observation=observation.to_dict())
            if bound_authority(expectation) is not True:
                raise WorkflowRejected('continuation-authority-required')
            # If intake waited, reject inside the shared transaction so it rolls back.
            cursor.execute("SELECT clock_timestamp()")
            M0AuthorityV1.from_dict(m0, now=cursor.fetchone()[0])
            self._record_command(cursor, key, actor, action, digest, key, response)
            return response

    def workflow_ready(self, *, owner: str, node_key: str | None = None):
        from .workflow import WorkflowRejected
        if self.workflow_boundary is None:
            raise WorkflowRejected("workflow-boundary-unavailable")
        with self.workflow_boundary.locked(), self._transaction() as cursor:
            state, _ = self.workflow_boundary._snapshot(cursor)
            if state['owner'] != owner:
                raise WorkflowRejected("owner")
            if node_key is None:
                return self.workflow_boundary.ready(cursor)
            return self.workflow_boundary.candidate(cursor, node_key)

    def workflow_context(self, grant):
        from .workflow import WorkflowRejected
        if self.workflow_boundary is None:
            raise WorkflowRejected("workflow-boundary-unavailable")
        with self.workflow_boundary.locked(), self._transaction() as cursor:
            state, _ = self.workflow_boundary._snapshot(cursor)
            self._lock_grant(cursor, grant)
            if state['owner'] != grant.owner or grant.task_id not in state['bindings'].values():
                raise WorkflowRejected("owner")
            return state['context']

    def workflow_semantic_requirements(self, packet, *, include_source=False):
        """Read exact source-bound native node keys, or detached canonical records, after finalization."""
        from copy import deepcopy
        from .acceptance import AcceptanceError, requirement_ref
        from .execution_contracts import ExecutionContractError
        from .semantic_contracts import RequirementRefV1
        from .workflow import NativeWorkflowBoundary, WorkflowRejected

        boundary = self.workflow_boundary
        if type(boundary) is not NativeWorkflowBoundary:
            raise ExecutionContractError("semantic_native_binding_mismatch")
        try:
            with boundary.locked(), self._transaction() as cursor:
                state, nodes = boundary._snapshot(cursor)
                context = state["context"]
                keys = [key for key, task_id in state["bindings"].items() if task_id == packet.task_id]
                if (len(keys) != 1 or boundary.repository_id != packet.repository_id
                        or state["owner"] != packet.owner):
                    raise ValueError()
                key = keys[0]
                if (context["intent_digests"][key] != packet.legacy_intent_digest
                        or context["base_sha"][key] != packet.authority.exact_base_sha
                        or context["head_sha"] != packet.authority.exact_head_sha):
                    raise ValueError()
                covers = set(nodes[key]["covers"])
                requirements = context["requirements"]
                if (covers - set(requirements)
                        or {value for value in covers if value.startswith("AC-")} != set(packet.acceptance_ids)):
                    raise ValueError()
                # Match the writer's source scope: node-specific ACs and global invariants/forbidden outcomes.
                required = covers | {value for value in requirements if value.startswith(("INV-", "FORBID-"))}
                bound = {RequirementRefV1.from_dict(requirement_ref(value)).key: value for value in required}
                if include_source is not True:
                    return frozenset(bound)
                records = {}
                for requirement_key, value in sorted(bound.items()):
                    record = requirements[value]
                    if (type(record) is not dict or record.get("id") != value
                            or type(record.get("statement")) is not str or not record["statement"].strip()):
                        raise ValueError()
                    canonical_digest(record)
                    records[requirement_key] = deepcopy(record)
                return records
        except (WorkflowRejected, AcceptanceError, KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ExecutionContractError("semantic_native_binding_mismatch") from exc

    def execution_material(self, grant: LeaseGrant, *, workflow_candidate=None) -> dict[str, object]:
        from contextlib import nullcontext
        authority_lock = (self.workflow_boundary.locked() if workflow_candidate is not None
                          and hasattr(self.workflow_boundary, 'locked') else nullcontext())
        with authority_lock, self._transaction() as cursor:
            if workflow_candidate is not None:
                self.workflow_boundary.validate(cursor, workflow_candidate, grant.owner, grant.task_id)
            self._lock_grant(cursor, grant)
            cursor.execute(
                """SELECT t.repository_id,t.packet_digest,t.deadline_at,i.body
                FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                WHERE t.task_id=%s AND t.current_run_id=%s""",
                (grant.task_id, grant.run_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise FenceError("stale or expired fence")
            repository_id, legacy_digest, deadline, body = row
            if isinstance(body, str):
                body = json.loads(body)
            try:
                return {
                    "repository_id": repository_id,
                    "legacy_intent_digest": legacy_digest.strip(),
                    "route_id": body["route_id"],
                    "change_id": body["change_id"],
                    "exact_base_sha": body["exact_base_sha"],
                    "exact_head_sha": body["governance"]["exact_head_sha"],
                    "spec_digest": body["spec_digest"],
                    "architecture_digest": body["architecture"]["architecture_digest"],
                    "governance_digest": body["governance"]["governance_digest"],
                    "policy_digest": body["policy_digest"],
                    "acceptance_ids": body["acceptance_ids"],
                    "limits": body["limits"],
                    "deadline": deadline.isoformat().replace("+00:00", "Z"),
                }
            except (KeyError, TypeError) as exc:
                raise StoreError("accepted intent cannot build an execution packet") from exc

    def repair_execution_parent(self, grant: LeaseGrant) -> dict[str, object] | None:
        """Observe the immutable exact parent behind one current bound repair writer."""
        with self._transaction() as cursor:
            self._lock_grant(cursor, grant)
            cursor.execute(
                "SELECT intake_actor_kind FROM factory.tasks WHERE task_id=%s", (grant.task_id,),
            )
            if cursor.fetchone()[0] != "repair_broker":
                return None
            cursor.execute(
                "SELECT factory.semantic_repair_execution_parent(%s,%s,%s,%s,%s)",
                (grant.task_id, grant.run_id, grant.owner, grant.fence, grant.packet_digest),
            )
            value = cursor.fetchone()[0]
        if (not isinstance(value, dict) or set(value) != {"task_id", "run_id", "fence", "result_digest"}
                or type(value["fence"]) is not int or value["fence"] < 1
                or not isinstance(value["result_digest"], str) or not HEX64.fullmatch(value["result_digest"])):
            raise StoreError("repair execution parent unavailable")
        return value

    def execution_parent_results(self, grant: LeaseGrant) -> tuple[dict[str, object], ...]:
        """The exact task and run of the accepted results that the leased node depends on.

        The derivation is one locked read of the graph boundary: the acceptance proof names the run
        that was accepted for every dependency of the node, so the launcher can verify the exact
        result ref of each parent instead of a fresher run of the same parent task. A task that is
        not bound to a node of the graph has no parent results.
        """
        from .workflow import WorkflowRejected
        if self.workflow_boundary is None:
            return ()
        with self._transaction() as cursor:
            self._lock_grant(cursor, grant)
            try:
                return self.workflow_boundary.parent_results(cursor, grant.task_id, grant.owner)
            except WorkflowRejected as exc:
                raise StoreError("workflow_parent_results_unavailable") from exc

    def start_execution(
        self,
        grant: LeaseGrant,
        packet,
        manifest,
        actor: Actor,
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
        workflow_candidate=None,
    ) -> ExecutionGrant:
        from contextlib import nullcontext
        authority_lock = (self.workflow_boundary.locked() if workflow_candidate is not None
                          and hasattr(self.workflow_boundary, 'locked') else nullcontext())
        with authority_lock, self._transaction() as cursor:
            if workflow_candidate is not None:
                self.workflow_boundary.validate(cursor, workflow_candidate, grant.owner, grant.task_id)
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            self._lock_grant(cursor, grant)
            command = {
                "run_id": grant.run_id,
                "legacy_packet_digest": grant.packet_digest,
                "execution_packet_digest": packet.packet_digest,
                "manifest_digest": manifest.manifest_digest,
            }
            replay, prior, request_digest = self._command_replay(
                cursor, idempotency_key, actor, "execution_start", command
            )
            if replay:
                return ExecutionGrant(
                    grant,
                    prior["packet_digest"],
                    prior["manifest_digest"],
                    prior["workspace_handle"],
                    prior["provider_id"],
                    ExecutionStage(prior["stage"]),
                )
            cursor.execute(
                "SELECT factory.execution_start(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)",
                (
                    grant.task_id,
                    grant.run_id,
                    grant.owner,
                    grant.fence,
                    grant.packet_digest,
                    packet.packet_digest,
                    manifest.manifest_digest,
                    manifest.workspace_handle,
                    manifest.provider_id,
                    json.dumps(packet.to_dict(), sort_keys=True, separators=(",", ":")),
                    json.dumps(manifest.to_dict(), sort_keys=True, separators=(",", ":")),
                ),
            )
            if not cursor.fetchone()[0]:
                raise FenceError("stale or expired fence")
            result = ExecutionGrant(
                grant,
                packet.packet_digest,
                manifest.manifest_digest,
                manifest.workspace_handle,
                manifest.provider_id,
                ExecutionStage.PREPARED,
            )
            recorded = {
                "packet_digest": result.packet_digest,
                "manifest_digest": result.manifest_digest,
                "workspace_handle": result.workspace_handle,
                "provider_id": result.provider_id,
                "stage": result.stage.value,
            }
            self._record_command(
                cursor,
                idempotency_key,
                actor,
                "execution_start",
                request_digest,
                correlation_id,
                recorded,
            )
            self._audit(
                cursor,
                grant.task_id,
                actor,
                "execution_start",
                f"run:{grant.run_id}",
                "packet_manifest_persisted",
                correlation_id or idempotency_key or packet.packet_digest,
                {"packet_digest": packet.packet_digest, "manifest_digest": manifest.manifest_digest},
                grant.run_id,
            )
            return result

    def advance_execution(
        self,
        grant: LeaseGrant,
        packet_digest: str,
        stage: ExecutionStage,
        actor: Actor,
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> ExecutionStage:
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            self._lock_grant(cursor, grant)
            command = {"run_id": grant.run_id, "packet_digest": packet_digest, "stage": stage.value}
            replay, prior, request_digest = self._command_replay(
                cursor, idempotency_key, actor, "execution_advance", command
            )
            if replay:
                return ExecutionStage(prior["stage"])
            cursor.execute(
                "SELECT factory.execution_advance(%s,%s,%s,%s,%s,%s,%s)",
                (
                    grant.task_id,
                    grant.run_id,
                    grant.owner,
                    grant.fence,
                    grant.packet_digest,
                    packet_digest,
                    stage.value,
                ),
            )
            if not cursor.fetchone()[0]:
                raise FenceError("stale execution stage or fence")
            self._record_command(
                cursor,
                idempotency_key,
                actor,
                "execution_advance",
                request_digest,
                correlation_id,
                {"stage": stage.value},
            )
            return stage

    def _execution_packet_body(self, cursor, grant: LeaseGrant, packet_digest: str) -> dict:
        cursor.execute(
            "SELECT factory.execution_proposal_context(%s,%s,%s,%s,%s,%s)",
            (
                grant.task_id, grant.run_id, grant.owner, grant.fence,
                grant.packet_digest, packet_digest,
            ),
        )
        row = cursor.fetchone()
        if row is None or row[0] is None:
            raise FenceError("stale execution packet or terminal manifest")
        return json.loads(row[0]) if isinstance(row[0], str) else row[0]

    def open_attempt_id(self, lease: LeaseGrant) -> str:
        """The identifier of the open attempt of the leased run; a result envelope names it."""
        with self._transaction(lock_timeout="5s", statement_timeout="5s") as cursor:
            self._lock_grant(cursor, lease)
            cursor.execute(
                "SELECT attempt_id FROM factory.attempts "
                "WHERE task_id=%s AND run_id=%s AND finished_at IS NULL",
                (lease.task_id, lease.run_id),
            )
            rows = cursor.fetchall()
        if len(rows) != 1:
            raise IntegrityError("execution attempt unavailable")
        return str(rows[0][0])

    def execution_packet(self, grant: ExecutionGrant) -> TaskPacketV1:
        lease = grant.lease
        with self._transaction(lock_timeout="5s", statement_timeout="5s") as cursor:
            self._lock_grant(cursor, lease)
            body = self._execution_packet_body(cursor, lease, grant.packet_digest)
            try:
                wire = dict(body)
                stored_digest = wire.pop("packet_digest")
                packet = TaskPacketV1.from_dict(wire)
            except (KeyError, TypeError, ValueError) as exc:
                raise IntegrityError("invalid stored execution packet") from exc
            if (
                stored_digest != grant.packet_digest
                or packet.packet_digest != grant.packet_digest
                or packet.task_id != lease.task_id
                or packet.run_id != lease.run_id
                or packet.owner != lease.owner
                or packet.fence != lease.fence
                or packet.role != lease.role.value
                or packet.legacy_intent_digest != lease.packet_digest
            ):
                raise IntegrityError("stored execution packet does not match the grant")
            return packet

    def _proposal_context(self, cursor, grant: LeaseGrant, packet_digest: str) -> ProposalContext:
        locked_grant = self._lock_grant(cursor, grant)
        body = self._execution_packet_body(cursor, grant, packet_digest)
        limits = body["limits"]
        return ProposalContext(
            grant.task_id,
            grant.run_id,
            grant.owner,
            grant.fence,
            packet_digest,
            locked_grant[1],
            body["repository_id"],
            body["workspace_handle"],
            tuple(body["capability_policy"]["allowed_paths"]),
            tuple(body["capability_policy"]["artifact_classes"]),
            min(65_536, limits["max_output_bytes"]),
            limits["max_output_bytes"],
            limits["max_output_bytes"],
            limits["max_cost_usd_micros"],
            limits["max_token_units"],
            tuple(body["provider"]["capabilities"]),
            allowed_tools=tuple(body["capability_policy"]["allowed_tools"]),
        )

    def proposal_context(self, grant: LeaseGrant, packet_digest: str) -> ProposalContext:
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            return self._proposal_context(cursor, grant, packet_digest)

    @staticmethod
    def _execution_proposal_command(grant: LeaseGrant, event: CanonicalEvent) -> dict:
        return {
            "contract": "adaptive-factory.execution-propose-command/v1",
            "grant": {
                "task_id": grant.task_id,
                "run_id": grant.run_id,
                "owner": grant.owner,
                "role": grant.role.value,
                "fence": grant.fence,
                "legacy_packet_digest": grant.packet_digest,
            },
            "event": event.to_dict(),
        }

    @staticmethod
    def _proposal_kind(event_type: str) -> str:
        if event_type == "note.proposed":
            return "note"
        if event_type == "artifact.proposed":
            return "artifact"
        if event_type == "usage.reported":
            return "usage"
        if event_type in {"run.completed", "run.failed", "run.needs_human"}:
            return "terminal"
        raise StoreError("unsupported execution proposal")

    @classmethod
    def _stored_execution_proposal(
        cls,
        cursor,
        grant: LeaseGrant,
        event: CanonicalEvent,
        result: dict,
    ):
        if not isinstance(result, dict) or set(result) != {
            "proposal_kind", "sequence", "proposal_idempotency_key"
        }:
            raise StoreError("persisted execution proposal command is corrupt")
        expected_kind = cls._proposal_kind(event.event_type)
        proposal_digest = result["proposal_idempotency_key"]
        if (
            result["proposal_kind"] != expected_kind
            or type(result["sequence"]) is not int
            or result["sequence"] != event.sequence
            or not isinstance(proposal_digest, str)
            or not HEX64.fullmatch(proposal_digest)
        ):
            raise StoreError("persisted execution proposal command is corrupt")
        cursor.execute(
            "SELECT factory.execution_proposal_by_key(%s,%s,%s)",
            (grant.task_id, grant.run_id, proposal_digest),
        )
        envelope = cursor.fetchone()[0]
        if envelope is None:
            raise StoreError("persisted execution proposal is missing")
        if isinstance(envelope, str):
            envelope = json.loads(envelope)
        if not isinstance(envelope, dict) or set(envelope) != {
            "task_id", "run_id", "packet_digest", "producer_sequence", "proposal_kind",
            "idempotency_key", "body",
        }:
            raise StoreError("persisted execution proposal is corrupt")
        task_id = envelope["task_id"]
        run_id = envelope["run_id"]
        packet_digest = envelope["packet_digest"]
        sequence = envelope["producer_sequence"]
        kind = envelope["proposal_kind"]
        stored_digest = envelope["idempotency_key"]
        body = envelope["body"]
        if (
            str(task_id) != grant.task_id
            or str(run_id) != grant.run_id
            or packet_digest != event.packet_digest
            or sequence != event.sequence
            or kind != expected_kind
            or stored_digest != proposal_digest
        ):
            raise StoreError("persisted execution proposal is corrupt")
        classes = {
            "note": NoteProposal,
            "artifact": ArtifactProposal,
            "terminal": TerminalProposal,
        }
        if kind == "usage":
            classes["usage"] = (
                UsageProposalV2 if event.protocol_version == PROTOCOL_VERSION_V2 else UsageProposal
            )
        proposal_type = classes.get(kind)
        if proposal_type is None or not isinstance(body, dict) or set(body) != set(proposal_type.__dataclass_fields__):
            raise StoreError("persisted execution proposal is corrupt")
        try:
            if proposal_type is NoteProposal:
                if not isinstance(body.get("evidence"), list):
                    raise TypeError("invalid persisted evidence")
                body["evidence"] = tuple(body["evidence"])
            if proposal_type is UsageProposalV2:
                body["price_table"] = PriceTableV1.from_dict(body["price_table"])
            proposal = proposal_type(**body)
        except (TypeError, ValueError) as exc:
            raise StoreError("persisted execution proposal is corrupt") from exc
        if (
            proposal.task_id != grant.task_id
            or proposal.run_id != grant.run_id
            or proposal.packet_digest != event.packet_digest
            or proposal.fence != grant.fence
            or proposal.author_role != grant.role.value
            or proposal.sequence != sequence
            or proposal.idempotency_key != stored_digest
            or proposal.idempotency_key != proposal_digest
            or proposal_idempotency_key(proposal) != proposal_digest
            or (
                isinstance(proposal, TerminalProposal)
                and proposal.terminal_type != event.event_type
            )
        ):
            raise StoreError("persisted execution proposal is corrupt")
        return proposal

    def execution_proposal_replay(
        self,
        grant: LeaseGrant,
        event: CanonicalEvent,
        actor: Actor,
        *,
        idempotency_key: str | None,
    ):
        if idempotency_key is None:
            return None
        if (
            actor.kind != "worker"
            or actor.actor_id != grant.owner
            or "task:execute" not in actor.scopes
        ):
            raise StoreError("execution proposal replay requires bound worker actor")
        command = self._execution_proposal_command(grant, event)
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            replay, prior, _request_digest = self._command_replay(
                cursor, idempotency_key, actor, "execution_propose", command
            )
            if replay:
                return self._stored_execution_proposal(
                    cursor, grant, event, prior
                )
            self._proposal_context(cursor, grant, event.packet_digest)
            return None

    def begin_execution_terminal_composite(
        self,
        grant: LeaseGrant,
        event: CanonicalEvent,
        actor: Actor,
        *,
        proposal_key: str,
        finalize_key: str,
        idempotency_key: str,
        correlation_id: str | None = None,
    ) -> None:
        if (
            actor.kind != "worker"
            or actor.actor_id != grant.owner
            or "task:execute" not in actor.scopes
            or not isinstance(idempotency_key, str)
            or not HEX64.fullmatch(idempotency_key)
            or event.protocol_version not in {PROTOCOL_VERSION, PROTOCOL_VERSION_V2}
            or event.task_id != grant.task_id
            or event.run_id != grant.run_id
            or self._proposal_kind(event.event_type) != "terminal"
        ):
            raise StoreError("invalid execution terminal composite command")
        expected_keys = {
            phase: canonical_digest(
                {
                    "contract": "adaptive-factory.execution-terminal-phase/v1",
                    "command": idempotency_key,
                    "phase": phase,
                }
            )
            for phase in ("proposal", "finalize")
        }
        if (
            proposal_key != expected_keys["proposal"]
            or finalize_key != expected_keys["finalize"]
            or proposal_key == finalize_key
        ):
            raise StoreError("invalid execution terminal phase keys")
        command = {
            "contract": "adaptive-factory.execution-terminal-composite-command/v1",
            "proposal_command": self._execution_proposal_command(grant, event),
            "proposal_key": proposal_key,
            "finalize_key": finalize_key,
        }
        marker = {"proposal_key": proposal_key, "finalize_key": finalize_key}
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            replay, prior, request_digest = self._command_replay(
                cursor,
                idempotency_key,
                actor,
                "execution_terminal_composite",
                command,
            )
            if replay:
                if prior != marker:
                    raise IntegrityError("persisted terminal composite marker is corrupt")
                return
            context = self._proposal_context(cursor, grant, event.packet_digest)
            try:
                proposal = ProposalBroker().accept(
                    event,
                    context,
                    owner=grant.owner,
                    fence=grant.fence,
                )
            except BrokerError as exc:
                raise StoreError("execution terminal command semantics are invalid") from exc
            if not isinstance(proposal, TerminalProposal):
                raise StoreError("execution terminal command is not terminal")
            self._record_command(
                cursor,
                idempotency_key,
                actor,
                "execution_terminal_composite",
                request_digest,
                correlation_id,
                marker,
            )

    def commit_execution_proposal(
        self,
        grant: LeaseGrant,
        proposal,
        actor: Actor,
        *,
        event: CanonicalEvent,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ):
        if (
            actor.kind != "worker"
            or actor.actor_id != grant.owner
            or "task:execute" not in actor.scopes
        ):
            raise StoreError("execution proposal commit requires bound worker actor")
        kinds = {
            NoteProposal: "note",
            ArtifactProposal: "artifact",
            UsageProposal: "usage",
            UsageProposalV2: "usage",
            TerminalProposal: "terminal",
        }
        kind = kinds.get(type(proposal))
        if kind is None:
            raise StoreError("unsupported execution proposal")
        expected_kind = self._proposal_kind(event.event_type)
        if (
            kind != expected_kind
            or event.protocol_version not in {PROTOCOL_VERSION, PROTOCOL_VERSION_V2}
            or (
                kind == "usage"
                and (isinstance(proposal, UsageProposalV2) != (event.protocol_version == PROTOCOL_VERSION_V2))
            )
            or event.task_id != grant.task_id
            or event.run_id != grant.run_id
            or proposal.task_id != grant.task_id
            or proposal.run_id != grant.run_id
            or proposal.packet_digest != event.packet_digest
            or proposal.fence != grant.fence
            or proposal.sequence != event.sequence
            or proposal.author_role != grant.role.value
            or proposal.idempotency_key != proposal_idempotency_key(proposal)
            or (
                isinstance(proposal, TerminalProposal)
                and proposal.terminal_type != event.event_type
            )
        ):
            raise StoreError("execution proposal does not match command")
        body = asdict(proposal)
        command = self._execution_proposal_command(grant, event)
        blocked_reason = None
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            replay, prior, request_digest = self._command_replay(
                cursor, idempotency_key, actor, "execution_propose", command
            )
            if replay:
                return self._stored_execution_proposal(
                    cursor, grant, event, prior
                )
            context = self._proposal_context(cursor, grant, event.packet_digest)
            attestation_digest = (
                proposal.artifact_attestation_digest
                if isinstance(proposal, ArtifactProposal)
                else None
            )
            try:
                expected_proposal = ProposalBroker().accept(
                    event,
                    context,
                    owner=grant.owner,
                    fence=grant.fence,
                    artifact_attestation_digest=attestation_digest,
                )
            except BrokerError as exc:
                raise StoreError("execution proposal event semantics are invalid") from exc
            if expected_proposal != proposal:
                raise StoreError("execution proposal does not match event semantics")
            if isinstance(proposal, UsageProposalV2):
                _usage, blocked_reason = self._observe_usage_locked(
                    cursor, grant, proposal.provider_call_id, proposal.price_table_digest,
                    proposal.cost_usd_micros, proposal.total_tokens, proposal.output_bytes, actor,
                    idempotency_key=(
                        canonical_digest({"usage_observation": idempotency_key})
                        if idempotency_key is not None else None
                    ),
                    correlation_id=correlation_id,
                    component_values=(
                        proposal.input_tokens, proposal.output_tokens,
                        proposal.reasoning_tokens, proposal.cached_input_tokens,
                        proposal.cache_write_tokens,
                    ),
                )
            if blocked_reason is None:
                cursor.execute(
                    "SELECT factory.execution_propose(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)",
                    (
                        grant.task_id, grant.run_id, grant.owner, grant.fence, grant.packet_digest,
                        proposal.packet_digest, proposal.sequence, proposal.idempotency_key, kind,
                        json.dumps(body, sort_keys=True, separators=(",", ":")),
                    ),
                )
                if not cursor.fetchone()[0]:
                    raise FenceError("stale execution proposal or fence")
                self._record_command(
                    cursor, idempotency_key, actor, "execution_propose", request_digest,
                    correlation_id, {
                        "proposal_kind": kind,
                        "sequence": proposal.sequence,
                        "proposal_idempotency_key": proposal.idempotency_key,
                    },
                )
        if blocked_reason is not None:
            raise BudgetError("accounting blocked")
        return proposal

    @staticmethod
    def _workspace_bundle(value) -> tuple[WorkspaceResultV1, WorkspaceSnapshotV1, TaskPacketV1, RunManifestV1] | None:
        if value is None:
            return None
        if isinstance(value, str):
            value = json.loads(value)
        try:
            packet_wire = dict(value["packet"])
            packet_digest = packet_wire.pop("packet_digest")
            packet = TaskPacketV1.from_dict(packet_wire)
            if packet.packet_digest != packet_digest:
                raise StoreError("stored workspace packet digest mismatch")
            manifest_wire = dict(value["manifest"])
            manifest_digest = manifest_wire.pop("manifest_digest")
            manifest = RunManifestV1.from_packet(packet, deadline=manifest_wire["deadline"])
            if manifest.to_dict() != {**manifest_wire, "manifest_digest": manifest_digest}:
                raise StoreError("stored workspace manifest mismatch")
            result = WorkspaceResultV1.from_dict(value["result"])
            snapshot = WorkspaceSnapshotV1.from_dict(value["snapshot"])
            row = value["row"]
            expected_row = {
                "workspace_result_digest": result.workspace_result_digest,
                "task_id": result.task_id,
                "run_id": result.run_id,
                "task_packet_digest": result.task_packet_digest,
                "run_manifest_digest": result.run_manifest_digest,
                "exact_head_sha": result.exact_head_sha,
                "workspace_snapshot_digest": result.workspace_snapshot_digest,
                "terminal_stage": result.terminal_stage,
                "terminal_proposal_digest": result.terminal_proposal_digest,
                "terminal_proposal_kind": "terminal",
                "artifact_manifest_digest": result.artifact_manifest_digest,
                "note_manifest_digest": result.note_manifest_digest,
                "usage_evidence_digest": result.usage_evidence_digest,
                "diagnostics_digest": result.diagnostics_digest,
                "m4_status": result.m4_status,
                "failure_class": result.failure_class,
                "failure_reason": result.failure_reason,
            }
            if row != expected_row:
                raise StoreError("stored workspace row mismatch")
            if (
                result.task_id != packet.task_id
                or result.run_id != packet.run_id
                or result.task_packet_digest != packet.packet_digest
                or result.run_manifest_digest != manifest.manifest_digest
                or snapshot.repository_id != packet.repository_id
                or snapshot.workspace_handle != packet.workspace_handle
                or snapshot.input_head_sha != packet.authority.exact_head_sha
                or snapshot.result_head_sha != result.exact_head_sha
                or snapshot.workspace_snapshot_digest != result.workspace_snapshot_digest
            ):
                raise StoreError("stored workspace bundle binding mismatch")
            return result, snapshot, packet, manifest
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, StoreError):
                raise
            raise StoreError("stored workspace bundle is corrupt") from exc

    def finalize_execution(
        self,
        grant: LeaseGrant,
        packet_digest: str,
        snapshot: WorkspaceSnapshotV1,
        actor: Actor,
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
    ) -> WorkspaceResultV1:
        command = {
            "task_id": grant.task_id,
            "run_id": grant.run_id,
            "packet_digest": packet_digest,
        }
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            replay, prior, request_digest = self._command_replay(
                cursor, idempotency_key, actor, "execution_finalize", command
            )
            if replay:
                cursor.execute(
                    "SELECT factory.execution_result_for_run(%s,%s)",
                    (grant.task_id, grant.run_id),
                )
                bundle = self._workspace_bundle(cursor.fetchone()[0])
                if bundle is None or prior.get("result") != bundle[0].to_dict():
                    raise StoreError("persisted finalization command is corrupt")
                return bundle[0]
            cursor.execute("SELECT factory.execution_result_for_run(%s,%s)", (grant.task_id, grant.run_id))
            existing = self._workspace_bundle(cursor.fetchone()[0])
            if existing is not None:
                result, stored_snapshot, _packet, _manifest = existing
                if (
                    result.task_packet_digest != packet_digest
                    or stored_snapshot.workspace_snapshot_digest != snapshot.workspace_snapshot_digest
                ):
                    raise StoreError("workspace result already exists with different facts")
                self._record_command(
                    cursor, idempotency_key, actor, "execution_finalize", request_digest,
                    correlation_id, {"result": result.to_dict()},
                )
                return result
            cursor.execute(
                "SELECT factory.execution_finalize_context(%s,%s,%s,%s,%s,%s)",
                (
                    grant.task_id, grant.run_id, grant.owner, grant.fence,
                    grant.packet_digest, packet_digest,
                ),
            )
            context = cursor.fetchone()[0]
            if context is None:
                raise FenceError("execution cannot be finalized")
            if isinstance(context, str):
                context = json.loads(context)
            if (
                snapshot.repository_id != context["repository_id"]
                or snapshot.workspace_handle != context["workspace_handle"]
                or snapshot.input_head_sha != context["input_head_sha"]
            ):
                raise FenceError("workspace snapshot does not bind execution")
            result = WorkspaceResultV1.from_facts(
                {
                    "contract_version": 1,
                    "task_id": grant.task_id,
                    "run_id": grant.run_id,
                    "task_packet_digest": packet_digest,
                    "run_manifest_digest": context["run_manifest_digest"],
                    "exact_head_sha": snapshot.result_head_sha,
                    "workspace_snapshot_digest": snapshot.workspace_snapshot_digest,
                    "terminal_stage": context["terminal_stage"],
                    "terminal_proposal_digest": context["terminal_proposal_digest"],
                    "artifact_manifest_digest": workspace_evidence_digest(
                        "artifacts", context["artifact_digests"]
                    ),
                    "note_manifest_digest": workspace_evidence_digest("notes", context["note_digests"]),
                    "usage_evidence_digest": workspace_evidence_digest("usage", context["usage_digests"]),
                    "diagnostics_digest": workspace_evidence_digest(
                        "diagnostics", context["diagnostic_digests"]
                    ),
                    "m4_status": context["m4_status"],
                    "failure_class": context["failure_class"],
                    "failure_reason": context["failure_reason"],
                }
            )
            cursor.execute(
                "SELECT factory.execution_finalize_commit(%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)",
                (
                    grant.task_id, grant.run_id, grant.owner, grant.fence, grant.packet_digest,
                    packet_digest, result.workspace_result_digest,
                    json.dumps(snapshot.to_dict(), sort_keys=True, separators=(",", ":")),
                    json.dumps(result.to_dict(), sort_keys=True, separators=(",", ":")),
                ),
            )
            if not cursor.fetchone()[0]:
                raise FenceError("execution finalization rejected")
            status = TaskStatus(result.m4_status)
            release_key = canonical_digest(
                {
                    "action": "execution_finalize",
                    "fence": grant.fence,
                    "run_id": grant.run_id,
                    "target": status.value,
                }
            )
            self._event(
                cursor,
                grant.task_id,
                actor,
                "released",
                release_key,
                # The metadata of an event is a closed set. The result digest is in the audit row below and
                # in workspace_results: here it made the history of every finished task unreadable.
                {"target": status.value},
                mandatory_cleanup=True,
            )
            self._audit(
                cursor,
                grant.task_id,
                actor,
                "execution_finalize",
                f"run:{grant.run_id}",
                status.value,
                correlation_id or release_key,
                {
                    "fence": grant.fence,
                    "workspace_result_digest": result.workspace_result_digest,
                },
                grant.run_id,
            )
            self._record_command(
                cursor, idempotency_key, actor, "execution_finalize", request_digest,
                correlation_id, {"result": result.to_dict()},
            )
            return result

    def execution_finalization_replay(
        self,
        grant: LeaseGrant,
        packet_digest: str,
        actor: Actor,
        *,
        idempotency_key: str | None,
    ) -> WorkspaceResultV1 | None:
        if idempotency_key is None:
            return None
        command = {"task_id": grant.task_id, "run_id": grant.run_id, "packet_digest": packet_digest}
        with self._transaction() as cursor:
            replay, prior, _request_digest = self._command_replay(
                cursor, idempotency_key, actor, "execution_finalize", command
            )
            if not replay:
                return None
            cursor.execute(
                "SELECT factory.execution_result_for_run(%s,%s)",
                (grant.task_id, grant.run_id),
            )
            bundle = self._workspace_bundle(cursor.fetchone()[0])
            if bundle is None:
                raise StoreError("persisted finalization result is missing")
            result, _snapshot, _packet, _manifest = bundle
            if prior.get("result") != result.to_dict() or result.task_packet_digest != packet_digest:
                raise StoreError("persisted finalization command is corrupt")
            return result

    def workspace_snapshot_request(self, grant: LeaseGrant, packet_digest: str) -> WorkspaceSnapshotRequest:
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.execution_finalize_context(%s,%s,%s,%s,%s,%s)",
                (
                    grant.task_id, grant.run_id, grant.owner, grant.fence,
                    grant.packet_digest, packet_digest,
                ),
            )
            context = cursor.fetchone()[0]
            if context is None:
                cursor.execute("SELECT factory.execution_result_for_run(%s,%s)", (grant.task_id, grant.run_id))
                existing = self._workspace_bundle(cursor.fetchone()[0])
                if existing is None:
                    raise FenceError("execution snapshot context unavailable")
                result, snapshot, _packet, _manifest = existing
                return WorkspaceSnapshotRequest(
                    result.task_id,
                    result.run_id,
                    snapshot.repository_id,
                    snapshot.workspace_handle,
                    snapshot.input_head_sha,
                )
            if isinstance(context, str):
                context = json.loads(context)
            return WorkspaceSnapshotRequest(
                grant.task_id,
                grant.run_id,
                context["repository_id"],
                context["workspace_handle"],
                context["input_head_sha"],
            )

    def workspace_result(self, task_id: str, workspace_result_digest: str):
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT factory.execution_result_by_digest(%s,%s)",
                (task_id, workspace_result_digest),
            )
            bundle = self._workspace_bundle(cursor.fetchone()[0])
            if bundle is None:
                raise KeyError(workspace_result_digest)
            result, snapshot, packet, manifest = bundle
            if result.workspace_result_digest != workspace_result_digest:
                raise StoreError("requested workspace result digest mismatch")
            return {"result": result, "snapshot": snapshot, "packet": packet, "manifest": manifest}

    def task_results(self, task_id: str) -> list[dict]:
        """The results of the finished runs of one task, for the person who accepts the node."""
        with self._transaction() as cursor:
            cursor.execute("SET LOCAL statement_timeout='5s'")
            cursor.execute(
                "SELECT run_id,fence,workspace_result_digest,terminal_stage,exact_head_sha,created_at,"
                "acceptance_ids FROM factory.workspace_results_of_task(%s)",
                (task_id,),
            )
            return [
                {
                    "run_id": str(run_id), "fence": fence,
                    "workspace_result_digest": digest.strip() if digest else None,
                    "terminal_stage": stage, "exact_head_sha": head.strip() if head else None,
                    "created_at": created, "acceptance_ids": list(acceptance or []),
                }
                for run_id, fence, digest, stage, head, created, acceptance in cursor.fetchall()
            ]

    @staticmethod
    def _lock_capacity_for_run(cursor, run_id: str) -> bool:
        cursor.execute("SELECT factory.capacity_lock_run(%s)", (run_id,))
        return bool(cursor.fetchone()[0])

    def _close_active_lease(self, cursor, task_id: str) -> None:
        cursor.execute(
            """SELECT r.run_id,r.role,a.repository_id FROM factory.tasks t
            JOIN factory.runs r ON r.run_id=t.current_run_id
            JOIN factory.capacity_allocations a ON a.run_id=r.run_id
            WHERE t.task_id=%s AND r.released_at IS NULL""",
            (task_id,),
        )
        candidate = cursor.fetchone()
        if candidate is None:
            return
        run_id, _role, _repository_id = candidate
        if not self._lock_capacity_for_run(cursor, str(run_id)):
            return
        cursor.execute(
            """SELECT r.run_id FROM factory.tasks t JOIN factory.runs r ON r.run_id=t.current_run_id
            JOIN factory.capacity_allocations a ON a.run_id=r.run_id
            WHERE t.task_id=%s AND r.run_id=%s AND r.released_at IS NULL FOR UPDATE OF t,r""",
            (task_id, run_id),
        )
        if cursor.fetchone() is None:
            return
        cursor.execute("UPDATE factory.runs SET state='released',released_at=clock_timestamp() WHERE run_id=%s", (run_id,))
        cursor.execute("UPDATE factory.attempts SET finished_at=clock_timestamp() WHERE run_id=%s", (run_id,))
        cursor.execute("SELECT factory.capacity_release(%s)", (run_id,))
        if not cursor.fetchone()[0]:
            raise StoreError("live lease capacity was not released")
        cursor.execute(
            "UPDATE factory.tasks SET current_run_id=NULL,current_fence=NULL WHERE task_id=%s AND current_run_id=%s",
            (task_id, run_id),
        )

    def _terminalize_task(
        self,
        cursor,
        task_id: str,
        target: TaskStatus,
    ) -> TerminalizationResult:
        if target not in {TaskStatus.CANCELLED, TaskStatus.SUPERSEDED}:
            raise StoreError("unsupported terminal transition")
        terminal = tuple(status.value for status in (TaskStatus.READY_FOR_HUMAN, TaskStatus.DEAD, TaskStatus.CANCELLED, TaskStatus.SUPERSEDED))
        operation = (
            TransitionOperation.CANCEL
            if target is TaskStatus.CANCELLED
            else TransitionOperation.SUPERSEDE
        )
        for _attempt in range(3):
            self._close_active_lease(cursor, task_id)
            cursor.execute(
                """SELECT state,accounting_blocked OR cost_reserved_micros<>0
                  OR tokens_reserved<>0 OR wall_reserved_seconds<>0 OR EXISTS (
                    SELECT 1 FROM factory.budget_reservations b
                    WHERE b.task_id=tasks.task_id AND b.released_at IS NULL
                  )
                FROM factory.tasks
                WHERE task_id=%s AND current_run_id IS NULL
                AND state<>ALL(%s) FOR UPDATE""",
                (task_id, list(terminal)),
            )
            locked = cursor.fetchone()
            if locked is not None:
                current = TaskStatus(locked[0])
                accounting_quarantined = bool(locked[1])
                self._apply_task_transition(
                    cursor,
                    task_id,
                    current,
                    target,
                    TransitionCommand("control_plane", target, operation),
                    clear_current=True,
                    terminal=True,
                    accounting_blocked=accounting_quarantined,
                )
                return TerminalizationResult(
                    True,
                    accounting_quarantined,
                    current,
                    operation,
                )
            cursor.execute(
                "SELECT state,current_run_id,accounting_blocked FROM factory.tasks WHERE task_id=%s",
                (task_id,),
            )
            row = cursor.fetchone()
            if row is None:
                raise KeyError(task_id)
            if row[0] in terminal:
                return TerminalizationResult(False, bool(row[2]))
        raise StoreError("terminal transition could not stabilize live lease")

    def _close_orphan_run(self, cursor, run_id: str, task_id: str, role: str, repository_id: str, actor: Actor) -> bool:
        if not self._lock_capacity_for_run(cursor, run_id):
            return False
        cursor.execute(
            """SELECT r.run_id FROM factory.runs r JOIN factory.capacity_allocations a ON a.run_id=r.run_id
            WHERE r.run_id=%s AND r.task_id=%s AND r.released_at IS NULL AND a.released_at IS NULL
            FOR UPDATE OF r""",
            (run_id, task_id),
        )
        if cursor.fetchone() is None:
            return False
        cursor.execute("UPDATE factory.runs SET state='expired',released_at=clock_timestamp() WHERE run_id=%s", (run_id,))
        cursor.execute(
            """UPDATE factory.attempts SET failure_class='worker_lost',failure_code='orphaned_projection',
            failure_digest=%s,finished_at=clock_timestamp() WHERE run_id=%s""",
            (canonical_digest({"failure": "orphaned_projection"}), run_id),
        )
        cursor.execute("SELECT factory.capacity_release(%s)", (run_id,))
        if not cursor.fetchone()[0]:
            raise StoreError("orphan capacity was not released")
        key = canonical_digest({"action": "reconcile_orphan", "run_id": run_id})
        self._event(
            cursor, task_id, actor, "orphan_reconciled", key, {"run_id": run_id}, mandatory_cleanup=True
        )
        self._audit(cursor, task_id, actor, "reconcile_orphan", f"run:{run_id}", "orphaned_projection", key, run_id=run_id)
        return True

    def _terminalize_expired_unleased_task(
        self,
        cursor,
        task_id: str,
        actor: Actor,
        correlation_id: str | None,
    ) -> bool:
        cursor.execute(
            """SELECT state,current_run_id,accounting_blocked
            OR cost_reserved_micros<>0 OR tokens_reserved<>0
            OR wall_reserved_seconds<>0 OR EXISTS (
              SELECT 1 FROM factory.budget_reservations b
              WHERE b.task_id=tasks.task_id AND b.released_at IS NULL
            ),deadline_at<=clock_timestamp()
            FROM factory.tasks WHERE task_id=%s FOR UPDATE""",
            (task_id,),
        )
        task_row = cursor.fetchone()
        if task_row is None:
            raise StoreError("reconciliation task is missing")
        state, current_run_id, accounting_quarantined, task_deadline_expired = task_row
        if not (
            state in {TaskStatus.QUEUED.value, TaskStatus.RETRY.value}
            and current_run_id is None
            and task_deadline_expired
        ):
            return False
        target = TaskStatus.NEEDS_HUMAN if accounting_quarantined else TaskStatus.DEAD
        operation = TransitionOperation.RECONCILE_DEADLINE
        self._apply_task_transition(
            cursor,
            task_id,
            TaskStatus(state),
            target,
            TransitionCommand("control_plane", target, operation),
            clear_current=True,
            terminal=target is TaskStatus.DEAD,
            accounting_blocked=bool(accounting_quarantined),
        )
        key = canonical_digest(
            {
                "action": "reconcile_deadline",
                "task_id": str(task_id),
                "from_state": state,
                "target": target.value,
            }
        )
        metadata = {
            "from_state": state,
            "target": target.value,
            "operation": operation.value,
            "accounting_quarantined": bool(accounting_quarantined),
        }
        self._event(
            cursor,
            task_id,
            actor,
            "deadline_expired",
            key,
            metadata,
            mandatory_cleanup=True,
        )
        self._audit(
            cursor,
            task_id,
            actor,
            "reconcile_deadline",
            f"task:{task_id}",
            "deadline_expired",
            correlation_id or key,
            metadata,
        )
        return True

    def _lock_grant(self, cursor, grant: LeaseGrant, *, allow_expired: bool = False):
        cursor.execute(
            """SELECT r.task_id,r.role,a.repository_id,at.attempt_no,t.infrastructure_retries,t.state
            FROM factory.runs r JOIN factory.tasks t ON t.task_id=r.task_id
            JOIN factory.capacity_allocations a ON a.run_id=r.run_id
            JOIN factory.attempts at ON at.run_id=r.run_id
            WHERE r.run_id=%s AND r.task_id=%s AND r.owner_id=%s AND r.role=%s
            AND r.fence=%s AND r.packet_digest=%s
            AND r.state='leased' AND r.released_at IS NULL
            AND a.released_at IS NULL
            AND (%s OR r.lease_expires_at>clock_timestamp())
            AND t.current_run_id=r.run_id AND t.current_fence=r.fence
            AND t.state IN ('leased','analyzing','implementing','verifying','reviewing')
            AND (%s OR t.deadline_at>clock_timestamp())
            FOR UPDATE OF r,t""",
            (
                grant.run_id,
                grant.task_id,
                grant.owner,
                grant.role.value,
                grant.fence,
                grant.packet_digest,
                allow_expired,
                allow_expired,
            ),
        )
        row = cursor.fetchone()
        if not row:
            raise FenceError("stale or expired fence")
        return row

    def _load_mission_child_attempts(
        self, cursor, repository: str, children: tuple[str, ...],
    ) -> list[tuple[FactoryRunAttemptV1, ...]]:
        cursor.execute("""
            SELECT t.task_id,r.run_id,r.task_id,r.owner_id,r.role,r.packet_digest,r.fence,r.state,
                   to_jsonb(r.lease_expires_at),to_jsonb(r.deadline_at),
                   to_jsonb(r.created_at),to_jsonb(r.released_at),
                   a.attempt_id,a.task_id,a.run_id,a.attempt_no,a.failure_class,
                   a.failure_code,a.failure_digest,to_jsonb(a.created_at),to_jsonb(a.finished_at)
            FROM unnest(%s::uuid[]) AS roster(task_id)
            JOIN factory.tasks t ON t.task_id=roster.task_id AND t.repository_id=%s
            JOIN factory.accepted_intents i
              ON i.intent_id=t.intent_id AND i.repository_id=t.repository_id
            LEFT JOIN LATERAL (
                SELECT run_id,task_id,owner_id,role,packet_digest,fence,state,
                       lease_expires_at,deadline_at,created_at,released_at FROM factory.runs
                WHERE task_id=t.task_id ORDER BY fence LIMIT 4
            ) r ON true
            LEFT JOIN LATERAL (
                SELECT attempt_id,task_id,run_id,attempt_no,failure_class,failure_code,
                       failure_digest,created_at,finished_at,count(*) OVER () AS cardinality
                FROM factory.attempts WHERE task_id=r.task_id AND run_id=r.run_id
                LIMIT 1
            ) a ON a.cardinality=1
            ORDER BY t.task_id,r.fence
        """, (list(children), repository))
        histories = {}
        for task_id, *row in cursor.fetchall():
            history = histories.setdefault(task_id, [])
            if history is None or row[0] is None:
                continue
            try:
                # Decode timestamps here so an invalid child cannot abort the whole fetch.
                for field in (7, 8, 9, 10, 18, 19):
                    if row[field] is not None:
                        row[field] = datetime.fromisoformat(row[field])
                attempt = self._run_attempt_snapshot(row, str(task_id))
            except (AttributeError, KeyError, TypeError, ValueError):
                histories[task_id] = None
            else:
                history.append(attempt)
        return [tuple(history) for history in histories.values() if history is not None]

    def _load_provider_usage(
        self, cursor, pairs: list[tuple[str, str]], as_of: datetime,
    ) -> tuple[int, int | None]:
        if len(pairs) > 1503:
            raise StoreUnavailable("product report is unavailable")
        cursor.execute("""
            SELECT count(usage.subtotal),sum(usage.subtotal)
            FROM unnest(%s::uuid[],%s::uuid[]) AS eligible(task_id,run_id)
            CROSS JOIN LATERAL (
                SELECT sum(u.cost_usd_micros) AS subtotal
                FROM factory.usage_observations u
                WHERE u.task_id=eligible.task_id AND u.run_id=eligible.run_id AND u.observed_at<=%s
            ) usage
        """, ([task for task, _ in pairs], [run for _, run in pairs], as_of))
        observed, subtotal = cursor.fetchone()
        return observed, int(subtotal) if subtotal is not None else None

    def _load_native_report_roster(self, cursor, root, repository, change_id, as_of, configured, *, active_only=False):
        from .github_delivery import DeliveryError, DeliverySubject
        from .github_delivery_merge import MergeExpectation, MergedEffectObservation
        from .workflow import (NativeWorkflowBoundary, root_workflow_continuation_key,
                               root_workflow_publication_key, verify_historical_merge_identity)

        key = root_workflow_publication_key(root)
        continuation_key = root_workflow_continuation_key(root)
        cursor.execute('''SELECT actor_id,request_digest,correlation_id,result
            FROM factory.command_results
            WHERE idempotency_key=%s AND action='workflow.publish/v1' AND created_at<=%s''',
            (key, as_of))
        try:
            actor, request_digest, correlation, receipt = cursor.fetchone()
            graph, authority, nodes = receipt['graph_digest'], receipt['authority_digest'], receipt['nodes']
            request = dict(root_task_id=root, graph_digest=graph, authority_digest=authority)
            if (set(receipt) != set(request) | {'nodes'} or receipt['root_task_id'] != root
                    or not isinstance(change_id, str) or not change_id
                    or not HEX64.fullmatch(graph) or not HEX64.fullmatch(authority)
                    or request_digest != canonical_digest(request) or correlation != key
                    or type(nodes) is not dict or not 1 <= len(nodes) <= 500):
                raise ValueError('inconsistent roster')
            roster = tuple(nodes.values())
            active = roster
            retired = None
            expected = []
            cursor.execute('''SELECT actor_id,request_digest,correlation_id,result
                FROM factory.command_results
                WHERE idempotency_key=%s AND action='workflow.continue/v1' AND created_at<=%s''',
                (continuation_key, as_of))
            continuation_row = cursor.fetchone()
            if continuation_row is not None:
                continuation_actor, continuation_digest, correlation, record = continuation_row
                observation, new_nodes, merged = record['observation'], record['nodes'], record['merged_node']
                expectation = MergeExpectation(DeliverySubject(**observation['subject']),
                    observation['proposal_number'], observation['merge_sha'], observation['merge_tree'])
                effect = MergedEffectObservation(expectation, observation['observed_base_tip'])
                proof = record['merged_evidence']
                subject = expectation.subject
                if (continuation_actor != actor or correlation != continuation_key
                        or record['root_task_id'] != root or record['predecessor'] != receipt
                        or record['graph_digest'] != graph or not HEX64.fullmatch(record['authority_digest'])
                        or record['authority_digest'] == authority or set(new_nodes) != set(nodes)
                        or len(nodes) != 2 or new_nodes[merged] != nodes[merged]
                        or nodes[merged] != subject.task_id or subject.repository_id != repository
                        or effect.to_dict() != observation or effect.operation_key != record['operation_key']
                        or effect.observed_base_tip != expectation.merge_sha
                        or len(set(new_nodes.values()) & set(roster)) != 1
                        or (proof['run_id'], proof['fence'], proof['result_digest'], proof['verdict_digest']) != (
                            subject.run_id, subject.fence, subject.workspace_result_digest, subject.verdict_digest)):
                    raise ValueError('inconsistent continuation roster')
                successor = next(node for node in nodes if node != merged)
                retired, replacement = nodes[successor], new_nodes[successor]
                active = tuple(new_nodes.values())
                roster = (*roster, replacement)
                identity = canonical_digest({'action': 'workflow.rebind/v1', 'root': root,
                    'operation': effect.operation_key, 'node': successor})
                request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, identity))
                expected.append((replacement, self._intake_command_key(request_id),
                    NativeWorkflowBoundary.source_id(change_id, successor, root),
                    NativeWorkflowBoundary.intent_source_digest(graph, record['authority_digest'], successor),
                    request_id, continuation_key, False))
                # Reconstruct the immutable exact continuation request from the
                # only correlated replacement intake, plus the original root identity.
                cursor.execute('''SELECT i.body, old.intent_digest, merged.spec_digest
                    FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                    JOIN factory.tasks r ON r.task_id=%s AND r.repository_id=t.repository_id
                    JOIN factory.accepted_intents old ON old.intent_id=r.intent_id AND old.repository_id=r.repository_id
                    JOIN factory.tasks a ON a.task_id=%s AND a.repository_id=t.repository_id
                    JOIN factory.accepted_intents merged ON merged.intent_id=a.intent_id AND merged.repository_id=a.repository_id
                    WHERE t.task_id=%s AND t.repository_id=%s AND i.exact_base_sha=%s''',
                    (root, subject.task_id, replacement, repository, expectation.merge_sha))
                body, intent_digest, spec_digest = cursor.fetchone()
                handoffs = {name: body[name] for name in ('architecture', 'governance', 'm0_authority')}
                handoffs['m0_authority'] = {k: v for k, v in handoffs['m0_authority'].items() if v is not None}
                original = dict(root_task_id=root, expected_intent_digest=record['root_intent_digest'],
                                observation=observation, handoffs=handoffs)
                if (intent_digest.strip() != record['root_intent_digest']
                        or continuation_digest != canonical_digest(original)
                        or not verify_historical_merge_identity(cursor, subject)):
                    raise ValueError('inconsistent continuation request')
                # The report is REPEATABLE READ READ ONLY. Its committed
                # continuation proof is historical, not a fresh semantic PASS.
                # A new charge can additionally recheck the protected, locking
                # prerequisite reader inside its existing writable transaction.
                if active_only:
                    cursor.execute('SELECT factory.workflow_prerequisite_evidence_v1(%s,%s,%s,%s,%s)',
                        (subject.task_id, repository, NativeWorkflowBoundary.intent_source_digest(graph, authority, merged),
                         spec_digest, subject.base_sha))
                    if cursor.fetchone()[0].get('proof') != proof:
                        raise ValueError('inconsistent merged evidence')
            if (root in roster or len(roster) > 500 or len(set(roster)) != len(roster)
                    or any(str(uuid.UUID(task_id)) != task_id for task_id in roster)
                    or (configured and set(configured) not in (set(nodes.values()), set(roster)))):
                raise ValueError('inconsistent roster')
            for node, task_id in nodes.items():
                if not isinstance(node, str) or not 1 <= len(node) <= 128:
                    raise ValueError('inconsistent roster')
                identity = canonical_digest(dict(root=root, authority=authority, graph=graph, node=node))
                request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, identity))
                expected.append((task_id, self._intake_command_key(request_id),
                                 NativeWorkflowBoundary.source_id(change_id, node, root),
                                 NativeWorkflowBoundary.intent_source_digest(graph, authority, node),
                                 request_id, key, task_id == retired))
        except (DeliveryError, AttributeError, KeyError, TypeError, ValueError) as exc:
            raise StoreUnavailable('product workflow roster unavailable') from exc

        # Each immutable publication/continuation correlates exactly its own intakes.
        cursor.execute('''SELECT idempotency_key,actor_id,result->>'task_id',correlation_id FROM factory.command_results
            WHERE action='intake' AND correlation_id=ANY(%s) AND created_at<=%s LIMIT 501''',
            ([key, continuation_key], as_of))
        witnessed = cursor.fetchall()
        if (len(witnessed) != len(expected)
                or set(witnessed) != {(command, actor, task, correlation)
                                     for task, command, _, _, _, correlation, _ in expected}):
            raise StoreUnavailable('product workflow roster unavailable')

        # Original T15 provenance remains exact. Only the single durable,
        # never-started superseded successor may be the immediate predecessor.
        cursor.execute('''
            SELECT count(*)
            FROM unnest(%s::uuid[],%s::text[],%s::text[],%s::text[],%s::text[],%s::text[],%s::bool[])
                 AS expected(task_id,command_key,source_id,source_digest,request_id,correlation,retired)
            JOIN factory.tasks t ON t.task_id=expected.task_id AND t.repository_id=%s
                AND t.source_type='api' AND t.source_id=expected.source_id
            JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                AND i.repository_id=t.repository_id AND i.source_type=t.source_type
                AND i.source_id=t.source_id AND i.source_digest=expected.source_digest
                AND i.body->>'request_id'=expected.request_id
            JOIN factory.command_results c ON c.idempotency_key=expected.command_key
                AND c.correlation_id=expected.correlation AND c.action='intake'
                AND c.result->>'repository_id'=t.repository_id
                AND c.result->>'intent_digest'=i.intent_digest
                AND c.result->>'generation'=t.generation::text
            JOIN factory.task_events e ON e.task_id=t.task_id AND e.idempotency_key=i.idempotency_key
                AND e.action='intake_queued' AND e.actor_id=c.actor_id AND e.created_at<=%s
                AND e.metadata->>'generation'=t.generation::text
            WHERE t.generation + expected.retired::int=(SELECT max(newer.generation) FROM factory.tasks newer
                WHERE newer.repository_id=t.repository_id AND newer.source_type=t.source_type
                    AND newer.source_id=t.source_id)
              AND (NOT expected.retired OR (t.state='superseded' AND t.current_run_id IS NULL
                    AND t.cost_reserved_micros=0 AND t.cost_observed_micros=0
                    AND t.tokens_reserved=0 AND t.tokens_observed=0 AND NOT t.accounting_blocked
                    AND NOT EXISTS (SELECT 1 FROM factory.runs r WHERE r.task_id=t.task_id)))
        ''', (*map(list, zip(*expected)), repository, as_of))
        if cursor.fetchone()[0] != len(roster):
            raise StoreUnavailable('product workflow roster unavailable')
        return active if active_only else roster

    def product_report(
        self, root: str, repository: str, target: str, *, attempt_details: bool = False,
        phase_timing: bool = False, mission_children: tuple[str, ...] | None = None,
        provider_usage: bool = False, show_mission_attempts: bool = True,
    ) -> dict:
        from .product_lifecycle import read_product_lifecycle
        from .product_reporting import (
            project_mission_attempts, project_product_report, project_root_attempt_details,
            project_provider_usage, project_root_phase_timing, valid_mission_histories,
        )

        with self._transaction(consistent_read=True) as cursor:
            cursor.execute("""
                SELECT t.intent_id,t.cost_limit_micros,
                       CASE WHEN %s AND isfinite(t.created_at) THEN t.created_at END,
                       statement_timestamp(),i.body->>'change_id'
                FROM factory.tasks t
                JOIN factory.accepted_intents i
                  ON i.intent_id=t.intent_id AND i.repository_id=t.repository_id
                WHERE t.task_id=%s AND t.repository_id=%s
            """, (phase_timing, root, repository))
            identity = cursor.fetchone()
            if identity is None:
                raise KeyError(root)
            intent, budget, created_at, as_of, change_id = identity
            timeline = [] if phase_timing else None
            try:
                lifecycle = read_product_lifecycle(
                    cursor, root, str(intent), target, budget, max_events=1000, timeline=timeline,
                )
                # The existing Factory attempt contract allows at most three
                # numbered attempts per task. Read one extra to detect drift.
                attempts = self._load_task_run_attempts(cursor, root, 0, 4)
                if len(attempts) > 3:
                    raise ValueError("root attempt history exceeds Factory limit")
                states = [row.run.state for row in attempts]
                report = project_product_report(lifecycle, states, attempts_complete=False)
            except ValueError as exc:
                raise StoreUnavailable("product report is unavailable") from exc
            report["attempts"]["scope"] = "root_task"
            report["attempts"]["root_history_complete"] = bool(valid_mission_histories([attempts]))
            if attempt_details:
                report["attempts"]["details"] = project_root_attempt_details(attempts)
            if timeline is not None:
                report["root_timing"] = project_root_phase_timing(created_at, as_of, timeline)
            if mission_children is not None:
                boundary = self.workflow_boundary
                if getattr(boundary, 'product_root', None) == root:
                    mission_children = self._load_native_report_roster(
                        cursor, root, repository, change_id, as_of, mission_children,
                    )
                histories = [attempts]
                if mission_children:
                    histories.extend(self._load_mission_child_attempts(cursor, repository, mission_children))
                covered = valid_mission_histories(histories)
                expected_tasks = 1 + len(mission_children)
                complete = len(covered) == expected_tasks
                if show_mission_attempts:
                    report["mission_attempts"] = project_mission_attempts(
                        covered, expected_tasks=expected_tasks, complete=complete,
                    )
                if provider_usage:
                    pairs = sorted({(row.run.task_id, row.run.run_id) for history in covered for row in history})
                    observed, subtotal = self._load_provider_usage(cursor, pairs, as_of)
                    report["provider_usage"] = project_provider_usage(len(pairs), observed, subtotal, complete=complete)
            return report

    def record_product_transition(
        self, lease: LeaseGrant, actor: Actor, *, expected_revision: int, kind: str,
        evidence_ref: str, idempotency_key: str, grant_check, resolve_evidence, product_scope,
    ) -> dict:
        from .product_lifecycle import (
            PRODUCT_TRANSITION_KINDS, read_product_lifecycle, resolve_native_product_usage,
        )

        if (type(expected_revision) is not int or expected_revision < 0
                or not isinstance(kind, str) or kind not in PRODUCT_TRANSITION_KINDS
                or not isinstance(evidence_ref, str) or not evidence_ref.strip()
                or len(evidence_ref) > 256 or not isinstance(idempotency_key, str) or not HEX64.fullmatch(idempotency_key)):
            raise TransitionError("invalid lifecycle command")
        if not product_scope or lease.task_id != product_scope[1]:
            raise AuthorityError("lease is not for the configured product root")
        repository, root, target, _ = product_scope
        action = "product.transition.v1"
        request = dict(root=root, expected_revision=expected_revision, kind=kind, evidence_ref=evidence_ref, target=target)
        with self._transaction() as cursor:
            identity = None

            def authorize():
                nonlocal identity
                if self._lock_grant(cursor, lease)[2] != repository:
                    raise AuthorityError("lease is outside the configured product repository")
                try:
                    allowed = grant_check is not None and grant_check(actor, root) is True
                except Exception as exc:
                    raise AuthorityError("lifecycle grant check unavailable") from exc
                if not allowed:
                    raise AuthorityError("exact lifecycle grant required")
                if identity is None:
                    cursor.execute("""SELECT i.intent_id,t.cost_limit_micros,i.body->>'change_id',statement_timestamp()
                        FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id AND i.repository_id=t.repository_id
                        WHERE t.task_id=%s AND t.repository_id=%s""", (root, repository))
                    identity = cursor.fetchone()
                    if identity is None:
                        raise AuthorityError("configured lifecycle root has no accepted Factory identity")

            replay, prior, digest = self._command_replay(
                cursor, idempotency_key, actor, action, request, authorize=authorize,
            )
            if replay:
                return prior["projection"]
            evidence_digest = canonical_digest(dict(kind=kind, evidence_ref=evidence_ref))
            cursor.execute("""SELECT 1 FROM factory.task_events
                WHERE task_id=%s AND action=%s AND metadata->>'evidence_digest'=%s""",
                           (root, action, evidence_digest))
            if cursor.fetchone() is not None:
                raise TransitionError("lifecycle evidence already recorded")
            intent, budget, change_id, as_of = identity
            try:
                if kind == "child_usage":
                    scope = product_scope
                    boundary = self.workflow_boundary
                    if getattr(boundary, 'product_root', None) == root:
                        from .workflow import NativeWorkflowBoundary

                        if type(boundary) is not NativeWorkflowBoundary or boundary.repository_id != repository:
                            raise AuthorityError("native lifecycle roster outside configured root")
                        children = self._load_native_report_roster(
                            cursor, root, repository, change_id, as_of, product_scope[3], active_only=True)
                        scope = (repository, root, target, children)
                    evidence = resolve_native_product_usage(scope, cursor, evidence_ref)
                else:
                    evidence = resolve_evidence(cursor, root, kind, evidence_ref) if resolve_evidence else None
            except Exception as exc:
                raise AuthorityError("lifecycle evidence check unavailable") from exc
            if (not isinstance(evidence, dict) or evidence.get("target") != target
                    or {"root", "intent", "kind", "key", "expected_revision"} & evidence.keys()):
                raise AuthorityError("verified lifecycle evidence required")
            event = dict(evidence, kind=kind, key=idempotency_key, root=root,
                         intent=str(intent), expected_revision=expected_revision)
            try:
                projection = read_product_lifecycle(cursor, root, str(intent), target, budget, pending=event)
            except ValueError as exc:
                raise TransitionError(str(exc)) from exc
            authorize()
            self._event(cursor, root, actor, action, idempotency_key, {"evidence_digest": evidence_digest})
            if cursor.rowcount != 1:
                raise TransitionError("lifecycle event key already exists")
            self._record_command(cursor, idempotency_key, actor, action, digest, None,
                                 dict(event=event, projection=projection))
            return projection

    def heartbeat(self, grant: LeaseGrant, actor: Actor, now: datetime, *, idempotency_key: str | None = None, correlation_id: str | None = None) -> LeaseGrant:
        with self._transaction() as cursor:
            command = {"grant": {"task_id": grant.task_id, "run_id": grant.run_id, "owner": grant.owner, "role": grant.role.value, "fence": grant.fence, "packet_digest": grant.packet_digest}}
            replay, prior, request_digest = self._command_replay(cursor, idempotency_key, actor, "heartbeat", command)
            if replay:
                return LeaseGrant(grant.task_id, grant.run_id, grant.owner, grant.role, grant.fence, datetime.fromisoformat(prior["expires_at"].replace("Z", "+00:00")), grant.packet_digest)
            self._lock_grant(cursor, grant)
            cursor.execute(
                "UPDATE factory.runs SET lease_expires_at=LEAST(clock_timestamp()+interval '30 seconds',deadline_at) WHERE run_id=%s RETURNING lease_expires_at",
                (grant.run_id,),
            )
            expires = cursor.fetchone()[0]
            result = LeaseGrant(
                grant.task_id, grant.run_id, grant.owner, grant.role, grant.fence, expires, grant.packet_digest
            )
            self._record_command(cursor, idempotency_key, actor, "heartbeat", request_digest, correlation_id, {"expires_at": expires.isoformat().replace("+00:00", "Z")})
            return result

    def transition_phase(
        self,
        grant: LeaseGrant,
        target: TaskStatus,
        actor: Actor,
        now: datetime,
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
        decision_record: DecisionRecordV1 | None = None,
    ) -> TaskStatus:
        del now
        with self._transaction() as cursor:
            if idempotency_key is not None:
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                    (idempotency_key,),
                )
            decision_time = None
            if decision_record is not None:
                normalized = decision_record.to_dict()
                cursor.execute(
                    "SELECT record->>'observed_at' FROM factory.decision_records_v1 "
                    "WHERE repository_id=%s AND decision_id=%s",
                    (normalized["repository_id"], normalized["decision_id"]),
                )
                prior_observation = cursor.fetchone()
                if prior_observation is None:
                    cursor.execute("SELECT clock_timestamp()")
                    decision_time = cursor.fetchone()[0]
                else:
                    decision_time = datetime.fromisoformat(
                        prior_observation[0].replace("Z", "+00:00")
                    )
                normalized["observed_at"] = decision_time.isoformat().replace("+00:00", "Z")
                decision_record = DecisionRecordV1.from_dict(normalized)
            command = {
                "grant": {
                    "task_id": grant.task_id,
                    "run_id": grant.run_id,
                    "owner": grant.owner,
                    "role": grant.role.value,
                    "fence": grant.fence,
                    "packet_digest": grant.packet_digest,
                },
                "target": target.value,
            }
            if decision_record is not None:
                command["decision_digest"] = decision_record.record_digest
            replay, prior, request_digest = self._command_replay(
                cursor, idempotency_key, actor, "transition_phase", command
            )
            if replay:
                return TaskStatus(prior["status"])
            task_id, _role, _repository_id, _attempt_no, _retries, task_state = self._lock_grant(
                cursor, grant
            )
            current = TaskStatus(task_state)
            record = None
            if decision_record is not None:
                record = DecisionRecordV1.from_dict(decision_record.to_dict())
                facts = {
                    fact["name"]: fact["value"]
                    for fact in record.to_dict()["facts"]
                }
                if (
                    record.to_dict()["decision_kind"] != "state"
                    or facts.get("from_state") != current.value
                    or facts.get("target") != target.value
                ):
                    raise IntegrityError("state decision facts mismatch")
                if idempotency_key is None:
                    raise IntegrityError("state decision requires idempotency key")
            operation = TransitionOperation.PHASE
            self._apply_task_transition(
                cursor,
                str(task_id),
                current,
                target,
                TransitionCommand("worker", target, operation),
            )
            metadata = {
                "from_state": current.value,
                "target": target.value,
                "operation": operation.value,
                "run_id": grant.run_id,
                "fence": grant.fence,
            }
            event_key = canonical_digest(
                {
                    "action": "phase_transitioned",
                    "run_id": grant.run_id,
                    "fence": grant.fence,
                    "target": target.value,
                }
            )
            self._event(
                cursor,
                str(task_id),
                actor,
                "phase_transitioned",
                event_key,
                metadata,
            )
            audit_time = self._audit(
                cursor,
                str(task_id),
                actor,
                "phase_transition",
                f"run:{grant.run_id}",
                target.value,
                correlation_id or idempotency_key or event_key,
                metadata,
                grant.run_id,
                received_at=decision_time,
            )
            self._record_command(
                cursor,
                idempotency_key,
                actor,
                "transition_phase",
                request_digest,
                correlation_id,
                {"status": target.value},
            )
            if record is not None:
                self._append_decision_locked(
                    cursor, grant, record, actor, idempotency_key, audit_time,
                )
            return target

    def _append_decision_locked(self, cursor, grant, record, actor, idempotency_key, observed_at):
        data = record.to_dict()
        if data["observed_at"] != observed_at.isoformat().replace("+00:00", "Z"):
            raise IntegrityError("decision observation mismatch")
        cursor.execute(
            "SELECT repository_id FROM factory.tasks WHERE task_id=%s",
            (grant.task_id,),
        )
        repository = cursor.fetchone()[0]
        if (
            data["repository_id"] != repository
            or data["task_id"] != grant.task_id
            or data["run_id"] != grant.run_id
            or data["fence"] != grant.fence
            or actor.actor_id != grant.owner
            or "task:release" not in actor.scopes
            or ("*" not in actor.repositories and repository not in actor.repositories)
        ):
            raise AuthorityError("decision identity mismatch")
        cursor.execute(
            "SELECT attempt_id FROM factory.attempts "
            "WHERE run_id=%s AND task_id=%s",
            (grant.run_id, grant.task_id),
        )
        attempt = cursor.fetchone()
        if attempt is None or str(attempt[0]) != data["attempt_id"]:
            raise IntegrityError("decision attempt mismatch")
        if data["supersedes"] is not None:
            cursor.execute(
                "SELECT task_id,run_id FROM factory.decision_records_v1 "
                "WHERE repository_id=%s AND decision_id=%s",
                (repository, data["supersedes"]),
            )
            prior = cursor.fetchone()
            if (
                prior is None
                or str(prior[0]) != grant.task_id
                or str(prior[1]) != grant.run_id
            ):
                raise IntegrityError("decision supersession mismatch")
        cursor.execute(
            "SELECT factory.persist_phase_decision_v1(%s,%s,%s,%s,%s,%s)",
            (canonical_json(data).decode(), record.record_digest, grant.run_id,
             grant.fence, idempotency_key, record.record_digest),
        )
        stored = cursor.fetchone()[0]
        if stored != record.record_digest:
            raise IntegrityError("decision idempotency conflict")
        return record.record_digest

    def append_decision(self, grant, record, actor):
        raise StoreError("decisions persist only with an atomic phase transition")

    def _release_locked(
        self, cursor, grant: LeaseGrant, outcome: str | FailureClass, actor: Actor, *, allow_expired: bool = False,
        deadline_expired: bool = False, correlation_id: str | None = None, diagnostic: str | None = None
    ) -> TaskStatus:
        cursor.execute("SELECT repository_id FROM factory.tasks WHERE task_id=%s", (grant.task_id,))
        repository = cursor.fetchone()
        if repository is None:
            raise FenceError("stale or expired fence")
        if not self._lock_capacity_for_run(cursor, grant.run_id):
            raise FenceError("stale or expired fence")
        task_id, _role, _repository_id, attempt_no, infrastructure_retries, task_state = self._lock_grant(
            cursor, grant, allow_expired=allow_expired
        )
        current = TaskStatus(task_state)
        accounting_quarantined = False
        if isinstance(outcome, FailureClass):
            cursor.execute(
                """SELECT accounting_blocked OR cost_reserved_micros<>0 OR tokens_reserved<>0
                OR wall_reserved_seconds<>0 OR EXISTS (
                  SELECT 1 FROM factory.budget_reservations
                  WHERE task_id=%s AND released_at IS NULL
                ) FROM factory.tasks WHERE task_id=%s""",
                (grant.task_id, grant.task_id),
            )
            accounting_quarantined = bool(cursor.fetchone()[0])
            if deadline_expired:
                target = TaskStatus.NEEDS_HUMAN if accounting_quarantined else TaskStatus.DEAD
                failure_code = "deadline_expired"
            else:
                decision = classify_retry(
                    outcome,
                    attempt_no=attempt_no,
                    infrastructure_retries=infrastructure_retries,
                )
                target = TaskStatus.RETRY if decision.retry else (decision.terminal or TaskStatus.NEEDS_HUMAN)
                failure_code = outcome.value
            if accounting_quarantined:
                target = TaskStatus.NEEDS_HUMAN
            failure_reason = diagnostic if diagnostic and not deadline_expired else None
            failure_evidence = {"failure": failure_code}
            if failure_reason:
                # The reason of the release is bound to the attempt: the digest covers the code and
                # the exact diagnostic, so a report can trust the pair it reads.
                failure_evidence["reason"] = failure_reason
            cursor.execute(
                "UPDATE factory.attempts SET failure_class=%s,failure_code=%s,failure_digest=%s,finished_at=clock_timestamp() WHERE run_id=%s",
                (
                    outcome.value,
                    failure_code,
                    canonical_digest(failure_evidence),
                    grant.run_id,
                ),
            )
        elif outcome == "completed":
            cursor.execute(
                """SELECT t.accounting_blocked,
                EXISTS(SELECT 1 FROM factory.usage_observations u WHERE u.task_id=t.task_id AND u.run_id=%s),
                EXISTS(SELECT 1 FROM factory.budget_reservations b WHERE b.task_id=t.task_id AND b.released_at IS NULL),
                t.cost_reserved_micros,t.tokens_reserved,t.wall_reserved_seconds
                FROM factory.tasks t WHERE t.task_id=%s""",
                (grant.run_id, grant.task_id),
            )
            blocked, has_usage, has_reservation, reserved_cost, reserved_tokens, reserved_wall = cursor.fetchone()
            if blocked or not has_usage or has_reservation or any((reserved_cost, reserved_tokens, reserved_wall)):
                raise BudgetError("completion requires settled accounting")
            target = TaskStatus.READY_FOR_HUMAN
            cursor.execute("UPDATE factory.attempts SET finished_at=clock_timestamp() WHERE run_id=%s", (grant.run_id,))
        else:
            raise StoreError("unsupported release outcome")
        if target is TaskStatus.RETRY and not self._ordinary_event_capacity_available(cursor, grant.task_id):
            target = TaskStatus.NEEDS_HUMAN
        cursor.execute(
            "UPDATE factory.runs SET state=%s,released_at=clock_timestamp() WHERE run_id=%s",
            ("failed" if isinstance(outcome, FailureClass) else "completed", grant.run_id),
        )
        cursor.execute("SELECT factory.capacity_release(%s)", (grant.run_id,))
        if not cursor.fetchone()[0]:
            raise StoreError("lease capacity was not released")
        terminal = target in {TaskStatus.DEAD, TaskStatus.READY_FOR_HUMAN}
        operation = (
            TransitionOperation.RECONCILE_EXPIRED
            if allow_expired
            else (
                TransitionOperation.RELEASE_FAILURE
                if isinstance(outcome, FailureClass)
                else TransitionOperation.RELEASE_COMPLETED
            )
        )
        actor_kind = "control_plane" if allow_expired else "worker"
        self._apply_task_transition(
            cursor,
            str(task_id),
            current,
            target,
            TransitionCommand(actor_kind, target, operation),
            clear_current=True,
            terminal=terminal,
            accounting_blocked=True if accounting_quarantined else None,
        )
        release_identity = {
            "action": "release",
            "run_id": grant.run_id,
            "fence": grant.fence,
            "target": target.value,
        }
        if deadline_expired:
            release_identity["reason"] = "deadline_expired"
        key = canonical_digest(release_identity)
        event_metadata = {
            "from_state": current.value,
            "target": target.value,
            "operation": operation.value,
            "run_id": grant.run_id,
            "fence": grant.fence,
        }
        audit_reason = target.value
        if deadline_expired:
            event_metadata.update(
                {
                    "reason": "deadline_expired",
                    "accounting_quarantined": accounting_quarantined,
                }
            )
            audit_reason = "deadline_expired"
        elif diagnostic:
            # The reason of an infrastructure release reaches the event stream of the task: the run
            # report of T15 reads it, so the refusal is visible outside the worker journal.
            event_metadata["reason"] = diagnostic
        self._event(
            cursor, str(task_id), actor, "released", key, event_metadata, mandatory_cleanup=True
        )
        self._audit(
            cursor,
            str(task_id),
            actor,
            "release",
            f"run:{grant.run_id}",
            audit_reason,
            correlation_id or key,
            event_metadata,
            grant.run_id,
        )
        return target

    def _set_reconciliation_statement_timeout(
        self,
        cursor,
        deadline: float,
        *,
        reserve_seconds: float = 0.0,
    ) -> bool:
        remaining = deadline - time.monotonic() - reserve_seconds
        if remaining <= 0:
            return False
        milliseconds = max(1, int(remaining * 1000))
        cursor.execute(
            "SELECT set_config('statement_timeout',%s,true)",
            (f"{milliseconds}ms",),
        )
        return True

    def _set_reconciliation_transaction_timeout(self, cursor, deadline: float) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise StoreUnavailable("reconciliation deadline exceeded")
        milliseconds = max(1, int(remaining * 1000))
        cursor.execute(
            "SELECT set_config('transaction_timeout',%s,true)",
            (f"{milliseconds}ms",),
        )

    def release(self, grant: LeaseGrant, outcome: str | FailureClass, actor: Actor, now: datetime, *, idempotency_key: str | None = None, correlation_id: str | None = None, diagnostic: str | None = None) -> TaskStatus:
        with self._transaction() as cursor:
            outcome_value = outcome.value if isinstance(outcome, FailureClass) else outcome
            command = {"task_id": grant.task_id, "run_id": grant.run_id, "fence": grant.fence, "outcome": outcome_value}
            replay, prior, request_digest = self._command_replay(cursor, idempotency_key, actor, "release", command)
            if replay:
                return TaskStatus(prior["status"])
            result = self._release_locked(cursor, grant, outcome, actor, correlation_id=correlation_id,
                                          diagnostic=diagnostic)
            self._record_command(cursor, idempotency_key, actor, "release", request_digest, correlation_id, {"status": result.value})
            return result

    def admit_result(
        self, envelope: ResultEnvelopeV2, *, actor: Actor,
        idempotency_key: str, correlation_id: str,
    ) -> ResultAdmission:
        """Atomically admit an immutable result and report qualified durable handoff."""
        record = ResultEnvelopeV2.from_dict(envelope.to_dict())
        request = {
            "contract": "adaptive-factory.result-admission-command/v1",
            "action": "result_admission",
            "actor_id": actor.actor_id,
            "idempotency_key": idempotency_key,
            "envelope_digest": record.record_digest,
            "correlation_id": correlation_id,
        }
        request_wire = canonical_json(request).decode("utf-8")
        wire = canonical_json(record.to_dict()).decode("utf-8")
        try:
            with self._transaction() as cursor:
                cursor.execute(
                    "SELECT factory.admit_result_v1(%s,%s,%s,%s,%s,%s,%s)",
                    (wire, record.record_digest, actor.actor_id, idempotency_key,
                     canonical_digest(request), request_wire, correlation_id),
                )
                value = cursor.fetchone()[0]
                cursor.execute(
                    "SELECT EXISTS(SELECT 1 FROM factory.next_model_request_outbox_v1 "
                    "WHERE envelope_digest=%s)",
                    (record.record_digest,),
                )
                value["outbox_created"] = cursor.fetchone()[0]
        except Exception as exc:
            import psycopg
            if isinstance(exc, psycopg.errors.RaiseException):
                raise StoreError("result admission conflicts with stored command") from exc
            raise
        if not isinstance(value, dict) or set(value) != {
            "envelope_digest", "created", "outbox_created"
        }:
            raise StoreError("stored result admission is invalid")
        if (
            value["envelope_digest"] != record.record_digest
            or type(value["created"]) is not bool
            or type(value["outbox_created"]) is not bool
            or value["outbox_created"] is not False
        ):
            raise StoreError("stored result admission binding mismatch")
        return ResultAdmission(**value)

    def result_envelope(
        self, repository_id: str, task_id: str, envelope_digest: str,
    ) -> ResultEnvelopeV2:
        with self._transaction() as cursor:
            cursor.execute(
                "SELECT s.envelope,s.access_grade,EXISTS("
                "SELECT 1 FROM factory.next_model_request_outbox_v1 o "
                "WHERE o.envelope_digest=s.envelope_digest AND "
                "(o.source_grade<>'ordinary' OR o.access_binding IS NOT NULL OR o.access_phase IS NOT NULL)) "
                "FROM factory.result_sources_v1 s "
                "WHERE s.repository_id=%s AND s.task_id=%s AND s.envelope_digest=%s",
                (repository_id, task_id, envelope_digest),
            )
            row = cursor.fetchone()
        if row is None:
            raise KeyError(envelope_digest)
        try:
            if len(row) != 3:
                raise ContractError('protected_result_unavailable')
            wire = ordinary_result_wire(row[0], grade=row[1], protected_binding=row[2])
        except ContractError:
            raise ResultReadUnavailable('protected result unavailable') from None
        try:
            result = ResultEnvelopeV2.from_dict(wire)
        except Exception as exc:
            raise StoreError("stored result envelope is corrupt") from exc
        if (
            result.repository_id != repository_id
            or result.task_id != task_id
            or result.record_digest != envelope_digest
        ):
            raise StoreError("stored result envelope binding mismatch")
        return result

    def reserve_budget(
        self, grant: LeaseGrant, cost: int, tokens: int, wall: int, reason_digest: str, key: str, actor: Actor,
        *, correlation_id: str | None = None,
    ) -> str:
        if (
            any(type(value) is not int or value < 0 for value in (cost, tokens, wall))
            or not HEX64.fullmatch(reason_digest)
            or not HEX64.fullmatch(key)
        ):
            raise BudgetError("invalid budget evidence")
        with self._transaction() as cursor:
            command = {
                "task_id": grant.task_id, "run_id": grant.run_id, "fence": grant.fence,
                "cost_usd_micros": cost, "token_units": tokens, "wall_seconds": wall,
                "reason_digest": reason_digest,
            }
            replay, prior, request_digest = self._command_replay(cursor, key, actor, "reserve_budget", command)
            if replay:
                return prior["reservation_id"]
            self._lock_grant(cursor, grant)
            cursor.execute(
                """SELECT reservation_id,task_id,run_id,cost_usd_micros,token_units,wall_seconds,reason_digest
                FROM factory.budget_reservations WHERE idempotency_key=%s""",
                (key,),
            )
            duplicate = cursor.fetchone()
            if duplicate:
                expected = (grant.task_id, grant.run_id, cost, tokens, wall, reason_digest)
                actual = (str(duplicate[1]), str(duplicate[2]), duplicate[3], duplicate[4], duplicate[5], duplicate[6].strip())
                if actual != expected:
                    raise StoreError("idempotency key reused with different budget request")
                reservation_id = str(duplicate[0])
                self._record_command(
                    cursor, key, actor, "reserve_budget", request_digest, correlation_id,
                    {"reservation_id": reservation_id},
                )
                return reservation_id
            cursor.execute(
                "SELECT cost_limit_micros,token_limit,wall_limit_seconds,cost_reserved_micros,cost_observed_micros,tokens_reserved,tokens_observed,wall_reserved_seconds,accounting_blocked FROM factory.tasks WHERE task_id=%s FOR UPDATE",
                (grant.task_id,),
            )
            cost_limit, token_limit, wall_limit, reserved_cost, observed_cost, reserved_tokens, observed_tokens, reserved_wall, blocked = cursor.fetchone()
            if (
                blocked
                or reserved_cost + observed_cost + cost > cost_limit
                or reserved_tokens + observed_tokens + tokens > token_limit
                or reserved_wall + wall > wall_limit
            ):
                raise BudgetError("budget exceeded or accounting blocked")
            reservation_id = uuid.uuid4()
            cursor.execute(
                "INSERT INTO factory.budget_reservations(reservation_id,task_id,run_id,idempotency_key,cost_usd_micros,token_units,wall_seconds,reason_digest) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(idempotency_key) DO NOTHING RETURNING reservation_id",
                (reservation_id, grant.task_id, grant.run_id, key, cost, tokens, wall, reason_digest),
            )
            row = cursor.fetchone()
            if row:
                cursor.execute(
                    "UPDATE factory.tasks SET cost_reserved_micros=cost_reserved_micros+%s,tokens_reserved=tokens_reserved+%s,wall_reserved_seconds=wall_reserved_seconds+%s WHERE task_id=%s",
                    (cost, tokens, wall, grant.task_id),
                )
            result = str(row[0] if row else reservation_id)
            self._record_command(
                cursor, key, actor, "reserve_budget", request_digest, correlation_id,
                {"reservation_id": result},
            )
            return result

    def observe_usage(
        self,
        grant: LeaseGrant,
        provider_call_id: str,
        price_table_digest: str | None,
        cost: int,
        tokens: int,
        output: int,
        actor: Actor,
        *,
        idempotency_key: str | None = None,
        correlation_id: str | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        reasoning_tokens: int | None = None,
        cached_input_tokens: int | None = None,
        cache_write_tokens: int | None = None,
    ) -> UsageResult:
        if (
            not isinstance(provider_call_id, str)
            or not 1 <= len(provider_call_id.encode("utf-8")) <= 128
            or any(type(value) is not int or value < 0 for value in (cost, tokens, output))
        ):
            raise BudgetError("invalid usage evidence")
        component_values = (
            input_tokens,
            output_tokens,
            reasoning_tokens,
            cached_input_tokens,
            cache_write_tokens,
        )
        if any(value is not None for value in component_values):
            if any(type(value) is not int or value < 0 for value in component_values):
                raise BudgetError("invalid usage components")
            if sum(component_values) != tokens:
                raise BudgetError("usage component total mismatch")
        else:
            component_values = (0, 0, 0, 0, 0)
        with self._transaction() as cursor:
            result, blocked_reason = self._observe_usage_locked(
                cursor, grant, provider_call_id, price_table_digest, cost, tokens,
                output, actor, idempotency_key=idempotency_key,
                correlation_id=correlation_id, component_values=component_values,
            )
        if blocked_reason:
            raise BudgetError("accounting blocked")
        assert result is not None
        return result

    def _observe_usage_locked(
        self, cursor, grant: LeaseGrant, provider_call_id: str,
        price_table_digest: str | None, cost: int, tokens: int, output: int,
        actor: Actor, *, idempotency_key: str | None, correlation_id: str | None,
        component_values: tuple[int, int, int, int, int],
    ) -> tuple[UsageResult | None, str | None]:
        """Record one usage observation using the caller's active transaction."""
        command = {
            "task_id": grant.task_id, "run_id": grant.run_id, "fence": grant.fence,
            "provider_call_id": provider_call_id, "price_table_digest": price_table_digest,
            "cost_usd_micros": cost, "token_units": tokens, "output_bytes": output,
            "input_tokens": component_values[0], "output_tokens": component_values[1],
            "reasoning_tokens": component_values[2],
            "cached_input_tokens": component_values[3], "cache_write_tokens": component_values[4],
        }
        replay, prior, request_digest = self._command_replay(
            cursor, idempotency_key, actor, "observe_usage", command
        )
        if replay:
            if "error" in prior:
                return None, "accounting_blocked"
            return UsageResult(prior["observation_id"], prior["created"]), None
        self._lock_grant(cursor, grant)
        blocked_reason = None
        result = None
        if not isinstance(price_table_digest, str) or not HEX64.fullmatch(price_table_digest):
            blocked_reason = "missing_price_table"
        else:
            cursor.execute(
                """SELECT observation_id,price_table_digest,cost_usd_micros,token_units,output_bytes,
                input_tokens,output_tokens,reasoning_tokens,cached_input_tokens,cache_write_tokens
                FROM factory.usage_observations WHERE run_id=%s AND provider_call_id=%s""",
                (grant.run_id, provider_call_id),
            )
            duplicate = cursor.fetchone()
            if duplicate:
                if (
                    duplicate[1].strip(), duplicate[2], duplicate[3], duplicate[4],
                    duplicate[5], duplicate[6], duplicate[7], duplicate[8], duplicate[9],
                ) != (price_table_digest, cost, tokens, output, *component_values):
                    raise StoreError("provider call id reused with different usage evidence")
                result = UsageResult(str(duplicate[0]), False)
            else:
                cursor.execute(
                    """SELECT COALESCE(sum(cost_usd_micros),0),COALESCE(sum(token_units),0),COALESCE(sum(wall_seconds),0)
                    FROM factory.budget_reservations WHERE task_id=%s AND run_id=%s AND released_at IS NULL""",
                    (grant.task_id, grant.run_id),
                )
                released_cost, released_tokens, released_wall = cursor.fetchone()
                cursor.execute(
                    "UPDATE factory.budget_reservations SET released_at=clock_timestamp() WHERE task_id=%s AND run_id=%s AND released_at IS NULL",
                    (grant.task_id, grant.run_id),
                )
                cursor.execute(
                    """UPDATE factory.tasks SET cost_reserved_micros=cost_reserved_micros-%s,
                    tokens_reserved=tokens_reserved-%s,wall_reserved_seconds=wall_reserved_seconds-%s WHERE task_id=%s""",
                    (released_cost, released_tokens, released_wall, grant.task_id),
                )
                cursor.execute(
                    """SELECT cost_limit_micros,token_limit,output_limit_bytes,cost_observed_micros,tokens_observed,
                    COALESCE((SELECT sum(output_bytes) FROM factory.usage_observations WHERE task_id=t.task_id),0)
                    FROM factory.tasks t WHERE task_id=%s FOR UPDATE""",
                    (grant.task_id,),
                )
                cost_limit, token_limit, output_limit, observed_cost, observed_tokens, observed_output = cursor.fetchone()
                if (observed_cost + cost > cost_limit or observed_tokens + tokens > token_limit
                        or observed_output + output > output_limit):
                    blocked_reason = "usage_limit_exceeded"
                else:
                    observation_id = uuid.uuid4()
                    cursor.execute(
                        """INSERT INTO factory.usage_observations
                        (observation_id,task_id,run_id,provider_call_id,price_table_digest,cost_usd_micros,token_units,output_bytes,
                         input_tokens,output_tokens,reasoning_tokens,cached_input_tokens,cache_write_tokens)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                        (observation_id, grant.task_id, grant.run_id, provider_call_id,
                         price_table_digest, cost, tokens, output, *component_values),
                    )
                    cursor.execute(
                        "UPDATE factory.tasks SET cost_observed_micros=cost_observed_micros+%s,tokens_observed=tokens_observed+%s WHERE task_id=%s",
                        (cost, tokens, grant.task_id),
                    )
                    result = UsageResult(str(observation_id), True)
        if blocked_reason:
            cursor.execute(
                "UPDATE factory.tasks SET accounting_blocked=true,updated_at=clock_timestamp() WHERE task_id=%s",
                (grant.task_id,),
            )
            key = canonical_digest(
                {"action": "accounting_blocked", "run_id": grant.run_id, "reason": blocked_reason}
            )
            self._audit(cursor, grant.task_id, actor, "accounting_blocked", f"run:{grant.run_id}",
                        blocked_reason, correlation_id or key, run_id=grant.run_id)
            self._record_command(cursor, idempotency_key, actor, "observe_usage", request_digest,
                                 correlation_id, {"error": "accounting blocked"})
        else:
            assert result is not None
            self._record_command(cursor, idempotency_key, actor, "observe_usage", request_digest,
                                 correlation_id, {"observation_id": result.observation_id, "created": result.created})
        return result, blocked_reason

    def set_kill(self, scope: str, enabled: bool, reason: str, key: str, actor: Actor, now: datetime, *, correlation_id: str | None = None) -> bool:
        if scope != "global" and not scope.startswith("repository:"):
            raise StoreError("invalid kill scope")
        if not HEX64.fullmatch(key) or not reason or len(reason) > 128:
            raise StoreError("invalid kill evidence")
        with self._transaction() as cursor:
            command = {"scope": scope, "enabled": enabled, "reason": reason}
            replay, prior, request_digest = self._command_replay(cursor, key, actor, "set_kill", command)
            if replay:
                return bool(prior["enabled"])
            cursor.execute(
                "INSERT INTO factory.kill_switches(switch_id,scope_key,enabled,actor_id,reason,idempotency_key) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(idempotency_key) DO NOTHING RETURNING enabled",
                (uuid.uuid4(), scope, enabled, actor.actor_id, reason, key),
            )
            row = cursor.fetchone()
            actual = bool(row[0]) if row else enabled
            self._record_command(cursor, key, actor, "set_kill", request_digest, correlation_id, {"enabled": actual})
            return actual

    def reconcile(self, actor: Actor, now: datetime, limit: int, cursor_id: str | None, *, idempotency_key: str | None = None, correlation_id: str | None = None) -> ReconcileResult:
        import psycopg

        deadline = time.monotonic() + self._RECONCILIATION_TIMEOUT_SECONDS
        repaired = 0
        last = None
        with self._transaction() as cursor:
            self._set_reconciliation_transaction_timeout(cursor, deadline)
            if not self._set_reconciliation_statement_timeout(cursor, deadline):
                raise StoreUnavailable("reconciliation deadline exceeded")
            if not self._capacity_consistent(cursor):
                raise StoreError("capacity counters do not match live allocations")
            command = {"limit": limit, "cursor": cursor_id}
            replay, prior, request_digest = self._command_replay(cursor, idempotency_key, actor, "reconcile", command)
            if replay:
                return ReconcileResult(prior["candidates"], prior["repaired"], prior["cursor"])
            cursor.execute(
                """WITH candidates AS (
                  SELECT r.run_id,r.task_id,r.owner_id,r.role,r.fence,r.lease_expires_at,
                    r.packet_digest,a.repository_id,'run'::text AS candidate_kind
                  FROM factory.runs r JOIN factory.capacity_allocations a ON a.run_id=r.run_id
                  WHERE r.released_at IS NULL AND a.released_at IS NULL
                    AND r.lease_expires_at<=clock_timestamp()
                  UNION ALL
                  SELECT NULL::uuid,t.task_id,NULL::text,NULL::text,NULL::bigint,t.deadline_at,
                    t.packet_digest,t.repository_id,'task_deadline'::text
                  FROM factory.tasks t
                  WHERE t.state IN ('queued','retry') AND t.current_run_id IS NULL
                    AND t.deadline_at<=clock_timestamp()
                    AND NOT EXISTS (
                      SELECT 1 FROM factory.runs live_run
                      JOIN factory.capacity_allocations live_allocation
                        ON live_allocation.run_id=live_run.run_id
                      WHERE live_run.task_id=t.task_id AND live_run.released_at IS NULL
                        AND live_allocation.released_at IS NULL
                    )
                )
                SELECT run_id,task_id,owner_id,role,fence,lease_expires_at,packet_digest,
                  repository_id,candidate_kind FROM candidates
                WHERE (%s::uuid IS NULL OR task_id>%s::uuid) ORDER BY task_id LIMIT %s""",
                (cursor_id, cursor_id, limit),
            )
            rows = cursor.fetchall()
            reconciliation_id = uuid.uuid4()
            cursor.execute(
                "INSERT INTO factory.reconciliation_runs(reconciliation_id,cursor_task_id,status,candidates) VALUES (%s,%s,'running',%s)",
                (reconciliation_id, cursor_id, len(rows)),
            )
            for row in rows:
                if not self._set_reconciliation_statement_timeout(
                    cursor,
                    deadline,
                    reserve_seconds=self._RECONCILIATION_COMMIT_RESERVE_SECONDS,
                ):
                    break
                run_id, task_id, owner, role, fence, expires, packet, repository_id, candidate_kind = row
                cursor.execute("SAVEPOINT reconcile_candidate")
                try:
                    if candidate_kind == "task_deadline":
                        if self._terminalize_expired_unleased_task(
                            cursor,
                            str(task_id),
                            actor,
                            correlation_id,
                        ):
                            repaired += 1
                        last = str(task_id)
                    elif not self._lock_capacity_for_run(cursor, str(run_id)):
                        last = str(task_id)
                    else:
                        cursor.execute(
                            """SELECT repair_count,repair_limit,state,current_run_id,current_fence,
                            deadline_at<=clock_timestamp() FROM factory.tasks WHERE task_id=%s FOR UPDATE""",
                            (task_id,),
                        )
                        task_row = cursor.fetchone()
                        if task_row is None:
                            raise StoreError("reconciliation task is missing")
                        repair_count, repair_limit, state, current_run_id, current_fence, task_deadline_expired = task_row
                        grant = LeaseGrant(
                            str(task_id), str(run_id), owner, RunRole(role), fence, expires, packet.strip()
                        )
                        failure = (
                            FailureClass.WORKER_LOST
                            if task_deadline_expired or repair_count < repair_limit
                            else FailureClass.PROVIDER_QUALITY
                        )
                        if (
                            state
                            in {
                                TaskStatus.LEASED.value,
                                TaskStatus.ANALYZING.value,
                                TaskStatus.IMPLEMENTING.value,
                                TaskStatus.VERIFYING.value,
                                TaskStatus.REVIEWING.value,
                            }
                            and str(current_run_id) == str(run_id)
                            and current_fence == fence
                        ):
                            self._release_locked(
                                cursor,
                                grant,
                                failure,
                                actor,
                                allow_expired=True,
                                deadline_expired=task_deadline_expired,
                            )
                            cursor.execute("UPDATE factory.runs SET state='expired' WHERE run_id=%s", (run_id,))
                            if not task_deadline_expired and repair_count < repair_limit:
                                cursor.execute(
                                    "UPDATE factory.tasks SET repair_count=repair_count+1 WHERE task_id=%s",
                                    (task_id,),
                                )
                            repaired += 1
                        elif self._close_orphan_run(
                            cursor, str(run_id), str(task_id), role, repository_id, actor
                        ):
                            self._terminalize_expired_unleased_task(
                                cursor,
                                str(task_id),
                                actor,
                                correlation_id,
                            )
                            repaired += 1
                        last = str(task_id)
                except psycopg.errors.QueryCanceled:
                    cursor.execute("ROLLBACK TO SAVEPOINT reconcile_candidate")
                    cursor.execute("RELEASE SAVEPOINT reconcile_candidate")
                    break
                else:
                    cursor.execute("RELEASE SAVEPOINT reconcile_candidate")
            if not self._set_reconciliation_statement_timeout(cursor, deadline):
                raise StoreUnavailable("reconciliation deadline exceeded")
            cursor.execute(
                "UPDATE factory.reconciliation_runs SET status='completed',repaired=%s,finished_at=clock_timestamp(),cursor_task_id=%s WHERE reconciliation_id=%s",
                (repaired, last, reconciliation_id),
            )
            result = ReconcileResult(len(rows), repaired, last)
            self._record_command(cursor, idempotency_key, actor, "reconcile", request_digest, correlation_id, {"candidates": result.candidates, "repaired": result.repaired, "cursor": result.cursor})
        return result

    def cancel(
        self,
        task_id: str,
        reason: str,
        key: str,
        actor: Actor,
        now: datetime,
        *,
        correlation_id: str | None = None,
        authorize_repository: Callable[[str], None] | None = None,
    ) -> TaskProjection:
        with self._transaction() as cursor:
            task = self._get_task(cursor, task_id)
            if authorize_repository is not None:
                authorize_repository(task.repository_id)
            command = {"task_id": task_id, "reason": reason}
            replay, _prior, request_digest = self._command_replay(cursor, key, actor, "cancel", command)
            if replay:
                return self._get_task(cursor, task_id)
            terminalization = self._terminalize_task(cursor, task_id, TaskStatus.CANCELLED)
            if terminalization.changed:
                cursor.execute("SET LOCAL lock_timeout='500ms'")
                cursor.execute("SET LOCAL transaction_timeout='3s'")
                cursor.execute(
                    "SELECT factory.execution_recovery_cancel_task(%s)", (task_id,)
                )
                execution_projection = cursor.fetchone()[0]
                if execution_projection not in {
                    "cancelled",
                    "no_execution",
                    "already_terminal",
                }:
                    raise StoreError("execution cancellation projection failed")
                metadata = {
                    "reason": reason,
                    "accounting_quarantined": terminalization.accounting_quarantined,
                    "from_state": terminalization.from_state.value,
                    "target": TaskStatus.CANCELLED.value,
                    "operation": terminalization.operation.value,
                }
                self._event(
                    cursor, task_id, actor, "cancelled", key, metadata, mandatory_cleanup=True
                )
                self._audit(
                    cursor,
                    task_id,
                    actor,
                    "cancel",
                    f"task:{task_id}",
                    reason,
                    correlation_id or key,
                    metadata,
                )
            self._record_command(cursor, key, actor, "cancel", request_digest, correlation_id, {"task_id": task_id})
            return self._get_task(cursor, task_id)


class PostgresResultDispatcherStore(PostgresFactoryStore):
    """Database interface whose login can assume only the dispatcher capability."""

    _CAPABILITY_ROLE = "factory_result_dispatcher"
    _CAPABILITY_LABEL = "result dispatcher"

    def claim_model_requests(
        self, dispatcher_id: str, *, limit: int, lease_seconds: int
    ) -> tuple[DispatchClaim, ...]:
        with self._transaction() as cursor:
            cursor.execute(
                "SELECT factory.claim_model_requests_v1(%s,%s,%s)",
                (dispatcher_id, limit, lease_seconds),
            )
            rows = cursor.fetchone()[0]
        if not isinstance(rows, list):
            raise StoreError("stored dispatch claims are invalid")
        try:
            return tuple(DispatchClaim(**row) for row in rows)
        except (TypeError, ValueError) as exc:
            raise StoreError("stored dispatch claim is invalid") from exc

    def start_model_request_dispatch(self, claim: DispatchClaim) -> None:
        try:
            with self._transaction() as cursor:
                cursor.execute(
                    "SELECT factory.start_model_request_dispatch_v1(%s,%s,%s)",
                    (claim.request_digest, self._dispatch_owner(claim), claim.claim_token),
                )
        except Exception as exc:
            import psycopg
            if isinstance(exc, psycopg.errors.RaiseException):
                raise StoreError("stale dispatch claim") from exc
            raise

    @staticmethod
    def _dispatch_owner(claim: DispatchClaim) -> str:
        owner = getattr(claim, "dispatcher_id", None)
        if not isinstance(owner, str):
            raise StoreError("dispatch claim owner is missing")
        return owner

    def record_model_request_dispatch(
        self, claim: DispatchClaim, outcome: DispatchOutcome
    ) -> None:
        try:
            with self._transaction() as cursor:
                cursor.execute(
                    "SELECT factory.record_model_request_dispatch_v1(%s,%s,%s,%s,%s,%s)",
                    (
                        claim.request_digest, self._dispatch_owner(claim), claim.claim_token,
                        outcome.state, outcome.reason_code, outcome.observation_digest,
                    ),
                )
        except Exception as exc:
            import psycopg
            if isinstance(exc, psycopg.errors.RaiseException):
                raise StoreError("stale or invalid dispatch observation") from exc
            raise

    def reconcile_model_requests(self, dispatcher_id: str, *, limit: int) -> int:
        with self._transaction() as cursor:
            cursor.execute(
                "SELECT factory.reconcile_model_requests_v1(%s,%s)",
                (dispatcher_id, limit),
            )
            count = cursor.fetchone()[0]
        if type(count) is not int or not 0 <= count <= limit:
            raise StoreError("stored dispatch reconciliation is invalid")
        return count
