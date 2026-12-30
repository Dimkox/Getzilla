"""Bounded runtime-role read-only model-effect inventory; not an idle gate."""
from __future__ import annotations

from dataclasses import dataclass

from .contracts import canonical_digest
from .migrations import discover_migrations

_MAX_COUNT=1_000_000
_RECOVERY_RELATIONS=("execution_recovery_jobs","execution_recovery_claims","execution_recovery_outcomes")


@dataclass(frozen=True)
class RuntimeEffectInventory:
    snapshot_digest: str
    schema_digest: str
    outbox_counts: tuple[tuple[str,int],...]
    recovery_relations_readable: bool

    def get(self,name):
        """Independent diagnostic axes overlap; missing is never a zero."""
        return dict(self.outbox_counts).get(name)

    @property
    def recovery_count(self):
        # A due page or cumulative metric is not a full recovery census.
        return None

    @property
    def complete(self):
        return False

    @property
    def idle(self):
        return False


def _readable(cursor,table):
    cursor.execute("""SELECT has_table_privilege(current_user,c.oid,'SELECT'),row_security_active(c.oid),
        c.relrowsecurity,c.relforcerowsecurity,c.relkind IN ('r','p')
        FROM pg_catalog.pg_class c WHERE c.oid=to_regclass(%s)""",(f"factory.{table}",))
    return cursor.fetchone()==(True,False,False,False,True)


def read_runtime_effect_inventory(cursor) -> RuntimeEffectInventory | None:
    """Exact all-row snapshot of only the already-readable model/source tables.

    Runtime capability, bounds, schema and visibility must all be observed,
    not caller-asserted. None means unavailable; database failures propagate
    so the caller abandons the transaction. No recovery rows, raw payloads,
    claim tokens or destination identities are returned. This read does not
    establish process exclusion, actual external effects or deploy readiness.
    """
    cursor.execute("""SELECT current_user,current_setting('role'),current_setting('transaction_read_only'),
        current_setting('transaction_isolation'),
        current_setting('statement_timeout')::interval BETWEEN interval '1 millisecond' AND interval '5 seconds',
        current_setting('lock_timeout')::interval BETWEEN interval '1 millisecond' AND interval '500 milliseconds',
        current_setting('transaction_timeout')::interval BETWEEN interval '1 millisecond' AND interval '3 seconds'""")
    user,role,readonly,isolation,statement,lock,transaction=cursor.fetchone()
    if (user!=role or role!="factory_runtime" or readonly!="on" or isolation not in {"repeatable read","serializable"}
            or not all((statement,lock,transaction))):
        return None
    if not all(_readable(cursor,name) for name in ("schema_migrations","next_model_request_outbox_v1","result_sources_v1")):
        return None
    migrations=tuple((item.version,item.name,item.sha256) for item in discover_migrations())
    cursor.execute("SELECT count(*) FROM factory.schema_migrations")
    if cursor.fetchone()!=(len(migrations),):
        return None
    cursor.execute("SELECT version,name,trim(sha256) FROM factory.schema_migrations ORDER BY version")
    if tuple(cursor.fetchall())!=migrations:
        return None
    schema_digest=canonical_digest(migrations)
    cursor.execute("SELECT oid::text,pg_current_snapshot()::text FROM pg_database WHERE datname=current_database()")
    snapshot_digest=canonical_digest({"database":cursor.fetchone(),"schema":schema_digest})
    recovery_readable=all(_readable(cursor,name) for name in _RECOVERY_RELATIONS)
    # Visibility of any recovery table (even all) is not authorization to
    # infer its complete meaning. Deliberately never read recovery rows here.
    cursor.execute("""
        SELECT count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase IN ('pending','claimed','sending','unknown','blocked')) AS ordinary_outstanding,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase='pending') AS ordinary_pending,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase IN ('pending','unknown') AND available_at>transaction_timestamp()) AS ordinary_future,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase='claimed') AS ordinary_claimed,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase='sending') AS ordinary_sending,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase='unknown') AS ordinary_unknown,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase='blocked') AS ordinary_blocked,
          count(*) FILTER(WHERE source_grade='ordinary' AND claim_expires_at<=transaction_timestamp()) AS ordinary_expired_claims,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase IN ('delivered','failed')) AS ordinary_recorded_terminal,
          count(*) FILTER(WHERE source_grade='ordinary' AND dispatch_phase IN ('delivered','failed') AND
            (observed_at IS NULL OR reason_code IS NULL OR claim_token IS NOT NULL OR state<>dispatch_phase
              OR (dispatch_phase='delivered' AND observation_digest IS NULL))) AS ordinary_unproven_terminal,
          count(*) FILTER(WHERE source_grade='protected' AND access_phase IS NULL) AS protected_unbound,
          count(*) FILTER(WHERE source_grade='protected' AND access_phase='prepared') AS protected_prepared,
          count(*) FILTER(WHERE source_grade='protected' AND access_phase='sending') AS protected_sending,
          count(*) FILTER(WHERE source_grade='protected' AND access_phase='unknown') AS protected_unknown,
          count(*) FILTER(WHERE source_grade='protected' AND access_phase IN ('delivered','failed')) AS protected_recorded_terminal,
          count(*) FILTER(WHERE source_grade='protected' AND access_phase IN ('delivered','failed') AND
            (observed_at IS NULL OR (access_phase='delivered' AND observation_digest IS NULL))) AS protected_unproven_terminal,
          count(*) FILTER(WHERE source_grade='protected' AND native_forward_claimed AND
            (access_phase IS NULL OR access_phase NOT IN ('delivered','failed') OR observed_at IS NULL)) AS native_forward_unresolved,
          count(*) FILTER(WHERE retirement_state='sending') AS retirement_sending,
          count(*) FILTER(WHERE retirement_state='unknown') AS retirement_unknown,
          count(*) FILTER(WHERE retrieval_retire_after<=transaction_timestamp() AND retirement_state IS DISTINCT FROM 'confirmed') AS retention_due_unconfirmed,
          count(*) FILTER(WHERE retirement_state='confirmed' AND (retirement_observation_digest IS NULL OR retirement_last_observed_at IS NULL)) AS retirement_unproven,
          (SELECT count(*) FROM factory.result_sources_v1 s WHERE NOT EXISTS(
            SELECT 1 FROM factory.next_model_request_outbox_v1 o WHERE o.envelope_digest=s.envelope_digest)) AS source_without_outbox,
          (SELECT count(*) FROM factory.result_sources_v1 s WHERE s.payload_retired_at IS NOT NULL AND NOT EXISTS(
            SELECT 1 FROM factory.next_model_request_outbox_v1 o WHERE o.envelope_digest=s.envelope_digest AND o.retirement_state='confirmed')) AS retired_source_unconfirmed
        FROM factory.next_model_request_outbox_v1""")
    row=cursor.fetchone()
    if not row or any(type(value) is not int or not 0<=value<=_MAX_COUNT for value in row):
        return None  # never silently cap/truncate an all-row observation
    return RuntimeEffectInventory(snapshot_digest,schema_digest,
        tuple((column.name,value) for column,value in zip(cursor.description,row,strict=True)),recovery_readable)
