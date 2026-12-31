from dataclasses import asdict, replace
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import os
import threading
import time
import unittest
from unittest import mock
import uuid

from fastapi.testclient import TestClient

from getzilla_factory.api import Authenticator, create_app
from getzilla_factory.contracts import canonical_digest, canonical_json
from getzilla_factory.execution_contracts import WorkspaceResultV1, workspace_evidence_digest
from getzilla_factory.brokers import BrokerError, ProposalBroker, proposal_idempotency_key
from getzilla_factory.migrations import (
    ADVISORY_LOCK_KEY,
    MigrationError,
    PostgresMigrator,
    RoleSafetyError,
    discover_migrations,
)
from getzilla_factory.models import Actor, ExecutionStage, FailureClass, RunRole
from getzilla_factory.service import (
    AuthorizationError,
    ClaimRequest,
    FactoryService,
    SnapshotBrokerUnavailable,
)
from getzilla_factory.store import (
    FenceError,
    IntegrityError,
    PostgresArtifactAttestationStore,
    PostgresFactoryStore,
    PostgresSemanticCoordinatorStore,
    StoreError,
    StoreUnavailable,
)
from getzilla_factory.protocol import CanonicalEvent, PROTOCOL_VERSION_V2
from getzilla_factory.pricing import (
    PriceTableV1,
    PricingContractError,
    UsageTokens,
    calculate_cost_usd_micros,
    price_table_digest,
)
from getzilla_factory.protocol import EventStreamParser, ProtocolError, validate_event_payload
from getzilla_factory.recovery import (
    ExecutionRecovery,
    ExecutionRecoveryCandidate,
    ExecutionRecoveryClaim,
    ExecutionRecoveryNotDue,
)
from getzilla_factory.workspace import (
    ArtifactAttestationV1,
    FakeWorkspaceBroker,
    WorkspaceHandle,
    WorkspacePolicy,
    WorkspaceReleaseOutcome,
    WorkspaceSnapshotUnavailable,
    WorkspaceSnapshotV1,
)
from factory.tests.test_contracts import valid_intake
from factory.tests.test_api import FakeService
from factory.tests.test_brokers import PACKET, RUN, TASK, context
from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_execution_service import (
    FakeExecutionStore,
    GRANT,
    WORKER as EXECUTION_WORKER,
    trusted_registry,
)
from factory.tests.test_postgres_integration import DATABASE_URL, NOW, OPERATOR, WORKER
from factory.tests.postgres_fixture_reset import reset_fixture_tables
from factory.tests.recovery_fixtures import recovery_candidate_for_run
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseDispatchJournal
from factory.tests.test_release_dispatch import (
    ACTOR as RELEASE_DISPATCH_ACTOR, intent as release_dispatch_intent, tag as release_dispatch_tag,
)


def _pre_revision_is_killed(cursor, repositories):
    """Historical claim consumer, only for constructing pre-026 fixture rows."""
    scopes = ['global', *(f'repository:{item}' for item in repositories)]
    cursor.execute(
        'SELECT bool_or(enabled) FROM (SELECT DISTINCT ON (scope_key) scope_key,enabled '
        'FROM factory.kill_switches WHERE scope_key=ANY(%s) '
        'ORDER BY scope_key,created_at DESC,switch_id DESC) current', (scopes,))
    return bool(cursor.fetchone()[0])


class TrustedArtifactBroker:
    def attest_artifact(self, request):
        return ArtifactAttestationV1.from_facts(
            {
                "contract_version": 1,
                **request.to_dict(),
                "source": "trusted_workspace_broker",
            }
        )


class TrustedSnapshotBroker:
    def snapshot(self, request, *, timeout_seconds=5.0):
        if timeout_seconds != 5.0:
            raise AssertionError("snapshot timeout must stay bounded")
        return WorkspaceSnapshotV1.from_facts(
            {
                "contract_version": 1,
                "repository_id": request.repository_id,
                "workspace_handle": request.workspace_handle,
                "input_head_sha": request.input_head_sha,
                "result_head_sha": "f" * 40,
                "diff_digest": "e" * 64,
                "diff_lines": 1,
                "source": "trusted_git_broker",
            }
        )


class RecordingSnapshotBroker:
    def __init__(self, *, unavailable_once=False, rendezvous=1):
        self.calls = 0
        self.unavailable_once = unavailable_once
        self._lock = threading.Lock()
        self._rendezvous = (
            threading.Barrier(rendezvous) if rendezvous > 1 else None
        )

    def snapshot(self, request, *, timeout_seconds):
        if timeout_seconds != 5.0:
            raise AssertionError("snapshot timeout must stay bounded")
        with self._lock:
            self.calls += 1
            call = self.calls
        if self._rendezvous is not None:
            self._rendezvous.wait(timeout=5)
        if self.unavailable_once and call == 1:
            return WorkspaceSnapshotUnavailable()
        return WorkspaceSnapshotV1.from_facts(
            {
                "contract_version": 1,
                "repository_id": request.repository_id,
                "workspace_handle": request.workspace_handle,
                "input_head_sha": request.input_head_sha,
                "result_head_sha": "f" * 40,
                "diff_digest": "e" * 64,
                "diff_lines": 1,
                "source": "trusted_git_broker",
            }
        )


class UsageTokenComponentMigrationTests(unittest.TestCase):
    def test_forward_migration_adds_defaulted_nonnegative_usage_components(self):
        """A missing component column would make V2 pricing unrecoverable."""
        migration = next(item for item in discover_migrations() if item.version == 19)

        self.assertEqual(migration.version, 19)
        for column in (
            "input_tokens", "output_tokens", "reasoning_tokens",
            "cached_input_tokens", "cache_write_tokens",
        ):
            self.assertIn(f"ADD COLUMN {column} bigint NOT NULL DEFAULT 0", migration.sql)
            self.assertIn(f"{column} >= 0", migration.sql)
        v2_overlay = next(item for item in discover_migrations() if item.version == 20)
        self.assertIn("execution_propose_v2", v2_overlay.sql)
        self.assertIn("execution_propose_v1", v2_overlay.sql)
        self.assertIn("a.repository_id=t.repository_id AND a.role=r.role", v2_overlay.sql)
        self.assertIn("t.packet_digest=p_legacy_packet_digest", v2_overlay.sql)
        self.assertIn("r.packet_digest=p_legacy_packet_digest", v2_overlay.sql)
        self.assertIn("v_max_events IS DISTINCT FROM v_authoritative_max_events", v2_overlay.sql)
        self.assertIn("9223372036854775807/GREATEST", v2_overlay.sql)
        self.assertIn("(x.value#>>'{}')::numeric>9223372036854775807", v2_overlay.sql)


class PricedUsageService(FakeService):
    @staticmethod
    def _proposal(grant, **kwargs):
        proposal = FakeService._proposal(grant, **kwargs)
        payload = kwargs["payload"]
        if kwargs["event_type"] == "usage.reported" and "price_table" in payload:
            proposal["cost_usd_micros"] = calculate_cost_usd_micros(
                UsageTokens(*(payload[name] for name in (
                    "input_tokens", "output_tokens", "reasoning_tokens",
                    "cached_input_tokens", "cache_write_tokens",
                ))), PriceTableV1.from_dict(payload["price_table"]),
                payload["price_table_digest"],
            )
        return proposal


class PricedUsageContractTests(unittest.TestCase):
    def setUp(self):
        self.table = PriceTableV1(1, 1_000_000, 2_000_000, 3_000_000, 250_000, 500_000)

    def test_pricing_contract_rejects_unbound_or_invalid_facts(self):
        usage = UsageTokens(2_000_000, 3_000_000, 4_000_000, 5_000_000, 6_000_000)
        self.assertEqual(calculate_cost_usd_micros(usage, self.table, price_table_digest(self.table)), 24_250_000)
        self.assertEqual(price_table_digest(self.table), "4d554ab3d98a6a993d6801c3033a8102e2fe6e84bd5e582e377096cac0a8e12b")
        self.assertEqual(calculate_cost_usd_micros(UsageTokens(1_000_000, 1_000_000, 0, 0, 0), self.table, price_table_digest(self.table)), 3_000_000)
        with self.assertRaisesRegex(PricingContractError, "price_table_digest_mismatch"):
            calculate_cost_usd_micros(UsageTokens(1, 1, 1, 1, 1), self.table, "0" * 64)
        with self.assertRaisesRegex(PricingContractError, "invalid_nonnegative_integer"):
            UsageTokens(-1, 0, 0, 0, 0)
        with self.assertRaisesRegex(PricingContractError, "invalid_nonnegative_integer"):
            PriceTableV1(1, True, 0, 0, 0, 0)
        fractional = PriceTableV1(1, 500_000, 500_000, 500_000, 500_000, 500_000)
        self.assertEqual(calculate_cost_usd_micros(UsageTokens(1, 1, 1, 1, 1), fractional, price_table_digest(fractional)), 0)

    def test_v2_protocol_broker_and_service_replay_bind_all_cost_facts(self):
        payload = {"provider_call_id": "call-v2-1", "price_table": self.table.to_dict(),
                   "price_table_digest": price_table_digest(self.table), "input_tokens": 10,
                   "output_tokens": 4, "reasoning_tokens": 2, "cached_input_tokens": 3,
                   "cache_write_tokens": 5, "output_bytes": 20}
        encoded = json.dumps({"protocol_version": PROTOCOL_VERSION_V2, "task_id": TASK,
            "run_id": RUN, "packet_digest": PACKET, "sequence": 1, "event_type": "usage.reported",
            "payload": payload}, separators=(",", ":")).encode() + b"\n"
        parsed = EventStreamParser(TASK, RUN, PACKET, ("usage",)).feed(encoded)
        self.assertEqual((len(parsed), parsed[0].payload["cached_input_tokens"]), (1, 3))
        with self.assertRaisesRegex(ProtocolError, "payload_fields"):
            validate_event_payload("usage.reported", {**payload, "price_table": None}, protocol_version=PROTOCOL_VERSION_V2)
        with self.assertRaisesRegex(ProtocolError, "payload_fields"):
            validate_event_payload("usage.reported", {**payload, "cost_usd_micros": 999}, protocol_version=PROTOCOL_VERSION_V2)
        event = CanonicalEvent(PROTOCOL_VERSION_V2, TASK, RUN, PACKET, 1, "usage.reported", payload)
        usage = ProposalBroker().accept(event, context(), owner="writer-01", fence=7)
        self.assertEqual((usage.total_tokens, usage.cost_usd_micros, usage.cached_input_tokens,
                          usage.cache_write_tokens), (24, 26, 3, 5))
        with self.assertRaisesRegex(BrokerError, "missing_usage"):
            ProposalBroker().accept(CanonicalEvent(PROTOCOL_VERSION_V2, TASK, RUN, PACKET, 1,
                                    "usage.reported", {**payload, "cost_usd_micros": 999}), context(),
                                    owner="writer-01", fence=7)
        store = FakeExecutionStore()
        service = FactoryService(store)
        first = service.commit_execution_proposal(
            GRANT, packet_digest="d" * 64, sequence=1, event_type="usage.reported", payload=payload,
            actor=EXECUTION_WORKER, idempotency_key="c" * 64, protocol_version=PROTOCOL_VERSION_V2)
        self.assertEqual(service.commit_execution_proposal(
            GRANT, packet_digest="d" * 64, sequence=1, event_type="usage.reported", payload=dict(payload),
            actor=EXECUTION_WORKER, idempotency_key="c" * 64, protocol_version=PROTOCOL_VERSION_V2), first)
        self.assertEqual(tuple(item[0] for item in store.calls),
                         ("proposal_replay", "proposal_context", "proposal", "proposal_replay"))

    def test_priced_v3_endpoint_and_v2_terminal_are_closed_additions(self):
        credential = "fixture"
        actor = Actor("worker-01", "worker", frozenset({"task:execute"}), frozenset({"owner/repository"}))
        service = PricedUsageService()
        client = TestClient(create_app(service, Authenticator({credential: actor})))
        headers = {"Authorization": f"Bearer {credential}", "Idempotency-Key": "priced-usage-001", "X-Correlation-ID": "priced-usage"}
        grant = {"task_id": "00000000-0000-0000-0000-000000000001", "run_id": "00000000-0000-0000-0000-000000000002", "owner": "worker-01", "role": "writer", "fence": 7, "expires_at": "2026-09-02T01:00:00Z", "packet_digest": "0" * 64}
        common = {"grant": grant, "packet_digest": "d" * 64, "sequence": 3}
        response = client.post("/v3/execution/usage", headers=headers, json={**common,
            "provider_call_id": "priced-call", "price_table": self.table.to_dict(),
            "price_table_digest": price_table_digest(self.table), "input_tokens": 1,
            "output_tokens": 2, "reasoning_tokens": 0, "cached_input_tokens": 0,
            "cache_write_tokens": 0, "output_bytes": 4})
        self.assertEqual((response.status_code, response.json()["proposal"]["cost_usd_micros"]), (200, 5))
        self.assertEqual(service.calls[-1][2]["protocol_version"], PROTOCOL_VERSION_V2)
        terminal = client.post("/v2/execution/terminal", headers={**headers, "Idempotency-Key": "v2-terminal-001"}, json={**common, "terminal_type": "run.completed", "summary": "complete"})
        self.assertEqual((terminal.status_code, service.calls[-1][2]["protocol_version"]), (200, PROTOCOL_VERSION_V2))


def _claim_recovery_or_lock_refusal(store, candidate):
    from psycopg.errors import LockNotAvailable

    try:
        return store.claim_execution_recovery(candidate, OPERATOR)
    except StoreUnavailable as error:
        if not isinstance(error.__cause__, LockNotAvailable):
            raise
        return error


class RecoveryContentionAcceptanceTests(unittest.TestCase):
    def test_typed_lock_refusal_is_explicit_and_both_futures_finish(self):
        from psycopg.errors import LockNotAvailable

        refused = StoreUnavailable("bounded contention")
        refused.__cause__ = LockNotAvailable("lock bound")
        candidate, claimed = object(), object()
        stores = (
            mock.Mock(claim_execution_recovery=mock.Mock(side_effect=refused)),
            mock.Mock(claim_execution_recovery=mock.Mock(return_value=claimed)),
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = tuple(
                executor.submit(_claim_recovery_or_lock_refusal, store, candidate)
                for store in stores
            )
            try:
                results = tuple(future.result(timeout=3) for future in futures)
            except StoreUnavailable:
                self.fail("typed lock refusal aborted concurrent acceptance")
        self.assertEqual(results, (refused, claimed))
        self.assertTrue(all(future.done() for future in futures))

    def test_unrelated_availability_timeout_integrity_and_sql_errors_propagate(self):
        import psycopg

        wrapped = []
        for cause in (
            None, psycopg.errors.QueryCanceled("statement bound"),
            psycopg.errors.UniqueViolation("integrity"),
            psycopg.OperationalError("connection"),
        ):
            error = StoreUnavailable("unexpected unavailable")
            error.__cause__ = cause
            wrapped.append(error)
        for error in (*wrapped, IntegrityError("invalid authority"),
                      psycopg.errors.QueryCanceled("unwrapped timeout"),
                      psycopg.errors.UniqueViolation("unwrapped integrity"),
                      psycopg.errors.LockNotAvailable("unwrapped SQL failure")):
            with self.subTest(error=type(error).__name__, cause=type(error.__cause__).__name__):
                store = mock.Mock(claim_execution_recovery=mock.Mock(side_effect=error))
                with self.assertRaises(type(error)) as raised:
                    _claim_recovery_or_lock_refusal(store, object())
                self.assertIs(raised.exception, error)


@unittest.skipUnless(
    DATABASE_URL, "FACTORY_TEST_DATABASE_URL must name a disposable database"
)
class ExecutionPersistencePostgresTests(unittest.TestCase):
    def release_dispatch_journal(self, **options):
        return ReleaseDispatchJournal(self.runtime_store(), RELEASE_DISPATCH_ACTOR,
                                      authority=options.pop("authority", mock.Mock(return_value=True)), **options)

    def test_release_dispatch_concurrent_tag_reservation_once_and_reconnect_unknown(self):
        value = release_dispatch_intent("9.0.101")
        with ThreadPoolExecutor(max_workers=8) as pool:
            states = list(pool.map(lambda _: self.release_dispatch_journal().reserve(value, "tag"), range(8)))
        self.assertEqual(states.count("reserved"), 1)
        self.assertEqual(states.count("unknown"), 7)
        self.assertEqual(self.release_dispatch_journal().reserve(value, "tag"), "unknown")
        with self.assertRaises(StoreError):
            self.release_dispatch_journal().reserve(replace(value, artifact_sha256="e" * 64), "tag")
        with self.assertRaises(StoreError):
            ReleaseDispatchJournal(
                self.runtime_store(), replace(RELEASE_DISPATCH_ACTOR, actor_id="other-host"),
                authority=mock.Mock(return_value=True)).reserve(value, "tag")
        with self.runtime_store()._transaction() as cursor:
            cursor.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                           (value.key("tag"),))
            self.assertEqual(cursor.fetchone()[0], 1)

    def test_release_dispatch_reservation_state_never_records_or_authorizes_write(self):
        value=release_dispatch_intent('9.0.106')
        authority=mock.Mock(return_value=True)
        journal=self.release_dispatch_journal(authority=authority)
        self.assertEqual(journal.reservation_state(value,'tag'),'absent')
        self.assertEqual(journal.reservation_state(value,'release'),'absent')
        authority.assert_not_called()
        with self.runtime_store()._transaction() as cursor:
            cursor.execute('SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s',(value.key('tag'),))
            self.assertEqual(cursor.fetchone()[0],0)
        self.assertEqual(journal.reserve(value,'tag'),'reserved')
        authority.reset_mock()
        self.assertEqual(journal.reservation_state(value,'tag'),'unknown')
        authority.assert_not_called()
        with self.assertRaises(StoreError):
            journal.reservation_state(replace(value,artifact_sha256='e'*64),'tag')

    def test_release_dispatch_authority_rechecked_inside_lock_and_does_not_reserve_on_refusal(self):
        value = release_dispatch_intent("9.0.102")
        authority = mock.Mock(side_effect=[True, False])
        with self.assertRaisesRegex(ReleaseDispatchError, "authority_refused"):
            self.release_dispatch_journal(authority=authority).reserve(value, "tag")
        self.assertEqual(authority.call_args_list, [mock.call(value, "tag")] * 2)
        self.assertEqual(self.release_dispatch_journal().reserve(value, "tag"), "reserved")

    def test_release_dispatch_release_requires_matching_tag_reservation_and_independent_readback(self):
        value = release_dispatch_intent("9.0.103")
        observer = mock.Mock(return_value=release_dispatch_tag(value))
        with self.assertRaisesRegex(ReleaseDispatchError, "tag_reservation_missing"):
            self.release_dispatch_journal(observe_tag=observer).reserve(value, "release")
        observer.assert_not_called()
        self.assertEqual(self.release_dispatch_journal().reserve(value, "tag"), "reserved")
        for bad in (None, True, replace(release_dispatch_tag(value), source_tree="f" * 40)):
            with self.subTest(bad=bad), self.assertRaisesRegex(ReleaseDispatchError, "tag_readback"):
                self.release_dispatch_journal(observe_tag=mock.Mock(return_value=bad)).reserve(value, "release")
        with self.assertRaises(StoreError):
            self.release_dispatch_journal(observe_tag=observer).reserve(replace(value, artifact_sha256="e" * 64), "release")
        with self.assertRaisesRegex(ReleaseDispatchError, "authority_refused"):
            self.release_dispatch_journal(observe_tag=observer, authority=mock.Mock(side_effect=[True, True, False])).reserve(
                value, "release")
        self.assertEqual(self.release_dispatch_journal(observe_tag=observer).reserve(value, "release"), "reserved")
        self.assertEqual(self.release_dispatch_journal().reserve(value, "release"), "unknown")
        self.assertEqual(observer.call_count, 2)

    def test_release_dispatch_completion_checks_exact_independent_release_readback(self):
        value = release_dispatch_intent("9.0.104")
        exact = dict(repository="Dimkox/Getzilla", tag="v" + value.version,
                     tag_object="d" * 40, source_commit=value.source_commit, source_tree=value.source_tree,
                     release_id=11, asset_id=12, artifact_name=value.artifact_name,
                     artifact_sha256=value.artifact_sha256, artifact_size=value.artifact_size,
                     url=f"https://github.com/Dimkox/Getzilla/releases/tag/v{value.version}")
        with self.assertRaisesRegex(ReleaseDispatchError, "release_reservation_missing"):
            self.release_dispatch_journal(observe_release=mock.Mock(return_value=exact)).complete(value)
        self.release_dispatch_journal().reserve(value, "tag")
        self.release_dispatch_journal(observe_tag=mock.Mock(return_value=release_dispatch_tag(value))).reserve(value, "release")
        self.assertEqual(self.release_dispatch_journal().complete(value), "unknown")
        for bad in (True, {**exact, "artifact_sha256": "e" * 64}, {**exact, "tag_object": "f" * 40}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ReleaseDispatchError, "release_readback"):
                self.release_dispatch_journal(observe_release=mock.Mock(return_value=bad)).complete(value)
        observer = mock.Mock(return_value=exact)
        self.assertEqual(self.release_dispatch_journal(observe_release=observer).complete(value), "observed")
        self.assertEqual(self.release_dispatch_journal(observe_release=observer).complete(value), "observed")
        with self.assertRaises(StoreError):
            self.release_dispatch_journal(observe_release=mock.Mock(return_value={**exact, "release_id": 13})).complete(value)
        self.assertEqual(self.release_dispatch_journal().complete(value), "unknown")
        self.assertEqual(self.release_dispatch_journal().reserve(value, "release"), "unknown")
        with self.runtime_store()._transaction() as cursor:
            cursor.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                           (value.key("observed"),))
            self.assertEqual(cursor.fetchone()[0], 1)

    def test_release_asset_bytes_and_identity_share_one_durable_receipt(self):
        from hashlib import sha256
        raw=b'exact release asset'
        value=replace(release_dispatch_intent('9.0.105'),artifact_sha256=sha256(raw).hexdigest(),artifact_size=len(raw))
        exact=dict(repository='Dimkox/Getzilla',tag=value.tag,tag_object='d'*40,
            source_commit=value.source_commit,source_tree=value.source_tree,release_id=11,asset_id=12,
            artifact_name=value.artifact_name,artifact_sha256=value.artifact_sha256,artifact_size=value.artifact_size,
            url=f'https://github.com/Dimkox/Getzilla/releases/tag/{value.tag}')
        self.release_dispatch_journal().reserve(value,'tag')
        self.release_dispatch_journal(observe_tag=mock.Mock(return_value=release_dispatch_tag(value))).reserve(value,'release')
        changed={**exact,'asset_id':13}
        with self.assertRaisesRegex(ReleaseDispatchError,'release_asset_observation_changed'):
            self.release_dispatch_journal(observe_release=mock.Mock(side_effect=[exact,changed])).complete_bytes(value,lambda *_:raw)
        with self.assertRaisesRegex(ReleaseDispatchError,'release_asset_bytes_mismatch'):
            self.release_dispatch_journal(observe_release=mock.Mock(return_value=exact)).complete_bytes(value,lambda *_:b'wrong')
        with self.runtime_store()._transaction() as cursor:
            cursor.execute('SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s',(value.key('observed'),))
            self.assertEqual(cursor.fetchone()[0],0)
        observer=mock.Mock(return_value=exact)
        reader=mock.Mock(return_value=raw)
        journal=self.release_dispatch_journal(observe_release=observer)
        self.assertEqual(journal.complete_bytes(value,reader),('observed',raw))
        reader.assert_called_once_with(value,exact)
        self.assertEqual(journal.verified_observation(value),exact)
        with self.assertRaises((ReleaseDispatchError,StoreError)):
            self.release_dispatch_journal(observe_release=mock.Mock(return_value=changed)).verified_observation(value)
        self.assertEqual(journal.complete_bytes(value,reader),('observed',raw))
        with self.runtime_store()._transaction() as cursor:
            cursor.execute('SELECT result FROM factory.command_results WHERE idempotency_key=%s',(value.key('asset_verified'),))
            self.assertEqual(cursor.fetchone()[0]['observation'],exact)

    @classmethod
    def setUpClass(cls):
        PostgresMigrator(DATABASE_URL).apply()
        from getzilla_factory.admin import (
            provision_artifact_attestor_login,
            provision_runtime_login,
        )
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        cls.runtime_login = f"factory_exec_runtime_{os.getpid()}"
        cls.attestor_login = f"factory_exec_attestor_{os.getpid()}"
        cls.runtime_password = "local-" + "execution-runtime-password"
        cls.attestor_password = "local-" + "execution-attestor-password"
        provision_runtime_login(DATABASE_URL, cls.runtime_login, cls.runtime_password)
        provision_artifact_attestor_login(
            DATABASE_URL,
            cls.attestor_login,
            cls.attestor_password,
            runtime_login=cls.runtime_login,
        )
        values = conninfo_to_dict(DATABASE_URL)
        cls.runtime_url = make_conninfo(
            **{**values, "user": cls.runtime_login, "password": cls.runtime_password}
        )
        cls.attestor_url = make_conninfo(
            **{
                **values,
                "user": cls.attestor_login,
                "password": cls.attestor_password,
            }
        )

    @classmethod
    def tearDownClass(cls):
        import psycopg
        from psycopg import sql

        with psycopg.connect(DATABASE_URL) as connection:
            for login in (cls.attestor_login, cls.runtime_login):
                connection.execute(
                    sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(login))
                )

    def test_cycle_continuation_takes_the_runtime_role_and_the_database_refuses(self):
        """The continuation contract (migration 037) against the real database with the logins of this
        class. The runtime login is NOINHERIT: the contract module must take factory_runtime itself.
        The in-memory store of the coordinator tests (factory/tests/cycle_memory.py) answers the
        protocol only, so the refusals of the record function and the grants are proved here."""
        from types import SimpleNamespace

        import psycopg

        from getzilla_factory import continuation

        target, previous = "a" * 40, "b" * 40
        since = 1700000000
        record = "SELECT factory.cycle_record_v1(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        names = ("expected", "stage", "target", "previous", "previous_issue", "issue", "attempt", "since",
                 "reason", "status", "run_id", "evidence_ref", "ts", "task_id", "action", "duration",
                 "event_reason")

        def row(**changes):
            values = dict(expected=0, stage="qualify", target=target, previous=previous, previous_issue=1331,
                          issue=None, attempt=1, since=since, reason=None, status="PASS", run_id=4935,
                          evidence_ref=None, ts=since + 1, task_id="cycle-1700000000-aaaaaaaa", action=None,
                          duration=None, event_reason="base_moved")
            values.update(changes)
            return tuple(values[name] for name in names)

        def owner(statement):
            with psycopg.connect(DATABASE_URL) as connection:
                return connection.execute(statement).fetchall()

        def clean():
            # The shared reset of the fixture leaves the sequence of the events untouched: a second
            # run of this test on the same database would start above 1, so the cleanup rewinds it.
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute("DELETE FROM factory.cycle_events")
                connection.execute("DELETE FROM factory.cycle_state")
                connection.execute("SELECT setval('factory.cycle_events_seq', 1, false)")

        def refusal(values):
            # The raw login has no privilege of the role (NOINHERIT): the role is taken as the module does.
            with psycopg.connect(self.runtime_url) as connection:
                connection.execute("SET ROLE factory_runtime")
                with self.assertRaises(psycopg.Error) as raised:
                    connection.execute(record, values)
            return raised.exception.diag.message_primary

        document = dict(schema_version=1, stage="qualify", target=target, previous=previous,
                        previous_issue=1331, issue=None, attempt=1, since=since, reason=None)
        clean()
        try:
            with mock.patch.dict(os.environ, {"FACTORY_DATABASE_URL": self.runtime_url}):
                self.assertEqual(continuation.read(now=since + 10), (0, None))
                self.assertEqual(continuation.hold(now=since + 10), None)
                # An empty store expects 0. Every wrong shape is refused by the database itself, in the
                # order of the function, and writes nothing.
                self.assertEqual(refusal(row(expected=1)), "cycle_seq_mismatch")
                for changes, code in (({"stage": "done"}, "cycle_stage_invalid"),
                                      ({"status": "done"}, "cycle_status_invalid"),
                                      ({"target": "not-a-sha"}, "cycle_active_shape"),
                                      ({"attempt": 4}, "cycle_active_shape"),
                                      ({"stage": "blocked", "event_reason": "ci_failed"}, "cycle_blocked_reason"),
                                      ({"ts": since - 1}, "cycle_since_invalid"),
                                      ({"task_id": "Not A Task"}, "cycle_task_invalid"),
                                      ({"event_reason": "Not A Code"}, "cycle_reason_invalid")):
                    with self.subTest(code=code):
                        self.assertEqual(refusal(row(**changes)), code)
                self.assertEqual(owner("SELECT count(*) FROM factory.cycle_events"), [(0,)])
                self.assertEqual(owner("SELECT count(*) FROM factory.cycle_state"), [(0,)])
                # The module writes under the sequence it read; a stale writer is refused and writes nothing.
                step = SimpleNamespace(action=None, result="ok", reason="base_moved")
                self.assertEqual(continuation.write(document, step, expected_seq=0, now=since + 2, run_id=4935,
                                                    evidence_ref="run/1"), 1)
                seq, stored = continuation.read(now=since + 10)
                self.assertEqual((seq, stored["stage"]), (1, "qualify"))
                with self.assertRaises(continuation.StoreError) as raised:
                    continuation.write(document, step, expected_seq=0, now=since + 3)
                self.assertEqual(str(raised.exception), "cycle_seq_mismatch")
                self.assertEqual(continuation.read(now=since + 10)[0], 1)
                blocked = dict(document, stage="blocked", attempt=3, reason="ci_failed")
                self.assertEqual(continuation.write(blocked, SimpleNamespace(action=None, result="blocked",
                                                                            reason="ci_failed"),
                                                  expected_seq=seq, now=since + 4), 2)
                self.assertEqual(owner("SELECT stage||'|'||attempt||'|'||reason FROM factory.cycle_state WHERE id=1"),
                                 [("blocked|3|ci_failed",)])
                events = continuation.events(5)
                self.assertEqual([(event["stage"], event["status"], event["reason_code"], event["run_id"],
                                   event["evidence_ref"], event["exact_sha"]) for event in events],
                                 [("blocked", "FAIL", "ci_failed", None, None, target),
                                  ("qualify", "PASS", "base_moved", 4935, "run/1", target)])
                self.assertEqual(continuation.hold(now=since + 10), "continuation_blocked")
                self.assertEqual(continuation.hold(now=since + 10, kind="publication"), "continuation_blocked")
            # The runtime role writes nothing around the function.
            with psycopg.connect(self.runtime_url) as connection:
                connection.execute("SET ROLE factory_runtime")
                for statement in ("INSERT INTO factory.cycle_events (ts,task_id,stage,status,attempt,reason_code)"
                                  " VALUES (1,'cycle-x','idle','PASS',0,'idle')",
                                  "UPDATE factory.cycle_state SET stage='idle'"):
                    with self.subTest(statement=statement.split()[0]):
                        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                            with connection.transaction():
                                connection.execute(statement)
            # A login that cannot take the role holds everything.
            self.assertEqual(continuation.hold(now=since + 10, connect=lambda: psycopg.connect(self.attestor_url)),
                             "continuation_unreadable")
        finally:
            clean()

    @classmethod
    def runtime_store(cls, database_url: str | None = None):
        if database_url is None:
            return PostgresFactoryStore(cls.runtime_url)
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        return PostgresFactoryStore(
            make_conninfo(
                **{
                    **conninfo_to_dict(database_url),
                    "user": cls.runtime_login,
                    "password": cls.runtime_password,
                }
            )
        )

    def attestor_store(self):
        return PostgresArtifactAttestationStore(self.attestor_url)

    @classmethod
    def migrate(cls, database_url: str):
        return PostgresMigrator(database_url).apply(
            expected_runtime_login=cls.runtime_login,
            expected_artifact_attestor_login=cls.attestor_login,
        )

    def setUp(self):
        import psycopg

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            reset_fixture_tables(cursor)
            cursor.execute("SELECT to_regclass('factory.metric_counters_pre_012_untrusted')")
            if cursor.fetchone()[0] is not None:
                cursor.execute("TRUNCATE factory.kill_switch_heads")
                cursor.execute("INSERT INTO factory.metric_counters(singleton) VALUES (true)")
            cursor.execute("UPDATE factory.capacity_counters SET active_count=0")
            cursor.execute(
                "UPDATE factory.execution_metric_counters SET "
                "execution_claimed=0,stage_prepared=0,stage_running=0,stage_collecting=0,"
                "stage_completed=0,stage_failed=0,stage_needs_human=0,stage_cancelled=0,"
                "stage_orphaned=0,proposal_note=0,proposal_artifact=0,proposal_usage=0,"
                "proposal_terminal=0,recovery_claimed=0,recovery_orphaned=0,"
                "recovery_cancelled=0,cleanup_succeeded=0,cleanup_failed=0"
            )
            cursor.execute(
                """INSERT INTO factory.m0_authority_observations
                (observation_id,observed_at,check_name,exact_head_sha,issuer,
                 evidence_digest,repository_id,policy_digest)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    uuid.uuid4(),
                    NOW,
                    "adaptive-trust-ci/verified@06ecf1c875bc",
                    "3" * 40,
                    "external-trust-ci-api",
                    "7" * 64,
                    "owner/repository",
                    "06ecf1c875bc" + "9" * 52,
                ),
            )
        self.store = self.runtime_store()
        self.service = FactoryService(self.store)

    def create_schema14_database(
        self, suffix: str, *, register_cleanup: bool = False
    ) -> tuple[str, str]:
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        database = f"factory_slice03_{suffix}_{uuid.uuid4().hex[:8]}"
        connection_values = conninfo_to_dict(DATABASE_URL)
        admin_url = make_conninfo(**{**connection_values, "dbname": "postgres"})
        database_url = make_conninfo(**{**connection_values, "dbname": database})
        with psycopg.connect(admin_url, autocommit=True) as connection:
            connection.execute(
                sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database))
            )
        if register_cleanup:
            self.addCleanup(self.drop_disposable_database, database_url, admin_url)
        from getzilla_factory.migrations import discover_migrations

        migrations = tuple(PostgresMigrator(DATABASE_URL).status())
        self.assertEqual(len(migrations), len(discover_migrations()))
        packaged = discover_migrations()
        with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
            cursor.execute("CREATE SCHEMA factory")
            cursor.execute(
                """CREATE TABLE factory.schema_migrations (
                version integer PRIMARY KEY,name text UNIQUE NOT NULL,
                sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
                applied_at timestamptz NOT NULL DEFAULT now())"""
            )
            for migration in packaged[:14]:
                cursor.execute(migration.sql)
                cursor.execute(
                    "INSERT INTO factory.schema_migrations(version,name,sha256) "
                    "VALUES (%s,%s,%s)",
                    (migration.version, migration.name, migration.sha256),
                )
        return database_url, admin_url

    @staticmethod
    def drop_disposable_database(database_url: str, admin_url: str) -> None:
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict

        database = conninfo_to_dict(database_url)["dbname"]
        with psycopg.connect(admin_url, autocommit=True) as connection:
            connection.execute(
                sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                    sql.Identifier(database)
                )
            )

    def populate_schema14_execution(
        self,
        database_url: str,
        *,
        proposal_kind: str = "note",
    ):
        import psycopg

        with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
            # Current M6 store calls require the two intake columns and claim
            # predicate introduced by migration 018. Install a disposable
            # compatibility shim only while constructing the historical M5
            # row set, then remove it so the actual 015..018 upgrade remains
            # the subject under test.
            cursor.execute(
                "ALTER TABLE factory.tasks "
                "ADD COLUMN intake_actor_kind text, "
                "ADD COLUMN intake_actor_id text"
            )
            cursor.execute(
                """CREATE FUNCTION factory.semantic_task_claimable(
                uuid,uuid,text,text,text,text) RETURNS boolean
                LANGUAGE sql STABLE AS $$ SELECT true $$"""
            )
            cursor.execute(
                """INSERT INTO factory.m0_authority_observations
                (observation_id,observed_at,check_name,exact_head_sha,issuer,
                 evidence_digest,repository_id,policy_digest)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    uuid.uuid4(),
                    NOW,
                    "adaptive-trust-ci/verified@06ecf1c875bc",
                    "3" * 40,
                    "external-trust-ci-api",
                    "7" * 64,
                    "owner/repository",
                    "06ecf1c875bc" + "9" * 52,
                ),
            )
        store = self.runtime_store(database_url)
        service = FactoryService(store)
        payload = valid_intake()
        payload["source_id"] = f"schema14-{uuid.uuid4()}"
        payload["m0_authority"]["observed_at"] = NOW.isoformat()
        task = service.intake(payload, actor=OPERATOR, now=NOW).task
        capabilities = {
            "note": ["notes", "structured_output"],
            "terminal": ["notes", "structured_output"],
            "artifact": ["artifacts", "structured_output"],
        }[proposal_kind]
        selection = self.selection(capabilities=capabilities)
        # Restore the current consumer before returning the store to upgrade tests.
        with mock.patch.object(store, '_is_killed', side_effect=_pre_revision_is_killed):
            execution = FactoryService(
                store, execution_registry=trusted_registry(selection)
            ).claim_execution(
                owner=WORKER.actor_id,
                role=RunRole.WRITER,
                repositories=(task.repository_id,),
                lease_seconds=60,
                selection=selection,
                actor=WORKER,
                now=NOW,
            )
        context = store.proposal_context(execution.lease, execution.packet_digest)
        event = CanonicalEvent.from_payload(
            task_id=execution.lease.task_id,
            run_id=execution.lease.run_id,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type={
                "note": "note.proposed",
                "terminal": "run.needs_human",
                "artifact": "artifact.proposed",
            }[proposal_kind],
            payload={
                "note": {"note_type": "finding", "body": "upgrade", "evidence": []},
                "terminal": {"reason": "upgrade", "diagnostic": "legacy row"},
                "artifact": {
                    "artifact_class": "patch",
                    "path": "factory/src/upgrade.patch",
                    "sha256": "e" * 64,
                    "size_bytes": 8,
                    "media_type": "text/plain",
                },
            }[proposal_kind],
        )
        proposal = ProposalBroker().accept(
            event,
            context,
            owner=execution.lease.owner,
            fence=execution.lease.fence,
            artifact_attestation_digest=(
                "d" * 64 if proposal_kind == "artifact" else None
            ),
        )
        with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
            cursor.execute("SET LOCAL ROLE factory_runtime")
            cursor.execute(
                """SELECT factory.execution_propose(
                %s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)""",
                (
                    execution.lease.task_id,
                    execution.lease.run_id,
                    execution.lease.owner,
                    execution.lease.fence,
                    execution.lease.packet_digest,
                    execution.packet_digest,
                    event.sequence,
                    proposal.idempotency_key,
                    proposal_kind,
                    json.dumps(asdict(proposal), sort_keys=True, separators=(",", ":")),
                ),
            )
            self.assertTrue(cursor.fetchone()[0])
            cursor.execute("RESET ROLE")
            cursor.execute(
                "DROP FUNCTION factory.semantic_task_claimable(uuid,uuid,text,text,text,text)"
            )
            cursor.execute(
                "ALTER TABLE factory.tasks "
                "DROP COLUMN intake_actor_kind, "
                "DROP COLUMN intake_actor_id"
            )
        return task, execution, proposal, store

    @staticmethod
    def insert_schema14_legacy_result(
        cursor,
        task,
        execution,
        terminal,
        legacy_body,
    ) -> None:
        cursor.execute(
            "SELECT trim(manifest_digest) FROM factory.execution_manifests "
            "WHERE run_id=%s",
            (execution.lease.run_id,),
        )
        manifest_digest = cursor.fetchone()[0]
        cursor.execute(
            """INSERT INTO factory.workspace_results(
            workspace_result_digest,task_id,run_id,task_packet_digest,
            run_manifest_digest,exact_head_sha,workspace_snapshot_digest,
            terminal_stage,terminal_proposal_digest,artifact_manifest_digest,
            note_manifest_digest,usage_evidence_digest,diagnostics_digest,
            workspace_snapshot,body)
            VALUES (%s,%s,%s,%s,%s,%s,%s,'needs_human',%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)""",
            (
                "1" * 64,
                task.task_id,
                execution.lease.run_id,
                execution.packet_digest,
                manifest_digest,
                "2" * 40,
                "3" * 64,
                terminal.idempotency_key,
                "4" * 64,
                "5" * 64,
                "6" * 64,
                "7" * 64,
                json.dumps({"legacy": "snapshot"}),
                json.dumps(legacy_body),
            ),
        )

    @staticmethod
    def replaced_execution_function_metadata(cursor):
        names = (
            "execution_start",
            "execution_advance",
            "execution_propose",
            "execution_propose_v1",
            "execution_proposal_context",
            "execution_result_for_run",
            "execution_result_by_digest",
            "execution_finalize_context",
            "execution_finalize_commit",
        )
        cursor.execute(
            """SELECT p.proname||'('||pg_get_function_identity_arguments(p.oid)||')',
            p.oid::bigint,p.prosecdef,p.proconfig,
            has_function_privilege('factory_runtime',p.oid,'EXECUTE'),
            has_function_privilege('factory_artifact_attestor',p.oid,'EXECUTE'),
            EXISTS (
              SELECT 1
              FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) acl
              WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
            )
            FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
            WHERE n.nspname='factory' AND p.proname=ANY(%s) ORDER BY 1""",
            (list(names),),
        )
        return {row[0]: row[1:] for row in cursor.fetchall()}

    def test_workflow_native_claim_concurrent_replay_and_stale_owner(self):
        """Real native compile and SQL admission; fixture profiles remain test-only."""
        from copy import deepcopy
        from factory.tests.test_workflow_claim import NativeBoundaryTests
        from getzilla_factory.workflow import NativeWorkflowBoundary, WorkflowRejected
        fixture = NativeBoundaryTests()
        fixture.setUp()
        fixture.route['session_id'] = WORKER.actor_id
        (fixture.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(fixture.route))
        self.addCleanup(fixture.doCleanups)
        rows = []
        descriptors = {node['source_id']: node for node in fixture.boundary.describe()['nodes']}
        for index, row in enumerate(fixture.rows):
            body = deepcopy(row[3])
            body.pop('intent_digest')
            body.pop('idempotency_key')
            body['request_id'] = f'workflow-native-{index}'
            body['source_digest'] = descriptors[body['source_id']]['source_digest']
            body['m0_authority'] = valid_intake()['m0_authority']
            body['m0_authority']['observed_at'] = NOW.isoformat()
            task = self.service.intake(body, actor=OPERATOR, now=NOW).task
            rows.append(task)
        self.assertIsNone(self.service.claim(owner=WORKER.actor_id, role=RunRole.WRITER,
            repositories=('owner/repository',), lease_seconds=60, actor=WORKER, now=NOW))
        boundary = NativeWorkflowBoundary(fixture.root, 'owner/repository',
            verify_authority=self.store._verify_m0_authority)
        self.store.workflow_boundary = boundary
        # Database locks and actual SKIP LOCKED claim run here, rather than a
        # second in-memory queue or a fixture-written accepted result.
        with boundary.locked(), self.store._transaction() as cursor:
            candidate = boundary.candidate(cursor, 'a')
        selection = self.selection(capabilities=['notes', 'structured_output'])
        service = FactoryService(self.store, execution_registry=trusted_registry(selection))
        def claim(key):
            return service.claim_execution(owner=WORKER.actor_id, role=RunRole.WRITER,
                repositories=('owner/repository',), lease_seconds=60, selection=selection,
                actor=WORKER, now=NOW, idempotency_key=key, workflow_candidate=candidate)
        # The route principal is part of the fixture and of every real claim.
        self.assertEqual(WORKER.actor_id, fixture.route['session_id'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            values = list(pool.map(claim, ('workflow-command-a', 'workflow-command-b')))
        winners = [value for value in values if value is not None]
        self.assertEqual(len(winners), 1)
        winner_key = 'workflow-command-a' if values[0] is not None else 'workflow-command-b'
        self.assertEqual(claim(winner_key), winners[0])
        import psycopg
        with psycopg.connect(DATABASE_URL) as connection:
            with connection.cursor() as cursor:
                cursor.execute('SELECT count(*) FROM factory.runs WHERE task_id=%s', (candidate.factory_task_id,))
                self.assertEqual(cursor.fetchone()[0], 1)
        self.assertEqual(self.service.release(winners[0].lease, outcome=FailureClass.WORKER_LOST,
            actor=WORKER, now=NOW).value, 'retry')
        retried = claim('workflow-defined-retry')
        self.assertEqual(retried.lease.task_id, winners[0].lease.task_id)
        self.assertNotEqual(retried.lease.run_id, winners[0].lease.run_id)
        self.assertGreater(retried.lease.fence, winners[0].lease.fence)
        with self.assertRaises(FenceError):
            claim(winner_key)
        fixture.route['session_id'] = 'handed-off-owner'
        (fixture.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(fixture.route))
        with self.assertRaisesRegex(WorkflowRejected, 'owner'):
            claim(winner_key)

    def test_product_intent_is_claimed_through_the_published_native_graph(self):
        """The operator command runs the native half; the server and the worker own the Factory half.

        The host, its Git head, the control socket, PostgreSQL and the claim are real. The execution
        profile stays a test profile: no writer starts here."""
        from pathlib import Path
        import subprocess
        import sys
        from tempfile import TemporaryDirectory
        import psycopg
        import uvicorn

        from factory.tests.product_workflow_fixture import OWNER, product_host
        from getzilla_factory.worker import FactoryWorker
        from getzilla_factory.workflow import WorkflowRejected

        worker = replace(WORKER, actor_id=OWNER)
        selection = self.selection(capabilities=['notes', 'structured_output'])

        def counts():
            with psycopg.connect(DATABASE_URL) as connection:
                return connection.execute('''SELECT (SELECT count(*) FROM factory.tasks),
                    (SELECT count(*) FROM factory.runs),
                    (SELECT count(*) FROM factory.command_results WHERE action='workflow.publish/v1')''').fetchone()

        with (product_host() as host, TemporaryDirectory() as private,
              mock.patch.dict(os.environ, {'GETZILLA_SESSION_ID': OWNER})):
            now = datetime.now(NOW.tzinfo).replace(microsecond=0)
            body = valid_intake()
            for name in ('architecture', 'governance'):
                body[name]['exact_head_sha'] = host.head
            body['m0_authority'].update(observed_at=now.isoformat(), exact_head_sha=host.head)
            body.update(request_id='product-root', source_id='product-root', route_id=host.route['route_id'],
                        change_id=host.route['change_id'])
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute('''INSERT INTO factory.m0_authority_observations
                    (observation_id,observed_at,check_name,exact_head_sha,issuer,evidence_digest,repository_id,
                     policy_digest) VALUES (%s,%s,%s,%s,'external-trust-ci-api',%s,%s,%s)''',
                    (uuid.uuid4(), now, body['m0_authority']['check_name'], host.head, uuid.uuid4().hex * 2,
                     body['repository_id'], body['policy_digest']))
            root = self.service.intake(body, actor=OPERATOR, now=now).task.task_id

            def factory():
                """A new store, boundary and service, as after a restart of the process."""
                return FactoryService(PostgresFactoryStore(
                    self.runtime_url, workflow_root=host.root, workflow_repository='owner/repository',
                    workflow_product_root=root), execution_registry=trusted_registry(selection))

            def step():
                return FactoryWorker(factory(), actor=worker, repository='owner/repository', role=RunRole.WRITER,
                                     selection=selection, lease_seconds=60).step(now)

            private = Path(private)
            files = {name: private / name for name in ('token', 'request', 'observation')}
            files['token'].write_text(uuid.uuid4().hex)
            files['token'].chmod(0o600)

            def command(request=None):
                files['request'].write_text(json.dumps(dict(request or host.request, m0_authority=body['m0_authority'])))
                files['observation'].write_text(json.dumps(host.observation))
                done = subprocess.run([
                    sys.executable, str(host.root / 'scripts/getzilla_product_publish.py'),
                    '--socket', str(private / 'control.sock'), '--token-file', str(files['token']),
                    'publish-product', root, str(files['request']),
                    '--repository', 'owner/repository', '--target', 'fixture-target',
                    '--source', str(host.source), '--observation', str(files['observation'])],
                    env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src')),
                    capture_output=True, text=True, encoding='utf-8', timeout=120)
                return done.returncode, done.stdout, done.stderr

            def serve():
                server = uvicorn.Server(uvicorn.Config(
                    create_app(factory(), Authenticator({files['token'].read_text(): OPERATOR})),
                    uds=str(private / 'control.sock'), log_level='critical'))
                thread = threading.Thread(target=server.run, daemon=True)
                thread.start()
                for _ in range(200):
                    if server.started:
                        break
                    time.sleep(0.05)
                self.assertTrue(server.started)

                def stop():
                    server.should_exit = True
                    thread.join(timeout=10)
                    self.assertFalse(thread.is_alive())
                return stop

            stop = serve()
            try:
                # A changed original document stops the command before a node task exists.
                original = host.source.read_text()
                host.source.write_text(original.replace('seven', 'nine'))
                status, _, errors = command()
                self.assertEqual((status, counts()), (2, (1, 0, 0)))
                self.assertIn('source_inventory_documents_mismatch', errors)
                host.source.write_text(original)
                self.assertEqual(step().transition, 'idle')

                status, output, errors = command()
                self.assertEqual(status, 0, output + errors)
                published = json.loads(output)
                self.assertEqual(set(published['nodes']), {'retention', 'report'})
                self.assertEqual(counts(), (3, 0, 1))
            finally:
                stop()

            # The Factory restarts. The same command returns the stored publication and adds no task.
            stop = serve()
            try:
                self.assertEqual(json.loads(command()[1]), published)
                self.assertEqual(counts(), (3, 0, 1))
            finally:
                stop()

            readiness = factory().workflow_ready(actor=worker)
            self.assertEqual((readiness['ready'], readiness['blocked']),
                             (['retention'], {'report': ['dependency:retention']}))
            stale = factory().workflow_ready(node_key='retention', actor=worker)
            prepared = step()
            self.assertEqual((prepared.transition, prepared.task_id), ('prepared', published['nodes']['retention']))
            lease = prepared.grant.lease
            self.assertEqual((lease.owner, lease.role), (OWNER, RunRole.WRITER))
            self.assertGreater(lease.fence, 0)
            # Another worker instance sees the running claim and starts no second run.
            self.assertEqual(step().transition, 'idle')
            self.assertEqual(counts(), (3, 1, 1))
            self.assertEqual(factory().release(lease, outcome=FailureClass.WORKER_LOST, actor=worker, now=now).value,
                             'retry')

            # A changed graph file, then a later intake: no candidate of the old graph can be claimed.
            def claim_old_candidate():
                return factory().claim_execution(
                    owner=OWNER, role=RunRole.WRITER, repositories=('owner/repository',), lease_seconds=60,
                    selection=selection, actor=worker, now=now, workflow_candidate=stale)

            graph = host.graph_path.read_bytes()
            host.graph_path.write_bytes(graph.replace(b'src/retention.py', b'src/tampered.py'))
            with self.assertRaisesRegex(WorkflowRejected, 'stale-source'):
                claim_old_candidate()
            host.graph_path.write_bytes(graph)
            request, host.observation = host.amended()
            stop = serve()
            try:
                status, output, errors = command(request)
                self.assertEqual(status, 1, output + errors)
            finally:
                stop()
            with self.assertRaises(WorkflowRejected):
                claim_old_candidate()
            self.assertEqual(step().transition, 'idle')
            self.assertEqual(counts(), (3, 1, 1))

    def test_execution_parent_results_select_the_exact_accepted_run(self):
        """The derivation of node b names exactly the accepted run R1 of node a. A preflight ref and
        a fresher unaccepted run never satisfy the node: without R1's ref the leased run of b
        terminates at once with the infrastructure refusal of the review."""
        from copy import deepcopy
        from pathlib import Path
        import psycopg
        import subprocess
        import tempfile
        from psycopg import sql
        from psycopg.conninfo import make_conninfo

        from factory.tests.test_launcher import profile_data, write_profile
        from factory.tests.test_workflow_claim import NativeBoundaryTests
        from getzilla_factory.admin import (
            provision_semantic_adjudicator_login,
            provision_semantic_coordinator_login,
            provision_semantic_validator_login,
        )
        from getzilla_factory.launcher import (
            LocalWriterDispatch,
            ResultPoster,
            WorkspaceJanitor,
            compose_trusted_runtime,
            load_worker_profile,
        )
        from getzilla_factory.semantic_adjudication import adjudicate
        from getzilla_factory.semantic_contracts import SemanticCoverageV1, ValidatorIdentityV1
        from getzilla_factory.store import (
            PostgresSemanticAdjudicatorStore,
            PostgresSemanticCoordinatorStore,
            PostgresSemanticValidatorStore,
        )
        from getzilla_factory.worker import WORKER_SCOPES
        from getzilla_factory.workflow import NativeWorkflowBoundary, WorkflowRejected

        def git(repository, *arguments):
            done = subprocess.run(["git", "-C", str(repository), *arguments], capture_output=True)
            if done.returncode != 0:
                raise AssertionError(done.stderr.decode())
            return done.stdout.decode().strip()

        fixture = NativeBoundaryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.route['session_id'] = WORKER.actor_id
        (fixture.root / '.getzilla/runtime/active-route.json').write_text(json.dumps(fixture.route))
        boundary = NativeWorkflowBoundary(fixture.root, 'owner/repository',
            verify_authority=self.store._verify_m0_authority)
        self.store.workflow_boundary = boundary
        descriptors = {node['source_id']: node for node in boundary.describe()['nodes']}
        tasks = {}
        bodies = {}
        for index, row in enumerate(fixture.rows):
            body = deepcopy(row[3])
            body.pop('intent_digest')
            body.pop('idempotency_key')
            body['request_id'] = f'parent-e2e-{index}'
            body['source_digest'] = descriptors[body['source_id']]['source_digest']
            body['m0_authority'] = valid_intake()['m0_authority']
            body['m0_authority']['observed_at'] = NOW.isoformat()
            task = self.service.intake(body, actor=OPERATOR, now=NOW).task
            tasks[descriptors[body['source_id']]['node_key']] = task
            bodies[descriptors[body['source_id']]['node_key']] = body
        task_a, task_b = tasks['a'], tasks['b']
        selection = self.selection(capabilities=['notes', 'structured_output', 'usage'])
        service = FactoryService(self.store, execution_registry=trusted_registry(selection))

        def claim(key, command_key):
            with boundary.locked(), self.store._transaction() as cursor:
                candidate = boundary.candidate(cursor, key)
            return service.claim_execution(owner=WORKER.actor_id, role=RunRole.WRITER,
                repositories=('owner/repository',), lease_seconds=60, selection=selection,
                actor=WORKER, now=NOW, idempotency_key=command_key, workflow_candidate=candidate)

        # The run R1 of node a executes and finishes with its usage on record.
        execution_a = claim('a', 'parent-e2e-claim-a')
        self.service.commit_execution_proposal(
            execution_a.lease, packet_digest=execution_a.packet_digest, sequence=1,
            event_type='usage.reported',
            payload={'provider_call_id': 'parent-e2e-call', 'price_table_digest': 'd' * 64,
                     'input_tokens': 10, 'output_tokens': 5, 'reasoning_tokens': 0,
                     'cost_usd_micros': 25, 'output_bytes': 20},
            actor=WORKER, idempotency_key=canonical_digest({'parent-e2e': 'usage'}))
        self.service.observe_usage(
            execution_a.lease, provider_call_id='parent-e2e-call', price_table_digest='d' * 64,
            cost_usd_micros=25, token_units=15, output_bytes=20, actor=WORKER,
            idempotency_key=canonical_digest({'parent-e2e': 'fact'}))
        self.service.commit_execution_proposal(
            execution_a.lease, packet_digest=execution_a.packet_digest, sequence=2,
            event_type='run.completed', payload={'summary': 'parent e2e complete'},
            actor=WORKER, idempotency_key=canonical_digest({'parent-e2e': 'terminal'}))
        for stage in (ExecutionStage.RUNNING, ExecutionStage.COLLECTING):
            self.service.advance_execution(
                execution_a.lease, packet_digest=execution_a.packet_digest, stage=stage, actor=WORKER,
                idempotency_key=canonical_digest({'parent-e2e': f'stage-{stage.value}'}))
        result = FactoryService(self.store, snapshot_broker=TrustedSnapshotBroker()).finalize_execution(
            execution_a.lease, packet_digest=execution_a.packet_digest, actor=WORKER,
            idempotency_key=canonical_digest({'parent-e2e': 'finalize'}))

        # The semantic acceptance of the result of a: subject, assignment, full coverage without
        # findings, and the pass verdict of the deterministic adjudicator.
        def drop_login(login):
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))

        for capability, provision in (
            ('coordinator', provision_semantic_coordinator_login),
            ('validator', provision_semantic_validator_login),
            ('adjudicator', provision_semantic_adjudicator_login),
        ):
            nonce = uuid.uuid4().hex[:12]
            login = f'factory_parent_{capability}_{nonce}'
            password = f'local-parent-test-{nonce}'
            provision(DATABASE_URL, login, password)
            self.addCleanup(drop_login, login)
            setattr(self, f'parent_{capability}_url',
                    make_conninfo(DATABASE_URL, user=login, password=password))
        coordinator_store = PostgresSemanticCoordinatorStore(self.parent_coordinator_url)
        coordinator = Actor('semantic-coordinator', 'operator',
            frozenset({'semantic:publish', 'semantic:read'}), frozenset({'owner/repository'}))
        from getzilla_factory.execution_contracts import ExecutionContractError

        semantic_service = FactoryService(self.store, semantic_store=coordinator_store)
        inputs = {'schema_version': 1, 'workspace_result_digest': result.workspace_result_digest,
                  'requirements': [{'kind': 'acceptance_criterion', 'requirement_id': 'AC-001'}],
                  'holdout_evidence_digest': canonical_digest({'parent-e2e': 'holdout'}),
                  'review_evidence_digest': canonical_digest({'parent-e2e': 'review'}),
                  'original_writer_context_digest': 'd' * 64, 'risk_level': 'high', 'diff_limit': 100}
        # NativeBoundaryTests explicitly binds AC-001, INV-001 and FORBID-001.
        # The old AC-only publication must fail before any durable publication.
        subject_key = canonical_digest({'parent-e2e': 'subject'})
        with self.assertRaisesRegex(ExecutionContractError, 'semantic_native_requirement_set_mismatch'):
            semantic_service.publish_semantic_subject(
                task_a.task_id, result.workspace_result_digest, inputs,
                actor=coordinator, idempotency_key=subject_key)
        inputs['requirements'].extend([
            {'kind': 'forbidden_outcome', 'requirement_id': 'FORBID-001'},
            {'kind': 'invariant', 'requirement_id': 'INV-001'},
        ])
        published = semantic_service.publish_semantic_subject(
            task_a.task_id, result.workspace_result_digest, inputs,
            actor=coordinator, idempotency_key=subject_key)
        self.assertEqual({requirement.requirement_id for requirement in published.subject.requirements},
                         {'AC-001', 'INV-001', 'FORBID-001'})
        validator = ValidatorIdentityV1.from_dict(
            {'validator_id': 'validator-parent-e2e', 'role': 'semantic_validator',
             'capabilities': ['repository_read', 'semantic_validate'],
             'definition_digest': canonical_digest({'parent-e2e': 'validator'}),
             'model_digest': canonical_digest({'parent-e2e': 'model'}),
             'context_digest': canonical_digest({'parent-e2e': 'context'})})
        assignment = coordinator_store.create_assignment(
            published.subject, validator, idempotency_key=canonical_digest({'parent-e2e': 'assignment'}))
        coverage = SemanticCoverageV1.from_dict(
            {'schema_version': 1, 'subject_digest': published.subject.digest,
             'validator': validator.to_dict(),
             'entries': [{'requirement': requirement.to_dict(), 'status': 'proven',
                          'evidence_refs': [f'check:{requirement.requirement_id}']}
                         for requirement in published.subject.requirements],
             'coverage_millionths': 1_000_000})
        PostgresSemanticValidatorStore(self.parent_validator_url).append_evidence(
            published.subject.digest, assignment['assignment_digest'], (), coverage,
            idempotency_key=canonical_digest({'parent-e2e': 'evidence'}))
        adjudicator_store = PostgresSemanticAdjudicatorStore(self.parent_adjudicator_url)
        material = adjudicator_store.adjudication_material(task_a.task_id, published.subject.digest)
        verdict = adjudicate(material['subject'], material['findings'], material['coverages'])
        self.assertEqual((verdict.decision, verdict.decision_source), ('pass', 'deterministic_adjudicator'))
        adjudicator_store.append_verdict(material, verdict, idempotency_key=canonical_digest({'parent-e2e': 'verdict'}))

        # The repository of the worker holds a preflight ref and the exact ref of R1.
        repository = Path(tempfile.mkdtemp(prefix='gz-parent-e2e-')) / 'repo'
        (repository / 'factory' / 'src').mkdir(parents=True)
        (repository / 'factory' / 'src' / 'main.py').write_text("print('base')\n")
        git(repository, 'init', '-q')
        git(repository, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', 'add', '-A')
        git(repository, '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', 'commit', '-q', '-m', 'base')
        base = git(repository, 'rev-parse', 'HEAD')
        r1_ref = f'refs/getzilla-factory/results/{task_a.task_id}/{execution_a.lease.run_id}'
        git(repository, 'update-ref', 'refs/getzilla-factory/results/preflight-1/now', base)
        git(repository, 'update-ref', r1_ref, base)

        # The accepted node a unlocks node b, and the derivation names exactly the accepted run.
        execution_b = claim('b', 'parent-e2e-claim-b')
        self.assertEqual(execution_b.lease.task_id, task_b.task_id)
        parents = self.store.execution_parent_results(execution_b.lease)
        self.assertEqual([(item['task_id'], item['run_id'], item['fence']) for item in parents],
                         [(str(task_a.task_id), str(execution_a.lease.run_id), 1)])

        # Without the ref of R1 the leased run of b terminates at once with the infrastructure
        # refusal: the writer never starts, the attempt keeps the class, and the released event of
        # the task carries the task and the run of the missing parent.
        git(repository, 'update-ref', '-d', r1_ref)
        root = Path(tempfile.mkdtemp(prefix='gz-parent-e2e-run-'))
        profile = load_worker_profile(write_profile(root, profile_data(root)))
        runtime = compose_trusted_runtime(attestor=self.attestor_store())
        worker = replace(WORKER, scopes=WORKER.scopes | WORKER_SCOPES,
                         repositories=frozenset({'owner/repository'}))
        factory_service = FactoryService(self.store, execution_registry=profile.registry,
            artifact_broker=runtime.workspace, artifact_attestation_store=self.attestor_store(),
            snapshot_broker=runtime.git)
        bearer = 'parent-e2e-worker-' + uuid.uuid4().hex
        with TestClient(create_app(factory_service, Authenticator({bearer: worker}), execution_enabled=True)) as client:
            dispatch = LocalWriterDispatch(
                factory_service, actor=worker, profile=profile, runtime=runtime,
                admit=ResultPoster(client, bearer), pulse_seconds=1.0,
                janitor=WorkspaceJanitor(profile.runtime_root, runtime.workspace,
                                         repository=profile.repository_root))
            packet = factory_service.execution_packet(execution_b, actor=worker)

            def refuses_to_start(inner, packet, prompt, stop=None, parent_results=()):
                raise AssertionError('the writer must not start on an unverified parent')

            dispatch.writer_port = mock.Mock(return_value=mock.Mock(run=refuses_to_start))
            dispatch(execution_b, packet, mock.Mock(return_value=execution_b.lease))
        self.assertEqual(dispatch.last_error, 'LauncherError: parent_result_unavailable')
        with psycopg.connect(DATABASE_URL) as connection:
            state = connection.execute('SELECT state FROM factory.tasks WHERE task_id=%s',
                                       (task_b.task_id,)).fetchone()[0]
            failure = connection.execute('SELECT failure_class FROM factory.attempts WHERE run_id=%s',
                                         (execution_b.lease.run_id,)).fetchone()[0]
            reason = connection.execute(
                "SELECT metadata->>'reason' FROM factory.task_events "
                'WHERE task_id=%s AND action=%s ORDER BY event_sequence DESC LIMIT 1',
                (task_b.task_id, 'released')).fetchone()[0]
        self.assertEqual(state, 'retry')
        self.assertEqual(failure, 'provider_transport_unavailable')
        self.assertIn(f"task {task_a.task_id} run {execution_a.lease.run_id}", reason)

        # A fresher unaccepted run of a makes a stale by migration 033: the claim of b refuses, so
        # the freshness substitution is impossible in the first place.
        with psycopg.connect(DATABASE_URL) as connection:
            packet_digest = connection.execute('SELECT packet_digest FROM factory.tasks WHERE task_id=%s',
                                               (task_a.task_id,)).fetchone()[0]
            connection.execute(
                """INSERT INTO factory.runs(run_id,task_id,owner_id,role,packet_digest,fence,state,
                lease_expires_at,deadline_at) VALUES (%s,%s,%s,'writer',%s,2,'leased',
                clock_timestamp()+interval '10 minutes',clock_timestamp()+interval '2 hours')""",
                (uuid.uuid4(), task_a.task_id, WORKER.actor_id, packet_digest))
        with self.assertRaisesRegex(WorkflowRejected, 'stale-result:a'):
            with boundary.locked(), self.store._transaction() as cursor:
                boundary.candidate(cursor, 'b')

    def test_worker_process_restart_recovers_expired_native_graph_claim(self):
        from copy import deepcopy
        from dataclasses import replace
        from multiprocessing import get_all_start_methods, get_context
        from os import _exit, getpid, kill
        from signal import SIGTERM

        import psycopg

        from factory.tests.test_workflow_claim import NativeBoundaryTests
        from getzilla_factory.cli import main as worker_cli
        from getzilla_factory.settings import FactorySettings
        from getzilla_factory.worker import WORKER_SCOPES, compose_worker_from_environment
        from getzilla_factory.workflow import NativeWorkflowBoundary

        if 'fork' not in get_all_start_methods():
            self.skipTest('requires separate forked Factory worker')
        fixture = NativeBoundaryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.route["session_id"] = WORKER.actor_id
        (fixture.root / ".getzilla/runtime/active-route.json").write_text(json.dumps(fixture.route))
        sources = {node["source_id"]: node for node in fixture.boundary.describe()["nodes"]}
        tasks = []
        for index, row in enumerate(fixture.rows):
            body = deepcopy(row[3])
            body.pop("intent_digest")
            body.pop("idempotency_key")
            body.update(request_id=f"worker-restart-{index}", source_digest=sources[body["source_id"]]["source_digest"])
            body["m0_authority"] = valid_intake()["m0_authority"]
            body["m0_authority"]["observed_at"] = NOW.isoformat()
            tasks.append(self.service.intake(body, actor=OPERATOR, now=NOW).task)

        selection = self.selection(capabilities=["notes", "structured_output"])
        broker = FakeWorkspaceBroker()

        def start(dispatch, *, max_steps=1):
            store = self.runtime_store()
            store.workflow_boundary = NativeWorkflowBoundary(
                fixture.root, "owner/repository", verify_authority=store._verify_m0_authority,
            )
            service = FactoryService(
                store, execution_registry=trusted_registry(selection),
                artifact_broker=mock.Mock(spec=["attest_artifact"]),
                snapshot_broker=mock.Mock(spec=["snapshot"]),
            )
            worker = replace(WORKER, scopes=WORKER.scopes | WORKER_SCOPES,
                             repositories=frozenset({"owner/repository"}))
            settings = FactorySettings(
                database_url=store.database_url,
                socket_path=fixture.root / "control.sock",
                actors_file=fixture.root / "actors.json",
                execution_enabled=True,
                worker_id=worker.actor_id,
                worker_repository="owner/repository",
                worker_recovery_actor_id=OPERATOR.actor_id,
                worker_lease_seconds=60,
                worker_max_steps=max_steps,
            )
            return compose_worker_from_environment(
                settings, service,
                actors={worker.actor_id: worker, OPERATOR.actor_id: OPERATOR},
                dispatch=dispatch, workspace_releaser=broker, selection=selection,
            )

        context = get_context('fork')
        received, sent = context.Pipe(duplex=False)

        def interrupt(grant, packet, _renew, _stop=None):
            self.assertEqual(grant.packet_digest, packet.packet_digest)
            sent.send(grant)
            _exit(73)

        child = context.Process(target=lambda: worker_cli(['run-worker'], worker_process=start(interrupt)))
        child.start()
        sent.close()
        try:
            self.assertTrue(received.poll(15), 'worker did not dispatch the initial packet')
            old = received.recv()
            child.join(15)
            self.assertEqual(child.exitcode, 73)
        finally:
            received.close()
            if child.is_alive():
                child.kill()
                child.join()
        broker.register(
            WorkspaceHandle(old.lease.task_id, old.lease.run_id, old.workspace_handle),
            WorkspacePolicy(("factory/src",), ("read", "write"), ("LANG",), ()),
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE run_id=%s",
                (old.lease.run_id,),
            )

        received, sent = context.Pipe(duplex=False)

        def finalize_first(grant, packet, _renew, _stop=None):
            self.assertEqual(grant.packet_digest, packet.packet_digest)
            if grant.lease.task_id != old.lease.task_id:
                sent.send(grant)
                kill(getpid(), SIGTERM)
                return
            service = restarted.worker.service
            service.commit_execution_proposal(
                grant.lease, packet_digest=packet.packet_digest, sequence=1, event_type="run.failed",
                payload={"failure_class": "validation", "diagnostic": "test provider completed a validation failure"},
                actor=WORKER, idempotency_key="1" * 64,
            )
            finalizer = FactoryService(service.store, snapshot_broker=TrustedSnapshotBroker())
            terminal = finalizer.finalize_execution(
                grant.lease, packet_digest=packet.packet_digest, actor=WORKER, idempotency_key="2" * 64,
            )
            self.assertEqual(terminal.m4_status, "needs_human")
            sent.send(grant)

        restarted = start(finalize_first, max_steps=2)
        child = context.Process(target=lambda: worker_cli(['run-worker'], worker_process=restarted))
        child.start()
        sent.close()
        try:
            self.assertTrue(received.poll(15), 'replacement worker did not dispatch the recovered task')
            new = received.recv()
            self.assertTrue(received.poll(15), 'replacement worker did not dispatch the next task')
            independent = received.recv()
            child.join(15)
            self.assertEqual(child.exitcode, 0)
            with self.assertRaises(EOFError):
                received.recv()
        finally:
            received.close()
            if child.is_alive():
                child.kill()
                child.join()
        self.assertEqual(new.lease.task_id, old.lease.task_id)
        self.assertGreater(new.lease.fence, old.lease.fence)
        with psycopg.connect(DATABASE_URL) as connection:
            stage = connection.execute(
                "SELECT stage FROM factory.execution_manifests WHERE run_id=%s", (old.lease.run_id,),
            ).fetchone()[0]
        self.assertEqual(stage, "orphaned")
        self.assertNotEqual(new.lease.run_id, old.lease.run_id)
        with self.assertRaises(FenceError):
            restarted.worker.service.advance_execution(
                old.lease, packet_digest=old.packet_digest, stage=ExecutionStage.RUNNING, actor=WORKER,
            )
        self.assertEqual(independent.lease.task_id, tasks[2].task_id)

    def regular_dispatch(self, *, check: str):
        """One task through the regular dispatch: local writer, public admission, trusted brokers."""
        import hashlib
        from pathlib import Path
        import shutil
        import subprocess
        import sys
        import tempfile

        import psycopg
        from fastapi.testclient import TestClient
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.launcher import (
            LocalWriterDispatch,
            ResultPoster,
            WorkspaceJanitor,
            compose_trusted_runtime,
            load_worker_profile,
        )
        from getzilla_factory.worker import WORKER_SCOPES
        from factory.tests.test_contracts import valid_intake as intake_body
        from factory.tests.test_launcher import profile_data, write_profile

        root = Path(tempfile.mkdtemp(prefix="gz-regular-dispatch-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "repo" / "factory" / "src").mkdir(parents=True)
        (root / "repo" / "factory" / "src" / "main.py").write_text("print('base')\n")

        def git(*arguments):
            return subprocess.run(["git", "-C", str(root / "repo"), *arguments], check=True,
                                  capture_output=True).stdout

        identity = ("-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false")
        git("init", "-q")
        git(*identity[:2], "add", "-A")
        git(*identity, "commit", "-q", "-m", "base")
        head = git("rev-parse", "HEAD").decode().strip()
        writer = [sys.executable, "-c", "from pathlib import Path; "
                  "Path('factory/src/main.py').write_text('print(\"result\")\\n')"]
        data = profile_data(root, writer=writer, checks=[[sys.executable, "-c", check]])
        data["selection"]["capability_policy"]["allowed_paths"] = ["factory/src"]
        profile = load_worker_profile(write_profile(root, data))
        runtime = compose_trusted_runtime(attestor=self.attestor_store())
        worker = replace(WORKER, scopes=WORKER.scopes | WORKER_SCOPES,
                         repositories=frozenset({"owner/repository"}))
        service = FactoryService(
            self.store, execution_registry=profile.registry, artifact_broker=runtime.workspace,
            artifact_attestation_store=self.attestor_store(), snapshot_broker=runtime.git,
        )
        payload = intake_body()
        payload["request_id"] = "request-regular-dispatch"
        payload["source_id"] = "worker-regular-dispatch"
        for section in ("architecture", "governance"):
            payload[section]["exact_head_sha"] = head
        # The observation binds the check name, the policy epoch and the exact commit of this task.
        payload["m0_authority"]["exact_head_sha"] = head
        payload["m0_authority"]["observed_at"] = NOW.isoformat()
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                """INSERT INTO factory.m0_authority_observations
                (observation_id,observed_at,check_name,exact_head_sha,issuer,
                 evidence_digest,repository_id,policy_digest)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (uuid.uuid4(), NOW, payload["m0_authority"]["check_name"], head,
                 "external-trust-ci-api", hashlib.sha256(head.encode()).hexdigest(), "owner/repository",
                 payload["policy_digest"]),
            )
        task = service.intake(payload, actor=OPERATOR, now=NOW).task
        execution = service.claim_execution(
            owner=worker.actor_id, role=RunRole.WRITER, repositories=(task.repository_id,), lease_seconds=60,
            selection=profile.selection, actor=worker, now=NOW,
        )
        self.assertIsNotNone(execution)
        packet = service.execution_packet(execution, actor=worker)

        def renew():
            return service.heartbeat(execution.lease, actor=worker, now=NOW)

        attempt = self.store.open_attempt_id(execution.lease)
        # A generated value: the changed-file secret scan reads a literal as a committed secret.
        bearer = "regular-dispatch-worker-" + uuid.uuid4().hex
        with TestClient(create_app(service, Authenticator({bearer: worker}), execution_enabled=True)) as client:
            dispatch = LocalWriterDispatch(
                service, actor=worker, profile=profile, runtime=runtime, admit=ResultPoster(client, bearer),
                pulse_seconds=1.0,
                janitor=WorkspaceJanitor(profile.runtime_root, runtime.workspace, repository=profile.repository_root),
            )
            dispatch(execution, packet, renew)
        return dispatch, packet, root, execution.lease, attempt

    def stage_of(self, run_id):
        import psycopg
        with psycopg.connect(DATABASE_URL) as connection:
            return connection.execute(
                "SELECT stage FROM factory.execution_manifests WHERE run_id=%s", (run_id,)
            ).fetchone()[0]

    def test_regular_worker_dispatch_exposes_its_result_for_the_acceptance(self):
        import psycopg

        dispatch, packet, _root, _lease, _attempt = self.regular_dispatch(
            check="from pathlib import Path; "
                  "assert Path('factory/src/main.py').read_text() == 'print(\"result\")\\n'",
        )
        # The task has no current run after the finalize: the result of the last run stays readable by the
        # runtime role, with the requirements that the acceptance covers.
        results = self.runtime_store().task_results(packet.task_id)
        self.assertEqual([(item["fence"], item["terminal_stage"]) for item in results], [(1, "completed")])
        self.assertRegex(results[0]["workspace_result_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(results[0]["acceptance_ids"], list(packet.acceptance_ids))
        self.assertEqual(results[0]["exact_head_sha"], dispatch.outcome.result_head_sha)
        with psycopg.connect(DATABASE_URL) as connection:
            evidence = connection.execute(
                "SELECT factory.workflow_prerequisite_evidence_v1(%s,%s,%s,%s,%s)",
                (packet.task_id, packet.repository_id, "d" * 64, packet.authority.spec_digest,
                 packet.authority.exact_head_sha),
            ).fetchone()[0]
        # The history of a finished task stays readable: the released event holds the closed set of fields.
        reader = replace(OPERATOR, scopes=OPERATOR.scopes | {"task:read"})
        token = uuid.uuid4().hex
        with TestClient(create_app(self.service, Authenticator({token: reader}))) as client:
            events = client.get(f"/v1/tasks/{packet.task_id}/events?limit=100",
                                headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(events.status_code, 200, events.text)
        released = [event["metadata"] for event in events.json()["items"] if event["action"] == "released"]
        self.assertEqual(released, [{"target": "ready_for_human"}])
        # A finished result without a verdict is stale evidence, never an acceptance.
        self.assertEqual(evidence, {"stale": True})

    def test_regular_worker_dispatch_completes_a_run_through_the_trusted_brokers(self):
        import subprocess
        dispatch, packet, root, lease, attempt = self.regular_dispatch(
            check="from pathlib import Path; "
                  "assert Path('factory/src/main.py').read_text() == 'print(\"result\")\\n'",
        )
        self.assertIsNone(dispatch.last_error)
        self.assertEqual(dispatch.outcome.status, "completed")
        self.assertNotEqual(dispatch.outcome.result_head_sha, packet.authority.exact_head_sha)
        self.assertEqual(self.stage_of(packet.run_id), "completed")
        handle = WorkspaceHandle(packet.task_id, packet.run_id, packet.workspace_handle)
        self.assertFalse(dispatch.janitor.run_directory(handle).exists())
        repository = root / "repo"

        def git(*arguments):
            return subprocess.run(["git", "-C", str(repository), *arguments], check=True,
                                  capture_output=True, text=True).stdout.strip()

        self.assertEqual(git("worktree", "list", "--porcelain").count("worktree "), 1)
        # The worktree is gone; the ref keeps the result commit through a prune.
        ref = dispatch.outcome.anchored_ref
        self.assertTrue(ref.startswith("refs/getzilla-factory/results/"))
        self.assertEqual(git("rev-parse", "--verify", ref), dispatch.outcome.result_head_sha)
        git("gc", "-q", "--prune=now")
        self.assertEqual(git("cat-file", "-t", dispatch.outcome.result_head_sha), "commit")
        stored = self.store.result_envelope(packet.repository_id, packet.task_id, dispatch.outcome.envelope_digest)
        self.assertEqual((stored.outcome, stored.source_operation), ("allow", "local_writer"))
        # The store binds the envelope to the lease of the run: its packet digest and its open attempt.
        self.assertEqual((stored.packet_digest, stored.attempt_id), (lease.packet_digest, attempt))
        # A finished run holds no lease: the attempt of the run can no longer be read under it.
        with self.assertRaises(FenceError):
            self.store.open_attempt_id(lease)
        self.assertNotEqual(stored.packet_digest, packet.packet_digest)
        self.assertEqual(json.loads(stored.sanitized_payload)["packet_digest"], packet.packet_digest)

    def test_regular_worker_dispatch_reports_a_failed_check_and_ends_the_run(self):
        dispatch, packet, root, lease, attempt = self.regular_dispatch(check="raise SystemExit(3)")
        self.assertIsNone(dispatch.last_error)
        self.assertEqual(dispatch.outcome.status, "rejected")
        self.assertEqual(self.stage_of(packet.run_id), "failed")
        handle = WorkspaceHandle(packet.task_id, packet.run_id, packet.workspace_handle)
        self.assertFalse(dispatch.janitor.run_directory(handle).exists())

    def submit(self, source: str):
        payload = valid_intake()
        payload["request_id"] = (
            "request-" + canonical_digest({"execution_source": source})[:24]
        )
        payload["source_id"] = source
        payload["m0_authority"]["observed_at"] = NOW.isoformat()
        return self.service.intake(payload, actor=OPERATOR, now=NOW).task

    @staticmethod
    def selection(*, capabilities: list[str]):
        packet = valid_packet()
        packet["provider"]["capabilities"] = sorted(capabilities)
        return {
            "provider": packet["provider"],
            "capability_policy": packet["capability_policy"],
            "plan": packet["plan"],
            "workspace_handle": packet["workspace_handle"],
            "prompt_template_digest": "7" * 64,
            "role_definition_digest": "8" * 64,
            "tool_policy_digest": "9" * 64,
            "output_schema_digest": "a" * 64,
        }

    def claim_execution(self, source: str, *, capabilities: list[str]):
        task = self.submit(source)
        selection = self.selection(capabilities=capabilities)
        execution = FactoryService(
            self.store, execution_registry=trusted_registry(selection)
        ).claim_execution(
            owner=WORKER.actor_id,
            role=RunRole.WRITER,
            repositories=(task.repository_id,),
            lease_seconds=60,
            selection=selection,
            actor=WORKER,
            now=NOW,
        )
        self.assertIsNotNone(execution)
        return task, execution

    def test_worker_reads_exact_durable_packet_only_under_its_live_fence(self):
        import psycopg

        _task, execution = self.claim_execution("worker-packet-read", capabilities=["notes"])
        service = FactoryService(self.runtime_store())
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT body FROM factory.execution_packets WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            (body,) = cursor.fetchone()
        self.assertEqual(service.execution_packet(execution, actor=WORKER).to_dict(), body)
        with self.assertRaises(FenceError):
            service.execution_packet(replace(execution, packet_digest="0" * 64), actor=WORKER)
        with self.assertRaises(AuthorizationError):
            service.execution_packet(execution, actor=OPERATOR)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        with self.assertRaises(FenceError):
            service.execution_packet(execution, actor=WORKER)

    @staticmethod
    def proposal_body(execution, sequence, event_type, inner):
        envelope = {
            "contract": "adaptive-factory.execution-proposal/v1",
            "task_id": execution.lease.task_id,
            "run_id": execution.lease.run_id,
            "packet_digest": execution.packet_digest,
            "fence": execution.lease.fence,
            "author_role": execution.lease.role.value,
            "sequence": sequence,
            "event_type": event_type,
            "body": inner,
        }
        key = canonical_digest(envelope)
        return {
            "task_id": execution.lease.task_id,
            "run_id": execution.lease.run_id,
            "packet_digest": execution.packet_digest,
            "fence": execution.lease.fence,
            "sequence": sequence,
            "author_role": execution.lease.role.value,
            **inner,
            "idempotency_key": key,
        }, key

    @staticmethod
    def direct_propose(cursor, execution, sequence, kind, body, key):
        cursor.execute("SET LOCAL ROLE factory_runtime")
        cursor.execute(
            """SELECT factory.execution_propose(
            %s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)""",
            (
                execution.lease.task_id,
                execution.lease.run_id,
                execution.lease.owner,
                execution.lease.fence,
                execution.lease.packet_digest,
                execution.packet_digest,
                sequence,
                key,
                kind,
                json.dumps(body, sort_keys=True, separators=(",", ":")),
            ),
        )
        return cursor.fetchone()[0]

    @staticmethod
    def artifact_attestation(execution, sequence, values):
        return ArtifactAttestationV1.from_facts(
            {
                "contract_version": 1,
                "task_id": execution.lease.task_id,
                "run_id": execution.lease.run_id,
                "repository_id": "owner/repository",
                "packet_digest": execution.packet_digest,
                "workspace_handle": execution.workspace_handle,
                "producer_sequence": sequence,
                "fence": execution.lease.fence,
                "author_role": execution.lease.role.value,
                **values,
                "source": "trusted_workspace_broker",
            }
        )

    def test_runtime_cannot_persist_noncanonical_packet_or_manifest(self):
        import psycopg

        task = self.submit("direct-noncanonical-start")
        grant = self.service.claim(
            owner=WORKER.actor_id,
            role=RunRole.WRITER,
            repositories=(task.repository_id,),
            lease_seconds=60,
            actor=WORKER,
            now=NOW,
        )
        self.assertIsNotNone(grant)
        malformed_packet = {
            "role": "reader",
            "limits": {"max_events": 100},
            "unknown": "runtime asserted fact",
        }
        malformed_manifest = {
            "stage": "prepared",
            "deadline": (NOW + timedelta(minutes=1)).isoformat(),
            "unknown": True,
        }
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute("SET LOCAL ROLE factory_runtime")
            cursor.execute(
                """SELECT factory.execution_start(
                %s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)""",
                (
                    grant.task_id,
                    grant.run_id,
                    grant.owner,
                    grant.fence,
                    grant.packet_digest,
                    "b" * 64,
                    "c" * 64,
                    "workspace:" + "d" * 64,
                    "codex",
                    json.dumps(malformed_packet, sort_keys=True, separators=(",", ":")),
                    json.dumps(malformed_manifest, sort_keys=True, separators=(",", ":")),
                ),
            )
            self.assertFalse(cursor.fetchone()[0])

    def test_canonical_start_preserves_six_digit_fractional_deadline(self):
        import psycopg

        task = self.submit("fractional-deadline-start")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """UPDATE factory.tasks
                SET deadline_at=date_trunc('second',clock_timestamp())+interval '60.12 seconds'
                WHERE task_id=%s
                RETURNING to_char(deadline_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')""",
                (task.task_id,),
            )
            self.assertRegex(cursor.fetchone()[0], r"\.120000Z$")
        execution = FactoryService(
            self.store,
            execution_registry=trusted_registry(
                self.selection(capabilities=["notes", "structured_output"])
            ),
        ).claim_execution(
            owner=WORKER.actor_id,
            role=RunRole.WRITER,
            repositories=(task.repository_id,),
            lease_seconds=60,
            selection=self.selection(capabilities=["notes", "structured_output"]),
            actor=WORKER,
            now=NOW,
        )
        self.assertIsNotNone(execution)

    def test_runtime_cannot_persist_open_or_cross_bound_proposal_body(self):
        import psycopg

        _task, execution = self.claim_execution(
            "direct-open-proposal", capabilities=["notes", "structured_output"]
        )
        body = {
            "task_id": execution.lease.task_id,
            "run_id": execution.lease.run_id,
            "packet_digest": execution.packet_digest,
            "fence": execution.lease.fence,
            "sequence": 1,
            "author_role": "writer",
            "note_type": "finding",
            "body": "bounded",
            "evidence": [],
            "idempotency_key": "1" * 64,
            "unknown": "runtime asserted fact",
        }
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute("SET LOCAL ROLE factory_runtime")
            cursor.execute(
                """SELECT factory.execution_propose(
                %s,%s,%s,%s,%s,%s,%s,%s,'note',%s::jsonb)""",
                (
                    execution.lease.task_id,
                    execution.lease.run_id,
                    execution.lease.owner,
                    execution.lease.fence,
                    execution.lease.packet_digest,
                    execution.packet_digest,
                    1,
                    "1" * 64,
                    json.dumps(body, sort_keys=True, separators=(",", ":")),
                ),
            )
            self.assertFalse(cursor.fetchone()[0])

    def test_direct_runtime_accepts_only_exact_closed_replayable_four_kind_sequence(self):
        import psycopg

        _task, execution = self.claim_execution(
            "direct-four-kind-proposals",
            capabilities=["artifacts", "notes", "structured_output", "usage"],
        )
        artifact_values = {
            "artifact_class": "patch",
            "path": "factory/src/result.patch",
            "sha256": "e" * 64,
            "size_bytes": 12,
            "media_type": "text/x-diff",
        }
        attestation = self.artifact_attestation(execution, 2, artifact_values)
        proposals = (
            (
                1,
                "note",
                "note.proposed",
                {"note_type": "finding", "body": "bounded", "evidence": ["factory/src"]},
            ),
            (
                2,
                "artifact",
                "artifact.proposed",
                {
                    **artifact_values,
                    "author_role": "writer",
                    "artifact_attestation_digest": attestation.artifact_attestation_digest,
                },
            ),
            (
                3,
                "usage",
                "usage.reported",
                {
                    "author_role": "writer",
                    "provider_call_id": "provider-call-1",
                    "price_table_digest": "f" * 64,
                    "input_tokens": 2,
                    "output_tokens": 3,
                    "reasoning_tokens": 5,
                    "cost_usd_micros": 7,
                    "output_bytes": 11,
                },
            ),
            (
                4,
                "terminal",
                "run.completed",
                {
                    "author_role": "writer",
                    "terminal_type": "run.completed",
                    "summary": "complete",
                    "failure_class": None,
                    "reason": None,
                    "diagnostic": None,
                },
            ),
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            for sequence, kind, event_type, inner in proposals:
                if kind == "artifact":
                    self.assertEqual(
                        self.attestor_store().record_artifact_attestation(
                            attestation
                        ),
                        attestation,
                    )
                body, key = self.proposal_body(execution, sequence, event_type, inner)
                forged = dict(body, unknown="runtime asserted fact")
                with self.subTest(kind=kind, boundary="open"):
                    self.assertFalse(
                        self.direct_propose(cursor, execution, sequence, kind, forged, key)
                    )
                wrong_role_inner = {**inner, "author_role": "reader"}
                if kind == "note":
                    wrong_role_body = {**body, "author_role": "reader"}
                    wrong_role_envelope = {
                        "contract": "adaptive-factory.execution-proposal/v1",
                        "task_id": execution.lease.task_id,
                        "run_id": execution.lease.run_id,
                        "packet_digest": execution.packet_digest,
                        "fence": execution.lease.fence,
                        "author_role": "reader",
                        "sequence": sequence,
                        "event_type": event_type,
                        "body": inner,
                    }
                    wrong_role_key = canonical_digest(wrong_role_envelope)
                    wrong_role_body["idempotency_key"] = wrong_role_key
                else:
                    wrong_role_body, wrong_role_key = self.proposal_body(
                        execution, sequence, event_type, wrong_role_inner
                    )
                    wrong_role_body["author_role"] = "reader"
                    wrong_role_envelope = {
                        "contract": "adaptive-factory.execution-proposal/v1",
                        "task_id": execution.lease.task_id,
                        "run_id": execution.lease.run_id,
                        "packet_digest": execution.packet_digest,
                        "fence": execution.lease.fence,
                        "author_role": "reader",
                        "sequence": sequence,
                        "event_type": event_type,
                        "body": wrong_role_inner,
                    }
                    wrong_role_key = canonical_digest(wrong_role_envelope)
                    wrong_role_body["idempotency_key"] = wrong_role_key
                with self.subTest(kind=kind, boundary="role"):
                    self.assertFalse(
                        self.direct_propose(
                            cursor,
                            execution,
                            sequence,
                            kind,
                            wrong_role_body,
                            wrong_role_key,
                        )
                    )
                with self.subTest(kind=kind, boundary="positive"):
                    self.assertTrue(
                        self.direct_propose(cursor, execution, sequence, kind, body, key)
                    )
                    self.assertTrue(
                        self.direct_propose(cursor, execution, sequence, kind, body, key)
                    )
                collision = dict(body, idempotency_key="0" * 64)
                self.assertFalse(
                    self.direct_propose(
                        cursor, execution, sequence, kind, collision, "0" * 64
                    )
                )
                connection.commit()
            after_terminal, after_key = self.proposal_body(
                execution,
                5,
                "note.proposed",
                {"note_type": "finding", "body": "late", "evidence": []},
            )
            self.assertFalse(
                self.direct_propose(cursor, execution, 5, "note", after_terminal, after_key)
            )

    def test_direct_runtime_enforces_capabilities_and_per_kind_limits(self):
        import psycopg

        _task, execution = self.claim_execution(
            "direct-proposal-policy", capabilities=["cancellation"]
        )
        cases = (
            (
                "note",
                "note.proposed",
                {"note_type": "finding", "body": "bounded", "evidence": []},
            ),
            (
                "artifact",
                "artifact.proposed",
                {
                    "author_role": "writer",
                    "artifact_class": "patch",
                    "path": "factory/src/result.patch",
                    "sha256": "e" * 64,
                    "size_bytes": 12,
                    "media_type": "text/x-diff",
                    "artifact_attestation_digest": "f" * 64,
                },
            ),
            (
                "usage",
                "usage.reported",
                {
                    "author_role": "writer",
                    "provider_call_id": "provider-call-1",
                    "price_table_digest": "f" * 64,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "reasoning_tokens": 0,
                    "cost_usd_micros": 0,
                    "output_bytes": 0,
                },
            ),
            (
                "terminal",
                "run.completed",
                {
                    "author_role": "writer",
                    "terminal_type": "run.completed",
                    "summary": "complete",
                    "failure_class": None,
                    "reason": None,
                    "diagnostic": None,
                },
            ),
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            for kind, event_type, inner in cases:
                body, key = self.proposal_body(execution, 1, event_type, inner)
                with self.subTest(kind=kind):
                    self.assertFalse(
                        self.direct_propose(cursor, execution, 1, kind, body, key)
                    )

    def test_terminal_failure_reason_bound_matches_python_and_sql(self):
        import psycopg

        _task, execution = self.claim_execution(
            "terminal-reason-bound", capabilities=["structured_output"]
        )
        cases = (
            (
                "run.failed",
                {"failure_class": "protocol", "diagnostic": "x" * 4097},
                {
                    "author_role": "writer",
                    "terminal_type": "run.failed",
                    "summary": "protocol: " + "x" * 4097,
                    "failure_class": "protocol",
                    "reason": None,
                    "diagnostic": "x" * 4097,
                },
            ),
            (
                "run.needs_human",
                {"reason": "x" * 4097, "diagnostic": "bounded"},
                {
                    "author_role": "writer",
                    "terminal_type": "run.needs_human",
                    "summary": "x" * 4097 + ": bounded",
                    "failure_class": None,
                    "reason": "x" * 4097,
                    "diagnostic": "bounded",
                },
            ),
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            for event_type, payload, inner in cases:
                body, key = self.proposal_body(
                    execution, 1, event_type, inner
                )
                with self.subTest(event_type=event_type, boundary="sql"):
                    self.assertFalse(
                        self.direct_propose(
                            cursor, execution, 1, "terminal", body, key
                        )
                    )
                connection.rollback()
                with self.subTest(event_type=event_type, boundary="python"), \
                        self.assertRaisesRegex(BrokerError, "terminal_too_large"):
                    self.service.commit_execution_proposal(
                        execution.lease,
                        packet_digest=execution.packet_digest,
                        sequence=1,
                        event_type=event_type,
                        payload=payload,
                        actor=WORKER,
                    )
        valid = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.needs_human",
            payload={"reason": "review", "diagnostic": "bounded"},
            actor=WORKER,
        )
        result = FactoryService(
            self.store, snapshot_broker=TrustedSnapshotBroker()
        ).finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
        )
        self.assertEqual(result.terminal_proposal_digest, valid.idempotency_key)
        self.assertEqual(result.failure_reason, "review")

    def test_result_carried_terminal_text_is_nfc_without_c0_controls(self):
        import psycopg

        _task, execution = self.claim_execution(
            "terminal-result-text-canonical", capabilities=["structured_output"]
        )
        cases = (
            (
                "run.failed",
                {"failure_class": "protocol", "diagnostic": "line1\nline2"},
                "protocol",
                None,
                "line1\nline2",
            ),
            (
                "run.failed",
                {"failure_class": "protocol", "diagnostic": "e\u0301"},
                "protocol",
                None,
                "e\u0301",
            ),
            (
                "run.needs_human",
                {"reason": "line1\nline2", "diagnostic": "bounded"},
                None,
                "line1\nline2",
                "bounded",
            ),
            (
                "run.needs_human",
                {"reason": "e\u0301", "diagnostic": "bounded"},
                None,
                "e\u0301",
                "bounded",
            ),
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            for event_type, payload, failure_class, reason, diagnostic in cases:
                inner = {
                    "author_role": "writer",
                    "terminal_type": event_type,
                    "summary": (
                        f"{failure_class}: {diagnostic}"
                        if failure_class is not None
                        else f"{reason}: {diagnostic}"
                    ),
                    "failure_class": failure_class,
                    "reason": reason,
                    "diagnostic": diagnostic,
                }
                body, key = self.proposal_body(execution, 1, event_type, inner)
                with self.subTest(event_type=event_type, payload=payload, boundary="sql"):
                    self.assertFalse(
                        self.direct_propose(
                            cursor, execution, 1, "terminal", body, key
                        )
                    )
                connection.rollback()
                with self.subTest(event_type=event_type, payload=payload, boundary="python"), \
                        self.assertRaisesRegex(BrokerError, "terminal_text"):
                    self.service.commit_execution_proposal(
                        execution.lease,
                        packet_digest=execution.packet_digest,
                        sequence=1,
                        event_type=event_type,
                        payload=payload,
                        actor=WORKER,
                    )
        valid = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.failed",
            payload={"failure_class": "protocol", "diagnostic": "canonical"},
            actor=WORKER,
        )
        result = FactoryService(
            self.store, snapshot_broker=TrustedSnapshotBroker()
        ).finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
        )
        self.assertEqual(result.terminal_proposal_digest, valid.idempotency_key)
        self.assertEqual(result.failure_reason, "canonical")

    def test_direct_runtime_rejects_terminal_text_empty_at_python_sql_boundary(self):
        import psycopg

        _task, execution = self.claim_execution(
            "direct-empty-terminal", capabilities=["structured_output"]
        )
        cases = (
            (
                "run.completed",
                {
                    "author_role": "writer",
                    "terminal_type": "run.completed",
                    "summary": "",
                    "failure_class": None,
                    "reason": None,
                    "diagnostic": None,
                },
            ),
            (
                "run.failed",
                {
                    "author_role": "writer",
                    "terminal_type": "run.failed",
                    "summary": "protocol: ",
                    "failure_class": "protocol",
                    "reason": None,
                    "diagnostic": "",
                },
            ),
            (
                "run.needs_human",
                {
                    "author_role": "writer",
                    "terminal_type": "run.needs_human",
                    "summary": ": bounded",
                    "failure_class": None,
                    "reason": "",
                    "diagnostic": "bounded",
                },
            ),
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            for event_type, inner in cases:
                body, key = self.proposal_body(execution, 1, event_type, inner)
                with self.subTest(event_type=event_type):
                    self.assertFalse(
                        self.direct_propose(
                            cursor, execution, 1, "terminal", body, key
                        )
                    )

    def test_service_terminal_redaction_remains_sql_canonical(self):
        _task, execution = self.claim_execution(
            "terminal-redaction-parity", capabilities=["structured_output"]
        )
        proposal = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.needs_human",
            payload={
                "reason": "Authorization=fixture-secret",
                "diagnostic": "bounded detail",
            },
            actor=WORKER,
            idempotency_key="e" * 64,
        )
        self.assertEqual(
            proposal.summary, f"{proposal.reason}: {proposal.diagnostic}"
        )
        self.assertNotIn("fixture-secret", proposal.summary)

    def test_maximum_ascii_and_multibyte_notes_fit_closed_proposal_envelope(self):
        _task, execution = self.claim_execution(
            "proposal-envelope-boundary", capabilities=["notes"]
        )
        values = ("x" * 65_536, "é" * 32_768)
        for sequence, body in enumerate(values, 1):
            proposal = self.service.commit_execution_proposal(
                execution.lease,
                packet_digest=execution.packet_digest,
                sequence=sequence,
                event_type="note.proposed",
                payload={"note_type": "finding", "body": body, "evidence": []},
                actor=WORKER,
                idempotency_key=format(sequence + 4, "x") * 64,
            )
            self.assertEqual(proposal.body, body)

    def test_runtime_and_attestor_effective_roles_are_mutually_isolated(self):
        import psycopg

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute("SET LOCAL ROLE factory_runtime")
            cursor.execute(
                """SELECT current_user,
                has_function_privilege(
                  current_user,'factory.execution_record_artifact_attestation(jsonb)','EXECUTE'),
                has_table_privilege(
                  current_user,'factory.execution_artifact_attestations','SELECT'),
                has_table_privilege(
                  current_user,'factory.execution_artifact_attestations','INSERT'),
                has_function_privilege(
                  current_user,
                  'factory.execution_propose(uuid,uuid,text,bigint,character,character,bigint,character,text,jsonb)',
                  'EXECUTE')"""
            )
            self.assertEqual(
                cursor.fetchone(), ("factory_runtime", False, False, False, True)
            )
            cursor.execute("RESET ROLE")
            cursor.execute("SET LOCAL ROLE factory_artifact_attestor")
            cursor.execute(
                """SELECT current_user,
                has_function_privilege(
                  current_user,'factory.execution_record_artifact_attestation(jsonb)','EXECUTE'),
                has_function_privilege(
                  current_user,
                  'factory.execution_propose(uuid,uuid,text,bigint,character,character,bigint,character,text,jsonb)',
                  'EXECUTE'),
                has_function_privilege(
                  current_user,
                  'factory.execution_proposal_context(uuid,uuid,text,bigint,character,character)',
                  'EXECUTE'),
                has_table_privilege(
                  current_user,'factory.execution_artifact_attestations','SELECT'),
                has_table_privilege(
                  current_user,'factory.execution_artifact_attestations','INSERT')"""
            )
            self.assertEqual(
                cursor.fetchone(),
                ("factory_artifact_attestor", True, False, False, False, False),
            )

    def test_capability_roles_reject_a_second_inbound_login_member(self):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        extra_login = f"factory_exec_extra_{os.getpid()}"
        with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
            connection.execute(
                sql.SQL("CREATE ROLE {} LOGIN NOINHERIT PASSWORD {}").format(
                    sql.Identifier(extra_login),
                    sql.Literal("local-extra-capability-password"),
                )
            )
        try:
            for role, readiness in (
                ("factory_runtime", self.runtime_store().readiness),
                (
                    "factory_artifact_attestor",
                    self.attestor_store().readiness,
                ),
            ):
                with self.subTest(role=role), psycopg.connect(
                    DATABASE_URL, autocommit=True
                ) as connection:
                    connection.execute(
                        sql.SQL("GRANT {} TO {}").format(
                            sql.Identifier(role), sql.Identifier(extra_login)
                        )
                    )
                try:
                    extra_url = make_conninfo(
                        **{
                            **conninfo_to_dict(DATABASE_URL),
                            "user": extra_login,
                            "password": "local-extra-capability-password",
                        }
                    )
                    attacker_readiness = (
                        PostgresFactoryStore(extra_url).readiness
                        if role == "factory_runtime"
                        else PostgresArtifactAttestationStore(extra_url).readiness
                    )
                    for rejected in (readiness, attacker_readiness):
                        with self.assertRaisesRegex(
                            StoreError, "capability role is not isolated"
                        ):
                            rejected()
                finally:
                    with psycopg.connect(
                        DATABASE_URL, autocommit=True
                    ) as connection:
                        connection.execute(
                            sql.SQL("REVOKE {} FROM {}").format(
                                sql.Identifier(role), sql.Identifier(extra_login)
                            )
                        )
                self.assertEqual(
                    readiness()["database_role"], role
                )
            with psycopg.connect(
                DATABASE_URL
            ) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT
                    (SELECT count(*) FROM factory.command_results),
                    (SELECT count(*) FROM factory.execution_artifact_attestations),
                    (SELECT count(*) FROM factory.execution_recovery_jobs)"""
                )
                self.assertEqual(cursor.fetchone(), (0, 0, 0))
        finally:
            with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
                connection.execute(
                    sql.SQL("DROP ROLE IF EXISTS {}").format(
                        sql.Identifier(extra_login)
                    )
                )

    def test_existing_attestor_role_cannot_gain_login_or_membership(self):
        import psycopg
        from psycopg import sql

        parent = "factory_slice03_unsafe_parent"
        with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
            connection.execute("ALTER ROLE factory_artifact_attestor LOGIN")
        try:
            with self.assertRaises(RoleSafetyError):
                self.migrate(DATABASE_URL)
        finally:
            with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
                connection.execute("ALTER ROLE factory_artifact_attestor NOLOGIN")

        with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
            connection.execute(sql.SQL("CREATE ROLE {}").format(sql.Identifier(parent)))
            connection.execute(
                sql.SQL("GRANT {} TO factory_artifact_attestor").format(
                    sql.Identifier(parent)
                )
            )
        try:
            with self.assertRaises(RoleSafetyError):
                self.migrate(DATABASE_URL)
        finally:
            with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
                connection.execute(
                    sql.SQL("REVOKE {} FROM factory_artifact_attestor").format(
                        sql.Identifier(parent)
                    )
                )
                connection.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(parent)))

    def test_separate_runtime_and_attestor_logins_survive_upgrade_and_attest(self):
        from getzilla_factory.admin import bootstrap_local

        readiness = bootstrap_local(
            DATABASE_URL,
            self.runtime_login,
            self.runtime_password,
            self.runtime_url,
            artifact_attestor_login=self.attestor_login,
            artifact_attestor_password=self.attestor_password,
            artifact_attestor_url=self.attestor_url,
        )
        from getzilla_factory.migrations import discover_migrations

        self.assertEqual(readiness["database_role"], "factory_runtime")
        self.assertEqual(
            readiness["schema_version"], len(discover_migrations())
        )
        self.assertEqual(
            readiness["artifact_attestor_database_role"],
            "factory_artifact_attestor",
        )
        attestor_store = self.attestor_store()
        self.assertEqual(
            attestor_store.readiness(),
            {
                "session_user": self.attestor_login,
                "database_role": "factory_artifact_attestor",
            },
        )
        _task, execution = self.claim_execution(
            "dedicated-attestor-login", capabilities=["artifacts"]
        )
        values = {
            "artifact_class": "patch",
            "path": "factory/src/result.patch",
            "sha256": "e" * 64,
            "size_bytes": 12,
            "media_type": "text/x-diff",
        }
        attestation = self.artifact_attestation(execution, 1, values)
        self.assertEqual(
            attestor_store.record_artifact_attestation(attestation), attestation
        )

    def test_bootstrap_rejects_partial_attestor_configuration_before_provisioning(self):
        import psycopg
        from getzilla_factory.admin import BootstrapError, bootstrap_local
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        runtime_login = "factory_partial_runtime"
        attestor_login = "factory_partial_attestor"
        runtime_url = make_conninfo(
            **{
                **conninfo_to_dict(DATABASE_URL),
                "user": runtime_login,
                "password": "local-partial-runtime-password",
            }
        )
        with self.assertRaisesRegex(
            BootstrapError, "complete artifact attestor configuration"
        ):
            bootstrap_local(
                DATABASE_URL,
                runtime_login,
                "local-partial-runtime-password",
                runtime_url,
                artifact_attestor_login=attestor_login,
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT rolname FROM pg_roles WHERE rolname=ANY(%s)",
                ([runtime_login, attestor_login],),
            )
            self.assertEqual(cursor.fetchall(), [])

    def test_attestor_proposal_probes_use_bounded_partial_and_sequence_indexes(self):
        import psycopg

        def index_names(plan):
            names = set()
            if isinstance(plan, dict):
                if "Index Name" in plan:
                    names.add(plan["Index Name"])
                for value in plan.values():
                    names.update(index_names(value))
            elif isinstance(plan, list):
                for value in plan:
                    names.update(index_names(value))
            return names

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_get_functiondef('factory.execution_record_artifact_attestation(jsonb)'::regprocedure)"
            )
            definition = cursor.fetchone()[0].lower()
            self.assertNotIn("count(*) from factory.execution_proposals", definition)
            self.assertNotIn("bool_or(", definition)
            self.assertIn("order by producer_sequence desc", definition)
            self.assertIn("limit 1", definition)
            cursor.execute("SET LOCAL enable_seqscan=off")
            cursor.execute(
                "EXPLAIN (FORMAT JSON) SELECT 1 FROM factory.execution_proposals "
                "WHERE run_id=%s AND proposal_kind='terminal'",
                (uuid.uuid4(),),
            )
            terminal_plan = cursor.fetchone()[0]
            cursor.execute(
                "EXPLAIN (FORMAT JSON) SELECT producer_sequence "
                "FROM factory.execution_proposals WHERE run_id=%s "
                "ORDER BY producer_sequence DESC LIMIT 1",
                (uuid.uuid4(),),
            )
            sequence_plan = cursor.fetchone()[0]
        self.assertIn("execution_proposals_one_terminal", index_names(terminal_plan))
        self.assertIn(
            "execution_proposals_run_id_producer_sequence_key",
            index_names(sequence_plan),
        )

    def test_direct_claim_rejects_actor_owner_mismatch_before_connect_or_mutation(self):
        import psycopg

        task = self.submit("claim-actor-owner-boundary")
        request = ClaimRequest(
            "different-worker", RunRole.WRITER, (task.repository_id,), 60
        )
        calls = []
        original_connect = self.store._connect

        def forbidden_connect():
            calls.append("connect")
            raise AssertionError("claim connected before validating worker owner")

        self.store._connect = forbidden_connect
        try:
            with self.assertRaisesRegex(StoreError, "claim owner must match worker actor"):
                self.store.claim(
                    request,
                    WORKER,
                    NOW,
                    idempotency_key="f" * 64,
                )
        finally:
            self.store._connect = original_connect
        self.assertEqual(calls, [])
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT state,current_run_id,current_fence FROM factory.tasks WHERE task_id=%s",
                (task.task_id,),
            )
            self.assertEqual(cursor.fetchone(), ("queued", None, None))
            cursor.execute("SELECT count(*) FROM factory.runs WHERE task_id=%s", (task.task_id,))
            self.assertEqual(cursor.fetchone()[0], 0)
            cursor.execute(
                "SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                ("f" * 64,),
            )
            self.assertEqual(cursor.fetchone()[0], 0)

    def test_attestor_invalid_uuid_and_bigint_are_bounded_rejections(self):
        import psycopg

        request = {
            "contract_version": 1,
            "task_id": "00000000-0000-0000-0000-000000000001",
            "run_id": "00000000-0000-0000-0000-000000000002",
            "repository_id": "owner/repository",
            "packet_digest": "a" * 64,
            "workspace_handle": "workspace:" + "b" * 64,
            "producer_sequence": 1,
            "fence": 1,
            "author_role": "writer",
            "artifact_class": "patch",
            "path": "factory/src/result.patch",
            "sha256": "c" * 64,
            "size_bytes": 1,
            "media_type": "text/plain",
            "source": "trusted_workspace_broker",
            "artifact_attestation_digest": "d" * 64,
        }
        cases = (
            {**request, "task_id": "00000000-0000-0000-0000-00000000000-"},
            {**request, "fence": 9_999_999_999_999_999_999},
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute("SET LOCAL ROLE factory_artifact_attestor")
            for invalid in cases:
                with self.subTest(invalid=invalid):
                    cursor.execute(
                        "SELECT factory.execution_record_artifact_attestation(%s::jsonb)",
                        (json.dumps(invalid, sort_keys=True, separators=(",", ":")),),
                    )
                    self.assertIsNone(cursor.fetchone()[0])
            cursor.execute("RESET ROLE")
            cursor.execute("SELECT count(*) FROM factory.execution_artifact_attestations")
            self.assertEqual(cursor.fetchone()[0], 0)

    def test_schema14_populated_execution_upgrades_forward_to_canonical_finalize(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("upgrade")
        try:
            task, execution, note, store = self.populate_schema14_execution(
                database_url, proposal_kind="note"
            )
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                before_functions = self.replaced_execution_function_metadata(cursor)
            applied = self.migrate(database_url)
            self.assertEqual(
                [(item.version, item.name) for item in applied],
                [(item.version, item.name) for item in discover_migrations() if item.version >= 15],
            )
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    (SELECT count(*) FROM factory.execution_packets),
                    (SELECT count(*) FROM factory.execution_manifests),
                    (SELECT count(*) FROM factory.execution_proposals),
                    to_regprocedure('factory.execution_record_artifact_attestation(jsonb)')
                      IS NOT NULL,
                    (SELECT count(*) FROM factory.execution_metric_counters),
                    (SELECT execution_claimed=0 AND stage_prepared=0
                       AND proposal_note=0 AND recovery_claimed=0
                     FROM factory.execution_metric_counters WHERE singleton)
                    FROM factory.schema_migrations"""
                )
                self.assertEqual(
                    cursor.fetchone(), (len(discover_migrations()), 1, 1, 1, True, 1, True)
                )
                after_functions = self.replaced_execution_function_metadata(cursor)
                propose_name = next(
                    name for name in before_functions
                    if name.startswith("execution_propose(")
                )
                v1_propose_name = propose_name.replace(
                    "execution_propose(", "execution_propose_v1(", 1
                )
                self.assertEqual(
                    {name: metadata for name, metadata in after_functions.items()
                     if name != propose_name and name != v1_propose_name},
                    {name: metadata for name, metadata in before_functions.items()
                     if name != propose_name},
                )
                self.assertEqual(
                    after_functions[v1_propose_name], before_functions[propose_name]
                )
                for metadata in before_functions.values():
                    _oid, security_definer, config, runtime, attestor, public = metadata
                    self.assertTrue(security_definer)
                    self.assertEqual(config, ["search_path=pg_catalog, factory"])
                    self.assertTrue(runtime)
                    self.assertFalse(attestor)
                    self.assertFalse(public)
                _oid, security_definer, config, runtime, attestor, public = after_functions[propose_name]
                self.assertTrue(security_definer)
                self.assertEqual(config, ["search_path=pg_catalog, factory"])
                self.assertTrue(runtime)
                self.assertFalse(attestor)
                self.assertFalse(public)
                cursor.execute(
                    """SELECT conname FROM pg_constraint
                    WHERE conrelid='factory.workspace_results'::regclass
                      AND conname=ANY(%s) ORDER BY conname""",
                    (
                        [
                            "workspace_results_run_manifest_digest_fkey",
                            "workspace_results_run_id_terminal_proposal_digest_fkey",
                            "workspace_results_run_manifest_digest_run_id_fkey",
                            "workspace_results_terminal_proposal_fkey",
                        ],
                    ),
                )
                self.assertEqual(
                    [row[0] for row in cursor.fetchall()],
                    [
                        "workspace_results_run_id_terminal_proposal_digest_fkey",
                        "workspace_results_run_manifest_digest_fkey",
                        "workspace_results_run_manifest_digest_run_id_fkey",
                        "workspace_results_terminal_proposal_fkey",
                    ],
                )
                cursor.execute(
                    """SELECT conname FROM pg_constraint
                    WHERE conname=ANY(%s) ORDER BY conname""",
                    (
                        [
                            "execution_proposals_body_check",
                            "execution_proposals_canonical_body_check",
                            "workspace_results_workspace_snapshot_digest_key",
                        ],
                    ),
                )
                self.assertEqual(
                    [row[0] for row in cursor.fetchall()],
                    ["execution_proposals_canonical_body_check"],
                )
            self.assertEqual(self.migrate(database_url), ())
            service = FactoryService(store)
            terminal = service.commit_execution_proposal(
                execution.lease,
                packet_digest=execution.packet_digest,
                sequence=2,
                event_type="run.needs_human",
                payload={"reason": "upgrade", "diagnostic": "canonical finalize"},
                actor=WORKER,
            )
            result = FactoryService(
                store, snapshot_broker=TrustedSnapshotBroker()
            ).finalize_execution(
                execution.lease,
                packet_digest=execution.packet_digest,
                actor=WORKER,
            )
            self.assertEqual(result.terminal_proposal_digest, terminal.idempotency_key)
            self.assertEqual(result.note_manifest_digest, workspace_evidence_digest(
                "notes", [note.idempotency_key]
            ))
            self.assertEqual(store.get_task(task.task_id).status.value, "needs_human")
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT proposal_terminal,stage_needs_human
                    FROM factory.execution_metric_counters WHERE singleton"""
                )
                self.assertEqual(cursor.fetchone(), (1, 1))
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_schema14_upgrade_rejects_rogue_inbound_capability_member_atomically(self):
        import psycopg
        from psycopg import sql

        database_url, admin_url = self.create_schema14_database(
            "rogue_inbound_member"
        )
        rogue_login = f"factory_upgrade_rogue_{os.getpid()}"
        try:
            _task, _execution, _note, _store = self.populate_schema14_execution(
                database_url, proposal_kind="note"
            )
            with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
                connection.execute(
                    sql.SQL("CREATE ROLE {} LOGIN NOINHERIT PASSWORD {}").format(
                        sql.Identifier(rogue_login),
                        sql.Literal("local-upgrade-rogue-password"),
                    )
                )
                connection.execute(
                    sql.SQL("GRANT factory_runtime TO {}").format(
                        sql.Identifier(rogue_login)
                    )
                )
            try:
                with self.assertRaisesRegex(
                    RoleSafetyError, "role membership boundary is unsafe"
                ):
                    self.migrate(database_url)
                with psycopg.connect(
                    database_url
                ) as connection, connection.cursor() as cursor:
                    cursor.execute(
                        """SELECT max(version),
                        to_regclass('factory.execution_recovery_jobs'),
                        (SELECT count(*) FROM factory.execution_packets),
                        (SELECT count(*) FROM factory.execution_manifests),
                        (SELECT count(*) FROM factory.execution_proposals)
                        FROM factory.schema_migrations"""
                    )
                    self.assertEqual(cursor.fetchone(), (14, None, 1, 1, 1))
            finally:
                with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
                    connection.execute(
                        sql.SQL("REVOKE factory_runtime FROM {}").format(
                            sql.Identifier(rogue_login)
                        )
                    )
                    connection.execute(
                        sql.SQL("DROP ROLE IF EXISTS {}").format(
                            sql.Identifier(rogue_login)
                        )
                    )
            self.assertEqual(
                [item.version for item in self.migrate(database_url)],
                [item.version for item in discover_migrations() if item.version >= 15],
            )
        finally:
            with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
                connection.execute(
                    sql.SQL("DROP ROLE IF EXISTS {}").format(
                        sql.Identifier(rogue_login)
                    )
                )
            self.drop_disposable_database(database_url, admin_url)

    def populate_prefix_semantic_lifecycle(self, database_url, *, schema_version):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo
        from getzilla_factory.admin import (
            provision_semantic_adjudicator_login,
            provision_semantic_coordinator_login,
            provision_semantic_validator_login,
        )
        from factory.tests.test_postgres_integration import PostgresFactoryTests

        # Reuse the real execution/semantic fixture without running its all-version
        # setUpClass migrator or changing its global database. Every login is a
        # disposable capability-specific identity in this prefix database.
        fixture_owner = PostgresFactoryTests(methodName="runTest")
        fixture_owner.store = self.runtime_store(database_url)
        fixture_owner.service = FactoryService(fixture_owner.store)

        def drop_login(login):
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))

        for capability, provision in (
            ("coordinator", provision_semantic_coordinator_login),
            ("validator", provision_semantic_validator_login),
            ("adjudicator", provision_semantic_adjudicator_login),
        ):
            nonce = uuid.uuid4().hex[:12]
            login = f"factory_prefix_{capability}_{nonce}"
            password = f"local-prefix-test-{nonce}"
            provision(database_url, login, password)
            self.addCleanup(drop_login, login)
            setattr(fixture_owner, f"semantic_{capability}_url",
                    make_conninfo(database_url, user=login, password=password))
        historical_claim = (mock.patch.object(fixture_owner.store, '_is_killed', side_effect=_pre_revision_is_killed)
                            if schema_version < 26 else nullcontext())
        with historical_claim:
            fixture = fixture_owner.semantic_repair_fixture(
                namespace="prefix-semantic", source_id="prefix-semantic", result_head_sha="4" * 40,
                database_url=database_url,
            )
        coordinator = PostgresSemanticCoordinatorStore(fixture_owner.semantic_coordinator_url)
        repair_request = fixture_owner.semantic_repair_request(fixture)
        repaired = coordinator.request_repair(
            fixture["task"].task_id, repair_request, idempotency_key="a" * 64
        )
        self.assertEqual(repaired.decision, "repair")
        escalated = coordinator.request_repair(
            fixture["task"].task_id,
            replace(repair_request, expected_fence=repair_request.expected_fence+1),
            idempotency_key="b" * 64,
        )
        self.assertEqual((escalated.decision, escalated.reason), ("needs_human", "stale_fence"))

    def create_populated_current_prefix(self, *, packaged=None):
        import psycopg

        packaged = discover_migrations() if packaged is None else packaged
        self.assertGreater(len(packaged), 18)
        database_url, _admin_url = self.create_schema14_database(
            "current_prefix", register_cleanup=True
        )
        _task, execution, _note, store = self.populate_schema14_execution(
            database_url, proposal_kind="note"
        )
        with psycopg.connect(database_url) as connection:
            for migration in packaged[14:-1]:
                connection.execute(migration.sql)
                connection.execute(
                    "INSERT INTO factory.schema_migrations(version,name,sha256) "
                    "VALUES (%s,%s,%s)",
                    (migration.version, migration.name, migration.sha256),
                )
        # Release the historical running execution through the existing terminal
        # flow before admitting the semantic fixture; retain its real note rows.
        FactoryService(store).commit_execution_proposal(
            execution.lease, packet_digest=execution.packet_digest, sequence=2,
            event_type="run.needs_human", payload={"reason": "upgrade", "diagnostic": "prefix fixture"},
            actor=WORKER,
        )
        FactoryService(store, snapshot_broker=TrustedSnapshotBroker()).finalize_execution(
            execution.lease, packet_digest=execution.packet_digest, actor=WORKER,
        )
        self.populate_prefix_semantic_lifecycle(database_url, schema_version=packaged[-2].version)
        before = self.current_prefix_snapshot(database_url)
        self.assertEqual(
            [row[:3] for row in before["ledger"]],
            [(item.version, item.name, item.sha256) for item in packaged[:-1]],
        )
        for name, function in before["functions"].items():
            self.assertEqual(before["privileges"][name], (True, False, False, False))
            self.assertTrue(function[3])  # SECURITY DEFINER
            self.assertEqual(function[4], ["search_path=pg_catalog, factory"])
        for rows in before["rows"].values():
            self.assertGreaterEqual(len(rows), 1)
        if packaged[-1].version in (21, 22):
            probe = ("semantic_bind_repair_child(NULL,NULL)" if packaged[-1].version == 21
                     else "semantic_plan_repair(NULL,NULL,NULL,NULL)")
            with psycopg.connect(database_url) as connection:
                connection.execute("SET LOCAL ROLE factory_semantic_coordinator")
                self.assertIsNone(connection.execute(f"SELECT factory.{probe}").fetchone()[0])
        return database_url, packaged, before

    @staticmethod
    def current_prefix_snapshot(database_url):
        import psycopg
        from psycopg import sql

        with psycopg.connect(database_url) as connection:
            ledger = connection.execute(
                "SELECT version,name,sha256,applied_at "
                "FROM factory.schema_migrations ORDER BY version"
            ).fetchall()
            functions = {
                name: connection.execute(
                    """SELECT oid,proowner,
                ARRAY(SELECT acl::text FROM unnest(proacl) acl ORDER BY acl::text),
                prosecdef,proconfig,pg_get_functiondef(oid)
                FROM pg_proc WHERE oid=%s::regprocedure""", (signature,),
                ).fetchone()
                for name, signature in (
                    ("child", "factory.semantic_bind_repair_child(character,text)"),
                    ("plan", "factory.semantic_plan_repair(character,character,text,uuid)"),
                )
            }
            privileges = {
                name: connection.execute(
                    """SELECT
                has_function_privilege('factory_semantic_coordinator',%s,'EXECUTE'),
                has_function_privilege('factory_semantic_validator',%s,'EXECUTE'),
                has_function_privilege('factory_semantic_adjudicator',%s,'EXECUTE'),
                has_function_privilege('factory_runtime',%s,'EXECUTE')""",
                    (function[0],) * 4,
                ).fetchone()
                for name, function in functions.items()
            }
            rows = {
                table: connection.execute(sql.SQL(
                    "SELECT to_jsonb(t) FROM factory.{} t ORDER BY to_jsonb(t)::text"
                ).format(sql.Identifier(table))).fetchall()
                for table in (
                    "tasks", "accepted_intents", "runs", "execution_packets",
                    "execution_manifests", "execution_proposals",
                    "workspace_results", "semantic_subjects", "semantic_assignments",
                    "semantic_findings", "semantic_coverage", "semantic_verdicts",
                    "semantic_directives", "semantic_child_proposals", "semantic_escalations",
                    "semantic_command_results",
                )
            }
        return {"ledger": ledger, "functions": functions,
                "privileges": privileges, "rows": rows}

    def assert_current_prefix_upgraded(self, database_url, packaged, before, applied):
        self.assertEqual(applied, packaged[-1:])
        after = self.current_prefix_snapshot(database_url)
        self.assertEqual(
            [row[:3] for row in after["ledger"]],
            [(item.version, item.name, item.sha256) for item in packaged],
        )
        self.assertEqual(after["ledger"][:-1], before["ledger"])
        self.assertEqual(after["rows"], before["rows"])
        for name in before["functions"]:
            self.assertEqual(after["functions"][name][:5], before["functions"][name][:5])
        self.assertEqual(after["privileges"], before["privileges"])
        replacements = {
            "021_semantic_repair_child_rejection_reasons.sql":
                ("child", "semantic_bind_repair_child(NULL,NULL)", "repair_child_rejection"),
            "022_semantic_repair_plan_rejection_reasons.sql":
                ("plan", "semantic_plan_repair(NULL,NULL,NULL,NULL)", "repair_plan_rejection"),
        }
        if packaged[-1].name in replacements:
            import psycopg

            target, probe, channel = replacements[packaged[-1].name]
            self.assertNotEqual(after["functions"][target][5], before["functions"][target][5])
            for name in set(before["functions"]) - {target}:
                self.assertEqual(after["functions"][name], before["functions"][name])
            with psycopg.connect(database_url) as connection:
                connection.execute("SET LOCAL ROLE factory_semantic_coordinator")
                self.assertEqual(connection.execute(
                    f"SELECT factory.{probe}"
                ).fetchone()[0], {channel: "command_input_invalid"})
        self.assertEqual(self.migrate(database_url), ())
        self.assertEqual(self.current_prefix_snapshot(database_url), after)

    def test_populated_historical_prefix20_to21_preserves_child_upgrade_proof(self):
        historical = discover_migrations()[:21]
        database_url, packaged, before = self.create_populated_current_prefix(packaged=historical)
        # The historical migrator receives the actual immutable packaged001–021
        # resources, so it applies and records real021 without accidentally022.
        with mock.patch("getzilla_factory.migrations.discover_migrations", return_value=historical):
            self.assert_current_prefix_upgraded(
                database_url, packaged, before, self.migrate(database_url)
            )

    def test_populated_current_prefix_upgrade_rejects_real_ledger_drift(self):
        import psycopg

        database_url, packaged, before = self.create_populated_current_prefix()
        previous = packaged[-2]
        bad_digest = "0" * 64 if previous.sha256 != "0" * 64 else "1" * 64
        with psycopg.connect(database_url) as connection:
            connection.execute(
                "UPDATE factory.schema_migrations SET sha256=%s WHERE version=%s",
                (bad_digest, previous.version),
            )
        drifted = self.current_prefix_snapshot(database_url)
        with self.assertRaisesRegex(MigrationError, f"migration drift at version {previous.version}"):
            self.migrate(database_url)
        self.assertEqual(self.current_prefix_snapshot(database_url), drifted)
        with psycopg.connect(database_url) as connection:
            connection.execute(
                "UPDATE factory.schema_migrations SET sha256=%s WHERE version=%s",
                (previous.sha256, previous.version),
            )
        self.assertEqual(self.current_prefix_snapshot(database_url), before)
        self.assert_current_prefix_upgraded(
            database_url, packaged, before, self.migrate(database_url)
        )

    def current_prefix_advisory_contention(self, *, release_after_observation):
        import psycopg
        from psycopg.conninfo import make_conninfo

        database_url, packaged, before = self.create_populated_current_prefix()
        application = f"current-prefix-{uuid.uuid4().hex}"
        worker_url = make_conninfo(
            database_url, application_name=application, connect_timeout=5
        )
        outcome = []

        def migrate():
            try:
                outcome.append(self.migrate(worker_url))
            except Exception as error:
                outcome.append(error)

        # These sessions contend on the migrator's actual advisory lock, not
        # a supposed ACCESS EXCLUSIVE lock held by a function invocation.
        with psycopg.connect(database_url) as blocker, psycopg.connect(
            database_url, autocommit=True, options="-c statement_timeout=3000"
        ) as observer:
            blocker.execute("SELECT pg_advisory_xact_lock(%s)", (ADVISORY_LOCK_KEY,))
            blocker_pid = blocker.info.backend_pid
            worker = threading.Thread(target=migrate, daemon=True)
            started = time.monotonic()
            worker.start()
            try:
                deadline = started + 3
                while True:
                    waiting = observer.execute(
                        """SELECT a.pid FROM pg_stat_activity a
                        JOIN pg_locks l ON l.pid=a.pid
                        WHERE a.datname=current_database() AND a.application_name=%s
                          AND l.locktype='advisory' AND NOT l.granted
                          AND a.wait_event_type='Lock'
                          AND %s=ANY(pg_blocking_pids(a.pid))""",
                        (application, blocker_pid),
                    ).fetchone()
                    if waiting is not None:
                        break
                    self.assertTrue(worker.is_alive(), "migrator never waited on holder")
                    self.assertLess(time.monotonic(), deadline, "advisory wait not observed")
                    time.sleep(0.02)
                self.assertEqual(self.current_prefix_snapshot(database_url), before)
                if release_after_observation:
                    blocker.rollback()
                worker.join(timeout=12)
                self.assertFalse(worker.is_alive(), "migrator exceeded client watchdog")
                elapsed = time.monotonic() - started
                self.assertLess(elapsed, 15)
                self.assertEqual(len(outcome), 1)
                if release_after_observation:
                    if isinstance(outcome[0], Exception):
                        raise outcome[0]
                    self.assert_current_prefix_upgraded(
                        database_url, packaged, before, outcome[0]
                    )
                else:
                    self.assertIsInstance(outcome[0], psycopg.Error)
                    self.assertIn(outcome[0].sqlstate, {"57014", "55P03"})
                    self.assertGreaterEqual(elapsed, 4)
                    self.assertEqual(self.current_prefix_snapshot(database_url), before)
            finally:
                # Release before joining even on an assertion failure. Terminate
                # only this uniquely named worker if the watchdog was exceeded.
                blocker.rollback()
                try:
                    if worker.is_alive():
                        observer.execute(
                            """SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                            WHERE datname=current_database() AND application_name=%s""",
                            (application,),
                        )
                finally:
                    worker.join(timeout=10)
                    self.assertFalse(worker.is_alive(), "migration worker leaked")
            deadline = time.monotonic() + 3
            while observer.execute(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE datname=current_database() AND application_name=%s",
                (application,),
            ).fetchone()[0]:
                self.assertLess(time.monotonic(), deadline, "migration session leaked")
                time.sleep(0.02)
        if not release_after_observation:
            self.assert_current_prefix_upgraded(
                database_url, packaged, before, self.migrate(database_url)
            )

    def test_populated_current_prefix_advisory_wait_release_succeeds(self):
        self.current_prefix_advisory_contention(release_after_observation=True)

    def test_populated_current_prefix_advisory_timeout_rolls_back_and_retries(self):
        self.current_prefix_advisory_contention(release_after_observation=False)

    def test_populated_schema16_to_17_is_atomic_zero_epoch_and_forward_only(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("schema16_recovery")
        try:
            _task, _execution, _note, _store = self.populate_schema14_execution(
                database_url, proposal_kind="note"
            )
            packaged = discover_migrations()
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                for migration in packaged[14:16]:
                    cursor.execute(migration.sql)
                    cursor.execute(
                        "INSERT INTO factory.schema_migrations(version,name,sha256) "
                        "VALUES (%s,%s,%s)",
                        (migration.version, migration.name, migration.sha256),
                    )
                cursor.execute(
                    "CREATE TABLE factory.execution_metric_counters "
                    "(singleton boolean PRIMARY KEY)"
                )
            with self.assertRaises(psycopg.errors.DuplicateTable):
                self.migrate(database_url)
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    to_regclass('factory.execution_recovery_jobs'),
                    to_regclass('factory.execution_recovery_claims'),
                    to_regclass('factory.execution_recovery_outcomes'),
                    to_regclass('factory.execution_metric_counters') IS NOT NULL,
                    (SELECT count(*) FROM factory.execution_packets),
                    (SELECT count(*) FROM factory.execution_manifests),
                    (SELECT count(*) FROM factory.execution_proposals)
                    FROM factory.schema_migrations"""
                )
                self.assertEqual(
                    cursor.fetchone(), (16, None, None, None, True, 1, 1, 1)
                )
                cursor.execute("DROP TABLE factory.execution_metric_counters")
            applied = self.migrate(database_url)
            self.assertEqual(
                [(item.version, item.name) for item in applied],
                [(item.version, item.name) for item in discover_migrations() if item.version >= 17],
            )
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    (SELECT count(*) FROM factory.execution_packets),
                    (SELECT count(*) FROM factory.execution_manifests),
                    (SELECT count(*) FROM factory.execution_proposals),
                    (SELECT count(*) FROM factory.execution_metric_counters),
                    (SELECT execution_claimed=0 AND stage_prepared=0
                       AND proposal_note=0 AND recovery_claimed=0
                     FROM factory.execution_metric_counters WHERE singleton)
                    FROM factory.schema_migrations"""
                )
                self.assertEqual(cursor.fetchone(), (len(discover_migrations()), 1, 1, 1, 1, True))
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_schema14_expand_overlay_preserves_constraints_until_contract_phase(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("expand_contract")
        try:
            canonical = discover_migrations()[14]
            self.assertEqual(canonical.name, "015_execution_canonical_persistence.sql")
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(canonical.sql)
                cursor.execute(
                    """SELECT conname,pg_get_constraintdef(oid)
                    FROM pg_constraint
                    WHERE (conrelid='factory.execution_proposals'::regclass
                         AND conname IN (
                           'execution_proposals_body_check',
                           'execution_proposals_canonical_body_check'))
                       OR (conrelid='factory.workspace_results'::regclass
                         AND conname='workspace_results_workspace_snapshot_digest_key')"""
                )
                constraints = dict(cursor.fetchall())
                self.assertIn("65536", constraints["execution_proposals_body_check"])
                self.assertIn(
                    "1048576", constraints["execution_proposals_canonical_body_check"]
                )
                self.assertIn(
                    "workspace_results_workspace_snapshot_digest_key", constraints
                )
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_schema15_rejects_legacy_finalized_rows_before_any_ddl_or_release(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("legacy_result")
        try:
            task, execution, terminal, _store = self.populate_schema14_execution(
                database_url, proposal_kind="terminal"
            )
            legacy_body = {"legacy": True}
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                self.insert_schema14_legacy_result(
                    cursor, task, execution, terminal, legacy_body
                )
            with self.assertRaisesRegex(
                psycopg.Error, "refuses legacy finalized workspace rows"
            ):
                self.migrate(database_url)
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    (SELECT body FROM factory.workspace_results WHERE run_id=%s),
                    to_regprocedure('factory.execution_object_has_exact_keys(jsonb,text[])'),
                    EXISTS(SELECT 1 FROM information_schema.columns
                      WHERE table_schema='factory' AND table_name='workspace_results'
                        AND column_name='m4_status'),
                    t.state,r.released_at IS NULL,a.released_at IS NULL,
                    m.terminal_at IS NULL
                    FROM factory.schema_migrations versions
                    CROSS JOIN factory.tasks t
                    JOIN factory.runs r ON r.run_id=t.current_run_id
                    JOIN factory.capacity_allocations a ON a.run_id=r.run_id
                    JOIN factory.execution_manifests m ON m.run_id=r.run_id
                    WHERE t.task_id=%s GROUP BY t.state,r.released_at,a.released_at,
                      m.terminal_at""",
                    (execution.lease.run_id, task.task_id),
                )
                self.assertEqual(
                    cursor.fetchone(),
                    (14, legacy_body, None, False, "leased", True, True, True),
                )
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_schema14_terminal_without_result_upgrades_and_finalizes_canonically(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("terminal_window")
        try:
            task, execution, terminal, store = self.populate_schema14_execution(
                database_url, proposal_kind="terminal"
            )
            applied = self.migrate(database_url)
            self.assertEqual(
                [(item.version, item.name) for item in applied],
                [(item.version, item.name) for item in discover_migrations() if item.version >= 15],
            )
            result = FactoryService(
                store, snapshot_broker=TrustedSnapshotBroker()
            ).finalize_execution(
                execution.lease,
                packet_digest=execution.packet_digest,
                actor=WORKER,
            )
            self.assertEqual(result.terminal_proposal_digest, terminal.idempotency_key)
            self.assertEqual(result.terminal_stage, "needs_human")
            self.assertEqual(result.m4_status, "needs_human")
            self.assertEqual(store.get_task(task.task_id).status.value, "needs_human")
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    (SELECT count(*) FROM factory.workspace_results),
                    (SELECT bool_and(
                      body->>'workspace_result_digest'=trim(workspace_result_digest)
                      AND body->>'terminal_proposal_digest'=trim(terminal_proposal_digest)
                      AND body->>'m4_status'=m4_status)
                      FROM factory.workspace_results)
                    FROM factory.schema_migrations"""
                )
                self.assertEqual(cursor.fetchone(), (len(discover_migrations()), 1, True))
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_schema14_contract_phase_failure_rolls_back_the_expand_overlay(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("contract_rollback")
        try:
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """ALTER TABLE factory.execution_proposals
                    RENAME CONSTRAINT execution_proposals_body_check
                    TO execution_proposals_body_check_fixture"""
                )
            with self.assertRaises(psycopg.Error):
                self.migrate(database_url)
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    to_regclass('factory.execution_artifact_attestations'),
                    to_regprocedure('factory.execution_object_has_exact_keys(jsonb,text[])'),
                    EXISTS(SELECT 1 FROM information_schema.columns
                      WHERE table_schema='factory' AND table_name='workspace_results'
                        AND column_name='m4_status'),
                    EXISTS(SELECT 1 FROM pg_constraint
                      WHERE conrelid='factory.execution_proposals'::regclass
                        AND conname='execution_proposals_body_check_fixture')
                    FROM factory.schema_migrations"""
                )
                self.assertEqual(cursor.fetchone(), (14, None, None, False, True))
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_schema15_rejects_unattested_schema14_artifact_without_residue(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("legacy_artifact")
        try:
            _task, execution, artifact, _store = self.populate_schema14_execution(
                database_url, proposal_kind="artifact"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "refuses unattested legacy artifact proposals"
            ):
                self.migrate(database_url)
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    (SELECT proposal_kind FROM factory.execution_proposals
                      WHERE run_id=%s AND idempotency_key=%s),
                    to_regclass('factory.execution_artifact_attestations'),
                    to_regprocedure('factory.execution_object_has_exact_keys(jsonb,text[])'),
                    EXISTS(SELECT 1 FROM information_schema.columns
                      WHERE table_schema='factory' AND table_name='workspace_results'
                        AND column_name='m4_status')
                    FROM factory.schema_migrations""",
                    (execution.lease.run_id, artifact.idempotency_key),
                )
                self.assertEqual(cursor.fetchone(), (14, "artifact", None, None, False))
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_schema15_lock_gate_serializes_old_finalize_before_fresh_snapshot(self):
        import psycopg

        database_url, admin_url = self.create_schema14_database("legacy_race")
        try:
            task, execution, terminal, _store = self.populate_schema14_execution(
                database_url, proposal_kind="terminal"
            )
            migration = next(
                item for item in discover_migrations() if item.version == 15
            )
            self.assertEqual(migration.name, "015_execution_canonical_persistence.sql")
            legacy_body = {"legacy": "concurrent"}
            with psycopg.connect(database_url) as legacy_connection:
                with legacy_connection.cursor() as legacy_cursor:
                    self.insert_schema14_legacy_result(
                        legacy_cursor, task, execution, terminal, legacy_body
                    )

                def apply_with_short_lock_timeout():
                    with psycopg.connect(database_url) as connection:
                        with connection.transaction(), connection.cursor() as cursor:
                            cursor.execute("SET LOCAL lock_timeout='250ms'")
                            cursor.execute(migration.sql)

                with ThreadPoolExecutor(max_workers=1) as executor:
                    attempt = executor.submit(apply_with_short_lock_timeout)
                    with self.assertRaisesRegex(psycopg.Error, "lock timeout"):
                        attempt.result(timeout=2)
                with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                    cursor.execute(
                        """SELECT max(version),
                        to_regprocedure('factory.execution_object_has_exact_keys(jsonb,text[])'),
                        EXISTS(SELECT 1 FROM information_schema.columns
                          WHERE table_schema='factory' AND table_name='workspace_results'
                            AND column_name='m4_status')
                        FROM factory.schema_migrations"""
                    )
                    self.assertEqual(cursor.fetchone(), (14, None, False))
                legacy_connection.commit()
            with self.assertRaisesRegex(
                psycopg.Error, "refuses legacy finalized workspace rows"
            ):
                self.migrate(database_url)
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT max(version),(SELECT body FROM factory.workspace_results) "
                    "FROM factory.schema_migrations"
                )
                self.assertEqual(cursor.fetchone(), (14, legacy_body))
        finally:
            self.drop_disposable_database(database_url, admin_url)

    def test_finalize_atomically_derives_m4_failure_and_cross_binds_result_bundle(self):
        import psycopg

        task, execution = self.claim_execution(
            "finalize-derived-m4", capabilities=["structured_output"]
        )
        terminal = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.failed",
            payload={"failure_class": "validation", "diagnostic": "invalid output"},
            actor=WORKER,
            idempotency_key="1" * 64,
        )
        result = FactoryService(
            self.store, snapshot_broker=TrustedSnapshotBroker()
        ).finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
            idempotency_key="2" * 64,
        )
        self.assertEqual(
            (
                result.terminal_stage,
                result.terminal_proposal_digest,
                result.m4_status,
                result.failure_class,
                result.failure_reason,
            ),
            (
                "failed",
                terminal.idempotency_key,
                "needs_human",
                "validation",
                "invalid output",
            ),
        )
        self.assertEqual(self.store.get_task(task.task_id).status.value, "needs_human")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT r.released_at IS NOT NULL,a.released_at IS NOT NULL,
                w.body,w.m4_status,w.failure_class,w.failure_reason,
                trim(w.terminal_proposal_digest),w.terminal_proposal_kind
                FROM factory.runs r JOIN factory.capacity_allocations a USING(run_id)
                JOIN factory.workspace_results w USING(run_id) WHERE r.run_id=%s""",
                (execution.lease.run_id,),
            )
            released, capacity_released, body, status, failure, reason, digest, kind = (
                cursor.fetchone()
            )
            self.assertEqual(
                (released, capacity_released, status, failure, reason, digest, kind),
                (
                    True,
                    True,
                    "needs_human",
                    "validation",
                    "invalid output",
                    terminal.idempotency_key,
                    "terminal",
                ),
            )
            self.assertEqual(body, result.to_dict())
            cursor.execute(
                "UPDATE factory.workspace_results SET exact_head_sha=%s WHERE run_id=%s",
                ("0" * 40, execution.lease.run_id),
            )
        with self.assertRaises(StoreError):
            self.store.workspace_result(task.task_id, result.workspace_result_digest)

    def test_terminal_composite_persists_and_replays_all_outcomes_with_one_finalization(self):
        import psycopg

        variants = (
            (
                "completed",
                "run.completed",
                {"summary": "complete"},
                "ready_for_human",
                "completed",
                None,
                None,
            ),
            (
                "failed",
                "run.failed",
                {"failure_class": "validation", "diagnostic": "invalid output"},
                "needs_human",
                "failed",
                "validation",
                "invalid output",
            ),
            (
                "needs_human",
                "run.needs_human",
                {"reason": "review required", "diagnostic": "bounded detail"},
                "needs_human",
                "failed",
                None,
                "review required",
            ),
        )
        for index, (
            terminal_stage,
            event_type,
            payload,
            m4_status,
            run_state,
            failure_class,
            failure_reason,
        ) in enumerate(variants):
            with self.subTest(event_type=event_type):
                task, execution = self.claim_execution(
                    f"terminal-composite-{index}",
                    capabilities=(
                        ["structured_output", "usage"]
                        if terminal_stage == "completed"
                        else ["structured_output"]
                    ),
                )
                if terminal_stage == "completed":
                    usage_payload = {
                        "provider_call_id": f"terminal-composite-call-{index}",
                        "price_table_digest": "d" * 64,
                        "input_tokens": 10,
                        "output_tokens": 5,
                        "reasoning_tokens": 0,
                        "cost_usd_micros": 25,
                        "output_bytes": 20,
                    }
                    self.service.commit_execution_proposal(
                        execution.lease,
                        packet_digest=execution.packet_digest,
                        sequence=1,
                        event_type="usage.reported",
                        payload=usage_payload,
                        actor=WORKER,
                        idempotency_key=canonical_digest(
                            {"terminal-composite-usage-proposal": index}
                        ),
                    )
                    self.service.observe_usage(
                        execution.lease,
                        provider_call_id=usage_payload["provider_call_id"],
                        price_table_digest=usage_payload["price_table_digest"],
                        cost_usd_micros=usage_payload["cost_usd_micros"],
                        token_units=(
                            usage_payload["input_tokens"]
                            + usage_payload["output_tokens"]
                            + usage_payload["reasoning_tokens"]
                        ),
                        output_bytes=usage_payload["output_bytes"],
                        actor=WORKER,
                        idempotency_key=canonical_digest(
                            {"terminal-composite-usage": index}
                        ),
                    )
                    self.service.advance_execution(
                        execution.lease,
                        packet_digest=execution.packet_digest,
                        stage=ExecutionStage.RUNNING,
                        actor=WORKER,
                        idempotency_key=canonical_digest(
                            {"terminal-composite-stage": index, "stage": "running"}
                        ),
                    )
                    self.service.advance_execution(
                        execution.lease,
                        packet_digest=execution.packet_digest,
                        stage=ExecutionStage.COLLECTING,
                        actor=WORKER,
                        idempotency_key=canonical_digest(
                            {"terminal-composite-stage": index, "stage": "collecting"}
                        ),
                    )
                outer_key = canonical_digest({"terminal-composite": index})
                broker = RecordingSnapshotBroker(
                    unavailable_once=terminal_stage == "failed",
                    rendezvous=2 if terminal_stage == "completed" else 1,
                )
                service = FactoryService(self.store, snapshot_broker=broker)
                arguments = {
                    "packet_digest": execution.packet_digest,
                    "sequence": 2 if terminal_stage == "completed" else 1,
                    "event_type": event_type,
                    "payload": payload,
                    "actor": WORKER,
                    "idempotency_key": outer_key,
                    "correlation_id": f"terminal-composite-{index}",
                }
                if terminal_stage == "completed":
                    with ThreadPoolExecutor(max_workers=2) as executor:
                        futures = (
                            executor.submit(
                                service.commit_terminal_and_finalize,
                                execution.lease,
                                **arguments,
                            ),
                            executor.submit(
                                service.commit_terminal_and_finalize,
                                execution.lease,
                                **arguments,
                            ),
                        )
                        completions = tuple(
                            future.result(timeout=10) for future in futures
                        )
                    self.assertEqual(completions[0], completions[1])
                    completion = completions[0]
                    expected_broker_calls = 2
                else:
                    if terminal_stage == "failed":
                        with self.assertRaises(SnapshotBrokerUnavailable):
                            service.commit_terminal_and_finalize(
                                execution.lease, **arguments
                            )
                        with psycopg.connect(
                            DATABASE_URL
                        ) as connection, connection.cursor() as cursor:
                            cursor.execute(
                                "SELECT count(*) FROM factory.execution_proposals "
                                "WHERE run_id=%s AND proposal_kind='terminal'",
                                (execution.lease.run_id,),
                            )
                            self.assertEqual(cursor.fetchone()[0], 1)
                            cursor.execute(
                                "SELECT count(*) FROM factory.workspace_results WHERE run_id=%s",
                                (execution.lease.run_id,),
                            )
                            self.assertEqual(cursor.fetchone()[0], 0)
                        calls = broker.calls
                        with self.assertRaises(StoreError):
                            service.commit_terminal_and_finalize(
                                replace(
                                    execution.lease,
                                    fence=execution.lease.fence + 1,
                                ),
                                **arguments,
                            )
                        foreign = Actor(
                            "foreign-worker",
                            "worker",
                            WORKER.scopes,
                            WORKER.repositories,
                        )
                        with self.assertRaises(AuthorizationError):
                            service.commit_terminal_and_finalize(
                                execution.lease,
                                **{**arguments, "actor": foreign},
                            )
                        self.assertEqual(broker.calls, calls)
                    completion = service.commit_terminal_and_finalize(
                        execution.lease, **arguments
                    )
                    expected_broker_calls = 2 if terminal_stage == "failed" else 1
                replay = service.commit_terminal_and_finalize(
                    execution.lease, **arguments
                )
                self.assertEqual(replay, completion)
                self.assertEqual(broker.calls, expected_broker_calls)
                self.assertEqual(
                    (
                        completion.proposal.terminal_type,
                        completion.result.terminal_stage,
                        completion.result.m4_status,
                        completion.result.failure_class,
                        completion.result.failure_reason,
                    ),
                    (
                        event_type,
                        terminal_stage,
                        m4_status,
                        failure_class,
                        failure_reason,
                    ),
                )
                proposal_key = canonical_digest(
                    {
                        "contract": "adaptive-factory.execution-terminal-phase/v1",
                        "command": outer_key,
                        "phase": "proposal",
                    }
                )
                finalize_key = canonical_digest(
                    {
                        "contract": "adaptive-factory.execution-terminal-phase/v1",
                        "command": outer_key,
                        "phase": "finalize",
                    }
                )
                with psycopg.connect(
                    DATABASE_URL
                ) as connection, connection.cursor() as cursor:
                    cursor.execute(
                        """SELECT task.state,run.state,run.released_at IS NOT NULL,
                        allocation.released_at IS NOT NULL,manifest.stage,
                        result.terminal_stage,result.m4_status,result.failure_class,
                        result.failure_reason,
                        (SELECT count(*) FROM factory.execution_proposals proposal
                         WHERE proposal.run_id=run.run_id AND proposal.proposal_kind='terminal'),
                        (SELECT count(*) FROM factory.workspace_results workspace
                         WHERE workspace.run_id=run.run_id),
                        (SELECT count(*) FROM factory.execution_stage_events event
                         WHERE event.manifest_digest=manifest.manifest_digest
                           AND event.stage=%s),
                        (SELECT count(*) FROM factory.task_events event
                         WHERE event.task_id=task.task_id AND event.action='released'),
                        (SELECT count(*) FROM factory.audit_log audit
                         WHERE audit.run_id=run.run_id
                           AND audit.action='execution_finalize')
                        FROM factory.tasks task
                        JOIN factory.runs run ON run.task_id=task.task_id
                        JOIN factory.capacity_allocations allocation
                          ON allocation.run_id=run.run_id
                        JOIN factory.execution_manifests manifest
                          ON manifest.run_id=run.run_id
                        JOIN factory.workspace_results result ON result.run_id=run.run_id
                        WHERE task.task_id=%s""",
                        (terminal_stage, task.task_id),
                    )
                    self.assertEqual(
                        cursor.fetchone(),
                        (
                            m4_status,
                            run_state,
                            True,
                            True,
                            terminal_stage,
                            terminal_stage,
                            m4_status,
                            failure_class,
                            failure_reason,
                            1,
                            1,
                            1,
                            1,
                            1,
                        ),
                    )
                    cursor.execute(
                        "SELECT idempotency_key,action FROM factory.command_results "
                        "WHERE idempotency_key=ANY(%s) ORDER BY idempotency_key",
                        ([outer_key, proposal_key, finalize_key],),
                    )
                    self.assertEqual(
                        {row[0].strip(): row[1] for row in cursor.fetchall()},
                        {
                            outer_key: "execution_terminal_composite",
                            proposal_key: "execution_propose",
                            finalize_key: "execution_finalize",
                        },
                    )

    def test_terminal_outer_command_key_blocks_cross_route_reuse_and_corrupt_marker(self):
        import psycopg

        task, execution = self.claim_execution(
            "terminal-outer-note-first", capabilities=["notes", "structured_output"]
        )
        outer_key = canonical_digest({"terminal-outer-key": "note-first"})
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="note.proposed",
            payload={"note_type": "finding", "body": "safe", "evidence": []},
            actor=WORKER,
            idempotency_key=outer_key,
        )
        broker = RecordingSnapshotBroker()
        service = FactoryService(self.store, snapshot_broker=broker)
        with self.assertRaises(StoreError):
            service.commit_terminal_and_finalize(
                execution.lease,
                packet_digest=execution.packet_digest,
                sequence=2,
                event_type="run.completed",
                payload={"summary": "complete"},
                actor=WORKER,
                idempotency_key=outer_key,
            )
        self.assertEqual(broker.calls, 0)
        self.service.cancel(
            task.task_id,
            reason="release note-first collision fixture",
            idempotency_key=canonical_digest(
                {"terminal-outer-key": "note-first-cleanup"}
            ),
            actor=OPERATOR,
            now=NOW,
        )

        _task, execution = self.claim_execution(
            "terminal-outer-terminal-first", capabilities=["notes", "structured_output"]
        )
        outer_key = canonical_digest({"terminal-outer-key": "terminal-first"})
        unavailable = RecordingSnapshotBroker(unavailable_once=True)
        service = FactoryService(self.store, snapshot_broker=unavailable)
        terminal_arguments = {
            "packet_digest": execution.packet_digest,
            "sequence": 1,
            "event_type": "run.failed",
            "payload": {"failure_class": "validation", "diagnostic": "invalid"},
            "actor": WORKER,
            "idempotency_key": outer_key,
        }
        with self.assertRaises(SnapshotBrokerUnavailable):
            service.commit_terminal_and_finalize(execution.lease, **terminal_arguments)
        with self.assertRaises(StoreError):
            self.service.commit_execution_proposal(
                execution.lease,
                packet_digest=execution.packet_digest,
                sequence=2,
                event_type="note.proposed",
                payload={"note_type": "finding", "body": "late", "evidence": []},
                actor=WORKER,
                idempotency_key=outer_key,
            )
        self.assertEqual(unavailable.calls, 1)
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.command_results SET result='{}'::jsonb "
                "WHERE idempotency_key=%s",
                (outer_key,),
            )
        with self.assertRaises(IntegrityError):
            service.commit_terminal_and_finalize(execution.lease, **terminal_arguments)
        self.assertEqual(unavailable.calls, 1)

    def test_terminal_outer_marker_stale_fence_is_counted_before_any_mutation(self):
        import psycopg

        task, execution = self.claim_execution(
            "terminal-outer-stale-fence", capabilities=["structured_output"]
        )
        broker = RecordingSnapshotBroker()
        service = FactoryService(self.store, snapshot_broker=broker)
        outer_key = canonical_digest({"terminal-outer-key": "stale-fence"})
        with psycopg.connect(DATABASE_URL) as connection:
            before_fence = connection.execute(
                "SELECT fence_rejected FROM factory.metric_counters"
            ).fetchone()[0]
        try:
            with self.assertRaises(FenceError):
                service.commit_terminal_and_finalize(
                    replace(
                        execution.lease,
                        fence=execution.lease.fence + 1,
                    ),
                    packet_digest=execution.packet_digest,
                    sequence=1,
                    event_type="run.completed",
                    payload={"summary": "complete"},
                    actor=WORKER,
                    idempotency_key=outer_key,
                    correlation_id="terminal-outer-stale-fence",
                )
            with psycopg.connect(
                DATABASE_URL
            ) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT fence_rejected,
                    (SELECT count(*) FROM factory.command_results
                     WHERE idempotency_key=%s),
                    (SELECT count(*) FROM factory.execution_proposals WHERE run_id=%s),
                    (SELECT count(*) FROM factory.workspace_results WHERE run_id=%s)
                    FROM factory.metric_counters""",
                    (outer_key, execution.lease.run_id, execution.lease.run_id),
                )
                self.assertEqual(
                    cursor.fetchone(), (before_fence + 1, 0, 0, 0)
                )
            self.assertEqual(broker.calls, 0)
        finally:
            self.service.cancel(
                task.task_id,
                reason="release stale-fence fixture",
                idempotency_key=canonical_digest(
                    {"terminal-outer-key": "stale-fence-cleanup"}
                ),
                actor=OPERATOR,
                now=NOW,
            )

    def test_direct_forged_finalize_and_injected_audit_failure_roll_back_everything(self):
        import psycopg
        from unittest.mock import patch

        task, execution = self.claim_execution(
            "forged-finalize-rollback", capabilities=["structured_output"]
        )
        terminal = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.failed",
            payload={"failure_class": "validation", "diagnostic": "invalid output"},
            actor=WORKER,
        )
        snapshot = TrustedSnapshotBroker().snapshot(
            self.store.workspace_snapshot_request(
                execution.lease, execution.packet_digest
            )
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT trim(manifest_digest) FROM factory.execution_manifests "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            manifest_digest = cursor.fetchone()[0]
        result = WorkspaceResultV1.from_facts(
            {
                "contract_version": 1,
                "task_id": execution.lease.task_id,
                "run_id": execution.lease.run_id,
                "task_packet_digest": execution.packet_digest,
                "run_manifest_digest": manifest_digest,
                "exact_head_sha": snapshot.result_head_sha,
                "workspace_snapshot_digest": snapshot.workspace_snapshot_digest,
                "terminal_stage": "failed",
                "terminal_proposal_digest": terminal.idempotency_key,
                "artifact_manifest_digest": workspace_evidence_digest("artifacts", []),
                "note_manifest_digest": workspace_evidence_digest("notes", []),
                "usage_evidence_digest": workspace_evidence_digest("usage", []),
                "diagnostics_digest": workspace_evidence_digest("diagnostics", []),
                "m4_status": "needs_human",
                "failure_class": "validation",
                "failure_reason": "invalid output",
            }
        )
        forged_result = result.to_dict()
        forged_result["artifact_manifest_digest"] = "f" * 64
        forged_result["workspace_result_digest"] = "e" * 64
        unknown_snapshot = snapshot.to_dict()
        unknown_snapshot["unknown"] = 1
        missing_result = result.to_dict()
        missing_result.pop("m4_status")
        null_result = result.to_dict()
        null_result["workspace_result_digest"] = None
        fractional_snapshot = snapshot.to_dict()
        fractional_snapshot["diff_lines"] = 1.5
        direct_cases = (
            (snapshot.to_dict(), forged_result, forged_result["workspace_result_digest"]),
            (unknown_snapshot, result.to_dict(), result.workspace_result_digest),
            (snapshot.to_dict(), missing_result, result.workspace_result_digest),
            (snapshot.to_dict(), null_result, result.workspace_result_digest),
            (fractional_snapshot, result.to_dict(), result.workspace_result_digest),
            (None, result.to_dict(), result.workspace_result_digest),
            (snapshot.to_dict(), None, result.workspace_result_digest),
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute("SET ROLE factory_runtime")
            for direct_snapshot, direct_result, direct_digest in direct_cases:
                cursor.execute(
                    "SELECT factory.execution_finalize_commit("
                    "%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)",
                    (
                        execution.lease.task_id,
                        execution.lease.run_id,
                        execution.lease.owner,
                        execution.lease.fence,
                        execution.lease.packet_digest,
                        execution.packet_digest,
                        direct_digest,
                        psycopg.types.json.Jsonb(direct_snapshot),
                        psycopg.types.json.Jsonb(direct_result),
                    ),
                )
                self.assertFalse(cursor.fetchone()[0])
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT t.state,r.released_at IS NULL,a.released_at IS NULL,
                at.finished_at IS NULL,m.terminal_at IS NULL,
                (SELECT count(*) FROM factory.workspace_results WHERE run_id=r.run_id),
                (SELECT count(*) FROM factory.task_events WHERE task_id=t.task_id),
                (SELECT count(*) FROM factory.audit_log WHERE task_id=t.task_id),
                (SELECT count(*) FROM factory.execution_stage_events e
                  WHERE e.manifest_digest=m.manifest_digest)
                FROM factory.tasks t JOIN factory.runs r ON r.run_id=t.current_run_id
                JOIN factory.capacity_allocations a ON a.run_id=r.run_id
                JOIN factory.attempts at ON at.run_id=r.run_id
                JOIN factory.execution_manifests m ON m.run_id=r.run_id
                WHERE t.task_id=%s""",
                (task.task_id,),
            )
            before = cursor.fetchone()
        self.assertEqual(before[:6], ("leased", True, True, True, True, 0))

        finalizer = FactoryService(self.store, snapshot_broker=TrustedSnapshotBroker())
        with patch.object(
            self.store, "_audit", side_effect=RuntimeError("injected audit failure")
        ):
            with self.assertRaisesRegex(RuntimeError, "injected audit failure"):
                finalizer.finalize_execution(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    actor=WORKER,
                )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT t.state,r.released_at IS NULL,a.released_at IS NULL,
                at.finished_at IS NULL,m.terminal_at IS NULL,
                (SELECT count(*) FROM factory.workspace_results WHERE run_id=r.run_id),
                (SELECT count(*) FROM factory.task_events WHERE task_id=t.task_id),
                (SELECT count(*) FROM factory.audit_log WHERE task_id=t.task_id),
                (SELECT count(*) FROM factory.execution_stage_events e
                  WHERE e.manifest_digest=m.manifest_digest)
                FROM factory.tasks t JOIN factory.runs r ON r.run_id=t.current_run_id
                JOIN factory.capacity_allocations a ON a.run_id=r.run_id
                JOIN factory.attempts at ON at.run_id=r.run_id
                JOIN factory.execution_manifests m ON m.run_id=r.run_id
                WHERE t.task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(cursor.fetchone(), before)

        successful = finalizer.finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
        )
        self.assertEqual(successful.workspace_result_digest, result.workspace_result_digest)
        self.assertEqual(self.store.get_task(task.task_id).status.value, "needs_human")
        self.assertEqual(
            canonical_digest({"failure": "validation"}),
            self._attempt_failure_digest(execution.lease.run_id),
        )

    @staticmethod
    def _attempt_failure_digest(run_id: str) -> str | None:
        import psycopg

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT trim(failure_digest) FROM factory.attempts WHERE run_id=%s",
                (run_id,),
            )
            return cursor.fetchone()[0]

    def test_sql_canonical_json_matches_python_for_nested_priced_usage_keys(self):
        import psycopg

        payload = {
            "usage": [{
                "cached_input_usd_micros_per_million": 250_000,
                "cache_write_usd_micros_per_million": 500_000,
                "cached_input_tokens": 3,
                "cache_write_tokens": 5,
                "é": "café",
                "z": {},
                "A": [],
            }],
        }
        with psycopg.connect(DATABASE_URL) as connection:
            row = connection.execute(
                "SELECT factory.execution_canonical_json(%s::jsonb)",
                (json.dumps(payload),),
            ).fetchone()
        self.assertEqual(row[0].encode("utf-8"), canonical_json(payload))

    def test_completed_finalize_accepts_v2_usage_with_both_cache_components(self):
        import psycopg

        _task, execution = self.claim_execution(
            "finalize-priced-usage", capabilities=["structured_output", "usage"]
        )
        table = PriceTableV1(1, 1_000_000, 2_000_000, 3_000_000, 250_000, 500_000)
        usage = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="usage.reported",
            payload={
                "provider_call_id": "finalize-v2-call",
                "price_table": table.to_dict(),
                "price_table_digest": price_table_digest(table),
                "input_tokens": 10,
                "output_tokens": 4,
                "reasoning_tokens": 2,
                "cached_input_tokens": 3,
                "cache_write_tokens": 5,
                "output_bytes": 20,
            },
            actor=WORKER,
            protocol_version=PROTOCOL_VERSION_V2,
        )
        self.assertEqual((usage.total_tokens, usage.cost_usd_micros), (24, 26))
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=2,
            event_type="run.completed",
            payload={"summary": "complete"},
            actor=WORKER,
        )
        for stage in (ExecutionStage.RUNNING, ExecutionStage.COLLECTING):
            self.service.advance_execution(
                execution.lease, packet_digest=execution.packet_digest, stage=stage, actor=WORKER,
            )
        finalizer = FactoryService(self.store, snapshot_broker=TrustedSnapshotBroker())
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.usage_observations SET cached_input_tokens=5, cache_write_tokens=3 "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        with self.assertRaises(StoreError):
            finalizer.finalize_execution(
                execution.lease, packet_digest=execution.packet_digest, actor=WORKER,
            )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.usage_observations SET cached_input_tokens=3, cache_write_tokens=5 "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        result = finalizer.finalize_execution(
            execution.lease, packet_digest=execution.packet_digest, actor=WORKER,
        )
        self.assertEqual(result.m4_status, "ready_for_human")
        self.assertEqual(
            result.usage_evidence_digest,
            workspace_evidence_digest("usage", [usage.idempotency_key]),
        )

    def test_completed_finalize_requires_exact_authoritative_usage_pair(self):
        import psycopg

        task, execution = self.claim_execution(
            "finalize-usage-binding", capabilities=["structured_output", "usage"]
        )
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="usage.reported",
            payload={
                "provider_call_id": "provider-call-1",
                "price_table_digest": "f" * 64,
                "input_tokens": 2,
                "output_tokens": 3,
                "reasoning_tokens": 5,
                "cost_usd_micros": 7,
                "output_bytes": 11,
            },
            actor=WORKER,
        )
        self.service.observe_usage(
            execution.lease,
            provider_call_id="provider-call-1",
            price_table_digest="f" * 64,
            cost_usd_micros=7,
            token_units=10,
            output_bytes=11,
            actor=WORKER,
        )
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=2,
            event_type="run.completed",
            payload={"summary": "complete"},
            actor=WORKER,
        )
        for stage in ("running", "collecting"):
            self.service.advance_execution(
                execution.lease,
                packet_digest=execution.packet_digest,
                stage=ExecutionStage(stage),
                actor=WORKER,
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "UPDATE factory.usage_observations SET output_bytes=12 WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        finalizer = FactoryService(self.store, snapshot_broker=TrustedSnapshotBroker())
        with self.assertRaises(StoreError):
            finalizer.finalize_execution(
                execution.lease, packet_digest=execution.packet_digest, actor=WORKER
            )
        self.assertEqual(self.store.get_task(task.task_id).status.value, "leased")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "UPDATE factory.usage_observations SET output_bytes=11 WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        result = finalizer.finalize_execution(
            execution.lease, packet_digest=execution.packet_digest, actor=WORKER
        )
        self.assertEqual(result.m4_status, "ready_for_human")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT trim(idempotency_key) FROM factory.execution_proposals "
                "WHERE run_id=%s AND proposal_kind='usage'",
                (execution.lease.run_id,),
            )
            usage_digest = cursor.fetchone()[0]
        self.assertEqual(
            result.usage_evidence_digest,
            workspace_evidence_digest("usage", [usage_digest]),
        )

    def test_finalize_requires_exact_consumed_artifact_attestation(self):
        import psycopg

        task, execution = self.claim_execution(
            "finalize-artifact-binding",
            capabilities=["artifacts", "structured_output"],
        )
        service = FactoryService(
            self.store,
            artifact_broker=TrustedArtifactBroker(),
            artifact_attestation_store=self.attestor_store(),
        )
        artifact = service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="artifact.proposed",
            payload={
                "artifact_class": "patch",
                "path": "factory/src/result.patch",
                "sha256": "e" * 64,
                "size_bytes": 12,
                "media_type": "text/x-diff",
            },
            actor=WORKER,
        )
        service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=2,
            event_type="run.needs_human",
            payload={"reason": "review", "diagnostic": "artifact ready"},
            actor=WORKER,
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "UPDATE factory.execution_artifact_attestations SET path=%s "
                "WHERE run_id=%s",
                ("factory/src/other.patch", execution.lease.run_id),
            )
        finalizer = FactoryService(self.store, snapshot_broker=TrustedSnapshotBroker())
        with self.assertRaises(StoreError):
            finalizer.finalize_execution(
                execution.lease,
                packet_digest=execution.packet_digest,
                actor=WORKER,
            )
        self.assertEqual(self.store.get_task(task.task_id).status.value, "leased")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM factory.workspace_results WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone()[0], 0)
            cursor.execute(
                "UPDATE factory.execution_artifact_attestations SET path=%s "
                "WHERE run_id=%s",
                ("factory/src/result.patch", execution.lease.run_id),
            )
        result = finalizer.finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
        )
        self.assertEqual(result.m4_status, "needs_human")
        self.assertEqual(
            result.artifact_manifest_digest,
            workspace_evidence_digest("artifacts", [artifact.idempotency_key]),
        )

    def test_needs_human_finalize_preserves_reservation_as_accounting_blocked(self):
        import psycopg

        task, execution = self.claim_execution(
            "finalize-needs-human-reservation", capabilities=["structured_output"]
        )
        reservation_id = self.service.reserve_budget(
            execution.lease,
            cost_usd_micros=11,
            token_units=13,
            wall_seconds=17,
            reason_digest="a" * 64,
            idempotency_key="b" * 64,
            actor=WORKER,
        )
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.needs_human",
            payload={
                "reason": "operator review",
                "diagnostic": "reservation needs reconciliation",
            },
            actor=WORKER,
        )
        result = FactoryService(
            self.store, snapshot_broker=TrustedSnapshotBroker()
        ).finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
        )
        self.assertEqual(result.m4_status, "needs_human")
        self.assertIsNone(
            self.service.claim(
                owner=WORKER.actor_id,
                role=RunRole.WRITER,
                repositories=(task.repository_id,),
                lease_seconds=60,
                actor=WORKER,
                now=NOW,
            )
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT t.state,t.accounting_blocked,t.cost_reserved_micros,
                t.tokens_reserved,t.wall_reserved_seconds,t.current_run_id,t.current_fence,
                r.released_at IS NOT NULL,a.released_at IS NOT NULL,
                reservation.released_at IS NULL
                FROM factory.tasks t JOIN factory.runs r ON r.task_id=t.task_id
                JOIN factory.capacity_allocations a ON a.run_id=r.run_id
                JOIN factory.budget_reservations reservation ON reservation.run_id=r.run_id
                WHERE t.task_id=%s AND reservation.reservation_id=%s""",
                (task.task_id, reservation_id),
            )
            self.assertEqual(
                cursor.fetchone(),
                (
                    "needs_human",
                    True,
                    11,
                    13,
                    17,
                    None,
                    None,
                    True,
                    True,
                    True,
                ),
            )

    def test_retryable_finalize_uses_persisted_zero_one_two_retry_limits(self):
        import psycopg

        for retry_limit, expected_statuses in (
            (0, ("dead",)),
            (1, ("retry", "dead")),
            (2, ("retry", "retry", "dead")),
        ):
            with self.subTest(infrastructure_retries=retry_limit):
                payload = valid_intake()
                payload["request_id"] = f"request-finalize-retries-{retry_limit}"
                payload["source_id"] = f"finalize-retries-{retry_limit}"
                payload["m0_authority"]["observed_at"] = NOW.isoformat()
                payload["limits"]["infrastructure_retries"] = retry_limit
                task = self.service.intake(payload, actor=OPERATOR, now=NOW).task
                selection = self.selection(capabilities=["structured_output"])
                execution_service = FactoryService(
                    self.store, execution_registry=trusted_registry(selection)
                )
                finalizer = FactoryService(
                    self.store, snapshot_broker=TrustedSnapshotBroker()
                )
                run_ids = []
                for attempt_no, expected_status in enumerate(expected_statuses, 1):
                    execution = execution_service.claim_execution(
                        owner=WORKER.actor_id,
                        role=RunRole.WRITER,
                        repositories=(task.repository_id,),
                        lease_seconds=60,
                        selection=selection,
                        actor=WORKER,
                        now=NOW,
                        idempotency_key=f"{retry_limit}{attempt_no}" * 32,
                    )
                    self.assertIsNotNone(execution)
                    run_ids.append(execution.lease.run_id)
                    self.service.commit_execution_proposal(
                        execution.lease,
                        packet_digest=execution.packet_digest,
                        sequence=1,
                        event_type="run.failed",
                        payload={
                            "failure_class": "database_unavailable",
                            "diagnostic": f"attempt {attempt_no}",
                        },
                        actor=WORKER,
                    )
                    result = finalizer.finalize_execution(
                        execution.lease,
                        packet_digest=execution.packet_digest,
                        actor=WORKER,
                    )
                    self.assertEqual(result.m4_status, expected_status)
                    self.assertEqual(
                        result.failure_class, "database_unavailable"
                    )
                    self.assertEqual(
                        self.store.get_task(task.task_id).status.value,
                        expected_status,
                    )
                with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
                    cursor.execute(
                        """SELECT count(*),bool_and(at.attempt_no BETWEEN 1 AND %s),
                        bool_and(at.failure_class='database_unavailable'),
                        bool_and(at.finished_at IS NOT NULL),
                        bool_and(r.released_at IS NOT NULL),
                        bool_and(a.released_at IS NOT NULL)
                        FROM factory.attempts at JOIN factory.runs r USING(run_id)
                        JOIN factory.capacity_allocations a USING(run_id)
                        WHERE at.task_id=%s""",
                        (len(expected_statuses), task.task_id),
                    )
                    self.assertEqual(
                        cursor.fetchone(),
                        (len(expected_statuses), True, True, True, True, True),
                    )
                    cursor.execute(
                        """SELECT current_run_id,current_fence,infrastructure_retries,
                        (SELECT count(*) FROM factory.workspace_results w
                          WHERE w.task_id=t.task_id)
                        FROM factory.tasks t WHERE task_id=%s""",
                        (task.task_id,),
                    )
                    self.assertEqual(
                        cursor.fetchone(),
                        (None, None, retry_limit, len(run_ids)),
                    )

    def test_failed_finalize_forces_accounting_recovery_for_block_or_residual_counters(self):
        import psycopg

        cases = (
            (0, True, 0, 0, 0),
            (0, False, 1, 0, 0),
            (1, False, 0, 1, 0),
            (2, False, 0, 0, 1),
        )
        for case_no, (
            retry_limit,
            blocked,
            reserved_cost,
            reserved_tokens,
            reserved_wall,
        ) in enumerate(cases, 1):
            with self.subTest(
                infrastructure_retries=retry_limit,
                blocked=blocked,
                reserved=(reserved_cost, reserved_tokens, reserved_wall),
            ):
                payload = valid_intake()
                payload["request_id"] = f"request-finalize-accounting-{case_no}"
                payload["source_id"] = f"finalize-accounting-recovery-{case_no}"
                payload["m0_authority"]["observed_at"] = NOW.isoformat()
                payload["limits"]["infrastructure_retries"] = retry_limit
                task = self.service.intake(payload, actor=OPERATOR, now=NOW).task
                selection = self.selection(capabilities=["structured_output"])
                execution = FactoryService(
                    self.store, execution_registry=trusted_registry(selection)
                ).claim_execution(
                    owner=WORKER.actor_id,
                    role=RunRole.WRITER,
                    repositories=(task.repository_id,),
                    lease_seconds=60,
                    selection=selection,
                    actor=WORKER,
                    now=NOW,
                )
                with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
                    cursor.execute(
                        """UPDATE factory.tasks SET accounting_blocked=%s,
                        cost_reserved_micros=%s,tokens_reserved=%s,wall_reserved_seconds=%s
                        WHERE task_id=%s""",
                        (
                            blocked,
                            reserved_cost,
                            reserved_tokens,
                            reserved_wall,
                            task.task_id,
                        ),
                    )
                self.service.commit_execution_proposal(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    sequence=1,
                    event_type="run.failed",
                    payload={
                        "failure_class": "database_unavailable",
                        "diagnostic": "residual accounting",
                    },
                    actor=WORKER,
                )
                result = FactoryService(
                    self.store, snapshot_broker=TrustedSnapshotBroker()
                ).finalize_execution(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    actor=WORKER,
                )
                self.assertEqual(result.m4_status, "needs_human")
                self.assertIsNone(
                    self.service.claim(
                        owner=WORKER.actor_id,
                        role=RunRole.WRITER,
                        repositories=(task.repository_id,),
                        lease_seconds=60,
                        actor=WORKER,
                        now=NOW,
                    )
                )
                with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
                    cursor.execute(
                        """SELECT t.state,t.accounting_blocked,t.cost_reserved_micros,
                        t.tokens_reserved,t.wall_reserved_seconds,t.current_run_id,
                        r.released_at IS NOT NULL,a.released_at IS NOT NULL,
                        (SELECT count(*) FROM factory.budget_reservations reservation
                          WHERE reservation.task_id=t.task_id
                            AND reservation.released_at IS NULL)
                        FROM factory.tasks t JOIN factory.runs r ON r.task_id=t.task_id
                        JOIN factory.capacity_allocations a ON a.run_id=r.run_id
                        WHERE t.task_id=%s""",
                        (task.task_id,),
                    )
                    self.assertEqual(
                        cursor.fetchone(),
                        (
                            "needs_human",
                            True,
                            reserved_cost,
                            reserved_tokens,
                            reserved_wall,
                            None,
                            True,
                            True,
                            0,
                        ),
                    )

    def test_legacy_release_residual_accounting_cannot_create_unclaimable_retry(self):
        import psycopg

        task = self.submit("legacy-release-residual-accounting")
        grant = self.service.claim(
            owner=WORKER.actor_id,
            role=RunRole.WRITER,
            repositories=(task.repository_id,),
            lease_seconds=60,
            actor=WORKER,
            now=NOW,
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "UPDATE factory.tasks SET tokens_reserved=1 WHERE task_id=%s",
                (task.task_id,),
            )
        self.assertEqual(
            self.service.release(
                grant,
                outcome="worker_lost",
                actor=WORKER,
                now=NOW,
            ).value,
            "needs_human",
        )
        self.assertIsNone(
            self.service.claim(
                owner=WORKER.actor_id,
                role=RunRole.WRITER,
                repositories=(task.repository_id,),
                lease_seconds=60,
                actor=WORKER,
                now=NOW,
            )
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT state,accounting_blocked,tokens_reserved,current_run_id,
                (SELECT count(*) FROM factory.budget_reservations reservation
                  WHERE reservation.task_id=t.task_id AND reservation.released_at IS NULL)
                FROM factory.tasks t WHERE task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(cursor.fetchone(), ("needs_human", True, 1, None, 0))

    def test_supported_usage_overflow_cannot_finalize_an_unclaimable_retry(self):
        import psycopg

        task, execution = self.claim_execution(
            "finalize-supported-accounting-overflow",
            capabilities=["structured_output"],
        )
        self.service.reserve_budget(
            execution.lease,
            cost_usd_micros=1,
            token_units=1,
            wall_seconds=1,
            reason_digest="a" * 64,
            idempotency_key="b" * 64,
            actor=WORKER,
        )
        with self.assertRaisesRegex(StoreError, "accounting blocked"):
            self.service.observe_usage(
                execution.lease,
                provider_call_id="overflow-call",
                price_table_digest="c" * 64,
                cost_usd_micros=25_000_001,
                token_units=0,
                output_bytes=0,
                actor=WORKER,
                idempotency_key="d" * 64,
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT accounting_blocked,cost_reserved_micros,tokens_reserved,
                wall_reserved_seconds,
                (SELECT count(*) FROM factory.budget_reservations reservation
                  WHERE reservation.task_id=t.task_id AND reservation.released_at IS NULL)
                FROM factory.tasks t WHERE task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(cursor.fetchone(), (True, 0, 0, 0, 0))
        self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.failed",
            payload={
                "failure_class": "database_unavailable",
                "diagnostic": "after accounting overflow",
            },
            actor=WORKER,
        )
        result = FactoryService(
            self.store, snapshot_broker=TrustedSnapshotBroker()
        ).finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
        )
        self.assertEqual(result.m4_status, "needs_human")
        self.assertEqual(self.store.get_task(task.task_id).status.value, "needs_human")
        self.assertIsNone(
            self.service.claim(
                owner=WORKER.actor_id,
                role=RunRole.WRITER,
                repositories=(task.repository_id,),
                lease_seconds=60,
                actor=WORKER,
                now=NOW,
            )
        )

    def test_normal_service_path_persists_all_four_closed_proposals(self):
        _task, execution = self.claim_execution(
            "service-four-kind-proposals",
            capabilities=["artifacts", "notes", "structured_output", "usage"],
        )
        service = FactoryService(
            self.store,
            artifact_broker=TrustedArtifactBroker(),
            artifact_attestation_store=self.attestor_store(),
        )
        payloads = (
            (1, "note.proposed", {"note_type": "finding", "body": "bounded", "evidence": []}),
            (
                2,
                "artifact.proposed",
                {
                    "artifact_class": "patch",
                    "path": "factory/src/result.patch",
                    "sha256": "e" * 64,
                    "size_bytes": 12,
                    "media_type": "text/x-diff",
                },
            ),
            (
                3,
                "usage.reported",
                {
                    "provider_call_id": "provider-call-1",
                    "price_table_digest": "f" * 64,
                    "input_tokens": 2,
                    "output_tokens": 3,
                    "reasoning_tokens": 5,
                    "cost_usd_micros": 7,
                    "output_bytes": 11,
                },
            ),
            (4, "run.completed", {"summary": "complete"}),
        )
        proposals = []
        for sequence, event_type, payload in payloads:
            proposals.append(
                service.commit_execution_proposal(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    sequence=sequence,
                    event_type=event_type,
                    payload=payload,
                    actor=WORKER,
                    idempotency_key=str(sequence) * 64,
                )
            )
        replay = service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=4,
            event_type="run.completed",
            payload={"summary": "complete"},
            actor=WORKER,
            idempotency_key="4" * 64,
        )
        self.assertEqual(replay, proposals[-1])
        self.assertEqual(
            [type(proposal).__name__ for proposal in proposals],
            ["NoteProposal", "ArtifactProposal", "UsageProposal", "TerminalProposal"],
        )

    def test_direct_store_cannot_diverge_any_event_payload_from_persisted_proposal(self):
        import psycopg

        _task, execution = self.claim_execution(
            "direct-store-semantic-binding",
            capabilities=["artifacts", "notes", "structured_output", "usage"],
        )
        artifact_values = {
            "artifact_class": "patch",
            "path": "factory/src/result.patch",
            "sha256": "e" * 64,
            "size_bytes": 12,
            "media_type": "text/x-diff",
        }
        cases = (
            (
                "note.proposed",
                {"note_type": "finding", "body": "honest", "evidence": []},
                {"body": "forged"},
            ),
            ("artifact.proposed", artifact_values, {"path": "factory/src/forged.patch"}),
            (
                "usage.reported",
                {
                    "provider_call_id": "provider-call-1",
                    "price_table_digest": "f" * 64,
                    "input_tokens": 2,
                    "output_tokens": 3,
                    "reasoning_tokens": 5,
                    "cost_usd_micros": 7,
                    "output_bytes": 11,
                },
                {"output_bytes": 12},
            ),
            ("run.completed", {"summary": "honest"}, {"summary": "forged"}),
        )
        forged_command_keys = []
        for sequence, (event_type, payload, forged_fields) in enumerate(cases, 1):
            event = CanonicalEvent.from_payload(
                task_id=execution.lease.task_id,
                run_id=execution.lease.run_id,
                packet_digest=execution.packet_digest,
                sequence=sequence,
                event_type=event_type,
                payload=payload,
            )
            context = self.store.proposal_context(
                execution.lease, execution.packet_digest
            )
            attestation_digest = None
            if event_type == "artifact.proposed":
                attestation = self.artifact_attestation(
                    execution, sequence, artifact_values
                )
                self.attestor_store().record_artifact_attestation(attestation)
                attestation_digest = attestation.artifact_attestation_digest
            honest = ProposalBroker().accept(
                event,
                context,
                owner=execution.lease.owner,
                fence=execution.lease.fence,
                artifact_attestation_digest=attestation_digest,
            )
            forged = replace(honest, **forged_fields, idempotency_key="0" * 64)
            forged = replace(forged, idempotency_key=proposal_idempotency_key(forged))
            forged_command_key = format(sequence + 9, "x") * 64
            forged_command_keys.append(forged_command_key)
            with self.subTest(event_type=event_type), self.assertRaises(StoreError):
                self.store.commit_execution_proposal(
                    execution.lease,
                    forged,
                    WORKER,
                    event=event,
                    idempotency_key=forged_command_key,
                )
            self.store.commit_execution_proposal(
                execution.lease,
                honest,
                WORKER,
                event=event,
                idempotency_key=format(sequence, "x") * 64,
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM factory.execution_proposals WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone()[0], 4)
            cursor.execute(
                """SELECT count(*) FROM factory.command_results
                WHERE action='execution_propose' AND idempotency_key=ANY(%s)""",
                (forged_command_keys,),
            )
            self.assertEqual(cursor.fetchone()[0], 0)

    def test_exact_proposal_replay_survives_finalize_but_changed_or_new_commands_do_not(self):
        _task, execution = self.claim_execution(
            "proposal-replay-live-authority", capabilities=["structured_output"]
        )
        event = CanonicalEvent.from_payload(
            task_id=execution.lease.task_id,
            run_id=execution.lease.run_id,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.needs_human",
            payload={"reason": "review", "diagnostic": "bounded"},
        )
        proposal = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type=event.event_type,
            payload=dict(event.payload),
            actor=WORKER,
            idempotency_key="b" * 64,
        )
        self.assertEqual(
            self.store.execution_proposal_replay(
                execution.lease, event, WORKER, idempotency_key="b" * 64
            ),
            proposal,
        )
        FactoryService(
            self.store, snapshot_broker=TrustedSnapshotBroker()
        ).finalize_execution(
            execution.lease,
            packet_digest=execution.packet_digest,
            actor=WORKER,
            idempotency_key="c" * 64,
        )
        self.assertEqual(
            self.store.execution_proposal_replay(
                execution.lease, event, WORKER, idempotency_key="b" * 64
            ),
            proposal,
        )
        changed = CanonicalEvent.from_payload(
            task_id=execution.lease.task_id,
            run_id=execution.lease.run_id,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="run.needs_human",
            payload={"reason": "changed", "diagnostic": "bounded"},
        )
        with self.assertRaisesRegex(StoreError, "idempotency key reused"):
            self.store.execution_proposal_replay(
                execution.lease, changed, WORKER, idempotency_key="b" * 64
            )
        with self.assertRaises(FenceError):
            self.store.execution_proposal_replay(
                execution.lease, event, WORKER, idempotency_key="e" * 64
            )

    def test_concurrent_exact_artifact_replays_after_winner_finalizes_without_side_effects(self):
        _task, execution = self.claim_execution(
            "proposal-replay-finalize-barrier",
            capabilities=["artifacts", "structured_output"],
        )
        payload = {
            "artifact_class": "patch",
            "path": "factory/src/race.patch",
            "sha256": "e" * 64,
            "size_bytes": 12,
            "media_type": "text/x-diff",
        }
        replay_checked = threading.Event()
        resume = threading.Event()
        racing_store = self.runtime_store()
        original_replay = racing_store.execution_proposal_replay
        replay_calls = []

        def pausing_replay(*args, **kwargs):
            result = original_replay(*args, **kwargs)
            replay_calls.append(result)
            if len(replay_calls) == 1:
                self.assertIsNone(result)
                replay_checked.set()
                if not resume.wait(timeout=5):
                    raise AssertionError("proposal replay barrier timed out")
            return result

        racing_store.execution_proposal_replay = pausing_replay

        class ForbiddenArtifactBroker:
            calls = 0

            def attest_artifact(self, _request):
                self.calls += 1
                raise AssertionError("exact replay called artifact broker")

        class ForbiddenAttestationStore:
            calls = 0

            def record_artifact_attestation(self, _attestation):
                self.calls += 1
                raise AssertionError("exact replay persisted another attestation")

        loser_broker = ForbiddenArtifactBroker()
        loser_attestor = ForbiddenAttestationStore()
        loser = FactoryService(
            racing_store,
            artifact_broker=loser_broker,
            artifact_attestation_store=loser_attestor,
        )
        winner_store = self.runtime_store()
        winner = FactoryService(
            winner_store,
            artifact_broker=TrustedArtifactBroker(),
            artifact_attestation_store=self.attestor_store(),
        )

        def losing_request():
            return loser.commit_execution_proposal(
                execution.lease,
                packet_digest=execution.packet_digest,
                sequence=1,
                event_type="artifact.proposed",
                payload=payload,
                actor=WORKER,
                idempotency_key="a" * 64,
            )

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(losing_request)
            self.assertTrue(replay_checked.wait(timeout=5))
            try:
                artifact = winner.commit_execution_proposal(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    sequence=1,
                    event_type="artifact.proposed",
                    payload=payload,
                    actor=WORKER,
                    idempotency_key="a" * 64,
                )
                winner.commit_execution_proposal(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    sequence=2,
                    event_type="run.needs_human",
                    payload={"reason": "review", "diagnostic": "artifact race"},
                    actor=WORKER,
                    idempotency_key="b" * 64,
                )
                FactoryService(
                    winner_store, snapshot_broker=TrustedSnapshotBroker()
                ).finalize_execution(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    actor=WORKER,
                    idempotency_key="c" * 64,
                )
            finally:
                resume.set()
            self.assertEqual(future.result(timeout=5), artifact)
        self.assertEqual((loser_broker.calls, loser_attestor.calls), (0, 0))
        self.assertEqual(len(replay_calls), 2)
        self.assertEqual(replay_calls[-1], artifact)

    def test_concurrent_artifact_read_verification_is_deterministic_and_persists_once(self):
        _task, execution = self.claim_execution(
            "artifact-read-verification-barrier",
            capabilities=["artifacts", "structured_output"],
        )
        payload = {
            "artifact_class": "patch",
            "path": "factory/src/deterministic.patch",
            "sha256": "d" * 64,
            "size_bytes": 18,
            "media_type": "text/x-diff",
        }
        loser_in_broker = threading.Event()
        resume = threading.Event()

        class PausingDeterministicArtifactBroker:
            def __init__(self):
                self.calls = []
                self._lock = threading.Lock()

            def attest_artifact(self, request):
                with self._lock:
                    self.calls.append(request.request_digest)
                    call_number = len(self.calls)
                if call_number == 1:
                    loser_in_broker.set()
                    if not resume.wait(timeout=5):
                        raise AssertionError("artifact broker barrier timed out")
                return ArtifactAttestationV1.from_facts(
                    {
                        "contract_version": 1,
                        **request.to_dict(),
                        "source": "trusted_workspace_broker",
                    }
                )

        broker = PausingDeterministicArtifactBroker()
        loser = FactoryService(
            self.runtime_store(),
            artifact_broker=broker,
            artifact_attestation_store=self.attestor_store(),
        )
        winner_store = self.runtime_store()
        winner = FactoryService(
            winner_store,
            artifact_broker=broker,
            artifact_attestation_store=self.attestor_store(),
        )

        def losing_request():
            return loser.commit_execution_proposal(
                execution.lease,
                packet_digest=execution.packet_digest,
                sequence=1,
                event_type="artifact.proposed",
                payload=payload,
                actor=WORKER,
                idempotency_key="1" * 64,
            )

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(losing_request)
            self.assertTrue(loser_in_broker.wait(timeout=5))
            try:
                artifact = winner.commit_execution_proposal(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    sequence=1,
                    event_type="artifact.proposed",
                    payload=payload,
                    actor=WORKER,
                    idempotency_key="1" * 64,
                )
                winner.commit_execution_proposal(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    sequence=2,
                    event_type="run.needs_human",
                    payload={"reason": "review", "diagnostic": "deterministic read"},
                    actor=WORKER,
                    idempotency_key="2" * 64,
                )
                FactoryService(
                    winner_store, snapshot_broker=TrustedSnapshotBroker()
                ).finalize_execution(
                    execution.lease,
                    packet_digest=execution.packet_digest,
                    actor=WORKER,
                    idempotency_key="3" * 64,
                )
            finally:
                resume.set()
            self.assertEqual(future.result(timeout=5), artifact)

        self.assertEqual(len(broker.calls), 2)
        self.assertEqual(len(set(broker.calls)), 1)
        import psycopg

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                (SELECT count(*) FROM factory.execution_artifact_attestations
                  WHERE run_id=%s),
                (SELECT count(*) FROM factory.execution_proposals
                  WHERE run_id=%s AND proposal_kind='artifact'),
                (SELECT count(*) FROM factory.command_results
                  WHERE idempotency_key=%s AND action='execution_propose')""",
                (execution.lease.run_id, execution.lease.run_id, "1" * 64),
            )
            self.assertEqual(cursor.fetchone(), (1, 1, 1))

    def test_proposal_replay_binds_actor_before_connect_and_exact_replay_survives_expiry(self):
        import psycopg

        _task, execution = self.claim_execution(
            "proposal-replay-expired-authority", capabilities=["notes"]
        )
        payload = {"note_type": "finding", "body": "bounded", "evidence": []}
        event = CanonicalEvent.from_payload(
            task_id=execution.lease.task_id,
            run_id=execution.lease.run_id,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type="note.proposed",
            payload=payload,
        )
        proposal = self.service.commit_execution_proposal(
            execution.lease,
            packet_digest=execution.packet_digest,
            sequence=1,
            event_type=event.event_type,
            payload=payload,
            actor=WORKER,
            idempotency_key="d" * 64,
        )
        original_connect = self.store._connect
        calls = []

        def forbidden_connect(**_kwargs):
            calls.append("connect")
            raise AssertionError("actor/grant binding connected")

        self.store._connect = forbidden_connect
        try:
            with self.assertRaisesRegex(StoreError, "bound worker actor"):
                self.store.execution_proposal_replay(
                    execution.lease,
                    event,
                    replace(WORKER, kind="operator"),
                    idempotency_key="d" * 64,
                )
            with self.assertRaisesRegex(StoreError, "bound worker actor"):
                self.store.commit_execution_proposal(
                    execution.lease,
                    proposal,
                    replace(WORKER, kind="operator"),
                    event=event,
                    idempotency_key="d" * 64,
                )
        finally:
            self.store._connect = original_connect
        self.assertEqual(calls, [])
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        self.assertEqual(
            self.store.execution_proposal_replay(
                execution.lease, event, WORKER, idempotency_key="d" * 64
            ),
            proposal,
        )

    def test_corrupt_persisted_packet_limit_is_internal_integrity_not_fence(self):
        import psycopg

        _task, execution = self.claim_execution(
            "proposal-corrupt-packet-limit", capabilities=["notes"]
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT fence_rejected FROM factory.metric_counters")
            before_fence = cursor.fetchone()[0]
            cursor.execute(
                """UPDATE factory.execution_packets
                SET body=jsonb_set(body,'{limits,max_events}','\"not-a-number\"'::jsonb)
                WHERE run_id=%s""",
                (execution.lease.run_id,),
            )
        with self.assertRaisesRegex(IntegrityError, "database integrity violation"):
            self.service.commit_execution_proposal(
                execution.lease,
                packet_digest=execution.packet_digest,
                sequence=1,
                event_type="note.proposed",
                payload={"note_type": "finding", "body": "bounded", "evidence": []},
                actor=WORKER,
                idempotency_key="f" * 64,
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT fence_rejected,
                (SELECT count(*) FROM factory.execution_proposals WHERE run_id=%s),
                (SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s)
                FROM factory.metric_counters""",
                (execution.lease.run_id, "f" * 64),
            )
            self.assertEqual(cursor.fetchone(), (before_fence, 0, 0))


    def test_recovery_claim_atomically_orphans_expired_execution_and_denies_late_work(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-atomic-expired", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )

        import psycopg

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SET LOCAL transaction_timeout='3s'; "
                "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='500ms'"
            )
            cursor.execute(
                "SELECT factory.execution_recovery_candidates(%s,%s,%s)",
                (10, None, None),
            )
            page = cursor.fetchone()[0]
            candidates = page["candidates"]
            self.assertEqual(len(candidates), 1)
            self.assertEqual(
                tuple(
                    candidates[0][name].strip()
                    for name in (
                        "task_id",
                        "run_id",
                        "manifest_digest",
                        "workspace_handle",
                    )
                ),
                (
                    task.task_id,
                    execution.lease.run_id,
                    execution.manifest_digest,
                    execution.workspace_handle,
                ),
            )
            cursor.execute(
                "SELECT factory.execution_recovery_claim(%s,%s,%s,%s,%s,%s)",
                (
                    task.task_id,
                    execution.lease.run_id,
                    execution.manifest_digest,
                    execution.workspace_handle,
                    candidates[0]["updated_at"],
                    30,
                ),
            )
            self.assertIsNone(cursor.fetchone()[0])

        candidate = ExecutionRecoveryCandidate(
            task.task_id,
            execution.lease.run_id,
            execution.manifest_digest,
            execution.workspace_handle,
            datetime.fromisoformat(
                candidates[0]["updated_at"].replace("Z", "+00:00")
            ),
        )
        claim = self.store.claim_execution_recovery(candidate, OPERATOR)
        self.assertIsNotNone(claim)
        self.assertEqual(claim.transition, "orphaned")
        self.assertEqual(claim.claim_fence, 1)
        self.assertEqual(claim.candidate, candidate)
        self.assertIsNone(self.store.claim_execution_recovery(candidate, OPERATOR))

        with self.store._transaction() as cursor:
            cursor.execute(
                "SELECT factory.execution_advance(%s,%s,%s,%s,%s,%s,%s)",
                (
                    task.task_id,
                    execution.lease.run_id,
                    execution.lease.owner,
                    execution.lease.fence,
                    execution.lease.packet_digest,
                    execution.packet_digest,
                    "running",
                ),
            )
            self.assertFalse(cursor.fetchone()[0])
            cursor.execute(
                "SELECT factory.execution_finalize_context(%s,%s,%s,%s,%s,%s)",
                (
                    task.task_id,
                    execution.lease.run_id,
                    execution.lease.owner,
                    execution.lease.fence,
                    execution.lease.packet_digest,
                    execution.packet_digest,
                ),
            )
            self.assertIsNone(cursor.fetchone()[0])

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT t.state,t.current_run_id,t.current_fence,t.repair_count,
                r.state,r.released_at IS NOT NULL,
                a.released_at IS NOT NULL,m.stage,m.terminal_at IS NOT NULL,
                (SELECT count(*) FROM factory.execution_stage_events e
                 WHERE e.manifest_digest=m.manifest_digest AND e.stage='orphaned'),
                (SELECT count(*) FROM factory.execution_recovery_jobs j
                 WHERE j.run_id=r.run_id AND j.status='claimed'),
                (SELECT count(*) FROM factory.execution_proposals p WHERE p.run_id=r.run_id),
                (SELECT count(*) FROM factory.workspace_results w WHERE w.run_id=r.run_id)
                FROM factory.tasks t
                JOIN factory.runs r ON r.task_id=t.task_id
                JOIN factory.capacity_allocations a ON a.run_id=r.run_id
                JOIN factory.execution_manifests m ON m.run_id=r.run_id
                WHERE t.task_id=%s""",
                (task.task_id,),
            )
            row = cursor.fetchone()
            self.assertEqual(row[:4], ("retry", None, None, 1))
            self.assertEqual(row[4], "expired")
            self.assertEqual(row[5:], (True, True, "orphaned", True, 1, 1, 0, 0))
            cursor.execute(
                """SELECT attempt.failure_class,attempt.failure_code,
                attempt.failure_digest IS NOT NULL,attempt.finished_at IS NOT NULL,
                (SELECT count(*) FROM factory.task_events event
                 WHERE event.task_id=attempt.task_id AND event.action='released'),
                (SELECT count(*) FROM factory.audit_log audit
                 WHERE audit.task_id=attempt.task_id AND audit.run_id=attempt.run_id
                   AND audit.action='release' AND audit.reason='retry')
                FROM factory.attempts attempt WHERE attempt.run_id=%s""",
                (execution.lease.run_id,),
            )
            self.assertEqual(
                cursor.fetchone(), ("worker_lost", "worker_lost", True, True, 1, 1)
            )
            cursor.execute(
                "SELECT active_count FROM factory.capacity_counters "
                "WHERE scope_key='global:writer'"
            )
            self.assertEqual(cursor.fetchone()[0], 0)
        self.assertTrue(self.store.verify_audit_chain(task.task_id))

    def test_cancel_projects_execution_before_cleanup_and_first_claim_is_cancelled(self):
        task, execution = self.claim_execution(
            "recovery-cancelled", capabilities=["notes", "structured_output"]
        )
        cancelled = self.service.cancel(
            task.task_id,
            reason="operator cancellation",
            idempotency_key="8" * 64,
            actor=OPERATOR,
            now=NOW,
        )
        self.assertEqual(cancelled.status.value, "cancelled")
        candidates = self.store.execution_recovery_candidates(
            limit=10, cursor=None
        ).candidates
        self.assertEqual(len(candidates), 1)
        claim = self.store.claim_execution_recovery(candidates[0], OPERATOR)
        self.assertIsNotNone(claim)
        self.assertEqual(claim.transition, "cancelled")
        self.assertFalse(claim.advances_discovery_cursor)
        import psycopg

        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT manifest.stage,manifest.terminal_at IS NOT NULL,
                job.terminal_stage,job.status,job.attempt_count,
                (SELECT count(*) FROM factory.execution_proposals proposal
                 WHERE proposal.run_id=job.run_id),
                (SELECT count(*) FROM factory.workspace_results result
                 WHERE result.run_id=job.run_id)
                FROM factory.execution_manifests manifest
                JOIN factory.execution_recovery_jobs job
                  ON job.manifest_digest=manifest.manifest_digest
                WHERE manifest.run_id=%s""",
                (execution.lease.run_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                ("cancelled", True, "cancelled", "claimed", 1, 0, 0),
            )

    def test_supersede_projection_is_atomic_then_queues_exact_cleanup(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-superseded", capabilities=["notes", "structured_output"]
        )
        replacement = valid_intake()
        replacement["request_id"] = "request-recovery-superseded-replacement"
        replacement["source_id"] = "recovery-superseded"
        replacement["source_digest"] = "8" * 64
        replacement["m0_authority"]["observed_at"] = NOW.isoformat()
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                """CREATE FUNCTION factory.test_supersede_recovery_failure()
                RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                  RAISE EXCEPTION 'injected supersede recovery failure';
                END $$"""
            )
            connection.execute(
                """CREATE TRIGGER test_supersede_recovery_failure
                BEFORE INSERT ON factory.execution_recovery_jobs
                FOR EACH ROW EXECUTE FUNCTION factory.test_supersede_recovery_failure()"""
            )
        try:
            with self.assertRaisesRegex(Exception, "injected supersede recovery failure"):
                self.service.intake(replacement, actor=OPERATOR, now=NOW)
        finally:
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute(
                    "DROP TRIGGER test_supersede_recovery_failure "
                    "ON factory.execution_recovery_jobs"
                )
                connection.execute(
                    "DROP FUNCTION factory.test_supersede_recovery_failure()"
                )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT task.state,run.state,run.released_at IS NULL,
                allocation.released_at IS NULL,manifest.stage,
                manifest.terminal_at IS NULL,
                (SELECT count(*) FROM factory.execution_recovery_jobs),
                (SELECT count(*) FROM factory.tasks candidate
                 WHERE candidate.repository_id=task.repository_id
                   AND candidate.source_type=task.source_type
                   AND candidate.source_id=task.source_id)
                FROM factory.tasks task JOIN factory.runs run ON run.task_id=task.task_id
                JOIN factory.capacity_allocations allocation ON allocation.run_id=run.run_id
                JOIN factory.execution_manifests manifest ON manifest.run_id=run.run_id
                WHERE task.task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                ("leased", "leased", True, True, "prepared", True, 0, 1),
            )

        created = self.service.intake(replacement, actor=OPERATOR, now=NOW)
        self.assertTrue(created.created)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT old.state,new.state,run.state,
                run.released_at IS NOT NULL,allocation.released_at IS NOT NULL,
                manifest.stage,manifest.terminal_at IS NOT NULL,
                job.terminal_stage,job.status,
                (SELECT count(*) FROM factory.execution_proposals proposal
                 WHERE proposal.run_id=run.run_id),
                (SELECT count(*) FROM factory.workspace_results result
                 WHERE result.run_id=run.run_id)
                FROM factory.tasks old JOIN factory.runs run ON run.task_id=old.task_id
                JOIN factory.capacity_allocations allocation ON allocation.run_id=run.run_id
                JOIN factory.execution_manifests manifest ON manifest.run_id=run.run_id
                JOIN factory.execution_recovery_jobs job ON job.run_id=run.run_id
                JOIN factory.tasks new ON new.task_id=%s WHERE old.task_id=%s""",
                (created.task.task_id, task.task_id),
            )
            self.assertEqual(
                cursor.fetchone(),
                (
                    "superseded",
                    "queued",
                    "released",
                    True,
                    True,
                    "cancelled",
                    True,
                    "cancelled",
                    "pending",
                    0,
                    0,
                ),
            )

    def test_recovery_candidate_hints_cannot_redirect_authoritative_cleanup(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-forged-hints", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        forged_values = (
            replace(candidate, task_id=str(uuid.uuid4())),
            replace(candidate, run_id=str(uuid.uuid4())),
            replace(candidate, manifest_digest="f" * 64),
            replace(candidate, workspace_handle="workspace:" + "0" * 64),
            replace(candidate, updated_at=candidate.updated_at + timedelta(seconds=1)),
        )
        for forged in forged_values:
            with self.subTest(forged=forged):
                self.assertIsNone(
                    self.store.claim_execution_recovery(forged, OPERATOR)
                )
        with self.assertRaises(IntegrityError):
            self.store.claim_execution_recovery(
                replace(candidate, source="cleanup_retry"), OPERATOR
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT task.state,run.state,run.released_at IS NULL,
                allocation.released_at IS NULL,manifest.terminal_at IS NULL,
                (SELECT count(*) FROM factory.execution_recovery_jobs)
                FROM factory.tasks task JOIN factory.runs run ON run.task_id=task.task_id
                JOIN factory.capacity_allocations allocation ON allocation.run_id=run.run_id
                JOIN factory.execution_manifests manifest ON manifest.run_id=run.run_id
                WHERE task.task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(
                cursor.fetchone(), ("leased", "leased", True, True, True, 0)
            )

    def test_cleanup_outcomes_require_the_complete_authoritative_claim(self):
        import psycopg

        _task, execution = self.claim_execution(
            "recovery-forged-outcome", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET "
                "lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        claim = self.store.claim_execution_recovery(candidate, OPERATOR)
        self.assertIsNotNone(claim)
        forged_claims = (
            replace(claim, candidate=replace(candidate, task_id=str(uuid.uuid4()))),
            replace(claim, candidate=replace(candidate, run_id=str(uuid.uuid4()))),
            replace(
                claim,
                candidate=replace(candidate, manifest_digest="f" * 64),
            ),
            replace(
                claim,
                candidate=replace(
                    candidate, workspace_handle="workspace:" + "0" * 64
                ),
            ),
            replace(
                claim,
                candidate=replace(
                    candidate,
                    updated_at=candidate.updated_at + timedelta(seconds=1),
                ),
            ),
            replace(
                claim,
                candidate=replace(candidate, source="cleanup_retry"),
            ),
            replace(claim, transition="cleanup_retry"),
            replace(claim, advances_discovery_cursor=False),
        )
        for forged in forged_claims:
            for recorder in (
                self.store.record_execution_cleanup_success,
                self.store.record_execution_cleanup_failure,
            ):
                with self.subTest(
                    forged=forged, recorder=recorder.__name__
                ), self.assertRaises(FenceError):
                    recorder(forged)
        self.store.record_execution_cleanup_failure(claim)
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.execution_recovery_jobs SET "
                "next_claim_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        retry_candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        with self.assertRaises(IntegrityError):
            self.store.claim_execution_recovery(
                replace(retry_candidate, source="fresh"), OPERATOR
            )
        retry_claim = self.store.claim_execution_recovery(retry_candidate, OPERATOR)
        self.assertIsNotNone(retry_claim)
        forged_retry = replace(
            retry_claim,
            candidate=replace(retry_candidate, source="fresh"),
        )
        for recorder in (
            self.store.record_execution_cleanup_success,
            self.store.record_execution_cleanup_failure,
        ):
            with self.subTest(
                retry_recorder=recorder.__name__
            ), self.assertRaises(FenceError):
                recorder(forged_retry)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT job.status,job.claim_fence,job.attempt_count,
                (SELECT array_agg(outcome.claim_fence ORDER BY outcome.claim_fence)
                 FROM factory.execution_recovery_outcomes outcome
                 WHERE outcome.run_id=job.run_id),
                metrics.cleanup_succeeded,metrics.cleanup_failed
                FROM factory.execution_recovery_jobs job
                CROSS JOIN factory.execution_metric_counters metrics
                WHERE job.run_id=%s""",
                (execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone(), ("claimed", 2, 2, [1], 0, 1))

    def test_recovery_job_insert_failure_rolls_back_canonical_release_atomically(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-rollback", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            connection.execute(
                """CREATE FUNCTION factory.test_recovery_job_failure() RETURNS trigger
                LANGUAGE plpgsql AS $$ BEGIN
                  RAISE EXCEPTION 'injected recovery job failure';
                END $$"""
            )
            connection.execute(
                """CREATE TRIGGER test_recovery_job_failure
                BEFORE INSERT ON factory.execution_recovery_jobs
                FOR EACH ROW EXECUTE FUNCTION factory.test_recovery_job_failure()"""
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        try:
            with self.assertRaisesRegex(Exception, "injected recovery job failure"):
                self.store.claim_execution_recovery(candidate, OPERATOR)
        finally:
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute(
                    "DROP TRIGGER test_recovery_job_failure ON factory.execution_recovery_jobs"
                )
                connection.execute("DROP FUNCTION factory.test_recovery_job_failure()")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT task.state,task.current_run_id=run.run_id,
                task.current_fence=run.fence,task.repair_count,
                run.state,run.released_at IS NULL,allocation.released_at IS NULL,
                attempt.finished_at IS NULL,manifest.stage,manifest.terminal_at IS NULL,
                (SELECT count(*) FROM factory.execution_recovery_jobs),
                (SELECT count(*) FROM factory.task_events event
                 WHERE event.task_id=task.task_id AND event.action='released'),
                (SELECT count(*) FROM factory.audit_log audit
                 WHERE audit.task_id=task.task_id AND audit.action='release'),
                metrics.recovery_claimed,metrics.recovery_orphaned,
                metrics.stage_orphaned
                FROM factory.tasks task JOIN factory.runs run ON run.task_id=task.task_id
                JOIN factory.capacity_allocations allocation ON allocation.run_id=run.run_id
                JOIN factory.attempts attempt ON attempt.run_id=run.run_id
                JOIN factory.execution_manifests manifest ON manifest.run_id=run.run_id
                CROSS JOIN factory.execution_metric_counters metrics
                WHERE task.task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                (
                    "leased",
                    True,
                    True,
                    0,
                    "leased",
                    True,
                    True,
                    True,
                    "prepared",
                    True,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ),
            )

    def test_recovery_failure_history_survives_reclaim_and_success(self):
        import psycopg

        _task, execution = self.claim_execution(
            "recovery-history", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        first = self.store.claim_execution_recovery(candidate, OPERATOR)
        self.assertIsNotNone(first)
        self.store.record_execution_cleanup_failure(first)
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.execution_recovery_jobs "
                "SET next_claim_at=clock_timestamp()-interval '1 second' WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        restarted_store = self.runtime_store()
        retry_candidate = recovery_candidate_for_run(
            restarted_store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        second = restarted_store.claim_execution_recovery(retry_candidate, OPERATOR)
        self.assertIsNotNone(second)
        self.assertEqual(second.transition, "cleanup_retry")
        self.assertEqual(second.claim_fence, 2)
        self.assertFalse(second.advances_discovery_cursor)
        with self.assertRaises(FenceError):
            restarted_store.record_execution_cleanup_success(first)
        restarted_store.record_execution_cleanup_success(second)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT status,attempt_count,failure_count,last_failure_code,
                last_failed_at IS NOT NULL,completed_at IS NOT NULL
                FROM factory.execution_recovery_jobs WHERE run_id=%s""",
                (execution.lease.run_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                ("succeeded", 2, 1, "workspace_cleanup_failed", True, True),
            )
            cursor.execute(
                """SELECT claim.claim_fence,claim.transition,outcome.outcome,
                outcome.failure_code
                FROM factory.execution_recovery_claims claim
                JOIN factory.execution_recovery_outcomes outcome
                  USING(run_id,claim_fence)
                WHERE claim.run_id=%s ORDER BY claim.claim_fence""",
                (execution.lease.run_id,),
            )
            self.assertEqual(
                cursor.fetchall(),
                [
                    (1, "orphaned", "failed", "workspace_cleanup_failed"),
                    (2, "cleanup_retry", "succeeded", None),
                ],
            )
            cursor.execute(
                """SELECT recovery_claimed,recovery_orphaned,cleanup_failed,
                cleanup_succeeded FROM factory.execution_metric_counters"""
            )
            self.assertEqual(cursor.fetchone(), (2, 1, 1, 1))
        self.assertFalse(
            any(
                value.run_id == execution.lease.run_id
                for value in restarted_store.execution_recovery_candidates(
                    limit=10, cursor=None
                ).candidates
            )
        )

    def test_expired_cleanup_claim_is_at_least_once_but_durably_fenced(self):
        import psycopg

        _task, execution = self.claim_execution(
            "recovery-claim-ttl", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        first = self.store.claim_execution_recovery(candidate, OPERATOR)
        self.assertIsNotNone(first)
        delegate = FakeWorkspaceBroker()
        handle = WorkspaceHandle(
            candidate.task_id, candidate.run_id, candidate.workspace_handle
        )
        delegate.register(
            handle,
            WorkspacePolicy(("factory/src",), ("read", "write"), ("LANG",), ()),
        )
        entered = threading.Event()
        resume = threading.Event()

        class DelayedFirstBroker:
            def __init__(self):
                self.calls = 0
                self.lock = threading.Lock()

            def release(self, target, *, timeout_seconds):
                with self.lock:
                    self.calls += 1
                    call = self.calls
                if call == 1:
                    entered.set()
                    if not resume.wait(timeout=3):
                        raise RuntimeError("cleanup overlap barrier timed out")
                return delegate.release(target, timeout_seconds=timeout_seconds)

        broker = DelayedFirstBroker()

        with ThreadPoolExecutor(max_workers=2) as executor:
            older = executor.submit(
                broker.release, handle, timeout_seconds=5
            )
            self.assertTrue(entered.wait(timeout=3))
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute(
                    "UPDATE factory.execution_recovery_jobs SET "
                    "claim_expires_at=clock_timestamp()-interval '1 second',"
                    "next_claim_at=clock_timestamp()-interval '1 second' "
                    "WHERE run_id=%s",
                    (execution.lease.run_id,),
                )
            retry = recovery_candidate_for_run(
                self.store.execution_recovery_candidates(limit=10, cursor=None),
                execution.lease.run_id,
            )
            second = self.store.claim_execution_recovery(retry, OPERATOR)
            self.assertIsNotNone(second)
            self.assertEqual(second.claim_fence, 2)
            newer_outcome = broker.release(handle, timeout_seconds=5)
            resume.set()
            older_outcome = older.result(timeout=3)
        self.assertEqual(newer_outcome, WorkspaceReleaseOutcome("released"))
        self.assertEqual(
            older_outcome, WorkspaceReleaseOutcome("already_absent")
        )
        self.store.record_execution_cleanup_success(second)
        with self.assertRaises(FenceError):
            self.store.record_execution_cleanup_success(first)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT job.status,job.claim_fence,job.attempt_count,
                (SELECT array_agg(claim.claim_fence ORDER BY claim.claim_fence)
                 FROM factory.execution_recovery_claims claim
                 WHERE claim.run_id=job.run_id),
                (SELECT array_agg(outcome.claim_fence ORDER BY outcome.claim_fence)
                 FROM factory.execution_recovery_outcomes outcome
                 WHERE outcome.run_id=job.run_id),
                (SELECT count(*) FROM factory.execution_recovery_outcomes outcome
                 WHERE outcome.run_id=job.run_id AND outcome.outcome='succeeded')
                FROM factory.execution_recovery_jobs job WHERE job.run_id=%s""",
                (execution.lease.run_id,),
            )
            self.assertEqual(
                cursor.fetchone(), ("succeeded", 2, 2, [1, 2], [2], 1)
            )

    def test_recovery_page_is_work_conserving_and_fair_in_both_directions(self):
        import psycopg

        retry_runs = []
        for index in range(10):
            task, execution = self.claim_execution(
                f"recovery-page-retry-{index}",
                capabilities=["notes", "structured_output"],
            )
            self.service.cancel(
                task.task_id,
                reason="page fixture",
                idempotency_key=f"{index + 1:064x}",
                actor=OPERATOR,
                now=NOW,
            )
            retry_runs.append(execution.lease.run_id)
        fresh_runs = []
        for index in range(10):
            _task, execution = self.claim_execution(
                f"recovery-page-fresh-{index}",
                capabilities=["notes", "structured_output"],
            )
            self.service.release(
                execution.lease,
                outcome=FailureClass.WORKER_LOST,
                actor=WORKER,
                now=NOW,
            )
            fresh_runs.append(execution.lease.run_id)

        balanced = self.store.execution_recovery_candidates(limit=10, cursor=None)
        self.assertEqual(len(balanced.candidates), 10)
        self.assertEqual(
            [value.source for value in balanced.candidates[:2]],
            ["fresh", "cleanup_retry"],
        )
        self.assertEqual(
            {source: sum(value.source == source for value in balanced.candidates)
             for source in ("fresh", "cleanup_retry")},
            {"fresh": 5, "cleanup_retry": 5},
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                """UPDATE factory.execution_recovery_jobs SET status='succeeded',
                next_claim_at=NULL,completed_at=clock_timestamp()
                WHERE run_id=ANY(%s) AND run_id<>%s""",
                (retry_runs, retry_runs[0]),
            )
        retry_short = self.store.execution_recovery_candidates(limit=10, cursor=None)
        self.assertEqual(len(retry_short.candidates), 10)
        self.assertEqual(
            sum(value.source == "cleanup_retry" for value in retry_short.candidates),
            1,
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                """UPDATE factory.execution_recovery_jobs SET status='pending',
                next_claim_at=clock_timestamp(),completed_at=NULL
                WHERE run_id=ANY(%s)""",
                (retry_runs,),
            )
            connection.execute(
                """UPDATE factory.execution_manifests SET stage='cancelled',
                terminal_at=clock_timestamp(),updated_at=clock_timestamp()
                WHERE run_id=ANY(%s) AND run_id<>%s""",
                (fresh_runs, fresh_runs[0]),
            )
        fresh_short = self.store.execution_recovery_candidates(limit=10, cursor=None)
        self.assertEqual(len(fresh_short.candidates), 10)
        self.assertEqual(
            sum(value.source == "fresh" for value in fresh_short.candidates), 1
        )

    def test_recovery_raw_page_caps_at_100_then_empty_page_wraps(self):
        runs = []
        for index in range(101):
            _task, execution = self.claim_execution(
                f"recovery-raw-page-{index}",
                capabilities=["notes", "structured_output"],
            )
            self.service.release(
                execution.lease,
                outcome=FailureClass.WORKER_LOST,
                actor=WORKER,
                now=NOW,
            )
            runs.append(execution.lease.run_id)
        first = self.store.execution_recovery_candidates(limit=100, cursor=None)
        self.assertEqual((len(first.candidates), first.exhausted), (100, False))
        self.assertEqual(
            {value.source for value in first.candidates}, {"fresh"}
        )
        second = self.store.execution_recovery_candidates(
            limit=100, cursor=first.scanned_through
        )
        self.assertEqual((len(second.candidates), second.exhausted), (1, True))
        self.assertEqual(
            {value.run_id for value in first.candidates + second.candidates},
            set(runs),
        )
        empty = self.store.execution_recovery_candidates(
            limit=100, cursor=second.scanned_through
        )
        self.assertEqual((empty.candidates, empty.scanned_through, empty.exhausted),
                         ((), None, True))
        wrapped = self.store.execution_recovery_candidates(limit=100, cursor=None)
        self.assertEqual(
            {value.run_id for value in wrapped.candidates},
            {value.run_id for value in first.candidates},
        )

    def test_recovery_cursor_advances_over_healthy_prefix_then_revisits_expiry(self):
        import psycopg

        executions = []
        selection = self.selection(capabilities=["cancellation"])
        selection["capability_policy"]["allowed_tools"] = ["read_file"]
        selection["capability_policy"]["artifact_classes"] = ["report"]
        execution_service = FactoryService(
            self.store, execution_registry=trusted_registry(selection)
        )
        for index in range(3):
            task = self.submit(f"recovery-healthy-prefix-{index}")
            execution = execution_service.claim_execution(
                owner=WORKER.actor_id,
                role=RunRole.READER,
                repositories=(task.repository_id,),
                lease_seconds=60,
                selection=selection,
                actor=WORKER,
                now=NOW,
            )
            self.assertIsNotNone(execution)
            executions.append(execution)
        stale = executions[-1]
        self.service.release(
            stale.lease,
            outcome=FailureClass.WORKER_LOST,
            actor=WORKER,
            now=NOW,
        )
        broker = FakeWorkspaceBroker()
        for execution in (stale, executions[0]):
            broker.register(
                WorkspaceHandle(
                    execution.lease.task_id,
                    execution.lease.run_id,
                    execution.workspace_handle,
                ),
                WorkspacePolicy(
                    ("factory/src",), ("read", "write"), ("LANG",), ()
                ),
            )
        recovery = ExecutionRecovery(self.runtime_store(), broker, OPERATOR)
        first = recovery.reconcile(limit=2)
        self.assertEqual(
            (first.candidates, first.orphaned, first.terminalize_failed),
            (2, 0, 0),
        )
        self.assertIsNotNone(first.cursor)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT count(*) FILTER (WHERE manifest.stage='prepared'
                  AND manifest.terminal_at IS NULL),
                (SELECT count(*) FROM factory.execution_recovery_jobs)
                FROM factory.execution_manifests manifest
                WHERE manifest.run_id=ANY(%s)""",
                ([value.lease.run_id for value in executions[:2]],),
            )
            self.assertEqual(cursor.fetchone(), (2, 0))
        second = recovery.reconcile(limit=2, cursor=first.cursor)
        self.assertEqual((second.candidates, second.orphaned), (1, 1))
        self.assertIsNone(second.cursor)
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET "
                "lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (executions[0].lease.run_id,),
            )
        revisited = recovery.reconcile(limit=2, cursor=second.cursor)
        self.assertEqual((revisited.candidates, revisited.orphaned), (2, 1))
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT manifest.run_id,manifest.stage,
                EXISTS(SELECT 1 FROM factory.execution_recovery_jobs job
                  WHERE job.run_id=manifest.run_id)
                FROM factory.execution_manifests manifest
                WHERE manifest.run_id=ANY(%s) ORDER BY manifest.run_id""",
                ([value.lease.run_id for value in executions],),
            )
            stages = {str(run_id): (stage, has_job)
                      for run_id, stage, has_job in cursor.fetchall()}
            self.assertEqual(
                stages[executions[0].lease.run_id], ("orphaned", True)
            )
            self.assertEqual(
                stages[executions[1].lease.run_id], ("prepared", False)
            )
            self.assertEqual(stages[stale.lease.run_id], ("orphaned", True))

    def test_recovery_uses_db_deadline_and_m4_retry_limits_zero_one_two(self):
        import psycopg

        for retry_limit in (0, 1, 2):
            with self.subTest(retry_limit=retry_limit):
                payload = valid_intake()
                payload["request_id"] = f"request-recovery-retry-{retry_limit}"
                payload["source_id"] = f"recovery-retry-limit-{retry_limit}"
                payload["m0_authority"]["observed_at"] = NOW.isoformat()
                payload["limits"]["infrastructure_retries"] = retry_limit
                task = self.service.intake(payload, actor=OPERATOR, now=NOW).task
                selection = self.selection(
                    capabilities=["notes", "structured_output"]
                )
                execution = FactoryService(
                    self.store, execution_registry=trusted_registry(selection)
                ).claim_execution(
                    owner=WORKER.actor_id,
                    role=RunRole.WRITER,
                    repositories=(task.repository_id,),
                    lease_seconds=60,
                    selection=selection,
                    actor=WORKER,
                    now=NOW,
                )
                self.assertIsNotNone(execution)
                with psycopg.connect(DATABASE_URL) as connection:
                    connection.execute(
                        "UPDATE factory.tasks SET deadline_at=clock_timestamp()-interval '1 second' "
                        "WHERE task_id=%s",
                        (task.task_id,),
                    )
                    connection.execute(
                        "UPDATE factory.runs SET lease_expires_at=clock_timestamp()+interval '30 seconds' "
                        "WHERE run_id=%s",
                        (execution.lease.run_id,),
                    )
                candidate = recovery_candidate_for_run(
                    self.store.execution_recovery_candidates(limit=10, cursor=None),
                    execution.lease.run_id,
                )
                claim = self.store.claim_execution_recovery(candidate, OPERATOR)
                self.assertIsNotNone(claim)
                self.store.record_execution_cleanup_success(claim)
                with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
                    cursor.execute(
                        """SELECT task.state,task.repair_count,run.state,
                        attempt.failure_class,attempt.failure_code
                        FROM factory.tasks task
                        JOIN factory.runs run ON run.task_id=task.task_id
                        JOIN factory.attempts attempt ON attempt.run_id=run.run_id
                        WHERE task.task_id=%s""",
                        (task.task_id,),
                    )
                    expected_state = "dead" if retry_limit == 0 else "retry"
                    self.assertEqual(
                        cursor.fetchone(),
                        (
                            expected_state,
                            1,
                            "expired",
                            "worker_lost",
                            "worker_lost",
                        ),
                    )

    def test_historical_expiry_stays_orphaned_when_new_run_is_cancelled(self):
        import psycopg

        task, first = self.claim_execution(
            "recovery-two-runs", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (first.lease.run_id,),
            )
        reconciled = self.store.reconcile(OPERATOR, NOW, 10, None)
        self.assertEqual(reconciled.repaired, 1)
        selection = self.selection(capabilities=["notes", "structured_output"])
        second = FactoryService(
            self.store, execution_registry=trusted_registry(selection)
        ).claim_execution(
            owner=WORKER.actor_id,
            role=RunRole.WRITER,
            repositories=(task.repository_id,),
            lease_seconds=60,
            selection=selection,
            actor=WORKER,
            now=NOW,
        )
        self.assertIsNotNone(second)
        self.service.cancel(
            task.task_id,
            reason="cancel second run",
            idempotency_key="9" * 64,
            actor=OPERATOR,
            now=NOW,
        )
        candidates = self.store.execution_recovery_candidates(
            limit=10, cursor=None
        ).candidates
        self.assertEqual({value.run_id for value in candidates}, {
            first.lease.run_id,
            second.lease.run_id,
        })
        claims = {
            value.run_id: self.store.claim_execution_recovery(value, OPERATOR)
            for value in candidates
        }
        self.assertEqual(claims[first.lease.run_id].transition, "orphaned")
        self.assertEqual(claims[second.lease.run_id].transition, "cancelled")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT manifest.run_id,manifest.stage,
                count(event.stage_event_id) FILTER (
                  WHERE event.stage IN ('orphaned','cancelled')),
                count(DISTINCT job.run_id)
                FROM factory.execution_manifests manifest
                JOIN factory.execution_stage_events event
                  ON event.manifest_digest=manifest.manifest_digest
                JOIN factory.execution_recovery_jobs job ON job.run_id=manifest.run_id
                WHERE manifest.run_id=ANY(%s)
                GROUP BY manifest.run_id,manifest.stage ORDER BY manifest.run_id""",
                ([first.lease.run_id, second.lease.run_id],),
            )
            rows = cursor.fetchall()
            self.assertEqual({row[1] for row in rows}, {"orphaned", "cancelled"})
            self.assertTrue(all(row[2:] == (1, 1) for row in rows))

    def test_accounting_blocked_recovery_is_never_requeued(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-accounting-blocked",
            capabilities=["notes", "structured_output"],
        )
        self.store.reserve_budget(
            execution.lease,
            1,
            1,
            1,
            "a" * 64,
            "b" * 64,
            WORKER,
        )
        with self.assertRaises(Exception):
            self.store.observe_usage(
                execution.lease,
                "provider-overrun",
                "c" * 64,
                25_000_001,
                1,
                0,
                WORKER,
            )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        claim = self.store.claim_execution_recovery(candidate, OPERATOR)
        self.assertIsNotNone(claim)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT state,accounting_blocked,current_run_id,current_fence,
                cost_reserved_micros,tokens_reserved,wall_reserved_seconds
                FROM factory.tasks WHERE task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                ("needs_human", True, None, None, 0, 0, 0),
            )
        self.assertIsNone(
            self.service.claim(
                owner=WORKER.actor_id,
                role=RunRole.WRITER,
                repositories=(task.repository_id,),
                lease_seconds=60,
                actor=WORKER,
                now=NOW,
            )
        )

    def test_two_reconcilers_create_one_terminal_stage_and_cleanup_claim(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-concurrent", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = tuple(
                executor.map(
                    lambda _index: _claim_recovery_or_lock_refusal(
                        self.runtime_store(), candidate
                    ),
                    range(2),
                )
            )
        self.assertTrue(all(
            value is None or isinstance(value, (ExecutionRecoveryClaim, StoreUnavailable))
            for value in results
        ))
        self.assertEqual(sum(isinstance(value, ExecutionRecoveryClaim) for value in results), 1)
        for value in results:
            if isinstance(value, StoreUnavailable):
                # The winner has committed; a fresh bounded transaction must not reclaim it.
                self.assertIsNone(self.runtime_store().claim_execution_recovery(candidate, OPERATOR))
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                (SELECT count(*) FROM factory.execution_stage_events event
                 WHERE event.manifest_digest=%s AND event.stage='orphaned'),
                (SELECT count(*) FROM factory.execution_recovery_jobs job
                 WHERE job.run_id=%s),
                (SELECT count(*) FROM factory.execution_recovery_claims claim
                 WHERE claim.run_id=%s),
                (SELECT count(*) FROM factory.task_events event
                 WHERE event.task_id=%s AND event.action='released'),
                (SELECT count(*) FROM factory.audit_log audit
                 WHERE audit.task_id=%s AND audit.action='release')""",
                (
                    execution.manifest_digest,
                    execution.lease.run_id,
                    execution.lease.run_id,
                    task.task_id,
                    task.task_id,
                ),
            )
            self.assertEqual(cursor.fetchone(), (1, 1, 1, 1, 1))

    def test_two_reconcilers_preserve_sql_assertions_after_injected_lock_refusal(self):
        from psycopg.errors import LockNotAvailable

        refused = StoreUnavailable("injected bounded refusal")
        refused.__cause__ = LockNotAvailable("injected lock bound")
        runtime_store = self.runtime_store
        stores = []
        lock = threading.Lock()

        def one_refusal():
            with lock:
                store = (mock.Mock(claim_execution_recovery=mock.Mock(side_effect=refused))
                         if not stores else runtime_store())
                stores.append(store)
                return store

        with mock.patch.object(self, "runtime_store", side_effect=one_refusal):
            self.test_two_reconcilers_create_one_terminal_stage_and_cleanup_claim()
        # One injected refusal, one real winning transaction, one real fresh retry.
        self.assertEqual(len(stores), 3)

    def test_confirmed_recovery_lock_refusal_rolls_back_then_retries_once(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-confirmed-refusal", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s", (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=10, cursor=None),
            execution.lease.run_id,
        )

        def effects():
            with psycopg.connect(DATABASE_URL, connect_timeout=2,
                                 options="-c statement_timeout=2000 -c lock_timeout=500") as connection:
                return connection.execute(
                    """SELECT
                    (SELECT count(*) FROM factory.execution_stage_events
                     WHERE manifest_digest=%s AND stage='orphaned'),
                    (SELECT count(*) FROM factory.execution_recovery_jobs WHERE run_id=%s),
                    (SELECT count(*) FROM factory.execution_recovery_claims WHERE run_id=%s),
                    (SELECT count(*) FROM factory.task_events WHERE task_id=%s AND action='released'),
                    (SELECT count(*) FROM factory.audit_log WHERE task_id=%s AND action='release'),
                    (SELECT released_at IS NULL FROM factory.runs WHERE run_id=%s),
                    (SELECT released_at IS NULL FROM factory.capacity_allocations WHERE run_id=%s),
                    (SELECT active_count FROM factory.capacity_counters WHERE scope_key='global:writer')""",
                    (execution.manifest_digest, execution.lease.run_id, execution.lease.run_id,
                     task.task_id, task.task_id, execution.lease.run_id, execution.lease.run_id),
                ).fetchone()

        with psycopg.connect(DATABASE_URL, connect_timeout=2,
                             options="-c transaction_timeout=2000 -c statement_timeout=2000 -c lock_timeout=500") as holder:
            self.assertIsNotNone(holder.execute(
                "SELECT scope_key FROM factory.capacity_counters "
                "WHERE scope_key='global:writer' FOR UPDATE"
            ).fetchone())
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(_claim_recovery_or_lock_refusal, self.runtime_store(), candidate)
                with psycopg.connect(DATABASE_URL, autocommit=True, connect_timeout=2,
                                     options="-c statement_timeout=1000 -c lock_timeout=500") as observer:
                    deadline = time.monotonic() + 0.4
                    waiting = False
                    while time.monotonic() < deadline:
                        waiting = observer.execute(
                            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() "
                            "AND usename=%s AND %s=ANY(pg_blocking_pids(pid)))",
                            (self.runtime_login, holder.info.backend_pid),
                        ).fetchone()[0]
                        if waiting:
                            break
                        time.sleep(0.005)
                    self.assertTrue(waiting, "claimant was not positively blocked by exact holder")
                held_at = time.monotonic()
                time.sleep(0.6)  # Controlled holder exceeds the unchanged 500ms lock bound.
                refused = future.result(timeout=1)
                self.assertIsInstance(refused, StoreUnavailable)
                self.assertIsInstance(refused.__cause__, psycopg.errors.LockNotAvailable)
                self.assertLess(time.monotonic() - held_at, 2)
                self.assertEqual(effects(), (0, 0, 0, 0, 0, True, True, 1))
        claim = self.runtime_store().claim_execution_recovery(candidate, OPERATOR)
        self.assertIsInstance(claim, ExecutionRecoveryClaim)
        self.assertEqual(effects(), (1, 1, 1, 1, 1, False, False, 0))
        self.assertIsNone(self.runtime_store().claim_execution_recovery(candidate, OPERATOR))
        self.assertEqual(effects(), (1, 1, 1, 1, 1, False, False, 0))

    def test_heartbeat_winner_revalidation_prevents_recovery_mutation(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-heartbeat-race", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET lease_expires_at=clock_timestamp()+interval '500 milliseconds' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        locked = threading.Event()
        resume = threading.Event()

        def heartbeat_winner():
            with self.runtime_store()._transaction() as cursor:
                cursor.execute(
                    """SELECT run.run_id FROM factory.tasks task
                    JOIN factory.runs run ON run.run_id=task.current_run_id
                    WHERE task.task_id=%s AND run.run_id=%s
                      AND run.lease_expires_at>clock_timestamp()
                    FOR UPDATE OF task,run""",
                    (task.task_id, execution.lease.run_id),
                )
                self.assertIsNotNone(cursor.fetchone())
                locked.set()
                self.assertTrue(resume.wait(timeout=3))
                cursor.execute(
                    "UPDATE factory.runs SET lease_expires_at=clock_timestamp()+interval '30 seconds' "
                    "WHERE run_id=%s",
                    (execution.lease.run_id,),
                )

        with ThreadPoolExecutor(max_workers=2) as executor:
            heartbeat = executor.submit(heartbeat_winner)
            self.assertTrue(locked.wait(timeout=3))
            time.sleep(0.7)
            candidate = recovery_candidate_for_run(
                self.store.execution_recovery_candidates(limit=10, cursor=None),
                execution.lease.run_id,
            )
            recovery = executor.submit(
                self.runtime_store().claim_execution_recovery,
                candidate,
                OPERATOR,
            )
            time.sleep(0.1)
            resume.set()
            heartbeat.result(timeout=3)
            self.assertIsInstance(
                recovery.result(timeout=3), ExecutionRecoveryNotDue
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT task.state,run.state,run.released_at IS NULL,
                run.lease_expires_at>clock_timestamp(),allocation.released_at IS NULL,
                manifest.stage,manifest.terminal_at IS NULL,
                (SELECT count(*) FROM factory.execution_recovery_jobs),
                (SELECT count(*) FROM factory.task_events event
                 WHERE event.task_id=task.task_id AND event.action='released'),
                (SELECT count(*) FROM factory.audit_log audit
                 WHERE audit.task_id=task.task_id AND audit.action='release')
                FROM factory.tasks task JOIN factory.runs run ON run.task_id=task.task_id
                JOIN factory.capacity_allocations allocation ON allocation.run_id=run.run_id
                JOIN factory.execution_manifests manifest ON manifest.run_id=run.run_id
                WHERE task.task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                ("leased", "leased", True, True, True, "prepared", True, 0, 0, 0),
            )

    def test_recovery_contention_stops_fresh_cursor_but_cleanup_lane_continues(self):
        import psycopg

        retry_task, retry_execution = self.claim_execution(
            "recovery-contention-retry",
            capabilities=["notes", "structured_output"],
        )
        self.service.cancel(
            retry_task.task_id,
            reason="contention retry fixture",
            idempotency_key="d" * 64,
            actor=OPERATOR,
            now=NOW,
        )
        blocked_task, blocked_execution = self.claim_execution(
            "recovery-contention-fresh",
            capabilities=["notes", "structured_output"],
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET "
                "lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (blocked_execution.lease.run_id,),
            )
        page = self.store.execution_recovery_candidates(limit=2, cursor=None)
        blocked_candidate = recovery_candidate_for_run(page, blocked_execution.lease.run_id)
        retry_candidate = recovery_candidate_for_run(page, retry_execution.lease.run_id)
        broker = FakeWorkspaceBroker()
        broker.register(
            WorkspaceHandle(
                retry_candidate.task_id,
                retry_candidate.run_id,
                retry_candidate.workspace_handle,
            ),
            WorkspacePolicy(("factory/src",), ("read", "write"), ("LANG",), ()),
        )
        with psycopg.connect(DATABASE_URL) as blocker:
            blocker.execute(
                "SELECT task_id FROM factory.tasks WHERE task_id=%s FOR UPDATE",
                (blocked_task.task_id,),
            )
            started = time.monotonic()
            with self.assertRaises(StoreUnavailable):
                self.runtime_store().claim_execution_recovery(
                    blocked_candidate,
                    OPERATOR,
                    timeout_seconds=3.0,
                )
            self.assertLess(time.monotonic() - started, 3.0)
            result = ExecutionRecovery(
                self.runtime_store(), broker, OPERATOR
            ).reconcile(limit=2)
            self.assertEqual(
                (
                    result.candidates,
                    result.terminalize_failed,
                    result.cancelled,
                    result.cursor,
                ),
                (2, 1, 1, None),
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT task.state,run.state,allocation.released_at IS NULL,
                manifest.stage,manifest.terminal_at IS NULL,
                (SELECT count(*) FROM factory.execution_recovery_jobs job
                 WHERE job.run_id=run.run_id)
                FROM factory.tasks task
                JOIN factory.runs run ON run.run_id=task.current_run_id
                JOIN factory.capacity_allocations allocation ON allocation.run_id=run.run_id
                JOIN factory.execution_manifests manifest ON manifest.run_id=run.run_id
                WHERE task.task_id=%s""",
                (blocked_task.task_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                ("leased", "leased", True, "prepared", True, 0),
            )
            cursor.execute(
                "SELECT status,attempt_count FROM factory.execution_recovery_jobs "
                "WHERE run_id=%s",
                (retry_execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone(), ("succeeded", 1))

    def test_cancel_and_fresh_recovery_race_is_bounded_and_single_terminal(self):
        import psycopg

        task, execution = self.claim_execution(
            "recovery-cancel-race", capabilities=["notes", "structured_output"]
        )
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute(
                "UPDATE factory.runs SET "
                "lease_expires_at=clock_timestamp()-interval '1 second' "
                "WHERE run_id=%s",
                (execution.lease.run_id,),
            )
        candidate = recovery_candidate_for_run(
            self.store.execution_recovery_candidates(limit=2, cursor=None),
            execution.lease.run_id,
        )
        advisory_key = 707_017
        with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
            connection.execute(
                """CREATE FUNCTION factory.test_cancel_recovery_barrier()
                RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                  IF NEW.stage='cancelled' THEN
                    PERFORM pg_advisory_xact_lock(707017);
                  END IF;
                  RETURN NEW;
                END $$"""
            )
            connection.execute(
                """CREATE TRIGGER test_cancel_recovery_barrier
                BEFORE UPDATE ON factory.execution_manifests
                FOR EACH ROW EXECUTE FUNCTION factory.test_cancel_recovery_barrier()"""
            )
        blocker = psycopg.connect(DATABASE_URL, autocommit=True)
        blocker.execute("SELECT pg_advisory_lock(%s)", (advisory_key,))
        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                cancelled = executor.submit(
                    self.service.cancel,
                    task.task_id,
                    reason="cancel wins bounded recovery race",
                    idempotency_key="c" * 64,
                    actor=OPERATOR,
                    now=NOW,
                )
                waiting = False
                for _attempt in range(200):
                    with psycopg.connect(
                        DATABASE_URL
                    ) as observer, observer.cursor() as cursor:
                        cursor.execute(
                            "SELECT EXISTS(SELECT 1 FROM pg_locks "
                            "WHERE locktype='advisory' AND NOT granted)"
                        )
                        waiting = cursor.fetchone()[0]
                    if waiting:
                        break
                    time.sleep(0.01)
                self.assertTrue(waiting, "cancel did not reach recovery barrier")
                started = time.monotonic()
                recovery = executor.submit(
                    self.runtime_store().claim_execution_recovery,
                    candidate,
                    OPERATOR,
                    timeout_seconds=3.0,
                )
                time.sleep(0.1)
                blocker.execute("SELECT pg_advisory_unlock(%s)", (advisory_key,))
                projection = cancelled.result(timeout=3)
                race_result = recovery.result(timeout=3)
                self.assertIsNone(race_result)
                self.assertLess(time.monotonic() - started, 3.0)
                self.assertEqual(projection.status.value, "cancelled")
        finally:
            try:
                blocker.execute("SELECT pg_advisory_unlock(%s)", (advisory_key,))
            finally:
                blocker.close()
            with psycopg.connect(DATABASE_URL, autocommit=True) as connection:
                connection.execute(
                    "DROP TRIGGER IF EXISTS test_cancel_recovery_barrier "
                    "ON factory.execution_manifests"
                )
                connection.execute(
                    "DROP FUNCTION IF EXISTS factory.test_cancel_recovery_barrier()"
                )
        replay = self.service.cancel(
            task.task_id,
            reason="cancel wins bounded recovery race",
            idempotency_key="c" * 64,
            actor=OPERATOR,
            now=NOW,
        )
        self.assertEqual(replay.status.value, "cancelled")
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT task.state,run.state,run.released_at IS NOT NULL,
                allocation.released_at IS NOT NULL,manifest.stage,
                manifest.terminal_at IS NOT NULL,
                (SELECT count(*) FROM factory.execution_stage_events event
                 WHERE event.manifest_digest=manifest.manifest_digest
                   AND event.stage='cancelled'),
                (SELECT count(*) FROM factory.execution_recovery_jobs job
                 WHERE job.run_id=run.run_id),
                (SELECT count(*) FROM factory.execution_proposals proposal
                 WHERE proposal.run_id=run.run_id),
                (SELECT count(*) FROM factory.workspace_results result
                 WHERE result.run_id=run.run_id)
                FROM factory.tasks task JOIN factory.runs run ON run.task_id=task.task_id
                JOIN factory.capacity_allocations allocation ON allocation.run_id=run.run_id
                JOIN factory.execution_manifests manifest ON manifest.run_id=run.run_id
                WHERE task.task_id=%s""",
                (task.task_id,),
            )
            self.assertEqual(
                cursor.fetchone(),
                ("cancelled", "released", True, True, "cancelled", True, 1, 1, 0, 0),
            )

    def test_recovery_definers_reject_unbounded_runtime_sessions(self):
        import psycopg

        calls = (
            "SELECT factory.execution_recovery_candidates(2,NULL,NULL)",
            "SELECT factory.execution_recovery_context(NULL::uuid,NULL::uuid,"
            "NULL::char(64),NULL::text,NULL::timestamptz)",
            "SELECT factory.execution_recovery_claim(NULL::uuid,NULL::uuid,"
            "NULL::char(64),NULL::text,NULL::timestamptz,NULL::integer)",
            "SELECT factory.execution_recovery_cancel_task(NULL::uuid)",
            "SELECT factory.execution_recovery_cleanup_succeeded("
            "NULL::uuid,NULL::uuid,NULL::char(64),NULL::text,NULL::timestamptz,"
            "NULL::text,NULL::uuid,NULL::bigint,NULL::text,NULL::boolean)",
            "SELECT factory.execution_recovery_cleanup_failed("
            "NULL::uuid,NULL::uuid,NULL::char(64),NULL::text,NULL::timestamptz,"
            "NULL::text,NULL::uuid,NULL::bigint,NULL::text,NULL::boolean)",
            "SELECT factory.read_combined_metrics_snapshot()",
        )
        for statement_timeout, lock_timeout, transaction_timeout in (
            ("0", "500ms", "3s"),
            ("6s", "500ms", "3s"),
            ("5s", "0", "3s"),
            ("5s", "501ms", "3s"),
            ("5s", "500ms", "0"),
            ("5s", "500ms", "4s"),
        ):
            with self.subTest(
                statement_timeout=statement_timeout,
                lock_timeout=lock_timeout,
                transaction_timeout=transaction_timeout,
            ), psycopg.connect(self.runtime_url, autocommit=True) as connection:
                connection.execute("SET ROLE factory_runtime")
                connection.execute(f"SET statement_timeout='{statement_timeout}'")
                connection.execute(f"SET lock_timeout='{lock_timeout}'")
                connection.execute(f"SET transaction_timeout='{transaction_timeout}'")
                for statement in calls:
                    with self.subTest(statement=statement), self.assertRaisesRegex(
                        psycopg.errors.RaiseException, "bounded"
                    ):
                        connection.execute(statement)
        with psycopg.connect(self.runtime_url, autocommit=True) as connection:
            connection.execute("SET ROLE factory_runtime")
            connection.execute("SET statement_timeout='5s'")
            connection.execute("SET lock_timeout='500ms'")
            connection.execute("SET transaction_timeout='3s'")
            self.assertIsInstance(connection.execute(calls[0]).fetchone()[0], dict)
            self.assertIsNone(connection.execute(calls[1]).fetchone()[0])
            self.assertIsNone(connection.execute(calls[2]).fetchone()[0])
            self.assertEqual(connection.execute(calls[3]).fetchone()[0], "not_eligible")
            self.assertFalse(connection.execute(calls[4]).fetchone()[0])
            self.assertFalse(connection.execute(calls[5]).fetchone()[0])
            self.assertIsInstance(connection.execute(calls[6]).fetchone()[0], dict)
        started = time.monotonic()
        with self.assertRaises(StoreUnavailable):
            with self.runtime_store()._transaction(
                connect_timeout=2,
                lock_timeout="500ms",
                statement_timeout="900ms",
                transaction_timeout="1s",
            ) as cursor:
                cursor.execute("SELECT pg_sleep(0.6)")
                cursor.execute("SELECT pg_sleep(0.6)")
        self.assertLess(time.monotonic() - started, 3.0)
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                (SELECT count(*) FROM factory.execution_recovery_jobs),
                (SELECT count(*) FROM factory.execution_recovery_claims),
                (SELECT count(*) FROM factory.execution_recovery_outcomes)"""
            )
            self.assertEqual(cursor.fetchone(), (0, 0, 0))

    def test_execution_metrics_are_fixed_bounded_atomic_and_least_privilege(self):
        import psycopg

        initial = self.store.metrics()
        self.assertEqual(
            set(initial),
            {
                "factory_intake_and_rejection_outcomes_total",
                "factory_lease_reclaim_and_fence_rejection_total",
                "factory_capacity_budget_kill_and_reconcile_outcomes_total",
                "factory_execution_claim_and_stage_outcomes_total",
                "factory_execution_protocol_and_proposal_outcomes_total",
                "factory_execution_orphan_and_cleanup_outcomes_total",
            },
        )
        self.assertEqual(
            initial["factory_execution_claim_and_stage_outcomes_total"],
            {
                "claimed": 0,
                "prepared": 0,
                "running": 0,
                "collecting": 0,
                "completed": 0,
                "failed": 0,
                "needs_human": 0,
                "cancelled": 0,
                "orphaned": 0,
            },
        )
        _task, execution = self.claim_execution(
            "execution-metrics", capabilities=["notes", "structured_output"]
        )
        updated = self.store.metrics()
        self.assertEqual(
            (
                updated["factory_execution_claim_and_stage_outcomes_total"]["claimed"],
                updated["factory_execution_claim_and_stage_outcomes_total"]["prepared"],
            ),
            (1, 1),
        )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT function.provolatile,function.prosecdef,function.proconfig,
                has_function_privilege(
                  'factory_runtime','factory.read_combined_metrics_snapshot()','EXECUTE'),
                has_function_privilege(
                  'factory_artifact_attestor',
                  'factory.read_combined_metrics_snapshot()','EXECUTE'),
                EXISTS(
                  SELECT 1 FROM aclexplode(
                    COALESCE(function.proacl,acldefault('f',function.proowner))) acl
                  WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')
                FROM pg_proc function
                WHERE function.oid='factory.read_combined_metrics_snapshot()'::regprocedure"""
            )
            self.assertEqual(
                cursor.fetchone(),
                ("s", True, ["search_path=pg_catalog, factory"], True, False, False),
            )
            cursor.execute(
                """SELECT column_name FROM information_schema.columns
                WHERE table_schema='factory'
                  AND table_name='execution_metric_counters'
                ORDER BY ordinal_position"""
            )
            columns = [row[0] for row in cursor.fetchall()]
            self.assertEqual(len(columns), 19)
            self.assertEqual(columns[0], "singleton")
            cursor.execute(
                """SELECT
                has_table_privilege(
                  'factory_runtime','factory.execution_metric_counters',
                  'SELECT,INSERT,UPDATE,DELETE'),
                has_table_privilege(
                  'factory_runtime','factory.execution_recovery_jobs',
                  'SELECT,INSERT,UPDATE,DELETE'),
                has_table_privilege(
                  'factory_artifact_attestor','factory.execution_recovery_claims',
                  'SELECT,INSERT,UPDATE,DELETE')"""
            )
            self.assertEqual(cursor.fetchone(), (False, False, False))
            capability_names = (
                "execution_recovery_candidates",
                "execution_recovery_context",
                "execution_recovery_claim",
                "execution_recovery_cancel_task",
                "execution_recovery_cleanup_succeeded",
                "execution_recovery_cleanup_failed",
                "read_combined_metrics_snapshot",
                "execution_recovery_require_bounds",
                "execution_metric_increment",
                "execution_metric_row_delta",
            )
            cursor.execute(
                """SELECT function.proname,
                has_function_privilege('factory_runtime',function.oid,'EXECUTE'),
                has_function_privilege(
                  'factory_artifact_attestor',function.oid,'EXECUTE'),
                EXISTS(SELECT 1 FROM aclexplode(COALESCE(
                  function.proacl,acldefault('f',function.proowner))) acl
                  WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')
                FROM pg_proc function JOIN pg_namespace namespace
                  ON namespace.oid=function.pronamespace
                WHERE namespace.nspname='factory' AND function.proname=ANY(%s)
                ORDER BY function.proname""",
                (list(capability_names),),
            )
            function_acl = {
                name: (runtime, attestor, public)
                for name, runtime, attestor, public in cursor.fetchall()
            }
            self.assertEqual(set(function_acl), set(capability_names))
            for name in capability_names[:7]:
                self.assertEqual(function_acl[name], (True, False, False))
            for name in capability_names[7:]:
                self.assertEqual(function_acl[name], (False, False, False))
            cursor.execute(
                """SELECT relation.relname,
                has_table_privilege('factory_runtime',relation.oid,
                  'SELECT,INSERT,UPDATE,DELETE'),
                has_table_privilege('factory_artifact_attestor',relation.oid,
                  'SELECT,INSERT,UPDATE,DELETE'),
                EXISTS(SELECT 1 FROM aclexplode(COALESCE(
                  relation.relacl,acldefault('r',relation.relowner))) acl
                  WHERE acl.grantee=0 AND acl.privilege_type=ANY(
                    ARRAY['SELECT','INSERT','UPDATE','DELETE']))
                FROM pg_class relation JOIN pg_namespace namespace
                  ON namespace.oid=relation.relnamespace
                WHERE namespace.nspname='factory' AND relation.relname=ANY(%s)
                ORDER BY relation.relname""",
                (
                    [
                        "execution_recovery_jobs",
                        "execution_recovery_claims",
                        "execution_recovery_outcomes",
                        "execution_metric_counters",
                    ],
                ),
            )
            self.assertEqual(
                cursor.fetchall(),
                [
                    ("execution_metric_counters", False, False, False),
                    ("execution_recovery_claims", False, False, False),
                    ("execution_recovery_jobs", False, False, False),
                    ("execution_recovery_outcomes", False, False, False),
                ],
            )
            cursor.execute(
                "SET LOCAL plan_cache_mode=force_generic_plan; "
                "SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off"
            )
            cursor.execute(
                """PREPARE recovery_retry_plan(timestamptz,integer) AS
                SELECT job.run_id FROM factory.execution_recovery_jobs job
                WHERE job.status<>'succeeded' AND job.next_claim_at<=$1
                  AND (job.status<>'claimed' OR job.claim_expires_at<=$1)
                ORDER BY job.next_claim_at,job.updated_at,job.run_id LIMIT $2"""
            )
            cursor.execute(
                "EXPLAIN (FORMAT TEXT) EXECUTE recovery_retry_plan("
                "'2026-09-02T00:00:00Z'::timestamptz,50)"
            )
            retry_plan = "\n".join(row[0] for row in cursor.fetchall()).lower()
            self.assertIn("execution_recovery_jobs_claimable", retry_plan)
            self.assertIn("index cond", retry_plan)
            self.assertIn("next_claim_at", retry_plan)
            cursor.execute(
                """PREPARE recovery_fresh_start(integer) AS
                SELECT manifest.run_id FROM factory.execution_manifests manifest
                WHERE manifest.terminal_at IS NULL AND NOT EXISTS(
                  SELECT 1 FROM factory.execution_recovery_jobs job
                  WHERE job.run_id=manifest.run_id)
                ORDER BY manifest.updated_at,manifest.run_id LIMIT $1"""
            )
            cursor.execute(
                "EXPLAIN (FORMAT TEXT) EXECUTE recovery_fresh_start(50)"
            )
            fresh_start_plan = "\n".join(
                row[0] for row in cursor.fetchall()
            ).lower()
            self.assertIn("execution_manifests_recovery", fresh_start_plan)
            cursor.execute(
                """PREPARE recovery_fresh_after(timestamptz,uuid,integer) AS
                SELECT manifest.run_id FROM factory.execution_manifests manifest
                WHERE manifest.terminal_at IS NULL
                  AND (manifest.updated_at,manifest.run_id)>($1,$2)
                  AND NOT EXISTS(
                    SELECT 1 FROM factory.execution_recovery_jobs job
                    WHERE job.run_id=manifest.run_id)
                ORDER BY manifest.updated_at,manifest.run_id LIMIT $3"""
            )
            cursor.execute(
                "EXPLAIN (FORMAT TEXT) EXECUTE recovery_fresh_after("
                "'2026-09-02T00:00:00Z'::timestamptz,"
                "'00000000-0000-0000-0000-000000000000'::uuid,50)"
            )
            fresh_after_plan = "\n".join(
                row[0] for row in cursor.fetchall()
            ).lower()
            self.assertIn("execution_manifests_recovery", fresh_after_plan)
            self.assertIn("index cond", fresh_after_plan)
            self.assertIn("updated_at", fresh_after_plan)
            self.assertIn("run_id", fresh_after_plan)
        with psycopg.connect(self.runtime_url, autocommit=True) as connection:
            connection.execute("SET ROLE factory_runtime")
            with self.assertRaisesRegex(Exception, "bounded combined metrics"):
                connection.execute("SELECT factory.read_combined_metrics_snapshot()")
        self.assertEqual(execution.stage.value, "prepared")


    def test_usage_component_columns_bind_duplicate_evidence_and_task_totals(self):
        import psycopg

        task, execution = self.claim_execution(
            "usage-components", capabilities=["structured_output", "usage"]
        )
        first = self.store.observe_usage(
            execution.lease, "component-call", "a" * 64, 26, 24, 20, WORKER,
            input_tokens=10, output_tokens=4, reasoning_tokens=2,
            cached_input_tokens=3, cache_write_tokens=5,
        )
        duplicate = self.store.observe_usage(
            execution.lease, "component-call", "a" * 64, 26, 24, 20, WORKER,
            input_tokens=10, output_tokens=4, reasoning_tokens=2,
            cached_input_tokens=3, cache_write_tokens=5,
        )
        self.assertEqual((first.observation_id, duplicate.created), (duplicate.observation_id, False))
        with self.assertRaisesRegex(StoreError, "provider call id reused"):
            self.store.observe_usage(
                execution.lease, "component-call", "a" * 64, 26, 24, 20, WORKER,
                input_tokens=9, output_tokens=5, reasoning_tokens=2,
                cached_input_tokens=3, cache_write_tokens=5,
            )
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT input_tokens,output_tokens,reasoning_tokens,cached_input_tokens,cache_write_tokens FROM factory.usage_observations WHERE observation_id=%s",
                (first.observation_id,),
            )
            self.assertEqual(cursor.fetchone(), (10, 4, 2, 3, 5))
            cursor.execute(
                "SELECT cost_observed_micros,tokens_observed FROM factory.tasks WHERE task_id=%s",
                (task.task_id,),
            )
            self.assertEqual(cursor.fetchone(), (26, 24))

    def test_v2_non_usage_proposals_commit_through_the_store(self):
        """V2 versioning must not require non-usage facts to become usage values."""
        task, execution = self.claim_execution(
            "v2-non-usage", capabilities=["notes", "structured_output"]
        )
        for sequence, event_type, payload in (
            (1, "note.proposed", {"note_type": "finding", "body": "bounded", "evidence": []}),
            (2, "run.completed", {"summary": "complete"}),
        ):
            with self.subTest(event_type=event_type):
                event = CanonicalEvent.from_payload(
                    task_id=execution.lease.task_id, run_id=execution.lease.run_id,
                    packet_digest=execution.packet_digest, sequence=sequence,
                    event_type=event_type, payload=payload,
                    protocol_version=PROTOCOL_VERSION_V2,
                )
                proposal = ProposalBroker().accept(
                    event, self.store.proposal_context(execution.lease, execution.packet_digest),
                    owner=WORKER.actor_id, fence=execution.lease.fence,
                )
                self.assertEqual(
                    self.store.commit_execution_proposal(
                        execution.lease, proposal, WORKER, event=event
                    ),
                    proposal,
                )

    def test_v2_usage_rolls_back_proposal_when_observation_write_fails_then_retries(self):
        """The v2 proposal and its accounting observation are one transaction."""
        import psycopg

        task, execution = self.claim_execution(
            "v2-usage-atomic-retry", capabilities=["structured_output", "usage"]
        )
        table = PriceTableV1(1, 1_000_000, 2_000_000, 3_000_000, 250_000, 500_000)
        payload = {
            "provider_call_id": "atomic-v2-call",
            "price_table": table.to_dict(),
            "price_table_digest": price_table_digest(table),
            "input_tokens": 10,
            "output_tokens": 4,
            "reasoning_tokens": 2,
            "cached_input_tokens": 3,
            "cache_write_tokens": 5,
            "output_bytes": 20,
        }
        key = "a" * 64
        original = self.store._observe_usage_locked

        def fail_after_observation(*args, **kwargs):
            original(*args, **kwargs)
            raise StoreUnavailable("fault after observation")

        self.store._observe_usage_locked = fail_after_observation
        try:
            with self.assertRaisesRegex(StoreUnavailable, "fault after observation"):
                self.service.commit_execution_proposal(
                    execution.lease, packet_digest=execution.packet_digest, sequence=1,
                    event_type="usage.reported", payload=payload, actor=WORKER,
                    idempotency_key=key, protocol_version=PROTOCOL_VERSION_V2,
                )
        finally:
            self.store._observe_usage_locked = original
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM factory.execution_proposals WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone()[0], 0)
            cursor.execute(
                "SELECT count(*) FROM factory.usage_observations WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone()[0], 0)
        proposal = self.service.commit_execution_proposal(
            execution.lease, packet_digest=execution.packet_digest, sequence=1,
            event_type="usage.reported", payload=payload, actor=WORKER,
            idempotency_key=key, protocol_version=PROTOCOL_VERSION_V2,
        )
        self.assertEqual((proposal.total_tokens, proposal.cost_usd_micros), (24, 26))
        with psycopg.connect(DATABASE_URL) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM factory.execution_proposals WHERE run_id=%s",
                (execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute(
                """SELECT cost_usd_micros,token_units,cached_input_tokens,cache_write_tokens
                FROM factory.usage_observations WHERE run_id=%s""",
                (execution.lease.run_id,),
            )
            self.assertEqual(cursor.fetchone(), (26, 24, 3, 5))
            cursor.execute(
                "SELECT cost_observed_micros,tokens_observed FROM factory.tasks WHERE task_id=%s",
                (task.task_id,),
            )
            self.assertEqual(cursor.fetchone(), (26, 24))


FRESH_CLUSTER_DATABASE_URL = os.environ.get("FACTORY_FRESH_CLUSTER_DATABASE_URL")


@unittest.skipUnless(
    FRESH_CLUSTER_DATABASE_URL,
    "FACTORY_FRESH_CLUSTER_DATABASE_URL must name an empty disposable PG17 cluster",
)
class FreshClusterArtifactAttestorMigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        if os.environ.get('FACTORY_TEST_POSTGRES_JOURNAL'):
            from factory.tests.postgres_restart_probe import _assert_disposable_target
            _assert_disposable_target(
                FRESH_CLUSTER_DATABASE_URL,
                os.environ['FACTORY_FRESH_POSTGRES_CONTAINER'],
                os.environ['FACTORY_FRESH_POSTGRES_CONTAINER_ID'],
                os.environ['FACTORY_TEST_POSTGRES_NONCE'],
            )

        migrations = discover_migrations()
        if (len(migrations) != 37 or
                [item.version for item in migrations] != list(range(1, 38)) or
                migrations[14].name != "015_execution_canonical_persistence.sql"):
            raise AssertionError("fresh-cluster test requires the complete current migration history 001..037")
        with psycopg.connect(FRESH_CLUSTER_DATABASE_URL) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT to_regnamespace('factory'),to_regrole('factory_artifact_attestor')")
                if cursor.fetchone() != (None, None):
                    raise AssertionError("fresh-cluster database and capability role must be absent")
                cursor.execute("CREATE SCHEMA factory")
                cursor.execute(
                    """CREATE TABLE factory.schema_migrations (
                    version integer PRIMARY KEY,name text UNIQUE NOT NULL,
                    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
                    applied_at timestamptz NOT NULL DEFAULT now())"""
                )
                for migration in migrations[:14]:
                    cursor.execute(migration.sql)
                    cursor.execute(
                        "INSERT INTO factory.schema_migrations(version,name,sha256) "
                        "VALUES (%s,%s,%s)",
                        (migration.version, migration.name, migration.sha256),
                    )

    def assert_schema14_without_015_residue(self):
        import psycopg

        with psycopg.connect(FRESH_CLUSTER_DATABASE_URL) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT max(version),
                    to_regclass('factory.execution_artifact_attestations'),
                    to_regprocedure('factory.execution_object_has_exact_keys(jsonb,text[])'),
                    EXISTS(SELECT 1 FROM information_schema.columns
                      WHERE table_schema='factory' AND table_name='workspace_results'
                        AND column_name='m4_status')
                    FROM factory.schema_migrations"""
                )
                self.assertEqual(cursor.fetchone(), (14, None, None, False))

    def test_unsafe_role_or_membership_rolls_back_then_absent_role_is_created_least_privilege(self):
        import psycopg

        with psycopg.connect(FRESH_CLUSTER_DATABASE_URL, autocommit=True) as connection:
            connection.execute(
                "CREATE ROLE factory_artifact_attestor NOLOGIN NOINHERIT"
            )
            connection.execute(
                "GRANT factory_runtime TO factory_artifact_attestor WITH INHERIT FALSE, SET TRUE"
            )
        with self.assertRaisesRegex(RoleSafetyError, "role membership boundary is unsafe"):
            PostgresMigrator(FRESH_CLUSTER_DATABASE_URL).apply()
        self.assert_schema14_without_015_residue()
        with psycopg.connect(FRESH_CLUSTER_DATABASE_URL, autocommit=True) as connection:
            connection.execute("REVOKE factory_runtime FROM factory_artifact_attestor")
            connection.execute("DROP ROLE factory_artifact_attestor")
            connection.execute("CREATE ROLE factory_artifact_attestor LOGIN NOINHERIT")
        with self.assertRaisesRegex(RoleSafetyError, "group role has unsafe attributes"):
            PostgresMigrator(FRESH_CLUSTER_DATABASE_URL).apply()
        self.assert_schema14_without_015_residue()
        with psycopg.connect(FRESH_CLUSTER_DATABASE_URL, autocommit=True) as connection:
            connection.execute("DROP ROLE factory_artifact_attestor")

        migrator = PostgresMigrator(FRESH_CLUSTER_DATABASE_URL)
        migrations = discover_migrations()
        with mock.patch("getzilla_factory.migrations.discover_migrations", return_value=migrations[:-1]):
            applied = migrator.apply()
        self.assertEqual(
            [(item.version, item.name) for item in applied],
            [(item.version, item.name) for item in migrations[14:-1]],
        )
        prefix = migrator.status()
        self.assertEqual(prefix[-1].version, migrations[-2].version)
        self.assertEqual(migrator.apply(), (migrations[-1],))
        self.assertEqual(migrator.status()[:-1], prefix)
        self.assertEqual(migrator.apply(), ())
        with psycopg.connect(FRESH_CLUSTER_DATABASE_URL) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT rolcanlogin,rolinherit,rolsuper,rolcreaterole,rolcreatedb,
                    rolreplication,rolbypassrls,rolconfig
                    FROM pg_roles WHERE rolname='factory_artifact_attestor'"""
                )
                self.assertEqual(
                    cursor.fetchone(),
                    (False, False, False, False, False, False, False, None),
                )
                cursor.execute(
                    """SELECT count(*) FROM pg_auth_members membership
                    JOIN pg_roles parent ON parent.oid=membership.roleid
                    JOIN pg_roles member ON member.oid=membership.member
                    WHERE parent.rolname='factory_artifact_attestor'
                       OR member.rolname='factory_artifact_attestor'"""
                )
                self.assertEqual(cursor.fetchone()[0], 0)
                cursor.execute(
                    """SELECT
                    has_schema_privilege('factory_artifact_attestor','factory','USAGE'),
                    has_function_privilege(
                      'factory_artifact_attestor',
                      'factory.execution_record_artifact_attestation(jsonb)','EXECUTE'),
                    has_function_privilege(
                      'factory_runtime',
                      'factory.execution_record_artifact_attestation(jsonb)','EXECUTE'),
                    has_function_privilege(
                      'factory_artifact_attestor',
                      'factory.execution_start(uuid,uuid,text,bigint,char,char,char,text,text,jsonb,jsonb)',
                      'EXECUTE'),
                    has_table_privilege(
                      'factory_artifact_attestor',
                      'factory.execution_artifact_attestations','SELECT,INSERT,UPDATE,DELETE'),
                    has_table_privilege(
                      'factory_runtime',
                      'factory.execution_artifact_attestations','SELECT,INSERT,UPDATE,DELETE')"""
                )
                self.assertEqual(cursor.fetchone(), (True, True, False, False, False, False))
                cursor.execute(
                    """SELECT COALESCE(array_agg(COALESCE(role.rolname,'PUBLIC')
                      ORDER BY COALESCE(role.rolname,'PUBLIC')),ARRAY[]::name[])
                    FROM pg_proc function
                    CROSS JOIN LATERAL aclexplode(
                      COALESCE(function.proacl,acldefault('f',function.proowner))
                    ) acl
                    LEFT JOIN pg_roles role ON role.oid=acl.grantee
                    WHERE function.oid=
                      'factory.execution_record_artifact_attestation(jsonb)'::regprocedure
                      AND acl.privilege_type='EXECUTE'"""
                )
                self.assertEqual(
                    set(cursor.fetchone()[0]),
                    {connection.info.user, "factory_artifact_attestor"},
                )
                cursor.execute("SELECT version,name,sha256 FROM factory.schema_migrations ORDER BY version")
                self.assertEqual(
                    cursor.fetchall(),
                    [(migration.version, migration.name, migration.sha256) for migration in discover_migrations()],
                )

if __name__ == "__main__":
    unittest.main()
