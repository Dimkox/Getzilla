"""Ordinary SQL provenance/integrity fixtures; no HTTP or private source payloads."""
import unittest
import uuid

from getzilla_factory.result_contracts import ResultEnvelopeV2
from factory.tests import test_execution_persistence_postgres as fixtures
from factory.tests.test_postgres_integration import DATABASE_URL, WORKER
from factory.tests.test_result_admission_api import envelope


@unittest.skipUnless(DATABASE_URL, 'owned disposable PostgreSQL required')
class ResultGradePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.ExecutionPersistencePostgresTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        fixtures.ExecutionPersistencePostgresTests.tearDownClass()

    def setUp(self):
        self.fixture = fixtures.ExecutionPersistencePostgresTests('runTest')
        self.fixture.setUp()
        self.task, self.execution = self.fixture.claim_execution('ordinary-grade-contract', capabilities=['text'])

    def admit(self, protected=False):
        lease = self.execution.lease
        with self.fixture.store._transaction() as cursor:
            cursor.execute('SELECT attempt_id FROM factory.attempts WHERE run_id=%s', (lease.run_id,))
            attempt = str(cursor.fetchone()[0])
        value = envelope(repository_id=self.task.repository_id, task_id=lease.task_id, run_id=lease.run_id,
            fence=lease.fence, packet_digest=lease.packet_digest, attempt_id=attempt,
            source_operation=('access:' if protected else 'ordinary:') + uuid.uuid4().hex,
            policy_version='access-local-text/v1' if protected else 'result-sanitizer/1')
        # The existing envelope helper's payload is the ordinary public string 'safe'.
        record = ResultEnvelopeV2.from_dict(value)
        self.fixture.store.admit_result(record, actor=WORKER, idempotency_key=uuid.uuid4().hex * 2,
                                        correlation_id='ordinary-grade-unit')
        return record

    def test_source_grade_is_stamped_at_insert_and_is_immutable(self):
        import psycopg
        ordinary, protected = self.admit(), self.admit(True)
        with psycopg.connect(DATABASE_URL) as connection:
            grades = dict(connection.execute('SELECT trim(envelope_digest),access_grade FROM factory.result_sources_v1').fetchall())
        self.assertEqual(grades[ordinary.record_digest], 'ordinary')
        self.assertEqual(grades[protected.record_digest], 'protected')
        with self.assertRaisesRegex(psycopg.errors.RaiseException, 'immutable result source'):
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute("UPDATE factory.result_sources_v1 SET access_grade='ordinary' WHERE envelope_digest=%s",
                                   (protected.record_digest,))
        read = self.fixture.store.result_envelope(ordinary.repository_id, ordinary.task_id, ordinary.record_digest)
        self.assertEqual(read.to_dict(), ordinary.to_dict())

    def insert_outbox(self, record, phase):
        import psycopg
        digest = uuid.uuid4().hex * 2
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute('INSERT INTO factory.next_model_request_outbox_v1 '
                '(request_digest,envelope_digest,task_id,run_id,attempt_id,repository_id,fence,packet_digest,'
                'dispatch_phase,operation_id,observation_deadline) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'
                "clock_timestamp()+interval '2 seconds')",
                (digest, record.record_digest, record.task_id, record.run_id, record.attempt_id,
                 record.repository_id, record.fence, record.packet_digest, phase, 'factory-result:' + digest))
        return digest

    def test_missing_or_pruned_outbox_does_not_erase_source_grade(self):
        import psycopg
        record = self.admit(True)
        with psycopg.connect(DATABASE_URL) as connection:
            self.assertEqual(connection.execute('SELECT access_grade FROM factory.result_sources_v1 '
                'WHERE envelope_digest=%s', (record.record_digest,)).fetchone(), ('protected',))
        digest = self.insert_outbox(record, 'blocked')
        with psycopg.connect(DATABASE_URL) as connection:
            self.assertEqual(connection.execute('SELECT source_grade FROM factory.next_model_request_outbox_v1 '
                'WHERE request_digest=%s', (digest,)).fetchone(), ('protected',))
            connection.execute('DELETE FROM factory.next_model_request_outbox_v1 WHERE request_digest=%s', (digest,))
            self.assertEqual(connection.execute('SELECT access_grade FROM factory.result_sources_v1 '
                'WHERE envelope_digest=%s', (record.record_digest,)).fetchone(), ('protected',))

    def test_source_grade_blocks_ordinary_dispatch_even_without_access_binding(self):
        import psycopg
        record = self.admit(True)
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.insert_outbox(record, 'pending')
        digest = self.insert_outbox(record, 'blocked')
        with psycopg.connect(DATABASE_URL) as connection:
            self.assertEqual(connection.execute('SELECT factory.claim_model_requests_v1(%s,%s,%s)',
                ('ordinary-unit-dispatcher', 1, 5)).fetchone()[0], [])
        with self.assertRaisesRegex(psycopg.errors.RaiseException, 'immutable result provenance'):
            with psycopg.connect(DATABASE_URL) as connection:
                connection.execute("UPDATE factory.next_model_request_outbox_v1 SET source_grade='ordinary' WHERE request_digest=%s",
                                   (digest,))

    def test_runtime_inventory_protected_access_and_retirement_remain_separate(self):
        from getzilla_factory.contracts import canonical_digest,canonical_json
        lease=self.execution.lease
        store=self.fixture.store
        def census():
            observation=store.runtime_effect_inventory()
            self.assertIsNotNone(observation)
            self.assertFalse(observation.complete)
            self.assertIsNone(observation.recovery_count)
            return observation
        with store._transaction() as cursor:
            cursor.execute("SELECT attempt_id FROM factory.attempts WHERE run_id=%s",(lease.run_id,))
            attempt=str(cursor.fetchone()[0])
        payload=canonical_json({"contract":"factory.local-retrieval162/v1","fixture":"safe"}).decode()
        value=envelope(repository_id=self.task.repository_id,task_id=lease.task_id,run_id=lease.run_id,
            fence=lease.fence,packet_digest=lease.packet_digest,attempt_id=attempt,
            source_operation="access:fixture-inventory",policy_version="access-local-text/v1",
            sanitized_payload=payload,sanitized_payload_digest=canonical_digest(payload))
        record=ResultEnvelopeV2.from_dict(value)
        store.admit_result(record,actor=WORKER,idempotency_key="a"*64,correlation_id="inventory-protected-fixture")
        self.assertEqual(census().get("source_without_outbox"),1)
        binding={"contract":"factory-owned-access-release/v1","execution_packet_digest":lease.packet_digest,
            "authority_revision":1,"permission_digest":"b"*64,"destination_id":"fixture-destination",
            "destination_revision":1,"lineage":[[["fixture-tenant","fixture-project","fixture-source"]]],
            "transform":"fixture","payload_digest":value["sanitized_payload_digest"],"principal_id":lease.owner}
        canonical=canonical_json(binding).decode()
        binding_digest=canonical_digest(binding)
        with store._transaction() as cursor:
            cursor.execute("SELECT factory.stage_access_release_v1(%s,%s,%s,%s)",(record.record_digest,lease.owner,canonical,binding_digest))
            request=cursor.fetchone()[0]
            # Synthetic fixture destination metadata only, no recipient transport.
            identity=canonical_json({"kind":"uds","device":1,"inode":2}).decode()
            cursor.execute("SELECT factory.bind_access_destination_v1(%s,%s,%s)",(request,binding_digest,identity))
        self.assertEqual(census().get("protected_prepared"),1)
        self.assertEqual(census().get("ordinary_blocked"),0)
        claim="c"*64
        with store._transaction() as cursor:
            cursor.execute("SELECT factory.claim_access_release_v1(%s,%s,%s,%s)",(request,binding_digest,lease.owner,claim))
        self.assertEqual(census().get("protected_sending"),1)
        with store._transaction() as cursor:
            cursor.execute("SELECT factory.observe_access_release_v1(%s,%s,%s,%s)",(request,claim,"unknown",None))
        self.assertEqual(census().get("protected_unknown"),1)
        retirement_claim="d"*64
        with store._transaction() as cursor:
            cursor.execute("SELECT factory.access_retirement_metadata_v1(%s)",(record.record_digest,))
            metadata=cursor.fetchone()[0]
            cursor.execute("SELECT factory.retire_access_result_v1(%s,%s,%s,%s,%s)",(record.record_digest,
                canonical_json(metadata["scope"]).decode(),"fixture-operator","operator_retire",retirement_claim))
        self.assertEqual(census().get("retirement_sending"),1)
        self.assertEqual(census().get("retired_source_unconfirmed"),1)
        with store._transaction() as cursor:
            cursor.execute("SELECT factory.observe_access_retirement_v1(%s,%s,%s,%s)",(record.record_digest,retirement_claim,"unknown",None))
        self.assertEqual(census().get("retirement_unknown"),1)
        self.assertEqual(census().get("protected_unknown"),1)

    def test_grade_trigger_functions_do_not_add_runtime_write_privileges(self):
        with self.fixture.store._transaction() as cursor:
            for function in ('stamp_result_access_grade_v1()', 'stamp_outbox_access_grade_v1()'):
                cursor.execute('SELECT has_function_privilege(current_user,%s,%s)', ('factory.' + function, 'EXECUTE'))
                self.assertFalse(cursor.fetchone()[0])
            for table, column in (('result_sources_v1', 'access_grade'), ('next_model_request_outbox_v1', 'source_grade')):
                cursor.execute('SELECT has_column_privilege(current_user,%s,%s,%s)', ('factory.'+table, column, 'UPDATE'))
                self.assertFalse(cursor.fetchone()[0])
