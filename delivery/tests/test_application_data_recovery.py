"""Real SQLite backup and code rollback preserve writes after the backup."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from delivery.tests.test_application_target import bundle
from factory.runtime.getzilla_application_runtime import SystemdApplicationRuntime

from getzilla_delivery.application_recovery import SQLiteApplicationGuard
from getzilla_delivery.application_target import ApplicationTarget


class ApplicationDataRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime = SystemdApplicationRuntime(port=18124)
        self.target = ApplicationTarget(self.root, verify_release=lambda _: True, runtime=self.runtime,
                                        data_guard=SQLiteApplicationGuard())
        self.db = self.root / 'data/state.db'
        self.grant = lambda request: 'c'*64
        release, raw = bundle(1)
        first = self.target.prepare('first', release, raw)
        with patch.object(self.runtime, 'start'), patch.object(self.runtime, 'observe', return_value=True):
            self.target.activate(first.request_digest, authority=self.grant)
        self.first = first.request_digest
        self.first_artifact = release.artifact_sha256
        with sqlite3.connect(self.db) as connection:
            connection.execute('CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)')
            connection.execute('INSERT INTO records(value) VALUES (?)', ('before',))

    def fail_upgrade(self, *, change_schema=False):
        release, raw = bundle(2)
        second = self.target.prepare('second', release, raw)
        self.second_artifact = release.artifact_sha256
        self.assertIsNotNone(second.backup)
        with sqlite3.connect(self.db) as connection:
            connection.execute('INSERT INTO records(value) VALUES (?)', ('after-backup',))
            if change_schema:
                connection.execute('ALTER TABLE records ADD COLUMN extra TEXT')
        with patch.object(self.runtime, 'start', side_effect=TimeoutError), patch.object(self.runtime, 'observe', return_value=False):
            result = self.target.activate(second.request_digest, authority=self.grant)
        self.assertEqual(result['phase'], 'needs_human')
        return second.request_digest

    def test_automatic_recovery_uses_recorded_baseline_even_after_pointer_changed(self):
        failed = self.fail_upgrade()
        self.assertEqual(self.target.previous_activation(failed), self.first)
        self.assertEqual(self.target.observe()['release_id'], self.second_artifact)
        with (patch.object(self.runtime, 'start') as start, patch.object(self.runtime, 'stop'),
              patch.object(self.runtime, 'observe', return_value=True)):
            first = self.target.activate_with_recovery(failed, authority=self.grant)
            self.assertEqual(first['state'], 'recovered')
            self.assertEqual(self.target.previous_activation(failed), self.first)
            again = self.target.activate_with_recovery(failed, authority=self.grant)
            self.assertEqual(again['state'], 'already_recovered')
            start.assert_called_once()
        with sqlite3.connect(self.db) as connection:
            self.assertEqual(connection.execute('SELECT value FROM records ORDER BY id').fetchall(),
                             [('before',), ('after-backup',)])

    def test_ambiguous_prior_activated_receipts_fail_closed(self):
        from getzilla_delivery.landing_publication_contracts import PublicationError

        release, raw = bundle(1)
        alias = self.target.prepare('same-release-independent-request', release, raw)
        with patch.object(self.runtime, 'observe', return_value=True):
            self.assertEqual(self.target.activate(alias.request_digest, authority=self.grant)['phase'], 'activated')
        failed = self.fail_upgrade()
        with self.assertRaisesRegex(PublicationError, 'application_prior_ambiguous'):
            self.target.previous_activation(failed)
        with patch.object(self.runtime, 'start') as start:
            with self.assertRaisesRegex(PublicationError, 'application_prior_ambiguous'):
                self.target.activate_with_recovery(failed, authority=self.grant)
            start.assert_not_called()
        self.assertEqual(self.target.observe()['release_id'], self.second_artifact)

    def test_invalid_prior_observation_and_absent_baseline_fail_closed(self):
        from getzilla_delivery.landing_publication_contracts import PublicationError, canonical

        self.assertIsNone(self.target.previous_activation(self.first))
        failed = self.fail_upgrade()
        with sqlite3.connect(self.root / 'state/publication.sqlite3') as connection:
            connection.execute('UPDATE publication_intents SET observation=? WHERE request_digest=?',
                               (canonical({'release_id': self.first_artifact, 'manifest_digest': 'd' * 64,
                                           'process_verified': True}), self.first))
        with self.assertRaisesRegex(PublicationError, 'application_prior_receipt_invalid'):
            self.target.previous_activation(failed)

    def test_prior_inventory_is_bounded_and_missing_receipt_never_recovers(self):
        from getzilla_delivery.landing_publication_contracts import PublicationError

        failed = self.fail_upgrade()
        with (patch('getzilla_delivery.application_target._MAX_PRIOR_RECORDS', 1),
              self.assertRaisesRegex(PublicationError, 'application_prior_inventory_limit')):
            self.target.previous_activation(failed)
        with sqlite3.connect(self.root / 'state/publication.sqlite3') as connection:
            connection.execute('DELETE FROM publication_intents WHERE request_digest=?', (self.first,))
        self.assertIsNone(self.target.previous_activation(failed))
        with patch.object(self.runtime, 'start') as start:
            result = self.target.activate_with_recovery(failed, authority=self.grant)
            self.assertEqual(result['state'], 'delivery_unverified')
            start.assert_not_called()

    def test_code_rollback_preserves_database_writes_after_backup(self):
        failed = self.fail_upgrade()
        with (patch.object(self.runtime, 'start') as start, patch.object(self.runtime, 'stop'),
              patch.object(self.runtime, 'observe', return_value=True)):
            result = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(result['state'], 'recovered')
            self.assertEqual(self.target.recover(self.first, failed, authority=self.grant)['state'], 'already_recovered')
            start.assert_called_once()
        with sqlite3.connect(self.db) as connection:
            self.assertEqual(connection.execute('SELECT value FROM records ORDER BY id').fetchall(),
                             [('before',), ('after-backup',)])
        self.assertEqual(self.target.observe()['release_id'], self.first_artifact)

    def test_recovery_never_promotes_a_post_rollback_data_mutation(self):
        failed = self.fail_upgrade()

        def changed(*_):
            with sqlite3.connect(self.db) as connection:
                connection.execute("DELETE FROM records WHERE value='after-backup'")

        with (patch.object(self.runtime, 'start', side_effect=changed), patch.object(self.runtime, 'stop'),
              patch.object(self.runtime, 'observe', return_value=True)):
            result = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(result['state'], 'recovery_unknown')
            self.assertEqual(result['receipt']['phase'], 'needs_human')
            self.assertFalse(result['receipt']['observation']['recovery_data_verified'])
            self.assertEqual(self.target.recover(self.first, failed, authority=self.grant)['state'], 'recovery_unknown')

    def test_schema_change_requires_forward_and_never_switches_pointer(self):
        failed = self.fail_upgrade(change_schema=True)
        with patch.object(self.runtime, 'start') as start:
            result = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(result['state'], 'forward_required')
            start.assert_not_called()
        self.assertEqual(self.target.observe()['release_id'], self.second_artifact)


class SQLiteBackupAtomicityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'data').mkdir(mode=0o700)
        (self.root / 'state').mkdir(mode=0o700)
        self.db = self.root / 'data/state.db'
        self.guard = SQLiteApplicationGuard()
        with sqlite3.connect(self.db) as connection:
            connection.execute('CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)')
            connection.execute("INSERT INTO records(value) VALUES ('before')")

    def append(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute("INSERT INTO records(value) VALUES ('after')")

    def test_interrupted_backup_is_not_reused(self):
        with (patch('getzilla_delivery.application_recovery.os.fsync', side_effect=OSError('power lost')),
              self.assertRaises(OSError)):
            self.guard.capture(self.root, 'interrupted')
        self.append()
        captured = self.guard.capture(self.root, 'interrupted')
        self.assertEqual(captured['data_digest'], self.guard.observe(self.root)['data_digest'])
        self.assertTrue(self.guard.verify_backup(self.root, 'interrupted', captured))

    def test_legacy_valid_but_uncommitted_backup_is_not_reused(self):
        from getzilla_delivery.landing_publication_contracts import digest

        backups = self.root / 'state/recovery-backups'
        backups.mkdir(mode=0o700)
        key = digest('application-backup-key', {'request': 'legacy', 'profile': self.guard.profile_digest})
        legacy = backups / (key + '.sqlite')
        with sqlite3.connect(self.db) as source, sqlite3.connect(legacy) as destination:
            source.backup(destination)
        before = legacy.read_bytes()
        self.append()
        captured = self.guard.capture(self.root, 'legacy')
        self.assertEqual(captured['data_digest'], self.guard.observe(self.root)['data_digest'])
        self.assertEqual(legacy.read_bytes(), before)

    def test_committed_backup_is_not_overwritten_on_retry(self):
        captured = self.guard.capture(self.root, 'committed')
        self.append()
        self.assertNotEqual(captured['data_digest'], self.guard.observe(self.root)['data_digest'])
        self.assertEqual(self.guard.capture(self.root, 'committed'), captured)
        self.assertTrue(self.guard.verify_backup(self.root, 'committed', captured))

    def test_interruption_after_promotion_reconciles_exact_backup(self):
        sync = os.fsync
        calls = 0

        def fail_final_directory(fd):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError('power lost after promotion')
            return sync(fd)

        original = self.guard.observe(self.root)
        with (patch('getzilla_delivery.application_recovery.os.fsync', side_effect=fail_final_directory),
              self.assertRaises(OSError)):
            self.guard.capture(self.root, 'promoted')
        self.append()
        captured = self.guard.capture(self.root, 'promoted')
        self.assertEqual(captured['data_digest'], original['data_digest'])
        self.assertTrue(self.guard.verify_backup(self.root, 'promoted', captured))

    def test_atomic_promotion_refuses_existing_destination(self):
        source = self.root / 'state/stage'
        destination = self.root / 'state/committed'
        source.write_bytes(b'new')
        destination.write_bytes(b'previous')
        self.assertFalse(self.guard._promote(source, destination))
        self.assertEqual(destination.read_bytes(), b'previous')
        self.assertEqual(source.read_bytes(), b'new')
