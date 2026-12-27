"""Real SQLite backup and code rollback preserve writes after the backup."""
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
