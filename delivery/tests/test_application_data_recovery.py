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
        self.first_release = release
        self.first_artifact = release.artifact_sha256
        with sqlite3.connect(self.db) as connection:
            connection.execute('CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)')
            connection.execute('INSERT INTO records(value) VALUES (?)', ('before',))

    def fail_upgrade(self, *, change_schema=False):
        release, raw = bundle(2)
        second = self.target.prepare('second', release, raw)
        self.second_artifact = release.artifact_sha256
        self.second_release,self.second_raw=release,raw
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
              patch.object(self.runtime, 'observe', side_effect=lambda _,desired:desired['release_id']==self.first_artifact)):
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
        from dataclasses import asdict

        from getzilla_delivery.application_target import (
            ApplicationActivation,
            ApplicationPublicationStore,
        )
        from getzilla_delivery.landing_publication_contracts import PublicationError

        observed=self.target.observe()
        # Two unlinked legacy receipts are genuinely ambiguous. A linked alias
        # names its previous activation. Reuse the exact ZIP including its timestamp.
        independent=ApplicationActivation('legacy-independent',self.target.target_digest,asdict(self.first_release),
                                          observed['manifest_digest'],None,None)
        with self.target._locked():
            store=ApplicationPublicationStore(self.root/'state')
            try:
                store.prepare(independent)
                store.transition(independent,'prepared','activated',observation={**observed,'process_verified':True},
                                 reason='already_observed')
            finally:
                store.close()
        release,raw=bundle(2)
        with self.assertRaisesRegex(PublicationError,'application_prior_ambiguous'):
            self.target.prepare('second',release,raw)
        self.assertEqual(self.target.observe()['release_id'],self.first_artifact)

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

        release,raw=bundle(2)
        with (patch('getzilla_delivery.application_target._MAX_PRIOR_RECORDS', 0),
              self.assertRaisesRegex(PublicationError, 'application_prior_inventory_limit')):
            self.target.prepare('inventory-limited',release,raw)
        failed = self.fail_upgrade()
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
              patch.object(self.runtime, 'observe', side_effect=lambda _,desired:desired['release_id']==self.first_artifact)):
            result = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(result['state'], 'recovered')
            self.assertEqual(self.target.recover(self.first, failed, authority=self.grant)['state'], 'already_recovered')
            start.assert_called_once()
        with sqlite3.connect(self.db) as connection:
            self.assertEqual(connection.execute('SELECT value FROM records ORDER BY id').fetchall(),
                             [('before',), ('after-backup',)])
        self.assertEqual(self.target.observe()['release_id'], self.first_artifact)

    def assert_recovery_rejects_mutation(self, statement, params=()):
        failed = self.fail_upgrade()

        def changed(*_):
            with sqlite3.connect(self.db) as connection:
                connection.execute(statement, params)

        with (patch.object(self.runtime, 'start', side_effect=changed) as start, patch.object(self.runtime, 'stop'),
              patch.object(self.runtime, 'observe', side_effect=lambda _,desired:desired['release_id']==self.first_artifact)):
            result = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(result['state'], 'recovery_unknown')
            self.assertEqual(result['receipt']['phase'], 'needs_human')
            self.assertFalse(result['receipt']['observation']['recovery_data_verified'])
            self.assertEqual(self.target.recover(self.first, failed, authority=self.grant)['state'], 'recovery_unknown')
            start.assert_called_once()

    def test_recovery_never_promotes_a_post_rollback_data_mutation(self):
        self.assert_recovery_rejects_mutation("DELETE FROM records WHERE value='after-backup'")

    def test_recovery_checks_text_after_embedded_nul(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute('UPDATE records SET value=? WHERE id=1', ('same\x00before',))
        self.assert_recovery_rejects_mutation('UPDATE records SET value=? WHERE id=1', ('same\x00after',))

    def test_recovery_checks_hidden_rowid_even_when_rowid_column_exists(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute('CREATE TABLE messages (RowID TEXT, value TEXT)')
            connection.execute("INSERT INTO messages VALUES ('visible', 'unchanged')")
        self.assert_recovery_rejects_mutation('UPDATE messages SET _rowid_=73')

    def assert_recovery_gap(self, statement, params=()):
        with sqlite3.connect(self.db) as connection:
            connection.execute('CREATE TABLE messages (RowID TEXT, value TEXT)')
            connection.execute('INSERT INTO messages VALUES (?, ?)', ('visible', 'same\x00before'))
        failed = self.fail_upgrade()
        activate = self.target.activate

        def delayed(*args, **kwargs):
            receipt = activate(*args, **kwargs)
            if receipt['phase'] == 'activated' and receipt['request']['recovery_from'] == failed:
                # The durable activation observation precedes recover's final data read.
                with sqlite3.connect(self.db) as connection:
                    connection.execute(statement, params)
            return receipt

        with (patch.object(self.runtime, 'start') as start, patch.object(self.runtime, 'stop') as stop,
              patch.object(self.runtime, 'observe', side_effect=lambda _, desired: desired['release_id'] == self.first_artifact)):
            with patch.object(self.target, 'activate', side_effect=delayed):
                first = self.target.activate_with_recovery(failed, authority=self.grant)
            self.assertEqual(first['state'], 'recovery_unknown')
            receipt = first['recovery']['receipt']
            self.assertEqual(receipt['phase'], 'activated')
            self.assertFalse(receipt['current_verified'])
            request = receipt['request']
            self.assertNotEqual(first['recovery']['data']['data_digest'], request['recovery_data_digest'])
            current_db = self.db.read_bytes()
            journal = self.root / 'state/publication.sqlite3'
            saved_journal = journal.read_bytes()
            restarted = ApplicationTarget(self.root, verify_release=lambda _: True, runtime=self.runtime,
                                          data_guard=SQLiteApplicationGuard())
            retry = restarted.activate_with_recovery(failed, authority=self.grant)
            direct = restarted.activate(request['request_digest'], authority=self.grant)
            automatic = restarted.activate_with_recovery(request['request_digest'], authority=self.grant)
            self.assertEqual((retry['state'], direct['current_verified'], automatic['state']),
                             ('recovery_unknown', False, 'delivery_unverified'))
            self.assertFalse(retry['recovery']['receipt']['current_verified'])
            self.assertEqual(direct['observation'], receipt['observation'])
            self.assertEqual(self.db.read_bytes(), current_db)
            self.assertEqual(journal.read_bytes(), saved_journal)
            start.assert_called_once()
            stop.assert_called_once()

    def test_replay_rechecks_nul_text_changed_after_activation(self):
        self.assert_recovery_gap('UPDATE messages SET value=?', ('same\x00after',))

    def test_replay_rechecks_hidden_rowid_changed_after_activation(self):
        self.assert_recovery_gap('UPDATE messages SET _rowid_=73')

    def test_recovery_replay_requires_both_observations_to_match(self):
        failed = self.fail_upgrade()
        with (patch.object(self.runtime, 'start') as start, patch.object(self.runtime, 'stop') as stop,
              patch.object(self.runtime, 'observe', side_effect=lambda _, desired: desired['release_id'] == self.first_artifact)):
            original = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(original['state'], 'recovered')
            with sqlite3.connect(self.db) as connection:
                connection.execute("UPDATE records SET value='transient' WHERE id=1")

            def restore_during_probe(*_):
                with sqlite3.connect(self.db) as connection:
                    connection.execute("UPDATE records SET value='before' WHERE id=1")
                return True

            with patch.object(self.runtime, 'observe', side_effect=restore_during_probe):
                replay = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(replay['state'], 'recovery_unknown')
            self.assertEqual(self.target.recover(self.first, failed, authority=self.grant)['state'], 'already_recovered')
            start.assert_called_once()
            stop.assert_called_once()

    def test_confirmed_recovery_allows_new_writes_without_recertifying_them(self):
        failed = self.fail_upgrade()
        with (patch.object(self.runtime, 'start') as start, patch.object(self.runtime, 'stop') as stop,
              patch.object(self.runtime, 'observe', side_effect=lambda _, desired: desired['release_id'] == self.first_artifact)):
            original = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(original['state'], 'recovered')
            recovery = original['receipt']['request']['request_digest']
            self.assertEqual(self.target.recover(self.first, failed, authority=self.grant)['state'], 'already_recovered')
            self.assertTrue(self.target.activate(recovery, authority=self.grant)['current_verified'])
            with sqlite3.connect(self.db) as connection:
                connection.execute("INSERT INTO records(value) VALUES ('new legitimate write')")
            replay = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(replay['state'], 'recovery_unknown')
            self.assertFalse(self.target.activate(recovery, authority=self.grant)['current_verified'])
            self.assertEqual(replay['receipt']['observation'], original['receipt']['observation'])
            release, raw = bundle(3)
            next_request = self.target.prepare('after-recovery', release, raw)
            self.assertEqual(self.target.previous_activation(next_request.request_digest), recovery)
            with sqlite3.connect(self.db) as connection:
                self.assertEqual(connection.execute('SELECT value FROM records ORDER BY id DESC LIMIT 1').fetchone(),
                                 ('new legitimate write',))
            start.assert_called_once()
            stop.assert_called_once()

    def test_write_during_stop_preserves_failed_pointer_and_never_restarts(self):
        failed = self.fail_upgrade()

        def changed(*_):
            with sqlite3.connect(self.db) as connection:
                connection.execute("UPDATE records SET value='during stop' WHERE id=1")

        with (patch.object(self.runtime, 'stop', side_effect=changed) as stop,
              patch.object(self.runtime, 'start') as start, patch.object(self.runtime, 'observe', return_value=False)):
            for _ in range(2):
                result = self.target.recover(self.first, failed, authority=self.grant)
                self.assertEqual(result['state'], 'recovery_unknown')
                self.assertEqual(self.target.observe()['release_id'], self.second_artifact)
            stop.assert_called_once()
            start.assert_not_called()
        with sqlite3.connect(self.db) as connection:
            self.assertEqual(connection.execute('SELECT value FROM records WHERE id=1').fetchone(), ('during stop',))

    def test_schema_change_requires_forward_and_never_switches_pointer(self):
        failed = self.fail_upgrade(change_schema=True)
        with patch.object(self.runtime, 'start') as start:
            result = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(result['state'], 'forward_required')
            start.assert_not_called()
        self.assertEqual(self.target.observe()['release_id'], self.second_artifact)

    def test_sqlitecache_is_an_application_table_when_checking_rollback(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute('CREATE TABLE sqlitecache (value TEXT)')
        failed = self.fail_upgrade()
        with sqlite3.connect(self.db) as connection:
            connection.execute('ALTER TABLE sqlitecache RENAME COLUMN value TO renamed')
        with (patch.object(self.runtime, 'stop') as stop, patch.object(self.runtime, 'start') as start,
              patch.object(self.runtime, 'observe', return_value=False)):
            result = self.target.recover(self.first, failed, authority=self.grant)
            self.assertEqual(result['state'], 'forward_required')
            stop.assert_not_called()
            start.assert_not_called()
        self.assertEqual(self.target.observe()['release_id'], self.second_artifact)

    def test_historical_activation_replay_does_not_claim_stopped_or_replaced_process(self):
        with patch.object(self.runtime, 'observe', return_value=False), patch.object(self.runtime, 'start') as start:
            result=self.target.activate_with_recovery(self.first, authority=self.grant)
            self.assertEqual(result['state'],'delivery_unverified')
            self.assertEqual(result['delivery']['phase'],'activated')
            start.assert_not_called()
        failed=self.fail_upgrade()
        with patch.object(self.runtime, 'observe', return_value=True), patch.object(self.runtime,'start') as start:
            result=self.target.activate_with_recovery(self.first,authority=self.grant)
            self.assertEqual(result['state'],'delivery_unverified')
            start.assert_not_called()
        self.assertEqual(self.target.observe()['release_id'],self.second_artifact)
        self.assertEqual(self.target.previous_activation(failed),self.first)

    def test_two_successive_recoveries_use_exact_previous_activation(self):
        failed=self.fail_upgrade()
        healthy_a=lambda _,desired:desired['release_id']==self.first_artifact
        with (patch.object(self.runtime,'start'),patch.object(self.runtime,'stop'),
              patch.object(self.runtime,'observe',side_effect=healthy_a)):
            recovered=self.target.activate_with_recovery(failed,authority=self.grant)
        self.assertEqual(recovered['state'],'recovered')
        previous=recovered['recovery']['receipt']['request']['request_digest']
        with patch.object(self.runtime,'observe',side_effect=healthy_a):
            self.assertEqual(self.target.activate_with_recovery(self.first,authority=self.grant)['state'],'delivery_unverified')
        release,raw=bundle(3)
        third=self.target.prepare('third',release,raw)
        self.assertEqual(self.target.previous_activation(third.request_digest),previous)
        with sqlite3.connect(self.db) as connection:
            connection.execute("INSERT INTO records(value) VALUES ('third-write')")
        with patch.object(self.runtime,'start',side_effect=TimeoutError),patch.object(self.runtime,'observe',return_value=False):
            self.assertEqual(self.target.activate(third.request_digest,authority=self.grant)['phase'],'needs_human')
        with (patch.object(self.runtime,'start') as start,patch.object(self.runtime,'stop'),
              patch.object(self.runtime,'observe',side_effect=healthy_a)):
            result=self.target.activate_with_recovery(third.request_digest,authority=self.grant)
            self.assertEqual(result['state'],'recovered')
            start.assert_called_once()
        self.assertEqual(self.target.observe()['release_id'],self.first_artifact)
        with sqlite3.connect(self.db) as connection:
            self.assertEqual(connection.execute('SELECT value FROM records ORDER BY id').fetchall(),
                             [('before',),('after-backup',),('third-write',)])

    def test_old_failed_request_never_rolls_back_later_healthy_same_release(self):
        failed=self.fail_upgrade()
        newer=self.target.prepare('second-new-receipt',self.second_release,self.second_raw)
        with patch.object(self.runtime,'observe',return_value=True):
            self.assertEqual(self.target.activate(newer.request_digest,authority=self.grant)['phase'],'activated')
        with (patch.object(self.runtime,'start') as start,patch.object(self.runtime,'stop') as stop,
              patch.object(self.runtime,'observe',return_value=True)):
            result=self.target.activate_with_recovery(failed,authority=self.grant)
            self.assertEqual(result['state'],'delivery_unverified')
            start.assert_not_called()
            stop.assert_not_called()
        self.assertEqual(self.target.observe()['release_id'],self.second_artifact)

    def test_recovery_rechecks_broken_process_after_preparation_before_stop(self):
        failed=self.fail_upgrade()
        original=self.target.activate
        healthy=False
        def observe(_,desired):
            return healthy and desired['release_id']==self.second_artifact
        def delayed(*args,**kwargs):
            nonlocal healthy
            # The replacement process becomes healthy in the gap between
            # recovery preparation and acquiring the activation lock.
            healthy=True
            return original(*args,**kwargs)
        with (patch.object(self.runtime,'start') as start,patch.object(self.runtime,'stop') as stop,
              patch.object(self.runtime,'observe',side_effect=observe),patch.object(self.target,'activate',side_effect=delayed)):
            result=self.target.recover(self.first,failed,authority=self.grant)
            self.assertNotEqual(result['state'],'recovered')
            start.assert_not_called()
            stop.assert_not_called()
        self.assertEqual(self.target.observe()['release_id'],self.second_artifact)

    def test_interrupted_inflight_cannot_supersede_later_successful_same_artifact(self):
        from getzilla_delivery.application_target import ApplicationPublicationStore

        release,raw=bundle(2)
        old=self.target.prepare('old-inflight',release,raw)
        # Actual journal + pointer mutation, simulating death after dispatch
        # but before observing the result.
        with self.target._locked():
            store=ApplicationPublicationStore(self.root/'state')
            try:
                store.transition(old,'prepared','inflight',observation=self.target._observe(),
                                 grant_digest='c'*64,reason='effect_intent_persisted')
                self.target._switch(old)
            finally:
                store.close()
        newer=self.target.prepare('new-observed',release,raw)
        with patch.object(self.runtime,'observe',return_value=True):
            self.assertEqual(self.target.activate(newer.request_digest,authority=self.grant)['phase'],'activated')
        with (patch.object(self.runtime,'start') as start,patch.object(self.runtime,'stop') as stop,
              patch.object(self.runtime,'observe',return_value=True)):
            replay=self.target.activate(old.request_digest,authority=self.grant)
            self.assertEqual(replay['phase'],'needs_human')
            self.assertEqual(replay['reason'],'inflight_lineage_superseded')
            start.assert_not_called()
            stop.assert_not_called()
        third,third_raw=bundle(3)
        request=self.target.prepare('third-after-newer',third,third_raw)
        self.assertEqual(self.target.previous_activation(request.request_digest),newer.request_digest)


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

    def test_state_directory_sync_required_on_first_capture_and_retry(self):
        state = self.root / 'state'
        sync = os.fsync

        def fail_state_sync(fd):
            if os.path.samestat(os.fstat(fd), state.stat()):
                self.assertTrue((state / 'recovery-backups').is_dir())
                raise OSError('state directory sync failed')
            return sync(fd)

        for attempt in ('new', 'existing'):
            with (self.subTest(attempt=attempt),
                  patch('getzilla_delivery.application_recovery.os.fsync', side_effect=fail_state_sync),
                  self.assertRaisesRegex(OSError, 'state directory sync failed')):
                self.guard.capture(self.root, 'durable')
        captured = self.guard.capture(self.root, 'durable')
        self.assertTrue(self.guard.verify_backup(self.root, 'durable', captured))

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


class SQLiteSourceCustodyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        (self.root/'data').mkdir(mode=0o700)
        (self.root/'state').mkdir(mode=0o700)
        self.path=self.root/'data/state.db'
        self.guard=SQLiteApplicationGuard()

    def test_typed_values_and_composite_keys_are_stable_across_backup(self):
        table = 'CREATE TABLE "a""b" (value, a TEXT, b INTEGER, PRIMARY KEY (b, a)) WITHOUT ROWID'
        with sqlite3.connect(self.path) as connection:
            connection.execute(table)
            connection.execute('INSERT INTO "a""b" VALUES (?, ?, ?)', (b'other', 'x', 2))
            connection.execute('INSERT INTO "a""b" VALUES (?, ?, ?)', (None, 'x', 1))
            connection.commit()
            captured = self.guard.capture(self.root, 'quoted')
            self.assertEqual(self.guard.observe(self.root)['data_digest'], captured['data_digest'])
            seen = set()
            for value in (None, 1, 1.0, 1.0000000000000002, '1', b'1', 'a\x00b', 'a\x00c', b'a\x00b'):
                connection.execute('UPDATE "a""b" SET value=? WHERE b=1', (value,))
                connection.commit()
                observed = self.guard.observe(self.root)
                self.assertEqual(observed['schema_digest'], captured['schema_digest'])
                self.assertNotIn(observed['data_digest'], seen)
                seen.add(observed['data_digest'])
            connection.execute('UPDATE "a""b" SET value=NULL WHERE b=1')
            connection.commit()
        self.assertEqual(self.guard.observe(self.root)['data_digest'], captured['data_digest'])
        self.assertEqual(self.guard.capture(self.root, 'quoted'), captured)

    def test_inaccessible_rowid_and_generated_expressions_refuse_evidence(self):
        from getzilla_delivery.landing_publication_contracts import PublicationError

        for definition in ('RowID, _RowID_, OID', 'value, computed AS (value + 1)'):
            with self.subTest(definition=definition), sqlite3.connect(self.path) as connection:
                connection.execute('DROP TABLE IF EXISTS state')
                connection.execute(f'CREATE TABLE state ({definition})')
                with self.assertRaisesRegex(PublicationError, 'application_database_schema'):
                    self.guard.observe(self.root)

    def test_encoded_rows_have_their_own_byte_budget(self):
        from getzilla_delivery.landing_publication_contracts import PublicationError

        with sqlite3.connect(self.path) as connection:
            connection.execute('CREATE TABLE state (value)')
            connection.executemany('INSERT INTO state VALUES (?)', [(None,)] * 3000)
        with (patch('getzilla_delivery.application_recovery._MAX_BYTES', self.path.stat().st_size),
              self.assertRaisesRegex(PublicationError, 'application_database_limit')):
            self.guard.observe(self.root)

    def test_application_wal_is_read_from_private_consistent_snapshot(self):
        with sqlite3.connect(self.path) as connection:
            connection.execute('PRAGMA journal_mode=WAL')
            connection.execute('CREATE TABLE state (value INTEGER)')
            connection.execute('INSERT INTO state VALUES (1)')
            connection.commit()
            self.assertTrue((self.path.parent/'state.db-wal').exists())
            before=self.guard.observe(self.root)
            connection.execute('INSERT INTO state VALUES (2)')
            connection.commit()
            after=self.guard.observe(self.root)
            self.assertEqual(before['schema_digest'],after['schema_digest'])
            self.assertNotEqual(before['data_digest'],after['data_digest'])
            backup=self.guard.capture(self.root,'live-wal')
            self.assertEqual(after['data_digest'],backup['data_digest'])

    def test_sidecar_symlink_refused_before_any_host_sqlite_open(self):
        from getzilla_delivery.landing_publication_contracts import PublicationError
        with sqlite3.connect(self.path) as connection:
            connection.execute('CREATE TABLE state (value INTEGER)')
        sidecar=self.path.parent/'state.db-wal'
        (self.root/'fixture.txt').write_text('only a test fixture')
        if sidecar.exists():
            sidecar.unlink()
        sidecar.symlink_to(self.root/'fixture.txt')
        with (patch('getzilla_delivery.application_recovery.sqlite3.connect') as connect,
              self.assertRaises(PublicationError)):
            self.guard.observe(self.root)
        connect.assert_not_called()
