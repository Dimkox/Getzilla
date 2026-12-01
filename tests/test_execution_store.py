"""Real bounded storage/CAS controls for the local attempt registry."""
from __future__ import annotations

import copy
from contextlib import contextmanager
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from getzilla import execution_store as store
from getzilla.resource_inventory import classify, disposable


def record(root, execution_id='a' * 32, intent='b' * 64):
    return {
        'schema_version': 1, 'execution_id': execution_id, 'revision': 1,
        'execution_generation': 'c' * 32,
        'owner': {'workspace': str(root.resolve()), 'project': hashlib.sha256(str(root.resolve()).encode()).hexdigest(),
                  'session_id': 's1', 'route_id': 'r1', 'logical_task_id': 'task:one', 'change_id': None,
                  'authority_epoch': 0, 'principal_kind': 'session', 'principal_id': 's1',
                  'agent_id': None, 'agent_generation': None, 'run_id': None},
        'input': {'intent_digest': intent, 'request_digest': 'd' * 64, 'display': {'label': 'test'}},
        'source': {'git_head': None, 'fingerprint': 'e' * 64, 'dirty': False, 'context_digest': None,
                   'inventory_digest': 'f' * 64, 'tree_fingerprint': None, 'evidence_links': []},
        'deadline': {'submitted_at': '2026-11-04T00:00:00+00:00', 'hard_deadline_at': '2026-11-04T00:00:10+00:00',
                     'duration_seconds': 10},
        'backend': {'kind': 'counting', 'token_digest': 'f' * 64, 'claim': 'committed', 'external_mutations': False},
        'operation_id': None, 'mcp_request_id': None, 'remote_task_id': None,
        'execution_status': 'running', 'cleanup_status': 'not_required', 'operation_outcome': 'not_applicable',
        'terminal_reason': None, 'source_final': None, 'source_changed': False, 'output': None,
        'retention_until': None, 'expired': False, 'event_receipts': {},
        'dispatch_claim': 'pending', 'cancel_claim': None,
    }


def contender(path, revision, barrier, output):
    root = Path(path)
    value = store.load_registry(root)
    barrier.wait()
    try:
        store.commit_registry(root, revision, value)
        output.put('won')
    except store.RegistryError as error:
        output.put(error.code)


class ExecutionStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def initial(self):
        value = store.empty_registry()
        item = record(self.root)
        value['records'][item['execution_id']] = item
        value['intents'][item['input']['intent_digest']] = item['execution_id']
        return store.commit_registry(self.root, None, value)

    def test_missing_observation_creates_no_runtime_and_cas_advances_once(self):
        with self.assertRaises(store.RegistryError) as caught:
            store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_not_found')
        self.assertFalse((self.root / '.getzilla').exists())
        first = self.initial()
        self.assertEqual(first['revision'], 1)
        second = store.commit_registry(self.root, 1, first)
        self.assertEqual(second['revision'], 2)
        with self.assertRaises(store.RegistryError) as caught:
            store.commit_registry(self.root, 1, first)
        self.assertEqual(caught.exception.code, 'registry_conflict')

    def test_changed_read_retries_finitely_without_bypassing_custody(self):
        from getzilla.package_status import InspectionError
        original = store.read_package_file
        self.initial()
        with patch.object(store, 'read_package_file', side_effect=[
                InspectionError('file_changed', 'synthetic sibling rename'),
                original(self.root, store.REGISTRY_PATH, limit=store.MAX_REGISTRY_BYTES, single_link=True)]) as reader:
            self.assertEqual(store.load_registry(self.root)['revision'], 1)
            self.assertEqual(reader.call_count, 2)
        with patch.object(store, 'read_package_file', side_effect=InspectionError('file_changed', 'changed')) as reader:
            with self.assertRaises(store.RegistryError):
                store.load_registry(self.root)
            self.assertEqual(reader.call_count, 3)
        with patch.object(store, 'read_package_file', side_effect=InspectionError('file_unsafe', 'unsafe')) as reader:
            with self.assertRaises(store.RegistryError):
                store.load_registry(self.root)
            self.assertEqual(reader.call_count, 1)

    @contextmanager
    def cow_during_open(self, replacements=1, *, unlink=False):
        path = self.root / store.REGISTRY_PATH
        original_open, original_read = store.fsx.open_at, os.read
        observed = {'opens': 0, 'transitions': [], 'unlinked_reads': 0}
        writing = False

        def opened(parent, name, flags, *args, **kwargs):
            nonlocal writing
            descriptor = original_open(parent, name, flags, *args, **kwargs)
            if writing or name != 'registry.json' or flags & os.O_ACCMODE != os.O_RDONLY:
                return descriptor
            observed['opens'] += 1
            if observed['opens'] <= replacements:
                before = os.fstat(descriptor)
                writing = True
                try:
                    if unlink:
                        path.unlink()
                    else:
                        current = store.load_registry(self.root)
                        store.commit_registry(self.root, current['revision'], current)
                except BaseException:
                    os.close(descriptor)
                    raise
                finally:
                    writing = False
                after = os.fstat(descriptor)
                replacement = None if unlink else path.lstat()
                observed['transitions'].append((before.st_nlink, after.st_nlink,
                    before.st_ino == after.st_ino, replacement.st_nlink if replacement else None,
                    before.st_ino != replacement.st_ino if replacement else None))
            return descriptor

        def read(descriptor, count):
            if os.fstat(descriptor).st_nlink == 0:
                observed['unlinked_reads'] += 1
            return original_read(descriptor, count)

        with patch.object(store.fsx, 'open_at', side_effect=opened), \
                patch('getzilla.package_status.os.read', side_effect=read):
            yield observed

    @unittest.skipUnless(os.name == 'posix', 'POSIX open-inode COW semantics')
    def test_cow_before_first_stat_reopens_the_current_registry(self):
        self.initial()
        with self.cow_during_open() as observed:
            current = store.load_registry(self.root)
        self.assertEqual(current['revision'], 2)
        self.assertEqual(observed, {'opens': 2, 'transitions': [(1, 0, True, 1, True)], 'unlinked_reads': 0})

    @unittest.skipUnless(os.name == 'posix', 'POSIX open-inode COW semantics')
    def test_repeated_cow_before_first_stat_exhausts_the_existing_retry_bound(self):
        self.initial()
        with self.cow_during_open(3) as observed:
            with self.assertRaises(store.RegistryError) as caught:
                store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_unavailable')
        self.assertEqual(observed, {'opens': 3, 'transitions': [(1, 0, True, 1, True)] * 3, 'unlinked_reads': 0})
        self.assertEqual(store.load_registry(self.root)['revision'], 4)

    @unittest.skipUnless(os.name == 'posix', 'POSIX open-inode COW semantics')
    def test_unlinked_open_registry_never_returns_old_bytes_or_recreates_state(self):
        self.initial()
        with self.cow_during_open(unlink=True) as observed:
            with self.assertRaises(store.RegistryError) as caught:
                store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_not_found')
        self.assertEqual(observed, {'opens': 1, 'transitions': [(1, 0, True, None, None)], 'unlinked_reads': 0})
        self.assertFalse((self.root / store.REGISTRY_PATH).exists())

    def test_concurrent_processes_have_one_cas_winner(self):
        self.initial()
        context = multiprocessing.get_context('spawn')
        barrier = context.Barrier(4)
        output = context.Queue()
        processes = [context.Process(target=contender, args=(str(self.root), 1, barrier, output)) for _ in range(4)]
        for child in processes:
            child.start()
        for child in processes:
            child.join(15)
            self.assertEqual(child.exitcode, 0)
        outcomes = [output.get(timeout=2) for _ in processes]
        self.assertEqual(outcomes.count('won'), 1)
        self.assertEqual(outcomes.count('registry_conflict'), 3)
        self.assertEqual(store.load_registry(self.root)['revision'], 2)
        output.close()

    def test_closed_schema_dedup_and_immutable_owner_are_enforced(self):
        value = self.initial()
        for mutate in ('schema', 'intent', 'owner', 'record_revision', 'status', 'extra'):
            candidate = copy.deepcopy(value)
            item = candidate['records']['a' * 32]
            if mutate == 'schema':
                candidate['schema_version'] = 2
            elif mutate == 'intent':
                candidate['intents']['b' * 64] = '0' * 32
            elif mutate == 'owner':
                item['owner']['session_id'] = 'other'
                item['revision'] += 1
            elif mutate == 'record_revision':
                item['terminal_reason'] = 'changed without CAS'
            elif mutate == 'status':
                item['execution_status'] = 'queued'
            else:
                item['environment'] = {'SECRET': 'do not store'}
            with self.subTest(mutation=mutate), self.assertRaises(store.RegistryError):
                store.commit_registry(self.root, 1, candidate)
            self.assertEqual(store.load_registry(self.root), value)

    def test_strict_json_and_file_bounds_preserve_distinct_corrupt_outcome(self):
        self.initial()
        path = self.root / store.REGISTRY_PATH
        for raw in (b'{"schema_version":1,"schema_version":1}', b'{"revision":NaN}',
                    b'{', b' ' * (store.MAX_REGISTRY_BYTES + 1)):
            path.write_bytes(raw)
            with self.subTest(size=len(raw)), self.assertRaises(store.RegistryError) as caught:
                store.load_registry(self.root)
            self.assertEqual(caught.exception.code, 'registry_unavailable')

    def test_unsafe_links_fifo_and_hardlink_are_never_read_or_replaced(self):
        self.initial()
        path = self.root / store.REGISTRY_PATH
        original = path.read_bytes()
        target = self.root / 'outside'
        target.write_bytes(original)
        path.unlink()
        try:
            path.symlink_to(target)
        except OSError as error:
            self.skipTest(str(error))
        with self.assertRaises(store.RegistryError):
            store.load_registry(self.root)
        path.unlink()
        os.link(target, path)
        with self.assertRaises(store.RegistryError):
            store.load_registry(self.root)
        with self.assertRaises(store.RegistryError):
            store.commit_registry(self.root, None, store.empty_registry())
        path.unlink()
        if hasattr(os, 'mkfifo'):
            os.mkfifo(path)
            with self.assertRaises(store.RegistryError):
                store.load_registry(self.root)
        self.assertEqual(target.read_bytes(), original)

    def test_failed_publication_retains_prior_state_and_initialization_flushes_parents(self):
        first = self.initial()
        for boundary in ('replace_at', 'fsync_dir'):
            with self.subTest(boundary=boundary), patch.object(store.fsx, boundary, side_effect=OSError('injected')):
                with self.assertRaises(store.RegistryError):
                    store.commit_registry(self.root, 1, first)
            observed = store.load_registry(self.root)
            # A rename followed by failed directory flush is ambiguous, never acknowledged.
            self.assertIn(observed['revision'], (1, 2))
            first = observed
        with tempfile.TemporaryDirectory() as name, patch.object(store.fsx, 'fsync_dir', wraps=store.fsx.fsync_dir) as flush:
            store.commit_registry(Path(name), None, store.empty_registry())
            self.assertGreaterEqual(flush.call_count, 4)

    def test_capacity_is_finite_and_execution_state_is_not_disposable(self):
        value = store.empty_registry()
        for i in range(store.MAX_RECORDS + 1):
            item = record(self.root, f'{i:032x}', f'{i:064x}')
            value['records'][item['execution_id']] = item
            value['intents'][item['input']['intent_digest']] = item['execution_id']
        with self.assertRaises(store.RegistryError) as caught:
            store.commit_registry(self.root, None, value)
        self.assertEqual(caught.exception.code, 'registry_full')
        self.initial()
        self.assertEqual(classify(self.root, self.root / store.REGISTRY_PATH), 'protected')
        self.assertFalse(disposable(self.root, self.root / store.REGISTRY_PATH))

    def test_hardlink_is_refused_before_any_content_read_and_failed_flush_closes_handles(self):
        self.initial()
        path = self.root / store.REGISTRY_PATH
        os.link(path, self.root / 'alias')
        with patch('getzilla.package_status.os.read', side_effect=AssertionError('must not read linked content')):
            with self.assertRaises(store.RegistryError):
                store.load_registry(self.root)
        opened = []
        closed = []
        real_open = store.fsx.open_dir_at
        real_close = store.fsx.close_dir
        def tracked_open(*args, **kwargs):
            handle = real_open(*args, **kwargs)
            opened.append(handle)
            return handle
        def tracked_close(handle):
            closed.append(handle)
            return real_close(handle)
        with tempfile.TemporaryDirectory() as name:
            with patch.object(store.fsx, 'open_dir_at', side_effect=tracked_open), \
                 patch.object(store.fsx, 'close_dir', side_effect=tracked_close), \
                 patch.object(store.fsx, 'fsync_dir', side_effect=OSError('flush failure')):
                with self.assertRaises(store.RegistryError):
                    store.commit_registry(Path(name), None, store.empty_registry())
        self.assertTrue(all(handle in closed for handle in opened))

    def test_bool_cas_is_not_a_revision_and_full_capacity_can_hold_tombstones(self):
        first = self.initial()
        with self.assertRaises(store.RegistryError):
            store.commit_registry(self.root, True, first)
        value = store.empty_registry()
        for i in range(store.MAX_RECORDS):
            item = record(self.root, f'{i:032x}', f'{i:064x}')
            item.update(execution_status='succeeded', expired=True, retention_until='2026-11-05T00:00:00+00:00')
            value['records'][item['execution_id']] = item
            value['intents'][item['input']['intent_digest']] = item['execution_id']
        with tempfile.TemporaryDirectory() as name:
            saved = store.commit_registry(Path(name), None, value)
            self.assertEqual(len(saved['records']), 256)

    def test_interrupted_temporary_publications_have_a_finite_storage_budget(self):
        value = self.initial()
        folder = self.root / store.REGISTRY_PATH
        for number in range(17):
            (folder.parent / f'.task-{number:032x}.tmp').write_bytes(b'interrupted')
        with self.assertRaises(store.RegistryError) as caught:
            store.commit_registry(self.root, 1, value)
        self.assertEqual(caught.exception.code, 'registry_full')

    def test_read_and_publication_refuse_a_replaced_execution_parent(self):
        value = self.initial()
        folder = (self.root / store.REGISTRY_PATH).parent
        prior = folder.with_name('prior-executions')
        real_read = os.read
        moved = False
        def replace_during_read(descriptor, count):
            nonlocal moved
            if not moved:
                folder.rename(prior)
                folder.mkdir()
                moved = True
            return real_read(descriptor, count)
        with patch('getzilla.package_status.os.read', side_effect=replace_during_read):
            with self.assertRaises(store.RegistryError):
                store.load_registry(self.root)
        folder.rmdir()
        prior.rename(folder)
        original = (folder / 'registry.json').read_bytes()
        real_replace = store.fsx.replace_at
        def replace_during_publication(*args):
            if args[-1] == 'registry.json':
                folder.rename(prior)
                folder.mkdir()
            return real_replace(*args)
        with patch.object(store.fsx, 'replace_at', side_effect=replace_during_publication):
            with self.assertRaises(store.RegistryError):
                store.commit_registry(self.root, 1, value)
        self.assertFalse((folder / 'registry.json').exists())
        self.assertNotEqual((prior / 'registry.json').read_bytes(), original)


class LateRegistryObservationTests(unittest.TestCase):
    """Model the late metadata boundary with real inode transitions, not a kernel schedule."""

    def setUp(self):
        parent = Path(__file__).resolve().parents[1] / '.getzilla/runtime'
        parent.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='late-registry-', dir=parent)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    initial = ExecutionStoreTests.initial

    @contextmanager
    def observations(self, events, *, next_path=None):
        path = self.root / store.REGISTRY_PATH
        original_reader, original_open, original_stat = store.read_package_file, store.fsx.open_at, Path.lstat
        observed = {'attempts': 0, 'read_revisions': [], 'transitions': [], 'closed': 0}
        action, armed, busy = 'stable', False, False

        def cow(descriptor=None):
            nonlocal busy
            before = os.fstat(descriptor) if descriptor is not None else original_stat(path)
            self.assertEqual(before.st_nlink, 1)
            busy = True
            try:
                current = store.load_registry(self.root)
                committed = store.commit_registry(self.root, current['revision'], current)
            except Exception as error:
                self.fail(f'fixture COW did not complete: {error}')
            finally:
                busy = False
            after = os.fstat(descriptor) if descriptor is not None else original_stat(path)
            replacement = original_stat(path)
            self.assertNotEqual((before.st_dev, before.st_ino), (replacement.st_dev, replacement.st_ino))
            self.assertEqual(replacement.st_nlink, 1)
            self.assertEqual(committed['revision'], current['revision'] + 1)
            self.assertEqual(after.st_nlink, 0 if descriptor is not None else 1)
            observed['transitions'].append((action, before.st_nlink, after.st_nlink,
                                             replacement.st_nlink, current['revision'], committed['revision']))
            return after

        def reader(*args, **kwargs):
            nonlocal action, armed
            if busy:
                return original_reader(*args, **kwargs)
            observed['attempts'] += 1
            index = observed['attempts'] - 1
            action = events[index] if index < len(events) else 'stable'
            armed = False
            raw = original_reader(*args, **kwargs)
            observed['read_revisions'].append(json.loads(raw)['revision'])
            armed = True
            return raw

        def opened(parent, name, flags, *args, **kwargs):
            descriptor = original_open(parent, name, flags, *args, **kwargs)
            if not busy and action == 'early' and name == 'registry.json' and flags & os.O_ACCMODE == os.O_RDONLY:
                try:
                    cow(descriptor)
                except BaseException:
                    os.close(descriptor)
                    raise
            return descriptor

        def late_stat(selected, *args, **kwargs):
            nonlocal armed
            if busy or not armed or selected != path:
                return original_stat(selected, *args, **kwargs)
            armed = False
            if action == 'late':
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    result = cow(descriptor)
                    try:
                        if next_path == 'symlink':
                            held = self.root / 'held-registry'
                            path.rename(held)
                            path.symlink_to(held)
                            self.assertTrue(path.is_symlink())
                        elif next_path == 'hardlink':
                            os.link(path, self.root / 'held-registry')
                            self.assertEqual(original_stat(path).st_nlink, 2)
                        elif next_path == 'missing':
                            path.unlink()
                            self.assertFalse(path.exists())
                    except OSError as error:
                        self.fail(f'fixture path transition did not complete: {error}')
                    return result
                finally:
                    os.close(descriptor)
                    observed['closed'] += 1
            if action == 'settled':
                return cow()
            if action == 'hardlink':
                try:
                    os.link(path, self.root / 'held-registry')
                except OSError as error:
                    self.fail(f'fixture hardlink did not complete: {error}')
                self.assertEqual(original_stat(path).st_nlink, 2)
            if action == 'missing':
                try:
                    path.unlink()
                except OSError as error:
                    self.fail(f'fixture unlink did not complete: {error}')
                self.assertFalse(path.exists())
            return original_stat(selected, *args, **kwargs)

        with patch.object(store, 'read_package_file', side_effect=reader), \
                patch.object(store.fsx, 'open_at', side_effect=opened), patch.object(Path, 'lstat', late_stat):
            yield observed

    @unittest.skipUnless(os.name == 'posix', 'real held-unlinked-inode metadata requires POSIX')
    def test_late_zero_discards_old_bytes_and_reads_the_new_revision(self):
        self.initial()
        with self.observations(('late',)) as observed:
            try:
                value = store.load_registry(self.root)
            except store.RegistryError as error:
                self.fail(f'changed late observation was not reread: {error.code}')
        self.assertEqual(value['revision'], 2)
        self.assertEqual(observed, {'attempts': 2, 'read_revisions': [1, 2],
                                   'transitions': [('late', 1, 0, 1, 1, 2)], 'closed': 1})

    @unittest.skipUnless(os.name == 'posix', 'real held-unlinked-inode metadata requires POSIX')
    def test_repeated_late_zero_exhausts_three_attempts(self):
        self.initial()
        with self.observations(('late', 'late', 'late', 'stable')) as observed:
            with self.assertRaises(store.RegistryError) as caught:
                store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_unavailable')
        self.assertEqual(observed['attempts'], 3)
        self.assertEqual(observed['read_revisions'], [1, 2, 3])
        self.assertEqual(observed['closed'], 3)
        self.assertEqual(store.load_registry(self.root)['revision'], 4)

    @unittest.skipUnless(os.name == 'posix', 'real held-unlinked-inode metadata requires POSIX')
    def test_early_and_late_changes_share_a_successful_third_attempt(self):
        self.initial()
        with self.observations(('early', 'late', 'stable')) as observed:
            try:
                value = store.load_registry(self.root)
            except store.RegistryError as error:
                self.fail(f'mixed changed observations were not reread: {error.code}')
        self.assertEqual(value['revision'], 3)
        self.assertEqual(observed, {'attempts': 3, 'read_revisions': [2, 3],
                                   'transitions': [('early', 1, 0, 1, 1, 2), ('late', 1, 0, 1, 2, 3)],
                                   'closed': 1})

    @unittest.skipUnless(os.name == 'posix', 'real held-unlinked-inode metadata requires POSIX')
    def test_early_and_late_changes_cannot_gain_a_fourth_attempt(self):
        self.initial()
        with self.observations(('early', 'late', 'late', 'stable')) as observed:
            with self.assertRaises(store.RegistryError) as caught:
                store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_unavailable')
        self.assertEqual(observed['attempts'], 3)
        self.assertEqual(observed['read_revisions'], [2, 3])
        self.assertEqual(observed['closed'], 2)
        self.assertEqual(store.load_registry(self.root)['revision'], 4)

    def test_completed_cow_before_lstat_retains_a_valid_read_snapshot(self):
        self.initial()
        with self.observations(('settled',)) as observed:
            value = store.load_registry(self.root)
        self.assertEqual(value['revision'], 1)
        self.assertEqual(observed, {'attempts': 1, 'read_revisions': [1],
                                   'transitions': [('settled', 1, 1, 1, 1, 2)], 'closed': 0})
        self.assertEqual(store.load_registry(self.root)['revision'], 2)

    def test_real_late_hardlink_refuses_without_retry(self):
        self.initial()
        with self.observations(('hardlink',)) as observed:
            with self.assertRaises(store.RegistryError) as caught:
                store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_unavailable')
        self.assertEqual(observed['attempts'], 1)
        self.assertEqual(observed['read_revisions'], [1])

    @unittest.skipUnless(os.name == 'posix', 'real held-unlinked-inode metadata requires POSIX')
    def test_changed_late_observation_rechecks_unsafe_and_missing_paths(self):
        for kind, expected in (('symlink', 'registry_unavailable'), ('hardlink', 'registry_unavailable'),
                               ('missing', 'registry_not_found')):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as directory:
                original_root = self.root
                self.root = Path(directory)
                try:
                    self.initial()
                    with self.observations(('late',), next_path=kind) as observed:
                        with self.assertRaises(store.RegistryError) as caught:
                            store.load_registry(self.root)
                    self.assertEqual(caught.exception.code, expected)
                    self.assertEqual(observed['attempts'], 2)
                    self.assertEqual(observed['read_revisions'], [1])
                    self.assertEqual(observed['closed'], 1)
                finally:
                    self.root = original_root

    def test_late_path_disappearance_preserves_unavailable_mapping(self):
        self.initial()
        with self.observations(('missing',)) as observed:
            with self.assertRaises(store.RegistryError) as caught:
                store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_unavailable')
        self.assertEqual(observed['attempts'], 1)
        self.assertFalse((self.root / store.REGISTRY_PATH).exists())

    def test_missing_observation_does_not_create_a_namespace(self):
        with self.assertRaises(store.RegistryError) as caught:
            store.load_registry(self.root)
        self.assertEqual(caught.exception.code, 'registry_not_found')
        self.assertFalse((self.root / '.getzilla').exists())
