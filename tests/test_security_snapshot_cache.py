"""Trusted security snapshot cache (GZDEV-422): verified import, no redundant fetch, fail closed."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))
from getzilla import security_snapshot_cache as cache
from getzilla.security_acquisition import FetchResult, refresh_feeds
from getzilla.security_data import SOURCE_URLS, SecurityDataError, read_snapshot
from getzilla.security_snapshot_cache import (SnapshotCacheError, Trusted, build_bundle, import_bundle, verify_manifest)
from getzilla.security_tools import refresh_image_database
from tests.test_security_data import archive, record
from tests.test_security_intelligence import epss_payload, kev_payload

PUBLISHED = datetime(2026, 11, 3, tzinfo=timezone.utc)
NOW = PUBLISHED + timedelta(hours=1)
BRANCH = 'l5/linux-only-20261225'
WORKFLOW = 'getzilla.yml'
PRODUCER = 'security-expanded'
PIN = {'schema_version': 1, 'publisher_id': cache.PUBLISHER_ID, 'repository': 'Dimkox/Getzilla', 'branch': BRANCH,
       'workflow': WORKFLOW, 'producer': PRODUCER}
JOB = {'event': 'push', 'ref': 'refs/heads/' + BRANCH, 'run_id': '12345678901', 'run_attempt': '1',
      'head_sha': 'a' * 40, 'checker_commit': 'a' * 40}
def fetch_feeds(url):
    payload = kev_payload() if url == SOURCE_URLS['kev'] else epss_payload()
    return FetchResult(payload, url, url, 200)


def osv(url):
    return FetchResult(archive([record()]), url, url, 200)


def tools_with_trivy(root: Path, *, downloaded=PUBLISHED) -> Path:
    tools = root / 'tools'
    (tools / 'cache/db').mkdir(mode=0o700, parents=True)
    (tools / 'cache/db/trivy.db').write_bytes(b'sqlite-fixture-trivy-db')
    (tools / 'cache/db/metadata.json').write_text(json.dumps({
        'Version': 2, 'UpdatedAt': downloaded.isoformat(), 'DownloadedAt': downloaded.isoformat(),
        'Repository': 'ghcr.io/aquasecurity/trivy-db:2'}))
    return tools


class Producer:
    """A real store refreshed by the ordinary acquisition and published by the producer."""

    def __init__(self, root: Path, *, created=PUBLISHED, job=None, sources=('PyPI',)):
        self.root = root
        self.store = root / 'publisher-store'
        self.tools = tools_with_trivy(root)
        refresh_feeds(self.store, [], fetch=fetch_feeds, now=created)
        if sources:
            refresh_feeds(self.store, list(sources), fetch=osv, now=created)
        self.checker = root / 'checker'
        (self.checker / cache.PUBLISHER_FILE).parent.mkdir(mode=0o700, parents=True)
        (self.checker / cache.PUBLISHER_FILE).write_text(json.dumps(PIN))
        self.directory = root / 'bundle'
        self.manifest = build_bundle(self.store, self.tools, self.checker, self.directory, job=job or JOB, now=created)
        self.body = {row['path']: (self.directory / row['path']).read_bytes() for row in self.manifest['files']}

    def write(self):
        (self.directory / cache.MANIFEST_NAME).write_text(json.dumps(self.manifest, sort_keys=True))


class SnapshotCacheTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='snapshot-cache-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        os.chmod(self.root, 0o700)
        self.producer = Producer(self.root)
        self.database, self.tools = self.root / 'run-store', self.root / 'run-tools'
        self.database.mkdir(mode=0o700)
        self.tools.mkdir(mode=0o700)

    def refusing(self):
        def fetch(url):
            self.fail('a warm run downloaded ' + url)
        return fetch

    def fresh_stores(self, name):
        database, tools = self.root / (name + '-store'), self.root / (name + '-tools')
        database.mkdir(mode=0o700)
        tools.mkdir(mode=0o700)
        return database, tools

    def test_warm_run_reuses_verified_snapshots_without_a_download_or_a_new_timestamp(self):
        trusted, record = import_bundle(self.producer.checker, self.database, self.tools, self.producer.directory, now=NOW)
        self.assertIsInstance(trusted, Trusted)
        self.assertEqual((record['cache'], record['sources'], record['trivy_db']), ('imported', ['epss', 'kev', 'osv:PyPI'], True))
        self.assertEqual((record['run_id'], record['event'], record['head_sha']), (JOB['run_id'], 'push', JOB['head_sha']))
        self.assertNotIn('files', record)
        reports = refresh_feeds(self.database, ['PyPI'], fetch=self.refusing(), now=NOW, trusted=trusted)
        self.assertEqual([(row['source_id'], row['status'], row.get('reused')) for row in reports],
                         [('osv:PyPI', 'pass', 'trusted-snapshot-cache'), ('kev', 'pass', 'trusted-snapshot-cache'),
                          ('epss', 'pass', 'trusted-snapshot-cache')])
        for source_id in ('osv:PyPI', 'kev', 'epss'):
            published, _ = read_snapshot(self.producer.store, source_id, now=NOW)
            payload, evidence = read_snapshot(self.database, source_id, now=NOW)
            self.assertEqual(payload, published)
            self.assertEqual(evidence['acquisition']['last_verified_sync_utc'], PUBLISHED.isoformat())
        with mock.patch('getzilla.security_tools.pinned_tool', side_effect=AssertionError('Trivy ran')):
            database = refresh_image_database(self.tools, now=NOW, trusted=trusted)
        self.assertEqual([(row['status'], row.get('reused')) for row in database], [('pass', 'trusted-snapshot-cache')])
        self.assertEqual((self.tools / 'cache/db/trivy.db').read_bytes(), b'sqlite-fixture-trivy-db')

    def test_store_placed_before_the_run_grants_no_reuse(self):
        shutil.copytree(self.producer.store, self.database, dirs_exist_ok=True)
        calls = []
        refresh_feeds(self.database, [], fetch=lambda url: (calls.append(url), fetch_feeds(url))[1], now=NOW)
        self.assertEqual(calls, [SOURCE_URLS['kev'], SOURCE_URLS['epss']])
        with self.assertRaises(SecurityDataError):
            Trusted(object(), {}, {}, JOB)

    def test_tampered_stale_foreign_partial_and_future_bundles_are_untrusted(self):
        saved = json.loads(json.dumps(self.producer.manifest))

        def tamper(name):
            def change(directory, body):
                target = directory / name
                target.unlink(missing_ok=True)
                target.write_bytes(bytes([body[name][0] ^ 1]) + body[name][1:])
                target.chmod(0o600)
            return change

        cases = [
            ('payload byte', tamper('data/.snapshots/sha256/' + saved['snapshots']['kev']['content_sha256'])),
            ('pointer bytes', tamper('data/feeds/kev/snapshot.json')),
            ('trivy bytes', tamper('trivy/cache/db/trivy.db')),
            ('partial', lambda directory, body: (directory / 'trivy/cache/db/metadata.json').unlink()),
            ('link', lambda directory, body: ((directory / 'trivy/cache/db/metadata.json').unlink(), os.symlink(
                self.producer.store / 'feeds/kev/snapshot.json', directory / 'trivy/cache/db/metadata.json'))),
            ('extra file', lambda directory, body: (directory / 'data/feeds/kev/extra.zip').write_bytes(b'x')),
        ]
        changes = [
            ('changed timestamp', lambda m: m['snapshots'].update(
                kev={**m['snapshots']['kev'], 'last_verified_sync_utc': NOW.isoformat()})),
            ('changed trivy time', lambda m: m['trivy_db'].update(downloaded_at=NOW.isoformat())),
            ('foreign producer', lambda m: m.update(publisher_id='someone-else')),
            ('other repository', lambda m: m.update(repository='someone/else')),
            ('other branch', lambda m: m.update(branch='feature/x')),
            ('other workflow', lambda m: m.update(workflow='other.yml')),
            ('other job', lambda m: m.update(producer='other-job')),
            ('pull request run', lambda m: m.update(event='pull_request')),
            ('no run', lambda m: m.update(run_id='')),
            ('no head', lambda m: m.update(head_sha='HEAD')),
            ('stale bundle', lambda m: m.update(created_at_utc=(PUBLISHED - timedelta(hours=25)).isoformat())),
            ('future bundle', lambda m: m.update(created_at_utc=(NOW + timedelta(hours=2)).isoformat())),
            ('unlisted file', lambda m: m['files'].append({'path': 'data/feeds/kev/extra.zip', 'size': 1, 'sha256': 'b' * 64})),
            ('missing file entry', lambda m: m.update(files=[row for row in m['files'] if 'kev' not in row['path']])),
            ('traversal', lambda m: m.update(snapshots={**m['snapshots'], 'kev': {
                **m['snapshots']['kev'], 'manifest_sha256': '../' + 'a' * 61}})),
            ('unknown source', lambda m: m.update(snapshots={**m['snapshots'], 'osv-query:native': m['snapshots']['kev']})),
            ('unknown key', lambda m: m.update(extra=1)),
            ('schema', lambda m: m.update(schema_version=2)),
        ]
        cases = [(label, 'files', change) for label, change in cases] + [(label, 'manifest', change) for label, change in changes]
        for index, (label, kind, change) in enumerate(cases):
            with self.subTest(label):
                case_root = self.root / f'case-{index}'
                case_root.mkdir(mode=0o700)
                producer = Producer(case_root)
                if kind == 'files':
                    change(producer.directory, producer.body)
                else:
                    producer.manifest = json.loads(json.dumps(saved))
                    change(producer.manifest)
                    producer.write()
                fresh, tools = self.fresh_stores(f'case-{index}')
                trusted, record = import_bundle(producer.checker, fresh, tools, producer.directory, now=NOW)
                self.assertIsNone(trusted, label)
                self.assertEqual(record['cache'], 'untrusted', label)
                self.assertEqual(sorted(path.name for path in fresh.iterdir()), [], label)
                self.assertFalse((tools / 'cache').exists(), label)


class BundleAgeTests(unittest.TestCase):
    def test_failed_refresh_keeps_only_a_still_valid_imported_snapshot(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            os.chmod(root, 0o700)
            producer = Producer(root)
            later = PUBLISHED + timedelta(hours=30)
            # A bundle inside its reuse window with snapshots 30 hours old: outside the window, still valid.
            producer.manifest.update(created_at_utc=later.isoformat())
            producer.write()
            database, tools = root / 'store', root / 'tools-run'
            database.mkdir(mode=0o700)
            tools.mkdir(mode=0o700)
            trusted, _ = import_bundle(producer.checker, database, tools, producer.directory, now=later)

            def outage(url):
                raise OSError('network unreachable')
            reports = refresh_feeds(database, ['PyPI'], fetch=outage, now=later, trusted=trusted)
            self.assertEqual([(row['source_id'], row['status'], row.get('reused')) for row in reports],
                             [('osv:PyPI', 'pass', 'kept-after-failed-refresh'), ('kev', 'pass', 'kept-after-failed-refresh'),
                              ('epss', 'pass', 'kept-after-failed-refresh')])
            kept = refresh_feeds(database, [], fetch=outage, now=later, trusted=trusted)
            self.assertEqual([(row['status'], row.get('reused'), 'refresh_error' in row) for row in kept],
                             [('pass', 'kept-after-failed-refresh', True)] * 2)
            self.assertEqual([row['status'] for row in refresh_feeds(database, [], fetch=outage, now=later)], ['fail', 'fail'])
            with mock.patch('getzilla.security_tools.pinned_tool', return_value=tools / 'absent-trivy'), \
                    mock.patch('getzilla.security_tools._process', return_value=mock.Mock(returncode=1)):
                kept = refresh_image_database(tools, now=later, trusted=trusted)
            self.assertEqual([(row['status'], row.get('reused')) for row in kept], [('pass', 'kept-after-failed-refresh')])
            _, evidence = read_snapshot(database, 'kev', now=later)
            self.assertEqual(evidence['acquisition']['last_verified_sync_utc'], PUBLISHED.isoformat())

    def test_an_expired_or_unconfigured_bundle_is_a_plain_miss(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            os.chmod(root, 0o700)
            producer = Producer(root)
            too_old = PUBLISHED + timedelta(hours=73)
            old_store, old_tools = root / 'old-store', root / 'old-tools'
            old_store.mkdir(mode=0o700)
            old_tools.mkdir(mode=0o700)
            # A bundle older than the reuse window is refused before any file is read.
            self.assertIsNone(import_bundle(producer.checker, old_store, old_tools, producer.directory, now=too_old)[0])
            self.assertFalse((old_tools / 'cache').exists())
            # A bundle inside its window whose snapshots expired for this run imports nothing: the ordinary acquisition runs.
            producer.manifest.update(created_at_utc=too_old.isoformat())
            producer.write()
            trusted, record = import_bundle(producer.checker, old_store, old_tools, producer.directory, now=too_old)
            self.assertEqual((record['cache'], record['sources'], record['trivy_db']), ('absent', [], False))
            self.assertIsNone(trusted.source('kev'))
            self.assertEqual(sorted(path.name for path in old_store.iterdir()), [])
            self.assertFalse((old_tools / 'cache').exists())
            calls = []
            refresh_feeds(old_store, [], fetch=lambda url: (calls.append(url), fetch_feeds(url))[1], now=too_old, trusted=trusted)
            self.assertEqual(calls, [SOURCE_URLS['kev'], SOURCE_URLS['epss']])
            self.assertEqual(import_bundle(producer.checker, old_store, old_tools, None, now=NOW)[1]['cache'], 'absent')
            self.assertEqual(import_bundle(producer.checker, old_store, old_tools, root / 'nothing', now=NOW)[1]['cache'], 'absent')
            (producer.checker / cache.PUBLISHER_FILE).unlink()
            self.assertEqual(import_bundle(producer.checker, old_store, old_tools, producer.directory, now=NOW)[1]['cache'], 'unconfigured')
            path = producer.checker / cache.PUBLISHER_FILE
            for broken in ({"schema_version": 1}, '[]', {**PIN, 'branch': '/absolute'}):
                path.write_text(json.dumps(broken))
                self.assertIsNone(cache.load_publisher(producer.checker))

    def test_manifest_reader_bounds_and_schema(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            producer = Producer(root)
            raw = (producer.directory / cache.MANIFEST_NAME).read_bytes()
            publisher = cache.load_publisher(producer.checker)
            self.assertEqual(verify_manifest(raw, publisher, now=NOW), producer.manifest)
            for broken in (b'[]', b'{', b'{}', raw[:-1] + b', "run_id": "2"}'):
                with self.assertRaises(SnapshotCacheError):
                    verify_manifest(broken, publisher, now=NOW)
            with mock.patch.object(cache, 'MAX_MANIFEST_BYTES', 10):
                with self.assertRaises(SnapshotCacheError):
                    verify_manifest(raw, publisher, now=NOW)


class ProducerTests(unittest.TestCase):
    def test_only_a_push_run_of_the_pinned_branch_publishes(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            producer = Producer(root)
            for job in ({**JOB, 'event': 'pull_request'}, {**JOB, 'ref': 'refs/heads/feature/x'},
                        {**JOB, 'run_id': None}, {**JOB, 'run_attempt': 'one'}, {**JOB, 'head_sha': 'a' * 39},
                        {**JOB, 'checker_commit': ''}):
                with self.subTest(job=job), self.assertRaises(SnapshotCacheError):
                    build_bundle(producer.store, producer.tools, producer.checker, root / 'other', job=job, now=NOW)
            with self.assertRaises(SnapshotCacheError):
                build_bundle(producer.store, producer.tools, producer.checker, producer.directory, job=JOB, now=NOW)
            (producer.checker / cache.PUBLISHER_FILE).unlink()
            with self.assertRaises(SnapshotCacheError):
                build_bundle(producer.store, producer.tools, producer.checker, root / 'other', job=JOB, now=NOW)

    def test_a_stale_source_is_not_published_and_the_manifest_agrees_with_the_store(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            producer = Producer(root)
            later = PUBLISHED + timedelta(hours=1)
            manifest = build_bundle(producer.store, producer.tools, producer.checker, root / 'again', job=JOB, now=later)
            self.assertEqual(sorted(manifest['snapshots']), ['epss', 'kev', 'osv:PyPI'])
            self.assertEqual({row['path'] for row in manifest['files']},
                             {'data/PyPI/snapshot.json', 'data/.snapshots/sha256/' + manifest['snapshots']['osv:PyPI']['content_sha256'],
                              'data/feeds/kev/snapshot.json', 'data/.snapshots/sha256/' + manifest['snapshots']['kev']['content_sha256'],
                              'data/feeds/epss/snapshot.json', 'data/.snapshots/sha256/' + manifest['snapshots']['epss']['content_sha256'],
                              *cache.TRIVY_FILES})
            self.assertEqual([row['path'] for row in manifest['files']], sorted(row['path'] for row in manifest['files']))
            self.assertEqual((manifest['created_at_utc'], manifest['run_id'], manifest['event']),
                             (later.isoformat(), JOB['run_id'], 'push'))
            pointer = json.loads((root / 'again/data/feeds/kev/snapshot.json').read_bytes())
            self.assertEqual(manifest['snapshots']['kev']['manifest_sha256'],
                             hashlib.sha256((root / 'again/data/feeds/kev/snapshot.json').read_bytes()).hexdigest())
            self.assertEqual(manifest['snapshots']['kev']['last_verified_sync_utc'],
                             pointer['acquisition']['last_verified_sync_utc'])
            with self.assertRaises(SnapshotCacheError):
                # Every snapshot is older than the validity of its source: nothing is published.
                build_bundle(producer.store, producer.tools, producer.checker, root / 'late', job=JOB,
                             now=PUBLISHED + timedelta(hours=73))


class WiringTests(unittest.TestCase):
    """The checker accepts a cache only inside the run that refreshes or produces, and names the service honestly."""

    def test_the_cli_refuses_a_cache_without_the_run_that_consumes_it(self):
        from getzilla import security_cli
        base = ['--root', '.', '--database', 'db', '--artifacts', 'art']
        for extra in (['--snapshot-cache', 'cache'], ['--prepare-inputs', '--snapshot-cache', 'cache'],
                      ['--refresh', '--snapshot-cache', 'cache']):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                security_cli.main(base + extra)
    def refusing(self):
        def fetch(url):
            self.fail('a warm run downloaded ' + url)
        return fetch

    def test_the_workflow_pins_the_cache_actions_and_agrees_with_the_checker(self):
        import yaml
        document = yaml.safe_load((Path(__file__).resolve().parents[1] / '.github/workflows/getzilla.yml').read_text(encoding='utf-8'))
        steps = {step['name']: step for step in document['jobs']['security-expanded']['steps']}
        restore = steps['Restore the trusted security snapshots of the base branch']
        save = steps['Publish the refreshed snapshots for the pull requests of this base']
        pin = re.compile(r'actions/cache/(restore|save)@([0-9a-f]{40})')
        self.assertEqual(pin.fullmatch(restore['uses']).group(2), pin.fullmatch(save['uses']).group(2))
        key = cache.CACHE_KEY_PREFIX + '${{ github.run_id }}'
        self.assertEqual(restore['with'], {'key': key, 'restore-keys': cache.CACHE_KEY_PREFIX,
                                           'path': '${{ runner.temp }}/security-snapshot-bundle'})
        self.assertEqual(save['with'], {'key': key, 'path': '${{ runner.temp }}/security-snapshot-bundle'})
        # The cache service derives the version of a cache from its path: a restore through another
        # path does not see the saved bundle (run 52732751883 found nothing after run 52725113945 saved it).
        self.assertEqual(restore['with']['path'], save['with']['path'])
        # The producer never restores: the base branch keeps its own refresh from the sources.
        self.assertIn("github.event_name != 'push'", restore['if'])
        # The cache action reports a failed save as a warning; no step of the gate is ignored.
        self.assertNotIn('continue-on-error', save)
        main = steps['Run all expanded checks with trusted tools and fresh security data']
        self.assertIn('--snapshot-cache "$RUNNER_TEMP/security-snapshot-bundle" --snapshot-publish "$RUNNER_TEMP/security-snapshot-bundle"', main['run'])
        self.assertIn('GITHUB_EVENT_NAME="$GITHUB_EVENT_NAME" GITHUB_REF="$GITHUB_REF"', main['run'])
        self.assertEqual((main['env']['GITHUB_EVENT_NAME'], main['env']['GITHUB_REF']), ('${{ github.event_name }}', '${{ github.ref }}'))
        # The bundle leaves the held volume inside the producer run; no second command reads the store afterwards.
        self.assertNotIn('Collect the refreshed snapshots for the pull requests of this base', steps)
        self.assertEqual(save['if'], "github.event_name == 'push' && github.ref == 'refs/heads/l5/linux-only-20261225'")
        self.assertIn('test -f trusted-checker/.getzilla/getzilla/security_snapshot_cache.py',
                      steps['Select a checker that reads trusted snapshots']['run'])


    def prepared(self, producer, root, *, inventory, profile, members, stop_at):
        """Run prepare_inputs over a real store with a verified bundle; the patched members record the proof they received."""
        from getzilla import security_cli as cli
        database, tools = root / 'run-db', root / 'run-tools'
        database.mkdir(mode=0o700)
        tools.mkdir(mode=0o700)
        source = root / 'source'
        source.mkdir()
        seen, stages = [], []
        real_step, real_import, real_feeds = cli._preparation_step, cache.import_bundle, cli.refresh_feeds

        def importing(*args, **options):
            result = real_import(*args, **options)
            seen.append(('import', result[1]['cache'], result[1]['sources']))
            return result

        def feeds(*args, **options):
            seen.append(('feeds', options.get('trusted') is not None))
            return real_feeds(*args, **{**options, 'fetch': self.refusing()})

        def recording(name):
            return lambda *args, **options: (seen.append((name, options.get('trusted') is not None)), [])[1]

        with contextlib.ExitStack() as ports:
            for member, value in (('read_image_selection', None), ('collect_inventory', inventory), ('_policy_digest', 'b' * 64),
                                  ('source_binding', dict(owned='source')), ('validate_input_profile', {}), ('provision_tools', []),
                                  ('acquire_pypi', {'gaps': []})):
                ports.enter_context(mock.patch.object(cli, member, return_value=value))
            ports.enter_context(mock.patch.object(cli, 'refresh_feeds', side_effect=feeds))
            ports.enter_context(mock.patch.object(cache, 'import_bundle', side_effect=importing))
            for member in members:
                ports.enter_context(mock.patch.object(cli, member, side_effect=recording(member)))
            ports.enter_context(mock.patch.object(cli, stop_at, side_effect=Stop()))
            ports.enter_context(mock.patch.object(cli, '_preparation_step',
                                                  side_effect=lambda stage: (stages.append(stage), real_step(stage))[1]))
            with self.assertRaises(Stop):
                cli.prepare_inputs(source, database, root / 'artifacts', tools, profile=profile, refresh=True, provision=True, now=NOW,
                                   image_artifacts=root / 'catalog.json' if 'image_profile' in profile else None,
                                   snapshot_cache=producer.directory)
        return seen, stages

    def test_prepare_inputs_imports_the_bundle_and_passes_the_proof_to_the_feeds(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            os.chmod(root, 0o700)
            producer = Producer(root)
            inventory = dict(dependencies=[dict(ecosystem='PyPI')], tools=[], images=[], digest='a' * 64)
            seen, stages = self.prepared(producer, root, inventory=inventory, profile={}, members=(), stop_at='acquire_pypi')
        self.assertEqual(stages, ['setup', 'source-binding', 'profile-validation', 'tool-provision', 'snapshot-cache', 'feeds',
                                 'package-artifacts'])
        self.assertEqual(seen, [('import', 'imported', ['epss', 'kev', 'osv:PyPI']), ('feeds', True)])

    def test_both_trivy_refreshes_of_a_run_receive_the_imported_database(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            os.chmod(root, 0o700)
            producer = Producer(root)
            (root / 'catalog.json').write_bytes(b'{}')
            inventory = dict(dependencies=[dict(ecosystem='PyPI')], tools=[],
                             images=[dict(reference='ghcr.io/owned/image', platform='linux/amd64')], digest='a' * 64)
            seen, stages = self.prepared(producer, root, inventory=inventory, profile={'image_profile': {}},
                                         members=('refresh_images', 'refresh_image_database'), stop_at='security_obligations')
        self.assertEqual(stages[5:8], ['feeds', 'package-artifacts', 'image-artifacts'])
        self.assertEqual(seen, [('import', 'imported', ['epss', 'kev', 'osv:PyPI']), ('feeds', True),
                                ('refresh_images', True), ('refresh_image_database', True)])


class Stop(Exception):
    """Ends prepare_inputs after the stages under test."""


class ReuseWindowTests(unittest.TestCase):
    """The reuse window and the unchanged-store proof are conditions of every reuse."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='snapshot-window-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        os.chmod(self.root, 0o700)
        self.producer = Producer(self.root)
        self.database, self.tools = self.root / 'store', self.root / 'tools-run'
        self.database.mkdir(mode=0o700)
        self.tools.mkdir(mode=0o700)

    def downloads(self, calls):
        return lambda url: (calls.append(url), (osv if url == SOURCE_URLS['osv:PyPI'] else fetch_feeds)(url))[1]

    def refusing(self):
        def fetch(url):
            self.fail('a warm run downloaded ' + url)
        return fetch

    def failing_trivy(self):
        return (mock.patch('getzilla.security_tools.pinned_tool', return_value=self.tools / 'absent-trivy'),
                mock.patch('getzilla.security_tools._process', return_value=mock.Mock(returncode=1)))

    def test_an_imported_snapshot_outside_the_reuse_window_is_downloaded_again(self):
        later = PUBLISHED + timedelta(hours=30)
        # The bundle is fresh; its snapshots are 30 hours old: outside the window and still valid.
        self.producer.manifest.update(created_at_utc=later.isoformat())
        self.producer.write()
        trusted, _ = import_bundle(self.producer.checker, self.database, self.tools, self.producer.directory, now=later)
        calls = []
        reports = refresh_feeds(self.database, ['PyPI'], fetch=self.downloads(calls), now=later, trusted=trusted)
        self.assertEqual(sorted(calls), sorted(SOURCE_URLS[name] for name in ('osv:PyPI', 'kev', 'epss')))
        self.assertEqual([(row['status'], row.get('reused')) for row in reports], [('pass', None)] * 3)
        for source_id in ('osv:PyPI', 'kev', 'epss'):
            _, evidence = read_snapshot(self.database, source_id, now=later)
            self.assertEqual(evidence['acquisition']['last_verified_sync_utc'], later.isoformat())
        pinned, process = self.failing_trivy()
        with pinned, process as run:
            reports = refresh_image_database(self.tools, now=later, trusted=trusted)
        run.assert_called_once()
        self.assertEqual([(row['status'], row.get('reused')) for row in reports], [('pass', 'kept-after-failed-refresh')])

    def test_a_store_file_changed_after_the_import_grants_no_reuse(self):
        trusted, _ = import_bundle(self.producer.checker, self.database, self.tools, self.producer.directory, now=NOW)
        pointer = self.database / 'feeds/kev/snapshot.json'
        pointer.write_bytes(pointer.read_bytes() + b' ')
        (self.tools / 'cache/db/trivy.db').write_bytes(b'rewritten after the import')
        calls = []
        reports = refresh_feeds(self.database, ['PyPI'], fetch=self.downloads(calls), now=NOW, trusted=trusted)
        self.assertEqual(calls, [SOURCE_URLS['kev']])
        self.assertEqual([(row['source_id'], row['status'], row.get('reused')) for row in reports],
                         [('osv:PyPI', 'pass', 'trusted-snapshot-cache'), ('kev', 'pass', None),
                          ('epss', 'pass', 'trusted-snapshot-cache')])
        pinned, process = self.failing_trivy()
        with pinned, process as run:
            reports = refresh_image_database(self.tools, now=NOW, trusted=trusted)
        run.assert_called_once()
        self.assertEqual([(row['status'], row.get('reused')) for row in reports], [('fail', None)])

    def test_a_source_the_run_cannot_receive_is_skipped_and_named_in_the_record(self):
        real = cache.copy_snapshot

        def refusing(source, destination, source_id, **options):
            if source_id == 'kev':
                raise SecurityDataError('snapshot fixture refused')
            return real(source, destination, source_id, **options)

        with mock.patch.object(cache, 'copy_snapshot', side_effect=refusing):
            trusted, record = import_bundle(self.producer.checker, self.database, self.tools, self.producer.directory, now=NOW)
        self.assertEqual((record['cache'], record['sources'], record['skipped']),
                         ('imported', ['epss', 'osv:PyPI'], {'kev': 'snapshot fixture refused'}))
        self.assertIsNone(trusted.source('kev'))
        self.assertEqual([row.get('reused') for row in refresh_feeds(self.database, [], fetch=fetch_feeds, now=NOW, trusted=trusted)],
                         [None, 'trusted-snapshot-cache'])

    def test_a_link_in_place_of_the_restored_directory_is_not_a_bundle(self):
        target = self.root / 'elsewhere'
        target.mkdir()
        (self.root / 'link').symlink_to(target, target_is_directory=True)
        _, record = import_bundle(self.producer.checker, self.database, self.tools, self.root / 'link', now=NOW)
        self.assertEqual((record['cache'], record['reason']), ('untrusted', 'the restored bundle is not a directory'))
        self.assertEqual(sorted(path.name for path in self.database.iterdir()), [])

    def test_the_rebuilt_store_is_private_under_a_group_writable_umask(self):
        previous = os.umask(0o002)
        try:
            trusted, record = import_bundle(self.producer.checker, self.database, self.tools, self.producer.directory, now=NOW)
            reports = refresh_feeds(self.database, ['PyPI'], fetch=self.refusing(), now=NOW, trusted=trusted)
        finally:
            os.umask(previous)
        self.assertEqual((record['sources'], 'skipped' in record), (['epss', 'kev', 'osv:PyPI'], False))
        self.assertEqual([row.get('reused') for row in reports], ['trusted-snapshot-cache'] * 3)

    def test_publish_snapshots_builds_only_from_a_push_run_of_the_base_and_never_raises(self):
        import inspect
        from getzilla import security_image_producer as producer
        source_of_pipeline = inspect.getsource(producer._pipeline)
        self.assertIn('published = publish_snapshots(request, database, tools, request[\'run\'], source)', source_of_pipeline)
        # The evidence of a run names its cache record: an imported bundle, or the reason of a miss.
        self.assertIn("report['acquisitions'] = [*(preparation.get('acquisitions') or [])", source_of_pipeline)
        real_clock = cache._clock
        clock = mock.patch.object(cache, '_clock', lambda value=None: NOW if value is None else real_clock(value))
        # The worker of the pipeline runs with a cleared environment: the identity of the run is in the request.
        cleared = mock.patch.dict(os.environ, {'PATH': os.defpath}, clear=True)
        run = {'run_id': JOB['run_id'], 'run_attempt': JOB['run_attempt']}
        source = {'head_sha': JOB['head_sha'], 'checker_sha': JOB['checker_commit']}
        with tempfile.TemporaryDirectory() as name, cleared:
            root = Path(name)
            os.chmod(root, 0o700)
            store = Producer(root)
            bundle, report = root / 'bundle-out', root / 'security-expanded.json'
            request = {'report': str(report), 'snapshot_publish': str(bundle), 'run': run,
                       'event': 'pull_request', 'ref': 'refs/pull/7/merge'}
            with clock:
                record = producer.publish_snapshots(request, store.store, store.tools, run, source)
            self.assertEqual((record['status'], bundle.exists(), record['reason']),
                             ('fail', False, 'only a push run of the base branch publishes trusted snapshots'))
            self.assertEqual(json.loads((root / 'security-snapshot-publish.json').read_bytes()), record)
            request.update(event='push', ref='refs/heads/' + BRANCH)
            with clock:
                record = producer.publish_snapshots(request, store.store, store.tools, run, source)
            self.assertEqual((record['kind'], record['status'], record['cache'], record['sources'], record['trivy_db'],
                              record['run_id'], record['head_sha'], record['checker_commit']),
                             ('trusted-snapshot-cache-publish', 'pass', 'built', ['epss', 'kev', 'osv:PyPI'], True,
                              JOB['run_id'], JOB['head_sha'], JOB['checker_commit']))
            self.assertEqual(json.loads((root / 'security-snapshot-publish.json').read_bytes()), record)
            # A consumer verifies and imports what the producer collected.
            proof, imported = cache.import_bundle(store.checker, root / 'run-db', root / 'run-tools', bundle, now=NOW)
            self.assertEqual((imported['cache'], imported['sources'], imported['trivy_db']), ('imported', ['epss', 'kev', 'osv:PyPI'], True))
            self.assertIsNotNone(proof.trivy)
            # A store that cannot be read leaves nothing behind and names the cause; nothing is raised at the run.
            other = root / 'other'
            with clock, mock.patch.object(cache, 'read_snapshot', side_effect=SecurityDataError('store unreadable')), \
                    mock.patch('getzilla.security_tools.trivy_database_source', side_effect=SecurityDataError('database unreadable')):
                record = producer.publish_snapshots(dict(request, snapshot_publish=str(other)),
                                                    store.store, store.tools, run, source)
            self.assertEqual((record['status'], other.exists(), record['reason']),
                             ('fail', False, 'the refreshed store holds no valid snapshot'))
            # Without a destination nothing is written.
            (root / 'security-snapshot-publish.json').unlink()
            with clock:
                self.assertIsNone(producer.publish_snapshots({'report': str(report)}, store.store, store.tools, run, source))
            self.assertFalse((root / 'security-snapshot-publish.json').exists())

    def test_run_pipeline_carries_the_run_identity_and_the_bundle_directory_to_the_worker(self):
        from types import SimpleNamespace
        from getzilla import security_image_producer as producer
        from getzilla.security_image_provision import ARCHIVE_SHA256, ARCHIVE_SIZE, VERSION
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            os.chmod(root, 0o700)
            pins = root / 'toolchain.json'
            pins.write_bytes(json.dumps({'schema_version': 1, 'version': VERSION, 'archive': 'pinned', 'sha256': ARCHIVE_SHA256,
                                         'bytes': ARCHIVE_SIZE}).encode())
            out = root / 'out'
            out.mkdir()
            args = SimpleNamespace(backend_tool_pins=pins, root=root, database=root / 'db', artifacts=root / 'art',
                                   tools=root / 'tools', input_profile=root / 'profile.json', json_out=out / 'security-expanded.json',
                                   snapshot_cache=root / 'cache-in', snapshot_publish=out / 'bundle', ci_image_corpus=True)
            environment = {'SUDO_UID': '1001', 'SUDO_GID': '1001', 'GITHUB_EVENT_NAME': 'push',
                           'GITHUB_REF': 'refs/heads/' + BRANCH}
            with mock.patch.dict(os.environ, environment, clear=True), \
                    mock.patch('getzilla.security_image_job.run_job', return_value={}) as job:
                producer.run_pipeline(args, {'run_id': JOB['run_id'], 'run_attempt': JOB['run_attempt']})
            request = json.loads(job.call_args.args[0])
            self.assertEqual((request['event'], request['ref']), ('push', 'refs/heads/' + BRANCH))
            self.assertEqual((request['snapshot_publish'], request['snapshot_cache']),
                             (str(out / 'bundle'), str(root / 'cache-in')))


if __name__ == '__main__':
    unittest.main()


class LargeMemberTests(unittest.TestCase):
    """The Trivy database has about two GiB: the bound covers it, and members move in chunks."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='snapshot-large-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        os.chmod(self.root, 0o700)
        self.size = cache._CHUNK * 3 + 12345
        self.database = bytes(range(256)) * (self.size // 256) + bytes(self.size % 256)

        original = tools_with_trivy

        def tools_with_a_large_database(name, *, downloaded=PUBLISHED):
            tools = original(name, downloaded=downloaded)
            (tools / 'cache/db/trivy.db').write_bytes(self.database)
            return tools

        with mock.patch.object(sys.modules[__name__], 'tools_with_trivy', tools_with_a_large_database):
            self.producer = Producer(self.root)
        self.run_database, self.run_tools = self.root / 'run-store', self.root / 'run-tools'
        self.run_database.mkdir(mode=0o700)
        self.run_tools.mkdir(mode=0o700)

    def test_the_bundle_bound_covers_the_trivy_database_and_a_large_member_round_trips(self):
        import stat
        self.assertGreater(cache.MAX_TOTAL_BYTES, 2_000_818_176)
        self.assertEqual(self.producer.manifest['trivy_db']['size'], self.size)
        self.assertEqual(self.producer.body['trivy/cache/db/trivy.db'], self.database)
        trusted, record = import_bundle(self.producer.checker, self.run_database, self.run_tools,
                                        self.producer.directory, now=NOW)
        self.assertIsInstance(trusted, Trusted)
        self.assertEqual((record['cache'], record['trivy_db']), ('imported', True))
        installed = self.run_tools / 'cache/db/trivy.db'
        self.assertEqual(installed.read_bytes(), self.database)
        # One inode after the scratch is gone, with the mode of an ordinary download.
        opened = os.stat(installed)
        self.assertEqual((opened.st_nlink, stat.S_IMODE(opened.st_mode)), (1, 0o644))

    def test_a_member_longer_than_its_entry_is_refused_and_installs_nothing(self):
        with open(self.producer.directory / 'trivy/cache/db/trivy.db', 'ab') as stream:
            stream.write(b'x')
        trusted, record = import_bundle(self.producer.checker, self.run_database, self.run_tools,
                                        self.producer.directory, now=NOW)
        self.assertIsNone(trusted)
        self.assertEqual((record['cache'], record['reason']),
                         ('untrusted', 'bundle file is not the listed regular file'))
        self.assertFalse((self.run_tools / 'cache/db/trivy.db').exists())

    def test_a_store_file_over_the_bound_is_not_published(self):
        bound = 1024 * 1024
        (self.producer.tools / 'cache/db/trivy.db').write_bytes(b'x' * (bound + 1))
        other = self.root / 'other-bundle'
        with mock.patch.object(cache, 'MAX_TOTAL_BYTES', bound):
            manifest = build_bundle(self.producer.store, self.producer.tools, self.producer.checker, other,
                                    job=JOB, now=PUBLISHED)
        self.assertIsNone(manifest['trivy_db'])
        self.assertNotIn('trivy/cache/db/trivy.db', [row['path'] for row in manifest['files']])
