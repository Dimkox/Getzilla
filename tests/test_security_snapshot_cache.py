"""Trusted security snapshot cache (GZDEV-422): verified import, no redundant fetch, fail closed."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))
from getzilla import security_snapshot_cache as cache
from getzilla.security_acquisition import FetchResult, refresh_feeds
from getzilla.security_data import SOURCE_URLS, SecurityDataError, read_snapshot
from getzilla.security_snapshot_cache import (SnapshotCacheError, Trusted, build_archive, build_bundle, extract_archive,
                                              import_bundle, publish, restore, verify_manifest)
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
ENV = {'ACTIONS_CACHE_URL': 'https://example.cache.github.com/', 'ACTIONS_RUNTIME_TOKEN': 'fixture-token'}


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


class ArchiveTests(unittest.TestCase):
    def test_archive_round_trip_and_refusal_of_unsafe_members(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            producer = Producer(root)
            data = build_archive(producer.directory)
            out = root / 'restored'
            manifest = extract_archive(data, out)
            self.assertEqual(manifest, producer.manifest)
            for row in manifest['files']:
                self.assertEqual((out / row['path']).read_bytes(), producer.body[row['path']])

            def craft(member, content=b''):
                buffer = io.BytesIO()
                with tarfile.open(fileobj=buffer, mode='w:gz') as archive_file:
                    member.size = len(content)
                    archive_file.addfile(member, io.BytesIO(content) if member.isfile() else None)
                return buffer.getvalue()

            good = tarfile.TarInfo(cache.MANIFEST_NAME)
            good.type = tarfile.REGTYPE
            for bad in ('../x', '/etc/passwd', 'C:/x', 'a/./b'):
                with self.subTest(path=bad), self.assertRaises(SnapshotCacheError):
                    extract_archive(craft(_member(bad, tarfile.REGTYPE), b'{}'), root / ('unsafe-' + str(abs(hash(bad)))))
            for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
                with self.subTest(type=kind), self.assertRaises(SnapshotCacheError):
                    extract_archive(craft(_member('data/x', kind)), root / ('kind-' + str(kind)))
            with self.assertRaises(SnapshotCacheError):
                extract_archive(craft(_member('a', tarfile.REGTYPE), b'a') + b'x', root / 'garbage')
            with mock.patch.object(cache, 'MAX_TOTAL_BYTES', 3), self.assertRaises(SnapshotCacheError):
                extract_archive(craft(_member('a', tarfile.REGTYPE), b'abcd'), root / 'big')


def _member(name, kind):
    member = tarfile.TarInfo(name)
    member.type = kind
    return member


class Response(io.BytesIO):
    def __init__(self, status, body=b''):
        super().__init__(body)
        self.status = status


class FakeService:
    """The cache service as the toolkit protocol describes it: entries by (key, version)."""

    def __init__(self):
        self.entries, self.staging, self.requests = {}, {}, []

    def __call__(self, request, timeout=None):
        url = urllib.parse.urlparse(request.full_url)
        query = urllib.parse.parse_qs(url.query)
        body = request.data or b''
        self.requests.append((request.get_method(), url.path, query, dict(request.header_items()), body))
        if request.get_method() == 'GET' and url.netloc == 'blob.example':
            key = url.path.strip('/').removeprefix(cache.CACHE_KEY_PREFIX)
            return Response(200, self.entries[cache.CACHE_KEY_PREFIX + key][1])
        if not url.path.startswith('/_apis/artifactcache/'):
            return Response(404)
        resource = url.path.removeprefix('/_apis/artifactcache/')
        if request.get_method() == 'GET' and resource == 'cache':
            for key in query['keys'][0].split(','):
                if key.startswith(cache.CACHE_KEY_PREFIX):
                    for candidate, (version, data) in reversed(list(self.entries.items())):
                        if candidate.startswith(key) and version == query['version'][0]:
                            return Response(200, json.dumps({'cacheKey': candidate, 'cacheVersion': version,
                                                             'archiveLocation': 'https://blob.example/' + candidate}).encode())
            return Response(204)
        if request.get_method() == 'POST' and resource == 'caches':
            document = json.loads(body)
            if any(key == document['key'] and version == document['version'] for key, (version, _) in self.entries.items()):
                return Response(409)
            identifier = str(len(self.entries) + 1)
            self.staging[identifier] = [document['key'], document['version'], bytearray()]
            return Response(201, json.dumps({'cacheId': int(identifier)}).encode())
        if resource.startswith('caches/'):
            identifier = resource.split('/')[1]
            if request.get_method() == 'PATCH':
                start = int(request.get_header('Content-range').split(' ')[1].split('-')[0])
                buffer = self.staging[identifier][2]
                assert start == len(buffer), 'a chunk arrived out of order'
                buffer.extend(body)
                return Response(204)
            if request.get_method() == 'POST':
                key, version, buffer = self.staging.pop(identifier)
                assert json.loads(body)['size'] == len(buffer), 'the committed size differs from the uploaded bytes'
                self.entries[key] = (version, bytes(buffer))
                return Response(201)


class TransportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='snapshot-transport-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        os.chmod(self.root, 0o700)
        self.producer = Producer(self.root)
        self.fake = FakeService()
        self.service = cache.CacheService(ENV['ACTIONS_CACHE_URL'], ENV['ACTIONS_RUNTIME_TOKEN'], opener=self.fake)

    def test_restore_miss_hit_and_defect(self):
        out = self.root / 'restored'
        record = restore(self.service, JOB['run_id'], out)
        self.assertEqual((record['cache'], out.exists()), ('absent', False))
        method, path, query, headers, _ = self.fake.requests[-1]
        self.assertEqual((method, path, query['keys'], query['version']),
                         ('GET', '/_apis/artifactcache/cache', [cache.CACHE_KEY_PREFIX + JOB['run_id'] + ',' + cache.CACHE_KEY_PREFIX],
                          [cache.CACHE_VERSION]))
        self.assertEqual(headers['Authorization'], 'Bearer fixture-token')
        self.assertEqual(restore(None, JOB['run_id'], out)['cache'], 'unconfigured')
        self.assertEqual(restore(self.service, None, out)['cache'], 'untrusted')
        publish(self.service, self.producer.store, self.producer.tools, self.producer.checker, self.root / 'scratch', job=JOB, now=NOW)
        record = restore(self.service, '999', out)
        self.assertEqual(record['cache'], 'restored')
        self.assertEqual(record['run_id'], JOB['run_id'])
        restored_manifest = read_bundle(out)
        self.assertEqual(restored_manifest['created_at_utc'], NOW.isoformat())
        self.assertEqual({name: value for name, value in restored_manifest.items() if name != 'created_at_utc'},
                         {name: value for name, value in self.producer.manifest.items() if name != 'created_at_utc'})
        # The directory exists: nothing is overwritten, and the existing bundle stays as it was.
        self.assertEqual(restore(self.service, '999', out)['cache'], 'untrusted')
        self.assertEqual(read_bundle(out)['run_id'], JOB['run_id'])
        key = cache.CACHE_KEY_PREFIX + JOB['run_id']
        self.fake.entries[key] = (cache.CACHE_VERSION, self.fake.entries[key][1][:-4] + b'oops')
        out2 = self.root / 'restored-2'
        self.assertEqual(restore(self.service, '999', out2)['cache'], 'untrusted')
        self.assertFalse(out2.exists())
        self.fake.entries[key] = (cache.CACHE_VERSION, b'')
        self.assertEqual(restore(self.service, '999', self.root / 'restored-3')['cache'], 'untrusted')

    def test_an_unreachable_or_refusing_service_is_a_plain_miss(self):
        def refuse(request, timeout=None):
            raise urllib.error.URLError('unreachable')
        service = cache.CacheService(ENV['ACTIONS_CACHE_URL'], ENV['ACTIONS_RUNTIME_TOKEN'], opener=refuse)
        self.assertEqual(restore(service, '1', self.root / 'a')['cache'], 'untrusted')
        with self.assertRaises(SnapshotCacheError):
            publish(service, self.producer.store, self.producer.tools, self.producer.checker, self.root / 'scratch', job=JOB, now=NOW)
        service = cache.CacheService(ENV['ACTIONS_CACHE_URL'], ENV['ACTIONS_RUNTIME_TOKEN'], opener=lambda *a, **k: Response(503))
        record = restore(service, '1', self.root / 'b')
        self.assertEqual((record['cache'], record['reason']), ('untrusted', 'the cache service answered 503 to the lookup'))
        self.assertIsNone(cache.CacheService.from_environment({}))
        self.assertIsNone(cache.CacheService.from_environment({**ENV, 'ACTIONS_CACHE_URL': 'http://plain.example/'}))

    def test_publish_uploads_bounded_chunks_and_the_first_entry_stays(self):
        with mock.patch.object(cache, 'UPLOAD_CHUNK_BYTES', 1024 * 1024):
            record = publish(self.service, self.producer.store, self.producer.tools, self.producer.checker, self.root / 'scratch',
                             job=JOB, now=NOW)
        data = self.fake.entries[record['key']][1]
        self.assertEqual((record['archive_bytes'], record['archive_sha256']), (len(data), hashlib.sha256(data).hexdigest()))
        restored = self.root / 'back'
        self.assertEqual(extract_archive(data, restored)['created_at_utc'], NOW.isoformat())
        self.assertEqual((restored / 'trivy/cache/db/trivy.db').read_bytes(), b'sqlite-fixture-trivy-db')
        self.assertEqual(build_archive(self.root / 'scratch/bundle'), data)
        self.assertEqual((record['status'], record['cache'], record['archive_bytes'], record['sources'], record['trivy_db']),
                         ('pass', 'saved', len(data), ['epss', 'kev', 'osv:PyPI'], True))
        self.assertEqual(self.fake.entries[cache.CACHE_KEY_PREFIX + JOB['run_id']], (cache.CACHE_VERSION, data))
        patches = [row for row in self.fake.requests if row[0] == 'PATCH']
        self.assertEqual([row[4] for row in patches][0][:1024 * 1024], data[:1024 * 1024])
        self.assertEqual(b''.join(row[4] for row in patches), data)
        for start, row in zip(range(0, len(data), 1024 * 1024), patches):
            self.assertEqual(row[3]['Content-range'], f'bytes {start}-{start + len(row[4]) - 1}/*')
        again = publish(self.service, self.producer.store, self.producer.tools, self.producer.checker, self.root / 'scratch2',
                        job=JOB, now=NOW)
        self.assertEqual(again['cache'], 'kept')
        self.assertEqual(len(self.fake.entries), 1)
        with self.assertRaises(SnapshotCacheError):
            publish(self.service, self.producer.store, self.producer.tools, self.producer.checker, self.root / 'scratch3',
                    job={**JOB, 'event': 'pull_request'}, now=NOW)


def read_bundle(directory):
    return cache.read_bundle(directory)


class WiringTests(unittest.TestCase):
    """The checker accepts a cache only inside the run that refreshes or produces, and names the service honestly."""

    def test_the_cli_refuses_a_cache_without_the_run_that_consumes_it(self):
        from getzilla import security_cli
        base = ['--root', '.', '--database', 'db', '--artifacts', 'art']
        for extra in (['--snapshot-cache', 'cache'], ['--prepare-inputs', '--snapshot-cache', 'cache'],
                      ['--refresh', '--snapshot-cache', 'cache']):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                security_cli.main(base + extra)

    def test_the_script_reports_a_missing_cache_service_and_never_a_verdict(self):
        scripts = Path(__file__).resolve().parents[1] / 'scripts'
        sys.path.insert(0, str(scripts))
        try:
            import getzilla_security_snapshots as tool
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as name, contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.dict(os.environ, {'GITHUB_RUN_ID': '7'}, clear=True):
            root = Path(name)
            self.assertEqual(tool.main(['restore', '--out', str(root / 'bundle')]), 0)
            self.assertEqual(json.loads(out.getvalue())['cache'], 'unconfigured')
            self.assertFalse((root / 'bundle').exists())
            (root / 'scratch').mkdir()
            self.assertEqual(tool.main(['publish', '--database', str(root / 'db'), '--tools', str(root / 'tools'),
                                        '--scratch', str(root / 'scratch')]), 0)
            self.assertEqual(json.loads(out.getvalue().splitlines()[-1])['cache'], 'unconfigured')
            self.assertEqual(tool.job_identity({'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': 'refs/heads/x', 'GITHUB_RUN_ID': '1',
                                                'GITHUB_RUN_ATTEMPT': '2', 'GITHUB_SHA': 'a' * 40, 'GETZILLA_CHECKER_SHA': 'b' * 40}),
                             {'event': 'push', 'ref': 'refs/heads/x', 'run_id': '1', 'run_attempt': '2',
                              'head_sha': 'a' * 40, 'checker_commit': 'b' * 40})


if __name__ == '__main__':
    unittest.main()
