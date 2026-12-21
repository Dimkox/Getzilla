from __future__ import annotations

import os
import runpy
from unittest import mock

import io
import copy
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import date
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla import known_vulns as KV  # noqa: E402

JINJA = {
    'id': 'GHSA-h5c8-rqwp-cp95',
    'aliases': ['CVE-2024-22195'],
    'summary': 'Jinja vulnerable to HTML attribute injection',
    'affected': [{
        'package': {'ecosystem': 'PyPI', 'name': 'Jinja2'},
        'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '3.1.3'}]}],
        'database_specific': {'severity': 'MODERATE'},
    }],
}
LODASH = {
    'id': 'GHSA-jf85-cpcp-j695',
    'aliases': ['CVE-2019-10744'],
    'summary': 'Prototype pollution in lodash',
    'database_specific': {'severity': 'CRITICAL'},
    'affected': [{
        'package': {'ecosystem': 'npm', 'name': 'lodash'},
        'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '4.17.12'}]}],
        'versions': ['4.17.11'],
    }],
}
WITHDRAWN = {'id': 'GHSA-gone', 'withdrawn': '2026-01-01T00:00:00Z',
             'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'jinja2'}, 'versions': ['2.11.0']}]}


def _git(root: Path) -> None:
    subprocess.run(['git', 'init', '-q'], cwd=root, check=True)


def _repo(files: dict[str, str]) -> tuple[tempfile.TemporaryDirectory, Path]:
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
    _git(root)
    return tmp, root


def _legacy_mirror(root: Path, ecosystem: str, records: list[dict]) -> None:
    target = root / ecosystem / 'all.zip'
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, 'w') as bundle:
        for record in records:
            bundle.writestr(f"{record['id']}.json", json.dumps(record))


def _mirror(root: Path, ecosystem: str, records: list[dict]) -> None:
    """A labelled public synthetic acquired source, through production contracts."""
    from datetime import datetime, timezone
    from getzilla.security_acquisition import FetchResult, _body
    from getzilla.security_data import SOURCE_URLS, osv_coverage, publish_snapshot
    content = io.BytesIO()
    with zipfile.ZipFile(content, 'w') as bundle:
        for item in records:
            bundle.writestr(item['id'] + '.json', json.dumps(item))
    source_id = f'osv:{ecosystem}'
    url = SOURCE_URLS[source_id]
    payload = _body(FetchResult(content.getvalue(), url, url, 200), url)
    current = datetime.now(timezone.utc)
    publish_snapshot(root, source_id, payload,
        acquisition={'last_verified_sync_utc': current.isoformat(), 'retrieval_kind': 'download',
                     'producer': 'synthetic-public-known-vulns'},
        coverage=osv_coverage(payload, ecosystem), now=current)


def _tampered_mirror(root: Path, ecosystem: str, records: list[dict]) -> None:
    """Intentionally forge public fixture bytes/metadata to test reader refusal."""
    import hashlib
    seed = {'id': 'PUBLIC-SEED', 'affected': [{'package': {'ecosystem': ecosystem, 'name': 'public-seed'}, 'versions': ['1.0.0']}]}
    _mirror(root, ecosystem, [seed])
    content = io.BytesIO()
    with zipfile.ZipFile(content, 'w') as bundle:
        for item in records:
            bundle.writestr(item['id'] + '.json', json.dumps(item))
    payload = content.getvalue()
    digest = hashlib.sha256(payload).hexdigest()
    (root / '.snapshots/sha256' / digest).write_bytes(payload)
    (root / '.snapshots/sha256' / digest).chmod(0o644)
    pointer = root / ecosystem / 'snapshot.json'
    document = json.loads(pointer.read_text(encoding='utf-8'))
    document.update(content_sha256=digest, payload_size=len(payload))
    document['coverage']['record_count'] = len(records)
    pointer.write_text(json.dumps(document), encoding='utf-8')


MANIFESTS = {
    'requirements.txt': 'Jinja2==2.11.0  # pinned\nrequests>=2\n-e .\nflask[async]==3.0.0 ; python_version>"3"\n',
    'web/package-lock.json': json.dumps({'lockfileVersion': 3, 'packages': {
        '': {'name': 'web', 'version': '1.0.0'},
        'node_modules/lodash': {'version': '4.17.11'},
        'node_modules/@scope/pkg': {'version': '2.0.0'},
        'node_modules/linked': {'link': True},
    }}),
    'svc/go.mod': 'module example.com/svc\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.17.0 // indirect\n)\nrequire github.com/a/b v1.2.3\n',
    'rs/Cargo.toml': '[package]\nname="local"\nversion="0.1.0"\n[dependencies]\nsmallvec="1"\n',
    'rs/Cargo.lock': '[[package]]\nname = "local"\nversion = "0.1.0"\n\n[[package]]\nname = "smallvec"\nversion = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    'php/composer.lock': json.dumps({'packages': [{'name': 'guzzlehttp/guzzle', 'version': 'v7.4.0'}],
                                     'packages-dev': [{'name': 'x/y', 'version': 'dev-main'}]}),
    'rb/Gemfile.lock': 'GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n      nested (>= 1)\n    nokogiri (1.13.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n',
    'py/uv.lock': '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n\n[[package]]\nname = "anyio"\nversion = "4.0.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    'py/pyproject.toml': '[project]\nname = "app"\ndependencies = ["fastapi==0.100.0", "uvicorn>=0.20"]\n[project.optional-dependencies]\ntest = ["httpx==0.27.0"]\n',
    'tests/fixtures/requirements.txt': 'Jinja2==2.0\n',
}


class CollectTests(unittest.TestCase):
    def test_every_supported_manifest_yields_exact_pins_only(self) -> None:
        tmp, root = _repo(MANIFESTS)
        with tmp:
            deps, manifests = KV.collect_dependencies(root)
        found = {(item.ecosystem, item.name, item.version) for item in deps}
        self.assertEqual(found, {
            ('PyPI', 'Jinja2', '2.11.0'), ('PyPI', 'flask', '3.0.0'),
            ('npm', 'lodash', '4.17.11'), ('npm', '@scope/pkg', '2.0.0'),
            ('Go', 'golang.org/x/net', '0.17.0'), ('Go', 'github.com/a/b', '1.2.3'),
            ('crates.io', 'smallvec', '1.6.0'),
            ('Packagist', 'guzzlehttp/guzzle', '7.4.0'),
            ('RubyGems', 'rack', '2.2.3'), ('RubyGems', 'nokogiri', '1.13.0'),
            ('PyPI', 'anyio', '4.0.0'),
            ('PyPI', 'fastapi', '0.100.0'), ('PyPI', 'httpx', '0.27.0'),
        })
        self.assertNotIn('tests/fixtures/requirements.txt', manifests)

    def test_build_system_exact_pins_keep_manifest_provenance(self) -> None:
        tmp, root = _repo({'pyproject.toml': '[build-system]\nrequires = ["setuptools==75.8.0", "wheel>=0.40"]\n[project]\ndependencies = ["httpx==0.28.1", "setuptools==75.8.0"]\n[project.optional-dependencies]\ntest = ["pytest==8.3.0"]\n'})
        with tmp:
            deps, manifests = KV.collect_dependencies(root)
        self.assertEqual(manifests, ['pyproject.toml'])
        self.assertEqual({(item.name, item.version, item.manifest) for item in deps}, {
            ('setuptools', '75.8.0', 'pyproject.toml'), ('httpx', '0.28.1', 'pyproject.toml'),
            ('pytest', '8.3.0', 'pyproject.toml'),
        })
        self.assertEqual(len(deps), 3)

    def test_strict_group_inventory_counts_all_platforms_and_refuses_unresolved_groups(self):
        def collect(group):
            text = '[project]\nname="fixture"\n[dependency-groups]\ndev=' + group
            return KV._strict_manifest_pairs('pyproject.toml', text, 'PyPI', KV._pairs_from_pyproject, {}, 'pyproject.toml')

        self.assertEqual(collect("""['sample[extra]==1.2', 'other==2; sys_platform == "win32"']"""),
                         [('sample', '1.2'), ('other', '2')])
        for group in ('["sample>=1"]', '[{include-group="other"}]', '["sample==1;"]',
                      """['sample==1; unknown_marker == "linux"']""", '"sample==1"'):
            with self.subTest(group=group), self.assertRaises(ValueError):
                collect(group)

    def test_build_only_backend_pin_is_collected(self) -> None:
        tmp, root = _repo({'pyproject.toml': '[build-system]\nrequires = ["setuptools==75.8.0"]\n'})
        with tmp:
            deps, manifests = KV.collect_dependencies(root)
        self.assertEqual([(item.name, item.version, item.manifest) for item in deps],
                         [('setuptools', '75.8.0', 'pyproject.toml')])
        self.assertEqual(manifests, ['pyproject.toml'])

    def test_current_backend_pins_are_in_the_audit_inventory(self) -> None:
        dependencies, _ = KV.collect_dependencies(ROOT)
        for manifest in ('factory/pyproject.toml', 'delivery/pyproject.toml', 'trust-ci/pyproject.toml'):
            self.assertIn(KV.Dependency('PyPI', 'setuptools', '84.1.0', manifest), dependencies)

    def test_malformed_build_requirements_fail_closed(self) -> None:
        for value in ('"setuptools==84.0.0"', '7', 'true', '["setuptools==84.0.0", 7]'):
            tmp, root = _repo({'pyproject.toml': '[build-system]\nrequires = ' + value + '\n'})
            with tmp, self.subTest(value=value), self.assertRaises(KV.VulnerabilityError):
                KV.collect_dependencies(root)

    def test_unparseable_manifest_fails_closed(self) -> None:
        tmp, root = _repo({'package-lock.json': '{not json'})
        with tmp, self.assertRaisesRegex(KV.VulnerabilityError, 'cannot parse package-lock.json'):
            KV.collect_dependencies(root)


@unittest.skipIf(os.name == 'nt', 'fixture uses POSIX installer symlinks')
class ManagedEnvironmentInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary, self.root = _repo({
            '.gitignore': '/.venv\n/.venv.previous-*\n',
            'requirements.txt': 'sample==1.2\n',
            '.getzilla/runtime/environments/current-ab_c1234/requirements.txt': 'local-only==9.0\n',
        })
        self.addCleanup(temporary.cleanup)
        self.stage = self.root / '.getzilla/runtime/environments/current-ab_c1234'

    def inventory(self):
        return KV.dependency_inventory(self.root, KV.load_config(self.root))

    def test_inventory_accepts_ignored_installer_aliases(self):
        (self.root / '.venv').symlink_to(self.stage, target_is_directory=True)
        previous = self.root / ('.venv.previous-' + 'f' * 32)
        previous.symlink_to(self.stage.relative_to(self.root), target_is_directory=True)
        dependencies, manifests, _ = self.inventory()
        self.assertEqual(dependencies, [KV.Dependency('PyPI', 'sample', '1.2', 'requirements.txt')])
        self.assertEqual(manifests, ['requirements.txt'])

    def test_inventory_accepts_ignored_installer_alias_in_linked_worktree(self):
        subprocess.run(['git', 'add', '--', '.gitignore', 'requirements.txt'], cwd=self.root, check=True)
        subprocess.run(
            ['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
             '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture'],
            cwd=self.root, check=True,
        )
        worktree = self.root / 'linked'
        subprocess.run(['git', 'worktree', 'add', '-q', '--detach', str(worktree)], cwd=self.root, check=True)
        stage = worktree / self.stage.relative_to(self.root)
        stage.mkdir(parents=True)
        (worktree / '.venv').symlink_to(stage, target_is_directory=True)
        dependencies, _, _ = KV.dependency_inventory(worktree, KV.load_config(worktree))
        self.assertEqual(dependencies, [KV.Dependency('PyPI', 'sample', '1.2', 'requirements.txt')])

    def test_inventory_refuses_tracked_or_arbitrary_aliases(self):
        alias = self.root / '.venv'
        alias.symlink_to(self.stage, target_is_directory=True)
        subprocess.run(['git', 'add', '-f', '--', '.venv'], cwd=self.root, check=True)
        with self.assertRaisesRegex(KV.VulnerabilityError, 'linked source input'):
            self.inventory()
        subprocess.run(['git', 'rm', '-q', '--cached', '-f', '--', '.venv'], cwd=self.root, check=True)
        (self.root / '.gitignore').write_text('!/.venv\n', encoding='utf-8')
        with self.assertRaisesRegex(KV.VulnerabilityError, 'linked source input'):
            self.inventory()
        alias.unlink()
        (self.root / '.gitignore').write_text('/.venv\n', encoding='utf-8')
        alias.symlink_to(self.stage / '..' / self.stage.name, target_is_directory=True)
        with self.assertRaisesRegex(KV.VulnerabilityError, 'linked source input'):
            self.inventory()
        alias.unlink()
        (self.root / 'requirements-other.txt').symlink_to(self.root / 'requirements.txt')
        with self.assertRaisesRegex(KV.VulnerabilityError, 'linked source input'):
            self.inventory()


class OfflineTests(unittest.TestCase):
    def test_ecosystem_wildcard_evaluates_each_pinned_name_and_version(self):
        def row(eco, package, introduced, fixed):
            return {'package': {'name': package, 'ecosystem': eco}, 'ranges': [
                {'type': 'SEMVER', 'events': [{'introduced': introduced}, {'fixed': fixed}]}]}

        wildcard = {'id': 'OSV-WILDCARD', 'affected': [row('npm', '*', '0', '2.0.0')]}
        foreign = {'id': 'OSV-OTHER', 'affected': [row('PyPI', '*', '0', '9.0.0'),
                                                   row('npm', 'other', '0', '9.0.0')]}
        deps = [KV.Dependency('npm', name, version, 'package-lock.json') for name, version in
                [('first', '1.2.3'), ('second', '1.9.0'), ('first', '2.0.0')]]
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder)
            _mirror(database, 'npm', [wildcard, foreign])
            found = KV.query_offline(deps, database)
            self.assertEqual([(f.dependency.name, f.dependency.version, f.vuln_id, f.fixed) for f in found],
                             [('first', '1.2.3', 'OSV-WILDCARD', ['2.0.0']),
                              ('second', '1.9.0', 'OSV-WILDCARD', ['2.0.0'])])
            wildcard['affected'][0]['ranges'][0]['type'] = 'ECOSYSTEM'
            _mirror(database, 'npm', [wildcard])
            with self.assertRaisesRegex(KV.VulnerabilityError, 'unsupported OSV range comparator for ecosystem'):
                KV.query_offline(deps, database)

    def test_wildcard_preserves_qualified_registry_identity_and_named_packages(self):
        named = {'id': 'OSV-NAMED', 'affected': [{
            'package': {'ecosystem': 'Packagist', 'name': 'vendor/first'},
            'versions': ['1.0.0']}]}
        qualified = {'id': 'OSV-QUALIFIED', 'affected': [{
            'package': {'ecosystem': 'Packagist:https://packages.drupal.org/8', 'name': '*'},
            'versions': ['1.0.0']}]}
        dependencies = [KV.Dependency('Packagist', name, '1.0.0', 'composer.lock')
                        for name in ('vendor/first', 'vendor/second')]
        with tempfile.TemporaryDirectory() as folder:
            _mirror(Path(folder), 'Packagist', [qualified, named])
            found = KV.query_offline(dependencies, Path(folder))
        self.assertEqual([(item.dependency.name, item.vuln_id) for item in found],
                         [('vendor/first', 'OSV-NAMED')])
        detail = KV._describe(qualified, dependencies[0])
        self.assertEqual((detail.fixed, detail.severity), ([], ''))


    def test_offline_mirror_matches_ranges_and_enumerated_versions(self) -> None:
        tmp, root = _repo({'requirements.txt': 'jinja2==2.11.0\nJinja2==3.1.3\n',
                           'package-lock.json': json.dumps({'packages': {'node_modules/lodash': {'version': '4.17.11'}}})})
        with tmp, tempfile.TemporaryDirectory() as db:
            _mirror(Path(db), 'PyPI', [JINJA, WITHDRAWN])
            _mirror(Path(db), 'npm', [LODASH])
            report = KV.scan(root, environ={'GETZILLA_OSV_DB': db})
        self.assertEqual(report['status'], 'fail')
        hits = {(item['package'], item['version'], item['id']) for item in report['findings']}
        self.assertEqual(hits, {('jinja2', '2.11.0', 'GHSA-h5c8-rqwp-cp95'), ('lodash', '4.17.11', 'GHSA-jf85-cpcp-j695')})
        jinja = next(item for item in report['findings'] if item['package'] == 'jinja2')
        self.assertEqual((jinja['severity'], jinja['fixed'], jinja['aliases']), ('MODERATE', ['3.1.3'], ['CVE-2024-22195']))
        lodash = next(item for item in report['findings'] if item['package'] == 'lodash')
        self.assertEqual(lodash['severity'], 'CRITICAL')

    def test_build_backend_advisories_detect_old_pin_and_exclude_fixed_pin(self) -> None:
        records = [
            {'id': advisory, 'database_specific': {'severity': severity}, 'affected': [{
                'package': {'ecosystem': 'PyPI', 'name': 'setuptools'},
                'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': fixed}]}],
            }]}
            for advisory, severity, fixed in (
                ('GHSA-5rjg-fvgr-3xxf', 'HIGH', '78.1.1'),
                ('GHSA-h35f-9h28-mq5c', 'MODERATE', '83.0.0'),
            )
        ]
        for version in ('75.8.0', '84.0.0'):
            tmp, root = _repo({'pyproject.toml': '[build-system]\nrequires = ["setuptools==' + version + '"]\n'})
            with tmp, tempfile.TemporaryDirectory() as database, self.subTest(version=version):
                _mirror(Path(database), 'PyPI', records)
                report = KV.scan(root, environ={'GETZILLA_OSV_DB': database})
            expected = {'HIGH', 'MODERATE'} if version == '75.8.0' else set()
            self.assertEqual({item['severity'] for item in report['findings']}, expected)
            self.assertEqual(report['status'], 'fail' if expected else 'pass')

    def test_missing_ecosystem_archive_fails_closed(self) -> None:
        tmp, root = _repo({'requirements.txt': 'jinja2==2.11.0\n'})
        with tmp, tempfile.TemporaryDirectory() as db, self.assertRaisesRegex(KV.VulnerabilityError, 'PyPI/all.zip'):
            KV.scan(root, environ={'GETZILLA_OSV_DB': db})

    def test_range_edges(self) -> None:
        affected = {'package': {'ecosystem': 'PyPI'}, 'ranges': [
            {'type': 'ECOSYSTEM', 'events': [{'introduced': '1.0'}, {'fixed': '1.5'}]},
            {'type': 'ECOSYSTEM', 'events': [{'introduced': '2.0'}, {'last_affected': '2.3'}]}]}
        for version, expected in (('0.9', False), ('1.0', True), ('1.4.9', True), ('1.5', False),
                                  ('2.0', True), ('2.3', True), ('2.3.1', False), ('10.0', False)):
            with self.subTest(version=version):
                self.assertEqual(KV._in_ranges(version, affected, ecosystem='PyPI'), expected)
        open_ended = {'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '3.0.0'}]}]}
        self.assertTrue(KV._in_ranges('9.9.9', open_ended))
        self.assertFalse(KV._in_ranges('2.9.9', open_ended))
        with self.assertRaises(KV.VulnerabilityError):
            KV._in_ranges('1.0', {'ranges': [{'type': 'GIT', 'events': [{'introduced': '0'}]}]})


class OnlineTests(unittest.TestCase):
    def test_online_batch_hit_describes_only_applicable_wildcard_rows(self):
        def row(eco, introduced, fixed, severity):
            return {'package': {'name': '*', 'ecosystem': eco}, 'ranges': [
                {'type': 'SEMVER', 'events': [{'introduced': introduced}, {'fixed': fixed}]}],
                'database_specific': {'severity': severity}}

        record = {'id': 'OSV-WILDCARD', 'affected': [row('npm', '3.0.0', '4.0.0', 'LOW'),
                  row('PyPI', '0', '6.0.0', 'LOW'), row('npm', '0', '2.0.0', 'HIGH')]}
        def fetch(url, body):
            value = {'results': [{'vulns': [{'id': record['id']}]}]} if body is not None else record
            return json.dumps(value).encode()

        dep = KV.Dependency('npm', 'first', '1.2.3', 'package-lock.json')
        hit, = KV.query_online([dep], fetch=fetch)
        self.assertEqual((hit.fixed, hit.severity), (['2.0.0'], 'HIGH'))
        record['affected'][-1]['ranges'][0]['type'] = 'ECOSYSTEM'
        with self.assertRaisesRegex(KV.VulnerabilityError, 'unsupported OSV range comparator for ecosystem'):
            KV.query_online([dep], fetch=fetch)


    def test_online_batches_paginate_and_fetch_details(self) -> None:
        calls: list[tuple[str, dict | None]] = []

        def fetch(url: str, body: bytes | None) -> bytes:
            payload = json.loads(body) if body else None
            calls.append((url, payload))
            if url.endswith('/querybatch'):
                queries = payload['queries']
                if any('page_token' in item for item in queries):
                    return json.dumps({'results': [{'vulns': [{'id': 'PYSEC-2021-66'}]}]}).encode()
                return json.dumps({'results': [
                    {'vulns': [{'id': JINJA['id']}], 'next_page_token': 'p2'} if item['package']['name'] == 'Jinja2' else {}
                    for item in queries
                ]}).encode()
            vuln_id = url.rsplit('/', 1)[1]
            if vuln_id == JINJA['id']:
                return json.dumps(JINJA).encode()
            return json.dumps({'id': vuln_id, 'aliases': ['CVE-2020-28493'], 'affected': []}).encode()

        tmp, root = _repo({'requirements.txt': 'Jinja2==2.11.0\nsafe-lib==1.0\n'})
        with tmp:
            dependencies, _ = KV.collect_dependencies(root)
            findings = KV.query_online(dependencies, fetch=fetch)
        # An observation helper retains pagination; it is not a qualified scan.
        self.assertEqual(sorted(item.vuln_id for item in findings), ['GHSA-h5c8-rqwp-cp95', 'PYSEC-2021-66'])
        first = calls[0][1]['queries']
        self.assertEqual({item['package']['ecosystem'] for item in first}, {'PyPI'})
        self.assertEqual(calls[1][1]['queries'], [{'package': {'name': 'Jinja2', 'ecosystem': 'PyPI'},
                                                   'version': '2.11.0', 'page_token': 'p2'}])

    def test_network_failure_fails_closed(self) -> None:
        def fetch(url: str, body: bytes | None) -> bytes:
            raise OSError('unreachable')

        tmp, root = _repo({'requirements.txt': 'Jinja2==2.11.0\n'})
        with tmp, self.assertRaisesRegex(KV.VulnerabilityError, 'OSV query failed'):
            dependencies, _ = KV.collect_dependencies(root)
            KV.query_online(dependencies, fetch=fetch)


class PolicyTests(unittest.TestCase):
    def test_without_a_source_nothing_is_contacted_and_the_check_skips(self) -> None:
        def fetch(url: str, body: bytes | None) -> bytes:
            raise AssertionError('no network without opt-in')

        tmp, root = _repo({'requirements.txt': 'Jinja2==2.11.0\n'})
        with tmp:
            report = KV.scan(root, environ={}, fetch=fetch)
        self.assertEqual(report['status'], 'skip')
        self.assertIn('GETZILLA_OSV_ONLINE', report['summary'])
        tmp, root = _repo({'README.md': 'x'})
        with tmp:
            self.assertEqual(KV.scan(root, environ={'GETZILLA_OSV_ONLINE': '1'}, fetch=fetch)['status'], 'skip')

    def test_acceptance_is_by_id_or_alias_and_expires(self) -> None:
        config = {'accept': [{'id': 'CVE-2024-22195', 'reason': 'template input is trusted', 'expires': '2026-12-31'}]}
        tmp, root = _repo({'requirements.txt': 'Jinja2==2.11.0\n',
                           KV.CONFIG_PATH: json.dumps(config)})
        with tmp, tempfile.TemporaryDirectory() as db:
            _mirror(Path(db), 'PyPI', [JINJA])
            before = KV.scan(root, environ={'GETZILLA_OSV_DB': db}, today=date(2026, 12, 31))
            after = KV.scan(root, environ={'GETZILLA_OSV_DB': db}, today=date(2027, 1, 1))
        self.assertEqual(before['status'], 'pass')
        self.assertEqual(before['accepted'][0]['accepted_until'], '2026-12-31')
        self.assertEqual(after['status'], 'fail')

    def test_invalid_configuration_is_rejected(self) -> None:
        for config in ({'accept': [{'id': 'X', 'reason': '', 'expires': '2026-01-01'}]},
                       {'accept': [{'id': 'X', 'reason': 'r', 'expires': 'soon'}]},
                       {'accept': [{'id': 'X'}]},
                       {'exclude': 'tests/**'}):
            tmp, root = _repo({KV.CONFIG_PATH: json.dumps(config)})
            with tmp, self.subTest(config=config), self.assertRaises(KV.VulnerabilityError):
                KV.load_config(root)


class VerifierDetailTests(unittest.TestCase):
    def test_findings_render_package_advisory_and_manifest_for_the_text_report(self) -> None:
        # scripts/getzilla_verify.py prints "{severity} {path}: {message}" for each detail.
        from unittest.mock import patch
        from getzilla import verification
        from getzilla.expanded_security import _result
        finding = KV.Finding(
            dependency=KV.Dependency('PyPI', 'jinja2', '3.1.2', 'requirements.txt'),
            vuln_id='GHSA-h5c8-rqwp-cp95', aliases=['CVE-2024-22195'],
            summary='Jinja vulnerable to HTML attribute injection', severity='MODERATE', fixed=['3.1.3'],
        )
        report = _result('known-vulnerabilities', 'finding',
                         '1 known vulnerabilities in 1 pinned packages (owned fixture)',
                         {'digest': 'a' * 64}, 'b' * 64, findings=[finding.to_dict()])
        report['details'][0]['accepted'] = []
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(verification, 'known_vulnerability_check', return_value=report):
            result = verification._known_vulnerabilities(Path(directory))
        self.assertEqual(result.status, 'fail')
        self.assertEqual(result.details[0], report['details'][0])
        self.assertEqual(result.details[0]['kind'], 'security-result')
        [detail] = [row for row in result.details if 'message' in row]
        self.assertEqual(detail['severity'], 'MODERATE')
        self.assertEqual(detail['path'], 'requirements.txt')
        self.assertEqual(
            detail['message'],
            'jinja2==3.1.2 GHSA-h5c8-rqwp-cp95 (CVE-2024-22195): '
            'Jinja vulnerable to HTML attribute injection; fixed in 3.1.3',
        )
        self.assertEqual(detail['package'], 'jinja2')
        self.assertEqual(detail['id'], 'GHSA-h5c8-rqwp-cp95')


    def test_parent_contract_findings_render_package_advisory_and_manifest_for_the_text_report(self) -> None:
        # scripts/getzilla_verify.py prints "{severity} {path}: {message}" for each detail.
        from unittest.mock import patch
        from getzilla import verification
        finding = KV.Finding(
            dependency=KV.Dependency('PyPI', 'jinja2', '3.1.2', 'requirements.txt'),
            vuln_id='GHSA-h5c8-rqwp-cp95', aliases=['CVE-2024-22195'],
            summary='Jinja vulnerable to HTML attribute injection', severity='MODERATE', fixed=['3.1.3'],
        )
        report = {'name': 'known-vulnerabilities', 'status': 'fail', 'summary': '1 known vulnerability',
                  'details': [{'kind': 'security-result', 'findings': [finding.to_dict()], 'accepted': [],
                               'data_sources': [{'source_id': 'osv:PyPI', 'content_sha256': 'a' * 64}]}]}
        with patch.object(verification, 'known_vulnerability_check', return_value=report):
            result = verification._known_vulnerabilities(ROOT)
        self.assertEqual(result.status, 'fail')
        [structured, detail] = result.details
        self.assertEqual(structured['findings'], [finding.to_dict()])
        self.assertEqual(structured['data_sources'][0]['content_sha256'], 'a' * 64)
        self.assertEqual(detail['severity'], 'MODERATE')
        self.assertEqual(detail['path'], 'requirements.txt')
        self.assertEqual(
            detail['message'],
            'jinja2==3.1.2 GHSA-h5c8-rqwp-cp95 (CVE-2024-22195): '
            'Jinja vulnerable to HTML attribute injection; fixed in 3.1.3',
        )
        self.assertEqual(detail['package'], 'jinja2')
        self.assertEqual(detail['id'], 'GHSA-h5c8-rqwp-cp95')



class QualityGateTests(unittest.TestCase):
    def test_only_the_no_pins_skip_reason_is_admitted(self) -> None:
        from types import SimpleNamespace

        from getzilla.quality_gates import required_check_refused

        def result(status: str, summary: str) -> SimpleNamespace:
            return SimpleNamespace(name='known-vulnerabilities', status=status, summary=summary)

        self.assertFalse(required_check_refused(
            result('skip', 'no pinned dependencies in lockfiles or requirements'), mode='pr'))
        self.assertTrue(required_check_refused(
            result('skip', '34 pinned dependencies not checked: set GETZILLA_OSV_DB or GETZILLA_OSV_ONLINE=1'), mode='pr'))
        self.assertTrue(required_check_refused(result('skip', 'OSV unavailable'), mode='pr'))
        self.assertTrue(required_check_refused(result('fail', '1 known vulnerabilities'), mode='pr'))
        self.assertFalse(required_check_refused(result('fail', '1 known vulnerabilities'), mode='fast'))


class OfflineSkipGateTests(unittest.TestCase):
    def test_unchecked_pinned_dependencies_refuse_pr_and_release(self) -> None:
        # Without GETZILLA_OSV_DB/GETZILLA_OSV_ONLINE the scan is a no-op; a pr/release gate
        # must not pass on it (#32). Repositories without pins stay admitted.
        from types import SimpleNamespace

        from getzilla.quality_gates import required_check_refused

        tmp, root = _repo({'requirements.txt': 'Jinja2==2.11.0\n'})
        with tmp:
            report = KV.scan(root, environ={})
        unchecked = SimpleNamespace(name='known-vulnerabilities', status=report['status'], summary=report['summary'])
        self.assertEqual(unchecked.status, 'skip')
        for mode in ('pr', 'release'):
            with self.subTest(mode=mode):
                self.assertTrue(required_check_refused(unchecked, mode=mode))
        self.assertFalse(required_check_refused(unchecked, mode='fast'))
        empty = SimpleNamespace(name='known-vulnerabilities', status='skip',
                                summary='no pinned dependencies in lockfiles or requirements')
        self.assertFalse(required_check_refused(empty, mode='pr'))


class DownloadTests(unittest.TestCase):
    def test_download_writes_verified_archives_atomically(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as bundle:
            bundle.writestr('A.json', json.dumps(JINJA))
        urls: list[str] = []

        def fetch(url: str, body: bytes | None):
            from getzilla.security_acquisition import FetchResult
            urls.append(url)
            content = io.BytesIO()
            with zipfile.ZipFile(content, 'w') as bundle:
                bundle.writestr('public.json', json.dumps(JINJA if '/PyPI/' in url else LODASH))
            return FetchResult(content.getvalue(), url, url, 200)

        with tempfile.TemporaryDirectory() as db:
            written = KV.download_database(Path(db), ['PyPI', 'npm'], fetch=fetch)
            self.assertEqual([Path(item).relative_to(db).as_posix() for item in written], ['PyPI/snapshot.json', 'npm/snapshot.json'])
            self.assertFalse(list(Path(db).rglob('*.partial')))
        self.assertEqual(urls, [f'{KV.OSV_BUCKET}/PyPI/all.zip', f'{KV.OSV_BUCKET}/npm/all.zip'])
        with tempfile.TemporaryDirectory() as db, self.assertRaises(KV.VulnerabilityError):
            KV.download_database(Path(db), ['Hex'], fetch=fetch)  # an ecosystem Getzilla does not download


class NativeAliasTests(unittest.TestCase):
    dependency = KV.Dependency('PyPI', 'jinja2', '2.11.0', 'requirements.txt')

    @staticmethod
    def archive(records):
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as bundle:
            for index, record in enumerate(records):
                bundle.writestr(f'public-{index}.json', json.dumps(record))
        return data.getvalue()

    @staticmethod
    def record(case='matched', aliases='CVE-2099-9999'):
        record = copy.deepcopy(JINJA)
        record['aliases'] = aliases
        if case == 'withdrawn':
            record['withdrawn'] = '2026-01-01T00:00:00Z'
        elif case == 'unrelated':
            record['affected'][0]['package']['name'] = 'unrelated-public-package'
        elif case == 'unaffected':
            record['affected'][0]['ranges'][0]['events'][-1]['fixed'] = '1.0.0'
        return record

    def test_description_preserves_nullable_aliases_without_mutating_records(self):
        for case, aliases in enumerate((None, [], ['CVE-2024-22195', 'OSV_PUBLIC:1'])):
            with self.subTest(case=case):
                record = self.record(aliases=aliases)
                before = copy.deepcopy(record)
                finding = KV._describe(record, self.dependency)
                self.assertEqual(finding.aliases, sorted(aliases or []))
                self.assertIsNot(finding.aliases, aliases)
                self.assertEqual(record, before)
        record = self.record()
        del record['aliases']
        self.assertEqual(KV._describe(record, self.dependency).aliases, [])

    def test_description_rejects_invalid_alias_shape_elements_and_ids_without_echo(self):
        malformed = ('CVE-2099-9999', {}, {'CVE-2099-9999': True}, 0, True,
                     [1], [None], [[]], [' CVE-2099-9999 '],
                     ['CVE-2099-9999\n'], ['CVE-2099-9999', False])
        for case, aliases in enumerate(malformed):
            with self.subTest(case=case):
                try:
                    KV._describe(self.record(aliases=aliases), self.dependency)
                except KV.VulnerabilityError as error:
                    prefix, detail = str(error).split('; ', 1)
                    self.assertIn(prefix, ('OSV aliases must be null or a list of strings',
                                           'OSV decision identifier is malformed'))
                    self.assertEqual(json.loads(detail), error.osv_alias_detail)
                    self.assertEqual(error.osv_alias_detail['kind'], 'osv-alias-rejection')
                except (TypeError, ValueError):
                    self.fail('malformed aliases escaped as an untyped error')
                else:
                    self.fail('malformed aliases were accepted or coerced')
        for aliases in ([''], ['GHSA-public,']):
            finding = KV._describe(self.record(aliases=aliases), self.dependency)
            self.assertEqual(finding.raw_aliases, aliases)
            self.assertEqual(finding.aliases, [])

    def test_offline_alias_admission_precedes_every_record_filter(self):
        for case in ('matched', 'withdrawn', 'unrelated', 'unaffected'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as database:
                _tampered_mirror(Path(database), 'PyPI', [self.record(case)])
                with self.assertRaises(KV.VulnerabilityError):
                    KV.query_offline([self.dependency], Path(database))

    def test_online_detail_alias_admission_precedes_description(self):
        def fetch(url, body):
            if url == KV.OSV_API+'/querybatch':
                return json.dumps({'results': [{'vulns': [{'id': JINJA['id']}]}]}).encode()
            self.assertEqual(url, KV.OSV_API+'/vulns/'+JINJA['id'])
            return json.dumps(self.record()).encode()
        with patch.object(KV, '_describe', return_value=KV.Finding(self.dependency, JINJA['id'])) as describe:
            with self.assertRaises(KV.VulnerabilityError):
                KV.query_online([self.dependency], fetch=fetch)
            describe.assert_not_called()

    def test_online_nullable_aliases_preserve_actual_findings(self):
        for case, aliases in enumerate((None, [], ['CVE-2024-22195'])):
            with self.subTest(case=case):
                record = self.record(aliases=aliases)
                def fetch(url, body):
                    if url == KV.OSV_API+'/querybatch':
                        return json.dumps({'results': [{'vulns': [{'id': JINJA['id']}]}]}).encode()
                    self.assertEqual(url, KV.OSV_API+'/vulns/'+JINJA['id'])
                    return json.dumps(record).encode()
                [finding] = KV.query_online([self.dependency], fetch=fetch)
                self.assertEqual(finding.aliases, aliases or [])

    def test_rejected_alias_refresh_preserves_prior_archive_bytes_and_inode(self):
        for case in ('matched', 'withdrawn'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as database:
                old = self.archive([JINJA])
                _mirror(Path(database), 'PyPI', [JINJA])
                target = Path(database)/'PyPI/all.zip'
                target.write_bytes(old)
                identity = target.stat().st_dev, target.stat().st_ino
                rejected = False
                try:
                    KV.download_database(Path(database), ['PyPI'],
                        fetch=lambda _url, _body: self.archive([self.record(case)]))
                except KV.VulnerabilityError:
                    rejected = True
                self.assertEqual(target.read_bytes(), old, 'rejected refresh replaced the prior cache')
                self.assertEqual((target.stat().st_dev, target.stat().st_ino), identity)
                self.assertTrue(rejected)
                self.assertFalse(target.with_suffix('.zip.partial').exists())

    def test_nullable_archive_publication_roundtrips_through_actual_reader(self):
        with tempfile.TemporaryDirectory() as database:
            data = self.archive([self.record(aliases=None)])
            from getzilla.security_acquisition import FetchResult
            from getzilla.security_data import read_snapshot
            target = Path(database)/'PyPI/snapshot.json'
            written = KV.download_database(Path(database), ['PyPI'],
                fetch=lambda url, _body: FetchResult(data, url, url, 200))
            self.assertEqual(written, [str(target)])
            self.assertEqual(read_snapshot(Path(database), 'osv:PyPI')[0], data)
            [finding] = KV.query_offline([self.dependency], Path(database))
            self.assertEqual(finding.aliases, [])




class AcceptedVerifierDetailTests(unittest.TestCase):
    def test_findings_render_package_advisory_and_manifest_for_the_text_report(self) -> None:
        # scripts/getzilla_verify.py prints "{severity} {path}: {message}" for each detail.
        from unittest.mock import patch
        from getzilla import verification
        finding = KV.Finding(
            dependency=KV.Dependency('PyPI', 'jinja2', '3.1.2', 'requirements.txt'),
            vuln_id='GHSA-h5c8-rqwp-cp95', aliases=['CVE-2024-22195'],
            summary='Jinja vulnerable to HTML attribute injection', severity='MODERATE', fixed=['3.1.3'],
        )
        report = {'status': 'fail', 'summary': '1 known vulnerabilities in 1 pinned packages (OSV API)',
                  'findings': [finding.to_dict()], 'accepted': []}
        structured = {'name': 'known-vulnerabilities', 'status': report['status'], 'summary': report['summary'],
                      'details': [{'kind': 'security-result', 'findings': report['findings'], 'accepted': report['accepted']}]}
        with patch.object(verification, 'known_vulnerability_check', return_value=structured):
            result = verification._known_vulnerabilities(ROOT)
        self.assertEqual(result.status, 'fail')
        detail = result.details[-1]
        self.assertEqual(detail['severity'], 'MODERATE')
        self.assertEqual(detail['path'], 'requirements.txt')
        self.assertEqual(
            detail['message'],
            'jinja2==3.1.2 GHSA-h5c8-rqwp-cp95 (CVE-2024-22195): '
            'Jinja vulnerable to HTML attribute injection; fixed in 3.1.3',
        )
        self.assertEqual(detail['package'], 'jinja2')
        self.assertEqual(detail['id'], 'GHSA-h5c8-rqwp-cp95')



class CliTests(unittest.TestCase):
    def test_actions_annotations_keep_advisory_specific_fix_versions(self) -> None:
        dependency = KV.Dependency('npm', 'example', '1.2.0', 'package-lock.json')
        report = {'status': 'fail', 'summary': 'two findings', 'accepted': [], 'findings': [
            KV.Finding(dependency, 'OSV-A', fixed=['1.2.5', '2.0.1']).to_dict(),
            KV.Finding(dependency, 'OSV-B', fixed=[]).to_dict(),
        ]}
        output = io.StringIO()
        with mock.patch.object(KV, 'scan', return_value=report), \
                mock.patch.object(KV, 'recheck_report', return_value=None), \
                mock.patch('getzilla.util.find_root', return_value=ROOT), \
                mock.patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}), \
                mock.patch.object(sys, 'argv', ['getzilla_vulns.py']), \
                mock.patch('sys.stdout', output), self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(ROOT / 'scripts/getzilla_vulns.py'), run_name='__main__')
        self.assertEqual(stopped.exception.code, 1)
        annotation = next(line for line in output.getvalue().splitlines() if line.startswith('::error'))
        self.assertIn('OSV-A: fixed in 1.2.5, 2.0.1', annotation)
        self.assertIn('OSV-B: no fixed version published', annotation)
        self.assertNotIn('upgrade to >=', output.getvalue())


if __name__ == '__main__':
    unittest.main()
