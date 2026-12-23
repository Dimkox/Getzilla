"""Required platform acceptance selects candidate-owned exact artifacts."""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import managed_software
from getzilla.latest_releases import Target


class GitPinsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'pins.json'
        self.archive = b'inert exact Git archive'
        self.checksum = hashlib.sha256(self.archive).hexdigest()
        self.path.write_text(json.dumps({
            'schema': 'getzilla-ci-inputs-v1',
            'git': {
                'linux': {'version': '2.98.0', 'filename': 'git-2.98.0.tar.gz',
                          'sha256': self.checksum},
                'windows-x64': {'version': '2.56.1.windows.2',
                                'filename': 'MinGit-2.56.1.2-64-bit.zip', 'sha256': 'a' * 64},
                'windows-arm64': {'version': '2.56.1.windows.2',
                                  'filename': 'MinGit-2.56.1.2-arm64.zip', 'sha256': 'b' * 64},
            },
            'bmad': {'tag': 'v7.3.0', 'commit': '8ab4695d53138a554fb473030fd11cfb47c6dafc',
                     'inventory_sha256': '53883c29afb5cff9367eb5b10777f3bbf23edd77e0a5e0ce00cd3bd303e2796e'}
        }), encoding='utf-8')
        self.env = {'GETZILLA_CI_PIN_MANIFEST': str(self.path), 'GITHUB_ACTIONS': 'true',
                    'GETZILLA_CI_PIN_SHA256': hashlib.sha256(self.path.read_bytes()).hexdigest()}

    def plan(self, *, system='linux', arch='x64', installed=None, pinned=True):
        other = Target('fixture', '1.0.0', 'https://unused.invalid/fixture')
        def upstream(url):
            if url.endswith('sha256sums.asc'):
                return b''
            if url.endswith('/install/'):
                return b'Latest version: 99.0.0'
            self.fail(url)
        with patch.dict(os.environ, self.env if pinned else {}, clear=True), \
                patch.object(managed_software.releases, 'python_source', return_value=other), \
                patch.object(managed_software.releases, 'python_windows', return_value=other), \
                patch.object(managed_software.releases, 'node_release', return_value=other), \
                patch.object(managed_software.releases, 'npm_release', return_value=other), \
                patch.object(managed_software, '_github_tool', return_value=other):
            return managed_software.plan(upstream, system=system, arch=arch, agent=None,
                                         tools=(), git_install=installed)

    def test_unqualified_latest_does_not_change_required_git(self):
        targets, errors = self.plan()
        self.assertEqual(errors, [])
        self.assertEqual(targets['git'].version, '2.98.0')
        targets['git'].verify(self.archive)
        ordinary, errors = self.plan(pinned=False)
        self.assertNotIn('git', ordinary)
        self.assertTrue(any(row['component'] == 'git' for row in errors))

    def test_tampered_bytes_and_wrong_install_handoff_fail(self):
        targets, errors = self.plan()
        self.assertEqual(errors, [])
        with self.assertRaisesRegex(ValueError, 'integrity mismatch'):
            targets['git'].verify(b'tampered')
        targets, errors = self.plan(installed=('2.98.0', 'c' * 64))
        self.assertNotIn('git', targets)
        self.assertTrue(any(row['component'] == 'git' for row in errors))

    def test_windows_uses_exact_vendor_archive_per_architecture(self):
        for arch, suffix, checksum in (
                ('x64', '64-bit', 'a' * 64), ('arm64', 'arm64', 'b' * 64)):
            with self.subTest(arch=arch):
                targets, errors = self.plan(system='windows', arch=arch)
                self.assertEqual(errors, [])
                self.assertEqual(targets['git'].filename, f'MinGit-2.56.1.2-{suffix}.zip')
                self.assertEqual(targets['git'].sha256, checksum)

    def test_manifest_bytes_must_match_candidate_binding(self):
        self.path.write_bytes(self.path.read_bytes() + b' ')
        targets, errors = self.plan()
        self.assertNotIn('git', targets)
        self.assertTrue(any('manifest digest' in row['error'] for row in errors))

    def test_discovery_uses_existing_nightly_workflow_and_read_only_job(self):
        workflows = ROOT / '.github/workflows'
        self.assertFalse((workflows / 'ci-input-discovery.yml').exists())
        nightly = (workflows / 'windows-full-suite.yml').read_text(encoding='utf-8')
        self.assertIn('  ci-input-discovery:', nightly)
        self.assertIn('name: ci-input-drift-report', nightly)
        self.assertNotIn(': write', nightly)
        self.assertNotIn('workflow_dispatch', nightly)

    def test_pins_cannot_be_selected_outside_actions(self):
        self.env['GITHUB_ACTIONS'] = 'false'
        targets, errors = self.plan()
        self.assertNotIn('git', targets)
        self.assertTrue(any('Actions acceptance' in row['error'] for row in errors))

    def test_committed_manifest_contains_exact_native_pins(self):
        from getzilla.ci_inputs import load_path
        data, _, _ = load_path(ROOT / 'scripts/ci-inputs.json')
        self.assertEqual(set(data['git']), {'linux', 'windows-x64', 'windows-arm64'})
        self.assertEqual(len(data['bmad']['inventory_sha256']), 64)

    def test_missing_manifest_is_failure_not_latest_fallback(self):
        self.env['GETZILLA_CI_PIN_MANIFEST'] = str(self.path.with_name('missing.json'))
        targets, errors = self.plan()
        self.assertNotIn('git', targets)
        self.assertTrue(any(row['component'] == 'git' for row in errors))

    def test_bmad_pin_ignores_unqualified_new_tag_but_rejects_tampered_inventory(self):
        from getzilla import current_workflows
        from getzilla.skill_preflight import canonical, digest
        source = {'skills/core-tools/bmad/SKILL.md': b'inert pinned content'}
        manifest = json.loads(self.path.read_text(encoding='utf-8'))
        manifest['bmad']['inventory_sha256'] = digest(canonical(
            [[name, digest(body)] for name, body in sorted(source.items())]))
        self.path.write_text(json.dumps(manifest), encoding='utf-8')
        self.env['GETZILLA_CI_PIN_SHA256'] = hashlib.sha256(self.path.read_bytes()).hexdigest()
        components = {'bmad': {'repository': 'bmad-code-org/BMAD-METHOD',
                               'pinned_commit': '0' * 40, 'upstream_tag': 'v6.0.0'}}
        with patch.dict(os.environ, self.env, clear=True), \
                patch.object(current_workflows, 'components', return_value=components), \
                patch.object(current_workflows, '_source', return_value=source):
            payloads = current_workflows._acquire(Path(self.temp.name), 'qwen',
                                                  lambda url: self.fail(url))
            self.assertEqual(payloads['bmad'][1]['tag'], 'v7.3.0')
            self.assertEqual(payloads['bmad'][0].files[0][1], b'inert pinned content')
        with patch.dict(os.environ, self.env, clear=True), \
                patch.object(current_workflows, 'components', return_value=components), \
                patch.object(current_workflows, '_source', return_value={
                    'skills/core-tools/bmad/SKILL.md': b'tampered'}):
            with self.assertRaisesRegex(ValueError, 'unqualified BMAD source inventory'):
                current_workflows._acquire(Path(self.temp.name), 'qwen', lambda url: self.fail(url))


class DiscoveryTests(unittest.TestCase):
    setUp = GitPinsTests.setUp
    def test_discovery_refuses_unqualified_upstream_without_changing_pins(self):
        from getzilla import ci_input_discovery
        current = json.loads(self.path.read_text(encoding='utf-8'))
        rows = current['git']
        def target(key):
            row = rows[key]
            return Target('git', row['version'], 'https://unused.invalid/fixture',
                          filename=row['filename'], sha256=row['sha256'])
        lag = Target('git', rows['linux']['version'], 'https://unused.invalid/fixture',
                     filename=rows['linux']['filename'], sha256=self.checksum,
                     requirements={'checksum_lag': True, 'announced_version': '99.0.0'})
        with patch.object(ci_input_discovery.releases, 'git_source', return_value=lag), \
                patch.object(ci_input_discovery.releases, 'git_windows',
                             side_effect=lambda _, arch: target('windows-' + arch)), \
                patch.object(ci_input_discovery, '_discover_bmad', return_value=current['bmad']):
            report = ci_input_discovery.discover(current, Path(self.temp.name), lambda url: self.fail(url))
        self.assertEqual(report['status'], 'refused')
        self.assertIsNone(report['candidate'])
        self.assertIn('99.0.0', str(report['refusals']))
        self.assertEqual(current, json.loads(self.path.read_text(encoding='utf-8')))

    def test_verified_new_git_produces_only_manifest_candidate(self):
        from getzilla import ci_input_discovery
        current = json.loads(self.path.read_text(encoding='utf-8'))
        original = json.loads(json.dumps(current))
        changed = Target('git', '2.99.0', 'https://www.kernel.org/pub/software/scm/git/git-2.99.0.tar.gz',
                         filename='git-2.99.0.tar.gz', sha256=self.checksum)
        def vendor(_, arch):
            row = current['git']['windows-' + arch]
            return Target('git', row['version'], 'https://unused.invalid/vendor',
                          filename=row['filename'], sha256=row['sha256'])
        with patch.object(ci_input_discovery.releases, 'git_source', return_value=changed), \
                patch.object(ci_input_discovery.releases, 'git_windows', side_effect=vendor), \
                patch.object(ci_input_discovery, '_discover_bmad', return_value=current['bmad']):
            report = ci_input_discovery.discover(current, Path(self.temp.name), lambda _: self.archive)
            bad = ci_input_discovery.discover(current, Path(self.temp.name), lambda _: b'tampered')
        self.assertEqual(report['status'], 'review_required')
        self.assertEqual(report['candidate']['git']['linux']['version'], '2.99.0')
        self.assertEqual(report['candidate']['bmad'], original['bmad'])
        self.assertEqual(current, original)
        self.assertEqual(bad['status'], 'refused')
        self.assertIsNone(bad['candidate'])
