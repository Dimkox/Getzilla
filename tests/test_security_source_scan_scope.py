"""Scope rules of the expanded source scanners: named targets and accepted binary inputs."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from getzilla import security_opengrep, security_tools
from getzilla.python_test_runner import ProcessResult
from getzilla.security_tools import scan_secrets

ROOT = Path(__file__).resolve().parents[1]
# Bandit 1.9.4 drops a named target when its path contains one of these substrings (constants.EXCLUDE).
BANDIT_DEFAULT_EXCLUDE = ('.svn', 'CVS', '.bzr', '.hg', '.git', '__pycache__', '.tox', '.eggs', '*.egg')
MANIFEST = 'engineering/benchmarks/example/SHA256SUMS.json'
# Manifest keys are relative to the directory of the manifest.
BINARY = 'engineering/benchmarks/example/artifacts/vectors.bin'
BINARY_KEY = 'artifacts/vectors.bin'
ISSUE170 = 'engineering/benchmarks/issue170/'
ACCEPTED_REASON = 'accepted producer digest; visible bytes checked, opaque contents not decoded'
# Assembled at run time so that this module never carries a complete pattern match itself.
VISIBLE_SECRET = ('api' + '_key = "fixture-value-of-a-visible-test-secret"\n').encode()


def _write(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    os.chmod(path, 0o644)


class _Scratch(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)


class BanditNamedTargetTests(_Scratch):
    def test_bandit_keeps_a_named_target_under_a_hidden_directory(self):
        """Without an empty `-x` Bandit drops a `.github/...` target silently.

        The stand-in applies the real rule of Bandit 1.9.4: an exclude entry
        matches when it is a substring of the named target path.
        """
        files = ['.github/ci/tool.py', 'app.py']
        for name in files:
            _write(self.root / name, b'value = 1\n')
        roster = sorted(name for name in files if Path(name).suffix in security_tools._SAST_SUFFIXES)
        observed = {'outcome': 'pass', 'summary': 'complete', 'findings': [],
                    'coverage': {'expected': roster, 'observed': roster}}
        commands = []

        def bandit(command, _source, _scratch, **_options):
            commands.append(command)
            excluded = ([item for item in command[command.index('-x') + 1].split(',') if item] if '-x' in command
                        else list(BANDIT_DEFAULT_EXCLUDE))
            scanned = [name for name in command[command.index('--') + 1:]
                       if not any(item in name for item in excluded)]
            report = {'results': [], 'errors': [], 'metrics': {
                name: {'loc': 1, 'nosec': 0, 'skipped_tests': 0} for name in scanned}}
            report['metrics']['_totals'] = {'loc': len(scanned), 'nosec': 63, 'skipped_tests': 0}
            Path(command[command.index('-o') + 1]).write_text(json.dumps(report))
            return ProcessResult(command, 0)

        with mock.patch.object(security_opengrep, 'scan_source', return_value=observed), \
                mock.patch.object(security_tools, 'pinned_tool', return_value=self.root / 'public-tool'), \
                mock.patch.object(security_tools, '_process', side_effect=bandit):
            reports = security_tools.scan_source(self.root, {'files': files})
        result = next(row for row in reports if row['name'] == 'bandit')
        self.assertEqual(result['outcome'], 'pass', result)
        self.assertEqual(result['coverage']['observed'], sorted(files))
        self.assertEqual(commands[0][commands[0].index('-x') + 1], '')
        # Reviewed `# nosec` markers apply as in the required gate, and their count stays visible.
        self.assertNotIn('--ignore-nosec', commands[0])
        self.assertEqual(result['summary'], f'{len(files)} files checked; 0 findings; 63 nosec-suppressed lines')


class AcceptedBinaryInputTests(_Scratch):
    def setUp(self):
        super().setUp()
        self.payload = bytes(range(256)) * 4 + b'\xff\xfe\x00'
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.bind({BINARY_KEY: self.digest})

    def bind(self, mapping):
        """Write the producer manifest and accept its exact bytes in the checker."""
        _write(self.root / MANIFEST, json.dumps(mapping).encode())
        pin = hashlib.sha256((self.root / MANIFEST).read_bytes()).hexdigest()
        accepted = mock.patch.object(security_tools, '_ACCEPTED_BINARY_MANIFESTS', {MANIFEST: pin})
        accepted.start()
        self.addCleanup(accepted.stop)

    def scan(self, payload=None):
        _write(self.root / BINARY, self.payload if payload is None else payload)
        return scan_secrets(self.root, [BINARY], trusted_root=self.root)

    def test_binary_bound_by_an_accepted_producer_manifest_is_disclosed(self):
        report = self.scan()
        self.assertEqual(report['outcome'], 'pass', report)
        self.assertEqual(report['binary_inputs'], [{'path': BINARY, 'sha256': self.digest, 'reason': ACCEPTED_REASON}])

    def test_visible_secret_inside_an_accepted_binary_is_still_reported(self):
        payload = self.payload + VISIBLE_SECRET
        name = 'engineering/benchmarks/example/artifacts/with-text.bin'
        self.bind({BINARY_KEY: self.digest, 'artifacts/with-text.bin': hashlib.sha256(payload).hexdigest()})
        _write(self.root / name, payload)
        report = scan_secrets(self.root, [name], trusted_root=self.root)
        self.assertEqual(report['outcome'], 'finding')
        self.assertEqual([item['rule'] for item in report['findings']], ['generic-secret'])
        self.assertEqual(report['binary_inputs'][0]['reason'], ACCEPTED_REASON)

    def test_changed_binary_is_a_coverage_gap_again(self):
        report = self.scan(self.payload + b'x')
        self.assertEqual(report['outcome'], 'blocked')
        self.assertEqual([gap['code'] for gap in report['gaps']], ['secret-text-coverage'])
        self.assertEqual(report['binary_inputs'], [])

    def test_candidate_cannot_accept_its_own_manifest(self):
        _write(self.root / MANIFEST, json.dumps({BINARY_KEY: self.digest, 'other.bin': '0' * 64}).encode())
        report = self.scan()
        self.assertEqual(report['outcome'], 'blocked')
        self.assertEqual([gap['code'] for gap in report['gaps']], ['secret-text-coverage'])

    def test_missing_manifest_binds_nothing(self):
        (self.root / MANIFEST).unlink()
        report = self.scan()
        self.assertEqual(report['outcome'], 'blocked')
        self.assertEqual([gap['code'] for gap in report['gaps']], ['secret-text-coverage'])


class PublishedManifestTests(_Scratch):
    def test_repository_benchmark_binaries_are_bound_by_the_published_manifest(self):
        accepted = security_tools._accepted_binaries(ROOT)
        manifest = json.loads((ROOT / 'engineering/benchmarks/issue170/SHA256SUMS.json').read_text())
        names = ['artifacts/candidate.bundle', 'artifacts/initial-vectors.npy', 'artifacts/vectors.npy',
                 'artifacts/source-graph.sqlite', 'upstream-source.tar.gz']
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(accepted[ISSUE170 + name], manifest[name])
                self.assertEqual(accepted[ISSUE170 + name], hashlib.sha256((ROOT / ISSUE170 / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
