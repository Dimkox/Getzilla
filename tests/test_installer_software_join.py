"""Public software join with owned archive and explicit mocked native effects."""
import hashlib
import io
import importlib.util
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import managed_software
from getzilla.latest_releases import Target


class SoftwareJoinTests(unittest.TestCase):
    def test_git_final_cli_consumes_only_a_complete_exact_install_report(self):
        spec = importlib.util.spec_from_file_location('managed_install_cli', ROOT/'scripts/getzilla_install_managed.py')
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        good = {'status': 'complete', 'component': 'git', 'target': '2.56.1',
                'actual': '2.56.1', 'archive_sha256': 'a'*64}
        self.assertEqual(cli.git_install_resolution(io.StringIO(json.dumps(
            {'status': 'complete', 'components': [good]}))), ('2.56.1', 'a'*64))
        for rows in ([], [good, good], [{**good, 'actual': '2.56.0'}], [{**good, 'archive_sha256': None}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                cli.git_install_resolution(io.StringIO(json.dumps({'status': 'complete', 'components': rows})))
        report = json.dumps({'status': 'complete', 'components': [good]})
        with patch.object(sys, 'stdin', io.StringIO(report)), \
                patch.object(cli, 'home_dir', return_value=ROOT), \
                patch.object(managed_software, 'install_software', return_value={'status': 'complete'}) as install, \
                patch('builtins.print'):
            self.assertEqual(cli.main(['--verify-only', '--verify-git-install']), 0)
        self.assertEqual(install.call_args.kwargs['git_install'], ('2.56.1', 'a'*64))

    def test_git_final_plan_uses_same_successfully_installed_archive(self):
        sums = b'a'*64+b'  git-2.56.1.tar.gz\n'+b'b'*64+b'  git-2.98.0.tar.gz\n'
        def fetch(url):
            return sums if url.endswith('sha256sums.asc') else b'Latest version: 2.98.0'
        other = Target('fixture', '1.0.0', 'https://unused.invalid/fixture')
        with patch.object(managed_software.releases, 'python_source', return_value=other), \
                patch.object(managed_software.releases, 'node_release', return_value=other), \
                patch.object(managed_software.releases, 'npm_release', return_value=other):
            targets, errors = managed_software.plan(fetch, system='linux', arch='x64',
                agent=None, tools=(), git_install=('2.56.1', 'a'*64))
        self.assertEqual(errors, [])
        self.assertEqual(targets['git'].version, '2.56.1')
        self.assertEqual(targets['git'].sha256, 'a'*64)

    def test_public_install_uses_resolved_exact_bytes_not_existing_command(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            item = tarfile.TarInfo('node-current/bin/node')
            item.size, item.mode = 5, 0o755
            archive.addfile(item, io.BytesIO(b'inert'))
        raw = stream.getvalue()
        target = Target('node', '31.0.0', 'https://nodejs.org/fixture.tar.gz',
                        sha256=hashlib.sha256(raw).hexdigest(), filename='fixture.tar.gz')
        scratch = ROOT/'.getzilla/runtime/scratch'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='owned-software-join-', dir=scratch) as owned:
            calls = []
            def run(command, cwd=None, **kwargs):
                calls.append(command)
                return subprocess.CompletedProcess(command, 0, 'v31.0.0', '')
            with patch.object(managed_software, 'plan', return_value=({'node': target}, [])), \
                    patch.object(managed_software, 'verify_environment', return_value=dict(component='python-environment', status='complete')):
                result = managed_software.install_software(Path(owned)/'state', Path(owned), fetch=lambda _: raw,
                    run=run, which=lambda _: '/old/node', system='linux', architecture='x64')
            self.assertEqual(result['status'], 'complete', result)
            self.assertEqual(result['components'][0]['target'], '31.0.0')
            self.assertNotEqual(calls[0][0], '/old/node')
            self.assertEqual(result['components'][0]['path'], calls[0][0])

    def test_final_verify_rejects_path_shadow_even_matching_version(self):
        target = Target('node', '31.0.0', 'https://nodejs.org/unused', sha256='a'*64)
        with patch.object(managed_software, 'plan', return_value=({'node': target}, [])), \
                patch.object(managed_software, 'verify_environment', return_value=dict(component='python-environment', status='complete')):
            scratch = ROOT/'.getzilla/runtime/scratch'
            scratch.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix='owned-shadow-', dir=scratch) as owned:
                result = managed_software.install_software(Path(owned)/'state', Path(owned), verify_only=True,
                    which=lambda _: '/old/node', run=lambda *args, **kwargs: self.fail('shadowed program must not run'))
            self.assertEqual(result['status'], 'incomplete')
            self.assertIn('PATH shadowing', result['components'][0]['error'])

    def test_jscpd_qualified_latest_install_and_final_native_probe(self):
        for version in ('5.4.3', '5.4.4', '6.0.0'):
            targets = {name: Target(name, version, 'https://unused.invalid/'+name)
                       for name in ('node', 'npm', 'jscpd')}
            with self.subTest(version=version), tempfile.TemporaryDirectory() as owned, \
                    patch.object(managed_software, 'plan', side_effect=lambda *a, **kw: (targets, [])), \
                    patch.object(managed_software, 'verify_environment', return_value={'status': 'complete'}), \
                    patch.object(managed_software, 'install_runtime', return_value=Path(owned)/'node.exe'), \
                    patch.object(managed_software, 'install_npm', return_value=Path(owned)/'npm.js'), \
                    patch.object(managed_software, 'publish_command'), \
                    patch.object(managed_software, 'install_agent', return_value=Path(owned)/'bin/jscpd.exe') as install:
                root = Path(owned)
                for verify in (False, True):
                    def run(args, cwd):
                        banner = 'jscpd '+version if args[0].endswith('jscpd.exe') else (
                            'v'+version if args[0].endswith('node.cmd') else version)
                        return subprocess.CompletedProcess(args, 0, banner, '')
                    report = managed_software.install_software(root, root, tools=('jscpd',), fetch=lambda _: b'',
                        system='windows', architecture='x64', verify_only=verify, run=run,
                        which=lambda cmd: str(root/'bin'/(cmd+('.exe' if cmd == 'jscpd' else '.cmd'))))
                    self.assertEqual(report['status'], 'complete' if version != '6.0.0' else 'incomplete', report)
                    row = next(r for r in report['components'] if r.get('component') == 'jscpd')
                    if version != '6.0.0':
                        self.assertEqual(row['actual'], version)
                    else:
                        self.assertIn('no old-version fallback', row['error'])
                self.assertEqual(install.call_count, int(version != '6.0.0'))

    def test_update_notice_does_not_satisfy_installed_agent_version(self):
        target = Target('claude', '2.9.0', 'https://unused.invalid/claude', sha256='a'*64)
        cases = [
            ('2.8.0 (Claude Code)\nUpdate available: 2.9.0', 0, '2.8.0', 'incomplete'),
            ('2.9.0 (Claude Code)', 0, '2.9.0', 'complete'),
            ('2.9.0 (Claude Code)', 1, '2.9.0', 'incomplete'),
            ('dependency 2.9.0', 0, None, 'incomplete'),
            ('Claude Code 2.8.0\nClaude Code 2.9.0', 0, None, 'incomplete'),
        ]
        for output, code, actual, status in cases:
            with self.subTest(output=output, code=code), tempfile.TemporaryDirectory() as owned, \
                    patch.object(managed_software, 'plan', return_value=({'agent:claude': target}, [])), \
                    patch.object(managed_software, 'verify_environment', return_value={'status': 'complete'}):
                root = Path(owned)
                result = managed_software.install_software(root, root, agent='claude', verify_only=True,
                    system='linux', which=lambda _: str(root/'bin/claude'),
                    run=lambda *args: subprocess.CompletedProcess(args, code, output, ''))
                self.assertEqual(result['status'], status)
                self.assertEqual(result['components'][0]['actual'], actual)
