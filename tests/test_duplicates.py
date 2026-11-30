"""Source-only duplicate scan and pinned updater contracts."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import updater


class DuplicateTests(unittest.TestCase):
    def _npm_fixture(self, base, local=False):
        package = base / 'node_modules/jscpd'
        entry = package / 'bin/jscpd'
        entry.parent.mkdir(parents=True)
        entry.write_bytes(b'fixture entry\n')
        (package / 'package.json').write_text(json.dumps({'name': 'jscpd', 'version': '4.0.5',
            'bin': {'jscpd': './bin/jscpd'}}), encoding='utf-8', newline='\n')
        shim = base / ('node_modules/.bin/jscpd.cmd' if local else 'jscpd.cmd')
        shim.parent.mkdir(parents=True, exist_ok=True)
        shim.write_bytes(b'fixture must never be read or executed\n')
        node = base / 'node.exe'
        node.write_bytes(b'fixture native executable\n')
        return shim, node, entry

    def test_batch_shims_use_native_node_for_both_calls_with_literal_paths(self):
        from getzilla import duplicates
        for local in (False, True):
            with self.subTest(local=local), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                shim, node, entry = self._npm_fixture(base, local)
                project = base / 'project & data% literal'
                project.mkdir()
                calls = []
                def popen(argv, **kwargs):
                    calls.append(argv)
                    self.assertEqual(argv[:2], [str(node), str(entry)])
                    self.assertFalse(kwargs.get('shell', False))
                    if '--version' in argv:
                        kwargs['stdout'].write(b'4.0.5\n')
                    else:
                        self.assertEqual(argv[2], 'source')
                        config = argv[argv.index('--config') + 1]
                        output = argv[argv.index('--output') + 1]
                        self.assertEqual(config, str(kwargs['cwd'] / 'controlled.json'))
                        self.assertEqual(output, str(kwargs['cwd'] / 'report'))
                        self.assertIn('project & data% literal', config)
                        report = Path(output) / 'jscpd-report.json'
                        report.parent.mkdir()
                        report.write_text('{"duplicates": []}', encoding='utf-8', newline='\n')
                    process = mock.MagicMock()
                    process.__enter__.return_value = process
                    process.poll.return_value = 0
                    process.returncode = 0
                    return process
                with mock.patch.object(duplicates, 'find_tool', side_effect={'jscpd': str(shim), 'node': str(node)}.get), \
                        mock.patch.object(duplicates.subprocess, 'Popen', side_effect=popen):
                    result = duplicates.scan(project)
                self.assertEqual(result['status'], 'complete', result)
                self.assertEqual(len(calls), 2)

    def test_batch_shims_fail_closed_before_subprocess_for_unsupported_install(self):
        from getzilla import duplicates
        for scenario in ('missing-node', 'batch-node', 'missing-entry', 'bad-package'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                shim, node, entry = self._npm_fixture(base)
                if scenario == 'missing-node':
                    node = None
                elif scenario == 'batch-node':
                    node = base / 'node.cmd'
                    node.write_bytes(b'never execute\n')
                elif scenario == 'missing-entry':
                    entry.unlink()
                else:
                    (entry.parent.parent / 'package.json').write_text('{}', encoding='utf-8', newline='\n')
                tools = {'jscpd': str(shim), 'node': str(node) if node else None}
                with mock.patch.object(duplicates, 'find_tool', side_effect=tools.get), \
                        mock.patch.object(duplicates.subprocess, 'Popen') as execute:
                    result = duplicates.scan(base)
                self.assertEqual(result['status'], 'unavailable', result)
                execute.assert_not_called()

    def _scan(self, mutate=None, banner='4.0.5'):
        from getzilla import duplicates
        def execute(argv, cwd, report=None, timeout=120):
            if '--version' in argv:
                return 0, banner + '\n'
            payload = {'duplicates': [{'firstFile': {'name': (cwd / 'source/a.py').as_posix(), 'start': 1, 'end': 2},
                                       'secondFile': {'name': (cwd / 'source/b.py').as_posix(), 'start': 1, 'end': 2},
                                       'tokens': 0}]}
            if banner.startswith(('cpd 5.', 'jscpd 5.')):
                payload['statistics'] = {'total': {'clones': 1}}
                clone = payload['duplicates'][0]
                clone.update(tokens=13)
                clone['firstFile']['name'], clone['secondFile']['name'] = 'a.py', 'b.py'
            self.assertFalse((cwd / 'source/.jscpd.json').exists())
            self.assertFalse((cwd / 'source/docs').exists())
            if mutate:
                mutate(payload, cwd)
            report.parent.mkdir()
            report.write_text(json.dumps(payload))
            return 0, ''
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(duplicates, 'find_tool', return_value='/tools/jscpd'), \
                mock.patch.object(duplicates, '_execute', side_effect=execute):
            root = Path(temporary)
            for name in ('a.py', 'b.py'):
                (root / name).write_text('value = 1\nprint(value)\n')
            (root / '.jscpd.json').write_text('{"reporters": ["evil"]}')
            (root / 'docs').mkdir()
            (root / 'docs/large.py').write_text('invalid docs')
            return duplicates.scan(root)

    def test_valid_report_preserves_hashes_and_unavailable_tokens(self):
        result = self._scan()
        self.assertEqual(result['status'], 'complete', result)
        self.assertEqual(len(result['pairs']), 1)
        self.assertIsNone(result['pairs'][0]['tokens'])
        self.assertEqual(set(result['source_hashes']), {'a.py', 'b.py'})

    def test_bad_paths_and_spans_are_partial_not_clean(self):
        for bad in ({'name': '/escape.py', 'start': 1, 'end': 2},
                    {'name': 'source/a.py', 'start': 0, 'end': 2},
                    {'name': 'source/a.py', 'start': 2, 'end': 1},
                    {'name': 'source/a.py', 'start': 1, 'end': 100}):
            result = self._scan(lambda payload, cwd: payload['duplicates'][0].update(firstFile=bad))
            self.assertEqual(result['status'], 'partial', result)
            self.assertEqual(result['rejected_pairs'], 1)

    def test_v5_upstream_cli_and_snapshot_relative_report(self):
        from getzilla import duplicates
        from getzilla.toolchain import parse_tool_version
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('a.py', 'b.py'):
                (root / name).write_text('print(1)\nprint(2)\n')
            def execute(argv, cwd, report=None, timeout=120):
                if '--version' in argv:
                    return 0, 'jscpd 5.4.3\n'
                self.assertEqual(argv[1], '.')
                self.assertEqual(cwd.name, 'source')
                self.assertIn('--no-gitignore', argv)
                self.assertNotIn('--noSymlinks', argv)
                self.assertNotIn('--follow-symlinks', argv)
                self.assertNotIn('--absolute', argv)
                self.assertEqual(Path(argv[argv.index('--config')+1]).read_text(), '{}')
                pair = {'firstFile': {'name': 'a.py', 'start': 1, 'end': 2},
                        'secondFile': {'name': 'b.py', 'start': 1, 'end': 2}, 'tokens': 13,
                        'kind': 'exact', 'fragment': 'upstream source text'}
                report.parent.mkdir()
                report.write_text(json.dumps({'duplicates': [pair], 'statistics': {'total': {'clones': 1}}}))
                return 0, ''
            with mock.patch.object(duplicates, 'find_tool', return_value='/tools/jscpd'), \
                    mock.patch.object(duplicates, '_execute', side_effect=execute):
                result = duplicates.scan(root)
            self.assertEqual(result['status'], 'complete', result)
            self.assertEqual(result['version'], '5.4.3')
            self.assertEqual(result['pairs'][0]['first']['path'], 'a.py')
            self.assertEqual(result['pairs'][0]['tokens'], 13)
            self.assertNotIn('upstream source text', json.dumps(result))
        for banner in ('jscpd 5.4.3-beta.1', '4.0.5\njscpd 5.4.3', 'update to jscpd 5.4.3'):
            self.assertIsNone(parse_tool_version('jscpd', banner))
        self.assertEqual(parse_tool_version('jscpd', 'jscpd 5.4.3'), '5.4.3')

    def test_v5_invalid_pair_and_unknown_release_fail_closed(self):
        def outside(payload, cwd):
            payload['duplicates'][0]['firstFile']['name'] = '../a.py'
        result = self._scan(outside, banner='jscpd 5.4.3')
        self.assertEqual(result['status'], 'partial', result)
        self.assertEqual(result['pairs'], [])
        for banner in ('cpd 5.0.6', 'cpd 5.1.0', 'jscpd 5.4.4'):
            self.assertEqual(self._scan(banner=banner)['status'], 'complete')
        for banner in ('jscpd 6.0.0', 'jscpd 5.04.3', 'jscpd 5.4.3-beta.1', '5.4.3', 'jscpd 4.0.5'):
            result = self._scan(banner=banner)
            self.assertEqual(result['status'], 'unavailable', result)
            self.assertIsNone(result['pairs'])

    def test_v5_changed_report_schema_is_not_clean(self):
        for mutate in (
            lambda p, cwd: p.pop('statistics'),
            lambda p, cwd: p.update(duplicates=[]),
            lambda p, cwd: p['statistics']['total'].update(clones=True),
        ):
            result = self._scan(mutate, banner='jscpd 5.4.4')
            self.assertEqual(result['status'], 'error', result)
            self.assertIsNone(result['pairs'])
        result = self._scan(lambda p, cwd: p['duplicates'][0].update(tokens='13'), banner='jscpd 5.4.4')
        self.assertEqual(result['status'], 'partial', result)

    @unittest.skipIf(sys.platform == 'win32', 'POSIX npm symlink layouts')
    def test_posix_npm_launchers_are_qualified_before_execution(self):
        from getzilla import duplicates
        for local in (True, False):
            with self.subTest(local=local), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                modules = (root if local else root/'lib')/'node_modules'
                package = modules/'jscpd'
                package.mkdir(parents=True)
                shim = (modules/'.bin' if local else root/'bin')/'jscpd'
                shim.parent.mkdir()
                platform = 'jscpd-linux-x64-gnu'
                manifest = {'name': 'jscpd', 'version': '5.4.4', 'bin': {'jscpd': 'future-launcher.js'},
                            'optionalDependencies': {platform: '5.4.4'}}
                meta = package/'package.json'
                meta.write_text(json.dumps(manifest))
                future = package/'future-launcher.js'
                future.touch()
                shim.symlink_to(future)
                with mock.patch.object(duplicates, 'find_tool', return_value=str(shim)), \
                        mock.patch.object(duplicates, '_execute', return_value=(0, 'jscpd 5.4.3')) as run:
                    result = duplicates.scan(root)
                    self.assertEqual(result['status'], 'unavailable', result)
                    run.assert_not_called()
                shim.unlink()
                launcher = package/'run-jscpd.js'
                launcher.touch()
                shim.symlink_to(launcher)
                manifest['bin']['jscpd'] = launcher.name if local else './run-jscpd.js'
                meta.write_text(json.dumps(manifest))
                platform_modules = modules if local else package/'node_modules'
                native = platform_modules/platform/'bin/jscpd'
                native.parent.mkdir(parents=True)
                native.touch()
                (platform_modules/platform/'package.json').write_text(json.dumps({'name': platform, 'version': '5.4.4'}))
                with mock.patch('platform.system', return_value='Linux'), mock.patch('platform.machine', return_value='x64'):
                    self.assertEqual(duplicates._command(str(shim)), ([str(native)], '5.4.4'))
                    self.assertEqual(duplicates._command(str(native)), ([str(native)], '5.4.4'))
                    if not local:
                        shutil.copytree(platform_modules/platform, modules/platform)
                        with self.assertRaisesRegex(ValueError, 'ambiguous'):
                            duplicates._command(str(shim))
                        shutil.rmtree(modules/platform)
                    shim.unlink()
                    shim.symlink_to(future)
                    with self.assertRaisesRegex(ValueError, 'unsupported jscpd npm launcher'):
                        duplicates._command(str(shim))
                    if not local:
                        (platform_modules/platform/'package.json').unlink()
                        (platform_modules/platform/'package.json').symlink_to(meta)
                        with self.assertRaisesRegex(ValueError, 'linked'):
                            duplicates._command(str(native))
                shim.unlink()
                legacy = package/'bin/jscpd'
                legacy.parent.mkdir()
                legacy.touch()
                shim.symlink_to(legacy)
                meta.write_text(json.dumps({'name': 'jscpd', 'version': '4.0.5', 'bin': {'jscpd': './bin/jscpd'}}))
                self.assertEqual(duplicates._command(str(shim)), ([str(legacy)], '4.0.5'))

    def test_windows_npm_v5_uses_official_native_binary(self):
        from getzilla import duplicates
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            modules = root / 'node_modules'
            wrapper = modules / 'jscpd'
            wrapper.mkdir(parents=True)
            (wrapper/'run-jscpd.js').write_bytes(b'fixed launcher')
            platform = 'jscpd-windows-x64-msvc'
            (wrapper/'package.json').write_text(json.dumps({
                'name': 'jscpd', 'version': '5.4.3', 'bin': {'jscpd': 'run-jscpd.js'},
                'optionalDependencies': {platform: '5.4.3'}}))
            native = modules/platform/'bin/jscpd.exe'
            native.parent.mkdir(parents=True)
            native.write_bytes(b'inert test executable')
            (modules/platform/'package.json').write_text(json.dumps({'name': platform, 'version': '5.4.3'}))
            for shim in (root/'jscpd.cmd', modules/'.bin/jscpd.cmd'):
                with mock.patch('platform.machine', return_value='AMD64'):
                    self.assertEqual(duplicates._command(str(shim)), ([str(native)], '5.4.3'))
            def mismatched(argv, cwd, report=None, timeout=120):
                if '--version' in argv:
                    return 0, 'jscpd 5.1.0'
                report.parent.mkdir()
                report.write_text('{"duplicates":[],"statistics":{"total":{"clones":0}}}')
                return 0, ''
            with mock.patch('platform.machine', return_value='AMD64'), \
                    mock.patch.object(duplicates, 'find_tool', return_value=str(root/'jscpd.cmd')), \
                    mock.patch.object(duplicates, '_execute', side_effect=mismatched) as execute:
                result = duplicates.scan(root)
                self.assertEqual(result['status'], 'unavailable', result)
                self.assertIsNone(result['pairs'])
                self.assertEqual(execute.call_count, 1)
                self.assertEqual(execute.call_args.args[0], [str(native), '--version'])
            (modules/platform/'package.json').write_text(json.dumps({'name': platform, 'version': '5.4.2'}))
            with mock.patch('platform.machine', return_value='AMD64'), self.assertRaises(ValueError):
                duplicates._command(str(root/'jscpd.cmd'))
            meta = wrapper/'package.json'
            published = json.loads(meta.read_text())
            published.update(version='5.1.0', optionalDependencies={platform: '5.0.16'})
            meta.write_text(json.dumps(published))
            (modules/platform/'package.json').write_text(json.dumps({'name': platform, 'version': '5.0.16'}))
            with mock.patch('platform.machine', return_value='AMD64'), self.assertRaisesRegex(ValueError, 'version differs'):
                duplicates._command(str(root/'jscpd.cmd'))
            early = modules/'cpd-windows-x64-msvc'
            early_bin = early/'cpd-bin/cpd.exe'
            early_bin.parent.mkdir(parents=True)
            early_bin.write_bytes(b'inert early executable')
            (early/'package.json').write_text(json.dumps({'name': early.name, 'version': '5.0.6'}))
            (wrapper/'package.json').write_text(json.dumps({
                'name': 'jscpd', 'version': '5.0.6', 'bin': {'jscpd': 'run-jscpd.js', 'cpd': 'run-jscpd.js'},
                'optionalDependencies': {early.name: '5.0.6'}}))
            with mock.patch('platform.machine', return_value='AMD64'):
                self.assertEqual(duplicates._command(str(root/'jscpd.cmd')), ([str(early_bin)], '5.0.6'))

    def test_source_change_during_scan_is_error(self):
        def mutate(payload, cwd):
            # The snapshot parent is under the original root's owned runtime.
            original = cwd.parents[3]
            (original / 'a.py').write_text('changed\n')
        self.assertEqual(self._scan(mutate)['status'], 'error')

    def test_malformed_report_and_tool_failure_are_not_clean(self):
        from getzilla import duplicates
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(duplicates, 'find_tool', return_value='/tools/jscpd'):
            for response in ((1, ''), (0, '5.0.0')):
                with mock.patch.object(duplicates, '_execute', return_value=response):
                    result = duplicates.scan(Path(temporary))
                    self.assertNotEqual(result['status'], 'complete')
                    self.assertIsNone(result['pairs'])
            with mock.patch.object(duplicates, '_execute', side_effect=ValueError('jscpd timeout')):
                self.assertEqual(duplicates.scan(Path(temporary))['status'], 'error')

    def test_core_sources_are_included_but_runtime_is_not(self):
        from getzilla import duplicates
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('.getzilla/getzilla/module.py', '.getzilla/runtime/data.py'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('value = 1\n')
            self.assertEqual(set(duplicates.inventory(root)), {'.getzilla/getzilla/module.py'})

    def test_nested_runtime_is_excluded_before_read(self):
        from getzilla import duplicates
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('nested/.getzilla/getzilla/module.py', 'nested/.getzilla/runtime/data.py'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('value = 1\n')
            self.assertEqual(set(duplicates.inventory(root)), {'nested/.getzilla/getzilla/module.py'})

    def test_linked_scratch_ancestor_cannot_receive_snapshot_writes(self):
        from getzilla import duplicates
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            project, outside = base / 'project', base / 'outside'
            project.mkdir()
            outside.mkdir()
            try:
                (project / '.getzilla').symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest('symlinks unavailable')
            with mock.patch.object(duplicates, 'find_tool', return_value='/tools/jscpd'), \
                    mock.patch.object(duplicates, '_execute', return_value=(0, '4.0.5')):
                result = duplicates.scan(project)
            self.assertEqual(result['status'], 'error')
            self.assertEqual(list(outside.iterdir()), [])
    def test_updater_installs_exact_pin_and_checks_version(self):
        """Historical ID: exact current target replaces historical install pin."""
        report = {'components': [dict(component='jscpd', status='complete', target='4.0.5', actual='4.0.5')]}
        runner = mock.Mock(side_effect=AssertionError('no global npm'))
        with mock.patch('getzilla.managed_software.install_software', return_value=report) as install:
            result = updater.update_jscpd(runner, fetch=mock.sentinel.fetch)
        self.assertEqual(result[0].status, 'ok')
        self.assertEqual(install.call_args.kwargs['tools'], ('jscpd',))
        self.assertIs(install.call_args.kwargs['fetch'], mock.sentinel.fetch)
        runner.assert_not_called()

    def test_scanner_exists(self):
        import importlib.util
        self.assertIsNotNone(importlib.util.find_spec('getzilla.duplicates'))

    def test_source_inventory_excludes_docs_generated_tests_and_symlinks(self):
        from getzilla import duplicates
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('src/a.py', 'docs/large.py', 'README.md', 'tests/a.py',
                         'node_modules/a.py', '.codex/a.py', 'engineering/a.py'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('value = 1\n')
            try:
                (root / 'src/link.py').symlink_to(root / 'src/a.py')
            except OSError:
                pass
            self.assertEqual(set(duplicates.inventory(root)), {'src/a.py'})

    def test_missing_tool_is_unavailable_not_clean(self):
        from getzilla import duplicates
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(duplicates, 'find_tool', return_value=None):
            result = duplicates.scan(Path(temporary))
        self.assertEqual(result['status'], 'unavailable')
        self.assertIsNone(result['pairs'])

    def test_updater_rejects_wrong_version_and_missing_npm(self):
        """Historical ID: incompatible/missing current prerequisites remain incomplete."""
        report = {'components': [dict(component='jscpd', status='incomplete', target='5.0.0', error='no old fallback')]}
        with mock.patch('getzilla.managed_software.install_software', return_value=report):
            result = updater.update_jscpd(mock.Mock(), fetch=mock.sentinel.fetch)
        self.assertEqual(result[0].status, 'fail')
        self.assertIn('no old fallback', result[0].detail)

    def test_offline_selection_never_calls_npm(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = mock.Mock(side_effect=AssertionError('must stay offline'))
            result = updater.run_all(Path(temporary), run=run, components=('jscpd',),
                                     mirror=updater.Mirror(Path(temporary), {}, {}))
        self.assertEqual([(item.component, item.status) for item in result], [('tool:jscpd', 'skip'), ('freshness', 'fail')])

    def test_default_and_selective_updater_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(updater, 'update_agents', return_value=[]), \
                mock.patch.object(updater, 'update_sources', return_value=[]), \
                mock.patch.object(updater, 'update_osv', return_value=[]), \
                mock.patch.object(updater, 'update_opengrep', return_value=[]), \
                mock.patch.object(updater, 'update_jscpd', return_value=[]) as update:
            updater.run_all(Path(temporary))
            self.assertEqual(update.call_count, 1)
            updater.run_all(Path(temporary), components=('osv',))
            self.assertEqual(update.call_count, 1)
