from __future__ import annotations

import ast
import base64
import codecs
import copy
import hashlib
import json
import struct
import sys
import tempfile
import unittest
import zlib
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from getzilla import security_tools
from getzilla.python_test_runner import ProcessResult
from getzilla.security_data import SecurityDataError
from getzilla.security_tools import image_report, trivy_database_source, validate_tool_report, scan_secrets

NOW = datetime(2026, 11, 3, tzinfo=timezone.utc)
IMAGE = 'postgres@sha256:' + 'a' * 64


from tests.test_security_oci_layout import OwnedOciCase


class NewOciExecutionPortTests(OwnedOciCase):
    def test_network_selection_requires_exact_registry_component(self):
        for reference in ('docker.io', 'ghcr.io/', 'foreign.example/docker.io/pkg',
                          'docker.io.foreign.example/pkg', None):
            with self.subTest(reference=reference), self.assertRaises(SecurityDataError):
                security_tools.image_network_selection({'images': [{'reference': reference}]}, {})

    def test_two_record_contract_uses_one_selected_storage_ledger(self):
        from getzilla import security_oci_transport as transport
        from tests.test_security_oci_layout import owned_binding, owned_image, selected_profile, owned_network
        from tests.test_security_oci_transport import port_for
        from types import SimpleNamespace
        objects, reference = owned_image()
        subjects = [{'reference': reference, 'manifest': 'owned/compose.yaml', 'line': line,
                     'source_sha256': 'd' * 64, 'platform': 'linux/amd64'} for line in [1, 3]]
        profile = selected_profile(reference, max_storage_bytes=54000, max_layers=20)
        root = self.root / 'oci'
        root.mkdir(mode=0o700)
        binding = owned_binding()
        transport.acquire_images(subjects, profile, root, network_selection=owned_network(), binding=binding,
                                 open_url=port_for(objects, reference, []), now=NOW)
        calls = []
        def process(command, *args, **kwargs):
            calls.append(command)
            from getzilla import security_oci_layout as layout
            validated = layout.validate_layout(objects, reference, 'linux/amd64')
            report = {'SchemaVersion': 2, 'ArtifactType': 'container_image',
                'ArtifactName': command[command.index('--input') + 1], 'Trivy': {'Version': '0.74.0'},
                'Metadata': {'ImageID': validated['config_digest'], 'DiffIDs': validated['diff_ids'], 'ImageConfig': validated['config']},
                'Results': [{'Class': 'os-pkgs', 'Packages': [{'Name': 'owned', 'Version': '1'}]}]}
            Path(command[command.index('--output') + 1]).write_text(json.dumps(report))
            return SimpleNamespace(returncode=0, terminal_state='completed', cleanup_error=None, stdout='', stderr='')
        tool = self.root / 'not-executed'
        tool.write_bytes(b'NEW controlled port; not a scanner')
        with (mock.patch.object(security_tools, 'MAX_REPORT', 2048),
              mock.patch.object(security_tools, 'pinned_tool', return_value=tool),
              mock.patch.object(security_tools, 'trivy_database_source', return_value={'owned': 'fixture-only'})):
            result = security_tools.scan_layouts({'images': subjects}, self.root, binding=binding, now=NOW, process=process, profile=profile, network_selection=owned_network())
        self.assertEqual(result['outcome'], 'blocked')
        self.assertEqual(len(calls), 1, 'first must run; second must exceed the one action logical storage ledger')

    def test_refresh_facade_carries_validated_selection_and_retained_layout(self):
        from tests.test_security_oci_layout import owned_binding, owned_image, selected_profile, owned_network
        from tests.test_security_oci_transport import port_for
        from types import SimpleNamespace
        objects, reference = owned_image()
        subject = {'reference': reference, 'manifest': 'owned/compose.yaml', 'line': 1,
                   'source_sha256': 'd' * 64, 'platform': 'linux/amd64'}
        binding = owned_binding()
        profile = selected_profile(reference)
        with (mock.patch.object(security_tools, 'pinned_tool', return_value=self.root / 'not-executed'),
              mock.patch.object(security_tools, '_process', return_value=SimpleNamespace(returncode=0)) as process,
              mock.patch.object(security_tools, 'trivy_database_source', return_value={'fixture': 'not a DB qualification'})):
            result = security_tools.refresh_images({'images': [subject]}, self.root, now=NOW, profile=profile,
                        binding=binding, network_selection=owned_network(), image_opener=port_for(objects, reference, []))
        self.assertEqual(result[0]['kind'], 'oci-image-acquisition')
        self.assertEqual(result[0]['qualification'], 'UNVERIFIED')
        self.assertEqual(result[0]['profile'], profile)
        self.assertEqual(result[0]['binding'], binding)
        self.assertEqual(len(result[0]['records']), 1)
        self.assertEqual(len(process.call_args_list), 1)
        self.assertIn('--download-db-only', process.call_args.args[0])

    def test_controlled_layout_execution_stays_unverified_and_reacquires_input_db(self):
        from getzilla import security_oci_layout as layout, security_oci_transport as transport
        from tests.test_security_oci_layout import owned_image, selected_profile, owned_binding, owned_network
        from tests.test_security_oci_transport import port_for
        from types import SimpleNamespace
        objects, reference = owned_image()
        subject = {'reference': reference, 'manifest': 'owned/compose.yaml', 'line': 1,
                   'source_sha256': 'd' * 64, 'platform': 'linux/amd64'}
        inv = {'images': [subject], 'digest': 'a' * 64}
        binding = owned_binding()
        root = self.root / 'oci'
        root.mkdir(mode=0o700)
        profile = selected_profile(reference, max_storage_bytes=128 * 1024 * 1024, max_layers=20)
        acquired = transport.acquire_images(inv['images'], profile, root, network_selection=owned_network(),
            binding=binding, open_url=port_for(objects, reference, []), now=NOW)
        validated = layout.validate_layout(objects, reference, 'linux/amd64')
        tool = self.root / 'pinned-tool-placeholder'
        tool.write_bytes(b'NEW test port only; never executed')
        source = {'source_id': 'trivy-db', 'content_sha256': 'e' * 64}
        for variant in ['valid', 'database', 'wrong-image', 'input-inode']:
            calls = []
            db = dict(source)
            def process(command, cwd, scratch, **kwargs):
                calls.append(command)
                self.assertIn('--input', command)
                self.assertNotIn('--image-src', command)
                report = {'SchemaVersion': 2, 'ArtifactType': 'container_image',
                    'ArtifactName': command[command.index('--input') + 1], 'Trivy': {'Version': '0.74.0'},
                    'Metadata': {'ImageID': validated['config_digest'], 'DiffIDs': validated['diff_ids'],
                                 'ImageConfig': validated['config']},
                    'Results': [{'Class': 'os-pkgs', 'Target': 'owned', 'Packages': [{'Name': 'owned', 'Version': '1'}]}]}
                if variant == 'wrong-image':
                    report['Metadata']['ImageID'] = 'sha256:' + '0' * 64
                Path(command[command.index('--output') + 1]).write_text(json.dumps(report))
                if variant == 'input-inode':
                    target = root / acquired['records'][0]['layout'] / 'index.json'
                    raw = target.read_bytes()
                    target.unlink()
                    target.write_bytes(raw)
                if variant == 'database':
                    db['content_sha256'] = 'f' * 64
                return SimpleNamespace(returncode=0, terminal_state='completed', cleanup_error=None,
                                       stdout='', stderr='')
            with (self.subTest(variant=variant), mock.patch.object(security_tools, 'pinned_tool', return_value=tool),
                  mock.patch.object(security_tools, 'trivy_database_source', side_effect=lambda *args, **kwargs: dict(db))):
                result = security_tools.scan_layouts(inv, self.root, binding=binding, now=NOW, process=process, profile=profile, network_selection=owned_network())
            self.assertEqual(result['outcome'], 'blocked')
            self.assertEqual(result['qualification'], 'UNVERIFIED')
            self.assertEqual(result['execution'], 'UNEXECUTED')
            self.assertEqual(result['images'], [])
            self.assertEqual(result['data_sources'], [])
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(result['contract_observations']), 1 if variant == 'valid' else 0, result)
        with mock.patch.object(security_tools, 'pinned_tool', side_effect=AssertionError('unqualified default must not select tool')):
            unavailable = security_tools.scan_layouts(inv, self.root, binding=binding, now=NOW)
        self.assertEqual(unavailable['outcome'], 'blocked')
        self.assertEqual(unavailable['images'], [])
        self.assertEqual(unavailable['contract_observations'], [])


class NewOciArchiveConsumerTests(unittest.TestCase):
    """NEW pure report contracts, not an executed scanner or old setup."""
    def test_layout_report_uses_config_diffids_and_exact_input_without_repodigests(self):
        from tests.test_security_oci_layout import owned_image
        from getzilla import security_oci_layout as layout
        objects, reference = owned_image()
        validated = layout.validate_layout(objects, reference, 'linux/amd64')
        method = getattr(security_tools, 'image_layout_report', None)
        self.assertIsNotNone(method, 'missing qualified native OCI layout report adapter')
        name = '/new-owned/layout@' + validated['manifest_digest']
        report = {'SchemaVersion': 2, 'ArtifactType': 'container_image', 'ArtifactName': name,
                  'Trivy': {'Version': '0.74.0'},
                  'Metadata': {'ImageID': validated['config_digest'], 'DiffIDs': validated['diff_ids'],
                               'ImageConfig': validated['config']},
                  'Results': [{'Class': 'os-pkgs', 'Target': 'new-owned',
                               'Packages': [{'Name': 'owned', 'Version': '1'}]}]}
        result = method(report, validated, input_name=name)
        self.assertEqual(result['package_count'], 1)
        self.assertEqual(result['image_id'], validated['config_digest'])
        for field, value in [('ImageID', validated['manifest_digest']), ('DiffIDs', []), ('ImageConfig', {})]:
            bad = copy.deepcopy(report)
            bad['Metadata'][field] = value
            with self.subTest(field=field), self.assertRaises(SecurityDataError):
                method(bad, validated, input_name=name)
        with self.assertRaises(SecurityDataError):
            security_tools.image_report(report, reference)


class SecurityToolTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='security-tools-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def database(self, *, downloaded=NOW, published=NOW):
        folder = self.root / 'cache/db'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'trivy.db').write_bytes(b'fixture database: interpretation is checked by actual Trivy')
        (folder / 'metadata.json').write_text(json.dumps({
            'Version': 2, 'DownloadedAt': downloaded.isoformat(), 'UpdatedAt': published.isoformat()}))

    def report(self):
        return {'SchemaVersion': 2, 'ArtifactType': 'container_image', 'ArtifactName': IMAGE,
                'Metadata': {'RepoDigests': [IMAGE], 'ImageID': 'sha256:' + 'b' * 64,
                             'OS': {'Family': 'alpine', 'Name': '3.23'}},
                'Results': [{'Target': IMAGE, 'Class': 'os-pkgs', 'Type': 'alpine',
                             'Packages': [{'Name': 'openssl', 'Version': '3.1.0'}],
                             'Vulnerabilities': []}]}

    @contextmanager
    def scanner(self, code):
        path = self.root / 'scanner.py'
        path.write_text(code, encoding='utf-8')
        execute = security_tools.execute

        def launch(command, *args, **kwargs):
            return execute([sys.executable, *command], *args, **kwargs)

        # Keep the real process runner, environment and scanner arguments while
        # using Python's native executable instead of platform shebang support.
        with mock.patch.object(security_tools, 'execute', side_effect=launch):
            yield path

    def source_scan(self, scanner):
        (self.root / 'Dockerfile').write_text('FROM scratch\n')
        with mock.patch.object(security_tools, 'pinned_tool', return_value=scanner):
            reports = security_tools.scan_source(self.root, {'files': ['Dockerfile']})
        return next(item for item in reports if item['name'] == 'trivy-config')

    def test_exit_one_without_finding_policy_is_a_process_failure(self):
        command = [sys.executable, '-c', 'import sys; sys.exit(1)']
        with self.assertRaises(SecurityDataError):
            security_tools._process(command, self.root, self.root)

    def test_trivy_commands_close_config_and_ignore_inputs_with_existing_empty_files(self):
        # Trivy 0.74.0 refuses an empty --config value, and an omitted value lets
        # default discovery load a config that sits near the scanned tree.
        from types import SimpleNamespace
        seen = {}

        def run(command, cwd, scratch, **options):
            config = Path(command[command.index('--config') + 1])
            seen.update(empty_argument='' in command, size=config.stat().st_size,
                        private=config.parent == Path(scratch), mode=config.stat().st_mode & 0o777)
            return SimpleNamespace(returncode=0)

        with tempfile.TemporaryDirectory() as directory:
            tools = Path(directory) / 'tools'
            tools.mkdir()
            tool = Path(directory) / 'not-executed'
            with (mock.patch.object(security_tools, 'pinned_tool', return_value=tool),
                  mock.patch.object(security_tools, '_process', side_effect=run)):
                security_tools.refresh_image_database(tools)
        self.assertEqual(seen, dict(empty_argument=False, size=0, private=True, mode=0o600))
    def test_finding_exit_still_requires_a_report(self):
        result = security_tools._process([sys.executable, '-c', 'import sys; sys.exit(1)'],
                                         self.root, self.root, finding_exit=True)
        self.assertEqual(result.returncode, 1)
        with self.assertRaises(SecurityDataError):
            security_tools._process_report(self.root / 'absent-report.json', result)

    def test_timeout_and_cleanup_failures_block_without_raw_cleanup_details(self):
        for state, cleanup in (('timeout', ''), ('completed', 'private-cleanup-canary')):
            with self.subTest(state=state):
                result = ProcessResult([], 0, terminal_state=state, cleanup_error=cleanup)
                with mock.patch.object(security_tools, 'execute', return_value=result):
                    with self.assertRaises(SecurityDataError) as caught:
                        security_tools._process(['scanner'], self.root, self.root)
                self.assertNotIn('private-cleanup-canary', str(caught.exception))
                self.assertIn('state=' + state, str(caught.exception))

    def test_process_failure_classifies_stderr_without_returning_output(self):
        sentinel = 'private-process-canary'
        code = 'import sys; sys.stderr.write(' + repr(
            'proxyconnect tcp: connection refused https://user:' + sentinel + '@host\n') + '); sys.exit(2)'
        with self.scanner(code) as scanner:
            with self.assertRaises(SecurityDataError) as caught:
                security_tools._process([str(scanner)], self.root, self.root)
        detail = str(caught.exception)
        self.assertIn('network', detail)
        self.assertIn('exit=2', detail)
        self.assertNotIn(sentinel, detail)
        self.assertNotIn(str(scanner), detail)

    def test_source_exit_one_keeps_scanner_error_instead_of_missing_filename(self):
        with self.scanner('import sys; sys.stderr.write("x509: certificate signed by unknown authority"); sys.exit(1)') as scanner:
            report = self.source_scan(scanner)
        self.assertEqual(report['outcome'], 'blocked')
        self.assertIn('tls', report['summary'])
        self.assertIn('exit=1', report['summary'])
        self.assertNotIn('No such file', report['summary'])

    def test_source_missing_and_invalid_reports_keep_process_context(self):
        for payload, category in ((None, 'report-missing'), ('{', 'report-invalid')):
            with self.subTest(category=category):
                code = ('import sys\n'
                        'sys.stderr.write("network unreachable\\n")\n'
                        'sys.stdout.write("private-stdout-canary" * 10000)\n')
                if payload is not None:
                    code += ('from pathlib import Path\n'
                             'Path(sys.argv[sys.argv.index("--output") + 1]).write_text(' + repr(payload) + ')\n')
                with self.scanner(code) as scanner:
                    report = self.source_scan(scanner)
                self.assertEqual(report['outcome'], 'blocked')
                self.assertIn(category, report['summary'])
                self.assertIn('exit=0', report['summary'])
                self.assertIn('network', report['summary'])
                self.assertNotIn('private-stdout-canary', json.dumps(report))
                self.assertLess(len(report['summary']), 512)

    def test_acquisition_failure_retains_classified_diagnostics_without_credentials(self):
        sentinel = 'private-acquisition-canary'
        diagnostic = 'UNAUTHORIZED Authorization: Bearer ' + sentinel + '\n' + 'x' * 10000
        with self.scanner('import sys; sys.stderr.write(' + repr(diagnostic) + '); sys.exit(1)') as scanner:
            with mock.patch.object(security_tools, 'pinned_tool', return_value=scanner):
                reports = security_tools.refresh_images({'images': []}, self.root)
        self.assertEqual(reports[0]['status'], 'fail')
        self.assertIn('authentication', reports[0]['reason'])
        self.assertIn('exit=1', reports[0]['reason'])
        self.assertNotIn(sentinel, json.dumps(reports))
        self.assertLess(len(reports[0]['reason']), 512)

    def test_source_report_findings_remain_findings_and_partial_coverage_blocks(self):
        for target, outcome in (('Dockerfile', 'finding'), ('other/Dockerfile', 'blocked')):
            with self.subTest(target=target):
                report = {'SchemaVersion': 2, 'Results': [{'Target': target, 'Class': 'config',
                          'MisconfSummary': {'Successes': 0, 'Failures': 1, 'Exceptions': 0},
                          'Misconfigurations': [{'ID': 'fixture-rule', 'Status': 'FAIL'}]}]}
                code = ('import sys\nfrom pathlib import Path\n'
                        'Path(sys.argv[sys.argv.index("--output") + 1]).write_text(' + repr(json.dumps(report)) + ')\n')
                with self.scanner(code) as scanner:
                    self.assertEqual(self.source_scan(scanner)['outcome'], outcome)

    def test_image_zero_exit_empty_or_foreign_report_is_not_a_scan(self):
        for value in ({}, {**self.report(), 'Results': []},
                      {**self.report(), 'Metadata': {'RepoDigests': ['foreign@sha256:' + 'c' * 64]}}):
            with self.subTest(value=value), self.assertRaises(SecurityDataError):
                image_report(value, IMAGE)
        self.assertEqual(image_report(self.report(), IMAGE)['package_count'], 1)

    def test_image_findings_include_low_and_unfixed_cve_and_exact_image_id_is_checked(self):
        value = self.report()
        value['Results'][0]['Vulnerabilities'] = [
            {'VulnerabilityID': 'CVE-2026-12345', 'PkgName': 'openssl', 'InstalledVersion': '3.1.0',
             'Severity': 'LOW', 'FixedVersion': ''}]
        result = image_report(value, IMAGE, expected_image_id='sha256:' + 'b' * 64)
        self.assertEqual(result['findings'][0]['id'], 'CVE-2026-12345')
        self.assertEqual(result['findings'][0]['severity'], 'LOW')
        with self.assertRaises(SecurityDataError):
            image_report(value, IMAGE, expected_image_id='sha256:' + 'c' * 64)

    def test_trivy_download_and_payload_publication_have_independent_72h_limits(self):
        self.database()
        proof = trivy_database_source(self.root, now=NOW + timedelta(hours=72))
        self.assertEqual(proof['content_sha256'], hashlib.sha256((self.root / 'cache/db/trivy.db').read_bytes()).hexdigest())
        with self.assertRaises(SecurityDataError):
            trivy_database_source(self.root, now=NOW + timedelta(hours=72, microseconds=1))
        self.database(downloaded=NOW, published=NOW - timedelta(hours=73))
        with self.assertRaises(SecurityDataError):
            trivy_database_source(self.root, now=NOW)
        self.database(downloaded=NOW + timedelta(seconds=1))
        with self.assertRaises(SecurityDataError):
            trivy_database_source(self.root, now=NOW)

    def test_trivy_invalid_metadata_does_not_gain_freshness_from_file_mtime(self):
        self.database()
        (self.root / 'cache/db/metadata.json').write_text('{"Version":2,"Version":2}')
        with self.assertRaises(SecurityDataError):
            trivy_database_source(self.root, now=NOW)

    def test_sast_requires_actual_nonzero_coverage_without_parse_errors(self):
        good = {'version': '1.30.1', 'results': [], 'errors': [], 'paths': {'scanned': ['src/app.py']}}
        self.assertEqual(validate_tool_report('opengrep', good, ['src/app.py'])['outcome'], 'pass')
        for report in ({}, {**good, 'paths': {'scanned': []}},
                       {**good, 'errors': [{'level': 'error', 'type': 'ParseError'}]},
                       {**good, 'errors': [{'level': 'warn', 'type': 'PartialParsing'}]},
                       {**good, 'errors': [{'level': 'warn', 'type': 'Syntax error'}]},
                       {**good, 'errors': [{'level': 'info', 'type': 'Timeout'}]},
                       {**good, 'errors': [None]}):
            with self.subTest(report=report), self.assertRaises(SecurityDataError):
                validate_tool_report('opengrep', report, ['src/app.py'])
        bandit = {'errors': [], 'results': [], 'metrics': {'_totals': {'loc': 1}, 'src/app.py': {'loc': 1}}}
        self.assertEqual(validate_tool_report('bandit', bandit, ['src/app.py'])['outcome'], 'pass')
        uncovered = copy.deepcopy(bandit)
        uncovered['metrics'].pop('src/app.py')
        with self.assertRaises(SecurityDataError):
            validate_tool_report('bandit', uncovered, ['src/app.py'])

    def test_public_opengrep_report_helper_reuses_closed_version_and_roster_contract(self):
        good = {'version': '1.30.1', 'results': [], 'errors': [], 'paths': {'scanned': ['src/app.py']}}
        for change, expected in (({'version': 'unknown'}, ['src/app.py']),
                                 ({}, ['src/app.py', 'src/app.py']),
                                 ({'paths': {'scanned': ['src/app.py', 'extra.py']}}, ['src/app.py'])):
            with self.subTest(change=change, expected=expected), self.assertRaises(SecurityDataError):
                validate_tool_report('opengrep', {**good, **change}, expected)

    def test_real_expanded_consumer_delegates_original_source_and_rejects_inventory_gaps(self):
        from getzilla import security_opengrep
        (self.root / 'app.js').write_text('console.log("inert");\n')

        def legacy_report(command, _source, _scratch, **_options):
            Path(command[command.index('--output') + 1]).write_text(json.dumps({
                'version': '1.30.1', 'results': [], 'errors': [], 'paths': {'scanned': ['app.js']}}))
            return ProcessResult(command, 0)

        observed = {'outcome': 'pass', 'summary': 'one complete source target', 'findings': [],
                    'finding_count': 0, 'coverage': {'expected': ['app.js'], 'observed': ['app.js']}}
        for inventory_files in ([], ['app.js', 'app.js']):
            with self.subTest(inventory=inventory_files), \
                 mock.patch.object(security_opengrep, 'scan_source', return_value=observed) as adapter, \
                 mock.patch.object(security_tools, 'pinned_tool', return_value=self.root / 'public-tool'), \
                 mock.patch.object(security_tools, '_process', side_effect=legacy_report):
                reports = security_tools.scan_source(self.root, {'files': inventory_files})
            result = next(row for row in reports if row['name'] == 'opengrep')
            self.assertEqual(result['outcome'], 'blocked')
            if inventory_files == []:
                self.assertEqual(adapter.call_args.args[0], self.root)
                self.assertEqual(adapter.call_args.kwargs['profile'], 'expanded')

    def test_expanded_consumer_keeps_adapter_partial_even_when_legacy_report_is_clean(self):
        from getzilla import security_opengrep
        (self.root / 'app.js').write_text('console.log("inert");\n')
        partial = {'outcome': 'blocked', 'summary': 'OpenGrep 1.30.1 incomplete: syntax_incomplete',
                   'findings': [], 'finding_count': None, 'coverage': None}
        with mock.patch.object(security_opengrep, 'scan_source', return_value=partial), \
             mock.patch.object(security_tools, 'pinned_tool', return_value=self.root / 'public-tool'), \
             mock.patch.object(security_tools, '_process_report', return_value={
                 'results': [], 'errors': [], 'paths': {'scanned': ['app.js']}}), \
             mock.patch.object(security_tools, '_process', return_value=ProcessResult([], 0)):
            result = next(row for row in security_tools.scan_source(self.root, {'files': ['app.js']})
                          if row['name'] == 'opengrep')
        self.assertEqual(result['outcome'], 'blocked')
        self.assertIn('syntax_incomplete', result['summary'])

    def test_misconfiguration_requires_target_coverage_and_nonfailure_results(self):
        report = {'SchemaVersion': 2, 'Results': [{'Target': 'Dockerfile', 'Class': 'config',
                  'MisconfSummary': {'Successes': 8, 'Failures': 0, 'Exceptions': 0},
                  'Misconfigurations': []}]}
        self.assertEqual(validate_tool_report('trivy-config', report, ['Dockerfile'])['outcome'], 'pass')
        with self.assertRaises(SecurityDataError):
            validate_tool_report('trivy-config', report, ['Dockerfile', 'service/Dockerfile'])

    def test_secret_values_are_not_returned_and_unreadable_inputs_block(self):
        assignment = 'pass' + 'word'
        placeholder = 'this-is-a-fixture-password'
        (self.root / 'app.py').write_text(f'{assignment} = "{placeholder}"\n')
        with mock.patch('getzilla.security_tools.dispositions.Dispositions', autospec=True) as policy:
            policy.return_value.secret.return_value = None
            report = scan_secrets(self.root, ['app.py'], trusted_root=self.root)
        self.assertEqual(report['outcome'], 'finding')
        self.assertNotIn('this-is-a-fixture-password', json.dumps(report))
        blocked = scan_secrets(self.root, ['missing.py'], trusted_root=self.root)
        self.assertEqual(blocked['outcome'], 'blocked')

    def test_supported_source_encodings_keep_the_same_secret_finding(self):
        sentinel = 'only-public-test-content'
        assignment = 'pass' + 'word = ' + repr(sentinel) + '\n'
        for name, data in (
            ('app.py', ('# café\n' + assignment).encode()),
            ('app.py', ('# coding: latin-1\n# café\n' + assignment).encode('latin-1')),
            ('worker', ('#!/usr/bin/env python3\n# coding: latin-1\n# café\n' + assignment).encode('latin-1')),
            ('config.ps1', codecs.BOM_UTF16_LE + assignment.encode('utf-16-le')),
            ('config.ps1', codecs.BOM_UTF16_BE + assignment.encode('utf-16-be')),
            ('config.txt', codecs.BOM_UTF32_LE + assignment.encode('utf-32-le')),
        ):
            with self.subTest(name=name, digest=hashlib.sha256(data).hexdigest()):
                (self.root / name).write_bytes(data)
                if name in {'app.py', 'worker'}:
                    ast.parse(data)  # Parse the source bytes without executing the fixture.
                result = scan_secrets(self.root, [name], trusted_root=self.root)
                self.assertEqual(result['outcome'], 'finding')
                self.assertEqual([item['rule'] for item in result['findings']], ['generic-secret'])
                self.assertNotIn(sentinel, json.dumps(result))
                self.assertEqual(result['binary_inputs'], [])

    def test_normal_gate_secret_consumer_detects_supported_non_utf8_without_disclosing_value(self):
        from getzilla.verification import _secret_scan
        sentinel = 'public-source-fixture-value'
        assignment = 'api_key = ' + repr(sentinel) + '\n'
        for name, raw in (
            ('app.py', ('# coding: latin-1\n# café\n' + assignment).encode('latin-1')),
            ('config.ps1', codecs.BOM_UTF16_LE + assignment.encode('utf-16-le')),
            ('config.ps1', codecs.BOM_UTF16_BE + assignment.encode('utf-16-be')),
            ('config.txt', codecs.BOM_UTF32_LE + assignment.encode('utf-32-le')),
        ):
            with self.subTest(name=name, digest=hashlib.sha256(raw).hexdigest()):
                (self.root / name).write_bytes(raw)
                result = _secret_scan(self.root, [name])
                self.assertEqual(result.status, 'fail')
                findings = [item for item in result.details if item.get('code') == 'generic-secret']
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]['file_sha256'], hashlib.sha256(raw).hexdigest())
                self.assertNotIn(sentinel, json.dumps(result.to_dict()))

    def test_normal_gate_secret_consumer_distinguishes_valid_text_assets_and_unknown_binary(self):
        from getzilla.verification import _secret_scan
        valid = b'# coding: latin-1\n# caf\xe9\nprint(1)\n'
        pixel = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+mGz8AAAAASUVORK5CYII=')
        for name, raw, outcome in (('app.py', valid, 'pass'), ('pixel.png', pixel, 'pass'),
                                   ('impostor.py', pixel, 'fail'), ('unknown.bin', b'\0\xffdata', 'fail')):
            with self.subTest(name=name):
                (self.root / name).write_bytes(raw)
                result = _secret_scan(self.root, [name])
                self.assertEqual(result.status, outcome)
                if name == 'pixel.png':
                    self.assertTrue(any(item.get('code') == 'secret-binary-input' for item in result.details))

    def test_normal_gate_secret_consumer_retains_visible_ascii_in_wide_and_binary_inputs(self):
        from getzilla.verification import _secret_scan
        assignment = b'api_key = "public-binary-fixture-value"\n'
        for name, raw in (('wide.ps1', codecs.BOM_UTF16_LE + '# text\n'.encode('utf-16-le') + assignment),
                          ('pixel.gif', b'GIF89a\0\xff' + assignment)):
            with self.subTest(name=name):
                (self.root / name).write_bytes(raw)
                result = _secret_scan(self.root, [name])
                self.assertEqual(result.status, 'fail')
                self.assertTrue(any(item.get('code') == 'generic-secret' and 'byte_offset' in item
                                    for item in result.details))
                self.assertNotIn('public-binary-fixture-value', json.dumps(result.to_dict()))

    def test_normal_gate_secret_consumer_refuses_over_cap_instead_of_silent_skip(self):
        from getzilla.verification import _secret_scan
        (self.root / 'large.txt').write_bytes(b'x' * 2_000_001)
        result = _secret_scan(self.root, ['large.txt'])
        self.assertEqual(result.status, 'fail')
        self.assertTrue(any(item.get('code') == 'secret-input-unavailable' for item in result.details))

    def test_native_benchmark_exception_is_bound_to_content_and_path(self):
        from getzilla.verification import _secret_scan
        relative = security_tools._REVIEWED_BENCHMARK_PATH
        source = (Path(__file__).resolve().parents[1] / relative).read_bytes()
        destination = self.root / relative
        destination.parent.mkdir(parents=True)
        destination.write_bytes(source)
        self.assertEqual(_secret_scan(self.root, [relative]).status, 'pass')
        destination.write_bytes(source[:-1] + b'!')
        self.assertEqual(_secret_scan(self.root, [relative]).status, 'fail')
        (self.root / 'other.json').write_bytes(source)
        self.assertEqual(_secret_scan(self.root, ['other.json']).status, 'fail')

    def test_unknown_or_corrupt_source_blocks_without_requesting_a_custom_codec(self):
        requested = []

        def observe(name):
            requested.append(name)
            return None

        codecs.register(observe)
        self.addCleanup(codecs.unregister, observe)
        for name, data in (
            ('job.py', b'# coding: getzilla-probe-unknown\nprint(1)\n'),
            ('job.py', b'\x00# coding: latin-1\n\xff'),
            ('config.yaml', b'name: a\xff'),
            ('Dockerfile', b'\x00FROM scratch\n'),
            ('script', b'#!/bin/sh\n# \xff\n'),
            ('ambiguous.bin', b'\x00\xffdata'),
            ('impostor.png', b'\xffnot a PNG'),
            ('broken.ps1', codecs.BOM_UTF16_LE + b'\x00'),
        ):
            with self.subTest(name=name, digest=hashlib.sha256(data).hexdigest()):
                (self.root / name).write_bytes(data)
                result = scan_secrets(self.root, [name], trusted_root=self.root)
                self.assertEqual(result['outcome'], 'blocked')
                self.assertTrue(result['gaps'])
                self.assertEqual(result['binary_inputs'], [])
        self.assertNotIn('getzilla_probe_unknown', requested)

    def test_binary_asset_is_disclosed_while_known_source_cannot_use_its_signature(self):
        pixel = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+mGz8AAAAASUVORK5CYII=')
        for name, expected in [('pixel.png', 'pass'), ('module.py', 'blocked')]:
            with self.subTest(name=name):
                (self.root / name).write_bytes(pixel)
                result = scan_secrets(self.root, [name], trusted_root=self.root)
                self.assertEqual(result['outcome'], expected)
                if name == 'pixel.png':
                    self.assertEqual(result['binary_inputs'][0]['sha256'], hashlib.sha256(pixel).hexdigest())
                else:
                    self.assertFalse(result['binary_inputs'])

    def test_plain_text_with_asset_signature_still_gets_one_redacted_finding(self):
        sentinel = 'only-public-asset-fixture'
        assignment = 'pass' + 'word = ' + repr(sentinel) + '\n'
        for suffix, identifier in (('gif', 'GIF89a'), ('woff2', 'wOF2')):
            with self.subTest(suffix=suffix):
                name = 'source.' + suffix
                raw = (identifier + ' = 1\n' + assignment).encode()
                ast.parse(raw)
                (self.root / name).write_bytes(raw)
                result = scan_secrets(self.root, [name], trusted_root=self.root)
                self.assertEqual(result['outcome'], 'finding')
                self.assertEqual([f['rule'] for f in result['findings']], ['generic-secret'])
                self.assertFalse(result['binary_inputs'])
                self.assertNotIn(sentinel, json.dumps(result))

    def test_real_png_metadata_is_scanned_for_visible_patterns(self):
        def chunk(kind, content):
            return (struct.pack('>I', len(content)) + kind + content
                    + struct.pack('>I', zlib.crc32(kind + content)))

        header = struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0)
        sentinel = 'only-public-pixel-metadata'
        assignment = ('pass' + 'word = ' + repr(sentinel)).encode()
        for note, expected in ((b'pixel only', 'pass'), (assignment, 'finding')):
            with self.subTest(expected=expected):
                raw = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header) + chunk(b'tEXt', b'Comment\0' + note)
                       + chunk(b'IDAT', zlib.compress(b'\0\0\0\0')) + chunk(b'IEND', b''))
                (self.root / 'pixel.png').write_bytes(raw)
                result = scan_secrets(self.root, ['pixel.png'], trusted_root=self.root)
                self.assertEqual(result['outcome'], expected)
                self.assertEqual(len(result['findings']), int(expected == 'finding'))
                self.assertEqual(result['binary_inputs'][0]['sha256'], hashlib.sha256(raw).hexdigest())
                if expected == 'finding':
                    self.assertEqual(result['findings'][0]['byte_offset'], raw.index(assignment))
                self.assertNotIn(sentinel, json.dumps(result))

    def test_visible_bytes_in_unknown_source_and_wide_text_are_not_lost(self):
        sentinel = 'only-public-visible-byte-fixture'
        assignment = ('pass' + 'word = ' + repr(sentinel)).encode()
        wide = codecs.BOM_UTF16_LE + '# text\n'.encode('utf-16-le') + assignment
        wide += b' ' * (len(wide) % 2)
        for raw, expected in ((b'\x00\xff\n' + assignment, 'blocked'), (wide, 'finding')):
            with self.subTest(expected=expected):
                (self.root / 'metadata.txt').write_bytes(raw)
                result = scan_secrets(self.root, ['metadata.txt'], trusted_root=self.root)
                self.assertEqual(result['outcome'], expected)
                self.assertEqual([f['rule'] for f in result['findings']], ['generic-secret'])
                self.assertEqual(result['findings'][0]['byte_offset'], raw.index(assignment))
                self.assertEqual(bool(result['gaps']), expected == 'blocked')
                self.assertNotIn(sentinel, json.dumps(result))


if __name__ == '__main__':
    unittest.main()
