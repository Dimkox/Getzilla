from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from getzilla.expanded_security import known_vulnerability_check, known_vulnerability_report, run_checks, security_obligations, validate_data_source
from getzilla.security_data import SecurityDataError, osv_coverage, publish_snapshot
from getzilla.security_intelligence import validate_epss, validate_kev
from tests.test_security_intelligence import epss_payload, kev_payload

NOW = datetime(2026, 11, 3, 0, tzinfo=timezone.utc)


@contextmanager
def _fixture_database_environment():
    previous = {key: os.environ.pop(key, None) for key in
                ('GETZILLA_SECURITY_DB', 'GETZILLA_OSV_DB', 'GETZILLA_OSV_ONLINE')}
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class ExpandedSecurityTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(_fixture_database_environment())
        directory = tempfile.TemporaryDirectory(prefix='expanded-security-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / '.getzilla/runtime/security-data'

    def feed(self, name, payload, coverage):
        return publish_snapshot(self.db, name, payload,
                                acquisition={'last_verified_sync_utc': NOW.isoformat(), 'retrieval_kind': 'download'},
                                coverage=coverage, now=NOW)

    def osv(self, *, identifier='GHSA-fixture', aliases=None):
        record = {'id': identifier, 'modified': '2026-11-01T00:00:00Z', 'aliases': aliases or [],
                  'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'sample'}, 'versions': ['1.0.0']}]}
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as bundle:
            bundle.writestr(identifier + '.json', json.dumps(record))
        payload = out.getvalue()
        self.feed('osv:PyPI', payload, osv_coverage(payload, 'PyPI'))

    def test_complete_no_objects_has_structured_na_but_unknown_inventory_is_required(self):
        (self.root / 'readme.md').write_text('fixture')
        checks = {item['name']: item for item in run_checks(self.root, now=NOW)}
        self.assertEqual(checks['security-inventory']['status'], 'pass')
        self.assertEqual(checks['security-licenses']['details'][0]['outcome'], 'not_applicable')
        (self.root / 'requirements.txt').write_text('unresolved>=1\n')
        obligations = {item['check_id']: item for item in security_obligations(self.root, now=NOW)}
        # License review is a product decision; an unknown inventory keeps every data check required.
        self.assertTrue(all(item['applicability'] == 'required' for name, item in obligations.items()
                            if name != 'security-licenses'))
        self.assertEqual((obligations['security-licenses']['applicability'], obligations['security-licenses']['reason']),
                         ('not_applicable', 'license-review-not-required'))

    def test_license_review_waiver_is_one_policy_switch_and_keeps_other_gates(self):
        from unittest import mock
        from getzilla import security_license_contracts as contracts
        (self.root / 'requirements.txt').write_text('unresolved>=1' + chr(10))
        waived = {item['check_id']: item for item in security_obligations(self.root, now=NOW)}['security-licenses']
        self.assertEqual((waived['applicability'], waived['reason'], waived['data_sources']),
                         ('not_applicable', 'license-review-not-required', []))
        checks = {item['name']: item for item in run_checks(self.root, now=NOW)}
        waived = checks['security-licenses']
        self.assertEqual(waived['status'], 'skip')
        self.assertEqual(waived['details'][0]['applicability_evidence']['reason'], 'license-review-not-required')
        self.assertIn('not required by the product policy', waived['summary'])
        self.assertEqual(checks['security-inventory']['status'], 'fail')
        with mock.patch.object(contracts, 'LICENSE_REVIEW_REQUIRED', True):
            required = {item['check_id']: item for item in security_obligations(self.root, now=NOW)}['security-licenses']
            self.assertEqual(required['applicability'], 'required')
            strict = {item['name']: item for item in run_checks(self.root, now=NOW)}['security-licenses']
            self.assertEqual((strict['status'], strict['details'][0]['outcome']), ('fail', 'blocked'))

    def test_standalone_pr_osv_requires_lockfile_evidence_independently_of_images(self):
        from getzilla.expanded_security import lockfile_check, lockfile_obligation

        config = self.root / '.getzilla/config'
        config.mkdir(parents=True)
        (config / 'ci-images.json').write_text(json.dumps({
            'schema_version': 1, 'platform': 'linux/amd64', 'postgres': {'reference': 'postgres:latest'}}))
        req = self.root / 'requirements.txt'
        self.assertEqual(lockfile_check(self.root)['status'], 'skip')
        req.write_text('sample==1.0.0\n')
        self.assertEqual(lockfile_obligation(self.root)['applicability'], 'required')
        self.assertEqual(lockfile_check(self.root)['status'], 'fail')
        with mock.patch(__name__ + '.NOW', datetime.now(timezone.utc)):
            self.osv()
        result = lockfile_check(self.root)
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['details'][0]['outcome'], 'pass')
        # An advisory without a fixed version is a third-party deferral, reported by id.
        self.assertEqual(result['details'][0]['findings'], [])
        self.assertEqual([hit['id'] for hit in result['details'][0]['accepted']], ['GHSA-fixture'])
        req.write_text('sample==2.0.0\n')
        plan = lockfile_obligation(self.root)
        result = lockfile_check(self.root)
        self.assertEqual(result['status'], 'pass', result['summary'])
        detail = result['details'][0]
        self.assertEqual(detail['inventory_sha256'], plan['evidence']['inventory_sha256'])
        self.assertEqual(detail['data_sources'], plan['data_sources'])
        self.assertTrue(validate_data_source(plan['data_sources'][0], root=self.root))
        self.assertEqual(known_vulnerability_check(self.root)['status'], 'fail')

    def test_fresh_acquisition_does_not_hide_old_epss_prediction_or_bad_kev_count(self):
        (self.root / 'requirements.txt').write_text('sample==1.0.0\n')
        self.osv()
        old_epss = epss_payload('2026-10-30')
        coverage = {'scopes': ['CVE'], 'complete': True, 'record_count': 1, 'schema': 'first-epss-csv-v1'}
        self.feed('epss', old_epss, coverage)
        self.feed('kev', kev_payload(count=2), {'scopes': ['CVE'], 'complete': True, 'record_count': 2, 'schema': 'cisa-kev-v1'})
        checks = {item['name']: item for item in run_checks(self.root, now=NOW)}
        self.assertEqual(checks['security-epss']['status'], 'fail')
        self.assertEqual(checks['security-kev']['status'], 'fail')

    def test_kev_and_malicious_hits_are_not_accepted_by_an_old_generic_waiver(self):
        (self.root / 'requirements.txt').write_text('sample==1.0.0\n')
        config = self.root / '.getzilla/config'
        config.mkdir(parents=True)
        (config / 'known-vulnerabilities.json').write_text(json.dumps({'accept': [
            {'id': 'MAL-2026-fixture', 'reason': 'old generic waiver', 'expires': '2026-12-01'}]}))
        self.osv(identifier='MAL-2026-fixture', aliases=['CVE-2026-12345'])
        self.feed('kev', kev_payload(), validate_kev(kev_payload(), now=NOW)['coverage'])
        self.feed('epss', epss_payload(), validate_epss(epss_payload(), now=NOW)['coverage'])
        checks = {item['name']: item for item in run_checks(self.root, now=NOW)}
        self.assertEqual(checks['security-kev']['status'], 'fail')
        self.assertEqual(checks['security-malicious-packages']['status'], 'fail')
        sources = checks['security-kev']['details'][0]['data_sources']
        self.assertEqual({item['source_id'] for item in sources}, {'kev', 'osv:PyPI'})
        plan = next(item for item in security_obligations(self.root, now=NOW) if item['check_id'] == 'security-kev')
        self.assertEqual(sources, plan['data_sources'])

    def test_final_consumption_rechecks_exact_source_and_clock(self):
        (self.root / 'requirements.txt').write_text('sample==1.0.0\n')
        self.feed('kev', kev_payload(), validate_kev(kev_payload(), now=NOW)['coverage'])
        obligations = security_obligations(self.root, now=NOW)
        descriptor = next(item for item in obligations if item['check_id'] == 'security-kev')['data_sources'][0]
        self.assertTrue(validate_data_source(descriptor, root=self.root, now=NOW + timedelta(hours=72)))
        with self.assertRaises(SecurityDataError):
            validate_data_source(descriptor, root=self.root, now=NOW + timedelta(hours=72, seconds=1))
        changed = json.loads(kev_payload())
        changed['catalogVersion'] = 'replacement'
        self.feed('kev', json.dumps(changed).encode(), validate_kev(kev_payload(), now=NOW)['coverage'])
        with self.assertRaises(SecurityDataError):
            validate_data_source(descriptor, root=self.root, now=NOW)

    def test_missing_feed_has_an_explicit_plan_obligation_and_cannot_validate(self):
        (self.root / 'requirements.txt').write_text('sample==1.0.0\n')
        obligation = next(item for item in security_obligations(self.root, now=NOW) if item['check_id'] == 'security-epss')
        self.assertEqual(obligation['applicability'], 'required')
        self.assertTrue(obligation['data_sources'][0]['unavailable'])
        with self.assertRaises(SecurityDataError):
            validate_data_source(obligation['data_sources'][0], root=self.root, now=NOW)

    def test_qualifying_vulnerability_scan_never_treats_unresolved_inventory_as_clean(self):
        (self.root / 'requirements.txt').write_text('other>=1\n')
        with mock.patch.dict('os.environ', {'GETZILLA_OSV_ONLINE': '1'}):
            report = known_vulnerability_report(self.root, now=NOW)
        self.assertEqual(report['status'], 'fail')
        self.assertEqual(report['reason_code'], 'inventory-incomplete')

    @unittest.skipUnless(os.name == 'posix', 'qualified descriptor snapshot backend')
    def test_configured_database_alias_does_not_erase_the_snapshot_boundary(self):
        (self.root / 'requirements.txt').write_text('sample==2.0.0\n')
        self.osv()
        self.assertEqual(known_vulnerability_report(self.root, now=NOW)['status'], 'pass')
        physical = next(item for item in security_obligations(self.root, now=NOW)
                        if item['check_id'] == 'known-vulnerabilities')['data_sources'][0]
        alias = self.root / 'database-alias'
        alias.symlink_to(self.db, target_is_directory=True)
        environment = {'GETZILLA_SECURITY_DB': str(alias)}
        report = known_vulnerability_report(self.root, environ=environment, now=NOW)
        self.assertEqual(report['status'], 'fail')
        self.assertEqual(report['reason_code'], 'data-unavailable')
        with self.assertRaises(SecurityDataError):
            validate_data_source(physical, root=self.root, environ=environment, now=NOW)

    def test_checker_retains_all_findings_and_source_proof(self):
        (self.root / 'requirements.txt').write_text('sample==1.0.0\n')
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            for index in range(205):
                identifier = f'GHSA-fixture-{index}'
                archive.writestr(identifier + '.json', json.dumps({
                    'id': identifier, 'modified': '2026-11-01T00:00:00Z',
                    'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'sample'}, 'versions': ['1.0.0'],
                   'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2.0.0'}]}]}]}))
        payload = out.getvalue()
        self.feed('osv:PyPI', payload, osv_coverage(payload, 'PyPI'))
        result = known_vulnerability_check(self.root, now=NOW)
        self.assertEqual(result['status'], 'fail')
        structured = result['details'][0]
        self.assertEqual(structured['family'], 'vulnerabilities')
        self.assertEqual(len(structured['findings']), 205)
        planned = next(item for item in security_obligations(self.root, now=NOW)
                       if item['check_id'] == result['name'])
        self.assertEqual(structured['data_sources'], planned['data_sources'])
        self.assertTrue(validate_data_source(structured['data_sources'][0], root=self.root, now=NOW))

    @unittest.skipUnless(os.name == 'posix', 'qualified descriptor snapshot backend')
    def test_isolated_cli_preserves_named_database_path_for_the_real_reader(self):
        from getzilla.security_cli import evaluate
        (self.root / 'requirements.txt').write_text('sample==2.0.0\n')
        self.osv()
        alias = self.root / 'database-alias'
        alias.symlink_to(self.db, target_is_directory=True)
        source = {'head_sha': 'a' * 40, 'tree_sha': 'b' * 40, 'checker_sha': 'c' * 40,
                  'checker_tree_sha': 'd' * 40, 'candidate_clean': True, 'checker_clean': True,
                  'same_project': True}
        # Only Git identity is a fixture; inventory, snapshot readers and all
        # selected local producers execute normally. This creates no receipt.
        with mock.patch('getzilla.security_cli.source_binding', return_value=source):
            report = evaluate(self.root, alias, self.root / 'artifacts', self.root / 'tools', now=NOW)
        known = next(item for item in report['checks'] if item['name'] == 'known-vulnerabilities')
        self.assertEqual(known['status'], 'fail')
        self.assertEqual(known['details'][0]['outcome'], 'blocked')


    def test_native_verifier_retains_findings_beyond_its_display_limit_and_source_proof(self):
        from getzilla.verification import _known_vulnerabilities
        (self.root / 'requirements.txt').write_text('sample==1.0.0\n')
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            for index in range(205):
                identifier = f'GHSA-fixture-{index}'
                archive.writestr(identifier + '.json', json.dumps({
                    'id': identifier, 'modified': '2026-11-01T00:00:00Z',
                    'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'sample'}, 'versions': ['1.0.0'],
                   'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2.0.0'}]}]}]}))
        payload = out.getvalue()
        self.feed('osv:PyPI', payload, osv_coverage(payload, 'PyPI'))
        with mock.patch('getzilla.expanded_security._clock', return_value=NOW):
            result = _known_vulnerabilities(self.root)
        self.assertEqual(result.status, 'fail')
        structured = result.details[0]
        self.assertEqual(structured['family'], 'vulnerabilities')
        self.assertEqual(len(structured['findings']), 205)
        self.assertEqual(len(result.details[1:]), 200)
        planned = next(item for item in security_obligations(self.root, now=NOW)
                       if item['check_id'] == result.name)
        self.assertEqual(structured['data_sources'], planned['data_sources'])
        self.assertTrue(validate_data_source(structured['data_sources'][0], root=self.root, now=NOW))

    def test_artifact_version_key_reads_the_legacy_rc_spelling_like_the_range_reader(self):
        from getzilla import known_vulns, security_artifacts
        for spelling in ('0.6c1', '0.6C02', '1!1.2.0c02.post3.dev4', '0.6rc1+local.c1', 'v1.6.1'):
            with self.subTest(spelling=spelling):
                self.assertEqual(security_artifacts._pypi_key(spelling), known_vulns._pypi_key(spelling))
        key = security_artifacts._pypi_key
        self.assertLess(key('0.6b1'), key('0.6c1'))
        self.assertLess(key('0.6c1'), key('0.6'))
        self.assertEqual(key('0.6c1'), key('0.6rc1'))
        self.assertEqual(key('v1.6.1'), key('1.6.1'))
        for unsupported in ('0.6q1', '0.6cc1', ' 0.6c1', '0.6c1extra'):
            with self.subTest(unsupported=unsupported), self.assertRaises(security_artifacts.VulnerabilityError):
                key(unsupported)


class ExpandedSecurityEnvironmentTests(unittest.TestCase):
    def test_fixture_setup_isolates_selector_paths_and_restores_environment(self):
        from getzilla.expanded_security import _database
        with tempfile.TemporaryDirectory(prefix='expanded-owned-selectors-') as directory:
            outer = {
                'GETZILLA_SECURITY_DB': str(Path(directory) / 'security-db'),
                'GETZILLA_OSV_DB': str(Path(directory) / 'osv-db'),
                'GETZILLA_OSV_ONLINE': '1',
            }
            with mock.patch.dict(os.environ, outer):
                fixture = ExpandedSecurityTests('test_configured_database_alias_does_not_erase_the_snapshot_boundary')
                try:
                    fixture.setUp()
                    self.assertEqual(_database(fixture.root), fixture.db)
                    self.assertTrue(all(key not in os.environ for key in outer))
                    explicit = {'GETZILLA_SECURITY_DB': outer['GETZILLA_SECURITY_DB'],
                                'GETZILLA_OSV_DB': str(fixture.db)}
                    self.assertEqual(_database(fixture.root, explicit), Path(outer['GETZILLA_SECURITY_DB']))
                    self.assertEqual(_database(fixture.root, {'GETZILLA_OSV_DB': str(fixture.db)}), fixture.db)
                finally:
                    self.assertTrue(fixture.doCleanups())
                self.assertEqual({key: os.environ.get(key) for key in outer}, outer)


if __name__ == '__main__':
    unittest.main()
