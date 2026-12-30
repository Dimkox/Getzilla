"""Owner rule of 2026-12-30: a finding whose fix depends on a third party is marked and
deferred for three weeks; it does not stop the factory. A fixable finding still gates."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla import expanded_security, security_cli, security_osv_snapshot  # noqa: E402
from getzilla import known_vulns as KV  # noqa: E402
from getzilla.security_data import DEFERRAL_DAYS, DEFERRAL_REASON, SecurityDataError  # noqa: E402
from getzilla.security_data import deferral_records, resolve_findings, third_party_deferral  # noqa: E402
from tests.test_known_vulns import _mirror, _repo  # noqa: E402

TODAY = date(2026, 12, 30)
NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)
EXPIRY = '2027-01-20'


def seen(days):
    """The first-seen date of a record written the given number of days before TODAY."""
    return (TODAY - timedelta(days=days)).isoformat()


def unfixed(identifier='GHSA-unfixed', aliases=(), fixed=()):
    return {'ecosystem': 'PyPI', 'package': 'sample', 'version': '1.0.0', 'manifest': 'requirements.txt',
            'id': identifier, 'aliases': list(aliases), 'summary': '', 'severity': 'LOW', 'fixed': list(fixed),
            'accepted_until': None, 'raw_aliases': list(aliases)}


UNFIXED_ADVISORY = {'id': 'GHSA-unfixed', 'modified': '2026-12-01T00:00:00Z', 'aliases': [],
                    'summary': 'sample advisory without a fixed version',
                    'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'sample'}, 'versions': ['1.0.0']}]}


class DeferralDateTests(unittest.TestCase):
    def test_a_new_finding_is_deferred_from_today_and_reported_for_the_record(self):
        self.assertEqual(third_party_deferral('CVE-2026-1000', {}, TODAY), (EXPIRY, 'new'))

    def test_a_record_grants_three_weeks_from_its_first_seen_date(self):
        self.assertEqual(DEFERRAL_DAYS, 21)
        self.assertEqual(third_party_deferral('CVE-2026-1000', {'CVE-2026-1000': seen(10)}, TODAY),
                         ('2027-01-10', 'recorded'))
        self.assertEqual(third_party_deferral('CVE-2026-1000', {'CVE-2026-1000': seen(21)}, TODAY),
                         (TODAY.isoformat(), 'recorded'))
        self.assertEqual(third_party_deferral('CVE-2026-1000', {'CVE-2026-1000': seen(22)}, TODAY), (None, 'expired'))

    def test_a_record_dated_in_the_future_is_refused(self):
        with self.assertRaises(SecurityDataError):
            third_party_deferral('CVE-2026-1000', {'CVE-2026-1000': seen(-1)}, TODAY)


class ResolveTests(unittest.TestCase):
    def test_a_fixable_finding_stays_open_and_an_accept_entry_wins(self):
        fixable = unfixed('GHSA-fixable', fixed=['2.0.0'])
        open_rows, accepted_rows, records = resolve_findings(
            [fixable, unfixed()], {'GHSA-unfixed': '2027-02-01'}, {'GHSA-unfixed': seen(3)}, TODAY,
            third_party=lambda row: not row['fixed'])
        self.assertEqual(open_rows, [fixable])
        self.assertEqual(accepted_rows, [{**unfixed(), 'accepted_until': '2027-02-01'}])
        self.assertEqual(records, [])

    def test_an_unfixed_finding_without_a_record_is_deferred_and_named_for_the_record(self):
        open_rows, accepted_rows, records = resolve_findings([unfixed()], {}, {}, TODAY, third_party=lambda row: True)
        self.assertEqual(open_rows, [])
        self.assertEqual(accepted_rows, [{**unfixed(), 'accepted_until': EXPIRY}])
        self.assertEqual(records, [{'id': 'GHSA-unfixed', 'first_seen': TODAY.isoformat(), 'reason': DEFERRAL_REASON}])

    def test_one_record_is_reported_per_id_however_many_rows_carry_it(self):
        rows = [unfixed(), {**unfixed(), 'manifest': 'other.lock'}, unfixed('GHSA-other')]
        open_rows, accepted_rows, records = resolve_findings(rows, {}, {}, TODAY, third_party=lambda row: True)
        self.assertEqual((len(open_rows), len(accepted_rows)), (0, 3))
        self.assertEqual([record['id'] for record in records], ['GHSA-unfixed', 'GHSA-other'])
        deferral_records({'deferrals': records}, 'policy')

    def test_an_expired_record_leaves_the_finding_open(self):
        open_rows, accepted_rows, records = resolve_findings([unfixed()], {}, {'GHSA-unfixed': seen(40)}, TODAY,
                                                             third_party=lambda row: True)
        self.assertEqual((open_rows, accepted_rows, records), ([unfixed()], [], []))

    def test_a_record_under_an_alias_defers_the_finding_and_wins_over_a_new_record(self):
        row = unfixed(aliases=['CVE-2026-1000'])
        recorded = {'CVE-2026-1000': seen(5)}
        open_rows, accepted_rows, records = resolve_findings([row], {}, recorded, TODAY, third_party=lambda row: True)
        self.assertEqual((open_rows, records), ([], []))
        self.assertEqual(accepted_rows[0]['accepted_until'], (TODAY + timedelta(days=16)).isoformat())
        both = {**recorded, 'GHSA-unfixed': seen(40)}
        open_rows, accepted_rows, records = resolve_findings([row], {}, both, TODAY, third_party=lambda row: True)
        self.assertEqual((open_rows, records), ([], []))
        self.assertEqual(accepted_rows[0]['accepted_until'], (TODAY + timedelta(days=16)).isoformat())


class PolicyRecordTests(unittest.TestCase):
    RECORD = {'id': 'CVE-2026-1000', 'reason': 'base image of a third party', 'first_seen': '2026-12-30'}

    def test_records_carry_an_id_a_reason_and_a_first_seen_date(self):
        self.assertEqual(deferral_records({'deferrals': [self.RECORD]}, 'policy'), {'CVE-2026-1000': '2026-12-30'})
        self.assertEqual(deferral_records({}, 'policy'), {})
        for bad in ('list', [{'id': 'X', 'reason': 'r'}], [{'id': 'X', 'reason': ' ', 'first_seen': '2026-12-30'}],
                     [{'id': 'X', 'reason': 'r', 'first_seen': 'soon'}],
                     [{'id': 'X', 'reason': 'r', 'first_seen': '2026-12-30'}, {'id': 'X', 'reason': 'r', 'first_seen': '2026-12-29'}]):
            with self.subTest(bad=bad), self.assertRaises(SecurityDataError):
                deferral_records({'deferrals': bad}, 'policy')

    def test_both_policy_loaders_return_the_records_and_nothing_without_a_file(self):
        tmp, root = _repo({KV.CONFIG_PATH: json.dumps({'deferrals': [self.RECORD]})})
        with tmp:
            self.assertEqual(KV.load_config(root)['deferrals'], {'CVE-2026-1000': '2026-12-30'})
            self.assertEqual(security_osv_snapshot.load_config(root)['deferrals'], {'CVE-2026-1000': '2026-12-30'})
            # The loaded policy is hashed into the inventory witness: it stays plain data.
            json.dumps(KV.load_config(root))
        bare, empty = _repo({'README.md': 'x'})
        with bare:
            self.assertEqual(KV.load_config(empty)['deferrals'], {})
            self.assertEqual(security_osv_snapshot.load_config(empty)['deferrals'], {})

    def test_an_invalid_record_is_refused_by_both_loaders(self):
        for config in ({'deferrals': 'list'}, {'deferrals': [{'id': 'X', 'reason': 'r'}]}):
            tmp, root = _repo({KV.CONFIG_PATH: json.dumps(config)})
            with tmp, self.subTest(config=config):
                with self.assertRaises(KV.VulnerabilityError):
                    KV.load_config(root)
                with self.assertRaises(security_osv_snapshot.VulnerabilityError):
                    security_osv_snapshot.load_config(root)


class DependencyScanTests(unittest.TestCase):
    def scan(self, files, today):
        tmp, root = _repo(files)
        with tmp, tempfile.TemporaryDirectory() as db:
            _mirror(Path(db), 'PyPI', [UNFIXED_ADVISORY])
            return KV.scan(root, environ={'GETZILLA_OSV_DB': db}, today=today)

    def test_an_unfixed_advisory_passes_with_a_mark_and_a_record_to_add(self):
        report = self.scan({'requirements.txt': 'sample==1.0.0\n'}, TODAY)
        self.assertEqual(report['status'], 'pass')
        self.assertEqual(report['findings'], [])
        self.assertEqual(report['accepted'][0]['accepted_until'], EXPIRY)
        self.assertEqual(report['deferrals'], [{'id': 'GHSA-unfixed', 'first_seen': TODAY.isoformat(),
                                                'reason': DEFERRAL_REASON}])
        self.assertIn('1 third-party deferrals to record', report['summary'])

    def test_a_record_keeps_the_advisory_deferred_until_three_weeks_after_its_first_seen_date(self):
        record = {'id': 'GHSA-unfixed', 'reason': 'unfixed upstream', 'first_seen': '2026-12-23'}
        files = {'requirements.txt': 'sample==1.0.0\n', KV.CONFIG_PATH: json.dumps({'deferrals': [record]})}
        inside = self.scan(files, date(2027, 1, 13))
        after = self.scan(files, date(2027, 1, 14))
        self.assertEqual(inside['status'], 'pass')
        self.assertEqual(inside['accepted'][0]['accepted_until'], '2027-01-13')
        self.assertEqual(inside['deferrals'], [])
        self.assertEqual(after['status'], 'fail')
        self.assertEqual([item['id'] for item in after['findings']], ['GHSA-unfixed'])


class QualifyingScanTests(unittest.TestCase):
    def setUp(self):
        from tests.test_expanded_security import _fixture_database_environment
        self.enterContext(_fixture_database_environment())
        directory = tempfile.TemporaryDirectory(prefix='expanded-deferral-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'requirements.txt').write_text('sample==1.0.0\n')

    def publish(self):
        from getzilla.security_data import osv_coverage, publish_snapshot
        content = io.BytesIO()
        with zipfile.ZipFile(content, 'w') as bundle:
            bundle.writestr('GHSA-unfixed.json', json.dumps(UNFIXED_ADVISORY))
        payload = content.getvalue()
        publish_snapshot(self.root / '.getzilla/runtime/security-data', 'osv:PyPI', payload,
                         acquisition={'last_verified_sync_utc': NOW.isoformat(), 'retrieval_kind': 'download'},
                         coverage=osv_coverage(payload, 'PyPI'), now=NOW)

    def test_an_unfixed_advisory_is_a_marked_exception_of_the_qualifying_scan(self):
        self.publish()
        report = expanded_security.known_vulnerability_report(self.root, now=NOW)
        self.assertEqual(report['status'], 'pass', report['summary'])
        self.assertEqual(report['findings'], [])
        self.assertEqual(report['accepted'][0]['accepted_until'], EXPIRY)
        self.assertEqual([item['id'] for item in report['deferrals']], ['GHSA-unfixed'])
        result = expanded_security.known_vulnerability_check(self.root, now=NOW)
        self.assertEqual(result['status'], 'pass')
        detail = result['details'][0]
        self.assertTrue(security_cli._detail_consistent('known-vulnerabilities', detail,
                                                        detail['inventory_sha256'], detail['policy_sha256'], NOW))
        stale = json.loads(json.dumps(detail))
        stale['accepted'][0]['accepted_until'] = (NOW.date() - timedelta(days=1)).isoformat()
        self.assertFalse(security_cli._detail_consistent('known-vulnerabilities', stale,
                                                         stale['inventory_sha256'], stale['policy_sha256'], NOW))


if __name__ == '__main__':
    unittest.main()
