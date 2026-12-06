"""Throwaway GZDEV-336 scaffolding tests: check review marks and the local age report.

The ten-day rule (GZDEV-336, owner decision): every gate, CI and live check has an
owner and a review date; a check that caught nothing within 10 days given enough
runs is a removal candidate; security scanners are insurance and stay unless the
owner decides otherwise. This suite only exercises the read-only inventory:
nothing here removes or disables a check.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla.ci_evidence import check_age_report, load_check_review_marks

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)


def event(sequence: int, step: str, state: str, utc: str, *, outcome: str | None = None,
          invocation: int = 2) -> dict:
    row = {'actor': 'controller', 'actor_attempt': 1, 'elapsed_ns': 1, 'invocation': invocation,
           'pid': 1, 'run_id': 'run', 'sequence': sequence, 'stage': 'check', 'state': state,
           'step': step, 'utc': utc, 'version': 1}
    if outcome is not None:
        row['outcome'] = outcome
    return row


class MarkFixtures(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write_marks(self, checks: list[dict], pending: list[dict] | None = None) -> None:
        target = self.root / '.getzilla' / 'check-review.json'
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {'schema_version': 1, 'checks': checks, 'pending_decisions': pending or []}
        target.write_text(json.dumps(payload) + '\n', encoding='utf-8')

    def write_history(self, runs: dict[str, list[dict]]) -> None:
        for run_id, rows in runs.items():
            run_dir = self.root / '.getzilla' / 'runtime' / 'verification-history' / run_id
            run_dir.mkdir(parents=True, exist_ok=True)
            lines = ''.join(json.dumps(row) + '\n' for row in rows)
            (run_dir / 'controller-0.jsonl').write_text(lines, encoding='utf-8')

    @staticmethod
    def mark(name: str, **extra: str) -> dict:
        row = {'name': name, 'owner': 'getzilla', 'review_date': '2026-12-16',
               'catches': f'{name} findings'}
        row.update(extra)
        return row


class AgeReportTests(MarkFixtures):
    def test_counts_runs_firings_and_median_durations(self) -> None:
        self.write_marks([self.mark('alpha'), self.mark('beta')])
        self.write_history({
            'run1': [event(1, 'alpha', 'start', '2026-12-10T08:00:00.000+00:00'),
                     event(2, 'alpha', 'end', '2026-12-10T08:00:02.000+00:00', outcome='pass'),
                     event(3, 'alpha', 'start', '2026-12-11T08:00:00.000+00:00'),
                     event(4, 'alpha', 'end', '2026-12-11T08:00:04.000+00:00', outcome='fail'),
                     event(5, 'beta', 'start', '2026-12-11T09:00:00.000+00:00'),
                     event(6, 'beta', 'end', '2026-12-11T09:00:00.500+00:00', outcome='pass')],
        })
        report = check_age_report(self.root, now=NOW)
        alpha = report['checks']['alpha']
        self.assertEqual(alpha['runs'], 2)
        self.assertEqual(alpha['failed'], 1)
        self.assertEqual(alpha['passed'], 1)
        self.assertEqual(alpha['median_seconds'], 3.0)
        self.assertEqual(alpha['review_state'], 'ok')
        self.assertEqual(report['checks']['beta']['median_seconds'], 0.5)
        self.assertEqual(report['removal_candidates'], [])

    def test_events_outside_the_window_are_excluded(self) -> None:
        self.write_marks([self.mark('alpha')])
        self.write_history({
            'run1': [event(1, 'alpha', 'start', '2026-12-01T08:00:00.000+00:00'),
                     event(2, 'alpha', 'end', '2026-12-01T08:00:02.000+00:00', outcome='fail'),
                     event(3, 'alpha', 'start', '2026-12-10T08:00:00.000+00:00'),
                     event(4, 'alpha', 'end', '2026-12-10T08:00:01.000+00:00', outcome='pass')],
        })
        report = check_age_report(self.root, now=NOW, window_days=10)
        alpha = report['checks']['alpha']
        self.assertEqual(alpha['runs'], 1)
        self.assertEqual(alpha['failed'], 0)
        self.assertEqual(alpha['last_seen'], '2026-12-10T08:00:01.000+00:00')

    def test_zero_firing_check_becomes_a_candidate_only_with_enough_runs(self) -> None:
        self.write_marks([self.mark('gamma'), self.mark('delta')])
        self.write_history({
            'run1': [event(1, 'gamma', 'start', '2026-12-10T08:00:00.000+00:00'),
                     event(2, 'gamma', 'end', '2026-12-10T08:00:01.000+00:00', outcome='pass'),
                     event(3, 'gamma', 'start', '2026-12-11T08:00:00.000+00:00'),
                     event(4, 'gamma', 'end', '2026-12-11T08:00:01.000+00:00', outcome='pass'),
                     event(5, 'gamma', 'start', '2026-12-12T08:00:00.000+00:00'),
                     event(6, 'gamma', 'end', '2026-12-12T08:00:01.000+00:00', outcome='pass'),
                     event(7, 'delta', 'start', '2026-12-12T08:00:00.000+00:00'),
                     event(8, 'delta', 'end', '2026-12-12T08:00:01.000+00:00', outcome='pass')],
        })
        report = check_age_report(self.root, now=NOW, min_runs=3)
        self.assertEqual(report['removal_candidates'], ['gamma'])
        report_sparse = check_age_report(self.root, now=NOW, min_runs=4)
        self.assertEqual(report_sparse['removal_candidates'], [])

    def test_security_scanners_are_insurance_and_never_candidates(self) -> None:
        self.write_marks([self.mark('bandit', exception='security-scanner')])
        self.write_history({
            'run1': [event(1, 'bandit', 'start', '2026-12-10T08:00:00.000+00:00'),
                     event(2, 'bandit', 'end', '2026-12-10T08:00:01.000+00:00', outcome='pass'),
                     event(3, 'bandit', 'start', '2026-12-11T08:00:00.000+00:00'),
                     event(4, 'bandit', 'end', '2026-12-11T08:00:01.000+00:00', outcome='pass'),
                     event(5, 'bandit', 'start', '2026-12-12T08:00:00.000+00:00'),
                     event(6, 'bandit', 'end', '2026-12-12T08:00:01.000+00:00', outcome='pass')],
        })
        report = check_age_report(self.root, now=NOW, min_runs=3)
        self.assertEqual(report['removal_candidates'], [])
        self.assertEqual(report['insurance'], ['bandit'])

    def test_unmarked_checks_are_listed_and_treated_as_candidates(self) -> None:
        self.write_marks([])
        self.write_history({
            'run1': [event(1, 'unmarked', 'start', '2026-12-10T08:00:00.000+00:00'),
                     event(2, 'unmarked', 'end', '2026-12-10T08:00:01.000+00:00', outcome='pass'),
                     event(3, 'unmarked', 'start', '2026-12-11T08:00:00.000+00:00'),
                     event(4, 'unmarked', 'end', '2026-12-11T08:00:01.000+00:00', outcome='pass'),
                     event(5, 'unmarked', 'start', '2026-12-12T08:00:00.000+00:00'),
                     event(6, 'unmarked', 'end', '2026-12-12T08:00:01.000+00:00', outcome='pass')],
        })
        report = check_age_report(self.root, now=NOW, min_runs=3)
        self.assertEqual(report['unmarked_checks'], ['unmarked'])
        self.assertEqual(report['checks']['unmarked']['review_state'], 'unmarked')
        self.assertEqual(report['removal_candidates'], ['unmarked'])

    def test_stale_marks_and_due_pending_decisions_are_listed(self) -> None:
        self.write_marks([self.mark('alpha', review_date='2026-12-01')],
                         pending=[{'id': 'GH-728', 'created': '2026-12-02',
                                   'review_date': '2026-12-12', 'source': 'GH-728'}])
        self.write_history({})
        report = check_age_report(self.root, now=NOW)
        self.assertEqual(report['stale_marks'], ['alpha'])
        self.assertEqual(report['due_pending_decisions'], ['GH-728'])

    def test_report_is_read_only(self) -> None:
        self.write_marks([self.mark('alpha')])
        self.write_history({
            'run1': [event(1, 'alpha', 'start', '2026-12-10T08:00:00.000+00:00'),
                     event(2, 'alpha', 'end', '2026-12-10T08:00:01.000+00:00', outcome='pass')],
        })

        def snapshot() -> dict:
            state = {}
            for path in sorted(self.root.rglob('*')):
                if path.is_file():
                    state[str(path)] = path.read_bytes()
            return state

        before = snapshot()
        check_age_report(self.root, now=NOW)
        self.assertEqual(snapshot(), before)


class MarkLoadingTests(MarkFixtures):
    def test_missing_marks_file_is_a_problem(self) -> None:
        loaded = load_check_review_marks(self.root)
        self.assertIsNone(loaded['marks'])
        self.assertTrue(loaded['problems'])

    def test_marks_without_review_date_or_catches_are_rejected(self) -> None:
        incomplete = {'name': 'alpha', 'owner': 'getzilla'}
        self.write_marks([incomplete])
        loaded = load_check_review_marks(self.root)
        self.assertTrue(any('alpha' in problem for problem in loaded['problems']))
        self.write_marks([self.mark('alpha')])
        clean = load_check_review_marks(self.root)
        self.assertEqual(clean['problems'], [])
        self.assertEqual(clean['marks']['checks'][0]['name'], 'alpha')


class CommittedMarksTests(unittest.TestCase):
    """The committed registry must satisfy the rule it documents."""

    def test_committed_marks_cover_the_three_sources(self) -> None:
        loaded = load_check_review_marks(ROOT)
        self.assertEqual(loaded['problems'], [])
        marks = loaded['marks']
        self.assertTrue(marks.get('disposable') is True)
        ids = {row['id'] for row in marks['pending_decisions']}
        self.assertIn('GZDEV-346', ids)
        self.assertIn('GH-736', ids)
        self.assertIn('GH-728', ids)
        by_id = {row['id']: row for row in marks['pending_decisions']}
        # A draft opened on 2026-12-02 carries the created+10 review date.
        self.assertEqual(by_id['GH-728']['review_date'], '2026-12-12')
        self.assertIn('ci_admission', by_id['GZDEV-346']['title'])

    def test_every_mark_has_owner_review_date_plus_ten_and_catches(self) -> None:
        loaded = load_check_review_marks(ROOT)
        marks = loaded['marks']
        for row in marks['checks']:
            self.assertEqual(row['owner'], 'getzilla', row)
            self.assertEqual(row['review_date'], '2026-12-16', row)
            self.assertTrue(row.get('catches'), row)
        names = {row['name'] for row in marks['checks']}
        for scanner in ('secret-scan', 'bandit', 'opengrep', 'known-vulnerabilities', 'semgrep'):
            self.assertIn(scanner, names)
        exceptions = {row['name']: row.get('exception') for row in marks['checks']}
        self.assertEqual(exceptions['secret-scan'], 'security-scanner')
        self.assertEqual(exceptions['bandit'], 'security-scanner')
        self.assertIsNone(exceptions['criterion-tests'])

    def test_informational_admission_is_documented_not_removed(self) -> None:
        source = (ROOT / '.getzilla' / 'getzilla' / 'ci_admission.py').read_text(encoding='utf-8')
        self.assertIn('"security-expanded": "informational"', source)


if __name__ == '__main__':
    unittest.main()
