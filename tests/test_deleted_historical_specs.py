"""Regression checks for explicit retirement of historical change specs."""
from __future__ import annotations

import contextlib
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))

from getzilla import architecture as architecture_module
from getzilla import verification as verification_module
from getzilla.verification import _change_specs


class DeletedHistoricalSpecTests(unittest.TestCase):
    REL = 'engineering/changes/20260826-old/change-spec.yaml'

    @contextlib.contextmanager
    def _tracked_spec(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            subprocess.run(['git', 'init', '-q', '--initial-branch=main'], cwd=root, check=True)
            spec = root / self.REL
            spec.parent.mkdir(parents=True)
            spec.write_text('schema_version: 1\nchange_id: 20260826-old\n')
            subprocess.run(['git', 'add', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'historical package'], cwd=root, check=True)
            base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            subprocess.run(['git', 'checkout', '-qb', 'candidate'], cwd=root, check=True)
            route = {'base_commit': base, 'delivery_expected': True,
                     'risk': 'low', 'complexity': 'micro', 'light_diff': {'admitted': True}}
            yield root, route

    @staticmethod
    def _codes(check):
        return {item['code'] for item in check.details}

    def test_staged_and_committed_deletions_are_not_missing_specs(self):
        for committed in (False, True):
            with self.subTest(committed=committed), self._tracked_spec() as (root, route):
                subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
                if committed:
                    subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                                    'commit', '-qm', 'remove historical package'], cwd=root, check=True)
                ranges = verification_module._git_range_selection(root, route, 'pr')
                check, metadata = _change_specs(root, [self.REL], route, 'pr', ranges=ranges)
                self.assertNotIn('spec-missing', self._codes(check), check.details)
                self.assertEqual(metadata['deleted_historical_specs'], [self.REL])
                self.assertEqual(metadata['specs'], [])

    def test_unstaged_or_unknown_absence_stays_a_missing_spec(self):
        with self._tracked_spec() as (root, route):
            (root / self.REL).unlink()
            check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])
        with self._tracked_spec() as (root, route):
            unknown = 'engineering/changes/20260826-never/change-spec.yaml'
            check, metadata = _change_specs(root, [unknown], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_active_spec_is_never_retired(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            active = {'path': Path(self.REL).parent.as_posix(), 'change_id': '20260826-old'}
            with patch.object(verification_module, 'get_active_change', return_value=active):
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_a_path_present_in_the_worktree_is_not_retired(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', '--cached', self.REL], cwd=root, check=True)
            _, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertEqual(metadata['deleted_historical_specs'], [])
            self.assertEqual([item['path'] for item in metadata['specs']], [self.REL])
        if os.name != 'nt':
            with self._tracked_spec() as (root, route):
                subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
                (root / self.REL).parent.mkdir(parents=True, exist_ok=True)
                (root / self.REL).symlink_to(root / 'absent-target.yaml')
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
                self.assertIn('spec-missing', self._codes(check))
                self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_unavailable_index_inventory_fails_closed(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            actual = verification_module._git

            def no_index(selected_root, arguments, **kwargs):
                if arguments[:1] == ['ls-files']:
                    return None
                return actual(selected_root, arguments, **kwargs)

            with patch.object(verification_module, '_git', side_effect=no_index):
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])

            def git_error(selected_root, arguments, **kwargs):
                if arguments[:1] == ['ls-tree']:
                    raise architecture_module.ArchitectureError('Git object operation is unavailable', code='git')
                return actual(selected_root, arguments, **kwargs)

            with patch.object(verification_module, '_git', side_effect=git_error):
                check, metadata = _change_specs(root, [self.REL], route, 'pr')
            self.assertTrue({'deleted-spec-inventory-unavailable', 'spec-missing'} <= self._codes(check), check.details)
            self.assertEqual(metadata['deleted_historical_specs'], [])

    def test_head_or_route_base_alone_is_evidence(self):
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            # Staged deletion: only HEAD holds the path.
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, None, None), {self.REL})
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            # Committed deletion without comparison ranges: only the route base holds the path.
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, route, None), {self.REL})
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, None, None), set())

    def test_route_base_must_be_an_exact_known_commit(self):
        with self._tracked_spec() as (root, route):
            unknown = 'engineering/changes/20260826-never/change-spec.yaml'
            absent_base = {**route, 'base_commit': '0' * 40}
            check, metadata = _change_specs(root, [unknown], absent_base, 'pr')
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(metadata['deleted_historical_specs'], [])
        with self._tracked_spec() as (root, route):
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            # A revision expression is not an exact base, so only HEAD is evidence here.
            expression = {**route, 'base_commit': 'HEAD~1'}
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, expression, None), set())

    def test_untrusted_comparison_base_is_not_evidence(self):
        with self._tracked_spec() as (root, route):
            tracked_base = route['base_commit']
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            # Only the untrusted range base holds the path; HEAD and the route base do not.
            route = {**route, 'base_commit': head}
            untrusted = verification_module.GitRangeSelection(
                bases=[verification_module.GitRangeBase('route', 'route.base_commit', head, tracked_base)],
                findings=[{'severity': 'error', 'code': 'range-untrusted', 'path': 'git', 'message': 'fixture'}],
                head_sha=head)
            deleted = verification_module._deleted_historical_specs(root, {self.REL}, route, untrusted)
            self.assertEqual(deleted, set())
            trusted = verification_module.GitRangeSelection(bases=untrusted.bases, head_sha=head)
            self.assertEqual(verification_module._deleted_historical_specs(root, {self.REL}, route, trusted), {self.REL})

    def test_unreadable_surviving_worktree_path_is_not_absence(self):
        for error in (PermissionError(errno.EACCES, 'fixture permission refusal'),
                      OSError(errno.EIO, 'fixture I/O failure')):
            with self.subTest(error=type(error).__name__), self._tracked_spec() as (root, route):
                subprocess.run(['git', 'rm', '-q', '--cached', self.REL], cwd=root, check=True)
                target = root / self.REL
                actual = os.lstat

                def unavailable(path, *args, **kwargs):
                    if path == target or path == str(target):
                        raise error
                    return actual(path, *args, **kwargs)

                with patch.object(verification_module.os, 'lstat', side_effect=unavailable):
                    check, metadata = _change_specs(root, [self.REL], route, 'pr')
                self.assertEqual(metadata['deleted_historical_specs'], [])
                self.assertIn('deleted-spec-inventory-unavailable', self._codes(check), check.details)
                self.assertEqual(check.status, 'fail')
                self.assertTrue(target.is_file())

    def test_tree_route_base_cannot_retire_a_spec_rejected_by_range_selection(self):
        with self._tracked_spec() as (root, route):
            tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=root, text=True).strip()
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            route = {**route, 'base_commit': tree}
            ranges = verification_module._git_range_selection(root, route, 'pr')
            check, metadata = _change_specs(root, [self.REL], route, 'pr', ranges=ranges)
            self.assertIn('route-base-unresolvable', {item['code'] for item in ranges.findings})
            self.assertEqual(metadata['deleted_historical_specs'], [])
            self.assertIn('spec-missing', self._codes(check))
            self.assertEqual(check.status, 'fail')

    def test_blob_and_annotated_tag_ids_are_not_exact_route_base_commits(self):
        with self._tracked_spec() as (root, route):
            blob = subprocess.check_output(['git', 'rev-parse', f'HEAD:{self.REL}'], cwd=root, text=True).strip()
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'tag', '-a', 'historical-base', '-m', 'historical commit'], cwd=root, check=True)
            tag = subprocess.check_output(['git', 'rev-parse', 'refs/tags/historical-base'],
                                          cwd=root, text=True).strip()
            subprocess.run(['git', 'rm', '-q', self.REL], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '-qm', 'remove historical package'], cwd=root, check=True)
            for kind, object_id in (('blob', blob), ('tag', tag)):
                with self.subTest(kind=kind):
                    self.assertEqual(subprocess.check_output(['git', 'cat-file', '-t', object_id],
                                                             cwd=root, text=True).strip(), kind)
                    # No comparison range supplies an independent known commit.
                    check, metadata = _change_specs(root, [self.REL], {**route, 'base_commit': object_id}, 'pr')
                    self.assertEqual(metadata['deleted_historical_specs'], [])
                    self.assertIn('spec-missing', self._codes(check))
                    self.assertEqual(check.status, 'fail')
