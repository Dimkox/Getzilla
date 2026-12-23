"""One update invocation reuses only freshly bound verified common archives."""
import hashlib
import unittest
from unittest import mock
from pathlib import Path
import tempfile

from getzilla.latest_releases import Target


def target(component, content, version='1.2.3'):
    return Target(component, version, f'https://www.python.org/ftp/python/{version}/Python-{version}.tgz',
                  sha256=hashlib.sha256(content).hexdigest())


class ArchiveReuseTests(unittest.TestCase):
    def test_exact_common_artifact_fetched_once_and_verified_every_use(self):
        from getzilla.managed_update_archives import CommonArchives
        archive = b'official archive'
        selected = target('python', archive)
        getter = mock.Mock(return_value=archive)
        cache = CommonArchives()
        self.assertEqual(cache.read(selected, getter), archive)
        self.assertEqual(cache.read(selected, getter), archive)
        getter.assert_called_once_with(selected.url)
        different = target('python', b'replacement')
        with self.assertRaisesRegex(ValueError, 'integrity mismatch'):
            cache.read(different, getter)
        self.assertEqual(getter.call_count, 2)

    def test_cache_bound_and_noncommon_components_do_not_reuse(self):
        from getzilla.managed_update_archives import CommonArchives
        payload = b'1234'
        fetch = mock.Mock(return_value=payload)
        with mock.patch('getzilla.managed_update_archives._MAX_CACHE_BYTES', 4):
            cache = CommonArchives()
            first = target('python', payload)
            second = target('git', payload, version='2.0.0')
            unrelated = target('qwen', payload)
            for item in (first, first, second, second, unrelated, unrelated):
                self.assertEqual(cache.read(item, fetch), payload)
            # One cached artifact; the other 4 calls are deliberately uncached.
            self.assertEqual(fetch.call_count, 5)
        fresh = CommonArchives()
        self.assertEqual(fresh.read(first, fetch), payload)
        self.assertEqual(fetch.call_count, 6)

    def test_agent_and_jscpd_share_one_cache(self):
        from getzilla import updater
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(updater, 'update_agents', return_value=[]) as agents, \
                mock.patch.object(updater, 'update_jscpd', return_value=[]) as tools:
            updater.run_all(Path(temp), components=('agents', 'jscpd'))
            self.assertIs(agents.call_args.kwargs['archive_reader'], tools.call_args.kwargs['archive_reader'])
