"""Python source download deadline without opening a network connection."""

import unittest
from unittest import mock

from tests import test_updater_progress as fixtures


class PythonSourceDeadlineTests(unittest.TestCase):
    def fetch(self, headers, now, url, body=b'archive bytes'):
        response = fixtures.Response(body, headers, url)
        with mock.patch.object(fixtures.release_transport._RELEASE_OPENER, 'open', return_value=response), \
                mock.patch.object(fixtures.release_transport.time, 'monotonic',
                                  side_effect=fixtures.clock(0, then=now)):
            return fixtures.release_transport._release_fetch(url)

    def test_official_python_source_archive_gets_a_fixed_700_second_deadline(self):
        url = 'https://www.python.org/ftp/python/3.15.3/Python-3.15.3.tgz'
        body = b'archive bytes'
        for headers in ({}, {'Content-Length': str(len(body))}):
            with self.subTest(headers=headers):
                self.assertEqual(self.fetch(headers, 699, url, body), body)
                with self.assertRaisesRegex(ValueError, r'exceeded total deadline: .* in 700 s'):
                    self.fetch(headers, 700, url, body)

    def test_python_metadata_and_unrelated_archives_keep_the_existing_deadline(self):
        for url in ('https://www.python.org/downloads/',
                    'https://www.python.org/ftp/python/3.15.3/Python-3.15.2.tgz',
                    fixtures.NODE):
            with self.subTest(url=url):
                with self.assertRaisesRegex(ValueError, r'exceeded total deadline: .* in 60 s'):
                    self.fetch({}, 61, url)
