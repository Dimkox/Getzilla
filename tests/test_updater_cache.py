"""Per-run cache bounds include failures without keeping download or caller frames."""
import contextlib
import gc
import io
import sys
import unittest
import weakref
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import release_transport, updater  # noqa: E402

URL = 'https://nodejs.org/dist/v1.0.0/node-v1.0.0-linux-x64.tar.gz'


class Buffer(bytearray):
    """A weak-referenceable download buffer."""


class CacheTests(unittest.TestCase):
    def test_failed_download_and_replay_do_not_retain_buffers_or_caller_frames(self):
        references, calls = [], []

        class Response:
            headers = {'Content-Length': '8192'}
            count = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def geturl(self):
                return URL

            def read1(self, size):
                if self.count == 4:
                    try:
                        raise OSError('connection reset')
                    except OSError as error:
                        raise TimeoutError('interrupted body') from error
                self.count += 1
                block = Buffer(min(size, 1024))
                references.append(weakref.ref(block))
                return block

        def opened(*args, **kwargs):
            calls.append(1)
            return Response()

        once = updater._OncePerRun(release_transport._release_fetch)

        def request():
            caller = Buffer(1024)
            references.append(weakref.ref(caller))
            try:
                once(URL)
            except TimeoutError as error:
                self.assertIn('interrupted body', str(error))
            else:
                self.fail('interrupted body was accepted')

        with mock.patch.object(once, 'MAX_TOTAL', 32), \
                mock.patch.object(release_transport._RELEASE_OPENER, 'open', side_effect=opened):
            for _ in range(3):
                request()
                gc.collect()
                self.assertTrue(all(reference() is None for reference in references),
                                'failure cache retained a download or caller frame')
        self.assertEqual(calls, [1])

    def test_total_body_bound_keeps_admitted_entries_and_refetches_overflow(self):
        calls = []

        def fetch(url):
            calls.append(url)
            return b'aaa' if url.endswith('one') else b'bbbb'

        once = updater._OncePerRun(fetch)
        with mock.patch.object(once, 'MAX_BODY', 4), mock.patch.object(once, 'MAX_TOTAL', 6):
            for _ in range(2):
                self.assertEqual(once('https://x/one'), b'aaa')
                self.assertEqual(once('https://x/two'), b'bbbb')
        self.assertEqual(calls, ['https://x/one', 'https://x/two', 'https://x/two'])

    def test_failure_replays_preserve_http_status_and_upstream_classification(self):
        for status, expected in ((404, HTTPError), (502, release_transport.ReleaseUpstreamHTTPError)):
            calls = []

            def opened(*args, **kwargs):
                calls.append(1)
                raise HTTPError(URL, status, 'upstream error', {}, io.BytesIO(b'private body'))

            once = updater._OncePerRun(release_transport._release_fetch)
            with self.subTest(status=status), \
                    mock.patch.object(release_transport._RELEASE_OPENER, 'open', side_effect=opened):
                for _ in range(2):
                    with self.assertRaises(expected) as caught:
                        once(URL)
                    if status == 404:
                        self.assertEqual(caught.exception.code, 404)
                    else:
                        self.assertIn('status=502', str(caught.exception))
                self.assertEqual(calls, [1])

    def test_failure_messages_and_number_of_admitted_failures_are_bounded(self):
        calls = []

        def fetch(url):
            calls.append(url)
            raise ValueError('x' * 8192)

        once = updater._OncePerRun(fetch)
        with mock.patch.object(once, 'MAX_FAILURES', 2, create=True):
            for _ in range(2):
                for url in ('one', 'two', 'three'):
                    with contextlib.suppress(ValueError):
                        once(url)
            with self.assertRaises(ValueError) as caught:
                once('one')
        self.assertLessEqual(len(str(caught.exception)), 512)
        self.assertEqual(calls, ['one', 'two', 'three', 'three'])


if __name__ == '__main__':
    unittest.main()
