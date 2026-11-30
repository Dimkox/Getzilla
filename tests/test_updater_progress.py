"""Direct tests of passive transfer progress and bounded cache primitives."""
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import release_transport, updater  # noqa: E402

NODE = 'https://nodejs.org/dist/v1.0.0/node-v1.0.0-linux-x64.tar.gz'
MIB = 1024 * 1024


class ProgressTests(unittest.TestCase):
    def test_transfer_shows_ticks_and_the_end_of_a_long_download(self):
        stream, now = io.StringIO(), [0.0]
        progress = release_transport.TransferProgress(stream, interval=5, clock=lambda: now[0])
        transfer = progress.transfer(NODE, 10 * MIB, 100)
        for second in (1, 6, 7, 12):
            now[0] = second
            transfer.advance(MIB)
        transfer.finish()
        lines = stream.getvalue().splitlines()
        self.assertEqual(lines, [
            '     .. nodejs.org node-v1.0.0-linux-x64.tar.gz 2.0/10.0 MiB, 0.33 MiB/s, 6 s, limit 100 s',
            '     .. nodejs.org node-v1.0.0-linux-x64.tar.gz 4.0/10.0 MiB, 0.33 MiB/s, 12 s, limit 100 s',
            '     ok nodejs.org node-v1.0.0-linux-x64.tar.gz 4.0/10.0 MiB, 0.33 MiB/s, 12 s',
        ])

    def test_quick_success_is_silent_and_a_stop_is_shown(self):
        stream, now = io.StringIO(), [0.0]
        progress = release_transport.TransferProgress(stream, clock=lambda: now[0])
        progress.transfer(NODE, None, 60).finish()
        self.assertEqual(stream.getvalue(), '')
        progress.transfer(NODE, None, 60).finish('deadline')
        self.assertTrue(stream.getvalue().startswith('     !! nodejs.org node-v1.0.0-linux-x64.tar.gz 0.0 MiB'))
        self.assertTrue(stream.getvalue().rstrip().endswith(': deadline'))

    def test_steps_print_only_while_reporting(self):
        stream = io.StringIO()
        release_transport.progress_step('silent')
        with release_transport.reporting(release_transport.TransferProgress(stream)):
            release_transport.progress_step('agent:qwen')
        release_transport.progress_step('silent again')
        self.assertRegex(stream.getvalue(), r'^\d\d:\d\d:\d\d -> agent:qwen\n$')



class OncePerRunTests(unittest.TestCase):
    def test_success_and_failure_are_requested_once(self):
        calls = []

        def fetch(url):
            calls.append(url)
            if url.endswith('slow'):
                raise ValueError('upstream release response exceeded total deadline')
            return b'body'

        once = updater._OncePerRun(fetch)
        self.assertEqual([once('https://x/ok'), once('https://x/ok')], [b'body', b'body'])
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, 'deadline'):
                once('https://x/slow')
        self.assertEqual(calls, ['https://x/ok', 'https://x/slow'])

    def test_large_bodies_are_not_kept(self):
        fetch = mock.Mock(return_value=b'12345')
        once = updater._OncePerRun(fetch)
        with mock.patch.object(updater._OncePerRun, 'MAX_BODY', 4):
            once('https://x/big')
            once('https://x/big')
        self.assertEqual(fetch.call_count, 2)


if __name__ == '__main__':
    unittest.main()
