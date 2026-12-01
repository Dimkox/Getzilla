"""Original transfer budgets apply inside stdlib framing and to final EOF."""
import collections
import http.client
import io
from pathlib import Path
import socket
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.getzilla'))
from getzilla import release_transport, security_acquisition


class Clock:
    value = 0.0

    def __call__(self):
        return self.value


class ScriptedSocket:
    """Only the external recv is simulated; buffering and HTTP parsing are real."""

    def __init__(self, clock, packets, timeout):
        self.clock, self.packets, self.timeout = clock, collections.deque(packets), timeout
        self.receives, self.releases = [], 0

    def makefile(self, mode):
        return io.BufferedReader(socket.SocketIO(self, mode))

    def gettimeout(self):
        return self.timeout

    def settimeout(self, timeout):
        self.timeout = timeout

    def recv_into(self, destination):
        self.receives.append((self.clock(), self.timeout))
        delay, data = self.packets.popleft() if self.packets else (0, b'')
        if self.timeout is not None and delay > self.timeout:
            self.clock.value += self.timeout
            raise TimeoutError('scripted idle timeout')
        self.clock.value += delay
        if isinstance(data, Exception):
            raise data
        size = min(len(data), len(destination))
        destination[:size] = data[:size]
        if size < len(data):
            self.packets.appendleft((0, data[size:]))
        return size

    def _decref_socketios(self):
        self.releases += 1


class DeadlineTests(unittest.TestCase):
    kinds = ('release', 'security')
    errors = {'release': ValueError, 'security': security_acquisition.SecurityDataError}

    def scenario(self, kind, packets, *, headers=b'', prefetched=b'', opened_at=None):
        module = release_transport if kind == 'release' else security_acquisition
        budget, idle = (60, 20) if kind == 'release' else (80, 10)
        url = ('https://nodejs.org/dist/v1/node.tar.gz' if kind == 'release'
               else 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog.json')
        clock = Clock()
        wire = b'HTTP/1.1 200 OK\r\n' + headers + b'\r\n' + prefetched
        sock = ScriptedSocket(clock, [(0, wire), *packets], idle)
        response = http.client.HTTPResponse(sock)
        response.begin()
        response.url = url
        self.addCleanup(response.close)

        def opened(*_args, **_kwargs):
            clock.value = budget - .5 if opened_at is None else opened_at
            return response

        def fetch():
            with mock.patch.object(module.time, 'monotonic', clock):
                if kind == 'release':
                    with mock.patch.object(module._RELEASE_OPENER, 'open', opened):
                        return module._release_fetch(url)
                with mock.patch.object(module.urllib.request, 'build_opener') as builder:
                    builder.return_value.open.side_effect = opened
                    return module.fetch_public(url).body

        return fetch, response, sock, clock, budget

    def assert_closed(self, response, sock):
        self.assertTrue(response.closed)
        self.assertEqual(sock.releases, 1)

    def test_eof_before_deadline_succeeds_and_closes(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                fetch, response, sock, _, _ = self.scenario(kind, [(.1, b'x'), (.1, b'')])
                self.assertEqual(fetch(), b'x')
                self.assert_closed(response, sock)

    def test_late_close_delimited_eof_refuses_complete_bytes(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                fetch, response, sock, _, _ = self.scenario(kind, [(.1, b'x'), (.6, b'')])
                with self.assertRaisesRegex(self.errors[kind], 'deadline|budget'):
                    fetch()
                self.assert_closed(response, sock)

    def test_raw_receive_cannot_spend_the_original_idle_timeout_at_expiry(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                fetch, response, sock, clock, budget = self.scenario(kind, [(1, b'x')])
                with self.assertRaisesRegex(self.errors[kind], 'deadline|budget'):
                    fetch()
                self.assertLessEqual(clock(), budget)
                self.assert_closed(response, sock)

    def test_chunk_size_reads_share_one_remaining_budget(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                packets = [(.2, b'1'), (.2, b';extension'), (.2, b'=v\r\nx\r\n0\r\n\r\n')]
                fetch, response, sock, clock, budget = self.scenario(
                    kind, packets, headers=b'Transfer-Encoding: chunked\r\n')
                with self.assertRaisesRegex(self.errors[kind], 'deadline|budget'):
                    fetch()
                self.assertLessEqual(clock(), budget)
                self.assert_closed(response, sock)

    def test_late_chunk_trailer_cannot_turn_into_successful_eof(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                packets = [(.1, b'1\r\nx\r\n0\r\n'), (.6, b'\r\n')]
                fetch, response, sock, _, _ = self.scenario(
                    kind, packets, headers=b'Transfer-Encoding: chunked\r\n')
                with self.assertRaisesRegex(self.errors[kind], 'deadline|budget'):
                    fetch()
                self.assert_closed(response, sock)

    def test_prefetched_body_survives_and_socket_closes_once(self):
        for kind in self.kinds:
            for headers, body in ((b'Content-Length: 3\r\n', b'xyz'),
                                  (b'Transfer-Encoding: chunked\r\n', b'3\r\nxyz\r\n0\r\n\r\n')):
                with self.subTest(kind=kind, headers=headers):
                    fetch, response, sock, _, _ = self.scenario(kind, [], headers=headers, prefetched=body)
                    self.assertEqual(fetch(), b'xyz')
                    self.assertEqual(len(sock.receives), 1)
                    self.assert_closed(response, sock)

    def test_late_open_is_refused_without_body_io(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                fetch, response, sock, _, _ = self.scenario(kind, [], opened_at=100)
                with self.assertRaisesRegex(self.errors[kind], 'deadline|budget'):
                    fetch()
                self.assertEqual(len(sock.receives), 1)
                self.assert_closed(response, sock)

    def test_buffered_completion_and_exception_are_checked_after_read(self):
        for kind in self.kinds:
            for fail in (False, True):
                with self.subTest(kind=kind, exception=fail):
                    fetch, response, sock, clock, budget = self.scenario(kind, [], headers=b'Content-Length: 0\r\n')
                    original = response.read1

                    def late(size):
                        block = original(size)
                        clock.value = budget + .1
                        if fail:
                            raise OSError('late buffered failure')
                        return block

                    with mock.patch.object(response, 'read1', late), \
                            self.assertRaisesRegex(self.errors[kind], 'deadline|budget'):
                        fetch()
                    self.assert_closed(response, sock)

    def test_smaller_original_idle_timeout_is_preserved(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                failure = OSError('early receive failure')
                fetch, response, sock, _, _ = self.scenario(kind, [(0, failure)], opened_at=0)
                original = sock.timeout
                with self.assertRaises(OSError) as caught:
                    fetch()
                self.assertIs(caught.exception, failure)
                self.assertEqual(sock.receives[-1][1], original)
                self.assert_closed(response, sock)

    def test_exception_at_expiry_is_a_deadline_failure(self):
        for kind in self.kinds:
            with self.subTest(kind=kind):
                fetch, response, sock, _, _ = self.scenario(kind, [(.5, OSError('late receive failure'))])
                with self.assertRaises(Exception) as caught:
                    fetch()
                self.assertIsInstance(caught.exception, self.errors[kind])
                self.assertRegex(str(caught.exception), 'deadline|budget')
                self.assert_closed(response, sock)

    def test_unknown_stream_is_refused_before_reading(self):
        class UnknownStream:
            def read1(self, _size):
                return b''

            def flush(self):
                pass

            def close(self):
                pass

        for kind in self.kinds:
            with self.subTest(kind=kind):
                fetch, response, sock, _, _ = self.scenario(kind, [])
                response.fp.close()
                response.fp = UnknownStream()
                with self.assertRaisesRegex(self.errors[kind], 'deadline capability'):
                    fetch()
                self.assert_closed(response, sock)


if __name__ == '__main__':
    unittest.main()
