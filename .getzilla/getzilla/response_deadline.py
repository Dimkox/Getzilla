"""Keep one body deadline across buffered HTTP reads and internal chunk framing."""
from __future__ import annotations

import http.client
import io
import socket


class DeadlineReader:
    """Bound supported body I/O; open/DNS keep the caller's operation timeouts."""

    def __init__(self, response, deadline, clock, failure):
        self.response, self.deadline, self.clock, self.failure = response, deadline, clock, failure
        self.check()
        # BytesIO is non-network; real responses retain their existing buffer.
        if isinstance(response, io.BytesIO):
            return
        stream = getattr(response, 'fp', None)
        if isinstance(response, http.client.HTTPResponse) and isinstance(stream, io.BytesIO):
            return
        raw = getattr(stream, 'raw', None)
        sock = getattr(raw, '_sock', None)
        if (not isinstance(response, http.client.HTTPResponse)
                or not isinstance(stream, io.BufferedReader) or not isinstance(raw, socket.SocketIO)
                or not all(callable(getattr(sock, name, None)) for name in
                           ('gettimeout', 'settimeout', 'recv_into', '_decref_socketios'))):
            raise failure('response deadline capability unavailable')
        raw._sock = _DeadlineSocket(sock, self)

    def check(self):
        remaining = self.deadline - self.clock()
        if remaining <= 0:
            raise self.failure(None)
        return remaining

    def read1(self, size):
        self.check()
        try:
            block = self.response.read1(size)
        except Exception:
            self.check()
            raise
        self.check()
        return block


class _DeadlineSocket:
    """SocketIO owns this proxy and delegates normal socket lifetime through it."""

    def __init__(self, sock, reader):
        self.sock, self.reader, self.idle_timeout = sock, reader, sock.gettimeout()

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def recv_into(self, buffer):
        remaining = self.reader.check()
        timeout = remaining if self.idle_timeout is None else min(self.idle_timeout, remaining)
        self.sock.settimeout(timeout)
        try:
            count = self.sock.recv_into(buffer)
        except Exception:
            self.reader.check()
            raise
        self.reader.check()
        return count
