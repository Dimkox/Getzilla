"""Exact bounded 404 observation, never infer absence from an unavailable host."""

import io
import json
import struct
import time
import unittest
from urllib.error import HTTPError, URLError
from unittest.mock import Mock, patch

from getzilla import github_metadata as metadata
from getzilla_factory.release_dispatch import ReleaseIntent
from scripts import getzilla_factory_release_readback as readback


URL = "https://api.github.com/repos/Dimkox/Getzilla/git/ref/tags/v9.0.200"
INTENT = ReleaseIntent("9.0.200", "a"*40, "b"*40, "getzilla-v9.0.200.zip", "c"*64, 42)
SOURCE = readback.ReleaseMergeSource("Dimkox/Getzilla", 17, INTENT.source_commit, INTENT.source_tree,
                                    "d"*40, INTENT.source_tree, "e"*40)
REPO = dict(id=1404516308, full_name="Dimkox/Getzilla", private=False, visibility="public",
            fork=False, default_branch="main")
HEADERS = {"X-GitHub-Request-Id": "ABCD:EF01:2345:6789", "X-RateLimit-Remaining": "24"}


def frame(status, value=None):
    body = json.dumps(value).encode() if value is not None else b""
    return struct.pack("!II", status, len(body)) + body


class ReleaseTagAbsenceTests(unittest.TestCase):
    def test_exact_status_only_and_fixed_repository_endpoint(self):
        client = metadata.AnonymousGitHubMetadata("Dimkox/Getzilla")
        with patch.object(metadata, "_run_owned", return_value=frame(404)) as worker:
            self.assertTrue(client.source_tag_absent(INTENT.tag))
            args = worker.call_args.args[0]
            self.assertEqual(metadata._decode_request(args)[0], URL)
            with self.assertRaises(metadata.MetadataUnavailable):
                client.tag_ref(INTENT.tag)
        with patch.object(metadata, "_run_owned") as worker:
            for repo, tag in (("Other/Getzilla", INTENT.tag), ("Dimkox/Getzilla", "v9.0.200/../main")):
                with self.assertRaises(metadata.MetadataUnavailable):
                    metadata.AnonymousGitHubMetadata(repo).source_tag_absent(tag)
            worker.assert_not_called()
        for status in (301, 302, 401, 403, 429, 500):
            with self.subTest(status=status), patch.object(metadata, "_run_owned", return_value=frame(status)):
                with self.assertRaises(metadata.MetadataUnavailable):
                    metadata.AnonymousGitHubMetadata("Dimkox/Getzilla").source_tag_absent(INTENT.tag)
        with patch.object(metadata, "_run_owned", return_value=frame(200, {"message": "Not Found"})):
            self.assertFalse(metadata.AnonymousGitHubMetadata("Dimkox/Getzilla").source_tag_absent(INTENT.tag))

    def test_worker_accepts_only_genuine_exact_404_with_live_provider_headers(self):
        for status, headers, url, expected in (
                (404, HEADERS, URL, True), (403, HEADERS, URL, False), (429, HEADERS, URL, False),
                (404, {**HEADERS, "X-RateLimit-Remaining": "0"}, URL, False),
                (404, {**HEADERS, "Retry-After": "5"}, URL, False),
                (404, {}, URL, False), (404, HEADERS, URL+"/foreign", False)):
            with self.subTest(status=status, headers=headers, url=url):
                error = HTTPError(url, status, "provider", headers, io.BytesIO(b"{}"))
                opener = Mock()
                opener.open.side_effect = error
                if expected:
                    self.assertEqual(metadata._read_tag_presence(opener, URL, time.monotonic()+1, 128), (404, b""))
                    request = opener.open.call_args.args[0]
                    self.assertEqual((request.full_url, request.get_method()), (URL, "GET"))
                    self.assertIsNone(request.get_header("Authorization"))
                else:
                    with self.assertRaises((metadata.MetadataUnavailable, HTTPError)):
                        metadata._read_tag_presence(opener, URL, time.monotonic()+1, 128)
                self.assertTrue(error.fp.closed)
        opener = Mock()
        opener.open.side_effect = URLError("timeout")
        with self.assertRaises(URLError):
            metadata._read_tag_presence(opener, URL, time.monotonic()+1, 128)

    def observe(self, responses, sources=None):
        with patch.object(readback, "observe_current_main_merge", side_effect=sources or [SOURCE, SOURCE]), patch.object(
                metadata, "_run_owned", side_effect=responses) as worker:
            value = readback.observe_absent_tag(INTENT, 17)
            self.calls = [metadata._decode_request(item.args[0])[0] for item in worker.call_args_list]
            return value

    def test_repository_visibility_source_and_repeat_absence_must_agree(self):
        expected = [frame(200, REPO), frame(404), frame(404), frame(200, REPO)]
        observed = self.observe(expected)
        self.assertEqual((observed.repository, observed.repository_id, observed.tag,
                          observed.source_commit, observed.source_tree),
                         ("Dimkox/Getzilla", 1404516308, INTENT.tag, INTENT.source_commit, INTENT.source_tree))
        self.assertEqual(self.calls.count(URL), 2)
        self.assertFalse(hasattr(observed, "authority"))
        for rival in ({**REPO, "private": True}, {**REPO, "id": 9}, {**REPO, "fork": True},
                      {**REPO, "full_name": "Foreign/Getzilla"}, {**REPO, "visibility": "private"}):
            self.assertIsNone(self.observe([frame(200, rival)]))
        self.assertIsNone(self.observe([frame(200, REPO), frame(404), frame(200, {"ref": "refs/tags/v9.0.200"})]))
        self.assertIsNone(self.observe([frame(200, REPO), frame(404), frame(429)]))
        self.assertIsNone(self.observe(expected, sources=[SOURCE, None]))
        self.assertIsNone(self.observe([frame(200, REPO), frame(404), frame(404), frame(200, {**REPO, "id": 3})]))
