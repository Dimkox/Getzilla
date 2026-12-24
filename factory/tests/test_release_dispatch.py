"""Release reservation contracts with the real Factory command-results ledger."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from getzilla_factory.models import Actor
from getzilla_factory.release_dispatch import (
    ReleaseDispatchError, ReleaseDispatchJournal, ReleaseIntent, ReleaseTagObservation,
)
from getzilla_factory.store import StoreError


DATABASE_URL = os.getenv("FACTORY_TEST_DATABASE_URL")
ACTOR = Actor("release-dispatch-host", "operator", frozenset({"semantic:read"}),
              frozenset({"Dimkox/Getzilla"}))


def intent(version):
    return ReleaseIntent(version, "a" * 40, "b" * 40,
                         f"getzilla-v{version}.zip", "c" * 64, 42)


def tag(value):
    return ReleaseTagObservation("Dimkox/Getzilla", "v" + value.version, "d" * 40,
                                 value.source_commit, value.source_tree)


class ReleaseIntentTests(unittest.TestCase):
    def test_identity_is_exact_and_stage_keys_bind_version_not_artifact(self):
        value = intent("9.0.1")
        self.assertNotEqual(value.key("tag"), value.key("release"))
        self.assertEqual(value.key("tag"), replace(value, artifact_sha256="e" * 64).key("tag"))
        self.assertNotEqual(value.key("tag"), intent("9.0.2").key("tag"))
        for changes in ({"version": "9.0"}, {"source_commit": "x" * 40},
                        {"artifact_name": "other.zip"}, {"artifact_size": True},
                        {"artifact_sha256": "f"}):
            with self.subTest(changes=changes), self.assertRaises(ReleaseDispatchError):
                replace(value, **changes)


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ReleaseDispatchPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_execution_persistence_postgres import ExecutionPersistencePostgresTests
        cls.fixture = ExecutionPersistencePostgresTests
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def journal(self, **options):
        return ReleaseDispatchJournal(self.fixture.runtime_store(), ACTOR,
                                      authority=options.pop("authority", Mock(return_value=True)), **options)

    def test_concurrent_tag_reservation_once_and_reconnect_unknown(self):
        value = intent("9.0.101")
        with ThreadPoolExecutor(max_workers=8) as pool:
            states = list(pool.map(lambda _: self.journal().reserve(value, "tag"), range(8)))
        self.assertEqual(states.count("reserved"), 1)
        self.assertEqual(states.count("unknown"), 7)
        self.assertEqual(self.journal().reserve(value, "tag"), "unknown")
        with self.assertRaises(StoreError):
            self.journal().reserve(replace(value, artifact_sha256="e" * 64), "tag")
        with self.assertRaises(StoreError):
            ReleaseDispatchJournal(
                self.fixture.runtime_store(), replace(ACTOR, actor_id="other-host"),
                authority=Mock(return_value=True)).reserve(value, "tag")
        with self.fixture.runtime_store()._transaction() as cursor:
            cursor.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                           (value.key("tag"),))
            self.assertEqual(cursor.fetchone()[0], 1)

    def test_authority_rechecked_inside_lock_and_does_not_reserve_on_refusal(self):
        value = intent("9.0.102")
        authority = Mock(side_effect=[True, False])
        with self.assertRaisesRegex(ReleaseDispatchError, "authority_refused"):
            self.journal(authority=authority).reserve(value, "tag")
        self.assertEqual(authority.call_args_list, [unittest.mock.call(value, "tag")] * 2)
        self.assertEqual(self.journal().reserve(value, "tag"), "reserved")

    def test_release_requires_matching_tag_reservation_and_independent_readback(self):
        value = intent("9.0.103")
        observer = Mock(return_value=tag(value))
        with self.assertRaisesRegex(ReleaseDispatchError, "tag_reservation_missing"):
            self.journal(observe_tag=observer).reserve(value, "release")
        observer.assert_not_called()
        self.assertEqual(self.journal().reserve(value, "tag"), "reserved")
        for bad in (None, True, replace(tag(value), source_tree="f" * 40)):
            with self.subTest(bad=bad), self.assertRaisesRegex(ReleaseDispatchError, "tag_readback"):
                self.journal(observe_tag=Mock(return_value=bad)).reserve(value, "release")
        with self.assertRaises(StoreError):
            self.journal(observe_tag=observer).reserve(replace(value, artifact_sha256="e" * 64), "release")
        with self.assertRaisesRegex(ReleaseDispatchError, "authority_refused"):
            self.journal(observe_tag=observer, authority=Mock(side_effect=[True, True, False])).reserve(
                value, "release")
        self.assertEqual(self.journal(observe_tag=observer).reserve(value, "release"), "reserved")
        self.assertEqual(self.journal().reserve(value, "release"), "unknown")
        self.assertEqual(observer.call_count, 2)

    def test_readback_port_peels_real_git_tag_and_fences_release(self):
        from getzilla import github_metadata
        from scripts.getzilla_factory_release_readback import build_readback_journal, observe_exact_tag

        with TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.run(
                    ["git", "-C", str(root), *args], check=True, capture_output=True,
                    text=True, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull,
                                    "GIT_CONFIG_SYSTEM": os.devnull}).stdout.strip()

            git("init", "--quiet")
            git("config", "user.name", "local readback fixture")
            git("config", "user.email", "fixture@example.invalid")
            (root / "README.md").write_text("source")
            git("add", "README.md")
            git("commit", "--quiet", "-m", "exact candidate")
            commit, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
            value = replace(intent("9.0.105"), source_commit=commit, source_tree=tree)
            git("tag", "-a", value.tag, "-m", "immutable local fixture", commit)
            tag_oid = git("rev-parse", "refs/tags/" + value.tag)
            calls = []

            def metadata_worker(payload, _deadline):
                url, _, _ = github_metadata._decode_request(payload)
                prefix = "https://api.github.com/repos/Dimkox/Getzilla"
                self.assertTrue(url.startswith(prefix))
                path = url.removeprefix(prefix)
                calls.append(path)
                if path == f"/git/ref/tags/{value.tag}":
                    oid = git("rev-parse", "refs/tags/" + value.tag)
                    response = dict(ref="refs/tags/" + value.tag,
                                    object=dict(type=git("cat-file", "-t", oid), sha=oid))
                elif path == f"/git/tags/{tag_oid}":
                    lines = git("cat-file", "-p", tag_oid).splitlines()
                    response = dict(sha=tag_oid, object=dict(
                        sha=lines[0].removeprefix("object "), type=lines[1].removeprefix("type ")))
                elif path == f"/git/commits/{commit}":
                    response = dict(sha=commit, tree=dict(sha=git("rev-parse", commit + "^{tree}")))
                else:
                    # No remote release exists in this local Git fixture.
                    return struct.pack("!II", 404, 0)
                data = json.dumps(response).encode()
                return struct.pack("!II", 200, len(data)) + data

            with patch.object(github_metadata, "_run_owned", side_effect=metadata_worker):
                self.assertEqual(observe_exact_tag(value).tag_object, tag_oid)
                with self.assertRaisesRegex(ReleaseDispatchError, "tag_readback_conflict"):
                    observe_exact_tag(replace(value, source_tree="f" * 40))
            with patch.object(github_metadata, "_run_owned", return_value=struct.pack("!II", 404, 0)):
                self.assertIsNone(observe_exact_tag(value))

            refs = 0

            def moved(payload, deadline):
                nonlocal refs
                url, _, _ = github_metadata._decode_request(payload)
                if url.endswith("/git/ref/tags/" + value.tag):
                    refs += 1
                    if refs == 2:
                        response = dict(ref="refs/tags/" + value.tag, object=dict(type="commit", sha=commit))
                        data = json.dumps(response).encode()
                        return struct.pack("!II", 200, len(data)) + data
                return metadata_worker(payload, deadline)

            with patch.object(github_metadata, "_run_owned", side_effect=moved):
                with self.assertRaisesRegex(ReleaseDispatchError, "tag_readback_conflict"):
                    observe_exact_tag(value)
            calls.clear()
            store = self.fixture.runtime_store()
            journal = build_readback_journal(store, ACTOR, authority=Mock(return_value=True))
            self.assertEqual(journal.reserve(value, "tag"), "reserved")
            with patch.object(github_metadata, "_run_owned", side_effect=metadata_worker):
                self.assertEqual(journal.reserve(value, "release"), "reserved")
                self.assertEqual(journal.reserve(value, "release"), "unknown")
                self.assertEqual(calls, [
                    f"/git/ref/tags/{value.tag}", f"/git/tags/{tag_oid}",
                    f"/git/commits/{commit}", f"/git/ref/tags/{value.tag}",
                ])
                self.assertEqual(journal.complete(value), "unknown")
            with store._transaction() as cursor:
                cursor.execute("SELECT result FROM factory.command_results WHERE idempotency_key=%s",
                               (value.key("release"),))
                self.assertEqual(cursor.fetchone()[0]["tag_object"], tag_oid)
                cursor.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                               (value.key("observed"),))
                self.assertEqual(cursor.fetchone()[0], 0)

    def test_completion_checks_exact_independent_release_readback(self):
        value = intent("9.0.104")
        exact = dict(repository="Dimkox/Getzilla", tag="v" + value.version,
                     tag_object="d" * 40, source_commit=value.source_commit, source_tree=value.source_tree,
                     release_id=11, asset_id=12, artifact_name=value.artifact_name,
                     artifact_sha256=value.artifact_sha256, artifact_size=value.artifact_size,
                     url=f"https://github.com/Dimkox/Getzilla/releases/tag/v{value.version}")
        with self.assertRaisesRegex(ReleaseDispatchError, "release_reservation_missing"):
            self.journal(observe_release=Mock(return_value=exact)).complete(value)
        self.journal().reserve(value, "tag")
        self.journal(observe_tag=Mock(return_value=tag(value))).reserve(value, "release")
        self.assertEqual(self.journal().complete(value), "unknown")
        for bad in (True, {**exact, "artifact_sha256": "e" * 64}, {**exact, "tag_object": "f" * 40}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ReleaseDispatchError, "release_readback"):
                self.journal(observe_release=Mock(return_value=bad)).complete(value)
        observer = Mock(return_value=exact)
        self.assertEqual(self.journal(observe_release=observer).complete(value), "observed")
        self.assertEqual(self.journal(observe_release=observer).complete(value), "observed")
        with self.assertRaises(StoreError):
            self.journal(observe_release=Mock(return_value={**exact, "release_id": 13})).complete(value)
        self.assertEqual(self.journal().complete(value), "unknown")
        self.assertEqual(self.journal().reserve(value, "release"), "unknown")
        with self.fixture.runtime_store()._transaction() as cursor:
            cursor.execute("SELECT count(*) FROM factory.command_results WHERE idempotency_key=%s",
                           (value.key("observed"),))
            self.assertEqual(cursor.fetchone()[0], 1)
