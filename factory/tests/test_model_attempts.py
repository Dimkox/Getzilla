"""The raw answers of the model calls of one packet: spool, store and retention (GZDEV-426 FR01/02).

Every scenario is synthetic: a fake upstream, a socket pair, temporary directories. No model is
called and no network is opened.
"""

import errno
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from factory.tests.test_model_proxy import TemporaryRoot
from getzilla_factory import model_attempts, model_proxy
from getzilla_factory.launcher import LocalWriterDispatch
from getzilla_factory.model_attempts import AttemptStoreError, ModelAttemptStore
from getzilla_factory.model_proxy import raw_spool_path, read_usage_records

PAYLOAD = json.dumps({"model": "free/model:free", "choices": [{"message": {"content": "FIXTURE-PRIVATE-ANSWER"},
                                                                "finish_reason": "stop"}],
                      "usage": {"prompt_tokens": 3, "completion_tokens": 5}}).encode()


def _answer(usage=True):
    return json.dumps({"model": "free/model:free",
                       "choices": [{"message": {"content": "FIXTURE-PRIVATE-ANSWER"}, "finish_reason": "stop"}],
                       **({"usage": {"prompt_tokens": 3, "completion_tokens": 5}} if usage else {})}).encode()


class RawSpoolTests(TemporaryRoot):
    def proxy_for(self, path):
        return self.proxy(socket_path=path, upstream="https://example.test/v1",
                          allowed=("POST /chat/completions",))

    def serve(self, proxy, payload):
        connection, client = Mock(), Mock()
        body = b"{}"
        with patch.object(proxy, "_read_request", return_value=("POST", "/chat/completions",
                                                                {"host": "example.test"}, body)), \
                patch.object(proxy, "_forward", return_value=(200, "OK", {}, payload)), \
                patch.object(proxy, "_reply") as reply, patch.object(proxy, "_reply_error") as error:
            proxy._serve_connection(connection, client)
        return reply, error

    def spooled(self, path):
        return sorted(os.listdir(raw_spool_path(path)))

    def test_the_raw_answer_is_spooled_before_the_writer_receives_one_byte(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        order = []
        connection, client = Mock(), Mock()
        with patch.object(proxy, "_read_request", return_value=("POST", "/chat/completions",
                                                                {"host": "example.test"}, b"{}")), \
                patch.object(proxy, "_forward", return_value=(200, "OK", {}, PAYLOAD)), \
                patch.object(proxy, "_reply", side_effect=lambda *args: order.append("reply")), \
                patch.object(proxy, "_reply_error") as error:
            proxy._serve_connection(connection, client)
        error.assert_not_called()
        records = [record for record in read_usage_records(path)[0] if record.get("kind") != "proxy_start"]
        self.assertEqual(len(records), 1)
        raw = records[0]["raw"]
        self.assertEqual(order, ["reply"])
        self.assertEqual(self.spooled(path), [raw["name"]])
        kept = (raw_spool_path(path) / raw["name"]).read_bytes()
        self.assertEqual(kept, PAYLOAD)
        self.assertEqual((raw["bytes"], raw["sha256"], raw["whole"]),
                         (len(PAYLOAD), hashlib.sha256(PAYLOAD).hexdigest(), True))
        self.assertEqual((records[0]["model"], records[0]["status"]), ("free/model:free", 200))
        # The spool is private: the payload is readable by the service account only.
        metadata = (raw_spool_path(path) / raw["name"]).lstat()
        self.assertEqual(metadata.st_mode & 0o777, 0o600)
        self.assertEqual(raw_spool_path(path).lstat().st_mode & 0o777, 0o700)
        self.assertEqual(self.spooled(path), os.listdir(raw_spool_path(path)))

    def test_two_answers_of_one_retry_are_two_spooled_files_in_order(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        self.serve(proxy, b"FIXTURE-FIRST-REFUSED")
        self.serve(proxy, PAYLOAD)
        records = [record for record in read_usage_records(path)[0] if record.get("kind") != "proxy_start"]
        self.assertEqual([record["raw"]["name"] for record in records], self.spooled(path))
        self.assertNotEqual(records[0]["raw"]["sha256"], records[1]["raw"]["sha256"])
        self.assertEqual((raw_spool_path(path) / records[0]["raw"]["name"]).read_bytes(),
                         b"FIXTURE-FIRST-REFUSED")

    def test_an_answer_whose_raw_copy_could_not_be_written_is_refused_and_not_recorded(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        # A directory that is a file: the spool cannot be created below it.
        raw_spool_path(path).write_bytes(b"not a directory")
        reply, error = self.serve(proxy, PAYLOAD)
        reply.assert_not_called()
        error.assert_called_once()
        self.assertEqual(error.call_args.args[1], 502)
        # No record names an answer that was not delivered; the spend is kept, and the proxy takes
        # no further request until a restart.
        records = [record for record in read_usage_records(path)[0] if record.get("kind") != "proxy_start"]
        self.assertEqual(len(records), 1)
        self.assertNotIn("raw", records[0])
        self.assertTrue(proxy._usage_journal_failed)
        connection = Mock()
        with patch.object(proxy, "_reply_error") as refused:
            proxy._serve_connection(connection, Mock())
        refused.assert_called_once()
        self.assertEqual(refused.call_args.args[1:], (503, "model_proxy_usage_journal_failed"))

    def test_a_refused_upstream_answer_is_spooled_and_recorded_like_any_answer(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        connection, client = Mock(), Mock()
        body = b'{"error": {"message": "rate limited", "code": 429}}'
        with patch.object(proxy, "_read_request", return_value=("POST", "/chat/completions",
                                                                {"host": "example.test"}, b"{}")), \
                patch.object(proxy, "_forward", return_value=(429, "Too Many Requests", {}, body)), \
                patch.object(proxy, "_reply"):
            proxy._serve_connection(connection, client)
        records = [record for record in read_usage_records(path)[0] if record.get("kind") != "proxy_start"]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["status"], 429)
        self.assertIsNone(records[0]["usage"])
        self.assertEqual((raw_spool_path(path) / records[0]["raw"]["name"]).read_bytes(), body)

    def test_a_spool_directory_that_is_not_private_refuses_the_answer(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        raw_spool_path(path).mkdir(mode=0o755)
        reply, error = self.serve(proxy, PAYLOAD)
        reply.assert_not_called()
        error.assert_called_once()
        self.assertEqual(error.call_args.args[1], 502)
        self.assertEqual(list(raw_spool_path(path).iterdir()), [])
        self.assertTrue(proxy._usage_journal_failed)

    def test_a_sweep_runs_again_between_two_connections_of_a_running_proxy(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        self.serve(proxy, PAYLOAD)
        spool = raw_spool_path(path)
        old = sorted(spool.iterdir())[0]
        os.utime(old, (time.time() - model_proxy.RAW_SPOOL_RETENTION_SECONDS - 60,) * 2)
        proxy._last_sweep -= model_proxy.RAW_SWEEP_INTERVAL_SECONDS
        with patch.object(proxy, "_read_request", side_effect=model_proxy._BadRequest(400, "x")), \
                patch.object(proxy, "_reply_error"):
            proxy._serve_connection(Mock(), Mock())
        self.assertEqual(list(spool.iterdir()), [])

    def test_the_spool_is_the_directory_the_units_name_or_beside_the_journal(self):
        path = Path(tempfile.gettempdir()) / "model.sock"
        with patch.dict(model_proxy.os.environ, {"GETZILLA_MODEL_SPOOL_DIR": ""}):
            self.assertEqual(raw_spool_path(path), path.with_name("model.sock.raw"))
        with patch.dict(model_proxy.os.environ, {"GETZILLA_MODEL_SPOOL_DIR": "/var/cache/getzilla-factory-raw-spool"}):
            self.assertEqual(raw_spool_path(path), Path("/var/cache/getzilla-factory-raw-spool"))
        for bad in ("relative/dir", "/only", "/var/../etc"):
            with self.subTest(bad=bad), patch.dict(model_proxy.os.environ, {"GETZILLA_MODEL_SPOOL_DIR": bad}):
                with self.assertRaises(model_proxy.ModelProxyError):
                    raw_spool_path(path)

    def test_a_transport_failure_records_no_raw_file_and_keeps_the_record(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        connection, client = Mock(), Mock()
        with patch.object(proxy, "_read_request", return_value=("POST", "/chat/completions",
                                                                {"host": "example.test"}, b"{}")), \
                patch.object(proxy, "_forward", side_effect=model_proxy.httpx.ReadTimeout("x")), \
                patch.object(proxy, "_reply_error"):
            proxy._serve_connection(connection, client)
        records = [record for record in read_usage_records(path)[0] if record.get("kind") != "proxy_start"]
        self.assertEqual(len(records), 1)
        self.assertNotIn("raw", records[0])
        self.assertEqual(raw_spool_path(path).is_dir(), False)

    def test_the_journal_reader_refuses_a_malformed_raw_record(self):
        bad = {"received_at": "2027-01-01T00:00:00+00:00", "method": "POST", "path": "/chat/completions",
               "status": 200, "usage": None, "complete": False, "raw": {"name": "../x.raw", "bytes": 1,
                                                                        "sha256": "a" * 64, "whole": True}}
        with self.assertRaises(ValueError):
            model_proxy._decode_usage_record(json.dumps(bad).encode())
        bad["raw"]["name"] = "1" * 19 + ".raw"
        self.assertEqual(model_proxy._decode_usage_record(json.dumps(bad).encode()), bad)

    def test_the_sweep_removes_only_old_spooled_answers(self):
        path = self.private_directory() / "model.sock"
        proxy = self.proxy_for(path)
        self.serve(proxy, PAYLOAD)
        spool = raw_spool_path(path)
        old, new = sorted(spool.iterdir())[0], None
        os.utime(old, (time.time() - model_proxy.RAW_SPOOL_RETENTION_SECONDS - 60,) * 2)
        self.serve(proxy, PAYLOAD)
        new = [item for item in sorted(spool.iterdir()) if item != old]
        proxy._sweep_raw_spool()
        self.assertEqual(sorted(item.name for item in spool.iterdir()), [item.name for item in new])


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.runtime, self.spool = self.root / "runtime", self.root / "spool"
        self.runtime.mkdir(mode=0o700)
        self.spool.mkdir(mode=0o700)
        self.clock = SimpleNamespace(now=1_800_000_000.0)
        self.store = ModelAttemptStore(self.runtime, now=lambda:
                                       model_attempts.datetime.fromtimestamp(self.clock.now, model_attempts.timezone.utc))
        self.task, self.run = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
        self.other = "33333333-3333-4333-8333-333333333333"

    def spool_answer(self, payload, name=None):
        # Every answer has its own name and its own recording time on the clock of the store.
        stamp = int(self.clock.now * 1_000_000_000)
        self.clock.now += 1
        name = name or str(stamp) + ".raw"
        path = self.spool / name
        path.write_bytes(payload)
        os.utime(path, (self.clock.now - 1, self.clock.now - 1))
        return {"received_at": "2027-01-01T00:00:00+00:00", "method": "POST", "path": "/chat/completions",
                "status": 200, "usage": {"input_tokens": 1, "output_tokens": 2}, "complete": True,
                "model": "free/model:free",
                "raw": {"name": name, "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                        "whole": True}}

    def archived(self, task=None):
        return sorted(path.name for path in
                      (self.store.root / (task or self.task) / self.run).iterdir())

    def test_archive_moves_the_raw_answers_and_keeps_the_metadata_without_payload(self):
        first, second = self.spool_answer(b"FIXTURE-REFUSED"), self.spool_answer(b"FIXTURE-ACCEPTED")
        self.store.archive(self.spool, [first, second], task_id=self.task, run_id=self.run,
                           repository_id="Dimkox/Getzilla")
        self.assertEqual(self.archived(), ["attempt-1.raw", "attempt-2.raw", "attempts.json"])
        self.assertEqual((self.store.root / self.task / self.run / "attempt-2.raw").read_bytes(),
                         b"FIXTURE-ACCEPTED")
        self.assertEqual(os.listdir(self.spool), [])
        metadata = (self.store.root / self.task / self.run / "attempts.json").read_text()
        self.assertNotIn("FIXTURE", metadata)
        document = json.loads(metadata)
        self.assertEqual([item["attempt"] for item in document["attempts"]], [1, 2])
        self.assertEqual(document["attempts"][1]["model"], "free/model:free")
        self.assertEqual(document["attempts"][1]["sha256"], second["raw"]["sha256"])
        self.assertEqual(self.store.root.lstat().st_mode & 0o777, 0o700)
        self.assertEqual((self.store.root / self.task / self.run).lstat().st_mode & 0o777, 0o700)

    def cross_device(self, failure=None):
        """The proxy spool (/run) and the store (/var/lib) of the deployment are distinct
        filesystems: the kernel refuses a hard link between them (EXDEV)."""
        link = model_attempts.os.link

        def refused(source, target):
            if Path(source).parent == self.spool and str(target).endswith(".raw"):
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            if failure is not None and str(source).endswith(".copy"):
                raise OSError(failure, "copy refused")
            return link(source, target)

        return patch.object(model_attempts.os, "link", refused)

    def test_archive_copies_the_answer_when_the_spool_is_on_another_filesystem(self):
        record = self.spool_answer(b"FIXTURE-OTHER-FS")
        recorded = (self.spool / record["raw"]["name"]).stat().st_mtime_ns
        with self.cross_device():
            self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        # The copy keeps the recording time: it is the clock of the retention.
        self.assertEqual((self.store.root / self.task / self.run / "attempt-1.raw").stat().st_mtime_ns, recorded)
        self.assertEqual((self.store.root / self.task / self.run / "attempt-1.raw").read_bytes(),
                         b"FIXTURE-OTHER-FS")
        self.assertEqual(os.listdir(self.spool), [])
        self.assertEqual(self.archived(), ["attempt-1.raw", "attempts.json"])
        self.assertEqual((self.store.root / self.task / self.run / "attempt-1.raw").lstat().st_mode & 0o777,
                         0o600)

    def test_a_copy_across_filesystems_that_fails_leaves_no_target_and_no_temporary(self):
        record = self.spool_answer(b"FIXTURE-OTHER-FS")
        with self.cross_device(errno.ENOSPC):
            with self.assertRaisesRegex(AttemptStoreError, "^store_unavailable$"):
                self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        self.assertEqual(sorted(path.name for path in (self.spool).iterdir()), [record["raw"]["name"]])
        self.assertEqual(sorted(path.name for path in (self.store.root / self.task / self.run).iterdir()), [])

    def test_an_earlier_copy_of_the_same_attempt_is_never_replaced(self):
        record = self.spool_answer(b"FIXTURE")
        link = model_attempts.os.link

        def racing(source, target):
            # A concurrent archive of the same run published its copy between the check of the
            # target and this call.
            Path(target).write_bytes(b"EARLIER")
            return link(source, target)

        with patch.object(model_attempts.os, "link", racing):
            with self.assertRaisesRegex(AttemptStoreError, "^raw_answer_conflict$"):
                self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        self.assertEqual((self.store.root / self.task / self.run / "attempt-1.raw").read_bytes(), b"EARLIER")
        self.assertEqual(sorted(os.listdir(self.spool)), [record["raw"]["name"]])

    def test_a_transport_failure_keeps_the_number_of_its_attempt_and_no_file(self):
        failure = {"received_at": "2027-01-01T00:00:00+00:00", "method": "POST", "path": "/chat/completions",
                   "status": 502, "usage": None, "complete": False}
        answer = self.spool_answer(b"FIXTURE-SECOND")
        self.store.archive(self.spool, [failure, answer], task_id=self.task, run_id=self.run, repository_id="r")
        self.assertEqual(self.archived(), ["attempt-2.raw", "attempts.json"])
        document = json.loads((self.store.root / self.task / self.run / "attempts.json").read_text())
        self.assertEqual([item["attempt"] for item in document["attempts"]], [1, 2])
        self.assertEqual(document["attempts"][0]["http_status"], 502)
        self.assertNotIn("raw", document["attempts"][0])

    def test_a_changed_answer_stays_in_the_spool_when_it_is_refused(self):
        record = self.spool_answer(b"FIXTURE")
        (self.spool / record["raw"]["name"]).write_bytes(b"CHANGED")
        with self.assertRaisesRegex(AttemptStoreError, "^raw_answer_conflict$"):
            self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        self.assertEqual((self.spool / record["raw"]["name"]).read_bytes(), b"CHANGED")
        self.assertEqual(self.archived(), [])

    def test_a_symlink_in_the_store_is_never_followed(self):
        record = self.spool_answer(b"FIXTURE")
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        self.store._root(create=True)
        (self.store.root / self.task).symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(AttemptStoreError, "^store_not_private$"):
            self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        self.assertEqual(os.listdir(outside), [])
        self.assertEqual(sorted(os.listdir(self.spool)), [record["raw"]["name"]])
        self.assertFalse(self.store.forget(self.task))

    def test_nothing_but_an_identifier_becomes_a_path_component(self):
        for value in ("../" + self.task, "/etc", "a/../../x", "%2e%2e%2f" + self.task, self.task + "\x00",
                      self.task + "/../" + self.other, "x" * 65, "", None, 7):
            with self.subTest(value=value):
                with self.assertRaisesRegex(AttemptStoreError, "^identity_invalid$"):
                    self.store.archive(self.spool, [], task_id=self.task, run_id=value, repository_id="r")
                self.assertFalse((self.store.root / self.task).exists())

    def test_a_run_that_belongs_to_another_repository_is_never_written_again(self):
        record = self.spool_answer(b"FIXTURE")
        self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="owner/one")
        other = self.spool_answer(b"OTHER-REPOSITORY")
        with self.assertRaisesRegex(AttemptStoreError, "^identity_invalid$"):
            self.store.archive(self.spool, [other], task_id=self.task, run_id=self.run, repository_id="owner/two")
        self.assertEqual(self.archived(), ["attempt-1.raw", "attempts.json"])
        self.assertEqual((self.store.root / self.task / self.run / "attempt-1.raw").read_bytes(), b"FIXTURE")

    def test_the_sweep_removes_a_temporary_copy_of_a_killed_archive(self):
        record = self.spool_answer(b"FIXTURE")
        self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        run_directory = self.store.root / self.task / self.run
        (run_directory / "attempt-2.raw.copy").write_bytes(b"PARTIAL")
        os.utime(run_directory / "attempt-2.raw.copy", (self.clock.now - model_attempts.TEMPORARY_SECONDS - 60,) * 2)
        removed = self.store.sweep()
        self.assertEqual(removed["temporary"], 1)
        self.assertEqual(self.archived(), ["attempt-1.raw", "attempts.json"])

    def test_archive_is_idempotent_and_refuses_a_lost_or_changed_answer(self):
        record = self.spool_answer(b"FIXTURE")
        self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        self.assertEqual((self.store.root / self.task / self.run / "attempt-1.raw").read_bytes(), b"FIXTURE")
        import shutil
        shutil.rmtree(self.store.root / self.task / self.run)
        lost = self.spool_answer(b"LOST")
        (self.spool / lost["raw"]["name"]).unlink()
        with self.assertRaisesRegex(AttemptStoreError, "^raw_answer_missing$"):
            self.store.archive(self.spool, [lost], task_id=self.task, run_id=self.run, repository_id="r")
        import shutil
        shutil.rmtree(self.store.root / self.task / self.run)
        changed = self.spool_answer(b"CHANGED")
        (self.spool / changed["raw"]["name"]).write_bytes(b"OTHER")
        with self.assertRaisesRegex(AttemptStoreError, "^raw_answer_conflict$"):
            self.store.archive(self.spool, [changed], task_id=self.task, run_id=self.run, repository_id="r")

    def test_a_symlink_in_the_spool_or_the_store_is_never_followed(self):
        outside = self.root / "outside.raw"
        outside.write_bytes(b"OUTSIDE")
        record = self.spool_answer(b"X")
        (self.spool / record["raw"]["name"]).unlink()
        (self.spool / record["raw"]["name"]).symlink_to(outside)
        with self.assertRaisesRegex(AttemptStoreError, "^raw_answer_missing$"):
            self.store.archive(self.spool, [record], task_id=self.task, run_id=self.run, repository_id="r")
        self.assertEqual(outside.read_bytes(), b"OUTSIDE")

    def test_the_terminal_success_of_the_task_removes_every_answer_of_every_run(self):
        self.store.archive(self.spool, [self.spool_answer(b"A")], task_id=self.task, run_id=self.run,
                           repository_id="r")
        self.store.archive(self.spool, [self.spool_answer(b"B")], task_id=self.other, run_id=self.run,
                           repository_id="r")
        self.assertTrue(self.store.forget(self.task))
        self.assertFalse((self.store.root / self.task).exists())
        self.assertTrue((self.store.root / self.other / self.run / "attempt-1.raw").exists())
        self.assertFalse(self.store.forget(self.task))

    def test_the_sweep_deletes_expired_payloads_keeps_metadata_and_honours_the_task_status(self):
        old = self.spool_answer(b"OLD")
        self.store.archive(self.spool, [old, self.spool_answer(b"NEW")], task_id=self.task, run_id=self.run,
                           repository_id="r")
        self.clock.now += model_attempts.RETENTION_SECONDS + 60
        done = self.spool_answer(b"FRESH")
        self.store.archive(self.spool, [done], task_id=self.other, run_id=self.run, repository_id="r")
        removed = self.store.sweep(status_of=lambda task_id: "needs_human")
        self.assertEqual(removed, {"tasks": 0, "expired": 2, "temporary": 0})
        self.assertEqual(self.archived(), ["attempts.json"])
        self.assertTrue((self.store.root / self.other / self.run / "attempt-1.raw").exists())
        # Repeated sweeps are idempotent; a task in its terminal success loses its directory.
        self.assertEqual(self.store.sweep(status_of=lambda task_id: "needs_human"),
                         {"tasks": 0, "expired": 0, "temporary": 0})
        removed = self.store.sweep(status_of=lambda task_id: "ready_for_human" if task_id == self.other
                                   else "needs_human")
        self.assertEqual(removed, {"tasks": 1, "expired": 0, "temporary": 0})
        self.assertFalse((self.store.root / self.other).exists())
        # A status that cannot be read keeps the answers (fail closed) and raises nothing.
        def unknown(task_id):
            raise AttemptStoreError("task_status_unavailable")
        self.assertEqual(self.store.sweep(status_of=unknown), {"tasks": 0, "expired": 0, "temporary": 0})

    def test_nothing_before_the_retention_is_touched_and_an_unreadable_status_keeps_all(self):
        self.store.archive(self.spool, [self.spool_answer(b"FRESH")], task_id=self.task, run_id=self.run,
                           repository_id="r")
        self.clock.now += model_attempts.RETENTION_SECONDS - 60
        self.assertEqual(self.store.sweep(status_of=lambda task_id: "needs_human"), {"tasks": 0, "expired": 0, "temporary": 0})
        self.assertEqual(self.archived(), ["attempt-1.raw", "attempts.json"])

    def test_the_store_refuses_a_root_that_is_not_private_and_foreign_identities(self):
        self.store.archive(self.spool, [self.spool_answer(b"A")], task_id=self.task, run_id=self.run,
                           repository_id="r")
        self.store.root.chmod(0o755)
        with self.assertRaisesRegex(AttemptStoreError, "^store_not_private$"):
            self.store.sweep()
        self.store.root.chmod(0o700)
        with self.assertRaisesRegex(AttemptStoreError, "^identity_invalid$"):
            self.store.archive(self.spool, [], task_id="../" + self.task, run_id=self.run, repository_id="r")


class LauncherWiringTests(unittest.TestCase):
    def dispatch(self, runtime_root, spool, records, statuses):
        profile = SimpleNamespace(runtime_root=runtime_root, model=None, repository_root=runtime_root)
        service = Mock()
        service.get_task.return_value = SimpleNamespace(status=statuses)
        dispatch = LocalWriterDispatch.__new__(LocalWriterDispatch)
        dispatch.profile, dispatch.service, dispatch.actor = profile, service, "worker"
        return dispatch

    def test_a_lost_raw_answer_ends_the_run_with_its_typed_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "runtime").mkdir(mode=0o700)
            record = {"raw": {"name": "1" * 25 + ".raw", "bytes": 1, "sha256": "a" * 64, "whole": True}}
            dispatch = self.dispatch(root / "runtime", root / "spool", [record], "needs_human")
            packet = SimpleNamespace(task_id="11111111-1111-4111-8111-111111111111",
                                     run_id="22222222-2222-4222-8222-222222222222", repository_id="r")
            from getzilla_factory.launcher import LauncherError
            with self.assertRaisesRegex(LauncherError, "^model_attempts_raw_answer_missing$"):
                dispatch._archive_attempts([record], packet, spool=root / "spool")

    def test_the_retention_runs_before_the_dispatch_with_the_status_of_the_task(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = ModelAttemptStore(root)
            store.archive(root, [], task_id="11111111-1111-4111-8111-111111111111",
                          run_id="22222222-2222-4222-8222-222222222222", repository_id="r")
            dispatch = self.dispatch(root, root, [], "ready_for_human")
            dispatch._sweep_attempts()
            self.assertFalse((root / "model-attempts" / "11111111-1111-4111-8111-111111111111").exists())
            # An accepted result removes the answers of its task at once, whatever the service
            # answers about the status afterwards.
            store.archive(root, [], task_id="11111111-1111-4111-8111-111111111111",
                          run_id="22222222-2222-4222-8222-222222222222", repository_id="r")
            dispatch.service.get_task.reset_mock()
            dispatch._forget_attempts("11111111-1111-4111-8111-111111111111")
            self.assertFalse((root / "model-attempts" / "11111111-1111-4111-8111-111111111111").exists())
            dispatch.service.get_task.assert_not_called()


if __name__ == "__main__":
    unittest.main()
