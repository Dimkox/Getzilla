"""The continuation state contract: one document holds the intake and the publication during a transition."""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from getzilla_factory import continuation

NOW = 1_800_000_000
TIP = "a" * 40
OLD = "b" * 40
KEYS = {"schema_version", "stage", "target", "previous", "previous_issue", "issue", "attempt", "since", "reason"}


def document(**changes):
    base = dict(schema_version=1, stage="qualify", target=TIP, previous=OLD, previous_issue=1331,
                issue=None, attempt=1, since=NOW - 5, reason=None)
    base.update(changes)
    return base


def encoded(**changes):
    return json.dumps(document(**changes), sort_keys=True).encode()


def stage_record(stage):
    if stage == "idle":
        return document(stage="idle", target=None, previous=None, previous_issue=None, attempt=0)
    if stage == "blocked":
        return document(stage="blocked", reason="ci_failed")
    return document(stage=stage)


class DecodeTests(unittest.TestCase):
    def test_every_active_stage_and_the_idle_document_decode(self):
        for stage in continuation.STAGES:
            with self.subTest(stage=stage):
                decoded = continuation.decode(json.dumps(stage_record(stage), sort_keys=True).encode(), now=NOW)
                self.assertEqual(set(decoded), KEYS)
                self.assertEqual(decoded["stage"], stage)
        self.assertEqual(continuation.decode(encoded(stage="rebind", issue=1148), now=NOW)["issue"], 1148)

    def test_wrong_documents_are_refused(self):
        wrong = [
            b"", b"null", b"[]", encoded().replace(b'"attempt": 1', b'"attempt": 1, "attempt": 1'),
            json.dumps(dict(document(), extra=1)).encode(),
            json.dumps({key: value for key, value in document().items() if key != "reason"}).encode(),
            encoded(schema_version=2), encoded(stage="unknown"), encoded(stage="idle"),
            encoded(target="A" * 40), encoded(target=None), encoded(previous="short"), encoded(previous_issue=0),
            encoded(previous_issue=True), encoded(issue="1148"), encoded(attempt=True), encoded(attempt=0),
            encoded(attempt=4), encoded(since=NOW + 1), encoded(since="123"), encoded(reason="x" * 121),
            encoded(stage="blocked", reason=None), encoded(stage="blocked", reason=""),
            b'{"schema_version": 1, "stage": "idle", "target": null, "previous": null, "previous_issue": null, "issue": 1, "attempt": 0, "since": %d, "reason": null}' % NOW,
            b'{"schema_version": 1, "stage": "idle", "target": null, "previous": null, "previous_issue": null, "issue": null, "attempt": 1, "since": %d, "reason": null}' % NOW,
            b" " * (continuation.MAX_BYTES + 1),
        ]
        for index, raw in enumerate(wrong):
            with self.subTest(index=index, head=raw[:40]):
                with self.assertRaises(continuation.ContractError):
                    continuation.decode(raw, now=NOW)
        with self.assertRaises(continuation.ContractError):
            continuation.decode(encoded(), now=NOW - 10)


class HoldTests(unittest.TestCase):
    def test_an_absent_document_holds_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(continuation.hold(Path(directory) / "continuation.json", now=NOW))

    def test_idle_holds_nothing_and_every_other_stage_holds_with_its_name(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "continuation.json"
            continuation.write_state(path, stage_record("idle"), now=NOW)
            self.assertIsNone(continuation.hold(path, now=NOW))
            for stage in continuation.STAGES:
                if stage == "idle":
                    continue
                continuation.write_state(path, stage_record(stage), now=NOW)
                self.assertEqual(continuation.hold(path, now=NOW), "continuation_" + stage, stage)

    def test_an_invalid_or_unreadable_document_holds(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "continuation.json"
            path.write_bytes(b"{")
            self.assertEqual(continuation.hold(path, now=NOW), "continuation_invalid")
            path.write_bytes(json.dumps(dict(document(), stage="idle", target=None, previous=None, previous_issue=None,
                                             attempt=0, extra=1)).encode())
            self.assertEqual(continuation.hold(path, now=NOW), "continuation_invalid")
            path.unlink()
            path.mkdir()
            self.assertEqual(continuation.hold(path, now=NOW), "continuation_unreadable")
            # A stand without the coordinator has no document at all: nothing holds there.
            self.assertIsNone(continuation.hold(Path(directory) / "missing" / "continuation.json", now=NOW))

    def test_the_publication_is_held_only_outside_qualify_and_quiesce(self):
        # Two kinds of hold: the intake waits for idle; a finished result may still leave the stand
        # while its base is qualified or the stand waits for its work, never from intake_off on.
        self.assertEqual(continuation.PUBLICATION_OPEN_STAGES, frozenset({"idle", "qualify", "quiesce"}))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "continuation.json"
            for stage in continuation.STAGES:
                with self.subTest(stage=stage):
                    continuation.write_state(path, stage_record(stage), now=NOW)
                    intake = continuation.hold(path, now=NOW)
                    publication = continuation.hold(path, now=NOW, kind="publication")
                    if stage == "idle":
                        self.assertIsNone(intake)
                        self.assertIsNone(publication)
                    else:
                        self.assertEqual(intake, "continuation_" + stage)
                        expected = None if stage in continuation.PUBLICATION_OPEN_STAGES else "continuation_" + stage
                        self.assertEqual(publication, expected)
            # An unknown kind is the strict one, and a damaged document holds every kind.
            continuation.write_state(path, stage_record("quiesce"), now=NOW)
            self.assertEqual(continuation.hold(path, now=NOW, kind="something"), "continuation_quiesce")
            path.write_bytes(b"{")
            self.assertEqual(continuation.hold(path, now=NOW, kind="publication"), "continuation_invalid")
            self.assertEqual(continuation.hold(path, now=NOW, kind="intake"), "continuation_invalid")


class WriteTests(unittest.TestCase):
    def test_the_document_is_replaced_atomically_and_reads_back(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "continuation.json"
            continuation.write_state(path, document(), now=NOW)
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644 and info.st_nlink == 1)
            continuation.write_state(path, document(stage="release", attempt=2, reason=None), now=NOW + 1)
            self.assertEqual(continuation.read_state(path, now=NOW + 2)["stage"], "release")
            self.assertEqual(sorted(item.name for item in Path(directory).iterdir()), ["continuation.json"])

    def test_a_wrong_document_is_not_written(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "continuation.json"
            for record in (document(attempt=9), document(stage="idle"), dict(document(), extra=1)):
                with self.subTest(record=record.get("attempt"), stage=record["stage"]):
                    with self.assertRaises(continuation.ContractError):
                        continuation.write_state(path, record, now=NOW)
            self.assertEqual(list(Path(directory).iterdir()), [])
            with self.assertRaises(continuation.ContractError):
                continuation.read_state(path, now=NOW)


class JournalTests(unittest.TestCase):
    def test_the_journal_appends_one_line_per_record_and_reads_back(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "journal.jsonl"
            first = dict(at=NOW, stage="qualify", target=TIP, previous=OLD, issue=None, result="done", seconds=3)
            second = dict(at=NOW + 9, stage="quiesce", target=TIP, previous=OLD, issue=1148, result="done", seconds=1)
            continuation.append_journal(path, first)
            continuation.append_journal(path, second)
            self.assertEqual(continuation.read_journal(path), [first, second])
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o644)
            self.assertEqual(path.read_bytes().count(b"\n"), 2)

    def test_the_journal_refuses_lines_that_are_not_short_objects(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "journal.jsonl"
            for record in ([1], {"at": "x" * 5000}, "text"):
                with self.subTest(record=str(record)[:20]):
                    with self.assertRaises(continuation.ContractError):
                        continuation.append_journal(path, record)
            self.assertFalse(path.exists())
            path.write_bytes(b'{"at": 1}\nnot json\n')
            with self.assertRaises(continuation.ContractError):
                continuation.read_journal(path)

    def test_a_short_write_of_one_record_is_completed(self):
        # A write can be shorter than the line (a full disk, a signal): the rest follows at once, so
        # the journal never keeps a cut line that read_journal would refuse for good.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "journal.jsonl"
            record = dict(at=NOW, stage="qualify", target=TIP, previous=OLD, issue=None, result="done", seconds=3)
            real_write = os.write
            with mock.patch.object(continuation.os, "write", lambda descriptor, data: real_write(descriptor, data[:7])):
                continuation.append_journal(path, record)
            self.assertEqual(continuation.read_journal(path), [record])


if __name__ == "__main__":
    unittest.main()
