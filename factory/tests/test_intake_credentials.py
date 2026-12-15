"""Offline credential custody checks. Use synthetic data only."""
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform == "linux", "systemd credentials require Linux")
class IntakeCredentialTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.actors = self.directory / "actors.json"
        self.actors.touch(mode=0o600)
        self.actors.write_bytes(b'{"actors":[]}')

    def test_substituted_file_with_foreign_owner_is_rejected_before_read(self):
        from factory.runtime.intake_credentials import read_actors

        uid = os.geteuid()
        original = os.fstat
        replacement = self.directory / "replacement"
        replacement.touch(mode=0o600)
        replacement.replace(self.actors)
        inode = self.actors.stat().st_ino

        def foreign_owner(fd):
            info = original(fd)
            if info.st_ino == inode and stat.S_ISREG(info.st_mode):
                fields = list(info)
                fields[stat.ST_UID] = uid + 1
                return os.stat_result(fields)
            return info

        with patch.object(os, "fstat", side_effect=foreign_owner), patch.object(os, "read") as read:
            with self.assertRaisesRegex(ValueError, "untrusted actors file"):
                read_actors(self.directory, uid)
            read.assert_not_called()

    def test_private_single_link_only(self):
        from factory.runtime.intake_credentials import read_actors

        uid = os.geteuid()
        self.assertEqual(read_actors(self.directory, uid), self.actors.read_bytes())
        self.actors.chmod(0o640)
        with self.assertRaises(ValueError):
            read_actors(self.directory, uid)
        self.actors.chmod(0o600)
        link = self.directory / "alias"
        os.link(self.actors, link)
        with self.assertRaises(ValueError):
            read_actors(self.directory, uid)
        self.actors.unlink()
        self.actors.symlink_to(link)
        with self.assertRaises(OSError):
            read_actors(self.directory, uid)

    def test_schedule_requires_read_only_credential_matching_live_source(self):
        from scripts import getzilla_factory_intake as runner

        data = self.actors.read_bytes()
        with (patch.dict(os.environ, CREDENTIALS_DIRECTORY="/run/credentials/getzilla-factory-intake.service",
                         FACTORY_ACTORS_FILE="/etc/getzilla-factory/actors.json"),
              patch.object(Path, "resolve", autospec=True, side_effect=lambda path, **kw: path),
              patch.object(Path, "is_file", return_value=True),
              patch.object(os, "statvfs") as vfs,
              patch.object(Path, "open") as stream,
              patch("getzilla_factory.settings.read_private_file", return_value=data) as source):
            stream.return_value.__enter__.return_value.read.return_value = data
            vfs.return_value.f_flag = 0
            with self.assertRaises(ValueError):
                runner.scheduled_actors()
            vfs.return_value.f_flag = os.ST_RDONLY
            self.assertEqual(runner.scheduled_actors(), data)
            source.assert_called_once_with(Path("/etc/getzilla-factory/actors.json"), 65_536, single_link=True)
            source.return_value = b"changed"
            with self.assertRaises(ValueError):
                runner.scheduled_actors()

    def test_reauthentication_rejects_replaced_actor_document(self):
        import json
        from getzilla_factory import github_intake_preparer as preparer
        token = self.directory / "fixture"
        token.touch(mode=0o600)
        token.write_text("test-only-operator-token")
        document = json.dumps({"actors": [{
            "actor_id": "claw-operator", "kind": "operator", "scopes": ["task:submit"],
            "repositories": ["Dimkox/Getzilla"], "token_file": str(token),
        }]}).encode()
        self.actors.write_bytes(document)
        resolve = preparer.installed_actor_resolver(self.actors, token, snapshot=document)
        self.assertEqual(resolve().actor_id, "claw-operator")
        self.actors.write_bytes(document + b" ")
        with self.assertRaises(preparer.AuthorizationError):
            resolve()
        self.actors.write_bytes(document)
        original = preparer.load_actors

        def change_during_load(path):
            result = original(path)
            self.actors.write_bytes(document + b" ")
            return result

        with patch.object(preparer, "load_actors", side_effect=change_during_load):
            with self.assertRaises(preparer.AuthorizationError):
                resolve()
