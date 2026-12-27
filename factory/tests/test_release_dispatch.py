"""Release reservation contracts with the real Factory command-results ledger."""

from dataclasses import replace
import unittest

from getzilla_factory.models import Actor
from getzilla_factory.release_dispatch import (
    ReleaseDispatchError, ReleaseIntent, ReleaseTagObservation,
)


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
