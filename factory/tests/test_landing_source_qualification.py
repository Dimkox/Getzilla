"""Read-only prequalification tests on actual local Git and independent filesystem roots."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from getzilla_delivery.landing_publication_contracts import PublicationTargetV1
from getzilla_factory import landing_publication_cli
from getzilla_factory.landing_artifact import ExactGitLandingArtifactSource
from factory.tests.test_landing_renderer import _git, sealed_target


def commit_locale(repository):
    index = repository / "index.html"
    index.write_text(index.read_text(encoding="utf-8").replace(
        '<link rel="alternate" hreflang="x-default"',
        '<link rel="alternate" hreflang="ru" href="https://therealaidarkfactory.online/ru/">\n'
        '  <link rel="alternate" hreflang="x-default"',
    ), encoding="utf-8", newline="\n")
    ru = repository / "ru"
    ru.mkdir()
    (ru / "index.html").write_text("<html lang=\"ru\"></html>\n", encoding="utf-8", newline="\n")
    (ru / "roadmap.html").write_text("<html lang=\"ru\"></html>\n", encoding="utf-8", newline="\n")
    sitemap = repository / "sitemap.xml"
    sitemap.write_text(sitemap.read_text(encoding="utf-8").replace(
        "</urlset>",
        "<url><loc>https://therealaidarkfactory.online/ru/</loc></url>"
        "<url><loc>https://therealaidarkfactory.online/ru/roadmap.html</loc></url></urlset>",
    ), encoding="utf-8", newline="\n")
    _git(repository, "add", "--", "index.html", "ru", "sitemap.xml")
    _git(repository, "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid.local",
         "commit", "--no-gpg-sign", "-m", "Russian locale")
    return _git(repository, "rev-parse", "HEAD"), _git(repository, "rev-parse", "HEAD^{tree}")


def git_receipt(repository):
    return (_git(repository, "rev-parse", "HEAD"), _git(repository, "rev-parse", "HEAD^{tree}"),
            _git(repository, "for-each-ref", "--format=%(refname) %(objectname)"),
            (repository / ".git/index").read_bytes(),
            _git(repository, "--no-optional-locks", "status", "--porcelain"))


class LandingSourceQualificationTests(unittest.TestCase):
    def test_exact_pinned_source_is_only_readonly_compatible(self):
        with sealed_target() as (repository, sha, tree):
            before = git_receipt(repository)
            result = ExactGitLandingArtifactSource(repository).inspect_qualification(sha, tree)
            self.assertEqual([], result["reasons"])
            self.assertEqual(sha, result["source_sha"])
            self.assertEqual(7, result["hreflang_count"])
            self.assertEqual(_git(repository, "rev-parse", "HEAD:index.html"), result["index_object_id"])
            self.assertEqual(_git(repository, "rev-parse", "HEAD:sitemap.xml"), result["sitemap_object_id"])
            self.assertEqual([], result["unpackaged_routes"])
            self.assertFalse(result["remote_ref_verified"])
            self.assertEqual(before, git_receipt(repository))

    def test_real_git_locale_change_is_refused_and_missing_routes_are_exact(self):
        with sealed_target() as (repository, old_sha, old_tree):
            sha, tree = commit_locale(repository)
            before = git_receipt(repository)
            result = ExactGitLandingArtifactSource(repository).inspect_qualification(sha, tree)
            self.assertEqual(sha, result["source_sha"])
            self.assertEqual(old_sha, result["pinned_source_sha"])
            self.assertEqual(8, result["hreflang_count"])
            self.assertEqual(["ru/index.html", "ru/roadmap.html"], result["unpackaged_routes"])
            self.assertIn("source_epoch_unapproved", result["reasons"])
            self.assertIn("source_hreflang", result["reasons"])
            self.assertIn("source_manifest_routes_missing", result["reasons"])
            self.assertEqual([], result["missing_routes"])
            self.assertEqual(before, git_receipt(repository))
            # A locally exact old checkout cannot hide the supplied newer head.
            _git(repository, "checkout", "--detach", old_sha)
            stale = ExactGitLandingArtifactSource(repository).inspect_qualification(sha, tree)
            self.assertEqual(old_tree, stale["source_tree"])
            self.assertIn("source_observation_mismatch", stale["reasons"])

    def test_declared_route_without_a_git_blob_is_refused(self):
        with sealed_target() as (repository, _sha, _tree):
            commit_locale(repository)
            _git(repository, "rm", "--", "ru/roadmap.html")
            _git(repository, "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid.local",
                 "commit", "--no-gpg-sign", "-m", "broken locale manifest")
            sha = _git(repository, "rev-parse", "HEAD")
            tree = _git(repository, "rev-parse", "HEAD^{tree}")
            before = git_receipt(repository)
            result = ExactGitLandingArtifactSource(repository).inspect_qualification(sha, tree)
            self.assertEqual(["ru/roadmap.html"], result["missing_routes"])
            self.assertIn("source_git_members_missing", result["reasons"])
            self.assertEqual(before, git_receipt(repository))

    def test_cli_probe_never_opens_publication_state_or_authority(self):
        with sealed_target() as (repository, sha, tree), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target_root = root / "publication-target"
            target_root.mkdir(mode=0o700)
            (target_root / ".publication.lock").touch(mode=0o600)
            metadata = target_root.stat()
            target = PublicationTargetV1(1, "read-only-target", str(target_root),
                                         "https://therealaidarkfactory.online", os.geteuid(),
                                         metadata.st_dev, metadata.st_ino)
            args = ["qualify-source", "--config", "isolated",
                    "--source-repository", str(repository),
                    "--observed-source-sha", sha, "--observed-source-tree", tree]
            output = io.StringIO()
            with patch.object(landing_publication_cli, "_config", return_value=({}, target)), patch(
                "getzilla_delivery.landing_publication.PublicationStore",
                side_effect=AssertionError("readonly probe opened operation state"),
            ), redirect_stdout(output):
                self.assertEqual(0, landing_publication_cli.main(
                    args, authority=lambda *_: self.fail("read-only probe reached authority")))
            result = json.loads(output.getvalue())
            self.assertEqual("compatible_read_only", result["state"])
            self.assertEqual(target.target_digest, result["target_digest"])
            self.assertEqual("filesystem-landing", result["adapter"])
            self.assertFalse(result["qualified"])
            self.assertFalse(result["http_origin_verified"])
            self.assertEqual({".publication.lock"}, {item.name for item in target_root.iterdir()})

            # A different observed source, even with an otherwise valid target,
            # refuses compatibility and still opens no publication state.
            args[args.index("--observed-source-sha") + 1] = "f" * 40
            output = io.StringIO()
            with patch.object(landing_publication_cli, "_config", return_value=({}, target)), patch(
                "getzilla_delivery.landing_publication.PublicationStore",
                side_effect=AssertionError("readonly probe opened operation state"),
            ), redirect_stdout(output):
                self.assertEqual(2, landing_publication_cli.main(args))
            result = json.loads(output.getvalue())
            self.assertEqual("blocked", result["state"])
            self.assertIn("source_observation_mismatch", result["reasons"])
            self.assertFalse(result["qualified"])

            # An independently replaced directory must not pass even a
            # syntactically complete source. Keep both roots for verification.
            target_root.rename(root / "old-target")
            target_root.mkdir(mode=0o700)
            (target_root / ".publication.lock").touch(mode=0o600)
            output = io.StringIO()
            with patch.object(landing_publication_cli, "_config", return_value=({}, target)), redirect_stdout(output):
                self.assertEqual(2, landing_publication_cli.main(args))
            self.assertEqual("publication_target_replaced", json.loads(output.getvalue())["reason"])
            self.assertEqual({".publication.lock"}, {item.name for item in target_root.iterdir()})
