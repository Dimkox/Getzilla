
"""Local-only current Git staging epoch proof; never invokes publication or provider."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile

from factory.tests.test_landing_renderer import SOURCE_INDEX, _git, landing_spec, sealed_target
from getzilla_factory import landing_artifact, landing_renderer
from getzilla_factory.landing_coordinator import LandingCoordinator
from getzilla_factory.landing_evaluation import DeterministicLandingEvaluator

OLD_SHA = "fde60e040167c10975b00d11f578c4da6763069a"
OLD_TREE = "21817e70e079b772e1f3114a80dfc0320d1ada91"
STAGE_SHA = "6226aa0b86e1fe08c63724cc3761b3f788146b91"
STAGE_TREE = "788a40489683d627457e3780503d6127e44bdabf"
RU_TAG = '<link rel="alternate" hreflang="ru" href="https://therealaidarkfactory.online/ru/">'
DEFAULT_TAG = '<link rel="alternate" hreflang="x-default" href="https://therealaidarkfactory.online/">'
ADDITIONS = ("ru/index.html", "ru/roadmap.html", "zh-cn/roadmap.html", "ko/roadmap.html",
             "nl/roadmap.html", "lv/roadmap.html", "km/roadmap.html")
FIXED = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
TARGET_ENV = "GETZILLA_TEST_CURRENT_LANDING_TARGET"


class StagingEpochTests(unittest.TestCase):
    def test_exact_approved_old_and_new_locale_tuples(self):
        old = landing_renderer.source_surface_facts(SOURCE_INDEX)
        new_source = SOURCE_INDEX.replace(DEFAULT_TAG, RU_TAG + DEFAULT_TAG)
        with self.assertRaisesRegex(landing_renderer.LandingRenderError, "source_hreflang"):
            landing_renderer.source_surface_facts(new_source)
        new = landing_renderer.source_surface_facts(new_source, staged_current=True)
        self.assertEqual(len(old.alternate_tags), 7)
        self.assertEqual(new.alternate_tags, (*old.alternate_tags[:-1], RU_TAG, DEFAULT_TAG))
        for stage, bad in (
            (False, SOURCE_INDEX.replace("/zh-cn/", "/wrong/")),
            (True, new_source.replace("/ru/", "/wrong/")),
            (True, new_source.replace(RU_TAG, DEFAULT_TAG)),
            (True, new_source.replace(RU_TAG, RU_TAG + '<link rel="alternate" hreflang="xx" href="/xx/">')),
        ):
            with self.subTest(bad=bad[:30]), self.assertRaisesRegex(landing_renderer.LandingRenderError, "source_hreflang"):
                landing_renderer.source_surface_facts(bad, staged_current=stage)

    def test_staging_opt_in_refuses_another_source_and_old_locale_shape(self):
        with sealed_target() as (target, _sha, _tree), self.assertRaisesRegex(
            landing_renderer.LandingRenderError, "source_identity"
        ):
            landing_renderer.ExactGitLandingWorkspace(target, staged_current=True).validate_source()
        with self.assertRaisesRegex(landing_renderer.LandingRenderError, "source_hreflang"):
            landing_renderer.source_surface_facts(SOURCE_INDEX, staged_current=True)

    def test_staging_locale_does_not_allow_new_active_content(self):
        source = SOURCE_INDEX.replace(DEFAULT_TAG, RU_TAG + DEFAULT_TAG)
        for tag in ('<script src="/new.js"></script>', '<link rel="stylesheet" href="/frozen.css">'):
            with self.subTest(tag=tag), self.assertRaisesRegex(landing_renderer.LandingRenderError, "source_active_content"):
                landing_renderer.source_surface_facts(source.replace("</head>", tag + "</head>"), staged_current=True)

    def test_historical_reader_remains_exact_and_refuses_staging_epoch(self):
        old = landing_artifact.deploy_members_for_source(OLD_SHA, OLD_TREE)
        self.assertEqual(len(old), 22)
        self.assertEqual(old, landing_artifact.DEPLOY_MEMBERS)
        prior = landing_artifact.deploy_members_for_source(
            "699010380f4f90a0193a9c22090c35e6aded7d2c", "f7dbbd80c6e95d2a365109d937f5be76d8fe0bd4")
        older = landing_artifact.deploy_members_for_source(
            "176efcaab931c2482781ff163c621b10aa05dee9", "f2bdcecc6dbe9ecc82007610d398ca12bd75e07f")
        self.assertEqual(set(prior), set(old) - {"analytics.js", "analytics.css"})
        self.assertEqual(set(older), set(prior) - {"index.css"})
        self.assertEqual(len(landing_artifact.STAGING_DEPLOY_MEMBERS), 29)
        self.assertEqual(set(landing_artifact.STAGING_DEPLOY_MEMBERS), set(old) | set(ADDITIONS))
        self.assertTrue(landing_artifact.PROHIBITED_DEPLOY_MEMBERS.isdisjoint(landing_artifact.STAGING_DEPLOY_MEMBERS))
        with self.assertRaisesRegex(landing_artifact.LandingArtifactError, "source_identity"):
            landing_artifact.deploy_members_for_source(STAGE_SHA, STAGE_TREE)
        self.assertEqual((landing_renderer.TARGET_BASE_SHA, landing_renderer.TARGET_BASE_TREE), (OLD_SHA, OLD_TREE))

    @unittest.skipUnless(os.environ.get(TARGET_ENV), "requires explicit real current pinned Git target checkout")
    def test_real_current_git_stage_seals_exact_29_member_archive_without_activation(self):
        original = Path(os.environ[TARGET_ENV])
        self.assertEqual(_git(original, "rev-parse", "HEAD"), STAGE_SHA)
        self.assertEqual(_git(original, "rev-parse", "HEAD^{tree}"), STAGE_TREE)
        source_index_before = hashlib.sha256((original / ".git/index").read_bytes()).hexdigest()
        refs_before = _git(original, "for-each-ref", "--format=%(refname) %(objectname)")
        with tempfile.TemporaryDirectory(prefix="landing-stage-proof-") as directory:
            root = Path(directory)
            target = root / "target"
            _git(root, "-c", "protocol.allow=never", "-c", "protocol.file.allow=always", "clone",
                 "--no-local", "--no-hardlinks", "--no-tags", "--single-branch", "--branch=main",
                 str(original), str(target))
            self.assertEqual(_git(target, "rev-parse", "HEAD"), STAGE_SHA)
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            with self.assertRaisesRegex(landing_renderer.LandingRenderError, "source_identity"):
                landing_renderer.ExactGitLandingWorkspace(target, scratch_root=scratch).validate_source()
            workspace = landing_renderer.ExactGitLandingWorkspace(target, scratch_root=scratch, staged_current=True)
            workspace.validate_source()
            coordinator = LandingCoordinator(workspace, landing_renderer.DeterministicLandingRenderer(staged_current=True),
                                             DeterministicLandingEvaluator(clock=lambda: FIXED, staged_current=True), clock=lambda: FIXED)
            run = coordinator.run(landing_spec(), profile_digest="c" * 64)
            self.assertEqual(run.disposition, "candidate_ready")
            candidate = run.candidate
            self.assertEqual((candidate.source_sha, candidate.source_tree), (STAGE_SHA, STAGE_TREE))
            default_evaluation = DeterministicLandingEvaluator(clock=lambda: FIXED).evaluate(
                run.attempts[-1], landing_spec(), candidate)
            self.assertNotEqual(default_evaluation.decision, "pass")
            self.assertIn("identity_mismatch", default_evaluation.reason_codes)
            self.assertEqual(len(candidate.source_members), 132)
            self.assertEqual(tuple(sorted(candidate.changed_paths)), ("content.css", "index.html"))
            source = {m.path: (m.mode, m.object_id) for m in candidate.source_members}
            rendered = {m.path: (m.mode, m.object_id) for m in candidate.candidate_members}
            self.assertEqual(set(source), set(rendered))
            self.assertTrue(all(source[name] == rendered[name] for name in source if name not in candidate.changed_paths))
            output = root / "stage"
            output.mkdir(mode=0o700)
            with self.assertRaisesRegex(landing_artifact.LandingArtifactError, "source_identity"):
                landing_artifact.LandingArtifactPackager(landing_artifact.ExactGitLandingArtifactSource(target)).seal(
                    candidate, run.attempts[-1], run.evaluations[-1], output)
            packager = landing_artifact.LandingArtifactPackager(
                landing_artifact.ExactGitLandingArtifactSource(target, staged_current=True))
            result = packager.seal(candidate, run.attempts[-1], run.evaluations[-1], output)
            repeat = packager.seal(candidate, run.attempts[-1], run.evaluations[-1], output)
            self.assertEqual(result.artifact.zip_sha256, repeat.artifact.zip_sha256)
            self.assertEqual(result.manifest_bytes, repeat.manifest_bytes)
            self.assertEqual(result.member_names, landing_artifact.STAGING_DEPLOY_MEMBERS)
            self.assertEqual(result.artifact.member_count, 29)
            manifest = json.loads(result.manifest_bytes)
            self.assertEqual(manifest["archive"]["member_count"], 29)
            members = {member["path"]: member for member in manifest["members"]}
            with zipfile.ZipFile(result.zip_path) as archive:
                self.assertEqual(archive.namelist(), list(result.member_names))
                for name in result.member_names:
                    actual = archive.read(name)
                    self.assertEqual(members[name]["sha256"], hashlib.sha256(actual).hexdigest())
                    self.assertEqual(members[name]["source_object_id"], source[name][1])
                    if name not in candidate.changed_paths:
                        self.assertEqual(actual, (target / name).read_bytes())
                        self.assertEqual(members[name]["provenance"], "source")
                self.assertEqual(archive.read("index.html"), candidate.index_html)
                self.assertEqual(archive.read("content.css"), candidate.content_css)
            print("STAGING_PROOF", json.dumps({
                "source": STAGE_SHA, "tree": STAGE_TREE, "candidate": candidate.candidate_sha,
                "candidate_tree": candidate.candidate_tree, "zip_sha256": result.artifact.zip_sha256,
                "manifest_sha256": result.artifact.manifest_digest, "members": len(result.member_names),
                "unchanged_tree_members": len(source) - 2, "changed": list(candidate.changed_paths),
            }, sort_keys=True))
        self.assertEqual(source_index_before, hashlib.sha256((original / ".git/index").read_bytes()).hexdigest())
        self.assertEqual(refs_before, _git(original, "for-each-ref", "--format=%(refname) %(objectname)"))


if __name__ == "__main__":
    unittest.main()
