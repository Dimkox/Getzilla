from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
import inspect
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from getzilla_factory.landing_artifact import DEPLOY_MEMBERS
from getzilla_factory.landing_contracts import StaticLandingSpecV1
from getzilla_factory.landing_renderer import (
    DeterministicLandingRenderer,
    ExactGitLandingWorkspace,
    LANDING_WRITE_PATHS,
    LandingRenderError,
    RENDERER_VERSION,
    TARGET_BASE_SHA,
    TARGET_BASE_TREE,
    source_surface_facts,
)


WRITE_PATHS = frozenset({"index.html", "content.css"})
CURRENT_BASE_SHA = "fde60e040167c10975b00d11f578c4da6763069a"
CURRENT_BASE_TREE = "21817e70e079b772e1f3114a80dfc0320d1ada91"
SOURCE_INDEX_CSS = "body { color: #fff; background: #07090d; }\n"
SOURCE_ANALYTICS_CSS = "/* analytics surface styles */\n"
SOURCE_ANALYTICS_JS = "export const analyticsSettingsAnchor = '#future';\n"
SOURCE_ASSETS_MD = "# Assets\n\nFixture asset inventory.\n"
SOURCE_SERVER_SETUP_MD = "# Server setup\n\nFixture deployment notes.\n"


SOURCE_INDEX = """<!doctype html>
<html lang="en-US" dir="ltr">
<head>
  <meta charset="utf-8">
  <meta name="robots" content="index, follow, max-image-preview:large">
  <link rel="canonical" href="https://therealaidarkfactory.online/">
  <link rel="alternate" hreflang="en" href="https://therealaidarkfactory.online/">
  <link rel="alternate" hreflang="zh-Hans" href="https://therealaidarkfactory.online/zh-cn/">
  <link rel="alternate" hreflang="ko-KR" href="https://therealaidarkfactory.online/ko/">
  <link rel="alternate" hreflang="nl-NL" href="https://therealaidarkfactory.online/nl/">
  <link rel="alternate" hreflang="lv-LV" href="https://therealaidarkfactory.online/lv/">
  <link rel="alternate" hreflang="km-KH" href="https://therealaidarkfactory.online/km/">
  <link rel="alternate" hreflang="x-default" href="https://therealaidarkfactory.online/">
  <link rel="stylesheet" href="/index.css">
  <link rel="stylesheet" href="/analytics.css">
  <script src="/analytics.js" defer></script>
</head>
<body>
  <header><a href="/roadmap.html">Roadmap</a></header>
  <main id="content"><h1>Original</h1></main>
  <footer><a href="/cookies.html#future" data-analytics-settings>Analytics settings</a><a href="/privacy.html">Privacy</a><a href="/terms.html">Terms</a></footer>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite"}</script>
</body>
</html>
"""


def _git(repository, *arguments, extra_environment=None):
    git = shutil.which("git")
    if git is None:
        raise AssertionError("git is required by the focused workspace test")
    environment = {
        "HOME": str(repository.parent),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "TZ": "UTC",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        **(extra_environment or {}),
    }
    completed = subprocess.run(
        (git, *arguments),
        cwd=repository,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=10,
    )
    if completed.returncode != 0:
        raise AssertionError("sealed target fixture Git command failed")
    return completed.stdout.decode("ascii").strip()


@contextmanager
def sealed_target():
    with tempfile.TemporaryDirectory(prefix="sealed-landing-target-") as directory:
        repository = Path(directory) / "target"
        repository.mkdir(mode=0o700)
        _git(repository, "init", "--initial-branch=main")
        files = {
            ".gitattributes": "* text=auto eol=lf\n",
            ".htaccess": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self' 'sha256-fixture'; style-src 'self'\"\n",
            "ASSETS.md": SOURCE_ASSETS_MD,
            "SERVER-SETUP.md": SOURCE_SERVER_SETUP_MD,
            "analytics.css": SOURCE_ANALYTICS_CSS,
            "analytics.js": SOURCE_ANALYTICS_JS,
            "content.css": ":root { color-scheme: dark; }\nbody { margin: 0; }\n",
            "index.css": SOURCE_INDEX_CSS,
            "index.html": SOURCE_INDEX,
            "robots.txt": "User-agent: *\nAllow: /\nSitemap: https://therealaidarkfactory.online/sitemap.xml\n",
            "sitemap.xml": "<urlset><url><loc>https://therealaidarkfactory.online/</loc></url></urlset>\n",
            "privacy.html": "<!doctype html><title>Privacy</title>\n",
            "cookies.html": "<!doctype html><title>Cookies</title>\n",
            "california-privacy.html": "<!doctype html><title>California privacy</title>\n",
            "terms.html": "<!doctype html><title>Terms</title>\n",
            "roadmap.html": "<!doctype html><title>Roadmap</title>\n",
            "favicon.png": b"\x89PNG\r\n\x1a\nfixture-icon\n",
            "og-image-automatic.jpg": b"\xff\xd8\xff\xe0fixture-og-image\xff\xd9",
            "zh-cn/index.html": "<!doctype html><html lang=\"zh-Hans\"></html>\n",
            "ko/index.html": "<!doctype html><html lang=\"ko-KR\"></html>\n",
            "nl/index.html": "<!doctype html><html lang=\"nl-NL\"></html>\n",
            "lv/index.html": "<!doctype html><html lang=\"lv-LV\"></html>\n",
            "km/index.html": "<!doctype html><html lang=\"km-KH\"></html>\n",
            "google4175cca555a80a32.html": "google-site-verification: fixture\n",
            "yandex_15bd00519dc47ca1.html": "Verification: fixture\n",
        }
        previous = os.umask(0o077)
        try:
            for name, value in files.items():
                path = repository / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(value, bytes):
                    path.write_bytes(value)
                else:
                    path.write_text(value, encoding="utf-8")
        finally:
            os.umask(previous)
        _git(repository, "add", "--", ".")
        commit_environment = {
            "GIT_AUTHOR_NAME": "Sealed Target Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@invalid.local",
            "GIT_COMMITTER_NAME": "Sealed Target Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@invalid.local",
            "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
        }
        _git(repository, "commit", "--no-gpg-sign", "-m", "sealed target", extra_environment=commit_environment)
        sha = _git(repository, "rev-parse", "HEAD")
        tree = _git(repository, "rev-parse", "HEAD^{tree}")
        with patch.multiple(
            "getzilla_factory.landing_renderer",
            TARGET_BASE_SHA=sha,
            TARGET_BASE_TREE=tree,
        ), patch(
            "getzilla_factory.landing_artifact_retention.deploy_members_for_source",
            return_value=DEPLOY_MEMBERS,
        ):
            yield repository, sha, tree


def landing_spec() -> StaticLandingSpecV1:
    return StaticLandingSpecV1.from_facts(
        {
            "schema_version": 1,
            "input_digest": "1" * 64,
            "site_id": "therealaidarkfactory.online",
            "canonical_origin": "https://therealaidarkfactory.online/",
            "locale": "en",
            "direction": "ltr",
            "title": 'Trust & "proof"',
            "description": "A bounded, independently evaluated candidate.",
            "robots_policy": "preserve_source",
            "sections": [
                {
                    "kind": "hero",
                    "heading": "Build & verify",
                    "body": "Input 'quoted' & bounded.",
                    "items": ["Alpha & beta", "Gamma"],
                    "cta_label": "Read & verify",
                    "cta_path": "/roadmap.html",
                },
                {
                    "kind": "workflow",
                    "heading": "One controlled loop",
                    "body": "Render, inspect, and stop.",
                    "items": [],
                    "cta_label": "",
                    "cta_path": "",
                },
            ],
            "assets": [],
            "source_claim_refs": ["source:fixture-1"],
        }
    )


def inventory(snapshot, name):
    return {
        member.path: (member.mode, member.object_id)
        for member in getattr(snapshot, name)
    }


class FailingRenderer:
    def render(self, *_args, **_kwargs):
        raise LandingRenderError("fixture_renderer_failure")


class LandingRendererTests(unittest.TestCase):
    def test_current_source_identity_and_external_stylesheet_contract_are_exact(self):
        self.assertEqual(CURRENT_BASE_SHA, TARGET_BASE_SHA)
        self.assertEqual(CURRENT_BASE_TREE, TARGET_BASE_TREE)
        self.assertEqual("1.1.0", RENDERER_VERSION)
        self.assertEqual(WRITE_PATHS, LANDING_WRITE_PATHS)

        facts = source_surface_facts(SOURCE_INDEX)
        self.assertRegex(facts.index_stylesheet_sha256, r"^[0-9a-f]{64}$")
        hostile = (
            SOURCE_INDEX.replace(
                '  <link rel="stylesheet" href="/index.css">\n', ""
            ),
            SOURCE_INDEX.replace(
                '  <link rel="stylesheet" href="/index.css">',
                '  <link rel="stylesheet" href="/index.css">\n'
                '  <link rel="stylesheet" href="/index.css">',
            ),
            SOURCE_INDEX.replace("/index.css", "https://evil.invalid/index.css"),
            SOURCE_INDEX.replace(
                '  <link rel="stylesheet" href="/index.css">',
                '  <link rel="stylesheet" href="/other.css">',
            ),
            SOURCE_INDEX.replace(
                "</head>", "  <link rel=stylesheet href=/other.css>\n</head>"
            ),
            SOURCE_INDEX.replace("</head>", "  <style>body{display:none}</style>\n</head>"),
        )
        for value in hostile:
            with self.subTest(value=value[:80]), self.assertRaisesRegex(
                LandingRenderError, "source_active_content"
            ):
                source_surface_facts(value)

    def test_exact_target_workspace_is_private_detached_independent_and_two_file_bounded(self):
        with sealed_target() as (target, target_sha, target_tree):
            source_before = (
                target.joinpath(".git/HEAD").read_bytes(),
                target.stat().st_mtime_ns,
            )
            observed = []
            with tempfile.TemporaryDirectory() as scratch:
                broker = ExactGitLandingWorkspace(
                    target,
                    scratch_root=Path(scratch),
                    workspace_observer=observed.append,
                )
                first = broker.build_candidate(
                    landing_spec(), DeterministicLandingRenderer(), ordinal=1
                )
                second = broker.build_candidate(
                    landing_spec(), DeterministicLandingRenderer(), ordinal=1
                )
            source_after = (
                target.joinpath(".git/HEAD").read_bytes(),
                target.stat().st_mtime_ns,
            )

        self.assertEqual((first.source_sha, first.source_tree), (target_sha, target_tree))
        self.assertEqual((first.candidate_sha, first.candidate_tree), (second.candidate_sha, second.candidate_tree))
        self.assertEqual(first.changed_paths, ("content.css", "index.html"))
        self.assertEqual(len(observed), 2)
        self.assertEqual(len(set(observed)), 2)
        self.assertTrue(all(not path.exists() for path in observed))
        self.assertEqual(first.workspace_mode, 0o700)
        self.assertEqual(first.clone_strategy, "no-local-no-hardlinks")
        self.assertTrue(first.head_detached)
        self.assertTrue(first.object_storage_independent)
        self.assertEqual(source_before, source_after)

        source = inventory(first, "source_members")
        candidate = inventory(first, "candidate_members")
        self.assertEqual(set(source), set(candidate))
        self.assertGreaterEqual(len(source), 18)
        self.assertEqual(
            {path for path in source if source[path] != candidate[path]},
            WRITE_PATHS,
        )
        for protected in (
            ".htaccess",
            "index.css",
            "robots.txt",
            "sitemap.xml",
            "privacy.html",
            "cookies.html",
            "california-privacy.html",
            "terms.html",
            "zh-cn/index.html",
            "ko/index.html",
            "nl/index.html",
            "lv/index.html",
            "km/index.html",
            "google4175cca555a80a32.html",
            "yandex_15bd00519dc47ca1.html",
        ):
            with self.subTest(protected=protected):
                self.assertEqual(candidate[protected], source[protected])

    def test_renderer_escapes_spec_and_preserves_source_indexing_jsonld_and_csp_facts(self):
        with sealed_target() as (target, _sha, _tree), tempfile.TemporaryDirectory() as scratch:
            snapshot = ExactGitLandingWorkspace(
                target, scratch_root=Path(scratch)
            ).build_candidate(landing_spec(), DeterministicLandingRenderer(), ordinal=1)

        source_html = snapshot.source_index_html.decode("utf-8")
        candidate_html = snapshot.index_html.decode("utf-8")
        candidate_css = snapshot.content_css.decode("utf-8")
        self.assertEqual(
            source_surface_facts(source_html), source_surface_facts(candidate_html)
        )
        self.assertEqual(1, source_html.count('rel="stylesheet" href="/index.css"'))
        self.assertEqual(0, source_html.count('rel="stylesheet" href="/content.css"'))
        self.assertEqual(1, candidate_html.count('rel="stylesheet" href="/index.css"'))
        self.assertEqual(1, candidate_html.count('rel="stylesheet" href="/content.css"'))
        self.assertNotIn("<style", candidate_html.lower())
        self.assertIn("Trust &amp; &quot;proof&quot;", candidate_html)
        self.assertIn("Build &amp; verify", candidate_html)
        self.assertIn("Input &#x27;quoted&#x27; &amp; bounded.", candidate_html)
        self.assertNotIn("Trust & \"proof\"", candidate_html)
        self.assertEqual(candidate_html.count("<script"), 2)
        self.assertIn('<script type="application/ld+json">', candidate_html)
        for forbidden in ("<form", "google-analytics", "gtag(", "javascript:"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, candidate_html.lower())
        self.assertNotIn("@import", candidate_css.lower())
        self.assertNotIn("url(http", candidate_css.lower())
        self.assertTrue(snapshot.content_css.startswith(snapshot.source_content_css))
        self.assertIn('aria-labelledby="section-2-title"', candidate_html)
        self.assertIn('<h2 id="section-2-title">One controlled loop</h2>', candidate_html)
        with self.assertRaises(FrozenInstanceError):
            snapshot.candidate_sha = "0" * 40

    def test_renderer_revalidates_forged_cta_before_emission(self):
        spec = landing_spec()
        forged = replace(
            spec,
            sections=(
                replace(spec.sections[0], cta_path="/\\attacker.example/collect"),
                *spec.sections[1:],
            ),
        )
        with self.assertRaisesRegex(LandingRenderError, "cta_path"):
            DeterministicLandingRenderer().render(
                SOURCE_INDEX.encode(),
                b":root { color-scheme: dark; }\n",
                forged,
                repair_codes=(),
            )

    def test_unhashable_repair_code_is_refused_as_a_domain_error(self):
        spec = landing_spec()
        # A list element cannot be hashed: the gate must answer with its domain error, not a TypeError.
        for codes in (("copy_density", ["copy_density"]), ([{"copy_density"}, "copy_density"])):
            try:
                DeterministicLandingRenderer().render(
                    SOURCE_INDEX.encode(),
                    b":root { color-scheme: dark; }\\n",
                    spec,
                    repair_codes=codes,
                )
            except LandingRenderError as error:
                self.assertEqual(str(error), "repair_codes")
            except Exception:
                raise AssertionError("an unhashable repair code escaped as a built-in error") from None
            else:
                raise AssertionError("an unhashable repair code was accepted")

    def test_wrong_repository_identity_fails_before_workspace_creation(self):
        observed = []
        with sealed_target(), tempfile.TemporaryDirectory() as scratch:
            broker = ExactGitLandingWorkspace(
                Path(__file__).resolve().parents[2],
                scratch_root=Path(scratch),
                workspace_observer=observed.append,
            )
            with self.assertRaisesRegex(LandingRenderError, "source_identity"):
                broker.build_candidate(
                    landing_spec(), DeterministicLandingRenderer(), ordinal=1
                )
        self.assertEqual(observed, [])

    def test_workspace_cleanup_is_unconditional_when_renderer_fails(self):
        observed = []
        with sealed_target() as (target, _sha, _tree), tempfile.TemporaryDirectory() as scratch:
            broker = ExactGitLandingWorkspace(
                target,
                scratch_root=Path(scratch),
                workspace_observer=observed.append,
            )
            with self.assertRaisesRegex(LandingRenderError, "fixture_renderer_failure"):
                broker.build_candidate(landing_spec(), FailingRenderer(), ordinal=1)
        self.assertEqual(len(observed), 1)
        self.assertFalse(observed[0].exists())

    def test_workspace_api_has_no_ref_network_or_arbitrary_path_controls(self):
        parameters = inspect.signature(ExactGitLandingWorkspace.build_candidate).parameters
        self.assertEqual(
            tuple(parameters),
            ("self", "spec", "renderer", "ordinal", "repair_codes"),
        )
        self.assertNotIn("branch", parameters)
        self.assertNotIn("remote", parameters)
        self.assertNotIn("allowed_paths", parameters)


class WorkspaceReadTests(unittest.TestCase):
    def test_null_byte_in_a_workspace_path_is_refused_with_the_render_error(self):
        import tempfile
        from getzilla_factory import landing_renderer
        from getzilla_factory.landing_renderer import LandingRenderError

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        try:
            landing_renderer._read_regular(root / "a\0b")
        except LandingRenderError as exc:
            self.assertEqual(str(exc), "workspace_read")
        except Exception:
            # No chained context: the printed failure starts with the frame of this method.
            raise AssertionError("_read_regular did not raise LandingRenderError") from None
        else:
            raise AssertionError("_read_regular did not raise")


class SourceRepositoryNulTests(unittest.TestCase):
    def test_nul_in_source_repository_is_refused_with_contract_error(self):
        try:
            ExactGitLandingWorkspace(Path("/src\x00repository"))
        except LandingRenderError:
            pass
        except Exception:
            # No chained context: the printed failure starts with the frame of this test method.
            raise AssertionError("ExactGitLandingWorkspace did not raise LandingRenderError") from None
        else:
            raise AssertionError("ExactGitLandingWorkspace did not raise")


class ScratchRootNulTests(unittest.TestCase):
    def test_nul_in_scratch_root_is_refused_with_contract_error(self):
        try:
            ExactGitLandingWorkspace(Path("/source"), scratch_root=Path("/scratch\x00root"))
        except LandingRenderError:
            pass
        except Exception:
            # No chained context: the printed failure starts with the frame of this test method.
            raise AssertionError("ExactGitLandingWorkspace did not raise LandingRenderError") from None
        else:
            raise AssertionError("ExactGitLandingWorkspace did not raise")


class ExistingStylesheetFormattingTests(unittest.TestCase):
    def test_existing_content_stylesheet_with_different_indent_is_not_duplicated(self):
        tag = '<link rel="stylesheet" href="/content.css">'
        source = SOURCE_INDEX.replace("</head>", "\t" + tag + "\n</head>")
        rendered = DeterministicLandingRenderer().render(
            source.encode(),
            b":root { color-scheme: dark; }\n",
            landing_spec(),
            repair_codes=(),
        )
        self.assertEqual(rendered.index_html.decode().count(tag), 1)
        self.assertEqual(source_surface_facts(rendered.index_html.decode()),
                         source_surface_facts(source))

class InlineContentStylesheetTests(unittest.TestCase):
    def test_existing_link_on_shared_line_is_not_duplicated(self):
        tag = '<link rel="stylesheet" href="/content.css">'
        index = '<link rel="stylesheet" href="/index.css">'
        for source in (SOURCE_INDEX.replace("</head>", tag + "</head>"),
                       SOURCE_INDEX.replace(index, tag + index)):
            with self.subTest(source=source[-80:]):
                rendered = DeterministicLandingRenderer().render(
                    source.encode(),
                    b":root { color-scheme: dark; }\n",
                    landing_spec(),
                    repair_codes=(),
                )
                html = rendered.index_html.decode()
                self.assertEqual(html.count(tag), 1)
                self.assertEqual(source_surface_facts(html), source_surface_facts(source))


class GeneratedContentLanguageTests(unittest.TestCase):
    def test_main_uses_spec_language_and_direction(self):
        for locale, direction in (("ar", "rtl"), ("en-US", "ltr")):
            with self.subTest(locale=locale, direction=direction):
                facts = landing_spec().to_dict()
                facts.pop("spec_digest")
                facts.update(locale=locale, direction=direction)
                spec = StaticLandingSpecV1.from_facts(facts)
                rendered = DeterministicLandingRenderer().render(
                    SOURCE_INDEX.encode(), SOURCE_INDEX_CSS.encode(), spec, repair_codes=()
                )
                document = rendered.index_html.decode()
                main = document.split("<main ", 1)[1].split(">", 1)[0]
                self.assertIn(f'lang="{locale}"', main)
                self.assertIn(f'dir="{direction}"', main)
                self.assertIn('<html lang="en-US" dir="ltr">', document)
                self.assertEqual(source_surface_facts(document), source_surface_facts(SOURCE_INDEX))


if __name__ == "__main__":
    unittest.main()
