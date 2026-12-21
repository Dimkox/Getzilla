"""Historical #857 fixture and a second independent issue for offline packet tests."""

from getzilla_factory.contracts import canonical_digest
from getzilla_factory.planner import build_dag

TITLE = "Give generated landing sections accessible names"
BODY = """Generated content sections have visible headings but no explicit accessible names. Use each section's existing heading to name the section, following the pattern already used for the hero.

## AC
AC-001 Each generated content section has an aria-labelledby value that points to the unique ID of its own h2. Preserve section anchors and escaped heading text.

## FILES
factory/src/getzilla_factory/landing_renderer.py
factory/tests/test_landing_renderer.py

## FORBID
Do not edit .github/, architecture/, trust-ci/, or files outside FILES. Do not change M0, FIT, security policy, or cost accounting.

## RED
Add assertions to test_renderer_escapes_spec_and_preserves_source_indexing_jsonld_and_csp_facts that require the generated section to reference its own h2. Run `PYTHONPATH=factory/src python3 -m unittest factory.tests.test_landing_renderer.LandingRendererTests.test_renderer_escapes_spec_and_preserves_source_indexing_jsonld_and_csp_facts` and observe failure on the existing renderer.

## GREEN
With the renderer change in place, run `PYTHONPATH=factory/src python3 -m unittest factory.tests.test_landing_renderer`. The assertions and existing renderer tests must pass."""
NODE, = build_dag(dict(number=857, title=TITLE, body=BODY, labels=[{"name": "factory"}]))
SOURCE = canonical_digest(dict(repository="dimkox/getzilla", number=857, title=TITLE, body=BODY))
PROMPT = (TITLE + "\n\n" + BODY).encode()

LABEL = (38921588843, "2026-12-10T17:43:20Z")
OTHER_BODY = BODY.replace("landing_renderer", "planner").replace("LandingRendererTests", "PlannerTests")
