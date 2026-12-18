import unittest

from getzilla_factory.planner import PlannerError, build_dag


BODY = """## ac
AC-001 Implement the change.
## INV
INV-002 Keep the interface.
## FORBID
AC-999 FORBID-003 Leave `.github/workflows/ci.yml` alone.
## FILES
- `src/module.py`
## RED
pytest -q --collect-only
## GREEN
pytest -q
## Notes
Do not include this in the command.
"""


def issue(body=BODY, labels=("factory",)):
    return {
        "number": 42,
        "title": "Plan a change",
        "labels": [{"name": label} for label in labels],
        "body": body,
    }


class PlannerTests(unittest.TestCase):
    def test_builds_one_node_with_explicit_checks(self):
        [node] = build_dag(issue())
        self.assertTrue(node.node_key)
        self.assertEqual(node.title, "Plan a change")
        self.assertEqual(node.invariants, ("INV-002",))
        self.assertEqual(node.forbidden, ("AC-999", "FORBID-003"))
        self.assertEqual(node.red_check, "pytest -q --collect-only")
        self.assertEqual(node.green_check, "pytest -q")
        self.assertEqual(node.depends_on, ())

    def test_separates_allowed_and_forbidden_paths(self):
        [node] = build_dag(issue())
        self.assertEqual(node.files, ("src/module.py",))
        self.assertEqual(node.forbidden_files, (".github/workflows/ci.yml",))

    def test_unwraps_quotes_around_a_file_path_like_forbid(self):
        body = BODY.replace("`src/module.py`", "'src/module.py'")
        [node] = build_dag(issue(body))
        self.assertEqual(node.files, ("src/module.py",))
        body = BODY.replace("`src/module.py`", '"src/module.py"')
        [node] = build_dag(issue(body))
        self.assertEqual(node.files, ("src/module.py",))

    def test_requires_green_section(self):
        with self.assertRaises(PlannerError):
            build_dag(issue(BODY.replace("## GREEN", "## Other")))

    def test_acceptance_only_uses_ids_in_ac_section(self):
        [node] = build_dag(issue())
        self.assertEqual(node.acceptance, ("AC-001",))

    def test_ac_section_keeps_only_ac_identifiers(self):
        body = (
            "## ac\n"
            "AC-001 Implement the change. Context: GZDEV-388. Keep INV-001.\n"
            "## INV\n"
            "INV-002 Keep the interface.\n"
            "## FORBID\n"
            "AC-999 FORBID-003 Leave `.github/workflows/ci.yml` alone.\n"
            "## FILES\n"
            "- `src/module.py`\n"
            "## RED\n"
            "pytest -q --collect-only\n"
            "## GREEN\n"
            "pytest -q\n"
        )
        [node] = build_dag(issue(body))
        self.assertEqual(node.acceptance, ("AC-001",))

    def test_rejects_path_in_both_lists(self):
        with self.assertRaises(PlannerError):
            build_dag(issue(BODY.replace("src/module.py", ".github/workflows/ci.yml")))

    def test_rejects_empty_forbidden_path_after_normalization(self):
        body = BODY.replace("`.github/workflows/ci.yml`", "`./`")
        with self.assertRaisesRegex(PlannerError, "empty path"):
            build_dag(issue(body))

    def test_requires_factory_label(self):
        with self.assertRaises(PlannerError):
            build_dag(issue(labels=("bug",)))

    def test_preserves_forbidden_directory_and_strips_wrapping_punctuation(self):
        body = BODY.replace(
            "`.github/workflows/ci.yml`",
            """(`.github/`), and ["tests/test_ci_gate.py"];""",
        )
        [node] = build_dag(issue(body))
        self.assertEqual(node.forbidden_files, (".github/", "tests/test_ci_gate.py"))

    def test_rejects_forbidden_file_with_trailing_punctuation(self):
        body = BODY.replace("`.github/workflows/ci.yml`", ".github/workflows/ci.yml.")
        body = body.replace("src/module.py", ".github/workflows/ci.yml")
        with self.assertRaisesRegex(PlannerError, "both FILES and FORBID"):
            build_dag(issue(body))

    def test_rejects_forbidden_file_without_directory_listed_in_files(self):
        body = BODY.replace("Leave ", "Leave AGENTS.md and ")
        body = body.replace("src/module.py", "AGENTS.md")
        with self.assertRaisesRegex(PlannerError, "both FILES and FORBID"):
            build_dag(issue(body))

    def test_rejects_file_inside_a_forbidden_directory(self):
        body = BODY.replace("`.github/workflows/ci.yml`", ".github/")
        body = body.replace("src/module.py", ".github/workflows/ci.yml")
        with self.assertRaisesRegex(PlannerError, "both FILES and FORBID"):
            build_dag(issue(body))

    def test_rejects_repeated_section_heading_ignoring_case(self):
        with self.assertRaisesRegex(PlannerError, "Repeated section"):
            build_dag(issue(BODY + "\n## forbid\nsrc/other.py\n"))

    def test_rejects_descendant_of_forbid_without_trailing_slash(self):
        body = BODY.replace(".github/workflows/ci.yml", "src/config")
        body = body.replace("src/module.py", "src/config/child.py")
        with self.assertRaisesRegex(PlannerError, "both FILES and FORBID"):
            build_dag(issue(body))
        [node] = build_dag(issue(body.replace("src/config/child.py", "src/config_extra.py")))
        self.assertEqual(node.files, ("src/config_extra.py",))

    def test_rejects_forbidden_directory_listed_without_trailing_slash(self):
        body = BODY.replace("`src/module.py`", "`src/other`")
        body = body.replace(
            "`.github/workflows/ci.yml`",
            "`.github/workflows/ci.yml` and `src/other/`",
        )
        with self.assertRaisesRegex(PlannerError, "both FILES and FORBID"):
            build_dag(issue(body))

    def test_normalizes_dot_slash_in_files_and_forbid(self):
        body = BODY.replace("src/module.py", "./src/module.py")
        body = body.replace(".github/workflows/ci.yml", "./.github")
        [node] = build_dag(issue(body))
        self.assertEqual(node.files, ("src/module.py",))
        self.assertEqual(node.forbidden_files, (".github",))
        with self.assertRaisesRegex(PlannerError, "both FILES and FORBID"):
            build_dag(issue(body.replace("./src/module.py", "./.github/workflows/ci.yml")))
