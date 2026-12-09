import pytest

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


def test_builds_one_node_with_explicit_checks():
    [node] = build_dag(issue())
    assert node.node_key
    assert node.title == "Plan a change"
    assert node.invariants == ("INV-002",)
    assert node.forbidden == ("AC-999", "FORBID-003")
    assert node.red_check == "pytest -q --collect-only"
    assert node.green_check == "pytest -q"
    assert node.depends_on == ()


def test_separates_allowed_and_forbidden_paths():
    [node] = build_dag(issue())
    assert node.files == ("src/module.py",)
    assert node.forbidden_files == (".github/workflows/ci.yml",)


def test_requires_green_section():
    with pytest.raises(PlannerError):
        build_dag(issue(BODY.replace("## GREEN", "## Other")))


def test_acceptance_only_uses_ids_in_ac_section():
    [node] = build_dag(issue())
    assert node.acceptance == ("AC-001",)


def test_rejects_path_in_both_lists():
    with pytest.raises(PlannerError):
        build_dag(issue(BODY.replace("src/module.py", ".github/workflows/ci.yml")))


def test_requires_factory_label():
    with pytest.raises(PlannerError):
        build_dag(issue(labels=("bug",)))


def test_preserves_forbidden_directory_and_strips_wrapping_punctuation():
    body = BODY.replace(
        "`.github/workflows/ci.yml`",
        """(`.github/`), and ["tests/test_ci_gate.py"];""",
    )
    [node] = build_dag(issue(body))
    assert node.forbidden_files == (".github/", "tests/test_ci_gate.py")


@pytest.mark.parametrize("forbidden", [".github/workflows/ci.yml.", ".github/"])
def test_rejects_forbidden_file_with_punctuation_or_inside_directory(forbidden):
    body = BODY.replace("`.github/workflows/ci.yml`", forbidden)
    body = body.replace("src/module.py", ".github/workflows/ci.yml")
    with pytest.raises(PlannerError, match="both FILES and FORBID"):
        build_dag(issue(body))


def test_rejects_repeated_section_heading_ignoring_case():
    with pytest.raises(PlannerError, match="Repeated section"):
        build_dag(issue(BODY + "\n## forbid\nsrc/other.py\n"))
