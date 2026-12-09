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
