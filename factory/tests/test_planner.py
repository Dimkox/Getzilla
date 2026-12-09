"""Tests for the factory planner."""

import pytest

from getzilla_factory import build_dag, PlanNode, PlannerError


class TestPlannerBuildsDagFromFactoryIssue:
    """Test that build_dag correctly parses factory-labelled issues."""

    def test_planner_builds_dag_from_factory_issue(self) -> None:
        """build_dag returns a PlanNode list for a valid factory issue."""
        issue = {
            "number": 417,
            "title": "Add T10 planner service",
            "labels": [{"name": "factory"}, {"name": "enhancement"}],
            "body": (
                "## AC\n"
                "AC-001 Planner polls GitHub issues with factory label\n"
                "AC-002 Planner builds DAG with precise checks\n"
                "\n"
                "## INV\n"
                "AC-003 No sysctl in CI workflows\n"
                "AC-004 AppArmor-only Bubblewrap admission\n"
                "\n"
                "## FORBID\n"
                "AC-005 No changes to .github/workflows/\n"
                "AC-006 No changes to tests/test_ci_gate.py\n"
                "\n"
                "Files: factory/src/getzilla_factory/planner.py\n"
                "Interfaces: IPlanner, PlannerService"
            ),
        }

        nodes = build_dag(issue)

        assert len(nodes) == 1
        node = nodes[0]
        assert isinstance(node, PlanNode)
        assert node.node_key == "factory-node-1"
        assert node.title == "Add T10 planner service"
        assert node.acceptance_ids == ("AC-001", "AC-002", "AC-003", "AC-004", "AC-005", "AC-006")
        assert "factory/src/getzilla_factory/planner.py" in node.files
        assert "IPlanner" in node.interfaces
        assert node.red_check
        assert node.green_check
        assert node.depends_on == ()

    def test_planner_rejects_issue_without_factory_label(self) -> None:
        """build_dag raises PlannerError for issues without factory label."""
        issue = {
            "number": 418,
            "title": "Regular issue",
            "labels": [{"name": "bug"}],
            "body": "## AC\nAC-001 Some criteria",
        }

        with pytest.raises(PlannerError, match="factory"):
            build_dag(issue)

    def test_planner_rejects_issue_without_required_fields(self) -> None:
        """build_dag raises PlannerError for issues missing required fields."""
        issue = {
            "number": 419,
            "title": "Missing fields",
            # missing labels and body
        }

        with pytest.raises(PlannerError, match="missing required issue fields"):
            build_dag(issue)

    def test_planner_rejects_issue_without_acceptance_ids(self) -> None:
        """build_dag raises PlannerError when no AC-XXX identifiers found."""
        issue = {
            "number": 420,
            "title": "No acceptance criteria",
            "labels": [{"name": "factory"}],
            "body": "## AC\nSome vague description without AC-XXX",
        }

        with pytest.raises(PlannerError, match="AC-XXX"):
            build_dag(issue)

    def test_plan_node_immutability(self) -> None:
        """PlanNode is a frozen dataclass."""
        node = PlanNode(
            node_key="test-1",
            title="Test",
            acceptance_ids=("AC-001",),
            files=("file.py",),
            interfaces=("IInterface",),
            red_check="echo red",
            green_check="echo green",
        )

        assert node.node_key == "test-1"
        # Verify frozen - attempting to modify should fail
        with pytest.raises(AttributeError):
            node.node_key = "modified"