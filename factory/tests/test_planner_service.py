"""Tests for the factory planner service."""

import json
import os
import tempfile
from unittest.mock import patch, MagicMock

import pytest

from getzilla_factory.planner_service import (
    FactoryIssue,
    PlannerResult,
    PlannerServiceError,
    run_planner_cycle,
    _issue_to_dict,
    _fetch_factory_issues,
    _publish_dag_via_intake,
    _comment_on_issue,
    _add_label,
    _close_issue,
)


class TestPlannerService:
    """Test the planner service functions."""

    def test_factory_issue_dataclass(self) -> None:
        """FactoryIssue is a frozen dataclass."""
        issue = FactoryIssue(
            number=417,
            title="Test Issue",
            body="## AC\nAC-001 Test",
            labels=("factory", "enhancement"),
        )
        assert issue.number == 417
        assert issue.title == "Test Issue"
        assert issue.body == "## AC\nAC-001 Test"
        assert issue.labels == ("factory", "enhancement")

    def test_issue_to_dict(self) -> None:
        """_issue_to_dict converts FactoryIssue to dict for build_dag."""
        issue = FactoryIssue(
            number=417,
            title="Test Issue",
            body="## AC\nAC-001 Test",
            labels=("factory", "enhancement"),
        )
        result = _issue_to_dict(issue)
        assert result["number"] == 417
        assert result["title"] == "Test Issue"
        assert result["body"] == "## AC\nAC-001 Test"
        assert result["labels"] == [{"name": "factory"}, {"name": "enhancement"}]

    @patch("getzilla_factory.planner_service.subprocess.run")
    def test_fetch_factory_issues_success(self, mock_run) -> None:
        """_fetch_factory_issues returns parsed issues on success."""
        mock_run.return_value = MagicMock(
            stdout=json.dumps([
                {
                    "number": 417,
                    "title": "Test Issue",
                    "body": "## AC\nAC-001 Test",
                    "labels": [{"name": "factory"}, {"name": "enhancement"}],
                }
            ]),
            stderr="",
            returncode=0,
        )

        issues = _fetch_factory_issues("test-token")
        assert len(issues) == 1
        assert issues[0].number == 417
        assert issues[0].title == "Test Issue"
        assert issues[0].labels == ("factory", "enhancement")

    @patch("getzilla_factory.planner_service.subprocess.run")
    def test_fetch_factory_issues_failure(self, mock_run) -> None:
        """_fetch_factory_issues raises PlannerServiceError on failure."""
        mock_run.side_effect = subprocess.CalledProcessError(
            1, "gh", stderr="API error"
        )

        with pytest.raises(PlannerServiceError, match="gh api failed"):
            _fetch_factory_issues("test-token")

    @patch("getzilla_factory.planner_service.subprocess.run")
    def test_comment_on_issue(self, mock_run) -> None:
        """_comment_on_issue calls gh api correctly."""
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        _comment_on_issue(417, "Test comment", "test-token")

        mock_run.assert_called_once()
        args, kwargs = mock_run.call_args
        assert args[0][0] == "gh"
        assert "Authorization: Bearer test-token" in args[0]

    @patch("getzilla_factory.planner_service.subprocess.run")
    def test_add_label(self, mock_run) -> None:
        """_add_label calls gh api correctly."""
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        _add_label(417, "needs_human", "test-token")

        mock_run.assert_called_once()

    @patch("getzilla_factory.planner_service.subprocess.run")
    def test_close_issue(self, mock_run) -> None:
        """_close_issue calls gh api correctly."""
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        _close_issue(417, "test-token")

        mock_run.assert_called_once()

    @patch("getzilla_factory.planner_service._fetch_factory_issues")
    @patch("getzilla_factory.planner_service.build_dag")
    @patch("getzilla_factory.planner_service._publish_dag_via_intake")
    @patch("getzilla_factory.planner_service._close_issue")
    def test_run_planner_cycle_success(self, mock_close, mock_publish, mock_build, mock_fetch) -> None:
        """run_planner_cycle processes issues successfully."""
        from getzilla_factory.planner import PlanNode

        mock_fetch.return_value = [
            FactoryIssue(417, "Test", "## AC\nAC-001 Test", ("factory",))
        ]
        mock_build.return_value = [
            PlanNode(
                node_key="factory-node-1",
                title="Test",
                acceptance_ids=("AC-001",),
                files=(),
                interfaces=(),
                red_check="echo red",
                green_check="echo green",
            )
        ]

        results = run_planner_cycle("test-token", dry_run=False)

        assert len(results) == 1
        assert results[0].issue_number == 417
        assert results[0].published is True
        assert results[0].error is None
        mock_close.assert_called_once_with(417, "test-token")

    @patch("getzilla_factory.planner_service._fetch_factory_issues")
    @patch("getzilla_factory.planner_service.build_dag")
    @patch("getzilla_factory.planner_service._comment_on_issue")
    @patch("getzilla_factory.planner_service._add_label")
    def test_run_planner_cycle_planner_error(self, mock_add_label, mock_comment, mock_build, mock_fetch) -> None:
        """run_planner_cycle handles PlannerError correctly."""
        from getzilla_factory.planner import PlannerError

        mock_fetch.return_value = [
            FactoryIssue(417, "Test", "## AC\nAC-001 Test", ("factory",))
        ]
        mock_build.side_effect = PlannerError("no AC-XXX found")

        results = run_planner_cycle("test-token", dry_run=False)

        assert len(results) == 1
        assert results[0].issue_number == 417
        assert results[0].published is False
        assert results[0].error is not None
        assert "Planner error" in results[0].error
        mock_comment.assert_called_once()
        mock_add_label.assert_called_once_with(417, "needs_human", "test-token")

    @patch("getzilla_factory.planner_service._fetch_factory_issues")
    def test_run_planner_cycle_dry_run(self, mock_fetch) -> None:
        """run_planner_cycle with dry_run doesn't modify issues."""
        mock_fetch.return_value = [
            FactoryIssue(417, "Test", "## AC\nAC-001 Test", ("factory",))
        ]

        results = run_planner_cycle("test-token", dry_run=True)

        assert len(results) == 1
        assert results[0].published is False
        assert results[0].error is None


# Import subprocess for the test
import subprocess