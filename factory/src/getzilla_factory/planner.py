"""Factory planner: builds execution DAGs from GitHub issues labelled 'factory'."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import re


class PlannerError(ValueError):
    pass


@dataclass(frozen=True)
class PlanNode:
    """A single node in the factory execution DAG."""

    node_key: str
    title: str
    acceptance_ids: tuple[str, ...]
    files: tuple[str, ...]
    interfaces: tuple[str, ...]
    red_check: str
    green_check: str
    depends_on: tuple[str, ...] = ()


# Section markers in issue body
_AC_RE = re.compile(r"^##\s*AC\s*$", re.IGNORECASE | re.MULTILINE)
_INV_RE = re.compile(r"^##\s*INV\s*$", re.IGNORECASE | re.MULTILINE)
_FORBID_RE = re.compile(r"^##\s*FORBID\s*$", re.IGNORECASE | re.MULTILINE)


def _extract_section(body: str, start_re: re.Pattern, end_res: list[re.Pattern]) -> str:
    """Extract text between a start marker and the next marker."""
    start_match = start_re.search(body)
    if not start_match:
        return ""
    start_pos = start_match.end()
    end_pos = len(body)
    for end_re in end_res:
        end_match = end_re.search(body, start_pos)
        if end_match:
            end_pos = min(end_pos, end_match.start())
    return body[start_pos:end_pos].strip()


def _parse_acceptance_ids(text: str) -> tuple[str, ...]:
    """Parse AC-XXX identifiers from acceptance criteria text."""
    ids = re.findall(r"\bAC-\d{3,6}\b", text)
    return tuple(sorted(set(ids)))


def _parse_files(text: str) -> tuple[str, ...]:
    """Parse file paths from implementation notes."""
    # Match typical file paths: path/to/file.py, path/to/file.md, etc.
    files = re.findall(r"\b(?:[a-zA-Z0-9_.-]+/)*[a-zA-Z0-9_.-]+\.(?:py|md|json|yaml|yml|sql|sh|txt)\b", text)
    return tuple(sorted(set(files)))


def _parse_interfaces(text: str) -> tuple[str, ...]:
    """Parse interface names from implementation notes."""
    # Match typical interface/class names: IWorker, WorkerInterface, etc.
    interfaces = re.findall(r"\b[A-Z][a-zA-Z0-9]*Interface\b|\bI[A-Z][a-zA-Z0-9]*\b", text)
    return tuple(sorted(set(interfaces)))


def _build_nodes_from_issue(issue: dict[str, Any]) -> list[PlanNode]:
    """Build DAG nodes from a GitHub issue with factory label."""
    body = issue.get("body", "") or ""
    title = issue.get("title", "") or ""
    labels = {label["name"].lower() for label in issue.get("labels", [])}

    if "factory" not in labels:
        raise PlannerError("issue must have 'factory' label")

    # Extract sections
    ac_text = _extract_section(body, _AC_RE, [_INV_RE, _FORBID_RE])
    inv_text = _extract_section(body, _INV_RE, [_AC_RE, _FORBID_RE])
    forbid_text = _extract_section(body, _FORBID_RE, [_AC_RE, _INV_RE])

    # Join sections with newline to ensure proper parsing
    all_sections = "\n".join(filter(None, [ac_text, inv_text, forbid_text]))

    acceptance_ids = _parse_acceptance_ids(all_sections)
    if not acceptance_ids:
        raise PlannerError("at least one AC-XXX identifier required in AC/INV/FORBID sections")

    # Parse files and interfaces from AC and INV sections plus explicit
    # "Files:" / "Interfaces:" declarations anywhere in body.
    # FORBID section lists files that must NOT be touched, so subtract those
    # mentioned in FORBID AC-xxx lines (not the Files:/Interfaces: declarations
    # which may trail the FORBID section without a new heading).
    allowed_text = "\n".join(filter(None, [ac_text, inv_text]))
    forbid_ac_lines = "\n".join(
        line for line in forbid_text.splitlines() if re.search(r"\bAC-\d{3,6}\b", line)
    )
    forbidden_files = set(_parse_files(forbid_ac_lines))
    declared_files = _parse_files(body)  # includes Files: declarations
    # Files allowed = (from AC/INV) ∪ (declared anywhere) − (in FORBID AC lines)
    candidate_files = set(_parse_files(allowed_text)) | set(declared_files)
    allowed_files = tuple(sorted(candidate_files - forbidden_files))

    declared_interfaces = _parse_interfaces(body)
    allowed_interfaces = _parse_interfaces(allowed_text)
    candidate_interfaces = set(allowed_interfaces) | set(declared_interfaces)
    # Interfaces in FORBID AC lines are also forbidden
    forbidden_interfaces = set(_parse_interfaces(forbid_ac_lines))
    allowed_interfaces_tuple = tuple(sorted(candidate_interfaces - forbidden_interfaces))

    # For the first PR, create a single node representing the whole issue
    # Future PRs will split into multiple nodes based on AC/INV/FORBID
    node = PlanNode(
        node_key="factory-node-1",
        title=title,
        acceptance_ids=acceptance_ids,
        files=allowed_files,
        interfaces=allowed_interfaces_tuple,
        red_check="pytest -q -k 'not implemented' --collect-only",
        green_check="pytest -q --tb=no -x",
        depends_on=(),
    )
    return [node]


def build_dag(issue: dict[str, Any]) -> list[PlanNode]:
    """Build execution DAG from a GitHub issue.

    Args:
        issue: GitHub issue dict with keys 'number', 'title', 'labels', 'body'.
               Labels is a list of dicts with 'name' key.

    Returns:
        List of PlanNode objects forming a DAG (currently single node).

    Raises:
        PlannerError: If issue lacks 'factory' label or required sections.
    """
    if not isinstance(issue, dict):
        raise PlannerError("issue must be a dict")

    required_keys = {"number", "title", "labels", "body"}
    missing = required_keys - set(issue.keys())
    if missing:
        raise PlannerError(f"missing required issue fields: {', '.join(sorted(missing))}")

    return _build_nodes_from_issue(issue)