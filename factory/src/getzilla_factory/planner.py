"""Build a Factory plan from the explicit sections of a GitHub issue."""

import re
from dataclasses import dataclass


class PlannerError(ValueError):
    """The issue does not describe a valid Factory plan."""


@dataclass(frozen=True)
class PlanNode:
    node_key: str
    title: str
    acceptance: tuple[str, ...]
    invariants: tuple[str, ...]
    forbidden: tuple[str, ...]
    files: tuple[str, ...]
    forbidden_files: tuple[str, ...]
    red_check: str
    green_check: str
    depends_on: tuple[str, ...] = ()


_SECTION = re.compile(r"^## (.*)$", re.MULTILINE)
_REQUIREMENT_ID = re.compile(r"\b[A-Z]+-\d{3,6}\b")
_PATH_WRAPPING = "`'\"()[]{}<>"


def _requirement_ids(section: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(_REQUIREMENT_ID.findall(section)))


def build_dag(issue: dict) -> list[PlanNode]:
    """Return one node with file bounds and checks from the issue."""
    if not any(label["name"].lower() == "factory" for label in issue["labels"]):
        raise PlannerError("issue must have the factory label")

    parts = _SECTION.split(issue["body"] or "")
    sections = {}
    for heading, content in zip(parts[1::2], parts[2::2]):
        section = heading.strip().casefold()
        if section in sections:
            raise PlannerError(f"Repeated section: {heading.strip()}")
        sections[section] = content.strip()
    acceptance = tuple(
        req_id for req_id in _requirement_ids(sections.get("ac", "")) if req_id.startswith("AC-")
    )
    if not acceptance:
        raise PlannerError("AC must contain at least one requirement ID")

    files = []
    for line in sections.get("files", "").splitlines():
        path = line.strip().removeprefix("- ").strip().strip(_PATH_WRAPPING).strip().removeprefix("./")
        if path:
            files.append(path)
    if not files:
        raise PlannerError("FILES must contain at least one path")

    red = sections.get("red", "")
    green = sections.get("green", "")
    if not red or not green:
        raise PlannerError("RED and GREEN must both contain a check")

    forbid = sections.get("forbid", "")
    forbidden_files = tuple(dict.fromkeys(
        word.lstrip(_PATH_WRAPPING).rstrip(_PATH_WRAPPING + ".,;:").removeprefix("./")
        for word in forbid.split()
        if "/" in word or "." in word.rstrip(_PATH_WRAPPING + ".,;:")
    ))
    if "" in forbidden_files:
        raise PlannerError("FORBID contains an empty path")
    overlap = {
        path for path in files
        if any(
            path.rstrip("/") == forbidden_path.rstrip("/")
            or path.startswith(forbidden_path.rstrip("/") + "/")
            for forbidden_path in forbidden_files
        )
    }
    if overlap:
        raise PlannerError(f"Paths in both FILES and FORBID: {', '.join(sorted(overlap))}")

    return [
        PlanNode(
            node_key=f"factory-issue-{issue['number']}",
            title=issue["title"],
            acceptance=acceptance,
            invariants=_requirement_ids(sections.get("inv", "")),
            forbidden=_requirement_ids(forbid),
            files=tuple(dict.fromkeys(files)),
            forbidden_files=forbidden_files,
            red_check=red,
            green_check=green,
        )
    ]
