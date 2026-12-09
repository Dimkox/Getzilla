"""Run operator-authored test plans inside the reviewer checkout boundary.

A trusted installed runner can export `execution_plans`, a tuple of
`ExecutionPlan` values. Include every allowed changed path in one plan. Select
tests by dotted unittest ID and provide exactly three independent Python probes.
Probe code returns normally on success and raises AssertionError for a
regression. Never construct plans from PR text, model output or candidate files.
"""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
import re

from .gz_reviewer import DiffEvidence, ExecutionEvidence, ReviewRequest, _safe_diff
from .gz_reviewer_runtime import GitReview, _bounded_call
from .writer_confine import BubblewrapConfine

_TEST_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){1,15}")
_PROBE_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,79}")
_SELECTOR = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/?")
_RUNTIME = """
import resource
import sys
resource.setrlimit(resource.RLIMIT_CPU, (35, 40))
resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024,) * 2)
resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024,) * 2)
resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
"""
_TEST = _RUNTIME + """
import unittest
sys.path[:0] = ['factory/src', 'src', '.']
suite = unittest.defaultTestLoader.loadTestsFromName(sys.argv[1])
result = unittest.TextTestRunner().run(suite)
complete = (result.testsRun > 0 and not result.skipped and not result.expectedFailures)
if not (complete and result.wasSuccessful()):
    sys.exit(1)
print("getzilla-review-check-complete")
"""
_PROBE = _RUNTIME + """
sys.path[:0] = ['factory/src', 'src', '.']
try:
    exec(compile(sys.argv[1], '<operator-review-probe>', 'exec'), {})
except AssertionError:
    sys.exit(10)
print("getzilla-review-check-complete")
"""


@dataclass(frozen=True)
class BoundaryProbe:
    name: str
    source: str

    def __post_init__(self):
        if (not _PROBE_ID.fullmatch(self.name) or not self.source.strip()
                or len(self.source.encode()) > 4096 or "\0" in self.source):
            raise ValueError("invalid review probe")
        try:
            compile(self.source, "<operator-review-probe>", "exec")
        except (SyntaxError, ValueError):
            raise ValueError("invalid review probe source") from None


@dataclass(frozen=True)
class ExecutionPlan:
    paths: tuple[str, ...]
    tests: tuple[str, ...]
    probes: tuple[BoundaryProbe, ...]

    def __post_init__(self):
        if type(self.paths) is not tuple or not 1 <= len(self.paths) <= 64 or any(
            not _SELECTOR.fullmatch(path) or not path or len(path) > 240
            or any(part in {".", ".."} for part in path.rstrip("/").split("/"))
            for path in self.paths
        ):
            raise ValueError("invalid review plan paths")
        if type(self.tests) is not tuple or not 1 <= len(self.tests) <= 4 or (
            len(set(self.tests)) != len(self.tests) or any(
                len(test) > 160 or not _TEST_ID.fullmatch(test) for test in self.tests
            )
        ):
            raise ValueError("invalid review plan tests")
        if type(self.probes) is not tuple or len(self.probes) != 3 or any(
            not isinstance(probe, BoundaryProbe) for probe in self.probes
        ):
            raise ValueError("review plan requires three independent probes")
        names = {probe.name for probe in self.probes}
        if len(names) != 3 or len({probe.source.strip() for probe in self.probes}) != 3:
            raise ValueError("review plan contains duplicate probes")

    def covers(self, path: str) -> bool:
        candidate = PurePosixPath(path)
        return any(
            (candidate != PurePosixPath(selector) and candidate.is_relative_to(selector))
            if selector.endswith("/") else path == selector
            for selector in self.paths
        )


class PlannedTests:
    """Select one full-coverage operator plan and run its bounded checks."""

    def __init__(self, git: GitReview, plans: tuple[ExecutionPlan, ...], *, confine=None, run=_bounded_call):
        if type(plans) is not tuple or not 1 <= len(plans) <= 32 or any(
            not isinstance(plan, ExecutionPlan) for plan in plans
        ):
            raise ValueError("invalid reviewer execution plans")
        self._git = git
        self._plans = plans
        self._confine = confine
        self._run = run

    def execute(self, request: ReviewRequest, diff: DiffEvidence) -> ExecutionEvidence:
        missing = ExecutionEvidence((), (), False, False, diff.head, diff.base, "", 0, 0)
        if not _safe_diff(diff, request) or not diff.mergeable:
            return missing
        plans = [plan for plan in self._plans if all(plan.covers(path) for path in diff.paths)]
        if len(plans) != 1:
            return missing
        try:
            confine = self._confine if self._confine is not None else BubblewrapConfine()
            with self._git.review_checkouts(request, diff) as (head, base):
                return self._run_plan(confine, head, base, diff, plans[0])
        except ValueError:
            raise OSError("review_test_boundary_unavailable") from None

    def _run_plan(self, confine, head, base, diff, plan):
        digest = sha256(f"{diff.head}:{diff.base}\n".encode("ascii"))

        def check(spec, name, script, argument):
            command = (*confine.command(spec), "/usr/bin/python3", "-I", "-S", "-B", "-c", script, argument)
            status, data = self._run(spec.workspace, command, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
            digest.update(f"{spec.workspace.name} {name} {status} {len(data)}\n".encode("ascii"))
            digest.update(data)
            if status == 0 and not data.endswith(b"getzilla-review-check-complete\n"):
                return 1
            return status

        outcomes = [check(head, test, _TEST, test) == 0 for test in plan.tests]
        outcomes.extend(check(head, probe.name, _PROBE, probe.source) == 0 for probe in plan.probes)
        baseline = [check(base, probe.name, _PROBE, probe.source) for probe in plan.probes]
        passed = sum(outcomes)
        return ExecutionEvidence(
            plan.tests, tuple(probe.name for probe in plan.probes), all(outcomes),
            10 in baseline and all(status in {0, 10} for status in baseline),
            diff.head, diff.base, digest.hexdigest(), passed, len(outcomes) - passed,
        )
