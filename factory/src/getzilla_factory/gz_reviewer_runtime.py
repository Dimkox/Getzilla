"""Fixed-site Jira and read-only Git adapters for the defensive reviewer."""

from collections.abc import Iterator
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import tempfile
from time import monotonic

import httpx

from .gz_reviewer import DiffEvidence, ExecutionEvidence, ModelReview, ReviewRequest, _safe_diff
from .model_proxy import ModelProxyError, require_healthy_usage_journal, snapshot_usage_journal
from .settings import read_private_file
from .writer_confine import BubblewrapConfine, WriterSpec

_JIRA_COMMENTS = "https://ii-tonya.atlassian.net/rest/api/3/issue/GZDEV-265/comment"
_GITHUB = "https://github.com/Dimkox/Getzilla.git"
_PAGE_SIZE = 50
_MAX_PAGES = 20
_MAX_RESPONSE = 2 * 1024 * 1024
_MAX_GIT_OUTPUT = 2 * 1024 * 1024
_MAX_PATHS = 500
_PLANNER_PATHS = frozenset({"factory/src/getzilla_factory/planner.py", "factory/tests/test_planner.py"})
_CREDENTIAL_SIZE = 8192
_SHA = re.compile(r"[0-9a-f]{40}")
_MARKER = re.compile(r"gz-reviewer:v1:[1-9][0-9]{0,9}:[0-9a-f]{40}")
_SECRET_CONTENT = re.compile(
    rb"-----BEGIN [^-]+PRIVATE KEY-----|"
    rb"(?:gh[pousr]_|github_pat_|sk-(?:proj-)?)[a-zA-Z0-9_-]{20,}|"
    rb"(?i:password|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\r\n]{12,}['\"]"
)


def _paragraph(text: str) -> dict:
    nodes = [{"type": "text", "text": text}] if text else []
    return {"type": "paragraph", "content": nodes}


def _comment_text(value: object) -> str:
    if not isinstance(value, dict) or value.get("type") != "doc":
        return ""
    paragraphs = value.get("content")
    if not isinstance(paragraphs, list):
        return ""
    lines = []
    for paragraph in paragraphs:
        if not isinstance(paragraph, dict) or paragraph.get("type") != "paragraph":
            lines.append("")
            continue
        nodes = paragraph.get("content")
        if not isinstance(nodes, list):
            return ""
        parts = []
        for node in nodes:
            if not isinstance(node, dict):
                return ""
            if node.get("type") == "hardBreak":
                parts.append("\n")
            elif node.get("type") == "text" and isinstance(node.get("text"), str):
                parts.append(node["text"])
            else:
                return ""
        lines.append("".join(parts))
    return "\n".join(lines)


def _read_jira_credential(credential: Path | None) -> bytes:
    if credential is not None:
        return read_private_file(credential, _CREDENTIAL_SIZE, single_link=True)
    directory = Path(os.environ.get("CREDENTIALS_DIRECTORY", ""))
    if not directory.is_absolute() or directory.resolve(strict=True) != directory:
        raise ValueError("invalid systemd credentials path")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    parent = os.open(directory, flags | os.O_DIRECTORY)
    try:
        info = os.fstat(parent)
        if info.st_uid not in {0, os.geteuid()} or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("systemd credentials directory is not private")
        # This fixed name must be supplied by the unit's LoadCredential setting.
        descriptor = os.open("gz-reviewer-jira", flags | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                    or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}
                    or info.st_nlink != 1 or info.st_size > _CREDENTIAL_SIZE):
                raise ValueError("invalid systemd Jira credential")
            data = os.read(descriptor, _CREDENTIAL_SIZE + 1)
            if len(data) > _CREDENTIAL_SIZE:
                raise ValueError("systemd Jira credential is too large")
            return data
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


class JiraReview:
    """Read or publish comments on GZDEV-265 with scoped operator credentials."""

    def __init__(self, credential: Path | None, *, publisher_account: str, transport=None):
        if not publisher_account:
            raise ValueError("jira reviewer requires a publisher account")
        try:
            auth = json.loads(_read_jira_credential(credential))
            if (not isinstance(auth, dict) or set(auth) != {"email", "token"}
                    or not all(isinstance(item, str) and item.isascii() and item
                               and not any(char.isspace() for char in item) for item in auth.values())):
                raise ValueError
        except (OSError, RuntimeError, ValueError):
            raise ValueError("invalid Jira reviewer credential") from None
        self._publisher = publisher_account
        self._client = httpx.Client(
            auth=(auth["email"], auth["token"]), timeout=10.0, trust_env=False,
            transport=transport, follow_redirects=False, headers={"Accept-Encoding": "identity"},
        )

    def __enter__(self) -> "JiraReview":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def _request(self, method: str, status: int, **kwargs):
        try:
            with self._client.stream(method, _JIRA_COMMENTS, **kwargs) as result:
                if result.status_code != status:
                    raise OSError("jira_review_unexpected_status")
                if method == "POST":
                    return None
                if result.headers.get("content-encoding", "identity") != "identity":
                    raise OSError("jira_review_unsupported_encoding")
                data = bytearray()
                for chunk in result.iter_bytes(chunk_size=65536):
                    if len(data) + len(chunk) > _MAX_RESPONSE:
                        raise OSError("jira_review_body_limit")
                    data.extend(chunk)
                return json.loads(data)
        except (httpx.HTTPError, ValueError, RecursionError):
            raise OSError("jira_review_transport_failed") from None

    def read_comments(self) -> Iterator[tuple[str, str]]:
        start = 0
        for _ in range(_MAX_PAGES):
            response = self._request("GET", 200, params={
                "startAt": start, "maxResults": _PAGE_SIZE, "orderBy": "-created",
            })
            if not isinstance(response, dict) or response.get("startAt") != start:
                raise OSError("jira_review_bad_page")
            comments, total = response.get("comments"), response.get("total")
            if (not isinstance(comments, list) or len(comments) > _PAGE_SIZE
                    or type(total) is not int or total < start + len(comments)):
                raise OSError("jira_review_bad_page")
            for item in comments:
                if not isinstance(item, dict):
                    continue
                author = item.get("author")
                if isinstance(author, dict) and isinstance(author.get("accountId"), str):
                    yield author["accountId"], _comment_text(item.get("body"))
            start += len(comments)
            if start >= total:
                return
            if not comments:
                raise OSError("jira_review_bad_page")
        # No conclusion about older requests or publication markers is possible.

    def lookup(self, marker: str) -> bool:
        if not _MARKER.fullmatch(marker):
            raise ValueError("invalid review marker")
        return any(author == self._publisher and body.splitlines()[-1:] == [marker]
                   for author, body in self.read_comments())

    def publish(self, marker: str, report: str) -> None:
        if not _MARKER.fullmatch(marker) or len(report.encode("utf-8")) > 45_000:
            raise ValueError("invalid Jira reviewer report")
        # The marker is a separate final paragraph with exact matching on reconciliation.
        suffix = f"\n\n<!-- {marker} -->"
        paragraphs = [_paragraph(line) for line in report.removesuffix(suffix).splitlines()]
        self._request("POST", 201, json={"body": {
            "version": 1, "type": "doc", "content": [*paragraphs, _paragraph(marker)],
        }})


_GIT = (
    "git", "--no-optional-locks", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always", "-c", "fetch.recurseSubmodules=false",
    "-c", "submodule.recurse=false", "-c", "credential.helper=", "-c", "http.followRedirects=false",
)


def _bounded_call(cwd: Path, command: tuple[str, ...], env: dict[str, str]) -> tuple[int, bytes]:
    with subprocess.Popen(
        command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
    ) as process:
        assert process.stdout is not None
        output = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                deadline = monotonic() + 40
                while True:
                    if not selector.select(max(0, deadline - monotonic())):
                        raise OSError("review_git_timeout")
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    if len(output) + len(chunk) > _MAX_GIT_OUTPUT:
                        raise OSError("review_git_output_limit")
                    output.extend(chunk)
                return process.wait(timeout=max(0.01, deadline - monotonic())), bytes(output)
        except (OSError, subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise OSError("review_command_failed") from None


def _git_call(cwd: Path, args: tuple[str, ...]) -> tuple[int, bytes]:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1"}
    return _bounded_call(cwd, (*_GIT, *args), env)


def _paths(raw: bytes) -> tuple[str, ...]:
    fields = raw.decode("utf-8").split("\0")
    if fields.pop() != "" or len(fields) % 2 or not 1 <= len(fields) // 2 <= _MAX_PATHS:
        raise ValueError("invalid Git inventory")
    for mode_info in fields[::2]:
        if not re.fullmatch(r":(?:000000|100644|100755) (?:000000|100644|100755) "
                            r"[a-f0-9]+ [a-f0-9]+ [ADM]", mode_info):
            raise ValueError("nonregular or unclassified Git path")
    paths = tuple(fields[1::2])
    if len(set(paths)) != len(paths):
        raise ValueError("duplicate Git paths")
    return paths


def _is_text_inventory(raw: bytes, paths: tuple[str, ...]) -> bool:
    stats = raw.decode("utf-8").split("\0")
    if stats.pop() != "" or len(stats) != len(paths):
        return False
    parsed = [row.split("\t", 2) for row in stats]
    return all(len(row) == 3 and row[0].isdecimal() and row[1].isdecimal() for row in parsed) and {
        row[2] for row in parsed
    } == set(paths)


class GitReview:
    """Inspect an isolated bare scratch repository. No candidate checkout or execution."""

    def __init__(self, scratch: Path, *, run=_git_call):
        self._scratch = scratch
        self._run = run

    def inspect(self, request: ReviewRequest) -> DiffEvidence:
        return self._snapshot(request)[0]

    def patch(self, request: ReviewRequest, expected: DiffEvidence) -> bytes:
        observed, patch = self._snapshot(request)
        if observed != expected or not _safe_diff(observed, request) or not observed.mergeable:
            raise OSError("review_patch_not_approved_for_model")
        return patch

    def _snapshot(self, request: ReviewRequest) -> tuple[DiffEvidence, bytes]:
        head = request.sha
        base = ""
        if type(request.number) is not int or not 1 <= request.number <= 9_999_999_999 or not _SHA.fullmatch(head):
            raise ValueError("invalid review ref")
        try:
            with tempfile.TemporaryDirectory(prefix="git-review-", dir=self._scratch) as directory:
                repository = Path(directory)
                head, base = self._fetch(repository, request, bare=True)

                if head != request.sha:
                    return DiffEvidence(head, base, (), False, False), b""
                common = self._checked(repository, "merge-base", head, base).decode("ascii").strip()
                if not _SHA.fullmatch(common):
                    raise ValueError("invalid merge base")
                options = ("--no-renames", "--no-ext-diff", "--no-textconv")
                paths = _paths(self._checked(repository, "diff", "--raw", "-z", *options, common, head, "--"))
                stats = self._checked(repository, "diff", "--numstat", "-z", *options, common, head, "--")
                if not _is_text_inventory(stats, paths):
                    return DiffEvidence(head, base, paths, False, False), b""
                diff = self._checked(repository, "diff", *options, common, head, "--")
                sensitive = b"\0" in diff or _SECRET_CONTENT.search(diff) is not None
                status, _ = self._run(Path(directory), ("merge-tree", "--write-tree", base, head))
                return DiffEvidence(head, base, paths, status in {0, 1}, status == 0, sensitive), diff
        except (OSError, ValueError, UnicodeError):
            return DiffEvidence(head, base, (), False, False), b""

    def _checked(self, cwd: Path, *args: str) -> bytes:
        status, output = self._run(cwd, args)
        if status:
            raise OSError("review_git_command_failed")
        return output

    def _fetch(self, repository: Path, request: ReviewRequest, *, bare: bool) -> tuple[str, str]:
        if type(request.number) is not int or not 1 <= request.number <= 9_999_999_999:
            raise ValueError("invalid PR number")
        init_mode = ("--bare",) if bare else ()
        self._checked(repository, "init", *init_mode, "--template=")
        self._checked(repository, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
                      _GITHUB, "+refs/heads/main:refs/gz/main", f"+refs/pull/{request.number}/head:refs/gz/head")
        head = self._checked(repository, "rev-parse", "--verify", "refs/gz/head^{commit}").decode("ascii").strip()
        base = self._checked(repository, "rev-parse", "--verify", "refs/gz/main^{commit}").decode("ascii").strip()
        if not _SHA.fullmatch(head) or not _SHA.fullmatch(base):
            raise ValueError("invalid Git object")
        return head, base

    @contextmanager
    def planner_checkouts(self, request: ReviewRequest, diff: DiffEvidence):
        if (not _safe_diff(diff, request) or not diff.mergeable
                or not set(diff.paths) <= _PLANNER_PATHS):
            raise OSError("review_test_plan_unavailable")
        with self.review_checkouts(request, diff) as checkouts:
            yield checkouts

    @contextmanager
    def review_checkouts(self, request: ReviewRequest, diff: DiffEvidence):
        if not _safe_diff(diff, request) or not diff.mergeable:
            raise OSError("review_test_plan_unavailable")
        with tempfile.TemporaryDirectory(prefix="review-check-", dir=self._scratch) as directory:
            directory = Path(directory).resolve()
            repository = directory / "repository"
            repository.mkdir()
            if self._fetch(repository, request, bare=False) != (diff.head, diff.base):
                raise OSError("review_test_head_moved")
            for name, commit in (("head", diff.head), ("base", diff.base)):
                self._checked(repository, "worktree", "add", "--detach", str(directory / name), commit)
            for name in ("head-home", "base-home"):
                (directory / name).mkdir()
            yield (
                WriterSpec(
                    repository, directory / "head", directory / "head-home",
                    checking=True, read_only_check=True,
                ),
                WriterSpec(
                    repository, directory / "base", directory / "base-home",
                    checking=True, read_only_check=True,
                ),
            )


_PLANNER_PROBES = (
    ("trailing_dot", "src/a.py.", "src/a.py"),
    ("forbidden_prefix", "src/sub", "src/sub/item.py"),
    ("leading_dot_forbid", "./src/main.py", "src/main.py"),
    ("leading_dot_files", "src/main.py", "./src/main.py"),
)
_AFFECTED = (
    "import runpy, sys; sys.path[:0] = ['factory/src', '.']; "
    "sys.argv = ['unittest', 'factory.tests.test_planner']; runpy.run_module('unittest', run_name='__main__')"
)
_PROBE = r"""
import sys
sys.path.insert(0, "factory/src")
from getzilla_factory.planner import build_dag, PlannerError
forbidden, allowed = sys.argv[1:]
body = f"## AC\nAC-001\n## FORBID\n{forbidden}\n## FILES\n{allowed}\n## RED\ncheck\n## GREEN\ncheck"
try:
    build_dag({"number": 1, "title": "Boundary check", "labels": [{"name": "factory"}], "body": body})
except PlannerError as exc:
    print("blocked" if "both FILES and FORBID" in str(exc) else "invalid")
else:
    print("allowed")
"""


class PlannerTests:
    """Run only the built-in planner test plan inside the existing Factory boundary."""

    def __init__(self, git: GitReview, *, confine=None, run=_bounded_call):
        self._git = git
        self._confine = confine
        self._run = run

    def execute(self, request: ReviewRequest, diff: DiffEvidence) -> ExecutionEvidence:
        if not diff.paths or not set(diff.paths) <= _PLANNER_PATHS:
            return ExecutionEvidence((), (), False, False, diff.head, diff.base, "", 0, 0)
        try:
            confine = self._confine if self._confine is not None else BubblewrapConfine()
            with self._git.planner_checkouts(request, diff) as (head, base):
                return self._run_plan(confine, head, base, diff)
        except ValueError:
            raise OSError("review_test_boundary_unavailable") from None

    def _run_plan(self, confine, head: WriterSpec, base: WriterSpec, diff: DiffEvidence) -> ExecutionEvidence:
        digest = sha256()

        def capture(spec, *arguments):
            command = (*confine.command(spec), "/usr/bin/python3", "-I", "-B", "-c", *arguments)
            status, data = self._run(spec.workspace, command, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
            digest.update(f"{spec.workspace.name} {status} {len(data)}\n".encode("ascii"))
            digest.update(data)
            return status, data

        results = []
        status, unit = capture(head, _AFFECTED)
        if not re.search(rb"(?m)^Ran [1-9][0-9]* tests? in ", unit):
            raise OSError("review_affected_tests_unverified")
        results.append(status == 0 and unit.rstrip().endswith(b"\nOK"))
        baseline_failure = False
        for _, forbidden, allowed in _PLANNER_PROBES:
            status, output = capture(head, _PROBE, forbidden, allowed)
            results.append(status == 0 and output == b"blocked\n")
            base_status, base_output = capture(base, _PROBE, forbidden, allowed)
            baseline_failure |= base_status == 0 and base_output == b"allowed\n"
        count = sum(results)
        return ExecutionEvidence(
            ("factory.tests.test_planner",), tuple(test[0] for test in _PLANNER_PROBES),
            all(results), baseline_failure, diff.head, diff.base, digest.hexdigest(), count, len(results) - count,
        )


class JournalReviewModel:
    """Verify model identity through an exclusive, independently observed journal window."""

    def __init__(self, lock, invoke):
        self._lock = lock
        self._invoke = invoke

    def __call__(self, request: ReviewRequest, patch: bytes, evidence: ExecutionEvidence) -> ModelReview:
        socket = self._lock.socket_path
        try:
            self._lock.verify_current()
            require_healthy_usage_journal(socket)
            _, offset, identity = snapshot_usage_journal(socket)
            verdict = self._invoke(request, patch, evidence)
            require_healthy_usage_journal(socket)
            records, _, _ = snapshot_usage_journal(socket, offset, expected_identity=identity)
            self._lock.verify_current()
        except (ModelProxyError, ValueError):
            raise OSError("review_model_identity_unavailable") from None
        models = {record.get("model") for record in records}
        if (len(models) != 1 or None in models or not all(
            record.get("complete") is True and type(record.get("status")) is int
            and 200 <= record["status"] < 300 for record in records
        )):
            raise OSError("review_model_identity_unavailable")
        return ModelReview(models.pop(), verdict)


class ConfiguredReview:
    """Combine fixed Jira/Git transports with installed execution and model components."""

    def __init__(self, jira: JiraReview, git: GitReview, runner):
        self.trusted_authors = runner.trusted_authors
        self.allowed_models = runner.allowed_models
        self.read_comments = jira.read_comments
        self.publish = jira.publish
        self.lookup = jira.lookup
        self.inspect = git.inspect
        self._git = git
        if hasattr(runner, "execution_plans"):
            from .gz_reviewer_execute import PlannedTests
            self._execute = PlannedTests(git, runner.execution_plans).execute
        else:
            self._execute = getattr(runner, "execute", PlannerTests(git).execute)
        self._journal_model = JournalReviewModel(runner.proxy_lock, runner.invoke_model)

    def execute(self, request: ReviewRequest, diff: DiffEvidence) -> ExecutionEvidence:
        return self._execute(request, diff)

    def model(self, request: ReviewRequest, diff: DiffEvidence, evidence: ExecutionEvidence) -> ModelReview:
        return self._journal_model(request, self._git.patch(request, diff), evidence)
