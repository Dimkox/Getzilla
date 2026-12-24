"""Run trusted independent holdout probes on a pinned native Factory result.

The caller supplies the operator's immutable probe, never source from the
writer or the request. The candidate and its exact input are fetched by
object identity into disposable, read-only checkouts.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from .contracts import HEX40, canonical_digest
from .execution_contracts import WorkspaceResultV1
from .gz_reviewer_execute import BoundaryProbe, _PROBE
from .gz_reviewer_runtime import _bounded_call, _git_call
from .launcher import result_ref
from .workspace import WorkspaceError
from .writer_confine import BubblewrapConfine, WriterSpec


@dataclass(frozen=True)
class NativeProbeObservation:
    workspace_result_digest: str
    exact_head_sha: str
    input_head_sha: str
    probe_digest: str
    base_status: int
    candidate_status: int
    base_output_digest: str
    candidate_output_digest: str

    @property
    def passed(self) -> bool:
        return self.candidate_status == 0 and self.base_status in {0, 10}

    @property
    def evidence_digest(self) -> str:
        return canonical_digest(self.__dict__)


def _checked(directory: Path, *args: str) -> bytes:
    status, data = _git_call(directory, tuple(args))
    if status:
        raise WorkspaceError("native_verification_git_failed")
    return data


def _probe(confine, spec, probe):
    command = (*confine.command(spec), "/usr/bin/python3", "-I", "-S", "-B", "-c", _PROBE, probe.source)
    status, output = _bounded_call(spec.workspace, command, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    if status == 0 and not output.endswith(b"getzilla-review-check-complete\n"):
        status = 1
    return status, sha256(output).hexdigest()


def execute_native_probe(repository: Path, scratch: Path, result: WorkspaceResultV1,
                         input_head_sha: str, probe: BoundaryProbe) -> NativeProbeObservation:
    """Check actual behavior at the fenced result ref; never mutate source or candidate."""
    if (not isinstance(result, WorkspaceResultV1)
            or not isinstance(input_head_sha, str) or not HEX40.fullmatch(input_head_sha)
            or not isinstance(probe, BoundaryProbe)
            or WorkspaceResultV1.from_facts(result.to_dict(include_digest=False)) != result
            or result.terminal_stage != "completed"):
        raise WorkspaceError("native_verification_result_invalid")
    source = repository.resolve(strict=True)
    root = scratch.resolve(strict=True)
    if not source.is_dir() or not root.is_dir() or root.is_relative_to(source) or source.is_relative_to(root):
        raise WorkspaceError("native_verification_boundary_invalid")
    ref = result_ref(result.task_id, result.run_id)
    expected = result.exact_head_sha
    if _checked(source, "rev-parse", "--verify", ref + "^{commit}").decode("ascii").strip() != expected:
        raise WorkspaceError("native_verification_result_stale")
    with TemporaryDirectory(prefix="native-verification-", dir=root) as temporary:
        directory = Path(temporary).resolve()
        repo = directory / "repository"
        repo.mkdir()
        _checked(repo, "init", "--template=")
        _checked(repo, "-c", "protocol.file.allow=always", "fetch", "--no-tags",
                 "--no-recurse-submodules", "--no-write-fetch-head", "--", str(source),
                 ref + ":refs/native/result")
        observed = _checked(repo, "rev-parse", "--verify", "refs/native/result^{commit}").decode("ascii").strip()
        if observed != expected:
            raise WorkspaceError("native_verification_result_stale")
        _checked(repo, "merge-base", "--is-ancestor", input_head_sha, expected)
        confine = BubblewrapConfine()
        observations = []
        for name, commit in (("base", input_head_sha), ("candidate", expected)):
            workspace, home = directory / name, directory / (name + "-home")
            home.mkdir()
            _checked(repo, "worktree", "add", "--detach", str(workspace), commit)
            observed = _checked(workspace, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
            if observed != commit:
                raise WorkspaceError("native_verification_result_stale")
            spec = WriterSpec(repo, workspace, home, checking=True, read_only_check=True)
            observations.append(_probe(confine, spec, probe))
        if _checked(source, "rev-parse", "--verify", ref + "^{commit}").decode("ascii").strip() != expected:
            raise WorkspaceError("native_verification_result_stale")
        (base_status, base_digest), (head_status, head_digest) = observations
        return NativeProbeObservation(result.workspace_result_digest, expected, input_head_sha,
                                      canonical_digest({"name": probe.name, "source": probe.source}),
                                      base_status, head_status, base_digest, head_digest)
