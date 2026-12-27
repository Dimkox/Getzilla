"""Run trusted independent holdout probes on a pinned native Factory result.

The caller supplies the operator's immutable probe, never source from the
writer or the request. The candidate and its exact input are fetched by
object identity into disposable, read-only checkouts.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from .contracts import ContractError, HEX40, HEX64, canonical_digest
from .execution_contracts import WorkspaceResultV1
from .gz_reviewer_runtime import _bounded_call, _git_call
from .launcher import result_ref
from .models import Actor
from .semantic_contracts import RequirementRefV1, ValidatorIdentityV1
from .verification_runner import VerificationCheckV1, VerificationRunner
from .workspace import WorkspaceError
from .writer_confine import BubblewrapConfine, WriterSpec


def _strict_json(value):
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = item
        return result

    def refuse_constant(_):
        raise ValueError("nonfinite JSON value")

    return json.loads(value, object_pairs_hook=pairs, parse_constant=refuse_constant)


def _canonical_json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _validate_utc_tags(value):
    if isinstance(value, dict):
        if "$utc" in value:
            if set(value) != {"$utc"} or not isinstance(value["$utc"], str):
                raise ValueError("invalid UTC probe argument")
            parsed = datetime.fromisoformat(value["$utc"])
            if parsed.utcoffset() != timedelta(0) or parsed.isoformat() != value["$utc"]:
                raise ValueError("invalid UTC probe argument")
        else:
            for item in value.values():
                _validate_utc_tags(item)
    elif isinstance(value, list):
        for item in value:
            _validate_utc_tags(item)


@dataclass(frozen=True)
class NativeBehaviorProbe:
    """Trusted black-box Python call; the expected observation stays outside the candidate."""

    name: str
    module: str
    function: str
    arguments_json: str
    expected_json: str
    expected_arguments_json: str | None = None
    utc_datetime_args: bool = False
    expected_value_error_sha256: str | None = None

    def __post_init__(self):
        if (not all(isinstance(value, str) for value in (self.name, self.module, self.function,
                                                        self.arguments_json, self.expected_json))
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", self.name)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:[.][A-Za-z_][A-Za-z0-9_]*)*", self.module)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.function)
                or len(self.module) > 160 or len(self.function) > 80
                or len(self.arguments_json.encode()) > 4096 or len(self.expected_json.encode()) > 4096):
            raise ValueError("invalid native behavior probe")
        if not isinstance(_strict_json(self.arguments_json), list):
            raise ValueError("probe arguments must be a JSON array")
        _canonical_json(_strict_json(self.expected_json))
        if type(self.utc_datetime_args) is not bool:
            raise ValueError("invalid UTC probe argument codec")
        if self.utc_datetime_args:
            _validate_utc_tags(_strict_json(self.arguments_json))
        if self.expected_value_error_sha256 is not None:
            if (not isinstance(self.expected_value_error_sha256, str)
                    or not re.fullmatch(r"[a-f0-9]{64}", self.expected_value_error_sha256)
                    or _strict_json(self.expected_json) is not None):
                raise ValueError("invalid expected ValueError digest")
        if self.expected_arguments_json is not None:
            if (not isinstance(self.expected_arguments_json, str)
                    or len(self.expected_arguments_json.encode()) > 4096
                    or not isinstance(_strict_json(self.expected_arguments_json), list)):
                raise ValueError("invalid expected post-call arguments")
            if self.utc_datetime_args:
                _validate_utc_tags(_strict_json(self.expected_arguments_json))

    @property
    def digest(self):
        facts = dict(self.__dict__)
        if not self.utc_datetime_args:
            facts.pop("utc_datetime_args")
        if self.expected_value_error_sha256 is None:
            facts.pop("expected_value_error_sha256")
        return canonical_digest(facts)


# The candidate subprocess is an observation source, not a verdict authority.
# It receives only the call inputs and reports JSON; the controller compares
# the actual observation with the independent expected value outside bwrap.
_OBSERVE = """
import importlib, json, os, sys
from datetime import datetime, timedelta
from hashlib import sha256

def observe():
    # Capture the serializer and its relevant implementation before importing
    # the candidate. A replaced serializer is a failed observation, never PASS.
    dumps = json.dumps
    loads = json.loads
    encoder = json.JSONEncoder
    encode = encoder.encode
    iterencode = encoder.iterencode
    c_encoder = json.encoder.c_make_encoder
    py_encoder = json.encoder._make_iterencode
    write = sys.stdout.write
    newline = chr(10)
    arguments = loads(sys.argv[3])
    utc_codec = sys.argv[4] == "utc"
    date_type, from_iso, zero = datetime, datetime.fromisoformat, timedelta(0)
    error_type, hash_bytes = ValueError, sha256
    def decode(value):
        if isinstance(value, dict):
            if "$utc" in value:
                if set(value) != {"$utc"} or not isinstance(value["$utc"], str):
                    raise ValueError("invalid UTC probe argument")
                item = from_iso(value["$utc"])
                if item.utcoffset() != zero or item.isoformat() != value["$utc"]:
                    raise ValueError("invalid UTC probe argument")
                return item
            return {k: decode(v) for k,v in value.items()}
        if isinstance(value, list):
            return [decode(v) for v in value]
        return value
    def encode_dates(value):
        if type(value) is date_type:
            return {"$utc": value.isoformat()}
        if type(value) is dict:
            if "$utc" in value or any(type(k) is not str for k in value):
                raise ValueError("invalid candidate UTC observation mapping")
            return {k: encode_dates(v) for k,v in value.items()}
        if type(value) is list:
            return [encode_dates(v) for v in value]
        if value is None or type(value) in (str, bool, int, float):
            return value
        raise ValueError("unsupported candidate UTC observation type")
    if utc_codec:
        arguments = decode(arguments)
    sys.path.insert(0, os.getcwd())
    function = getattr(importlib.import_module(sys.argv[1]), sys.argv[2])
    try:
        envelope = {"value": function(*arguments)}
    except error_type as exc:
        if type(exc) is not error_type:
            raise
        envelope = {"value_error_sha256": hash_bytes(str(exc).encode("utf-8")).hexdigest()}
    if (json.dumps is not dumps or json.loads is not loads or json.JSONEncoder is not encoder
            or encoder.encode is not encode or encoder.iterencode is not iterencode
            or json.encoder.c_make_encoder is not c_encoder or json.encoder._make_iterencode is not py_encoder):
        raise RuntimeError('native observation serializer changed')
    envelope["arguments"] = encode_dates(arguments) if utc_codec else arguments
    write(dumps(envelope, ensure_ascii=True, allow_nan=False, separators=(',', ':')) + newline)

observe()
"""


# Strict independent qualification uses the previously reviewed pure observer.
# The legacy typed observer remains observation-only; it never mints a semantic verdict.
_OBSERVE_PURE = """
import ast, json, os, sys
from pathlib import Path

SAFE = {'abs': abs, 'bool': bool, 'dict': dict, 'enumerate': enumerate, 'float': float,
        'int': int, 'len': len, 'list': list, 'max': max, 'min': min, 'range': range,
        'sorted': sorted, 'str': str, 'sum': sum, 'tuple': tuple, 'zip': zip}
NODES = {
    ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Return, ast.Assign, ast.AugAssign,
    ast.Expr, ast.Pass, ast.If, ast.For, ast.While, ast.Break, ast.Continue, ast.IfExp,
    ast.Name, ast.Load, ast.Store, ast.Constant, ast.List, ast.Tuple, ast.Dict, ast.Set,
    ast.Subscript, ast.Slice, ast.Call, ast.keyword, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.USub, ast.UAdd,
    ast.Not, ast.And, ast.Or, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
    ast.In, ast.NotIn, ast.Is, ast.IsNot,
}

def refuse():
    raise RuntimeError('native observation requires independent external test')

def load_pure_function(module, name):
    # A dotted import can execute package initializers. Do not silently skip them.
    if not module.isidentifier():
        refuse()
    source = Path(os.getcwd()) / (module + '.py')
    if source.resolve(strict=True) != source or not source.is_file():
        refuse()
    with source.open('rb') as stream:
        raw = stream.read(131073)
    if len(raw) > 131072:
        refuse()
    tree = ast.parse(raw, filename=source.name)
    functions = {item.name for item in tree.body if type(item) is ast.FunctionDef}
    if name not in functions:
        refuse()
    for item in tree.body:
        if type(item) is ast.FunctionDef:
            continue
        if type(item) is ast.Expr and type(item.value) is ast.Constant and type(item.value.value) is str:
            continue
        if type(item) is ast.Assign and all(type(target) is ast.Name for target in item.targets):
            # A constant initialization cannot run a candidate callable on import.
            ast.literal_eval(item.value)
            continue
        refuse()
    for node in ast.walk(tree):
        if type(node) not in NODES:
            refuse()
        if type(node) is ast.FunctionDef:
            if (node not in tree.body or node.name.startswith('__') or node.decorator_list
                    or node.returns is not None or getattr(node, 'type_params', ())
                    or node.args.defaults or any(item is not None for item in node.args.kw_defaults)):
                refuse()
        if type(node) is ast.arg and (node.arg.startswith('__') or node.annotation is not None):
            refuse()
        if type(node) is ast.Name and node.id.startswith('__'):
            refuse()
        if type(node) is ast.Call and (type(node.func) is not ast.Name
                                      or node.func.id not in functions | SAFE.keys()):
            refuse()
        if type(node) is ast.keyword and node.arg is None:
            refuse()
    # Actual CPython compilation/call of the exact checked source. No imports,
    # attribute access, reflection, indirect calls, arbitrary builtins or I/O.
    namespace = {'__builtins__': SAFE.copy()}
    exec(compile(tree, source.name, 'exec'), namespace)
    return namespace[name]

def observe():
    arguments = json.loads(sys.argv[3])
    value = load_pure_function(sys.argv[1], sys.argv[2])(*arguments)
    sys.stdout.write(json.dumps({'value': value, 'arguments': arguments}, ensure_ascii=True,
                allow_nan=False, separators=(',', ':')) + '\\n')

observe()
"""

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
    qualification_profile: str = "observation-v1"

    @property
    def passed(self) -> bool:
        return self.candidate_status == 0 and self.base_status in {0, 10}

    @property
    def evidence_digest(self) -> str:
        facts = dict(self.__dict__)
        if self.qualification_profile == "observation-v1":
            facts.pop("qualification_profile")
        return canonical_digest(facts)


def _checked(directory: Path, *args: str) -> bytes:
    status, data = _git_call(directory, tuple(args))
    if status:
        raise WorkspaceError("native_verification_git_failed")
    return data


def _probe(confine, spec, probe, *, require_independent=False):
    if type(require_independent) is not bool:
        raise WorkspaceError("native_verification_profile_invalid")
    if require_independent and (probe.utc_datetime_args or probe.expected_value_error_sha256 is not None):
        return 1, sha256(b"independent_probe_profile_unsupported").hexdigest()
    observer = _OBSERVE_PURE if require_independent else _OBSERVE
    command = (*confine.command(spec), "/usr/bin/python3", "-I", "-S", "-B", "-c", observer,
               probe.module, probe.function, probe.arguments_json, "utc" if probe.utc_datetime_args else "json")
    status, output = _bounded_call(spec.workspace, command, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    if status == 0:
        try:
            if len(output) > 65536:
                raise ValueError("observation too large")
            observed = _strict_json(output.decode("utf-8"))
            if (not isinstance(observed, dict) or set(observed) not in (
                    {"value", "arguments"}, {"value_error_sha256", "arguments"})
                    or not isinstance(observed["arguments"], list)):
                raise ValueError("invalid observation envelope")
            arguments_match = (probe.expected_arguments_json is None
                               or _canonical_json(observed["arguments"])
                               == _canonical_json(_strict_json(probe.expected_arguments_json)))
            if "value_error_sha256" in observed:
                error = observed["value_error_sha256"]
                if not isinstance(error, str) or not re.fullmatch(r"[a-f0-9]{64}", error):
                    raise ValueError("invalid observation envelope")
                if probe.expected_value_error_sha256 is None:
                    status = 1
                else:
                    status = 0 if error == probe.expected_value_error_sha256 and arguments_match else 10
            else:
                actual = _canonical_json(observed["value"])
                expected = _canonical_json(_strict_json(probe.expected_json))
                status = 0 if probe.expected_value_error_sha256 is None and actual == expected and arguments_match else 10
        except (ValueError, UnicodeError, RecursionError):
            status = 1
    else:
        status = 1
    return status, sha256(output).hexdigest()


def execute_native_probe(repository: Path, scratch: Path, result: WorkspaceResultV1,
                         input_head_sha: str, probe: NativeBehaviorProbe, *,
                         require_independent=None) -> NativeProbeObservation:
    """Default to strict pure checks; typed legacy probes remain observations, not verdicts."""
    if require_independent is None and isinstance(probe, NativeBehaviorProbe):
        require_independent = not (probe.utc_datetime_args or probe.expected_value_error_sha256 is not None)
    if (type(require_independent) is not bool or not isinstance(result, WorkspaceResultV1)
            or not isinstance(input_head_sha, str) or not HEX40.fullmatch(input_head_sha)
            or not isinstance(probe, NativeBehaviorProbe)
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
            observations.append(_probe(confine, spec, probe, require_independent=require_independent))
        if _checked(source, "rev-parse", "--verify", ref + "^{commit}").decode("ascii").strip() != expected:
            raise WorkspaceError("native_verification_result_stale")
        (base_status, base_digest), (head_status, head_digest) = observations
        return NativeProbeObservation(result.workspace_result_digest, expected, input_head_sha,
                                      probe.digest,
                                      base_status, head_status, base_digest, head_digest,
                                      "pure-v1" if require_independent else "observation-v1")


@dataclass(frozen=True)
class NativeProbeBinding:
    requirement: RequirementRefV1
    source_digest: str
    probe: NativeBehaviorProbe

    def __post_init__(self):
        if (not isinstance(self.requirement, RequirementRefV1)
                or not isinstance(self.source_digest, str) or not HEX64.fullmatch(self.source_digest)
                or not isinstance(self.probe, NativeBehaviorProbe)):
            raise ContractError("native_verification_plan_invalid")


def verify_native_result(service, result, repository: Path, scratch: Path, plan: tuple[NativeProbeBinding, ...],
                         *, verifier: ValidatorIdentityV1, validator_actor, adjudicator_actor, actor,
                         risk_level: str, diff_limit: int, _holdout_recheck=None, _holdout_digest=None):
    """Drive the existing semantic workflow with actual independent read-only probe evidence.

    Plan bindings come from the trusted verifier configuration, never the writer.
    Unmapped original obligations remain unproven under VerificationRunner.
    """
    if (not isinstance(result, WorkspaceResultV1) or type(plan) is not tuple
            or not 1 <= len(plan) <= 16 or any(not isinstance(item, NativeProbeBinding) for item in plan)
            or len({item.requirement.key for item in plan}) != len(plan)):
        raise ContractError("native_verification_plan_invalid")
    if (not isinstance(verifier, ValidatorIdentityV1)
            or not all(isinstance(value, Actor) for value in (actor, validator_actor, adjudicator_actor))
            or validator_actor.actor_id != verifier.validator_id
            or validator_actor.scopes != frozenset({"semantic:validate"})
            or len({actor.actor_id, validator_actor.actor_id, adjudicator_actor.actor_id}) != 3):
        raise ContractError("verification_validator_actor_conflict")
    if (risk_level not in {"low", "medium", "high", "critical"}
            or type(diff_limit) is not int or not 1 <= diff_limit <= 1_000_000):
        raise ContractError("native_verification_plan_invalid")
    material, source = service.native_verification_source(
        result.task_id, result.workspace_result_digest, actor=actor)
    packet, snapshot = material["packet"], material["snapshot"]
    if (material["result"] != result or snapshot.result_head_sha != result.exact_head_sha
            or snapshot.input_head_sha != packet.authority.exact_head_sha
            or packet.owner == verifier.validator_id):
        raise ContractError("native_verification_result_stale")
    if verifier.context_digest == packet.authority.prompt_template_digest:
        raise ContractError("validator_context_not_independent")
    for item in plan:
        record = source.get(item.requirement.key)
        if (not isinstance(record, dict) or not isinstance(record.get("statement"), str) or not record["statement"].strip()
                or canonical_digest(record) != item.source_digest):
            raise ContractError("native_verification_source_mismatch")
    observations = tuple(execute_native_probe(repository, scratch, result, snapshot.input_head_sha, item.probe,
                                              require_independent=True) for item in plan)
    if any(item.qualification_profile != "pure-v1"
           or item.workspace_result_digest != result.workspace_result_digest
           or item.exact_head_sha != result.exact_head_sha
           or item.input_head_sha != snapshot.input_head_sha
           or item.probe_digest != binding.probe.digest
           for item, binding in zip(observations, plan, strict=True)):
        raise ContractError("native_verification_observation_mismatch")
    current_material, current_source = service.native_verification_source(
        result.task_id, result.workspace_result_digest, actor=actor)
    if current_material != material or current_source != source:
        raise ContractError("native_verification_source_stale")
    if _holdout_recheck is not None:
        if not isinstance(_holdout_digest, str) or not HEX64.fullmatch(_holdout_digest):
            raise ContractError("native_holdout_execution_unqualified")
        _holdout_recheck()
    elif _holdout_digest is not None:
        raise ContractError("native_holdout_execution_unqualified")
    plan_digest = canonical_digest([{"requirement": item.requirement.key, "source": item.source_digest,
                                     "probe": item.probe.digest} for item in plan])
    evidence_digest = canonical_digest([item.evidence_digest for item in observations])
    review = {"plan": plan_digest, "evidence": evidence_digest}
    if _holdout_digest is not None:
        review["holdout_document_digest"] = _holdout_digest
    requirements = [RequirementRefV1.from_dict(
        {"kind": key.split(":", 1)[0], "requirement_id": key.split(":", 1)[1]}).to_dict()
        for key in sorted(source)]
    inputs = {"schema_version": 1, "workspace_result_digest": result.workspace_result_digest,
              "requirements": requirements, "holdout_evidence_digest": evidence_digest,
              "review_evidence_digest": canonical_digest(review),
              "original_writer_context_digest": packet.authority.prompt_template_digest,
              "risk_level": risk_level, "diff_limit": diff_limit}

    def checks(subject):
        if subject.exact_head_sha != result.exact_head_sha or set(subject.requirement_keys) != set(source):
            raise ContractError("native_verification_source_mismatch")
        return tuple(VerificationCheckV1(item.requirement, "proven" if observed.passed else "unproven",
                                         evidence_refs=("native-holdout:" + observed.evidence_digest,))
                     for item, observed in zip(plan, observations, strict=True))

    return VerificationRunner(service, verifier=verifier, validator_actor=validator_actor,
                              check_provider=checks, adjudicator_actor=adjudicator_actor).verify(
                                  result, inputs, actor=actor)
