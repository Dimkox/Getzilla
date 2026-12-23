from __future__ import annotations

import ast
from collections import Counter as Counter, defaultdict as defaultdict, deque
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field as _dataclass_field, replace
from functools import lru_cache
from pathlib import Path, PurePosixPath
from types import MappingProxyType as MappingProxyType
from typing import Any, Iterable, Mapping, NamedTuple

from .queue_analysis_profile import (
    CONSUMER_PROFILE as _CONSUMER_PROFILE, GETZILLA_SELF_PROFILE as _GETZILLA_SELF_PROFILE,
    QueueAnalysisProfile as _QueueAnalysisProfile,
    select_profile as _queue_analysis_profile,
)

from .architecture import (
    ArchitectureError,
    ArchitectureSnapshot,
    SCHEMA_REFERENCE_AMBIGUOUS,
    SCHEMA_REFERENCE_ID_FIRST,
    SCHEMA_REFERENCE_PATH_FIRST,
    SCHEMA_REFERENCE_UNRESOLVED,
    SCHEMA_REFERENCE_UNSAFE,
    architecture_digests,
    compare_contracts,
    contract_inventory_digest,
    load_architecture,
    schema_reference_identity_path,
    schema_reference_parts,
    schema_reference_target_path,
)
from .architecture_diff import (
    ADOPTION_BASE_SHA,
    ArchitectureChange,
    ArchitectureDiff,
    ChangedArtifact,
    _committed_worktree_diff as _committed_worktree_diff,
    diff_architecture,
    git_binding_scope,
    git_tree_paths,
    read_diff_file,
    read_diff_files,
)
from .queue_refusal import QUEUE_MODULE_LIMIT_CATEGORY
from .queue_provenance import (QueueAnalysisLimit, analyze_queue_tree, literal_patch_members,
                               QueueRefusalCapture as _QueueRefusalCapture, queue_refusal_text as _queue_limit_text)  # noqa: F401 canonical scan patch point
from .python_source_proof import binding_events, binding_owner as binding_owner, literal_import_reads, literal_registry_reads, namespace_is_closed
from . import verification_journal as diagnostics
from .python_test_runner import check_cancellation

FITNESS_CATEGORIES = (
    "background_job",
    "change_separation",
    "code_budget",
    "contract_compatibility",
    "forbidden_edge",
    "governance_promotion",
    "migration_safety",
    "module_boundary",
    "network_client",
    "production_import",
    "secret_flow",
    "tenant_authorization",
    "workspace_trust",
)
RISK_ORDER = {"green": 0, "yellow": 1, "red": 2}
MAX_ANALYZED_PYTHON_FILES = 2_000
MAX_ANALYZED_AST_NODES = 200_000
MAX_QUEUE_ADAPTER_MODULES = 64
MAX_QUEUE_ANALYSIS_BYTES = 2 * 1024 * 1024
MAX_QUEUE_ANALYSIS_AST_NODES = 400_000
MAX_QUEUE_ANALYSIS_WORK = 8192
QUEUE_PROJECTION_WORK_NODES = 128
MAX_QUEUE_ADAPTER_DEPTH = 8
MAX_QUEUE_SOURCE_ROOTS = 64
MAX_QUEUE_DEPENDENCY_WORK = 4_096
MAX_MIGRATION_WORK = 4_096
MAX_MIGRATION_FINDINGS = 256
MAX_MIGRATION_BATCH_PATHS = 8
MAX_MIGRATION_BYTES = 8 * 1024 * 1024
MAX_MIGRATION_STATEMENTS = 4_096
_PYTHON_SUFFIXES = {".py", ".pyi"}
_NETWORK_IMPORTS = {
    "aiohttp": "https",
    "docker": "docker_api",
    "ftplib": "ftp",
    "http.client": "https",
    "httpx": "https",
    "imaplib": "imap",
    "poplib": "pop3",
    "psycopg": "postgresql",
    "psycopg2": "postgresql",
    "requests": "https",
    "smtplib": "smtp",
    "socket": "tcp",
    "urllib": "https",
    "urllib.request": "https",
    "xmlrpc.client": "https",
}
_NETWORK_APPLICABILITY_TOKENS = {
    "connect",
    "connection",
    "ftp",
    "grpc",
    "http",
    "https",
    "imap",
    "network",
    "paramiko",
    "pop",
    "request",
    "smtp",
    "socket",
    "ssh",
    "tls",
    "urlopen",
    "websocket",
    "websockets",
}
_CLOUD_SDK_NETWORK_FACTORIES = {
    "boto3": {"client", "resource", "session"},
    "botocore": {"client", "create_client", "get_session", "session"},
}
_QUEUE_IMPORTS = {"celery", "confluent_kafka", "kafka", "kombu", "pika", "queue", "redis", "rq"}
_QUEUE_ADAPTER_MODULE_TOKENS = {
    *_QUEUE_IMPORTS,
    "background",
    "job",
    "jobs",
    "task",
    "tasks",
    "worker",
    "workers",
}
_FRAMEWORK_IMPORTS = {"django", "fastapi", "flask", "litestar", "starlette"}
_GOVERNANCE_IMPORTS = {"getzilla", "architecture", "engineering", "scripts", "tests"}
_GOVERNANCE_PATHS = (".grok", ".getzilla", "architecture", "docs", "engineering", "scripts", "tests")
_GOVERNANCE_FITNESS_PATHS = (
    ".getzilla/getzilla/governance.py",
    "schemas/canonical-example.schema.json",
    "schemas/debt-entry.schema.json",
    "schemas/governance-rule.schema.json",
    "scripts/getzilla_governance.py",
)
_GOVERNANCE_REGISTRIES = (
    ("governance/canonical-examples/index.json", "examples"),
    ("governance/debt/index.json", "entries"),
    ("governance/rules/index.json", "rules"),
)
_GOVERNANCE_SCHEMA_PATHS = (
    "schemas/canonical-example.schema.json",
    "schemas/debt-entry.schema.json",
    "schemas/governance-rule.schema.json",
)
_GOVERNANCE_SCHEMA_DIGESTS = {
    "schemas/canonical-example.schema.json": "1b32818fae37b2f6fbab1855d90e7edefb90f28c6491b661b47afcf4d438a846",
    "schemas/debt-entry.schema.json": "6eec2d5a9d1f465be38796c08cb5639c27452aa717d0e3eada5706904d533f42",
    "schemas/governance-rule.schema.json": "4c5f7c11d37aa330c3596ab423762c71c7eb259e7cfea3aba3f506cc4525382f",
}
_GOVERNANCE_HANDOFF_SCHEMA = "schemas/governance-handoff-v1.schema.json"
_GOVERNANCE_HANDOFF_SCHEMA_DIGEST = (
    "3527385869bc73f628e1dc0e22025d3e54b7e3972aba3703f9b579146a8c80ba"
)
_GOVERNANCE_PROJECTIONS = {"decisions.md", "mistakes.md"}
_GOVERNANCE_VERSION = 1
_MAX_GOVERNANCE_NODES = 100_000
_MAX_GOVERNANCE_DEPTH = 64
_MIGRATION_CANONICAL = re.compile(r"^(?P<group>00(?:1_schema|2_operational_indexes|3_database_roles))$")
_MIGRATION_PHASE = re.compile(r"^(?P<group>.+?)[_-](?P<phase>expand|migrate|contract)(?:[_-].*)?$")
# Raw SHA-256 pins originate only from independent review of frozen actual SQL.
# Reviewed source bacb5346a95d25166e1f7c597b3f91bd5935c234; provenance is
# engineering/changes/20261005-task-249e86/evidence/reviewed-sql-pin-provenance.md.
# Forward 005 source 1f48c4ccc84192780395b18957ba8c9779e30f00; provenance is
# engineering/changes/20261005-task-249e86/evidence/forward-005-pin-provenance.md.
# Callers, environment and CLI supply no authority or semantic phase proof.
_REVIEWED_TRUST_CI_MIGRATIONS: dict[str, str] = {
    "trust-ci/sql/004_public_admission.sql":
        "610b8fa6b759c69578bc18b007484db1c4e19cba5f613c7bd482e68badac646e",
    "trust-ci/sql/005_public_pending_bootstrap.sql":
        "19b5aa4a0400ba4fae605a0f0b89d77c448c222a20089d39ebfb86f84958cd03",
}
_PUBLIC_MIGRATION_PRIMARY = "trust-ci/sql/004_public_admission.sql"
_PUBLIC_MIGRATION_MIRROR = "trust-ci/src/adaptive_trust_ci/resources/004_public_admission.sql"
_PUBLIC_MIGRATION_MIRRORS = {
    _PUBLIC_MIGRATION_PRIMARY: _PUBLIC_MIGRATION_MIRROR,
    "trust-ci/sql/005_public_pending_bootstrap.sql":
        "trust-ci/src/adaptive_trust_ci/resources/005_public_pending_bootstrap.sql",
}
_PUBLIC_WORKER_SOURCES = frozenset(
    f"trust-ci/src/adaptive_trust_ci/{filename}" for filename in (
        "public_models.py", "public_policy.py", "source_safety.py",
        "public_storage.py", "public_checkout.py", "public_runner.py",
    )
)
_PUBLIC_CONTRACT_BINDINGS = (
    ("github-public-lifecycle-projection", "CONTRACT-GITHUB-PUBLIC-LIFECYCLE-PROJECTION",
     "NODE-TRUST-CI-API", "json_schema", "consumer", "consumer_accepts_old", ("api.py", "webhooks.py")),
    ("trust-ci-public-profile-selection", "CONTRACT-TRUST-CI-PUBLIC-PROFILE-SELECTION",
     "NODE-TRUST-CI-WORKER", "json_schema", "consumer", "consumer_accepts_old", ("public_policy.py",)),
    ("trust-ci-public-effective-policy", "CONTRACT-TRUST-CI-PUBLIC-EFFECTIVE-POLICY",
     "NODE-TRUST-CI-WORKER", "json_schema", "bidirectional", "bidirectional", ("public_policy.py",)),
    ("trust-ci-public-attestation-envelope", "CONTRACT-TRUST-CI-PUBLIC-ATTESTATION-ENVELOPE",
     "NODE-TRUST-CI-WORKER", "signed_payload", "producer", "producer_accepted_by_old", ("public_runner.py",)),
)


def _canonical_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("ascii")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _matches(path: str, prefixes: Iterable[str]) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in prefixes)


def _is_governance_or_test_path(path: str) -> bool:
    return _matches(path, _GOVERNANCE_PATHS) or "tests" in PurePosixPath(path).parts[:-1]


@dataclass(frozen=True)
class ApplicabilityEvidence:
    predicate: str
    scanned_scope: tuple[str, ...]
    reason_code: str
    inventory_digest: str


@dataclass(frozen=True)
class FitnessResult:
    category: str
    status: str
    rule_ids: tuple[str, ...]
    findings: tuple[str, ...]
    applicability: ApplicabilityEvidence


@dataclass(frozen=True)
class FitnessReport:
    results: tuple[FitnessResult, ...]
    status: str
    pre_risk: str
    escalation: str
    post_risk: str
    triggers: tuple[str, ...]
    exemption_state: str
    required_scopes: tuple[str, ...]
    evidence_digest: str


class _UnsupportedQueueCallbackError(ArchitectureError):
    """Unsupported callback semantics, distinct from acquisition or analysis faults."""


_QUEUE_DEPTH_SEAL = object()
_QUEUE_DEPTH_PREFIX = 'queue depth context v1: '
_QUEUE_DEPTH_CONTEXT_LIMIT = 64


@dataclass(frozen=True)
class _QueueDepthContext:
    boundary: str
    side: str
    attempted_module: str
    active_count: int | None
    active_modules: tuple[str, ...]
    attempted_depth: int | None
    limit: int
    cached_height: int | None = None
    cached_count: int | None = None
    cached_modules: tuple[str, ...] = ()
    redacted: bool = False
    truncated: bool = False
    unavailable: bool = False
    _seal: object = _dataclass_field(default=None, repr=False, compare=False)


def _queue_depth_token(value: object) -> tuple[str, bool]:
    if (type(value) is str and 0 < len(value) <= 96
            and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*', value)):
        return value, False
    return '<unavailable>', True


def _queue_depth_modules(value: object, maximum: int) -> tuple[int | None, tuple[str, ...], bool, bool]:
    if type(value) not in {set, frozenset}:
        return None, (), True, False
    count = len(value)
    if count > maximum:
        return count, (), False, True
    tokens = [_queue_depth_token(item) for item in value]
    return count, tuple(sorted({token for token, _invalid in tokens})), any(bad for _token, bad in tokens), False


def _queue_depth_error(boundary: str, module: str, side: str, active: set[str], *,
                       cached_height: int | None = None, cached_modules: frozenset[str] | None = None,
                       budget=None) -> ArchitectureError:
    error = ArchitectureError('queue adapter depth limit exceeded', code='limit')
    try:
        if (type(boundary) is not str or boundary not in {'live-depth', 'cached-height', 'declaration-depth'}
                or type(side) is not str or side not in {'base', 'head'}):
            return error
        depth_limit = budget.depth_limit if budget is not None else MAX_QUEUE_ADAPTER_DEPTH
        module_limit = budget.module_limit if budget is not None else MAX_QUEUE_ADAPTER_MODULES
        token, redacted = _queue_depth_token(module)
        count, names, bad, truncated = _queue_depth_modules(active, depth_limit)
        height = None
        cached_count, cached_names, cached_bad, cached_truncated = None, (), False, False
        unavailable = count is None
        if boundary == 'cached-height':
            if type(cached_height) is int and 0 <= cached_height <= module_limit:
                height = cached_height
            else:
                unavailable = True
            cached_count, cached_names, cached_bad, cached_truncated = _queue_depth_modules(
                cached_modules, module_limit)
            unavailable = unavailable or cached_count is None
        depth = count + (height if boundary == 'cached-height' else 1) if count is not None and (
            boundary != 'cached-height' or height is not None) else None
        error._queue_depth_context = _QueueDepthContext(boundary, side, token, count, names,
            depth, depth_limit, height, cached_count, cached_names,
            redacted or bad or cached_bad, truncated or cached_truncated, unavailable, _QUEUE_DEPTH_SEAL)
    except Exception:
        # Optional diagnostic failure must preserve the original refusal; interrupts propagate.
        return error
    return error


def _queue_depth_context_valid(context: object, side: object) -> bool:
    if type(context) is not _QueueDepthContext or context._seal is not _QUEUE_DEPTH_SEAL:
        return False
    if (type(side) is not str or side not in {'base', 'head'} or type(context.side) is not str
            or context.side != side or type(context.boundary) is not str
            or context.boundary not in {'live-depth', 'cached-height', 'declaration-depth'}
            or type(context.limit) is not int or context.limit not in {MAX_QUEUE_ADAPTER_DEPTH, _GETZILLA_SELF_PROFILE.depth_limit}
            or any(type(value) is not bool for value in (context.redacted, context.truncated, context.unavailable))):
        return False
    if type(context.attempted_module) is not str or (
            context.attempted_module != '<unavailable>' and _queue_depth_token(context.attempted_module)[1]):
        return False
    if context.attempted_module == '<unavailable>' and not context.redacted:
        return False
    module_limit = (_GETZILLA_SELF_PROFILE.module_limit if context.limit == _GETZILLA_SELF_PROFILE.depth_limit
                    else MAX_QUEUE_ADAPTER_MODULES)
    for names, count, maximum in ((context.active_modules, context.active_count, context.limit),
                                  (context.cached_modules, context.cached_count, module_limit)):
        if (type(names) is not tuple or len(names) > maximum or
                any(type(name) is not str or (name != '<unavailable>' and _queue_depth_token(name)[1]) for name in names)
                or names != tuple(sorted(set(names)))):
            return False
        if count is None:
            if names or ((maximum == context.limit or context.boundary == 'cached-height') and not context.unavailable):
                return False
        elif type(count) is not int or not 0 <= count <= sys.maxsize:
            return False
        elif count > maximum:
            if names or not context.truncated:
                return False
        elif len(names) != count and not ('<unavailable>' in names and context.redacted and len(names) < count):
            return False
        if '<unavailable>' in names and not context.redacted:
            return False
    if context.cached_height is not None and (type(context.cached_height) is not int or
            not 0 <= context.cached_height <= module_limit):
        return False
    if context.attempted_depth is not None and (type(context.attempted_depth) is not int or
            not 0 <= context.attempted_depth <= sys.maxsize + module_limit):
        return False
    if context.boundary != 'cached-height' and (
            context.cached_height is not None or context.cached_count is not None or context.cached_modules):
        return False
    increment = context.cached_height if context.boundary == 'cached-height' else 1
    if context.active_count is not None and increment is not None:
        if (context.attempted_depth != context.active_count + increment or
                context.attempted_depth <= context.limit):
            return False
    elif context.attempted_depth is not None or not context.unavailable:
        return False
    return True


def _queue_exception_depth_context(error: ArchitectureError, side: str) -> _QueueDepthContext | None:
    try:
        context = getattr(error, '_queue_depth_context', None) if type(error) is ArchitectureError else None
        return context if _queue_depth_context_valid(context, side) else None
    except Exception:
        return None


def _queue_depth_findings(provenance: _QueueProvenanceResult) -> tuple[str, ...]:
    records: list[str] = []
    try:
        contexts = provenance.depth_contexts
        if type(contexts) is not tuple or len(contexts) > _QUEUE_DEPTH_CONTEXT_LIMIT:
            return ('queue depth contexts v1: {"unavailable":true}',)
        for record in contexts:
            if type(record) is not tuple or len(record) != 3:
                continue
            path, side, context = record
            if not _queue_depth_context_valid(context, side):
                continue
            valid_path = (type(path) is str and 0 < len(path) <= 256 and not path.startswith('/')
                and re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', path)
                and not any(part in {'.', '..'} for part in path.split('/')))
            value = {key: getattr(context, key) for key in _QueueDepthContext.__dataclass_fields__ if key != '_seal'}
            value.update(version=1, importer=path if valid_path else '<unavailable>')
            value['unavailable'] = value['unavailable'] or not valid_path
            encoded = _QUEUE_DEPTH_PREFIX + json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
            if len(encoded.encode('ascii')) > 8192:
                value.update(active_modules=(), cached_modules=(), truncated=True)
                encoded = _QUEUE_DEPTH_PREFIX + json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
            if len(encoded.encode('ascii')) <= 8192:
                records.append(encoded)
        omitted = provenance.depth_contexts_omitted
        if type(omitted) is int and 0 < omitted <= MAX_ANALYZED_PYTHON_FILES:
            records.append('queue depth contexts omitted v1: ' + str(omitted))
        return tuple(sorted(set(records)))
    except Exception:
        return ('queue depth contexts v1: {"unavailable":true}',)


class _QueueProvenanceResult(NamedTuple):
    state: str
    reason: str
    signals: tuple[str, ...]
    paths: tuple[str, ...] = ()
    limits: tuple[tuple[str, str, str], ...] = ()
    causes: tuple[tuple[str, str, str, str, str], ...] = ()
    complete_empty: bool = False
    depth_contexts: tuple[tuple[str, str, _QueueDepthContext], ...] = ()
    depth_contexts_omitted: int = 0


def _queue_diagnostic_code(code: object) -> str:
    known = {"fitness", "git", "invalid", "io", "missing", "path", "schema", "usage"}
    return code if isinstance(code, str) and code in known else "unknown"


def _queue_diagnostic_findings(provenance: _QueueProvenanceResult) -> tuple[str, ...]:
    return tuple(
        f"queue analysis diagnostic ({side}/{stage}/{outcome}/{code}): {path}"
        for path, side, stage, outcome, code in provenance.causes
    ) + _queue_depth_findings(provenance)


class _QueueSourceFootprint(NamedTuple):
    path: str
    digest: str
    size: int
    nodes: int = 0


class _QueueFootprint(NamedTuple):
    side: str
    sources: tuple[_QueueSourceFootprint, ...] = ()
    work: tuple[tuple[str, int], ...] = ()
    profile: tuple = _CONSUMER_PROFILE




class _QueueBudget:
    """One importer/side ledger; cache reuse cannot remove logical charges."""

    def __init__(self, side: str, *, profile=None) -> None:
        self.side = side
        self.profile = profile if profile is not None else _CONSUMER_PROFILE
        if (type(self.profile) is not _QueueAnalysisProfile
                or self.profile._replace(binding='') not in {_CONSUMER_PROFILE, _GETZILLA_SELF_PROFILE}):
            raise ArchitectureError("queue resource profile is unavailable", code="fitness")
        self.sources: dict[tuple[str, str], _QueueSourceFootprint] = {}
        self.work: dict[str, int] = {}
        self.frames: list[dict[str, Any]] = []
        self.source_bytes = self.ast_nodes = self.logical_work = self.actual_work = 0
        self.summary_work = 0
        self.root_steps = 0

    @property
    def module_limit(self):
        return MAX_QUEUE_ADAPTER_MODULES if self.profile.name == "consumer-v1" else self.profile.module_limit

    @property
    def byte_limit(self):
        return MAX_QUEUE_ANALYSIS_BYTES if self.profile.name == "consumer-v1" else self.profile.byte_limit

    @property
    def node_limit(self):
        return MAX_QUEUE_ANALYSIS_AST_NODES if self.profile.name == "consumer-v1" else self.profile.node_limit

    @property
    def depth_limit(self):
        return MAX_QUEUE_ADAPTER_DEPTH if self.profile.name == "consumer-v1" else self.profile.depth_limit

    def refusal(self, message: str, category: str, limit: int | None, observed: int | None,
                *, site: str = 'budget', cached: tuple[str, ...] = ()) -> ArchitectureError:
        error = ArchitectureError(message, code='limit')
        active = [frame['module'] if frame.get('module') else
                  'sha256:' + hashlib.sha256(frame['key'].encode('utf-8', 'surrogatepass')).hexdigest()
                  for frame in self.frames]
        witness = [value if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,255}', value) else
                   'sha256:' + hashlib.sha256(value.encode('utf-8', 'surrogatepass')).hexdigest() for value in cached]
        detail = dict(version=1, kind='queue-analysis-refusal', side=self.side if self.side in {'head', 'base'} else 'unknown',
                      category=category, limit=limit, observed=observed, site=site,
                      witness_scope='ordered-module-request-frames', active=active, cached=witness,
                      active_omitted=0, cached_omitted=0,
                      cached_witness_unavailable=site == 'cached' and not cached)
        while len((message + '; ' + json.dumps(detail, separators=(',', ':'))).encode()) > 2048:
            selected = 'cached' if detail['cached'] else 'active'
            if not detail[selected]:
                break
            detail[selected].pop()
            detail[selected + '_omitted'] += 1
        error.queue_refusal = detail
        # Freeze the internally captured bytes separately from the public
        # compatibility sidecar. Its subsequent mutation is not provenance.
        error._queue_refusal_capture = _QueueRefusalCapture(
            error, message, json.dumps(detail, separators=(',', ':')))
        diagnostics.queue_refusal(error)
        return error

    def check_depth(self, depth: int, *, site: str, cached: tuple[str, ...] = ()) -> None:
        if depth > self.depth_limit:
            raise self.refusal('queue adapter depth limit exceeded', 'depth', self.depth_limit,
                               depth, site=site, cached=cached)

    def source(self, path: str, value: bytes, nodes: int = 0) -> None:
        self._source(_QueueSourceFootprint(path, hashlib.sha256(value).hexdigest(), len(value), nodes))

    def _source(self, item: _QueueSourceFootprint) -> None:
        check_cancellation()
        key = (item.path, item.digest)
        previous = self.sources.get(key)
        # Every inspected source counts, including the importer, declarations
        # and transitive cache hits. Cache warmth cannot change admission.
        if previous is None and len({source.path for source in self.sources.values()} | {item.path}) > self.module_limit:
            raise self.refusal('queue adapter module limit exceeded', QUEUE_MODULE_LIMIT_CATEGORY, self.module_limit,
                               len({source.path for source in self.sources.values()} | {item.path}))
        byte_total = self.source_bytes + (0 if previous else item.size)
        node_total = self.ast_nodes + max(0, item.nodes - (previous.nodes if previous else 0))
        if byte_total > self.byte_limit:
            raise self.refusal('queue aggregate source byte limit exceeded', 'bytes', self.byte_limit, byte_total)
        if node_total > self.node_limit:
            raise self.refusal('queue aggregate AST node limit exceeded', 'nodes', self.node_limit, node_total)
        self.source_bytes, self.ast_nodes = byte_total, node_total
        self.sources[key] = item._replace(nodes=max(item.nodes, previous.nodes if previous else 0))
        for frame in self.frames:
            existing = frame['sources'].get(key)
            frame['sources'][key] = item._replace(nodes=max(item.nodes, existing.nodes if existing else 0))

    def _work(self, key: str, cost: int) -> None:
        total = self.logical_work + max(0, cost - self.work.get(key, 0))
        if total > MAX_QUEUE_ANALYSIS_WORK:
            raise self.refusal('queue aggregate work limit exceeded', 'work', MAX_QUEUE_ANALYSIS_WORK, total)
        self.logical_work = total
        self.work[key] = max(cost, self.work.get(key, 0))
        for frame in self.frames:
            frame['work'][key] = max(cost, frame['work'].get(key, 0))

    def step(self, *, request: bool = False, cost: int = 1) -> None:
        check_cancellation()
        self.actual_work += cost
        if not request:
            self.summary_work += cost
            if self.summary_work > MAX_QUEUE_ANALYSIS_WORK:
                raise self.refusal('queue aggregate work limit exceeded', 'work', MAX_QUEUE_ANALYSIS_WORK, self.summary_work)
        if self.frames:
            frame = self.frames[-1]
            frame['own'] += cost
            self._work(frame['key'], frame['own'])
        else:
            self.root_steps += cost
            self._work('importer', self.root_steps)

    def enter(self, key: str, *, module: str | None = None) -> dict[str, Any]:
        safe = module if isinstance(module, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,255}', module) else None
        frame: dict[str, Any] = {'key': key, 'module': safe, 'own': 0, 'sources': {}, 'work': {}}
        self.frames.append(frame)
        return frame

    def leave(self, frame: dict[str, Any]) -> _QueueFootprint:
        if not self.frames or self.frames[-1] is not frame:
            raise ArchitectureError('queue work ledger scope mismatch', code='fitness')
        self.frames.pop()
        return _QueueFootprint(self.side, tuple(sorted(frame['sources'].values())), tuple(sorted(frame['work'].items())), self.profile)

    def merge(self, footprint: _QueueFootprint | None) -> None:
        if footprint is None:
            return
        if footprint.side != self.side:
            raise ArchitectureError('queue source cache side mismatch', code='fitness')
        if footprint.profile != self.profile:
            raise ArchitectureError('queue source cache profile mismatch', code='fitness')
        for source in footprint.sources:
            self._source(source)
        for key, cost in footprint.work:
            self._work(key, cost)


class _QueueAdapterResolution(NamedTuple):
    state: str
    reason: str
    exports: tuple[str, ...] = ()
    signals: tuple[str, ...] = ()
    declared_exports: tuple[str, ...] = ()
    sources: tuple[tuple[str, bytes, str], ...] = ()
    source_modules: frozenset[str] = frozenset()
    height: int = 1
    footprint: _QueueFootprint | None = None
    witness: tuple[str, ...] = ()


class _QueueResolutionCache(NamedTuple):
    source_modules: tuple[str, ...]
    paths: tuple[str, ...]
    values: dict[str, _QueueAdapterResolution]
    demands: dict[tuple, _QueueAdapterResolution]
    profile: tuple = _CONSUMER_PROFILE


class _QueueAdapterNamesResult(NamedTuple):
    names: frozenset[str]
    unsupported: bool
    source_modules: frozenset[str] = frozenset()
    height: int = 0
    unproved_queue_callback: bool = False
    witness: tuple[str, ...] = ()




class _CallableUseProof(NamedTuple):
    identity: frozenset[str]
    returns: frozenset[str]
    opaque: frozenset[str]
    stable_imports: frozenset[str]


class _CallUseInventory(NamedTuple):
    tree: ast.AST
    namespace_closed: bool
    nodes: tuple[ast.AST, ...]
    parents: Mapping
    bindings: tuple
    counts: Mapping
    scope_counts: Mapping
    owners: Mapping
    declarations: Mapping
    nonlocals: frozenset[str]
    unknown_reads: frozenset[ast.AST]
    reads: Mapping
    attributes: Mapping
    getters: Mapping
    unknown_getter: bool
    getter_values: Mapping
    structural: frozenset[ast.AST]
    stable_imports: frozenset[str]


class _QueueSourcePreparation(NamedTuple):
    tree: ast.Module
    namespace_closed: bool
    plain_callables: frozenset[str]
    callable_uses: _CallableUseProof
    inventory: _CallUseInventory


class _OperationDependencies(NamedTuple):
    names: frozenset[str]
    frontier: frozenset[str] = frozenset()
    frontier_imports: frozenset[str] = frozenset()
    exhausted: bool = False


def _applicability(predicate: str, scope: Iterable[str], reason_code: str) -> ApplicabilityEvidence:
    scanned = tuple(sorted(set(scope)))
    return ApplicabilityEvidence(
        predicate=predicate,
        scanned_scope=scanned,
        reason_code=reason_code,
        inventory_digest=_digest({"predicate": predicate, "scope": scanned}),
    )


def _result(
    category: str,
    *,
    status: str,
    rules: Iterable[str] = (),
    findings: Iterable[str] = (),
    predicate: str,
    scope: Iterable[str] = (),
    reason: str = "applicable",
) -> FitnessResult:
    if category not in FITNESS_CATEGORIES or status not in {
        "pass",
        "fail",
        "not_applicable",
        "unsupported",
    }:
        raise ArchitectureError("invalid fitness result", code="fitness")
    return FitnessResult(
        category=category,
        status=status,
        rule_ids=tuple(sorted(set(rules))),
        findings=tuple(sorted(set(findings))),
        applicability=_applicability(predicate, scope, reason),
    )


def _not_applicable(
    category: str, predicate: str, scope: Iterable[str], reason: str, rules: Iterable[str] = ()
) -> FitnessResult:
    return _result(
        category,
        status="not_applicable",
        rules=rules,
        predicate=predicate,
        scope=scope,
        reason=reason,
    )


def _model_changed(diff: ArchitectureDiff) -> bool:
    return diff.baseline_introduced or bool(diff.changes)


def _governance_path(path: str) -> bool:
    return _matches(path, ("governance",)) or path in _GOVERNANCE_FITNESS_PATHS


def _parse_governance_json(value: bytes | None, *, path: str) -> dict[str, Any]:
    if value is None:
        raise ArchitectureError(f"required governance document is missing: {path}", code="missing")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in items:
            if key in result:
                raise ArchitectureError(
                    f"duplicate JSON key in governance document {path}: {key}",
                    code="schema",
                )
            result[key] = item
        return result

    def invalid_constant(constant: str) -> None:
        raise ArchitectureError(
            f"non-finite number in governance document {path}: {constant}",
            code="schema",
        )

    try:
        text = value.decode("utf-8")
        if text.startswith("\ufeff"):
            raise ArchitectureError(
                f"UTF-8 BOM is forbidden in governance document {path}", code="schema"
            )
        document = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=invalid_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArchitectureError(
            f"invalid governance JSON document {path}: {exc}", code="schema"
        ) from exc
    if not isinstance(document, dict):
        raise ArchitectureError(f"governance document must be an object: {path}", code="schema")

    nodes = 0
    stack: list[tuple[Any, int]] = [(document, 1)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_GOVERNANCE_NODES or depth > _MAX_GOVERNANCE_DEPTH:
            raise ArchitectureError(f"governance document exceeds limits: {path}", code="limit")
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
    return document


def _governance_registry(
    document: dict[str, Any], *, path: str, collection: str
) -> tuple[int, dict[str, dict[str, Any]]]:
    if set(document) != {"schema_version", "governance_id", collection}:
        raise ArchitectureError(f"unsupported governance registry shape: {path}", code="schema")
    version = document["schema_version"]
    if not isinstance(version, int) or isinstance(version, bool):
        raise ArchitectureError(f"unsupported governance schema version: {path}", code="version")
    if document["governance_id"] != "GOV-ADAPTIVE-GROK-M3":
        raise ArchitectureError(f"unsupported governance identity: {path}", code="version")
    records = document[collection]
    if not isinstance(records, list):
        raise ArchitectureError(f"unsupported governance registry collection: {path}", code="schema")
    identity_key = {
        "rules": "rule_id",
        "entries": "debt_id",
        "examples": "example_id",
    }[collection]
    indexed: dict[str, dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get(identity_key), str):
            raise ArchitectureError(f"unsupported governance record shape: {path}", code="schema")
        identity = record[identity_key]
        if identity in indexed:
            raise ArchitectureError(f"duplicate governance record identity: {identity}", code="schema")
        indexed[identity] = record
    return version, indexed


def _schema_version(document: dict[str, Any], *, path: str) -> int:
    try:
        value = document["properties"]["schema_version"]["const"]
    except (KeyError, TypeError) as exc:
        raise ArchitectureError(f"unsupported governance schema contract: {path}", code="schema") from exc
    if not isinstance(value, int) or isinstance(value, bool):
        raise ArchitectureError(f"unsupported governance schema contract: {path}", code="schema")
    return value


def _handoff_shape_matches(document: dict[str, Any]) -> bool:
    return _digest(document) == _GOVERNANCE_HANDOFF_SCHEMA_DIGEST


def _activation_findings(
    before: dict[str, dict[str, Any]], head: dict[str, dict[str, Any]]
) -> tuple[str, ...]:
    findings: list[str] = []
    for rule_id, prior in before.items():
        current = head.get(rule_id)
        if prior.get("status") == "active" and current is None:
            findings.append(f"{rule_id}: active rule deletion requires an explicit revocation")

    for rule_id, rule in head.items():
        prior = before.get(rule_id)
        promoted = rule.get("status") == "active" and (
            prior is None or prior.get("status") != "active" or prior != rule
        )
        if not promoted:
            continue
        author = rule.get("author")
        author_id = author.get("actor_id") if isinstance(author, dict) else None
        reviewers = rule.get("reviewed_by")
        independent_review = isinstance(reviewers, list) and any(
            isinstance(reviewer, dict)
            and reviewer.get("actor_kind") in {"human", "system"}
            and reviewer.get("actor_id") != author_id
            for reviewer in reviewers
        )
        approvals = rule.get("approved_by")
        independent_approval = isinstance(approvals, list) and any(
            isinstance(approval, dict)
            and approval.get("actor_kind") == "human"
            and approval.get("scope") == "governance"
            and approval.get("actor_id") != author_id
            for approval in approvals
        )
        evidence = rule.get("evidence")
        evidence_paths = {
            item.get("path")
            for item in evidence
            if isinstance(item, dict) and isinstance(item.get("path"), str)
        } if isinstance(evidence, list) else set()
        if not independent_review or not independent_approval or not evidence_paths:
            findings.append(
                f"{rule_id}: activation requires independent review, human governance approval, and evidence"
            )
        if evidence_paths and evidence_paths <= _GOVERNANCE_PROJECTIONS:
            findings.append(f"{rule_id}: projection-only evidence cannot supply governance authority")
        findings.append(f"{rule_id}: external exact-record governance authority is required")
    return tuple(sorted(findings))


def _governance_record_deletion_findings(
    base_debt: dict[str, dict[str, Any]],
    head_debt: dict[str, dict[str, Any]],
    base_examples: dict[str, dict[str, Any]],
    head_examples: dict[str, dict[str, Any]],
) -> tuple[str, ...]:
    findings: list[str] = []
    for debt_id, prior in base_debt.items():
        if debt_id in head_debt:
            continue
        if prior.get("status") in {"open", "repaying"}:
            findings.append(
                f"{debt_id}: live debt deletion requires an explicit terminal record"
            )
        else:
            findings.append(
                f"{debt_id}: terminal debt history must remain explicitly represented"
            )
    for example_id, prior in base_examples.items():
        if prior.get("status") == "active" and example_id not in head_examples:
            findings.append(
                f"{example_id}: active example deletion requires an explicit deprecated or revoked record"
            )
    return tuple(sorted(findings))


def _governance_promotion(root: Path, diff: ArchitectureDiff) -> FitnessResult:
    predicate = (
        "governance/**, the three governance registry schemas, governance.py, or "
        "getzilla_governance.py changed"
    )
    governed_scope = (*_GOVERNANCE_FITNESS_PATHS, "governance/**")
    applicable = tuple(path for path in diff.changed_paths if _governance_path(path))
    if not applicable:
        return _not_applicable(
            "governance_promotion",
            predicate,
            governed_scope,
            "governance_paths_unchanged",
            ("FIT-GOVERNANCE-PROMOTION",),
        )

    required_paths = tuple(
        sorted(
            {
                *(path for path, _collection in _GOVERNANCE_REGISTRIES),
                *_GOVERNANCE_SCHEMA_PATHS,
                _GOVERNANCE_HANDOFF_SCHEMA,
            }
        )
    )
    try:
        base_values = read_diff_files(root, diff, required_paths, side="base")
        head_values = read_diff_files(root, diff, required_paths, side="head")
        base_rules: dict[str, dict[str, Any]] = {}
        head_rules: dict[str, dict[str, Any]] = {}
        base_debt: dict[str, dict[str, Any]] = {}
        head_debt: dict[str, dict[str, Any]] = {}
        base_examples: dict[str, dict[str, Any]] = {}
        head_examples: dict[str, dict[str, Any]] = {}
        findings: list[str] = []
        for path, collection in _GOVERNANCE_REGISTRIES:
            head_version, head_records = _governance_registry(
                _parse_governance_json(head_values[path], path=path),
                path=path,
                collection=collection,
            )
            if base_values[path] is None:
                base_version, base_records = head_version, {}
            else:
                base_version, base_records = _governance_registry(
                    _parse_governance_json(base_values[path], path=path),
                    path=path,
                    collection=collection,
                )
            if head_version < base_version:
                findings.append(
                    f"{path}: governance schema downgrade {base_version} -> {head_version}"
                )
            elif base_version != _GOVERNANCE_VERSION or head_version != _GOVERNANCE_VERSION:
                raise ArchitectureError(
                    f"unknown governance schema version in {path}", code="version"
                )
            if collection == "rules":
                base_rules = base_records
                head_rules = head_records
            elif collection == "entries":
                base_debt = base_records
                head_debt = head_records
            elif collection == "examples":
                base_examples = base_records
                head_examples = head_records

        for path in _GOVERNANCE_SCHEMA_PATHS:
            head_schema = _parse_governance_json(head_values[path], path=path)
            base_schema = (
                head_schema
                if base_values[path] is None
                else _parse_governance_json(base_values[path], path=path)
            )
            head_version = _schema_version(head_schema, path=path)
            base_version = _schema_version(base_schema, path=path)
            if head_version < base_version:
                findings.append(
                    f"{path}: governance schema downgrade {base_version} -> {head_version}"
                )
            elif base_version != _GOVERNANCE_VERSION or head_version != _GOVERNANCE_VERSION:
                raise ArchitectureError(
                    f"unknown governance schema version in {path}", code="version"
                )
            expected_digest = _GOVERNANCE_SCHEMA_DIGESTS[path]
            if _digest(base_schema) != expected_digest:
                findings.append(f"{path}: base does not match the frozen v1 contract")
            if _digest(head_schema) != expected_digest:
                findings.append(f"{path}: head does not match the frozen v1 contract")

        handoff = _parse_governance_json(
            head_values[_GOVERNANCE_HANDOFF_SCHEMA], path=_GOVERNANCE_HANDOFF_SCHEMA
        )
        if not _handoff_shape_matches(handoff):
            findings.append("governance handoff does not match the frozen v1 contract")
        findings.extend(_activation_findings(base_rules, head_rules))
        findings.extend(
            _governance_record_deletion_findings(
                base_debt, head_debt, base_examples, head_examples
            )
        )
    except ArchitectureError as exc:
        return _result(
            "governance_promotion",
            status="unsupported",
            rules=("FIT-GOVERNANCE-PROMOTION",),
            findings=(f"unsupported governance analysis: {exc}",),
            predicate=predicate,
            scope=(*governed_scope, *applicable),
            reason="unsupported_governance_semantics",
        )
    return _result(
        "governance_promotion",
        status="fail" if findings else "pass",
        rules=("FIT-GOVERNANCE-PROMOTION",),
        findings=findings,
        predicate=predicate,
        scope=(*governed_scope, *applicable),
    )


def _forbidden_edges(snapshot: ArchitectureSnapshot, diff: ArchitectureDiff) -> FitnessResult:
    rules = snapshot.rules["forbidden_edges"]
    predicate = "forbidden edge rules exist and the architecture model changed"
    if not rules:
        return _not_applicable("forbidden_edge", predicate, (), "no_declared_rules")
    if not _model_changed(diff):
        return _not_applicable(
            "forbidden_edge", predicate, (), "architecture_unchanged", (rule["id"] for rule in rules)
        )
    nodes = {node["id"]: node for node in snapshot.system["nodes"]}
    findings = []
    for rule in rules:
        for edge in snapshot.system["edges"]:
            if (
                nodes[edge["from"]]["trust_domain"] in rule["from_trust_domains"]
                and nodes[edge["to"]]["trust_domain"] in rule["to_trust_domains"]
                and edge["type"] in rule["edge_types"]
            ):
                findings.append(f"{rule['id']}: forbidden edge {edge['id']}")
    return _result(
        "forbidden_edge",
        status="fail" if findings else "pass",
        rules=(rule["id"] for rule in rules),
        findings=findings,
        predicate=predicate,
        scope=(edge["id"] for edge in snapshot.system["edges"]),
    )


def _python_paths(diff: ArchitectureDiff) -> tuple[str, ...]:
    paths = tuple(
        artifact.path
        for artifact in diff.artifacts
        if PurePosixPath(artifact.path).suffix in _PYTHON_SUFFIXES and artifact.status != "deleted"
    )
    if len(paths) > MAX_ANALYZED_PYTHON_FILES:
        raise ArchitectureError("Python analysis file limit exceeded", code="limit")
    return paths


class _PythonInventory:
    def __init__(self, root: Path, diff: ArchitectureDiff) -> None:
        self.root = root
        self.diff = diff
        self._trees: dict[str, ast.AST | SyntaxError] = {}

    def tree(self, path: str) -> ast.AST:
        cached = self._trees.get(path)
        if isinstance(cached, SyntaxError):
            raise cached
        if cached is not None:
            return cached
        value = read_diff_file(self.root, self.diff, path)
        if value is None:
            error = SyntaxError("source is unavailable")
            self._trees[path] = error
            raise error
        try:
            text = value.decode("utf-8")
            tree = ast.parse(text, filename=path)
        except (UnicodeDecodeError, SyntaxError) as exc:
            error = SyntaxError(str(exc))
            self._trees[path] = error
            raise error
        if sum(1 for _ in ast.walk(tree)) > MAX_ANALYZED_AST_NODES:
            raise ArchitectureError(f"Python AST node limit exceeded: {path}", code="limit")
        self._trees[path] = tree
        return tree


def _imports(tree: ast.AST) -> tuple[str, ...]:
    values: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            values.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            values.add(node.module)
    return tuple(sorted(values))



def _boundary_imports(python: _PythonInventory, path: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Direct imports with snapshot-bound relative identities, separate from queue analysis.

    The first field is the imported module; selected symbols are additional
    forbidden-prefix candidates, not module exceptions. Dynamic imports and
    transitive re-exports are outside this bounded direct-import analysis.
    """
    package: tuple[str, ...] | None = None
    records: set[tuple[str, tuple[str, ...]]] = set()
    for node in ast.walk(python.tree(path)):
        if isinstance(node, ast.Import):
            records.update((alias.name, ()) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                if package is None:
                    directories = PurePosixPath(path).parent.parts
                    if len(directories) > 64:
                        raise ArchitectureError("Python package ancestry limit exceeded", code="limit")
                    # A conventional src root takes precedence over package
                    # markers above it: factory/__init__.py cannot rename the
                    # runtime getzilla_factory package to factory.src.*.
                    src_roots = [index + 1 for index, part in enumerate(directories)
                                 if part == "src" and index + 1 < len(directories)]
                    if len(src_roots) > 1:
                        raise SyntaxError(f"ambiguous relative source root: {path}")
                    if src_roots:
                        # src-layout namespace packages are valid without an
                        # initializer (the real getzilla_delivery package).
                        package = directories[src_roots[0]:]
                    else:
                        # Ordinary packages need a snapshot initializer to
                        # establish their root; nested namespace dirs remain.
                        for index in range(len(directories)):
                            initializer = "/".join((*directories[:index + 1], "__init__.py"))
                            if read_diff_file(python.root, python.diff, initializer) is not None:
                                package = directories[index:]
                                break
                    if not package or any(not part.isidentifier() for part in package):
                        raise SyntaxError(f"relative package context unavailable: {path}")
                remove = node.level - 1
                if remove >= len(package):
                    raise SyntaxError(f"relative import escapes package: {path}")
                prefix = package[:len(package) - remove]
                module = ".".join((*prefix, *(() if not module else module.split("."))))
            selected = tuple(sorted(alias.name for alias in node.names))
            records.add((module, selected))
    return tuple(sorted(records))


def _network_protocol(imported: str) -> str | None:
    # Importing these exception types does not import a client binding into the caller.
    if imported in {"socket.gaierror", "urllib.error.HTTPError", "urllib.error.URLError"}:
        return None
    if imported == "urllib.parse" or imported.startswith("urllib.parse."):
        return None
    matches = [
        (len(family), protocol)
        for family, protocol in _NETWORK_IMPORTS.items()
        if imported == family or imported.startswith(family + ".")
    ]
    return None if not matches else max(matches)[1]


def _httpx_uses_bounded_uds(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id if isinstance(node.func, ast.Name) else ""
        if name not in {"HTTPTransport", "AsyncHTTPTransport"}:
            continue
        for keyword in node.keywords:
            if keyword.arg == "uds":
                return True
    return False


def _socket_uses_only_unix(tree: ast.AST) -> bool:
    attributes = {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "socket"
    }
    return "AF_UNIX" in attributes and not ({"AF_INET", "AF_INET6", "create_connection"} & attributes)


def _import_targets(tree: ast.AST) -> set[str]:
    targets: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            targets.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            targets.update(f"{node.module}.{alias.name}" for alias in node.names)
    return targets


def _called_imports(tree: ast.AST) -> set[tuple[str, str]]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    called: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        parts: list[str] = []
        value: ast.AST = node.func
        while isinstance(value, ast.Attribute):
            parts.append(value.attr)
            value = value.value
        if isinstance(value, ast.Name) and value.id in aliases:
            imported = aliases[value.id]
            chain = ".".join((imported, *reversed(parts)))
            called.add((imported, chain))
    return called


def _module_boundaries(
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    python: _PythonInventory,
) -> FitnessResult:
    rules = snapshot.rules["path_boundaries"]
    predicate = "changed Python sources match a declared module-boundary source prefix"
    if not rules:
        return _not_applicable("module_boundary", predicate, (), "no_declared_rules")
    applicable = tuple(
        path
        for path in _python_paths(diff)
        if any(_matches(path, rule["source_prefixes"]) for rule in rules)
    )
    if not applicable:
        return _not_applicable(
            "module_boundary", predicate, _python_paths(diff), "no_matching_changed_source",
            (rule["id"] for rule in rules),
        )
    findings: list[str] = []
    try:
        for path in applicable:
            imports = _boundary_imports(python, path)
            for rule in rules:
                if not _matches(path, rule["source_prefixes"]):
                    continue
                forbidden = {
                    prefix.replace("/", ".").replace("-", "_").lstrip(".")
                    for prefix in rule["forbidden_dependency_prefixes"]
                }
                if "trust_ci" in forbidden:
                    forbidden.add("adaptive_trust_ci")
                allowed = set(rule.get("allowed_dependency_modules", ()))
                for module, selected in imports:
                    if module in allowed:
                        continue
                    candidates = {module, *(f"{module}.{name}" for name in selected)}
                    for imported in sorted(candidates):
                        if any(imported == prefix or imported.startswith(prefix + ".") for prefix in forbidden):
                            findings.append(f"{rule['id']}: {path} imports forbidden {imported}")
    except SyntaxError as exc:
        return _result(
            "module_boundary",
            status="unsupported",
            rules=(rule["id"] for rule in rules),
            findings=(f"Python source analysis unsupported: {exc}",),
            predicate=predicate,
            scope=applicable,
            reason="unparseable_source",
        )
    return _result(
        "module_boundary",
        status="fail" if findings else "pass",
        rules=(rule["id"] for rule in rules),
        findings=findings,
        predicate=predicate,
        scope=applicable,
    )


def _contract_compatibility(snapshot: ArchitectureSnapshot, diff: ArchitectureDiff) -> FitnessResult:
    rules = snapshot.rules["contract_policies"]
    predicate = "declared contract policy intersects an added, removed, or changed contract"
    if not rules:
        return _not_applicable("contract_compatibility", predicate, (), "no_declared_rules")
    directly_changed_ids = {
        item.id for item in diff.changes if item.kind == "contract"
    }
    if not directly_changed_ids:
        return _not_applicable(
            "contract_compatibility", predicate, (), "contracts_unchanged", (rule["id"] for rule in rules)
        )
    before = {item.id: item for item in (diff._base_state.contracts if diff._base_state else ())}
    after = {item.id: item for item in diff._head_state.contracts}
    unattributed_references: dict[str, list[str]] = {}
    changed_ids = _contract_dependency_closure(
        directly_changed_ids, before, after, unattributed_references
    )
    findings: list[str] = []
    unsupported: list[str] = []
    used_rules: set[str] = set()
    comparison_budget = [0]
    for identity in sorted(changed_ids):
        old, new = before.get(identity), after.get(identity)
        record = new if new is not None else old
        if record is None:
            raise ArchitectureError("changed contract is absent from both states", code="fitness")
        kind = record.kind
        matching = [rule for rule in rules if kind in rule["contract_kinds"]]
        used_rules.update(rule["id"] for rule in matching)
        if not matching:
            unsupported.append(f"{identity}: no compatibility policy for {kind}")
        elif old is None:
            continue
        elif new is None:
            findings.append(f"{identity}: declared contract removed")
        else:
            for rule in matching:
                result = compare_contracts(
                    old,
                    new,
                    rule["compatibility"],
                    base_inventory=tuple(before.values()),
                    head_inventory=tuple(after.values()),
                    _work_budget=comparison_budget,
                )
                if result.status == "unsupported":
                    unsupported.append(f"{identity}: unsupported compatibility semantics")
                elif result.status != "compatible":
                    findings.append(f"{identity}: {','.join(result.reasons)}")
    #: An unattributed reference is reported only where it can have cost a re-verification,
    #: which is where the referrer is itself inside the certified scope: that is the case in
    #: which the unattributed candidate could otherwise be lost even if a concrete path
    #: resolves in the comparator. A pull request that touches nothing related must not have
    #: somebody else's collision charged to it, and must certainly not abort -- that was the non-self-healing
    #: wedge: the pull request repairing the collision inherits the poisoned base it must fix.
    # Bound presentation only, after both inventory traversals and their refusal checks.
    for identity in sorted(changed_ids & unattributed_references.keys()):
        details = sorted(set(unattributed_references[identity]))
        unsupported.extend(
            f"{identity}: unattributed reference: {detail}"
            for detail in details[:_UNATTRIBUTED_REFERENCE_LIMIT]
        )
        hidden = len(details) - _UNATTRIBUTED_REFERENCE_LIMIT
        if hidden > 0:
            # The plural prefix sorts after the detail lines in the shared _result helper.
            unsupported.append(
                f"{identity}: unattributed references: (+{hidden} more unattributed references)"
            )
    if unsupported:
        status = "unsupported"
    elif findings:
        status = "fail"
    else:
        status = "pass"
    return _result(
        "contract_compatibility",
        status=status,
        rules=used_rules,
        findings=(*findings, *unsupported),
        predicate=predicate,
        scope=changed_ids,
        reason="unsupported_contract_semantics" if unsupported else "applicable",
    )


#: Declared contracts named in one ``$id`` ambiguity message before the list is elided.
_AMBIGUITY_OWNER_LIMIT = 5
#: Unique unattributed reference details displayed per in-scope referrer, before a summary.
_UNATTRIBUTED_REFERENCE_LIMIT = 5


def _reverse_contract_dependencies(
    inventory: dict[str, Any],
    *,
    fail_closed: bool,
    unattributed: dict[str, list[str]],
) -> dict[str, set[str]]:
    """Declared target identity -> referrer identities, for a single inventory state.

    The map is the closure's whole dependency structure: every direct edge the gate will
    re-verify transitively, so it is also the unit a reviewer can count.  A contract that
    ``$ref``s its own declared ``$id`` (or its own path) contributes **no** edge -- identity is
    per contract, requirements.md forbids the self edge, and a changed contract is already
    re-verified by the changed-contract row, so omitting it cannot narrow what the gate reads.
    Reference bases are interpreted only through
    ``_external_contract_reference_paths``/``architecture.schema_reference_target_path``.
    """
    reverse_dependencies: dict[str, set[str]] = {}
    records = tuple(inventory.values())
    by_path = {record.path: record.id for record in records}
    paths_by_schema_id: dict[str, list[str]] = {}
    for record in records:
        schema_id = record.document.get("$id") if isinstance(record.document, dict) else None
        if isinstance(schema_id, str):
            paths_by_schema_id.setdefault(schema_id, []).append(record.path)
    declared_paths = frozenset(by_path)
    for record in records:
        signals: list[str] = []
        for target_path in _external_contract_reference_paths(
            record,
            paths_by_schema_id,
            declared_paths,
            fail_closed=fail_closed,
            signals=signals,
        ):
            target_id = by_path.get(target_path)
            if target_id is not None and target_id != record.id:
                reverse_dependencies.setdefault(target_id, set()).add(record.id)
        if signals:
            unattributed.setdefault(record.id, []).extend(signals)
    return reverse_dependencies


def _contract_dependency_closure(
    changed_ids: set[str],
    before: dict[str, Any],
    after: dict[str, Any],
    unattributed: dict[str, list[str]] | None = None,
) -> set[str]:
    """Return changed contracts plus declared contracts that reference them.

    ``unattributed`` is an optional output map: every reference this walk could not
    attribute because two declared contracts carry the same ``$id`` is recorded there under
    its referrer's identity.  It is a signal, not an abort: see
    ``_reference_identity_candidates``.
    """

    reverse_dependencies: dict[str, set[str]] = {}
    collected: dict[str, list[str]] = {} if unattributed is None else unattributed
    #: The head inventory is the state being certified, so a reference that names nothing but
    #: a shared ``$id`` there fails closed.  The base inventory is inherited authored state:
    #: aborting on it would block every contract pull request against that base *and* the one
    #: pull request that repairs it, because the repair's own base is the poisoned state.  A
    #: base-side ambiguity is therefore degraded to an attributed signal, which is also how
    #: the comparator treats the same reference per pair.
    for inventory, fail_closed in ((before, False), (after, True)):
        for target_id, dependents in _reverse_contract_dependencies(
            inventory, fail_closed=fail_closed, unattributed=collected
        ).items():
            reverse_dependencies.setdefault(target_id, set()).update(dependents)

    closure = set(changed_ids)
    pending = deque(sorted(changed_ids))
    while pending:
        identity = pending.popleft()
        for dependent in sorted(reverse_dependencies.get(identity, ())):
            if dependent not in closure:
                closure.add(dependent)
                pending.append(dependent)
    return closure


def _unattributable_reference_detail(
    failure: str,
    reference_base: str,
    referrer_path: str,
    paths_by_schema_id: Mapping[str, list[str]],
) -> str:
    """Name the offending reference, the contracts that collide over it and who referenced it.

    Both the abort and the signal have to be actionable without reading the inventory, so the
    text carries the colliding ``$id``, the declared paths that carry it and the referrer that
    hit it.  The carrier list is bounded because the inventory is capped at ``MAX_CONTRACTS``
    and an unbounded message would crowd out the rest of the finding.
    """
    if failure != SCHEMA_REFERENCE_AMBIGUOUS:
        return failure
    owners = sorted(set(paths_by_schema_id.get(reference_base, ())))
    shown = owners[:_AMBIGUITY_OWNER_LIMIT]
    hidden = len(owners) - len(shown)
    suffix = f" (+{hidden} more)" if hidden > 0 else ""
    return (
        f"{failure} '{reference_base}' declared by {', '.join(shown)}{suffix}"
        f"; referenced by {referrer_path}"
    )


def _reference_identity_candidates(
    referrer_path: str,
    reference_base: str,
    paths_by_schema_id: dict[str, list[str]],
    declared_paths: frozenset[str],
    *,
    fail_closed: bool,
    signals: list[str],
) -> set[str]:
    """Every declared contract path a single ``$ref`` base can name, under either table.

    Both look-ups go through the comparator's shared grammar, so no third interpretation of
    a ``$ref`` can appear here.  The result is a union rather than a choice: dependency
    identity conservatively retains both candidates when two tables disagree, even though
    the comparator chooses an existing concrete path before a competing ``$id``.

    A reference that two declared contracts collide over is never *silent*: the detail lands
    in ``signals`` for the referrer and makes its in-scope fitness row unsupported even if
    the comparator can resolve a concrete path. ``fail_closed`` then
    decides only the extra step of whether the whole run aborts.  In the certified (head)
    state a look-up that misses for a reason outside ``SCHEMA_REFERENCE_UNRESOLVED`` (an
    ``$id`` shared by two declared contracts, for example) with no path candidate aborts,
    because guessing which claimant to attach would silently verify the wrong one and a
    collision in the state under certification must not pass.  In the inherited base state the
    same reference is skipped, not fatal: an ``$id`` collision authored by one contributor
    would otherwise wedge every other contributor's gate run *and* the pull request that
    removes the collision, so recovery would require reverting this gate change.  When the
    path table did name a contract the ambiguity never aborts in either state -- the named
    path is attached, the unattributable claimants are not.  A reason outside the deny-list
    fails closed in both states: the deny-list is a deny-list, and its two relief rules are
    ``$id`` ambiguity (signalled, fatal only in the certified state) and the declined
    relative path resolved immediately below -- never a silent drop.

    ``SCHEMA_REFERENCE_UNSAFE`` is on this side of the deny-list for one reason (finding C2):
    it says *"this base is a relative path and the strict grammar refused it"* -- ``./x.json``,
    a segment holding a space or a ``+`` -- and the repository's own path rules permit such a
    path, so the pre-issue-#146 closure had already attached a dependent to whatever was
    declared there.  Dropping the edge would be a new silent under-verification, the exact
    defect this change removes, so the base is resolved for identity through
    ``architecture.schema_reference_identity_path``: the same fold the old closure used, now
    single-sourced.  A declined path that names no declared contract yields no edge and raises
    nothing, which is AC-004: there was never a dependent to lose.
    """
    candidates: set[str] = set()
    failures: list[str] = []
    for precedence in (SCHEMA_REFERENCE_PATH_FIRST, SCHEMA_REFERENCE_ID_FIRST):
        target_path, failure = schema_reference_target_path(
            referrer_path,
            reference_base,
            paths_by_schema_id,
            declared_paths,
            precedence=precedence,
        )
        if target_path is not None:
            candidates.add(target_path)
            continue
        if failure in SCHEMA_REFERENCE_UNRESOLVED:
            continue
        if failure == SCHEMA_REFERENCE_UNSAFE:
            identity_path, _reason = schema_reference_identity_path(
                referrer_path, reference_base
            )
            if identity_path is not None and identity_path in declared_paths:
                candidates.add(identity_path)
            continue
        failures.append(failure)
    if SCHEMA_REFERENCE_AMBIGUOUS in failures:
        signals.append(
            _unattributable_reference_detail(
                SCHEMA_REFERENCE_AMBIGUOUS, reference_base, referrer_path, paths_by_schema_id
            )
        )
    if not candidates and failures:
        for failure in failures:
            if failure == SCHEMA_REFERENCE_AMBIGUOUS and not fail_closed:
                continue
            raise ArchitectureError(
                _unattributable_reference_detail(
                    failure, reference_base, referrer_path, paths_by_schema_id
                ),
                code="contract",
            )
    return candidates


def _external_contract_reference_paths(
    record: Any,
    paths_by_schema_id: dict[str, list[str]],
    declared_paths: frozenset[str],
    *,
    fail_closed: bool,
    signals: list[str],
) -> set[str]:
    """Declared contract paths this record's ``$ref`` values point at.

    The reference grammar is the comparator's: ``architecture.schema_reference_target_path``
    is the only place a ``$ref`` base is interpreted, so a dependent that references a
    contract by ``$id`` or through ``file#/$defs/...`` cannot be dropped from the closure.
    Reverse edges take the **union** of the declared-path and declared-``$id`` candidates
    rather than one table's precedence: for dependency identity the safe answer is to
    re-verify every contract a ``$ref`` can name, which can only ever widen the re-verified
    set. The comparator chooses the concrete path first; retaining the competing ID edge
    here preserves conservative scope without letting claimant bytes redirect that verdict.
    A reference that does not name a declared contract yields no edge; a reference two
    declared contracts collide over is reported through ``signals`` and aborts the run only
    where ``fail_closed`` says the colliding state is the one being certified.  An edge is
    never lost because the strict grammar refused a relative path the repository could declare
    -- that case is resolved for identity, see ``_reference_identity_candidates`` (finding C2).
    The returned set may name the referrer's own path; a self reference is not a dependency and
    is excluded where the reverse map is built (finding C3).
    """
    references: set[str] = set()
    pending: list[Any] = [record.document]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            reference = value.get("$ref")
            if isinstance(reference, str) and not reference.startswith("#"):
                reference_base, _fragment = schema_reference_parts(reference)
                if reference_base:
                    references.update(
                        _reference_identity_candidates(
                            record.path,
                            reference_base,
                            paths_by_schema_id,
                            declared_paths,
                            fail_closed=fail_closed,
                            signals=signals,
                        )
                    )
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return references


def _repository_paths(root: Path, diff: ArchitectureDiff, prefixes: tuple[str, ...]) -> tuple[str, ...]:
    if diff.head_kind == "commit":
        if diff.head_sha is None:
            raise ArchitectureError("commit diff is missing exact head_sha", code="git")
        return git_tree_paths(root, diff.head_sha, prefixes)
    base_paths = set(git_tree_paths(root, diff.base_sha, prefixes))
    for artifact in diff.artifacts:
        if not _matches(artifact.path, prefixes):
            continue
        if artifact.status == "deleted":
            base_paths.discard(artifact.path)
        else:
            base_paths.add(artifact.path)
    return tuple(sorted(base_paths))


def _migration_phase(path: str) -> tuple[str, str] | None:
    if path in _PUBLIC_MIGRATION_MIRRORS:
        # Identity is counted even when its bytes are unreviewed and denied.
        return PurePosixPath(path).stem, "reviewed_bytes"
    match = _MIGRATION_PHASE.fullmatch(PurePosixPath(path).stem.lower()) or _MIGRATION_CANONICAL.fullmatch(PurePosixPath(path).stem.lower())
    if match is None and path.startswith(("factory/src/getzilla_factory/resources/",
                                       "factory/sqlite/",
                                       "factory/src/getzilla_factory/landing_sqlite/migrations/")):
        match = re.fullmatch(r"(?P<group>[0-9]{3}_[a-z0-9_]+)", PurePosixPath(path).stem.lower())
    return None if match is None else (match.group("group"), match.groupdict().get("phase") or "legacy")


def _migration_roots(snapshot: ArchitectureSnapshot, prefixes: tuple[str, ...]) -> tuple[str, ...]:
    primary = set(prefixes)
    return tuple(sorted(primary | {
        path for node in snapshot.system["nodes"] if primary & set(node["repository_paths"])
        for path in node["repository_paths"]
        if PurePosixPath(path).name.lower() in {"resources", "migrations"}
    }))


def _bounded_migrate_predicate(statement: str) -> bool:
    where = re.search(r"\bWHERE\b(?P<predicate>.*?)(?:\bRETURNING\b|$)", statement)
    predicate = where.group("predicate") if where else ""
    identifier = r"[A-Z_][A-Z0-9_.]*"
    operand = r"(?:\?|\$[0-9]+|%S|:[A-Z_][A-Z0-9_]*|[-+]?[0-9]+)"
    pattern = (rf"\s*(?P<column>{identifier})\s*(?P<first>>=?|<=?)\s*{operand}\s+AND\s+"
               rf"(?P=column)\s*(?P<second>>=?|<=?)\s*{operand}\s*")
    match = re.fullmatch(pattern, predicate)
    between = re.fullmatch(rf"\s*{identifier}\s+BETWEEN\s+{operand}\s+AND\s+{operand}\s*", predicate)
    return bool(between or match and (match["first"].startswith(">") != match["second"].startswith(">")))


class _MigrationPlan(NamedTuple):
    rule: dict[str, Any]
    roots: tuple[str, ...]
    relevant: tuple[ChangedArtifact, ...]
    primary: tuple[ChangedArtifact, ...]
    head_paths: tuple[str, ...]
    copies: dict[str, tuple[str, ...]]


class _MigrationAnalysis:
    def __init__(self) -> None:
        self.plans: list[_MigrationPlan] = []
        self.root_plans: dict[str, list[int]] = {}
        self.scope: tuple[str, ...] = ()
        self.issues: list[tuple[bool, str]] = []
        self.statements = self.work = 0
        self.reviewed_bytes: list[str] = []

    def bound(self, amount: int) -> None:
        self.work += amount
        if self.work > MAX_MIGRATION_WORK:
            raise ArchitectureError("migration aggregate work limit exceeded", code="limit")

    def record(self, unsupported: bool, message: str) -> None:
        if len(self.issues) >= MAX_MIGRATION_FINDINGS - 1:
            raise ArchitectureError("migration finding limit exceeded", code="limit")
        self.issues.append((unsupported, message))

    def read(self, root: Path, diff: ArchitectureDiff, paths: Iterable[str]) -> dict[str, bytes | None]:
        values: dict[str, bytes | None] = {}
        ordered = tuple(sorted(set(paths)))
        total = 0
        for start in range(0, len(ordered), MAX_MIGRATION_BATCH_PATHS):
            batch = read_diff_files(root, diff, ordered[start:start + MAX_MIGRATION_BATCH_PATHS])
            total += sum(len(value or b"") for value in batch.values())
            if total > MAX_MIGRATION_BYTES:
                raise ArchitectureError("migration aggregate byte limit exceeded", code="limit")
            values.update(batch)
        return values

    def source(self, rule_id: str, path: str, phase: str, source: str) -> None:
        found = False
        statements = (re.sub(r"--[^\n]*", "", part[0]).strip() for part in re.finditer(r"(?m)(?:--[^\n]*(?:\n|$)|[^;])+", source))
        for statement in filter(None, statements):
            found = True
            if (statement_limit := self.statements >= MAX_MIGRATION_STATEMENTS) or len(self.issues) >= MAX_MIGRATION_FINDINGS - 1:
                raise ArchitectureError("migration statement work limit exceeded" if statement_limit else "migration finding limit exceeded", code="limit")
            self.statements += 1
            normalized = " ".join(statement.upper().split())
            verb = normalized.split()[0]
            unbounded = phase == "migrate" and verb in {"UPDATE", "DELETE"} and (
                not re.search(r"\bWHERE\b", normalized)
                or re.search(r"\bWHERE\b.*(?:\b1\s*=\s*1\b|\bTRUE\b)", normalized)
            )
            unproven = (phase == "migrate" and verb in {"UPDATE", "DELETE"}
                        and not unbounded and not _bounded_migrate_predicate(normalized))
            checks = (
                (phase != "contract" and re.search(r"\b(DROP|TRUNCATE)\b|\bALTER TABLE\b.*\bDROP\b", normalized), False, "destructive SQL outside contract phase"),
                (phase == "expand" and " NOT NULL" in normalized, False, "NOT NULL is unsafe in expand phase"),
                (phase == "expand" and not re.match(r"^(CREATE TABLE|CREATE (UNIQUE )?INDEX CONCURRENTLY|ALTER TABLE .* ADD )", normalized), True, "unsupported expand SQL semantics"),
                (unbounded, False, f"unbounded {verb} in migrate phase"),
                (unproven, True, "migrate bounded/resumable predicate is unproven"),
                (phase == "migrate" and verb not in {"UPDATE", "DELETE"}, True, "unsupported bounded INSERT semantics" if verb == "INSERT" else "unsupported migrate SQL semantics"),
                (phase == "contract" and re.match(r"^ALTER TABLE\b.*\bADD\b", normalized), False, "expansive SQL in contract phase"),
                (phase == "contract" and not re.match(r"^(ALTER TABLE .* DROP|DROP|TRUNCATE)\b", normalized), True, "unsupported contract SQL semantics"),
            )
            if issue := next(((unsupported, message) for applies, unsupported, message in checks if applies), None):
                self.record(issue[0], f"{rule_id}: {issue[1]}: {path}")
        if not found:
            self.record(True, f"{rule_id}: migration contains no analyzable SQL: {path}")

    def check(self, plan: _MigrationPlan, blobs: dict[str, bytes | None]) -> None:
        rule, rule_id = plan.rule, plan.rule["id"]
        changed_primary = {
            item.path[len(prefix):].lstrip("/") for item in plan.primary for prefix in rule["path_prefixes"]
            if _matches(item.path, (prefix,))
        }
        for item in plan.relevant:
            relative = next(item.path[len(prefix):].lstrip("/") for prefix in plan.roots if _matches(item.path, (prefix,)))
            if item not in plan.primary and relative not in changed_primary:
                self.record(False, f"{rule_id}: migration mirror differs: {item.path}")
            if rule["immutable_history"] and item.status in {"modified", "deleted"}:
                self.record(False, f"{rule_id}: immutable migration history changed: {item.path}")
        phases, version_groups, phase_paths = {}, {}, set()
        for path in plan.head_paths:
            parsed = _migration_phase(path)
            if parsed is None:
                if Path(path).suffix.lower() == ".sql":
                    self.record(True, f"{rule_id}: migration phase cannot be derived: {path}")
                continue
            group, phase = parsed
            phases.setdefault(group, set()).add(phase)
            if (match := re.match(r"^(?:v)?(?P<version>[0-9]+)(?:[_-].*)?$", group)) is None:
                self.record(True, f"{rule_id}: migration version cannot be derived: {path}")
                continue
            version = int(match.group("version"))
            version_groups.setdefault(version, set()).add((group, phase == "legacy"))
            if (version, group, phase) in phase_paths:
                self.record(False, f"{rule_id}: duplicate migration artifact for {version}/{group}/{phase}: {path}")
            phase_paths.add((version, group, phase))
        for version, groups in version_groups.items():
            if len(groups) > 1:
                self.record(False, f"{rule_id}: duplicate migration version {version}: {','.join(sorted(group for group, _ in groups))}")
        if version_groups and set(version_groups) != set(range(1, max(version_groups) + 1)):
            self.record(False, f"{rule_id}: migration version history is not contiguous")
        for item in plan.primary:
            if item.status == "deleted":
                self.record(False, f"{rule_id}: migration history removed: {item.path}")
                continue
            parsed = _migration_phase(item.path)
            if parsed is None:
                self.record(True, f"{rule_id}: migration phase cannot be derived: {item.path}")
                continue
            if parsed[1] == "reviewed_bytes":
                mirror = _PUBLIC_MIGRATION_MIRRORS[item.path]
                value = blobs.get(item.path)
                digest = hashlib.sha256(value).hexdigest() if value is not None else None
                approved = (
                    rule_id == "FIT-TRUST-CI-SQL-HISTORY"
                    and rule["immutable_history"]
                    and rule["path_prefixes"] == ["trust-ci/sql"]
                    and set(rule["required_phases"]) == {"expand", "migrate", "contract"}
                    and item.path in _PUBLIC_MIGRATION_MIRRORS
                    and digest is not None
                    and digest == _REVIEWED_TRUST_CI_MIGRATIONS.get(item.path)
                    and plan.copies[item.path] == (mirror,)
                    and blobs.get(mirror) == value
                )
                if approved:
                    self.reviewed_bytes.append(f"{item.path} raw_sha256={digest}")
                else:
                    self.record(True, f"{rule_id}: unreviewed Trust CI migration bytes or missing exact mirror: {item.path}")
                # This is named byte compatibility, never generic SQL phase proof.
                continue
            missing = sorted(set(rule["required_phases"]) - phases.get(parsed[0], set()))
            if missing:
                self.record(False, f"{rule_id}: migration {parsed[0]} missing phases: {','.join(missing)}")
            value = blobs.get(item.path)
            if value is None:
                self.record(True, f"{rule_id}: migration source unavailable: {item.path}")
                continue
            try:
                source = value.decode("utf-8")
            except UnicodeDecodeError:
                self.record(True, f"{rule_id}: migration is not UTF-8: {item.path}")
                continue
            self.source(rule_id, item.path, parsed[1], source)
            for mirror in plan.copies[item.path]:
                mirror_value = blobs.get(mirror)
                if mirror_value != value:
                    self.record(False, f"{rule_id}: migration mirror {'missing' if mirror_value is None else 'differs'}: {mirror}")


def _migration_safety(root: Path, snapshot: ArchitectureSnapshot, diff: ArchitectureDiff) -> FitnessResult:
    rules = snapshot.rules["migration_policies"]
    predicate = "changed SQL paths match a declared migration-history or derived mirror prefix"
    if not rules:
        return _not_applicable("migration_safety", predicate, (), "no_declared_rules")
    analysis = _MigrationAnalysis()
    try:
        analysis.bound(sum(len(rule["path_prefixes"]) for rule in rules) * sum(
            max(1, len(node["repository_paths"])) for node in snapshot.system["nodes"]))
        seeds = []
        for rule in rules:
            mirrors = tuple(
                (prefix, tuple(path for path in _migration_roots(snapshot, (prefix,)) if path != prefix))
                for prefix in rule["path_prefixes"])
            analysis.bound(len(roots := tuple(sorted(set(rule["path_prefixes"]).union(*(paths for _, paths in mirrors))))))
            seeds.append((rule, roots, mirrors))
            for migration_root in roots:
                analysis.root_plans.setdefault(migration_root, []).append(len(seeds) - 1)
        sql = tuple(item for item in diff.artifacts if PurePosixPath(item.path).suffix.lower() == ".sql")
        analysis.bound(len(sql) * max(1, root_memberships := sum(len(v) for v in analysis.root_plans.values())))
        matches = {item.path: {index for prefix, indices in analysis.root_plans.items()
                               if _matches(item.path, (prefix,)) for index in indices}
                   for item in sql}
        applicable = tuple(item for item in sql if matches[item.path])
        analysis.bound(root_memberships + len(applicable) * len(seeds))
        inventory = _repository_paths(root, diff, tuple(analysis.root_plans))
        analysis.scope = (*analysis.root_plans, *inventory, *(item.path for item in applicable))
        analysis.bound(len(inventory) * max(len(seeds), sum(len(rule["path_prefixes"]) for rule in rules))
                       + 2 * len(applicable) * max(1, root_memberships))
        if not applicable:
            return _not_applicable("migration_safety", predicate, analysis.scope,
                                   "no_matching_sql_change", (rule["id"] for rule in rules))
        reads: set[str] = set()
        for index, (rule, roots, mirrors) in enumerate(seeds):
            relevant = tuple(item for item in applicable if index in matches[item.path])
            primary = tuple(item for item in relevant if _matches(item.path, tuple(rule["path_prefixes"])))
            head_paths = tuple(path for path in inventory if _matches(path, tuple(rule["path_prefixes"])))
            copies: dict[str, tuple[str, ...]] = {}
            reads.update(item.path for item in primary if item.status != "deleted")
            for item in primary:
                prefix = next(path for path in rule["path_prefixes"] if _matches(item.path, (path,)))
                relative = item.path[len(prefix):].lstrip("/")
                copies[item.path] = tuple(
                    f"{mirror}/{relative}" for prefix, mirror_roots in mirrors
                    if _matches(item.path, (prefix,)) for mirror in mirror_roots)
                reads.update(copies[item.path])
            analysis.plans.append(_MigrationPlan(rule, roots, relevant, primary, head_paths, copies))
        analysis.bound(len(reads))
        blobs = analysis.read(root, diff, reads)
        for plan in analysis.plans:
            analysis.check(plan, blobs)
    except ArchitectureError as exc:
        analysis.issues.append((True, str(exc)))
    unsupported = any(item[0] for item in analysis.issues)
    status = "unsupported" if unsupported else ("fail" if analysis.issues else "pass")
    if analysis.reviewed_bytes:
        predicate += "; reviewed Trust CI byte compatibility, not semantic phase proof: " + repr(analysis.reviewed_bytes)
    return _result("migration_safety", status=status, rules=(rule["id"] for rule in rules),
                   findings=(item[1] for item in analysis.issues), predicate=predicate, scope=analysis.scope,
                   reason=("unsupported_migration_semantics" if unsupported else
                           "reviewed_trust_ci_migration_byte_compatibility" if status == "pass" and analysis.reviewed_bytes
                           else "applicable"))


def _tenant_authorization(snapshot: ArchitectureSnapshot, diff: ArchitectureDiff) -> FitnessResult:
    rules = snapshot.rules["tenant_authorization_policies"]
    predicate = "tenant-scoped declared data is covered and authorized on every architecture edge"
    tenant_data = {item["id"] for item in snapshot.system["data_classifications"] if item["tenant_scoped"]}
    if not tenant_data:
        return _not_applicable("tenant_authorization", predicate, (), "no_tenant_scoped_data")
    if not _model_changed(diff):
        return _not_applicable(
            "tenant_authorization", predicate, (), "architecture_unchanged", (rule["id"] for rule in rules)
        )
    edges = [edge for edge in snapshot.system["edges"] if tenant_data & set(edge["allowed_data"])]
    covered = {item for rule in rules for item in rule["data_classifications"]}
    missing = tenant_data - covered
    findings = [f"unauthenticated tenant edge {edge['id']}"
                for edge in edges if edge["authentication"] == "none"]
    unsupported = [f"missing tenant policy coverage: {','.join(sorted(missing))}"] if missing else []
    unsupported.extend(
        f"{rule['id']}: model v1 has no tenant-filter edge field"
        for edge in edges for rule in rules if rule["require_tenant_filter"]
        and set(edge["allowed_data"]) & set(rule["data_classifications"]) & tenant_data)
    status = "unsupported" if unsupported else ("fail" if findings else "pass")
    return _result("tenant_authorization", status=status, rules=(rule["id"] for rule in rules),
                   findings=(*findings, *unsupported), predicate=predicate,
                   scope=(*tenant_data, *(edge["id"] for edge in edges)),
                   reason="unsupported_tenant_semantics" if status == "unsupported" else "applicable")


def _owner_for_path(snapshot: ArchitectureSnapshot, path: str) -> dict[str, Any] | None:
    matches = [
        (len(repository_path), node)
        for node in snapshot.system["nodes"]
        for repository_path in node["repository_paths"]
        if _matches(path, (repository_path,))
    ]
    if not matches:
        return None
    specificity = max(length for length, _ in matches)
    owners = {node["id"]: node for length, node in matches if length == specificity}
    if len(owners) != 1:
        raise ArchitectureError(
            f"ambiguous repository owner for {path}: {sorted(owners)}",
            code="fitness",
        )
    return next(iter(owners.values()))


def _project_import_roots(
    snapshot: ArchitectureSnapshot, diff: ArchitectureDiff, root: Path
) -> set[str]:
    prefixes = tuple(
        sorted(
            {
                repository_path
                for node in snapshot.system["nodes"]
                for repository_path in node["repository_paths"]
            }
        )
    )
    paths = _repository_paths(root, diff, prefixes) if prefixes else ()
    roots = set(_GOVERNANCE_IMPORTS)
    for prefix in prefixes:
        parts = PurePosixPath(prefix).parts
        if "src" in parts:
            index = parts.index("src") + 1
            if index < len(parts) and not parts[index].endswith(tuple(_PYTHON_SUFFIXES)):
                roots.add(parts[index])
    for path in paths:
        if PurePosixPath(path).suffix not in _PYTHON_SUFFIXES:
            continue
        matching = [prefix for prefix in prefixes if _matches(path, (prefix,))]
        if not matching:
            continue
        prefix = max(matching, key=len)
        relative = path[len(prefix) :].lstrip("/")
        if not relative:
            roots.add(PurePosixPath(prefix).stem)
            continue
        if relative == "__init__.py":
            roots.add(PurePosixPath(prefix).name)
        first = relative.split("/", 1)[0]
        roots.add(PurePosixPath(first).stem if first.endswith(tuple(_PYTHON_SUFFIXES)) else first)
    return roots


def _is_external_import(imported: str, project_roots: set[str]) -> bool:
    top = imported.split(".")[0]
    return top not in sys.stdlib_module_names and top not in project_roots


def _network_call_is_applicable(
    imported: str, call: str, project_roots: set[str]
) -> bool:
    if not _is_external_import(imported, project_roots):
        return False
    family = imported.split(".")[0].lower()
    factory = call.rsplit(".", 1)[-1].lower()
    if factory.endswith(("error", "exception", "warning")):
        return False
    if factory in _CLOUD_SDK_NETWORK_FACTORIES.get(family, set()):
        return True
    tokens = {
        token.lower()
        for token in re.findall(
            r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Z]?[a-z]+|[0-9]+",
            f"{imported}.{call}",
        )
    }
    return bool(tokens & _NETWORK_APPLICABILITY_TOKENS)


from .architecture_metadata import _instrumentation_targets_closed as _instrumentation_targets_closed


from .architecture_metadata import _byte_only_http_imports as _byte_only_http_imports


def _shutdown_constant_socket_imports(tree: ast.AST) -> set[str]:
    """Prove one unchanged module binding supplies shutdown constants only."""
    if not namespace_is_closed(tree):
        return set()
    events = [event for event in binding_events(tree) if event.name == 'socket']
    if len(events) != 1 or events[0].node not in getattr(tree, 'body', ()):
        return set()
    declaration = events[0].node
    if not isinstance(declaration, ast.Import):
        return set()
    imports = [alias for node in ast.walk(tree) if isinstance(node, ast.Import)
               for alias in node.names if alias.name.split('.')[0] == 'socket']
    if (len(imports) != 1 or imports[0].name != 'socket' or imports[0].asname is not None
            or any(isinstance(node, ast.ImportFrom) and (node.module or '').split('.')[0] == 'socket'
                   for node in ast.walk(tree))):
        return set()
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    used = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and 'socket' in node.names:
            return set()
        if not isinstance(node, ast.Name) or node.id != 'socket':
            continue
        member = parents.get(node)
        if (not isinstance(node.ctx, ast.Load) or not isinstance(member, ast.Attribute)
                or member.value is not node or not isinstance(member.ctx, ast.Load)
                or member.attr not in {'SHUT_RD', 'SHUT_WR', 'SHUT_RDWR'}):
            return set()
        parent = parents.get(member)
        if isinstance(parent, ast.Call) and parent.func is member:
            return set()
        used = True
    return {'socket'} if used else set()


from .architecture_metadata import _constructor_only_urllib_imports as _constructor_only_urllib_imports


def _capability_only_socket_imports(tree: ast.AST) -> set[str]:
    """Recognize literal socket capability queries within a bounded source proof."""
    if not namespace_is_closed(tree, allow_instrumentation=True):
        return set()
    nodes = tuple(ast.walk(tree))
    guarded = {'socket', 'unittest', 'mock', 'pytest', '_pytest'}
    declarations = {}
    for node in nodes:
        if isinstance(node, ast.ImportFrom) and (node.module or '').split('.')[0] in guarded:
            return set()
        if not isinstance(node, ast.Import):
            continue
        for alias in node.names:
            name = alias.name.split('.')[0]
            if name not in guarded:
                continue
            if (name not in {'socket', 'unittest'} or alias.name != name or alias.asname is not None
                    or node not in getattr(tree, 'body', ()) or name in declarations):
                return set()
            declarations[name] = node
    if 'socket' not in declarations:
        return set()
    events = binding_events(tree)
    builtins = {'hasattr', 'isinstance'}
    if any(event.name in builtins for event in events):
        return set()
    for name in ('socket', 'unittest'):
        bindings = [event for event in events if event.name == name]
        declaration = declarations.get(name)
        if declaration is None:
            if bindings:
                return set()
        elif len(bindings) != 1 or bindings[0].node is not declaration:
            return set()
    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    runner_members = {'FunctionTestCase', 'TestSuite', 'TextTestResult', 'TestLoader', 'TextTestRunner'}
    used = False
    for node in nodes:
        # Exact spellings can name builtin entries through mappings or keyword updates.
        if ((isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in builtins)
                or isinstance(node, ast.keyword) and node.arg in builtins):
            return set()
        if isinstance(node, (ast.Global, ast.Nonlocal)) and set(node.names) & ({'socket', 'unittest'} | builtins):
            return set()
        if (isinstance(node, ast.Attribute) and node.attr in builtins
                and isinstance(node.ctx, (ast.Store, ast.Del))):
            return set()
        if not isinstance(node, ast.Name):
            continue
        if node.id == 'unittest':
            # Admit the factory's type checks, result base and explicit runner calls.
            member = parents.get(node)
            if ('unittest' not in declarations or not isinstance(node.ctx, ast.Load)
                    or not isinstance(member, ast.Attribute) or member.value is not node
                    or not isinstance(member.ctx, ast.Load) or member.attr not in runner_members):
                return set()
            use = parents.get(member)
            if member.attr in {'FunctionTestCase', 'TestSuite'}:
                if (not isinstance(use, ast.Call) or not isinstance(use.func, ast.Name)
                        or use.func.id != 'isinstance' or len(use.args) != 2
                        or use.args[1] is not member or use.keywords):
                    return set()
            elif member.attr == 'TextTestResult':
                if not isinstance(use, ast.ClassDef) or member not in use.bases:
                    return set()
            else:
                if not isinstance(use, ast.Call) or use.func is not member:
                    return set()
                continuation = parents.get(use)
                if isinstance(continuation, ast.Attribute):
                    if (member.attr != 'TextTestRunner' or continuation.attr != 'run'
                            or not isinstance(continuation.ctx, ast.Load)):
                        return set()
                    call = parents.get(continuation)
                    if (not isinstance(call, ast.Call) or call.func is not continuation
                            or len(call.args) != 1 or call.keywords):
                        return set()
                    continuation = parents.get(call)
                if isinstance(continuation, (ast.Attribute, ast.Subscript)):
                    return set()
        elif node.id == 'socket':
            call = parents.get(node)
            if (not isinstance(node.ctx, ast.Load) or not isinstance(call, ast.Call)
                    or not isinstance(call.func, ast.Name) or call.func.id != 'hasattr'
                    or len(call.args) != 2 or call.args[0] is not node or call.keywords
                    or not isinstance(call.args[1], ast.Constant) or call.args[1].value != 'SO_PEERCRED'):
                return set()
            used = True
    return {'socket'} if used else set()


def _non_client_imports(tree: ast.AST) -> set[str]:
    return (_byte_only_http_imports(tree) | _shutdown_constant_socket_imports(tree)
            | _constructor_only_urllib_imports(tree) | _capability_only_socket_imports(tree))


def _network_clients(
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    python: _PythonInventory,
) -> FitnessResult:
    rules = snapshot.rules["network_policies"]
    predicate = "changed owned Python source imports a bounded network-client family"
    if not rules:
        return _not_applicable("network_client", predicate, (), "no_declared_rules")
    clients: list[tuple[str, str, dict[str, Any] | None]] = []
    unsupported: list[str] = []
    project_roots = _project_import_roots(snapshot, diff, python.root)
    for path in _python_paths(diff):
        owner = _owner_for_path(snapshot, path)
        try:
            tree = python.tree(path)
            imports = _import_targets(tree)
            byte_only = _non_client_imports(tree)
        except SyntaxError as exc:
            unsupported.append(f"{path}: {exc}")
            continue
        for imported in imports:
            if imported in byte_only:
                continue
            protocol = _network_protocol(imported)
            if protocol:
                if imported.split(".")[0] == "httpx" and protocol == "https" and _httpx_uses_bounded_uds(tree):
                    protocol = "unix_http"
                if imported.split(".")[0] == "socket" and protocol == "tcp" and _socket_uses_only_unix(tree):
                    protocol = "unix_http"
                clients.append((path, protocol, owner))
        for imported, call in _called_imports(tree):
            if imported in byte_only:
                continue
            if _network_protocol(imported) is not None:
                continue
            if _network_call_is_applicable(imported, call, project_roots):
                unsupported.append(f"{path}: unsupported external-client semantics for {call}")
    if unsupported:
        return _result(
            "network_client",
            status="unsupported",
            rules=(rule["id"] for rule in rules),
            findings=unsupported,
            predicate=predicate,
            scope=_python_paths(diff),
            reason="unparseable_source",
        )
    if not clients:
        return _not_applicable(
            "network_client", predicate, _python_paths(diff), "no_network_client",
            (rule["id"] for rule in rules),
        )
    findings: list[str] = []
    edges = snapshot.system["edges"]
    for path, protocol, owner in clients:
        if owner is None:
            findings.append(f"unowned network client {protocol} in {path}")
            continue
        matching_rules = [rule for rule in rules if owner["type"] in rule["node_types"]]
        if not matching_rules:
            findings.append(f"no network policy for {protocol} in {path} for {owner['id']}")
            continue
        for rule in matching_rules:
            declared = any(
                edge["from"] == owner["id"] and edge["protocol"] == protocol for edge in edges
            )
            if protocol not in rule["allowed_protocols"] or (rule["require_declared_edge"] and not declared):
                findings.append(
                    f"{rule['id']}: undeclared network client {protocol} in {path} for {owner['id']}"
                )
    return _result(
        "network_client",
        status="fail" if findings else "pass",
        rules=(rule["id"] for rule in rules),
        findings=findings,
        predicate=predicate,
        scope=(item[0] for item in clients),
    )


def _production_imports(diff: ArchitectureDiff, python: _PythonInventory) -> FitnessResult:
    predicate = "changed production Python source imports test or governance modules"
    applicable = tuple(
        path for path in _python_paths(diff) if not _is_governance_or_test_path(path)
    )
    if not applicable:
        return _not_applicable(
            "production_import", predicate, _python_paths(diff), "no_changed_production_source"
        )
    findings: list[str] = []
    try:
        for path in applicable:
            for imported in _imports(python.tree(path)):
                if imported.split(".")[0] in _GOVERNANCE_IMPORTS:
                    findings.append(f"{path} imports governance/test module {imported}")
    except SyntaxError as exc:
        return _result(
            "production_import",
            status="unsupported",
            findings=(f"Python source analysis unsupported: {exc}",),
            predicate=predicate,
            scope=applicable,
            reason="unparseable_source",
        )
    return _result(
        "production_import",
        status="fail" if findings else "pass",
        findings=findings,
        predicate=predicate,
        scope=applicable,
    )


from .architecture_metadata import _component_metadata_head as _component_metadata_head


def _paired_component_views(root: Path | None, diff: ArchitectureDiff) -> tuple[str, ...] | None:
    if root is None or diff.head_kind == 'worktree' or diff._base_state is None or diff._head_state is None:
        return None
    from .architecture_diagrams import DIAGRAM_NAMES, render_diagrams
    names = tuple('architecture/generated/' + name + '.mmd' for name in DIAGRAM_NAMES)
    artifacts = {item.path: item for item in diff.artifacts}
    try:
        for side, state in (('base', diff._base_state), ('head', diff._head_state)):
            rendered = render_diagrams(state.snapshot)
            actual = read_diff_files(root, diff, names, side)
            for name, path in zip(DIAGRAM_NAMES, names):
                expected = rendered[name].encode('utf-8')
                item = artifacts.get(path)
                if actual[path] != expected or len(expected) > 1000000:
                    return None
                if item is not None and (item.status != 'modified' or getattr(item, side + '_size') != len(expected)
                        or getattr(item, side + '_digest') != hashlib.sha256(expected).hexdigest()):
                    return None
        return names
    except (ArchitectureError, OSError, KeyError, UnicodeError):
        return None


from .architecture_metadata import _trust_ci_metadata_paths as _trust_ci_metadata_paths


def _change_separation(snapshot: ArchitectureSnapshot, diff: ArchitectureDiff, root: Path | None = None) -> FitnessResult:
    rules = snapshot.rules["change_separation_policies"]
    predicate = "changed paths intersect an implementation or Trust CI separation boundary"
    if not rules:
        return _not_applicable("change_separation", predicate, diff.changed_paths, "no_declared_rules")
    metadata = _trust_ci_metadata_paths(diff, root)
    predicate += "; qualified Trust CI metadata from paired source/owner bindings: " + repr(metadata)
    findings: list[str] = []
    applicable = False
    for rule in rules:
        implementation = tuple(path for path in diff.changed_paths if path not in metadata and _matches(path, rule["implementation_prefixes"]))
        trust_ci = tuple(path for path in diff.changed_paths if _matches(path, rule["trust_ci_prefixes"]))
        applicable = applicable or bool(implementation or trust_ci)
        if implementation and trust_ci:
            findings.append(f"{rule['id']}: implementation and trust-ci mutations are mixed")
    if not applicable:
        return _not_applicable(
            "change_separation", predicate, diff.changed_paths, "no_separation_path_changed",
            (rule["id"] for rule in rules),
        )
    return _result(
        "change_separation",
        status="fail" if findings else "pass",
        rules=(rule["id"] for rule in rules),
        findings=findings,
        predicate=predicate,
        scope=diff.changed_paths,
    )


_COMPLEXITY_NODES = (
    ast.AsyncFor,
    ast.BoolOp,
    ast.comprehension,
    ast.ExceptHandler,
    ast.For,
    ast.If,
    ast.IfExp,
    ast.Match,
    ast.Try,
    ast.While,
)


def _code_budget(
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    python: _PythonInventory,
) -> FitnessResult:
    rules = snapshot.rules["code_budgets"]
    predicate = "changed code intersects a declared changed-code budget"
    if not rules:
        return _not_applicable("code_budget", predicate, diff.changed_paths, "no_declared_rules")
    findings: list[str] = []
    unsupported: list[str] = []
    applicable_paths: set[str] = set()
    for rule in rules:
        artifacts = [item for item in diff.artifacts if _matches(item.path, rule["path_prefixes"])]
        if not artifacts:
            continue
        applicable_paths.update(item.path for item in artifacts)
        changed_bytes = sum(max(item.base_size, item.head_size) for item in artifacts)
        unknown_line_items = [
            item.path
            for item in artifacts
            if item.added_lines is None or item.deleted_lines is None
        ]
        unsupported.extend(
            f"{rule['id']}: unknown line statistics for {path}"
            for path in unknown_line_items
        )
        changed_lines = sum(
            item.added_lines + item.deleted_lines
            for item in artifacts
            if item.added_lines is not None and item.deleted_lines is not None
        )
        complexity = 0
        for item in artifacts:
            if PurePosixPath(item.path).suffix not in _PYTHON_SUFFIXES:
                continue
            try:
                tree = python.tree(item.path) if item.status != "deleted" else ast.parse(
                    (read_diff_file(python.root, diff, item.path, "base") or b"").decode("utf-8"),
                    filename=item.path,
                )
            except (SyntaxError, UnicodeDecodeError) as exc:
                unsupported.append(f"{rule['id']}: cannot analyze {item.path}: {exc}")
                continue
            complexity += sum(isinstance(node, _COMPLEXITY_NODES) for node in ast.walk(tree))
        metrics = {
            "max_changed_bytes": changed_bytes,
            "max_changed_lines": changed_lines,
            "max_ast_complexity": complexity,
        }
        for field, actual in metrics.items():
            if actual > rule[field]:
                findings.append(f"{rule['id']}: {field} {actual} exceeds {rule[field]}")
    if not applicable_paths:
        return _not_applicable(
            "code_budget", predicate, diff.changed_paths, "no_budget_path_changed",
            (rule["id"] for rule in rules),
        )
    status = "unsupported" if unsupported else ("fail" if findings else "pass")
    return _result(
        "code_budget",
        status=status,
        rules=(rule["id"] for rule in rules),
        findings=(*findings, *unsupported),
        predicate=predicate,
        scope=applicable_paths,
        reason="unsupported_source" if unsupported else "applicable",
    )


def _operation_dependencies(
    tree: ast.AST,
    *,
    work_limit: int = MAX_QUEUE_DEPENDENCY_WORK,
    requested: frozenset[str] = frozenset(),
) -> _OperationDependencies:
    """Return names that can feed a changed callable/decorator expression."""
    # This invocation owns a fresh index, so caller mutation cannot reuse facts.
    nodes = tuple(ast.walk(tree))
    dependencies: set[str] = set(requested)
    for node in nodes:
        values: list[ast.AST] = []
        if isinstance(node, ast.Call):
            values.append(node.func)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            values.extend(node.decorator_list)
        for value in values:
            dependencies.update(
                child.id for child in ast.walk(value) if isinstance(child, ast.Name)
            )
    assignments: dict[str, set[str]] = {}
    imported_names = {
        alias.asname or alias.name for node in nodes if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    def target_names(target: ast.AST) -> set[str]:
        if isinstance(target, ast.Name):
            return {target.id}
        if isinstance(target, ast.Starred):
            return target_names(target.value)
        if isinstance(target, (ast.List, ast.Tuple)):
            return set().union(*(target_names(item) for item in target.elts))
        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            return {target.value.id}
        return set()
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                for name in target_names(target):
                    assignments.setdefault(name, set()).update(
                        child.id
                        for child in ast.walk(node.value)
                        if isinstance(child, ast.Name)
                    )
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            for name in target_names(node.target):
                assignments.setdefault(name, set()).update(
                    child.id
                    for child in ast.walk(node.value)
                    if isinstance(child, ast.Name)
                )
        elif (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and isinstance(node.value.func.value, ast.Name)
            and node.value.func.attr in {"append", "extend"}
        ):
            assignments.setdefault(node.value.func.value.id, set()).update(
                child.id
                for argument in node.value.args
                for child in ast.walk(argument)
                if isinstance(child, ast.Name)
            )
    pending = deque(sorted(dependencies))
    processed: set[str] = set()
    work = 0
    while pending:
        name = pending.popleft()
        if name in processed:
            continue
        if work >= work_limit:
            frontier = {name, *pending}
            unresolved = set(frontier)
            unresolved_pending = deque(sorted(frontier))
            while unresolved_pending:
                unresolved_name = unresolved_pending.popleft()
                for dependency in sorted(assignments.get(unresolved_name, ())):
                    if dependency not in unresolved:
                        unresolved.add(dependency)
                        unresolved_pending.append(dependency)
            return _OperationDependencies(
                frozenset(dependencies), frozenset(unresolved),
                frozenset(unresolved & imported_names), True
            )
        work += 1
        processed.add(name)
        for dependency in sorted(assignments.get(name, ())):
            if dependency not in dependencies:
                dependencies.add(dependency)
                pending.append(dependency)
    return _OperationDependencies(frozenset(dependencies))



def _declared_module_exports(tree: ast.Module) -> tuple[str, ...]:
    declared: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            declared.add(node.name)
        elif isinstance(node, ast.Assign):
            declared.update(target.id for target in node.targets if isinstance(target, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            declared.add(node.target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            declared.update(alias.asname or alias.name for alias in node.names)
    return tuple(sorted(declared))


def _queue_export_slice(tree: ast.Module, requested: frozenset[str]) -> ast.Module:
    """Demand closure for unchanged dependencies, retaining possible rebinding.

    Function returns have their own dependency closure. Dynamic namespaces keep
    the full bounded analysis rather than pretending an export is ordinary.
    """
    if not namespace_is_closed(tree, allow_instrumentation=True, static_import_reads=True, forbidden_imports=_QUEUE_IMPORTS):
        return tree
    return _queue_export_slice_closed(tree, requested)


def _queue_export_slice_closed(tree: ast.Module, requested: frozenset[str]) -> ast.Module:
    return _queue_export_slice_prepared(_queue_scalar_projection(tree), requested)


def _queue_scalar_projection(tree: ast.Module) -> ast.Module:
    shadowed = {event.name for event in binding_events(tree)}

    class Scalars(ast.NodeTransformer):
        def visit_JoinedStr(self, node):
            if any(isinstance(child, (ast.Call, ast.NamedExpr, ast.Yield, ast.YieldFrom)) for child in ast.walk(node)):
                return self.generic_visit(node)
            return ast.Constant(value='')

        def visit_Call(self, node):
            effects = any(isinstance(child, (ast.Call, ast.NamedExpr, ast.Yield, ast.YieldFrom))
                          for argument in (*node.args, *(item.value for item in node.keywords)) for child in ast.walk(argument))
            if not effects and isinstance(node.func, ast.Name) and node.func.id in {'str', 'bytes', 'int', 'float', 'bool', 'len'} - shadowed:
                return ast.Constant(value=None)
            return self.generic_visit(node)

    import copy
    return Scalars().visit(copy.deepcopy(tree))


def _queue_export_slice_prepared(tree: ast.Module, requested: frozenset[str]) -> ast.Module:
    from .python_source_proof import _queue_export_slice_prepared as prepare
    return prepare(tree, requested, work_limit=MAX_QUEUE_DEPENDENCY_WORK)


@lru_cache(maxsize=128)
def _queue_return_exports(tree: ast.Module, adapters: frozenset[str],
                          requested: frozenset[str] | None = None, depth: int = 0) -> set[str]:
    return _queue_return_exports_scoped(tree, adapters, requested, depth, [MAX_QUEUE_DEPENDENCY_WORK])


from .queue_source_resolution import _queue_return_exports_scoped as _queue_return_exports_scoped


from .queue_source_resolution import _queue_projected_return as _queue_projected_return


def _resolve_import_module(current_package: str, module: str | None, level: int) -> str:
    if not level:
        return module or ""
    package = current_package.split(".") if current_package else []
    remove = level - 1
    if level and (not package or remove >= len(package)):
        raise ArchitectureError("relative queue adapter import escapes its package", code="fitness")
    prefix = package[: len(package) - remove] if remove else package
    suffix = module.split(".") if module else []
    return ".".join((*prefix, *suffix))


def _imported_module(package: str, name: str) -> str:
    """`from <package> import <name>` as a dotted module; a top-level package adds no leading dot (#60)."""
    return f"{package}.{name}" if package else name


def _module_package(path: str, source_roots: tuple[str, ...] = (), paths: tuple[str, ...] = ()) -> str:
    directories = PurePosixPath(path).parent.parts
    matching_roots = [root for root in source_roots if root and _matches(path, (root,))]
    # Only the source roots derived from declared ownership establish src layout;
    # an ordinary directory named src does not change a module's package.
    src_roots = [root for root in matching_roots if PurePosixPath(root).name == 'src']
    if src_roots:
        relative = path[len(max(src_roots, key=len)) + 1:]
        return '.'.join(PurePosixPath(relative).parent.parts)
    for index in range(len(directories)):
        if '/'.join((*directories[:index + 1], '__init__.py')) in paths:
            return '.'.join(directories[index:])
    relative = path[len(max(matching_roots, key=len)) + 1:] if matching_roots else path
    module = relative.rsplit('.', 1)[0].replace('/', '.')
    if module.endswith('.__init__'):
        return module.removesuffix('.__init__')
    return module.rsplit('.', 1)[0] if '.' in module else ''


def _queue_adjacent_module(module: str) -> bool:
    tokens = set(filter(None, re.split(r"[^A-Za-z0-9]+|_+", module.lower())))
    return bool(tokens & _QUEUE_ADAPTER_MODULE_TOKENS)


def _queue_source_roots(snapshot: ArchitectureSnapshot) -> tuple[str, ...]:
    roots = {""}
    file_suffixes = {
        ".json", ".md", ".py", ".pyi", ".sh", ".sql", ".toml", ".txt", ".yaml", ".yml"
    }
    for node in snapshot.system["nodes"]:
        for prefix in node["repository_paths"]:
            name = prefix.rsplit("/", 1)[-1]
            path = PurePosixPath(prefix)
            suffix = path.suffix.lower()
            if suffix == '.py' or suffix not in file_suffixes:
                directories = path.parent.parts if suffix == '.py' else path.parts
                src = [index + 1 for index, part in enumerate(directories)
                       if part == 'src' and index + 1 < len(directories)]
                if (len(src) == 1 and not path.is_absolute() and str(path) == prefix
                        and '..' not in path.parts and not any(c in prefix for c in '*?[]\\')
                        and all(part.isidentifier() for part in directories[src[0]:])):
                    # Match _module_package's concrete src-layout namespace,
                    # including exact file ownership and nested package paths.
                    roots.add('/'.join(directories[:src[0]]))
            if suffix in file_suffixes:
                continue
            roots.add(prefix)
            if "/" in prefix and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                roots.add(prefix.rsplit("/", 1)[0])
    return tuple(sorted(roots))


def _queue_module_inventory(root: Path, diff: ArchitectureDiff, side: str, source_roots: tuple[str, ...]) -> _QueueResolutionCache:
    paths = _repository_paths(root, diff, source_roots) if side == "head" else git_tree_paths(root, diff.base_sha, source_roots)
    modules = {relative.removesuffix("/__init__.py").removesuffix(".py").replace("/", ".") for path in paths for prefix in source_roots if not prefix or _matches(path, (prefix,)) for relative in (path[len(prefix) + 1:] if prefix else path,) if relative.endswith(".py")}
    return _QueueResolutionCache(tuple(sorted(modules)), tuple(sorted(path for path in paths if path.endswith(".py"))), {}, {},
                                 _queue_analysis_profile(root, diff, side))


def _prime_local_module_sources(
    root: Path, diff: ArchitectureDiff, modules: set[str], side: str,
    cache: _QueueResolutionCache, source_roots: tuple[str, ...],
    remaining: int,
    budget: _QueueBudget | None = None,
) -> None:
    pending = sorted(module for module in modules if module in cache.source_modules and module not in cache.values)
    if len(pending) > remaining:
        raise ArchitectureError("queue adapter module limit exceeded", code="limit")
    paths_by_module = {
        module: tuple(path for source_root in source_roots for path in (
            f"{source_root + '/' if source_root else ''}{module.replace('.', '/')}.py",
            f"{source_root + '/' if source_root else ''}{module.replace('.', '/')}/__init__.py",
        ) if path in cache.paths)
        for module in pending
    }
    for module, paths in paths_by_module.items():
        if len(paths) > 1:
            cache.values[module] = _QueueAdapterResolution("unsupported", "ambiguous_local_queue_adapter")
    values = read_diff_files(root, diff, tuple(paths[0] for module, paths in paths_by_module.items() if module not in cache.values and paths), side)
    for module, paths in paths_by_module.items():
        if module in cache.values:
            continue
        sources = tuple((path, values[path], module if path.endswith("/__init__.py") else module.rsplit(".", 1)[0] if "." in module else "") for path in paths if values[path] is not None)
        cache.values[module] = _QueueAdapterResolution("prefetched", "local_module_prefetched", sources=sources)
    if budget is not None:
        for module in sorted(modules):
            cached = cache.values.get(module)
            if cached is not None:
                for path, value, _package in cached.sources:
                    budget.source(path, value)  # Admit bytes before any AST parse or cache use.


def _is_local_package(cache: _QueueResolutionCache, module: str) -> bool:
    package_path = f"{module.replace('.', '/')}/__init__.py"
    return any(path.endswith(package_path) for path in cache.paths) or module not in cache.source_modules and any(name.startswith(module + ".") for name in cache.source_modules)


def _module_member_demands(tree: ast.AST, access_name: str, patches: dict | None = None) -> frozenset[str] | None:
    preparation = _prepare_module_member_demands(tree, patches)
    return _prepared_module_member_demand(preparation, access_name) if preparation is not None else None


def _prepare_module_member_demands(tree: ast.AST, patches: dict | None = None) -> tuple | None:
    """One fresh proof for an analysis-owned read-only importer, never a global AST cache."""
    if not namespace_is_closed(tree, allow_instrumentation=True, static_import_reads=True, forbidden_imports=_QUEUE_IMPORTS):
        return None
    patches = literal_patch_members(tree) if patches is None else patches
    nodes = tuple(ast.walk(tree))
    # A literal builtin lookup is a member demand, not a module escape. Any
    # observable rebinding retains the full closure, as dynamic lookup does.
    shadowed_getattr = any(event.name == 'getattr' for event in binding_events(tree))
    return nodes, patches, shadowed_getattr


def _prepared_module_member_demand(preparation: tuple, access_name: str) -> frozenset[str] | None:
    nodes, patches, shadowed_getattr = preparation
    members: set[str] = set()
    covered: set[int] = set()
    for node in nodes:
        if (not shadowed_getattr and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name) and node.func.id == 'getattr'
                and len(node.args) in (2, 3) and not node.keywords
                and isinstance(node.args[0], ast.Name) and node.args[0].id == access_name
                and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)
                and node.args[1].value.isidentifier()):
            members.add(node.args[1].value)
            covered.add(id(node.args[0]))
        if isinstance(node, ast.Call) and id(node) in patches and patches[id(node)][0] == access_name:
            members.add(patches[id(node)][1])
            covered.add(id(node.args[0]))
        if not isinstance(node, ast.Attribute):
            continue
        parts: list[str] = []
        value: ast.AST = node
        while isinstance(value, ast.Attribute):
            parts.append(value.attr)
            value = value.value
        if isinstance(value, ast.Name):
            chain = '.'.join((value.id, *reversed(parts)))
            if chain.startswith(access_name + '.'):
                members.add(chain[len(access_name) + 1:].split('.')[0])
                covered.add(id(value))
    # Escaping aliases or dynamic access retain the full export closure.
    if any(isinstance(node, ast.Name) and node.id == access_name.split('.')[0]
           and isinstance(node.ctx, ast.Load) and id(node) not in covered for node in nodes):
        return None
    return frozenset(members) or None






from .queue_source_resolution import _call_use_inventory as _call_use_inventory


from .queue_source_resolution import _discarded_call_results as _discarded_call_results


def _callable_use_proof(tree: ast.AST, *, namespace_closed: bool, patches: dict,
                        returns: bool = False) -> _CallableUseProof:
    return _inventory_use_proof(_call_use_inventory(tree, namespace_closed=namespace_closed, patches=patches),
                                returns=returns)


from .queue_source_resolution import _inventory_use_proof as _inventory_use_proof


def _plain_callable_declaration(tree: ast.Module, requested: frozenset[str] | None) -> bool:
    """A stable undecorated function object is ordinary; this says nothing about its return."""
    if not requested or not namespace_is_closed(tree, allow_instrumentation=True, static_import_reads=True,
                                               forbidden_imports=_QUEUE_IMPORTS):
        return False
    return requested <= _plain_callable_names(tree)


def _plain_callable_names(tree: ast.Module) -> frozenset[str]:
    definitions = {node.name: node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    stable = {name for name, node in definitions.items() if not node.decorator_list}
    for event in binding_events(tree):
        if event.name in stable and event.node is not definitions[event.name]:
            stable.discard(event.name)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            stable.difference_update(node.names)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            stable.difference_update(part.id for part in ast.walk(node.value) if isinstance(part, ast.Name))
    return frozenset(stable)


def _aliased_callable_mutation(tree: ast.Module, requested: frozenset[str] | None) -> bool:
    functions = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    original = functions & set(requested or ())
    aliases = set(original)
    for _ in range(MAX_QUEUE_DEPENDENCY_WORK):
        previous = set(aliases)
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in aliases:
                aliases.update(target.id for target in node.targets if isinstance(target, ast.Name))
        if aliases == previous:
            break
    else:
        raise ArchitectureError('callable alias dependency limit exceeded', code='limit')
    return bool(aliases - original) and any(
        isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
        and isinstance(node.value, ast.Name) and node.value.id in aliases
        for node in ast.walk(tree))


@lru_cache(maxsize=128)
def _queue_source_tree(path: str, source: bytes) -> ast.Module:
    try:
        tree = ast.parse(source.decode('utf-8'), filename=path)
    except (SyntaxError, UnicodeDecodeError) as exc:
        raise ArchitectureError(f'local queue source is not analyzable: {path}', code='fitness') from exc
    if sum(1 for _ in ast.walk(tree)) > MAX_ANALYZED_AST_NODES:
        raise ArchitectureError(f'Python AST node limit exceeded: {path}', code='limit')
    return tree


@lru_cache(maxsize=128)
def _queue_source_node_count(path: str, source: bytes) -> int:
    return sum(1 for _ in ast.walk(_queue_source_tree(path, source)))


def _queue_import_equivalent_tree(tree: ast.Module) -> ast.Module:
    """Route closed literal member reads through the existing import machinery.

    This analysis-only copy never executes an import. Synthetic from-imports
    retain local reexport/member provenance, source costs and ordinary fallback.
    The input tree remains unchanged, and aliases cannot capture source names.
    """
    if not (literal_import_reads(tree, forbidden_imports=_QUEUE_IMPORTS)
            or literal_registry_reads(tree, forbidden_imports=_QUEUE_IMPORTS)):
        return tree
    import copy
    projected = copy.deepcopy(tree)
    reads = literal_import_reads(projected, forbidden_imports=_QUEUE_IMPORTS)
    registry = literal_registry_reads(projected, forbidden_imports=_QUEUE_IMPORTS)
    parents = {child: node for node in ast.walk(projected) for child in ast.iter_child_nodes(node)}
    direct = {parents[read]: (module, member) for read, (module, member) in reads.items()
              if isinstance(parents.get(read), ast.Assign) and parents[read].value is read
              and len(parents[read].targets) == 1 and isinstance(parents[read].targets[0], ast.Name)}
    occupied = {event.name for event in binding_events(projected)}
    occupied.update(node.id for node in ast.walk(projected) if isinstance(node, ast.Name))
    aliases = {}
    imports = []
    index = 0
    for read, (module, member) in reads.items():
        if parents.get(read) in direct:
            continue
        while (alias := f'__getzilla_literal_import_{index}') in occupied:
            index += 1
        occupied.add(alias)
        aliases[read] = alias
        imports.append(ast.copy_location(ast.ImportFrom(module=module,
            names=[ast.alias(name=member, asname=alias)], level=0), read))

    null_checks = {}
    for _assignment, (_module, checks) in registry.items():
        for check in checks:
            while (predicate := f'__getzilla_registry_present_{index}') in occupied:
                index += 1
            occupied.add(predicate)
            null_checks[check] = predicate

    class Reads(ast.NodeTransformer):
        def visit_Assign(self, node):
            if node in registry:
                module, _checks = registry[node]
                return ast.copy_location(ast.Import(names=[ast.alias(name=module, asname=node.targets[0].id)]), node)
            if node in direct:
                module, member = direct[node]
                return ast.copy_location(ast.ImportFrom(module=module,
                    names=[ast.alias(name=member, asname=node.targets[0].id)], level=0), node)
            return self.generic_visit(node)

        def visit_Compare(self, node):
            if node in null_checks:
                return ast.copy_location(ast.Name(id=null_checks[node], ctx=ast.Load()), node)
            return self.generic_visit(node)

        def visit_Attribute(self, node):
            if node in aliases:
                return ast.copy_location(ast.Name(id=aliases[node], ctx=ast.Load()), node)
            return self.generic_visit(node)

    projected = Reads().visit(projected)
    projected.body = [*imports, *projected.body]
    if sum(1 for _ in ast.walk(projected)) > MAX_ANALYZED_AST_NODES:
        raise ArchitectureError('literal import projection AST node limit exceeded', code='limit')
    return projected


class _QueueNormalizedSource(NamedTuple):
    tree: ast.Module
    nodes: int
    declared_exports: tuple[str, ...]


@lru_cache(maxsize=128)
def _queue_normalized_source(path: str, source: bytes) -> _QueueNormalizedSource:
    """Prepare an analysis-owned tree once per exact immutable source version.

    Downstream slicing/projection copies before changing nodes. Caller-owned
    ASTs enter _queue_import_equivalent_tree directly and never reuse a proof
    cached by mutable object identity.
    """
    tree = _queue_import_equivalent_tree(_queue_source_tree(path, source))
    return _QueueNormalizedSource(tree, sum(1 for _ in ast.walk(tree)), _declared_module_exports(tree))


def _queue_normalized_source_tree(path: str, source: bytes) -> ast.Module:
    return _queue_normalized_source(path, source).tree




@lru_cache(maxsize=128)
def _queue_source_preparation(path: str, source: bytes) -> _QueueSourcePreparation:
    """Facts belong to immutable source bytes and an internal read-only AST."""
    tree = _queue_normalized_source_tree(path, source)
    closed = namespace_is_closed(tree, allow_instrumentation=True, static_import_reads=True,
                                 forbidden_imports=_QUEUE_IMPORTS)
    inventory = _call_use_inventory(tree, namespace_closed=closed, patches=literal_patch_members(tree) if closed else {})
    return _QueueSourcePreparation(tree, closed, _plain_callable_names(tree) if closed else frozenset(),
                                   _inventory_use_proof(inventory), inventory)


@lru_cache(maxsize=256)
def _queue_owned_export_slice(path: str, source: bytes, requested: frozenset[str]) -> ast.Module:
    prepared = _queue_source_preparation(path, source)
    return (_queue_export_slice_prepared(_queue_owned_scalar_source(path, source), requested)
            if prepared.namespace_closed else prepared.tree)


@lru_cache(maxsize=128)
def _queue_owned_scalar_source(path: str, source: bytes) -> ast.Module:
    return _queue_scalar_projection(_queue_source_preparation(path, source).tree)


@lru_cache(maxsize=128)
def _queue_owned_callable_mutation(path: str, source: bytes, requested: frozenset[str] | None) -> bool:
    return _aliased_callable_mutation(_queue_normalized_source_tree(path, source), requested)


def _budgeted_queue_tree(path: str, source: bytes, budget: _QueueBudget) -> ast.Module:
    budget.source(path, source)
    _queue_source_tree(path, source)
    budget.source(path, source, _queue_source_node_count(path, source))
    normalized = _queue_normalized_source(path, source)
    budget.source(path, source, normalized.nodes)
    return normalized.tree


def _diagnostic_step(phase: str, locator=None, demand=None) -> str:
    """Reconstructable private locators; source/demand text never enters logs."""
    if not isinstance(phase, str) or not re.fullmatch('[a-z][a-z0-9-]{0,23}', phase):
        return 'arch-unavailable'
    try:
        suffix = '' if locator is None else '-' + _digest(locator)[:16]
        if demand is not None:
            suffix += '-' + _digest(demand)[:16]
        return 'arch-' + phase + suffix
    except (ValueError, TypeError, RecursionError):
        return 'arch-unavailable'


def _diagnostic_location(path):
    if (isinstance(path, str) and len(path) <= 256
            and re.fullmatch(r'(?:tests|scripts|\.getzilla/getzilla)/[A-Za-z0-9_./-]+\.py', path)
            and all(part not in {'', '.', '..'} for part in path.split('/'))):
        return path, 1
    return None


def _source_span(path, side, stage):
    side = side if isinstance(side, str) and side in ('head', 'base') else 'unknown'
    return diagnostics.span(_diagnostic_step('source-' + side + '-' + stage, path), stage='action',
                            location=_diagnostic_location(path))


def _queue_check_depth(budget, depth, *, site, module, side, active, cached=(), cached_height=None, cached_modules=()):
    """Keep measured refusal authority and attach bounded advisory depth context."""
    try:
        budget.check_depth(depth, site=site, cached=cached)
    except ArchitectureError as error:
        if error.code == 'limit':
            boundary = {'active': 'live-depth', 'declaration': 'declaration-depth', 'cached': 'cached-height'}[site]
            advisory = _queue_depth_error(boundary, module, side, active,
                cached_height=cached_height, cached_modules=cached_modules, budget=budget)
            context = getattr(advisory, '_queue_depth_context', None)
            if context is not None:
                error._queue_depth_context = context
        raise


from .queue_source_resolution import _local_queue_resolution as _local_queue_resolution


from .queue_source_resolution import _local_queue_resolution_impl as _local_queue_resolution_impl


from .queue_source_resolution import _queue_adapter_names as _queue_adapter_names


def _queue_signals(
    root: Path,
    diff: ArchitectureDiff,
    tree: ast.AST,
    side: str,
    cache: _QueueResolutionCache,
    current_package: str,
    source_roots: tuple[str, ...],
    *, source_path: str = '<importer>', source: bytes | None = None, complete_module: bool = False,
    budget: _QueueBudget | None = None,
) -> _QueueProvenanceResult:
    budget = budget if budget is not None else _QueueBudget(side, profile=cache.profile)
    if budget.profile != cache.profile or _queue_analysis_profile(root, diff, side) != cache.profile:
        raise ArchitectureError("queue source cache profile changed", code="fitness")
    source_was_supplied = source is not None
    source = source if source is not None else ast.unparse(tree).encode('utf-8')
    budget.source(source_path, source)
    budget.source(source_path, source, sum(1 for _ in ast.walk(tree)))
    tree = _queue_import_equivalent_tree(tree)
    budget.source(source_path, source, sum(1 for _ in ast.walk(tree)))
    budget.step(request=True)
    adapters = _queue_adapter_names(
        root,
        diff,
        tree,
        side,
        cache,
        current_package=current_package,
        source_roots=source_roots,
        budget=budget,
    )
    try:
        analysis = analyze_queue_tree(tree, adapters.names, allow_local_ipc='queue' not in cache.source_modules,
                                      complete_module=complete_module)
    except QueueAnalysisLimit as exc:
        raise ArchitectureError(str(exc), code="limit") from exc
    if _queue_analysis_profile(root, diff, side) != cache.profile:
        raise ArchitectureError("queue source cache profile changed", code="fitness")
    if adapters.unproved_queue_callback:
        raise _UnsupportedQueueCallbackError('queue-bearing callback return is unsupported', code='fitness')
    unresolved = bool((adapters.unsupported or analysis.uncertain) and analysis.signals)
    return _QueueProvenanceResult(
        "unsupported" if unresolved else ("resolved" if analysis.signals else "not_queue"),
        "queue_provenance_unresolved" if unresolved else ("queue_signals_resolved" if analysis.signals else "no_queue_signal"),
        analysis.signals,
        complete_empty=bool(side == 'head' and complete_module and source_was_supplied
                            and not adapters.unsupported and not adapters.unproved_queue_callback
                            and not analysis.uncertain and not analysis.signals
                            and not analysis.derived_names and not analysis.export_paths))


from .queue_source_scan import _new_queue_sources as _new_queue_sources


def _background_jobs(
    root: Path,
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    python: _PythonInventory,
    queue_provenance: _QueueProvenanceResult,
) -> FitnessResult:
    result = _background_jobs_policy(root, snapshot, diff, python, queue_provenance)
    # Diagnostics are advisory; add them after policy status is determined.
    return replace(result, findings=tuple(sorted(set(
        (*result.findings, *_queue_diagnostic_findings(queue_provenance))))))


def _background_jobs_policy(
    root: Path,
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    python: _PythonInventory,
    queue_provenance: _QueueProvenanceResult,
) -> FitnessResult:
    rules = snapshot.rules["background_job_policies"]
    predicate = "declared background edges and exact changed-source queue signals are governed"
    source_scope = queue_provenance.paths
    if queue_provenance.limits:
        return _result(
            "background_job", status="unsupported",
            rules=(rule["id"] for rule in rules),
            findings=tuple(f"analysis limit exceeded ({side}): {path}: {message}"
                           for path, side, message in queue_provenance.limits) + _queue_diagnostic_findings(queue_provenance),
            predicate=predicate,
            scope=(*source_scope, *(item[0] for item in queue_provenance.limits)),
            reason="analysis_limit_exceeded",
        )
    if not rules:
        if source_scope:
            return _result(
                "background_job",
                status="unsupported",
                findings=tuple(
                    f"unsupported changed-source background job semantics: {path}"
                    for path in source_scope
                ) + _queue_diagnostic_findings(queue_provenance),
                predicate=predicate,
                scope=source_scope,
                reason="source_signal_without_policy",
            )
        return _not_applicable("background_job", predicate, (), "no_declared_rules")
    if not _model_changed(diff) and not source_scope:
        return _not_applicable(
            "background_job", predicate, _python_paths(diff), "no_background_signal", (rule["id"] for rule in rules)
        )
    nodes = {node["id"]: node for node in snapshot.system["nodes"]}
    findings: list[str] = []
    scope: list[str] = []
    if source_scope:
        scope.extend(source_scope)
        findings.extend(
            f"unsupported changed-source background job semantics: {path}"
            for path in source_scope
        )
        findings.extend(_queue_diagnostic_findings(queue_provenance))
    for rule in rules:
        for edge in snapshot.system["edges"]:
            node = nodes[edge["from"]]
            if node["type"] not in rule["node_types"] or edge["sync_or_async"] == "synchronous":
                continue
            scope.append(edge["id"])
            behavior = edge["failure_behavior"]
            if behavior["max_retries"] > rule["max_retries"]:
                findings.append(f"{rule['id']}: {edge['id']} exceeds bounded retries")
            if (
                rule["require_idempotency"]
                and behavior["max_retries"] > 0
                and behavior["idempotency"] != "required"
            ):
                findings.append(f"{rule['id']}: {edge['id']} lacks retry idempotency")
            if rule["require_correlation_id"] and behavior["correlation_id"] != "required":
                findings.append(f"{rule['id']}: {edge['id']} lacks correlation id")
            if behavior["terminal_action"] not in rule["terminal_actions"]:
                findings.append(f"{rule['id']}: {edge['id']} has unsupported terminal action")
            if not behavior["observable_signal"]:
                findings.append(f"{rule['id']}: {edge['id']} lacks observable failure")
    if not scope:
        return _not_applicable(
            "background_job", predicate, (), "no_background_edge", (rule["id"] for rule in rules)
        )
    return _result(
        "background_job",
        status="unsupported" if source_scope else ("fail" if findings else "pass"),
        rules=(rule["id"] for rule in rules),
        findings=findings,
        predicate=predicate,
        scope=scope,
        reason=queue_provenance.reason if source_scope else "applicable",
    )


def _secret_flows(snapshot: ArchitectureSnapshot, diff: ArchitectureDiff) -> FitnessResult:
    rules = snapshot.rules["secret_flow_policies"]
    predicate = "declared secret classes are held or flow across architecture trust domains"
    governed = set().union(*(set(rule["secret_classes"]) for rule in rules))
    uncovered = [edge["id"] for edge in snapshot.system["edges"]
                 if edge["type"] == "secret_flow" and "secret_classes" in edge
                 and not set(edge["secret_classes"]) <= governed]
    if uncovered:
        return _result("secret_flow", status="fail", rules=(rule["id"] for rule in rules),
                       findings=[f"secret flow has ungoverned classes: {edge}" for edge in uncovered],
                       predicate=predicate, scope=uncovered)
    if not rules:
        return _not_applicable("secret_flow", predicate, (), "no_declared_rules")
    if not _model_changed(diff):
        return _not_applicable(
            "secret_flow", predicate, (), "architecture_unchanged", (rule["id"] for rule in rules)
        )
    nodes = {node["id"]: node for node in snapshot.system["nodes"]}
    findings: list[str] = []
    scope: list[str] = []
    for rule in rules:
        secrets = set(rule["secret_classes"])
        allowed = set(rule["allowed_trust_domains"])
        for node in nodes.values():
            if secrets & set(node["secrets"]):
                scope.append(node["id"])
                if node["trust_domain"] not in allowed:
                    findings.append(f"{rule['id']}: secret held by untrusted node {node['id']}")
        for edge in snapshot.system["edges"]:
            if edge["type"] == "secret_flow" and (
                "secret_classes" not in edge or secrets & set(edge["secret_classes"])
            ):
                scope.append(edge["id"])
                if nodes[edge["from"]]["trust_domain"] not in allowed or nodes[edge["to"]]["trust_domain"] not in allowed:
                    findings.append(f"{rule['id']}: secret flow crosses untrusted edge {edge['id']}")
    if not scope:
        return _not_applicable(
            "secret_flow", predicate, (), "no_governed_secret_subject", (rule["id"] for rule in rules)
        )
    return _result(
        "secret_flow",
        status="fail" if findings else "pass",
        rules=(rule["id"] for rule in rules),
        findings=findings,
        predicate=predicate,
        scope=scope,
    )


def _workspace_trust(snapshot: ArchitectureSnapshot, diff: ArchitectureDiff) -> FitnessResult:
    rules = snapshot.rules["workspace_trust_policies"]
    predicate = "repository/runner nodes are checked for forbidden trust material"
    if not rules:
        return _not_applicable("workspace_trust", predicate, (), "no_declared_rules")
    if not _model_changed(diff):
        return _not_applicable(
            "workspace_trust", predicate, (), "architecture_unchanged", (rule["id"] for rule in rules)
        )
    findings: list[str] = []
    scope: list[str] = []
    for rule in rules:
        for node in snapshot.system["nodes"]:
            if node["type"] not in rule["node_types"]:
                continue
            scope.append(node["id"])
            forbidden = set(node["secrets"]) & set(rule["forbidden_secret_classes"])
            if forbidden:
                findings.append(
                    f"{rule['id']}: {node['id']} exposes forbidden secrets {','.join(sorted(forbidden))}"
                )
    return _result(
        "workspace_trust",
        status="fail" if findings else "pass",
        rules=(rule["id"] for rule in rules),
        findings=findings,
        predicate=predicate,
        scope=scope,
    )


def _risk_triggers(snapshot: ArchitectureSnapshot, diff: ArchitectureDiff) -> tuple[str, ...]:
    triggers: set[str] = set()
    before_nodes = {
        node["id"]: node for node in (diff._base_state.snapshot.system["nodes"] if diff._base_state else [])
    }
    after_nodes = {node["id"]: node for node in snapshot.system["nodes"]}
    for change in diff.changes:
        if change.change != "added" and change.kind not in {"node", "runtime"}:
            continue
        if change.kind == "edge" and change.change == "added":
            triggers.add("new_edge")
        elif change.kind == "contract" and change.change == "added":
            triggers.add("new_contract")
        elif change.kind == "secret" and change.change == "added":
            triggers.add("new_secret")
    for identity, node in after_nodes.items():
        old = before_nodes.get(identity)
        if old is None or old["type"] != node["type"]:
            mapping = {
                "datastore": "new_datastore",
                "external_system": "new_external_integration",
                "runner": "new_job",
                "service": "new_service",
                "worker": "new_job",
            }
            if node["type"] in mapping:
                triggers.add(mapping[node["type"]])
        if old is None or set(node["secrets"]) - set(old["secrets"]):
            if node["secrets"]:
                triggers.add("new_secret")
    nodes = after_nodes
    for change in diff.changes:
        if change.kind == "edge" and change.change == "added":
            edge = next(item for item in snapshot.system["edges"] if item["id"] == change.id)
            if nodes[edge["from"]]["trust_domain"] != nodes[edge["to"]]["trust_domain"]:
                triggers.add("new_trust_crossing")
    for artifact in diff.artifacts:
        name = PurePosixPath(artifact.path).name.lower()
        if artifact.status == "added" and name in {
            "package.json",
            "pyproject.toml",
            "requirements.txt",
            "go.mod",
            "cargo.toml",
        }:
            triggers.add("new_framework")
    return tuple(sorted(triggers))


def _new_import_family(
    root: Path,
    diff: ArchitectureDiff,
    python: _PythonInventory,
    families: set[str],
) -> bool:
    for path in _python_paths(diff):
        try:
            head_imports = {name.split(".")[0] for name in _imports(python.tree(path))}
            base_value = read_diff_file(root, diff, path, "base")
            base_imports = set()
            if base_value is not None:
                base_tree = ast.parse(base_value.decode("utf-8"), filename=path)
                base_imports = {name.split(".")[0] for name in _imports(base_tree)}
            if (head_imports - base_imports) & families:
                return True
        except (SyntaxError, UnicodeDecodeError):
            continue
    return False


def _network_families(tree: ast.AST, project_roots: set[str]) -> set[str]:
    byte_only = _non_client_imports(tree)
    values = {
        imported for imported in _import_targets(tree) if imported not in byte_only and _network_protocol(imported) is not None
    }
    for imported, call in _called_imports(tree):
        if imported in byte_only:
            continue
        if _network_protocol(imported) is not None:
            values.add(imported)
        elif _network_call_is_applicable(imported, call, project_roots):
            values.add(f"unsupported:{call}")
    return values


def _new_network_client(
    root: Path,
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    python: _PythonInventory,
) -> bool:
    project_roots = _project_import_roots(snapshot, diff, root)
    for path in _python_paths(diff):
        try:
            head = _network_families(python.tree(path), project_roots)
            base_value = read_diff_file(root, diff, path, "base")
            base = set() if base_value is None else _network_families(
                ast.parse(base_value.decode("utf-8"), filename=path), project_roots
            )
            if head - base:
                return True
        except (SyntaxError, UnicodeDecodeError):
            continue
    return False


def _risk(
    root: Path,
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    python: _PythonInventory,
    pre_risk: str,
    queue_provenance: _QueueProvenanceResult,
) -> tuple[str, str, tuple[str, ...]]:
    if pre_risk not in RISK_ORDER:
        raise ArchitectureError("pre_risk must be green, yellow, or red", code="risk")
    triggers = set(_risk_triggers(snapshot, diff))
    if queue_provenance.signals:
        triggers.add("new_queue")
    if _new_network_client(root, snapshot, diff, python):
        triggers.add("new_network_client")
    if _new_import_family(root, diff, python, _FRAMEWORK_IMPORTS):
        triggers.add("new_framework")
    escalation = "green"
    for rule in snapshot.rules["risk_escalations"]:
        if triggers & set(rule["triggers"]) and RISK_ORDER[rule["risk"]] > RISK_ORDER[escalation]:
            escalation = rule["risk"]
    post = max((pre_risk, escalation), key=RISK_ORDER.__getitem__)
    return escalation, post, tuple(sorted(triggers))


def _result_payload(result: FitnessResult) -> dict[str, Any]:
    return {
        "category": result.category,
        "status": result.status,
        "rule_ids": result.rule_ids,
        "findings": result.findings,
        "applicability": {
            "predicate": result.applicability.predicate,
            "scanned_scope": result.applicability.scanned_scope,
            "reason_code": result.applicability.reason_code,
            "inventory_digest": result.applicability.inventory_digest,
        },
    }


_CATEGORY_RULES = {
    "background_job": "background_job_policies",
    "change_separation": "change_separation_policies",
    "code_budget": "code_budgets",
    "contract_compatibility": "contract_policies",
    "forbidden_edge": "forbidden_edges",
    "migration_safety": "migration_policies",
    "module_boundary": "path_boundaries",
    "network_client": "network_policies",
    "tenant_authorization": "tenant_authorization_policies",
    "workspace_trust": "workspace_trust_policies",
}


def _bind_applicability_inventory(
    root: Path,
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    result: FitnessResult,
) -> FitnessResult:
    collection = (
        "secret_flow_policies"
        if result.category == "secret_flow"
        else _CATEGORY_RULES.get(result.category)
    )
    rules = [] if collection is None else snapshot.rules[collection]
    scope = set(result.applicability.scanned_scope)
    scope.update(rule["id"] for rule in rules)
    for rule in rules:
        for key, value in rule.items():
            if key.endswith("prefixes") and isinstance(value, list):
                scope.update(item for item in value if isinstance(item, str))
    if result.category == "contract_compatibility":
        scope.update(record.id for record in diff._head_state.contracts)
    model_ids = {
        item["id"]
        for collection_name in (
            "trust_domains", "data_classifications", "secret_classes", "nodes", "edges", "signals"
        )
        for item in snapshot.system[collection_name]
    }
    payload = {
        "category": result.category,
        "predicate": result.applicability.predicate,
        "reason_code": result.applicability.reason_code,
        "scanned_scope": tuple(sorted(scope)),
        "repository_inventory_digest": diff.repository_inventory_digest,
        "architecture_digest": diff.head_architecture_digest,
        "model_ids": tuple(sorted(model_ids)),
        "rules": rules,
        "contracts": [
            {
                "id": record.id,
                "kind": record.kind,
                "path": record.path,
                "version": record.version,
                "role": record.role,
                "compatibility": record.compatibility,
                "document_digest": record.digest,
            }
            for record in diff._head_state.contracts
        ] if result.category == "contract_compatibility" else [],
    }
    return replace(
        result,
        applicability=replace(
            result.applicability,
            scanned_scope=tuple(sorted(scope)),
            inventory_digest=_digest(payload),
        ),
    )


@git_binding_scope()
def evaluate_fitness(
    root: Path | str,
    snapshot: ArchitectureSnapshot,
    diff: ArchitectureDiff,
    changed_paths: Iterable[str],
    *,
    pre_risk: str,
) -> FitnessReport:
    with diagnostics.span('arch-fitness-inputs', stage='action'):
        repository = Path(root).resolve(strict=True)
        supplied_paths = tuple(sorted(set(changed_paths)))
        if supplied_paths != diff.changed_paths:
            raise ArchitectureError("changed_paths must exactly match the architecture diff", code="fitness")
        if architecture_digests(snapshot)["architecture_digest"] != diff.head_architecture_digest:
            raise ArchitectureError("fitness snapshot does not match the diff head", code="fitness")
        python = _PythonInventory(repository, diff)
    with diagnostics.span('arch-queue-analysis', stage='action'):
        queue_provenance = _new_queue_sources(repository, diff, python, _queue_source_roots(snapshot))
    measured = []
    with diagnostics.span('arch-fitness-background-job', stage='action'):
        measured.append(_background_jobs(repository, snapshot, diff, python, queue_provenance))
    with diagnostics.span('arch-fitness-change-separation', stage='action'):
        measured.append(_change_separation(snapshot, diff, root))
    with diagnostics.span('arch-fitness-code-budget', stage='action'):
        measured.append(_code_budget(snapshot, diff, python))
    with diagnostics.span('arch-fitness-contracts', stage='action'):
        measured.append(_contract_compatibility(snapshot, diff))
    with diagnostics.span('arch-fitness-forbidden-edges', stage='action'):
        measured.append(_forbidden_edges(snapshot, diff))
    with diagnostics.span('arch-fitness-governance', stage='action'):
        measured.append(_governance_promotion(repository, diff))
    with diagnostics.span('arch-fitness-migration', stage='action'):
        measured.append(_migration_safety(repository, snapshot, diff))
    with diagnostics.span('arch-fitness-module-boundary', stage='action'):
        measured.append(_module_boundaries(snapshot, diff, python))
    with diagnostics.span('arch-fitness-network-client', stage='action'):
        measured.append(_network_clients(snapshot, diff, python))
    with diagnostics.span('arch-fitness-production-import', stage='action'):
        measured.append(_production_imports(diff, python))
    with diagnostics.span('arch-fitness-secret-flow', stage='action'):
        measured.append(_secret_flows(snapshot, diff))
    with diagnostics.span('arch-fitness-tenant-authorization', stage='action'):
        measured.append(_tenant_authorization(snapshot, diff))
    with diagnostics.span('arch-fitness-workspace-trust', stage='action'):
        measured.append(_workspace_trust(snapshot, diff))
    raw_results = tuple(sorted(measured, key=lambda item: item.category))
    bound = []
    for result in raw_results:
        with diagnostics.span(_diagnostic_step('applicability', result.category), stage='action'):
            bound.append(_bind_applicability_inventory(repository, snapshot, diff, result))
    results = tuple(bound)
    if tuple(item.category for item in results) != FITNESS_CATEGORIES:
        raise ArchitectureError("mandatory fitness category coverage is incomplete", code="fitness")
    with diagnostics.span('arch-risk', stage='action'):
        escalation, post_risk, triggers = _risk(
            repository, snapshot, diff, python, pre_risk, queue_provenance
        )
    architecture_significant = diff.baseline_introduced or bool(diff.changes or triggers)
    docs_only = bool(diff.changed_paths) and all(
        _matches(path, ("docs",)) or path.endswith(".md") for path in diff.changed_paths
    )
    exemption_state = "eligible" if docs_only and not architecture_significant else "revoked"
    scopes = set()
    trigger_set = set(triggers)
    if architecture_significant:
        scopes.add("architecture")
    if trigger_set & {"new_network_client", "new_secret", "new_trust_crossing"}:
        scopes.add("security")
    if trigger_set & {"new_datastore"} or any(
        item.category == "migration_safety" and item.status != "not_applicable" for item in results
    ):
        scopes.add("data")
    if trigger_set & {"new_contract"}:
        scopes.add("contract")
    overall = "fail" if any(item.status in {"fail", "unsupported"} for item in results) else "pass"
    payload = {
        "results": [_result_payload(item) for item in results],
        "status": overall,
        "pre_risk": pre_risk,
        "escalation": escalation,
        "post_risk": post_risk,
        "triggers": triggers,
        "exemption_state": exemption_state,
        "required_scopes": tuple(sorted(scopes)),
    }
    return FitnessReport(
        results=results,
        status=overall,
        pre_risk=pre_risk,
        escalation=escalation,
        post_risk=post_risk,
        triggers=triggers,
        exemption_state=exemption_state,
        required_scopes=tuple(sorted(scopes)),
        evidence_digest=_digest(payload),
    )


@git_binding_scope()
def architecture_evidence(
    root: Path | str,
    *,
    base_sha: str,
    head_sha: str,
    pre_risk: str,
) -> dict[str, Any]:
    repository = Path(root).resolve(strict=True)
    diff = diff_architecture(repository, base_sha=base_sha, head_sha=head_sha)
    snapshot = diff._head_state.snapshot
    report = evaluate_fitness(
        repository, snapshot, diff, diff.changed_paths, pre_risk=pre_risk
    )
    digests = architecture_digests(snapshot)
    core: dict[str, Any] = {
        "architecture_contract_version": 1,
        "architecture_digest": digests["architecture_digest"],
        "schema_digest": digests["schema_digest"],
        "system_digest": digests["system_digest"],
        "rules_digest": digests["rules_digest"],
        "contract_inventory_digest": contract_inventory_digest(diff._head_state.contracts),
        "repository_inventory_digest": diff.repository_inventory_digest,
        "diff_digest": diff.digest,
        "exact_base_sha": diff.base_sha,
        "exact_head_sha": diff.head_sha,
        "head_kind": diff.head_kind,
        "baseline_introduced": diff.baseline_introduced,
        "base_adoption_state": diff.base_adoption_state,
        "head_adoption_state": diff.head_adoption_state,
        "base_adoption_digest": diff.base_adoption_digest,
        "head_adoption_digest": diff.head_adoption_digest,
        "fitness_results": [_result_payload(item) for item in report.results],
        "fitness_status": report.status,
        "risk_pre": report.pre_risk,
        "risk_escalation": report.escalation,
        "risk_post": report.post_risk,
        "risk_triggers": report.triggers,
        "exemption_state": report.exemption_state,
        "required_scopes": report.required_scopes,
        "overall_status": report.status,
    }
    core["architecture_evidence_digest"] = _digest(core)
    return core


__all__ = [
    "ADOPTION_BASE_SHA",
    "ApplicabilityEvidence",
    "ArchitectureChange",
    "ArchitectureDiff",
    "ArchitectureError",
    "ChangedArtifact",
    "FitnessReport",
    "FitnessResult",
    "architecture_evidence",
    "diff_architecture",
    "evaluate_fitness",
    "load_architecture",
]
