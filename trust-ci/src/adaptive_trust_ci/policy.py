from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from .models import Job, canonical_json, parse_datetime, require_digest, require_repository

if TYPE_CHECKING:
    from .operator_policy_file import OperatorPolicyFile

_IMAGE_DIGEST_RE = re.compile(r"^(?:sha256:[0-9a-f]{64}|.+@sha256:[0-9a-f]{64})$")
_MAX_POLICY_PATH_BYTES = 4096
_OWNER_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class CommandSpec:
    name: str
    argv: tuple[str, ...]
    timeout_seconds: int
    env: tuple[tuple[str, str], ...] = ()
    attest_argv: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.attest_argv, bool):
            raise PolicyError('command attest_argv must be a boolean')

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'CommandSpec':
        if data.get('required', True) is not True:
            raise PolicyError('all Trust CI commands are mandatory; optional checks are forbidden')
        name = str(data.get('name', '')).strip()
        argv_raw = data.get('argv')
        timeout = data.get('timeout_seconds')
        if not name or not isinstance(argv_raw, list) or not argv_raw:
            raise PolicyError('command name and non-empty argv are required')
        argv = tuple(str(item) for item in argv_raw)
        if any(not item for item in argv):
            raise PolicyError(f'command {name!r} contains an empty argv element')
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 7200:
            raise PolicyError(f'command {name!r} has invalid timeout_seconds')
        env_raw = data.get('env', {})
        if not isinstance(env_raw, dict):
            raise PolicyError(f'command {name!r} env must be an object')
        env = tuple(sorted((str(key), str(value)) for key, value in env_raw.items()))
        return cls(name=name, argv=argv, timeout_seconds=timeout, env=env,
                   attest_argv=data.get('attest_argv', False))

    def to_dict(self) -> dict[str, Any]:
        return {
            'name': self.name,
            'argv': list(self.argv),
            'timeout_seconds': self.timeout_seconds,
            'env': dict(self.env),
            'required': True,
            **({'attest_argv': True} if self.attest_argv else {}),
        }


@dataclass(frozen=True)
class ApprovalRule:
    scope: str
    globs: tuple[str, ...]
    authority_source: str = 'human-signed-v1'

    def __post_init__(self) -> None:
        if not isinstance(self.authority_source, str) or self.authority_source not in (
            'human-signed-v1', 'operator-standing-delegation-v2',
        ):
            raise PolicyError('approval rule authority_source must be human-signed-v1 or operator-standing-delegation-v2')

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'ApprovalRule':
        scope = str(data.get('scope', '')).strip()
        globs_raw = data.get('globs')
        if not scope or not isinstance(globs_raw, list) or not globs_raw:
            raise PolicyError('approval rule requires a scope and non-empty globs')
        globs = tuple(
            _validated_repo_relative(item, label=f'approval rule {scope!r} glob')
            for item in globs_raw
        )
        return cls(scope=scope, globs=globs, authority_source=data.get('authority_source', 'human-signed-v1'))

    def to_dict(self) -> dict[str, Any]:
        data = {'scope': self.scope, 'globs': list(self.globs)}
        if self.authority_source != 'human-signed-v1':
            data['authority_source'] = self.authority_source
        return data


@dataclass(frozen=True)
class SandboxSpec:
    runtime: str
    image: str
    user: str
    memory_mb: int
    cpus: float
    pids_limit: int
    tmpfs_mb: int
    # Optional offline OSV mirror on the Docker host, mounted read-only at
    # /vulndb so the network-less runner can check known vulnerabilities.
    vulnerability_db_host_path: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'SandboxSpec':
        runtime = str(data.get('runtime', '')).strip()
        if runtime not in {'docker', 'podman'}:
            raise PolicyError('sandbox runtime must be docker or podman; host execution is forbidden')
        image = str(data.get('image', '')).strip()
        if not _IMAGE_DIGEST_RE.fullmatch(image):
            raise PolicyError('sandbox image must be immutable: sha256:<64-hex> or name@sha256:<64-hex>')
        user = str(data.get('user', '')).strip()
        if not re.fullmatch(r'[0-9]+(?::[0-9]+)?', user):
            raise PolicyError('sandbox user must be a numeric uid or uid:gid')
        memory_mb = _bounded_int(data, 'memory_mb', 256, 131072)
        pids_limit = _bounded_int(data, 'pids_limit', 32, 32768)
        tmpfs_mb = _bounded_int(data, 'tmpfs_mb', 64, 16384)
        cpus_raw = data.get('cpus')
        if isinstance(cpus_raw, bool) or not isinstance(cpus_raw, (int, float)) or not 0.1 <= float(cpus_raw) <= 128:
            raise PolicyError('sandbox cpus must be between 0.1 and 128')
        vulnerability_db = data.get('vulnerability_db_host_path')
        if vulnerability_db is not None:
            if not isinstance(vulnerability_db, str) or vulnerability_db.strip() != vulnerability_db \
                    or not Path(vulnerability_db).is_absolute() or '..' in Path(vulnerability_db).parts \
                    or ':' in vulnerability_db:
                raise PolicyError('sandbox vulnerability_db_host_path must be an absolute host path without traversal')
        return cls(
            runtime=runtime,
            image=image,
            user=user,
            memory_mb=memory_mb,
            cpus=float(cpus_raw),
            pids_limit=pids_limit,
            tmpfs_mb=tmpfs_mb,
            vulnerability_db_host_path=vulnerability_db,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            'runtime': self.runtime,
            'image': self.image,
            'user': self.user,
            'memory_mb': self.memory_mb,
            'cpus': self.cpus,
            'pids_limit': self.pids_limit,
            'tmpfs_mb': self.tmpfs_mb,
            **({'vulnerability_db_host_path': self.vulnerability_db_host_path}
               if self.vulnerability_db_host_path is not None else {}),
        }


@dataclass(frozen=True)
class HoldoutSpec:
    path: Path
    digest: str
    commands: tuple[CommandSpec, ...]
    host_path: Path | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'HoldoutSpec':
        raw_path = str(data.get('path', '')).strip()
        if not raw_path:
            raise PolicyError('holdout.path is required')
        path = Path(raw_path)
        if not path.is_absolute():
            raise PolicyError('holdout.path must be absolute and outside the checkout')
        try:
            digest = require_digest(str(data.get('digest', '')), 'holdout.digest')
        except ValueError as exc:
            raise PolicyError(str(exc)) from exc
        raw_host_path = data.get('host_path')
        host_path = None if raw_host_path is None else Path(str(raw_host_path).strip())
        if host_path is not None and not host_path.is_absolute():
            raise PolicyError('holdout.host_path must be absolute on the Docker daemon host')
        commands_raw = data.get('commands')
        if not isinstance(commands_raw, list) or not commands_raw:
            raise PolicyError('holdout.commands must be non-empty')
        commands = tuple(CommandSpec.from_dict(item) for item in commands_raw if isinstance(item, Mapping))
        if len(commands) != len(commands_raw):
            raise PolicyError('every holdout command must be an object')
        if len({item.name for item in commands}) != len(commands):
            raise PolicyError('holdout command names must be unique')
        return cls(path=path, digest=digest, commands=commands, host_path=host_path)

    def to_dict(self) -> dict[str, Any]:
        result = {
            'path': str(self.path),
            'digest': self.digest,
            'commands': [item.to_dict() for item in self.commands],
        }
        if self.host_path is not None:
            result['host_path'] = str(self.host_path)
        return result


@dataclass(frozen=True)
class _StandingDelegation:
    policy_id: str
    scope: str
    revision: int
    pr_number: int
    principal: str
    repository: str
    base_sha: str
    head_sha: str
    action: str
    expires_at: str

    @classmethod
    def parse(cls, raw: Any, repository: str) -> '_StandingDelegation':
        if not isinstance(raw, Mapping) or raw.keys() != {field.name for field in fields(cls)}:
            raise PolicyError('standing delegation requires exactly the supported fields')
        token = r'[A-Za-z0-9._:-]{1,128}'
        for key, pattern in (('policy_id', token), ('scope', token), ('principal', r'[0-9a-f]{16}'),
                             ('base_sha', r'[0-9a-f]{40}'), ('head_sha', r'[0-9a-f]{40}')):
            if not isinstance(raw[key], str) or not re.fullmatch(pattern, raw[key]):
                raise PolicyError(f'invalid standing delegation {key}')
        for key in ('revision', 'pr_number'):
            if type(raw[key]) is not int or not 1 <= raw[key] <= 2147483647:
                raise PolicyError(f'invalid standing delegation {key}')
        repo = raw['repository']
        if not isinstance(repo, str) or len(repo) > 256 or repo != repository:
            raise PolicyError('invalid standing delegation repository')
        if type(raw['action']) is not str or raw['action'] != 'review':
            raise PolicyError('standing delegation action must be review')
        stamp = raw['expires_at']
        if not isinstance(stamp, str) or len(stamp) > 64:
            raise PolicyError('invalid standing delegation expiry')
        try:
            if require_repository(repo) != repo or len(stamp.encode('utf-8')) > 64:
                raise ValueError('invalid repository or expiry')
            expiry = parse_datetime(stamp).isoformat()
        except (ValueError, OverflowError) as exc:
            raise PolicyError('invalid standing delegation repository or expiry') from exc
        return cls(**{**raw, 'expires_at': expiry})


def _parent_list(data: Mapping[str, Any]) -> list[Any]:
    parents = data.get('standing_delegations', [])
    if type(parents) is not list or len(parents) > 16:
        raise PolicyError('standing_delegations must be a list of at most 16 parents')
    return parents


@dataclass(frozen=True)
class Policy:
    schema_version: int
    allowed_repositories: tuple[str, ...]
    status_context: str
    pipeline: str
    checkout_depth: int
    lease_seconds: int
    max_attempts: int
    max_approval_ttl_seconds: int
    max_output_bytes: int
    allowed_environment: tuple[str, ...]
    sandbox: SandboxSpec
    commands: tuple[CommandSpec, ...]
    holdout: HoldoutSpec
    approval_rules: tuple[ApprovalRule, ...]
    digest: str
    # Set only for catalog owner profiles: every repository of this owner.
    owner_scope: str | None = None
    standing_delegations: tuple[_StandingDelegation, ...] = ()

    @classmethod
    def load(cls, path: Path) -> 'Policy':
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except FileNotFoundError as exc:
            raise PolicyError(f'policy file does not exist: {path}') from exc
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PolicyError(f'cannot load policy file {path}: {exc}') from exc
        if not isinstance(data, dict):
            raise PolicyError('policy root must be an object')
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, owner_scope: str | None = None) -> 'Policy':
        if data.get('schema_version') != 1:
            raise PolicyError('unsupported policy schema_version')
        repositories = data.get('allowed_repositories')
        commands_raw = data.get('commands')
        rules_raw = data.get('approval_rules', [])
        sandbox_raw = data.get('sandbox')
        holdout_raw = data.get('holdout')
        if not isinstance(repositories, list) or not repositories:
            raise PolicyError('allowed_repositories must be non-empty')
        if not isinstance(commands_raw, list) or not commands_raw:
            raise PolicyError('commands must be non-empty')
        if not isinstance(rules_raw, list):
            raise PolicyError('approval_rules must be a list')
        if not isinstance(sandbox_raw, Mapping):
            raise PolicyError('sandbox configuration is mandatory')
        if not isinstance(holdout_raw, Mapping):
            raise PolicyError('external holdout configuration is mandatory')

        parsed_commands = tuple(CommandSpec.from_dict(item) for item in commands_raw if isinstance(item, Mapping))
        if len(parsed_commands) != len(commands_raw):
            raise PolicyError('every command must be an object')
        if len({item.name for item in parsed_commands}) != len(parsed_commands):
            raise PolicyError('command names must be unique')
        parsed_rules = tuple(ApprovalRule.from_dict(item) for item in rules_raw if isinstance(item, Mapping))
        if len(parsed_rules) != len(rules_raw):
            raise PolicyError('every approval rule must be an object')
        raw_parents = _parent_list(data)
        if raw_parents and (len(repositories) != 1 or owner_scope is not None
                            or 'repository_profiles' in data or 'owner_profiles' in data
                            or not any(rule.authority_source == 'operator-standing-delegation-v2' for rule in parsed_rules)):
            raise PolicyError('standing delegations require one explicitly marked legacy repository')
        parents = sorted((_StandingDelegation.parse(raw, repositories[0]) for raw in raw_parents),
                         key=lambda parent: parent.policy_id)
        if len({parent.policy_id for parent in parents}) != len(parents):
            raise PolicyError('standing delegation policy IDs must be unique')
        holdout = HoldoutSpec.from_dict(holdout_raw)
        all_names = [item.name for item in parsed_commands] + [item.name for item in holdout.commands]
        if len(set(all_names)) != len(all_names):
            raise PolicyError('repository and holdout command names must be globally unique')

        normalized_repositories = tuple(sorted({str(item).strip() for item in repositories if str(item).strip()}))
        if owner_scope is None:
            if any('*' in item for item in normalized_repositories):
                raise PolicyError('allowed_repositories must name exact owner/name repositories')
        elif normalized_repositories != (f'{owner_scope}/*',):
            raise PolicyError('an owner profile covers exactly one owner')
        status_context = str(data.get('status_context', '')).strip()
        pipeline = str(data.get('pipeline', '')).strip()
        if not status_context or '@' in status_context or not pipeline:
            raise PolicyError('status_context prefix and pipeline are required; policy epoch is appended automatically')
        normalized = {
            'schema_version': 1,
            'allowed_repositories': list(normalized_repositories),
            'status_context': status_context,
            'pipeline': pipeline,
            'checkout_depth': _bounded_int(data, 'checkout_depth', 1, 1000),
            'lease_seconds': _bounded_int(data, 'lease_seconds', 30, 3600),
            'max_attempts': _bounded_int(data, 'max_attempts', 1, 20),
            'max_approval_ttl_seconds': _bounded_int(data, 'max_approval_ttl_seconds', 60, 86400),
            'max_output_bytes': _bounded_int(data, 'max_output_bytes', 1024, 10_000_000),
            'allowed_environment': sorted({str(item).strip() for item in data.get('allowed_environment', []) if str(item).strip()}),
            'sandbox': SandboxSpec.from_dict(sandbox_raw).to_dict(),
            'commands': [item.to_dict() for item in parsed_commands],
            'holdout': holdout.to_dict(),
            'approval_rules': [item.to_dict() for item in parsed_rules],
        }
        # Historical policies never included an empty parent list in their digest.
        if parents:
            normalized['standing_delegations'] = [asdict(parent) for parent in parents]
        all_commands = (*parsed_commands, *holdout.commands)
        if any(command.attest_argv for command in all_commands):
            environment_names = set(normalized['allowed_environment'])
            environment_names.update(name for command in all_commands for name, _ in command.env)
            if any(name.startswith('TRUST_CI_') for name in environment_names):
                raise PolicyError('attest_argv policies cannot override TRUST_CI_* identity environment')
        digest = hashlib.sha256(canonical_json(normalized)).hexdigest()
        return cls(
            schema_version=1,
            allowed_repositories=normalized_repositories,
            status_context=status_context,
            pipeline=pipeline,
            checkout_depth=normalized['checkout_depth'],
            lease_seconds=normalized['lease_seconds'],
            max_attempts=normalized['max_attempts'],
            max_approval_ttl_seconds=normalized['max_approval_ttl_seconds'],
            max_output_bytes=normalized['max_output_bytes'],
            allowed_environment=tuple(normalized['allowed_environment']),
            sandbox=SandboxSpec.from_dict(normalized['sandbox']),
            commands=parsed_commands,
            holdout=holdout,
            approval_rules=parsed_rules,
            digest=digest,
            owner_scope=owner_scope,
            standing_delegations=tuple(parents),
        )

    @property
    def check_name(self) -> str:
        """Policy epoch: a green check from an old policy cannot satisfy the new gate."""
        return f'{self.status_context}@{self.digest[:12]}'

    @property
    def approval_scopes(self) -> frozenset[str]:
        return frozenset(rule.scope for rule in self.approval_rules)

    def allows_repository(self, repository: str) -> bool:
        if self.owner_scope is None:
            return repository in self.allowed_repositories
        try:
            normalized = require_repository(repository)
        except ValueError:
            return False
        return normalized == repository and repository.split('/', 1)[0] == self.owner_scope

    def required_scopes(self, paths: Iterable[str], *, authority_source: str | None = None) -> set[str]:
        exact_paths = [_validated_repo_relative(path, label='changed path') for path in paths]
        scopes: set[str] = set()
        for rule in self.approval_rules:
            if (authority_source is None or rule.authority_source == authority_source) and any(
                _glob_match(path, pattern) for path in exact_paths for pattern in rule.globs
            ):
                scopes.add(rule.scope)
        return scopes

    def review_grants(self, job: Job, scopes: set[str], principal: str, now: datetime) -> list[dict]:
        if self.digest != job.policy_digest:
            raise PolicyError('job policy binding changed')
        parents = {}
        for parent in self.standing_delegations:
            if parent.scope in scopes and (
                parent.repository, parent.pr_number, parent.base_sha, parent.head_sha,
                parent.action, parent.principal,
            ) == (
                job.repository, job.pr_number, job.base_sha, job.head_sha, 'review', principal,
            ) and now < parse_datetime(parent.expires_at):
                if parent.scope in parents:
                    raise PolicyError('ambiguous exact parent')
                parents[parent.scope] = parent
        if parents.keys() != scopes:
            raise PolicyError('no unique active exact parent')
        deadline = now + timedelta(seconds=self.max_approval_ttl_seconds)
        grants = []
        for scope in sorted(scopes):
            parent = parents[scope]
            grants.append({
                **asdict(parent), 'schema_version': 2, 'policy_digest': job.policy_digest,
                'issued_at': now.isoformat(),
                'expires_at': min(deadline, parse_datetime(parent.expires_at)).isoformat(),
            })
        return grants


@dataclass(frozen=True)
class PolicyCatalog:
    profiles: tuple[Policy, ...]
    digest: str
    status_context: str
    lease_seconds: int
    mode: str

    @classmethod
    def load(cls, path: Path) -> 'PolicyCatalog':
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except FileNotFoundError as exc:
            raise PolicyError(f'policy file does not exist: {path}') from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicyError(f'cannot load policy file {path}: {exc}') from exc
        if not isinstance(data, Mapping):
            raise PolicyError('policy root must be an object')
        return cls.from_dict(data)

    @classmethod
    def from_policy(cls, policy: Policy) -> 'PolicyCatalog':
        return cls(
            profiles=(policy,),
            digest=policy.digest,
            status_context=policy.status_context,
            lease_seconds=policy.lease_seconds,
            mode='legacy',
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'PolicyCatalog':
        if 'repository_profiles' not in data and 'owner_profiles' not in data:
            return cls.from_policy(Policy.from_dict(data))

        if _parent_list(data):
            raise PolicyError('standing delegations cannot be inherited by catalog profiles')
        if any(key in data for key in ('allowed_repositories', 'commands', 'holdout')):
            raise PolicyError('mixed legacy and repository profile policy forms are forbidden')
        profiles_raw = data.get('repository_profiles', [])
        owners_raw = data.get('owner_profiles', [])
        if not isinstance(profiles_raw, list) or not isinstance(owners_raw, list):
            raise PolicyError('repository_profiles and owner_profiles must be lists')
        if not profiles_raw and not owners_raw:
            raise PolicyError('repository_profiles must be non-empty unless owner_profiles are configured')

        common = dict(data)
        common.pop('repository_profiles', None)
        common.pop('owner_profiles', None)
        repositories: list[str] = []
        profiles: list[Policy] = []
        for profile_raw in profiles_raw:
            if not isinstance(profile_raw, Mapping):
                raise PolicyError('every repository profile must be an object')
            if set(profile_raw) != {'repository', 'commands', 'holdout'}:
                raise PolicyError('repository profile keys must be exactly repository, commands, and holdout')
            repository_raw = profile_raw.get('repository')
            repository = str(repository_raw)
            if not isinstance(repository_raw, str) or repository.strip() != repository or '*' in repository:
                raise PolicyError('repository profile repository must be an exact owner/name')
            try:
                require_repository(repository)
            except ValueError as exc:
                raise PolicyError(f'repository profile repository is invalid: {exc}') from exc
            if repository in repositories:
                raise PolicyError('repository profile names must be unique')
            if not isinstance(profile_raw.get('commands'), list) or not isinstance(profile_raw.get('holdout'), Mapping):
                raise PolicyError('repository profile commands and holdout are required')
            holdout_input = profile_raw['holdout']
            for path_key in ('path', 'host_path'):
                raw_path = holdout_input.get(path_key)
                if isinstance(raw_path, str) and '..' in Path(raw_path).parts:
                    raise PolicyError('repository profile holdout paths must not contain parent traversal')
            canonical_holdout = dict(holdout_input)
            for path_key in ('path', 'host_path'):
                if isinstance(canonical_holdout.get(path_key), str):
                    canonical_holdout[path_key] = str(Path(canonical_holdout[path_key]).resolve())
            effective = {
                **common,
                'allowed_repositories': [repository],
                'commands': profile_raw['commands'],
                'holdout': canonical_holdout,
            }
            repositories.append(repository)
            host_path = profile_raw['holdout'].get('host_path')
            if not isinstance(host_path, str) or not host_path or host_path.strip() != host_path or not Path(host_path).is_absolute():
                raise PolicyError('repository profile holdout.host_path is required')
            profiles.append(Policy.from_dict(effective))

        # Owner profiles cover every repository of one owner that has no exact
        # profile. They are explicit: there is no global wildcard or fallback.
        owners: list[str] = []
        for owner_raw in owners_raw:
            if not isinstance(owner_raw, Mapping):
                raise PolicyError('every owner profile must be an object')
            if set(owner_raw) != {'owner', 'commands', 'holdout'}:
                raise PolicyError('owner profile keys must be exactly owner, commands, and holdout')
            owner = owner_raw.get('owner')
            if not isinstance(owner, str) or not _OWNER_RE.fullmatch(owner):
                raise PolicyError('owner profile owner must be an exact GitHub owner login')
            if owner in owners:
                raise PolicyError('owner profile owners must be unique')
            if not isinstance(owner_raw.get('commands'), list) or not isinstance(owner_raw.get('holdout'), Mapping):
                raise PolicyError('owner profile commands and holdout are required')
            holdout_input = owner_raw['holdout']
            for path_key in ('path', 'host_path'):
                raw_path = holdout_input.get(path_key)
                if isinstance(raw_path, str) and '..' in Path(raw_path).parts:
                    raise PolicyError('owner profile holdout paths must not contain parent traversal')
            host_path = holdout_input.get('host_path')
            if not isinstance(host_path, str) or not host_path or host_path.strip() != host_path or not Path(host_path).is_absolute():
                raise PolicyError('owner profile holdout.host_path is required')
            canonical_holdout = dict(holdout_input)
            for path_key in ('path', 'host_path'):
                if isinstance(canonical_holdout.get(path_key), str):
                    canonical_holdout[path_key] = str(Path(canonical_holdout[path_key]).resolve())
            effective = {
                **common,
                'allowed_repositories': [f'{owner}/*'],
                'commands': owner_raw['commands'],
                'holdout': canonical_holdout,
            }
            owners.append(owner)
            repositories.append(f'{owner}/*')
            profiles.append(Policy.from_dict(effective, owner_scope=owner))

        ordered = sorted(zip(repositories, profiles), key=lambda item: item[0])
        digest_data = {
            'schema_version': 1,
            'profiles': [
                {'repository': repository, 'policy_digest': policy.digest}
                for repository, policy in ordered
            ],
        }
        first = profiles[0]
        return cls(
            profiles=tuple(policy for _, policy in ordered),
            digest=hashlib.sha256(canonical_json(digest_data)).hexdigest(),
            status_context=first.status_context,
            lease_seconds=first.lease_seconds,
            mode='catalog',
        )

    @property
    def profile_count(self) -> int:
        return len(self.profiles)

    def resolve_repository(self, repository: str) -> Policy:
        exact = [profile for profile in self.profiles
                 if profile.owner_scope is None and repository in profile.allowed_repositories]
        if len(exact) == 1:
            return exact[0]
        if not exact:
            owned = [profile for profile in self.profiles
                     if profile.owner_scope is not None and profile.allows_repository(repository)]
            if len(owned) == 1:
                return owned[0]
        raise PolicyError(f'repository {repository!r} is not configured')

    def resolve_bound(self, repository: str, policy_digest: str) -> Policy:
        profile = self.resolve_repository(repository)
        try:
            expected = require_digest(policy_digest, 'policy_digest')
        except ValueError as exc:
            raise PolicyError(str(exc)) from exc
        if profile.digest != expected:
            raise PolicyError('job policy binding is not active')
        return profile


def live_repository(catalog: PolicyCatalog) -> str | None:
    if not any(rule.authority_source == 'operator-standing-delegation-v2'
               for profile in catalog.profiles for rule in profile.approval_rules):
        return None
    profile = catalog.profiles[0]
    if catalog.mode != 'legacy' or profile.owner_scope is not None or len(profile.allowed_repositories) != 1:
        raise PolicyError('live policy requires one exact legacy repository')
    return require_repository(profile.allowed_repositories[0])


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise PolicyError('duplicate policy key')
    return result


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise PolicyError('nonfinite policy number')
    return value


def read_operator_catalog(source: OperatorPolicyFile, repository: str) -> PolicyCatalog:
    data = json.loads(source.read().decode('utf-8'), object_pairs_hook=_unique_pairs,
                      parse_float=_finite_number, parse_constant=_finite_number)
    if not isinstance(data, dict) or data.get('allowed_repositories') != [repository]:
        raise PolicyError('operator repository binding changed')
    catalog = PolicyCatalog.from_dict(data)
    if live_repository(catalog) != repository:
        raise PolicyError('operator profile binding changed')
    return catalog


def _glob_match(path: str, pattern: str) -> bool:
    if fnmatch.fnmatchcase(path, pattern):
        return True
    if pattern.endswith('/**'):
        prefix = pattern[:-3].rstrip('/')
        return path == prefix or path.startswith(prefix + '/')
    return False


def _validated_repo_relative(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyError(f'{label} must be a non-empty string')
    try:
        encoded = value.encode('utf-8', errors='strict')
    except UnicodeEncodeError as exc:
        raise PolicyError(f'{label} must be strict UTF-8') from exc
    if len(encoded) > _MAX_POLICY_PATH_BYTES:
        raise PolicyError(f'{label} exceeds the configured byte limit')
    if value.startswith('/') or re.match(r'^[A-Za-z]:/', value):
        raise PolicyError(f'{label} must be repository-relative')
    if any(part in {'', '.', '..'} for part in value.split('/')):
        raise PolicyError(f'{label} contains an unsafe path component')
    if any((ord(char) < 32 and char not in {'\t', '\n'}) or ord(char) == 127 for char in value):
        raise PolicyError(f'{label} contains an unsafe control character')
    return value


def _bounded_int(data: Mapping[str, Any], key: str, minimum: int, maximum: int) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise PolicyError(f'{key} must be an integer between {minimum} and {maximum}')
    return value
