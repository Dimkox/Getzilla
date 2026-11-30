"""Inert anonymous PR observations; native applicability belongs to the caller.

Only the closed locator is public input. A graph is neither a cost operand nor
authority: native Git/task custody and receipt publication remain separate.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
import time
from typing import NamedTuple

from . import github_metadata as metadata


class CostPRIntentError(ValueError):
    """The explicit current-invocation locator is invalid."""


class CostPRObservationError(ValueError):
    """A fixed outcome code without remote bodies or credential-bearing fields."""


@dataclass(frozen=True, slots=True)
class CostPRIntent:
    repository: str
    pull_number: int
    base_ref: str
    version: int = field(default=1, init=False)

    def __post_init__(self):
        try:
            metadata._url(self.repository, 'pull', self.pull_number)
        except metadata.MetadataUnavailable:
            raise CostPRIntentError('COST_PR_SELECTOR_INVALID') from None
        if type(self.base_ref) is not str or self.base_ref != 'main':
            raise CostPRIntentError('COST_PR_SELECTOR_INVALID')


class _Repository(NamedTuple):
    identifier: int
    name: str
    default_branch: str


class _Pull(NamedTuple):
    head_ref: str
    head_sha: str
    base_ref: str
    base_sha: str


@dataclass(frozen=True, slots=True)
class _ProviderGraph:
    repository_id: int
    repository: str
    pull_number: int
    default_branch: str
    head_ref: str
    head_sha: str
    base_ref: str
    base_sha: str
    head_tree: str
    base_tree: str
    expires_at: float


def _require(condition, code='COST_PR_GRAPH_INVALID'):
    if not condition:
        raise CostPRObservationError(code)


def _branch(value):
    _require(type(value) is str and re.fullmatch(r'[A-Za-z0-9_./-]{1,255}', value))
    _require('..' not in value and all(part and not part.startswith('.')
             and not part.endswith(('.', '.lock')) for part in value.split('/')))
    return value


def _sha(value):
    _require(type(value) is str and re.fullmatch(r'[0-9a-f]{40}', value))
    return value


def _repository(value, expected_name):
    _require(type(value) is dict)
    identifier, name = value.get('id'), value.get('full_name')
    _require(type(identifier) is int and 0 < identifier <= 9223372036854775807)
    try:
        metadata._url(name, 'repository', None)
    except metadata.MetadataUnavailable:
        raise CostPRObservationError('COST_PR_GRAPH_INVALID') from None
    _require(name.lower() == expected_name.lower(), 'COST_PR_SCOPE_MISMATCH')
    for flag in ('private', 'fork'):
        _require(type(value.get(flag)) is bool)
        _require(value[flag] is False, 'COST_PR_UNSUPPORTED')
    return _Repository(identifier, name.lower(), _branch(value.get('default_branch')))


def _pull(value, intent, repository):
    _require(type(value) is dict)
    _require(type(value.get('number')) is int and type(value.get('state')) is str
             and type(value.get('merged')) is bool)
    _require(value['number'] == intent.pull_number and value['state'] == 'open'
             and value['merged'] is False, 'COST_PR_SCOPE_MISMATCH')
    sides = []
    for name in ('head', 'base'):
        side = value.get(name)
        _require(type(side) is dict)
        _require(_repository(side.get('repo'), repository.name) == repository,
                 'COST_PR_SCOPE_MISMATCH')
        sides.extend((_branch(side.get('ref')), _sha(side.get('sha'))))
    result = _Pull(*sides)
    _require(result.base_ref == intent.base_ref, 'COST_PR_SCOPE_MISMATCH')
    return result


def _commit(value, requested_sha):
    _require(type(value) is dict and type(value.get('tree')) is dict)
    _require(_sha(value.get('sha')) == requested_sha, 'COST_PR_SCOPE_MISMATCH')
    return _sha(value['tree'].get('sha'))


def _observe_window(intent, *, head_sha, head_tree):
    """Observe one graph; expected candidate strings are not local custody proof."""
    if type(intent) is not CostPRIntent:
        raise CostPRIntentError('COST_PR_SELECTOR_INVALID')
    _require(os.name == 'posix', 'COST_PR_UNSUPPORTED')
    _sha(head_sha)
    _sha(head_tree)
    cutoff = time.monotonic() + 20

    def current():
        _require(time.monotonic() < cutoff, 'COST_PR_EXPIRED')

    def receive(operation, *arguments):
        current()
        value = operation(*arguments)
        current()
        return value

    try:
        current()
        client = metadata.AnonymousGitHubMetadata(intent.repository)
        repository = _repository(receive(client.repository), intent.repository)
        current()
        first = _pull(receive(client.pull, intent.pull_number), intent, repository)
        current()
        _require(first.head_sha == head_sha, 'COST_PR_CANDIDATE_MISMATCH')
        observed_head_tree = _commit(receive(client.commit, first.head_sha), first.head_sha)
        current()
        _require(observed_head_tree == head_tree, 'COST_PR_CANDIDATE_MISMATCH')
        base_tree = _commit(receive(client.commit, first.base_sha), first.base_sha)
        current()
        last = _pull(receive(client.pull, intent.pull_number), intent, repository)
        current()
        _require(last == first, 'COST_PR_CHANGED')
        graph = _ProviderGraph(repository.identifier, repository.name, intent.pull_number,
                               repository.default_branch, *first, observed_head_tree, base_tree, cutoff)
        current()
        return graph
    except metadata.MetadataUnavailable:
        raise CostPRObservationError('COST_PR_PROVIDER_UNAVAILABLE') from None
