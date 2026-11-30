"""Private native custody for one invocation; no verifier path consumes this yet."""
from contextlib import contextmanager
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import threading
from time import monotonic

from . import continuity, cost_pr_observer, git_ranges, native_owner, state, verification_plan
from .architecture_diff import _GitOperation, run_git_bounded
from .trace_storage import native_root


class CostPRBindingError(ValueError):
    """The current invocation cannot qualify its native comparison."""


def _require(condition, code='COST_PR_NATIVE_CHANGED'):
    if not condition:
        raise CostPRBindingError(code)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


class _CostPRRun:
    def __init__(self, root, intent, *, mode, profiles):
        _require(type(intent) is cost_pr_observer.CostPRIntent, 'COST_PR_SELECTOR_INVALID')
        _require(type(mode) is str and mode in {'pr', 'release'}, 'COST_PR_SELECTOR_INVALID')
        _require(profiles is None or type(profiles) in {list, tuple}
                 and all(type(item) is str for item in profiles), 'COST_PR_SELECTOR_INVALID')
        self._root, self._intent, self._mode = Path(os.path.abspath(root)), intent, mode
        self._profiles = None if profiles is None else tuple(profiles)
        self._owner = os.getpid(), threading.get_ident()
        self._state, self._active = 'NEW', None
        self._binding = self._facts = self._comparison = None

    def _early(self):
        return self._phase('EARLY', 'NEW', 'BETWEEN')

    def _final(self):
        return self._phase('FINAL', 'BETWEEN', 'CLOSED')

    @contextmanager
    def _phase(self, phase, expected, following):
        try:
            _require(self._state == expected, 'COST_PR_PHASE_INVALID')
            self._state = phase  # Acquisition failure consumes this attempt too.
            _require(self._owner == (os.getpid(), threading.get_ident()), 'COST_PR_OWNER_CHANGED')
            _require(os.name == 'posix', 'COST_PR_UNSUPPORTED')
            with native_root(self._root) as anchor:
                with _GitOperation(self._root, native_anchor=anchor, _budget_seconds=20) as scope:
                    window = _CostPRWindow(self, anchor, scope, phase)
                    self._active = window
                    captured = window._capture()
                    if phase == 'EARLY':
                        self._binding = captured
                    _require(captured == self._binding)
                    source = json.loads(captured)['source']
                    window._graph = cost_pr_observer._observe_window(
                        self._intent, head_sha=source['head'], head_tree=source['tree'])
                    window._tick()
                    facts = asdict(window._graph)
                    del facts['expires_at']  # Deadlines belong to their own original window.
                    comparison = window._derive()
                    if phase == 'EARLY':
                        self._facts, self._comparison = _canonical(facts), comparison
                    _require(_canonical(facts) == self._facts and comparison == self._comparison,
                             'COST_PR_PROVIDER_CHANGED')
                    window._check()
                    yield window
                    window._check()
                    _require(phase != 'EARLY' or window._accepted, 'COST_PR_EARLY_UNACCEPTED')
                # Scope teardown can fail or consume the remaining usable time.
                anchor.check_cwd()
            _require(monotonic() < window._graph.expires_at
                     and monotonic() < scope._deadline, 'COST_PR_EXPIRED')
            self._state = following
        except BaseException:
            self._state = 'FAILED'
            raise
        finally:
            self._active = None


class _CostPRWindow:
    def __init__(self, run, anchor, scope, phase):
        self._run, self._anchor, self._scope, self._phase = run, anchor, scope, phase
        self._graph, self._accepted = None, False

    def _tick(self):
        run = self._run
        _require(run._active is self and run._state == self._phase, 'COST_PR_PHASE_INVALID')
        _require(run._owner == (os.getpid(), threading.get_ident()), 'COST_PR_OWNER_CHANGED')
        self._anchor.check_cwd()
        self._scope.check(run._root)
        if self._graph is not None:
            _require(monotonic() < self._graph.expires_at, 'COST_PR_EXPIRED')

    def _git(self, *arguments):
        self._tick()
        result = run_git_bounded(self._run._root, list(arguments), limit=512, _scope=self._scope)
        self._tick()
        _require(result is not None, 'COST_PR_GIT_UNAVAILABLE')
        return result.decode('ascii').strip()

    def _capture(self):
        self._tick()
        _require(self._git('rev-parse', '--show-object-format') == 'sha1'
                 and self._git('rev-parse', '--is-shallow-repository') == 'false',
                 'COST_PR_GIT_UNSUPPORTED')
        run = self._run
        route = state.require_route_owner(run._root, anchor=self._anchor)
        controller = native_owner.observe(run._root)
        _require(continuity.has_task_context(route) and route.get('workspace_lease_required')
                 and controller is not None, 'COST_PR_OWNER_UNAVAILABLE')
        context = continuity.context_binding(run._root, route, anchor=self._anchor)
        _require(not continuity.scope_gaps(run._root, route, anchor=self._anchor))
        pair = self._git('rev-parse', 'HEAD', 'HEAD^{tree}').splitlines()
        _require(len(pair) == 2 and all(re.fullmatch('[0-9a-f]{40}', item) for item in pair))
        ranges = git_ranges._git_range_selection(run._root, route, run._mode)
        profiles = None if run._profiles is None else list(run._profiles)
        plan = verification_plan.current_required_plan(run._root, mode=run._mode, profiles=profiles)
        source = plan['binding']['source']
        _require([source['head'], source['tree']] == pair and plan['binding']['context'] == context)
        _require(not ranges.findings and plan['binding']['inventory']['complete'])
        _require(continuity.context_binding(run._root, route, anchor=self._anchor) == context)
        value = {'root': self._anchor.workspace, 'root_identity': self._anchor.identity,
                 'owner': run._owner, 'controller': controller,
                 'session': state.current_session(), 'context': context,
                 'route': {key: route.get(key) for key in (
                     'route_id', 'logical_task_id', 'authority_epoch', 'session_id', 'task',
                     'base_commit', 'base_fingerprint', 'change_id', 'workspace_lease_required',
                     'review_plan', 'review_agents', 'required_evidence', 'write_agent')},
                 'source': source, 'ranges': asdict(ranges), 'plan': plan}
        self._tick()
        return _canonical(value)

    def _derive(self):
        graph, run = self._graph, self._run
        for commit, tree in ((graph.head_sha, graph.head_tree), (graph.base_sha, graph.base_tree)):
            _require(self._git('cat-file', '-t', commit) == 'commit'
                     and self._git('rev-parse', commit + '^{tree}') == tree
                     and self._git('cat-file', '-t', tree) == 'tree', 'COST_PR_OBJECT_MISMATCH')
        bases = self._git('merge-base', '--all', graph.head_sha, graph.base_sha).splitlines()
        _require(len(bases) == 1 and re.fullmatch('[0-9a-f]{40}', bases[0]), 'COST_PR_BASE_UNAVAILABLE')
        comparison, witness = bases[0], None
        route = state.require_route_owner(run._root, anchor=self._anchor)
        if comparison == graph.head_sha:
            selected = git_ranges._qualified_architecture_comparison(run._root, route, graph.head_sha)
            self._tick()
            _require(selected is not None and selected.comparison_base_sha != graph.head_sha,
                     'COST_PR_WITNESS_UNAVAILABLE')
            comparison, witness = selected.comparison_base_sha, asdict(selected)
        original = route.get('base_commit')
        _require(type(original) is str and re.fullmatch('[0-9a-f]{40}', original))
        for ancestor, descendant in ((original, graph.head_sha), (original, comparison),
                                     (comparison, graph.head_sha)):
            _require(self._git('merge-base', '--is-ancestor', ancestor, descendant) == '',
                     'COST_PR_BASE_UNAVAILABLE')
        return _canonical({'base': comparison, 'witness': witness})

    def _check(self):
        try:
            self._tick()
            _require(self._capture() == self._run._binding)
            _require(self._derive() == self._run._comparison)
            self._tick()
        except BaseException:
            self._run._state = 'FAILED'
            raise

    def _accept_early(self):
        try:
            self._check()
            _require(self._phase == 'EARLY' and not self._accepted, 'COST_PR_PHASE_INVALID')
            self._accepted = True
        except BaseException:
            self._run._state = 'FAILED'
            raise

    @property
    def comparison_base(self):
        self._check()
        return json.loads(self._run._comparison)['base']

    @property
    def binding(self):
        self._check()
        return json.loads(self._run._binding)
