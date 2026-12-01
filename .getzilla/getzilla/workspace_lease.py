"""One workspace lease, with optional native proof, inside the worker ledger.

Readers never repair authority. Writers hold the outer task transition and publish
one exact pending route before making its lease available to ordinary consumers.
"""
from __future__ import annotations

import copy
import hashlib
import re
import secrets
from contextlib import contextmanager

from . import continuity, native_owner, native_process, state
from .util import now_utc

KEY = 'workspace_lease'
MARKER = 'workspace_lease_required'
REQUIRED_FILE = 'workspace-lease-required.json'


def _required(root, *, anchor=None, private=True):
    path = state._runtime(root) / REQUIRED_FILE
    if not state._present(root, path, anchor, private=private):
        return None
    marker = state._route_document(root, path, limit=4096, anchor=anchor, private=private)
    if (set(marker) != {'version', 'generation'} or type(marker['version']) is not int or marker['version'] != 1
            or type(marker['generation']) is not str or not re.fullmatch(r'[0-9a-f]{32}', marker['generation'])):
        raise ValueError('invalid required workspace lease marker')
    return marker['generation']


def _ledger(root, *, anchor=None, private=True):
    path = state.agent_state_path(root)
    if not state._present(root, path, anchor, private=private):
        return {'active': {}, 'history': []}
    try:
        value = state._route_document(root, path, anchor=anchor, private=private)
        if not isinstance(value.get('active'), dict) or not isinstance(value.get('history'), list):
            raise ValueError('invalid worker ledger')
        return value
    except (OSError, ValueError, TypeError, KeyError) as error:
        raise ValueError('workspace lease ledger unavailable') from error


def _validate(root, lease, *, anchor=None):
    from .agent_lifecycle import _timestamp
    fields = {'version', 'generation', 'workspace', 'owner', 'epoch', 'route_id', 'logical_task_id',
              'heartbeat_at', 'startup_session', 'state', 'revision', 'pending'}
    if (not isinstance(lease, dict) or set(lease) != fields or type(lease['version']) is not int
            or lease['version'] != 1 or not isinstance(lease['generation'], str)
            or not re.fullmatch(r'[0-9a-f]{32}', lease['generation'])
            or lease['workspace'] != (anchor.workspace if anchor is not None else str(root.resolve()))
            or not isinstance(lease['owner'], dict) or set(lease['owner']) != {'name', 'process'}
            or lease['owner']['process'] is not None and not native_process._valid(lease['owner']['process'])
            or not isinstance(lease['owner']['name'], str) or not native_owner._NAME.fullmatch(lease['owner']['name'])
            or any(not continuity._integer(lease[key]) for key in ('epoch', 'revision'))
            or not isinstance(lease['route_id'], str) or not state._ROUTE_ID.fullmatch(lease['route_id'])
            or not continuity._identifier(lease['logical_task_id'])
            or not continuity._identifier(lease['startup_session'])
            or _timestamp(lease['heartbeat_at']) is None or lease['state'] not in {'owned', 'released'}):
        raise ValueError('invalid workspace lease')
    pending = lease['pending']
    if pending is not None:
        if (not isinstance(pending, dict)
                or set(pending) not in ({'operation_id', 'before_digest', 'target_digest', 'target'},
                                       {'operation_id', 'before_digest', 'target_digest', 'target', 'recovery'})
                or not continuity._identifier(pending['operation_id'])
                or pending['before_digest'] is not None and not continuity._hex(pending['before_digest'])
                or not continuity._hex(pending['target_digest'])
                or continuity.digest(pending['target']) != pending['target_digest']):
            raise ValueError('invalid pending workspace lease publication')
        continuity.validate_route(root, pending['target'], anchor=anchor)
        _matches(lease, pending['target'])
        if 'recovery' in pending:
            from .lease_recovery import validate
            validate(root, lease, anchor=anchor)


def load(root, *, anchor=None, private=True):
    ledger = _ledger(root, anchor=anchor, private=private)
    required = _required(root, anchor=anchor, private=private)
    if KEY not in ledger:
        if required is not None:
            raise ValueError('required workspace lease is missing')
        return None
    lease = ledger[KEY]
    _validate(root, lease, anchor=anchor)
    if required != lease['generation'] and not (required is None and lease['pending'] is not None):
        raise ValueError('required workspace lease marker is missing or changed')
    return lease


def _matches(lease, route):
    if (route.get(MARKER) != {'version': 1, 'generation': lease['generation']}
            or route.get('workspace') != lease['workspace'] or route.get('route_id') != lease['route_id']
            or route.get('logical_task_id') != lease['logical_task_id']
            or route.get('authority_epoch') != lease['epoch']):
        raise ValueError('workspace lease route or epoch changed')


def _current(lease, route):
    if lease is None:
        if MARKER in route:
            raise ValueError('required workspace lease is missing')
        return None
    _matches(lease, route)
    if lease['pending'] is not None or lease['state'] != 'owned':
        raise ValueError('workspace lease publication or release blocks writes')
    return lease


def require_current(root, route, *, anchor=None):
    """Fence a captured task generation without granting any caller authority."""
    return _current(load(root, anchor=anchor), route)


def require_owner(root, route, *, anchor=None):
    """Return whether native lease authority applies; never use session text as proof."""
    lease = require_current(root, route, anchor=anchor)
    if lease is None:
        return False
    if not _same_holder(lease, native_owner.observe(root)):
        raise ValueError(f"workspace owned by {lease['owner']['name']}; current holder proof required")
    return True


def initial_owner(root, anchor):
    """Admit only owner initialization before private runtime modes exist."""
    lease = load(root, anchor=anchor, private=False)
    if lease is None:
        return None
    route = state.canonical_route(root, lease['route_id'], anchor=anchor, private=False)
    _current(lease, route)
    if not _same_holder(lease, native_owner.observe(root)):
        raise ValueError(f"workspace owned by {lease['owner']['name']}; current holder proof required")
    return route


def selected(root, lease, *, anchor=None):
    route = state.canonical_route(root, lease['route_id'], anchor=anchor)
    require_owner(root, route, anchor=anchor)
    return route


def _replace(root, expected, lease):
    from .agent_lifecycle import _locked
    _validate(root, lease)
    with _locked(root):
        ledger = _ledger(root)
        if ledger.get(KEY) != expected:
            raise ValueError('workspace lease changed before publication')
        if expected and expected['pending'] is not None and 'recovery' in expected['pending']:
            raise ValueError('pending recovery is immutable until a replay executor exists')
        if lease['pending'] is not None and 'recovery' in lease['pending']:
            from .lease_recovery import admit
            admit(root, ledger, expected, lease)
        _write_lease(root, ledger, expected, lease)


def _write_lease(root, ledger, expected, lease):
    """CAS the existing ledger while its caller retains the agent lock."""
    if ledger.get(KEY) != expected:
        raise ValueError('workspace lease changed before publication')
    _validate(root, lease)
    recovery = expected and expected['pending'] and 'recovery' in expected['pending']
    if recovery:
        from .lease_recovery import remaining
        remaining(root, expected, ledger, complete=True)
        if (lease != {**expected, 'pending': None, 'revision': expected['revision'] + 1}
                or state.canonical_route(root, expected['route_id']) != expected['pending']['target']):
            raise ValueError('recovery completion does not match original target')
    ledger[KEY] = copy.deepcopy(lease)
    if recovery or lease['pending'] and 'recovery' in lease['pending']:
        from .lease_recovery import capacity
        capacity(ledger)
    state.durable_json(root, state.agent_state_path(root), ledger)


def _quiescent(root, route):
    from .execution import reap_block_reason
    continuity._ensure_idle(root)
    reason = reap_block_reason(root, route, workspace_wide=True)
    if reason:
        raise ValueError(reason)


def _plain_holder(session):
    # This label is diagnostic. The acquired lease and its current correlation
    # admit the holder; an unobserved process is never evidence of death.
    return {'name': 'codex-' + hashlib.sha256(session.encode('utf-8')).hexdigest()[:12], 'process': None}


def _same_holder(lease, observed):
    if lease['owner']['process'] is None:
        return observed is None and lease['startup_session'] == state.current_session()
    return observed == lease['owner']


def _available(lease, observed):
    if (not _same_holder(lease, observed) and lease['state'] != 'released'
            and (lease['owner']['process'] is None
                 or native_process.status(lease['owner']['process']) != 'absent')):
        raise ValueError(f"workspace owned by {lease['owner']['name']}; owner is live or unconfirmed")


@state.serialized_task
def _finish(root, lease):
    pending = lease['pending']
    if pending is None:
        return lease
    if 'recovery' in pending:
        from .lease_recovery import remaining
        remaining(root, lease, complete=True)
        before, target = pending['recovery']['before'], pending['target']
        if state.canonical_route(root, lease['route_id']) == before:
            state._commit_route(root, target, expected=before, lease_publication=True)
        else:
            with state.runtime_lock(root, 'route'), publication_guard(root, target, before):
                if state.canonical_route(root, lease['route_id']) != target:
                    raise ValueError('recovery canonical route changed before repair')
                state._publish_route_projections(root, target)
        return load(root)
    # The pending ledger already fences writes. Pin its generation before a
    # canonical route can make the lease authoritative, and never replace it.
    required = _required(root)
    if required is None:
        state.durable_json(root, state._runtime(root) / REQUIRED_FILE,
                           {'version': 1, 'generation': lease['generation']})
    elif required != lease['generation']:
        raise ValueError('required workspace lease generation changed')
    path = state._runtime(root) / 'routes' / f"{lease['route_id']}.json"
    actual = state.canonical_route(root, lease['route_id']) if state._present(root, path) else None
    digest = continuity.digest(actual) if actual is not None else None
    if digest == pending['before_digest']:
        state._commit_route(root, pending['target'], expected=actual, lease_publication=True)
    elif digest == pending['target_digest']:
        state._publish_route_projections(root, actual)
    else:
        raise ValueError('canonical route changed during workspace lease publication')
    finished = copy.deepcopy(lease)
    finished['pending'] = None
    finished['revision'] += 1
    _replace(root, lease, finished)
    return finished


def validate_publication(root, route, expected):
    lease = load(root)
    pending = lease and lease['pending']
    if pending and 'recovery' in pending:
        from .lease_recovery import remaining
        remaining(root, lease, complete=True)
    if (not pending or route != pending['target']
            or pending['before_digest'] != (continuity.digest(expected) if expected is not None else None)):
        raise ValueError('workspace lease publication does not match its durable intent')


@contextmanager
def publication_guard(root, route, expected):
    """Caller holds task then route; keep agents and executions through exact clear."""
    from .agent_lifecycle import _locked
    with _locked(root), state.runtime_lock(root, 'executions'):
        validate_publication(root, route, expected)
        lease = load(root)
        yield
        if 'recovery' in lease['pending']:
            _write_lease(root, _ledger(root), lease, {**lease, 'pending': None, 'revision': lease['revision'] + 1})


def _publish(root, prior, owner, route, expected, *, recovery=None):
    generation = prior['generation'] if prior else secrets.token_hex(16)
    legacy = expected is not None and not continuity.has_task_context(expected)
    epoch = 0 if legacy else max(prior['epoch'] if prior else -1, route['authority_epoch']) + 1
    target = continuity._changed(route) if expected is not None and not legacy else copy.deepcopy(route)
    target.update(authority_epoch=epoch, session_id=state.current_session())
    target[MARKER] = {'version': 1, 'generation': generation}
    target.pop('ended_session_binding', None)
    operation_id = secrets.token_hex(16)
    if expected is not None and not legacy:
        target['handoff'] = {'request_id': operation_id, 'from_session': route['session_id'],
                             'to_session': target['session_id'], 'from_epoch': route['authority_epoch'],
                             'from_revision': route['state_revision']}
    else:
        target.pop('handoff', None)
    target = state._prepare_route_transition(root, target, expected)
    lease = {'version': 1, 'generation': generation, 'workspace': str(root.resolve()),
             'owner': copy.deepcopy(owner), 'epoch': epoch, 'route_id': target['route_id'],
             'logical_task_id': target['logical_task_id'], 'heartbeat_at': now_utc(),
             'startup_session': state.current_session(), 'state': 'owned',
             'revision': prior['revision'] + 1 if prior else 0,
             'pending': {'operation_id': operation_id,
                         'before_digest': continuity.digest(expected) if expected is not None else None,
                         'target_digest': continuity.digest(target), 'target': target}}
    if recovery is not None:
        lease['pending']['recovery'] = copy.deepcopy(recovery)
    _replace(root, prior, lease)
    return lease if recovery is not None else _finish(root, lease)


def _initial_route(root):
    route = state.get_active_route(root, raise_on_torn_read=True)
    if route is None and state._present(root, state._session_pointer(root, state.current_session())):
        raise ValueError('workspace caller pointer authority unavailable')
    route = route or state.discovered_route(root, raise_on_torn_read=True)
    if route is None:
        if state.route_authority_present(root):
            raise ValueError('workspace task authority unavailable')
        return None
    canonical = state.canonical_route(root, route['route_id'])
    if canonical != route:
        raise ValueError('canonical route changed during workspace startup')
    return canonical


def _initial_package(root, route):
    state.open_change_binding(root)
    selected = state.get_active_change(root)
    if (selected or {}).get('change_id') != route.get('change_id'):
        raise ValueError('selected package conflicts with workspace task authority')
    if selected:
        document = state._route_document(root, root / selected['path'] / 'state.json')
        continuity.validate_package_state(document, route, selected['change_id'])


@state.serialized_task
def acquire(root):
    """Transfer eligible leases even when the incoming ordinary client is unobserved."""
    lease = load(root)
    owner = native_owner.observe(root)
    if not state.current_session():
        raise ValueError('workspace startup needs transport correlation')
    if lease is not None:
        _available(lease, owner)
        lease = _finish(root, lease)
        route = state.canonical_route(root, lease['route_id'])
        _matches(lease, route)
        if _same_holder(lease, owner) and lease['state'] == 'owned':
            heartbeat(root, startup=True)
            return True
        _quiescent(root, route)
        _publish(root, lease, owner or _plain_holder(state.current_session()), route, route)
        return True
    route = _initial_route(root)
    if route is None:
        _quiescent(root, None)
        return owner is not None
    if MARKER in route:
        raise ValueError('required workspace lease is missing')
    if continuity.has_task_context(route):
        from .session_takeover import _binding
        released = route.get('ended_session_binding') == _binding(route)
        if ('ended_session_binding' in route and not released
                or route['session_id'] != state.current_session() and not released):
            raise ValueError('workspace owner has no exact release or native death proof')
        if owner is None and not released:
            return False
        target = route
    else:
        if route.get('session_id') != state.current_session():
            raise ValueError('legacy workspace needs an identified matching owner')
        from .continuity_authoring import prepare_legacy_route
        target = prepare_legacy_route(root, route)
    _quiescent(root, route)
    _initial_package(root, target)
    _publish(root, None, owner or _plain_holder(state.current_session()), target, route)
    return True


@state.serialized_task
def heartbeat(root, *, startup=False):
    lease = load(root)
    if lease is None:
        return
    route = selected(root, lease)
    require_owner(root, route)
    updated = copy.deepcopy(lease)
    updated['heartbeat_at'] = now_utc()
    if startup:
        updated['startup_session'] = state.current_session()
    if updated != lease:
        updated['revision'] += 1
        _replace(root, lease, updated)


@state.serialized_task
def release(root):
    lease = load(root)
    if lease is None:
        route = state.discovered_route(root)
        if route and MARKER in route:
            raise ValueError('required workspace lease is missing')
        return False
    if lease['startup_session'] != state.current_session():
        return True
    if not _same_holder(lease, native_owner.observe(root)):
        raise ValueError('current holder proof required for workspace release')
    if lease['state'] == 'released' and lease['pending'] is None:
        return True
    route = selected(root, lease)
    _quiescent(root, route)
    updated = copy.deepcopy(lease)
    updated.update(state='released', revision=lease['revision'] + 1, heartbeat_at=now_utc())
    _replace(root, lease, updated)
    return True


def select_route(root, route, existing):
    """Called under set_active_route's transition after its package and idle guards."""
    lease = load(root)
    owner = native_owner.observe(root)
    if lease is None and owner is None:
        return False
    previous = selected(root, lease) if lease else None
    if existing is not None:
        require_owner(root, existing)
        state._publish_route_projections(root, existing)
    else:
        _quiescent(root, previous)
        _publish(root, lease, owner or _plain_holder(state.current_session()), route, None)
    return True
