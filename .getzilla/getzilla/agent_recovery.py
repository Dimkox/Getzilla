"""Explicit native observations and recovery of exact local worker generations."""
from __future__ import annotations

import copy
import os
import secrets

from . import agent_lifecycle as lifecycle, continuity, native_process, state


def _scope(root, route, record):
    return {'version': 1, 'session_id': route['session_id'], 'route_id': route['route_id'],
            'task_id': continuity.task_identity(route), 'workspace': str(root.resolve()),
            'authority_epoch': route['authority_epoch'], 'generation': record['generation']}


def _binding_matches(root, route, record):
    binding = record.get('native_binding')
    scope = _scope(root, route, record)
    return (type(binding) is dict and set(binding) == set(scope) | {'observation_id', 'owner', 'worker'}
            and all(type(binding[key]) is type(value) and binding[key] == value for key, value in scope.items())
            and isinstance(binding['observation_id'], str)
            and lifecycle.IDENTITY.fullmatch(binding['observation_id'])
            and binding['observation_id'] != 'unknown'
            and native_process._valid(binding['owner']) and native_process._valid(binding['worker']))


def _ledger(root):
    continuity._active_workers(root)
    return state._route_document(root, state.agent_state_path(root))


def retired_tokens(ledger):
    """Diagnostic history cannot replace the strict authoritative generation fence."""
    retired = ledger.get('retired_generations', [])
    if (type(retired) is not list or len(retired) > 1024
            or any(not isinstance(value, str) or not lifecycle.IDENTITY.fullmatch(value) for value in retired)
            or len(set(retired)) != len(retired)):
        raise ValueError('generation-fences-unavailable')
    return set(retired)


def assert_generation_available(ledger, generation):
    """Abandoned tokens remain fenced even after diagnostic history expires."""
    if generation in retired_tokens(ledger):
        raise ValueError('generation-fenced')


def _save(root, ledger, agent_id, record, event, current):
    ledger['history'].append({**copy.deepcopy(record), 'event': event, 'agent_id': agent_id,
                              'at': current.isoformat(timespec='seconds')})
    ledger['history'] = ledger['history'][-200:]
    if 'recovery' in ((ledger.get('workspace_lease') or {}).get('pending') or {}):
        from .lease_recovery import capacity
        capacity(ledger)
    state.durable_json(root, state.agent_state_path(root), ledger)
    return copy.deepcopy(record)


@state.serialized_task
def bind_native(root, agent_id, generation, route_id, task_id, *, owner_pid, worker_pid,
                observation_id, now=None):
    """A controller records its real logical-instance/process correspondence."""
    agent_id, observation_id = lifecycle._identity(agent_id), lifecycle._identity(observation_id)
    current = lifecycle._now(now)
    route = lifecycle._owned_route(root)
    with lifecycle._locked(root):
        ledger = _ledger(root)
        record = ledger['active'].get(agent_id)
        if not isinstance(record, dict):
            raise ValueError('agent-not-active')
        lifecycle._matching(root, record, generation, route_id, task_id)
        binding = record.get('native_binding')
        if isinstance(binding, dict) and binding.get('generation') == generation:
            if (_binding_matches(root, route, record) and binding['owner']['pid'] == owner_pid
                    and binding['worker']['pid'] == worker_pid and binding['observation_id'] == observation_id):
                return copy.deepcopy(record)
            raise ValueError('native-binding-immutable')
        if record['lifecycle'] != 'running':
            raise ValueError('native-binding-requires-running-instance')
        if any(type(pid) is not int or not 0 < pid < 2**31 or pid == os.getpid() for pid in (owner_pid, worker_pid)):
            raise ValueError('native-instance-pid-required')
        observed = lifecycle._timestamp(record.get('last_heartbeat_at'))
        if observed is None or current < observed:
            raise ValueError('native-binding-time-unavailable')
        binding = {**_scope(root, route, record), 'observation_id': observation_id,
                   'owner': native_process.capture(owner_pid), 'worker': native_process.capture(worker_pid)}
        if any(native_process.status(binding[key]) != 'live' for key in ('owner', 'worker')):
            raise ValueError('native-instance-not-live')
        record['native_binding'] = binding
        return _save(root, ledger, agent_id, record, 'native-bind', current)


def reap_block_reason(root, record, *, heartbeat_seconds=180, now=None, workspace_wide=False):
    """Eligibility is an observation; reap rechecks it while holding the locks."""
    try:
        current = lifecycle._now(now)
        budget = 3 * lifecycle._seconds(heartbeat_seconds)
        route = state.canonical_route(root, record['route_id'])
        if (record.get('workspace') != str(root.resolve())
                or record.get('task_id') != continuity.task_identity(route)
                or type(record.get('authority_epoch')) is not int
                or record['authority_epoch'] != route['authority_epoch']
                or type(record.get('generation_number')) is not int
                or not 1 <= record['generation_number'] < 2**53 - 1):
            return 'worker-authority-mismatch'
        started = lifecycle._timestamp(record.get('started_at'))
        heartbeat = lifecycle._timestamp(record.get('last_heartbeat_at'))
        if started is None or heartbeat is None or not started <= heartbeat <= current:
            return 'heartbeat-unavailable'
        if (current - heartbeat).total_seconds() <= budget:
            return 'heartbeat-lease-current'
        if not _binding_matches(root, route, record):
            return 'native-binding-unavailable'
        for role in ('owner', 'worker'):
            observed = native_process.status(record['native_binding'][role])
            if observed != 'absent':
                return role + ('-live' if observed == 'live' else '-unconfirmed')
        from .execution import reap_block_reason as execution_block_reason
        return execution_block_reason(root, route, workspace_wide=workspace_wide)
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return 'recovery-observation-unavailable'


@state.serialized_task
def reap(root, agent_id, generation, route_id, task_id, *, heartbeat_seconds=180, now=None,
         expected_record=None, expected_lease=None, workspace_wide=False):
    """Archive only a proven absent native generation; never adopt its session."""
    for value in (agent_id, generation, route_id, task_id):
        lifecycle._identity(value)
    if not state.current_session():
        raise ValueError('identified-recovery-caller-required')
    current = lifecycle._now(now)
    with lifecycle._locked(root), state.runtime_lock(root, 'executions'):
        ledger = _ledger(root)
        record = ledger['active'].get(agent_id)
        if expected_record is not None and record != expected_record:
            raise ValueError('recovery original worker changed')
        if expected_lease is not None:
            from .lease_recovery import remaining
            remaining(root, expected_lease, ledger)
        if (not isinstance(record, dict) or
                [record.get(key) for key in ('generation', 'route_id', 'task_id')] != [generation, route_id, task_id]):
            raise ValueError('stale-or-mismatched-instance')
        assert_generation_available(ledger, generation)
        reason = reap_block_reason(root, record, heartbeat_seconds=heartbeat_seconds, now=current,
                                   workspace_wide=workspace_wide)
        if reason:
            raise ValueError(reason)
        retired = ledger.setdefault('retired_generations', [])
        if len(retired) >= 1024:
            raise ValueError('generation-fence-capacity-exceeded')
        fenced = secrets.token_hex(16)
        assert_generation_available(ledger, fenced)
        if fenced == generation:
            raise ValueError('generation-fence-collision')
        retired.append(generation)
        record.update(lifecycle='abandoned', abandoned_generation=generation, generation=fenced,
                      generation_number=record['generation_number'] + 1)
        del ledger['active'][agent_id]
        return _save(root, ledger, agent_id, record, 'abandoned', current)
