"""Immutable recovery proof and explicit replay; startup does not invoke recovery."""
from __future__ import annotations

import copy
import json

from . import agent_lifecycle, agent_recovery, continuity, native_owner, native_process, state, workspace_lease


def validate(root, lease, *, anchor=None):
    """Check persisted original proof without treating its digest as authority."""
    try:
        pending = lease['pending']
        proof = pending['recovery']
        if (type(proof) is not dict or set(proof) != {'version', 'predecessor', 'before', 'workers', 'digest'}
                or type(proof['version']) is not int or proof['version'] != 1
                or not continuity._hex(proof['digest'])
                or continuity.digest({k: v for k, v in proof.items() if k != 'digest'}) != proof['digest']):
            raise ValueError('invalid envelope')
        prior, before, workers = proof['predecessor'], proof['before'], proof['workers']
        if (type(prior) is not dict or prior['pending'] is not None or prior['owner']['process'] is None):
            raise ValueError('original native lease proof required')
        workspace_lease._validate(root, prior, anchor=anchor)
        continuity.validate_route(root, before, anchor=anchor)
        workspace_lease._matches(prior, before)
        target = pending['target']
        changed = {'authority_epoch', 'session_id', 'state_revision', 'updated_at', 'handoff', 'ended_session_binding'}
        if (any(lease[key] != prior[key] for key in ('generation', 'workspace', 'route_id', 'logical_task_id'))
                or lease['epoch'] != prior['epoch'] + 1 or lease['revision'] != prior['revision'] + 1
                or lease['state'] != 'owned' or lease['startup_session'] != target['session_id']
                or pending['before_digest'] != continuity.digest(before)
                or target['state_revision'] != before['state_revision'] + 1
                or {k: v for k, v in target.items() if k not in changed}
                != {k: v for k, v in before.items() if k not in changed}
                or target.get('handoff') != {'request_id': pending['operation_id'], 'from_session': before['session_id'],
                    'to_session': target['session_id'], 'from_epoch': before['authority_epoch'],
                    'from_revision': before['state_revision']}):
            raise ValueError('predecessor or target scope mismatch')
        if type(workers) is not dict or not 1 <= len(workers) <= 1024:
            raise ValueError('original workers required')
        tokens = set()
        for identifier, record in workers.items():
            agent_lifecycle._identity(identifier)
            if (type(record) is not dict or record.get('workspace') != prior['workspace']
                    or record.get('route_id') != prior['route_id']
                    or record.get('task_id') != continuity.task_identity(before)
                    or type(record.get('authority_epoch')) is not int or record['authority_epoch'] != prior['epoch']
                    or record.get('lifecycle') not in {'running', 'interrupt-requested', 'interrupted'}
                    or type(record.get('generation_number')) is not int
                    or not 1 <= record['generation_number'] < 2**53 - 1
                    or not agent_recovery._binding_matches(root, before, record)
                    or record['native_binding']['owner'] != prior['owner']['process']):
                raise ValueError('original worker binding mismatch')
            token = agent_lifecycle._identity(record['generation'])
            agent_lifecycle._identity(record['agent_type'])
            started, heartbeat = (agent_lifecycle._timestamp(record.get(key))
                                  for key in ('started_at', 'last_heartbeat_at'))
            if started is None or heartbeat is None or started > heartbeat:
                raise ValueError('original heartbeat proof unavailable')
            if token in tokens:
                raise ValueError('duplicate original generation')
            tokens.add(token)
    except (ValueError, KeyError, TypeError, OverflowError) as error:
        raise ValueError('invalid recovery proof: ' + str(error)) from error


def admit(root, ledger, expected, lease):
    """Recheck the whole expected set under the existing agent lock, before write."""
    proof = lease['pending']['recovery']
    if expected != proof['predecessor'] or workspace_lease.load(root) != expected:
        raise ValueError('recovery predecessor changed')
    if ledger['active'] != proof['workers']:
        raise ValueError('recovery workers changed before publication')
    if state.canonical_route(root, lease['route_id']) != proof['before']:
        raise ValueError('recovery canonical route changed')
    if (lease['startup_session'] != state.current_session()
            or not workspace_lease._same_holder(lease, native_owner.observe(root))):
        raise ValueError('recovery incoming holder proof unavailable')
    tokens = [record['generation'] for record in proof['workers'].values()]
    for token in tokens:
        agent_recovery.assert_generation_available(ledger, token)
    if len(ledger.get('retired_generations', [])) + len(tokens) > 1024:
        raise ValueError('generation-fence-capacity-exceeded')
    capacity({**ledger, workspace_lease.KEY: lease})
    if native_process.status(proof['predecessor']['owner']['process']) != 'absent':
        raise ValueError('recovery predecessor owner absence unconfirmed')
    from .execution import reap_block_reason
    with state.runtime_lock(root, 'executions'):
        reason = reap_block_reason(root, proof['before'], workspace_wide=True)
        if reason:
            raise ValueError(reason)
        now = agent_lifecycle._now(None)
        for record in proof['workers'].values():
            reason = agent_recovery.reap_block_reason(root, record, now=now)
            if reason:
                raise ValueError(reason)


@state.serialized_task
def prepare(root, predecessor, before, workers):
    """Stage exact original proof only; no normal startup caller invokes this API."""
    if not isinstance(predecessor, dict) or workspace_lease.load(root) != predecessor:
        raise ValueError('recovery predecessor changed or unavailable')
    if not state.current_session():
        raise ValueError('recovery needs identified startup correlation')
    proof = copy.deepcopy({'version': 1, 'predecessor': predecessor, 'before': before, 'workers': workers})
    proof['digest'] = continuity.digest(proof)
    owner = native_owner.observe(root) or workspace_lease._plain_holder(state.current_session())
    return workspace_lease._publish(root, predecessor, owner, before, before, recovery=proof)


def capacity(ledger):
    """Check the exact durable representation, including proof and retained history."""
    agent_recovery.retired_tokens(ledger)
    raw = (json.dumps(ledger, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')
    if len(raw) > 1_048_576:
        raise ValueError('recovery complete ledger size exceeds readable capacity')


def remaining(root, lease, ledger=None, *, complete=False):
    """Observe original obligations; callers hold locks across any resulting effect."""
    ledger = agent_recovery._ledger(root) if ledger is None else ledger
    if ledger.get(workspace_lease.KEY) != lease or workspace_lease.load(root) != lease:
        raise ValueError('recovery pending lease changed')
    if workspace_lease._required(root) != lease['generation']:
        raise ValueError('recovery required workspace lease marker is missing or changed')
    if not state.current_session():
        raise ValueError('recovery needs identified startup correlation')
    workspace_lease._available(lease, native_owner.observe(root))
    pending = lease['pending']
    proof, active = pending['recovery'], ledger['active']
    canonical = state.canonical_route(root, lease['route_id'])
    if canonical not in (proof['before'], pending['target']):
        raise ValueError('recovery canonical route changed')
    workspace_lease._initial_package(root, proof['before'])
    retired = agent_recovery.retired_tokens(ledger)
    if active.keys() - proof['workers'].keys():
        raise ValueError('recovery has additional workers')
    todo = {}
    for identifier, original in proof['workers'].items():
        record, fenced = active.get(identifier), original['generation'] in retired
        if record is None and fenced:
            continue
        if record != original or fenced:
            raise ValueError('recovery original worker changed or fence missing')
        todo[identifier] = original
    if todo and (complete or canonical == pending['target']):
        raise ValueError('recovery original workers remain incomplete')
    if len(retired) + len(todo) > 1024:
        raise ValueError('generation-fence-capacity-exceeded')
    capacity(ledger)
    if native_process.status(proof['predecessor']['owner']['process']) != 'absent':
        raise ValueError('recovery predecessor owner absence unconfirmed')
    now = agent_lifecycle._now(None)
    for record in proof['workers'].values():
        heartbeat = agent_lifecycle._timestamp(record['last_heartbeat_at'])
        if heartbeat > now or (now - heartbeat).total_seconds() <= 540:
            raise ValueError('recovery heartbeat not stale or observation unavailable')
        if any(native_process.status(record['native_binding'][role]) != 'absent' for role in ('owner', 'worker')):
            raise ValueError('recovery original native absence unconfirmed')
    from .execution import reap_block_reason
    reason = reap_block_reason(root, canonical, workspace_wide=True)
    if reason:
        raise ValueError(reason)
    return todo


@state.serialized_task
def replay(root, expected_lease):
    """Reap exact saved originals, then complete the one existing durable target."""
    for identifier, record in remaining(root, expected_lease).items():
        agent_recovery.reap(root, identifier, record['generation'], record['route_id'], record['task_id'],
                            expected_record=record, expected_lease=expected_lease, workspace_wide=True)
    return workspace_lease._finish(root, expected_lease)
