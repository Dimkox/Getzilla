"""Immutable native child enrollment in the existing worker ledger.

Entries remain tombstones after stop or resume. No reader refreshes a native
instance from the current worker, and exhausting the bound refuses new starts.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import continuity, state, workspace_lease

KEY = 'native_hook_bindings'
REQUIRED = 'native_hook_bindings_required'
MAX_BINDINGS = 512
MAX_BYTES = 262144
HARNESSES = {'qwen', 'claude', 'codex', 'gemini', 'copilot', 'grok'}
_IDENTIFIER = re.compile(r'[A-Za-z0-9_.:/-]{1,128}\Z')
_FIELDS = {'harness', 'session_id', 'agent_id', 'workspace', 'lease_generation',
           'authority_epoch', 'route_id', 'task_id', 'generation'}


def _field(payload, names, pattern=_IDENTIFIER, *, optional=False):
    values = [payload[name] for name in names if name in payload]
    if not values and optional:
        return None
    if (not values or any(type(value) is not str or not pattern.fullmatch(value)
                          or value in {'unknown', 'manual'} for value in values)
            or any(value != values[0] for value in values[1:])):
        raise ValueError('native-child-identity-unavailable')
    return values[0]


def _identity(payload):
    child = _field(payload, ('agent_id', 'agentId', 'subagent_id', 'subagentId'))
    session = _field(payload, ('session_id', 'sessionId'), state._SESSION_ID)
    _field(payload, ('agent_type', 'agentType', 'subagent_type', 'subagentType'), optional=True)
    generation = _field(payload, ('generation', 'agent_generation', 'agentGeneration'), optional=True)
    return child, session, generation


def instance(harness, payload):
    """The adapter supplies the harness; payload fields cannot select it."""
    if type(harness) is not str or harness not in HARNESSES:
        raise ValueError('native-child-harness-unavailable')
    child, session, _ = _identity(payload)
    return harness, session, child


def _key(native_instance):
    return hashlib.sha256(json.dumps(native_instance, separators=(',', ':')).encode()).hexdigest()


def _entries(root, ledger):
    if KEY not in ledger:
        if REQUIRED in ledger:
            raise ValueError('required-native-child-enrollment-missing')
        return {}
    envelope = ledger[KEY]
    if (type(ledger.get(REQUIRED)) is not int or ledger[REQUIRED] < 1
            or type(envelope) is not dict or set(envelope) != {'version', 'entries'}
            or type(envelope['version']) is not int or envelope['version'] != 1
            or type(envelope['entries']) is not dict or len(envelope['entries']) > MAX_BINDINGS
            or len(envelope['entries']) != ledger[REQUIRED]
            or len(json.dumps(envelope, ensure_ascii=False).encode('utf-8')) > MAX_BYTES):
        raise ValueError('native-child-enrollment-unavailable')
    for key, entry in envelope['entries'].items():
        if (type(entry) is not dict or set(entry) != _FIELDS or entry['workspace'] != str(root.resolve())
                or type(entry['lease_generation']) is not str
                or not re.fullmatch(r'[0-9a-f]{32}', entry['lease_generation'])
                or not continuity._integer(entry['authority_epoch'])
                or any(not continuity._identifier(entry[field]) for field in ('route_id', 'task_id', 'generation'))
                or _key(instance(entry['harness'], entry)) != key):
            raise ValueError('native-child-enrollment-unavailable')
    return envelope['entries']


def enroll(root, ledger, route, record, native_instance):
    """Called only inside start_agent's task/agent locks and single durable save."""
    if type(native_instance) is not tuple or len(native_instance) != 3:
        raise ValueError('invalid-native-child-instance')
    harness, session, child = native_instance
    if instance(harness, {'session_id': session, 'agent_id': child}) != native_instance:
        raise ValueError('invalid-native-child-instance')
    lease = workspace_lease.require_current(root, route)
    if lease is None or session != state.current_session():
        raise ValueError('native-child-lease-unavailable')
    entries = _entries(root, ledger)
    key = _key(native_instance)
    if key in entries or len(entries) >= MAX_BINDINGS:
        raise ValueError('native-child-instance-used-or-capacity-exhausted')
    entries = {**entries, key: {
        'harness': harness, 'session_id': session, 'agent_id': child,
        'workspace': record['workspace'], 'lease_generation': lease['generation'],
        **{field: record[field] for field in ('authority_epoch', 'route_id', 'task_id', 'generation')},
    }}
    ledger[KEY] = {'version': 1, 'entries': entries}
    ledger[REQUIRED] = len(entries)
    _entries(root, ledger)
    record['native_instance'] = key


@state.serialized_task
def resolve(root, harness, payload, *, generation=None, child=False):
    """Resolve a fixed issued token; ordinary lifecycle checks still admit it."""
    lease = workspace_lease.load(root)
    if lease is None or not child:
        return generation
    agent, session, supplied = _identity(payload)
    route = state.require_route_owner(root)
    ledger = workspace_lease._ledger(root)
    entries = _entries(root, ledger)
    record = ledger['active'].get(agent)
    if not isinstance(record, dict) or record.get('lifecycle') != 'running':
        raise ValueError('native-child-worker-unavailable')
    key = _key((harness, session, agent)) if harness in HARNESSES else None
    binding = entries.get(key)
    if binding is not None or 'native_instance' in record:
        if (binding is None or record.get('native_instance') != key
                or binding['lease_generation'] != lease['generation']
                or binding['authority_epoch'] != lease['epoch']
                or binding['route_id'] != route['route_id']
                or binding['task_id'] != continuity.task_identity(route)
                or supplied is not None and supplied != binding['generation']):
            raise ValueError('stale-native-child-instance')
        supplied = binding['generation']
    if supplied is None:
        raise ValueError('explicit-worker-generation-required')
    from .agent_lifecycle import _matching
    _matching(root, record, supplied, record['route_id'], record['task_id'])
    return supplied
