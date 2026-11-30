"""Local, generation-fenced observations; native harness control belongs to the caller."""
from __future__ import annotations

import copy
import errno
import hashlib
import os
import re
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import fsx
from .state import agent_state_path, get_active_route, get_agent_state, runtime_lock, serialized_task, route_authority_present
from .state import durable_json
from .util import runtime_dir

ACTIVITIES = {'idle', 'tool', 'polling', 'waiting', 'test', 'analysis', 'io', 'model'}
CHECKPOINTS = {'contract', 'evidence', 'implementation', 'test-result', 'review-result', 'handoff'}
RESULTS = {'completed', 'failed', 'cancelled'}
IDENTITY = re.compile(r'[A-Za-z0-9_.:/-]{1,128}\Z')
TASK_SOURCE_IDENTITY = re.compile(r'[\w.:/-]{1,128}\Z')


def _lock_contended(exc: OSError) -> bool:
    """A non-blocking lock attempt failed only because another holder has it."""
    if isinstance(exc, BlockingIOError):
        return True
    # msvcrt.locking(LK_NBLCK) reports a held region as EACCES or EDEADLOCK.
    return fsx.WINDOWS and exc.errno in {errno.EACCES, errno.EDEADLK}


@contextmanager
def _locked(root: Path):
    # A stable kernel lock closes the PID-file create/write and stale-unlink
    # races between simultaneous lifecycle callers; retain the legacy lock too.
    descriptor = os.open(runtime_dir(root) / '.agents.guard', os.O_CREAT | os.O_RDWR | fsx.O_BINARY | fsx.O_NOINHERIT, 0o600)
    deadline = time.monotonic() + 5
    locked = False
    try:
        while True:
            try:
                fsx.lock_file(descriptor, exclusive=True, blocking=False)
                locked = True
                break
            except OSError as exc:
                if not _lock_contended(exc):
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError('agent-lock-timeout')
                time.sleep(0.05)
        with runtime_lock(root, 'agents'):
            yield
    finally:
        if locked and fsx.WINDOWS:
            # Closing releases a POSIX flock at once; Windows documents byte-range
            # locks left at close as released only "eventually".
            try:
                fsx.unlock_file(descriptor)
            except OSError:
                pass
        os.close(descriptor)


def _identity(value: str) -> str:
    if not isinstance(value, str) or not IDENTITY.fullmatch(value) or value == 'unknown':
        raise ValueError('invalid-identity')
    return value


def _task_identity(value: Any) -> str:
    # Change slugs deliberately preserve Cyrillic; diagnostics keep an opaque
    # ASCII binding without admitting free-text, controls or oversized sources.
    if not isinstance(value, str) or not TASK_SOURCE_IDENTITY.fullmatch(value) or value == 'unknown':
        raise ValueError('invalid-task-identity-source')
    return _identity(value) if value.isascii() else 'task:' + hashlib.sha256(value.encode('utf-8')).hexdigest()


def _now(value: datetime | None) -> datetime:
    current = value or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError('timezone-required')
    return current.astimezone(timezone.utc)


def _timestamp(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else None
        return parsed.astimezone(timezone.utc) if parsed and parsed.tzinfo else None
    except (ValueError, OverflowError):
        return None


def _seconds(value: int, maximum: int = 86400) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ValueError('invalid-budget')
    return value


def _save(root: Path, state: dict, event: str, agent_id: str, record: dict, now: datetime) -> dict:
    state.setdefault('history', []).append({
        'event': event, 'agent_id': agent_id, 'agent_type': record['agent_type'],
        'generation': record.get('generation'), 'route_id': record.get('route_id'),
        'generation_number': record.get('generation_number', 1),
        'task_id': record.get('task_id'), 'at': now.isoformat(timespec='seconds'),
        'workspace': record.get('workspace'), 'authority_epoch': record.get('authority_epoch', 0),
    })
    state['history'] = state['history'][-200:]
    durable_json(root, agent_state_path(root), state)
    return copy.deepcopy(record)


def _owned_route(root: Path) -> dict:
    from .continuity import normalize_route
    route = get_active_route(root)
    if not route:
        if route_authority_present(root):
            raise ValueError('task authority unavailable; explicit --session with --continue is required')
        return {}
    return normalize_route(root, route)


@serialized_task
def authorize_tool(root: Path, agent_id: str, generation: str | None, *, child=False) -> None:
    """Native child identity is a fence, separate from advisory tool activity."""
    from . import workspace_lease
    if agent_id == 'unknown' and generation is None and not child:
        return
    if workspace_lease.load(root) is None:
        return
    from .continuity import _active_workers
    record = _active_workers(root).get(agent_id)
    if not record or not generation or record.get('lifecycle') != 'running':
        raise ValueError('worker generation is missing or not running')
    _matching(root, record, generation, record['route_id'], record['task_id'])


@serialized_task
def start_agent(root: Path, agent_id: str, agent_type: str, *, now: datetime | None = None,
                generation: str | None = None, requirement_ids: tuple[str, ...] | None = None,
                native_instance: tuple[str, str, str] | None = None) -> dict:
    from .writer_roles import write_roles

    agent_id, agent_type = _identity(agent_id), _identity(agent_type)
    if requirement_ids is not None and (not isinstance(requirement_ids, tuple) or
            not 0 < len(requirement_ids) <= 2000 or any(not isinstance(item, str) or not item for item in requirement_ids) or
            len(set(requirement_ids)) != len(requirement_ids)):
        raise ValueError('invalid implementation requirement scope')
    current = _now(now)
    route = _owned_route(root)
    roles = write_roles(root) | {route.get('write_agent')}
    if agent_type in roles and (route.get('context') or {}).get('version') == 2:
        try:
            from .intake_publication import require_intake_ready
            require_intake_ready(root,route,operation_class='writer-start-or-reuse')
        except Exception as error:
            raise ValueError('semantic intake does not admit this writer') from error
    from .continuity import task_identity, _active_workers
    _active_workers(root)
    with _locked(root):
        route_id = _identity(route.get('route_id') or 'unrouted')
        task_id = task_identity(route)
        state = get_agent_state(root)
        active = state.setdefault('active', {})
        existing = active.get(agent_id)
        if existing:
            if (native_instance is not None or existing.get('agent_type') != agent_type or
                    existing.get('route_id', route_id) != route_id or
                    existing.get('task_id', task_id) != task_id or
                    existing.get('workspace') != str(root.resolve()) or
                    existing.get('authority_epoch', 0) != route.get('authority_epoch', 0) or
                    (generation is not None and existing.get('generation') != generation) or
                    (requirement_ids is not None and existing.get('requirement_ids') != list(requirement_ids))):
                raise ValueError('instance-conflict')
            return copy.deepcopy(existing)
        roles = write_roles(root) | {route.get('write_agent')}
        if agent_type in roles:
            from .task_intent import write_scope_gaps
            gaps = write_scope_gaps(root, route, requirement_ids=requirement_ids)
            if gaps:
                raise ValueError('; '.join(gaps))
        if agent_type in roles and route.get('write_agent') and route['write_agent'] != agent_type:
            raise ValueError('writer-outside-route')
        if agent_type in roles and any(item.get('agent_type') in roles for item in active.values()):
            raise ValueError('writer-already-active')
        if route.get('allowed_agents') and agent_type not in route['allowed_agents']:
            raise ValueError('agent-outside-route')
        from .agent_recovery import assert_generation_available
        next_generation = _identity(generation or secrets.token_hex(16))
        assert_generation_available(state, next_generation)
        record = {
            'agent_type': agent_type, 'route_id': route_id, 'task_id': task_id,
            'authority_epoch': route.get('authority_epoch', 0),
            'workspace': str(root.resolve()), 'generation': next_generation,
            'generation_number': 1 + max((item.get('generation_number', 1)
                for item in state.get('history', []) if item.get('agent_id') == agent_id), default=0),
            'lifecycle': 'running', 'activity': 'idle',
            'started_at': current.isoformat(timespec='seconds'),
            'last_heartbeat_at': current.isoformat(timespec='seconds'),
            'last_progress_at': current.isoformat(timespec='seconds'),
            'last_activity_at': current.isoformat(timespec='seconds'),
        }
        if requirement_ids is not None:
            record['requirement_ids'] = list(requirement_ids)
        if native_instance is not None:
            from .native_hook_binding import enroll
            if type(native_instance) is not tuple or len(native_instance) != 3 or native_instance[-1] != agent_id:
                raise ValueError('native-child-agent-mismatch')
            enroll(root, state, route, record, native_instance)
        active[agent_id] = record
        return _save(root, state, 'start', agent_id, record, current)


def _matching(root: Path, record: dict, generation: str, route_id: str, task_id: str) -> None:
    for value in (generation, route_id, task_id):
        _identity(value)
    from .continuity import task_identity
    route = _owned_route(root)
    current_task = task_identity(route)
    if (record.get('generation') != generation or record.get('route_id') != route_id or
            record.get('task_id') != task_id or current_task != task_id or
            record.get('workspace') != str(root.resolve()) or
            record.get('authority_epoch', 0) != route.get('authority_epoch', 0) or
            (route.get('route_id') and route['route_id'] != route_id)):
        raise ValueError('stale-or-mismatched-instance')


def _request(record: dict, kind: str, current: datetime, ack_seconds: int) -> None:
    key = kind + '_request'
    prior = record.get(key)
    if prior and not prior.get('acknowledged_at'):
        raise ValueError('request-already-pending')
    record[key] = {'request_id': secrets.token_hex(16), 'generation': record['generation'],
                   'requested_at': current.isoformat(timespec='seconds'),
                   'deadline_at': (current + timedelta(seconds=_seconds(ack_seconds))).isoformat(timespec='seconds')}
    if kind == 'interrupt':
        record['lifecycle'] = 'interrupt-requested'


def _ack(record: dict, kind: str, request_id: str | None, current: datetime) -> None:
    request = record.get(kind + '_request') or {}
    requested = _timestamp(request.get('requested_at'))
    if (not request_id or request.get('request_id') != request_id or
            request.get('generation') != record['generation'] or not requested or current < requested):
        raise ValueError('acknowledgement-mismatch')
    if request.get('acknowledged_at'):
        raise ValueError('already-acknowledged')
    request['acknowledged_at'] = current.isoformat(timespec='seconds')
    record['last_heartbeat_at'] = current.isoformat(timespec='seconds')
    if kind == 'interrupt':
        record['lifecycle'] = 'interrupted'


@serialized_task
def update_agent(root: Path, agent_id: str, generation: str, route_id: str, task_id: str,
                 event: str, *, now: datetime | None = None, activity: str | None = None,
                 duration_seconds: int | None = None, checkpoint: str | None = None,
                 request_id: str | None = None, ack_seconds: int = 60, **unsupported: Any) -> dict:
    if unsupported:
        raise ValueError('unsupported-diagnostic-fields')
    agent_id = _identity(agent_id)
    current = _now(now)
    _owned_route(root)
    with _locked(root):
        state = get_agent_state(root)
        record = state.get('active', {}).get(agent_id)
        if not isinstance(record, dict):
            raise ValueError('agent-not-active')
        _matching(root, record, generation, route_id, task_id)
        started = _timestamp(record.get('started_at'))
        prior_times = [_timestamp(record.get(key)) for key in
                       ('started_at', 'last_heartbeat_at', 'last_progress_at', 'last_activity_at')]
        for kind in ('status', 'interrupt'):
            request = record.get(kind + '_request') or {}
            prior_times.extend(_timestamp(request.get(key)) for key in ('requested_at', 'acknowledged_at'))
        if not started or any(current < prior for prior in prior_times if prior):
            raise ValueError('out-of-order-time')
        if event == 'resume':
            if record.get('lifecycle') != 'interrupted':
                raise ValueError('interruption-not-acknowledged')
            # Keep the same agent/task/workspace and writer slot; fence the prior executor.
            record.update(generation=secrets.token_hex(16), lifecycle='running', activity='idle',
                          generation_number=record.get('generation_number', 1) + 1)
            record.pop('status_request', None)
            record.pop('interrupt_request', None)
            record.pop('activity_until', None)
            record['last_heartbeat_at'] = current.isoformat(timespec='seconds')
            record['last_activity_at'] = current.isoformat(timespec='seconds')
        elif event in {'status-request', 'interrupt-request'}:
            if record.get('lifecycle') == 'interrupted':
                raise ValueError('agent-interrupted')
            _request(record, event.removesuffix('-request'), current, ack_seconds)
        elif event in {'status-ack', 'interrupt-ack'}:
            _ack(record, event.removesuffix('-ack'), request_id, current)
        elif event in {'heartbeat', 'progress', 'activity'}:
            if record.get('lifecycle') not in {'running', 'interrupt-requested'}:
                raise ValueError('agent-interrupted')
            if event == 'progress':
                if checkpoint not in CHECKPOINTS:
                    raise ValueError('invalid-checkpoint')
                record['last_progress_at'] = current.isoformat(timespec='seconds')
                record['checkpoint'] = checkpoint
            elif event == 'activity':
                if activity not in ACTIVITIES:
                    raise ValueError('invalid-activity')
                record['activity'] = activity
                record['last_activity_at'] = current.isoformat(timespec='seconds')
                record.pop('activity_until', None)
                if duration_seconds is not None:
                    if activity in {'idle', 'polling'}:
                        raise ValueError('unbounded-polling-not-progress')
                    record['activity_until'] = (current + timedelta(
                        seconds=_seconds(duration_seconds, 3600))).isoformat(timespec='seconds')
            record['last_heartbeat_at'] = current.isoformat(timespec='seconds')
        else:
            raise ValueError('invalid-event')
        return _save(root, state, event, agent_id, record, current)


@serialized_task
def stop_agent(root: Path, agent_id: str, agent_type: str, *, generation: str | None = None,
               now: datetime | None = None, final: bool = False) -> bool:
    current = _now(now)
    route = _owned_route(root)
    with _locked(root):
        state = get_agent_state(root)
        record = state.setdefault('active', {}).get(agent_id)
        if not record or record.get('agent_type') != agent_type:
            return False
        if route:
            _matching(root, record, record.get('generation'), record.get('route_id'), record.get('task_id'))
        if ((generation is not None and generation != record.get('generation')) or
                (generation is None and record.get('generation_number', 1) != 1)):
            return False
        if record.get('lifecycle') in {'interrupted', 'interrupt-requested'} and not final:
            return False
        state['active'].pop(agent_id)
        _save(root, state, 'stop', agent_id, record, current)
        return True


def _report_identity(info):
    return {name: getattr(info, name) for name in
            ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_uid', 'st_gid', 'st_nlink')}


def _report_binding(root, report_path, dataset_sha256, dataset_path):
    """Bind local bytes only; no native delivery or independent review claim."""
    from .trace_storage import native_root
    if (type(report_path) is not str or not report_path.startswith('.getzilla/runtime/')
            or type(dataset_path) is not str or not dataset_path.startswith('.getzilla/runtime/')
            or type(dataset_sha256) is not str or re.fullmatch('[0-9a-f]{64}', dataset_sha256) is None):
        raise ValueError('invalid-report-binding')
    with native_root(root) as anchor:
        before = anchor.stat(report_path)
        raw = anchor.read(report_path, limit=8 * 1024 * 1024)
        if _report_identity(anchor.stat(report_path)) != _report_identity(before) or anchor.read(report_path, limit=8 * 1024 * 1024) != raw:
            raise ValueError('report-bytes-changed')
        dataset, dataset_bytes = [], 0
        for name in ('function-universes.json', 'partition.json', 'queries.json', 'full-qrels.json'):
            path = dataset_path + '/' + name
            metadata = anchor.stat(path)
            body = anchor.read(path, limit=8 * 1024 * 1024)
            dataset_bytes += len(body)
            if dataset_bytes > 16 * 1024 * 1024:
                raise ValueError('dataset-bytes-exceeded')
            if _report_identity(anchor.stat(path)) != _report_identity(metadata) or anchor.read(path, limit=8 * 1024 * 1024) != body:
                raise ValueError('dataset-bytes-changed')
            dataset.append({'name': name, 'sha256': hashlib.sha256(body).hexdigest(), 'bytes': len(body),
                            'identity': _report_identity(metadata)})
        frozen = [{key: row[key] for key in ('name', 'sha256', 'bytes')} for row in dataset]
        # The dataset digest covers exact bytes and fixed file order, not inode labels.
        import json
        actual_dataset = hashlib.sha256(json.dumps(frozen, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if actual_dataset != dataset_sha256:
            raise ValueError('dataset-digest-mismatch')
        if _report_identity(anchor.stat(report_path)) != _report_identity(before):
            raise ValueError('report-bytes-changed')
        for row in dataset:
            if _report_identity(anchor.stat(dataset_path + '/' + row['name'])) != row['identity']:
                raise ValueError('dataset-bytes-changed')
        anchor.check()
        return {'path': report_path, 'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw),
                'dataset_sha256': dataset_sha256, 'dataset_path': dataset_path, 'dataset_files': dataset,
                'qualification': 'local-observation-only',
                'identity': _report_identity(before)}


@serialized_task
def record_terminal_report(root: Path, agent_id: str, generation: str, route_id: str, task_id: str,
                           result: str, *, now: datetime | None = None,
                           report_path: str | None = None, dataset_sha256: str | None = None,
                           dataset_path: str | None = None) -> None:
    if result not in RESULTS:
        raise ValueError('invalid-result')
    _owned_route(root)
    with _locked(root):
        state = get_agent_state(root)
        for record in reversed(state.get('history', [])):
            if record.get('event') == 'stop' and record.get('agent_id') == agent_id:
                _matching(root, record, generation, route_id, task_id)
                if len({value is None for value in (report_path, dataset_sha256, dataset_path)}) != 1:
                    raise ValueError('invalid-report-binding')
                binding = _report_binding(root, report_path, dataset_sha256, dataset_path) if report_path is not None else None
                previous = record.get('report_binding')
                if previous is not None and (previous != binding or record.get('result') != result):
                    raise ValueError('terminal-report-conflict')
                if binding is not None:
                    record['report_binding'] = binding
                _matching(root, record, generation, route_id, task_id)
                record['result'] = result
                record['reported_at'] = _now(now).isoformat(timespec='seconds')
                durable_json(root, agent_state_path(root), state)
                return
        raise ValueError('terminal-instance-not-found')


@serialized_task
def terminal_report_binding(root: Path, agent_id: str, generation: str, route_id: str,
                            task_id: str, *, dataset_sha256: str) -> dict:
    """Recheck byte custody of an observation; this never proves native delivery."""
    _owned_route(root)
    with _locked(root):
        for record in reversed(get_agent_state(root).get('history', [])):
            if record.get('event') == 'stop' and record.get('agent_id') == agent_id:
                _matching(root, record, generation, route_id, task_id)
                binding = record.get('report_binding')
                if type(binding) is not dict or binding.get('dataset_sha256') != dataset_sha256:
                    raise ValueError('terminal-report-unbound')
                if _report_binding(root, binding['path'], dataset_sha256, binding['dataset_path']) != binding:
                    raise ValueError('terminal-report-changed')
                return copy.deepcopy(binding)
        raise ValueError('terminal-instance-not-found')


def observe_tool(root: Path, agent_id: str, generation: str | None, *, finished: bool = False) -> None:
    """Only explicit, known child identity is eligible. Tool input/output is never stored."""
    if not generation:
        return
    state = get_agent_state(root)
    active = state.get('active', {})
    if not isinstance(active, dict) or not isinstance(state.get('history', []), list):
        return
    record = active.get(agent_id)
    if not isinstance(record, dict) or not record:
        return
    try:
        update_agent(root, agent_id, generation, record['route_id'], record['task_id'], 'activity',
                     activity='idle' if finished else 'tool')
    except (KeyError, ValueError):
        return


def _diagnose(agent_id: str, record: dict, current: datetime, heartbeat_seconds: int,
              progress_seconds: int) -> dict:
    warnings: list[str] = []
    ages: dict[str, float | None] = {}
    until = _timestamp(record.get('activity_until'))
    activity_at = _timestamp(record.get('last_activity_at'))
    bounded = bool(until and activity_at and activity_at <= current <= until and
                   0 < (until - activity_at).total_seconds() <= 3600 and
                   record.get('activity') in ACTIVITIES - {'idle', 'polling'})
    for label, budget in [('heartbeat', heartbeat_seconds), ('progress', progress_seconds)]:
        observed = _timestamp(record.get(f'last_{label}_at'))
        age = (current - observed).total_seconds() if observed and observed <= current else None
        ages[label + '_age_seconds'] = age
        if age is None:
            warnings.append(label + '-unavailable')
        elif age > budget and not (label == 'progress' and bounded):
            warnings.append(label + '-overdue')
    for kind in ('status', 'interrupt'):
        request = record.get(kind + '_request')
        if isinstance(request, dict) and not request.get('acknowledged_at'):
            deadline = _timestamp(request.get('deadline_at'))
            if not deadline:
                warnings.append(kind + '-ack-unavailable')
            elif current > deadline:
                warnings.append(kind + '-ack-overdue')
    lifecycle = record.get('lifecycle', 'legacy')
    classification = ('uninstrumented' if not record.get('generation') else
                      'interrupted' if lifecycle == 'interrupted' else
                      'suspected-stall' if warnings else 'observed-running')
    return {'agent_id': agent_id, 'agent_type': record.get('agent_type'),
            'route_id': record.get('route_id'), 'task_id': record.get('task_id'),
            'generation': record.get('generation'), 'lifecycle': lifecycle,
            'activity': record.get('activity') if record.get('activity') in ACTIVITIES else 'unavailable',
            'classification': classification, 'bounded_activity': bounded,
            'warnings': warnings, **ages}


def watchdog(root: Path, *, now: datetime | None = None, heartbeat_seconds: int = 180,
             progress_seconds: int = 600) -> dict[str, Any]:
    current = _now(now)
    _seconds(heartbeat_seconds)
    _seconds(progress_seconds)
    state = get_agent_state(root)
    active = state.get('active', {})
    agents = [_diagnose(agent_id, record, current, heartbeat_seconds, progress_seconds)
              for agent_id, record in sorted(active.items())]
    from .agent_recovery import reap_block_reason
    for observed in agents:
        reason = reap_block_reason(root, active[observed['agent_id']], heartbeat_seconds=heartbeat_seconds, now=current)
        observed['recovery'] = {'eligible': reason is None, 'reason': reason}
        if reason is None:
            observed['classification'] = 'abandoned-candidate'
    terminal = []
    seen = set()
    for record in reversed(state.get('history', [])):
        abandoned = record.get('event') == 'abandoned'
        identity = (record.get('agent_id'), record.get('abandoned_generation') if abandoned else record.get('generation'))
        if record.get('event') not in {'stop', 'abandoned'} or identity in seen:
            continue
        seen.add(identity)
        result = record.get('result')
        terminal.append({'agent_id': identity[0], 'generation': identity[1],
                         'classification': 'terminal-abandoned' if abandoned else
                         'terminal-' + result if result in RESULTS else 'terminal-report-missing'})
    return {'schema_version': 1, 'observed_at': current.isoformat(timespec='seconds'),
            'control': 'local-observation-only', 'budgets': {'heartbeat_seconds': heartbeat_seconds,
            'progress_seconds': progress_seconds}, 'agents': agents, 'terminal': terminal}
