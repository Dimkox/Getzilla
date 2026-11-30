"""Read-only proof of an explicitly supplied native workspace controller."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re

from . import native_process

ENV_NAME = 'GETZILLA_WORKSPACE_OWNER'
_MAX_BYTES = 2048
_MAX_ANCESTORS = 128
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')


def _workspace(root: Path) -> str:
    if not isinstance(root, Path):
        raise ValueError('invalid-native-owner-workspace')
    return str(root.resolve())


def _name(name: str) -> None:
    if type(name) is not str or not _NAME.fullmatch(name):
        raise ValueError('invalid-native-owner-name')


def _unique_object(pairs: list) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate-native-owner-field')
        value[key] = item
    return value


def _validate(claim: dict, workspace: str) -> None:
    if (type(claim) is not dict or set(claim) != {'version', 'workspace', 'name', 'process'}
            or type(claim['version']) is not int or claim['version'] != 1
            or type(claim['workspace']) is not str or claim['workspace'] != workspace
            or not native_process._valid(claim['process'])):
        raise ValueError('invalid-native-owner-claim')
    _name(claim['name'])


def _bounded(raw: str) -> None:
    if type(raw) is not str or len(raw.encode('utf-8', 'strict')) > _MAX_BYTES:
        raise ValueError('invalid-native-owner-size')


def _ancestry(owner: dict, observer: dict) -> tuple:
    """Walk only to the supplied owner, retaining instance and parent evidence."""
    pid = observer['pid']
    seen = set()
    rows = []
    for _ in range(_MAX_ANCESTORS):
        if pid in seen:
            raise ValueError('cyclic-native-owner-ancestry')
        seen.add(pid)
        raw = native_process._read(f'/proc/{pid}/stat')
        if not raw.endswith('\n'):
            raise ValueError('truncated-native-owner-ancestry')
        start = native_process._start(raw, pid)
        parent_text = raw.rpartition(') ')[2].split()[1]
        if not re.fullmatch(r'[0-9]{1,10}', parent_text):
            raise ValueError('invalid-native-owner-parent')
        parent = int(parent_text)
        if parent >= 2**31 or (pid == observer['pid'] and start != observer['start']):
            raise ValueError('invalid-native-owner-ancestry')
        rows.append((pid, start, parent))
        if pid == owner['pid']:
            if start != owner['start']:
                raise ValueError('native-owner-instance-changed')
            return tuple(rows)
        if parent == 0:
            break
        pid = parent
    raise ValueError('native-owner-ancestry-unconfirmed')


def prepare_environment(root: Path, name: str) -> dict[str, str]:
    """Call in the controller before exec; exec preserves its PID and start time."""
    try:
        _name(name)
        workspace = _workspace(root)
        identity = native_process.capture(os.getpid())
        claim = {'version': 1, 'workspace': workspace, 'name': name, 'process': identity}
        _validate(claim, workspace)
        if native_process.status(identity) != 'live':
            raise ValueError('native-owner-not-live')
        raw = json.dumps(claim, ensure_ascii=False, separators=(',', ':'))
        _bounded(raw)
        return {ENV_NAME: raw}
    except (OSError, ValueError, TypeError, RuntimeError) as error:
        raise ValueError('native-owner-preparation-unavailable') from error


def observe(root: Path) -> dict | None:
    """An absent claim is legacy input; every uncertain present claim is refused."""
    if ENV_NAME not in os.environ:
        return None
    try:
        raw = os.environ[ENV_NAME]
        _bounded(raw)
        claim = json.loads(raw, object_pairs_hook=_unique_object)
        _validate(claim, _workspace(root))
        owner = claim['process']
        if native_process.status(owner) != 'live' or native_process.capture(owner['pid']) != owner:
            raise ValueError('native-owner-not-live')
        observer = native_process.capture(os.getpid())
        if any(observer[key] != owner[key] for key in ('boot', 'namespace')):
            raise ValueError('native-owner-domain-mismatch')
        first = _ancestry(owner, observer)
        # Re-read every edge and start time: a PID alone cannot pin an ancestor.
        if (_ancestry(owner, observer) != first
                or native_process.capture(observer['pid']) != observer
                or native_process.capture(owner['pid']) != owner
                or native_process.status(owner) != 'live'):
            raise ValueError('native-owner-observation-changed')
        return {'name': claim['name'], 'process': owner}
    except (OSError, ValueError, TypeError, RuntimeError) as error:
        raise ValueError('native-owner-observation-unavailable') from error
