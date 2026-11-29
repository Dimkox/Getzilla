"""Bounded Linux native-instance observations; unknown is never death proof."""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys


def _read(path):
    with Path(path).open(encoding='utf-8') as stream:
        value = stream.read(8193)
    if len(value) > 8192:
        raise ValueError('native-observation-too-large')
    return value


def _start(value, pid):
    prefix, separator, suffix = value.rpartition(') ')
    fields = suffix.split()
    if (not separator or prefix.split(' ', 1)[0] != str(pid) or len(fields) < 20
            or fields[0] not in {'R', 'S', 'D', 'T', 't', 'W', 'I', 'P'}
            or not re.fullmatch(r'[0-9]{1,32}', fields[19])):
        raise ValueError('native-process-identity-unavailable')
    return fields[19]


def _domain():
    if sys.platform != 'linux':
        raise ValueError('native-process-observer-unsupported')
    _start(_read('/proc/self/stat'), os.getpid())
    boot = _read('/proc/sys/kernel/random/boot_id').strip()
    namespace = os.readlink('/proc/self/ns/pid')
    if (not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot)
            or not re.fullmatch(r'pid:\[[0-9]{1,32}\]', namespace)):
        raise ValueError('native-observer-domain-unavailable')
    return {'boot': boot, 'namespace': namespace}


def _valid(identity):
    return (type(identity) is dict and set(identity) == {'pid', 'start', 'boot', 'namespace'}
            and type(identity['pid']) is int and 0 < identity['pid'] < 2**31
            and isinstance(identity['start'], str) and re.fullmatch(r'[0-9]{1,32}', identity['start'])
            and isinstance(identity['boot'], str)
            and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', identity['boot'])
            and isinstance(identity['namespace'], str)
            and re.fullmatch(r'pid:\[[0-9]{1,32}\]', identity['namespace']))


def capture(pid: int) -> dict:
    """The controller supplies an observed instance PID, never a guessed ancestor."""
    try:
        if type(pid) is not int or not 0 < pid < 2**31:
            raise ValueError('invalid-native-pid')
        domain = _domain()
        start = _start(_read(f'/proc/{pid}/stat'), pid)
        identity = {'pid': pid, 'start': start, **domain}
        if _domain() != domain or _start(_read(f'/proc/{pid}/stat'), pid) != start:
            raise ValueError('native-process-changed')
        return identity
    except (OSError, ValueError, UnicodeError) as error:
        raise ValueError('native-process-identity-unavailable') from error


def status(identity: dict) -> str:
    """Absence is meaningful only inside the original observer boot/namespace."""
    try:
        if not _valid(identity):
            return 'unknown'
        domain = _domain()
        if domain != {key: identity[key] for key in ('boot', 'namespace')}:
            return 'unknown'
        try:
            start = _start(_read(f"/proc/{identity['pid']}/stat"), identity['pid'])
            result = 'live' if start == identity['start'] else 'absent'
        except FileNotFoundError:
            # procfs can hide a live PID. A signal-zero existence probe must also
            # prove absence; permission denial never establishes termination.
            try:
                os.kill(identity['pid'], 0)
            except ProcessLookupError:
                result = 'absent'
            else:
                return 'unknown'
        return result if _domain() == domain else 'unknown'
    except (OSError, ValueError, TypeError, UnicodeError):
        return 'unknown'
