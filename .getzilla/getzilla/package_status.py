"""Bounded local observations, separate from receipt and merge authority."""
from __future__ import annotations

import copy
import errno
import json
import os
import re
import stat
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import fsx
from .architecture_diff import ArchitectureError, run_git_read
from .receipts import RECEIPT_KINDS
from .spec import MAX_SPEC_BYTES, SpecError, _bounded_walk, _parse_canonical_json, parse_yaml_subset, validate_spec
from .state import (CLOSED_CHANGE_STATUSES, serialized_task, require_route_owner,
                    get_active_route, durable_json)
from .util import now_utc

MAX_FILE_BYTES = 262_144
MAX_PUBLIC_SOURCE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 1_048_576
MAX_FILES = 64
# Rows can share report files or remain unrun; their finite limit is independent.
MAX_ACCOUNTING_ROWS = 128
MAX_FINDINGS = 100
MAX_PENDING_TASKS = 20
MAX_DIRTY_PATHS = 256
MAX_GIT_BYTES = 262_144
MAX_FILESYSTEM_NAME_BYTES = 4096
MAX_PATH_REPRESENTATION_BYTES = 32_768
GIT_TIMEOUT_SECONDS = 2.0
PACKAGE_MARKDOWN = (
    'brief.md', 'requirements.md', 'architecture.md', 'tasks.md',
    'test-plan.md', 'release.md', 'rollback.md', 'evidence/README.md',
)
STAGES = frozenset({
    'draft', 'scoped', 'approved', 'implementing', 'blocked', 'verifying',
    'reviewing', 'ready', 'released', 'archived', 'cancelled',
})
SCOPE_STAGES = frozenset({'scoped', 'approved', 'implementing', 'verifying', 'reviewing', 'ready'})
_SHA = re.compile(r'[0-9a-f]{40}')
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}')
_PUBLIC_SOURCE_MODES = frozenset({0o444, 0o644, 0o555, 0o755})
from .workflow_storage import CHANGE_ID as _CHANGE_ID
_TEMPLATE = re.compile(
    r'\{\{(?:CHANGE_ID|TITLE|TASK|CREATED_AT|RISK|COMPLEXITY|DOMAINS|GOVERNANCE_AUTHORITY_NOTICE)\}\}'
)


class InspectionError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _relative(value: Any) -> list[str]:
    if not isinstance(value, str) or not value or len(value) > 512 or '\\' in value:
        raise InspectionError('file_unsafe', 'expected a bounded repository-relative path')
    parts = value.split('/')
    if any(part in {'', '.', '..'} or any(ord(char) < 32 for char in part) for part in parts):
        raise InspectionError('file_unsafe', 'path traversal or control characters are forbidden')
    return parts


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _directory_identity(info: os.stat_result) -> tuple[int, ...]:
    return fsx.directory_identity(info, _identity(info))


def _public_directory_identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid


def _public_file_identity(info: os.stat_result) -> tuple[int, ...]:
    return (*_identity(info), info.st_uid, info.st_gid, info.st_nlink)


def _admit_public_directory(info, owner, *, sticky_parent=False):
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, owner}
            or info.st_mode & 0o022 and not (
                sticky_parent and info.st_uid == 0 and info.st_mode & stat.S_ISVTX)):
        raise InspectionError('file_unsafe', 'public source ancestry is unqualified')


def _open_public_source_root(root, handles, directories):
    if not root.is_absolute() or '..' in root.parts or root.anchor != os.path.sep:
        raise InspectionError('file_unsafe', 'public source root is unqualified')
    root_info = root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or fsx.is_link(root_info):
        raise InspectionError('file_unsafe', 'public source root is unqualified')
    owner = root_info.st_uid
    directory = fsx.open_dir(root.anchor, flags=fsx.O_CLOEXEC)
    handles.append(directory)
    _admit_public_directory(fsx.fstat_dir(directory), owner)
    for index, component in enumerate(root.parts[1:]):
        child = fsx.open_dir_at(directory, component, flags=fsx.O_CLOEXEC)
        handles.append(child)
        info = fsx.fstat_dir(child)
        _admit_public_directory(info, owner, sticky_parent=index < len(root.parts[1:]) - 1)
        directories.append((directory, component, _public_directory_identity(info)))
        directory = child
    if (_public_directory_identity(fsx.fstat_dir(directory)) != _public_directory_identity(root_info)
            or any(saved != _public_directory_identity(fsx.lstat_at(parent, name))
                   for parent, name, saved in directories)):
        raise InspectionError('file_changed', 'public source root changed')
    return directory, owner


def validate_public_source_root(root: Path) -> None:
    """Metadata observation only; no retained authority or kernel-CWD pin."""
    if fsx.WINDOWS:
        raise InspectionError('file_unavailable', 'public source custody is unavailable on this platform')
    handles, directories = [], []
    try:
        _open_public_source_root(root, handles, directories)
    except OSError:
        raise InspectionError('file_unavailable', 'public source ancestry is unqualified') from None
    finally:
        for handle in reversed(handles):
            fsx.close_dir(handle)


def read_package_file(root: Path, relative: str, limit: int = MAX_FILE_BYTES, *, sync: bool = False,
                      single_link: bool = False, public_source: bool = False,
                      link_guard: Callable[[os.stat_result], None] | None = None) -> bytes:
    """Open without following links and check any link guard on the descriptor before and after the read."""
    parts = _relative(relative)
    if type(public_source) is not bool or (public_source and fsx.WINDOWS):
        raise InspectionError('file_unavailable', 'public source custody is unavailable on this platform')
    if public_source and (type(limit) is not int or not 0 <= limit <= MAX_PUBLIC_SOURCE_BYTES):
        raise InspectionError('file_unsafe', 'public source byte limit is unqualified')
    if not fsx.WINDOWS and (
        any(not hasattr(os, flag) for flag in ('O_NOFOLLOW', 'O_DIRECTORY', 'O_NONBLOCK', 'O_CLOEXEC'))
        or os.open not in os.supports_dir_fd
    ):
        raise InspectionError('file_unavailable', 'safe descriptor reads are unavailable on this platform')
    descriptors: list[int] = []
    handles: list[fsx.DirHandle] = []
    directories: list[tuple[fsx.DirHandle, str, tuple[int, ...]]] = []
    try:
        directory_identity = _public_directory_identity if public_source else _directory_identity
        file_identity = _public_file_identity if public_source else _identity
        owner = None
        if public_source:
            directory, owner = _open_public_source_root(root, handles, directories)
        else:
            directory = fsx.open_dir(root, flags=fsx.O_CLOEXEC)
            handles.append(directory)
        for component in parts[:-1]:
            child = fsx.open_dir_at(directory, component, flags=fsx.O_CLOEXEC)
            handles.append(child)
            info = fsx.fstat_dir(child)
            if public_source:
                _admit_public_directory(info, owner)
            directories.append((directory, component, directory_identity(info)))
            directory = child
        descriptor = fsx.open_at(
            directory, parts[-1], (os.O_RDWR if sync and fsx.WINDOWS else os.O_RDONLY) | fsx.O_NOFOLLOW | fsx.O_CLOEXEC | fsx.O_NONBLOCK
        )
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise InspectionError('file_unsafe', 'selected input is not a regular file')
        if single_link and before.st_nlink == 0:
            raise InspectionError('file_changed', 'selected input was unlinked during open')
        if single_link and before.st_nlink != 1:
            raise InspectionError('file_unsafe', 'selected input has multiple links')
        if before.st_size > limit:
            raise InspectionError('file_too_large', 'selected input exceeds its byte limit')

        def path_unchanged():
            return (file_identity(before) == file_identity(fsx.lstat_at(directory, parts[-1]))
                    and all(saved == directory_identity(fsx.lstat_at(parent, name))
                            for parent, name, saved in directories))

        if link_guard is not None:
            if not path_unchanged():
                raise InspectionError('file_changed', 'selected input changed before the read')
            link_guard(before)
        def public_unchanged():
            current = os.fstat(descriptor)
            if (not stat.S_ISREG(current.st_mode) or current.st_uid != owner or current.st_nlink != 1
                    or stat.S_IMODE(current.st_mode) not in _PUBLIC_SOURCE_MODES
                    or file_identity(current) != file_identity(before)
                    or file_identity(current) != file_identity(fsx.lstat_at(directory, parts[-1]))
                    or any(saved != directory_identity(fsx.lstat_at(parent, name))
                           for parent, name, saved in directories)):
                raise InspectionError('file_unsafe', 'public source metadata is unqualified or changed')
        chunks: list[bytes] = []
        total = 0
        while True:
            if public_source:
                public_unchanged()
                if total == limit:
                    break
            chunk = os.read(descriptor, min(65_536, limit + (0 if public_source else 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise InspectionError('file_too_large', 'selected input exceeds its byte limit')
        after = os.fstat(descriptor)
        if (
            file_identity(before) != file_identity(after)
            or (single_link and after.st_nlink != 1)
            or (link_guard is not None and before.st_nlink != after.st_nlink)
            or total != before.st_size
            or not path_unchanged()
        ):
            raise InspectionError('file_changed', 'selected input changed during the read')
        if link_guard is not None:
            link_guard(after)
        if public_source:
            public_unchanged()
        if sync:
            os.fsync(descriptor)
        return b''.join(chunks)
    except InspectionError:
        raise
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            code, message = 'file_missing', 'selected input is missing'
        elif exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            code, message = 'file_unsafe', 'selected input has an unsafe path component'
        else:
            code, message = 'file_unavailable', 'selected input cannot be read safely'
        raise InspectionError(code, message) from exc
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
        for handle in reversed(handles):
            fsx.close_dir(handle)


def _finding(code: str, path: str, message: str, severity: str = 'error', **context: Any) -> dict[str, Any]:
    return {'code': code, 'path': path, 'message': message, 'severity': severity, **context}


def _current_lines(text: str):
    fence: tuple[str, int] | None = None
    for number, line in enumerate(text.splitlines(), 1):
        # Quoted/indented examples and fenced history are explanatory, not slots.
        if line.lstrip().startswith('>') or line.startswith(('    ', '\t')):
            continue
        stripped = line.strip()
        match = re.match(r'^(`{3,}|~{3,})', stripped)
        if fence:
            if match and match.group(1)[0] == fence[0] and len(match.group(1)) >= fence[1]:
                fence = None
            continue
        if match:
            fence = (match.group(1)[0], len(match.group(1)))
            continue
        # Match inline backtick runs without an unbounded regex backreference.
        plain: list[str] = []
        position = 0
        while True:
            opening = stripped.find('`', position)
            if opening < 0:
                plain.append(stripped[position:])
                break
            marker_end = opening + 1
            while marker_end < len(stripped) and stripped[marker_end] == '`':
                marker_end += 1
            closing = stripped.find(stripped[opening:marker_end], marker_end)
            if closing < 0:
                plain.append(stripped[position:])
                break
            plain.append(stripped[position:opening])
            position = closing + marker_end - opening
        yield number, ''.join(plain)


def _pending_task_lines(text: str):
    """Read visible Markdown task lists, including children, without treating code as work."""
    content_indents: list[int] = []
    fence: tuple[str, int] | None = None
    comment = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.expandtabs(4)
        if line.lstrip().startswith('>'):
            continue
        if fence:
            closing = re.fullmatch(r'(`{3,}|~{3,})\s*', line.strip())
            if closing and closing[1][0] == fence[0] and len(closing[1]) >= fence[1]:
                fence = None
            continue
        # Recognize matched inline code before comments. A literal `<!--` must
        # never hide later obligations. Index equal-length backtick runs once.
        code_ends: dict[int, int] = {}
        next_run: dict[int, int] = {}
        for run in reversed(list(re.finditer(r'`+', line))):
            width = run.end() - run.start()
            if width in next_run:
                code_ends[run.start()] = next_run[width]
            next_run[width] = run.end()
        # Comments can span lines; their examples do not enter the list context.
        visible: list[str] = []
        position = 0
        while position < len(line):
            if comment:
                boundary = line.find('-->', position)
                if boundary < 0:
                    break
                position = boundary + 3
                comment = False
            elif line[position] == '\\':
                visible.append(line[position:position + 2])
                position += 2
            elif position in code_ends:
                end = code_ends[position]
                visible.append(line[position:end])
                position = end
            elif line.startswith('<!--', position):
                comment = True
                position += 4
            else:
                visible.append(line[position])
                position += 1
        line = ''.join(visible)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        while content_indents and indent < content_indents[-1]:
            content_indents.pop()
        base = content_indents[-1] if content_indents else 0
        if indent >= base + 4:
            continue  # Indented code is relative to its current list container.
        body = line.strip()
        item = re.fullmatch(r'([-+*]|[0-9]{1,9}[.)])( +)(.*)', body)
        if item:
            spacing = len(item[2])
            content_indents.append(indent + len(item[1]) + (spacing if spacing <= 4 else 1))
            if spacing > 4:
                continue  # A list item whose first content is indented code.
            body = item[3]
        opening = re.match(r'(`{3,}|~{3,})', body)
        if opening:
            fence = (opening[1][0], len(opening[1]))
            continue
        if item:
            task = re.fullmatch(r'\[ \]\s+(\S.*)', body)
            if task:
                yield number, task[1]


def _timestamp(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).tzinfo is not None
    except ValueError:
        return False


def accounting_rows(accounting: Any) -> list[dict[str, Any]]:
    """The existing bounded accounting format, shared by inspection and synchronization."""
    if (not isinstance(accounting, dict) or accounting.get('schema_version') != 1
            or not isinstance(accounting.get('obligations'), list) or len(accounting['obligations']) > MAX_ACCOUNTING_ROWS):
        raise InspectionError('obligation_invalid', 'evidence accounting must be a bounded version 1 obligation list')
    return accounting['obligations']


def obligation_reference(row: Any, ids: set[str], receipt_kinds: set[str], *, observe=None) -> str | None:
    """Validate one existing row; observation preserves diagnostic display ordering."""
    if not isinstance(row, dict) or not isinstance(row.get('id'), str) or not _ID.fullmatch(row['id']):
        raise InspectionError('obligation_invalid', 'obligation identity is invalid')
    if row['id'] in ids or not isinstance(row.get('kind'), str) or row['kind'] not in {'receipt', 'run'}:
        raise InspectionError('obligation_invalid', 'obligation kind or uniqueness is invalid')
    ids.add(row['id'])
    if row['kind'] == 'receipt':
        kind = row.get('receipt_kind')
        if not isinstance(kind, str) or kind not in RECEIPT_KINDS or kind in receipt_kinds:
            raise InspectionError('obligation_invalid', 'receipt obligation kind is invalid or duplicated')
        receipt_kinds.add(kind)
    if observe is not None:
        observe(row)
    if row.get('status') == 'not_run':
        if not isinstance(row.get('reason'), str) or not row['reason'].strip() or len(row['reason']) > 4096:
            raise InspectionError('obligation_invalid', 'not_run requires a nonempty bounded reason')
        return None
    if row.get('status') != 'recorded':
        raise InspectionError('obligation_invalid', 'obligation status must be not_run or recorded')
    if not isinstance(row.get('outcome'), str) or row['outcome'] not in {'pass', 'fail'} or not _timestamp(row.get('recorded_at')):
        raise InspectionError('obligation_invalid', 'recorded evidence requires an outcome and observation time')
    command = row.get('command')
    if row['kind'] == 'run' and (not isinstance(command, list) or not 1 <= len(command) <= 32
            or any(not isinstance(arg, str) or not arg or len(arg) > 512 for arg in command)):
        raise InspectionError('obligation_invalid', 'a recorded run requires bounded command arguments')
    reference = row.get('reference')
    ref_parts = _relative(reference)
    if (not 2 <= len(ref_parts) <= 5 or ref_parts[0] != 'evidence'
            or Path(reference).suffix not in {'.md', '.json'}
            or any(part.startswith('.') or re.search(r'(^|[-_.])(secrets?|credentials?|private[-_]?keys?|dumps?)([-_.]|$)', part, re.I) for part in ref_parts)):
        raise InspectionError('file_unsafe', 'evidence reference must name an allowed current package report')
    return reference


class _PackageReadClosure:
    """The inspector's bounded unique-file read set, reused for prospective state."""

    def __init__(self, root: Path, relative: str, finding):
        self.root, self.relative, self.finding = root, relative, finding
        self.cache: dict[str, bytes | None] = {}
        self.limits: dict[str, int] = {}
        self.total_bytes = 0

    @staticmethod
    def _capacity(count: int, total: int) -> None:
        if count >= MAX_FILES or total >= MAX_TOTAL_BYTES:
            raise InspectionError('inspection_limit', 'package file or aggregate byte limit exceeded')

    @staticmethod
    def _aggregate(total: int) -> None:
        if total > MAX_TOTAL_BYTES:
            raise InspectionError('inspection_limit', 'package aggregate byte limit exceeded')

    @property
    def remaining_bytes(self) -> int:
        return max(0, MAX_TOTAL_BYTES - self.total_bytes)

    def read(self, name: str, limit: int = MAX_FILE_BYTES) -> bytes | None:
        if name in self.cache:
            return self.cache[name]
        try:
            self._capacity(len(self.cache), self.total_bytes)
        except InspectionError as exc:
            self.finding(exc.code, self.relative, str(exc))
            return None
        self.cache[name] = None
        self.limits[name] = limit
        try:
            raw = read_package_file(self.root, f'{self.relative}/{name}', limit)
            self.total_bytes += len(raw)
            self._aggregate(self.total_bytes)
            self.cache[name] = raw
            return raw
        except InspectionError as exc:
            self.finding(exc.code, f'{self.relative}/{name}', str(exc))
            return None

    def validate_state_replacement(self, encoded: bytes) -> None:
        """Admit the proposed bytes in the same read order, without another read."""
        if self.cache.get('state.json') is None:
            raise InspectionError('file_unavailable', 'package state is unavailable')
        if len(encoded) > self.limits['state.json']:
            raise InspectionError('file_too_large', 'proposed state exceeds its caller byte bound')
        count, total = 0, 0
        for name, observed in self.cache.items():
            self._capacity(count, total)
            if observed is None:
                raise InspectionError('file_unavailable', 'package input is unavailable')
            total += len(encoded if name == 'state.json' else observed)
            self._aggregate(total)
            count += 1


def inspect_package(root: Path, route: dict[str, Any] | None, active: dict[str, Any] | None) -> dict[str, Any]:
    """Inspect only the selected package and explicitly referenced current records."""
    result: dict[str, Any] = {
        'observed_at': now_utc(),
        'status': 'unknown', 'stage': None, 'change_id': None, 'path': None,
        'required_stage': False, 'findings': [], 'obligations': [], 'initial_checkpoint': None,
        'pending_tasks': [], 'pending_tasks_count': 0, 'blocked_reason': None,
    }
    findings = result['findings']

    def add(code: str, path: str, message: str, severity: str = 'error', **context: Any) -> None:
        if len(findings) < MAX_FINDINGS:
            findings.append(_finding(code, path, message, severity, **context))
        elif findings[-1]['code'] != 'inspection_limit':
            findings[-1] = _finding('inspection_limit', result['path'] or '', 'finding limit exceeded')

    if not active:
        add('no_active_package', '', 'no active package is selected', 'info')
        return result
    try:
        parts = _relative(active.get('path'))
        change_id = active.get('change_id')
        from .workflow_storage import valid_package_path
        if not valid_package_path('/'.join(parts), change_id):
            raise InspectionError('file_unsafe', 'active package must use a known change namespace')
        if not isinstance(change_id, str) or not _CHANGE_ID.fullmatch(change_id):
            raise InspectionError('file_unsafe', 'active change identity is invalid')
    except InspectionError as exc:
        add(exc.code, '', str(exc))
        return result
    relative = '/'.join(parts)
    result.update(change_id=change_id, path=relative)
    read = _PackageReadClosure(root, relative, add).read

    state: dict[str, Any] = {}
    raw = read('state.json')
    if raw is not None:
        try:
            state = _parse_canonical_json(raw, Path('state.json'))
            if state.get('schema_version') != 1 or not isinstance(state.get('status'), str) or state['status'] not in STAGES:
                raise SpecError('invalid state envelope')
            result['stage'] = state['status']
            history = state.get('history', [])
            if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
                raise SpecError('invalid state history')
            result['required_stage'] = state['status'] in SCOPE_STAGES or (
                state['status'] == 'blocked' and any(isinstance(item.get('to'), str) and item['to'] in SCOPE_STAGES for item in history)
            )
            if state['status'] == 'blocked' and not result['required_stage']:
                # A legal blocked transition always follows implementation; incomplete history is not a waiver.
                result['required_stage'] = True
            if state.get('change_id') != change_id:
                add('package_identity_mismatch', f'{relative}/state.json',
                    f"package state names change {state.get('change_id')!r}, the active change is {change_id!r}")
            elif route and (state.get('route_id') != route.get('route_id') or route.get('change_id', change_id) != change_id):
                if state['status'] in CLOSED_CHANGE_STATUSES:
                    # A later prompt started a new route after this package closed (#206); the closed
                    # package belongs to its own route and does not bind the new route's evidence.
                    add('package_closed', f'{relative}/state.json',
                        f"closed package of route {state.get('route_id')!r}; active route is {route.get('route_id')!r}", 'info')
                else:
                    add('package_identity_mismatch', f'{relative}/state.json',
                        f"package is bound to route {state.get('route_id')!r}, the active route is {route.get('route_id')!r}; "
                        'record the review from that route, or finish the package with getzilla_change.py transition')
            elif route and route.get('status') == state['status'] == 'blocked' and history:
                last = history[-1]
                reason = last.get('reason')
                if (last.get('to') == 'blocked' and last.get('from') in {'implementing', 'verifying', 'reviewing'}
                        and _timestamp(last.get('at')) and isinstance(reason, str)
                        and reason.strip() and len(reason.encode('utf-8')) <= 4096):
                    result['blocked_reason'] = reason.strip()
        except SpecError:
            add('state_invalid', f'{relative}/state.json', 'package state is malformed or has an invalid stage')
    severity = 'error' if result['required_stage'] else 'expected' if result['stage'] == 'draft' else 'warning'
    raw = read('change-spec.yaml', MAX_SPEC_BYTES)
    if raw is not None:
        try:
            try:
                spec = _parse_canonical_json(raw, Path('change-spec.yaml'))
            except SpecError:
                if raw.lstrip().startswith((b'{', b'[')):
                    raise
                spec = parse_yaml_subset(raw.decode('utf-8', 'strict'))
                _bounded_walk(spec)
                if not isinstance(spec, dict) or spec.get('schema_version') != 1:
                    raise SpecError('invalid historical spec')
            if spec.get('change_id') != change_id:
                add('package_identity_mismatch', f'{relative}/change-spec.yaml', 'specification change identity differs')
            if spec.get('schema_version') == 1:
                add('legacy_spec', f'{relative}/change-spec.yaml', 'historical spec cannot establish current typed completeness', 'warning')
            else:
                validate_spec(spec, schema_only=True)
                for field in ('success_metric', 'target'):
                    if spec['objective'][field] == 'UNKNOWN':
                        add('objective_unresolved', f'{relative}/change-spec.yaml', 'objective is not resolved', severity, field=f'objective.{field}')
                if not spec['acceptance_criteria']:
                    add('acceptance_criteria_missing', f'{relative}/change-spec.yaml', 'no typed acceptance criteria are declared', severity)
        except (SpecError, UnicodeError, OSError, RecursionError):
            add('spec_invalid', f'{relative}/change-spec.yaml', 'typed specification cannot be validated')

    checkpoints = state.get('checkpoints', [])
    invalid_checkpoints = (
        not isinstance(checkpoints, list) or len(checkpoints) > 2
        or any(
            not isinstance(row, dict) or not isinstance(row.get('kind'), str)
            or row['kind'] not in {'initial', 'implementation'}
            or row.get('change_id') != change_id or row.get('route_id') != state.get('route_id')
            or not _timestamp(row.get('observed_at'))
            or (row.get('head') is not None and (not isinstance(row['head'], str) or not _SHA.fullmatch(row['head'])))
            for row in checkpoints
        )
    )
    if invalid_checkpoints or len({row['kind'] for row in checkpoints}) != len(checkpoints):
        add('checkpoint_invalid', f'{relative}/state.json', 'checkpoint collection is invalid')
        result['initial_checkpoint'] = {'head': None}
    else:
        initial = [row for row in checkpoints if row.get('kind') == 'initial']
        if initial:
            result['initial_checkpoint'] = {'head': initial[0].get('head')}
    if state.get('checkpoint_mirror_pending'):
        add('checkpoint_mirror_pending', f'{relative}/state.json', 'canonical checkpoint awaits its evidence README mirror')

    text_files = list(PACKAGE_MARKDOWN)
    accounting = state.get('evidence_accounting')
    if accounting is None:
        add('legacy_evidence_accounting', f'{relative}/state.json', 'this package has no typed evidence accounting; no migration was performed', 'warning')
    else:
        try:
            rows = accounting_rows(accounting)
        except InspectionError as exc:
            add(exc.code, f'{relative}/state.json', str(exc))
            rows = None
        ids: set[str] = set()
        receipt_kinds: set[str] = set()
        def observe(row):
            result['obligations'].append({
                key: row.get(key)
                for key in ('id', 'kind', 'receipt_kind', 'status', 'reason', 'outcome', 'recorded_at', 'reference')
            })
        for row in rows or []:
            try:
                reference = obligation_reference(row, ids, receipt_kinds, observe=observe)
                if reference is not None:
                    report = read(reference)
                    if report is not None and not report.strip():
                        add('evidence_reference_empty', f'{relative}/{reference}', 'recorded evidence reference is empty')
                    if reference not in text_files:
                        text_files.append(reference)
            except InspectionError as exc:
                add(exc.code, f'{relative}/state.json', str(exc), field='evidence_accounting.obligations')
        required = (route or {}).get('required_evidence', [])
        if (
            not isinstance(required, list) or len(required) > len(RECEIPT_KINDS)
            or any(not isinstance(kind, str) or kind not in RECEIPT_KINDS for kind in required)
            or len(set(required)) != len(required)
        ):
            add('obligation_invalid', f'{relative}/state.json', 'route receipt obligation list is invalid')
        else:
            for kind in sorted(set(required) - receipt_kinds) if rows is not None else []:
                add('obligation_missing', f'{relative}/state.json', f'required receipt kind has no accounting: {kind}', severity)

    for name in text_files:
        raw = read(name)
        if raw is None:
            continue
        try:
            text = raw.decode('utf-8', 'strict')
        except UnicodeError:
            add('invalid_encoding', f'{relative}/{name}', 'selected text is not valid UTF-8')
            continue
        if name.endswith('.md'):
            if name == 'tasks.md':
                for number, task in _pending_task_lines(text):
                    result['pending_tasks_count'] += 1
                    if len(result['pending_tasks']) < MAX_PENDING_TASKS:
                        result['pending_tasks'].append({'line': number, 'text': task[:240]})
            for number, line in _current_lines(text):
                if line in {'<!--RUNTABLE-->', '- [ ] Given ..., when ..., then ...'} or _TEMPLATE.search(line):
                    add('template_unexpanded', f'{relative}/{name}', 'current template slot is unexpanded', severity, line=number)
    if any(item['severity'] == 'error' for item in findings):
        result['status'] = 'incomplete'
    elif not result['stage'] or any(item['code'] == 'legacy_spec' for item in findings):
        result['status'] = 'unknown'
    else:
        result['status'] = 'draft' if result['stage'] == 'draft' else 'complete'
    return result


def _git_registration_absent(root: Path) -> bool:
    """Prove only exact leaf absence; present metadata is not Git qualification."""
    with fsx.ReadOnlyBoundRoot(root) as binding:
        with binding.parent('.git') as (parent, name, check):
            try:
                fsx.lstat_at(parent, name)
            except FileNotFoundError:
                check()
                try:
                    fsx.lstat_at(parent, name)
                except FileNotFoundError:
                    check()
                    return True
                raise ValueError('Git registration appeared during observation')
            check()
    return False


def _git_read(root: Path, arguments: list[str]) -> tuple[int, bytes]:
    try:
        # A proven Gitless source has an inventory, but no parent Git identity.
        # Do not invoke Git discovery there, or turn unsafe/unavailable metadata
        # into absence. Present registrations still use the hardened reader.
        if _git_registration_absent(root):
            code = 1 if arguments == ['rev-parse', '--show-prefix', '--is-inside-work-tree'] else 128
            return code, b''
        code, output, _ = run_git_read(
            root, arguments, stdout_limit=MAX_GIT_BYTES, stderr_limit=4096,
            timeout=GIT_TIMEOUT_SECONDS,
        )
        return code, output
    except (ArchitectureError, OSError, ValueError) as exc:
        raise InspectionError('git_unavailable', 'bounded Git query failed or exceeded a limit') from exc


def _product_path(path: str) -> bool:
    parts = path.split('/')
    return not (
        path.startswith(('engineering/changes/', '.getzilla/runtime/'))
        or any(part in {'.git', '__pycache__', '.pytest_cache', 'node_modules', 'vendor'} for part in parts)
        or path.endswith(('.pyc', '.pyo')) or path == '.coverage' or path.startswith('coverage/')
    )


def _filesystem_name(raw: bytes) -> str | dict[str, str]:
    """Preserve filename bytes without introducing forbidden JSON surrogates."""
    if not raw or len(raw) > MAX_FILESYSTEM_NAME_BYTES:
        raise InspectionError('git_name_limit', 'filesystem name exceeds the observation limit')
    try:
        return raw.decode('utf-8', 'strict')
    except UnicodeDecodeError:
        # A literal name resembling this record remains a string, so identities
        # cannot collide with escaped or replacement-character display names.
        return {'encoding': 'hex', 'value': raw.hex()}


def _dirty_paths(raw: bytes) -> list[str | dict[str, str]]:
    if raw and not raw.endswith(b'\0'):
        raise InspectionError('git_status_invalid', 'Git status output is incomplete')
    records = raw.split(b'\0')[:-1]
    paths: set[bytes] = set()
    index = 0
    count = 0
    while index < len(records):
        record = records[index]
        index += 1
        if len(record) < 4 or record[2:3] != b' ' or any(char not in b' MADRCUT?!' for char in record[:2]):
            raise InspectionError('git_status_invalid', 'Git status record is invalid')
        names = [record[3:]]
        if b'R' in record[:2] or b'C' in record[:2]:
            if index >= len(records):
                raise InspectionError('git_status_invalid', 'Git rename source is missing')
            names.append(records[index])
            index += 1
        for raw_path in names:
            count += 1
            if count > MAX_DIRTY_PATHS:
                raise InspectionError('git_status_limit', 'dirty path count exceeds the observation limit')
            path = os.fsdecode(raw_path)
            if not path or path.startswith('/') or any(part in {'', '.', '..'} for part in path.split('/')):
                raise InspectionError('git_status_invalid', 'Git emitted an invalid repository path')
            if _product_path(path):
                paths.add(raw_path)
    names: list[str | dict[str, str]] = []
    representation_bytes = 0
    for path_bytes in sorted(paths):
        name = _filesystem_name(path_bytes)
        # Bound the ASCII JSON form too: README mirrors use it, and hexadecimal
        # byte names expand. Reserve per-entry space for nested pretty printing.
        representation_bytes += len(json.dumps(name, ensure_ascii=True)) + 64
        if representation_bytes > MAX_PATH_REPRESENTATION_BYTES:
            raise InspectionError('git_path_representation_limit', 'encoded dirty paths exceed the checkpoint observation limit')
        names.append(name)
    return names


def collect_worktree(root: Path, route: dict[str, Any] | None, initial_checkpoint: dict[str, Any] | None = None) -> dict[str, Any]:
    """Observe bounded Git metadata without refreshing the index or inventing a base."""
    route_base = (route or {}).get('base_commit')
    base = initial_checkpoint.get('head') if initial_checkpoint is not None else route_base
    result: dict[str, Any] = {
        'observed_at': now_utc(), 'git_available': False, 'branch': None, 'detached': None,
        'head': None, 'route_base': route_base, 'diagnostic_base': base,
        'base_source': 'initial_checkpoint' if initial_checkpoint is not None else 'route_base',
        'commits_ahead': None, 'dirty_product_state': 'unknown', 'dirty_product_paths': [],
        'uncommitted_product_zero_ahead': None, 'findings': [],
    }

    def warn(code: str, message: str) -> None:
        result['findings'].append(_finding(code, '', message, 'warning'))

    try:
        # An empty prefix inside a work tree identifies its actual root without
        # decoding an absolute path (which may contain non-UTF8 bytes/newlines).
        code, location = _git_read(root, ['rev-parse', '--show-prefix', '--is-inside-work-tree'])
        if code or location != b'\ntrue\n':
            warn('git_root_unknown', 'selected directory is not a Git working-tree root')
            return result
        code, output = _git_read(root, ['rev-parse', '--verify', 'HEAD^{commit}'])
        head = output.decode('ascii', 'strict').strip()
        if code or not _SHA.fullmatch(head):
            warn('git_head_unknown', 'Git repository or exact HEAD is unavailable')
            return result
        result.update(git_available=True, head=head)
        code, branch = _git_read(root, ['symbolic-ref', '--quiet', '--short', 'HEAD'])
        if code == 0 and branch.endswith(b'\n'):
            result.update(branch=_filesystem_name(branch[:-1]), detached=False)
        elif code == 1:
            result['detached'] = True
        else:
            warn('git_branch_unknown', 'current branch could not be observed')
        code, output = _git_read(root, ['status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignore-submodules=all', '--renames'])
        if code:
            warn('git_status_unknown', 'working-tree status query failed')
        else:
            try:
                paths = _dirty_paths(output)
                result.update(dirty_product_paths=paths, dirty_product_state='dirty' if paths else 'clean')
            except InspectionError as exc:
                warn(exc.code, str(exc))
        if not isinstance(base, str) or not _SHA.fullmatch(base):
            warn('git_base_unknown', 'named diagnostic base is missing or invalid; no HEAD fallback was used')
        else:
            code, resolved = _git_read(root, ['rev-parse', '--verify', f'{base}^{{commit}}'])
            if code or resolved.strip() != base.encode('ascii'):
                warn('git_base_unknown', 'named diagnostic base is not an available commit')
            else:
                code, _ = _git_read(root, ['merge-base', '--is-ancestor', base, head])
                if code:
                    warn('git_base_unknown', 'named diagnostic base is not a known ancestor of HEAD')
                else:
                    code, count = _git_read(root, ['rev-list', '--count', f'{base}..{head}'])
                    if code or not re.fullmatch(rb'[0-9]{1,12}\n', count):
                        warn('git_count_unknown', 'commit count query failed or returned invalid output')
                    else:
                        result['commits_ahead'] = int(count)
        code, current = _git_read(root, ['rev-parse', '--verify', 'HEAD^{commit}'])
        if code or current.strip() != head.encode('ascii'):
            raise InspectionError('git_snapshot_changed', 'HEAD changed during the observation')
        if result['commits_ahead'] is not None and result['dirty_product_state'] != 'unknown':
            result['uncommitted_product_zero_ahead'] = result['commits_ahead'] == 0 and bool(result['dirty_product_paths'])
            if result['uncommitted_product_zero_ahead']:
                warn('uncommitted_product_zero_ahead', f"work needs a checkpoint: dirty product paths and zero commits since {result['base_source']}; interruption is only a candidate")
    except (InspectionError, UnicodeError) as exc:
        warn(exc.code if isinstance(exc, InspectionError) else 'git_output_invalid', 'Git observation is incomplete; unavailable values remain unknown')
        result.update(commits_ahead=None, dirty_product_state='unknown', uncommitted_product_zero_ahead=None)
    return result


def diagnostic_messages(package: dict[str, Any], worktree: dict[str, Any] | None = None) -> list[str]:
    findings = package['findings'] + (worktree['findings'] if worktree else [])
    return [f"{item['code']}: {item['message']}" for item in findings if item['severity'] in {'error', 'warning', 'expected'}][:12]


def receipt_inputs_unavailable(package: dict[str, Any]) -> bool:
    """Do not hand a known unsafe selected path to legacy receipt path readers."""
    return any(item['code'] in {
        'file_unsafe', 'file_unavailable', 'file_changed', 'file_too_large',
        'inspection_limit', 'state_invalid', 'spec_invalid', 'package_identity_mismatch',
    } for item in package['findings'])


@serialized_task
def synchronize_accounting(root: Path, route: dict[str, Any], required: list[str]) -> None:
    """Append unrun obligations before the route exposes its expanded plan.

    A subsequent route CAS failure may leave extra not_run rows. They confer no
    receipt authority and are retained for an idempotent retry, never rolled back.
    """
    from .continuity import validate_package_state
    from .receipts import RECEIPT_KINDS
    from .spec import MAX_SPEC_BYTES, _parse_canonical_json
    from .state import get_active_change, CLOSED_CHANGE_STATUSES
    from .workflow_storage import valid_package_path
    require_route_owner(root, route)
    if get_active_route(root) != route:
        raise ValueError('route changed before accounting synchronization')
    if (not isinstance(required, list) or len(required) > len(RECEIPT_KINDS)
            or any(not isinstance(kind, str) or kind not in RECEIPT_KINDS for kind in required)
            or len(set(required)) != len(required)):
        raise ValueError('invalid selected evidence accounting')
    active = get_active_change(root)
    if active is None and route.get('change_id') is None:
        return
    if (not isinstance(active, dict) or set(active) != {'change_id', 'path'}
            or active['change_id'] != route.get('change_id')
            or not valid_package_path(active['path'], active['change_id'])):
        raise ValueError('selected accounting package does not match task')
    relative = active['path'] + '/state.json'
    def refuse(code, _path, message):
        raise InspectionError(code, message)
    inputs = _PackageReadClosure(root, active['path'], refuse)
    def read_input(name, limit=MAX_FILE_BYTES):
        return inputs.read(name, min(limit, inputs.remaining_bytes))
    raw = read_input('state.json')
    document = _parse_canonical_json(raw, root / relative)
    validate_package_state(document, route, active['change_id'])
    if document['status'] in CLOSED_CHANGE_STATUSES:
        raise ValueError('closed package accounting cannot be changed')
    rows = accounting_rows(document.get('evidence_accounting'))
    ids: set[str] = set()
    kinds: set[str] = set()
    references = set()
    read_input('change-spec.yaml', MAX_SPEC_BYTES)
    for row in rows:
        reference = obligation_reference(row, ids, kinds)
        if reference is not None and reference not in references:
            report = read_input(reference)
            if not report.strip():
                raise ValueError('accounting report unavailable')
            report.decode('utf-8', 'strict')
            references.add(reference)
    for name in PACKAGE_MARKDOWN:
        read_input(name).decode('utf-8', 'strict')
    missing = sorted(set(required) - kinds)
    if not missing:
        return
    changed = copy.deepcopy(document)
    for kind in missing:
        if kind in ids:
            raise ValueError('new accounting obligation identity conflicts')
        changed['evidence_accounting']['obligations'].append({
            'id': kind, 'kind': 'receipt', 'receipt_kind': kind, 'status': 'not_run',
            'reason': 'Selected by reconciled review plan; evidence not yet recorded.',
        })
    accounting_rows(changed['evidence_accounting'])
    encoded = (json.dumps(changed, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')
    if len(encoded) > MAX_FILE_BYTES:
        raise ValueError('accounting state exceeds consumer byte bound')
    inputs.validate_state_replacement(encoded)
    if (get_active_route(root) != route or get_active_change(root) != active
            or read_package_file(root, relative, MAX_FILE_BYTES) != raw):
        raise ValueError('package or route changed before accounting publication')
    durable_json(root, root / relative, changed)
    require_route_owner(root, route)
    if (get_active_route(root) != route or get_active_change(root) != active
            or read_package_file(root, relative, MAX_FILE_BYTES) != encoded):
        raise ValueError('package or route changed during accounting publication')


def synchronize_review_accounting(root: Path, route: dict[str, Any], required: list[str]) -> Callable[[], None]:
    """Use the canonical bounded accounting writer; recheck its exact publication."""
    from .state import get_active_change, _route_document
    require_route_owner(root, route)
    synchronize_accounting(root, route, required)
    active = get_active_change(root)
    expected = _route_document(root, root / active['path'] / 'state.json') if active else None
    def assert_current() -> None:
        require_route_owner(root, route)
        if get_active_change(root) != active or (active and _route_document(root, root / active['path'] / 'state.json') != expected):
            raise ValueError('selected package changed during reconciliation')
    return assert_current
