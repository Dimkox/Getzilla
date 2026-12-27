from __future__ import annotations

import hashlib
import json
import locale
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

RUNTIME_REL = Path('.getzilla/runtime')


def _observed_run(*args, **kwargs):
    # No imports or extra executor when no verification context is active.
    journal = sys.modules.get(__package__ + '.verification_journal')
    writer, node = journal.action_sink() if journal is not None else (None, None)
    if writer is None:
        return subprocess.run(*args, **kwargs)
    with journal.span('source-command', stage='command') as detail:
        frame = sys._getframe(1)
        try:
            relative = Path(frame.f_code.co_filename).relative_to(writer.source_root).as_posix()
            if (len(relative) <= 256 and re.fullmatch(r'(?:tests|scripts|\.getzilla/getzilla)/[A-Za-z0-9_./-]+\.py', relative)
                    and all(p not in {'', '.', '..'} for p in relative.split('/'))):
                journal._emit(writer, 'command', 'unknown', nodeid=node, step='source-command', location=(relative, frame.f_lineno))
        except (ValueError, AttributeError):
            pass
        finally:
            del frame
        result = subprocess.run(*args, **kwargs)
        code = getattr(result, 'returncode', None)
        if type(code) is int:
            detail.update(code=code, outcome='pass' if code == 0 else 'fail')
        return result


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def find_root(start: str | Path | None = None) -> Path:
    current = Path(start or os.getcwd()).resolve()
    if current.is_file():
        current = current.parent
    for candidate in [current, *current.parents]:
        if (candidate / '.getzilla').is_dir():
            return candidate
    for candidate in [current, *current.parents]:
        if (candidate / '.git').exists():
            return candidate
    return current


def runtime_dir(root: Path) -> Path:
    path = root / RUNTIME_REL
    path.mkdir(parents=True, exist_ok=True)
    return path


def load_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass


def dump_json(path: Path, data: Any) -> None:
    # Escapes preserve filesystem surrogate code points in valid UTF-8 JSON.
    atomic_write_text(path, json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + '\n')


def run(
    args: list[str],
    *,
    cwd: Path,
    timeout: int = 120,
    env: dict[str, str] | None = None,
    encoding: str | None = None,
    errors: str = 'strict',
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    if not env or 'PATH' not in env:
        # Resolve the same user tools that command_exists() found; an explicit PATH is isolation.
        merged['PATH'] = tool_search_path(merged.get('PATH', ''))
    try:
        options: dict[str, str] = {}
        if encoding is None and os.name == 'nt':
            encoding = 'utf-8'
            merged.setdefault('PYTHONUTF8', '1')
        if encoding is not None:
            options['encoding'] = encoding
        if errors != 'strict':
            options['errors'] = errors
        return _observed_run(
            resolve_command(args, merged.get('PATH', '')),
            cwd=cwd,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=merged,
            check=False,
            **options,
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, '', f'command not found: {args[0]}')
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ''
        stderr = exc.stderr or 'timeout'
        if encoding is not None or errors != 'strict':
            output_encoding = encoding or locale.getpreferredencoding(False)
            if isinstance(stdout, bytes):
                stdout = stdout.decode(output_encoding, errors)
            if isinstance(stderr, bytes):
                stderr = stderr.decode(output_encoding, errors)
        return subprocess.CompletedProcess(args, 124, stdout, stderr)


def user_tool_dirs() -> list[Path]:
    """Existing per-user directories where Getzilla's installers and updater put tools."""
    home = Path.home()
    dirs = [home / '.getzilla' / 'bin', home / '.local' / 'bin', home / '.grok' / 'bin']
    appdata = os.environ.get('APPDATA')
    if os.name == 'nt' and appdata:
        version = f'Python{sys.version_info[0]}{sys.version_info[1]}'
        dirs += [Path(appdata) / 'npm', Path(appdata) / 'Python' / version / 'Scripts']
    return [path for path in dirs if path.is_dir()]


def environment_scripts_dir() -> Path | None:
    """Scripts directory of the running interpreter's virtual environment, if it runs in one.

    Getzilla's own .venv holds the pinned ruff and bandit; it is never on a bare install's PATH.
    """
    if sys.prefix == sys.base_prefix:
        return None
    scripts = sysconfig.get_path('scripts')
    return Path(scripts) if scripts and Path(scripts).is_dir() else None


def tool_search_path(path: str | None = None) -> str:
    """``path`` (default: this process's PATH) extended with Getzilla's tool directories.

    Hooks, verifiers and agent subprocesses often lack the login PATH that the installers
    extend. The running virtual environment comes first, as activation would put it, so its
    pinned tools win; absent user tool directories are appended after every PATH entry.
    """
    current = os.environ.get('PATH', '') if path is None else path
    entries = [entry for entry in current.split(os.pathsep) if entry]
    scripts = environment_scripts_dir()
    if scripts is not None:
        key = os.path.normcase(os.path.abspath(scripts))
        entries = [str(scripts), *(entry for entry in entries
                                   if os.path.normcase(os.path.abspath(entry)) != key)]
    known = {os.path.normcase(os.path.abspath(entry)) for entry in entries}
    extra = [str(directory) for directory in user_tool_dirs()
             if os.path.normcase(os.path.abspath(directory)) not in known]
    return os.pathsep.join(entries + extra)


def find_tool(name: str) -> str | None:
    return shutil.which(name, path=tool_search_path())


def resolve_command(args: list[str], path: str) -> list[str]:
    """``args`` with a bare program name resolved against ``path`` on Windows.

    CreateProcess searches the parent's PATH, not the child's, and appends only ``.exe``: npm's
    ``.cmd`` shims (qwen, codex, gemini) and tools in the user directories would not start.
    POSIX exec already searches the child's PATH, so ``args`` is returned unchanged there.
    """
    if os.name != 'nt' or not args or os.path.dirname(args[0]):
        return args
    found = shutil.which(args[0], path=path)
    return [found, *args[1:]] if found else args


def command_exists(name: str) -> bool:
    return find_tool(name) is not None


def _git_observation(root, arguments, *, timeout=30):
    from .architecture_diff import run_git_read
    code, output, error = run_git_read(root, list(arguments), timeout=timeout)
    return subprocess.CompletedProcess(['git', *arguments], code, output, error)


def git_output(root: Path, *args: str) -> str | None:
    if not command_exists('git'):
        return None
    try:
        proc = _git_observation(root, args)
    except (OSError, ValueError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode('utf-8', 'replace').strip()


def git_head(root: Path) -> str | None:
    return git_output(root, 'rev-parse', 'HEAD')


def git_default_base(root: Path) -> str | None:
    """Use the same trusted PR target as verification, but bind its exact ancestor."""
    from .git_ranges import _select_local_pr_target

    target = _select_local_pr_target(root)
    if isinstance(target, dict):
        # An ambiguous, malformed or untrusted explicit target is not a fallback.
        return None
    if target is None:
        return git_head(root)
    value = git_output(root, 'merge-base', '--all', target[1], 'HEAD')
    bases = value.splitlines() if value else []
    if len(bases) != 1 or re.fullmatch(r'[0-9a-f]{40}', bases[0]) is None:
        return None
    return bases[0]




def _fingerprint_noise(rel: str) -> bool:
    # Git -z and relative_to(...).as_posix() already use directory slashes.
    # Backslashes in these paths are literal filename data on POSIX.
    parts = rel.split('/')
    if rel.startswith('.getzilla/runtime/'):
        return True
    if '__pycache__' in parts or '.pytest_cache' in parts or 'node_modules' in parts or 'vendor' in parts:
        return True
    if rel.endswith(('.pyc', '.pyo')):
        return True
    if rel in {'.coverage'} or rel.startswith('coverage/'):
        return True
    return False


def _git_paths(root: Path, *args: str) -> set[str] | None:
    try:
        # -z emits filesystem bytes, not quoted text. Binary mode also avoids
        # newline translation changing legal carriage returns in filenames.
        proc = _git_observation(root, args, timeout=60)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    # An unsuccessful or malformed inventory cannot establish untracked ownership.
    if proc.returncode != 0 or (proc.stdout and not proc.stdout.endswith(b'\0')):
        return None
    return {os.fsdecode(path) for path in proc.stdout.split(b'\0') if path}


def _git_name_status(root: Path, *args: str) -> list[dict[str, str]] | None:
    try:
        # Name-status records use one NUL-delimited field per status/path.  A
        # rename or copy has an additional original-path field.
        proc = _git_observation(root, args, timeout=60)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or (proc.stdout and not proc.stdout.endswith(b'\0')):
        return None

    fields = proc.stdout.split(b'\0')
    if fields and fields[-1] == b'':
        fields.pop()
    records: list[dict[str, str]] = []
    index = 0
    while index < len(fields):
        status = os.fsdecode(fields[index])
        index += 1
        if not status:
            return None
        if status[:1] in {'R', 'C'}:
            if index + 1 >= len(fields):
                return None
            original_path = os.fsdecode(fields[index])
            path = os.fsdecode(fields[index + 1])
            index += 2
            records.append({
                'status': status,
                'original_path': original_path,
                'path': path,
            })
        else:
            if index >= len(fields):
                return None
            records.append({
                'status': status,
                'path': os.fsdecode(fields[index]),
            })
            index += 1
    return records


def changed_file_statuses(
    root: Path,
    base: str | None = None,
    *,
    include_worktree: bool = True,
    include_untracked: bool = True,
    rename_detection: bool = True,
) -> list[dict[str, str]] | None:
    """Return focused-only Git status records without changing ``changed_files``.

    The ordinary changed-file inventory intentionally returns names for the
    repository fingerprint.  Focused verification additionally needs Git's
    status and rename/copy provenance so it can reject unsafe landing/test
    changes instead of treating them as ordinary modifications.

    ``rename_detection`` selects the provenance flags on every diff read.  It stays on by
    default because the landing lane wants to see a rename or a copy.  The documentation/state
    lane turns it off: a scaffolded change package is byte-similar to an older one, so copy
    detection would report it as ``C0xx`` and push every evidence-carrying pull request back to
    the full suite, while ``--no-renames`` still reports a *removed* path as ``D``.
    """
    if not command_exists('git') or not git_head(root):
        return None

    provenance = (
        ('--find-renames', '--find-copies', '--find-copies-harder')
        if rename_detection
        else ('--no-renames',)
    )
    records: list[dict[str, str]] = []

    def add_diff(source: str, *arguments: str) -> bool:
        parsed = _git_name_status(root, *arguments)
        if parsed is None:
            return False
        for item in parsed:
            item['source'] = source
            records.append(item)
        return True

    if base is not None and not add_diff(
        f'range:{base}',
        'diff', '--name-status', *provenance, '-z', f'{base}...HEAD',
    ):
        return None
    if include_worktree:
        if not add_diff(
            'index', 'diff', '--name-status', *provenance, '-z', '--cached',
        ):
            return None
        if not add_diff(
            'worktree', 'diff', '--name-status', *provenance, '-z',
        ):
            return None
    if include_untracked:
        untracked = _git_paths(root, 'ls-files', '--others', '--exclude-standard', '-z')
        if untracked is None:
            return None
        records.extend(
            {
                'status': '??',
                'path': path,
                'source': 'untracked',
            }
            for path in sorted(untracked)
            if not (_fingerprint_noise(path) or path.startswith('.qwen/tmp/'))
        )
    return records


def changed_files(root: Path, base: str | None = None) -> list[str]:
    paths: set[str] = set()
    indexed = _git_paths(root, 'ls-files', '--cached', '-z')
    if git_head(root):
        commands = [
            ['diff', '--name-only', '--no-renames', '-z', '--cached'],
            ['diff', '--name-only', '--no-renames', '-z'],
        ]
        if base:
            commands.insert(0, ['diff', '--name-only', '--no-renames', '-z', f'{base}...HEAD'])
        tracking_known = indexed is not None
        for command in commands:
            changed = _git_paths(root, *command)
            if changed is None:
                tracking_known = False
            else:
                # Diff provenance also protects staged deletions, absent from the index.
                paths.update(changed)
        for rel in _git_paths(root, 'ls-files', '--others', '--exclude-standard', '-z') or ():
            if (rel in paths or rel in (indexed or ()) or not tracking_known
                    or not (_fingerprint_noise(rel) or rel.startswith('.qwen/tmp/'))):
                paths.add(rel)
        return sorted(paths)

    # No HEAD is not proof of untracked ownership: retain scratch and every index
    # entry, including staged files subsequently removed from the worktree.
    paths.update(indexed or ())
    for path in root.rglob('*'):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel == '.git' or rel.startswith('.git/'):
            continue
        if (indexed is not None and rel not in indexed
                and (_fingerprint_noise(rel) or rel.startswith('.venv/'))):
            continue
        paths.add(rel)
    return sorted(paths)


def file_sha256(path: Path, *, strict_root: Path | None = None) -> str:
    if strict_root is not None:
        from .fsx import ReadOnlyBoundRoot
        with ReadOnlyBoundRoot(strict_root) as binding:
            snapshot = binding.read(path.relative_to(strict_root).as_posix())
            if snapshot is None:
                raise ValueError('grant source disappeared')
            return snapshot.sha256
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _grant_index_entries(root: Path, excluded: set[str]) -> bytes:
    """Bind staged blobs separately: worktree bytes can conceal a different index."""
    try:
        proc = _git_observation(root, ['ls-files', '--stage', '-z'], timeout=60)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise ValueError('cannot establish grant index inventory') from exc
    if proc.returncode != 0 or (proc.stdout and not proc.stdout.endswith(b'\0')):
        raise ValueError('cannot establish grant index inventory')
    entries = []
    for entry in proc.stdout.split(b'\0'):
        if not entry:
            continue
        metadata, separator, path = entry.partition(b'\t')
        if (not separator or not path
                or not re.fullmatch(rb'(100644|100755|120000|160000) ([0-9a-f]{40}|[0-9a-f]{64}) 0', metadata)):
            raise ValueError('grant index inventory is malformed or unmerged')
        if os.fsdecode(path) not in excluded:
            entries.append(entry)
    return b'\0'.join(entries)


def tree_fingerprint(root: Path, exclude: Iterable[str] = (), *, anchor: str | None = None,
                     strict: bool = False) -> str:
    """Legacy HEAD/worktree binding, or independent committed/index/worktree edit binding."""
    skipped = {str(item).replace('\\', '/') for item in exclude}
    if strict and not anchor:
        raise ValueError('strict grant observation requires an anchor')
    digest = hashlib.sha256()
    head = anchor or git_head(root) or 'NO_HEAD'
    digest.update(head.encode())
    inventory = changed_file_statuses(root, anchor, rename_detection=False) if anchor else None
    if anchor and inventory is None:
        raise ValueError('cannot establish complete grant file inventory')
    if anchor:
        # HEAD outside the grant must still equal its anchor, even when initial
        # dirty bytes have been restored over a different committed version.
        if any(item['source'] == f'range:{anchor}'
               and item['path'] not in skipped for item in inventory):
            raise ValueError('committed source changed outside granted files')
        digest.update(b'\0index\0' + _grant_index_entries(root, skipped) + b'\0worktree\0')
    paths = sorted({item['path'] for item in inventory}) if inventory is not None else changed_files(root)
    for rel in paths:
        # Git -z paths already use slash separators; POSIX backslashes are data.
        # Retain normalization only for legacy, non-anchored digest compatibility.
        if (rel if anchor else rel.replace('\\', '/')) in skipped:
            continue
        digest.update(os.fsencode(rel))
        path = root / rel
        try:
            before = path.lstat() if strict and (path.exists() or path.is_symlink()) else None
            if anchor and path.exists():
                digest.update(str(path.lstat().st_mode).encode())
            if path.is_symlink():
                digest.update(os.fsencode(os.readlink(path)))
            elif path.is_file():
                digest.update((file_sha256(path, strict_root=root) if strict else file_sha256(path)).encode())
            else:
                if strict and before is not None:
                    raise ValueError('grant source is not a regular file or link')
                digest.update(b'MISSING')
            if strict:
                after = path.lstat() if path.exists() or path.is_symlink() else None
                fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
                def identity(info):
                    return None if info is None else tuple(getattr(info, key) for key in fields)
                if identity(before) != identity(after):
                    raise ValueError('grant source changed during observation')
        except OSError:
            if strict:
                raise ValueError('grant source observation unavailable') from None
            digest.update(b'ERROR')
    return digest.hexdigest()


def slugify(value: str, max_length: int = 48) -> str:
    value = value.lower().strip()
    value = re.sub(r'[^a-zа-яё0-9]+', '-', value, flags=re.IGNORECASE)
    value = value.strip('-') or 'change'
    return value[:max_length].rstrip('-')


def unique_ordered(items: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def safe_relative_path(root: Path, raw: str | Path) -> str | None:
    try:
        path = Path(raw)
        absolute = path.resolve() if path.is_absolute() else (root / path).resolve()
        rel = absolute.relative_to(root.resolve())
        return rel.as_posix()
    except (ValueError, OSError):
        return None


def read_text_limited(path: Path, limit: int = 2_000_000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ''
    if len(data) > limit or b'\x00' in data:
        return ''
    return data.decode('utf-8', errors='replace')
