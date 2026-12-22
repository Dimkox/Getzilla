"""Update third-party tools: agent CLIs and workflow sources to latest, OSV data, pinned OpenGrep.

Runs only when a person starts it (`python3 scripts/getzilla_update.py`); the
installers offer it at the end and wait for an explicit yes. Nothing here
touches a project: sources are cloned under ``~/.getzilla/vendor``, the OSV
mirror lives in ``~/.getzilla/osv`` and tools in ``~/.getzilla/bin``.

``GETZILLA_UPDATE_MIRROR=<dir>`` replaces every download host with a local
directory and nothing reaches the network (see ``Mirror``).
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import hmac
import json
import os
import secrets
import platform as platform  # compatibility module export
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import urllib.parse
import zipfile
import zlib as zlib  # compatibility module export
from urllib.error import HTTPError as HTTPError  # compatibility export
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping

from . import STACK_DIR, fsx
from .state import _open_lock_guard
from .release_transport import (  # noqa: F401 compatibility exports preserve exact release contract
    Result,
    _replace_bytes,
    OPENGREP_ASSETS,
    OPENGREP_DOWNLOAD,
    OPENGREP_VERSION,
    _RELEASE_HOSTS,
    _RELEASE_OPENER,
    _ReleaseRedirect,
    _platform_key,
    _release_fetch,
    _release_origin,
    _release_refusal,
    _sha256_file,
    TransferProgress,
    home_dir,
    progress_step,
    reporting,
)

from .security_data import OSV_BUCKET, OSV_ECOSYSTEMS, copy_snapshot, osv_coverage, publish_snapshot

STATE_FILE = 'update-state.json'
LOCK_FILE = 'update.lock'
LOCK_STALE_SECONDS = 3600
DEFAULT_INTERVAL_HOURS = 1.0
SOURCES = {
    'superpowers': 'https://github.com/obra/superpowers.git',
    'bmad': 'https://github.com/bmad-code-org/BMAD-METHOD.git',
    'spec-kit': 'https://github.com/github/spec-kit.git',
    'vibevm': 'https://github.com/vibevm/vibevm.git',
}
NPM_AGENTS = {
    'qwen': '@qwen-code/qwen-code@latest',
    'codex': '@openai/codex@latest',
    'gemini': '@google/gemini-cli@latest',
    'copilot': '@github/copilot@latest',
}
# OpenGrep is an executable the verifier runs, so it is pinned to one release and
# every asset is checked against its SHA-256 before it is written (issue #39).
# Keep OPENGREP_VERSION and the linux/x86_64 digest in lockstep with
# trust-ci/runner.Dockerfile, which the CI workflow verifies the same way
# (tests/test_updater.py enforces it). Digests are the release's published asset
# digests; bump all of them together.
PATH_MARKER = '# Getzilla: tools in ~/.getzilla/bin'
MIRROR_ENV = 'GETZILLA_UPDATE_MIRROR'
MIRROR_MANIFEST = 'getzilla-mirror.json'
# Where each download host lives inside an offline mirror; the first matching prefix wins.
MIRROR_LAYOUT = (
    (f'{OSV_BUCKET}/', 'osv'),
    ('https://github.com/opengrep/opengrep/releases/download/', 'opengrep'),
    ('https://github.com/', 'git'),
)

Runner = Callable[[list[str], Path | None], subprocess.CompletedProcess]
Fetch = Callable[[str], bytes]
Assets = Mapping[tuple[str, str], tuple[str, str]]
Report = Callable[[Result], None]


def _emit(report: Report | None, results: list[Result]) -> list[Result]:
    if report is not None:
        for item in results:
            report(item)
    return results




@dataclass(frozen=True)
class Mirror:
    """A local directory that replaces every download host (``GETZILLA_UPDATE_MIRROR``).

    Layout: ``osv/`` contains validated snapshots (manifest plus content objects,
    the ``GETZILLA_OSV_DB`` layout of known_vulns) and legacy ``all.zip`` exports,
    ``opengrep/v<version>/<asset>`` and ``git/<owner>/<repo>.git``. The pins stay those in this
    module and in toolchain.json, so a mirror of the real files needs nothing else. A mirror of
    small stand-in files (a test fixture) names its own pins in ``getzilla-mirror.json``:
    ``{"opengrep": {"<asset>": "<sha256>"}, "baseline": {"<id>": "<commit>"}}``; each result
    then says that its pin came from the mirror.
    """

    root: Path
    opengrep: Mapping[str, str]
    baseline: Mapping[str, str]

    @classmethod
    def from_environ(cls, environ: Mapping[str, str] | None = None) -> Mirror | None:
        raw = (environ if environ is not None else os.environ).get(MIRROR_ENV, '').strip()
        if not raw:
            return None
        root = Path(raw).expanduser()
        if not root.is_absolute() or not root.is_dir():
            raise ValueError(f'{MIRROR_ENV}={raw} must be an absolute path to a directory')
        manifest = root / MIRROR_MANIFEST
        try:
            pins = json.loads(manifest.read_text(encoding='utf-8')) if manifest.is_file() else {}
        except (OSError, ValueError) as exc:
            raise ValueError(f'{manifest}: {exc}') from exc
        if not isinstance(pins, dict):
            raise ValueError(f'{manifest}: must be a JSON object')
        return cls(root, _mirror_pins(pins, manifest, 'opengrep', r'[0-9a-f]{64}'),
                   _mirror_pins(pins, manifest, 'baseline', r'[0-9a-f]{40}|[0-9a-f]{64}'))

    def path(self, url: str) -> Path:
        for prefix, folder in MIRROR_LAYOUT:
            if url.startswith(prefix):
                parts = url[len(prefix):].split('/')
                if any(part in ('', '.', '..') or '\\' in part for part in parts):
                    break
                return self.root.joinpath(folder, *parts)
        raise ValueError(f'{url} has no place in the offline mirror {self.root}')

    def fetch(self, url: str) -> bytes:
        return self.path(url).read_bytes()

    def url(self, url: str) -> str:
        return self.path(url).as_uri()

    def note(self, pinned: bool) -> str:
        return f' [offline mirror {self.root}' + (f'; pin from {MIRROR_MANIFEST}]' if pinned else ']')


def _mirror_pins(pins: dict, manifest: Path, key: str, digest: str) -> dict[str, str]:
    value = pins.get(key, {})
    if not isinstance(value, dict) or not all(
            isinstance(name, str) and isinstance(pin, str) and re.fullmatch(digest, pin) for name, pin in value.items()):
        raise ValueError(f'{manifest}: "{key}" must map names to lowercase hex digests')
    return dict(value)


def _default_runner(command: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, encoding='utf-8', errors='replace',
                          timeout=900, check=False)  # nosec B603


def _default_fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={'User-Agent': 'getzilla-updater'})  # nosec B310
    with urllib.request.urlopen(request, timeout=300) as response:  # nosec B310
        return response.read()


def _tail(process: subprocess.CompletedProcess) -> str:
    text = (process.stderr or process.stdout or '').strip().splitlines()
    return text[-1] if text else f'exit {process.returncode}'


def update_agents(run: Runner, which: Callable[[str], str | None] = shutil.which, *, root=None, fetch=None,
                  report: Report | None = None, environment_verifier=None, archive_reader=None) -> list[Result]:
    """Update installed agents through the same exact verified managed installer."""
    from .managed_environment import execute
    from .managed_software import install_software
    root = root or home_dir()
    results = []
    # Native calls require the isolated environment-capable runner, never an
    # ambient global npm installer. Explicit test runners may accept **kwargs.
    native = execute if run is _default_runner else run
    environment = {} if environment_verifier is None else {'environment_verifier': environment_verifier}
    if archive_reader is not None:
        environment['archive_reader'] = archive_reader
    for command in (*NPM_AGENTS, 'claude', 'grok'):
        if not which(command):
            continue
        progress_step(f'agent:{command}: python, git, node, npm, {command}')
        installed = install_software(root, STACK_DIR.parent, agent=command,
                                     fetch=fetch or _release_fetch, run=native, which=which, **environment)
        results += _emit(report, [Result('agent:'+command+':'+row['component'],
                                         'ok' if row['status'] == 'complete' else 'fail', json.dumps(row))
                                  for row in installed['components']])
    return results


def update_jscpd(run: Runner, which: Callable[[str], str | None] = shutil.which, *, root=None, fetch=None,
                 environment_verifier=None, archive_reader=None) -> list[Result]:
    from .managed_environment import execute
    from .managed_software import install_software
    progress_step('tool:jscpd: python, git, node, npm, jscpd')
    environment = {} if environment_verifier is None else {'environment_verifier': environment_verifier}
    if archive_reader is not None:
        environment['archive_reader'] = archive_reader
    report = install_software(root or home_dir(), STACK_DIR.parent, tools=('jscpd',),
                              fetch=fetch or _release_fetch, run=execute if run is _default_runner else run, which=which, **environment)
    return [Result('tool:'+row['component'], 'ok' if row['status'] == 'complete' else 'fail', json.dumps(row))
            for row in report['components']]


def update_sources(run: Runner, root: Path, sources: dict[str, str] | None = None, *, fetch=None) -> list[Result]:
    if sources is not None:
        # An offline snapshot/foreign URL cannot establish current official data.
        return [Result('sources', 'fail', 'snapshot source mapping cannot establish current stable releases; existing files preserved')]
    from .current_workflows import prepare_latest
    return [Result(step.component, step.status, step.detail) for step in prepare_latest(root, fetch=fetch or _release_fetch)]




def update_osv(fetch: Fetch, root: Path, *, now: datetime | None = None,
               source_database: Path | None = None, report: Report | None = None) -> list[Result]:
    """Refresh independent ecosystems; local mirrors retain their original verified sync."""
    database = root / 'osv'
    bound_mirror = getattr(fetch, '__self__', None)
    if source_database is None and isinstance(bound_mirror, Mirror):
        source_database = bound_mirror.root / 'osv'
    results = []
    for ecosystem in OSV_ECOSYSTEMS:
        progress_step(f'osv:{ecosystem}')
        try:
            if source_database is not None:
                evidence = copy_snapshot(source_database, database, f'osv:{ecosystem}',
                                         now=now, required_scope={ecosystem})
            else:
                from .security_acquisition import _body, fetch_public
                url = f'{OSV_BUCKET}/{ecosystem}/all.zip'
                response = (fetch_public if fetch is _default_fetch else fetch)(url)
                data = _body(response, url)
                current = now if now is not None else datetime.now(timezone.utc)
                evidence = publish_snapshot(
                    database, f'osv:{ecosystem}', data,
                    acquisition={'last_verified_sync_utc': current.isoformat(), 'retrieval_kind': 'download',
                                 'producer': 'getzilla-native-osv-acquisition-v1'},
                    coverage=osv_coverage(data, ecosystem), now=current)
            detail = f"{evidence['payload_size'] // 1024} KiB; verified sync {evidence['acquisition']['last_verified_sync_utc']}"
            if evidence.get('compatibility_export_warning'):
                detail += '; snapshot committed, legacy all.zip export unavailable'
            results += _emit(report, [Result(f'osv:{ecosystem}', 'ok', detail)])
        except Exception as exc:  # noqa: BLE001 - one ecosystem failing must not stop the others
            from .security_osv_diagnostics import bounded_alias_message, emit_alias_rejection
            emit_alias_rejection(ecosystem, exc)  # Full hashes before the compact200-character projection.
            results += _emit(report, [Result(f'osv:{ecosystem}', 'fail', bounded_alias_message(exc) or str(exc)[:200])])
    return results


def update_opengrep(fetch: Fetch, root: Path, key: tuple[str, str] | None = None,
                    assets: Assets | None = None, *, run: Runner = _default_runner) -> list[Result]:
    if assets is None:
        from .opengrep_releases import install
        try:
            return install(fetch, root, key or _platform_key(), run=run)
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            return [Result('tool:opengrep', 'fail', str(exc)[:400])]
    # Explicit pinned fixture/offline compatibility; never the online latest path.
    pinned = assets.get(key or _platform_key())
    if pinned is None:
        return [Result('tool:opengrep', 'skip', f'no OpenGrep build for {key or _platform_key()}')]
    asset_name, expected = pinned
    version = f'v{OPENGREP_VERSION}'
    target = root / 'bin' / ('opengrep.exe' if asset_name.endswith('.exe') else 'opengrep')
    if _sha256_file(target) == expected:
        if os.name != 'nt' and not os.access(target, os.X_OK):
            target.chmod(0o755)  # a restored or copied binary may have lost its execute bits
        return [Result('tool:opengrep', 'ok', f'{version} (already installed, sha256 verified)')]
    note = ''
    try:
        # Whatever sits at the target now does not match the pin: never leave it runnable,
        # even if the pinned download below fails.
        note = _quarantine(target)
        data = fetch(OPENGREP_DOWNLOAD.format(version=OPENGREP_VERSION, asset=asset_name))
        actual = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(actual, expected):
            return [Result('tool:opengrep', 'fail',
                           f'{asset_name} {version}: sha256 {actual} does not match pinned {expected}; '
                           f'not installed{note}')]
        _replace_bytes(target, data, mode=0o755)
        return [Result('tool:opengrep', 'ok', f'{version} (sha256 verified){note}')]
    except Exception as exc:  # noqa: BLE001
        return [Result('tool:opengrep', 'fail', f'{str(exc)[:200]}{note}')]


def _quarantine(target: Path) -> str:
    """Move an unverified binary off its runnable name (``<name>.unverified``, no execute bits)."""
    if target.is_symlink():
        target.unlink()
        return '; unverified previous symlink removed'
    if not target.exists():
        return ''
    destination = target.with_name(target.name + '.unverified')
    os.replace(target, destination)
    if os.name != 'nt':
        destination.chmod(0o600)
    return f'; unverified previous binary quarantined to {destination}'


def export_environment(root: Path) -> list[str]:
    """Point every agent at the OSV mirror and put ~/.getzilla/bin on PATH."""
    from .agent_setup import _store_env  # local import keeps the hook path light

    changed = _store_env(Path.home(), {'GETZILLA_OSV_DB': str(root / 'osv')})
    if os.name == 'nt':
        if _add_windows_user_path(str(root / 'bin')):
            changed.append('user PATH')
        return changed
    for profile in (Path.home() / '.bashrc', Path.home() / '.zshrc', Path.home() / '.profile'):
        if profile.name != '.bashrc' and not profile.exists():
            continue
        text = profile.read_text(encoding='utf-8') if profile.exists() else ''
        if PATH_MARKER not in text:
            with profile.open('a', encoding='utf-8') as handle:
                handle.write(f'\n{PATH_MARKER}\ncase ":$PATH:" in *":$HOME/.getzilla/bin:"*) ;; '
                             '*) export PATH="$HOME/.getzilla/bin:$PATH" ;; esac\n')
            changed.append(str(profile))
    return changed


def _add_windows_user_path(directory: str) -> bool:
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, 'Environment', 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
        try:
            current, kind = winreg.QueryValueEx(key, 'Path')
        except FileNotFoundError:
            current, kind = '', winreg.REG_EXPAND_SZ
        parts = [part for part in str(current).split(';') if part]
        if directory in parts:
            return False
        winreg.SetValueEx(key, 'Path', 0, kind, ';'.join([*parts, directory]))
    return True


def run_all(root: Path, *, run: Runner = _default_runner, fetch: Fetch = _default_fetch,
            which: Callable[[str], str | None] = shutil.which, components: tuple[str, ...] | None = None,
            mirror: Mirror | None = None, report: Report | None = None) -> list[Result]:
    if mirror is not None:
        return _run_from_mirror(root, mirror, run=run, which=which, components=components)
    wanted = set(components or ('agents', 'sources', 'osv', 'opengrep', 'jscpd', 'baseline'))
    release = _release_fetch if fetch is _default_fetch else fetch
    results: list[Result] = []
    from .interpreter import OPT_OUT, UPDATER_HANDOFF
    from .managed_update_environment import QualityRefresh
    from .managed_update_archives import CommonArchives
    explicitly_opted_out = os.environ.get(OPT_OUT) == '1' and os.environ.get(UPDATER_HANDOFF) != '1'
    environment_verifier = None if explicitly_opted_out else QualityRefresh(root)
    archive_reader = CommonArchives().read
    if 'agents' in wanted:
        results += update_agents(run, which, root=root, fetch=release, report=report,
                                 environment_verifier=environment_verifier, archive_reader=archive_reader)
    if {'sources', 'baseline'} & wanted:
        progress_step('baseline: Superpowers, BMAD, Spec Kit')
        results += _emit(report, update_sources(run, root, fetch=release))
    if 'osv' in wanted:
        results += update_osv(fetch, root, report=report)
    if 'opengrep' in wanted:
        progress_step('tool:opengrep')
        results += _emit(report, update_opengrep(release, root, run=run))
    if 'jscpd' in wanted:
        results += _emit(report, update_jscpd(run, which, root=root, fetch=release,
                                               environment_verifier=environment_verifier, archive_reader=archive_reader))
    return results


def _run_from_mirror(root: Path, mirror: Mirror, *, run: Runner, which: Callable[[str], str | None],
                     components: tuple[str, ...] | None) -> list[Result]:
    """Every component from the offline mirror; nothing here reaches the network."""
    wanted = set(components or ('agents', 'sources', 'osv', 'opengrep', 'jscpd', 'baseline'))
    results: list[Result] = []
    if 'agents' in wanted:
        results.append(Result('agents', 'skip', f'{MIRROR_ENV} is set: agent CLIs update only from the network'))
    if 'sources' in wanted:
        results += [Result(item.component, item.status, item.detail + mirror.note(False))
                    for item in update_sources(run, root, {name: mirror.url(url) for name, url in SOURCES.items()})]
    if 'osv' in wanted:
        results += [Result(item.component, item.status, item.detail + mirror.note(False))
                    for item in update_osv(mirror.fetch, root, source_database=mirror.root / 'osv')]
    if 'opengrep' in wanted:
        assets = {key: (asset, mirror.opengrep.get(asset, digest)) for key, (asset, digest) in OPENGREP_ASSETS.items()}
        pinned = assets.get(_platform_key(), ('',))[0] in mirror.opengrep
        results += [Result(item.component, item.status, item.detail + mirror.note(pinned))
                    for item in update_opengrep(mirror.fetch, root, assets=assets)]
    if 'jscpd' in wanted:
        results.append(Result('tool:jscpd', 'skip', f'{MIRROR_ENV} is set: npm updates require the network'))
    if 'baseline' in wanted:
        from .baseline import components as baseline_components, install_user
        config = {component_id: {**item, 'pinned_commit': mirror.baseline.get(component_id, item['pinned_commit'])}
                  for component_id, item in baseline_components().items()}
        for step in install_user(root, run=run, which=which, config=config, locate=mirror.url):
            pinned = step.component.removeprefix('baseline:') in mirror.baseline
            results.append(Result(step.component, step.status, step.detail + mirror.note(pinned)))
    results.append(Result('freshness', 'fail', 'offline snapshot imported; current official targets are unestablished'))
    return results


def _load_state(root: Path) -> dict:
    try:
        data = json.loads((root / STATE_FILE).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_state(root: Path, results: list[Result], now: float) -> None:
    state = {
        'last_run': now,
        'results': {item.component: {'status': item.status, 'detail': item.detail} for item in results},
    }
    _replace_bytes(root / STATE_FILE, (json.dumps(state, indent=2, sort_keys=True) + '\n').encode('utf-8'))


def interval_hours(environ: dict[str, str] | None = None) -> float:
    raw = (environ if environ is not None else os.environ).get('GETZILLA_UPDATE_INTERVAL_HOURS', '')
    try:
        return max(0.0, float(raw)) if raw.strip() else DEFAULT_INTERVAL_HOURS
    except ValueError:
        return DEFAULT_INTERVAL_HOURS


def is_due(root: Path, now: float, environ: dict[str, str] | None = None) -> bool:
    environ = environ if environ is not None else dict(os.environ)
    last = _load_state(root).get('last_run')
    return not isinstance(last, (int, float)) or now - last >= interval_hours(environ) * 3600


@contextlib.contextmanager
def update_lock(root: Path, now: float):
    root.mkdir(parents=True, exist_ok=True)
    # Retain this inode so every updater locks the same object across releases.
    descriptor = _open_lock_guard(root / (LOCK_FILE + '.guard'))
    locked = False
    try:
        try:
            fsx.lock_file(descriptor, exclusive=True, blocking=False)
        except OSError as error:
            if not (isinstance(error, BlockingIOError)
                    or (fsx.WINDOWS and error.errno in {errno.EACCES, errno.EDEADLK})):
                raise
            yield False
            return
        locked = True
        with _update_marker(root, now) as acquired:
            yield acquired
    finally:
        try:
            if locked:
                fsx.unlock_file(descriptor)
        finally:
            os.close(descriptor)


def _update_marker_identity(path: Path) -> tuple[int, int, bytes]:
    with path.open('rb') as marker:
        info = os.fstat(marker.fileno())
        return info.st_dev, info.st_ino, marker.read(129)


@contextlib.contextmanager
def _update_marker(root: Path, now: float):
    """Recover only an observed dead owner while the OS guard excludes peers."""
    from .state import _process_alive

    path = root / LOCK_FILE
    try:
        previous = _update_marker_identity(path)
    except FileNotFoundError:
        previous = None
    except OSError:
        yield False
        return
    if previous is not None:
        try:
            pid = int(previous[2].split()[0])
            recoverable = (len(previous[2]) <= 128 and 0 < pid < 2**31 and not _process_alive(pid)
                           and _update_marker_identity(path) == previous)
        except (OSError, ValueError, IndexError):
            recoverable = False
        if not recoverable:
            yield False
            return
        # Legacy writers do not take the guard. This comparison is not an
        # atomic compare-and-unlink against those older binaries.
        path.unlink()
    owner = f'{os.getpid()} {secrets.token_hex(16)}'.encode()
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        yield False
        return
    expected = None
    try:
        info = os.fstat(descriptor)
        expected = info.st_dev, info.st_ino, b''
        written = os.write(descriptor, owner)
        expected = info.st_dev, info.st_ino, owner[:written]
        if written != len(owner):
            raise OSError(errno.EIO, 'incomplete updater marker')
        yield True
    finally:
        # Pin the inode through the ownership observation, then close before
        # unlink so Windows can remove our marker after a failed write too.
        try:
            ours = expected is not None and _update_marker_identity(path) == expected
        except OSError:
            ours = False
        finally:
            os.close(descriptor)
        with contextlib.suppress(OSError):
            if ours:
                path.unlink()


REMINDER_HOURS = 24.0


def reminder(root: Path, now: float) -> str | None:
    """A note for the agent to pass on when tools are stale; reads local state only, never updates."""
    last = _load_state(root).get('last_run')
    if isinstance(last, (int, float)) and now - last < REMINDER_HOURS * 3600:
        return None
    when = 'have never been updated' if not isinstance(last, (int, float)) else \
        f'were last updated {int((now - last) // 86400)} day(s) ago'
    return (f'Third-party tools (agent CLIs, Superpowers, BMAD, Spec Kit, vibevm, CVE database, OpenGrep) {when}. '
            'Offer the user to run `python3 scripts/getzilla_update.py` from the Getzilla folder; do not run it yourself.')


def main(argv: list[str] | None = None, *, prepare: Callable[[argparse.Namespace], None] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--now', action='store_true', help='update now (the default)')
    parser.add_argument('--if-due', action='store_true',
                        help='compatibility flag; every invocation still rechecks current official stable releases')
    parser.add_argument('--only', action='append', choices=('agents', 'sources', 'osv', 'opengrep', 'jscpd', 'baseline'),
                        help='limit to one component (repeatable); baseline resolves current official workflow payloads')
    parser.add_argument('--quiet', action='store_true')
    parser.add_argument('--status', action='store_true', help='print the last update results and exit')
    args = parser.parse_args(argv)
    root = home_dir()
    if args.status:
        print(json.dumps(_load_state(root), indent=2, sort_keys=True))
        return 0
    try:
        mirror = Mirror.from_environ()
    except ValueError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    if prepare is not None and mirror is None:
        prepare(args)
    now = time.time()
    started = time.monotonic()
    shown: set[int] = set()
    output_error: OSError | ValueError | None = None

    def show(item: Result) -> None:
        nonlocal output_error
        shown.add(id(item))
        if output_error is None:
            line = _result_line(item)
            try:
                print(line, flush=True)
            except (OSError, ValueError) as exc:
                output_error = exc

    with update_lock(root, now) as acquired:
        if not acquired:
            if not args.quiet:
                print('INCOMPLETE: another Getzilla update is running; freshness was not checked.')
            return 1
        if mirror is not None and not args.quiet:
            print(f'Offline mirror {mirror.root} ({MIRROR_ENV}): nothing is downloaded.')
        # Without --quiet, steps and long downloads go to stderr and each result line is
        # printed when it is ready; --quiet keeps the old output: FAIL lines at the end.
        with reporting(None if args.quiet else TransferProgress(sys.stderr)):
            results = run_all(root, components=tuple(args.only) if args.only else None, mirror=mirror,
                              report=None if args.quiet else show)
        if not args.only or 'osv' in args.only or 'opengrep' in args.only:
            with contextlib.suppress(Exception):
                export_environment(root)
        save_state(root, results, now)
    if output_error is not None:
        raise output_error
    for item in results:
        if id(item) not in shown and (not args.quiet or item.status == 'fail'):
            print(_result_line(item))
    if not args.quiet:
        print(_summary(results, time.monotonic() - started))
    return 1 if any(item.status == 'fail' for item in results) else 0


def _result_line(item: Result) -> str:
    return f'{item.status.upper():4} {item.component}: {item.detail}'


def _failure_reason(detail: str) -> str:
    """The stable part of a failure: the JSON error or the text before its first colon."""
    with contextlib.suppress(ValueError, TypeError, AttributeError):
        detail = json.loads(detail).get('error') or detail
    reason = str(detail).split(': ', 1)[0].strip()
    if reason.startswith('missing verified prerequisite'):
        reason += ' (follows a failure above)'
    return reason[:100]


def _summary(results: list[Result], seconds: float) -> str:
    counts = {status: sum(item.status == status for item in results) for status in ('ok', 'fail', 'skip')}
    minutes, rest = divmod(int(seconds), 60)
    total = ', '.join(f'{count} {status}' for status, count in counts.items() if count) or 'no results'
    lines = [f'Done in {minutes} min {rest} s: {total}.']
    reasons: dict[str, int] = {}
    for item in results:
        if item.status == 'fail':
            reason = _failure_reason(item.detail)
            reasons[reason] = reasons.get(reason, 0) + 1
    if reasons:
        lines.append('FAIL reasons:')
        lines += [f'  {count:3} x {reason}' for reason, count in sorted(reasons.items(), key=lambda pair: -pair[1])]
    return '\n'.join(lines)


if __name__ == '__main__':
    raise SystemExit(main())
