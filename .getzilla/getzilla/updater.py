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
import platform as platform  # compatibility module export
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
import urllib.parse
import zipfile
import zlib as zlib  # compatibility module export
from urllib.error import HTTPError as HTTPError  # compatibility export
from urllib.error import URLError
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping

from . import STACK_DIR
from .release_transport import (  # noqa: F401 compatibility exports preserve exact release contract
    Result,
    ReleaseUpstreamHTTPError,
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
    home_dir,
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
JSCPD_VERSION = '4.0.5'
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




class _OncePerRun:
    """Reuse bounded bodies and failures within one update run.

    Agents share cached release responses. Bodies above 64 MiB or beyond the
    256 MiB retained total stay uncached and can be downloaded again. Up to 128
    failures retain bounded diagnostics without download or caller frames.
    Cached failures cost their deadline once; the next run asks upstream again.
    """

    MAX_BODY = 64 * 1024 * 1024
    MAX_TOTAL = 256 * 1024 * 1024
    MAX_FAILURES = 128

    def __init__(self, fetch: Fetch):
        self._fetch = fetch
        self._bodies: dict[str, bytes] = {}
        self._failures: dict[str, tuple[type[Exception], str, int | None]] = {}
        self._total = 0

    def __call__(self, url: str) -> bytes:
        if url in self._bodies:
            return self._bodies[url]
        key = hashlib.sha256(url.encode('utf-8')).hexdigest()
        if key in self._failures:
            kind, message, status = self._failures[key]
            if kind is HTTPError:
                raise HTTPError(url, status, message, None, None) from None
            if kind is ReleaseUpstreamHTTPError:
                raise ReleaseUpstreamHTTPError(urllib.parse.urlsplit(url)) from None
            raise kind(message) from None
        try:
            body = self._fetch(url)
        except Exception as exc:  # noqa: BLE001 - replay only bounded transport diagnostics
            if len(self._failures) < self.MAX_FAILURES:
                kinds = (HTTPError, ReleaseUpstreamHTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError)
                kind = next((item for item in kinds if isinstance(exc, item)), RuntimeError)
                message = str(exc.reason if isinstance(exc, URLError) else exc)[:512]
                self._failures[key] = kind, message, exc.code if isinstance(exc, HTTPError) else None
            raise
        if isinstance(body, bytes) and len(body) <= self.MAX_BODY and self._total + len(body) <= self.MAX_TOTAL:
            self._bodies[url] = body
            self._total += len(body)
        return body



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


def update_agents(run: Runner, which: Callable[[str], str | None] = shutil.which, *, root=None, fetch=None) -> list[Result]:
    """Update installed agents through the same exact verified managed installer."""
    from .managed_environment import execute
    from .managed_software import install_software
    root = root or home_dir()
    results = []
    # Native calls require the isolated environment-capable runner, never an
    # ambient global npm installer. Explicit test runners may accept **kwargs.
    native = execute if run is _default_runner else run
    for command in (*NPM_AGENTS, 'claude', 'grok'):
        if not which(command):
            continue
        report = install_software(root, STACK_DIR.parent, agent=command,
                                  fetch=fetch or _release_fetch, run=native, which=which)
        for row in report['components']:
            results.append(Result('agent:'+command+':'+row['component'],
                                  'ok' if row['status'] == 'complete' else 'fail', json.dumps(row)))
    return results


def update_jscpd(run: Runner, which: Callable[[str], str | None] = shutil.which, *, root=None, fetch=None) -> list[Result]:
    from .managed_environment import execute
    from .managed_software import install_software
    report = install_software(root or home_dir(), STACK_DIR.parent, tools=('jscpd',),
                              fetch=fetch or _release_fetch, run=execute if run is _default_runner else run, which=which)
    return [Result('tool:'+row['component'], 'ok' if row['status'] == 'complete' else 'fail', json.dumps(row))
            for row in report['components']]


def update_sources(run: Runner, root: Path, sources: dict[str, str] | None = None, *, fetch=None) -> list[Result]:
    if sources is not None:
        # An offline snapshot/foreign URL cannot establish current official data.
        return [Result('sources', 'fail', 'snapshot source mapping cannot establish current stable releases; existing files preserved')]
    from .current_workflows import prepare_latest
    return [Result(step.component, step.status, step.detail) for step in prepare_latest(root, fetch=fetch or _release_fetch)]




def update_osv(fetch: Fetch, root: Path, *, now: datetime | None = None,
               source_database: Path | None = None) -> list[Result]:
    """Refresh independent ecosystems; local mirrors retain their original verified sync."""
    database = root / 'osv'
    bound_mirror = getattr(fetch, '__self__', None)
    if source_database is None and isinstance(bound_mirror, Mirror):
        source_database = bound_mirror.root / 'osv'
    results = []
    for ecosystem in OSV_ECOSYSTEMS:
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
            results.append(Result(f'osv:{ecosystem}', 'ok', detail))
        except Exception as exc:  # noqa: BLE001 - one ecosystem failing must not stop the others
            from .security_osv_diagnostics import bounded_alias_message, emit_alias_rejection
            emit_alias_rejection(ecosystem, exc)  # Full hashes before the compact200-character projection.
            results.append(Result(f'osv:{ecosystem}', 'fail', bounded_alias_message(exc) or str(exc)[:200]))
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
            mirror: Mirror | None = None) -> list[Result]:
    if mirror is not None:
        return _run_from_mirror(root, mirror, run=run, which=which, components=components)
    wanted = set(components or ('agents', 'sources', 'osv', 'opengrep', 'jscpd', 'baseline'))
    results: list[Result] = []
    if 'agents' in wanted:
        results += update_agents(run, which, root=root, fetch=_release_fetch if fetch is _default_fetch else fetch)
    if {'sources', 'baseline'} & wanted:
        results += update_sources(run, root, fetch=_release_fetch if fetch is _default_fetch else fetch)
    if 'osv' in wanted:
        results += update_osv(fetch, root)
    if 'opengrep' in wanted:
        results += update_opengrep(_release_fetch if fetch is _default_fetch else fetch, root, run=run)
    if 'jscpd' in wanted:
        results += update_jscpd(run, which, root=root, fetch=_release_fetch if fetch is _default_fetch else fetch)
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
    from . import fsx
    from .state import _open_lock_guard, _process_alive

    root.mkdir(parents=True, exist_ok=True)
    path = root / LOCK_FILE
    # Retain the guard inode: the OS releases ownership when a holder exits,
    # regardless of the number or duration of transfers in its update run.
    guard = _open_lock_guard(root / '.update.guard.lock')
    locked = False
    try:
        try:
            fsx.lock_file(guard, exclusive=True, blocking=False)
            locked = True
        except OSError as error:
            if not (isinstance(error, BlockingIOError)
                    or fsx.WINDOWS and error.errno in {errno.EACCES, errno.EDEADLK}):
                raise
            yield False
            return
        try:
            with path.open('rb') as marker:
                previous = marker.read(128)
        except FileNotFoundError:
            previous = None
        if previous is not None:
            try:
                pid = int(previous.split()[0])
                alive = not 0 < pid < 2**31 or _process_alive(pid)
            except (ValueError, IndexError):
                alive = True
            if alive:
                yield False
                return
            path.unlink()
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            yield False
            return
        owner = f'{os.getpid()} {secrets.token_hex(16)}'.encode()
        try:
            os.write(descriptor, owner)
        finally:
            os.close(descriptor)
        try:
            yield True
        finally:
            with contextlib.suppress(OSError):
                with path.open('rb') as marker:
                    current = marker.read(len(owner) + 1)
                if current == owner:
                    path.unlink()
    finally:
        try:
            if locked:
                fsx.unlock_file(guard)
        finally:
            os.close(guard)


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


def main(argv: list[str] | None = None) -> int:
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
    now = time.time()
    with update_lock(root, now) as acquired:
        if not acquired:
            if not args.quiet:
                print('INCOMPLETE: another Getzilla update is running; freshness was not checked.')
            return 1
        if mirror is not None and not args.quiet:
            print(f'Offline mirror {mirror.root} ({MIRROR_ENV}): nothing is downloaded.')
        results = run_all(root, components=tuple(args.only) if args.only else None, mirror=mirror)
        if not args.only or 'osv' in args.only or 'opengrep' in args.only:
            with contextlib.suppress(Exception):
                export_environment(root)
        save_state(root, results, now)
    for item in results:
        if not args.quiet or item.status == 'fail':
            print(f'{item.status.upper():4} {item.component}: {item.detail}')
    return 1 if any(item.status == 'fail' for item in results) else 0


if __name__ == '__main__':
    raise SystemExit(main())
