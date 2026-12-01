"""Preview or remove the Getzilla installation containing this command."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]


def _external_windows_git(checkout):
    # The installer prepends its own bin directories to PATH. Git inspection
    # must run the external executable, never a command supplied by the tree.
    name = shutil.which('git')
    if not name or Path(name).suffix.lower() != '.exe':
        return None
    executable = Path(name).resolve(strict=False)
    if any(executable.is_relative_to(path) for path in (ROOT, checkout)) or executable.parent == Path.cwd():
        return None
    return str(executable)


def local_commit_retention_reason(checkout: Path) -> str | None:
    """Check local refs (including stash) and reflogs against the last known origin tips."""
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL='',
               GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0')
    executable = _external_windows_git(checkout) if os.name == 'nt' else 'git'
    if not executable:
        return 'cannot verify external Git executable'
    try:
        result = subprocess.run(
            [executable, '--no-replace-objects', '--git-dir', str(checkout / '.git'),
             '--work-tree', str(checkout), 'rev-list', '--max-count=1', 'HEAD', '--all',
             '--reflog', '--not', '--remotes=origin', '--'],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return 'cannot verify local commits'
    if result.returncode:
        return 'cannot verify local commits'
    return 'locally held commits' if result.stdout.strip() else None


def checkout_retention_reason(checkout: Path, user: Path) -> str | None:
    """Recognize shared Git storage and protected roots using metadata only."""
    if user.resolve().is_relative_to(checkout):
        return 'contains the user home'
    if checkout == Path(checkout.anchor):
        return 'filesystem root'
    git = checkout / '.git'
    try:
        metadata = git.lstat()
    except FileNotFoundError:
        return 'Git metadata unavailable'
    if (not stat.S_ISDIR(metadata.st_mode)
            or getattr(metadata, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        return 'external Git metadata'
    for path, reason in (('commondir', 'external Git metadata'), ('worktrees', 'registered worktrees')):
        try:
            (git / path).lstat()
        except FileNotFoundError:
            continue
        return reason
    return local_commit_retention_reason(checkout)


def preview(*, keep_checkout: bool, keep_state: bool, keep_agent_config: bool = False) -> None:
    user = Path.home()
    state = Path(os.environ.get('GETZILLA_STATE_HOME') or user / '.getzilla').expanduser()
    paths = []
    print('Machine uninstall preview (read-only)')
    if not keep_checkout:
        reason = checkout_retention_reason(ROOT, user)
        if reason:
            print(f'Getzilla checkout [retain: {reason}]: {ROOT}')
        else:
            paths.append(('Getzilla checkout', ROOT))
    if not keep_state:
        if state != user / '.getzilla' and os.path.lexists(state):
            print(f'Managed state [retain: custom directory ownership unverified]: {state}')
        else:
            paths.append(('Managed state', state))
        if tools := os.environ.get('GETZILLA_TOOLCHAINS'):
            paths.append(('Configured toolchain directory', Path(tools).expanduser()))
    if os.name == 'nt':
        local = Path(os.environ.get('LOCALAPPDATA') or user / 'AppData/Local')
        print(f'Portable runtimes [retain: ownership unverified]: {local / "Programs/Getzilla"}')
        print('Retain native agent settings, sign-ins and user environment credentials.')
    else:
        command = user / '.local/bin/getzilla'
        if command.is_symlink() and Path(os.path.abspath(command.parent / command.readlink())) == ROOT / 'bin/getzilla':
            paths.append(('Getzilla command link', command))
        config = ['.bashrc', '.zshrc', '.bash_profile', '.profile']
        if not keep_agent_config:
            config.extend(('.qwen/settings.json', '.claude/settings.json', '.codex/config.toml', '.getzilla/openrouter.env'))
        for name in config:
            if os.path.lexists(user / name):
                paths.append(('Inspect Getzilla entries', user / name))
    for name, path in paths:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            status = 'absent'
        else:
            status = 'link' if stat.S_ISLNK(mode) else 'present'
        print(f'{name} [{status}]: {path}')


def _tree_stamp(path, *, checkout=False):
    """Fingerprint names and metadata without opening private files or following links."""
    root = path.lstat()
    digest = hashlib.sha256()

    def observe(relative, info):
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            raise ValueError(f'retain special filesystem entry in {path}')
        digest.update(os.fsencode(repr((relative, info.st_dev, info.st_ino, info.st_mode, info.st_size,
                                         info.st_mtime_ns, info.st_ctime_ns if relative else None))))

    def fail(error):
        raise error

    if os.name == 'nt':
        from getzilla import windows_uninstall
        windows_uninstall.observe_tree(path, checkout, observe)
        return digest.digest()
    observe('', root)
    if stat.S_ISDIR(root.st_mode):
        if sys.platform.startswith('linux'):
            # Bind mounts can have the same device as their parent.
            with open('/proc/self/mountinfo', 'rb') as mounts:
                for record in mounts:
                    name = record.split(b' ')[4]
                    for escaped, value in ((b'\\040', b' '), (b'\\011', b'\t'), (b'\\012', b'\n'), (b'\\134', b'\\')):
                        name = name.replace(escaped, value)
                    if Path(os.fsdecode(name)).is_relative_to(path):
                        raise ValueError(f'retain mounted directory in {path}')
        for directory, dirs, files, parent in os.fwalk(path, follow_symlinks=False, onerror=fail):
            dirs.sort()
            for name in sorted((*dirs, *files)):
                entry = Path(directory) / name
                relative = str(entry.relative_to(path))
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (info.st_dev != root.st_dev or os.path.ismount(entry)
                        or (name == '.git' and not (checkout and relative == '.git'))):
                    raise ValueError(f'retain mounted or nested project in {path}')
                observe(relative, info)
    return digest.digest()


def _config_bytes(setup, relative, original):
    """Apply the existing provider undo to a private copy, apart from live sign-in files."""
    if relative.endswith('.json'):
        config = json.loads(original)
        if not isinstance(config, dict):
            raise ValueError('invalid provider settings')
    if relative == '.claude/settings.json':
        env = config.get('env', {})
        if (not isinstance(env, dict) or env.get('ANTHROPIC_BASE_URL') != setup.OPENROUTER_ANTHROPIC_URL
                or env.get('ANTHROPIC_AUTH_TOKEN') or env.get('ANTHROPIC_API_KEY')):
            return original
    elif relative == '.qwen/settings.json':
        providers = config.get('modelProviders', {})
        entries = providers.get('openai') if isinstance(providers, dict) else None
        if not isinstance(entries, list):
            return original
        for entry in entries:
            if setup._is_openrouter_entry(entry) and entry != {
                'id': entry.get('id'), 'name': entry.get('id'), 'envKey': setup.KEY_ENV, 'baseUrl': setup.OPENROUTER_BASE_URL
            }:
                return original
    else:
        providers = setup._load_toml(original.decode(), Path(relative)).get('model_providers', {})
        if not isinstance(providers, dict) or providers.get('openrouter') != {
            'name': 'OpenRouter', 'base_url': setup.OPENROUTER_BASE_URL, 'env_key': setup.KEY_ENV, 'wire_api': 'responses'
        }:
            return original
    undo = {'.qwen/settings.json': setup._unconfigure_qwen, '.claude/settings.json': setup._unconfigure_claude,
            '.codex/config.toml': setup._unconfigure_codex}[relative]
    with tempfile.TemporaryDirectory(prefix='getzilla-config-') as name:
        home = Path(name)
        copy = home / relative
        copy.parent.mkdir()
        copy.write_bytes(original)
        undo(home)
        return copy.read_bytes()


def _key_profile(text, setup, mu):
    block = setup._PROFILE_BLOCK
    if text.count(setup.PROFILE_MARKER) != 1:
        return text
    for newline in ('\n', '\r\n'):
        before, found, after = text.partition(block.replace('\n', newline))
        if not found or (before and not before.endswith('\n')) or not mu._simple_profile_prefix(before):
            continue
        if before.endswith(newline) and not (newline == '\n' and before.endswith('\r\n')):
            prefix = before[:-len(newline)]
            if not after or not prefix or prefix.endswith('\n'):
                before = prefix
        return before + after
    return text


def _plan_configs(user, args, mu, binding):
    setup = mu.agent_setup
    edits, removals = {}, []
    envname = setup.ENV_FILE
    snapshot = None if args.keep_agent_config else binding.read(envname)
    keep_env = os.path.lexists(user / envname)
    if not args.keep_agent_config and snapshot:
        names = set(mu.ENV_NAMES) - ({'GETZILLA_OSV_DB'} if args.keep_state else set())
        lines = snapshot.content.splitlines(keepends=True)
        kept = []
        for line in lines:
            match = setup._ENV_LINE.fullmatch(line.decode().removesuffix('\n').removesuffix('\r'))
            if not match or match[1] not in names:
                kept.append(line)
        content = b''.join(kept)
        if content != snapshot.content:
            keep_env = bool(content)
            if keep_env:
                edits[user / envname] = snapshot, content
            else:
                removals.append(user / envname)
    if not args.keep_agent_config:
        for name in mu.AGENT_FILES:
            original = binding.read(name)
            if original:
                try:
                    updated = _config_bytes(setup, name, original.content)
                except (ValueError, KeyError, TypeError):
                    raise ValueError(f'cannot safely parse {name}; use --keep-agent-config') from None
                if updated != original.content:
                    edits[user / name] = original, updated
    for name in mu.PROFILES:
        original = binding.read(name)
        if original:
            text = original.content.decode()
            updated = mu._without_path_block(text)
            updated = text if updated is None else updated
            if not keep_env and not args.keep_agent_config:
                updated = _key_profile(updated, setup, mu)
                second = mu._without_path_block(updated)
                if second is not None:
                    updated = second
            if updated != text:
                edits[user / name] = original, updated.encode()
    return edits, removals, keep_env


def _targets(args, user, mu, binding, windows_path=None):
    state = user / '.getzilla'
    link = user / '.local/bin/getzilla'
    paths = []
    dirty = []
    registration = None
    if windows_path is not None:
        from getzilla import windows_uninstall
        if not args.keep_checkout:
            current = windows_path.read()
            updated = windows_uninstall.without_checkout(current[0], ROOT), current[1]
            registration = current, updated
    if not args.keep_checkout:
        # A consumer can carry the same scripts. The POSIX installer registers
        # its selected checkout with this link before declaring installation complete.
        if windows_path is None and not mu.owned_link(link, ROOT):
            raise ValueError('retain checkout without its installed command link; use --keep-checkout')
        reason = checkout_retention_reason(ROOT, user)
        if reason or not mu.is_checkout(ROOT):
            raise ValueError(f'retain checkout ({reason or "unrecognized checkout"}); use --keep-checkout')
        dirty = mu.dirty_files(ROOT)
        paths.append(ROOT)
    if windows_path is None and mu.owned_link(link, ROOT):
        paths.append(link)
    retained = []
    if windows_path is None:
        edits, other, keep_env = _plan_configs(user, args, mu, binding)
        paths.extend(other)
    else:
        edits, keep_env = {}, True
        local = Path(os.environ.get('LOCALAPPDATA') or user / 'AppData/Local')
        portable = (local / 'Programs/Getzilla').resolve()
        native = [portable] + [(user / name).parent for name in mu.AGENT_FILES]
        retained.append(portable)
    if not args.keep_state:
        configured = Path(os.environ.get('GETZILLA_STATE_HOME') or state).expanduser()
        if configured != state and os.path.lexists(configured):
            raise ValueError('retain custom GETZILLA_STATE_HOME without ownership evidence; use --keep-state')
        if os.path.lexists(state) and mu.fsx.is_link(state.lstat()):
            raise ValueError('retain linked state directory; use --keep-state')
        if state.exists() and configured == state:
            managed = {'bin', 'osv', 'cache', 'toolchains', 'update-state.json', 'update.lock.guard'}
            children = sorted(state.iterdir())
            unknown = [p for p in children if p.name not in managed and (p.name != 'openrouter.env' or keep_env)]
            if not unknown:
                paths.append(state)
            else:
                retained.extend(unknown)
                paths.extend(p for p in children if p.name in managed)
        custom = os.environ.get('GETZILLA_TOOLCHAINS')
        if custom:
            tools = Path(custom).expanduser()
            if tools != state / 'toolchains' and os.path.lexists(tools):
                if (not tools.is_absolute() or tools.resolve() != tools or mu.unsafe_target(tools, user)
                        or tools.is_relative_to(ROOT) or ROOT.is_relative_to(tools) or not tools.is_dir()
                        or tools.is_relative_to(state) or state.is_relative_to(tools)):
                    raise ValueError('retain overlapping or unsafe toolchain directory; use --keep-state')
                from getzilla.stack_toolchains import MARKER, MARKER_SCHEMA
                owned = []
                with mu.BoundRoot(tools) as directory:
                    for marker in tools.glob('*/*/' + MARKER):
                        data = directory.read(marker.relative_to(tools).as_posix(), limit=16384)
                        record = json.loads(data.content) if data else {}
                        if (isinstance(record, dict) and record.get('schema') == MARKER_SCHEMA
                                and record.get('stack') == marker.parent.parent.name
                                and record.get('version') == marker.parent.name):
                            owned.append(marker.parent)
                if not owned:
                    raise ValueError('retain custom toolchains without matching installation markers; use --keep-state')
                paths.extend(owned)
                retained.append(tools)
    protected = [ROOT] if args.keep_checkout else []
    if args.keep_state:
        protected.extend(Path(value).expanduser().resolve() for value in (state, os.environ.get('GETZILLA_STATE_HOME'),
                         os.environ.get('GETZILLA_TOOLCHAINS')) if value)
    stamps = {}
    for path in sorted(set(paths), key=lambda p: (len(p.parts), str(p))):
        if windows_path is not None and any(path.is_relative_to(p) or p.is_relative_to(path) for p in native):
            raise ValueError(f'retain target overlapping native agent data or portable runtimes: {path}')
        if (mu.unsafe_target(path, user) or path.parent.resolve() != path.parent or os.path.ismount(path)
                or any(p.is_relative_to(path) for p in [*protected, *retained, *edits])
                or (path != ROOT and ROOT.is_relative_to(path))):
            raise ValueError(f'retain overlapping or unsafe target: {path}')
        if not any(path.is_relative_to(parent) for parent in stamps):
            stamps[path] = _tree_stamp(path, checkout=path == ROOT)
    if windows_path is not None:
        windows_uninstall.check_worker(stamps)
    return edits, stamps, dirty, retained, registration


def _remove(path, expected, dirty, user, mu, *, commit_path=None):
    """Detach by no-replace rename, validate the captured entry, then retire it."""
    cas = mu.workflow_artifacts
    held = '.getzilla-uninstall-' + uuid.uuid4().hex
    temporary = path.with_name(held)
    with mu.BoundRoot(path.parent) as root:
        if _tree_stamp(path, checkout=path == ROOT) != expected:
            raise ValueError(f'target changed before removal: {path}')
        cas._rename_noreplace(root.handle, path.name, held)
        try:
            if _tree_stamp(temporary, checkout=path == ROOT) != expected:
                raise ValueError('target changed during removal')
            if path == ROOT and ((commit_path is None and not mu.owned_link(user / '.local/bin/getzilla', ROOT))
                                 or checkout_retention_reason(temporary, user) or mu.dirty_files(temporary) != dirty):
                raise ValueError('checkout changed during removal')
            root.check()
            if commit_path is not None:
                commit_path()
        except Exception:
            try:
                cas._rename_noreplace(root.handle, held, path.name)
            except (OSError, ValueError):
                raise OSError(f'competing entries retained; recover {temporary}') from None
            raise
        try:
            mu.remove_tree(temporary)
        except OSError:
            message = f'removal incomplete; recover remaining files at {temporary}'
            try:
                if path == ROOT and _tree_stamp(temporary, checkout=True) == expected:
                    cas._rename_noreplace(root.handle, held, path.name)
                    message = 'intact checkout restored; retry uninstall'
            except (ValueError, OSError):
                pass  # Keep both entries if another save occupies the original name.
            raise OSError(message) from None


def _apply(args, windows_path=None):
    sys.path.insert(0, str(ROOT / '.getzilla'))
    from getzilla import machine_uninstall as mu
    user = Path.home().resolve()
    # Inspect again after confirmation, before the first live edit.
    with mu.BoundRoot(user) as binding:
        plan = _targets(args, user, mu, binding, windows_path)
        edits, targets, dirty, retained, registration = plan
        if windows_path is not None:
            print('Retain native agent settings, sign-ins and user environment credentials.')
            if ROOT in targets:
                print(f'Remove user PATH entries: {ROOT / "bin"}, {ROOT / ".venv/Scripts"}')
        for entry in dirty:
            print(f'Checkout change: {entry!a}')
        sys.stdout.flush()
        if dirty and not args.force:
            raise ValueError('retain checkout with uncommitted changes; use --keep-checkout or --force')
        for label, paths in (('Update Getzilla settings', edits), ('Remove', targets), ('Retain', retained)):
            for path in paths:
                print(f'{label}: {path}')
        if not args.yes and input('Remove the listed Getzilla items? [y/N] ').strip().lower() not in ('y', 'yes', 'д', 'да'):
            print('Cancelled.')
            return 1
        if _targets(args, user, mu, binding, windows_path) != plan:
            raise ValueError('installation changed after planning; inspect a fresh plan')
        try:
            for path, (expected, content) in edits.items():
                with mu.BoundRoot(path.parent) as parent:
                    mu._publish_profile(parent, path.name, expected, content)
            if registration and ROOT in targets:
                from getzilla.windows_uninstall import retire_checkout
                retire_checkout(windows_path, registration, targets[ROOT], ROOT, _tree_stamp,
                                lambda commit: _remove(ROOT, targets[ROOT], dirty, user, mu, commit_path=commit))
            command = user / '.local/bin/getzilla'
            for path in sorted(targets, key=lambda p: (p == command, p == ROOT)):
                if not (registration and path == ROOT):
                    _remove(path, targets[path], dirty, user, mu)
        except (ValueError, OSError) as exc:
            print(f'Uninstall stopped; some changes may have been applied. {exc}', file=sys.stderr)
            return 3
    print('Removed the listed Getzilla items.')
    return 0


def main(*, windows_path=None) -> int:
    parser = argparse.ArgumentParser(prog='getzilla self-uninstall', description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--dry-run', action='store_true', help='show installation paths')
    mode.add_argument('--yes', '-y', action='store_true', help='confirm the listed removals')
    parser.add_argument('--home', type=Path, help='verify the path of this installation')
    parser.add_argument('--force', action='store_true', help='discard reported checkout changes')
    parser.add_argument('--keep-agent-config', action='store_true', help='retain provider settings and model credentials')
    parser.add_argument('--keep-checkout', action='store_true', help='retain the Getzilla checkout')
    parser.add_argument('--keep-state', action='store_true', help='retain managed state and toolchains')
    args = parser.parse_args()
    try:
        if args.home is not None and args.home.expanduser().resolve() != ROOT:
            raise ValueError('--home must identify the installation running this command')
        if args.dry_run:
            preview(keep_checkout=args.keep_checkout, keep_state=args.keep_state, keep_agent_config=args.keep_agent_config)
            return 0
        if not args.yes and not sys.stdin.isatty():
            raise ValueError('no terminal to confirm; use --dry-run or --yes')
        if os.name == 'nt':
            if not (ROOT / 'bin/getzilla.cmd').is_file() or not (ROOT / '.getzilla/getzilla').is_dir():
                raise ValueError('cannot verify Windows installation containing this command')
            if windows_path is None:
                sys.path.insert(0, str(ROOT / '.getzilla'))
                from getzilla.windows_uninstall import UserPath
                windows_path = UserPath()
        return _apply(args, windows_path)
    except (UnicodeError, json.JSONDecodeError):
        print('Could not safely parse installation settings; no uninstall completed.', file=sys.stderr)
    except (ValueError, OSError, EOFError) as exc:
        print(f'Could not complete uninstall: {exc}', file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
