"""Helpers for inspecting and removing a machine installation."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import stat
import subprocess
import uuid
from pathlib import Path

from . import agent_setup, fsx, workflow_artifacts
from .architecture_diff import run_git_read
from .component_state import BoundRoot

PATH_MARKER = '# Getzilla: tools in ~/.getzilla/bin'
_PATH_EXPORT = 'export PATH="$HOME/.getzilla/bin:$PATH"'
_PATH_CASE = f'case ":$PATH:" in *":$HOME/.getzilla/bin:"*) ;; *) {_PATH_EXPORT} ;; esac'
_PATH_BLOCK = re.compile(
    r'^' + re.escape(PATH_MARKER) + r'(?P<eol>\r?\n)(?:'
    + '|'.join(map(re.escape, (_PATH_EXPORT, _PATH_CASE))) + r')(?P=eol)', re.MULTILINE,
)
PROFILES = ('.bashrc', '.zshrc', '.bash_profile', '.profile')
AGENT_FILES = ('.qwen/settings.json', '.claude/settings.json', '.codex/config.toml')
ENV_NAMES = (agent_setup.KEY_ENV, agent_setup.CLAUDE_TOKEN_ENV, *agent_setup.AGENT_KEY_ENV.values(),
             'GETZILLA_OSV_DB')


def is_checkout(path: Path) -> bool:
    """True for a Getzilla source checkout, so a wrong --home cannot remove another folder."""
    return (path / 'scripts' / 'getzilla_cli.py').is_file() and (path / '.getzilla' / 'getzilla').is_dir()


def unsafe_target(path: Path, user_home: Path) -> bool:
    """Protect the home and native agent data, including redirected settings and sign-ins."""
    try:
        home = user_home.resolve(strict=True)
        try:
            resolved = path.resolve(strict=True)
        except FileNotFoundError:
            resolved = path.resolve()
        if resolved == Path(resolved.anchor) or home.is_relative_to(resolved):
            return True

        def overlaps(protected: Path) -> bool:
            return protected.is_relative_to(resolved) or resolved.is_relative_to(protected)

        for name in ('.claude', '.claude.json', '.codex', '.qwen', '.gemini', '.copilot', '.grok'):
            native = home / name
            try:
                native.lstat()
            except FileNotFoundError:
                continue
            target = native.resolve(strict=True)
            if overlaps(target):
                return True
            if name != '.claude.json':
                # Inspect top-level file and directory aliases without opening their contents.
                with os.scandir(target) as entries:
                    for entry in entries:
                        if fsx.is_link(entry.stat(follow_symlinks=False)) and overlaps(Path(entry.path).resolve(strict=True)):
                            return True
        return False
    except (OSError, RuntimeError):
        return True


def dirty_files(checkout: Path) -> list[str]:
    """Report local changes, including ignored files. Refuse unverifiable index entries."""
    try:
        metadata = (checkout / '.git').lstat()
    except OSError:
        raise OSError('Git metadata unavailable') from None
    if (not stat.S_ISDIR(metadata.st_mode)
            or getattr(metadata, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError('external Git metadata')
    def git(*args: str) -> bytes:
        # Inspect the worktree through the same private metadata as governance reads.
        # Live repository configuration can register commands even for git status.
        try:
            code, output, _ = run_git_read(checkout, list(args), timeout=15)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            raise OSError('cannot verify Git status') from None
        if code:
            raise OSError('cannot verify Git status')
        return output

    # H is an ordinary cached path. Lowercase flags include assume-unchanged;
    # S marks skip-worktree. Neither permits status to attest to the file bytes.
    # A gitlink records only the nested commit, so its local ignores are opaque here.
    index = git('ls-files', '--cached', '--stage', '-v', '-z')
    ordinary = (b'H 100644 ', b'H 100755 ', b'H 120000 ')
    if index and (not index.endswith(b'\0') or any(not item.startswith(ordinary) for item in index[:-1].split(b'\0'))):
        raise OSError('cannot verify files with nonstandard Git index entries')
    status = git('status', '--porcelain=v1', '--untracked-files=all', '--ignored', '--ignore-submodules=none')
    return [os.fsdecode(line) for line in status.splitlines()]


def _simple_profile_prefix(prefix: str) -> bool:
    """Accept only complete single-line commands before a candidate marker."""
    for raw in prefix.split('\n'):
        line = raw.removesuffix('\r').strip(' \t')
        if not line or line.startswith('#'):
            continue
        if not re.fullmatch(r"""(?:alias|export|echo|unset|readonly)(?:[ \t]+[\w \t.$/+:@%='"-]+)?""", line):
            return False
        try:
            shlex.split(line)
        except ValueError:  # An unterminated quote can make the next line shell data.
            return False
    return True


def _without_path_block(original: str) -> str | None:
    if original.count(PATH_MARKER) != 1:
        return None
    kept: list[str] = []
    end = 0
    for block in _PATH_BLOCK.finditer(original):
        if not _simple_profile_prefix(original[:block.start()]):
            return None
        before = original[end:block.start()]
        eol = block['eol']
        # The installer appends a separator before the marker. In the middle
        # of a profile, preserve the boundary between the two user commands.
        if before.endswith(eol) and not (eol == '\n' and before.endswith('\r\n')):
            prefix = before[:-len(eol)]
            if block.end() == len(original) or not prefix or prefix.endswith('\n'):
                before = prefix
        kept.append(before)
        end = block.end()
    if not kept:
        return None
    content = ''.join(kept) + original[end:]
    # Joining two operator-owned fragments must not make them look removable on retry.
    if _PATH_BLOCK.search(content):
        return None
    return content


def _publish_profile(root: BoundRoot, name: str, expected: fsx.FileSnapshot, content: bytes) -> None:
    """Exchange names and inspect the displaced file before retiring any bytes."""
    temporary = f'.getzilla-profile-{uuid.uuid4().hex}.tmp'
    root.write(temporary, content, 0o600, expected=None, before_publish=root.check)
    parent = root.handle
    identify = workflow_artifacts._cas_identity_at
    matches = workflow_artifacts._post_exchange_identity_matches
    exchange = workflow_artifacts._rename_exchange
    staged = identify(parent, temporary)
    cleanup_identity, cleanup_content = staged, content
    try:
        previous = identify(parent, name)
        if root.read(name) != expected:
            raise OSError('profile changed before publication')
        exchange(parent, temporary, name, staged, previous)
        displaced = identify(parent, temporary)
        published = identify(parent, name)
        if not matches(published, staged):
            raise OSError(f'profile changed during publication; displaced file preserved at {temporary}')
        prior = root.read(temporary)
        if prior is None or not matches(displaced, previous) or prior.content != expected.content:
            exchange(parent, temporary, name, displaced, published)
            raise OSError(f'profile changed during publication; check {temporary} if recovery is needed')
        cleanup_identity, cleanup_content = displaced, expected.content
    finally:
        # A conflicting edit to either name must never be discarded as staging data.
        current = root.read(temporary)
        if (current is not None and current.content == cleanup_content
                and matches(identify(parent, temporary), cleanup_identity)):
            fsx.unlink_at(parent, temporary)


def strip_path_block(profile: Path, *, apply: bool) -> bool:
    """Remove a standalone installer block only when the observed profile still matches."""
    if not profile.is_file():
        return False
    try:
        with BoundRoot(profile.parent) as root:
            expected = root.read(profile.name)
            if expected is None:
                return False
            content = _without_path_block(expected.content.decode('utf-8'))
            if content is None:
                return False
            if apply:
                _publish_profile(root, profile.name, expected, content.encode('utf-8'))
            return True
    except (fsx.ComponentStateError, workflow_artifacts.WorkflowArtifactError, UnicodeError) as exc:
        raise OSError('cannot safely update shell profile') from exc


def has_key_block(profile: Path) -> bool:
    return profile.is_file() and agent_setup.PROFILE_MARKER in profile.read_text(encoding='utf-8')


def owned_link(link: Path, checkout: Path) -> bool:
    """True only for the ~/.local/bin/getzilla link that points into this checkout."""
    if not link.is_symlink():
        return False
    target = link.readlink()
    command = checkout.absolute() / 'bin' / 'getzilla'
    if target.is_absolute():
        return target == command
    # Compare the direct relative spelling, without dereferencing intermediate links.
    try:
        return target == Path(os.path.relpath(command, link.parent.resolve()))
    except ValueError:  # Relative paths cannot cross Windows drives.
        return False


def inside(entry: str, roots: list[Path]) -> bool:
    """True when a PATH entry is one of the roots or below one of them (case-insensitive on Windows)."""
    text = os.path.normcase(os.path.normpath(os.path.expandvars(entry)))
    for root in roots:
        base = os.path.normcase(os.path.normpath(str(root)))
        if text == base or text.startswith(base.rstrip(os.sep) + os.sep):
            return True
    return False


def _make_writable(function, path, _info) -> None:
    if function not in (os.unlink, os.remove, os.rmdir) or os.path.islink(path):
        raise _info[1]
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    function(path)


def remove_tree(path: Path) -> None:
    """Remove a validated target; unlink a top-level symlink without traversing it."""
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        resolved = path.resolve()
        if resolved == Path(resolved.anchor):
            raise OSError('refusing to remove filesystem root')
        shutil.rmtree(path, onerror=_make_writable)
