"""Helpers for inspecting and removing a machine installation."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

from . import agent_setup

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
    """True for the user home, a filesystem root or any parent of the user home."""
    resolved = path.resolve()
    home = user_home.resolve()
    return resolved == home or resolved == Path(resolved.anchor) or home.is_relative_to(resolved)


def dirty_files(checkout: Path) -> list[str]:
    """Return tracked and untracked changes, raising OSError if Git cannot verify the checkout."""
    try:
        metadata = (checkout / '.git').lstat()
    except OSError:
        raise OSError('Git metadata unavailable') from None
    if (not stat.S_ISDIR(metadata.st_mode)
            or getattr(metadata, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError('external Git metadata')
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL='',
               GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0')
    try:
        result = subprocess.run(
            ['git', '-C', str(checkout), '--git-dir=.git', '--work-tree=.', '-c', 'core.fsmonitor=false',
             '-c', 'core.untrackedCache=false', 'status', '--porcelain=v1', '--untracked-files=all',
             '--ignore-submodules=none'],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise OSError('cannot verify Git status') from None
    if result.returncode:
        raise OSError('cannot verify Git status')
    return [os.fsdecode(line) for line in result.stdout.splitlines()]


def strip_path_block(profile: Path, *, apply: bool) -> bool:
    """Detect exact installer blocks and optionally remove them while preserving other profile bytes."""
    if not profile.is_file():
        return False
    with profile.open(encoding='utf-8', newline='') as handle:
        original = handle.read()
    kept: list[str] = []
    end = 0
    for block in _PATH_BLOCK.finditer(original):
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
        return False
    content = ''.join(kept) + original[end:]
    # Joining two operator-owned fragments must not make them look removable on retry.
    if _PATH_BLOCK.search(content):
        return False
    if apply:
        agent_setup._write_private(profile, content)
    return True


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
