"""Hash-only preservation observations for owned uninstall fixtures, never live homes.

Native scenarios are executed by tests.test_machine_uninstall_e2e in Core and
the required Windows job. These observations do not attest to a full installer
run or authorize any deletion. No snapshot is used as a removal instruction.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla.architecture_diff import run_git_read

PROFILES = ('.bashrc', '.zshrc', '.bash_profile', '.profile')
RETAINED = ('.codex/auth.json', '.qwen/oauth_creds.json', '.claude.json',
            '.getzilla/operator-note.txt')


def digest(path: Path):
    """Record links without following them and bound fixture file reads."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode):
        return 'link:' + hashlib.sha256(os.fsencode(path.readlink())).hexdigest()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 8 * 1024 * 1024:
        raise ValueError('unsupported fixture entry')
    return 'file:' + hashlib.sha256(path.read_bytes()).hexdigest()


def project_state(project: Path):
    def unavailable(_error):
        raise ValueError('fixture file inventory unavailable') from None
    files = {}
    for directory, folders, names in os.walk(project, followlinks=False, onerror=unavailable):
        if Path(directory) == project:
            folders[:] = [name for name in folders if name != '.git']
        for name in sorted((*folders, *names)):
            path = Path(directory) / name
            if not path.is_dir() or path.is_symlink():
                files[path.relative_to(project).as_posix()] = digest(path)
    git = []
    for arguments in (['rev-parse', 'HEAD'], ['status', '--porcelain', '--untracked-files=all', '--ignored']):
        code, output, _ = run_git_read(project, arguments, timeout=15)
        if code:
            raise ValueError('fixture Git observation unavailable')
        git.append(hashlib.sha256(output).hexdigest())
    return {'files': files, 'git': git}


def snapshot(home: Path, project: Path):
    return {'profiles': {name: digest(home / name) for name in PROFILES},
            'retained': {name: digest(home / name) for name in RETAINED},
            'project': project_state(project)}


def verify(before, home: Path, project: Path, *, removed=()):
    """Report fixed labels only, including when a preservation check fails."""
    after = snapshot(home, project)
    errors = []
    for group, label in (('profiles', 'profile'), ('retained', 'retained file')):
        for name in before[group]:
            if after[group].get(name) != before[group][name]:
                errors.append(f'{label} changed: {name}')
    if after['project']['files'] != before['project']['files']:
        errors.append('consumer file inventory changed')
    if after['project']['git'] != before['project']['git']:
        errors.append('consumer Git state changed')
    if any(os.path.lexists(path) for path in removed):
        errors.append('owned removal target remains')
    return errors
