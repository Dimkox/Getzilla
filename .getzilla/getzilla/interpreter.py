"""Getzilla's own Python environment (.venv) holding the pinned test and quality tools.

The installers create <GETZILLA_HOME>/.venv. Tools that need coverage, pytest-xdist, ruff or
bandit "with this Python" run under that interpreter when it exists.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

VENV = '.venv'
OPT_OUT = 'GETZILLA_NO_VENV'
UPDATER_HANDOFF = 'GETZILLA_UPDATER_MANAGED_HANDOFF'


def venv_python(home: Path) -> Path | None:
    candidate = home / VENV / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    return candidate if candidate.is_file() else None


def candidate_homes(script_root: Path) -> list[Path]:
    """Where to look for the environment: this checkout, $GETZILLA_HOME, then the default home."""
    homes = [script_root]
    if os.environ.get('GETZILLA_HOME'):
        homes.append(Path(os.environ['GETZILLA_HOME']))
    homes.append(Path.home() / 'Getzilla')
    return homes


def project_python(script_root: Path) -> str:
    for home in candidate_homes(script_root):
        found = venv_python(home)
        if found is not None:
            return str(found)
    return sys.executable


def running_in(python: str) -> bool:
    # Compare environment directories: a venv's python is a symlink to the base interpreter.
    try:
        return Path(sys.prefix).resolve() == Path(python).parent.parent.resolve()
    except OSError:
        return False


def reexec_in_project_venv(script_root: Path, *, local_only: bool = False, updater_handoff: bool = False) -> None:
    """Run this script again under Getzilla's environment when it exists and is not this one."""
    if os.environ.get(OPT_OUT) == '1':
        return
    python = str(venv_python(script_root) or sys.executable) if local_only else project_python(script_root)
    _reexec(python, updater_handoff=updater_handoff)


def _reexec(python: str, *, updater_handoff: bool = False) -> None:
    if python == sys.executable or running_in(python):
        return
    environment = {**os.environ, OPT_OUT: '1'}
    if updater_handoff:
        environment[UPDATER_HANDOFF] = '1'
    proc = subprocess.run([python, os.path.abspath(sys.argv[0]), *sys.argv[1:]], env=environment, check=False)
    sys.exit(proc.returncode)


def bootstrap_project_venv(script_root: Path, *, quiet: bool = False, updater_handoff: bool = False) -> None:
    """Let the installer own environment activation, then hand off to its interpreter."""
    if os.environ.get(OPT_OUT) == '1':
        return
    if venv_python(script_root) is None:
        from .release_transport import TransferProgress

        progress = None if quiet else TransferProgress(sys.stderr)
        installer = script_root / 'scripts/getzilla_install_managed.py'
        if progress is not None:
            progress.step('environment: create managed .venv')
        try:
            result = subprocess.run([sys.executable, '-I', '-B', str(installer),
                                     '--environment-only', '--if-missing', '--home', str(script_root)],
                                    stdout=subprocess.PIPE, text=True, encoding='utf-8', errors='replace', check=False)
        except OSError as exc:
            print(f'ERROR: managed environment bootstrap could not start: {exc}', file=sys.stderr)
            raise SystemExit(1) from exc
        if result.returncode:
            print(result.stdout, end='', file=sys.stderr)
            print('ERROR: managed environment bootstrap failed; component updates were not started.',
                  file=sys.stderr)
            raise SystemExit(result.returncode)
        if venv_python(script_root) is None:
            print('ERROR: bootstrap did not activate the managed interpreter; component updates were not started.',
                  file=sys.stderr)
            raise SystemExit(1)
        if progress is not None:
            progress.step('environment: managed .venv ready')
    python = venv_python(script_root)
    if python is None:
        print('ERROR: managed interpreter disappeared before handoff; component updates were not started.',
              file=sys.stderr)
        raise SystemExit(1)
    _reexec(str(python), updater_handoff=updater_handoff)
