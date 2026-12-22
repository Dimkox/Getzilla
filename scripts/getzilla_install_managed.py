#!/usr/bin/env python3
"""Installer-owned current software activation; no project dependency mutation."""
from __future__ import annotations

import argparse
import json
import os
import sys
sys.dont_write_bytecode = True
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'.getzilla'))

from getzilla.managed_environment import failure_details, install_environment
from getzilla.interpreter import venv_python
from getzilla.updater import _release_fetch, home_dir, update_lock


def git_install_resolution(stream):
    """Read the successful install's report from the parent installer's pipe."""
    data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError('Git install report exceeds bound')
    report = json.loads(data)
    if not isinstance(report, dict) or report.get('status') != 'complete':
        raise ValueError('Git install report is not complete')
    rows = [row for row in report.get('components', []) if isinstance(row, dict) and row.get('component') == 'git']
    if len(rows) != 1 or rows[0].get('status') != 'complete' or rows[0].get('target') != rows[0].get('actual'):
        raise ValueError('Git install report lacks one completed exact Git resolution')
    version, checksum = rows[0].get('target'), rows[0].get('archive_sha256')
    if not isinstance(version, str) or not isinstance(checksum, str):
        raise ValueError('Git install report lacks version or checksum')
    return version, checksum


def main(argv=None):
    original_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment-only', action='store_true')
    parser.add_argument('--if-missing', action='store_true', help='Reuse an existing environment with --environment-only')
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('--verify-git-install', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--home', type=Path, default=ROOT)
    parser.add_argument('--agent', choices=('qwen', 'codex', 'claude', 'gemini', 'copilot', 'grok'))
    parser.add_argument('--tool', action='append', default=[])
    parser.add_argument('--result', type=Path)
    args = parser.parse_args(original_argv)
    if args.if_missing and not args.environment_only:
        parser.error('--if-missing requires --environment-only')
    if args.verify_git_install and (not args.verify_only or args.environment_only):
        parser.error('--verify-git-install requires --verify-only')
    try:
        if args.environment_only:
            from getzilla.managed_software import ensure_python
            selected = None
            # Each installer process owns the guard while preparing Python or
            # activating .venv, even if its updater parent exits.
            with update_lock(args.home / '.getzilla/runtime/environment-bootstrap', time.time()) as acquired:
                if not acquired:
                    raise ValueError('another Getzilla environment installation is running')
                executable = venv_python(args.home) if args.if_missing else None
                detail = 'existing managed interpreter reused'
                if executable is None:
                    python = ensure_python(home_dir(), fetch=_release_fetch)
                    if sys.version_info < (3, 11):
                        # The supported 3.10 bootstrap leaves before importing
                        # the selected runtime's tomllib-dependent build helper.
                        selected = Path(python)
                        if not selected.is_absolute() or not selected.is_file():
                            raise ValueError('fresh selected Python handoff path is unavailable')
                        selected = selected.resolve(strict=True)
                        if selected.samefile(sys.executable):
                            raise ValueError('fresh selected Python still has the old bootstrap identity')
                    else:
                        executable = install_environment(args.home, str(python), fetch=_release_fetch)
                        detail = 'exact current quality wheel closure verified'
            if selected is not None:
                # Release before exec; the selected runtime reacquires this
                # guard and rechecks presence. Use the verified absolute path,
                # fixed isolated CLI and original arguments, never a shell.
                os.execv(str(selected), [str(selected), '-I', '-B', str(Path(__file__).resolve()), *original_argv])  # nosec B606
                raise ValueError('selected Python process replacement did not complete')
            result = dict(status='complete', python=str(executable), detail=detail)
        else:
            from getzilla.managed_software import install_software
            git_install = git_install_resolution(sys.stdin) if args.verify_git_install else None
            result = install_software(home_dir(), args.home, agent=args.agent, tools=args.tool, verify_only=args.verify_only,
                                      **({'git_install': git_install} if git_install is not None else {}))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as exc:
        result = dict(status='incomplete', error=str(exc))
        diagnostic = failure_details(exc)
        if diagnostic is not None:
            result['diagnostic'] = diagnostic
    if args.result:
        from getzilla.updater import _replace_bytes
        _replace_bytes(args.result, (json.dumps(result, indent=2)+'\n').encode(), mode=0o600)
    print(json.dumps(result, indent=2))
    return 0 if result['status'] == 'complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
