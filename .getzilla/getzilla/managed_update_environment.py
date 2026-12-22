"""One guarded quality environment refresh per explicit updater run."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

from .latest_releases import pypi_version
from .managed_environment import PROJECTS


_PROBE = """import importlib.metadata as m, json, sys
versions = {}
for name in json.loads(sys.argv[1]):
    try:
        versions[name] = m.version(name)
    except m.PackageNotFoundError:
        versions[name] = None
print(json.dumps({'python_version': sys.version.split()[0], 'versions': versions}))
"""


class QualityRefresh:
    """Keep one exact fresh observation; never activate or admit a partial environment."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self._identity = None
        self._result = None
        self._error = None

    @staticmethod
    def _probe(home, run):
        activation = home / '.venv'
        if activation.is_symlink() or getattr(activation, 'is_junction', lambda: False)():
            base = home / '.getzilla/runtime/environments'
            if not activation.resolve().is_relative_to(base.resolve()):
                raise ValueError('user environment link conflicts with managed activation')
        executable = activation / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
        if not executable.is_file():
            return executable, None
        result = run([str(executable), '-I', '-c', _PROBE, json.dumps(PROJECTS)], home)
        if result.returncode or len(result.stdout.encode('utf-8')) > 4096:
            return executable, None
        try:
            facts = json.loads(result.stdout)
        except ValueError:
            return executable, None
        if (type(facts) is not dict or set(facts) != {'python_version', 'versions'}
                or type(facts['python_version']) is not str or type(facts['versions']) is not dict
                or set(facts['versions']) != set(PROJECTS)
                or any(value is not None and type(value) is not str for value in facts['versions'].values())):
            return executable, None
        return executable, facts

    def __call__(self, home, fetch, *, python, python_version, run):
        home = Path(home)
        identity = (home.resolve(), python_version)
        if self._identity is not None:
            if identity != self._identity:
                raise ValueError('managed Python target changed during update; run update again')
            if self._error is not None:
                raise ValueError(self._error)
            executable, actual = self._probe(home, run)
            if actual != {'python_version': python_version, 'versions': self._result['target']}:
                self._error = 'verified managed quality environment changed during update'
                raise ValueError(self._error)
            self._result['path'] = str(executable)
            return self._result
        self._identity = identity
        try:
            expected = {name: pypi_version(name, fetch) for name in PROJECTS}
            executable, actual = self._probe(home, run)
            wanted = {'python_version': python_version, 'versions': expected}
            if actual != wanted:
                # The existing installer process holds the separate environment
                # bootstrap lock and verifies the exact wheel graph, then activates
                # with rollback. Do not use the old updater process to probe it.
                installer = home / 'scripts/getzilla_install_managed.py'
                if not installer.is_file():
                    raise ValueError('managed environment installer unavailable')
                command = [str(python), '-I', '-B', str(installer),
                           '--environment-only', '--home', str(home)]
                result = run(command, home, env={**os.environ, 'GETZILLA_STATE_HOME': str(self.root)})
                if result.returncode:
                    raise ValueError(f'managed environment refresh failed (exit {result.returncode}); '
                                     'installer did not confirm activation')
                expected = {name: pypi_version(name, fetch) for name in PROJECTS}
                executable, actual = self._probe(home, run)
                if actual != {'python_version': python_version, 'versions': expected}:
                    raise ValueError('actual refreshed quality versions differ from fresh official targets')
            self._result = dict(component='python-environment', status='complete',
                                path=str(executable), actual=actual['versions'], target=expected)
            return self._result
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
            self._error = str(exc)
            raise ValueError(self._error) from exc
