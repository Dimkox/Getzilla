"""One CI-only retry for a verified Linux x64 installer download timeout."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
sys.dont_write_bytecode = True
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla.component_state import BoundRoot
from getzilla.platform_install import MAX_CELL_LOG_BYTES, MAX_COMMANDS, MAX_LOG_BYTES, MAX_RESULT_BYTES, decode_result


def timed_out(raw):
    text = raw.decode('utf-8')
    reports = []
    for offset in re.finditer(r'^\{', text, re.MULTILINE):
        try:
            candidate, size = json.JSONDecoder().raw_decode(text, offset.start())
        except ValueError:
            continue
        if isinstance(candidate, dict) and set(candidate) == {'status', 'tool_bin', 'components'}:
            reports.append(decode_result(text[offset.start():size].encode('utf-8')))
    if len(reports) != 1 or reports[0]['status'] != 'incomplete':
        return False
    rows = reports[0]['components']
    if not isinstance(rows, list) or not all(isinstance(row, dict) and isinstance(row.get('component'), str)
            and row.get('status') in ('complete', 'incomplete') for row in rows):
        return False
    if len({row['component'] for row in rows}) != len(rows):
        return False
    failures = {row['component']: row.get('error') for row in rows if row['status'] != 'complete'}
    return failures in (
        {'node': 'The read operation timed out', 'npm': 'missing verified prerequisite: node'},
        {'npm': 'The read operation timed out'},
    )


def eligible(workspace, head, tree, env):
    """Only use a complete, digest-bound failing command from this exact cell."""
    try:
        with BoundRoot(workspace) as bound:
            result = bound.read('result.json', limit=MAX_RESULT_BYTES)
            record = decode_result(result.content)
            expected = {'schema': 'getzilla-platform-install-v1', 'authority': 'observations-only',
                        'cell': 'linux-x64', 'os': 'linux', 'arch': 'x64',
                        'head': head, 'head_after': head, 'tree': tree, 'tree_after': tree,
                        'repository': env['GITHUB_REPOSITORY'], 'run_id': env['GITHUB_RUN_ID'],
                        'run_attempt': env['GITHUB_RUN_ATTEMPT']}
            if (record.get('error') is not None or record.get('source_clean') is not True
                    or any(record.get(key) != value for key, value in expected.items())):
                return False
            commands = record['commands']
            if not isinstance(commands, list) or not 1 <= len(commands) <= MAX_COMMANDS:
                return False
            failed, names, contents = [], set(), None
            total = 0
            for index, command in enumerate(commands, 1):
                name = command['log']
                size = command['retained_bytes']
                if (name != f'{index:03d}.log' or type(command['exit']) is not int
                        or command['logs_complete'] is not True or command['cleanup_confirmed'] is not True
                        or type(size) is not int or not 0 <= size <= MAX_LOG_BYTES
                        or type(command['observed_bytes']) is not int or command['observed_bytes'] != size
                        or type(command['dropped_bytes']) is not int or command['dropped_bytes'] != 0):
                    return False
                total += size
                if total > MAX_CELL_LOG_BYTES:
                    return False
                snapshot = bound.read(name, limit=MAX_LOG_BYTES)
                if snapshot.sha256 != command['sha256'] or len(snapshot.content) != size:
                    return False
                names.add(name)
                if command['exit'] != 0:
                    failed.append(command)
                    contents = snapshot.content
            scenarios = record['scenarios']
            if len(failed) != 1 or set(scenarios) != {'clean', 'upgrade'}:
                return False
            if sorted(scenario['status'] for scenario in scenarios.values()) != ['fail', 'pass']:
                return False
            seen = set()
            for row in scenarios.values():
                logs = row['logs']
                if not isinstance(logs, list) or not logs or any(log not in names or log in seen for log in logs):
                    return False
                if len(set(logs)) != len(logs):
                    return False
                seen.update(logs)
            name = failed[0]['log']
            scenario = next(row for row in scenarios.values() if row['status'] == 'fail')
            return (scenario['logs'][-1] == name and failed[0]['exit'] == 1
                    and scenario['error'] == f'command {name} failed or its full report is unavailable'
                    and bound.read('result.json', limit=MAX_RESULT_BYTES) == result
                    and timed_out(contents))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return False


def disposable_home(workspace, env):
    home = Path(tempfile.mkdtemp(prefix=workspace.name + '-home-', dir=workspace.parent))
    tool_bin = str(home / '.local/bin')
    # Historical bootstrap resolves the uv-installed specify executable on PATH.
    xdg = {'XDG_CACHE_HOME': home / '.cache', 'XDG_CONFIG_HOME': home / '.config',
           'XDG_DATA_HOME': home / '.local/share', 'XDG_STATE_HOME': home / '.local/state'}
    for directory in xdg.values():
        directory.mkdir(mode=0o700, parents=True)
    return {**env, 'HOME': str(home), 'UV_TOOL_BIN_DIR': tool_bin,
            'PATH': os.pathsep.join((tool_bin, env.get('PATH', os.defpath))),
            **{variable: str(directory) for variable, directory in xdg.items()}}


def run(cell, workspace, head, env):
    argv = [sys.executable, '-B', 'scripts/getzilla_platform_install.py',
            '--cell', cell, '--workspace', str(workspace), '--head', head]
    if cell != 'linux-x64':
        return subprocess.call(argv, env=env)
    tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], encoding='utf-8').strip()
    if not re.fullmatch(r'[0-9a-f]{40}', tree):
        raise ValueError('invalid candidate tree for platform acceptance')
    status = subprocess.call(argv, env=disposable_home(workspace, env))
    if status != 1 or not eligible(workspace, head, tree, env):
        return status
    first = workspace.with_name(workspace.name + '-first-failure')
    if first.exists() or first.is_symlink():
        return status
    workspace.rename(first)
    print('Retrying Linux x64 installer once after a qualified external download timeout.', flush=True)
    return subprocess.call(argv, env=disposable_home(workspace, env))


if __name__ == '__main__':
    selected = os.environ['GETZILLA_PLATFORM_CELL']
    target = Path(os.environ['RUNNER_TEMP']) / ('platform-' + selected)
    sys.exit(run(selected, target, os.environ['GETZILLA_EXPECTED_HEAD'], os.environ))
