"""Exact user-managed npm/agents with complete integrity and narrow lifecycle policy."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shlex
import stat
import tempfile
from pathlib import Path

from .fsx import is_link
from .latest_releases import Target, npm_release
from .managed_environment import execute
from .managed_runtime import directory as managed_directory, entries, install
from .skill_sandbox import validate_npm_lock
from .toolchain import native_jscpd_version, verify_tool_probe

MAX_AGENT_ARTIFACT_BYTES = 128*1024*1024
MAX_AGENT_CLOSURE_BYTES = 512*1024*1024


def _platform_applicable(axes, node, npm, stage, run, env):
    if any(not (type(value) is str or type(value) is list and all(type(v) is str for v in value))
           for value in axes.values()):
        raise ValueError('invalid npm platform constraints')
    checks = npm.parent.parent/'node_modules/npm-install-checks'
    if not checks.is_dir() or is_link(checks.lstat()):
        raise ValueError('verified npm platform checker is unavailable/linked')
    program = '''const c=require(process.argv[1]), p=JSON.parse(process.argv[2]);
const os=c.currentEnv.os(), cpu=c.currentEnv.cpu();
if(typeof os!=='string'||!os||typeof cpu!=='string'||!cpu)throw Error('unknown npm host');
try {
  c.checkPlatform({os:p.os,cpu:p.cpu},false,{os,cpu});
  const libc=p.libc?c.currentEnv.libc(os):undefined;
  if(p.libc&&(typeof libc!=='string'||!libc))throw Error('unknown npm host libc');
  c.checkPlatform(p,false,{os,cpu,libc});
  console.log('compatible');
} catch(e) {if(e.code!=='EBADPLATFORM')throw e;console.log('incompatible');}'''
    result = run([str(node), '-e', program, str(checks), json.dumps(axes)], stage, env=env)
    verdict = (result.stdout or '').strip()
    if result.returncode or verdict not in {'compatible', 'incompatible'}:
        raise ValueError('verified npm platform probe failed or is inconclusive')
    return verdict == 'compatible'


def _codex_native_alias(target, name, selected, row, declarations):
    match = re.fullmatch(r'node_modules/(@openai/codex-(darwin|linux|win32)-(arm64|x64))', name)
    axes = selected.requirements['platform']
    return (target.component == '@openai/codex' and selected.component == target.component
            and row.get('optional') is True and match is not None
            and selected.version == target.version+'-'+match[2]+'-'+match[3]
            and declarations.get(match[1]) == 'npm:@openai/codex@'+selected.version
            and axes.get('os') == [match[2]] and axes.get('cpu') == [match[3]])


def _node_engine(target, node, npm, node_version, run, *, environment=None):
    constraint = target.requirements.get('node')
    if constraint:
        semver = npm.parent.parent/'node_modules/semver'
        if not semver.is_dir():
            raise ValueError('current verified npm semver adapter layout is unsupported')
        program = 'const s=require(process.argv[1]);process.exit(s.satisfies(process.argv[2],process.argv[3])?0:2)'
        result = run([str(node), '-e', program, str(semver), node_version, constraint], None, env=environment)
        if result.returncode:
            raise ValueError(f'{target.component} {target.version} requires Node {constraint}; actual current Node {node_version}; no older fallback')


def install_npm(target: Target, data: bytes, root: Path, node: Path, *, run=execute, node_version=None) -> Path:
    files, _ = entries(target, data)
    package = json.loads(files.get('package.json', (b'{}',))[0])
    if package.get('name') != 'npm' or package.get('version') != target.version:
        raise ValueError('npm verified archive package identity differs from exact target')
    path = install(target, data, root, executable='bin/npm-cli.js', launcher=(str(node),), run=run)
    if node_version is not None:
        _node_engine(target, node, path, node_version, run)
    return path


def publish_command(root: Path, command: str, arguments: list[str]) -> Path:
    """CAS protects user customizations; this ledger never qualifies upstream code."""
    if not re.fullmatch('[a-z][a-z0-9-]*', command) or any('\n' in a or '\r' in a or '\0' in a for a in arguments):
        raise ValueError('unsafe managed command')
    filename = command+'.cmd' if os.name == 'nt' else command
    if os.name == 'nt':
        body = ('@echo off\r\nrem Getzilla managed command\r\n' +
                ' '.join('"'+a.replace('%', '%%').replace('"', '""')+'"' for a in arguments)+' %*\r\n').encode()
    else:
        body = ('#!/bin/sh\n# Getzilla managed command\nexec '+shlex.join(arguments)+' "$@"\n').encode()
    return _publish_bytes(root, filename, command, body)


def _publish_bytes(root: Path, filename: str, command: str, body: bytes) -> Path:
    from .release_transport import _replace_bytes
    bin_directory = root/'bin'
    managed_directory(bin_directory)
    path = bin_directory/filename
    ledger_path = root/'managed-command-hashes.json'
    if ledger_path.is_symlink() or path.is_symlink():
        raise ValueError(f'user command link conflict: {path}')
    ledger = json.loads(ledger_path.read_text(encoding='utf-8')) if ledger_path.exists() else {}
    if type(ledger) is not dict:
        raise ValueError('invalid managed command custody')
    if filename == 'jscpd.exe' and (command not in ledger or not path.exists()):
        # Windows resolves the new .exe ahead of an existing .cmd on the default PATHEXT.
        _check_legacy_jscpd(bin_directory/'jscpd.cmd', ledger.get('jscpd'))
    if path.exists():
        current = path.read_bytes()
        if current != body and hashlib.sha256(current).hexdigest() != ledger.get(command):
            raise ValueError(f'user command CAS conflict: {path}')
    _replace_bytes(path, body, mode=0o755)
    ledger[command] = hashlib.sha256(body).hexdigest()
    _replace_bytes(ledger_path, (json.dumps(ledger, sort_keys=True)+'\n').encode(), mode=0o600)
    return path


def _check_legacy_jscpd(path: Path, expected_hash: str | None) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (not expected_hash or is_link(info) or not stat.S_ISREG(info.st_mode)
            or info.st_size > 65536):
        raise ValueError(f'user command migration conflict: {path}')
    with path.open('rb') as handle:
        body = handle.read(65537)
    if len(body) > 65536 or hashlib.sha256(body).hexdigest() != expected_hash:
        raise ValueError(f'user command migration conflict: {path}')


def jscpd_manifest(package: Path) -> dict:
    path = package/'package.json'
    if (any(is_link(parent.lstat()) for parent in (package.parent, package, path))
            or not path.is_file()):
        raise ValueError('missing or linked jscpd package manifest')
    with path.open('rb') as handle:
        raw = handle.read(65537)
    if len(raw) > 65536 or not isinstance(manifest := json.loads(raw), dict):
        raise ValueError('invalid jscpd package manifest')
    return manifest


def native_jscpd_entry(package: Path, manifest: dict, system: str, arch: str) -> Path:
    """Resolve only the official fixed platform entry. Never run the npm launcher."""
    version = manifest.get('version')
    bins = manifest.get('bin')
    if manifest.get('name') != 'jscpd' or not native_jscpd_version(version):
        raise ValueError('unqualified jscpd package')
    if not isinstance(bins, dict) or any(value not in ('run-jscpd.js', './run-jscpd.js') for value in bins.values()):
        raise ValueError('unqualified jscpd launcher')
    if set(bins) == {'jscpd'}:
        prefix, directory = 'jscpd', 'bin'
    elif set(bins) == {'jscpd', 'cpd'}:
        prefix, directory = 'cpd', 'cpd-bin'
    else:
        raise ValueError('unqualified jscpd launcher')
    launcher = package/'run-jscpd.js'
    if is_link(launcher.lstat()) or not launcher.is_file():
        raise ValueError('missing or linked jscpd launcher')
    arch = {'x86_64': 'x64', 'amd64': 'x64', 'aarch64': 'arm64'}.get(arch.lower(), arch.lower())
    suffixes = {'windows': ('-msvc',), 'darwin': ('',), 'linux': ('-gnu', '-musl')}
    if arch not in {'x64', 'arm64'} or system not in suffixes:
        raise ValueError('unsupported native jscpd platform')
    dependencies = manifest.get('optionalDependencies')
    if not isinstance(dependencies, dict):
        raise ValueError('missing native jscpd dependency')
    found = []
    for suffix in suffixes[system]:
        name = f'{prefix}-{system}-{arch}{suffix}'
        if name not in dependencies:
            continue
        for folder in (package/'node_modules'/name, package.parent/name):
            if not os.path.lexists(folder):
                continue
            if dependencies[name] != version:
                raise ValueError('native dependency version differs from jscpd package')
            meta = jscpd_manifest(folder)
            binary = folder/directory/(prefix+'.exe' if system == 'windows' else prefix)
            if (meta.get('name') != name or meta.get('version') != version
                    or is_link(binary.parent.lstat()) or is_link(binary.lstat()) or not binary.is_file()):
                raise ValueError('invalid native jscpd package')
            found.append(binary)
    if len(found) != 1:
        raise ValueError('missing or ambiguous native jscpd platform package')
    return found[0]


def install_agent(target: Target, root: Path, node: Path, npm: Path, *, command: str, fetch, run=execute,
                  node_version=None, observation=None, jscpd_host=None) -> Path:
    """Lock without scripts, verify every official tarball, audit, then scoped activation."""
    stage_parent = root/'agents'/command
    managed_directory(stage_parent)
    if any(p.is_symlink() for p in (root, root/'agents', stage_parent)):
        raise ValueError('linked managed agent root')
    stage = Path(tempfile.mkdtemp(prefix=target.version+'-', dir=stage_parent))
    package = dict(name='getzilla-owned-agent', version='1.0.0', private=True, dependencies={target.component: target.version})
    (stage/'package.json').write_text(json.dumps(package)+'\n', encoding='utf-8', newline='\n')
    private = stage/'private-home'
    private.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if k in ('SystemRoot', 'WINDIR', 'COMSPEC', 'PATHEXT')}
    env.update(PATH=str(node.parent)+os.pathsep+os.defpath, HOME=str(private), USERPROFILE=str(private),
               APPDATA=str(private), LOCALAPPDATA=str(private), NPM_CONFIG_USERCONFIG=str(private/'absent-npmrc'),
               NPM_CONFIG_CACHE=str(stage/'cache'), NPM_CONFIG_FUND='false')
    if node_version is not None:
        _node_engine(target, node, npm, node_version, run, environment=env)
    prefix = [str(node), str(npm)]

    def checked(arguments, phase):
        result = run([*prefix, *arguments], stage, env=env)
        if result.returncode:
            raise ValueError(f'{command} {target.version} {phase}: {(result.stderr or result.stdout)[-400:]}')
        return result

    common = ['--prefix', str(stage), '--registry=https://registry.npmjs.org', '--fetch-retries=0', '--fetch-timeout=20000']
    checked(['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', *common], 'resolve exact closure')
    lock_path = stage/'package-lock.json'
    if lock_path.stat().st_size > 2*1024*1024:
        raise ValueError('agent dependency lock exceeds byte bound')
    lock = json.loads(lock_path.read_text(encoding='utf-8'))
    validate_npm_lock(lock)
    if lock['packages'].get('', {}).get('dependencies') != package['dependencies']:
        raise ValueError('agent lock selected a different direct target')
    direct_name = 'node_modules/'+target.component
    direct = lock['packages'].get(direct_name, {})
    if (direct.get('name', target.component) != target.component or direct.get('version') != target.version
            or direct.get('resolved') != target.url or direct.get('integrity') != target.integrity):
        raise ValueError('agent direct lock identity/integrity differs from fresh target')
    artifacts = stage/'verified-tarballs'
    artifacts.mkdir(mode=0o700)
    total = 0
    declarations = {}
    rows = [(direct_name, direct), *((n, r) for n, r in lock['packages'].items() if n not in ('', direct_name))]
    for i, (name, row) in enumerate(rows):
        package_name = row.get('name', name.rsplit('node_modules/', 1)[-1])
        version = row.get('version')
        if type(package_name) is not str or type(version) is not str or not version:
            raise ValueError('invalid locked npm publication identity/version')
        selected = npm_release(package_name, fetch, version=version)
        if selected.url != row.get('resolved') or selected.integrity != row.get('integrity'):
            raise ValueError('agent dependency origin/integrity differs from official exact registry metadata')
        axes = selected.requirements['platform']
        if axes != {key: row[key] for key in ('os', 'cpu', 'libc') if key in row}:
            raise ValueError('agent dependency platform differs from official exact registry metadata')
        if name != direct_name and row.get('optional') is True and axes:
            if not _platform_applicable(axes, node, npm, stage, run, env):
                continue
        raw = fetch(selected.url)
        selected.verify(raw)
        total += len(raw)
        limit = MAX_AGENT_CLOSURE_BYTES if _codex_native_alias(target, name, selected, row, declarations) else MAX_AGENT_ARTIFACT_BYTES
        if len(raw) > limit or total > MAX_AGENT_CLOSURE_BYTES:
            raise ValueError('agent artifact byte bound exceeded')
        if name == direct_name and target.component == '@openai/codex':
            files, _ = entries(selected, raw)
            wrapper = json.loads(files.get('package.json', (b'{}',))[0])
            if (type(wrapper) is not dict or wrapper.get('name') != target.component
                    or wrapper.get('version') != target.version or type(wrapper.get('optionalDependencies', {})) is not dict):
                raise ValueError('verified Codex wrapper identity/declarations differ')
            declarations = wrapper.get('optionalDependencies', {})
        path = artifacts/(str(i)+'.tgz')
        path.write_bytes(raw)
        checked(['cache', 'add', str(path), '--ignore-scripts', '--offline', *common], 'seed verified artifact cache')
    checked(['ci', '--ignore-scripts', '--offline', '--no-audit', '--no-fund', *common], 'install verified closure')
    checked(['audit', 'signatures', *common], 'verify registry signatures/provenance')
    if command == 'copilot':
        # Official Copilot requires its root lifecycle; no unrelated package scripts run.
        checked(['rebuild', '@github/copilot', '--offline', '--ignore-scripts=false', '--no-audit', '--no-fund', *common],
                'run qualified Copilot lifecycle')
    directory = stage/'node_modules'/target.component
    installed = json.loads((directory/'package.json').read_text(encoding='utf-8'))
    if installed.get('name') != target.component or installed.get('version') != target.version:
        raise ValueError('installed agent identity differs from fresh target')
    if command == 'jscpd' and native_jscpd_version(target.version):
        host = jscpd_host or (platform.system().lower(), platform.machine())
        executable = native_jscpd_entry(directory, installed, *host)
        package_key = executable.parent.parent.relative_to(stage).as_posix()
        if lock['packages'].get(package_key, {}).get('version') != target.version:
            raise ValueError('native jscpd dependency missing from verified lock')
        result = run([str(executable), '--version'], stage, env=env)
        verify_tool_probe(command, result, target.version, executable, observation)
        if host[0] == 'windows':
            return _publish_bytes(root, 'jscpd.exe', 'jscpd.exe', executable.read_bytes())
        return publish_command(root, command, [str(executable)])
    bins = installed.get('bin', {})
    relative = bins if type(bins) is str else bins.get(command)
    if type(relative) is not str or any(p in ('', '.', '..') for p in relative.split('/')) or relative.startswith('/') or '\\' in relative:
        raise ValueError('unsupported agent executable layout')
    executable = directory/relative
    if executable.is_symlink() or not executable.is_file():
        raise ValueError('agent executable is missing/linked')
    result = run([str(node), str(executable), '--version'], stage, env=env)
    verify_tool_probe(command, result, target.version, executable, observation)
    return publish_command(root, command, [str(node), str(executable)])
