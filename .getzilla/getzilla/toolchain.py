from __future__ import annotations

import platform
import re
import subprocess
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .util import command_exists, load_json, run

VERSION_RE = re.compile(r'(\d+(?:\.\d+){0,3})')
_NUMBER = r'(\d+(?:\.\d+){1,3})(?![\w.-])'
_BANNERS = {
    'python3': r'^Python\s+', 'git': r'^git version\s+', 'php': r'^PHP\s+',
    'pwsh': r'^PowerShell\s+', 'gh': r'^gh version\s+', 'composer': r'^Composer(?: version)?\s+',
    'docker': r'^Docker version\s+', 'syft': r'^\s*Version:\s*v?',
    'trivy': r'^Version:\s*v?', 'cosign': r'^\s*GitVersion:\s*v?',
    'grok': r'^(?:grok(?: version)?\s+)?v?', 'node': r'^v', 'npm': r'^',
}


# Match entire installed-version records. Capture the whole token first so
# prerelease/build suffixes cannot qualify as the corresponding stable version.
_AGENT_RECORDS = {
    'claude': r'(?:(\S+) \(Claude Code\)|Claude Code (\S+))',
    'codex': r'codex-cli (\S+)',
    'copilot': r'GitHub Copilot CLI (\S+?)\.?',
    'gemini': r'([0-9]\S*)',
    'qwen': r'([0-9]\S*)',
}


@dataclass(frozen=True)
class CommandProbe:
    command: str
    returncode: int | None
    actual: str | None
    diagnostic: str


@dataclass
class ToolCheck:
    id: str
    name: str
    status: str
    message: str
    required: bool
    found: str | None = None
    command: str | None = None
    minimum: str | None = None
    built: str | None = None
    fallback: str | None = None
    install: str | None = None
    offer: str | None = None


def parse_version(text: str) -> str | None:
    match = VERSION_RE.search(text or '')
    return match.group(1) if match else None


JSCPD_LEGACY = '4.0.5'


def native_jscpd_version(version: object) -> bool:
    return isinstance(version, str) and bool(re.fullmatch(r'5\.(?:0|[1-9][0-9]{0,9})\.(?:0|[1-9][0-9]{0,9})', version))


def parse_tool_version(tool_id: str, text: str) -> str | None:
    if len(text) > 65536:
        return None
    if tool_id == 'jscpd':
        banner = text.strip()
        if banner == JSCPD_LEGACY:
            return banner
        name, _, version = banner.partition(' ')
        return version if name in {'cpd', 'jscpd'} and native_jscpd_version(version) else None
    if tool_id in _AGENT_RECORDS:
        lines = text.strip().splitlines()
        record = _AGENT_RECORDS[tool_id]
        if tool_id in {'gemini', 'qwen'} and (not lines or not re.fullmatch(record, lines[0])):
            return None
        versions = set()
        for line in lines:
            match = re.fullmatch(record, line)
            if match:
                versions.add(match[match.lastindex])
        if len(versions) == 1:
            version = versions.pop()
            if re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,10}){2}', version):
                return version
        return None
    pattern = _BANNERS.get(tool_id)
    match = re.search(pattern + _NUMBER, text, re.M) if pattern else None
    if tool_id == 'git':
        match = re.search(r'^git version (\d+(?:\.\d+){1,3}(?:\.windows\.\d+)?)(?![\w.-])', text, re.M)
    return match[1] if match else None


def verify_tool_probe(tool_id, result, expected, path, observation=None):
    actual = parse_tool_version(tool_id, (result.stdout or '')+'\n'+(result.stderr or ''))
    if observation is not None:
        observation.update(actual=actual, path=str(path))
    if result.returncode or actual != expected:
        raise ValueError(f'{tool_id} target={expected} path={path}: probe actual={actual} exit={result.returncode}')


def version_tuple(value: str) -> tuple[int, ...]:
    parts: list[int] = []
    for item in value.split('.'):
        if not item.isdigit():
            break
        parts.append(int(item))
    return tuple(parts or (0,))


def version_meets(found: str, minimum: str) -> bool:
    return version_tuple(found) >= version_tuple(minimum)


def install_platform() -> str:
    system = platform.system().lower()
    if system.startswith('linux'):
        return 'linux'
    if system == 'darwin':
        return 'darwin'
    if system == 'windows':
        return 'windows'
    return 'generic'


def install_command(spec: dict[str, Any], host: str | None = None) -> str:
    table = spec.get('install') or {}
    key = host or install_platform()
    return str(table.get(key) or table.get('generic') or '')


def is_manual_url(command: str | None) -> bool:
    """HTTP(S) pins are documentation, never a shell payload."""
    lowered = (command or '').strip().lower()
    return lowered.startswith('http://') or lowered.startswith('https://')


def load_toolchain(root: Path) -> dict[str, Any]:
    data = load_json(root / '.getzilla/config/toolchain.json', {}) or {}
    return data if isinstance(data, dict) else {}


def probe_commands(spec: dict[str, Any]) -> list[CommandProbe]:
    probes = []
    for name in spec.get('commands') or []:
        if not command_exists(str(name)):
            continue
        executable = shutil.which(str(name)) or str(name)
        args = [executable, *list(spec.get('version_args') or ['--version'])]
        try:
            proc = run(args, cwd=Path.cwd(), timeout=10)
        except (OSError, subprocess.TimeoutExpired) as exc:
            probes.append(CommandProbe(executable, None, None, type(exc).__name__))
            continue
        code = getattr(proc, 'returncode', None)
        text = (proc.stdout or '') + '\n' + (proc.stderr or '')
        actual = parse_tool_version(str(spec.get('id')), text) if code == 0 else None
        probes.append(CommandProbe(executable, code, actual,
                                   'verified' if actual else 'version probe failed or returned no recognized version'))
        if actual:
            break
    return probes


def detect_command(spec: dict[str, Any]) -> tuple[str | None, str | None]:
    for probe in probe_commands(spec):
        if probe.actual:
            return probe.command, probe.actual
    return None, None


def check_tool(spec: dict[str, Any], *, host: str | None = None) -> ToolCheck:
    tool_id = str(spec.get('id') or 'tool')
    name = str(spec.get('name') or tool_id)
    required = bool(spec.get('required'))
    minimum = str(spec.get('minimum') or '')
    built = str(spec.get('built') or '')
    fallback = str(spec.get('fallback') or minimum or built)
    install = install_command(spec, host)
    command, found = detect_command(spec)
    # A tool without a recorded build-host version says nothing about it, never "built )".
    built_on = f', historically tested {built}' if built else ''
    built_note = f' (historically tested {built}; freshness not checked)' if built else ''
    built_pin = f', historically tested {built}; freshness not checked' if built else ''
    offer = (
        f'Install fallback {name} {fallback} (or newer{built_on}): {install}'
        if install else f'Install fallback {name} {fallback} (or newer{built_on})'
    )
    if not command or not found:
        return ToolCheck(
            id=tool_id,
            name=name,
            status='fail' if required else 'info',
            message=(
                f'missing; required>={minimum}{built_note}; {offer}'
                if required else
                f'not installed; optional for {spec.get("profile") or "matching profiles"}; '
                f'required>={minimum} if used{built_note}; {offer}'
            ),
            required=required,
            minimum=minimum,
            built=built,
            fallback=fallback,
            install=install,
            offer=offer,
        )
    if found and minimum and not version_meets(found, minimum):
        return ToolCheck(
            id=tool_id,
            name=name,
            status='fail' if required else 'info',
            message=f'{command} {found} < minimum {minimum}{built_note}; {offer}',
            required=required,
            found=found,
            command=command,
            minimum=minimum,
            built=built,
            fallback=fallback,
            install=install,
            offer=offer,
        )
    extra = ''
    if found and built and version_tuple(found) < version_tuple(built):
        extra = f'; older than historically tested {built}, meets minimum; freshness not checked'
    return ToolCheck(
        id=tool_id,
        name=name,
        status='pass',
        message=f'{command} {found or "present"} (>= {minimum}{built_pin}){extra}',
        required=required,
        found=found,
        command=command,
        minimum=minimum,
        built=built,
        fallback=fallback,
        install=install,
        offer=None,
    )


def check_toolchain(root: Path, *, host: str | None = None) -> list[ToolCheck]:
    data = load_toolchain(root)
    return [check_tool(spec, host=host) for spec in data.get('tools') or [] if isinstance(spec, dict)]


def offer_install_lines(checks: list[ToolCheck]) -> list[str]:
    lines: list[str] = []
    for item in checks:
        if item.offer and item.status != 'pass':
            lines.append(f'{item.id}: {item.offer}')
    return lines


def pull_dependencies(
    root: Path,
    *,
    apply: bool,
    include_optional: bool,
    dry_run: bool,
    host: str | None = None,
    runner=None,
) -> list[dict[str, Any]]:
    """Install missing/old tools. URLs are never executed; they stay manual."""

    def default_runner(command: str):
        return run(['bash', '-lc', command], cwd=root, timeout=600)

    execute = runner or default_runner
    results: list[dict[str, Any]] = []
    for tool in check_toolchain(root, host=host):
        if tool.status == 'pass':
            continue
        if not tool.required and not include_optional:
            results.append({'id': tool.id, 'action': 'skip-optional', 'ok': True, 'command': tool.install})
            continue
        if not apply:
            results.append({'id': tool.id, 'action': 'skip-disabled', 'ok': True, 'command': tool.install})
            continue
        if dry_run:
            results.append({'id': tool.id, 'action': 'would-install', 'ok': True, 'command': tool.install})
            continue
        if not tool.install:
            results.append({'id': tool.id, 'action': 'manual', 'ok': False, 'command': None})
            continue
        if is_manual_url(tool.install):
            results.append({'id': tool.id, 'action': 'manual-url', 'ok': False, 'command': tool.install})
            continue
        proc = execute(tool.install)
        code = getattr(proc, 'returncode', 1)
        results.append({'id': tool.id, 'action': 'install', 'ok': code == 0, 'command': tool.install, 'code': code})
    return results
