from __future__ import annotations

from pathlib import Path
import shlex
from typing import Any

from . import _policy_legacy as _legacy
from . import fsx, state
from .supply_chain import check_tool_trust
from ._policy_legacy import *  # noqa: F401,F403
from ._policy_legacy import (
    DEFAULT_CONTROL_PLANE as _LEGACY_CONTROL_PLANE,
    DEFAULT_SECRET_READ as _LEGACY_SECRET_READ,
    DESTRUCTIVE_COMMANDS as _LEGACY_DESTRUCTIVE_COMMANDS,
    mcp_side_effect as _legacy_mcp_side_effect,
    _configured_patterns as _legacy_configured_patterns,
    _destructive_pattern as _legacy_destructive_pattern,
    _http_write_resource as _legacy_http_write_resource,
    evaluate_pre_tool as _legacy_evaluate_pre_tool,
    load_json as _legacy_load_json,
    production_action as _legacy_production_action,
    shell_secret_reference as _legacy_shell_secret_reference,
    _COMMAND_SCAN_BYTE_LIMIT as _LEGACY_COMMAND_LIMIT,
)
from .shell_targets import control_plane_shell_mutation, protected_ref_move, is_pip_install, PIP_INSTALL_HINT

WORKFLOW_DISPATCH_POLICY = 'workflow-dispatch is forbidden'
_UNSPECIFIED_CWD = object()


def _execution_directory(root: Path, value: object) -> Path | None:
    # Old direct callers use the repository root. Native callers always supply a value;
    # explicit None remains unknown and cannot silently become root-relative authority.
    if value is _UNSPECIFIED_CWD:
        return root
    return value if isinstance(value, Path) and value.is_absolute() else None


def _readings_differ(command: str) -> bool:
    """On Windows a backslash is a separator to cmd.exe/PowerShell and an escape to Git Bash."""
    return fsx.WINDOWS and '\\' in command


@_legacy._bounded_invocation('Read protection resource budget exhausted.')
def read_protection_reason(
    root: Path, event: dict[str, Any], *, execution_cwd: object = _UNSPECIFIED_CWD,
) -> str | None:
    """A read obligation for this policy root, independent of operation/grant routing."""
    tool = str(event.get('tool_name', ''))
    if tool != 'Bash' and not _legacy.is_read_tool(tool):
        return None
    inputs = event.get('tool_input') or {}
    config = _legacy_load_json(root / '.getzilla/config/policy.json', {}) or {}
    patterns = _legacy_configured_patterns(config if isinstance(config, dict) else {},
                                           'secret_read_paths', _LEGACY_SECRET_READ)
    directory = _execution_directory(root, execution_cwd)
    if tool == 'Bash':
        command = str(inputs.get('command', '')) if isinstance(inputs, dict) else str(inputs)
        hit = _legacy_shell_secret_reference(root, command, patterns, execution_cwd=directory, require_stable_cwd=True)
        if hit is None and _readings_differ(command):
            with _legacy.posix_reading():
                hit = _legacy_shell_secret_reference(root, command, patterns, execution_cwd=directory, require_stable_cwd=True)
    else:
        hit = _legacy.read_secret_reference(root, tool, inputs, patterns, execution_cwd=directory)
    return 'Read refused by the session project secret policy or unresolved execution directory.' if hit is not None else None


@_legacy._bounded_invocation('secret-read')
def sensitive_action(
    root: Path, event: dict[str, Any], *, execution_cwd: object = _UNSPECIFIED_CWD,
) -> str | None:
    tool = str(event.get('tool_name', ''))
    tool_input = event.get('tool_input') or {}
    lowered_tool = tool.lower()
    if tool in {'apply_patch', 'Edit', 'Write', 'MultiEdit'} or any(
        word in lowered_tool for word in ('write_file', 'edit_file', 'delete_file')
    ):
        return 'protected-path-write'
    if _legacy_mcp_side_effect(tool, root):
        return 'external-write'
    if not check_tool_trust(root, event)[0]:
        return 'unverified-mcp'
    if tool != 'Bash':
        return None
    command = str(tool_input.get('command', '')) if isinstance(tool_input, dict) else str(tool_input)
    if len(command) > _LEGACY_COMMAND_LIMIT:
        return 'oversize-command'
    directory = _execution_directory(root, execution_cwd)
    action = _bash_sensitive_action(root, command, execution_cwd=directory)
    if action is None and _readings_differ(command):
        # Git Bash's reading of backslashes is classified too (see evaluate_pre_tool).
        with _legacy.posix_reading():
            action = _bash_sensitive_action(root, command, execution_cwd=directory)
    return action


def _bash_sensitive_action(root: Path, command: str, *, execution_cwd: Path | None) -> str | None:
    action = _legacy_production_action(command)
    if action:
        return action
    if _legacy_http_write_resource(command):
        return 'external-write'
    config = _legacy_load_json(root / '.getzilla/config/policy.json', {}) or {}
    patterns = _legacy_configured_patterns(
        config if isinstance(config, dict) else {},
        'destructive_command_patterns',
        _LEGACY_DESTRUCTIVE_COMMANDS,
    )
    if _legacy_destructive_pattern(command, patterns) is not None:
        return 'destructive-command'
    secret_read = _legacy_configured_patterns(
        config if isinstance(config, dict) else {},
        'secret_read_paths',
        _LEGACY_SECRET_READ,
    )
    if _legacy_shell_secret_reference(root, command, secret_read, execution_cwd=execution_cwd) is not None:
        return 'secret-read'
    if execution_cwd is None:
        control_plane = _legacy_configured_patterns(
            config if isinstance(config, dict) else {}, 'control_plane_paths', _LEGACY_CONTROL_PLANE,
        )
        targets, opaque = _shell_mutation(root, command, control_plane, execution_cwd=None)
        if targets or opaque:
            return 'unresolved-shell-directory'
    return None


def _shell_mutation(
    root: Path, command: str, control_plane: list[str], *, execution_cwd: Path | None,
) -> tuple[list[str], bool]:
    initial_base = '' if execution_cwd is None or execution_cwd == root else execution_cwd.as_posix()
    protected_targets, opaque = control_plane_shell_mutation(
        root, command, control_plane, initial_base=initial_base, initial_unknown=execution_cwd is None,
    )
    if fsx.WINDOWS and '\\' in command:
        # POSIX shlex drops unquoted backslashes, so `rm C:\repo\.grok\x` names no
        # target. Windows also accepts '/' as the separator: the union of both
        # readings is enforced, never the more permissive one.
        folded_targets, folded_opaque = control_plane_shell_mutation(
            root, command.replace('\\', '/'), control_plane,
            initial_base=initial_base, initial_unknown=execution_cwd is None,
        )
        protected_targets = list(dict.fromkeys([*protected_targets, *folded_targets]))
        opaque = opaque or folded_opaque
    return protected_targets, opaque


def _reap_command(root: Path, event: dict[str, Any], directory: Path | None) -> bool:
    """Admit only a literal recovery invocation; the API rechecks all mutable evidence."""
    from .agent_lifecycle import IDENTITY
    value = event.get('tool_input')
    if (event.get('tool_name') != 'Bash' or directory != root or not state.current_session()
            or not isinstance(value, dict) or not isinstance(value.get('command'), str)):
        return False
    command = value['command']
    if len(command) > 1024:
        return False
    try:
        argv = shlex.split(command)
    except ValueError:
        return False
    # Raw equality excludes quotes, escapes, wrappers and whitespace shell syntax.
    if (command != ' '.join(argv) or len(argv) not in {11, 13}
            or argv[:3] != ['python3', 'scripts/getzilla_agent.py', 'reap']
            or argv[3:11:2] != ['--agent-id', '--generation', '--route-id', '--task-id']
            or any(identifier == 'unknown' or not IDENTITY.fullmatch(identifier) for identifier in argv[4:11:2])):
        return False
    return len(argv) == 11 or (argv[11] == '--heartbeat-seconds' and len(argv[12]) <= 5
                              and argv[12].isascii() and argv[12].isdigit() and 1 <= int(argv[12]) <= 86400)


def _evaluate_pre_tool(
    root: Path, event: dict[str, Any], *, execution_cwd: object = _UNSPECIFIED_CWD,
) -> tuple[bool, str | None]:
    from .task_intent import mutation_block_reason
    directory = _execution_directory(root, execution_cwd)
    intent_reason = mutation_block_reason(root, event, execution_cwd=directory)
    if intent_reason:
        return False, intent_reason
    trusted, reason = check_tool_trust(root, event)
    if not trusted:
        return False, reason
    recovery_control = _reap_command(root, event, directory)
    try:
        route = _legacy.get_active_route(root)
        if route is None and state.route_authority_present(root):
            if event.get('tool_name') not in {'Read', 'Glob', 'Grep', 'LS', 'ListDirectory'} and not recovery_control:
                found = state.discovered_route(root) or {}
                return False, (
                    'execution_store_unavailable: canonical task authority cannot be observed. '
                    f"Observed session={event.get('session_id', 'unknown')!r}, "
                    f"effective identity={state.current_session()!r}, "
                    f"route={found.get('route_id')!r}, owner={found.get('session_id')!r}. "
                    "Inspect from the owner terminal: python3 scripts/getzilla_route.py --show --json"
                )
        if route and 'execution_store_required' in route and not recovery_control:
            from .execution import hook_stop_reason
            stopped = hook_stop_reason(root, event)
            if stopped is not None:
                return False, stopped
    except (ImportError, OSError, ValueError, TypeError, KeyError):
        return False, 'execution_store_unavailable: required task control cannot be observed.'
    tool = str(event.get('tool_name', ''))
    tool_input = event.get('tool_input') or {}
    if tool != 'Bash':
        return _legacy_evaluate_pre_tool(root, event, execution_cwd=directory, _execution_cwd=directory)

    config = _legacy_load_json(root / '.getzilla/config/policy.json', {}) or {}
    if not isinstance(config, dict):
        config = {}
    control_plane = _legacy_configured_patterns(
        config,
        'control_plane_paths',
        _LEGACY_CONTROL_PLANE,
    )
    command = str(tool_input.get('command', '')) if isinstance(tool_input, dict) else str(tool_input)
    if len(command) > _LEGACY_COMMAND_LIMIT:
        return False, f'Blocked a Bash command longer than {_LEGACY_COMMAND_LIMIT} characters before parsing it.'
    if route is None and ('protected_write.py' in command or 'protected-write' in command):
        for argv in _legacy._simple_commands(command):
            if not argv or not any(arg == '--manifest' or arg.startswith('--manifest=') for arg in argv):
                continue
            if (argv[0] == 'getzilla_protected_write.py' or argv[:2] == ['getzilla', 'protected-write']
                    or (len(argv) > 1 and argv[0] in {'python', 'python3', 'py'}
                        and Path(argv[1]).name == 'getzilla_protected_write.py')):
                return False, 'Protected write requires a mandatory task route.'
    protected_targets, opaque = _shell_mutation(
        root, command, control_plane, execution_cwd=_execution_directory(root, execution_cwd),
    )
    if not _legacy.creates_hardlink(command):
        # A new hardlink in scratch would be a second name for its source inode (#102).
        protected_targets = [target for target in protected_targets if not _legacy.agent_scratch(root, target)]
    if protected_targets:
        targets = ', '.join(protected_targets)
        hint = f' {_legacy.SCRATCH_HINT}' if any(t.startswith('.getzilla/runtime/') for t in protected_targets) else ''
        return False, (
            f'Blocked control-plane shell mutation targeting {targets}; use a structured write '
            f'(Edit/Write/apply_patch) with an exact protected-path grant for each target.{hint}'
        )
    if opaque:
        # A Git command in a review copy can be pointed at the live tree by that copy's own config or
        # hooks, so it stays refused; the snapshot tool makes and removes copies instead (#183).
        hint = (' For a review copy, run `getzilla cleanup snapshot <commit>`, edit it with Edit/Write, and '
                'remove it with `getzilla cleanup snapshot --remove <path>`.') if _legacy.AGENT_SCRATCH in command else ''
        if is_pip_install(command):
            hint = PIP_INSTALL_HINT
        return False, (
            'Blocked opaque control-plane shell mutation; split the command or use Edit/Write/apply_patch '
            'so targets are explicit repository-relative paths. Do not create a protected-path grant until '
            'the exact targets are known.' + hint
        )
    moved = protected_ref_move(command, root)
    if moved:
        return False, (
            f'Blocked a local move, rename or delete of protected branch {moved}: diffs, reviews and '
            'verification compare against it. Work on your own branch; main changes only through a merged PR.'
        )

    # The legacy evaluator still owns destructive, production, external-write, route and MCP policy.
    # The structured target parser above supersedes only its old substring-based shell guard.
    verdict = _legacy_evaluate_pre_tool(
        root, event, _skip_substring_control_plane_guard=True,
        _execution_cwd=_execution_directory(root, execution_cwd),
    )
    if verdict[0] and _readings_differ(command):
        # Claude Code runs Git Bash on Windows, where `cat .e\nv` reads .env: the union of
        # both readings is enforced, never the more permissive one.
        with _legacy.posix_reading():
            posix = _legacy_evaluate_pre_tool(
                root, event, _skip_substring_control_plane_guard=True,
                _execution_cwd=_execution_directory(root, execution_cwd),
            )
        if not posix[0]:
            return posix
    return verdict


def _intake_effect(root: Path, event: dict[str, Any], execution_cwd: object) -> bool:
    """Classify effects using existing target/command readers; unknown execution needs intake."""
    tool = str(event.get('tool_name',''))
    inputs = event.get('tool_input') or {}
    if tool in {'apply_patch','Edit','Write','MultiEdit'} or any(word in tool.lower() for word in ('write_file','edit_file','delete_file')):
        targets = _legacy._extract_paths(inputs)
        if tool == 'apply_patch':
            for key in ('patch','input','command'):
                targets += _legacy._extract_patch_paths(str(inputs.get(key,'')))
        normalized = [_legacy.safe_relative_path(root,path) for path in targets]
        return not normalized or any(path is None or not _legacy.agent_scratch(root,path) for path in normalized)
    if tool == 'Bash':
        command = str(inputs.get('command',''))
        targets,opaque = _shell_mutation(root,command,['*'],execution_cwd=_execution_directory(root,execution_cwd))
        if targets or opaque:
            return True
        if _reap_command(root, event, _execution_directory(root, execution_cwd)):
            return False
        commands = _legacy._simple_commands(command)
        if len(commands)==1 and commands[0]:
            argv = commands[0]
            # The closed native repair APIs recheck owner, epoch and expected cut themselves.
            if (argv[:3] in (['python3','scripts/getzilla_artifacts.py','intake'],['python','scripts/getzilla_artifacts.py','intake']) and
                    len(argv)>3 and argv[3] in {'inspect','assess','apply','recover','decide'} and
                    _execution_directory(root,execution_cwd) == root):
                return False
            if argv[0] in {'pwd','cat','head','tail','wc'}:
                return False
            if argv[0] == 'rg' and not any(arg=='--pre' or arg.startswith('--pre=') for arg in argv[1:]):
                return False
            if argv[:2] in (['git','status'],['git','rev-parse']) and not any(arg.startswith('--output') for arg in argv[2:]):
                return False
        return True
    return _legacy_mcp_side_effect(tool,root)


@_legacy._bounded_invocation((False, f'Policy resource budget exhausted: {_legacy._BUDGET_MARKER}'))
def evaluate_pre_tool(root: Path, event: dict[str, Any], *, execution_cwd: object = _UNSPECIFIED_CWD) -> tuple[bool,str|None]:
    affected = True
    try:
        affected = _intake_effect(root,event,execution_cwd)
        verdict = _evaluate_pre_tool(root,event,execution_cwd=execution_cwd)
        if not verdict[0] or not affected:
            return verdict
        route = _legacy.get_active_route(root)
        if route is None:
            from .state import route_authority_present
            if route_authority_present(root):
                return False,'Semantic intake authority is unavailable for this mutation.'
            return verdict
        if (route.get('context') or {}).get('version') != 2:
            return verdict
        from .intake_publication import require_intake_ready
        first = require_intake_ready(root,route)
        second = require_intake_ready(root)
        if first != second:
            return False,'Semantic intake changed before managed dispatch.'
        return verdict
    except Exception:
        if affected:
            return False,'Semantic intake does not admit this mutation; inspect or recover its current native cut.'
        raise


def __getattr__(name: str) -> Any:
    return getattr(_legacy, name)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(dir(_legacy)))
