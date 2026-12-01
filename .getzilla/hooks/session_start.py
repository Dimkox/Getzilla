#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
sys.dont_write_bytecode = True

try:
    from _lib import emit, harness, read_payload, root_from, run_hook
    from getzilla.model_continuation import startup_note
    from getzilla.router import route_context
    from getzilla.state import get_active_change, get_active_route
    from getzilla.continuity import unavailable_authority_notice
except Exception:
    if os.name != 'nt':
        raise
    # Windows commandWindows has no `|| python3 -c "print('{}')"` fallback chain.
    import traceback
    traceback.print_exc()
    sys.stdout.write('{}\n')
    raise SystemExit(0)


def _tool_update_note() -> str | None:
    try:
        import time

        from getzilla.updater import home_dir, reminder
        return reminder(home_dir(), time.time())
    except Exception:
        return None


def _capacity_note(root) -> str | None:
    try:
        from getzilla.parallel import session_note
        return session_note(root)
    except Exception:
        return None


def main() -> None:
    payload = read_payload()
    root = root_from(payload)
    takeover_note = ''
    if harness() == "codex" and payload.get("hook_event_name") == "SessionStart":
        from getzilla.session_takeover import acquire
        try:
            acquire(root)
        except (ValueError, OSError) as error:
            takeover_note = f' Workspace takeover refused: {error}.'
    route = get_active_route(root)
    from getzilla.route_metrics import record
    record(root, 'session_start', (route or {}).get('route_id'))
    try:
        change = get_active_change(root)
        package_note = ''
    except (ValueError, OSError):
        change = None
        package_note = ' Selected package authority unavailable; scope synchronization is blocked.'
    if route:
        extra = f' Active route {route.get("route_id")}. Change: {(change or {}).get("change_id", "none")}.'
        context = route_context(route, root) + extra
    else:
        context = unavailable_authority_notice(root) or 'No active route. Submit a development task to classify work.'
    context += package_note + takeover_note
    model_note = startup_note(root, harness())
    if os.name == 'nt':
        model_note += (' Installing pwsh does not change this client\'s current tool shell. '
                       'Use PowerShell 5.1 syntax when the tool runs powershell.exe; '
                       'use PowerShell 7 operators only when the client explicitly runs pwsh. '
                       'Hook launchers and shell tools have separate shell contracts.')
    context = f'{context} {model_note}'
    note = _tool_update_note()
    if note:
        context = f'{context} {note}'
    capacity = _capacity_note(root)
    if capacity:
        context = f'{context} {capacity}'
    if len(context.encode('utf-8')) > 16384 and route:
        remaining = 16384 - len(model_note.encode('utf-8')) - 1
        context = f'{route_context(route, root, max_bytes=remaining)} {model_note}'
    try:
        from getzilla.retrieval.lifecycle import startup_note as context_startup_note, append_note
        context = append_note(context, context_startup_note(root))
    except (ImportError, ValueError, OSError):
        pass  # Optional context failure cannot displace the mandatory handoff.
    # Copilot consumes top-level additionalContext. Other harnesses use the
    # existing SessionStart envelope. See docs/model-continuation.md.
    if harness() == 'copilot':
        emit({'additionalContext': context})
        return
    emit({
        'hookSpecificOutput': {
            'hookEventName': 'SessionStart',
            'additionalContext': context,
        }
    })


if __name__ == '__main__':
    run_hook(main, {})
