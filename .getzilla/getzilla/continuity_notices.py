"""Read-only authority diagnostics loaded only by the public notice entrypoint."""
from __future__ import annotations

from pathlib import Path

from . import continuity


def unavailable_authority_notice(root: Path) -> str:
    if not continuity.state.route_authority_present(root):
        return ''
    from .workspace_lease import load
    try:
        lease = load(root)
        if lease is not None:
            return (f"Workspace owner: {lease['owner']['name']}. Native lease authority is unavailable; "
                    'SessionStart can acquire only a released lease or a proven-dead owner. '
                    'Workers and execution cleanup must be confirmed before transfer.')
    except (OSError, ValueError):
        return ('Workspace lease authority unavailable; writes remain blocked. Preserve and repair the original '
                'state, then use exact --continue ROUTE_ID --session SESSION.')
    try:
        session = continuity.state.current_session()
        route = continuity.state.discovered_route(root, raise_on_torn_read=True)
        if (session and route and continuity.has_task_context(route) and route.get('session_id') == session
                and route.get('status') not in continuity.TERMINAL
                and continuity.state.canonical_route(root, route['route_id']) == route):
            # Discovery supplies a locator; canonical ownership must independently hold.
            continuity.state.require_route_owner(root, route)
            return (f"Current session owns canonical route {route['route_id']}; select it with: "
                    f"`python3 scripts/getzilla_route.py --continue {route['route_id']} --session {session}`. "
                    'The command rechecks current authority.')
    except (OSError, ValueError):
        pass
    return ('Task authority unavailable; scope remains unresolved. Inspect the canonical records under '
            '.getzilla/runtime/routes/ and repair the original state; use exact --continue ROUTE_ID '
            '--session SESSION. Global discovery cannot authorize mutation.')
