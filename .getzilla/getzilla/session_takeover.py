"""Release an exact route generation at session shutdown and consume it at startup."""
from . import continuity, state


def _binding(route):
    return [route[key] for key in ("session_id", "logical_task_id", "authority_epoch", "state_revision")]


@state.serialized_task
def release(root):
    from . import workspace_lease
    if workspace_lease.release(root):
        return
    route = state.get_active_route(root)
    if not route or route.get("session_id") != state.current_session() or route.get("status") in continuity.TERMINAL:
        return
    route = continuity.normalize_route(root, route)
    if route.get("ended_session_binding") == _binding(route):
        return
    # SessionEnd does not prove that a native worker has stopped.
    continuity._ensure_idle(root)
    updated = continuity._changed(route)
    updated["ended_session_binding"] = _binding(updated)
    state._commit_route(root, updated, expected=route)


@state.serialized_task
def acquire(root):
    session = state.current_session()
    if not session:
        return
    from . import workspace_lease
    if workspace_lease.acquire(root):
        return
    owned = state.get_active_route(root)
    route = owned or state.discovered_route(root)
    if not route or not continuity.has_task_context(route) or route.get("status") in continuity.TERMINAL:
        return
    if route.get("ended_session_binding") != _binding(route):
        return
    if owned:
        updated = continuity._changed(route)
        updated.pop("ended_session_binding")
        state._commit_route(root, updated, expected=route)
        return
    continuity.submit(root, "", session, continue_route=route["route_id"],
                      expected_epoch=route["authority_epoch"], expected_revision=route["state_revision"],
                      request_id="restart-" + str(route["state_revision"]))
