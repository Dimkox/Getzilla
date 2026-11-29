"""Release an exact route generation at session shutdown and consume it at startup."""
from . import continuity, state
from .agent_lifecycle import stop_agent


def _binding(route):
    return [route[key] for key in ("session_id", "logical_task_id", "authority_epoch", "state_revision")]


@state.serialized_task
def release(root):
    route = state.get_active_route(root)
    if not route or route.get("session_id") != state.current_session() or route.get("status") in continuity.TERMINAL:
        return
    route = continuity.normalize_route(root, route)
    if route.get("ended_session_binding") == _binding(route):
        return
    for agent, worker in continuity._active_workers(root).items():
        if (worker["route_id"], worker["task_id"], worker.get("authority_epoch", 0)) == (
                route["route_id"], route["logical_task_id"], route["authority_epoch"]):
            if not stop_agent(root, agent, worker["agent_type"], generation=worker["generation"], final=True):
                raise ValueError("worker generation changed during release")
    updated = continuity._changed(route)
    updated["ended_session_binding"] = _binding(updated)
    state._commit_route(root, updated, expected=route)


@state.serialized_task
def acquire(root):
    session = state.current_session()
    if not session:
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
