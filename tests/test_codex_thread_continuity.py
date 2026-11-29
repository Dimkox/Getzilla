import unittest

from tests._support import project_copy, run_hook
from tests.test_control_plane_sessions import denied, pre, prompt
from getzilla import agent_lifecycle, state


class CodexRestartTests(unittest.TestCase):
    def test_restart_waits_for_owner_release(self):
        with project_copy(git=True) as root:
            prompt(root, "session-A", "Fix the timeout in the local parser")
            state.bind_session("session-A")
            self.addCleanup(state.bind_session, None)
            route = state.get_active_route(root)
            worker = agent_lifecycle.start_agent(root, "test-worker", route["analysis_agents"][0])
            write = {"file_path": str(root / "parser.py"), "content": "value = 1"}

            def event(script, name, session):
                code, _, err = run_hook(root, script, {
                    "cwd": str(root), "hook_event_name": name, "session_id": session,
                }, harness="codex")
                self.assertEqual(code, 0, err)

            event("session_start.py", "SessionStart", "session-B")
            self.assertTrue(denied(pre(root, "session-B", "Write", write)))
            event("session_end.py", "SessionEnd", "session-A")
            released = state.get_active_route(root)
            event("session_end.py", "SessionEnd", "session-A")
            self.assertEqual(released, state.get_active_route(root))
            event("session_start.py", "SessionStart", "session-B")
            self.assertFalse(denied(pre(root, "session-B", "Write", write)))
            self.assertTrue(denied(pre(root, "session-A", "Write", write)))
            state.bind_session("session-B")
            self.assertFalse(state.get_agent_state(root)["active"])
            with self.assertRaisesRegex(ValueError, "agent-not-active"):
                agent_lifecycle.update_agent(root, "test-worker", worker["generation"],
                                             worker["route_id"], worker["task_id"], "heartbeat")
