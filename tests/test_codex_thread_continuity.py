import os
import unittest

from tests._support import project_copy, run_hook
from tests.test_control_plane_sessions import denied, pre, prompt
from getzilla import agent_lifecycle, state


class CodexRestartTests(unittest.TestCase):
    def test_restart_rejects_release_from_an_older_route_revision(self):
        with project_copy(git=True) as root:
            prompt(root, "session-A", "Fix the timeout in the local parser")
            state.bind_session("session-A")
            self.addCleanup(state.bind_session, None)
            code, _, err = run_hook(root, "session_end.py", {
                "cwd": str(root), "hook_event_name": "SessionEnd", "session_id": "session-A",
            }, harness="codex")
            self.assertEqual(code, 0, err)
            released = state.get_active_route(root)
            updated = state.update_route(root, status="implementing")
            self.assertEqual(updated["state_revision"], released["state_revision"] + 1)
            self.assertEqual(updated["ended_session_binding"], released["ended_session_binding"])

            code, _, err = run_hook(root, "session_start.py", {
                "cwd": str(root), "hook_event_name": "SessionStart", "session_id": "session-B",
            }, harness="codex")
            self.assertEqual(code, 0, err)
            self.assertEqual(state.get_active_route(root), updated)
            self.assertEqual(updated["authority_epoch"], released["authority_epoch"])
            write = {"file_path": str(root / "parser.py"), "content": "value = 1"}
            self.assertTrue(denied(pre(root, "session-B", "Write", write)))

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
            # The controller records native termination before releasing ownership.
            self.assertTrue(agent_lifecycle.stop_agent(
                root, "test-worker", worker["agent_type"],
                generation=worker["generation"], final=True,
            ))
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

    def test_session_end_preserves_workers_without_native_termination(self):
        self.addCleanup(state.bind_session, None)
        for lifecycle in ("running", "interrupt-requested", "interrupted"):
            with self.subTest(lifecycle=lifecycle), project_copy(git=True) as root:
                prompt(root, "session-A", "Fix the timeout in the local parser")
                state.bind_session("session-A")
                route = state.get_active_route(root)
                worker = agent_lifecycle.start_agent(root, "test-worker", route["analysis_agents"][0])
                identity = (root, "test-worker", worker["generation"], worker["route_id"], worker["task_id"])
                if lifecycle != "running":
                    worker = agent_lifecycle.update_agent(*identity, "interrupt-request")
                if lifecycle == "interrupted":
                    agent_lifecycle.update_agent(
                        *identity, "interrupt-ack", request_id=worker["interrupt_request"]["request_id"],
                    )
                ledger = state.get_agent_state(root)
                self.assertEqual(ledger["active"]["test-worker"]["lifecycle"], lifecycle)
                for script, name, session in (
                    ("session_end.py", "SessionEnd", "session-A"),
                    ("session_start.py", "SessionStart", "session-B"),
                ):
                    code, _, err = run_hook(root, script, {
                        "cwd": str(root), "hook_event_name": name, "session_id": session,
                    }, harness="codex")
                    self.assertEqual(code, (0 if os.name == "nt" else 1) if name == "SessionEnd" else 0, err)
                    if name == "SessionEnd":
                        self.assertIn("active or interrupted worker prevents task handoff", err)
                    self.assertEqual(state.get_agent_state(root), ledger)
                    self.assertEqual(state.get_active_route(root), route)
                    self.assertNotIn("ended_session_binding", state.get_active_route(root))
                write = {"file_path": str(root / "parser.py"), "content": "value = 1"}
                self.assertTrue(denied(pre(root, "session-B", "Write", write)))
