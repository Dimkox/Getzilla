import unittest

from tests._support import project_copy, run_hook
from tests.test_control_plane_sessions import denied


class CodexThreadContinuityTests(unittest.TestCase):
    def test_three_turns_share_one_task(self):
        with project_copy(git=True) as root:
            common = {"cwd": str(root), "thread_id": "fixture-thread"}
            code, _, err = run_hook(root, "user_prompt_submit.py", {
                **common, "session_id": "turn-one", "hook_event_name": "UserPromptSubmit",
                "prompt": "Fix the timeout in the local parser",
            })
            self.assertEqual(code, 0, err)
            for turn, thread, expected_denial in (
                ("turn-two", "fixture-thread", False),
                ("turn-three", "fixture-thread", False),
                ("other-turn", "another-thread", True),
            ):
                code, reply, err = run_hook(root, "pre_tool_use.py", {
                    **common, "thread_id": thread, "session_id": turn,
                    "hook_event_name": "PreToolUse", "tool_name": "Write",
                    "tool_input": {"file_path": str(root / "parser.py"), "content": "x = 1"},
                })
                self.assertEqual(code, 0, err)
                self.assertEqual(denied(reply), expected_denial, reply)
