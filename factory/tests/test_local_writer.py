"""Real child process and Git evidence for the local writer boundary."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from getzilla_factory.execution_contracts import TaskPacketV1
from factory.tests.test_execution_contracts import valid_packet


def _descendant_stopped(pid):
    try:
        stat = Path(f'/proc/{pid}/stat').read_text()
    except (FileNotFoundError, ProcessLookupError):
        # A reaped process disappears at open (ENOENT) or during the read (ESRCH).
        return True
    return stat.rsplit(')', 1)[1].split()[0] == 'Z'


class ProcfsObservationTests(unittest.TestCase):
    def test_only_disappearance_or_a_zombie_counts_as_stopped(self):
        from unittest.mock import patch
        for error in (FileNotFoundError, ProcessLookupError):
            with self.subTest(error=error), patch.object(Path, 'read_text', side_effect=error):
                self.assertTrue(_descendant_stopped(123))
        with patch.object(Path, 'read_text', side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                _descendant_stopped(123)
        for state in ('Z', 'R', 'S'):
            with self.subTest(state=state), patch.object(Path, 'read_text', return_value=f'123 (a)b) {state} 1'):
                self.assertEqual(_descendant_stopped(123), state == 'Z')


@unittest.skipUnless(sys.platform == 'linux', 'local writer currently supports Linux')
class LocalWriterTests(unittest.TestCase):
    def setUp(self):
        runtime = Path(__file__).resolve().parents[2] / '.getzilla/runtime'
        runtime.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=runtime)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.name', 'Local fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        (self.repo / 'answer.py').write_text('def answer():\n    return 0\n')
        (self.repo / 'check.py').write_text('from answer import answer\nassert answer() == 42\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'input')
        self.head = self.git('rev-parse', 'HEAD').strip()
        source = valid_packet()
        source['authority']['exact_base_sha'] = self.head
        source['authority']['exact_head_sha'] = self.head
        source['capability_policy']['allowed_paths'] = ['answer.py']
        source['limits']['wall_seconds'] = 390
        self.packet = TaskPacketV1.from_dict(source)
        self.writer = self.root / 'writer.py'
        self.writer.write_text(
            'import json,sys\nfrom pathlib import Path\n'
            'task=json.load(sys.stdin)\nassert task["packet"]["task_id"] == "task-001"\n'
            'assert task["prompt"] == "Return 42"\n'
            'Path("answer.py").write_text("def answer():\\n    return 42\\n")\n'
        )

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.repo, text=True, stderr=subprocess.PIPE)

    def runner(self):
        spec = importlib.util.find_spec('getzilla_factory.local_writer')
        self.assertIsNotNone(spec, 'Factory has no real local writer runner')
        from getzilla_factory.local_writer import LocalWriter
        return LocalWriter(self.repo, self.root / 'runs', (sys.executable, str(self.writer)),
                           ((sys.executable, '-B', 'check.py'),))

    def packet_runner(self):
        from unittest.mock import Mock

        runner = self.runner()
        runner.confine = Mock(packet_only=True, identity="fixture")
        runner.confine.command.return_value = ()
        return runner

    def test_packet_retry_deadline_is_the_parent_writer_deadline(self):
        import time
        from dataclasses import replace
        from getzilla_factory.packet_client import CLIENT

        packet = replace(self.packet, provider=replace(self.packet.provider, adapter_id=CLIENT))
        runner = self.packet_runner()
        self.writer.write_text("raise SystemExit(1)\n", encoding="utf-8")
        before = time.monotonic()
        result = runner.run(packet, "Return 42")
        after = time.monotonic()
        task = json.loads((result.report.parent / "task.json").read_text())
        self.assertIn("deadline_monotonic", task)
        self.assertGreaterEqual(task["deadline_monotonic"], before + packet.limits.wall_seconds)
        self.assertLessEqual(task["deadline_monotonic"], after + packet.limits.wall_seconds)

    def test_packet_writer_failure_detail_and_replay(self):
        from unittest.mock import patch

        marker = "answer_not_json"
        for index, (message, code, expected) in enumerate((
            (marker, 1, marker),
            ("private output\n" + marker, 1, "packet_process_failed"),
            (marker + "\r", 1, "packet_process_failed"),
            (marker, 2, "packet_process_failed"),
            ("private_output", 1, "packet_process_failed"),
        )):
            with self.subTest(index=index):
                runner = self.packet_runner()
                runner.runtime /= str(index)
                self.writer.write_text(f"print({message!r})\nraise SystemExit({code})\n", encoding="utf-8")
                result = runner.run(self.packet, "Return 42")
                self.assertEqual((result.status, result.failure_detail), ("writer_failed", expected))
                saved = json.loads(result.report.read_bytes())
                self.assertEqual(saved["failure_detail"], expected)
                self.assertNotIn("private output", result.report.read_text(encoding="utf-8"))
                saved["failure_detail"] = "private output"
                result.report.write_text(json.dumps(saved), encoding="utf-8")
                with patch.object(runner, "_process", side_effect=AssertionError("ran twice")):
                    self.assertEqual(runner.run(self.packet, "Return 42").failure_detail, expected)

    def test_packet_writer_timeout_before_spawn_has_no_log(self):
        from unittest.mock import patch

        runner = self.packet_runner()
        timeout = dict(phase="writer", status="timeout", returncode=None, stop_reason="deadline")
        with patch.object(runner, "_process", return_value=timeout):
            result = runner.run(self.packet, "Return 42")
        self.assertEqual((result.status, result.failure_detail), ("writer_failed", "packet_process_timeout"))

    def test_packet_requires_a_failing_test_on_base_and_success_on_candidate(self):
        from getzilla_factory import packet_scope
        from types import SimpleNamespace

        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\n', encoding='utf-8')
        self.git('add', 'test_answer.py')
        self.git('commit', '-qm', 'test source')
        head = self.git('rev-parse', 'HEAD').strip()
        data = valid_packet()
        data['authority'].update(exact_base_sha=head, exact_head_sha=head)
        data['capability_policy']['allowed_paths'] = ['answer.py', 'test_answer.py']
        data['provider']['adapter_id'] = 'getzilla-packet'
        packet = TaskPacketV1.from_dict(data)
        command = 'python3 -m unittest test_answer'
        plan = SimpleNamespace(files=packet.capability_policy.allowed_paths, red_check=command, green_check=command)
        original = self.writer.read_text(encoding="utf-8")
        # The caught exception has its own cause: the printed failure starts with the frame of a helper.
        inside_except = ('    def value(self):\n        try:\n            return 42 // answer()\n'
                         '        except ZeroDivisionError as error:\n'
                         '            raise ValueError("no value") from error\n')
        for case, setup, assertion, status, codes in (
                ('passes', '', 'self.assertEqual(answer(), 42)', 'checks_passed', [1, 0]),
                ('false-red', '', 'self.assertTrue(True)', 'checks_failed', [0]),
                ('prints', '', 'print("done"); self.assertEqual(answer(), 42)', 'checks_passed', [1, 0]),
                ('error', '', 'self.assertEqual(42 // answer(), 1)', 'checks_passed', [1, 0]),
                ('fails inside except', inside_except,
                 'try:\n            self.value()\n        except Exception:\n'
                 '            self.fail("answer() returned 0")', 'checks_passed', [1, 0]),
                ('fails inside except, header in the failing line', inside_except,
                 'try:\n            self.value()\n        except Exception:\n'
                 '            self.fail("Traceback (most recent call last):")', 'checks_passed', [1, 0]),
                # The method passes on the base too: only its setUp fails there, and that is not RED.
                ('setUp error', '    def setUp(self):\n        self.value = 42 // answer()\n',
                 'self.assertEqual(self.value, 1)', 'checks_failed', [1]),
                ('fails-green', '', 'self.assertEqual(answer(), 41)', 'checks_failed', [1, 1])):
            with self.subTest(case=case):
                source = ('import unittest\nfrom answer import answer\nclass Test(unittest.TestCase):\n' + setup
                          + '    def test_value(self):\n        ' + assertion + '\n')
                self.writer.write_text(original + f'Path("test_answer.py").write_text({source!r})\n', encoding="utf-8")
                runner = self.packet_runner()
                runner.runtime /= case
                runner.checks = packet_scope.checks(plan)
                result = runner.run(packet, "Return 42")
                self.assertEqual(result.status, status)
                self.assertEqual([r["returncode"] for r in json.loads(result.report.read_bytes())["checks"]], codes)
                self.assertIn(b'+    return 42', result.patch.read_bytes())
                self.assertIn('return 0', (self.repo / 'answer.py').read_text(encoding="utf-8"))

    def test_native_regression_checks_real_input_head_and_candidate(self):
        from getzilla_factory.local_writer import LocalWriter

        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\nfrom answer import answer\nclass AnswerTests(unittest.TestCase):\n'
                        '    def test_answer(self):\n        self.assertEqual(answer(), 42)\n')
        (self.repo / 'answer.py').write_text('def answer():\n    return 7\n')
        self.git('add', 'answer.py', 'test_answer.py')
        self.git('commit', '-qm', 'regression source')
        head = self.git('rev-parse', 'HEAD').strip()
        data = self.packet.to_dict(include_digest=False)
        data['authority']['exact_head_sha'] = head
        data['provider']['adapter_id'] = 'getzilla-native'
        packet = TaskPacketV1.from_dict(data)
        # The earlier base deliberately lacks the committed test; the exact input head owns it.
        command = ('python3', '-m', 'unittest', 'test_answer')
        runner = LocalWriter(self.repo, self.root / 'native', (sys.executable, str(self.writer)),
                             (command, command), native_regression=True)
        result = runner.run(packet, 'Return 42')
        report = json.loads(result.report.read_bytes())
        self.assertEqual(result.status, 'checks_passed')
        self.assertEqual([(r['returncode'], r.get('expectation')) for r in report['checks']],
                         [(1, 'assertion_failure'), (0, 'pass')])
        self.assertIn(b'+    return 42', result.patch.read_bytes())
        self.assertIn('7 != 42', (result.report.parent / report['checks'][0]['error_log']).read_text())

    def test_native_regression_refuses_unsupported_red_module_before_writer(self):
        from getzilla_factory.local_writer import LocalWriter

        command = ("python3", "-m", "unittest", "answer.AnswerTests.test_value")
        runner = LocalWriter(self.repo, self.root / "native", (sys.executable, str(self.writer)),
                             (command, command), native_regression=True)
        with self.assertRaisesRegex(ValueError, "native verification plan"):
            runner.run(self.packet, "Return 42")
        self.assertFalse(runner.runtime.exists())

    def test_native_regression_refuses_incomplete_check_plan_before_writer(self):
        from getzilla_factory.local_writer import LocalWriter

        command = ('python3', '-m', 'unittest', 'test_answer')
        runner = LocalWriter(self.repo, self.root / 'native', (sys.executable, str(self.writer)),
                             (command,), native_regression=True)
        with self.assertRaisesRegex(ValueError, 'native verification plan'):
            runner.run(self.packet, 'Return 42')
        self.assertFalse(runner.runtime.exists())

    def test_native_regression_refuses_base_already_green(self):
        from getzilla_factory.local_writer import LocalWriter

        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\nclass AnswerTests(unittest.TestCase):\n'
                        '    def test_answer(self):\n        self.assertTrue(True)\n')
        self.git('add', 'test_answer.py')
        self.git('commit', '-qm', 'existing green source')
        data = self.packet.to_dict(include_digest=False)
        data['authority']['exact_head_sha'] = self.git('rev-parse', 'HEAD').strip()
        data['provider']['adapter_id'] = 'getzilla-native'
        packet = TaskPacketV1.from_dict(data)
        command = ('python3', '-m', 'unittest', 'test_answer')
        runner = LocalWriter(self.repo, self.root / 'native', (sys.executable, str(self.writer)),
                             (command, command), native_regression=True)
        result = runner.run(packet, 'Return 42')
        self.assertEqual(result.status, 'checks_failed')
        self.assertEqual([r['returncode'] for r in json.loads(result.report.read_bytes())['checks']], [0])

    def test_packet_does_not_count_a_test_module_that_cannot_be_imported_as_red(self):
        from getzilla_factory import packet_scope
        from types import SimpleNamespace

        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\n', encoding='utf-8')
        self.git('add', 'test_answer.py')
        self.git('commit', '-qm', 'test source')
        head = self.git('rev-parse', 'HEAD').strip()
        data = valid_packet()
        data['authority'].update(exact_base_sha=head, exact_head_sha=head)
        data['capability_policy']['allowed_paths'] = ['answer.py', 'test_answer.py']
        data['provider']['adapter_id'] = 'getzilla-packet'
        packet = TaskPacketV1.from_dict(data)
        command = 'python3 -m unittest test_answer'
        plan = SimpleNamespace(files=packet.capability_policy.allowed_paths, red_check=command, green_check=command)
        # The candidate test imports a name that only the candidate implementation has: the module
        # does not load on the base, so no test runs there.
        source = ('import unittest\nfrom answer import answer, LIMIT\nclass Test(unittest.TestCase):\n'
                  '    def test_value(self):\n        self.assertEqual((answer(), LIMIT), (42, 7))\n')
        self.writer.write_text(
            'import json,sys\nfrom pathlib import Path\n'
            'task=json.load(sys.stdin)\nassert task["packet"]["task_id"] == "task-001"\n'
            'assert task["prompt"] == "Return 42"\n'
            'Path("answer.py").write_text("LIMIT = 7\\ndef answer():\\n    return 42\\n")\n'
            f'Path("test_answer.py").write_text({source!r})\n', encoding="utf-8")
        runner = self.packet_runner()
        runner.checks = packet_scope.checks(plan)
        result = runner.run(packet, "Return 42")
        self.assertEqual(result.status, "checks_failed")
        self.assertEqual([r["returncode"] for r in json.loads(result.report.read_bytes())["checks"]], [1])

    def test_packet_red_needs_a_failure_marker_and_no_loader_error(self):
        from unittest.mock import patch

        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\n', encoding='utf-8')
        self.git('add', 'test_answer.py')
        self.git('commit', '-qm', 'test source')
        head = self.git('rev-parse', 'HEAD').strip()
        data = valid_packet()
        data['authority'].update(exact_base_sha=head, exact_head_sha=head)
        data['capability_policy']['allowed_paths'] = ['answer.py', 'test_answer.py']
        data['provider']['adapter_id'] = 'getzilla-packet'
        packet = TaskPacketV1.from_dict(data)
        run = self.root / 'run'
        run.mkdir()
        ran = b"\nRan 1 test in 0.001s\n\n"
        test = b"test_value (test_answer.Test.test_value)\n"

        trace_header = b"Traceback (most recent call last):\n"
        handling = b"\nDuring handling of the above exception, another exception occurred:\n\n"
        cause = b"\nThe above exception was the direct cause of the following exception:\n\n"

        def frame(function, source=None):
            return (b'  File "test_answer.py", line 1, in ' + function + b"\n"
                    + (b"    " + source + b"\n" if source else b""))

        def chain(kind, header, *parts):
            # One printed result of unittest with chained exceptions: the header, the rule, the parts oldest first.
            return b"\n" + kind + b": " + header + b"-" * 70 + b"\n" + b"".join(parts)

        def shown(kind, header, *frames):
            # One printed result of unittest: the header, the rule, the frames of its traceback.
            return chain(kind, header, b"".join(frame(function) for function in frames))

        fail = shown(b"FAIL", test, b"test_value")
        error = shown(b"ERROR", test, b"test_value", b"helper")
        setup = shown(b"ERROR", test, b"setUp")
        teardown = shown(b"ERROR", test, b"tearDown")
        loader = shown(b"ERROR", b"test_answer (unittest.loader._FailedTest.test_answer)\n", b"_get_module_from_name")
        fixture = shown(b"ERROR", b"setUpClass (test_answer.Test)\n", b"setUpClass")
        runner = self.packet_runner()
        for case, log, expected in (
                ('assertion', fail + ran + b"FAILED (failures=1)\n", True),
                ('error through a helper', error + ran + b"FAILED (errors=1)\n", True),
                ('assertion and error', fail + error + ran + b"FAILED (failures=1, errors=1)\n", True),
                ('assertion inside an except block after an error of a helper',
                 chain(b"FAIL", test, trace_header + frame(b"test_value") + frame(b"helper") + b"ValueError: x\n"
                       + handling, trace_header + frame(b"test_value")) + ran + b"FAILED (failures=1)\n", True),
                ('assertion inside an except block after a caught exception with its own cause',
                 chain(b"FAIL", test, trace_header + frame(b"parse") + b"JSONDecodeError: x\n" + cause,
                       trace_header + frame(b"decode") + b"ContractError: invalid_json\n" + handling,
                       trace_header + frame(b"test_value")) + ran + b"FAILED (failures=1)\n", True),
                ('assertion with a cause from a helper',
                 chain(b"FAIL", test, trace_header + frame(b"test_value") + frame(b"helper") + b"ValueError: x\n"
                       + cause, trace_header + frame(b"test_value")) + ran + b"FAILED (failures=1)\n", True),
                ('setUp failure inside an except block',
                 chain(b"FAIL", test, trace_header + frame(b"setUp") + frame(b"helper") + b"OSError: x\n"
                       + handling, trace_header + frame(b"setUp")) + ran + b"FAILED (failures=1)\n", False),
                ('setUp failure with a cause from a helper named like the test',
                 chain(b"FAIL", test, trace_header + frame(b"test_value") + b"OSError: x\n" + cause,
                       trace_header + frame(b"setUp")) + ran + b"FAILED (failures=1)\n", False),
                ('fixture error that names the test in its message',
                 shown(b"ERROR", test, b"setUp") + b"OSError: fixture of test_value\n" + ran
                 + b"FAILED (errors=1)\n", False),
                ('assertion whose source line and message contain the traceback header',
                 chain(b"FAIL", test, trace_header + frame(b"test_value", b"self.fail(trace_header_text)")
                       + b"AssertionError: Traceback (most recent call last):\n") + ran
                 + b"FAILED (failures=1)\n", True),
                ('message that repeats the traceback header without a frame',
                 chain(b"FAIL", test, trace_header + frame(b"test_value")
                       + b"AssertionError: output differs:\nTraceback (most recent call last):\nnothing else\n")
                 + ran + b"FAILED (failures=1)\n", True),
                ('setUp failure whose message holds a traceback header and a frame of the test',
                 chain(b"FAIL", test, trace_header + frame(b"setUp") + b"OSError: fixture\n"
                       + trace_header + frame(b"test_value")) + ran + b"FAILED (failures=1)\n", False),
                ('setUp failure whose message holds a traceback after a blank line',
                 chain(b"FAIL", test, trace_header + frame(b"setUp") + b"OSError: fixture\n\n"
                       + trace_header + frame(b"test_value")) + ran + b"FAILED (failures=1)\n", False),
                ('setUp failure whose message holds a traceback after a titled section',
                 chain(b"FAIL", test, trace_header + frame(b"setUp")
                       + b"OSError: fixture\n\nCaptured output:\n\n" + trace_header + frame(b"test_value"))
                 + ran + b"FAILED (failures=1)\n", False),
                ('assertion whose message holds a traceback header and a frame',
                 chain(b"FAIL", test, trace_header + frame(b"test_value") + b"AssertionError: output differs:\n"
                       + trace_header + frame(b"setUp")) + ran + b"FAILED (failures=1)\n", True),
                ('setUp error', setup + ran + b"FAILED (errors=1)\n", False),
                ('helper named like the test called from setUp',
                 setup + b'  File "test_answer.py", line 1, in test_value\n' + ran + b"FAILED (errors=1)\n", False),
                ('tearDown error', teardown + ran + b"FAILED (errors=1)\n", False),
                ('cleanup error', shown(b"ERROR", test, b"clean") + ran + b"FAILED (errors=1)\n", False),
                ('assertion and tearDown error', fail + teardown + ran + b"FAILED (failures=1, errors=1)\n", True),
                ('loader', loader + ran + b"FAILED (errors=1)\n", False),
                ('class fixture', fixture + ran + b"FAILED (errors=1)\n", False),
                ('module fixture', shown(b"ERROR", b"tearDownModule (test_answer)\n", b"tearDownModule")
                 + ran + b"FAILED (errors=1)\n", False),
                ('fixture reported as a failure', shown(b"FAIL", b"setUpClass (test_answer.Test)\n", b"setUpClass")
                 + ran + b"FAILED (failures=1)\n", False),
                ('assertion and class fixture', fail + fixture + ran + b"FAILED (failures=1, errors=1)\n", True),
                ('assertion and loader', fail + loader + ran + b"FAILED (failures=1, errors=1)\n", False),
                ('frame of another function', shown(b"ERROR", test, b"test_value_other")
                 + ran + b"FAILED (errors=1)\n", False),
                ('summary without a failure', ran + b"FAILED (errors=1)\n", False),
                ('skips counted', fail + ran + b"FAILED (failures=1, skipped=1)\n", False),
                ('empty suite', error + b"\nRan 0 tests in 0.000s\n\nFAILED (errors=1)\n", False)):
            with self.subTest(case=case):
                (run / 'check-0.err').write_bytes(log)
                done = {'phase': 'check-0', 'returncode': 1, 'status': 'completed',
                        'log': 'check-0.log', 'error_log': 'check-0.err'}
                with patch.object(runner, '_process', return_value=done), patch.object(runner, '_git'):
                    passed = runner._check(0, ('python3',), self.repo, run, packet, None, None)[1]
                self.assertEqual(passed, expected)

    def test_packet_failure_detail_is_one_bounded_line_in_bytes(self):
        from getzilla_factory.local_writer import _failure_detail

        # The command and the output are folded into the line: the result broker refuses other text.
        folded = _failure_detail(0, {'command': ['python3\t-m', 'unittest', 'test_\u0438\u0306'],
                                     'returncode': 1, 'tail': 'out\n'})
        self.assertEqual(folded, 'check 0 (python3 -m unittest test_\u0439) returned 1; output: out')
        # DEL and the control characters of C1 are replaced too.
        controls = _failure_detail(0, {'command': ['c'], 'returncode': 1, 'tail': 'a\x7fb\x85c'})
        self.assertEqual(controls, 'check 0 (c) returned 1; output: a b c')
        # The end of a long output is kept without a half of a character at its start.
        whole = _failure_detail(0, {'command': ['c'], 'returncode': 1, 'tail': '\u0416' * 1500 + 'b'})
        self.assertTrue(whole.endswith('\u0416\u0416b'), whole[-12:])
        self.assertLessEqual(len(whole.encode('utf-8')), 2000)
        # A command alone longer than the bound leaves no room for the output: the start is kept, and the
        # line does not end inside a character.
        long = _failure_detail(0, {'command': ['\u0416' * 1500], 'returncode': 1, 'tail': 'out'})
        self.assertTrue(long.startswith('check 0 (\u0416\u0416\u0416'), long[:40])
        self.assertNotIn('; output:', long)
        self.assertLessEqual(len(long.encode('utf-8')), 2000)

    def test_packet_failed_check_detail_is_one_line_that_the_result_broker_accepts(self):
        import unicodedata
        from types import SimpleNamespace
        from getzilla_factory import packet_scope
        from getzilla_factory.brokers import _result_text

        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\n', encoding='utf-8')
        self.git('add', 'test_answer.py')
        self.git('commit', '-qm', 'test source')
        head = self.git('rev-parse', 'HEAD').strip()
        data = valid_packet()
        data['authority'].update(exact_base_sha=head, exact_head_sha=head)
        data['capability_policy']['allowed_paths'] = ['answer.py', 'test_answer.py']
        data['provider']['adapter_id'] = 'getzilla-packet'
        packet = TaskPacketV1.from_dict(data)
        command = 'python3 -m unittest test_answer'
        plan = SimpleNamespace(files=packet.capability_policy.allowed_paths, red_check=command, green_check=command)
        # The test of the candidate prints to stdout: noise, two-byte letters, a return, an escape sequence,
        # a tab and a decomposed letter. The result broker refuses a diagnostic with a control character as
        # terminal_text and a diagnostic over its limit of bytes as terminal_too_large, and the task then
        # ends without the reason of the checks.
        source = ('import unittest\nfrom answer import answer\nclass Test(unittest.TestCase):\n'
                  '    def test_value(self):\n'
                  '        print("BEGIN" + "x" * 2500)\n'
                  '        print("\\u0416" * 1500 + "!")\n'
                  '        print("answer != \\u0438\\u0306\\x1b[0m\\t42\\r\\nsecond line")\n'
                  '        self.assertEqual(answer(), 43)\n')
        original = self.writer.read_text(encoding="utf-8")
        self.writer.write_text(original + f'Path("test_answer.py").write_text({source!r})\n', encoding="utf-8")
        runner = self.packet_runner()
        runner.checks = packet_scope.checks(plan)
        result = runner.run(packet, "Return 42")
        self.assertEqual(result.status, "checks_failed")
        detail = result.failure_detail
        self.assertTrue(detail.startswith("check 1 ("), detail)
        # One line of at most 2000 bytes: the output of the test first, the report of unittest last; the
        # noise before them is cut.
        self.assertIn("answer != \u0439 [0m 42 second line", detail)
        self.assertIn("AssertionError: 42 != 43", detail)
        self.assertTrue(detail.endswith("FAILED (failures=1)"), detail[-80:])
        self.assertNotIn("BEGIN", detail)
        self.assertLessEqual(len(detail.encode("utf-8")), 2000)
        self.assertNotRegex(detail, r"[\x00-\x1f]")
        self.assertEqual(unicodedata.normalize("NFC", detail), detail)
        _result_text("local writer result checks_failed: " + detail, 4096)
        # The full output stays in the log of the phase.
        logs = list(runner.runtime.rglob("check-1.log"))
        self.assertEqual(len(logs), 1)
        self.assertIn("answer != \u0438\u0306\x1b[0m\t42\r\nsecond line".encode("utf-8"), logs[0].read_bytes())

    def test_packet_check_reads_the_verdict_of_unittest_from_stderr_only(self):
        from unittest.mock import patch

        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\n', encoding='utf-8')
        self.git('add', 'test_answer.py')
        self.git('commit', '-qm', 'test source')
        head = self.git('rev-parse', 'HEAD').strip()
        data = valid_packet()
        data['authority'].update(exact_base_sha=head, exact_head_sha=head)
        data['capability_policy']['allowed_paths'] = ['answer.py', 'test_answer.py']
        data['provider']['adapter_id'] = 'getzilla-packet'
        packet = TaskPacketV1.from_dict(data)
        run = self.root / 'run'
        run.mkdir()
        ran = b"\nRan 1 test in 0.001s\n\n"
        test = b"test_value (test_answer.Test.test_value)\n"
        fail = b"\nFAIL: " + test + b"-" * 70 + b'\n  File "test_answer.py", line 1, in test_value\n'
        # A forged result and a forged summary, printed by the test to stdout.
        forged = fail + ran + b"FAILED (failures=1)\n"
        runner = self.packet_runner()
        for case, index, out, err, expected in (
                ('printed OK does not make GREEN', 1, ran + b"OK\n", forged, False),
                ('printed failure does not make RED', 0, forged, ran + b"OK\n", False),
                ('printed failure before the report of unittest', 0, forged + b"more\n", forged, True),
                ('report of unittest only', 0, b"", forged, True)):
            with self.subTest(case=case):
                (run / f'check-{index}.log').write_bytes(out)
                (run / f'check-{index}.err').write_bytes(err)
                done = {'phase': f'check-{index}', 'returncode': 0 if index else 1, 'status': 'completed',
                        'log': f'check-{index}.log', 'error_log': f'check-{index}.err'}
                with patch.object(runner, '_process', return_value=done), patch.object(runner, '_git'):
                    passed = runner._check(index, ('python3',), self.repo, run, packet, None, None)[1]
                self.assertEqual(passed, expected)

    def test_packet_check_failure_keeps_both_streams_bounded_on_characters(self):
        run = self.root / 'run'
        run.mkdir()
        out, err = '\u0416'.encode('utf-8'), '\u0424'.encode('utf-8')
        # Each stream is longer than its half of the bound, and the half of each starts inside a character.
        (run / 'check-0.log').write_bytes(out * 2048 + b' printed!')
        (run / 'check-0.err').write_bytes(err * 2048 + b'  FAILED (failures=1)\n')
        runner = self.packet_runner()
        record = runner._check_failure(run, 0, ('python3',), {
            'status': 'completed', 'returncode': 1, 'log': 'check-0.log', 'error_log': 'check-0.err'})
        self.assertNotIn('\ufffd', record['tail'])
        self.assertLessEqual(len(record['tail'].encode('utf-8')), 8192)
        self.assertLess(record['tail'].index('\u0416'), record['tail'].index('\u0424'))
        self.assertTrue(record['tail'].endswith('FAILED (failures=1)\n'), record['tail'][-40:])
        # A long output of the test and a short report: the output keeps half of the bound.
        long = b'z' * 1000 + b'MARK' + b'z' * 8000
        (run / 'check-1.log').write_bytes(long)
        (run / 'check-1.err').write_bytes(b'FAILED (failures=1)\n')
        short = runner._check_failure(run, 1, ('python3',), {
            'status': 'completed', 'returncode': 1, 'log': 'check-1.log', 'error_log': 'check-1.err'})
        self.assertNotIn('MARK', short['tail'])
        self.assertTrue(short['tail'].endswith('FAILED (failures=1)\n'))
        # One log keeps the whole bound, with its end.
        (run / 'check-2.log').write_bytes(long + b'end')
        single = runner._check_failure(run, 2, ('python3',), {
            'status': 'completed', 'returncode': 1, 'log': 'check-2.log'})
        self.assertIn('MARK', single['tail'])
        self.assertTrue(single['tail'].endswith('end'))
        self.assertLessEqual(len(single['tail'].encode('utf-8')), 8192)

    def test_packet_diagnostic_excludes_success_and_ordinary_writers(self):
        self.assertIsNone(self.packet_runner().run(self.packet, "Return 42").failure_detail)
        self.writer.write_text('raise SystemExit("answer_not_json")\n', encoding="utf-8")
        runner = self.runner()
        runner.runtime /= "ordinary"
        result = runner.run(self.packet, "Return 42")
        self.assertEqual((result.status, result.failure_detail), ("writer_failed", None))

    def test_packet_patch_overflow_returns_rejection_for_usage_reporting(self):
        from dataclasses import replace
        from unittest.mock import Mock

        runner = self.packet_runner()
        packet = replace(self.packet, limits=replace(self.packet.limits, max_output_bytes=64))
        result = runner.run(packet, "Return 42")
        self.assertEqual(result.status, "patch_limit_exceeded")
        self.assertEqual(result.result_head_sha, self.head)
        self.assertEqual(result.patch.read_bytes(), b"")
        from getzilla_factory.workspace import TrustedGitBroker, WorkspaceSnapshotRequest
        registry = Mock()
        registry._workspace.return_value.root = result.workspace
        request = WorkspaceSnapshotRequest(packet.task_id, packet.run_id, packet.repository_id,
                                           packet.workspace_handle, self.head)
        snapshot = TrustedGitBroker(registry).snapshot(request, timeout_seconds=5)
        self.assertEqual(getattr(snapshot, "result_head_sha", None), self.head, snapshot)
        self.assertEqual(snapshot.diff_lines, 0)
        self.assertEqual(runner.run(packet, "Return 42").status, result.status)

    def test_writer_changes_only_isolated_worktree_and_retains_tested_patch(self):
        result = self.runner().run(self.packet, 'Return 42')
        self.assertEqual(result.status, 'checks_passed')
        self.assertEqual(result.packet_digest, self.packet.packet_digest)
        self.assertEqual(result.input_head_sha, self.head)
        self.assertNotEqual(result.result_head_sha, self.head)
        self.assertIn(b'+    return 42', result.patch.read_bytes())
        self.assertIn('return 0', (self.repo / 'answer.py').read_text())
        self.assertEqual(self.git('status', '--porcelain'), '')
        saved = json.loads(result.report.read_text())
        self.assertEqual(saved['checks'][0]['returncode'], 0)
        self.assertEqual(saved['workspace_snapshot']['result_head_sha'], result.result_head_sha)
        self.assertEqual(saved['qualification'], 'review_required')

    def test_confined_writer_and_checks_see_only_their_workspace(self):
        import os
        import socket
        from unittest.mock import patch

        from getzilla_factory.local_writer import LocalWriter
        from getzilla_factory.writer_confine import BubblewrapConfine

        if not BubblewrapConfine._binary.is_file():
            # The live suite of the CI has one rule for an allowed skip, and this host is not that case.
            # Without the binary only the refusal is provable; the confinement itself is proven on a host
            # that keeps the trusted binary (Claw).
            from getzilla_factory.launcher import LauncherError, configured_writer_confine
            with self.assertRaisesRegex(ValueError, 'trusted bubblewrap binary is unavailable'):
                BubblewrapConfine()
            with patch.dict(os.environ, {'FACTORY_WORKER_ISOLATION': 'bubblewrap'}):
                with self.assertRaisesRegex(LauncherError, 'worker_isolation_unavailable'):
                    configured_writer_confine('bubblewrap')
            return
        probe = subprocess.run([str(BubblewrapConfine._binary), '--unshare-user', '--unshare-all', '--disable-userns',
                                '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib',
                                '--ro-bind-try', '/lib64', '/lib64', '--', '/usr/bin/true'],
                               capture_output=True, timeout=5)
        if probe.returncode and b'Operation not permitted' in probe.stderr:
            self.skipTest('this Linux runner has disabled unprivileged user namespaces')
        self.assertEqual(probe.returncode, 0, probe.stderr)

        private = self.root / 'worker-private'
        private.mkdir()
        markers = [private / name for name in ('token-marker', 'actor-marker', 'profile-marker')]
        for marker in markers:
            marker.write_text('fixture marker')
        control = private / 'control.sock'
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        directory = os.open(private, os.O_RDONLY | os.O_DIRECTORY)
        try:
            listener.bind(f'/proc/self/fd/{directory}/control.sock')
        finally:
            os.close(directory)
        self.assertTrue(control.is_socket())
        guarded = (f'assert not any(Path(path).exists() for path in {[str(item) for item in [*markers, control]]!r})\n'
                   'assert "FACTORY_TEST_PRIVATE_MARKER" not in os.environ\n'
                   f'assert os.stat("/proc/self/ns/net").st_ino != {os.stat("/proc/self/ns/net").st_ino}\n'
                   f'assert os.stat("/proc/self/ns/pid").st_ino != {os.stat("/proc/self/ns/pid").st_ino}\n')
        guarded += ('assert Path(".git").is_file()\n'
                    'try:\n    Path(".git").open("a").close()\n'
                    'except OSError:\n    pass\nelse:\n    raise AssertionError("writable worktree link")\n')
        writer_code = 'import os\n' + self.writer.read_text() + guarded
        check_code = 'import os\nfrom pathlib import Path\nfrom answer import answer\nassert answer() == 42\n' + guarded
        runner = LocalWriter(self.repo, self.root / 'runs', ('/usr/bin/python3', '-c', writer_code),
                             (('/usr/bin/python3', '-c', check_code),), confine=BubblewrapConfine())
        with patch.dict(os.environ, {'FACTORY_TEST_PRIVATE_MARKER': 'fixture marker'}):
            result = runner.run(self.packet, 'Return 42')
        if result.status != 'checks_passed':
            self.fail({log.name: log.read_text() for log in result.report.parent.glob('*.log')})
        self.assertIn(b'+    return 42', result.patch.read_bytes())
        self.assertEqual(self.git('status', '--porcelain'), '')

    def test_failing_checks_are_retained_and_never_reported_as_success(self):
        self.writer.write_text(self.writer.read_text().replace('return 42', 'return 41'))
        result = self.runner().run(self.packet, 'Return 42')
        self.assertEqual(result.status, 'checks_failed')
        self.assertNotEqual(json.loads(result.report.read_text())['checks'][0]['returncode'], 0)
        self.assertEqual(self.git('rev-parse', 'HEAD').strip(), self.head)

    def test_a_failing_check_records_the_exact_error_without_secrets(self):
        self.writer.write_text(self.writer.read_text().replace('return 42', 'return 41'))
        check = (sys.executable, '-B', '-c',
                 "import sys\n"
                 "print('postgresql://factory:pw@db:5432/factory')\n"
                 "print('Authorization: Bearer sk-live-abc123def456')\n"
                 "print('SOME_TOKEN=sekret-value-1234567890')\n"
                 "print('/home/pall/.zcode/worker.token: no such file')\n"
                 "print('check failed: answer != 42', file=sys.stderr)\n"
                 "raise SystemExit(3)\n")
        from getzilla_factory.local_writer import LocalWriter
        runner = LocalWriter(self.repo, self.root / 'runs', (sys.executable, str(self.writer)), (check,))
        result = runner.run(self.packet, 'Return 42')
        self.assertEqual(result.status, 'checks_failed')
        saved = json.loads(result.report.read_text())
        failure = saved['checks'][0]['failure']
        self.assertEqual(failure['returncode'], 3)
        # The exact error stays readable; a database URI, a bearer header, a token assignment and a
        # path that names a token do not. The tail reaches the journal and the run report.
        self.assertIn('check failed: answer != 42', failure['tail'])
        self.assertNotIn('postgresql://', failure['tail'])
        self.assertNotIn('sk-live-abc123def456', failure['tail'])
        self.assertNotIn('sekret-value-1234567890', failure['tail'])
        self.assertNotIn('.zcode/worker.token', failure['tail'])
        self.assertIn('[REDACTED]', failure['tail'])
        self.assertTrue(all('postgresql://' not in part for part in failure['command']))
        detail = result.failure_detail
        self.assertIn('returned 3', detail)
        self.assertIn('check failed: answer != 42', detail)
        self.assertNotIn('postgresql://', detail)
        self.assertNotIn('sk-live-abc123def456', detail)
        self.assertNotIn('sekret-value-1234567890', detail)

    def test_same_task_run_is_not_executed_twice(self):
        runner = self.runner()
        first = runner.run(self.packet, 'Return 42')
        second = runner.run(self.packet, 'Return 42')
        self.assertEqual(first.result_head_sha, second.result_head_sha)
        self.assertEqual(first.report, second.report)

    def test_the_run_task_file_names_the_exact_parent_results(self):
        parents = (dict(task_id='00000000-0000-0000-0000-000000000009', run_id='run-parent',
                        fence=2, result_digest='a' * 64),)
        result = self.runner().run(self.packet, 'Return 42', parent_results=parents)
        self.assertEqual(result.status, 'checks_passed')
        task = json.loads((result.report.parent / 'task.json').read_text())
        # The writer command reads the exact accepted runs from the task file of the run.
        self.assertEqual(task['parent_results'], list(parents))
        self.assertEqual(task['packet']['task_id'], self.packet.task_id)

    def test_native_parent_start_is_verified_and_bound_to_replay_identity(self):
        from getzilla_factory.local_writer import LocalWriter

        # The parent commit changes limit.py; the node writes answer.py and its check needs the parent change.
        (self.repo / 'limit.py').write_text('LIMIT = 0\n')
        test = self.repo / 'test_answer.py'
        test.write_text('import unittest\nfrom answer import answer\nfrom limit import LIMIT\n'
                        'class AnswerTests(unittest.TestCase):\n'
                        '    def test_answer(self):\n        self.assertEqual(answer() + LIMIT, 49)\n')
        self.git('add', 'limit.py', 'test_answer.py')
        self.git('commit', '-qm', 'parent base')
        head = self.git('rev-parse', 'HEAD').strip()
        (self.repo / 'limit.py').write_text('LIMIT = 7\n')
        self.git('commit', '-qam', 'parent result')
        parent_commit = self.git('rev-parse', 'HEAD').strip()
        self.git('checkout', '-q', '--detach', head)
        parent = dict(task_id='00000000-0000-0000-0000-000000000009', run_id='run-parent', fence=1,
                      result_digest='a' * 64)
        ref = 'refs/getzilla-factory/results/' + parent['task_id'] + '/' + parent['run_id']
        self.git('update-ref', ref, parent_commit)
        data = self.packet.to_dict(include_digest=False)
        data['authority']['exact_head_sha'] = head
        data['provider']['adapter_id'] = 'getzilla-native'
        packet = TaskPacketV1.from_dict(data)
        command = ('python3', '-m', 'unittest', 'test_answer')

        def runner(name):
            return LocalWriter(self.repo, self.root / name, (sys.executable, str(self.writer)),
                               (command, command), native_regression=True)

        # Without the verified start the writer refuses before it starts.
        with self.assertRaisesRegex(ValueError, 'verified accepted parent commit'):
            runner('unverified').run(packet, 'Return 42', parent_results=(parent,))
        # A ref that no longer names the verified commit is refused before the writer starts.
        self.git('update-ref', ref, head)
        with self.assertRaisesRegex(ValueError, 'does not name the verified accepted commit'):
            runner('moved').run(packet, 'Return 42', parent_results=(parent,), parent_starts=(parent_commit,))
        self.assertEqual(list((self.root / 'moved').rglob('result.json')), [])
        self.assertEqual([p for p in (self.root / 'moved').rglob('workspace') if p.is_dir()], [])
        self.git('update-ref', ref, parent_commit)
        first = runner('native').run(packet, 'Return 42', parent_results=(parent,), parent_starts=(parent_commit,))
        self.assertEqual(first.status, 'checks_passed')
        self.assertEqual(self.git('rev-parse', first.result_head_sha + '^').strip(), parent_commit)
        # The patch of the node holds only its own change, not the inherited change of the parent.
        self.assertIn(b'answer.py', first.patch.read_bytes())
        self.assertNotIn(b'limit.py', first.patch.read_bytes())
        again = runner('native').run(packet, 'Return 42', parent_results=(parent,), parent_starts=(parent_commit,))
        self.assertEqual(again.result_head_sha, first.result_head_sha)
        # A replay with another parent proof or another start commit is another input.
        other = dict(parent, result_digest='b' * 64)
        with self.assertRaisesRegex(ValueError, 'another task input'):
            runner('native').run(packet, 'Return 42', parent_results=(other,), parent_starts=(parent_commit,))
        with self.assertRaisesRegex(ValueError, 'another task input'):
            runner('native').run(packet, 'Return 42', parent_results=(parent,), parent_starts=(head,))
    def test_integrated_parent_starts_at_observed_merge_and_preserves_a_proof(self):
        from dataclasses import replace
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory.local_writer import IntegratedParentStart, LocalWriter

        (self.repo / 'limit.py').write_text('LIMIT = 0\n')
        (self.repo / 'test_answer.py').write_text(
            'import unittest\nfrom answer import answer\nfrom limit import LIMIT\n'
            'class AnswerTests(unittest.TestCase):\n'
            '    def test_answer(self):\n        self.assertEqual(answer() + LIMIT, 49)\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'base')
        base = self.git('rev-parse', 'HEAD').strip()
        (self.repo / 'limit.py').write_text('LIMIT = 7\n')
        self.git('commit', '-qam', 'accepted A')
        a = self.git('rev-parse', 'HEAD').strip()
        self.git('checkout', '-q', '--detach', base)
        self.git('merge', '--no-ff', '-qm', 'observed merge A', a)
        merge = self.git('rev-parse', 'HEAD').strip()
        tree = self.git('rev-parse', 'HEAD^{tree}').strip()
        parent = dict(task_id='task-a', run_id='run-a', fence=1, result_digest='a' * 64)
        ref = 'refs/getzilla-factory/results/task-a/run-a'
        self.git('update-ref', ref, a)
        data = self.packet.to_dict(include_digest=False)
        data['authority']['exact_base_sha'] = merge
        data['authority']['exact_head_sha'] = merge
        data['provider']['adapter_id'] = 'getzilla-native'
        packet = TaskPacketV1.from_dict(data)
        proof = IntegratedParentStart('b' * 64, canonical_digest(parent), base, a, merge, tree)
        command = ('python3', '-m', 'unittest', 'test_answer')
        writer = LocalWriter(self.repo, self.root / 'integrated', (sys.executable, str(self.writer)),
                             (command, command), native_regression=True)
        for invalid in (replace(proof, parent_proof_digest='c' * 64),
                        replace(proof, merge_tree='d' * 40), replace(proof, old_base_sha=self.head)):
            with self.assertRaises(ValueError):
                writer.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                           integrated_parent=invalid)
        self.assertFalse(writer.runtime.exists())
        # The default native path must not reinterpret a historical parent as
        # an ancestor of the new merge; only trusted integrated dispatch may.
        with self.assertRaises(subprocess.SubprocessError):
            writer.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,))
        # A failed old-path run has its own identity, use a separate dormant
        # candidate directory for the explicit integrated proof.
        writer = LocalWriter(self.repo, self.root / 'integrated-explicit', (sys.executable, str(self.writer)),
                             (command, command), native_regression=True)
        ordinary = LocalWriter(self.repo, self.root / 'integrated-ordinary', (sys.executable, str(self.writer)),
                               (command, command), native_regression=False)
        with self.assertRaises(ValueError):
            ordinary.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                         integrated_parent=proof)
        self.assertFalse(ordinary.runtime.exists())
        self.git('replace', a, base)
        try:
            with self.assertRaises(ValueError):
                writer.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                           integrated_parent=proof)
        finally:
            self.git('replace', '-d', a)
        self.assertFalse(writer.runtime.exists())
        wrong = replace(packet, authority=replace(packet.authority, exact_base_sha=base))
        with self.assertRaises(ValueError):
            writer.run(wrong, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                       integrated_parent=proof)
        result = writer.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                            integrated_parent=proof)
        self.assertEqual(result.status, 'checks_passed')
        self.assertEqual(self.git('rev-parse', result.result_head_sha + '^').strip(), merge)
        self.assertIn(b'answer.py', result.patch.read_bytes())
        self.assertNotIn(b'limit.py', result.patch.read_bytes())
        self.assertEqual(json.loads((result.report.parent / 'task.json').read_text())['parent_results'], [parent])
        self.assertEqual(writer.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                                    integrated_parent=proof).result_head_sha, result.result_head_sha)
        with self.assertRaisesRegex(ValueError, 'another task input'):
            writer.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                       integrated_parent=replace(proof, operation_key='e' * 64))
        self.git('update-ref', ref, base)
        with self.assertRaises(ValueError):
            writer.run(packet, 'Return 42', parent_results=(parent,), parent_starts=(a,),
                       integrated_parent=proof)

    def test_changed_verification_command_cannot_reuse_previous_success(self):
        first = self.runner()
        first.run(self.packet, 'Return 42')
        from getzilla_factory.local_writer import LocalWriter
        different = LocalWriter(self.repo, self.root / 'runs', first.command,
                                ((sys.executable, '-B', 'other-check.py'),))
        with self.assertRaisesRegex(ValueError, 'input'):
            different.run(self.packet, 'Return 42')

    def test_native_child_port_boundary_and_cached_identity(self):
        import socket
        from getzilla_factory.local_writer import LocalWriter
        listeners = [socket.socket() for _ in range(2)]
        for listener in listeners:
            listener.bind(('127.0.0.1', 0))
            listener.listen(2)
            self.addCleanup(listener.close)
        proxy, backend = [listener.getsockname()[1] for listener in listeners]
        self.writer.write_text(self.writer.read_text() +
                               'import socket,errno\n'
                               f's=socket.socket();s.settimeout(2);assert s.connect_ex(("127.0.0.1",{proxy}))==0;s.close()\n'
                               f's=socket.socket();s.settimeout(2);assert s.connect_ex(("127.0.0.1",{backend}))==errno.EACCES;s.close()\n')
        ordinary = self.runner()
        restricted = LocalWriter(self.repo, self.root / 'runs', ordinary.command,
                                 ordinary.checks, tcp_connect_ports=(proxy,))
        self.assertEqual(restricted.run(self.packet, 'Return 42').status, 'checks_passed')
        changed = LocalWriter(self.repo, self.root / 'runs', ordinary.command,
                              ordinary.checks, tcp_connect_ports=(backend,))
        with self.assertRaisesRegex(ValueError, 'input'):
            changed.run(self.packet, 'Return 42')

    def test_timeout_stops_term_resistant_descendant_and_preserves_partial_work(self):
        import os
        import signal
        import time
        pid_file = self.root / 'owned-child.pid'
        child_code = ('import os,signal,time;from pathlib import Path;'
                      'signal.signal(signal.SIGTERM,signal.SIG_IGN);'
                      f'Path({str(pid_file)!r}).write_text(str(os.getpid()));time.sleep(30)')
        self.writer.write_text(
            'import subprocess,sys,time\nfrom pathlib import Path\n'
            'Path("answer.py").write_text("def answer():\\n    return 41\\n")\n'
            f'subprocess.Popen([sys.executable,"-c",{child_code!r}])\n'
            'time.sleep(30)\n')
        packet = self.packet.to_dict()
        packet.pop('packet_digest')
        packet['limits']['wall_seconds'] = 4
        for stage in packet['plan']['stages']:
            stage['wall_seconds'] = 1
        self.packet = TaskPacketV1.from_dict(packet)
        from unittest.mock import patch
        real_killpg = os.killpg
        owned_signals = []
        def signal_owned_group(pgid, number):
            # A live or zombie leader must still be our waitable child before
            # either destructive signal. WNOWAIT deliberately does not reap it.
            os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            owned_signals.append(number)
            return real_killpg(pgid, number)
        try:
            with patch('getzilla_factory.local_writer.os.killpg', side_effect=signal_owned_group):
                result = self.runner().run(self.packet, 'Return 42')
            self.assertEqual(result.status, 'writer_failed')
            self.assertEqual(owned_signals, [signal.SIGTERM, signal.SIGKILL])
            self.assertIn(b'return 41', result.patch.read_bytes())
            pid = int(pid_file.read_text())
            deadline = time.monotonic() + 1
            while not _descendant_stopped(pid) and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(_descendant_stopped(pid), 'owned descendant remained live after task timeout')
            self.assertIn('return 0', (self.repo / 'answer.py').read_text())
        finally:
            if pid_file.exists():
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_external_stop_stops_the_group_of_a_running_writer_and_records_the_reason(self):
        import os
        import signal
        import threading
        import time
        pid_file = self.root / 'owned-child.pid'
        child_code = ('import os,signal,time;from pathlib import Path;'
                      'signal.signal(signal.SIGTERM,signal.SIG_IGN);'
                      f'Path({str(pid_file)!r}).write_text(str(os.getpid()));time.sleep(30)')
        self.writer.write_text(
            'import subprocess,sys,time\nfrom pathlib import Path\n'
            'Path("answer.py").write_text("def answer():\\n    return 41\\n")\n'
            f'subprocess.Popen([sys.executable,"-c",{child_code!r}])\n'
            'time.sleep(30)\n')
        packet = self.packet.to_dict()
        packet.pop('packet_digest')
        packet['limits']['wall_seconds'] = 60
        for stage in packet['plan']['stages']:
            stage['wall_seconds'] = 1
        self.packet = TaskPacketV1.from_dict(packet)
        from getzilla_factory.local_writer import WriterStop
        from unittest.mock import patch
        stop = WriterStop()
        real_killpg = os.killpg
        owned_signals = []
        def signal_owned_group(pgid, number):
            # A live or zombie leader must still be our waitable child before
            # either destructive signal. WNOWAIT deliberately does not reap it.
            os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            owned_signals.append(number)
            return real_killpg(pgid, number)
        def canceller():
            deadline = time.monotonic() + 10
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            stop.request('cancelled')
        watcher = threading.Thread(target=canceller)
        watcher.start()
        try:
            with patch('getzilla_factory.local_writer.os.killpg', side_effect=signal_owned_group):
                result = self.runner().run(self.packet, 'Return 42', stop=stop)
        finally:
            watcher.join(10)
            if pid_file.exists():
                try:
                    real_killpg(int(pid_file.read_text()), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
        self.assertEqual(result.status, 'stopped')
        saved = json.loads(result.report.read_text())
        self.assertEqual(saved['stop_reason'], 'cancelled')
        self.assertEqual(saved['writer']['status'], 'stopped')
        self.assertEqual(saved['writer']['stop_reason'], 'cancelled')
        self.assertEqual(owned_signals, [signal.SIGTERM, signal.SIGKILL])
        # The worktree of a stopped run stays in place: the caller holds it for quarantine.
        self.assertTrue(result.workspace.exists())
        pid = int(pid_file.read_text())
        deadline = time.monotonic() + 1
        while not _descendant_stopped(pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(_descendant_stopped(pid), 'owned descendant remained live after the outside stop')

    def test_deadline_records_the_deadline_reason_in_the_report(self):
        packet = self.packet.to_dict()
        packet.pop('packet_digest')
        packet['limits']['wall_seconds'] = 4
        for stage in packet['plan']['stages']:
            stage['wall_seconds'] = 1
        self.packet = TaskPacketV1.from_dict(packet)
        self.writer.write_text('import time\ntime.sleep(30)\n')
        result = self.runner().run(self.packet, 'Return 42')
        self.assertEqual(result.status, 'writer_failed')
        saved = json.loads(result.report.read_text())
        self.assertEqual(saved['writer']['status'], 'timeout')
        self.assertEqual(saved['stop_reason'], 'deadline')

    def test_out_of_scope_change_is_refused(self):
        self.writer.write_text(self.writer.read_text() + 'Path("outside.py").write_text("bad")\n')
        result = self.runner().run(self.packet, 'Return 42')
        self.assertEqual(result.status, 'scope_violation')
        self.assertEqual(self.git('status', '--porcelain'), '')

    def test_cli_runs_a_packet_without_a_server_or_credentials(self):
        from getzilla_factory.cli import main
        packet = self.root / 'packet.json'
        packet.write_text(json.dumps(self.packet.to_dict(include_digest=False)))
        prompt = self.root / 'prompt.txt'
        prompt.write_text('Return 42')
        try:
            code = main(['run-local', '--packet', str(packet), '--prompt-file', str(prompt),
                         '--repository', str(self.repo), '--runtime', str(self.root / 'cli-runs'),
                         '--writer-command', json.dumps([sys.executable, str(self.writer)]),
                         '--check-command', json.dumps([sys.executable, '-B', 'check.py'])])
        except SystemExit as exc:
            self.fail('Factory CLI has no working local runner: ' + str(exc.code))
        self.assertEqual(code, 0)
        self.assertEqual(self.git('status', '--porcelain'), '')


if __name__ == '__main__':
    unittest.main()
