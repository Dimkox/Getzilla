"""Presentation failures must not cancel completed updater operations or state."""
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.getzilla'))
from getzilla import updater  # noqa: E402


class OnceFailingOutput(io.StringIO):
    def __init__(self, failure_type=OSError):
        super().__init__()
        self.failure = failure_type('output temporarily unavailable')
        self.attempted = False

    def write(self, text):
        if not self.attempted:
            self.attempted = True
            raise self.failure
        return super().write(text)


class CLIOutputTests(unittest.TestCase):
    def exercise(self, *, output_kind='open', producer_error=None, quiet=False, failure=False,
                 format_error=None, save_error=None):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            updater.save_state(home, [updater.Result('previous', 'ok', 'old result')], 1.0)
            previous = (home / updater.STATE_FILE).read_bytes()
            effects = home / 'effects.txt'

            def sources(*args, **kwargs):
                with effects.open('a', encoding='utf-8') as stream:
                    stream.write('sources\n')
                return [updater.Result('source:fixture', 'fail' if failure else 'ok', 'source result')]

            def opengrep(*args, **kwargs):
                with effects.open('a', encoding='utf-8') as stream:
                    stream.write('opengrep\n')
                if producer_error is not None:
                    raise producer_error
                return [updater.Result('tool:fixture', 'ok', 'tool result')]

            if output_kind == 'broken':
                reader, writer = os.pipe()
                os.close(reader)
                output = io.TextIOWrapper(io.FileIO(writer, 'w', closefd=True),
                                          encoding='utf-8', write_through=True)
            else:
                if output_kind in ('once', 'once-value'):
                    output = OnceFailingOutput(ValueError if output_kind == 'once-value' else OSError)
                else:
                    output = io.StringIO()
                if output_kind == 'closed':
                    output.close()
            code = error = None
            lines = []
            try:
                with mock.patch.dict(os.environ, {'GETZILLA_STATE_HOME': str(home), updater.MIRROR_ENV: ''}), \
                        mock.patch.object(updater, 'update_sources', sources), \
                        mock.patch.object(updater, 'update_opengrep', opengrep), \
                        mock.patch.object(updater, 'export_environment', return_value=[]), \
                        mock.patch.object(updater, '_result_line', wraps=updater._result_line,
                                          side_effect=format_error), \
                        mock.patch.object(updater, 'save_state', wraps=updater.save_state,
                                          side_effect=save_error), \
                        mock.patch('socket.create_connection', side_effect=AssertionError('network forbidden')), \
                        mock.patch('subprocess.Popen', side_effect=AssertionError('process forbidden')), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    try:
                        code = updater.main(['--only', 'sources', '--only', 'opengrep']
                                            + (['--quiet'] if quiet else []))
                    except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as caught:
                        error = caught
                if output_kind not in ('broken', 'closed'):
                    lines = output.getvalue().splitlines()
            finally:
                with contextlib.suppress(OSError):
                    output.close()
            current = (home / updater.STATE_FILE).read_bytes()
            with updater.update_lock(home, 2.0) as acquired:
                self.assertTrue(acquired, 'the completed or failed invocation must release its lock')
            return {'code': code, 'error': error, 'lines': lines,
                    'output_failure': getattr(output, 'failure', None),
                    'effects': effects.read_text(encoding='utf-8').splitlines(),
                    'state': json.loads(current), 'unchanged': current == previous}

    def assert_complete(self, observation, *, failure=False):
        self.assertEqual(observation['effects'], ['sources', 'opengrep'])
        self.assertFalse(observation['unchanged'])
        self.assertEqual(observation['state']['results'], {
            'source:fixture': {'status': 'fail' if failure else 'ok', 'detail': 'source result'},
            'tool:fixture': {'status': 'ok', 'detail': 'tool result'},
        })

    def test_open_output_completes_components_and_persists_state(self):
        observation = self.exercise()
        self.assertIsNone(observation['error'])
        self.assertEqual(observation['code'], 0)
        self.assert_complete(observation)
        self.assertEqual(sum('source:fixture:' in line for line in observation['lines']), 1)
        self.assertEqual(sum('tool:fixture:' in line for line in observation['lines']), 1)

    def test_broken_pipe_reports_failure_after_components_and_state(self):
        observation = self.exercise(output_kind='broken')
        self.assertIsInstance(observation['error'], OSError)
        self.assertIn(observation['error'].errno, (errno.EPIPE, errno.EINVAL))
        self.assertIsNone(observation['code'])
        self.assert_complete(observation)

    def test_transient_output_error_is_not_reported_as_success(self):
        for output_kind, error_type in (('once', OSError), ('once-value', ValueError)):
            with self.subTest(output_kind=output_kind):
                observation = self.exercise(output_kind=output_kind)
                self.assertIsInstance(observation['error'], error_type)
                self.assertIs(observation['error'], observation['output_failure'])
                self.assertEqual(str(observation['error']), 'output temporarily unavailable')
                self.assertIsNone(observation['code'])
                self.assertEqual(observation['lines'], [])
                self.assert_complete(observation)

    def test_closed_textio_reports_failure_after_components_and_state(self):
        observation = self.exercise(output_kind='closed')
        self.assertIsInstance(observation['error'], ValueError)
        self.assertIn('closed file', str(observation['error']))
        self.assertIsNone(observation['code'])
        self.assert_complete(observation)

    def test_formatting_errors_stop_before_later_operations_or_state(self):
        for error in (OSError('format failed'), ValueError('format failed')):
            with self.subTest(error=type(error).__name__):
                observation = self.exercise(format_error=error)
                self.assertIs(observation['error'], error)
                self.assertIsNone(observation['code'])
                self.assertEqual(observation['effects'], ['sources'])
                self.assertTrue(observation['unchanged'])

    def test_state_failure_keeps_priority_over_closed_output(self):
        error = ValueError('state persistence failed')
        observation = self.exercise(output_kind='closed', save_error=error)
        self.assertIs(observation['error'], error)
        self.assertIsNone(observation['code'])
        self.assertEqual(observation['effects'], ['sources', 'opengrep'])
        self.assertTrue(observation['unchanged'])

    def test_quiet_mode_reports_only_failures_after_persistence(self):
        observation = self.exercise(quiet=True, failure=True)
        self.assertIsNone(observation['error'])
        self.assertEqual(observation['code'], 1)
        self.assertEqual(observation['lines'], ['FAIL source:fixture: source result'])
        self.assert_complete(observation, failure=True)
        broken = self.exercise(output_kind='broken', quiet=True, failure=True)
        self.assertIsInstance(broken['error'], OSError)
        self.assertIn(broken['error'].errno, (errno.EPIPE, errno.EINVAL))
        self.assert_complete(broken, failure=True)
        closed = self.exercise(output_kind='closed', quiet=True, failure=True)
        self.assertIsInstance(closed['error'], ValueError)
        self.assert_complete(closed, failure=True)

    def test_output_handling_does_not_hide_producer_errors_or_cancellation(self):
        for output_kind in ('broken', 'closed'):
            for error in (OSError('producer failed'), ValueError('producer failed'),
                          RuntimeError('producer failed'), KeyboardInterrupt()):
                with self.subTest(output_kind=output_kind, error=type(error).__name__):
                    observation = self.exercise(output_kind=output_kind, producer_error=error)
                    self.assertIs(observation['error'], error)
                    self.assertIsNone(observation['code'])
                    self.assertEqual(observation['effects'], ['sources', 'opengrep'])
                    self.assertTrue(observation['unchanged'])
                    self.assertEqual(observation['state']['results'], {
                        'previous': {'status': 'ok', 'detail': 'old result'},
                    })


if __name__ == '__main__':
    unittest.main()
