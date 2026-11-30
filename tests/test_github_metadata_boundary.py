"""Installed bytes and owned processes, with separately disclosed HTTP fixtures."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests._support import public_source_copy
from tests.test_installer import MODULE as INSTALLER

ROOT = Path(__file__).resolve().parents[1]
OWNER = '.getzilla/getzilla/github_metadata.py'
NO_NETWORK = '''import sys
def deny_network(event, args):
    if event.startswith('socket.'):
        raise AssertionError('network forbidden in metadata boundary fixture')
sys.addaudithook(deny_network)
'''

# Only HTTP I/O is replaced. TLS context, headers, parsing and worker bytes stay real.
HTTP_FIXTURE = NO_NETWORK + '''import io, json, os, ssl, urllib.request
class Response(io.BytesIO):
    status = 200
    def __init__(self, body):
        super().__init__(body)
        self.headers = {'Content-Length': str(len(body))}
def open_fixture(self, request, timeout):
    import hashlib
    from getzilla import github_metadata as metadata
    from getzilla.closed_loader_source import module_source
    assert request.full_url == 'https://api.github.com/repos/owner/repository'
    assert request.get_method() == 'GET' and 0 < timeout <= 5
    headers = {key.lower(): value for key, value in request.header_items()}
    assert headers['accept-encoding'] == 'identity'
    assert not {'authorization', 'cookie'} & set(headers)
    https = next(handler for handler in self.handlers if isinstance(handler, urllib.request.HTTPSHandler))
    assert https._context.check_hostname and https._context.verify_mode == ssl.CERT_REQUIRED
    body = {'id': 622, 'environment': dict(os.environ), 'origin': metadata.__file__,
            'source': hashlib.sha256(module_source(metadata)).hexdigest()}
    return Response(json.dumps(body).encode())
urllib.request.OpenerDirector.open = open_fixture
'''

INSTALLED_PROBE = NO_NETWORK + '''import hashlib, importlib.util, json, os, subprocess
from pathlib import Path
stack, mode = Path(sys.argv[1]), sys.argv[2]
if mode == 'windows':
    def no_spawn(event, args):
        if event == 'subprocess.Popen':
            raise AssertionError('Windows facade attempted process creation')
    sys.addaudithook(no_spawn)
sys.path.insert(0, str(stack))
import getzilla
from getzilla import github_metadata as metadata
from getzilla.closed_loader_source import module_source
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
assert importlib.util.find_spec('adaptive_trust_ci') is None
assert 'site' not in sys.modules
identity = {'origin': metadata.__file__, 'initializer': getzilla.__file__,
            'source': hashlib.sha256(module_source(metadata)).hexdigest()}
command = metadata._command()
assert command[:5] == [sys.executable, '-I', '-S', '-B', '-c']
assert command[-1] == str(stack)
if mode == 'exact':
    # This exact command is unchanged. Closed invalid input refuses before HTTP;
    # the driver's audit hook is not represented as inherited across exec.
    result = subprocess.run(command, input=b'{}', capture_output=True, timeout=5)
    identity.update(code=result.returncode, stdout=result.stdout.decode(), stderr=result.stderr.decode())
elif mode == 'fixture':
    fixture = sys.argv[3]
    metadata._command = lambda: [*command[:5], fixture + command[5], command[6]]
    actual_popen, children = subprocess.Popen, []
    def owned(*args, **kwargs):
        child = actual_popen(*args, **kwargs)
        children.append(child)
        return child
    subprocess.Popen = owned
    def no_signal(*args):
        raise AssertionError('successful reaped worker must not be signaled')
    metadata.os.killpg = no_signal
    value = metadata.AnonymousGitHubMetadata('owner/repository').repository()
    assert len(children) == 1 and children[0].returncode == 0
    assert all(stream.closed for stream in (children[0].stdin, children[0].stdout, children[0].stderr))
    identity['value'] = value
elif mode == 'windows':
    assert os.name == 'nt'
    try:
        metadata.AnonymousGitHubMetadata('owner/repository').repository()
    except metadata.MetadataUnavailable as error:
        assert str(error) == 'worker-boundary-unavailable', str(error)
        identity['refusal'] = str(error)
    else:
        raise AssertionError('unsupported Windows worker was accepted')
else:
    raise AssertionError('unknown test mode')
print(json.dumps(identity))
'''

IPC_PROBE = NO_NETWORK + r'''import json, os, signal, struct, subprocess, time
sys.path.insert(0, sys.argv[1])
from getzilla import github_metadata as metadata
case = sys.argv[2]
frame = struct.pack('!II', 200, 8) + b'{"id":1}'
read = 'sys.stdin.buffer.read()\n'
write = 'sys.stdout.buffer.write(' + repr(frame) + ');sys.stdout.buffer.flush()\n'
sleep = 'time.sleep(4)\n'
sources = {
    'normal': read + write,
    'stdin-stall': sleep,
    'late-eof': read + write + sleep,
    'closed-pipes-alive': read + write + 'os.close(1);os.close(2)\n' + sleep,
    'stdout-limit': read + 'sys.stdout.buffer.write(b"x" * 2097152)\n',
    'stderr-limit': read + 'sys.stderr.buffer.write(b"x" * 1024)\n',
    'stderr-data': read + write + 'sys.stderr.write("refused")\n',
    'nonzero': read + write + 'raise SystemExit(7)\n',
    'signal-error': sleep,
    'wait-error': read + write,
    'close-error': read + write,
    'late-cleanup': read + write,
}
source = sys.argv[3] + 'import os, sys, time\n' + sources[case]
metadata._command = lambda: [sys.executable, '-I', '-S', '-B', '-c', source]
actual_popen, actual_kill = subprocess.Popen, os.killpg
children, waits, signals = [], [], []
class ClosingProbe:
    def __init__(self, stream):
        self.stream = stream
    def fileno(self):
        return self.stream.fileno()
    @property
    def closed(self):
        return self.stream.closed
    def close(self):
        if case == 'late-cleanup':
            time.sleep(max(0, deadline - time.monotonic()) + 0.05)
        self.stream.close()
        if case == 'close-error':
            raise OSError('owned post-close error')
def owned(*args, **kwargs):
    child = actual_popen(*args, **kwargs)
    real_wait = child.wait
    child.fixture_wait = real_wait
    def wait(*args, **kwargs):
        waits.append(kwargs['timeout'])
        if case == 'wait-error':
            raise subprocess.TimeoutExpired('owned wait fixture', kwargs['timeout'])
        return real_wait(*args, **kwargs)
    child.wait = wait
    if case in {'close-error', 'late-cleanup'}:
        child.stdout = ClosingProbe(child.stdout)
    children.append(child)
    if case == 'stdin-stall':
        import fcntl
        child.fixture_capacity = fcntl.fcntl(child.stdin.fileno(), fcntl.F_SETPIPE_SZ, 4096)
        assert 0 < child.fixture_capacity < 65536
    return child
def kill(pid, sig):
    assert len(children) == 1 and children[0].pid == pid and children[0].returncode is None
    assert sig == signal.SIGKILL
    signals.append(pid)
    if case == 'signal-error':
        raise PermissionError('owned signal fixture')
    return actual_kill(pid, sig)
subprocess.Popen, os.killpg = owned, kill
started = time.monotonic()
budget = 0.8 if case in {'stdin-stall', 'late-eof', 'closed-pipes-alive', 'signal-error', 'late-cleanup'} else 3
deadline = started + budget
record = {'case': case, 'budget': budget}
try:
    try:
        output = metadata._run_owned(b'x' * 65536, deadline)
        assert output == frame
        record['result'] = 'success'
    except metadata.MetadataUnavailable as error:
        record['result'] = str(error)
    record['elapsed'] = time.monotonic() - started
    assert len(children) == 1
    child = children[0]
    record.update(reaped_before_rescue=child.returncode is not None,
                  closed=all(stream.closed for stream in (child.stdin, child.stdout, child.stderr)),
                  waits=waits, signals=len(signals), stdin_capacity=getattr(child, 'fixture_capacity', None))
finally:
    # Rescue belongs to this fixture, never to the production cleanup claim.
    for child in children:
        if child.returncode is None:
            try:
                actual_kill(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.fixture_wait(timeout=2)
        for stream in (child.stdin, child.stdout, child.stderr):
            (stream.stream if isinstance(stream, ClosingProbe) else stream).close()
        assert child.returncode is not None
print(json.dumps(record))
'''


def run_probe(program, arguments, cwd, environment):
    # Every adversarial child is finite; the outer watchdog also bounds harness bugs.
    return subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program, *map(str, arguments)],
                          cwd=cwd, env=environment, capture_output=True, text=True, timeout=15)


def hostile_environment(foreign):
    environment = {'PATH': os.defpath, 'LANG': 'C.UTF-8',
                   'PYTHONPATH': str(foreign), 'PYTHONHOME': str(foreign)}
    for name in ('SystemRoot', 'WINDIR', 'TEMP', 'TMP'):
        if name in os.environ:
            environment[name] = os.environ[name]
    for name in ('GITHUB_TOKEN', 'GH_TOKEN', 'GETZILLA_GITHUB_METADATA_TOKEN', 'HTTP_PROXY',
                 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
                 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE'):
        environment[name] = 'artificial-metadata-fixture-' + name
    return environment


class InstalledMetadataBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cleanup = contextlib.ExitStack()
        cls.addClassCleanup(cleanup.close)
        source = cleanup.enter_context(public_source_copy())
        cls.base = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix='metadata-layouts-'))).resolve()
        cls.unrelated, cls.foreign = cls.base / 'cwd', cls.base / 'foreign'
        cls.unrelated.mkdir()
        (cls.foreign / 'getzilla').mkdir(parents=True)
        for path in (cls.foreign / 'sitecustomize.py', cls.foreign / 'getzilla/__init__.py'):
            path.write_text("raise AssertionError('FOREIGN_IMPORT_SENTINEL')\n", encoding='utf-8')
        cls.environment = hostile_environment(cls.foreign)
        cls.digest = hashlib.sha256((ROOT / OWNER).read_bytes()).hexdigest()
        cls.layouts = {}
        for archive in (False, True):
            target = cls.base / ('zip' if archive else 'files')
            INSTALLER.materialize_new(source, target, selection=INSTALLER.PayloadSelection((), engine_archive=archive))
            cls.layouts[archive] = target / '.getzilla'

    def probe(self, stack, mode):
        result = run_probe(INSTALLED_PROBE, (stack, mode, HTTP_FIXTURE), self.unrelated, self.environment)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('FOREIGN_IMPORT_SENTINEL', result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_exact_unchanged_command_in_real_file_and_zip_installs(self):
        for archive, stack in self.layouts.items():
            with self.subTest(archive=archive):
                self.assertEqual((stack / 'getzilla.zip').is_file(), archive)
                self.assertFalse((stack.parent / 'trust-ci').exists())
                record = self.probe(stack, 'exact')
                self.assertEqual(record['source'], self.digest)
                self.assertEqual(Path(record['initializer']), stack / 'getzilla/__init__.py')
                expected = stack / 'getzilla.zip/getzilla/github_metadata.py' if archive else stack / 'getzilla/github_metadata.py'
                self.assertEqual(Path(record['origin']), expected)
                self.assertEqual((record['code'], record['stdout'], record['stderr']),
                                 (1, '', 'metadata-worker-refused' + os.linesep))

    def test_missing_installed_helper_cannot_borrow_checkout_or_foreign_package(self):
        stack = self.base / 'missing/.getzilla'
        (stack / 'getzilla').mkdir(parents=True)
        (stack / 'getzilla/__init__.py').write_bytes((ROOT / '.getzilla/getzilla/__init__.py').read_bytes())
        result = run_probe(INSTALLED_PROBE, (stack, 'exact'), self.unrelated, self.environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('github_metadata', result.stderr)
        self.assertNotIn('FOREIGN_IMPORT_SENTINEL', result.stderr)

    @unittest.skipUnless(os.name == 'posix', 'actual POSIX worker; Windows refuses this boundary')
    def test_real_installed_worker_with_explicit_http_fixture_and_hostile_environment(self):
        for archive, stack in self.layouts.items():
            with self.subTest(archive=archive):
                record = self.probe(stack, 'fixture')
                value = record['value']
                self.assertEqual(value['id'], 622)
                self.assertEqual(value['origin'], record['origin'])
                self.assertEqual(value['source'], self.digest)
                environment = value['environment']
                self.assertEqual(environment['PATH'], os.defpath)
                self.assertEqual(environment['LANG'], 'C.UTF-8')
                self.assertLessEqual(set(environment), {'PATH', 'LANG', 'LC_CTYPE'})
                if 'LC_CTYPE' in environment:
                    self.assertEqual(environment['LC_CTYPE'], 'C.UTF-8')

    @unittest.skipUnless(os.name == 'nt', 'native Windows refusal is enrolled in the Windows PR job')
    def test_native_windows_refuses_before_process_or_network(self):
        for archive, stack in self.layouts.items():
            with self.subTest(archive=archive):
                record = self.probe(stack, 'windows')
                self.assertEqual(record['source'], self.digest)
                self.assertEqual(record['refusal'], 'worker-boundary-unavailable')


@unittest.skipUnless(os.name == 'posix', 'POSIX process ownership; Windows refusal is tested separately')
class OwnedMetadataIPCProofTests(unittest.TestCase):
    def probe(self, case):
        with tempfile.TemporaryDirectory(prefix='metadata-ipc-') as directory:
            result = run_probe(IPC_PROBE, (ROOT / '.getzilla', case, NO_NETWORK), directory,
                               hostile_environment(Path(directory) / 'foreign'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_real_success_waits_for_reap_and_closes_every_pipe(self):
        record = self.probe('normal')
        self.assertEqual(record['result'], 'success')
        self.assertTrue(record['reaped_before_rescue'] and record['closed'])
        self.assertEqual(record['signals'], 0)
        self.assertLess(record['elapsed'], record['budget'])

    def test_actual_ipc_stalls_overflow_and_refusal_never_return_output(self):
        for case in ('late-eof', 'closed-pipes-alive', 'stdout-limit',
                     'stderr-limit', 'stderr-data', 'nonzero'):
            with self.subTest(case=case):
                record = self.probe(case)
                self.assertNotEqual(record['result'], 'success')
                if case in {'stdout-limit', 'stderr-limit'}:
                    self.assertEqual(record['result'], 'worker-output-limit')
                elif case in {'stderr-data', 'nonzero'}:
                    self.assertEqual(record['result'], 'provider-worker-refused')
                self.assertTrue(record['reaped_before_rescue'] and record['closed'])
                self.assertLess(record['elapsed'], record['budget'])
                self.assertTrue(record['waits'])
                self.assertTrue(all(0 <= timeout <= record['budget'] for timeout in record['waits']))

    @unittest.skipUnless(sys.platform == 'linux', 'native Linux pipe sizing proves actual stdin backpressure')
    def test_real_backpressured_stdin_is_bounded(self):
        record = self.probe('stdin-stall')
        self.assertEqual(record['result'], 'metadata-deadline')
        self.assertTrue(record['reaped_before_rescue'] and record['closed'])
        self.assertGreater(record['stdin_capacity'], 0)
        self.assertLess(record['stdin_capacity'], 65536)
        self.assertLess(record['elapsed'], record['budget'])

    def test_late_cleanup_cannot_turn_reaped_output_into_success(self):
        record = self.probe('late-cleanup')
        self.assertEqual(record['result'], 'metadata-deadline')
        self.assertTrue(record['reaped_before_rescue'] and record['closed'])
        self.assertEqual(record['signals'], 0)
        self.assertGreaterEqual(record['elapsed'], record['budget'])
        self.assertLess(record['elapsed'], record['budget'] + 0.3)

    def test_cleanup_uncertainty_refuses_then_fixture_rescues_only_when_required(self):
        for case in ('signal-error', 'wait-error', 'close-error'):
            with self.subTest(case=case):
                record = self.probe(case)
                self.assertEqual(record['result'], 'worker-cleanup-uncertain')
                self.assertTrue(record['closed'])
                self.assertEqual(record['reaped_before_rescue'], case == 'close-error')
                self.assertTrue(record['waits'])
                self.assertLess(record['elapsed'], record['budget'] + 0.3)
