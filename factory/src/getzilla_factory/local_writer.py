"""Execute an explicitly configured, trusted local writer in its own Git worktree.

Factory admission, model qualification and publication remain with the caller.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import threading
import time
import unicodedata
from typing import TYPE_CHECKING

from ._payload_engine import PayloadError, redact
from .contracts import canonical_digest
from .execution_contracts import TaskPacketV1, native_red_command, native_unittest_command
from .native_client import REFUSAL_CODES as NATIVE_REFUSAL_CODES
from .packet_client import CLIENT as PACKET_CLIENT, REFUSAL_CODES
from .workspace import WorkspaceSnapshotV1

if TYPE_CHECKING:
    from .result_contracts import ResultEnvelopeV2
    from .writer_confine import WriterConfine


@dataclass(frozen=True)
class IntegratedParentStart:
    """Trusted dispatch of the one historical dependency across its observed exact merge."""

    operation_key: str
    parent_proof_digest: str
    old_base_sha: str
    parent_sha: str
    merge_sha: str
    merge_tree: str

    def verify(self, packet, parent_results, parent_starts, git) -> str:
        # A merge is not a general ancestry exception: the exact reviewed parent
        # and its unchanged tree must be the second parent of the observed merge.
        try:
            if (not all(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)
                        for value in (self.operation_key, self.parent_proof_digest))
                    or not all(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{40}', value)
                               for value in (self.old_base_sha, self.parent_sha, self.merge_sha, self.merge_tree))
                    or len({self.old_base_sha, self.parent_sha, self.merge_sha}) != 3
                    or packet.authority.exact_base_sha != self.merge_sha
                    or packet.authority.exact_head_sha != self.merge_sha
                    or len(parent_results) != 1
                    or canonical_digest(parent_results[0]) != self.parent_proof_digest
                    or parent_starts != (self.parent_sha,)):
                raise ValueError()
            parent = parent_results[0]
            if not all(isinstance(parent[key], str) and re.fullmatch(r'[a-zA-Z0-9_-]+', parent[key])
                       for key in ('task_id', 'run_id')):
                raise ValueError()
            ref = 'refs/getzilla-factory/results/' + parent['task_id'] + '/' + parent['run_id']
            def exact(*args):
                return git('--no-replace-objects', *args).decode('ascii', 'strict').strip()
            headers = git('--no-replace-objects', 'cat-file', 'commit', self.merge_sha).split(b'\n\n', 1)[0].splitlines()
            parents = [line[7:].decode('ascii', 'strict') for line in headers if line.startswith(b'parent ')]
            if (exact('for-each-ref', 'refs/replace')
                    or exact('rev-parse', '--verify', ref + '^{commit}') != self.parent_sha
                    or exact('rev-parse', self.parent_sha + '^{tree}') != self.merge_tree
                    or exact('rev-parse', self.merge_sha + '^{tree}') != self.merge_tree
                    or parents != [self.old_base_sha, self.parent_sha]):
                raise ValueError()
            exact('merge-base', '--is-ancestor', self.old_base_sha, self.parent_sha)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
            raise ValueError('integrated parent proof mismatch') from exc
        return self.merge_sha


@dataclass(frozen=True)
class LocalWriterResult:
    status: str
    packet_digest: str
    input_head_sha: str
    result_head_sha: str
    patch: Path
    report: Path
    workspace: Path
    run_identity: tuple[int, int]
    # A masked check failure or a fixed category for a failed packet writer.
    failure_detail: str | None = None


# A failed check keeps a bounded, masked tail of its log: the exact error reaches the journal of the
# worker and the report of the run, and the full output stays in the log of the phase until the
# release of the run directory.
MAX_CHECK_TAIL_BYTES = 8192
# The result broker takes the diagnostic of a failed run with its prefix in at most 4096 bytes, and it
# refuses a longer one: the task then ends without the reason of the checks.
MAX_FAILURE_DETAIL_BYTES = 2000
_PACKET_REFUSALS = {hashlib.sha256((code + '\n').encode()).hexdigest(): code
                    for code in REFUSAL_CODES if re.fullmatch(r'(?:[a-z_]{1,64}|response_http_[2-5][0-9]{2})', code)}
_NATIVE_REFUSALS = {hashlib.sha256((code + '\n').encode()).hexdigest(): code
                    for code in NATIVE_REFUSAL_CODES
                    if re.fullmatch(r'(?:[a-z_]{1,64}|response_http_[2-5][0-9]{2})', code)}
_POSTGRES_URI = re.compile(r"(?i)\bpostgres(?:ql)?://[^\s'\"<>]+")
_PATH_CANDIDATE = re.compile(r"/[^\s'\"<>]{1,1024}")
_SENSITIVE_PATH = re.compile(
    r"(?i).*?(?:token|secret|credential|password|passwd|id_rsa|\.ssh|\.netrc|\.aws|\.gnupg|\.kube).*")


def _mask_secrets(value: str) -> str:
    """Mask the database URIs and the secret-bearing paths of a check output.

    The tail of a failed check leaves the run directory for the journal and the run report, so a
    database URI and a path that names a token, a key or a credential leave as ``[REDACTED]``.
    """
    def replace_path(match: re.Match) -> str:
        path = match.group(0)
        if any(_SENSITIVE_PATH.fullmatch(segment) for segment in path.split("/") if segment):
            return "[REDACTED]"
        return path

    return _PATH_CANDIDATE.sub(replace_path, _POSTGRES_URI.sub("[REDACTED]", value))


# One printed result of unittest: the header, a rule, then the traceback up to the next result or the summary.
_RESULT = re.compile(rb"(?ms)^(FAIL|ERROR): (\S+)([^\n]*)\n-+\n(.*?)(?=^(?:FAIL|ERROR): |^-+\nRan |\Z)")
# Fixtures of unittest that run around a test: their failure or error is not the result of a test method.
_FIXTURE = (b"setUpModule", b"tearDownModule", b"setUpClass", b"tearDownClass")
_LOADER = b"(unittest.loader._FailedTest."


_FRAME = re.compile(rb'^  File "([^"\n]*)", line [0-9]+, in ([^\n]+)$', re.M)
_TRACEBACK = re.compile(
    rb"(?:\A|\n\n(?:During handling of the above exception, another exception occurred:"
    rb"|The above exception was the direct cause of the following exception:)\n\n)"
    rb"Traceback \(most recent call last\):\n(?=  File \")")


def _in_frame(name, trace):
    """True when the first frame of the last traceback is the function with this name.

    unittest hides its own frames, so a failure of the test method starts with the method, also when a
    helper of the method raised. The traceback of setUp, tearDown or a cleanup starts with the fixture or
    the cleanup, whatever helper it calls. unittest prints a chained exception before the failure that it
    led to, and the caught exception can come from any function: the last traceback decides. A traceback
    starts at the first line of the block or after the sentence that unittest prints between two chained
    exceptions, with its header line and a frame: traceback text inside a message does not count.
    """
    starts = [match.end() for match in _TRACEBACK.finditer(trace)]
    first = _FRAME.search(trace[starts[-1]:] if starts else trace)
    return first is not None and first[2] == name


def _mask_text(value: str) -> str:
    """Apply the mask of the paths and the established payload redaction, or give nothing up."""
    try:
        return redact(_mask_secrets(value), MAX_CHECK_TAIL_BYTES)
    except PayloadError:
        return "[REDACTED]"


def _one_line(value: str) -> str:
    """NFC text on one line without the control characters of Unicode (C0, DEL, C1).

    The result broker refuses a text with a character below 32 as terminal_text; the other control
    characters would mislead the reader of the diagnostic.
    """
    flat = ''.join(' ' if ord(char) < 32 or 127 <= ord(char) <= 159 else char
                   for char in unicodedata.normalize('NFC', value))
    return ' '.join(flat.split())


def _first_bytes(value: str, limit: int) -> str:
    """The start of the text up to the limit of UTF-8 bytes, without a partial character."""
    return value.encode('utf-8')[:limit].decode('utf-8', 'ignore')


def _last_bytes(value: str, limit: int) -> str:
    """The end of the text up to the limit of UTF-8 bytes, without a partial character."""
    return value.encode('utf-8')[-limit:].decode('utf-8', 'ignore')


def _failure_detail(index: int, failure: dict) -> str:
    """One bounded line for the journal and the report: which command failed and what it printed.

    The output of the check is folded into that line and its end is kept; the full output stays in the
    log of the phase. The result broker refuses a diagnostic with a control character or a decomposed
    letter, and a diagnostic longer than its limit: the task then ends without the reason of the checks.
    """
    detail = _one_line(f"check {index} ({' '.join(failure['command'])}) returned {failure['returncode']}")
    tail = _one_line(failure.get('tail') or '')
    remaining = MAX_FAILURE_DETAIL_BYTES - len(detail.encode('utf-8')) - len('; output: ')
    if tail and remaining > 0:
        detail += '; output: ' + _last_bytes(tail, remaining)
    return _first_bytes(detail, MAX_FAILURE_DETAIL_BYTES)


class WriterStop:
    """The stop request of one run from outside the writer: one reason, the first one wins.

    The launcher requests ``lease_lost`` when the renewal of the lease fails, and the worker
    requests ``cancelled`` when its own stop event is set. The deadline of the packet is not a
    request from outside: it ends the run through the same group termination and is recorded
    as the reason ``deadline``.
    """

    _REASONS = frozenset({'lease_lost', 'cancelled'})

    def __init__(self):
        self._event = threading.Event()
        self._lock = threading.Lock()
        self.reason: str | None = None

    def request(self, reason: str) -> bool:
        """Request the stop with one reason. A later request changes nothing."""
        if reason not in self._REASONS:
            raise ValueError('writer stop reason must be "lease_lost" or "cancelled"')
        with self._lock:
            if self._event.is_set():
                return False
            self.reason = reason
            self._event.set()
            return True

    @property
    def triggered(self) -> bool:
        return self._event.is_set()


class LocalWriter:
    def __init__(self, repository: Path, runtime: Path, command: tuple[str, ...],
                 checks: tuple[tuple[str, ...], ...], *, tcp_connect_ports: tuple[int, ...] | None = None,
                 confine: WriterConfine | None = None, identity_extra: dict | None = None,
                 native_regression: bool = False):
        if not command or not checks or any(not check for check in checks):
            raise ValueError('writer and verification commands are required')
        self.repository = Path(repository).resolve(strict=True)
        self.runtime = Path(runtime).absolute()
        self.command = tuple(command)
        self.checks = tuple(tuple(check) for check in checks)
        self.native_regression = native_regression
        if tcp_connect_ports is not None:
            from .local_network import validate_tcp_ports
            validate_tcp_ports(tcp_connect_ports)
        self.tcp_connect_ports = tcp_connect_ports
        self.confine = confine
        if identity_extra is not None:
            try:
                # The extra identity is hashed into the digest of the run: canonical JSON keeps it
                # reproducible and refuses anything that JSON cannot hold.
                identity_extra = json.loads(json.dumps(identity_extra, sort_keys=True))
            except (TypeError, ValueError) as exc:
                raise ValueError('writer identity extra must be canonical JSON') from exc
        self.identity_extra = identity_extra

    @staticmethod
    def _git(root: Path, *args: str) -> bytes:
        env = {name: value for name, value in os.environ.items() if not name.startswith('GIT_')}
        env.update(GIT_TERMINAL_PROMPT='0', GIT_CONFIG_NOSYSTEM='1')
        return subprocess.check_output(
            ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', *args],
            cwd=root, env=env, stderr=subprocess.PIPE, timeout=30,
        )

    @staticmethod
    def _save(path: Path, value: dict) -> None:
        raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
        temporary = path.with_suffix('.pending')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)

    def _process(self, command, workspace, run, phase, packet, deadline, stop=None, input_file=None,
                 separate_errors=False):
        if (not all(hasattr(os, name) for name in ('waitid', 'WNOWAIT', 'WEXITED', 'WNOHANG'))
                or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
            raise ValueError('owned child wait identity is unavailable')
        if stop is not None and stop.triggered:
            # The run was stopped before this command could start: no process, no log.
            return {'phase': phase, 'returncode': None, 'status': 'stopped', 'stop_reason': stop.reason}
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {'phase': phase, 'returncode': None, 'status': 'timeout', 'stop_reason': 'deadline'}
        if self.confine is not None:
            from .writer_confine import WriterSpec

            spec = WriterSpec(self.repository, workspace, run / 'home', checking=phase != 'writer')
            if phase == 'writer' and getattr(self.confine, 'packet_only', False):
                spec = WriterSpec(self.repository, workspace, run / 'home',
                                  packet_files=tuple(packet.capability_policy.allowed_paths))
            command = self.confine.command(spec) + command
        environment = {name: os.environ[name] for name in packet.capability_policy.environment_names
                       if name in {'PATH', 'LANG', 'LC_ALL', 'TZ'} and name in os.environ}
        environment.update(PATH=environment.get('PATH', os.defpath), HOME=str(run / 'home'),
                           PYTHONDONTWRITEBYTECODE='1', GIT_TERMINAL_PROMPT='0')
        def child_limits():
            if self.tcp_connect_ports is not None:
                from .local_network import restrict_tcp_ports
                restrict_tcp_ports(self.tcp_connect_ports)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            limit = packet.limits.max_output_bytes
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        log = run / (phase + '.log')
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        # A check keeps stderr apart from stdout: unittest reports its results on stderr, and the test
        # can print anything to stdout.
        error_log = run / (phase + '.err') if separate_errors else None
        with os.fdopen(fd, 'wb') as output:
            errors = (os.fdopen(os.open(error_log, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb')
                      if error_log is not None else subprocess.STDOUT)
            child = subprocess.Popen(command, cwd=workspace, env=environment,
                                     stdin=input_file or subprocess.DEVNULL,
                                     stdout=output, stderr=errors,
                                     start_new_session=True, close_fds=True, pass_fds=(),
                                     preexec_fn=child_limits)
            if error_log is not None:
                # The child holds its own copy of the descriptor: the parent closes its copy at once.
                errors.close()
            status = 'completed'
            stop_reason = None
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    status = 'timeout'
                    stop_reason = 'deadline'
                    break
                try:
                    code = child.wait(timeout=min(0.05, remaining))
                    break
                except subprocess.TimeoutExpired:
                    if stop is not None and stop.triggered:
                        # An outside stop ends the wait: the same group termination as a deadline
                        # follows, so a stopped run leaves no live descendant behind.
                        status = 'stopped'
                        stop_reason = stop.reason
                        break
            if status != 'completed':
                # The timed-out leader remains our unreaped child. WNOWAIT
                # retains its PID through the final group signal, including
                # when TERM already made it a zombie. A foreign reaper fails
                # this observation instead of authorizing a stale group kill.
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                os.killpg(child.pid, signal.SIGTERM)
                grace = time.monotonic() + 1
                while time.monotonic() < grace:
                    if os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                        break
                    time.sleep(0.01)
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                # Reap only after the last signal to the owned group.
                code = child.wait()
        result = {'phase': phase, 'returncode': code, 'status': status,
                  'log': log.name, 'log_sha256': hashlib.sha256(log.read_bytes()).hexdigest()}
        if error_log is not None:
            result['error_log'] = error_log.name
        if stop_reason is not None:
            result['stop_reason'] = stop_reason
        return result

    def _check(self, index, command, workspace, run, packet, deadline, stop):
        phase = "check-" + str(index)
        if packet.provider.adapter_id != PACKET_CLIENT and not self.native_regression:
            result = self._process(command, workspace, run, phase, packet, deadline, stop)
            return result, result["status"] == "completed" and result["returncode"] == 0

        # The sandbox can edit only individual regular files. Keep the candidate
        # implementation in the detached index while RED sees the exact base
        # implementation and the candidate tests. Restore it even on timeout.
        implementation = [name for name in packet.capability_policy.allowed_paths
                          if not (Path(name).name.startswith("test_") and name.endswith(".py"))]
        red = index == 0
        if red and implementation:
            self._git(workspace, "--literal-pathspecs", "add", "--", *implementation)
            input_sha = packet.authority.exact_head_sha if self.native_regression else packet.authority.exact_base_sha
            if self.native_regression:
                input_sha = self._git(workspace, 'rev-parse', 'HEAD').decode().strip()
            self._git(workspace, "--literal-pathspecs", "restore", "--source=" + input_sha,
                      "--worktree", "--", *implementation)
        try:
            result = self._process(command, workspace, run, phase, packet, deadline, stop,
                                  separate_errors=True)
        finally:
            if red and implementation:
                self._git(workspace, "--literal-pathspecs", "restore", "--worktree", "--", *implementation)
        result["expectation"] = "assertion_failure" if red else "pass"
        if result["status"] != "completed" or result["returncode"] != (1 if red else 0):
            return result, False
        # A loader error, empty suite or process failure cannot count as RED. An exception raised by
        # a test method of the candidate counts as RED like a failed assertion: the method ran against
        # the base implementation and the base does not support it. Only the placeholder that
        # unittest makes for a test module that it cannot import stays excluded.
        # unittest reports the results and the summary on stderr. The test can print anything to stdout,
        # also a forged result or a forged summary: stdout does not decide the check.
        log = (run / result["error_log"]).read_bytes()
        summary = (rb"FAILED \((?:failures|errors)=[1-9][0-9]*(?:, errors=[1-9][0-9]*)?\)"
                   if red else rb"OK")
        observed = re.search(rb"\nRan [1-9][0-9]* tests? in [0-9.]+s\n\n" + summary + rb"\n?\Z", log)
        if observed is None:
            return result, False
        if not red:
            return result, True
        results = _RESULT.findall(log)
        # A failed test method is RED: its traceback holds the frame of the method, also when a helper of the
        # method raised. The placeholder of a module that did not import and the failure of a fixture (of the
        # module, the class, setUp, tearDown or a cleanup) are not: no test method showed that the base
        # lacks the behavior.
        counted = [name for _, name, rest, trace in results
                   if _LOADER not in rest and not name.startswith(_FIXTURE) and _in_frame(name, trace)]
        return result, bool(counted) and not any(_LOADER in rest for _, _, rest, _ in results)

    @staticmethod
    def _check_failure(run: Path, index: int, command: tuple, invocation: dict) -> dict:
        """The exact failure of one check: the command, its return code and a masked tail of its logs.

        The report keeps a bounded tail; the full output stays in the log of the phase until the run
        directory is released. A database URI and a secret-bearing path are masked before anything
        leaves the run directory.
        """
        record = {'command': [_mask_text(part) for part in command],
                  'returncode': invocation['returncode']}
        if invocation['status'] != 'completed':
            record['status'] = invocation['status']
            return record
        try:
            raw = (run / invocation['log']).read_bytes()
            errors = (run / invocation['error_log']).read_bytes() if 'error_log' in invocation else None
        except (OSError, KeyError):
            record['tail'] = ''
            return record
        if errors is not None:
            # The output of the test comes first and the report of unittest last: the end of the tail
            # names the failure. Each stream keeps half of the bound.
            half = MAX_CHECK_TAIL_BYTES // 2
            tail = raw[-half:] + b'\n' + errors[-half:]
        else:
            tail = raw
        # The bound holds on characters. The replacement of a half character at the start of a stream
        # can lengthen the text.
        text = _last_bytes(tail.decode('utf-8', 'replace'), MAX_CHECK_TAIL_BYTES)
        record['tail'] = _mask_text(text)
        return record

    def _result_detail(self, status: str, writer: dict, detail: str | None) -> str | None:
        if status != 'writer_failed' or not getattr(self.confine, 'packet_only', False):
            return detail
        # Recompute on replay too. Never relay writer output or a cached diagnostic.
        if writer.get('status') == 'timeout':
            return 'packet_process_timeout'
        if writer.get('status') == 'completed' and writer.get('returncode') == 1:
            refusals = _NATIVE_REFUSALS if self.native_regression else _PACKET_REFUSALS
            return refusals.get(writer.get('log_sha256'), 'packet_process_failed')
        return 'packet_process_failed'

    def run(self, packet: TaskPacketV1, prompt: str, stop: WriterStop | None = None,
            parent_results: tuple[dict, ...] = (), parent_starts: tuple[str, ...] = (),
            integrated_parent: IntegratedParentStart | None = None) -> LocalWriterResult:
        """Run the writer for one packet.

        ``parent_results`` carries the exact task and run of the accepted results behind the node,
        as the acceptance proof of the store names them. The writer command reads them from the task
        file of the run: the result ref of that run and no other satisfies the node, never a fresher
        run of the same parent task and never the ref of a preflight.
        """
        if os.name != 'posix' or packet.role != 'writer':
            raise ValueError('a Linux/POSIX writer packet is required')
        if not prompt or len(prompt.encode()) > 262144:
            raise ValueError('task prompt must contain at most 256 KiB')
        if not isinstance(parent_results, tuple) or any(
                not isinstance(item, dict) or set(item) != {'task_id', 'run_id', 'fence', 'result_digest'}
                for item in parent_results):
            raise ValueError('parent results must name the task, the run, the fence and the result digest')
        if self.native_regression and (not all(native_unittest_command(cmd) for cmd in self.checks)
                or len(self.checks) not in (2, 3) or self.checks[0] != self.checks[1]
                or not native_red_command(self.checks[0], packet.capability_policy.allowed_paths)
                or (len(self.checks) == 3 and self.checks[0] == self.checks[2])):
            raise ValueError('native verification plan is incomplete or unsupported')
        if self.native_regression and parent_results:
            # The launcher verified the accepted parent proof against the stored result before this call.
            # The writer never takes the parent commit from the result ref alone.
            if (len(parent_results) != 1 or not isinstance(parent_starts, tuple) or len(parent_starts) != 1
                    or not isinstance(parent_starts[0], str) or not re.fullmatch(r'[0-9a-f]{40}', parent_starts[0])):
                raise ValueError('native parent start requires one verified accepted parent commit')
        elif parent_starts:
            raise ValueError('parent starts belong to a native node with a parent result')
        expected = packet.authority.exact_head_sha
        if integrated_parent is not None:
            if not self.native_regression or type(integrated_parent) is not IntegratedParentStart:
                raise ValueError('integrated parent requires native dispatch')
            integrated_parent.verify(packet, parent_results, parent_starts,
                                     lambda *args: self._git(self.repository, *args))
        if self._git(self.repository, 'rev-parse', expected + '^{commit}').decode().strip() != expected:
            raise ValueError('packet source commit unavailable')
        identity = hashlib.sha256((packet.task_id + '\0' + packet.run_id).encode()).hexdigest()
        command_identity = [self.command, self.checks]
        if self.native_regression:
            command_identity.append({'native_regression': True})
        if parent_starts:
            # Replay identity binds the verified parent proof and the actual start commit.
            command_identity.append({'parent_results': [dict(item) for item in parent_results],
                                     'parent_starts': list(parent_starts)})
        if integrated_parent is not None:
            command_identity.append({'integrated_parent': asdict(integrated_parent)})
        if self.tcp_connect_ports is not None:
            command_identity.append({'tcp_connect_ports': self.tcp_connect_ports})
        if self.confine is not None:
            command_identity.append({'writer_confine': self.confine.identity})
        if self.identity_extra is not None:
            # The proof of a run of a model writer keeps the identity of its client and model.
            command_identity.append(self.identity_extra)
        command_digest = hashlib.sha256(json.dumps(command_identity).encode()).hexdigest()
        self.runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
        run = self.runtime / identity
        run.mkdir(mode=0o700, exist_ok=True)
        run_info = run.lstat()
        if not stat.S_ISDIR(run_info.st_mode) or run_info.st_uid != os.geteuid() or run_info.st_mode & 0o022:
            raise ValueError('local writer run directory is not private')
        run_identity = (run_info.st_dev, run_info.st_ino)
        lock = os.open(run / 'lock', os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            report, patch, workspace = run / 'result.json', run / 'change.patch', run / 'workspace'
            if report.exists():
                saved = json.loads(report.read_bytes())
                if (saved['packet_digest'] != packet.packet_digest
                        or saved['prompt_sha256'] != hashlib.sha256(prompt.encode()).hexdigest()
                        or saved['command_digest'] != command_digest):
                    raise ValueError('run identity already belongs to another task input')
                detail = self._result_detail(saved['status'], saved.get('writer', {}), saved.get('failure_detail'))
                return LocalWriterResult(saved['status'], packet.packet_digest, expected,
                                         saved['result_head_sha'], patch, report, workspace, run_identity,
                                         detail)
            if workspace.exists():
                raise ValueError('interrupted run requires recovery; not executing twice')
            deadline = time.monotonic() + packet.limits.wall_seconds
            start = expected
            if integrated_parent is not None:
                start = integrated_parent.verify(packet, parent_results, parent_starts,
                                                  lambda *args: self._git(self.repository, *args))
            elif parent_starts:
                # A native node starts from the verified result commit of its accepted parent run, so the
                # dependent node sees the parent's change. The packet head stays the recorded input:
                # the store binds the snapshot to packet.authority.exact_head_sha. The ref of the parent
                # run must still name exactly the verified commit.
                parent = parent_results[0]
                start = parent_starts[0]
                ref = 'refs/getzilla-factory/results/' + parent['task_id'] + '/' + parent['run_id']
                anchored = self._git(self.repository, 'rev-parse', '--verify', '-q', ref + '^{commit}').decode().strip()
                if anchored != start:
                    raise ValueError('parent result ref does not name the verified accepted commit')
                self._git(self.repository, 'merge-base', '--is-ancestor', expected, start)
            git_prefix = ('--no-replace-objects',) if integrated_parent is not None else ()
            self._git(self.repository, *git_prefix, 'worktree', 'add', '--detach', str(workspace), start)
            (run / 'home').mkdir(mode=0o700)
            task = run / 'task.json'
            task_input = {'packet': packet.to_dict(), 'prompt': prompt,
                          'parent_results': list(parent_results)}
            if packet.provider.adapter_id == PACKET_CLIENT:
                # The child uses the same monotonic clock and cannot extend the parent deadline.
                task_input['deadline_monotonic'] = deadline
            self._save(task, task_input)
            with task.open('rb') as source:
                invocation = self._process(self.command, workspace, run, 'writer', packet, deadline, stop, source)
            checks = []
            status = 'writer_failed'
            failure_detail = None
            if invocation['status'] == 'stopped':
                status = 'stopped'
            elif invocation['returncode'] == 0 and invocation['status'] == 'completed':
                status = 'checks_passed'
                for index, command in enumerate(self.checks):
                    result, passed = self._check(index, command, workspace, run, packet, deadline, stop)
                    checks.append(result)
                    if result['status'] == 'stopped':
                        status = 'stopped'
                        break
                    if not passed:
                        status = 'checks_failed'
                        failure = self._check_failure(run, index, command, result)
                        result['failure'] = failure
                        failure_detail = _failure_detail(index, failure)
                        break
            stop_reason = invocation.get('stop_reason')
            if stop_reason is None:
                stop_reason = next((item['stop_reason'] for item in checks if item.get('stop_reason')), None)
            if status == 'stopped':
                # A stopped run holds partial work and no result: the reason is the report, and the
                # worktree stays in place for the quarantine that the caller performs. No patch file
                # is written: a stopped run offers no result.
                self._save(report, {'status': status, 'stop_reason': stop_reason,
                                    'packet_digest': packet.packet_digest, 'command_digest': command_digest,
                                    'prompt_sha256': hashlib.sha256(prompt.encode()).hexdigest(),
                                    'input_head_sha': expected, 'result_head_sha': expected,
                                    'writer': invocation, 'checks': checks})
                return LocalWriterResult(status, packet.packet_digest, expected, expected,
                                         patch, report, workspace, run_identity)
            self._git(workspace, 'add', '-A')
            names = self._git(workspace, 'diff', '--cached', '--name-only', '-z', start).decode().split('\0')
            allowed = packet.capability_policy.allowed_paths
            if any(name and not any(name == path or name.startswith(path.rstrip('/') + '/') for path in allowed)
                   for name in names):
                status = 'scope_violation'
            diff = self._git(workspace, 'diff', '--cached', '--binary', expected)
            own = diff if start == expected else self._git(workspace, 'diff', '--cached', '--binary', start)
            if len(own) > packet.limits.max_output_bytes:
                if not getattr(self.confine, 'packet_only', False):
                    raise ValueError('result patch exceeds output budget')
                # Return a rejected run through normal proxy accounting. Publish no patch or commit.
                # Restore only the packet files in the new detached workspace, never the source checkout.
                if not allowed or any(name and name not in allowed for name in names):
                    raise ValueError('rejected patch outside packet')
                self._git(workspace, '--literal-pathspecs', 'restore', '--source=' + start,
                          '--staged', '--worktree', '--', *allowed)
                if self._git(workspace, 'status', '--porcelain'):
                    raise ValueError('dirty workspace after packet rejection')
                status = 'patch_limit_exceeded'
                diff = own = b''
            fd = os.open(patch, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as target:
                target.write(own)
            result_head = expected
            if own and status != 'scope_violation':
                if self._git(workspace, 'diff', '--cached'):
                    self._git(workspace, '-c', 'user.name=Getzilla local writer',
                              '-c', 'user.email=local-writer@example.invalid', '-c', 'commit.gpgsign=false',
                              'commit', '-m', 'Local task ' + packet.task_id)
                result_head = self._git(workspace, 'rev-parse', 'HEAD').decode().strip()
            snapshot = WorkspaceSnapshotV1.from_facts({
                'contract_version': 1, 'repository_id': packet.repository_id,
                'workspace_handle': packet.workspace_handle, 'input_head_sha': expected,
                'result_head_sha': result_head, 'diff_digest': hashlib.sha256(diff).hexdigest(),
                'diff_lines': len(diff.splitlines()), 'source': 'trusted_git_broker',
            })
            saved = {'status': status, 'qualification': 'review_required',
                     'packet_digest': packet.packet_digest,
                     'command_digest': command_digest,
                     'prompt_sha256': hashlib.sha256(prompt.encode()).hexdigest(),
                     'input_head_sha': expected, 'result_head_sha': result_head,
                     'writer': invocation, 'checks': checks,
                     'workspace_snapshot': snapshot.to_dict()}
            if stop_reason is not None:
                saved['stop_reason'] = stop_reason
            failure_detail = self._result_detail(status, invocation, failure_detail)
            if failure_detail is not None:
                saved['failure_detail'] = failure_detail
            self._save(report, saved)
            return LocalWriterResult(
                status, packet.packet_digest, expected, result_head, patch, report, workspace, run_identity,
                failure_detail,
            )
        finally:
            os.close(lock)


# --- Result envelope of a local writer run -----------------------------------------------------
LOCAL_WRITER_SOURCE_OPERATION = "local_writer"
MAX_LOCAL_RESULT_FILE_BYTES = 8 * 1024 * 1024


def _file_facts(directory: int, name: str) -> dict[str, object]:
    """Digest and size of one result file. The content itself never enters the envelope."""
    limit = MAX_LOCAL_RESULT_FILE_BYTES
    digest = hashlib.sha256()
    size = 0
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1:
            raise ValueError("local writer result must be an owned regular file")
        if before.st_size > limit:
            raise ValueError("local writer result file is too large to envelope")
        while True:
            block = source.read(1024 * 1024)
            if not block:
                break
            size += len(block)
            if size > limit:
                raise ValueError("local writer result file is too large to envelope")
            digest.update(block)
        after = os.fstat(source.fileno())
        if size != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("local writer result file changed during reading")
    return {"sha256": digest.hexdigest(), "bytes": size}


def local_result_envelope(
    result: LocalWriterResult,
    *,
    repository_id: str,
    task_id: str,
    run_id: str,
    fence: int,
    packet_digest: str,
    attempt_id: str,
    policy_version: str,
    run_packet_digest: str | None = None,
) -> ResultEnvelopeV2:
    """Build the result envelope of one ``LocalWriter`` run for ``POST /v1/result-admissions``.

    The envelope carries no path and no file content. Its payload holds the digests and sizes of the
    patch and of the report, and the input and result commits. A run whose checks did not pass is
    reported as ``rejected`` without a payload, as the result contract requires. The envelope is
    only a request: admission stays the decision of the service and of the store.

    A run carries two packet digests. The store binds the envelope to the packet of the lease of the
    run (``run_packet_digest``); the payload names the execution packet that the writer ran.
    """
    from .result_contracts import ResultEnvelopeV2

    if result.packet_digest != packet_digest:
        raise ValueError("local writer result belongs to another packet")
    if run_packet_digest is not None and not re.fullmatch(r"[0-9a-f]{64}", run_packet_digest):
        raise ValueError("run packet digest must be a sha256 digest")
    passed = result.status == "checks_passed"
    reason = result.status if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", result.status) else "local_writer_failed"
    root = result.workspace.parent
    if not root.is_absolute() or any(
        path.parent != root or path.name in {"", ".", ".."} for path in (result.patch, result.report)
    ):
        raise ValueError("local writer results must be inside the run directory")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if (info.st_dev, info.st_ino) != result.run_identity:
            raise ValueError("local writer run directory identity changed")
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("local writer result directory is not private")
        report_facts = _file_facts(directory, result.report.name)
        patch_facts = _file_facts(directory, result.patch.name) if passed else None
    finally:
        os.close(directory)
    payload = None
    if passed:
        payload = json.dumps(
            {
                "input_head_sha": result.input_head_sha,
                "packet_digest": packet_digest,
                "patch": patch_facts,
                "report": report_facts,
                "result_head_sha": result.result_head_sha,
                "status": result.status,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    return ResultEnvelopeV2.from_dict(
        {
            "schema_version": 2,
            "channel": "external_cli",
            "content_type": "application/json",
            "outcome": "allow" if passed else "rejected",
            "reason_code": reason,
            "completeness": "complete" if passed else "missing",
            "policy_version": policy_version,
            "sanitized_payload": payload,
            "sanitized_payload_digest": canonical_digest(payload),
            "repository_id": repository_id,
            "task_id": task_id,
            "run_id": run_id,
            "fence": fence,
            "packet_digest": packet_digest if run_packet_digest is None else run_packet_digest,
            "attempt_id": attempt_id,
            "source_operation": LOCAL_WRITER_SOURCE_OPERATION,
            "source_digest": report_facts["sha256"],
        }
    )
