"""Anonymous public metadata; unavailable never authorizes a narrower review.

This local observation is not external merge authority. POSIX workers bound one
attempt; Windows and failed observations have no alternate transport or retry.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import selectors
import signal
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

import getzilla


class MetadataUnavailable(ValueError):
    """The bounded anonymous observation cannot provide usable metadata."""


def _check_time(deadline):
    if time.monotonic() >= deadline:
        raise MetadataUnavailable('metadata-deadline')


_SOURCE_CI_OPERATIONS = frozenset({
    'source_workflow_blob', 'source_workflow_runs', 'source_run', 'source_attempt',
    'source_jobs', 'source_suite', 'source_check',
})


def _source_ci_suffix(operation, argument):
    def identifier(value):
        return type(value) is int and 0 < value <= 9223372036854775807

    def sha(value):
        return type(value) is str and re.fullmatch(r'[0-9a-f]{40}', value) is not None

    if operation == 'source_workflow_blob' and type(argument) is dict and set(argument) == {'path', 'sha'}:
        path = argument['path']
        if (type(path) is str and re.fullmatch(r'\.github/workflows/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.ya?ml', path)
                and sha(argument['sha'])):
            return f"/contents/{path}?ref={argument['sha']}"
    elif operation == 'source_workflow_runs' and type(argument) is dict and set(argument) == {'workflow', 'sha'}:
        if identifier(argument['workflow']) and sha(argument['sha']):
            return (f"/actions/workflows/{argument['workflow']}/runs?branch=main&event=push"
                    f"&head_sha={argument['sha']}&per_page=100&page=1")
    elif operation in ('source_run', 'source_suite', 'source_check') and identifier(argument):
        prefix = {'source_run': '/actions/runs/', 'source_suite': '/check-suites/', 'source_check': '/check-runs/'}[operation]
        return prefix + str(argument)
    elif operation in ('source_attempt', 'source_jobs') and type(argument) is dict and set(argument) == {'run', 'attempt'}:
        if identifier(argument['run']) and identifier(argument['attempt']):
            path = f"/actions/runs/{argument['run']}/attempts/{argument['attempt']}"
            return path if operation == 'source_attempt' else path + '/jobs?per_page=100&page=1'
    raise MetadataUnavailable('metadata-operation')


def _url(repository, operation, argument):
    if (type(repository) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}', repository)
            or any(part in {'.', '..'} for part in repository.split('/'))):
        raise MetadataUnavailable('repository-scope')
    if operation == 'repository' and argument is None:
        suffix = ''
    elif operation == 'pull' and type(argument) is int and 0 < argument <= 9223372036854775807:
        suffix = '/pulls/' + str(argument)
    elif operation == 'commit' and type(argument) is str and re.fullmatch(r'[0-9a-f]{40}', argument):
        suffix = '/git/commits/' + argument
    elif operation in {'tag_ref', 'release'} and type(argument) is str and re.fullmatch(r'v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}', argument):
        suffix = ('/git/ref/tags/' if operation == 'tag_ref' else '/releases/tags/') + argument
    elif (repository == 'Dimkox/Getzilla' and operation == 'source_tag_absence'
          and type(argument) is str and re.fullmatch(r'v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}', argument)):
        suffix = '/git/ref/tags/' + argument
    elif operation == 'tag_object' and type(argument) is str and re.fullmatch(r'[0-9a-f]{40}', argument):
        suffix = '/git/tags/' + argument
    elif operation == 'release_asset' and type(argument) is int and 0 < argument <= 9223372036854775807:
        suffix = '/releases/assets/' + str(argument)
    elif repository == 'Dimkox/Getzilla' and operation in _SOURCE_CI_OPERATIONS:
        suffix = _source_ci_suffix(operation, argument)
    else:
        raise MetadataUnavailable('metadata-operation')
    return 'https://api.github.com/repos/' + repository + suffix


def _json(raw, maximum=1048576):
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise MetadataUnavailable('json-size')
    try:
        text = raw.decode('utf-8', 'strict')
        depth, quoted, escaped = 0, False, False
        for char in text:
            if quoted:
                if escaped:
                    escaped = False
                elif char == '\\':
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in '[{':
                depth += 1
                if depth > 24:
                    raise MetadataUnavailable('json-depth')
            elif char in ']}':
                depth -= 1
        def pairs(items):
            value = {}
            for key, entry in items:
                if key in value:
                    raise MetadataUnavailable('json-duplicate-key')
                value[key] = entry
            return value
        def constant(_):
            raise MetadataUnavailable('json-nonfinite')
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
        if type(value) is not dict:
            raise MetadataUnavailable('json-object-required')
        stack, count = [(value, 0)], 0
        while stack:
            item, level = stack.pop()
            count += 1
            if count > 32768 or level > 24:
                raise MetadataUnavailable('json-complexity')
            if type(item) in (dict, list):
                if len(item) > 4096:
                    raise MetadataUnavailable('json-members')
                stack.extend((entry, level + 1) for entry in item)
                if type(item) is dict:
                    stack.extend((entry, level + 1) for entry in item.values())
            elif type(item) is str:
                if len(item) > 65536:
                    raise MetadataUnavailable('json-string')
                item.encode('utf-8', 'strict')
            elif type(item) is float or type(item) is int and abs(item) > 9223372036854775807:
                raise MetadataUnavailable('json-number')
        return value
    except MetadataUnavailable:
        raise
    except (UnicodeError, ValueError, RecursionError, OverflowError) as exc:
        raise MetadataUnavailable('invalid-json') from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise MetadataUnavailable('redirect-refused')


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                       urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def _read_response(opener, url, deadline, maximum):
    """The owned parent also bounds blocking DNS, TLS, headers and EOF."""
    _check_time(deadline)
    request = urllib.request.Request(url, method='GET', headers={
        'Accept': 'application/vnd.github+json', 'Accept-Encoding': 'identity',
        'User-Agent': 'Getzilla-metadata', 'X-GitHub-Api-Version': '2022-11-28'})
    encoded = _read_raw_response(opener, request, deadline, maximum)
    _json(encoded, maximum)
    _check_time(deadline)
    return encoded


def _read_tag_presence(opener, url, deadline, maximum):
    """Only this fixed source operation can preserve an authenticated TLS 404.

    All other HTTP errors and unknown provider responses remain unavailable.
    No error body is read, and redirects are refused by the existing opener.
    """
    try:
        return 200, _read_response(opener, url, deadline, maximum)
    except urllib.error.HTTPError as error:
        with error:
            _check_time(deadline)
            request_id = error.headers.get('X-GitHub-Request-Id', '')
            remaining = error.headers.get('X-RateLimit-Remaining', '')
            if (error.code != 404 or error.geturl() != url
                    or not re.fullmatch(r'[A-Fa-f0-9:]{5,128}', request_id)
                    or not re.fullmatch(r'[1-9][0-9]{0,8}', remaining)
                    or error.headers.get('Retry-After') is not None):
                raise MetadataUnavailable('tag-absence-unavailable') from None
            return 404, b''


def _read_raw_response(opener, request, deadline, maximum):
    # Both closed workers construct their own fixed request. This only bounds
    # raw response I/O; it cannot select a destination or credentials.
    _check_time(deadline)
    with opener.open(request, timeout=min(5, deadline - time.monotonic())) as response:
        _check_time(deadline)
        if response.status != 200:
            raise MetadataUnavailable('provider-status')
        if response.headers.get('Content-Encoding', 'identity').lower() != 'identity':
            raise MetadataUnavailable('response-encoding')
        declared = response.headers.get('Content-Length')
        if declared is not None and (not re.fullmatch(r'[0-9]{1,7}', declared) or not 0 < int(declared) <= maximum):
            raise MetadataUnavailable('response-length')
        blocks, length = [], 0
        while True:
            _check_time(deadline)
            sock = getattr(getattr(getattr(response, 'fp', None), 'raw', None), '_sock', None)
            if sock is not None:
                sock.settimeout(min(5, deadline - time.monotonic()))
            block = response.read(min(65536, maximum - length + 1))
            _check_time(deadline)
            if type(block) is not bytes:
                raise MetadataUnavailable('response-type')
            length += len(block)
            if length > maximum:
                raise MetadataUnavailable('response-size')
            if not block:
                break
            blocks.append(block)
        if declared is not None and int(declared) != length:
            raise MetadataUnavailable('response-length')
        return b''.join(blocks)


def _command():
    # The package initializer is physical in both file and lean ZIP installs.
    # macOS 26 adds __CF_USER_TEXT_ENCODING to a started process. The worker owns a closed environment,
    # so the worker itself removes the variable before it loads any code.
    bootstrap = ('import os;os.environ.pop("__CF_USER_TEXT_ENCODING",None);'
                 'import sys;sys.path.insert(0,sys.argv.pop(1));'
                 'from getzilla.github_metadata import _worker_main;raise SystemExit(_worker_main())')
    return [sys.executable, '-I', '-S', '-B', '-c', bootstrap, str(Path(getzilla.__file__).resolve().parents[1])]


def _review_command():
    bootstrap = ('import os;os.environ.pop("__CF_USER_TEXT_ENCODING",None);'
                 'import sys;sys.path.insert(0,sys.argv.pop(1));'
                 'from getzilla.github_metadata import _review_worker_main;raise SystemExit(_review_worker_main())')
    return [sys.executable, '-I', '-S', '-B', '-c', bootstrap, str(Path(getzilla.__file__).resolve().parents[1])]


def _run_review_owned(payload, deadline):
    return _run_owned(payload, deadline, review_worker=True)


def _run_owned(payload, deadline, *, review_worker=False):
    """Signal only the owned unreaped group; cleanup uses this same deadline."""
    if (type(review_worker) is not bool or os.name != 'posix' or not all(hasattr(os, name) for name in ('killpg', 'set_blocking'))
            or len(payload) > 65536 or deadline - time.monotonic() <= 0.2):
        raise MetadataUnavailable('worker-boundary-unavailable')
    proc, streams = None, []
    output, error = bytearray(), bytearray()
    try:
        proc = subprocess.Popen(_review_command() if review_worker else _command(),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, env={'PATH': os.defpath, 'LANG': 'C.UTF-8'})
        streams = [proc.stdin, proc.stdout, proc.stderr]
        work_deadline = deadline - 0.15
        with selectors.DefaultSelector() as selector:
            for stream, name, events in ((proc.stdin, 'input', selectors.EVENT_WRITE),
                                         (proc.stdout, 'output', selectors.EVENT_READ),
                                         (proc.stderr, 'error', selectors.EVENT_READ)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, events, name)
            sent = 0
            while selector.get_map():
                _check_time(work_deadline)
                for key, _ in selector.select(max(0, work_deadline - time.monotonic())):
                    stream, name = key.fileobj, key.data
                    try:
                        if name == 'input':
                            sent += os.write(stream.fileno(), payload[sent:sent + 65536])
                            if sent == len(payload):
                                selector.unregister(stream)
                                stream.close()
                        else:
                            data = os.read(stream.fileno(), 65536)
                            target, maximum = (output, 1048576 + 8) if name == 'output' else (error, 256)
                            if len(target) + len(data) > maximum:
                                raise MetadataUnavailable('worker-output-limit')
                            target.extend(data)
                            if not data:
                                selector.unregister(stream)
                    except BlockingIOError:
                        continue
            _check_time(work_deadline)
            code = proc.wait(timeout=max(0, work_deadline - time.monotonic()))
            if code != 0 or error:
                raise MetadataUnavailable('provider-worker-refused')
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MetadataUnavailable('provider-worker-unavailable') from exc
    finally:
        cleanup_error = None
        if proc is not None and proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError as exc:
                cleanup_error = exc
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except (OSError, subprocess.TimeoutExpired) as exc:
                cleanup_error = exc
        for stream in streams:
            try:
                stream.close()
            except OSError as exc:
                cleanup_error = exc
        if cleanup_error is not None:
            raise MetadataUnavailable('worker-cleanup-uncertain') from cleanup_error
    _check_time(deadline)
    return bytes(output)


def _decode_request(raw):
    request = _json(raw, 65536)
    if (set(request) != {'repository', 'operation', 'argument', 'remaining_ns', 'maximum'}
            or type(request['remaining_ns']) is not int or not 0 < request['remaining_ns'] <= 5000000000
            or type(request['maximum']) is not int or not 0 < request['maximum'] <= 1048576):
        raise MetadataUnavailable('worker-input')
    return (_url(request['repository'], request['operation'], request['argument']),
            request['remaining_ns'] / 1000000000, request['maximum'])


def _worker_main():
    try:
        raw = sys.stdin.buffer.read(65537)
        url, remaining, maximum = _decode_request(raw)
        operation = _json(raw, 65536)['operation']
        def no_children(event, args):
            if event in {'subprocess.Popen', 'os.fork', 'os.forkpty', 'os.posix_spawn', 'os.posix_spawnp', 'os.system'}:
                raise MetadataUnavailable('worker-descendant-refused')
        sys.addaudithook(no_children)
        deadline = time.monotonic() + remaining
        if operation == 'source_tag_absence':
            status, encoded = _read_tag_presence(_opener(), url, deadline, maximum)
        else:
            status, encoded = 200, _read_response(_opener(), url, deadline, maximum)
        _check_time(deadline)
        sys.stdout.buffer.write(struct.pack('!II', status, len(encoded)) + encoded)
        sys.stdout.buffer.flush()
        return 0
    except Exception:
        sys.stderr.write('metadata-worker-refused\n')
        return 1


class AnonymousGitHubMetadata:
    """One attempt: 20 seconds total, 5 per GET, 14 GETs and 4 MiB of bodies.

    First failure ends the attempt. No caller URL, opener, headers or retries.
    """
    def __init__(self, repository):
        _url(repository, 'repository', None)
        self._repository, self._deadline = repository, time.monotonic() + 20
        self._calls = self._bytes = 0
        self._failed = False

    def repository(self):
        return self._request('repository', None)

    def pull(self, number):
        return self._request('pull', number)

    def commit(self, exact_sha):
        return self._request('commit', exact_sha)

    def tag_ref(self, tag):
        return self._request('tag_ref', tag)

    def source_tag_absent(self, tag):
        # True is possible only from the actual dedicated 404 worker frame.
        # A normal 200 (including an unexpected body) can never mean absence.
        return self._request('source_tag_absence', tag) is True

    def tag_object(self, exact_sha):
        return self._request('tag_object', exact_sha)

    def release(self, tag):
        return self._request('release', tag)

    def release_asset(self, asset_id):
        return self._request('release_asset', asset_id)

    def source_workflow_blob(self, path, exact_sha):
        return self._request('source_workflow_blob', {'path': path, 'sha': exact_sha})

    def source_workflow_runs(self, workflow_id, exact_sha):
        return self._request('source_workflow_runs', {'workflow': workflow_id, 'sha': exact_sha})

    def source_run(self, run_id):
        return self._request('source_run', run_id)

    def source_attempt(self, run_id, attempt):
        return self._request('source_attempt', {'run': run_id, 'attempt': attempt})

    def source_jobs(self, run_id, attempt):
        return self._request('source_jobs', {'run': run_id, 'attempt': attempt})

    def source_suite(self, suite_id):
        return self._request('source_suite', suite_id)

    def source_check(self, check_id):
        return self._request('source_check', check_id)

    def _request(self, operation, argument):
        if self._failed:
            raise MetadataUnavailable('metadata-attempt-ended')
        self._failed = True
        _url(self._repository, operation, argument)
        started = time.monotonic()
        deadline = min(self._deadline, started + 5)
        _check_time(deadline)
        maximum = min(1048576, 4194304 - self._bytes)
        if self._calls >= 14 or maximum <= 0:
            raise MetadataUnavailable('metadata-budget')
        self._calls += 1
        payload = json.dumps({'repository': self._repository, 'operation': operation, 'argument': argument,
                              'remaining_ns': int((deadline - started) * 1000000000), 'maximum': maximum}).encode('ascii')
        output = _run_owned(payload, deadline)
        _check_time(deadline)
        if len(output) < 8:
            raise MetadataUnavailable('worker-framing')
        status, length = struct.unpack('!II', output[:8])
        if operation == 'source_tag_absence' and status == 404 and length == 0 and len(output) == 8:
            self._failed = False
            return True
        if status != 200 or not 0 < length <= maximum or length != len(output) - 8:
            raise MetadataUnavailable('worker-framing')
        self._bytes += length
        value = _json(output[8:], maximum)
        _check_time(deadline)
        self._failed = False
        return value


# Separately composed authenticated review worker, not part of anonymous metadata.
_REVIEW_REPOSITORY = "Dimkox/Getzilla"
_REVIEW_QUERY = """
query($number: Int!, $cursor: String) {
  repository(owner: "Dimkox", name: "Getzilla") {
    databaseId nameWithOwner
    pullRequest(number: $number) {
      number headRefOid
      reviewThreads(first: 100, after: $cursor) {
        nodes { id isResolved }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""


def valid_review_cursor(value):
    return value is None or (type(value) is str and 0 < len(value) <= 512
                             and all(32 < ord(char) < 127 for char in value))


def valid_review_credential(value):
    return type(value) is str and 0 < len(value) <= 4096 and all(32 < ord(char) < 127 for char in value)


def review_request_spec(request):
    if (type(request) is not dict or set(request) != {
            "operation", "number", "page", "cursor", "credential", "remaining_ns", "maximum"}
            or type(request["number"]) is not int or not 1 <= request["number"] <= 2**31 - 1
            or not valid_review_credential(request["credential"])
            or type(request["remaining_ns"]) is not int or not 0 < request["remaining_ns"] <= 5_000_000_000
            or type(request["maximum"]) is not int or not 0 < request["maximum"] <= 1048576):
        raise ValueError("review_worker_scope")
    number, page, cursor = request["number"], request["page"], request["cursor"]
    if request["operation"] == "comments" and type(page) is int and 1 <= page <= 19 and cursor is None:
        method, url, body = ("GET", f"https://api.github.com/repos/{_REVIEW_REPOSITORY}/issues/{number}/comments"
                             f"?per_page=100&page={page}", None)
    elif request["operation"] == "threads" and page is None and valid_review_cursor(cursor):
        method, url = "POST", "https://api.github.com/graphql"
        body = json.dumps({"query": _REVIEW_QUERY, "variables": {"number": number, "cursor": cursor}},
                          separators=(",", ":")).encode("utf-8")
    else:
        raise ValueError("review_worker_scope")
    headers = {"Accept": "application/vnd.github+json", "Content-Type": "application/json",
               "Authorization": "Bearer " + request["credential"], "User-Agent": "Getzilla-release-review",
               "X-GitHub-Api-Version": "2022-11-28"}
    return method, url, body, headers


def _review_worker_main():
    try:
        request = _json(sys.stdin.buffer.read(65537), 65536)
        method, url, body, headers = review_request_spec(request)

        def no_children(event, args):
            if event in {"subprocess.Popen", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "os.system"}:
                raise ValueError("review_worker_descendant_refused")

        sys.addaudithook(no_children)
        deadline = time.monotonic() + request["remaining_ns"] / 1_000_000_000
        headers["Accept-Encoding"] = "identity"
        raw = _read_raw_response(_opener(), urllib.request.Request(url, data=body, headers=headers, method=method),
                                 deadline, request["maximum"])
        if request["operation"] == "comments":
            wrapper = _json(b'{"rows":' + raw + b'}', request["maximum"] + 9)
            if set(wrapper) != {"rows"} or type(wrapper["rows"]) is not list:
                raise MetadataUnavailable("review-worker-response")
        else:
            _json(raw, request["maximum"])
        _check_time(deadline)
        sys.stdout.buffer.write(struct.pack("!II", 200, len(raw)) + raw)
        sys.stdout.buffer.flush()
        return 0
    except Exception:
        sys.stderr.write("release-review-worker-refused\n")
        return 1
