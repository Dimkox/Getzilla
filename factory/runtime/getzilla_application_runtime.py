"""Trusted Linux host runtime adapter. No network/process capability enters staged delivery source."""
import json
import os
import socket
import subprocess
import time

from getzilla_delivery.landing_publication_contracts import PublicationError, digest, member_path, require_digest


class LoopbackApplicationProbe:
    """Independent, bounded HTTP readback of the running process, never follows redirects."""

    def __init__(self, port):
        if type(port) is not int or not 1 <= port <= 65535:
            raise PublicationError('application_probe_port')
        self.port = port

    def read(self):
        try:
            with socket.create_connection(('127.0.0.1', self.port), timeout=5) as connection:
                connection.settimeout(5)
                connection.sendall(b'GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n')
                raw = bytearray()
                while len(raw) <= 73_728:
                    block = connection.recv(min(8192, 73_729 - len(raw)))
                    if not block:
                        break
                    raw.extend(block)
            if len(raw) > 73_728:
                return None
            head, separator, body = bytes(raw).partition(b'\r\n\r\n')
            lines = head.split(b'\r\n')
            if (not separator or len(head) > 8192 or len(body) > 65536
                    or lines[0].split()[:2] not in ([b'HTTP/1.0', b'200'], [b'HTTP/1.1', b'200'])):
                return None
            headers = {}
            for line in lines[1:]:
                name, colon, value = line.partition(b':')
                key = name.lower()
                if not colon or key in headers:
                    return None
                headers[key] = value.strip()
            if b'transfer-encoding' in headers or headers.get(b'content-length') != str(len(body)).encode():
                return None

            def unique(items):
                value = {}
                for name, item in items:
                    if name in value:
                        raise ValueError('duplicate field')
                    value[name] = item
                return value

            value = json.loads(body, object_pairs_hook=unique)
            if (not isinstance(value, dict) or set(value) != {'release_id', 'manifest_digest', 'healthy'}
                    or type(value['healthy']) is not bool):
                return None
            require_digest(value['release_id'])
            require_digest(value['manifest_digest'])
            return value
        except (OSError, ValueError, PublicationError, RecursionError):
            return None


class SystemdApplicationRuntime:
    """One transient user service for one private target; no PID-file signaling or global restart."""

    def __init__(self, *, port, entrypoint='app.py'):
        self.probe = LoopbackApplicationProbe(port)
        member_path(entrypoint)
        if not entrypoint.endswith('.py'):
            raise PublicationError('application_entrypoint')
        self.entrypoint = entrypoint
        self.profile_digest = digest('application-systemd-profile', {'port': port, 'entrypoint': entrypoint})

    @staticmethod
    def _unit(target):
        return 'getzilla-l5-app-' + require_digest(target)[:24] + '.service'

    @staticmethod
    def _description(target):
        return 'Getzilla L5 isolated application ' + require_digest(target)

    @staticmethod
    def _command(argv, timeout):
        uid = os.geteuid()
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'XDG_RUNTIME_DIR': f'/run/user/{uid}',
               'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus'}
        try:
            return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=timeout, check=False)
        except subprocess.SubprocessError as exc:
            raise PublicationError('application_runtime_command_unknown') from exc

    def _observe_unit(self, target):
        unit = self._unit(target)
        fields = ('Id', 'Description', 'Transient', 'LoadState', 'ActiveState', 'SubState', 'MainPID')
        result = self._command(['/usr/bin/systemctl', '--user', 'show',
                                *(f'--property={name}' for name in fields), unit], 10)
        rows = [line.partition('=') for line in result.stdout.splitlines()]
        if (len(rows) != len({name for name, _, _ in rows}) or len(result.stdout) > 16_384):
            raise PublicationError('application_runtime_observation')
        facts = {name: value for name, separator, value in rows if separator == '='}
        if facts.get('LoadState') == 'not-found':
            return None
        if (result.returncode != 0 or set(facts) != set(fields) or facts['Id'] != unit
                or facts['Description'] != self._description(target) or facts['Transient'] != 'yes'):
            raise PublicationError('application_runtime_identity')
        return facts

    def stop(self, target):
        # Stop only the independently observed transient unit created for this target.
        if self._observe_unit(target) is not None:
            result = self._command(['/usr/bin/systemctl', '--user', 'stop', self._unit(target)], 20)
            if result.returncode != 0:
                raise PublicationError('application_runtime_stop')
            deadline = time.monotonic() + 10
            while self._observe_unit(target) is not None:
                if time.monotonic() >= deadline:
                    raise PublicationError('application_runtime_stopping')
                time.sleep(0.1)

    def start(self, root, target, request):
        if request.target_digest != target:
            raise PublicationError('application_runtime_identity')
        release = root / 'releases' / request.release['artifact_sha256']
        entrypoint = release / self.entrypoint
        if (entrypoint.resolve(strict=True) != entrypoint or not entrypoint.is_file()
                or (root / 'current').resolve(strict=True) != release):
            raise PublicationError('application_runtime_entrypoint')
        self.stop(target)
        if self.probe.read() is not None:
            raise PublicationError('application_runtime_port_busy')
        # env -i prevents ambient user-manager credentials from reaching the installed application.
        arguments = ['/usr/bin/systemd-run', '--user', '--quiet', '--collect',
                     '--unit=' + self._unit(target), '--description=' + self._description(target),
                     '--property=Type=exec', '--property=NoNewPrivileges=yes', '--property=UMask=0077',
                     '--property=KillMode=control-group', '--property=TimeoutStopSec=10s',
                     '--property=WorkingDirectory=' + str(release), '--', '/usr/bin/env', '-i',
                     'PATH=/usr/bin:/bin', 'HOME=' + str(root / 'data'), 'APP_DATA=' + str(root / 'data'),
                     'APP_CONFIG=' + str(root / 'config'), 'APP_RELEASE=' + request.release['artifact_sha256'],
                     'APP_MANIFEST=' + request.manifest_digest, 'APP_PORT=' + str(self.probe.port),
                     '/usr/bin/python3', '-IB', str(entrypoint)]
        result = self._command(arguments, 20)
        if result.returncode != 0:
            raise PublicationError('application_runtime_start')
        desired = {'release_id': request.release['artifact_sha256'], 'manifest_digest': request.manifest_digest}
        deadline = time.monotonic() + 15
        while not self.observe(target, desired):
            if time.monotonic() >= deadline:
                raise TimeoutError('application_runtime_readback_timeout')
            time.sleep(0.1)

    def observe(self, target, desired):
        try:
            facts = self._observe_unit(target)
            if (not facts or facts['ActiveState'] != 'active' or facts['SubState'] != 'running'
                    or not facts['MainPID'].isdigit() or int(facts['MainPID']) <= 1):
                return False
            process = self.probe.read()
            return (process is not None and process['healthy'] is True
                    and {name: process[name] for name in desired} == desired
                    and self._observe_unit(target) == facts)
        except (OSError, ValueError, PublicationError, subprocess.SubprocessError):
            return False

