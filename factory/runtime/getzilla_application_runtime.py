"""Trusted Linux host runtime adapter. No network/process capability enters staged delivery source."""
import base64
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import time

from getzilla_delivery.landing_publication_contracts import PublicationError, digest, member_path, require_digest


# -I omits the script directory. Add only the authenticated entrypoint's
# directory inside the read-only mount, keeping the ambient import paths out.
_RUN_APPLICATION = """import os, runpy, sys
sys.argv.pop(0)
sys.path.append(os.path.dirname(sys.argv[0]))
runpy.run_path(sys.argv[0], run_name="__main__")
"""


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
            return self.parse(bytes(raw))
        except (OSError, ValueError, PublicationError, RecursionError):
            return None

    @staticmethod
    def parse(raw):
        try:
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
        self.profile_digest = digest('application-systemd-profile', {'port': port, 'entrypoint': entrypoint,
                                     'confinement': 'bwrap-private-network-v1'})

    @staticmethod
    def _unit(target):
        return 'getzilla-l5-app-' + require_digest(target)[:24] + '.service'

    @staticmethod
    def _description(target):
        return 'Getzilla L5 isolated application ' + require_digest(target)

    @staticmethod
    def _command(argv, timeout, *, pass_fds=()):
        uid = os.geteuid()
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'XDG_RUNTIME_DIR': f'/run/user/{uid}',
               'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus'}
        try:
            return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=timeout, check=False, pass_fds=pass_fds)
        except subprocess.SubprocessError as exc:
            raise PublicationError('application_runtime_command_unknown') from exc

    def _observe_unit(self, target):
        unit = self._unit(target)
        fields = ('Id', 'Description', 'Transient', 'LoadState', 'ActiveState', 'SubState', 'MainPID', 'ControlGroup')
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
        for mount in (release, root / 'data', root / 'config'):
            info = mount.lstat()
            if (mount.resolve(strict=True) != mount or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid() or info.st_mode & 0o022):
                raise PublicationError('application_runtime_mount_custody')
        self.stop(target)
        # Fail closed: no host paths except the runtime and exact application mounts.
        # Unshare the network as well; the health observer enters only the independently
        # verified namespace of the unit-owned listening process. No host port is exposed.
        arguments = ['/usr/bin/systemd-run', '--user', '--quiet', '--collect',
                     '--unit=' + self._unit(target), '--description=' + self._description(target),
                     '--property=Type=exec', '--property=NoNewPrivileges=yes', '--property=UMask=0077',
                     '--property=KillMode=control-group', '--property=TimeoutStopSec=10s',
                     '--property=WorkingDirectory=/', '--', '/usr/bin/env', '-i',
                     '/usr/bin/bwrap', '--unshare-all', '--unshare-user', '--disable-userns',
                     '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
                     '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib',
                     '--ro-bind', '/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc',
                     '--tmpfs', '/tmp', '--ro-bind', str(release), '/app',  # nosec B108: private sandbox tmpfs
                     '--bind', str(root / 'data'), '/data', '--ro-bind', str(root / 'config'), '/config',
                     '--chdir', '/app', '--setenv', 'PATH', '/usr/bin:/bin',
                     '--setenv', 'HOME', '/data', '--setenv', 'APP_DATA', '/data',
                     '--setenv', 'APP_CONFIG', '/config', '--setenv', 'APP_RELEASE', request.release['artifact_sha256'],
                     '--setenv', 'APP_MANIFEST', request.manifest_digest, '--setenv', 'APP_PORT', str(self.probe.port),
                     '--', '/usr/bin/python3', '-IB', '-c', _RUN_APPLICATION, '/app/' + self.entrypoint]
        result = self._command(arguments, 20)
        if result.returncode != 0:
            raise PublicationError('application_runtime_start')
        desired = {'release_id': request.release['artifact_sha256'], 'manifest_digest': request.manifest_digest}
        deadline = time.monotonic() + 15
        while not self.observe(target, desired):
            if time.monotonic() >= deadline:
                raise TimeoutError('application_runtime_readback_timeout')
            time.sleep(0.1)

    def _listener(self, target, facts, *, proc_root=Path('/proc'), cgroup_root=Path('/sys/fs/cgroup')):
        """Find the sole IPv4 loopback listener owned by the exact unit cgroup.

        Cgroup v2 plus proc namespace/fd identity are required. A host socket or
        other cgroup cannot be used even if it returns the desired JSON.
        """
        group = facts['ControlGroup']
        path = Path(group)
        if (not path.is_absolute() or '..' in path.parts or path.name != self._unit(target)):
            return None
        cgroup = cgroup_root / group.lstrip('/')
        pids = (cgroup / 'cgroup.procs').read_text(encoding='ascii').splitlines()
        if len(pids) > 1024 or facts['MainPID'] not in pids:
            return None
        host_namespace = os.readlink(proc_root / 'self/ns/net')
        listeners = []
        for pid in pids:
            if not pid.isascii() or not pid.isdigit() or int(pid) <= 1:
                return None
            process = proc_root / pid
            if (process / 'cgroup').read_text(encoding='ascii').splitlines() != ['0::' + group]:
                return None
            namespace = os.readlink(process / 'ns/net')
            if namespace == host_namespace:
                continue
            # A network namespace's TCP table may contain other processes' sockets.
            # Require the actual listening inode to be among this cgroup member's fds.
            sockets = {os.readlink(fd) for fd in (process / 'fd').iterdir()}
            rows = (process / 'net/tcp').read_text(encoding='ascii').splitlines()[1:]
            for row in rows:
                columns = row.split()
                if (len(columns) >= 10 and columns[3] == '0A'
                        and columns[1] in (f'0100007F:{self.probe.port:04X}', f'00000000:{self.probe.port:04X}')
                        and f'socket:[{columns[9]}]' in sockets):
                    listeners.append((pid, namespace, columns[9], (process / 'stat').read_text().rsplit(')', 1)[1].split()[19]))
        # Multiple listening owners or socket replacement is ambiguous.
        return listeners[0] if len(listeners) == 1 else None

    def _namespace_health(self, listener):
        # This trusted helper performs only the bounded loopback read in the
        # observed user/network namespaces. It does not import application code.
        script = """import base64, socket, sys, time
port = int(sys.argv[1])
end = time.monotonic() + 5
with socket.create_connection(('127.0.0.1', port), timeout=5) as conn:
    conn.sendall(b'GET /health HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nAccept: application/json\\r\\nConnection: close\\r\\n\\r\\n')
    out = bytearray()
    while len(out) <= 73728:
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        conn.settimeout(left)
        block = conn.recv(min(8192, 73729 - len(out)))
        if not block:
            break
        out.extend(block)
    if len(out) > 73728:
        raise ValueError()
print(base64.b64encode(out).decode('ascii'))
"""
        # Bubblewrap's --disable-userns leaves the application in a nested
        # user namespace that does not own its network namespace. The Linux
        # nsfs NS_GET_USERNS ioctl gives the actual owning namespace. Pin both
        # descriptors and preserve credentials (no setgroups/setuid, no sudo).
        # Never enter the host's network or user namespace, or a replaced PID's
        # network namespace. The trusted helper joins only the isolated network.
        network = owner = None
        try:
            network = os.open('/proc/' + listener[0] + '/ns/net', os.O_RDONLY | os.O_CLOEXEC)
            observed_namespace = f'net:[{os.fstat(network).st_ino}]'
            if observed_namespace != listener[1] or observed_namespace == os.readlink('/proc/self/ns/net'):
                return None
            owner = fcntl.ioctl(network, 0xB701)  # NS_GET_USERNS (linux/nsfs.h)
            if f'user:[{os.fstat(owner).st_ino}]' == os.readlink('/proc/self/ns/user'):
                return None
            result = self._command(['/usr/bin/nsenter', '--preserve-credentials',
                                    f'--user=/proc/self/fd/{owner}', f'--net=/proc/self/fd/{network}', '--',
                                    '/usr/bin/python3', '-IB', '-c', script, str(self.probe.port)], 8,
                                   pass_fds=(network, owner))
            if result.returncode != 0 or len(result.stdout) > 98306:
                return None
            return self.probe.parse(base64.b64decode(result.stdout.strip(), validate=True))
        finally:
            for descriptor in (owner, network):
                if descriptor is not None:
                    os.close(descriptor)

    def observe(self, target, desired):
        try:
            facts = self._observe_unit(target)
            if (not facts or facts['ActiveState'] != 'active' or facts['SubState'] != 'running'
                    or not facts['MainPID'].isdigit() or int(facts['MainPID']) <= 1):
                return False
            listener = self._listener(target, facts)
            if listener is None:
                return False
            process = self._namespace_health(listener)
            return (process is not None and process['healthy'] is True
                    and {name: process[name] for name in desired} == desired
                    and self._observe_unit(target) == facts and self._listener(target, facts) == listener)
        except (OSError, ValueError, KeyError, IndexError, PublicationError, subprocess.SubprocessError):
            return False
