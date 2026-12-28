"""Security regression tests for the Linux application runtime's host boundary."""
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from factory.runtime.getzilla_application_runtime import SystemdApplicationRuntime

from getzilla_delivery.landing_publication_contracts import PublicationError


class ApplicationRuntimeSecurityTests(TestCase):
    def setUp(self):
        self.runtime = SystemdApplicationRuntime(port=18121)
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.target = 'a' * 64
        self.release = 'b' * 64
        self.manifest = 'c' * 64
        release = self.root / 'releases' / self.release
        release.mkdir(parents=True)
        (release / 'app.py').touch()
        (self.root / 'current').symlink_to(release)
        (self.root / 'data').mkdir()
        (self.root / 'config').mkdir()
        self.request = SimpleNamespace(target_digest=self.target, release={'artifact_sha256': self.release},
                                       manifest_digest=self.manifest)

    def test_application_starts_in_closed_filesystem_and_network_namespace(self):
        with patch.object(self.runtime, 'stop'), patch.object(self.runtime.probe, 'read', return_value=None), \
                patch.object(self.runtime, 'observe', return_value=True), \
                patch.object(self.runtime, '_command', return_value=SimpleNamespace(returncode=0)) as command:
            self.runtime.start(self.root, self.target, self.request)
        argv = command.call_args.args[0]
        self.assertIn('/usr/bin/bwrap', argv)
        self.assertIn('--unshare-all', argv)
        self.assertIn('--unshare-user', argv)
        self.assertIn('--disable-userns', argv)
        self.assertNotIn('--share-net', argv)
        mounts = [tuple(argv[i:i+3]) for i, value in enumerate(argv) if value in ('--bind', '--ro-bind')]
        self.assertIn(('--ro-bind', str(self.root / 'releases' / self.release), '/app'), mounts)
        self.assertIn(('--bind', str(self.root / 'data'), '/data'), mounts)
        self.assertNotIn(('--bind', str(self.root), str(self.root)), mounts)
        self.assertNotIn(('--ro-bind', '/', '/'), mounts)
        self.assertIn('/app/app.py', argv)

    def test_isolated_python_imports_release_sibling_without_ambient_paths(self):
        release = self.root / 'releases' / self.release
        (release / 'helper.py').write_text('VALUE = "release"\n')
        (release / 'app.py').write_text(
            'import os, sys, helper\n'
            'assert sys.flags.isolated and sys.flags.dont_write_bytecode\n'
            'assert os.getcwd() not in sys.path and "" not in sys.path\n'
            'assert os.environ["PYTHONPATH"] not in sys.path\n'
            'assert __name__ == "__main__" and sys.argv == [__file__]\n'
            'print(helper.VALUE)\n'
        )
        (self.root / 'helper.py').write_text('VALUE = "cwd"\n')
        (self.root / 'data/helper.py').write_text('VALUE = "environment"\n')
        with (patch.object(self.runtime, 'stop'), patch.object(self.runtime, 'observe', return_value=True),
              patch.object(self.runtime, '_command', return_value=SimpleNamespace(returncode=0)) as command):
            self.runtime.start(self.root, self.target, self.request)
        argv = command.call_args.args[0]
        # Exercise the actual interpreter command, relocating the read-only mount for this fixture.
        python = argv[argv.index('/usr/bin/python3'):]
        self.assertEqual(python[-1], '/app/app.py')
        python[-1] = str(release / 'app.py')
        result = subprocess.run(python, cwd=self.root, env={'PYTHONPATH': str(self.root / 'data')},
                                timeout=10, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'release')

    def test_matching_unrelated_host_port_cannot_prove_unit_health(self):
        facts = {'ActiveState': 'active', 'SubState': 'running', 'MainPID': '123',
                 'ControlGroup': '/user.slice/example/getzilla-l5-app-' + self.target[:24] + '.service'}
        health = {'release_id': self.release, 'manifest_digest': self.manifest, 'healthy': True}
        with patch.object(self.runtime, '_observe_unit', return_value=facts), \
                patch.object(self.runtime.probe, 'read', return_value=health):
            self.assertFalse(self.runtime.observe(self.target, {k: v for k, v in health.items() if k != 'healthy'}))

    def test_listener_must_be_owned_by_exact_unit_in_private_namespace(self):
        proc = self.root / 'proc'
        cgroups = self.root / 'cgroups'
        group = '/user.slice/' + self.runtime._unit(self.target)
        facts = {'MainPID': '123', 'ControlGroup': group}
        member = cgroups / group.lstrip('/')
        member.mkdir(parents=True)
        (member / 'cgroup.procs').write_text('123\n')
        (proc / 'self/ns').mkdir(parents=True)
        (proc / 'self/ns/net').symlink_to('net:[1]')
        pid = proc / '123'
        (pid / 'ns').mkdir(parents=True)
        (pid / 'fd').mkdir()
        (pid / 'net').mkdir()
        (pid / 'cgroup').write_text('0::' + group + '\n')
        (pid / 'ns/net').symlink_to('net:[2]')
        (pid / 'fd/3').symlink_to('socket:[12345]')
        (pid / 'stat').write_text('123 (python3) ' + ' '.join(['0'] * 19 + ['42']))
        (pid / 'net/tcp').write_text('header\n' + f'0: 0100007F:{self.runtime.probe.port:04X} 0 0A 0 0 0 0 0 12345\n')
        def observe():
            return self.runtime._listener(self.target, facts, proc_root=proc, cgroup_root=cgroups)
        self.assertEqual(observe(), ('123', 'net:[2]', '12345', '42'))
        (pid / 'fd/3').unlink()
        (pid / 'fd/3').symlink_to('socket:[54321]')
        self.assertIsNone(observe())
        (pid / 'fd/3').unlink()
        (pid / 'fd/3').symlink_to('socket:[12345]')
        (pid / 'ns/net').unlink()
        (pid / 'ns/net').symlink_to('net:[1]')
        self.assertIsNone(observe())

    def test_process_identity_must_remain_exact_across_health_readback(self):
        facts = {'ActiveState': 'active', 'SubState': 'running', 'MainPID': '123'}
        health = {'release_id': self.release, 'manifest_digest': self.manifest, 'healthy': True}
        before = ('123', 'net:[2]', '12345', '42')
        after = ('123', 'net:[2]', '54321', '43')
        expected = {k: v for k, v in health.items() if k != 'healthy'}
        with patch.object(self.runtime, '_observe_unit', return_value=facts), \
                patch.object(self.runtime, '_namespace_health', return_value=health), \
                patch.object(self.runtime, '_listener', side_effect=[before, after]):
            self.assertFalse(self.runtime.observe(self.target, expected))
        with patch.object(self.runtime, '_observe_unit', return_value=facts), \
                patch.object(self.runtime, '_namespace_health', return_value=health), \
                patch.object(self.runtime, '_listener', side_effect=[before, before]):
            self.assertTrue(self.runtime.observe(self.target, expected))

    def test_refuses_symlinked_data_mount_before_starting_any_process(self):
        data = self.root / 'data'
        data.rmdir()
        outside = self.root / 'outside'
        outside.mkdir(mode=0o700)
        data.symlink_to(outside)
        with patch.object(self.runtime, 'stop'), patch.object(self.runtime, 'observe', return_value=True), \
                patch.object(self.runtime, '_command', return_value=SimpleNamespace(returncode=0)) as command, \
                self.assertRaisesRegex(PublicationError, 'application_runtime_mount_custody'):
            self.runtime.start(self.root, self.target, self.request)
        command.assert_not_called()

    def test_namespace_probe_uses_pinned_owner_user_namespace_without_changing_credentials(self):
        import base64
        import json

        health = {'release_id': self.release, 'manifest_digest': self.manifest, 'healthy': True}
        body = json.dumps(health).encode()
        raw = b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body
        result = SimpleNamespace(returncode=0, stdout=base64.b64encode(raw).decode(), stderr='')
        with patch('os.open', return_value=42), patch('os.fstat', side_effect=[SimpleNamespace(st_ino=2), SimpleNamespace(st_ino=3)]), \
                patch('os.readlink', side_effect=['net:[1]', 'user:[1]']), patch('fcntl.ioctl', return_value=43), \
                patch('os.close') as close, patch.object(self.runtime, '_command', return_value=result) as command:
            self.assertEqual(self.runtime._namespace_health(('123', 'net:[2]', '12345', '42')), health)
        argv = command.call_args.args[0]
        self.assertIn('--preserve-credentials', argv)
        self.assertIn('--user=/proc/self/fd/43', argv)
        self.assertIn('--net=/proc/self/fd/42', argv)
        self.assertEqual(command.call_args.kwargs['pass_fds'], (42, 43))
        self.assertEqual({call.args[0] for call in close.call_args_list}, {42, 43})

    def test_replaced_namespace_is_not_entered(self):
        with patch('os.open', return_value=42), patch('os.fstat', return_value=SimpleNamespace(st_ino=9)), \
                patch('os.close'), patch.object(self.runtime, '_command') as command:
            self.assertIsNone(self.runtime._namespace_health(('123', 'net:[2]', '12345', '42')))
        command.assert_not_called()
