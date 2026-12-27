import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import getzilla_local_delivery_observer as observer


class LocalObserverTests(unittest.TestCase):
    def test_existing_automerge_dropin_pins_deployed_drive(self):
        template = Path(__file__).resolve().parents[1] / "factory/runtime/gz-automerge-linux-only.conf.in"
        self.assertEqual(template.read_text().splitlines(), [
            "[Service]", "WorkingDirectory=/opt/getzilla-factory/current/repository", "ExecStart=",
            "ExecStart=/opt/getzilla-factory/current/venv/bin/python -IB "
            "/opt/getzilla-factory/current/repository/scripts/getzilla_local_delivery_observer.py --drive",
            "UMask=0077",
        ])

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.pr = 1266
        self.head, self.base, self.merge, self.tree = (letter * 40 for letter in 'abcd')
        self.state = {}
        self.pull = {'number': self.pr, 'state': 'open', 'draft': False, 'merged': False,
            'head': {'sha': self.head, 'repo': {'full_name': observer.REPOSITORY}},
            'base': {'sha': self.base, 'ref': observer.BRANCH, 'repo': {'full_name': observer.REPOSITORY}}}
        self.tip = self.base
        self.run_delivery = Mock(return_value={'scope': 'disposable_linux_lab', 'state': 'local_delivery_observed',
            'source_commit': self.merge, 'source_tree': self.tree, 'artifact_sha256': 'e'*64,
            'artifact_size': 100, 'target_files': 1, 'target_component_status': 'selected',
            'lab_path': '/tmp/example', 'production_target': 'not_run', 'public_release': 'not_run',
            'factory_qualification': 'not_run'})

    def api(self, path):
        if '/pulls/' in path:
            return self.pull.copy()
        if '/git/ref/heads/' in path:
            return {'ref': 'refs/heads/' + observer.BRANCH, 'object': {'type': 'commit', 'sha': self.tip}}
        if path.endswith(self.merge):
            return {'sha': self.merge, 'tree': {'sha': self.tree}, 'parents': [{'sha': self.base}, {'sha': self.head}]}
        if path.endswith(self.head):
            return {'sha': self.head, 'tree': {'sha': self.tree}}
        raise AssertionError(path)

    def arm(self):
        return observer.arm(self.root, self.pr, self.head, self.state, self.api)

    def merged(self):
        self.pull.update(state='closed', merged=True, merge_commit_sha=self.merge)
        self.tip = self.merge
        self.state[str(self.pr)] = f'# {self.pr}: слит SHA {self.head}'

    def observe(self):
        return observer.observe(self.root, self.state, self.api, self.run_delivery)

    def test_sandbox_has_private_lab_mount_and_empty_host_environment(self):
        work, labs = self.root / 'work', self.root / 'labs'
        with patch.object(observer.subprocess, 'run', return_value=Mock(stdout=b'{}')) as run:
            self.assertEqual(observer._sandbox(work, labs, ['/usr/bin/python3'], readonly=True), b'{}')
        command = run.call_args.args[0]
        self.assertIn('--clearenv', command)
        self.assertNotIn('--share-net', command)
        self.assertIn(['--bind', str(labs), '/delivery-lab'], [command[i:i + 3] for i in range(len(command))])
        self.assertIn(['--setenv', 'TMPDIR', '/delivery-lab'], [command[i:i + 3] for i in range(len(command))])
        self.assertIn(['--ro-bind', str(work), '/work'], [command[i:i + 3] for i in range(len(command))])
        self.assertEqual(run.call_args.kwargs['env'], {})

    def test_delivery_receipt_is_bound_to_guest_mount_and_private_artifact(self):
        selection = {'issue': 1266, 'base': self.base, 'head': self.head}
        payload = b'archive bytes'
        name = 'getzilla-local-delivery-abc'
        for variant in ('valid', 'outside', 'symlink'):
            with self.subTest(variant=variant):
                root = self.root / variant
                root.mkdir(mode=0o700)
                receipt = dict(self.run_delivery.return_value, artifact_size=len(payload),
                               artifact_sha256=hashlib.sha256(payload).hexdigest(),
                               lab_path=f'/delivery-lab/{name}' if variant != 'outside' else f'/tmp/{name}')

                def sandbox(work, labs, argv, **kwargs):
                    if argv[0] == '/usr/bin/python3':
                        location = labs / name
                        location.mkdir(mode=0o700)
                        artifact = location / 'candidate.zip'
                        if variant == 'symlink':
                            outside = root / 'outside.zip'
                            outside.write_bytes(payload)
                            artifact.symlink_to(outside)
                        else:
                            artifact.write_bytes(payload)
                        self.assertEqual(kwargs, {'readonly': True})
                        return json.dumps(receipt).encode()
                    if 'rev-parse' in argv:
                        return (self.merge if argv[-1].startswith('refs/') else self.tree).encode()
                    if 'rev-list' in argv:
                        return f'{self.merge} {self.base} {self.head}'.encode()
                    return b''

                with (patch.object(observer, '_profile', return_value=(1266, self.base)),
                      patch.object(observer, '_sandbox', side_effect=sandbox)):
                    if variant == 'valid':
                        result = observer._deliver(root, selection, self.merge, self.tree)
                        self.assertEqual(result['lab_path'], str(root / 'labs' / name))
                    else:
                        with self.assertRaises((observer.ObserverError, OSError)):
                            observer._deliver(root, selection, self.merge, self.tree)

    def test_selected_fresh_merge_runs_only_once(self):
        self.arm()
        self.assertEqual(self.observe()['state'], 'awaiting_automerge')
        self.run_delivery.assert_not_called()
        self.merged()
        self.assertEqual(self.observe()['state'], 'local_delivery_observed')
        self.assertEqual(self.observe()['state'], 'already_observed')
        self.run_delivery.assert_called_once()

    def test_replay_rejects_foreign_receipt_and_missing_started(self):
        self.arm()
        self.merged()
        self.observe()
        result = self.root / 'result.json'
        saved = json.loads(result.read_text())
        changed = dict(saved, source_commit='f' * 40)
        result.write_text(json.dumps(changed))
        with self.assertRaises(observer.ObserverError):
            self.observe()
        result.write_text(json.dumps(saved))
        (self.root / 'started.json').unlink()
        with self.assertRaises(observer.ObserverError):
            self.observe()
        self.run_delivery.assert_called_once()

    def test_auto_arm_only_exact_selected_publisher_receipt(self):
        publisher = self.root / 'publisher'
        publisher.mkdir(mode=0o700)
        run = '12345678-1234-1234-1234-123456789abc'
        task = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        title = f'Factory #1262 task {task} run {run} base {self.base} model example:free'
        self.pull['title'] = title
        self.pull['body'] = title + f'\n\nReview the changes for #1262 at {self.head}.'
        self.pull['head']['ref'] = f'factory/linux-only/1262-{run[:8]}'
        manifest = {'issue': 1262, 'run_id': run, 'task_id': task, 'base': self.base,
                    'head': self.head, 'model': 'example:free', 'base_ref': observer.BRANCH}
        observer._save_once(publisher, run + '.json', {'stage': 'reviewed', 'number': self.pr,
                            'base_ref': observer.BRANCH, 'manifest': manifest})
        self.assertEqual(observer.auto_arm(self.root, publisher, 1263, self.base, self.state, self.api, lambda _: None, lambda meta, _: f'factory/linux-only/{meta["issue"]}-{meta["run_id"][:8]}')['state'],
                         'awaiting_publication')
        self.merged()
        self.assertEqual(observer.auto_arm(self.root, publisher, 1262, self.base, self.state, self.api, lambda _: None, lambda meta, _: f'factory/linux-only/{meta["issue"]}-{meta["run_id"][:8]}')['state'], 'armed')
        self.assertEqual(self.observe()['state'], 'local_delivery_observed')
        self.run_delivery.assert_called_once()

    def test_drive_waits_then_uses_exact_existing_automerge_result(self):
        self.arm()
        merger = Mock()

        def state():
            return self.state

        self.assertEqual(observer.drive(self.root, state, self.api, merger, self.run_delivery)['state'],
                         'awaiting_automerge')
        merger.assert_called_once_with(self.pr, self.head, self.base, None)
        self.run_delivery.assert_not_called()
        merger.side_effect = lambda *_: self.merged()
        self.assertEqual(observer.drive(self.root, state, self.api, merger, self.run_delivery)['state'],
                         'local_delivery_observed')
        self.assertEqual(observer.drive(self.root, state, self.api, merger, self.run_delivery)['state'],
                         'already_observed')
        self.assertEqual(merger.call_count, 2)
        self.run_delivery.assert_called_once()

    def test_historical_and_stale_or_unknown_merge_never_deliver(self):
        self.merged()
        with self.assertRaises(observer.ObserverError):
            self.arm()
        self.pull.update(state='open', merged=False, merge_commit_sha=None)
        self.tip = self.base
        self.state.clear()
        self.arm()
        self.merged()
        self.tip = 'f' * 40
        with self.assertRaises(observer.ObserverError):
            self.observe()
        self.run_delivery.assert_not_called()
        self.tip = self.merge
        self.run_delivery.side_effect = RuntimeError('interrupted')
        with self.assertRaises(RuntimeError):
            self.observe()
        with self.assertRaises(observer.ObserverError):
            self.observe()
        self.run_delivery.assert_called_once()
