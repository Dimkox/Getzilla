"""Tiny owned workflow data; acquisition and route effects are explicitly mocked."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'.getzilla'))
from getzilla import baseline_assets

BMAD_701 = ('v7.0.1', '2d4b685ca8aa79c9d660beddca9f018d74ebe9c7')
BMAD_710 = ('v7.1.0', 'd3861524fe06d70d3acfe28e993b6671f50ee022')
BMAD_720 = ('v7.2.0', 'c978bf8542c3f13f734dc70356266d40514c3a94')
BMAD_721 = ('v7.2.1', '5b9138e610fb5f9d16e302b4be3f5f031f440864')
BMAD_730 = ('v7.3.0', '8ab4695d53138a554fb473030fd11cfb47c6dafc')


class CurrentWorkflowTests(unittest.TestCase):
    def setUp(self):
        from getzilla import current_workflows
        self.module = current_workflows
        parent = ROOT/'.getzilla/runtime/scratch'
        parent.mkdir(parents=True, exist_ok=True)
        owned = tempfile.TemporaryDirectory(prefix='owned-current-workflow-', dir=parent)
        self.addCleanup(owned.cleanup)
        self.root = Path(owned.name)
        self.project = self.root/'project'
        self.project.mkdir()
        self.home = self.root/'home'
        self.home.mkdir()

    def acquire(self, version, body):
        payload = baseline_assets.AssetPayload('superpowers', 'qwen', version*64,
                                               (('.agents/skills/inert/SKILL.md', body, 0o644),))
        return {'superpowers': (payload, {'version': version, 'commit': version*40})}

    def test_current_workflow_keeps_mandatory_security_availability(self):
        from getzilla import baseline
        import zipfile
        acquired = self.acquire('a', b'current inert skill')
        relative, body, mode = acquired['superpowers'][0].files[0]
        target = self.project / relative
        target.parent.mkdir(parents=True)
        target.write_bytes(body)
        target.chmod(mode)
        (self.home / 'workflow-current.json').write_text('{}')
        with patch.object(self.module, '_acquire', return_value=acquired):
            missing = baseline.inspect(self.home, self.project, 'qwen', which=lambda name: None, environ={})
            self.assertFalse(missing.complete)
            self.assertEqual(missing.missing, ['SECURITY_BASELINE_MISSING:osv', 'SECURITY_BASELINE_MISSING:opengrep'])
            self.assertEqual(missing.details['freshness'], 'fresh-official-source')
            # Malformed layout is no security installation. Workflow stays valid.
            (self.home / 'osv').mkdir()
            (self.home / 'osv/corrupt.json').write_text('not an OSV archive')
            (self.home / 'bin/opengrep').mkdir(parents=True)
            corrupt = baseline.inspect(self.home, self.project, 'qwen', which=lambda name: None, environ={})
            self.assertEqual(corrupt.missing, missing.missing)
            online = baseline.inspect(self.home, self.project, 'qwen',
                                      which=lambda name: '/inert/bin/opengrep',
                                      environ={'GETZILLA_OSV_ONLINE': '1'})
            self.assertTrue(online.complete, online.missing)
            self.assertEqual(online.details['security'], {'osv': True, 'opengrep': True})
            (self.home / 'bin/opengrep').rmdir()
            (self.home / 'bin/opengrep').write_bytes(b'inert availability fixture')
            (self.home / 'osv/PyPI').mkdir()
            with zipfile.ZipFile(self.home / 'osv/PyPI/all.zip', 'w') as archive:
                archive.writestr('inert.json', '{}')
            valid = baseline.inspect(self.home, self.project, 'qwen', which=lambda name: None, environ={})
            self.assertTrue(valid.complete, valid.missing)
            self.assertEqual(valid.details['security'], {'osv': True, 'opengrep': True})
            target.write_bytes(b'tampered current payload')
            tampered = baseline.inspect(self.home, self.project, 'qwen', which=lambda name: None, environ={})
            self.assertFalse(tampered.complete)
            self.assertTrue(any(item.startswith('CURRENT_WORKFLOW_UNESTABLISHED:') for item in tampered.missing))

    def test_fresh_payload_updates_owned_bytes_but_preserves_user_edit(self):
        with patch.object(self.module, '_acquire', return_value=self.acquire('a', b'first')), \
             patch.object(self.module.state, 'route_authority_present', return_value=False):
            self.module.apply_latest(self.project, 'qwen', self.home, fetch=lambda u: self.fail(u))
        path = self.project/'.agents/skills/inert/SKILL.md'
        with patch.object(self.module, '_acquire', return_value=self.acquire('b', b'second')), \
             patch.object(self.module.state, 'route_authority_present', return_value=False):
            result = self.module.apply_latest(self.project, 'qwen', self.home, fetch=lambda u: self.fail(u))
        self.assertEqual(path.read_bytes(), b'second')
        self.assertTrue(all(s.status == 'ok' for s in result))
        path.write_bytes(b'user edit')
        with patch.object(self.module, '_acquire', return_value=self.acquire('c', b'third')), \
             patch.object(self.module.state, 'route_authority_present', return_value=False):
            result = self.module.apply_latest(self.project, 'qwen', self.home, fetch=lambda u: self.fail(u))
        self.assertEqual(path.read_bytes(), b'user edit')
        self.assertEqual(result[0].status, 'fail')

    def test_no_scope_cannot_publish_constructor_payload(self):
        payload, _ = self.acquire('a', b'forged')['superpowers']
        with self.assertRaises(ValueError):
            self.module._publish(self.project, payload)
        self.assertEqual(list(self.project.iterdir()), [])

    def bmad_fetch(self, tag='v7.0.0', commit='43f13e1fb9ac9b7207dcb3d4472b7df36e1c69d9'):
        spec = self.module.components()['bmad']
        selected = patch.object(self.module, 'components', return_value={'bmad': spec})
        selected.start()
        self.addCleanup(selected.stop)
        base = 'https://api.github.com/repos/bmad-code-org/BMAD-METHOD'
        annotated = 'e822146020dbb68845354a95722a5b9c9a5e1025'
        responses = {
            '/releases/latest': {'tag_name': tag, 'draft': False, 'prerelease': False},
            '/git/matching-refs/tags/': [{'ref': 'refs/tags/'+tag}],
            '/git/ref/tags/'+tag: {'object': {'type': 'tag', 'sha': annotated}},
            '/git/tags/'+annotated: {'object': {'type': 'commit', 'sha': commit}},
        }
        return {base+k: json.dumps(v).encode() for k, v in responses.items()}.__getitem__

    def test_unqualified_bmad_identity_cannot_publish_old_assets(self):
        old_commit = self.module.components()['bmad']['pinned_commit']
        for tag, commit in [('v7.0.0', old_commit), ('v7.0.1', '43f13e1fb9ac9b7207dcb3d4472b7df36e1c69d9'),
                            ('v7.0.0', BMAD_701[1]), ('v7.0.2', BMAD_701[1]),
                            ('v7.1.0', BMAD_701[1]), ('v7.0.1', BMAD_710[1]),
                            ('v7.1.0', '43f13e1fb9ac9b7207dcb3d4472b7df36e1c69d9'),
                            ('v7.0.0', BMAD_710[1]), ('v7.2.0', BMAD_710[1]), ('v7.1.0', BMAD_720[1]), ('v7.1.0', 'f'*40),
                            ('v7.3.0', BMAD_721[1]), ('v7.2.1', BMAD_730[1]), ('v7.3.1', BMAD_730[1])]:
            with self.subTest(tag=tag), patch.object(self.module, '_source', side_effect=AssertionError):
                home = self.home/(tag+'-'+commit)
                home.mkdir()
                result = self.module.prepare_latest(home, fetch=self.bmad_fetch(tag, commit))
                self.assertEqual(result[0].status, 'fail', result)
                self.assertIn('unqualified source identity', result[0].detail)
                self.assertIn('tag='+tag+' commit='+commit, result[0].detail)
                self.assertNotIn('new native generator format', result[0].detail)
                self.assertFalse((home/'workflow-current.json').exists())

    def test_bmad_701_identity_selects_the_closed_adapter(self):
        self.check_bmad_identity(BMAD_701)

    def test_bmad_710_identity_selects_the_closed_adapter(self):
        self.check_bmad_identity(BMAD_710)

    def test_bmad_721_identity_selects_the_closed_adapter(self):
        self.check_bmad_identity(BMAD_721)

    def test_bmad_730_identity_selects_the_closed_adapter(self):
        self.check_bmad_identity(BMAD_730)

    def check_bmad_identity(self, pair):
        source, payload = {'LICENSE': b'fixture source'}, object()
        with patch.object(self.module, '_source', return_value=source) as read, \
             patch.object(self.module, '_bmad_v7_payload', return_value=payload) as adapt, \
             patch.object(baseline_assets, 'load', side_effect=AssertionError('old assets fallback')):
            acquired, identity = self.module._acquire(self.home, 'qwen', self.bmad_fetch(*pair))['bmad']
        self.assertIs(acquired, payload)
        self.assertEqual((identity['tag'], identity['commit']), pair)
        read.assert_called_once_with(self.home, 'bmad-code-org/BMAD-METHOD', pair[1],
                                     self.module._BMAD_DEFAULT_SOURCES, version=pair[0][1:])
        adapt.assert_called_once_with(source, 'qwen', identity)

    def test_bmad_inventory_qualification_belongs_to_its_exact_identity(self):
        pairs = (('v7.0.0', '43f13e1fb9ac9b7207dcb3d4472b7df36e1c69d9'), BMAD_701)
        sources = ({'LICENSE': b'old source'}, {'LICENSE': b'new source'})
        qualified = {pair: self.module.digest(self.module.canonical(
            [[name, self.module.digest(body)] for name, body in sorted(source.items())]))
            for pair, source in zip(pairs, sources)}
        with patch.object(self.module, '_BMAD_V7', qualified):
            for index, (tag, commit) in enumerate(pairs):
                identity = {'tag': tag, 'commit': commit}
                payload = self.module._bmad_v7_payload(sources[index], 'qwen', identity)
                self.assertEqual(payload.files[0][1], sources[index]['LICENSE'])
                for wrong in (sources[1-index], {}, {'LICENSE': b'changed source'}):
                    with self.assertRaisesRegex(ValueError, 'unqualified BMAD source inventory'):
                        self.module._bmad_v7_payload(wrong, 'qwen', identity)
            for tag, commit in ((pairs[0][0], pairs[1][1]), ('v7.0.2', pairs[1][1])):
                with self.assertRaisesRegex(ValueError, 'unqualified BMAD source inventory'):
                    self.module._bmad_v7_payload(sources[1], 'qwen', {'tag': tag, 'commit': commit})

    def test_incomplete_bmad_7_cannot_establish_current_baseline(self):
        with patch.object(self.module, '_source', return_value={'LICENSE': b'incomplete'}):
            result = self.module.apply_latest(self.project, 'qwen', self.home, fetch=self.bmad_fetch())
        self.assertEqual(result[0].status, 'fail')
        self.assertIn('BMAD source inventory', result[0].detail)
        self.assertEqual(list(self.project.iterdir()), [])

    def pinned_bmad_source(self, tag='v7.0.0', commit='43f13e1fb9ac9b7207dcb3d4472b7df36e1c69d9'):
        root = os.environ.get('GETZILLA_TEST_BMAD_GIT_SOURCE')
        if not root:
            self.skipTest('requires pinned BMAD v7 Git objects')
        def read_source(home, repo, commit, prefixes, *, version):
            self.assertEqual(repo, 'bmad-code-org/BMAD-METHOD')
            return dict(self.module.read_pinned_tree(Path(root), commit, prefixes=prefixes).files)
        reader = patch.object(self.module, '_source', side_effect=read_source)
        reader.start()
        self.addCleanup(reader.stop)
        return self.bmad_fetch(tag, commit)

    def test_pinned_bmad_7_prepare_apply_reapply_and_inspect(self):
        expected = {
            '.claude': '0213283f2148db3a4f7411169017f4e011d52250f7b9b16ba0b217116cbd1dd0',
            '.qwen': '3199ffccc298ed24b7cadc6121d94264ca9f1ca07f2966e69e118647b5440866',
            '.grok': '20beebe6b8a9dd8fa7aeb170e67dc371773e6f7bb76e9f33c6b49a8b0a9fde27',
            '.agents': '92502fc8a6f52459be682378bd980003cfd27c3ecbcec0988aae6696cd1248ce',
        }
        self.check_pinned_publication(self.pinned_bmad_source(), expected)

    def test_pinned_bmad_701_prepare_apply_reapply_and_inspect(self):
        expected = {
            '.claude': '32a6a476a469ea3effe2b82ee826b16bee6e439ca5805c293934a7f9409e5620',
            '.qwen': '12014e4ae38034a71d4476065fb1a01b96264760856809cb407afa42a25ff9a0',
            '.grok': '39726a7d31a82a6b321faf7c3adc6e007b58bf4debe4019bdf018af4d5913b5b',
            '.agents': '67187b489a079f3df43b90c6f9adcb61bb5f2dd54f3cfc70976d38345f1daad6',
        }
        self.check_pinned_publication(self.pinned_bmad_source(*BMAD_701), expected)

    def test_pinned_bmad_710_publication_is_data_only(self):
        expected = {
            '.claude': '4445fe2a31bf230f39f9edc493c764d04d8e5f1ce204dd4c3fdff1e9360b8fbc',
            '.qwen': '398db9066fae8b1b5652b9eea34cee7b954ce480ba09361bce034fe23c2291f6',
            '.grok': 'bfb41c9341c48cae15bd31bf2ef2b3b9f01689b1fb8aeda3dd0d518278215179',
            '.agents': 'f51ae916400c79a8cd0bdf9bf1bbf1c3cc4300f6422bae482bb57a074203d96e',
        }
        self.check_bmad_data_only(BMAD_710, 465, 3111940,
                                  '7427f1e846c36d2bd6bdfac201434ca681117bb86afcfa10213e7f7e7958cc53', expected)

    def test_pinned_bmad_720_publication_is_data_only(self):
        expected = {
            '.claude': '54c5682dedb097470b5d74828f2d6b866d51952031376495339236dcc195b6d7',
            '.qwen': '47013c94d6a55993d56bdeecb2f4bfa8782eb7001c17f7ed5fe72451c00d9e09',
            '.grok': '5e833a1c5f7fb7439af97ea7adf1147d25179074a3564151d692b8dc9b75ac87',
            '.agents': 'a3de41fdd7e233b3af682ca575aa885741a88fd2020e0afbfc2a32ff6ee53815',
        }
        self.check_bmad_data_only(BMAD_720, 470, 3213446,
                                  'ff9acf6a3f78c35eb3c77a766f24fe189f4462af455bc0154899df63dc311a85', expected)

    def test_pinned_bmad_721_publication_is_data_only(self):
        expected = {
            '.claude': '39ba89573f334eeec05fd31cb81f96665c4eea1b371d9c26aa19c62d47044612',
            '.qwen': '71f31068831eec9e0a5ffe79530fd182b8b77200f82616d86d18f9b0db1f94d8',
            '.grok': 'c186c45e9087c39ca0aec4e05607cf99f49c1aa6006612b0d170a78187bbc77e',
            '.agents': '4d152b8728277f190ac50f4d9323838d0501e335e0cdc9575069c3ff8c476e00',
        }
        self.check_bmad_data_only(BMAD_721, 470, 3218024,
                                  'a9e29b7259383233329e0d091f7b8bf7b77d32bd463c4a46801cedb4c0c97fde', expected)

    def test_pinned_bmad_730_publication_is_data_only(self):
        expected = {
            '.claude': 'df382c3116f814ceeda20692cbe83bea37dd1f884b6a9e7897c0c36fa68f8ed2',
            '.qwen': '42dee66db0ae4bfa6ea93f09d6a0b3458fd4269a80f85b43b3ef989db5a52099',
            '.grok': '5e2e094b3893721d15c838bd476a6b8bb81b0f557bf171823dfc6d3b2a1c9353',
            '.agents': '2bbf40dc93c2f98eca5d75efdff28ae1323e56b134e65878c2669a32b97631cd',
        }
        self.check_bmad_data_only(BMAD_730, 459, 3300158,
                                  '53883c29afb5cff9367eb5b10777f3bbf23edd77e0a5e0ce00cd3bd303e2796e', expected)

    def check_bmad_data_only(self, identity, count, byte_count, inventory, expected):
        fetch = self.pinned_bmad_source(*identity)
        source_root = Path(os.environ['GETZILLA_TEST_BMAD_GIT_SOURCE']).resolve()
        pinned = self.module.read_pinned_tree(source_root, identity[1], prefixes=self.module._BMAD_DEFAULT_SOURCES)
        self.assertFalse(pinned.semantic_safety_qualified)
        source = dict(pinned.files)
        self.assertEqual((len(source), sum(map(len, source.values()))), (count, byte_count))
        self.assertEqual(self.module.digest(self.module.canonical(
            [[n, self.module.digest(b)] for n, b in sorted(source.items())])), inventory)
        for relative in ('_bmad/scripts/config_utils.py', 'sibling/_bmad/scripts/frontmatter.py',
                         'home/.config/bmad/config.toml', 'home/.cache/bmad/keep.txt'):
            path = self.root/relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('owned discovery sentinel\n')
        (self.root/'bmad.workspace').write_text(str(self.root/'sibling'))

        def outside_snapshot():
            return {p.relative_to(self.root).as_posix(): (p.stat().st_mode, p.read_bytes() if p.is_file() else None)
                    for p in self.root.rglob('*') if not p.is_relative_to(self.project)
                    and p != self.home/'workflow-current.json'}

        before, active, git_reads = outside_snapshot(), [True], []
        corpus_hashes = {self.module.digest(body) for body in source.values()}

        def audit(event, args):
            if not active[0]:
                return
            if event == 'compile' and isinstance(args[0], (str, bytes)):
                body = args[0].encode() if isinstance(args[0], str) else args[0]
                self.assertNotIn(self.module.digest(body), corpus_hashes, 'upstream source compilation')
            if event == 'exec':
                path = Path(args[0].co_filename).resolve()
                self.assertFalse(path.is_relative_to(self.root) or path.is_relative_to(source_root),
                                 'upstream or discovered Python execution')
            self.assertNotIn(event, {'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn'})

        popen = subprocess.Popen

        def only_git_reads(command, *args, **kwargs):
            self.assertIsInstance(command, (list, tuple))
            self.assertIn(Path(command[0]).name.lower(), {'git', 'git.exe'})
            self.assertFalse(kwargs.get('shell'))
            arguments, argument = iter(command[1:]), None
            for argument in arguments:
                if argument in {'-c', '-C'}:
                    next(arguments)
                elif not argument.startswith('-'):
                    break
            if argument == 'config':
                self.assertEqual(list(arguments), ['--null', '--no-includes', '--list', '--file=-'])
            else:
                self.assertIn(argument, {'rev-parse', 'cat-file', 'ls-tree'})
            git_reads.append(argument)
            return popen(command, *args, **kwargs)

        sys.addaudithook(audit)
        controlled_home = dict(HOME=str(self.home), USERPROFILE=str(self.home),
            XDG_CONFIG_HOME=str(self.home/'.config'), XDG_CACHE_HOME=str(self.home/'.cache'),
            APPDATA=str(self.home/'AppData/Roaming'), LOCALAPPDATA=str(self.home/'AppData/Local'))
        try:
            with patch.dict(os.environ, controlled_home), patch.object(subprocess, 'Popen', side_effect=only_git_reads):
                self.check_pinned_publication(fetch, expected, count=count, source=source, identity=identity)
        finally:
            active[0] = False
        self.assertTrue({'rev-parse', 'cat-file', 'ls-tree'} <= set(git_reads),
                        'the real pinned Git reader must run under the tripwire')
        self.assertEqual(outside_snapshot(), before)

    def check_pinned_publication(self, fetch, expected, *, count=463, source=None, identity=None):
        prepared = self.module.prepare_latest(self.home, fetch=fetch)
        self.assertEqual(prepared[0].status, 'ok', prepared)
        if identity:
            recorded = json.loads((self.home/'workflow-current.json').read_bytes())['bmad']
            self.assertEqual((recorded['tag'], recorded['commit']), identity)
        for agent, prefix in [('claude', '.claude'), ('qwen', '.qwen'), ('grok', '.grok'),
                              ('codex', '.agents'), ('gemini', '.agents'), ('copilot', '.agents')]:
            for windows in (False, True):
                payload, _ = self.module._acquire(self.home, agent, fetch, windows=windows)['bmad']
                self.assertFalse(payload.semantic_safety_qualified)
                self.assertFalse(payload.permissions_granted)
                rows = [[n, self.module.digest(b), m] for n, b, m in payload.files]
                self.assertEqual(self.module.digest(self.module.canonical(rows)), expected[prefix])
            files = {n: mode for n, _, mode in payload.files}
            self.assertEqual(len(files), count)
            self.assertTrue(all(n.startswith(prefix+'/skills/') for n in files))
            self.assertEqual([n for n, mode in files.items() if mode == 0o755],
                             [prefix+'/skills/bmad/scripts/resolve_customization.py'])
            self.assertIn(prefix+'/skills/bmad-toolsmith/shapes/plain-skill/assets/sample-skill/SKILL.md', files)
            for notice in ('LICENSE', 'CONTRIBUTORS.md', 'TRADEMARK.md'):
                self.assertIn(prefix+'/skills/bmad/upstream-notices/'+notice, files)
            if source:
                self.assertEqual(set(files), {prefix+'/skills/'+('bmad/upstream-notices/'+n if '/' not in n
                                 else n.split('/', 2)[2]) for n in source})
                for reference in ('central-and-rules.md', 'document-templates.md'):
                    self.assertIn(prefix+'/skills/bmad-customize/references/'+reference, files)
            if agent == 'qwen':
                project_payload = payload
        record = self.project/'.getzilla/runtime/baseline-current/bmad-qwen.json'
        prior_record = None
        for _ in range(2):
            steps = self.module.apply_latest(self.project, 'qwen', self.home, fetch=fetch)
            self.assertEqual(steps[0].status, 'ok', steps)
            self.assertIn('semantic safety unqualified; permissions not granted', steps[0].detail)
            if prior_record is not None:
                self.assertEqual(record.read_bytes(), prior_record)
            prior_record = record.read_bytes()
        custody = json.loads(prior_record)
        self.assertEqual(custody['asset_digest'], project_payload.asset_digest)
        self.assertEqual(custody['status'], 'complete')
        self.assertEqual(custody['files'], {n: dict(sha256=self.module.digest(b), mode=m)
                                         for n, b, m in project_payload.files})
        def inspect():
            return self.module.inspect_current(self.home, self.project, 'qwen', fetch=fetch,
                                               which=lambda _: '/test/opengrep', environ={'GETZILLA_OSV_ONLINE': '1'})
        self.assertTrue(inspect().complete)
        (self.project/'.qwen/skills/bmad-advanced-elicitation/scripts/pick_methods.py').unlink()
        self.assertFalse(inspect().complete)

    def test_pinned_bmad_7_adopts_only_project_rendered_legacy(self):
        fetch = self.pinned_bmad_source()
        legacy = baseline_assets.load('bmad', 'qwen')
        self.assertEqual(baseline_assets.materialize(self.project, legacy)['status'], 'ok')
        config = self.project/'_bmad/core/config.yaml'
        rendered = config.read_bytes()
        self.assertIn(b'project_name: "project"', rendered)
        config.write_bytes(rendered+b'# locally edited\n')
        custom = self.project/'_bmad/custom/keep.md'
        custom.parent.mkdir(exist_ok=True)
        custom.write_text('user data')
        record = self.project/'.getzilla/runtime/baseline-current/bmad-qwen.json'
        refused = self.module.apply_latest(self.project, 'qwen', self.home, fetch=fetch)
        self.assertEqual(refused[0].status, 'fail', refused)
        self.assertFalse(record.exists())
        self.assertEqual(config.read_bytes(), rendered+b'# locally edited\n')
        config.write_bytes(rendered)
        adopted = self.module.apply_latest(self.project, 'qwen', self.home, fetch=fetch)
        self.assertEqual(adopted[0].status, 'ok', adopted)
        self.assertFalse(config.exists())
        self.assertEqual(custom.read_text(), 'user data')
        self.assertEqual(json.loads(record.read_bytes())['status'], 'complete')

    def test_pinned_bmad_7_upgrades_a_recorded_v6_publication(self):
        self.check_recorded_upgrade(self.pinned_bmad_source())

    def test_pinned_bmad_701_upgrade_preserves_user_edits(self):
        fetch = self.pinned_bmad_source(*BMAD_701)
        self.check_recorded_upgrade(fetch)
        target = self.project/'.agents/skills/bmad/scripts/migrate_v6.py'
        edited = target.read_bytes()+b'\n# locally edited\n'
        target.write_bytes(edited)
        refused = self.module.apply_latest(self.project, 'codex', self.home, fetch=fetch)
        self.assertEqual(refused[0].status, 'fail', refused)
        self.assertEqual(target.read_bytes(), edited)

    def check_recorded_upgrade(self, fetch):
        spec = self.module.components()['bmad']
        steps = self.module.apply_latest(self.project, 'codex', self.home,
                                         fetch=self.bmad_fetch(spec['upstream_tag'], spec['pinned_commit']))
        self.assertEqual(steps[0].status, 'ok', steps)
        record = self.project/'.getzilla/runtime/baseline-current/bmad-codex.json'
        self.assertIn('_bmad/core/config.yaml', json.loads(record.read_bytes())['files'])
        updated = self.module.apply_latest(self.project, 'codex', self.home, fetch=fetch)
        self.assertEqual(updated[0].status, 'ok', updated)
        self.assertFalse((self.project/'_bmad/core/config.yaml').exists())
        self.assertEqual(len(json.loads(record.read_bytes())['files']), 463)

    def test_pinned_bmad_rejects_cross_paired_and_mutated_source(self):
        self.pinned_bmad_source()
        source_root = Path(os.environ['GETZILLA_TEST_BMAD_GIT_SOURCE'])
        old_commit = '43f13e1fb9ac9b7207dcb3d4472b7df36e1c69d9'
        pairs = (('v7.0.0', old_commit), BMAD_701, BMAD_710, BMAD_720)
        sources = [dict(self.module.read_pinned_tree(source_root, commit,
                       prefixes=self.module._BMAD_DEFAULT_SOURCES).files) for _, commit in pairs]
        for index, (tag, commit) in enumerate(pairs):
            identity = {'tag': tag, 'commit': commit}
            altered = dict(sources[index], LICENSE=sources[index]['LICENSE']+b'changed')
            missing = dict(sources[index])
            del missing['LICENSE']
            wrong_versions = [source for i, source in enumerate(sources) if i != index]
            for wrong in (*wrong_versions, altered, missing):
                with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, 'unqualified BMAD source inventory'):
                    self.module._bmad_v7_payload(wrong, 'qwen', identity)

    def test_pinned_bmad_710_every_selected_file_is_required_and_bound(self):
        self.check_bmad_selected_files_bound(BMAD_710)

    def test_pinned_bmad_720_every_selected_file_is_required_and_bound(self):
        self.check_bmad_selected_files_bound(BMAD_720)

    def test_pinned_bmad_721_every_selected_file_is_required_and_bound(self):
        self.check_bmad_selected_files_bound(BMAD_721)

    def test_pinned_bmad_730_every_selected_file_is_required_and_bound(self):
        self.check_bmad_selected_files_bound(BMAD_730)

    def check_bmad_selected_files_bound(self, binding):
        self.pinned_bmad_source(*binding)
        source = dict(self.module.read_pinned_tree(Path(os.environ['GETZILLA_TEST_BMAD_GIT_SOURCE']),
                      binding[1], prefixes=self.module._BMAD_DEFAULT_SOURCES).files)
        identity = dict(tag=binding[0], commit=binding[1])
        for name in source:
            altered, missing = dict(source), dict(source)
            altered[name] += b'changed'
            del missing[name]
            for wrong in (altered, missing):
                with self.subTest(path=name), self.assertRaisesRegex(ValueError, 'unqualified BMAD source inventory'):
                    self.module._bmad_v7_payload(wrong, 'qwen', identity)
        for absent in ({}, {'tag': binding[0]}, {'commit': binding[1]}):
            with self.assertRaisesRegex(ValueError, 'unqualified BMAD source inventory'):
                self.module._bmad_v7_payload(source, 'qwen', absent)
        with patch.object(self.module, '_source', return_value=missing):
            self.assertEqual(self.module.prepare_latest(self.home, fetch=self.bmad_fetch(*binding))[0].status, 'fail')
            self.assertEqual(self.module.apply_latest(self.project, 'qwen', self.home,
                             fetch=self.bmad_fetch(*binding))[0].status, 'fail')
        self.assertFalse((self.home/'workflow-current.json').exists())
        self.assertEqual(list(self.project.iterdir()), [])

    def test_pinned_bmad_710_upgrades_v6_and_701_with_cas_and_custody(self):
        self.check_bmad_upgrade_with_cas(BMAD_710, (BMAD_701,), count=465)

    def test_pinned_bmad_720_upgrades_v6_and_710_with_cas_and_custody(self):
        self.check_bmad_upgrade_with_cas(BMAD_720, (BMAD_710,), count=470)

    def check_bmad_upgrade_with_cas(self, binding, prior_bindings, *, count):
        fetch = self.pinned_bmad_source(*binding)
        legacy = self.module.components()['bmad']
        for pair in ((legacy['upstream_tag'], legacy['pinned_commit']), *prior_bindings):
            self.project = self.root/pair[0]
            self.project.mkdir()
            seeded = self.module.apply_latest(self.project, 'codex', self.home, fetch=self.bmad_fetch(*pair))
            self.assertEqual(seeded[0].status, 'ok', seeded)
            custom = self.project/'_bmad/custom/keep.md'
            custom.parent.mkdir(parents=True, exist_ok=True)
            custom.write_bytes(b'user customization')
            unrelated = self.project/'user.txt'
            unrelated.write_bytes(b'user data')
            record = self.project/'.getzilla/runtime/baseline-current/bmad-codex.json'
            old_record = record.read_bytes()
            target = self.project/next(iter(json.loads(old_record)['files']))
            original = target.read_bytes()
            target.write_bytes(original+b'\nuser edit\n')
            refused = self.module.apply_latest(self.project, 'codex', self.home, fetch=fetch)
            self.assertEqual(refused[0].status, 'fail', refused)
            self.assertIn('CURRENT_WORKFLOW_USER_CAS_CONFLICT', refused[0].detail)
            self.assertEqual(target.read_bytes(), original+b'\nuser edit\n')
            self.assertEqual(record.read_bytes(), old_record)
            target.write_bytes(original)
            last_record = None
            for _ in range(2):
                updated = self.module.apply_latest(self.project, 'codex', self.home, fetch=fetch)
                self.assertEqual(updated[0].status, 'ok', updated)
                if last_record is not None:
                    self.assertEqual(record.read_bytes(), last_record)
                last_record = record.read_bytes()
            payload, _ = self.module._acquire(self.home, 'codex', fetch)['bmad']
            custody = json.loads(record.read_bytes())
            self.assertEqual(custody['asset_digest'], payload.asset_digest)
            self.assertEqual(len(custody['files']), count)
            self.assertTrue(self.module.inspect_current(self.home, self.project, 'codex', fetch=fetch,
                            which=lambda _: '/test/opengrep', environ={'GETZILLA_OSV_ONLINE': '1'}).complete)
            self.assertEqual(custom.read_bytes(), b'user customization')
            self.assertEqual(unrelated.read_bytes(), b'user data')

    def test_source_failure_identifies_boundary_without_raw_git_output(self):
        commit = 'a'*40
        for phase, results, reason in (
                ('init', [(128, b'', b'fatal: Permission denied secret-token /private/path')], 'permission'),
                ('fetch', [(0, b'', b''), (128, b'', b'fatal: unable to find remote helper for https secret-token')], 'helper-unavailable'),
                ('fetch', [(0, b'', b''), (1, b'', b'unknown private failure secret-token')], 'unclassified')):
            with self.subTest(phase=phase, reason=reason), \
                 patch.object(self.module, '_run_capped', side_effect=results) as run, \
                 patch.object(self.module, 'read_pinned_tree') as read:
                with self.assertRaises(ValueError) as caught:
                    self.module._source(self.home, 'obra/superpowers', commit, ('skills/',), version='7.0.2')
                text = str(caught.exception)
                self.assertIn('component=superpowers version=7.0.2 commit='+commit, text)
                self.assertIn('phase='+phase+' exit='+str(results[-1][0])+' reason='+reason, text)
                self.assertNotIn('secret-token', text)
                self.assertNotIn('/private/path', text)
                self.assertNotIn('https', text)
                self.assertEqual(run.call_count, len(results))
                read.assert_not_called()
                self.assertEqual(list((self.home/'workflow-sources').glob('current-*')), [])

    def test_source_runner_bounds_and_exec_failures_stay_closed(self):
        for error, reason in (
                (self.module.ArchitectureError('secret-token', code='timeout'), 'timeout'),
                (self.module.ArchitectureError('secret-token', code='limit'), 'output-limit'),
                (self.module.ArchitectureError('secret-token', code='git'), 'git-unavailable'),
                (self.module.ArchitectureError('secret-token', code='io'), 'runner-io'),
                (FileNotFoundError('secret-token'), 'exec-unavailable'),
                (OSError('secret-token'), 'exec-io')):
            with self.subTest(reason=reason), \
                 patch.object(self.module, '_run_capped', side_effect=[(0, b'', b''), error]) as run, \
                 patch.object(self.module, 'read_pinned_tree') as read:
                with self.assertRaises(ValueError) as caught:
                    self.module._source(self.home, 'obra/superpowers', 'b'*40, ('skills/',), version='7.0.2')
                text = str(caught.exception)
                self.assertIn('phase=fetch exit=not-returned reason='+reason, text)
                self.assertNotIn('secret-token', text)
                read.assert_not_called()
                self.assertEqual(run.call_count, 2)

    def test_source_success_keeps_exact_fetch_policy_and_payload_reader(self):
        from types import SimpleNamespace
        commit = 'c'*40
        with patch.object(self.module, '_run_capped', return_value=(0, b'', b'')) as run, \
             patch.object(self.module, 'read_pinned_tree', return_value=SimpleNamespace(files={'skills/inert.md': b'inert'})) as read:
            result = self.module._source(self.home, 'obra/superpowers', commit, ('skills/',), version='7.0.2')
        self.assertEqual(result, {'skills/inert.md': b'inert'})
        self.assertEqual(run.call_count, 2)
        command = run.call_args.args[0]
        self.assertEqual(command[-7:], ['protocol.https.allow=always', 'fetch', '-q', '--depth=1', '--no-tags', 'https://github.com/obra/superpowers.git', commit])
        self.assertIn('protocol.allow=never', command)
        env = run.call_args.kwargs['env']
        self.assertEqual(env['GIT_CONFIG_GLOBAL'], self.module.os.devnull)
        self.assertEqual(env['GIT_CONFIG_NOSYSTEM'], '1')
        self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')
        self.assertEqual(set(env)-{'PATH', 'SystemRoot', 'WINDIR'}, {'HOME', 'USERPROFILE', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_TERMINAL_PROMPT', 'GIT_ASKPASS', 'GIT_NO_REPLACE_OBJECTS'})
        for call in run.call_args_list:
            self.assertEqual((call.kwargs['stdout_limit'], call.kwargs['stderr_limit'], call.kwargs['timeout']), (4096, 4096, 60))
        self.assertEqual(read.call_args.args[1], commit)
        self.assertEqual(read.call_args.kwargs['prefixes'], ('skills/',))

    def test_acquire_binds_resolved_version_to_source_diagnostic(self):
        spec = {'repository': 'obra/superpowers', 'pinned_commit': 'd'*40}
        release = {'version': '7.0.2', 'tag_name': 'v7.0.2', 'metadata_sha256': 'e'*64}
        with patch.object(self.module, 'components', return_value={'superpowers': spec}), \
             patch.object(self.module, 'github_release', return_value=release), \
             patch.object(self.module, '_commit', return_value='f'*40), \
             patch.object(self.module, '_source', return_value={'skills/inert/SKILL.md': b'inert'}) as source:
            self.module._acquire(self.home, 'claude', lambda url: self.fail(url))
        self.assertEqual(source.call_args.kwargs, {'version': '7.0.2'})

    def test_source_diagnostic_does_not_echo_unvalidated_identity(self):
        with patch.object(self.module, '_run_capped', return_value=(128, b'', b'secret-token')):
            with self.assertRaises(ValueError) as caught:
                self.module._source(self.home, 'secret-token', 'secret-token', ('skills/',), version='1'*1000+'.2')
        text = str(caught.exception)
        self.assertIn('component=unknown version=unknown commit=unknown', text)
        self.assertNotIn('secret-token', text)
        self.assertLess(len(text), 250)

    def test_unknown_new_source_format_refuses(self):
        with self.assertRaises(ValueError):
            self.module.spec_payload({'unknown.txt': b'inert'}, 'qwen', '9.0.0', 'a'*40, windows=False)

    def test_new_file_policy_refusal_prevents_all_publication(self):
        with patch.object(self.module, '_acquire', return_value=self.acquire('a', b'first')), \
             patch.object(self.module.state, 'route_authority_present', return_value=True), \
             patch.object(self.module.state, 'require_route_owner'), \
             patch.object(self.module, 'evaluate_pre_tool', return_value=(False, 'inert policy denial')):
            result = self.module.apply_latest(self.project, 'qwen', self.home, fetch=lambda u: self.fail(u))
        self.assertEqual(result[0].status, 'fail')
        self.assertFalse((self.project/'.agents/skills/inert/SKILL.md').exists())

    def test_spec_data_adapter_binds_current_template_scripts_and_platform(self):
        source = {'templates/constitution-template.md': b'new constitution',
                  'templates/plan-template.md': b'new major plan',
                  'workflows/speckit/workflow.yml': b'version: 2.0.0\n',
                  'scripts/bash/owned.sh': b'inert shell source',
                  'scripts/powershell/owned.ps1': b'inert PowerShell source'}
        for stem in ('plan', 'specify', 'tasks', 'implement', 'constitution'):
            source['templates/commands/'+stem+'.md'] = b'---\ndescription: Owned command\nscripts:\n  sh: scripts/bash/owned.sh --json\n  ps: scripts/powershell/owned.ps1 -Json\n---\nRun {SCRIPT}\n'
        payload = self.module.spec_payload(source, 'codex', '2.0.0', 'b'*40, windows=True)
        files = {n: b for n, b, _ in payload.files}
        command = files['.agents/skills/speckit-plan/SKILL.md']
        self.assertIn(b'.specify/scripts/powershell/owned.ps1 -Json', command)
        self.assertNotIn(b'{SCRIPT}', command)
        self.assertEqual(files['.specify/templates/plan-template.md'], b'new major plan')
        self.assertIn(b'2.0.0', files['.specify/init-options.json'])
        self.assertFalse(payload.permissions_granted)
        del source['scripts/powershell/owned.ps1']
        with self.assertRaises(ValueError):
            self.module.spec_payload(source, 'codex', '2.0.0', 'b'*40, windows=True)

    def test_policy_revoked_after_preflight_refuses_publication(self):
        acquired=self.acquire('a', b'first')
        payload=acquired['superpowers'][0]
        with patch.object(self.module, '_acquire', return_value=acquired), \
             patch.object(self.module.baseline_assets,'load',return_value=payload), \
             patch.object(self.module.state,'route_authority_present',return_value=True), \
             patch.object(self.module.state,'require_route_owner'), \
             patch.object(self.module,'evaluate_pre_tool',side_effect=[(True,'owned initial'),(False,'revoked')]):
            result=self.module.apply_latest(self.project,'qwen',self.home,fetch=lambda u:self.fail(u))
        self.assertEqual(result[0].status,'fail')
        self.assertFalse((self.project/'.agents/skills/inert/SKILL.md').exists())
