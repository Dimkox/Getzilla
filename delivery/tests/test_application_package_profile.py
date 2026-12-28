"""A complete Getzilla package is authenticated but only the selected app is installed."""
import hashlib
import io
import json
import warnings
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from getzilla_delivery.application_target import ApplicationRelease, ApplicationTarget
from getzilla_delivery.landing_publication_contracts import PublicationError

PREFIX = 'getzilla/examples/l5-lab-app'


def release_for(raw):
    return ApplicationRelease('1.0.1', 'a' * 40, 'b' * 40, 'getzilla-v1.0.1.zip',
                              hashlib.sha256(raw).hexdigest(), len(raw))


def archive_with(files):
    output = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        with zipfile.ZipFile(output, 'w') as archive:
            for name, content in files:
                archive.writestr(name, content)
    raw = output.getvalue()
    return release_for(raw), raw


class ApplicationPackageProfileTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'app'
        self.root.mkdir(mode=0o700)

    def target(self, prefix=PREFIX):
        return ApplicationTarget(self.root, verify_release=lambda _: True, application_prefix=prefix)

    def test_real_packager_over_4096_source_files_installs_only_profile(self):
        from scripts.package_stack import write_archive

        source = self.root.parent / 'source'
        app = source / 'examples/l5-lab-app'
        app.mkdir(parents=True)
        (app / 'app.py').write_text('pass\n')
        (app / 'settings.txt').write_text('fixture')
        unrelated = source / 'engineering/релиз/a/b/c/d/e/f/g'
        unrelated.mkdir(parents=True)
        for index in range(4100):
            (unrelated / f'fixture-{index}.txt').write_text('ignored')
        archive = self.root.parent / 'candidate.zip'
        write_archive(source, archive)
        raw = archive.read_bytes()
        release = release_for(raw)
        target = self.target()
        request = target.prepare('profile-one', release, raw)
        self.assertEqual(target.activate(request.request_digest, authority=lambda _: 'c' * 64)['phase'], 'activated')
        installed = self.root / 'releases' / release.artifact_sha256
        self.assertEqual({p.name for p in installed.iterdir()}, {'app.py', 'settings.txt', '.getzilla-release.json'})
        manifest = json.loads((installed / '.getzilla-release.json').read_bytes())
        self.assertEqual(manifest['application_prefix'], PREFIX)
        self.assertEqual(manifest['release']['artifact_sha256'], release.artifact_sha256)
        self.assertEqual(target.observe()['manifest_digest'], request.manifest_digest)
        self.assertNotEqual(target.target_digest, self.target('getzilla/examples/other').target_digest)
        with self.assertRaises(PublicationError):
            self.target('getzilla/examples/other').observe()

    def test_archive_inventory_rejects_bad_paths_and_collisions_outside_prefix(self):
        for names in [('getzilla/../escape',), ('getzilla/a', 'getzilla/A'),
                      ('getzilla/a', 'getzilla/a'), ('getzilla/a', 'getzilla/a/child'),
                      ('getzilla/Foo/item', 'getzilla/foo/other'), ('getzilla/a\\x',),
                      ('getzilla/a//item',), ('/absolute',)]:
            with self.subTest(names=names):
                release, raw = archive_with([(PREFIX+'/app.py', b'pass'), *((name, b'ignored') for name in names)])
                with self.assertRaises(PublicationError):
                    self.target().prepare('profile-one', release, raw)
        self.assertEqual(list((self.root / 'releases').iterdir()), [])

    def test_exact_prefix_only_and_reserved_app_paths_refused(self):
        release, raw = archive_with([(PREFIX+'-extra/app.py', b'pass')])
        with self.assertRaises(PublicationError):
            self.target().prepare('profile-one', release, raw)
        release, raw = archive_with([(PREFIX+'/app.py', b'pass'), (PREFIX+'/data/escape', b'ignored')])
        with self.assertRaises(PublicationError):
            self.target().prepare('profile-one', release, raw)
        with self.assertRaises(PublicationError):
            self.target('../invalid')

    def test_selected_file_cap_and_unrelated_unsafe_type_remain_enforced(self):
        release, raw = archive_with([(PREFIX+f'/app-{index}', b'') for index in range(4097)])
        with self.assertRaises(PublicationError):
            self.target().prepare('profile-one', release, raw)
        info = zipfile.ZipInfo('getzilla/unrelated-link')
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        release, raw = archive_with([(PREFIX+'/app.py', b'pass'), (info, b'/outside')])
        with self.assertRaises(PublicationError):
            self.target().prepare('profile-one', release, raw)
