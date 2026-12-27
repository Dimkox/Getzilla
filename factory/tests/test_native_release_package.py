"""Exact local release production; no GitHub calls or candidate code execution."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import subprocess
import zipfile

from getzilla_factory.release_dispatch import ReleaseDispatchError
from scripts.getzilla_native_release_package import prepare_native_release


class NativeReleasePackageTests(TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.repository=self.root/'source'
        self.repository.mkdir(mode=0o700)
        self.scratch=self.root/'scratch'
        self.scratch.mkdir(mode=0o700)
        self.git('init','-q')
        self.git('config','user.name','Test')
        self.git('config','user.email','test@example.invalid')
        (self.repository/'VERSION').write_text('9.9.9\n')
        (self.repository/'README.md').write_text('tracked release bytes\n')
        (self.repository/'scripts').mkdir()
        (self.repository/'scripts/package_stack.py').write_text('raise RuntimeError("candidate code must never execute")\n')
        self.git('add','.')
        self.git('commit','-qm','release')
        self.commit=self.git('rev-parse','HEAD')
        self.tree=self.git('rev-parse','HEAD^{tree}')
        # The source checkout can have advanced/untracked work. Only the exact
        # supplied immutable object is permitted in the prepared package.
        (self.repository/'README.md').write_text('not released\n')
        (self.repository/'untracked.txt').write_text('never package')

    def git(self,*args):
        return subprocess.check_output(['/usr/bin/git','-C',str(self.repository),*args],text=True).strip()

    def prepare(self,**changes):
        return prepare_native_release(self.repository,**dict(merge_sha=self.commit,merge_tree=self.tree,
            scratch=self.scratch,expected_version='9.9.9',**changes))

    def test_exact_detached_source_package_and_cleanup(self):
        with self.prepare() as (intent,path):
            self.assertEqual((intent.version,intent.source_commit,intent.source_tree),('9.9.9',self.commit,self.tree))
            self.assertEqual(path.name,'getzilla-v9.9.9.zip')
            self.assertEqual(path.stat().st_mode & 0o777,0o400)
            self.assertEqual(path.parent.stat().st_mode & 0o777,0o700)
            self.assertEqual((intent.artifact_size,intent.artifact_sha256),(path.stat().st_size,sha256(path.read_bytes()).hexdigest()))
            with zipfile.ZipFile(path) as archive:
                self.assertEqual(archive.read('getzilla/README.md'),b'tracked release bytes\n')
                self.assertNotIn('getzilla/untracked.txt',archive.namelist())
                self.assertIn(b'candidate code must never execute',archive.read('getzilla/scripts/package_stack.py'))
            first=intent
        self.assertFalse(path.exists())
        self.assertEqual(list(self.scratch.iterdir()),[])
        with self.prepare() as (second,other):
            self.assertEqual(first,second)
            self.assertNotEqual(path,other)
        self.assertEqual(self.git('rev-parse','HEAD'),self.commit)
        self.assertEqual((self.repository/'README.md').read_text(),'not released\n')

    def test_wrong_version_or_tree_fails_without_leftover_stage(self):
        for changed in ({'expected_version':'9.9.10'},{'merge_tree':'a'*40}):
            with self.subTest(changed=changed):
                args=dict(merge_sha=self.commit,merge_tree=self.tree,scratch=self.scratch,expected_version='9.9.9')
                args.update(changed)
                with self.assertRaises(ReleaseDispatchError):
                    with prepare_native_release(self.repository,**args):
                        self.fail('unexpected package')
                self.assertEqual(list(self.scratch.iterdir()),[])

    def test_downstream_failure_cleans_private_package(self):
        with self.assertRaisesRegex(RuntimeError,'lost consumer'):
            with self.prepare() as (_,path):
                self.assertTrue(path.is_file())
                raise RuntimeError('lost consumer')
        self.assertEqual(list(self.scratch.iterdir()),[])
