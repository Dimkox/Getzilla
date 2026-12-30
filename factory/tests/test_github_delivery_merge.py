"""Read-only native merged-effect proof: synthetic REST, actual local Git."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from factory.tests.test_github_delivery import subject
from factory.tests.test_github_delivery_branch import LocalGitFixtureRunner
from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.github_delivery_transport import GhBranchTransport
from getzilla_factory.github_delivery_merge import GhMergeObserver, MergeExpectation


@unittest.skipUnless(sys.platform == "linux", "pinned native Git runs on Linux")
class MergedEffectTests(unittest.TestCase):
    def setUp(self, *, native_regression=False):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        repo = root / "repo"
        repo.mkdir()
        git = Path(shutil.which("git")).resolve()
        gh = root / "gh"
        gh.write_bytes(b"fixture")
        gh.chmod(0o700)

        def run(*argv):
            return subprocess.check_output((str(git), "-C", str(repo), *argv),
                stderr=subprocess.STDOUT).decode("ascii").strip()

        run("init", "-q")
        run("config", "user.name", "test")
        run("config", "user.email", "test@example.invalid")
        if native_regression:
            # Keep the actual failing assertion in the reviewed parent tree.
            # A missing unittest module is not a semantic RED and must not pass.
            (repo / "b.py").write_text("def answer():\n    return 0\n", encoding="utf-8")
            (repo / "test_b.py").write_text("import unittest\nfrom b import answer\n"
                "class ProductTest(unittest.TestCase):\n"
                "    def test_answer(self):\n        self.assertEqual(answer(), 42)\n", encoding="utf-8")
            run("add", "b.py", "test_b.py")
        for item in ("base", "head"):
            (repo / "payload.txt").write_text(item, encoding="utf-8", newline="\n")
            run("add", "payload.txt")
            run("commit", "-qm", item)
            if item == "base":
                base = run("rev-parse", "HEAD")
        head = run("rev-parse", "HEAD")
        run("checkout", "-q", "--detach", base)
        run("merge", "--no-ff", "-m", "fixture merge", head)
        merged = run("rev-parse", "HEAD")
        tree = run("rev-parse", "HEAD^{tree}")
        self.value = replace(subject(), base_sha=base, head_sha=head)
        self.expectation = MergeExpectation(self.value, 42, merged, tree)
        self.authority = Mock(return_value=True)
        self.calls = []
        self.pr = {
            "number": 42, "merged": True, "state": "closed", "draft": False,
            "body": "<!-- getzilla-delivery:" + self.value.operation_key + " -->",
            "merge_commit_sha": merged, "maintainer_can_modify": False,
            "base": {"sha": base, "ref": self.value.base_ref, "repo": {"full_name": self.value.repository_id}},
            "head": {"sha": head, "ref": self.value.head_ref, "repo": {"full_name": self.value.repository_id}},
        }
        self.commit = {"sha": merged, "parents": [{"sha": base}, {"sha": head}], "tree": {"sha": tree}}
        self.inventory = [self.pr]
        self.tip = merged
        outer = self
        real = LocalGitFixtureRunner()

        class Runner:
            def run(self, **kw):
                argv = kw["argv"]
                outer.calls.append(argv)
                if argv[0] == str(git):
                    return real.run(**kw)
                if "GET" not in argv:
                    raise AssertionError("only read operations expected")
                endpoint = argv[argv.index("GET") + 1]
                if endpoint.endswith("/pulls/42"):
                    value = outer.pr
                elif endpoint.endswith("/git/commits/" + merged):
                    value = outer.commit
                elif endpoint.endswith("/pulls"):
                    value = outer.inventory
                elif endpoint.endswith("/git/ref/heads/" + outer.value.base_ref):
                    value = {"ref": "refs/heads/" + outer.value.base_ref,
                             "object": {"type": "commit", "sha": outer.tip}}
                elif endpoint.endswith("/git/ref/heads/" + outer.value.head_ref):
                    return SimpleNamespace(returncode=1, stdout=b"", stderr=b"gh: Not Found (HTTP 404)\n")
                else:
                    value = {"full_name": outer.value.repository_id, "default_branch": outer.value.base_ref}
                return SimpleNamespace(returncode=0, stdout=json.dumps(value).encode(), stderr=b"")

        transport = GhBranchTransport(repository_id=self.value.repository_id, base_ref=self.value.base_ref,
            gh_path=gh, gh_sha256=sha256(gh.read_bytes()).hexdigest(), repository_root=repo,
            git_path=git, git_sha256=sha256(git.read_bytes()).hexdigest(), runner=Runner(),
            auth_environment=lambda: {"HOME": str(root)})
        self.observer = GhMergeObserver(transport)
        self.run = run

    def observe(self):
        return self.observer.observe_merged(self.expectation, authority=self.authority)

    def test_exact_merge_observation_and_advanced_base(self):
        self.run("commit", "--allow-empty", "-qm", "later")
        self.tip = self.run("rev-parse", "HEAD")
        proof = self.observe()
        self.assertEqual(proof.expectation, self.expectation)
        self.assertEqual(proof.observed_base_tip, self.tip)
        self.assertEqual(proof.operation_key, self.expectation.operation_key)
        self.assertEqual(proof.to_dict()["subject"]["head_sha"], self.value.head_sha)
        self.assertTrue(all("POST" not in argv and "push" not in argv for argv in self.calls))

    def test_advanced_remote_tip_absent_locally_is_fetched_for_ancestry(self):
        repo=self.observer.transport.repository_root
        other=repo.parent/'remote-only'
        subprocess.check_call(('git','clone','-q','--no-hardlinks',str(repo),str(other)))
        subprocess.check_call(('git','-C',str(other),'config','user.name','fixture'))
        subprocess.check_call(('git','-C',str(other),'config','user.email','fixture@example.invalid'))
        subprocess.check_call(('git','-C',str(other),'checkout','-q','--detach',self.expectation.merge_sha))
        subprocess.check_call(('git','-C',str(other),'commit','--allow-empty','-qm','remote only tip'))
        self.tip=subprocess.check_output(('git','-C',str(other),'rev-parse','HEAD'),text=True).strip()
        with self.assertRaises(subprocess.CalledProcessError):
            self.run('cat-file','-t',self.tip)
        def fetch(value,sha):
            self.assertEqual(value,self.value)
            self.assertEqual(sha,self.tip)
            self.run('fetch','--no-tags','--no-write-fetch-head',str(other),sha)
        with patch.object(self.observer.transport,'fetch_merge_object',side_effect=fetch) as fetched:
            proof=self.observe()
        fetched.assert_called_once_with(self.value,self.tip)
        self.assertEqual(proof.observed_base_tip,self.tip)
        self.assertEqual(self.run('rev-parse','HEAD'),self.expectation.merge_sha)

    def test_workflow_root_fast_forward_only_from_clean_exact_base(self):
        self.run('checkout','-q','--detach',self.value.base_sha)
        root=self.observer.transport.repository_root
        (root/'payload.txt').write_text('uncommitted user change')
        with self.assertRaisesRegex(DeliveryError,'continuation_root_not_clean'):
            self.observer.transport.advance_workflow_root(self.value,self.expectation.merge_sha)
        self.assertEqual(self.run('rev-parse','HEAD'),self.value.base_sha)
        self.assertEqual((root/'payload.txt').read_text(),'uncommitted user change')
        self.run('restore','--','payload.txt')
        self.observer.transport.advance_workflow_root(self.value,self.expectation.merge_sha)
        self.assertEqual(self.run('rev-parse','HEAD'),self.expectation.merge_sha)
        self.assertEqual(self.run('status','--porcelain'),'')

    def test_unmerged_and_ambiguous_proposal_refused(self):
        self.pr["merged"] = False
        with self.assertRaises(DeliveryError):
            self.observe()
        self.pr["merged"] = True
        self.inventory.append(self.pr.copy())
        with self.assertRaises(DeliveryError):
            self.observe()

    def test_wrong_parent_tree_and_base_tip_refused(self):
        parents = self.commit["parents"]
        self.commit["parents"] = parents[::-1]
        with self.assertRaises(DeliveryError):
            self.observe()
        self.commit["parents"] = parents
        tree = self.commit["tree"]
        self.commit["tree"] = {"sha": "e" * 40}
        with self.assertRaises(DeliveryError):
            self.observe()
        self.commit["tree"] = tree
        self.tip = self.value.base_sha
        with self.assertRaises(DeliveryError):
            self.observe()

    def test_exact_native_marker_and_local_tree_required(self):
        body = self.pr["body"]
        self.pr["body"] = body + body
        with self.assertRaises(DeliveryError):
            self.observe()
        self.pr["body"] = body
        self.expectation = replace(self.expectation, merge_tree="e" * 40)
        self.commit["tree"] = {"sha": "e" * 40}
        with self.assertRaisesRegex(DeliveryError, "merge_local_commit_conflict"):
            self.observe()

    def test_authority_refusal_does_not_read(self):
        self.authority.return_value = False
        with self.assertRaises(DeliveryError):
            self.observe()
        self.assertFalse(self.calls)
