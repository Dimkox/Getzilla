"""Actual Git objects and a fixed product profile; never host deployment authority."""
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import zlib

from getzilla_factory.contracts import ContractError
from getzilla_factory import product_delivery
from getzilla_factory.product_delivery import describe_claw_target_source


SOURCE = Path(__file__).resolve().parents[2]
FILES = (
    "factory/runtime/gf_deploy.sh",
    "factory/runtime/gf_deploy_next.py",
    "factory/runtime/getzilla-factory.service.in",
    "factory/runtime/getzilla-factory-worker.service.in",
    "factory/pyproject.toml",
    "factory/src/getzilla_factory/server.py",
)
ROOT_TASK = "00000000-0000-4000-8000-000000000001"
CHILD_TASK = "00000000-0000-4000-8000-000000000002"


def git(root, *args):
    return subprocess.check_output((shutil.which("git"), *args), cwd=root, timeout=30)


def commit(root):
    git(root, "add", "--", ".")
    git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid.local",
        "commit", "--no-gpg-sign", "-m", "target source fixture")
    return git(root, "rev-parse", "HEAD").decode("ascii").strip(), git(
        root, "rev-parse", "HEAD^{tree}").decode("ascii").strip()


def copy_fixture_sources(root):
    """Use retained tested source bytes, including in an installed payload without .git."""
    for path in FILES:
        file = root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes((SOURCE / path).read_bytes())


@contextmanager
def source_fixture():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        git(root, "init", "--initial-branch=main")
        copy_fixture_sources(root)
        sha, tree = commit(root)
        profile = (str(root), "Dimkox/Getzilla", ROOT_TASK, "claw", CHILD_TASK)
        yield root, profile, sha, tree


@contextmanager
def qualified_fixture_git():
    """Only for disposable Git object tests on a UID-remapped fixture host."""
    try:
        product_delivery._trusted_host_git()
    except ContractError:
        # The production validator stays strict. This explicit test override
        # exercises real Git object validation independently of mount UID maps.
        fixed = Path("/usr/bin/git")
        if os.name != "posix" or not fixed.is_file() or fixed.resolve() != fixed:
            raise unittest.SkipTest("fixture has no fixed POSIX Git executable")
        with patch.object(product_delivery, "_trusted_host_git", return_value=str(fixed)):
            yield
    else:
        yield


class TrustedHostGitTests(unittest.TestCase):
    def test_unsupported_platform_refuses_without_executable_lookup(self):
        with patch.object(product_delivery.os, "name", "nt"):
            with self.assertRaisesRegex(ContractError, "native_target_source_unavailable"):
                product_delivery._trusted_host_git()

    @unittest.skipUnless(os.name == "posix", "POSIX fixed host Git")
    def test_actual_fixed_host_path_is_admitted_only_when_root_owned_and_closed(self):
        fixed = Path("/usr/bin/git")
        try:
            chain = [path.lstat() for path in fixed.parents]
            executable = fixed.lstat()
            trusted = (fixed.resolve(strict=True) == fixed and
                all(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 for info in chain)
                and stat.S_ISREG(executable.st_mode) and executable.st_uid == 0 and not executable.st_mode & 0o022
                and bool(executable.st_mode & 0o111))
        except OSError:
            trusted = False
        if trusted:
            self.assertEqual(product_delivery._trusted_host_git(), str(fixed))
        else:
            with self.assertRaisesRegex(ContractError, "native_target_source_unavailable"):
                product_delivery._trusted_host_git()

    @unittest.skipUnless(os.name == "posix" and Path("/usr/bin/git").is_file(), "POSIX fixed host Git")
    def test_root_custody_is_required_for_executable_and_each_ancestor(self):
        fixed = Path("/usr/bin/git")

        def lstat(path, invalid=None, owner=0, extra=0):
            mode = (stat.S_IFREG if path == fixed else stat.S_IFDIR) | 0o755
            return SimpleNamespace(st_uid=owner if path == invalid else 0,
                                   st_mode=mode | (extra if path == invalid else 0))

        with patch.object(Path, "lstat", autospec=True, side_effect=lstat):
            self.assertEqual(product_delivery._trusted_host_git(), str(fixed))
        for path in (fixed, *fixed.parents):
            for owner, extra in ((1000, 0), (0, 0o020), (0, 0o002)):
                with self.subTest(path=path, owner=owner, extra=extra), patch.object(
                    Path, "lstat", autospec=True, side_effect=lambda p: lstat(p, path, owner, extra)
                ), self.assertRaisesRegex(ContractError, "native_target_source_unavailable"):
                    product_delivery._trusted_host_git()


@unittest.skipUnless(os.name == "posix", "Claw source observer is POSIX only")
class ClawTargetSourceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(qualified_fixture_git())

    def test_exact_sources_describe_packet_claw_only_without_claiming_native_authority(self):
        with source_fixture() as (root, profile, sha, tree):
            index = (root / ".git/index").read_bytes()
            refs = git(root, "for-each-ref", "--format=%(refname) %(objectname)")
            result = describe_claw_target_source(profile, sha, tree)
            self.assertEqual("fixed-claw-factory-release", result["adapter"])
            self.assertEqual("packet-worker", result["source_mode"])
            self.assertEqual("blocked_native_authority", result["state"])
            self.assertFalse(result["qualified"])
            self.assertFalse(result["activation_enabled"])
            self.assertFalse(result["host_verified"])
            self.assertFalse(result["runtime_profile_verified"])
            self.assertEqual("/opt/getzilla-factory/releases", result["layout"]["releases"])
            self.assertEqual("/var/lib/getzilla-factory", result["layout"]["persistent_data"])
            self.assertEqual("/etc/getzilla-factory", result["layout"]["configuration"])
            self.assertEqual("getzilla-factory-pgdata", result["layout"]["database_volume"])
            self.assertEqual(sha, result["source_sha"])
            self.assertEqual(tree, result["source_tree"])
            for name in FILES:
                self.assertEqual(sha256(git(root, "show", f"{sha}:{name}")).hexdigest(),
                                 result["source_files"][name]["sha256"])
            self.assertEqual(index, (root / ".git/index").read_bytes())
            self.assertEqual(refs, git(root, "for-each-ref", "--format=%(refname) %(objectname)"))
            self.assertEqual(b"", git(root, "--no-optional-locks", "status", "--porcelain"))
            narrowed = describe_claw_target_source((*profile[:4], ""), sha, tree)
            self.assertNotEqual(result["product_profile_digest"], narrowed["product_profile_digest"])

    @unittest.skipUnless(os.name == "posix", "POSIX source custody")
    def test_relative_path_git_cannot_run_repository_executable(self):
        with source_fixture() as (root, profile, sha, tree), tempfile.TemporaryDirectory() as process:
            process = Path(process)
            host_git = Path(shutil.which("git")).resolve(strict=True)
            selected = process / "relative-bin"
            selected.mkdir()
            (selected / "git").symlink_to(host_git)
            repository_bin = root / "relative-bin"
            repository_bin.mkdir()
            marker = root / "repository-git-ran"
            executable = repository_bin / "git"
            executable.write_text(f'#!/bin/sh\nprintf inert > "{marker}"\nexec "{host_git}" "$@"\n')
            executable.chmod(0o755)
            cwd = Path.cwd()
            try:
                os.chdir(process)
                with patch.dict(os.environ, {"PATH": "relative-bin"}):
                    result = describe_claw_target_source(profile, sha, tree)
            finally:
                os.chdir(cwd)
            self.assertEqual(result["state"], "blocked_native_authority")
            self.assertFalse(marker.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX source custody")
    def test_corrupted_commit_object_cannot_retain_source_identity(self):
        with source_fixture() as (root, profile, sha, tree):
            raw = git(root, "cat-file", "commit", sha) + b"unexpected message\n"
            path = root / ".git/objects" / sha[:2] / sha[2:]
            path.chmod(0o600)
            path.write_bytes(zlib.compress(f"commit {len(raw)}\0".encode() + raw))
            with self.assertRaisesRegex(ContractError, "native_target_source"):
                describe_claw_target_source(profile, sha, tree)

    @unittest.skipUnless(os.name == "posix", "POSIX source custody")
    def test_corrupted_tree_membership_cannot_return_different_source_blob(self):
        for suffix in ("^{tree}", ":factory", ":factory/runtime"):
            with self.subTest(suffix=suffix), source_fixture() as (root, profile, sha, tree):
                expected = git(root, "rev-parse", sha + suffix).decode().strip()
                deploy = root / FILES[0]
                deploy.write_text(deploy.read_text() + "\n# inert alternate source fixture\n")
                newer, _ = commit(root)
                replacement = git(root, "rev-parse", newer + suffix).decode().strip()
                raw = git(root, "cat-file", "tree", replacement)
                self.assertNotEqual(expected, replacement)
                git(root, "checkout", "--detach", sha)
                path = root / ".git/objects" / expected[:2] / expected[2:]
                path.chmod(0o600)
                path.write_bytes(zlib.compress(f"tree {len(raw)}\0".encode() + raw))
                with self.assertRaisesRegex(ContractError, "native_target_source"):
                    describe_claw_target_source(profile, sha, tree)

    def test_unknown_target_or_foreign_profile_is_refused_before_git(self):
        with source_fixture() as (root, profile, sha, tree):
            variants = (
                (str(root), "other/repo", ROOT_TASK, "claw", CHILD_TASK),
                (str(root), "Dimkox/Getzilla", ROOT_TASK, "elsewhere", CHILD_TASK),
                (*profile[:4], ROOT_TASK),
                (*profile[:4], f"{CHILD_TASK},{CHILD_TASK}"),
            )
            for variant in variants:
                with self.subTest(variant=variant), self.assertRaisesRegex(ContractError, "native_target_profile"):
                    describe_claw_target_source(variant, sha, tree)

    def test_profile_tuple_mentions_do_not_prove_native_profile_reader(self):
        with source_fixture() as (root, profile, _sha, _tree):
            server = root / FILES[5]
            server.write_text(server.read_text(encoding="utf-8").replace(
                'FACTORY_PRODUCT_{name}', 'UNRELATED_PRODUCT_{name}',
            ), encoding="utf-8", newline="\n")
            sha, tree = commit(root)
            with self.assertRaisesRegex(ContractError, "native_target_layout_unsupported"):
                describe_claw_target_source(profile, sha, tree)

    def test_changed_coordinator_root_is_not_the_fixed_target(self):
        with source_fixture() as (root, profile, _sha, _tree):
            coordinator = root / FILES[1]
            coordinator.write_text(coordinator.read_text(encoding="utf-8").replace(
                'ROOT = Path("/opt/getzilla-factory")', 'ROOT = Path("/var/lib/getzilla-factory")',
            ), encoding="utf-8", newline="\n")
            sha, tree = commit(root)
            with self.assertRaisesRegex(ContractError, "native_target_layout_unsupported"):
                describe_claw_target_source(profile, sha, tree)

    def test_stale_source_or_changed_data_layout_cannot_be_compatible(self):
        with source_fixture() as (root, profile, sha, tree):
            unit = root / FILES[2]
            unit.write_text(unit.read_text(encoding="utf-8").replace(
                "WorkingDirectory=/var/lib/getzilla-factory", "WorkingDirectory=/opt/getzilla-factory/current",
            ), encoding="utf-8", newline="\n")
            newer_sha, newer_tree = commit(root)
            with self.assertRaisesRegex(ContractError, "native_target_source_mismatch"):
                describe_claw_target_source(profile, sha, tree)
            with self.assertRaisesRegex(ContractError, "native_target_layout_unsupported"):
                describe_claw_target_source(profile, newer_sha, newer_tree)
