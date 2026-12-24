"""Actual Git objects and a fixed product profile; never host deployment authority."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from getzilla_factory.contracts import ContractError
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


@contextmanager
def source_fixture():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        git(root, "init", "--initial-branch=main")
        for path in FILES:
            file = root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(git(SOURCE, "show", f"HEAD:{path}"))
        sha, tree = commit(root)
        profile = (str(root), "Dimkox/Getzilla", ROOT_TASK, "claw", CHILD_TASK)
        yield root, profile, sha, tree


class ClawTargetSourceTests(unittest.TestCase):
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
