"""IntakeContextSource: verified base and handoffs on the exact base of `main`."""
from functools import partial
from dataclasses import asdict, dataclass, replace
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from getzilla_factory.contracts import ArchitectureHandoffV1, GovernanceHandoffV1, TaskLimitsV1
from getzilla_factory.github_intake import GitHubIssueProjection, IssueRejected
from getzilla_factory.planner import PlanNode
from getzilla_factory.github_intake_preparer import IntakeContext, configure
from getzilla_factory import github_intake_context as module
from getzilla_factory.github_intake_context import HEADS_URL, PLANNING_MARKER
from getzilla.architecture_diff import run_git_read
from getzilla_factory.models import Actor

RepositoryIntakeContextSource = partial(module.RepositoryIntakeContextSource, read_git=run_git_read)
BASE = 'b' * 40
DIGESTS = {'architecture_digest': 'c' * 64, 'architecture_evidence_digest': 'd' * 64}
GOVERNANCE_DIGEST = 'e' * 64


def evidence(root, *, base_sha, head_sha, pre_risk):
    return dict(DIGESTS, architecture_contract_version=1, exact_base_sha=base_sha, exact_head_sha=head_sha,
                head_kind='commit', fitness_status='pass', overall_status='pass', pre_risk=pre_risk)


def handoff(snapshot, *, architecture, base_sha, head_sha, now=None):
    return GovernanceHandoffV1(governance_contract_version=1, governance_digest=GOVERNANCE_DIGEST,
                               governance_evidence_digest='f' * 64, architecture_digest=architecture['architecture_digest'],
                               exact_base_sha=base_sha, exact_head_sha=head_sha)


@dataclass(frozen=True)
class ForeignHandoff:
    """The handoff class of the Getzilla governance module: the same fields, another type."""
    governance_contract_version: int
    governance_digest: str
    governance_evidence_digest: str
    architecture_digest: str
    exact_base_sha: str
    exact_head_sha: str

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class ForeignHandoffWithNote(ForeignHandoff):
    """A document with one field more than the contract closes."""
    note: str = 'outside the contract'


def foreign_handoff(snapshot, *, architecture, base_sha, head_sha, now=None):
    return ForeignHandoff(1, GOVERNANCE_DIGEST, 'f' * 64, architecture['architecture_digest'], base_sha, head_sha)


def git(root, *arguments):
    done = subprocess.run(['git', *arguments], cwd=root, capture_output=True, text=True, check=False,
                          env=dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null'))
    if done.returncode:
        raise AssertionError(done.stderr)
    return done.stdout.strip()


def answer(sha):
    return json.dumps({'ref': 'refs/heads/main', 'object': {'sha': sha, 'type': 'commit'}}).encode()


def trusted():
    return evidence, handoff, Mock()


PLAN = PlanNode(node_key='fix', title='Fix', acceptance=('AC-001',), invariants=(), forbidden=(), files=('README.md',),
                forbidden_files=(), red_check='red', green_check='green')


class RepositoryIntakeContextSourceTests(unittest.TestCase):
    """The worker is never root here: owner_uid > 0 refuses a clone owned by root.

    The module refuses root as the intake worker, so these tests do not run as root.
    """

    def setUp(self):
        import tempfile
        from pathlib import Path
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'clone'
        git(self.temporary.name, 'init', '-q', '-b', 'main', str(self.root))
        git(self.root, 'config', 'user.name', 'fixture')
        git(self.root, 'config', 'user.email', 'fixture@example.invalid')
        (self.root / 'README.md').write_text('fixture\n')
        git(self.root, 'add', '.')
        git(self.root, 'commit', '-qm', 'fixture')
        git(self.root, 'remote', 'add', 'origin', 'https://github.com/Dimkox/Getzilla.git')
        self.base = git(self.root, 'rev-parse', 'HEAD')
        self.owner = self.root.stat().st_uid
        # The clone belongs to another account: the worker is neither owner nor group member.
        for target in ('os.geteuid', 'os.getegid', 'os.getgroups'):
            self.addCleanup(setattr, os, target[3:], getattr(os, target[3:]))
        self.patchers = [patch.object(module.os, 'geteuid', return_value=self.root.stat().st_uid + 1),
                         patch.object(module.os, 'getegid', return_value=self.root.stat().st_gid + 1),
                         patch.object(module.os, 'getgroups', return_value=[])]
        for patcher in self.patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.projection = GitHubIssueProjection('dimkox/getzilla', 850, 'a' * 64, PLAN)
        self.source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base), trusted=trusted)

    def test_verified_base_reads_the_head_of_main_through_the_injected_fetch(self):
        seen = []

        def fetch(url):
            seen.append(url)
            return answer(self.base)

        self.assertEqual(RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch, trusted=trusted).verified_base('Dimkox/Getzilla'), self.base)
        self.assertEqual(seen, [HEADS_URL])

    def test_linux_branch_context_rejects_main_even_at_same_sha(self):
        branch = "l5/linux-only-20261225"
        raw = json.dumps({"ref": "refs/heads/" + branch,
                          "object": {"sha": self.base, "type": "commit"}}).encode()
        fetch = Mock(return_value=raw)
        source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch,
                                               trusted=trusted, base_ref=branch)
        self.assertEqual(source.verified_base("Dimkox/Getzilla"), self.base)
        fetch.assert_called_once_with(HEADS_URL.removesuffix("main") + branch)
        fetch.return_value = answer(self.base)
        with self.assertRaises(IssueRejected):
            source.verified_base("Dimkox/Getzilla")
        with self.assertRaises(ValueError):
            RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch,
                                          trusted=trusted, base_ref="untrusted")

    def test_linux_branch_context_identity_is_distinct_from_main_at_same_sha(self):
        branch = module.LINUX_ONLY_BRANCH
        raw = json.dumps({"ref": "refs/heads/" + branch,
                          "object": {"sha": self.base, "type": "commit"}}).encode()
        source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=Mock(return_value=raw),
                                               trusted=trusted, base_ref=branch)
        for projection in (self.projection, replace(self.projection, owner_label=(1, "2026-12-10T00:00:00Z"))):
            with self.subTest(owner_label=projection.owner_label):
                main = self.source.build_context(projection, self.base)
                linux = source.build_context(projection, self.base)
                self.assertEqual(source.build_context(projection, self.base), linux)
                self.assertEqual(main.architecture, linux.architecture)
                self.assertEqual(main.governance, linux.governance)
                self.assertEqual(main.policy_digest, linux.policy_digest)
                self.assertEqual(main.limits, linux.limits)
                self.assertEqual(main.route_id, "github-" + projection.source_digest[:12])
                self.assertEqual(main.change_id, f"issue-{projection.number}-{projection.source_digest[:8]}")
                legacy = dict(planning=PLANNING_MARKER, exact_base_sha=self.base,
                              source_digest=projection.source_digest, plan=asdict(projection.plan))
                if projection.owner_label is not None:
                    legacy.update(packet_version=2, owner_label=projection.owner_label)
                self.assertEqual(main.spec_digest, module.canonical_digest(legacy))
                self.assertNotEqual(main.route_id, linux.route_id)
                self.assertNotEqual(main.change_id, linux.change_id)
                self.assertNotEqual(main.spec_digest, linux.spec_digest)

    def test_linux_source_cannot_enter_legacy_main_admission(self):
        branch = module.LINUX_ONLY_BRANCH
        fetch = Mock()
        source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch, trusted=trusted,
                                               base_ref=branch)
        actor = Actor("claw-operator", "operator", frozenset({"task:submit"}), frozenset({"Dimkox/Getzilla"}))
        with self.assertRaisesRegex(ValueError, "branch-aware admission"):
            configure(lambda: actor, source)
        fetch.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "systemd intake")
    def test_linux_branch_clone_reads_only_exact_branch(self):
        from getzilla_factory import intake_clone as clone
        from pathlib import Path
        from tempfile import TemporaryDirectory
        branch = "l5/linux-only-20261225"
        git(self.root, "branch", branch, self.base)
        self.addCleanup(os.umask, os.umask(0o022))
        with TemporaryDirectory() as folder, patch.object(os, "geteuid", return_value=self.owner):
            state = Path(folder)
            calls = []
            def offline(root, *args):
                calls.append(args)
                if "fetch" in args:
                    self.assertIn("refs/heads/" + branch + ":refs/remotes/origin/" + branch, args)
                    args = tuple(str(self.root) if arg == clone.URL else arg for arg in args)
                return git(root, *args)
            with patch.object(clone, "_git", offline):
                clone.prepare(state, self.base, base_ref=branch)
                self.assertEqual((state / "clone" / ".git/HEAD").read_text().strip(), self.base)
                with self.assertRaises(ValueError):
                    clone.prepare(state, "0" * 40, base_ref=branch)
                with self.assertRaises(ValueError):
                    clone.prepare(state, self.base, base_ref="untrusted")

    @unittest.skipUnless(sys.platform == "linux", "systemd intake")
    def test_linux_branch_fetch_sandbox_allows_only_fixed_refspec(self):
        from getzilla_factory import intake_clone as clone
        branch = "l5/linux-only-20261225"
        args = clone._FETCH[:-1] + ("refs/heads/" + branch + ":refs/remotes/origin/" + branch,)
        with patch.object(subprocess, "run") as run:
            run.return_value.stdout = b""
            with self.assertRaises(ValueError):
                clone._git(self.root, *(args[:-1] + ("refs/heads/untrusted:refs/remotes/origin/untrusted",)))
            run.assert_not_called()
            clone._git(self.root, *args)
            command, = run.call_args.args
            self.assertIn("--clearenv", command)
            self.assertIn("--disable-userns", command)
            self.assertIn("credential.helper=", command)
            self.assertIn("http.followRedirects=false", command)
            self.assertEqual(run.call_args.kwargs["env"], {})

    def test_linux_branch_reader_accepts_only_fixed_public_ref(self):
        from getzilla_factory import github_reader as reader
        path = "/repos/Dimkox/Getzilla/git/ref/heads/l5/linux-only-20261225"
        with patch.object(reader, "HTTPSConnection") as connection:
            client = connection.return_value
            client.getresponse.return_value.status = 404
            metadata, data = reader.read_response(path)
            self.assertEqual((metadata["status"], data), (404, b""))
            client.request.assert_called_once()
            self.assertEqual(client.request.call_args.args[:2], ("GET", path))
            for bad in (path + "/other", path.replace("Dimkox", "Other"), path + "?x=1"):
                with self.assertRaises(ValueError):
                    reader.read_response(bad)
            self.assertEqual(connection.call_count, 1)

    @unittest.skipUnless(sys.platform == "linux", "systemd intake")
    def test_even_readonly_clone_must_not_belong_to_worker(self):
        with patch.object(os, "geteuid", return_value=self.owner), patch.object(os, "statvfs") as vfs:
            vfs.return_value.f_flag = os.ST_RDONLY
            with self.assertRaises(ValueError):
                RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=Mock(), trusted=trusted)

    @unittest.skipUnless(sys.platform == "linux", "systemd intake")
    def test_fetch_public_main_and_reuse_sync_clone(self):
        from getzilla_factory import intake_clone as clone
        from pathlib import Path
        from tempfile import TemporaryDirectory
        self.addCleanup(os.umask, os.umask(0o022))
        with TemporaryDirectory() as folder, patch.object(os, "geteuid", return_value=self.owner):
            state = Path(folder)
            out = state / "clone"
            calls = []

            def offline(root, *args):
                calls.append(args)
                if "fetch" in args:
                    self.assertIn("https://github.com/Dimkox/Getzilla.git", args)
                    self.assertIn("--no-tags", args)
                    self.assertIn("--no-recurse-submodules", args)
                    args = tuple(str(self.root) if arg == clone.URL else arg for arg in args)
                return git(root, *args)

            with patch.object(clone, "_git", offline):
                clone.prepare(state, self.base)
                first = (out / ".git/objects").stat().st_ino
                self.assertEqual((out / ".git/HEAD").read_text().strip(), self.base)
                self.assertEqual(out.stat().st_mode & 0o777, 0o755)
                self.assertEqual(out.stat().st_uid, self.owner)
                clone.prepare(state, self.base)
                self.assertEqual((out / ".git/objects").stat().st_ino, first)
                self.assertEqual(sum("fetch" in c for c in calls), 2)
                with self.assertRaises(ValueError):
                    clone.prepare(state, "0" * 40)
                self.assertEqual((out / ".git/HEAD").read_text().strip(), self.base)
                before = len(calls)
                link = out / "foreign"
                link.symlink_to(self.root)
                with self.assertRaises(ValueError):
                    clone.prepare(state, self.base)
                link.unlink()
                self.assertEqual(len(calls), before)
                (out / ".git/config").write_text("[core]\\nrepositoryformatversion = 1\\n")
                with self.assertRaises(ValueError):
                    clone.prepare(state, self.base)
                self.assertEqual(len(calls), before)

    def test_prepare_refuses_forbidden_git_metadata_files(self):
        from getzilla_factory import intake_clone as clone
        from pathlib import Path
        from tempfile import TemporaryDirectory
        self.addCleanup(os.umask, os.umask(0o022))
        with TemporaryDirectory() as folder, patch.object(os, "geteuid", return_value=self.owner):
            state = Path(folder)
            out = state / "clone"

            def offline(root, *args):
                if "fetch" in args:
                    args = tuple(str(self.root) if arg == clone.URL else arg for arg in args)
                return git(root, *args)

            with patch.object(clone, "_git", offline):
                clone.prepare(state, self.base)
            # Each name would let a previous scan steer configuration, objects or history.
            forbidden = ("commondir", "config.worktree", "objects/info/alternates",
                         "objects/info/http-alternates", "info/grafts", "shallow", "refs/replace")
            for name in forbidden:
                marker = out / ".git" / name
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_bytes(b"")
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        clone.prepare(state, self.base)
                marker.unlink()


    @unittest.skipUnless(sys.platform == "linux", "systemd intake")
    def test_fetch_sandbox_has_no_credentials_or_host_home(self):
        from getzilla_factory import intake_clone as clone
        with patch.object(subprocess, "run") as run:
            run.return_value.stdout = b""
            for other in ("http://github.com/Dimkox/Getzilla", "https://example.invalid"):
                with self.assertRaises(ValueError):
                    clone._git(self.root, "fetch", other, "refs/heads/main")
            run.assert_not_called()
            clone._git(self.root, *clone._FETCH)
        args, kwargs = run.call_args
        command, = args
        self.assertEqual(command[0], "/usr/bin/bwrap")
        for item in ("--clearenv", "--disable-userns", "GIT_TERMINAL_PROMPT", "GIT_ALLOW_PROTOCOL", "https",
                     "TMPDIR", "/scratch", "--tmpfs",
                     "GIT_CONFIG_NOSYSTEM", "credential.helper=", "http.followRedirects=false",
                     "core.hooksPath=/dev/null", "fetch.fsckObjects=true"):
            self.assertIn(item, command)
        self.assertEqual(kwargs["env"], {})
        self.assertTrue(kwargs["check"])
        self.assertNotIn("/home", command)
        self.assertNotIn("/etc/getzilla-factory", command)
        self.assertNotIn("/var/lib/getzilla-factory", command)

    def test_multiple_origin_urls_refuse_the_checkout_even_if_last_is_trusted(self):
        for first in ("https://other.invalid/repository", "https://github.com/Dimkox/Getzilla.git"):
            git(self.root, "config", "--replace-all", "remote.origin.url", first)
            git(self.root, "config", "--add", "remote.origin.url", "https://github.com/Dimkox/Getzilla.git")
            self.source.verified_base("Dimkox/Getzilla")
            with self.assertRaisesRegex(IssueRejected, "origin"):
                self.source.build_context(self.projection, self.base)

    def test_unverified_base_is_refused_before_any_context_is_built(self):
        for name, reply in (('missing', None), ('malformed', b'{'), ('tag', json.dumps({'object': {'sha': 'c' * 40, 'type': 'tag'}}).encode()),
                            ('short', json.dumps({'object': {'sha': 'abc', 'type': 'commit'}}).encode()), ('empty', b''),
                            ('oversized', b' ' * (module.MAX_ANSWER_BYTES + 1)), ('text', 'x')):
            with self.subTest(name=name):
                def fetch(url, reply=reply):
                    if reply is None:
                        raise OSError('offline')
                    return reply

                source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch, trusted=trusted)
                build = Mock()
                source._trusted = build
                with self.assertRaises(IssueRejected):
                    source.verified_base('Dimkox/Getzilla')
                with self.assertRaises(IssueRejected):
                    source.verified_base('owner/other')
                build.assert_not_called()
        for fetch, builders in ((None, trusted), (lambda url: b'', None), (lambda url: b'', 'builders')):
            with self.subTest(fetch=fetch, builders=builders), self.assertRaises(ValueError):
                RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch, trusted=builders)
        # A builder triple that is not three callables is a refusal, not an error.
        with self.assertRaises(IssueRejected):
            RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base), trusted=lambda: (evidence, None, Mock())
                                          ).build_context(self.projection, self.base)

    def test_checkout_that_is_not_the_exact_clean_read_only_clone_is_refused(self):
        def source(verify=True):
            item = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base), trusted=Mock())
            if verify:
                item.verified_base('Dimkox/Getzilla')
            return item

        github_head = '^exact base is not the head of main read from GitHub$'
        other = self.base[:-1] + ('0' if self.base[-1] != '0' else '1')
        # A base that is not the head of main on GitHub is refused before the checkout is read,
        # even when it is a well-formed commit that exists locally. The head is read again at
        # build time: a caller cannot pass a local commit that GitHub did not name.
        for name, fetched, asked in (('GitHub names another commit', other, self.base),
                                     ('GitHub still names the base', self.base, other)):
            def fetch(url, fetched=fetched):
                return answer(fetched)

            with self.subTest(name=name):
                item = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch, trusted=trusted)
                item.verified_base('Dimkox/Getzilla')
                with self.assertRaisesRegex(IssueRejected, github_head):
                    item.build_context(self.projection, asked)
        # The owner of the clone is the account of the constructor argument, nothing else.
        for bad in (None, '1000', True, 0, -1, 1000.0):
            with self.subTest(owner_uid=bad), self.assertRaises(ValueError):
                RepositoryIntakeContextSource(self.root, owner_uid=bad, fetch=lambda url: answer(self.base),
                                              trusted=trusted)
        # The worker never owns the clone it reads.
        with patch.object(module.os, 'geteuid', return_value=self.owner), self.assertRaises(ValueError):
            RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
                                          trusted=trusted)

        def refusing(message, owner=None):
            """The clone is read in its current state, with working trusted builders."""
            item = RepositoryIntakeContextSource(
                self.root, owner_uid=self.owner if owner is None else owner, fetch=lambda url: answer(self.base),
                trusted=lambda: self.fail('the clone check must refuse before any handoff is built'))
            item.verified_base('Dimkox/Getzilla')
            with self.assertRaisesRegex(IssueRejected, message):
                item.build_context(self.projection, self.base)

        clean = '^trusted checkout is not clean$'
        writable = '^trusted checkout must not be writable by the intake worker$'
        owned = '^trusted checkout is not owned by the expected account$'
        (self.root / 'untracked.txt').write_text('x')
        refusing(clean)
        (self.root / 'untracked.txt').unlink()
        (self.root / 'README.md').write_text('changed\n')
        refusing(clean)
        git(self.root, 'checkout', '-q', '--', 'README.md')
        git(self.root, 'commit', '-q', '--allow-empty', '-m', 'later')
        refusing('^trusted checkout is not at the verified base$')
        git(self.root, 'reset', '-q', '--hard', self.base)
        for url in ('https://github.com/owner/other.git', 'https://evil.example/github.com/Dimkox/Getzilla.git',
                    'https://github.com/Dimkox/Getzilla.git/evil', 'ssh://git@evil.example/Dimkox/Getzilla.git',
                    'https://evil.example/https://github.com/Dimkox/Getzilla.git',
                    'ssh://git@evil.example/git@github.com:Dimkox/Getzilla.git',
                    '/srv/mirror/https://github.com/Dimkox/Getzilla', 'https://github.com/Dimkox/Getzilla.git.evil'):
            git(self.root, 'remote', 'set-url', 'origin', url)
            refusing('^trusted checkout origin is not Dimkox/Getzilla$')
        git(self.root, 'remote', 'set-url', 'origin', 'git@github.com:Dimkox/Getzilla.git')
        (self.root / '.git' / 'info' / 'grafts').write_text(self.base + '\n')
        refusing('^trusted checkout must have no grafts and must not be shallow$')
        (self.root / '.git' / 'info' / 'grafts').unlink()
        (self.root / '.git' / 'shallow').write_text('')
        refusing('^trusted checkout must have no grafts and must not be shallow$')
        (self.root / '.git' / 'shallow').unlink()
        alternates = self.root / '.git' / 'objects' / 'info' / 'alternates'
        alternates.parent.mkdir(exist_ok=True)
        alternates.write_text('/srv/other/objects\n')
        refusing('^trusted checkout must not use object alternates$')
        alternates.unlink()
        # The clone must belong to the expected account: any other owner is refused.
        refusing(owned, owner=self.owner + 2)  # the worker of these tests is owner + 1
        # Root is never a trusted intake worker.
        with patch.object(module.os, 'geteuid', return_value=0):
            refusing(writable)
        # The configuration of the clone cannot run a command under the worker.
        marker = self.root.parent / 'fsmonitor-ran'
        git(self.root, 'config', 'core.fsmonitor', 'touch ' + str(marker))
        self.source.build_context(self.projection, self.base)
        self.assertFalse(marker.exists())
        git(self.root, 'config', '--unset', 'core.fsmonitor')
        nested = self.root / 'docs'
        nested.mkdir()
        (nested / 'README.md').write_text('x\n')
        git(self.root, 'add', '.')
        git(self.root, 'commit', '-qm', 'docs')
        self.base = git(self.root, 'rev-parse', 'HEAD')
        # Git writes new objects with the umask of the test account; the clone must stay read-only.
        for path in self.root.rglob('*'):
            path.chmod(path.stat().st_mode & ~0o022)
        (nested / 'README.md').chmod(0o666)
        refusing(writable)
        (nested / 'README.md').chmod(0o644)
        nested.chmod(0o775)
        (self.root / '.git' / 'config').chmod(0o666)
        refusing(writable)
        (self.root / '.git' / 'config').chmod(0o644)
        nested.chmod(0o755)
        # The root of the clone itself, which the walk below it does not see.
        self.root.chmod(0o777)
        refusing(writable)
        self.root.chmod(0o755)
        # Any link is a refusal: inside the clone, outside it, and a dangling one.
        outside = self.root.parent / 'outside.txt'
        outside.write_text('mutable\n')
        for target in (nested / 'README.md', outside, self.root.parent / 'missing'):
            (nested / 'link.md').symlink_to(target)
            refusing('^trusted checkout must not contain links$')
            (nested / 'link.md').unlink()
        # The good clone still passes with the new base.
        self.source.build_context(self.projection, self.base)
        self.assertEqual(self.source.verified_base('Dimkox/Getzilla'), self.base)
        # The handoff builders receive the planning time of this source.
        seen = []
        moment = object()

        def recording(load, **options):
            seen.append(options.get('now'))
            return handoff(load, **dict(options, now=None))

        timed = source()
        timed._trusted = lambda: (evidence, recording, Mock())
        timed._clock = lambda: moment
        timed.build_context(self.projection, self.base)
        self.assertEqual(seen, [moment])
        # A worktree of another clone is not a clone.
        worktree = self.root.parent / 'worktree'
        git(self.root, 'worktree', 'add', '-q', str(worktree), 'HEAD')
        with self.assertRaises(IssueRejected):
            RepositoryIntakeContextSource(worktree, owner_uid=self.owner, fetch=lambda url: answer(self.base), trusted=trusted).build_context(
                self.projection, self.base)
        for bad in ('abc', self.base[:-1], 12):
            with self.subTest(base=bad), self.assertRaises(IssueRejected):
                source().build_context(self.projection, bad)

    def test_checkout_uses_isolated_git_metadata(self):
        # A required filter with no handler would break status if Git loaded the clone config.
        (self.root / '.git/info/attributes').write_text('README.md filter=fixture\n')
        git(self.root, 'config', 'filter.fixture.required', 'true')
        os.utime(self.root / 'README.md', (1000000000, 1000000000))
        self.source.build_context(self.projection, self.base)
        (self.root / 'README.md').write_text('dirty\n')
        with self.assertRaisesRegex(IssueRejected, '^trusted checkout is not clean$'):
            self.source.build_context(self.projection, self.base)

    def test_a_change_of_the_clone_during_the_handoffs_is_a_refusal(self):
        def dirty(snapshot, **options):
            (self.root / 'changed-during-build.txt').write_text('x')
            return handoff(snapshot, **options)

        item = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
                                             trusted=trusted)
        item._trusted = lambda: (evidence, dirty, Mock())
        with self.assertRaisesRegex(IssueRejected, '^trusted checkout is not clean$'):
            item.build_context(self.projection, self.base)

    def test_a_handoff_of_the_governance_module_is_read_through_the_contract(self):
        item = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
                                             trusted=trusted)
        expected = item.build_context(self.projection, self.base)
        item._trusted = lambda: (evidence, foreign_handoff, Mock())
        self.assertEqual(item.build_context(self.projection, self.base), expected)
        # A handoff outside the closed contract is a refusal.
        def broken(snapshot, **options):
            return replace(foreign_handoff(snapshot, **options), governance_digest='short')

        def with_note(snapshot, **options):
            return ForeignHandoffWithNote(**asdict(foreign_handoff(snapshot, **options)))

        for name, build in (('digest outside HEX64', broken), ('field outside the closed contract', with_note)):
            with self.subTest(name=name):
                item._trusted = lambda build=build: (evidence, build, Mock())
                with self.assertRaisesRegex(IssueRejected, '^governance handoff does not match the exact base$'):
                    item.build_context(self.projection, self.base)

    def test_handoffs_are_built_on_the_pair_base_base_and_the_context_passes_the_preparer(self):
        calls, made = [], []
        snapshot = Mock()

        def evidence_spy(root, **options):
            calls.append(('evidence', root, options))
            made.append(evidence(root, **options))
            return made[-1]

        def handoff_spy(load, **options):
            calls.append(('handoff', options))
            return handoff(load, **options)

        source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
                                               trusted=lambda: (evidence_spy, handoff_spy, lambda root: snapshot))
        first = source.build_context(self.projection, self.base)
        again = source.build_context(self.projection, self.base)
        self.assertIs(type(first), IntakeContext)
        self.assertEqual(first, again)
        self.assertEqual(calls[0], ('evidence', self.root, {'base_sha': self.base, 'head_sha': self.base, 'pre_risk': 'red'}))
        self.assertEqual(calls[1][0], 'handoff')
        self.assertEqual(calls[1][1]['base_sha'], self.base)
        self.assertIs(calls[1][1]['architecture'], made[0])
        self.assertIs(calls[3][1]['architecture'], made[1])
        self.assertIsNot(made[0], made[1])
        self.assertEqual(first.architecture, ArchitectureHandoffV1(1, DIGESTS['architecture_digest'],
                                                                   DIGESTS['architecture_evidence_digest'], self.base, self.base))
        self.assertEqual(first.governance.exact_base_sha, self.base)
        self.assertEqual(first.governance.exact_head_sha, self.base)
        self.assertEqual(first.policy_digest, GOVERNANCE_DIGEST)
        self.assertEqual(first.limits, TaskLimitsV1())
        self.assertEqual(first.route_id, 'github-' + 'a' * 12)
        self.assertEqual(first.change_id, 'issue-850-' + 'a' * 8)
        self.assertEqual(first.spec_digest, module.canonical_digest({
            'planning': PLANNING_MARKER, 'exact_base_sha': self.base, 'source_digest': 'a' * 64,
            'plan': asdict(self.projection.plan)}))
        self.assertNotEqual(first.spec_digest, module.canonical_digest({
            'exact_base_sha': self.base, 'source_digest': 'a' * 64, 'plan': asdict(self.projection.plan)}))
        actor = Actor('claw-operator', 'operator', frozenset({'task:submit'}), frozenset({'Dimkox/Getzilla'}))
        _actor, prepare = configure(lambda: actor, source)
        prepared = prepare(self.projection)
        self.assertEqual(prepared['exact_base_sha'], self.base)
        self.assertEqual(prepared['route_id'], first.route_id)
        self.assertEqual(prepared['change_id'], first.change_id)
        # The identifiers do not depend on the day of the planning.
        later = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base), trusted=trusted,
                                              clock=Mock()).build_context(self.projection, self.base)
        self.assertEqual((later.route_id, later.change_id, later.spec_digest),
                         (first.route_id, first.change_id, first.spec_digest))

    def test_native_handoffs_reuse_exact_main_proofs_without_issue_projection(self):
        fetch = Mock(return_value=answer(self.base))
        build = Mock(return_value=trusted())
        source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch, trusted=build)
        architecture, governance = source.build_native_handoffs(self.base)
        self.assertEqual(fetch.call_args_list, [unittest.mock.call(HEADS_URL)] * 2)
        build.assert_called_once()
        expected = self.source.build_context(self.projection, self.base)
        self.assertEqual((architecture, governance), (expected.architecture, expected.governance))

    def test_native_handoffs_refuse_unverified_or_advanced_main(self):
        for responses in ([answer('a' * 40)], [answer(self.base), answer('a' * 40)]):
            with self.subTest(responses=len(responses)):
                build = Mock(return_value=trusted())
                source = RepositoryIntakeContextSource(
                    self.root, owner_uid=self.owner, fetch=Mock(side_effect=responses), trusted=build)
                with self.assertRaises(IssueRejected):
                    source.build_native_handoffs(self.base)
                self.assertEqual(build.call_count, len(responses) - 1)
        fetch = Mock()
        build = Mock()
        source = RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=fetch, trusted=build)
        with self.assertRaises(IssueRejected):
            source.build_native_handoffs('invalid')
        fetch.assert_not_called()
        build.assert_not_called()

    def test_native_handoffs_refuse_changed_or_writable_checkout(self):
        def changed(snapshot, **options):
            (self.root / 'README.md').write_text('modified')
            return handoff(snapshot, **options)

        source = RepositoryIntakeContextSource(
            self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
            trusted=lambda: (evidence, changed, Mock()))
        with self.assertRaisesRegex(IssueRejected, 'trusted checkout is not clean'):
            source.build_native_handoffs(self.base)
        git(self.root, 'checkout', '--', 'README.md')
        (self.root / 'README.md').chmod(0o666)
        with self.assertRaisesRegex(IssueRejected, 'must not be writable'):
            self.source.build_native_handoffs(self.base)

    def test_native_handoffs_refuse_mismatched_governance(self):
        def other(snapshot, **options):
            return replace(handoff(snapshot, **options), architecture_digest='9' * 64)

        source = RepositoryIntakeContextSource(
            self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
            trusted=lambda: (evidence, other, Mock()))
        with self.assertRaisesRegex(IssueRejected, 'governance handoff does not match'):
            source.build_native_handoffs(self.base)

    def test_a_projection_of_another_repository_is_refused_before_the_clone_is_read(self):
        outside = '^issue projection or exact base is outside the trusted intake$'
        for repository in ('owner/other', 'Dimkox/Getzilla.git', '', None, ['dimkox/getzilla']):
            with self.subTest(repository=repository):
                build = Mock()
                item = RepositoryIntakeContextSource(self.root, owner_uid=self.owner,
                                                     fetch=lambda url: answer(self.base), trusted=build)
                with self.assertRaisesRegex(IssueRejected, outside):
                    item.build_context(replace(self.projection, repository=repository), self.base)
                build.assert_not_called()
        # The repository of this project is accepted in any letter case.
        self.assertEqual(self.source.build_context(replace(self.projection, repository='DIMKOX/GETZILLA'), self.base),
                         self.source.build_context(self.projection, self.base))

    def test_unqualified_or_failing_handoffs_are_refused_without_a_partial_context(self):
        good = evidence(self.root, base_sha=self.base, head_sha=self.base, pre_risk='red')
        variants = {
            'fitness not pass': dict(good, fitness_status='fail'),
            'overall not pass': dict(good, overall_status='fail'),
            'another base': dict(good, exact_base_sha='c' * 40),
            'another head': dict(good, exact_head_sha='c' * 40),
            'tree head': dict(good, head_kind='tree'),
            'digest not hex': dict(good, architecture_digest='abc'),
        }
        for name, document in variants.items():
            with self.subTest(name=name), self.assertRaises(IssueRejected):
                RepositoryIntakeContextSource(
                    self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
                    trusted=lambda: (lambda *a, document=document, **k: document, handoff, Mock())).build_context(
                    self.projection, self.base)
        failures = {
            'handoff raises': lambda *a, **k: (_ for _ in ()).throw(RuntimeError('findings block handoff')),
            'handoff none': lambda *a, **k: None,
            'handoff other base': lambda *a, **k: replace(handoff(None, architecture=good, base_sha=self.base,
                                                                   head_sha=self.base), exact_base_sha='c' * 40),
            'handoff other architecture': lambda *a, **k: replace(
                handoff(None, architecture=good, base_sha=self.base, head_sha=self.base), architecture_digest='9' * 64),
        }
        for name, failing in failures.items():
            with self.subTest(name=name), self.assertRaises(IssueRejected):
                RepositoryIntakeContextSource(
                    self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
                    trusted=lambda: (evidence, failing, Mock())).build_context(self.projection, self.base)

        def unavailable():
            raise ImportError('getzilla is not installed')

        with self.assertRaises(IssueRejected):
            RepositoryIntakeContextSource(self.root, owner_uid=self.owner, fetch=lambda url: answer(self.base),
                                          trusted=unavailable).build_context(self.projection, self.base)

    def test_the_module_owns_no_network_client(self):
        import inspect
        text = inspect.getsource(module)
        for client in ('httpx', 'urllib', 'requests', 'socket', 'aiohttp', 'http.client'):
            self.assertNotIn(client, text)
        self.assertFalse(any(name in sys.modules and getattr(sys.modules[name], '__file__', '') == module.__file__
                             for name in ('urllib', 'httpx')))

    def test_a_changed_issue_gives_other_identifiers(self):
        other = GitHubIssueProjection('dimkox/getzilla', 851, 'b' * 64, PLAN)
        context = self.source.build_context(other, self.base)
        self.assertEqual(context.route_id, 'github-' + 'b' * 12)
        self.assertEqual(context.change_id, 'issue-851-' + 'b' * 8)


if __name__ == '__main__':
    unittest.main()
