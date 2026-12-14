"""IntakeContextSource: verified base and handoffs on the exact base of `main`."""
from dataclasses import asdict, replace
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
from getzilla_factory.github_intake_context import HEADS_URL, PLANNING_MARKER, RepositoryIntakeContextSource
from getzilla_factory.models import Actor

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
        # The clone belongs to another account: the worker is neither owner nor group member.
        for target in ('os.geteuid', 'os.getegid', 'os.getgroups'):
            self.addCleanup(setattr, os, target[3:], getattr(os, target[3:]))
        self.patchers = [patch.object(module.os, 'geteuid', return_value=self.root.stat().st_uid + 1),
                         patch.object(module.os, 'getegid', return_value=self.root.stat().st_gid + 1),
                         patch.object(module.os, 'getgroups', return_value=[])]
        for patcher in self.patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        # Git of the module sees a clone of another owner, as in real work.
        environment = patch.dict(module._GIT_ENVIRONMENT, {'GIT_TEST_ASSUME_DIFFERENT_OWNER': '1'})
        environment.start()
        self.addCleanup(environment.stop)
        self.projection = GitHubIssueProjection('dimkox/getzilla', 850, 'a' * 64, PLAN)
        self.source = RepositoryIntakeContextSource(self.root, fetch=lambda url: answer(self.base), trusted=trusted)

    def test_verified_base_reads_the_head_of_main_through_the_injected_fetch(self):
        seen = []

        def fetch(url):
            seen.append(url)
            return answer(self.base)

        self.assertEqual(RepositoryIntakeContextSource(self.root, fetch=fetch, trusted=trusted).verified_base('Dimkox/Getzilla'), self.base)
        self.assertEqual(seen, [HEADS_URL])

    def test_unverified_base_is_refused_before_any_context_is_built(self):
        for name, reply in (('missing', None), ('malformed', b'{'), ('tag', json.dumps({'object': {'sha': 'c' * 40, 'type': 'tag'}}).encode()),
                            ('short', json.dumps({'object': {'sha': 'abc', 'type': 'commit'}}).encode()), ('empty', b''),
                            ('oversized', b' ' * (module.MAX_ANSWER_BYTES + 1)), ('text', 'x')):
            with self.subTest(name=name):
                def fetch(url, reply=reply):
                    if reply is None:
                        raise OSError('offline')
                    return reply

                source = RepositoryIntakeContextSource(self.root, fetch=fetch, trusted=trusted)
                build = Mock()
                source._trusted = build
                with self.assertRaises(IssueRejected):
                    source.verified_base('Dimkox/Getzilla')
                with self.assertRaises(IssueRejected):
                    source.verified_base('owner/other')
                build.assert_not_called()
        for fetch, builders in ((None, trusted), (lambda url: b'', None), (lambda url: b'', 'builders')):
            with self.subTest(fetch=fetch, builders=builders), self.assertRaises(ValueError):
                RepositoryIntakeContextSource(self.root, fetch=fetch, trusted=builders)
        # A builder triple that is not three callables is a refusal, not an error.
        with self.assertRaises(IssueRejected):
            RepositoryIntakeContextSource(self.root, fetch=lambda url: answer(self.base), trusted=lambda: (evidence, None, Mock())
                                          ).build_context(self.projection, self.base)

    def test_checkout_that_is_not_the_exact_clean_read_only_clone_is_refused(self):
        def source(verify=True):
            item = RepositoryIntakeContextSource(self.root, fetch=lambda url: answer(self.base), trusted=Mock())
            if verify:
                item.verified_base('Dimkox/Getzilla')
            return item

        # A base that is not the head of main on GitHub is refused before the checkout is read,
        # even when it is a well-formed commit that exists locally.
        other = self.base[:-1] + ('0' if self.base[-1] != '0' else '1')
        for fetched in (other, self.base[:-1] + '1' if other.endswith('1') else self.base[:-1] + '0'):
            with self.subTest(name='not the GitHub head', fetched=fetched[:8]), self.assertRaises(IssueRejected):
                RepositoryIntakeContextSource(
                    self.root, fetch=lambda url, fetched=fetched: answer(fetched), trusted=Mock()
                ).build_context(self.projection, self.base)
        with self.assertRaises(IssueRejected):
            source().build_context(self.projection, other)

        cases = {}
        (self.root / 'untracked.txt').write_text('x')
        cases['untracked file'] = source()
        (self.root / 'untracked.txt').unlink()
        (self.root / 'README.md').write_text('changed\n')
        cases['modified file'] = source()
        git(self.root, 'checkout', '-q', '--', 'README.md')
        git(self.root, 'commit', '-q', '--allow-empty', '-m', 'later')
        cases['head ahead of the base'] = source()
        git(self.root, 'reset', '-q', '--hard', self.base)
        for url in ('https://github.com/owner/other.git', 'https://evil.example/github.com/Dimkox/Getzilla.git',
                    'https://github.com/Dimkox/Getzilla.git/evil', 'ssh://git@evil.example/Dimkox/Getzilla.git',
                    'https://evil.example/https://github.com/Dimkox/Getzilla.git',
                    'ssh://git@evil.example/git@github.com:Dimkox/Getzilla.git',
                    '/srv/mirror/https://github.com/Dimkox/Getzilla', 'https://github.com/Dimkox/Getzilla.git.evil'):
            git(self.root, 'remote', 'set-url', 'origin', url)
            cases['foreign origin ' + url] = source()
        git(self.root, 'remote', 'set-url', 'origin', 'git@github.com:Dimkox/Getzilla.git')
        (self.root / '.git' / 'info' / 'grafts').write_text(self.base + '\n')
        cases['grafts'] = source()
        (self.root / '.git' / 'info' / 'grafts').unlink()
        (self.root / '.git' / 'shallow').write_text('')
        cases['shallow'] = source()
        (self.root / '.git' / 'shallow').unlink()
        alternates = self.root / '.git' / 'objects' / 'info' / 'alternates'
        alternates.parent.mkdir(exist_ok=True)
        alternates.write_text('/srv/other/objects\n')
        cases['object alternates'] = source()
        alternates.unlink()
        # Root is never a trusted intake worker.
        cases['worker is root'] = (source(), {'os.geteuid': 0})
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
        cases['writable nested file'] = RepositoryIntakeContextSource(
            self.root, fetch=lambda url: answer(self.base), trusted=Mock())
        (nested / 'README.md').chmod(0o644)
        nested.chmod(0o775)
        (self.root / '.git' / 'config').chmod(0o666)
        cases['writable nested directory and git file'] = RepositoryIntakeContextSource(
            self.root, fetch=lambda url: answer(self.base), trusted=Mock())
        (self.root / '.git' / 'config').chmod(0o644)
        nested.chmod(0o755)
        # Any link is a refusal: inside the clone, outside it, and a dangling one.
        outside = self.root.parent / 'outside.txt'
        outside.write_text('mutable\n')
        for name, target in (('link inside', nested / 'README.md'), ('link outside', outside),
                              ('dangling link', self.root.parent / 'missing')):
            (nested / 'link.md').symlink_to(target)
            cases[name] = RepositoryIntakeContextSource(
                self.root, fetch=lambda url: answer(self.base), trusted=Mock())
            (nested / 'link.md').unlink()
        # The good clone still passes with the new base.
        good = source()
        good._trusted = trusted
        good.build_context(self.projection, self.base)
        self.assertEqual(good.verified_base('Dimkox/Getzilla'), self.base)
        for name, item in cases.items():
            with self.subTest(name=name):
                if type(item) is tuple:
                    source_item, overrides = item
                    with patch.object(module.os, 'geteuid', return_value=overrides['os.geteuid']):
                        with self.assertRaises(IssueRejected):
                            source_item.build_context(self.projection, self.base)
                    continue
                with self.assertRaises(IssueRejected):
                    item.build_context(self.projection, self.base)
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
        # A clone the worker owns is not trusted: the worker could change it.
        with patch.object(module.os, 'geteuid', return_value=self.root.stat().st_uid), self.assertRaises(IssueRejected):
            source().build_context(self.projection, self.base)
        # A worktree of another clone is not a clone.
        worktree = self.root.parent / 'worktree'
        git(self.root, 'worktree', 'add', '-q', str(worktree), 'HEAD')
        with self.assertRaises(IssueRejected):
            RepositoryIntakeContextSource(worktree, fetch=lambda url: answer(self.base), trusted=trusted).build_context(
                self.projection, self.base)
        for bad in ('abc', self.base[:-1], 12):
            with self.subTest(base=bad), self.assertRaises(IssueRejected):
                source().build_context(self.projection, bad)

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

        source = RepositoryIntakeContextSource(self.root, fetch=lambda url: answer(self.base),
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
        later = RepositoryIntakeContextSource(self.root, fetch=lambda url: answer(self.base), trusted=trusted,
                                              clock=Mock()).build_context(self.projection, self.base)
        self.assertEqual((later.route_id, later.change_id, later.spec_digest),
                         (first.route_id, first.change_id, first.spec_digest))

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
                    self.root, fetch=lambda url: answer(self.base),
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
                    self.root, fetch=lambda url: answer(self.base),
                    trusted=lambda: (evidence, failing, Mock())).build_context(self.projection, self.base)

        def unavailable():
            raise ImportError('getzilla is not installed')

        with self.assertRaises(IssueRejected):
            RepositoryIntakeContextSource(self.root, fetch=lambda url: answer(self.base),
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
