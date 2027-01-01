"""Real local objects, simulated GitHub and Jira. No external actions."""
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if sys.platform == "linux":
    sys.path.insert(0, str(ROOT / "factory" / "src"))
    from factory.tests import packet_fixture as fixture
    from factory.tests.cycle_memory import MemoryStore
    from getzilla_factory import continuation
    from scripts import getzilla_factory_publish as export, gz_publish as publish

TASK = "a0000000-0000-4000-8000-000000000001"
RUN = "b1111111-0000-4000-8000-000000000002"
MODEL = "nvidia/nemotron-3.5-super-vl:free"
BRANCH = "factory/963-b1111111"


@unittest.skipUnless(sys.platform == "linux", "The publisher runs on Linux")
class PublicationTests(unittest.TestCase):
    def setUp(self):
        # The selector reads the publication hold from the continuation store.
        patcher = patch.object(continuation, "connection_factory", MemoryStore().connect)
        patcher.start()
        self.addCleanup(patcher.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.outbox = self.root / "outbox"
        self.state = self.root / "journal"
        self.git("init", "--initial-branch=main", "-q")
        self.git("config", "user.name", "Getzilla local writer")
        self.git("config", "user.email", "local-writer@example.invalid")
        self.issue = export.packet_scope.projection_for(963, "Another issue", fixture.OTHER_BODY, 42,
                                                       "2026-12-10T17:43:20Z")
        self.files = sorted(self.issue.plan.files)
        self.path = self.repo / self.files[0]
        for name in self.files + ["other.txt"]:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"before\n")
        self.base = self.commit()
        self.git("switch", "-q", "-c", "candidate")
        self.path.write_bytes(b"after\n")
        self.metadata = dict(task_id=TASK, run_id=RUN, model=MODEL, base=self.base, head=self.commit(),
                             max_output_bytes=100000)
        self.metadata["diff_sha256"] = self.digest()
        self.metadata.update(issue=963, event_id=42, labeled_at=self.issue.owner_label[1],
                             source_digest=self.issue.source_digest,
                             spec_digest=export.packet_scope.expected(self.base, self.issue)["spec_digest"])
        self.admission = self.issue, dict(exact_base_sha=self.base, spec_digest=self.metadata["spec_digest"])
        self.enterContext(patch.object(export.packet_scope, "read_admissions", return_value=(self.admission,)))
        self.remote = Mock(spec=publish.Operator)
        self.remote.issue.return_value = self.issue
        self.remote.clone.side_effect = self.clone
        self.remote.branch.return_value = None
        self.remote.create_ref.side_effect = self.create_ref
        self.remote.pr.return_value = None
        self.remote.open_pr.return_value = 31
        self.remote.requested.return_value = False
        worker = patch.object(publish, "WORKER_UID", os.getuid())
        worker.start()
        self.addCleanup(worker.stop)

    def git(self, *args, **dates):
        env = dict(PATH=os.defpath, HOME="/nonexistent", GIT_CONFIG_NOSYSTEM="1", TZ="UTC", **dates)
        return subprocess.check_output(["git", *args], cwd=self.repo, env=env, stderr=subprocess.PIPE).decode().strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "Local task " + TASK)
        head = self.git("rev-parse", "HEAD")
        self.git("update-ref", export.result_ref(TASK, RUN), head)
        return head

    def clone(self, path):
        self.git("clone", "--no-local", "--single-branch", "--no-checkout", "--branch", "main",
                 str(self.repo), str(path))

    def create_ref(self, branch, head):
        self.remote.branch.return_value = head

    def digest(self):
        diff = export.git(self.repo, "diff", "--no-ext-diff", "--no-textconv", "--full-index",
                          "--binary", self.base, "HEAD")
        return hashlib.sha256(diff).hexdigest()

    def export(self):
        export.export_result(self.repo, self.outbox, self.metadata)
        return self.outbox / RUN

    def export_linux(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        meta = dict(self.metadata)
        meta.update(export.binding(self.issue, self.base, base_ref=branch))
        admission = self.issue, dict(exact_base_sha=self.base, spec_digest=meta["spec_digest"])
        with patch.object(export.packet_scope, "read_admissions", return_value=(admission,)) as read:
            export.export_result(self.repo, self.outbox, meta, base_ref=branch, issue_number=963)
            read.assert_called_once_with(number=self.issue.number, base_ref=branch)
        return self.outbox / RUN

    def publish(self):
        publish.publish(self.outbox, self.state, self.remote)

    def test_operator_seeds_from_verified_release_then_fetches_canonical_main(self):
        target = self.root / "seeded"
        calls = []
        def observed_git(repo, *args):
            calls.append(args)
            self.assertNotEqual(args[0], "clone", "full remote clone entered despite local seed")
            if args[0] == "fetch":
                self.assertIn(publish.GIT_URL, args)
                self.assertIn("refs/heads/main:refs/remotes/origin/main", args)
                args = tuple(str(self.repo) if value == publish.GIT_URL else value for value in args)
            return export.git(repo, *args)
        source = self.repo / ".git" / "objects"
        for path in (source, *source.rglob("*")):
            path.chmod(path.stat().st_mode & ~0o022)
        with patch.object(publish, "_publisher_seed", return_value=(source, self.base), create=True), \
                patch.object(publish, "_SEED_OWNER", os.getuid(), create=True), \
                patch.object(publish, "git", side_effect=observed_git):
            publish.Operator().clone(target)
        self.assertEqual(export.git(target, "rev-parse", "refs/remotes/origin/main").decode().strip(), self.base)
        self.assertFalse((target / ".git" / "objects" / "info" / "alternates").exists())
        self.assertEqual(sum(call[0] == "fetch" for call in calls), 1)

    def test_operator_seed_rejects_alternate_and_symlink_without_fetch(self):
        for name in ("alternates", "unsafe-link"):
            with self.subTest(name=name):
                source = self.root / ("objects-" + name)
                source.mkdir(mode=0o755)
                source.chmod(0o755)
                (source / "info").mkdir(mode=0o755)
                (source / "info").chmod(0o755)
                (source / "info" / name).symlink_to(self.repo / ".git" / "objects")
                target = self.root / ("seeded-" + name)
                with patch.object(publish, "_publisher_seed", return_value=(source, self.base)), \
                        patch.object(publish, "_SEED_OWNER", os.getuid()), \
                        patch.object(publish, "git", wraps=export.git) as commands:
                    with self.assertRaisesRegex(ValueError, "unsafe publisher seed"):
                        publish.Operator().clone(target)
                self.assertFalse(any(call.args[1] == "fetch" for call in commands.call_args_list))

    def test_branch_manifest_rejects_main_even_at_same_sha(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        with self.assertRaisesRegex(ValueError, "metadata"):
            export.identity(self.metadata, base_ref=branch)
        meta = dict(self.metadata, base_ref=branch)
        with self.assertRaisesRegex(ValueError, "metadata"):
            export.identity(meta)
        self.assertEqual(export.identity(meta, base_ref=branch), export.result_ref(TASK, RUN))

    def test_branch_selection_reads_only_branch_admissions(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        cursor = Mock()
        cursor.fetchall.return_value = []
        context = dict(self.admission[1], spec_digest="f" * 64)
        expected = dict(context, source_id="dimkox/getzilla/refs/heads/" + branch + "/issues/963")
        with patch.object(export.packet_scope, "read_admissions", return_value=((self.issue, context),)) as read:
            with patch.object(export.packet_scope, "expected", return_value=expected):
                self.assertEqual(export.selected(cursor, base_ref=branch, issue_number=963),
                                 {"ready": [], "refused": False, "base_ref": branch, "issue": 963})
        read.assert_called_once_with(number=963, on_invalid=unittest.mock.ANY, base_ref=branch)
        self.assertEqual(cursor.execute.call_args.args[1][0], expected["source_id"])

    def test_branch_inventory_never_accepts_main_manifest(self):
        from getzilla_factory.publish_inventory import inspect_inventory
        branch = publish.api.LINUX_ONLY_BRANCH
        self.export()
        self.assertIsNone(inspect_inventory(self.outbox, self.state, worker_uid=os.geteuid(), base_ref=branch, issue_number=963))

    def test_branch_publisher_refuses_main_spec_with_branch_label_without_effect(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        folder = self.export_linux()
        manifest = json.loads((folder / "manifest.json").read_text())
        manifest["spec_digest"] = self.metadata["spec_digest"]
        (folder / "manifest.json").write_text(json.dumps(manifest, sort_keys=True))
        with self.assertRaisesRegex(ValueError, "issues refused"):
            publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=963)
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()
        self.remote.pr.assert_called_once_with("factory/linux-only/963-b1111111", any_base=True)
        self.assertFalse((self.state / (RUN + ".json")).exists())

    def test_linux_mission_selector_rejects_unscoped_or_wrong_issue(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        cursor = Mock()
        with self.assertRaisesRegex(ValueError, "issue scope"):
            export.selected(cursor, base_ref=branch)
        cursor.execute.assert_not_called()
        with patch.object(export.packet_scope, "read_admissions", return_value=(self.admission,)) as read:
            batch = export.selected(cursor, base_ref=branch, issue_number=964)
        read.assert_called_once_with(number=964, on_invalid=unittest.mock.ANY, base_ref=branch)
        self.assertEqual(batch["ready"], [])
        self.assertTrue(batch["refused"])
        cursor.execute.assert_not_called()

    def test_linux_mission_cross_issue_export_and_publish_do_not_act(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        meta = dict(self.metadata)
        meta.update(export.binding(self.issue, self.base, base_ref=branch))
        with self.assertRaisesRegex(ValueError, "mission issue"):
            export.export_result(self.repo, self.outbox, meta, base_ref=branch, issue_number=964)
        self.assertFalse(self.outbox.exists())
        self.export_linux()
        with self.assertRaisesRegex(ValueError, "mission issue"):
            publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        self.remote.issue.assert_not_called()
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()

    def test_previous_mission_only_skipped_after_exact_terminal_merge(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        folder = self.export_linux()
        manifest = json.loads((folder / "manifest.json").read_text())
        self.state.mkdir(mode=0o700)
        journal = self.state / (RUN + ".json")
        entry = dict(stage="reviewed", number=31, manifest=manifest, base_ref=branch)
        export.save(journal, entry)
        title = f"Factory #963 task {TASK} run {RUN} base {self.base} model {MODEL}"
        body = title + f"\n\nReview the changes for #963 at {manifest['head']}."
        merge_sha = "d" * 40
        pr = dict(number=31, state="closed", merged=True, merged_at="2026-12-25T18:00:00Z",
                  merge_commit_sha=merge_sha, base=dict(ref=branch, repo=dict(full_name=publish.REPOSITORY)),
                  head=dict(repo=dict(full_name=publish.REPOSITORY), ref="factory/linux-only/963-b1111111",
                            sha=manifest["head"]), title=title, body=body)
        commit = dict(sha=merge_sha, parents=[dict(sha=self.base), dict(sha=manifest["head"])])
        operator = publish.Operator(base_ref=branch)
        self.remote.completed_pr.side_effect = operator.completed_pr
        for invalid in (dict(stage="requesting"), dict(number=True), dict(extra="unexpected")):
            with self.subTest(invalid=invalid):
                export.save(journal, dict(entry, **invalid))
                with self.assertRaisesRegex(ValueError, "wrong mission issue"):
                    publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        self.remote.completed_pr.assert_not_called()
        export.save(journal, entry)
        # An open pull request of the previous mission is a wait: nothing is written, the journal is not retired.
        for changes in (dict(state="open", merged=False), dict(state="open", merged=False, merged_at=None)):
            with self.subTest(changes=changes):
                with patch.object(publish.api, "gh_api", return_value=dict(pr, **changes)):
                    with self.assertRaisesRegex(publish.PreviousPullRequestOpen, "previous pull request open"):
                        publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
                self.assertEqual(json.loads(journal.read_bytes()), entry)
        # Closed without a merge never merges: the refusal, not a wait without an end.
        for changes in (dict(merged=False), dict(merged=False, merged_at=None)):
            with self.subTest(changes=changes):
                with patch.object(publish.api, "gh_api", return_value=dict(pr, **changes)):
                    with self.assertRaisesRegex(ValueError, "previous mission not terminal"):
                        publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
                self.assertEqual(json.loads(journal.read_bytes()), entry)
        self.assertNotIsInstance(publish.PreviousPullRequestOpen("x"), ValueError)
        # A head that is not on the line of the recorded head is a refusal, open or merged.
        for state in (dict(state="open", merged=False), dict(state="closed", merged=True)):
            with self.subTest(state=state):
                changed = dict(pr, **state, head=dict(pr["head"], sha="e" * 40))
                with patch.object(publish.api, "gh_api", return_value=changed):
                    with self.assertRaisesRegex(ValueError, "previous mission head changed"):
                        publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
                self.assertFalse(json.loads(journal.read_bytes()).get("retired"))
        with patch.object(publish.api, "gh_api", side_effect=[pr, dict(commit, parents=[dict(sha=self.base)])]):
            with self.assertRaisesRegex(ValueError, "previous mission"):
                publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        with patch.object(publish.api, "gh_api", side_effect=[pr, commit]) as api:
            publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        self.assertEqual(api.call_args_list[0].args[0], publish.GITHUB + "pulls/31")
        self.assertEqual(api.call_args_list[1].args[0], publish.GITHUB + "git/commits/" + merge_sha)
        self.assertEqual(json.loads(journal.read_text()), dict(entry, retired=True))
        self.remote.issue.assert_not_called()
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()
        self.remote.request.assert_not_called()

    def test_linux_entire_link_needs_exact_factory_body_and_same_bot_edit(self):
        from scripts import getzilla_local_delivery_observer as observer
        meta = json.loads((self.export_linux() / "manifest.json").read_text())
        branch = publish.api.LINUX_ONLY_BRANCH
        operator = publish.Operator(branch)
        candidate = publish.candidate_branch(meta, branch)
        title, body = publish.marker(meta)
        link = ("<!-- entire-trail-link-start -->\n"
                "https://entire.com/gh/dimkox/Getzilla/-/trails/596/changes/589\n"
                "<!-- entire-trail-link-end -->\n\n")
        base = dict(repo=dict(full_name=publish.REPOSITORY), ref=branch, sha=self.base)
        head = dict(repo=dict(full_name=publish.REPOSITORY), ref=candidate, sha=meta["head"])
        pull = dict(number=31, state="open", merged=False, draft=False, base=base, head=head,
                    title=title, body=link + body)
        bot = {"__typename": "Bot", "login": "entire", "id": "BOT_kgDODyP5Tg"}
        node = dict(number=31, headRefName=candidate, headRefOid=meta["head"], baseRefName=branch,
                    baseRefOid=self.base, title=title, body=link + body, editor=bot)

        def proof(**updates):
            return {"data": {"repository": {"pullRequest": dict(node, **updates)}}}

        def check():
            operator.check_pr(31, candidate, meta, title, body)

        with patch.object(publish.api, "gh_api", side_effect=[pull, proof()]) as api:
            check()
        self.assertEqual(api.call_args.args[:2], ("graphql", "POST"))
        self.assertEqual(api.call_args.args[2]["variables"], {"number": 31})
        for reply in (dict(proof(), errors=[{}]), {}, {"data": None}, proof(editor=None),
                      proof(editor=dict(bot, id="other")), proof(editor=dict(bot, login="somebody")),
                      proof(editor=dict(bot, __typename="User")), proof(number=32), proof(body=body),
                      proof(headRefName="different"), proof(headRefOid="0"*40), proof(title=title+"!"),
                      proof(baseRefOid="1"*40), proof(baseRefName="main")):
            with self.subTest(reply=reply), patch.object(publish.api, "gh_api", side_effect=[pull, reply]):
                with self.assertRaisesRegex(ValueError, "pull request changed"):
                    check()
        for invalid in (link + link + body, body + link, link + body + "\n", link + body[:-1],
                        link.replace("Getzilla", "Other") + body, link.replace("/596/", "/0/") + body,
                        link.replace("entire.com", "example.invalid") + body):
            with patch.object(publish.api, "gh_api", return_value=dict(pull, body=invalid)) as api:
                with self.assertRaisesRegex(ValueError, "pull request changed"):
                    check()
                api.assert_called_once()
        with patch.object(publish.api, "gh_api", return_value=dict(pull, base=dict(base, ref="main"))) as api:
            with self.assertRaisesRegex(ValueError, "pull request changed"):
                publish.Operator().check_pr(31, candidate, meta, title, body)
            api.assert_called_once()

        # A previous reviewed mission must still have its exact merge parents.
        merge = "d"*40
        closed = dict(pull, state="closed", merged=True, merged_at="2026-12-27T12:26:49Z", merge_commit_sha=merge)
        commit = dict(sha=merge, parents=[dict(sha=self.base), dict(sha=meta["head"])])
        with patch.object(publish.api, "gh_api", side_effect=[closed, proof(), commit]):
            operator.completed_pr(31, meta)
        with patch.object(publish.api, "gh_api", side_effect=[closed, proof(), dict(commit, parents=[])]):
            with self.assertRaisesRegex(ValueError, "merge changed"):
                operator.completed_pr(31, meta)

        self.state.mkdir(mode=0o700)
        export.save(self.state / (RUN + ".json"), dict(stage="reviewed", number=31, manifest=meta, base_ref=branch))
        enrolled = self.root / "observer"
        enrolled.mkdir(mode=0o700)

        def enroll(read):
            return observer.auto_arm(enrolled, self.state, 963, self.base, {}, read,
                                     lambda m: export.identity(m, base_ref=branch), publish.candidate_branch)

        with self.assertRaisesRegex(observer.ObserverError, "publisher_pull_mismatch"):
            enroll(Mock(side_effect=[pull, proof(editor=None)]))
        self.assertFalse((enrolled / "selected.json").exists())
        tip = dict(ref="refs/heads/" + branch, object=dict(type="commit", sha=self.base))
        self.assertEqual(enroll(Mock(side_effect=[pull, proof(), tip]))["state"], "armed")


    def test_retired_mission_may_merge_after_the_base_moved(self):
        meta = json.loads((self.export_linux() / "manifest.json").read_text())
        branch = publish.api.LINUX_ONLY_BRANCH
        operator = publish.Operator(branch)
        candidate = publish.candidate_branch(meta, branch)
        title, body = publish.marker(meta)
        merge, moved = "d" * 40, "e" * 40
        closed = dict(number=31, state="closed", merged=True, merged_at="2026-12-27T12:26:49Z",
                      merge_commit_sha=merge, base=dict(repo=dict(full_name=publish.REPOSITORY), ref=branch),
                      head=dict(repo=dict(full_name=publish.REPOSITORY), ref=candidate, sha=meta["head"]),
                      title=title, body=body)
        head = meta["head"]

        def retire(parents, *replies):
            commit = dict(sha=merge, parents=[dict(sha=sha) for sha in parents])
            with patch.object(publish.api, "gh_api", side_effect=[closed, commit, *replies]) as api:
                operator.completed_pr(31, meta)
            return api.call_count

        # The recorded base as the first parent needs no further read.
        self.assertEqual(retire([self.base, head]), 2)
        # The base moved on before the merge: the first parent contains the recorded base.
        self.assertEqual(retire([moved, head], dict(status="ahead", ahead_by=5, behind_by=0)), 3)
        self.assertEqual(retire([moved, head], dict(status="identical", ahead_by=0, behind_by=0)), 3)
        for reply in (dict(status="diverged", ahead_by=5, behind_by=2), dict(status="behind", behind_by=3),
                      dict(status="ahead", ahead_by=5, behind_by=1), {}, []):
            with self.subTest(reply=reply):
                with self.assertRaisesRegex(ValueError, "merge changed"):
                    retire([moved, head], reply)
        # The recorded head stays the second parent; no further read repairs another shape.
        for parents in ([head, moved], [], [self.base], [self.base, head, moved], ["g" * 40, head]):
            with self.subTest(parents=parents):
                with self.assertRaisesRegex(ValueError, "merge changed"):
                    retire(parents)


    def test_previous_mission_reconciled_only_by_evidence_when_its_head_moved(self):
        meta = json.loads((self.export_linux() / "manifest.json").read_text())
        branch = publish.api.LINUX_ONLY_BRANCH
        self.state.mkdir(mode=0o700)
        journal = self.state / (self.export_linux().name + ".json")
        export.save(journal, dict(stage="reviewed", number=31, manifest=meta, base_ref=branch))
        candidate = publish.candidate_branch(meta, branch)
        title, body = publish.marker(meta)
        recorded = meta["head"]
        moved, merge, update = "c" * 40, "d" * 40, "e" * 40
        self.remote.completed_pr.side_effect = publish.Operator(branch).completed_pr
        closed = dict(number=31, state="closed", merged=True, merged_at="2027-01-01T15:36:00Z",
                      merge_commit_sha=merge,
                      base=dict(repo=dict(full_name=publish.REPOSITORY), ref=branch, sha=moved),
                      head=dict(repo=dict(full_name=publish.REPOSITORY), ref=candidate, sha=update),
                      title=title, body=body)
        opened = dict(closed, state="open", merged=False, merged_at=None, merge_commit_sha=None)
        files = [dict(filename="a.py", status="modified", patch="@@ -1 +1 @@\n-x\n+y")]
        tree = dict(truncated=False, tree=[dict(path="a.py", mode="100644", type="blob")])
        change = dict(status="ahead", ahead_by=6, behind_by=0, files=files)
        other = [dict(filename="a.py", status="modified", patch="@@ -1 +1 @@\n-x\n+z")]
        proof = dict(head=update, updated_from=moved)

        def answers(*replies):
            # The last answer repeats: the merge check reads the compare of the moved base again.
            rest = list(replies)

            def read(*arguments, **keywords):
                return rest.pop(0) if len(rest) > 1 else rest[0]
            return patch.object(publish.api, "gh_api", side_effect=read)

        def unretired():
            self.assertNotIn("retired", json.loads(journal.read_bytes()))

        # Open with a moved head: a wait while the recorded head is an ancestor; the journal does not move.
        with answers(opened, change):
            with self.assertRaisesRegex(publish.PreviousPullRequestOpen, "previous pull request open"):
                publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        unretired()
        for compared in (dict(change, status="diverged"), dict(change, behind_by=1), {}, []):
            with self.subTest(compared=compared), answers(opened, compared):
                with self.assertRaisesRegex(ValueError, "previous mission head changed"):
                    publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        unretired()

        # Merged: the update is one merge of the base into the recorded head, the change is the same change.
        commit = dict(sha=merge, parents=[dict(sha=moved), dict(sha=update)])
        good_update = dict(sha=update, parents=[dict(sha=recorded), dict(sha=moved)])
        with answers(closed, change, good_update, change, change, files, tree, tree, commit, change) as api:
            publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        self.assertEqual(api.call_count, 10)
        entry = json.loads(journal.read_bytes())
        self.assertIs(entry["retired"], True)
        self.assertEqual(entry["reconciled"], proof)
        self.assertEqual(sorted(entry), ["base_ref", "manifest", "number", "reconciled", "retired", "stage"])
        # Retired: never read again.
        with answers() as api:
            publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        api.assert_not_called()

        # The files of the pull request come by pages: 100 on the first page, the rest on the second.
        export.save(journal, dict(stage="reviewed", number=31, manifest=meta, base_ref=branch))
        full = [dict(filename=f"m{i}.py", status="modified", patch=f"@@ -1 +1 @@\n-x\n+y{i}") for i in range(150)]
        compare = dict(status="ahead", ahead_by=6, behind_by=0, files=full)
        forest = dict(truncated=False, tree=[dict(path=f"m{i}.py", mode="100644", type="blob") for i in range(150)])
        with answers(closed, compare, good_update, compare, compare, full[:100], full[100:], forest, forest, commit, compare) as api:
            publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        self.assertEqual(api.call_count, 11)
        self.assertIs(json.loads(journal.read_bytes())["retired"], True)

        # The wait stops the publisher at once: a result after the previous mission is not published.
        export.save(journal, dict(stage="reviewed", number=31, manifest=meta, base_ref=branch))
        # A folder after the mission (an empty one: it must never be read).
        (self.outbox / "ff99").mkdir()
        with answers(opened, change), patch.object(publish, "deliver") as deliver:
            with self.assertRaisesRegex(publish.PreviousPullRequestOpen, "previous pull request open"):
                publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
        deliver.assert_not_called()

        for name, replies in (
                ("first parent is not the recorded head",
                 [closed, change, dict(sha=update, parents=[dict(sha=moved), dict(sha=recorded)]), change, change, files, tree, tree, commit, change]),
                ("update is not a merge", [closed, change, dict(sha=update, parents=[dict(sha=recorded)]), change, change, files, tree, tree, commit, change]),
                ("update sha differs", [closed, change, dict(good_update, sha="f" * 40), change, change, files, tree, tree, commit, change]),
                ("other parent left the line of the base",
                 [closed, change, good_update, dict(change, status="diverged"), change, files, tree, tree, commit, change]),
                ("other parent is behind the base",
                 [closed, change, good_update, dict(change, status="behind", behind_by=2), change, files, tree, tree, commit, change]),
                ("pull request change differs", [closed, change, good_update, change, change, other, commit]),
                ("pull request change is a page", [closed, change, good_update, change, change, files * 300, commit]),
                ("pull request change is not read", [closed, change, good_update, change, change, dict(files=files), commit]),
                ("compare answer is not a dict", [closed, change, good_update, change, change, [], files, tree, tree, commit, change]),
                ("files answer is not a list", [closed, change, good_update, change, change, change, dict(files=files), commit, change]),
                ("files of the first page differ", [closed, change, good_update, change, change, other, files, tree, tree, commit, change]),
                ("the mode of a file changed", [closed, change, good_update, change, change, files, tree,
                                                  dict(truncated=False, tree=[dict(path="a.py", mode="100755", type="blob")]),
                                                  commit, change]),
                ("a file left the tree of the new head", [closed, change, good_update, change, change, files, tree,
                                                          dict(truncated=False, tree=[]), commit, change]),
                ("the tree of the new head is truncated", [closed, change, good_update, change, change, files, tree,
                                                           dict(truncated=True, tree=[]), commit, change]),
                ("the tree is not read", [closed, change, good_update, change, change, files, tree, dict(files=files),
                                          commit, change]),
                ("closed without a merge", [dict(closed, merged=False, merged_at=None), change, change, change, files, tree, tree, commit, change]),
                ("a file without a patch", [closed, change, good_update, change,
                                            dict(change, files=[dict(filename="a.py", status="modified")]),
                                            [dict(filename="a.py", status="modified")], commit, change]),
                ("a rename", [closed, change, good_update, change,
                              dict(change, files=[dict(filename="b.py", status="renamed", patch="")]),
                              [dict(filename="b.py", status="renamed", patch="")], commit, change]),
                ("a parent of the update is not an object", [closed, change, dict(good_update, parents=["a", "b"]),
                                                             change, change, files, tree, tree, commit, change]),
                ("a parent of the merge is not an object", [closed, change, good_update, change, change, files,
                                                            dict(commit, parents=["a", "b"]), change]),
                ("merge second parent is not the pull request head",
                 [closed, change, good_update, change, change, files, dict(commit, parents=[dict(sha=moved), dict(sha=recorded)]), change]),
                ("merge has one parent", [closed, change, good_update, change, change, files, dict(commit, parents=[dict(sha=moved)]), change])):
            with self.subTest(name=name):
                export.save(journal, dict(stage="reviewed", number=31, manifest=meta, base_ref=branch))
                with answers(*replies), self.assertRaisesRegex(ValueError, "previous mission"):
                    publish.publish(self.outbox, self.state, self.remote, base_ref=branch, issue_number=964)
                unretired()

    def test_a_finished_mission_folder_is_retired_once_and_never_read_again(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        folder = self.export_linux()
        meta = json.loads((folder / "manifest.json").read_bytes())
        self.state.mkdir(mode=0o700)
        journal = self.state / (folder.name + ".json")
        export.save(journal, dict(stage="reviewed", manifest=meta, number=31, base_ref=branch))
        merge = "d" * 40
        title, body = publish.marker(meta)
        closed = dict(number=31, state="closed", merged=True, merged_at="2026-12-27T12:26:49Z", merge_commit_sha=merge,
                      base=dict(repo=dict(full_name=publish.REPOSITORY), ref=branch),
                      head=dict(repo=dict(full_name=publish.REPOSITORY), ref=publish.candidate_branch(meta, branch),
                                sha=meta["head"]), title=title, body=body)
        commit = dict(sha=merge, parents=[dict(sha=self.base), dict(sha=meta["head"])])
        operator = publish.Operator(branch)
        with patch.object(publish.api, "gh_api", side_effect=[closed, commit]) as api:
            publish.publish(self.outbox, self.state, operator, base_ref=branch, issue_number=964)
        self.assertEqual(api.call_count, 2)
        saved = json.loads(journal.read_bytes())
        self.assertEqual(set(saved), {"stage", "manifest", "number", "base_ref", "retired"})
        self.assertIs(saved["retired"], True)
        # The next ticks of the timer do not read GitHub for a retired folder.
        with patch.object(publish.api, "gh_api", side_effect=AssertionError("retired folder read GitHub")) as api:
            publish.publish(self.outbox, self.state, operator, base_ref=branch, issue_number=964)
        api.assert_not_called()
        # Another shape or another value of the marker is not a retirement.
        for marker in ("yes", False, None):
            with self.subTest(marker=marker):
                export.save(journal, dict(stage="reviewed", manifest=meta, number=31, base_ref=branch, retired=marker))
                with self.assertRaisesRegex(ValueError, "wrong mission issue"):
                    publish.publish(self.outbox, self.state, operator, base_ref=branch, issue_number=964)

    def test_branch_batch_does_not_consume_main_batch(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        ready = self.root / "ready.json"
        ready.write_text(json.dumps({"ready": [self.metadata], "refused": False}))
        with patch.object(export, "LINUX_READY", ready), patch.object(export, "LINUX_OUTBOX", self.outbox):
            with self.assertRaisesRegex(ValueError, "invalid batch"):
                export.main(["export"], base_ref=branch, issue_number=963)
        self.assertFalse(self.outbox.exists())

    def test_branch_inventory_accepts_only_matching_branch_journal(self):
        from getzilla_factory.publish_inventory import inspect_inventory
        branch = publish.api.LINUX_ONLY_BRANCH
        manifest = json.loads((self.export_linux() / "manifest.json").read_text())
        self.state.mkdir(mode=0o700)
        journal = self.state / (RUN + ".json")
        export.save(journal, dict(stage="creating_ref", number=None, manifest=manifest, base_ref=branch))
        observed = inspect_inventory(self.outbox, self.state, worker_uid=os.geteuid(), base_ref=branch, issue_number=963)
        self.assertIsNone(inspect_inventory(self.outbox, self.state, worker_uid=os.geteuid(),
                                            base_ref=branch, issue_number=964))
        self.assertIn("ambiguous_publication", observed.entries[0].conditions)
        self.assertFalse(observed.complete)
        self.assertIsNone(inspect_inventory(self.outbox, self.state, worker_uid=os.geteuid()))
        export.save(journal, dict(stage="creating_ref", number=None, manifest=manifest))
        self.assertIsNone(inspect_inventory(self.outbox, self.state, worker_uid=os.geteuid(), base_ref=branch, issue_number=963))

    def test_linux_branch_operator_targets_only_explicit_branch(self):
        branch = "l5/linux-only-20261225"
        operator = publish.Operator(base_ref=branch)
        target = self.root / "linux-seed"
        with patch.object(publish, "_publisher_seed", return_value=None), patch.object(publish, "git") as command:
            operator.clone(target)
        command.assert_called_once_with(target.parent, "clone", "--no-checkout", "--no-tags",
                                        "--single-branch", "--branch", branch,
                                        "--no-recurse-submodules", publish.GIT_URL, str(target))
        with patch.object(publish.api, "gh_api", side_effect=[[], {"number": 31}]) as api:
            self.assertIsNone(operator.pr("factory/linux-only/963-abc"))
            self.assertEqual(operator.open_pr("factory/linux-only/963-abc", "title", "body"), 31)
        self.assertIn("base=l5%2Flinux-only-20261225", api.call_args_list[0].args[0])
        self.assertEqual(api.call_args_list[1].args[2]["base"], branch)
        with self.assertRaises(ValueError):
            publish.Operator(base_ref="other")

    def test_linux_branch_requires_exact_current_base_not_main_ancestor(self):
        folder = self.export_linux()
        manifest = json.loads((folder / "manifest.json").read_bytes())
        target = self.root / "verification-repo"
        self.clone(target)
        branch = "l5/linux-only-20261225"
        ref = "refs/remotes/origin/" + branch
        export.git(target, "update-ref", ref, self.base)
        publish.verify(target, folder / "change.bundle", manifest, self.issue, base_ref=branch)
        export.git(target, "update-ref", ref, manifest["head"])
        with self.assertRaisesRegex(ValueError, "target base changed"):
            publish.verify(target, folder / "change.bundle", manifest, self.issue, base_ref=branch)

    def linux_only_batch(self):
        """Two real bundles on successive Linux-only bases; no live writes."""
        old = self.export_linux()
        self.git("switch", "-q", "--detach", self.base)
        (self.repo / "other.txt").write_bytes(b"new base\n")
        fresh_base = self.commit()
        branch = publish.api.LINUX_ONLY_BRANCH
        self.git("update-ref", "refs/heads/" + branch, fresh_base)
        self.path.write_bytes(b"fresh change\n")
        fresh_head = self.commit()
        fresh_run = "c1111111-0000-4000-8000-000000000003"
        self.git("update-ref", export.result_ref(TASK, fresh_run), fresh_head)
        diff = export.git(self.repo, "diff", "--no-ext-diff", "--no-textconv",
                          "--full-index", "--binary", fresh_base, fresh_head)
        meta = dict(self.metadata, run_id=fresh_run, base=fresh_base, head=fresh_head,
                    diff_sha256=hashlib.sha256(diff).hexdigest())
        meta.update(export.binding(self.issue, fresh_base, base_ref=branch))
        admission = self.issue, dict(exact_base_sha=fresh_base, spec_digest=meta["spec_digest"])
        with patch.object(export.packet_scope, "read_admissions", return_value=(admission,)):
            export.export_result(self.repo, self.outbox, meta, base_ref=branch, issue_number=963)

        def clone(path):
            self.git("clone", "--no-local", "--single-branch", "--no-checkout", "--branch", branch,
                     str(self.repo), str(path))

        refs = {branch: fresh_base}
        self.remote.clone.side_effect = clone
        self.remote.branch.side_effect = refs.get
        self.remote.create_ref.side_effect = lambda name, sha: refs.update({name: sha})
        return old, meta, refs

    def test_linux_unstarted_exact_stale_bundle_does_not_block_fresh(self):
        old, fresh, _ = self.linux_only_batch()
        self.assertTrue(old.exists())
        with self.assertRaisesRegex(ValueError, "issues refused"):
            publish.publish(self.outbox, self.state, self.remote, base_ref=publish.api.LINUX_ONLY_BRANCH, issue_number=963)
        self.remote.stage_objects.assert_called_once()
        self.remote.create_ref.assert_called_once_with("factory/linux-only/963-c1111111", fresh["head"])
        self.remote.open_pr.assert_called_once()
        self.remote.request.assert_called_once()
        self.assertFalse((self.state / (RUN + ".json")).exists())
        self.assertEqual(json.loads((self.state / (fresh["run_id"] + ".json")).read_text())["stage"], "reviewed")

    def test_linux_stale_uncertain_journal_is_never_skipped(self):
        old, fresh, _ = self.linux_only_batch()
        self.state.mkdir(mode=0o700)
        journal = self.state / (RUN + ".json")
        manifest = json.loads((old / "manifest.json").read_text())
        for stage in ("staging", "creating_ref", "ref_created", "opening_pr", "pr_open", "requesting"):
            with self.subTest(stage=stage):
                export.save(journal, dict(stage=stage, number=31 if stage in ("pr_open", "requesting") else None,
                                          manifest=manifest, base_ref=publish.api.LINUX_ONLY_BRANCH))
                before = journal.read_bytes()
                with self.assertRaisesRegex(ValueError, "target base changed"):
                    publish.publish(self.outbox, self.state, self.remote, base_ref=publish.api.LINUX_ONLY_BRANCH, issue_number=963)
                self.assertEqual(journal.read_bytes(), before)
                self.assertFalse((self.state / (fresh["run_id"] + ".json")).exists())
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()
        self.remote.request.assert_not_called()

    def test_linux_stale_unstarted_with_existing_remote_effect_is_not_skipped(self):
        _, fresh, refs = self.linux_only_batch()
        stale_branch = "factory/linux-only/963-b1111111"
        for branch_exists, pr_exists in ((True, False), (False, True)):
            with self.subTest(branch_exists=branch_exists, pr_exists=pr_exists):
                if branch_exists:
                    refs[stale_branch] = self.metadata["head"]
                else:
                    refs.pop(stale_branch, None)
                self.remote.pr.return_value = 31 if pr_exists else None
                with self.assertRaisesRegex(ValueError, "branch or pull already exists"):
                    publish.publish(self.outbox, self.state, self.remote, base_ref=publish.api.LINUX_ONLY_BRANCH, issue_number=963)
                self.assertFalse((self.state / (fresh["run_id"] + ".json")).exists())
        self.remote.stage_objects.assert_not_called()
        self.remote.pr.assert_called_with(stale_branch, any_base=True)

    def test_linux_pr_base_drift_after_opening_blocks_review_and_replay(self):
        folder = self.export_linux()
        manifest = json.loads((folder / "manifest.json").read_text())
        branch = publish.api.LINUX_ONLY_BRANCH
        operator = publish.Operator(base_ref=branch)
        candidate = "factory/linux-only/963-b1111111"
        self.state.mkdir(mode=0o700)
        journal = self.state / (RUN + ".json")
        entry = dict(stage="ref_created", manifest=manifest, base_ref=branch)
        self.remote.branch.side_effect = lambda name: self.base if name == branch else manifest["head"]

        def response(number, head, meta, title, body):
            return dict(number=number, state="open", base=dict(ref=branch, sha="0" * 40),
                        head=dict(repo=dict(full_name=publish.REPOSITORY), ref=head, sha=meta["head"]),
                        title=title, body=body)

        # The base matches before open_pr, moves afterwards: the actual readback
        # of the newly opened PR must block any review request.
        def drifted_check(number, head, meta, title, body):
            with patch.object(publish.api, "gh_api", return_value=response(number, head, meta, title, body)):
                operator.check_pr(number, head, meta, title, body)

        self.remote.check_pr.side_effect = drifted_check
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "pull request changed"):
                publish.deliver(self.repo, manifest, journal, entry, self.remote, base_ref=branch)
            self.assertEqual(json.loads(journal.read_text())["stage"], "pr_open")
        self.remote.open_pr.assert_called_once()
        self.remote.request.assert_not_called()
        self.remote.requested.assert_not_called()
        self.assertEqual(self.remote.open_pr.call_args.args[0], candidate)

    def test_linux_base_drift_before_staging_stays_unstarted(self):
        manifest = json.loads((self.export_linux() / "manifest.json").read_text())
        branch = publish.api.LINUX_ONLY_BRANCH
        self.state.mkdir(mode=0o700)
        journal = self.state / (RUN + ".json")
        entry = dict(stage="new", manifest=manifest, base_ref=branch)
        self.remote.branch.side_effect = lambda name: "0" * 40 if name == branch else None
        with self.assertRaisesRegex(ValueError, "target base changed"):
            publish.deliver(self.repo, manifest, journal, entry, self.remote, base_ref=branch)
        self.assertFalse(journal.exists())
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()

    def test_linux_remote_absence_requires_valid_observation(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        operator = publish.Operator(base_ref=branch)
        candidate = "factory/linux-only/963-b1111111"
        for query in (lambda: operator.branch(candidate),
                      lambda: operator.pr(candidate, any_base=True)):
            with self.subTest(query=query), patch.object(publish.api, "gh_api", return_value={}):
                with self.assertRaises(ValueError):
                    query()
            with patch.object(publish.api, "gh_api", return_value=[]):
                self.assertIsNone(query())
        with patch.object(publish.api, "gh_api", return_value=[dict(number=31)]) as api:
            self.assertEqual(operator.pr(candidate, any_base=True), 31)
            self.assertNotIn("&base=", api.call_args.args[0])

    def test_operator_without_local_release_preserves_full_remote_clone(self):
        target = self.root / "no-seed"
        with patch.object(publish, "_publisher_seed", return_value=None), patch.object(publish, "git") as command:
            publish.Operator().clone(target)
        command.assert_called_once_with(target.parent, "clone", "--no-checkout", "--no-tags",
                                        "--single-branch", "--branch", "main",
                                        "--no-recurse-submodules", publish.GIT_URL, str(target))

    def test_round_trip_is_idempotent_and_preserves_exact_source(self):
        folder = self.export()
        bundle = folder / "change.bundle"
        first = bundle.stat().st_ino
        self.export()
        self.assertEqual(bundle.stat().st_ino, first)
        manifest = json.loads((folder / "manifest.json").read_bytes())
        self.assertEqual(manifest["files"], self.files[:1])
        for path in (bundle, folder / "manifest.json"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertEqual(folder.stat().st_mode & 0o777, 0o755)
        self.publish()
        self.publish()
        self.remote.create_ref.assert_called_once()
        self.remote.open_pr.assert_called_once()
        self.assertIn(BRANCH, self.remote.open_pr.call_args.args)
        for text in self.remote.open_pr.call_args.args[-2:]:
            for value in ("#963", TASK, RUN, self.base, MODEL):
                self.assertIn(value, text)
            self.assertNotIn("closes", text.lower())
        self.remote.request.assert_called_once_with("Готово к ревью Claude: PR #31, SHA: " + self.metadata["head"])
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)

    def test_reviewed_historical_manifest_skipped_before_loading_new_format(self):
        old = "c1111111-0000-4000-8000-000000000003"
        folder = self.outbox / old
        folder.mkdir(parents=True)
        self.state.mkdir(mode=0o700)
        meta = {k: v for k, v in self.metadata.items()
                if k not in {"issue", "event_id", "labeled_at", "spec_digest", "source_digest"}}
        meta.update(run_id=old, files=sorted(fixture.NODE.files))
        path = folder / "manifest.json"
        path.write_bytes(json.dumps(meta).encode())
        path.chmod(0o644)
        journal = self.state / (old + ".json")
        before = json.dumps(dict(stage="reviewed", number=29, manifest=meta)).encode()
        journal.write_bytes(before)
        self.export()
        self.publish()
        self.remote.open_pr.assert_called_once()
        self.assertEqual(journal.read_bytes(), before)
        path.write_bytes(json.dumps(dict(meta, model="other/test:free")).encode())
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            self.publish()
        self.remote.open_pr.assert_called_once()

    def test_operator_rechecks_owner_event_and_issue_source_before_upload(self):
        from dataclasses import replace
        from factory.tests.test_github_intake import issue, event
        source = issue(number=963, title=self.issue.plan.title, body=self.issue.body)
        owner = event(42, at=self.issue.owner_label[1])
        operator = publish.Operator()
        with patch.object(publish.api, "gh_api", side_effect=[[owner], source, [owner]]):
            self.assertEqual(operator.issue(963), self.issue)
        for invalid in ([[owner], dict(source, state="closed")], [[event(login="other")]],
                        [[owner], source, [event(43)]], [[owner], dict(source, number=12)]):
            with patch.object(publish.api, "gh_api", side_effect=invalid), self.assertRaises((ValueError, RuntimeError)):
                operator.issue(963)
        self.export()
        for other in (replace(self.issue, owner_label=(43, self.issue.owner_label[1])),
                      replace(self.issue, source_digest="0" * 64)):
            self.remote.issue.return_value = other
            with self.assertRaises(ValueError):
                self.publish()
        self.remote.stage_objects.assert_not_called()

    def test_export_and_operator_reject_protected_files_even_when_unchanged(self):
        from dataclasses import replace
        from factory.tests.test_github_intake import issue, event
        from getzilla_factory.github_intake import _project

        body = self.issue.body.replace("## FILES\n", "## FILES\nfactory/runtime/service.in\n")
        source = issue(number=963, title=self.issue.plan.title, body=body)
        owner = event(42, at=self.issue.owner_label[1])
        protected = replace(_project("dimkox/getzilla", source), owner_label=self.issue.owner_label)
        meta = dict(self.metadata, **export.binding(protected, self.base))
        admission = protected, dict(exact_base_sha=self.base)
        with patch.object(export.packet_scope, "read_admissions", return_value=(admission,)):
            with self.assertRaisesRegex(ValueError, "^packet-path-protected$"):
                export.export_result(self.repo, self.outbox, meta)
        self.assertFalse(self.outbox.exists())
        with patch.object(publish.api, "gh_api", side_effect=[[owner], source, [owner]]):
            with self.assertRaisesRegex(ValueError, "^packet-path-protected$"):
                publish.Operator().issue(963)

        # A bundle created by an earlier release still needs the operator's check.
        path = self.export() / "manifest.json"
        path.write_bytes(json.dumps(dict(meta, files=self.files[:1])).encode())
        self.remote.issue.return_value = protected
        with self.assertRaisesRegex(ValueError, "^packet-path-protected$"):
            self.publish()
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()
        self.remote.request.assert_not_called()

    def test_issue_edited_after_stable_owner_label_refuses_before_writes(self):
        from factory.tests.test_github_intake import issue, event
        source = issue(number=963, title=self.issue.plan.title, body=self.issue.body,
                       updated_at="2026-12-10T17:43:21Z")
        owner = event(42, at=self.issue.owner_label[1])
        self.export()
        self.remote.issue.side_effect = publish.Operator().issue
        with patch.object(publish.api, "gh_api", side_effect=[[owner], source, [owner]]):
            with self.assertRaisesRegex(ValueError, "issues refused"):
                self.publish()
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()
        self.remote.request.assert_not_called()

    def test_issue_edited_after_the_first_check_is_not_published(self):
        from dataclasses import replace
        self.export()
        edited = replace(self.issue, source_digest="0" * 64)
        self.remote.issue.side_effect = [self.issue, edited]
        with self.assertRaisesRegex(ValueError, "^issue-changed$"):
            self.publish()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()
        self.remote.request.assert_not_called()
        # The ref exists already when the second read refuses: the pull request is not opened.
        self.remote.issue.side_effect = [self.issue, self.issue, edited]
        with self.assertRaisesRegex(ValueError, "^issue-changed$"):
            self.publish()
        self.remote.create_ref.assert_called_once()
        self.remote.open_pr.assert_not_called()
        self.remote.request.assert_not_called()
        # A removed and set again owner label keeps the text: it is refused the same way.
        relabeled = replace(self.issue, owner_label=(43, self.issue.owner_label[1]))
        self.remote.issue.side_effect = [self.issue, relabeled]
        with self.assertRaisesRegex(ValueError, "^issue-changed$"):
            self.publish()
        self.remote.create_ref.assert_called_once()
        self.remote.issue.side_effect = [self.issue, relabeled]
        with self.assertRaisesRegex(ValueError, "^issue-changed$"):
            self.publish()
        self.remote.request.assert_not_called()
        # A repeated run with the same issue does not write anything twice.
        self.remote.issue.side_effect = None
        self.remote.issue.return_value = edited
        with self.assertRaisesRegex(ValueError, "issues refused"):
            self.publish()
        self.remote.create_ref.assert_called_once()
        self.remote.open_pr.assert_not_called()

    def test_revoked_entry_does_not_block_an_independent_valid_entry(self):
        stale = "a0000000-0000-4000-8000-000000000003"
        folder = self.export()
        stale_folder = self.outbox / stale
        stale_folder.mkdir()
        meta = json.loads((folder / "manifest.json").read_bytes())
        meta.update(run_id=stale, issue=857)
        path = stale_folder / "manifest.json"
        path.write_bytes(json.dumps(meta).encode())
        path.chmod(0o644)
        bundle = stale_folder / "change.bundle"
        bundle.write_bytes((folder / "change.bundle").read_bytes())
        bundle.chmod(0o644)
        self.remote.issue.side_effect = [ValueError("revoked"), self.issue, self.issue, self.issue]
        with self.assertRaisesRegex(ValueError, "issue"):
            self.publish()
        self.remote.open_pr.assert_called_once()
        self.assertIn(BRANCH, self.remote.open_pr.call_args.args)
        self.assertFalse((self.state / (stale + ".json")).exists())

    def test_oversized_manifest_fails_before_creating_an_outbox(self):
        with patch.object(export, "validate", return_value=["x" * 100 for _ in range(64)]):
            with self.assertRaisesRegex(ValueError, "manifest"):
                self.export()
        self.assertFalse(self.outbox.exists())

    def test_create_ref_reproduces_writer_commit_and_never_updates_a_ref(self):
        manifest = json.loads((self.export() / "manifest.json").read_bytes())
        head = manifest["head"]
        blob = self.git("rev-parse", head + ":" + self.files[0])
        tree = self.git("rev-parse", head + "^{tree}")
        created = {"ref": "refs/heads/" + BRANCH, "object": {"sha": head}}
        responses = [{"sha": blob}, {"sha": tree}, {"sha": head}, created]
        with patch.object(publish.api, "gh_api", side_effect=responses) as api:
            operator = publish.Operator()
            operator.stage_objects(self.repo, manifest)
            operator.create_ref(BRANCH, head)
        requests = [item.args for item in api.call_args_list]
        self.assertEqual([args[:2] for args in requests], [
            ("repos/Dimkox/Getzilla/git/" + path, "POST") for path in ("blobs", "trees", "commits", "refs")])
        self.assertEqual(base64.b64decode(requests[0][2]["content"]), b"after\n")
        self.assertEqual(requests[1][2]["base_tree"], self.git("rev-parse", self.base + "^{tree}"))
        commit = requests[2][2]
        content = f"tree {commit['tree']}\nparent {commit['parents'][0]}\n"
        for role in ("author", "committer"):
            person = commit[role]
            stamp = int(datetime.fromisoformat(person["date"]).timestamp())
            content += f"{role} {person['name']} <{person['email']}> {stamp} +0000\n"
        content += "\n" + commit["message"]
        self.assertEqual(content.encode(), export.git(self.repo, "cat-file", "commit", head))
        self.assertEqual(requests[3][2], {"ref": created["ref"], "sha": head})
        with patch.object(publish.api, "gh_api", side_effect=responses[:2] + [{"sha": "a" * 40}]) as api:
            with self.assertRaisesRegex(ValueError, "commit mismatch"):
                operator.stage_objects(self.repo, manifest)
            self.assertEqual(api.call_count, 3)

    def test_api_commit_preserves_each_git_timezone(self):
        tree = self.git("rev-parse", "HEAD^{tree}")
        head = self.git("commit-tree", tree, "-p", self.base, "-m", "Local task " + TASK,
                        GIT_AUTHOR_DATE="2026-12-15T12:15:00+0300", GIT_COMMITTER_DATE="2026-12-15T05:10:01-0430")
        manifest = dict(self.metadata, head=head, files=self.files[:1])
        blob = self.git("rev-parse", head + ":" + self.files[0])
        with patch.object(publish.api, "gh_api", side_effect=[{"sha": blob}, {"sha": tree}, {"sha": head}]) as api:
            publish.Operator().stage_objects(self.repo, manifest)
        commit = api.call_args.args[2]
        self.assertEqual(commit["author"]["date"], "2026-12-15T12:15:00+03:00")
        self.assertEqual(commit["committer"]["date"], "2026-12-15T05:10:01-04:30")
        raw = export.git(self.repo, "cat-file", "commit", head)
        for bad in (b"+0360", b"-2400"):
            with patch.object(publish, "git", side_effect=[tree.encode(), raw.replace(b"+0300", bad)]):
                with self.assertRaises(ValueError):
                    publish._commit(self.repo, manifest)

    def test_select_only_released_completed_writer(self):
        cursor = Mock()
        cursor.fetchall.return_value = []
        export.selected(cursor)
        sql, params = cursor.execute.call_args.args
        # Evaluate the selector itself with SQLite equivalents for PostgreSQL schema, binds and functions.
        query = sql.replace("factory.", "").replace("%s", "?")
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.create_function("current_database", 0, lambda: "factory_lab")
        db.create_function("current_setting", 1, lambda key: "on" if key == "transaction_read_only" else "off")
        db.create_function("execution_result_for_run", 2, lambda task, run: run)
        db.execute("""CREATE TABLE tasks AS SELECT ? task_id, 1 intent_id, 'Dimkox/Getzilla' repository_id,
                   'github_issue_projection' source_type, 'dimkox/getzilla/issues/963' source_id,
                   2 generation, 'ready_for_human' state, 0 accounting_blocked, NULL current_run_id,
                   'operator' intake_actor_kind, 'claw-operator' intake_actor_id, 'digest' packet_digest, 100000 output_limit_bytes""", (TASK,))
        db.execute("""CREATE TABLE accepted_intents AS SELECT intent_id, repository_id, source_id, source_type,
                   ? source_digest, packet_digest intent_digest, ? exact_base_sha, ? spec_digest FROM tasks""",
                   (self.issue.source_digest, self.base, self.metadata["spec_digest"]))
        db.execute("CREATE TABLE runs(task_id, run_id, role, state, released_at)")
        for role, state, released, eligible in (("writer", "completed", 1, True),
                                                ("reviewer", "completed", 1, False),
                                                ("writer", "failed", 1, False),
                                                ("writer", "completed", None, False)):
            with self.subTest(role=role, state=state, released=released):
                db.execute("DELETE FROM runs")
                db.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?)", (TASK, RUN, role, state, released))
                self.assertEqual(bool(db.execute(query, params).fetchall()), eligible)

    def test_branch_completed_selector_and_packet_are_exactly_scoped(self):
        branch = publish.api.LINUX_ONLY_BRANCH
        context = export.packet_scope.expected(self.base, self.issue, base_ref=branch)
        self.assertNotEqual(context["spec_digest"], self.metadata["spec_digest"])
        cursor = Mock()
        cursor.fetchall.return_value = []
        with self.assertRaisesRegex(ValueError, "admission mismatch"):
            export._completed(cursor, *self.admission, base_ref=branch)
        cursor.execute.assert_not_called()
        row = (TASK, RUN, self.base, 100000, "digest", {})
        cursor.fetchall.return_value = [row]
        result = Mock(task_id=TASK, run_id=RUN, m4_status="ready_for_human", terminal_stage="completed",
                      exact_head_sha=self.metadata["head"], terminal_proposal_digest="e" * 64)
        snapshot = Mock(input_head_sha=self.base, diff_digest=self.metadata["diff_sha256"])
        packet = Mock(authority=Mock(exact_base_sha=self.base), limits=Mock(max_output_bytes=100000),
                      legacy_intent_digest="digest", task_id=TASK, run_id=RUN)
        cursor.fetchone.return_value = (f"local writer checks passed (model={MODEL})",)
        with patch.object(export.PostgresFactoryStore, "_workspace_bundle", return_value=(result, snapshot, packet, None)), \
                patch.object(export.packet_scope, "verify_packet", return_value=self.issue) as verify:
            meta = export._completed(cursor, self.issue, context, base_ref=branch)
        self.assertEqual(meta["base_ref"], branch)
        self.assertEqual(meta["spec_digest"], context["spec_digest"])
        self.assertEqual(cursor.execute.call_args_list[0].args[1], (context["source_id"], self.issue.source_digest,
                                                                  self.base, context["spec_digest"]))
        verify.assert_called_once_with(packet, number=self.issue.number, base_ref=branch)

    def test_select_requires_completed_packet_and_actual_free_model(self):
        cursor = Mock()
        cursor.fetchall.return_value = []
        self.assertEqual(export.selected(cursor), {"ready": [], "refused": False})
        sql, params = cursor.execute.call_args.args
        self.assertIn("current_setting('transaction_read_only')='on'", sql)
        self.assertIn("current_database()='factory_lab'", sql)
        self.assertIn("t.state='ready_for_human'", sql)
        self.assertEqual(params, ("dimkox/getzilla/issues/963", self.issue.source_digest,
                                  self.base, self.metadata["spec_digest"]))
        row = (TASK, RUN, self.base, 100000, "digest", {})
        cursor.fetchall.return_value = [row, row]
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            export._completed(cursor, *self.admission)
        cursor.fetchall.return_value = [row]
        result = Mock(task_id=TASK, run_id=RUN, m4_status="ready_for_human", terminal_stage="completed",
                      exact_head_sha=self.metadata["head"], terminal_proposal_digest="e" * 64)
        snapshot = Mock(input_head_sha=self.base, diff_digest=self.metadata["diff_sha256"])
        packet = Mock(authority=Mock(exact_base_sha=self.base), limits=Mock(max_output_bytes=100000),
                      legacy_intent_digest="digest", task_id=TASK, run_id=RUN)
        with patch.object(export.PostgresFactoryStore, "_workspace_bundle", return_value=(result, snapshot, packet, None)), \
                patch.object(export.packet_scope, "verify_packet", return_value=self.issue) as verify:
            cursor.fetchone.return_value = (f"local writer checks passed (model={MODEL})",)
            self.assertEqual(export.selected(cursor), {"ready": [self.metadata], "refused": False})
            verify.assert_called_once_with(packet, number=self.issue.number)
            self.assertEqual(cursor.execute.call_args.args[1], (TASK, RUN, result.terminal_proposal_digest))
            for summary in ("local writer checks passed", "local writer checks passed (model=vendor/paid)"):
                cursor.fetchone.return_value = (summary,)
                with self.assertRaisesRegex(ValueError, "actual free model missing"):
                    export._completed(cursor, *self.admission)
            result.terminal_stage = "failed"
            with self.assertRaisesRegex(ValueError, "result binding"):
                export._completed(cursor, *self.admission)

    def test_select_considers_the_latest_generation_for_each_admission(self):
        other = export.packet_scope.projection_for(857, fixture.TITLE, fixture.BODY, *fixture.LABEL)
        older = other, export.packet_scope.expected(self.base, other)
        cursor = Mock()
        cursor.fetchall.return_value = []
        with patch.object(export.packet_scope, "read_admissions", return_value=(older, self.admission)):
            self.assertEqual(export.selected(cursor), {"ready": [], "refused": False})
        self.assertEqual([call.args[1][0] for call in cursor.execute.call_args_list],
                         ["dimkox/getzilla/issues/857", "dimkox/getzilla/issues/963"])

    def test_selector_reports_an_invalid_pin_and_queries_only_the_valid_issue(self):
        def admissions(*, on_invalid):
            on_invalid()
            return (self.admission,)

        cursor = Mock()
        cursor.fetchall.return_value = []
        with patch.object(export.packet_scope, "read_admissions", side_effect=admissions):
            self.assertEqual(export.selected(cursor), {"ready": [], "refused": True})
        cursor.execute.assert_called_once()
        self.assertEqual(cursor.execute.call_args.args[1][0], "dimkox/getzilla/issues/963")

    def test_select_refuses_one_invalid_result_and_exports_the_rest_on_replay(self):
        from contextlib import nullcontext
        other = export.packet_scope.projection_for(857, fixture.TITLE, fixture.BODY, *fixture.LABEL)
        bad = other, export.packet_scope.expected(self.base, other)
        ready = self.root / "ready.json"

        def result(cursor, issue, context):
            if issue == other:
                raise ValueError("ambiguous result")
            return self.metadata

        with (patch.object(export, "READY", ready), patch.object(export, "OUTBOX", self.outbox),
              patch.object(export, "REPO", self.repo), patch.object(export, "_completed", side_effect=result),
              patch("scripts.getzilla_factory_intake.lab_transaction", return_value=nullcontext(Mock()))):
            for order in ((bad, self.admission), (self.admission, bad)):
                with patch.object(export.packet_scope, "read_admissions", return_value=order):
                    self.assertEqual(export.main(["select"]), 0)
                    self.assertNotEqual(export.main(["export"]), 0)
                    self.assertTrue((self.outbox / RUN / "change.bundle").is_file())
                    self.publish()
            self.remote.open_pr.assert_called_once()
            self.remote.request.assert_called_once()
            with patch("scripts.getzilla_factory_intake.lab_transaction", side_effect=ConnectionError):
                with self.assertRaises(ConnectionError):
                    export.main(["select"])
            with patch.object(export, "export_result") as attempt:
                self.assertNotEqual(export.main(["export"]), 0)
                attempt.assert_not_called()

    def test_executable_or_missing_anchor_does_not_block_export_in_either_order_or_on_replay(self):
        ready = self.root / "ready.json"
        bad = dict(self.metadata, run_id="c1111111-0000-4000-8000-000000000003")
        self.git("switch", "-q", "--detach", self.base)
        self.path.chmod(0o755)
        executable = dict(bad, run_id="d1111111-0000-4000-8000-000000000004", head=self.commit(),
                          diff_sha256=self.digest())
        self.git("update-ref", export.result_ref(TASK, RUN), self.metadata["head"])
        self.git("update-ref", export.result_ref(TASK, executable["run_id"]), executable["head"])
        with (patch.object(export, "READY", ready), patch.object(export, "OUTBOX", self.outbox),
              patch.object(export, "REPO", self.repo)):
            for order in ([bad, executable, self.metadata], [self.metadata, executable, bad]):
                export.save(ready, {"ready": order, "refused": False})
                self.assertNotEqual(export.main(["export"]), 0)
                self.assertEqual(list(self.outbox.iterdir()), [self.outbox / RUN])
                self.publish()
            self.remote.open_pr.assert_called_once()
            self.remote.request.assert_called_once()

    def test_wrong_parent_and_limit_fail_before_export(self):
        self.path.write_bytes(b"another edit")
        other = self.commit()
        with self.assertRaises(ValueError):
            export.export_result(self.repo, self.outbox, dict(self.metadata, head=other))
        self.git("update-ref", export.result_ref(TASK, RUN), self.metadata["head"])
        with self.assertRaises(ValueError):
            export.export_result(self.repo, self.outbox, dict(self.metadata, max_output_bytes=1))
        self.assertFalse((self.outbox / RUN).exists())

    def test_unapproved_or_non_text_changes_fail(self):
        for kind in ("other", "delete", "link", "binary", "added", "mode"):
            with self.subTest(kind=kind):
                self.git("switch", "-q", "--detach", self.base)
                if kind in {"delete", "link"}:
                    self.path.unlink()
                    if kind == "link":
                        self.path.symlink_to("other.txt")
                elif kind == "mode":
                    self.path.chmod(0o755)
                else:
                    path = self.path if kind == "binary" else self.repo / (kind + ".txt")
                    path.write_bytes(b"changed\0" if kind == "binary" else b"changed")
                self.metadata["head"] = self.commit()
                self.metadata["diff_sha256"] = self.digest()
                with self.assertRaises(ValueError):
                    self.export()
                self.assertFalse((self.outbox / RUN).exists())

    def test_wrong_origin_main_and_tampered_manifest_refuse_publication(self):
        folder = self.export()
        path = folder / "manifest.json"
        original = json.loads(path.read_bytes())
        for field, value in (("files", ["other.txt"]), ("diff_sha256", "0" * 64), ("model", "a/b"),
                             ("base", "a" * 40), ("max_output_bytes", 1), ("run_id", TASK)):
            with self.subTest(field=field):
                path.write_bytes(json.dumps(dict(original, **{field: value})).encode())
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    self.publish()
                self.remote.create_ref.assert_not_called()
        path.write_bytes(json.dumps(original).encode())
        self.git("switch", "-q", "--orphan", "other")
        self.path.parent.mkdir(exist_ok=True, parents=True)
        self.path.write_bytes(b"different")
        self.git("update-ref", "refs/heads/main", self.commit())
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            self.publish()
        self.remote.create_ref.assert_not_called()

    def test_bundle_and_directory_links_are_rejected(self):
        folder = self.export()
        bundle = folder / "change.bundle"
        bundle.write_bytes(bundle.read_bytes()[:50])
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            self.publish()
        bundle.rename(self.root / "outside")
        bundle.symlink_to(self.root / "outside")
        with self.assertRaises((OSError, ValueError)):
            self.export()
        with self.assertRaises((OSError, ValueError)):
            self.publish()
        folder.rename(self.root / "elsewhere")
        folder.symlink_to(self.root / "elsewhere", target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            self.publish()
        self.remote.create_ref.assert_not_called()

    def test_existing_branch_is_never_updated_even_if_head_matches(self):
        self.export()
        self.remote.branch.return_value = self.metadata["head"]
        with self.assertRaises(ValueError):
            self.publish()
        self.remote.stage_objects.assert_not_called()
        self.remote.create_ref.assert_not_called()
        self.remote.open_pr.assert_not_called()

    def test_upload_failure_does_not_consume_creation_intent(self):
        self.export()
        self.remote.stage_objects.side_effect = [TimeoutError, None]
        with self.assertRaises(TimeoutError):
            self.publish()
        self.remote.create_ref.assert_not_called()
        self.publish()
        self.publish()
        self.assertEqual(self.remote.stage_objects.call_count, 2)
        self.remote.create_ref.assert_called_once_with(BRANCH, self.metadata["head"])
        self.remote.open_pr.assert_called_once()
        self.remote.request.assert_called_once()

    def test_branch_created_during_upload_prevents_creation(self):
        self.export()
        self.remote.branch.side_effect = [None, self.metadata["head"]]
        with self.assertRaises(ValueError):
            self.publish()
        self.remote.create_ref.assert_not_called()

    def test_changed_pr_head_prevents_review_request(self):
        self.export()
        self.remote.check_pr.side_effect = ValueError("pull request changed")
        with self.assertRaisesRegex(ValueError, "pull request changed"):
            self.publish()
        self.remote.request.assert_not_called()

    def test_changed_branch_prevents_opening_pr(self):
        self.export()
        self.remote.branch.side_effect = [None, None, "0" * 40]
        with self.assertRaises(ValueError):
            self.publish()
        self.remote.open_pr.assert_not_called()

    def test_readonly_inventory_exposes_orphan_journal_without_replaying_publication(self):
        from getzilla_factory.publish_inventory import inspect_inventory, recheck_inventory
        self.outbox.mkdir(mode=0o755)
        self.publish()  # existing fixture creates empty operator directory; no remote calls
        def observe():
            return inspect_inventory(self.outbox,self.state,worker_uid=os.geteuid())
        self.outbox.chmod(0o775)
        self.assertIsNone(observe())
        self.outbox.chmod(0o755)
        empty=observe()
        self.assertIsNotNone(empty)
        self.assertFalse(empty.complete)
        self.assertEqual(empty.entries,())
        folder=self.export()
        exported=observe()
        self.assertEqual(exported.entries[0].conditions,("export_without_journal",))
        self.assertIsNone(recheck_inventory(self.outbox,self.state,empty,worker_uid=os.geteuid()))
        self.remote.create_ref.side_effect=TimeoutError
        with self.assertRaises(TimeoutError):
            self.publish()
        journal=self.state/(RUN+".json")
        before=journal.read_bytes()
        counts=self.remote.method_calls.copy()
        uncertain=observe()
        self.assertEqual((uncertain.entries[0].run_id,uncertain.entries[0].issue,uncertain.entries[0].journal_stage),
                         (RUN,self.metadata["issue"],"creating_ref"))
        self.assertIn("ambiguous_publication",uncertain.entries[0].conditions)
        moved=self.root/"fixture-export-held"
        folder.rename(moved)
        orphan=observe()
        self.assertIn("journal_without_export",orphan.entries[0].conditions)
        self.assertIn("ambiguous_publication",orphan.entries[0].conditions)
        self.assertFalse(orphan.complete)
        self.assertEqual(journal.read_bytes(),before)
        self.assertEqual(self.remote.method_calls,counts)
        self.assertIsNone(recheck_inventory(self.outbox,self.state,uncertain,worker_uid=os.geteuid()))
        moved.rename(folder)
        self.remote.branch.return_value=self.metadata["head"]
        self.remote.open_pr.side_effect=TimeoutError
        with self.assertRaises(TimeoutError):
            self.publish()
        self.remote.pr.return_value=31
        self.remote.request.side_effect=TimeoutError
        with self.assertRaises(TimeoutError):
            self.publish()
        self.remote.requested.return_value=True
        self.publish()
        reviewed=observe()
        self.assertIn("reviewed_unverified_remote",reviewed.entries[0].conditions)
        self.assertFalse(reviewed.complete)
        wrong=json.loads((folder/"manifest.json").read_bytes())
        wrong["head"]=self.metadata["base"]
        (folder/"manifest.json").write_bytes(json.dumps(wrong,sort_keys=True).encode())
        mismatch=observe()
        self.assertIn("manifest_mismatch",mismatch.entries[0].conditions)
        self.assertIn("bundle_head_mismatch",mismatch.entries[0].conditions)

    def test_inventory_missing_scope_limit_and_midscan_change_never_assert_idle(self):
        from getzilla_factory import publish_inventory as inventory
        def observe():
            return inventory.inspect_inventory(self.outbox,self.state,worker_uid=os.geteuid())
        missing=observe()
        self.assertIsNotNone(missing)
        self.assertFalse(missing.outbox_visible)
        self.assertFalse(missing.journal_visible)
        self.assertFalse(missing.complete)
        self.assertFalse(missing.idle)
        self.assertFalse(self.outbox.exists())
        self.assertFalse(self.state.exists())
        folder=self.export()
        self.assertIsNotNone(observe())
        with patch.object(inventory,"_MAX_ENTRIES",0):
            self.assertIsNone(observe())
        scan=inventory._scan
        held=self.root/"inventory-race-fixture"
        first=True
        def race(*args):
            nonlocal first
            result=scan(*args)
            if first:
                first=False
                folder.rename(held)
            return result
        with patch.object(inventory,"_scan",side_effect=race):
            self.assertIsNone(observe())
        held.rename(folder)
        self.assertIsNotNone(observe())

    def test_uncertain_writes_are_only_reconciled(self):
        self.export()
        self.remote.create_ref.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.publish()
        with self.assertRaisesRegex(ValueError, "uncertain branch creation"):
            self.publish()
        self.remote.stage_objects.assert_called_once()
        self.remote.create_ref.assert_called_once()
        self.remote.branch.return_value = self.metadata["head"]
        self.remote.open_pr.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.publish()
        self.remote.pr.return_value = 31
        self.remote.request.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.publish()
        with self.assertRaisesRegex(ValueError, "uncertain review request"):
            self.publish()
        self.remote.request.assert_called_once()
        self.remote.requested.return_value = True
        self.publish()
        for method in (self.remote.create_ref, self.remote.open_pr, self.remote.request):
            method.assert_called_once()


class UnitTests(unittest.TestCase):
    def test_export_is_offline_and_operator_is_separate(self):
        runtime = ROOT / "factory" / "runtime"
        def read(name):
            return (runtime / (name + ".in")).read_text(encoding="utf-8")
        unit = read("getzilla-factory-publish-export.service")
        for setting in ("User=getzilla-factory", "ProtectSystem=strict", "ProtectHome=true",
                        "PrivateNetwork=true", "StateDirectoryMode=0755",
                        "StateDirectory=getzilla-factory-publish getzilla-factory-publish-linux-only"):
            self.assertIn(setting + "\n", unit)
        self.assertEqual([line for line in unit.splitlines() if line.startswith("EnvironmentFile=")],
                         ["EnvironmentFile=/etc/systemd/system/getzilla-packet.conf"])
        self.assertNotIn("factory.env", unit)
        self.assertNotIn("jira", unit.lower())
        self.assertIn("RestrictAddressFamilies=AF_UNIX\n", unit)
        self.assertIn("IPAddressAllow=localhost", read("getzilla-factory-publish-select.service"))
        self.assertIn("gz_publish.py", read("gz-publish.service"))
        for timer in ("getzilla-factory-publish-export.timer", "gz-publish.timer"):
            self.assertIn("OnUnitInactiveSec=60s", read(timer))
