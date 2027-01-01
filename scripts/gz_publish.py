#!/usr/bin/env python3
"""Publish a verified Factory issue bundle using the operator's GitHub and Jira access."""

import base64
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import getzilla_factory_publish as export, gz_automerge as api
from scripts.getzilla_factory_publish import git, require

WORKER_UID = 994
REPOSITORY = "Dimkox/Getzilla"
GITHUB = "repos/" + REPOSITORY + "/"
JIRA = "https://ii-tonya.atlassian.net"
REVIEW = "GZDEV-265"
GIT_URL = "https://github.com/" + REPOSITORY + ".git"


def checked_base_ref(base_ref):
    require(base_ref in ("main", api.LINUX_ONLY_BRANCH), "unsupported publication base")
    return base_ref


def read_file(directory, name, maximum, *, uid=None, mode=0o644):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == (WORKER_UID if uid is None else uid)
                and stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= maximum, "unsafe export")
        data = stream.read(maximum + 1)
        require(len(data) == info.st_size, "export changed")
        return data


class PreviousPullRequestOpen(Exception):
    """The pull request of the previous mission is open: a wait of the stand, not a refusal.

    Not a ValueError: no handler of a refusal may take the wait for one.
    """


class TargetBaseChanged(ValueError):
    """Verified bundle whose exact Linux target tip has advanced."""

    def __init__(self, tip):
        super().__init__("target base changed")
        self.tip = tip


def verify(repo, bundle, manifest, issue, *, base_ref="main"):
    target = "refs/remotes/origin/" + checked_base_ref(base_ref)
    ref = export.identity(manifest, **export.profile_args(base_ref))
    base, head = manifest["base"], manifest["head"]
    tip = None
    if base_ref == "main":
        git(repo, "merge-base", "--is-ancestor", base, target)
    else:
        tip = git(repo, "rev-parse", "--verify", target + "^{commit}").decode().strip()
        require(re.fullmatch(r"[a-f0-9]{40}", tip), "invalid target base")
        if tip != base:
            # Distinguish an ordinary advance from an unrelated/invalid source.
            git(repo, "merge-base", "--is-ancestor", base, tip)
    git(repo, "bundle", "verify", str(bundle))
    require(git(repo, "bundle", "list-heads", str(bundle)).decode().split() == [head, ref],
            "unexpected bundle ref")
    git(repo, "fetch", "--no-tags", "--no-auto-maintenance", "--no-write-fetch-head",
        "--no-recurse-submodules", str(bundle), ref)
    require(export.validate(repo, manifest, issue, **export.profile_args(base_ref)) == manifest["files"], "manifest mismatch")
    if tip is not None and tip != base:
        raise TargetBaseChanged(tip)


def _commit(repo, manifest):
    """Only reconstruct LocalWriter's exact, unsigned single-parent commit."""
    base, head = manifest["base"], manifest["head"]
    tree = git(repo, "rev-parse", head + "^{tree}").decode().strip()
    message = "Local task " + manifest["task_id"] + "\n"
    name, email = "Getzilla local writer", "local-writer@example.invalid"
    actor = re.escape(name + " <" + email + "> ") + r"([0-9]+) ([+-][0-9]{4})"
    match = re.fullmatch(f"tree {tree}\nparent {base}\nauthor {actor}\ncommitter {actor}\n\n{message}",
                         git(repo, "cat-file", "commit", head).decode())
    require(match, "unexpected result commit")
    def person(timestamp, offset):
        zone = datetime.strptime(offset, "%z").tzinfo
        suffix = "Z" if offset == "+0000" else offset[:3] + ":" + offset[3:]
        date = datetime.fromtimestamp(int(timestamp), tz=zone).strftime("%Y-%m-%dT%H:%M:%S") + suffix
        return dict(name=name, email=email, date=date)
    return dict(message=message, tree=tree, parents=[base],
                author=person(match[1], match[2]), committer=person(match[3], match[4]))


_SEED_OWNER = 0
_SEED_MAX_BYTES = 512 * 1024 * 1024
_SEED_MAX_ENTRIES = 16384


def _seed_entry(path, directory):
    info = path.lstat()
    require(info.st_uid == _SEED_OWNER and not info.st_mode & 0o022
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
            "unsafe publisher seed")
    return info


def _publisher_seed():
    """Only seed from the exact root-custodied installed release, never worker state."""
    root = Path("/opt/getzilla-factory")
    current = root / "current"
    try:
        link = current.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISLNK(link.st_mode) and link.st_uid == _SEED_OWNER, "unsafe publisher seed")
    release = current.resolve(strict=True)
    require(release.parent == root / "releases" and re.fullmatch(r"[a-f0-9]{40}", release.name),
            "unsafe publisher seed")
    source = release / "repository" / ".git" / "objects"
    for directory in (source, *source.parents):
        _seed_entry(directory, True)
    return source, release.name


def _copy_seed_objects(source, destination):
    """Copy only bounded regular Git objects; no config, hooks, refs or alternates."""
    count = total = 0

    def failed(error):
        raise error

    for current, dirs, files in os.walk(source, followlinks=False, onerror=failed):
        current = Path(current)
        _seed_entry(current, True)
        target = destination / current.relative_to(source)
        target.mkdir(exist_ok=True)
        for name in dirs + files:
            require(name not in {"alternates", "http-alternates"} and not name.endswith(".promisor"),
                    "unsafe publisher seed")
            info = _seed_entry(current / name, name in dirs)
            count += 1
            if name in files:
                total += info.st_size
            require(count <= _SEED_MAX_ENTRIES and total <= _SEED_MAX_BYTES, "publisher seed exceeds bounds")
            if name in files:
                shutil.copyfile(current / name, target / name)


_ENTIRE_LINK = re.compile(
    r"<!-- entire-trail-link-start -->\n"
    r"https://entire\.com/gh/dimkox/Getzilla/-/trails/[1-9][0-9]{0,18}/changes/[1-9][0-9]{0,18}\n"
    r"<!-- entire-trail-link-end -->\n\n"
)


def verified_trail_link(read, pull, expected_body, base):
    """Confirm a single Entire edit on the same Linux packet. A link grants no approval."""
    body = pull.get("body")
    if (pull["base"]["ref"] != api.LINUX_ONLY_BRANCH or pull["base"].get("sha") != base
            or not isinstance(body, str) or not body.endswith(expected_body)
            or not _ENTIRE_LINK.fullmatch(body[:-len(expected_body)])):
        return False
    query = """
        query($number: Int!) {
          repository(owner: "Dimkox", name: "Getzilla") {
            pullRequest(number: $number) {
              number headRefName headRefOid baseRefName baseRefOid title body
              editor { __typename login ... on Bot { id } }
            }
          }
        }
    """
    reply = read("graphql", "POST", {"query": query, "variables": {"number": pull["number"]}})
    if not isinstance(reply, dict) or "errors" in reply:
        return False
    try:
        node = reply["data"]["repository"]["pullRequest"]
    except (KeyError, TypeError):
        return False
    return node == {
        "number": pull["number"], "headRefName": pull["head"]["ref"], "headRefOid": pull["head"]["sha"],
        "baseRefName": api.LINUX_ONLY_BRANCH, "baseRefOid": base, "title": pull["title"], "body": body,
        "editor": {"__typename": "Bot", "login": "entire", "id": "BOT_kgDODyP5Tg"},
    }


class Operator:
    """Never update a ref. The GitHub create-ref API also rejects a concurrent creator."""

    def __init__(self, base_ref="main"):
        self.base_ref = checked_base_ref(base_ref)

    def issue(self, number):
        """Check the owner, live issue and label independently of the worker outbox."""
        from getzilla_factory.github_intake import _project, owner_label, _github_time

        path = GITHUB + f"issues/{number}"

        def events():
            for page in range(1, 11):
                records = api.gh_api(path + f"/events?per_page=100&page={page}")
                require(isinstance(records, list) and len(records) <= 100, "bad event page")
                yield from records
                if len(records) < 100:
                    return
            raise ValueError("incomplete event history")

        label = owner_label(events())
        raw = api.gh_api(path)
        issue = _project(REPOSITORY.lower(), raw)
        require(issue and issue.number == number and _github_time(raw["updated_at"]) <= label.created_at,
                "issue unavailable or changed")
        require(owner_label(events()) == label, "owner label changed")
        export.packet_scope.checks(issue.plan)
        return replace(issue, owner_label=(label.id, label.created_at))

    def clone(self, path):
        seed = _publisher_seed()
        if seed is None:
            git(path.parent, "clone", "--no-checkout", "--no-tags", "--single-branch", "--branch", self.base_ref,
                "--no-recurse-submodules", GIT_URL, str(path))
            return
        objects, release_sha = seed
        git(path.parent, "init", "--quiet", str(path))
        _copy_seed_objects(objects, path / ".git" / "objects")
        require(git(path, "cat-file", "-t", release_sha).strip() == b"commit", "invalid publisher seed commit")
        git(path, "update-ref", "refs/heads/publisher-seed", release_sha)
        # The local release only seeds objects; always fetch the configured canonical base.
        git(path, "fetch", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", "--no-write-fetch-head",
            GIT_URL, f"refs/heads/{self.base_ref}:refs/remotes/origin/{self.base_ref}")

    def branch(self, name):
        refs = api.gh_api(GITHUB + "git/matching-refs/heads/" + name)
        target = "refs/heads/" + name
        if self.base_ref != "main":
            require(type(refs) is list and all(type(r) is dict and isinstance(r.get("ref"), str)
                    and r["ref"].startswith(target) and type(r.get("object")) is dict
                    and isinstance(r["object"].get("sha"), str)
                    and re.fullmatch(r"[a-f0-9]{40}", r["object"]["sha"]) for r in refs),
                    "invalid branch observation")
            require(sum(r["ref"] == target for r in refs) <= 1, "ambiguous branch observation")
        return next((r["object"]["sha"] for r in refs if r["ref"] == target), None)

    def stage_objects(self, repo, manifest):
        """Only upload immutable Git objects, identified and checked by their SHA."""
        commit = _commit(repo, manifest)
        head = manifest["head"]
        entries = []
        for path in manifest["files"]:
            obj = head + ":" + path
            payload = dict(content=base64.b64encode(git(repo, "cat-file", "blob", obj)).decode(), encoding="base64")
            sha = api.gh_api(GITHUB + "git/blobs", "POST", payload)["sha"]
            require(sha == git(repo, "rev-parse", obj).decode().strip(), "blob mismatch")
            entries.append(dict(path=path, mode="100644", type="blob", sha=sha))
        base_tree = git(repo, "rev-parse", manifest["base"] + "^{tree}").decode().strip()
        tree = api.gh_api(GITHUB + "git/trees", "POST", dict(base_tree=base_tree, tree=entries))
        require(tree["sha"] == commit["tree"], "tree mismatch")
        saved = api.gh_api(GITHUB + "git/commits", "POST", commit)
        require(saved["sha"] == head, "commit mismatch")

    def create_ref(self, name, head):
        ref = "refs/heads/" + name
        created = api.gh_api(GITHUB + "git/refs", "POST", dict(ref=ref, sha=head))
        require(created["ref"] == ref and created["object"]["sha"] == head, "unexpected branch")

    def pr(self, branch, *, any_base=False):
        base = urllib.parse.quote(self.base_ref, safe="")
        query = "" if any_base else "&base=" + base
        matches = api.gh_api(GITHUB + "pulls?state=all" + query + "&head=Dimkox:" + branch)
        if any_base or self.base_ref != "main":
            require(type(matches) is list and all(type(pr) is dict and type(pr.get("number")) is int
                    and pr["number"] > 0 for pr in matches), "invalid pull request observation")
        require(len(matches) <= 1, "ambiguous pull request")
        return matches[0]["number"] if matches else None

    def open_pr(self, branch, title, body):
        return api.gh_api(GITHUB + "pulls", "POST", dict(base=self.base_ref, head=branch, title=title, body=body))["number"]

    def check_pr(self, number, branch, manifest, title, body):
        pr = api.gh_api(GITHUB + f"pulls/{number}")
        require(pr["number"] == number and pr["state"] == "open" and pr["base"]["ref"] == self.base_ref
                and (self.base_ref == "main" or pr["base"].get("sha") == manifest["base"])
                and pr["head"]["repo"]["full_name"] == REPOSITORY and pr["head"]["ref"] == branch
                and pr["head"]["sha"] == manifest["head"] and pr["title"] == title
                and (pr["body"] == body or verified_trail_link(api.gh_api, pr, body, manifest["base"])),
                "pull request changed")

    def _reconciled_head(self, number, manifest, pr, head, merged):
        """The head of the pull request moved after the publication.

        An open pull request is a wait only while the recorded head is an ancestor of its head.
        A merged pull request is reconciled by evidence: its head is one merge of the base into
        the recorded head (first parent the recorded head, the other parent on the line of the
        base) and the change of the pull request is the change of the recorded head. Returns the
        proof for the journal; anything else is the refusal ``previous mission head changed``.
        """
        read = api.gh_api
        recorded = manifest["head"]
        require(all(isinstance(sha, str) and re.fullmatch(r"[a-f0-9]{40}", sha)
                    for sha in (recorded, manifest["base"], head)), "previous mission head changed")
        compared = read(GITHUB + f"compare/{recorded}...{head}")
        require(type(compared) is dict and compared.get("status") == "ahead" and compared.get("behind_by") == 0,
                "previous mission head changed")
        if not merged:
            # Nothing is retired; the base of the pull request (its Entire link is bound to it) is on the line of the base.
            base = pr["base"].get("sha")
            require(isinstance(base, str) and re.fullmatch(r"[a-f0-9]{40}", base)
                    and base != manifest["base"], "previous mission head changed")
            moved = read(GITHUB + f"compare/{manifest['base']}...{base}")
            require(type(moved) is dict and moved.get("status") in ("ahead", "identical")
                    and moved.get("behind_by") == 0, "previous mission head changed")
            return dict(head=head, updated_from=base)
        update = read(GITHUB + "git/commits/" + head)
        require(type(update) is dict and update.get("sha") == head and type(update.get("parents")) is list
                and len(update["parents"]) == 2, "previous mission head changed")
        require(all(type(parent) is dict and isinstance(parent.get("sha"), str) for parent in update["parents"]),
                "previous mission head changed")
        parents = [parent["sha"] for parent in update["parents"]]
        require(all(re.fullmatch(r"[a-f0-9]{40}", sha) for sha in parents)
                and parents[0] == recorded, "previous mission head changed")
        moved = read(GITHUB + f"compare/{manifest['base']}...{parents[1]}")
        require(type(moved) is dict and moved.get("status") in ("ahead", "identical")
                and moved.get("behind_by") == 0, "previous mission head changed")
        expected = read(GITHUB + f"compare/{manifest['base']}...{recorded}")
        require(type(expected) is dict, "previous mission head changed")
        # The files of the pull request come 100 on a page; three pages are the limit of the compare.
        actual = []
        for page in range(1, 4):
            part = read(GITHUB + f"pulls/{number}/files?per_page=100&page={page}")
            require(type(part) is list, "previous mission head changed")
            actual.extend(part)
            if len(part) < 100:
                break
        # 300 files or more are never read whole, so they prove nothing.
        recorded_change = _change_of(expected.get("files"))
        require(recorded_change is not None and _change_of(actual) is not None
                and recorded_change == _change_of(actual), "previous mission head changed")
        _same_modes(read, recorded, head, [name for name, _, _ in recorded_change])
        return dict(head=head, updated_from=parents[1])

    def completed_pr(self, number, manifest):
        """Only exact terminal merge readback can retire an older mission.

        Returns None for the exact merge, or the proof of a reconciled head. A pull request that
        is open raises ``PreviousPullRequestOpen``.
        """
        branch = candidate_branch(manifest, self.base_ref)
        title, body = marker(manifest)
        pr = api.gh_api(GITHUB + f"pulls/{number}")
        read = api.gh_api
        require(type(pr) is dict and pr.get("number") == number
                and pr["base"]["ref"] == self.base_ref and pr["base"]["repo"]["full_name"] == REPOSITORY
                and pr["head"]["repo"]["full_name"] == REPOSITORY and pr["head"]["ref"] == branch
                and pr["title"] == title, "previous mission not terminal")
        merged = (pr.get("state") == "closed" and pr.get("merged") is True
                  and isinstance(pr.get("merged_at"), str) and bool(pr["merged_at"]))
        head = pr["head"]["sha"]
        reconciled = None
        same_body = pr["body"] == body or verified_trail_link(read, pr, body, manifest["base"])
        if head != manifest["head"]:
            reconciled = self._reconciled_head(number, manifest, pr, head, merged)
        if not same_body and reconciled:
            # The Entire link is bound to the base of the pull request: after the update that is the base it brought in.
            same_body = verified_trail_link(read, pr, body, reconciled["updated_from"])
        require(same_body, "previous mission not terminal")
        if not merged:
            # Closed without a merge never merges: the refusal, not a wait without an end.
            require(pr.get("state") == "open", "previous mission not terminal")
            raise PreviousPullRequestOpen("previous pull request open")
        merge = pr.get("merge_commit_sha")
        require(isinstance(merge, str) and re.fullmatch(r"[a-f0-9]{40}", merge),
                "previous mission merge missing")
        commit = api.gh_api(GITHUB + "git/commits/" + merge)
        require(type(commit) is dict and commit.get("sha") == merge and type(commit.get("parents")) is list
                and all(type(parent) is dict and isinstance(parent.get("sha"), str) for parent in commit["parents"]),
                "previous mission merge changed")
        parents = [parent["sha"] for parent in commit["parents"]]
        require(len(parents) == 2 and parents[1] == head, "previous mission merge changed")
        if parents[0] != manifest["base"]:
            # The base moved between the publication and the merge: the first parent must
            # contain the recorded base, so the merge still lands on the line of the packet.
            require(all(re.fullmatch(r"[a-f0-9]{40}", sha) for sha in (manifest["base"], parents[0])),
                    "previous mission merge changed")
            compared = api.gh_api(GITHUB + "compare/" + manifest["base"] + "..." + parents[0])
            require(isinstance(compared, dict) and compared.get("status") in ("ahead", "identical")
                    and compared.get("behind_by") == 0, "previous mission merge changed")
        return reconciled

    def requested(self, text):
        require(api.JIRA_BASE == JIRA, "unexpected Jira origin")
        return any(api.flat(item["body"]).strip() == text for item in api.comments(REVIEW))

    def request(self, text, *, reviewer=False):
        require(api.JIRA_BASE == JIRA, "unexpected Jira origin")
        document = {"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": text}]}]}
        request = urllib.request.Request(JIRA + "/rest/api/3/issue/" + REVIEW + "/comment",
                                         data=json.dumps({"body": document}).encode(), method="POST",
                                         headers={"Content-Type": "application/json", "Accept": "application/json"})
        email, token = api.jira_credentials(reviewer=reviewer)
        auth = (email + ":" + token).encode()
        request.add_unredirected_header("Authorization", "Basic " + base64.b64encode(auth).decode())
        with api.open_api_request(request, timeout=20):
            return


class NativeReviewTransport:
    """Use the existing reviewer queue; verify persisted exact author and comment."""
    def __init__(self, *, reviewer=False):
        self.reviewer=reviewer

    def observe(self,text,author):
        require(api.JIRA_BASE==JIRA,'unexpected Jira origin')
        matches=[str(row['id']) for row in api.comments(REVIEW)
                 if (row.get('author') or {}).get('accountId')==author
                 and api.flat(row['body']).strip()==text]
        require(len(matches)<=1,'ambiguous existing review request')
        return matches[0] if matches else None

    def request(self,text):
        if self.reviewer:
            account=os.environ.get(api.REVIEWER_ACCOUNT_ENV)
            require(api.JIRA_BASE==JIRA and account and api.jira_get('/rest/api/3/myself',reviewer=True).get('accountId')==account,
                    'native reviewer identity mismatch')
            Operator(api.LINUX_ONLY_BRANCH).request(text,reviewer=True)
        else:
            Operator(api.LINUX_ONLY_BRANCH).request(text)


def native_required_checks_green(sha):
    wanted={('linux',15368,'github-actions'),('GitGuardian Security Checks',46505,'gitguardian')}
    latest={}
    seen=set()
    total=None
    count=0
    for page in range(1,20):
        data=api.gh_api(GITHUB+f'commits/{sha}/check-runs?filter=all&per_page=100&page={page}')
        rows=data['check_runs']
        if type(rows) is not list or len(rows)>100 or type(data['total_count']) is not int:
            return False
        if total is None:
            total=data['total_count']
        if total!=data['total_count'] or not 0<=total<=1900:
            return False
        count+=len(rows)
        for row in rows:
            if type(row['id']) is not int or row['id']<=0 or row['id'] in seen:
                return False
            seen.add(row['id'])
            app=row['app']
            key=(row['name'],app['id'],app['slug'])
            if key in wanted and row['head_sha']==sha and type(row['id']) is int:
                if key not in latest or row['id']>latest[key]['id']:
                    latest[key]=row
        if len(rows)<100:
            return count==total and set(latest)==wanted and all(
                row['status']=='completed' and row['conclusion']=='success' for row in latest.values())
    return False


class NativeOwnerGateTransport:
    """Independent exact preflight for delegated confirmation; never merges."""
    def _current(self,subject,number,principal,*,reviewer=False):
        if (api.JIRA_BASE!=JIRA or subject.repository_id!=REPOSITORY or subject.base_ref!=api.LINUX_ONLY_BRANCH
                or os.environ.get(api.BASE_REF_ENV)!=api.LINUX_ONLY_BRANCH
                or api.jira_get('/rest/api/3/myself',reviewer=reviewer).get('accountId')!=principal):
            return False
        pr=api.gh_api(GITHUB+f'pulls/{number}')
        tip=api.gh_api(GITHUB+'git/ref/heads/'+subject.base_ref)
        body=pr.get('body')
        if (pr.get('number')!=number or pr.get('state')!='open' or pr.get('draft') is not False
                or pr.get('mergeable') is not True or pr.get('maintainer_can_modify') is not False
                or pr['head']['ref']!=subject.head_ref or pr['head']['sha']!=subject.head_sha
                or pr['base']['ref']!=subject.base_ref or pr['base']['sha']!=subject.base_sha
                or pr['head']['repo']['full_name']!=REPOSITORY or pr['base']['repo']['full_name']!=REPOSITORY
                or not isinstance(body,str) or re.findall(r'<!-- getzilla-delivery:([0-9a-f]{64}) -->',body)!=[subject.operation_key]
                or tip.get('ref')!='refs/heads/'+subject.base_ref or tip['object']['type']!='commit'
                or tip['object']['sha']!=subject.base_sha):
            return False
        return native_required_checks_green(subject.head_sha) and api.review_threads_resolved(number,subject.head_sha)

    def app_review(self,subject,number,reviewer):
        if (os.environ.get(api.REVIEWER_ACCOUNT_ENV)!=reviewer
                or (reviewer==os.environ.get(api.OWNER_ACCOUNT_ENV) and os.environ.get(api.SHARED_ACCOUNT_ENV)!='1')
                or not self._current(subject,number,reviewer,reviewer=True)):
            return None
        app=api.native_codex_review_time(number,subject.head_sha,require_clean=True)
        if app is None:
            return None
        review=api.verdicts().get(number)
        return {'app_created':app.isoformat(),'formal_exists':bool(review and review['sha']==subject.head_sha)}

    def for_review_receipt(self):
        return NativeReviewTransport(reviewer=True)

    def inspect(self,subject,number,owner):
        if os.environ.get(api.OWNER_ACCOUNT_ENV)!=owner or not self._current(subject,number,owner):
            return None
        review=api.verdicts().get(number)
        if not review or review['sha']!=subject.head_sha or review['decision']!='одобрено':
            return None
        app=api.native_codex_review_time(number,subject.head_sha)
        if app is None:
            return None
        return {'review_digest':sha256(json.dumps(review,sort_keys=True,ensure_ascii=False).encode()).hexdigest(),
                'review_created':review['created'],'app_created':app.isoformat(),
                'confirmed':api.owner_confirmed(number,subject.head_sha,review['created'])}

    def execute(self,subject,number,owner,proof):
        # Re-read normal protected gate immediately before its existing exact
        # execution path; it owns the reservation and uncertain reconciliation.
        if proof.get('confirmed') is not True or self.inspect(subject,number,owner)!=proof:
            return
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            api.main(['--execute','--pr',str(number),'--expected-head',subject.head_sha,
                      '--expected-base-sha',subject.base_sha])

    def _merge_state(self):
        import fcntl
        try:
            lock=api.STATE_FILE.with_name(api.STATE_FILE.name+'.merge.lock')
            with os.fdopen(os.open(lock,os.O_RDONLY|os.O_NOFOLLOW),'rb') as guard:
                info=os.fstat(guard.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o022:
                    return None
                fcntl.flock(guard,fcntl.LOCK_SH)
                with os.fdopen(os.open(api.STATE_FILE,os.O_RDONLY|os.O_NOFOLLOW),'rb') as file:
                    info=os.fstat(file.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                            or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>1_048_576):
                        return None
                    raw=file.read(1_048_577)
                    if len(raw)>1_048_576:
                        return None
                    state=json.loads(raw,object_pairs_hook=api.unique_object)
                return state if api.valid_state(state) else None
        except (OSError,ValueError,TypeError):
            return None

    def reconcile_closed(self,subject,number):
        # Only the existing exact durable attempt may be reconciled. The
        # normal merger independently requires the matching closed provider
        # effect and updates its existing reservation; no retry of the PUT.
        if (subject.repository_id!=REPOSITORY or subject.base_ref!=api.LINUX_ONLY_BRANCH
                or type(number) is not int or number<=0 or os.environ.get(api.BASE_REF_ENV)!=subject.base_ref):
            return False
        state=self._merge_state()
        if state is None or state.get(f'__merge_attempt__:{number}')!={'sha':subject.head_sha}:
            return False
        pr=api.gh_api(GITHUB+f'pulls/{number}')
        body=pr.get('body')
        if (pr.get('number')!=number or pr.get('state')!='closed' or pr.get('merged') is not True
                or pr.get('draft') is not False or pr['head']['sha']!=subject.head_sha
                or pr['head']['ref']!=subject.head_ref or pr['base']['sha']!=subject.base_sha
                or pr['base']['ref']!=subject.base_ref or pr['head']['repo']['full_name']!=REPOSITORY
                or pr['base']['repo']['full_name']!=REPOSITORY or not isinstance(body,str)
                or re.findall(r'<!-- getzilla-delivery:([0-9a-f]{64}) -->',body)!=[subject.operation_key]):
            return False
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            api.main(['--execute','--pr',str(number),'--expected-head',subject.head_sha,
                      '--expected-base-sha',subject.base_sha])
        return True

    def receipt(self,subject,number):
        if (subject.repository_id!=REPOSITORY or subject.base_ref!=api.LINUX_ONLY_BRANCH
                or type(number) is not int or number<=0):
            return None
        state=self._merge_state()
        if (state is None or f'__merge_attempt__:{number}' in state
                or state.get(str(number))!=f'# {number}: слит SHA {subject.head_sha}'):
            return None
        pr=api.gh_api(GITHUB+f'pulls/{number}')
        if (pr.get('number')!=number or pr.get('state')!='closed' or pr.get('merged') is not True
                or pr.get('draft') is not False or pr['head']['sha']!=subject.head_sha
                or pr['head']['ref']!=subject.head_ref or pr['base']['sha']!=subject.base_sha
                or pr['base']['ref']!=subject.base_ref or pr['head']['repo']['full_name']!=REPOSITORY
                or pr['base']['repo']['full_name']!=REPOSITORY):
            return None
        merge=pr.get('merge_commit_sha')
        if not isinstance(merge,str) or not re.fullmatch(r'[0-9a-f]{40}',merge):
            return None
        commit=api.gh_api(GITHUB+'git/commits/'+merge)
        if (commit.get('sha')!=merge or [row['sha'] for row in commit['parents']]!=[subject.base_sha,subject.head_sha]
                or not isinstance(commit['tree']['sha'],str) or not re.fullmatch(r'[0-9a-f]{40}',commit['tree']['sha'])):
            return None
        return {'merge_sha':merge,'merge_tree':commit['tree']['sha']}

    def handoffs(self,merge_sha):
        """Independently read the existing sync account's exact non-writable clone.

        This is the operator-only read boundary, never the intake or model
        worker and never a clone update. The existing source adapter performs
        its own whole-checkout custody and exact remote head verification.
        """
        import fcntl
        from scripts.getzilla_factory_intake import read_git, read_linux, trusted
        from getzilla_factory.github_intake_context import RepositoryIntakeContextSource
        from getzilla_factory.intake_clone import NATIVE_HANDOFF_STATE,sync_uid
        state=NATIVE_HANDOFF_STATE
        owner=sync_uid()
        info=state.lstat()
        require(state.resolve()==state and owner!=os.geteuid() and stat.S_ISDIR(info.st_mode)
                and info.st_uid==owner and stat.S_IMODE(info.st_mode)==0o755
                and not os.access(state,os.W_OK),'untrusted continuation clone custody')
        descriptor=os.open(state,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            fresh=os.fstat(descriptor)
            require((fresh.st_dev,fresh.st_ino)==(info.st_dev,info.st_ino),'continuation clone changed')
            fcntl.flock(descriptor,fcntl.LOCK_SH|fcntl.LOCK_NB)
            source=RepositoryIntakeContextSource(state/'clone',owner_uid=owner,fetch=read_linux,
                trusted=trusted,read_git=read_git,base_ref=api.LINUX_ONLY_BRANCH)
            architecture,governance=source.build_native_handoffs(merge_sha)
            from dataclasses import asdict
            return {'architecture':asdict(architecture),'governance':asdict(governance)}
        finally:
            os.close(descriptor)

    def for_confirmation(self,after):
        return NativeOwnerComments(after)


class NativeOwnerComments:
    def __init__(self,after):
        self.after=after

    def observe(self,text,author):
        require(api.JIRA_BASE==JIRA,'unexpected Jira origin')
        matches=[str(row['id']) for row in api.comments(api.JIRA_COMMENT_ISSUE)
                 if (row.get('author') or {}).get('accountId')==author
                 and api.flat(row['body']).strip()==text and datetime.fromisoformat(row['created'])>self.after]
        require(len(matches)<=1,'ambiguous existing owner confirmation')
        return matches[0] if matches else None

    def request(self,text):
        require(api.JIRA_BASE==JIRA,'unexpected Jira origin')
        api.jira_comment(text)


def _change_of(files):
    """The comparable change of a list of files of the compare or pull request API, or None."""
    if type(files) is not list or not files or len(files) >= 300:
        return None
    change = []
    for item in files:
        if type(item) is not dict or not isinstance(item.get("filename"), str):
            return None
        # A file without a patch (binary, or too large for the API) and a rename cannot be compared.
        if item.get("status") == "renamed" or not isinstance(item.get("patch"), str):
            return None
        change.append((item["filename"], item["status"], item["patch"]))
    return sorted(change, key=lambda entry: entry[0])


def _modes(read, sha):
    """The mode of every blob of one commit, read from its recursive tree (never a truncated one)."""
    tree = read(GITHUB + "git/trees/" + sha + "?recursive=1")
    require(type(tree) is dict and tree.get("truncated") is False and type(tree.get("tree")) is list,
            "previous mission head changed")
    modes = {}
    for item in tree["tree"]:
        require(type(item) is dict and isinstance(item.get("path"), str), "previous mission head changed")
        modes[item["path"]] = item.get("mode") if item.get("type") == "blob" else None
    return modes


def _modes(read, sha):
    """The mode of every blob of one commit, read from its recursive tree (never a truncated one)."""
    tree = read(GITHUB + "git/trees/" + sha + "?recursive=1")
    require(type(tree) is dict and tree.get("truncated") is False and type(tree.get("tree")) is list,
            "previous mission head changed")
    modes = {}
    for item in tree["tree"]:
        require(type(item) is dict and isinstance(item.get("path"), str), "previous mission head changed")
        modes[item["path"]] = item.get("mode") if item.get("type") == "blob" else None
    return modes


def _same_modes(read, recorded, head, names):
    """The mode of every changed file is the same at the recorded head and at the new head.

    The publication check permits changes of regular files only (mode 100644), and the files of
    the compare and of the pull request carry no mode: a merge that changes the mode of a file
    would pass the comparison of the patches. The recursive tree of both heads is the proof; a
    file that is not a blob in both trees refuses.
    """
    before = _modes(read, recorded)
    after = _modes(read, head)
    for name in names:
        require(before.get(name) is not None and before[name] == after.get(name), "previous mission head changed")


def candidate_branch(manifest, base_ref):
    prefix = "factory/" if base_ref == "main" else "factory/linux-only/"
    return f"{prefix}{manifest['issue']}-" + manifest["run_id"][:8]


def marker(manifest):
    issue, run, head = manifest["issue"], manifest["run_id"], manifest["head"]
    title = f"Factory #{issue} task {manifest['task_id']} run {run} base {manifest['base']} model {manifest['model']}"
    return title, title + f"\n\nReview the changes for #{issue} at {head}."


def deliver(repo, manifest, journal, entry, remote, *, base_ref="main"):
    """Persist each intent first. After a lost reply only observe that effect."""
    if base_ref != "main":
        export.identity(manifest, base_ref=base_ref)
        require(entry.get("base_ref") == base_ref, "journal base mismatch")

    def record(stage, number=None):
        entry.update(stage=stage, number=number)
        export.save(journal, entry)

    def unchanged():
        # The request and its owner label are read again before each write: an issue edited,
        # or a label removed and set again, after the work started is not published.
        current = remote.issue(manifest["issue"])
        require(all(manifest[key] == value for key, value in export.binding(current, manifest["base"], **export.profile_args(base_ref)).items()),
                "issue-changed")
        if base_ref != "main":
            require(remote.branch(base_ref) == manifest["base"], "target base changed")

    head = manifest["head"]
    branch = candidate_branch(manifest, base_ref)
    title, body = marker(manifest)
    if entry["stage"] in ("new", "staging"):
        require(remote.branch(branch) is None and remote.pr(branch) is None, "branch or pull already exists")
        if base_ref != "main":
            unchanged()
        record("staging")
        remote.stage_objects(repo, manifest)
        require(remote.branch(branch) is None, "branch already exists")
        unchanged()
        record("creating_ref")
        remote.create_ref(branch, head)
        record("ref_created")
    if entry["stage"] == "creating_ref":
        require(remote.branch(branch) == head, "uncertain branch creation")
        record("ref_created")
    if entry["stage"] == "ref_created":
        require(remote.branch(branch) == head, "branch changed")
        unchanged()
        record("opening_pr")
        record("pr_open", remote.open_pr(branch, title, body))
    if entry["stage"] == "opening_pr":
        number = remote.pr(branch)
        require(type(number) is int and number > 0, "uncertain pull request")
        record("pr_open", number)
    number = entry["number"]
    require(type(number) is int and number > 0, "invalid pull request")
    remote.check_pr(number, branch, manifest, title, body)
    text = f"Готово к ревью Claude: PR #{number}, SHA: {head}"
    if entry["stage"] == "requesting":
        require(remote.requested(text), "uncertain review request")
    else:
        require(entry["stage"] == "pr_open", "invalid journal")
        if not remote.requested(text):
            record("requesting", number)
            remote.request(text)
    record("reviewed", number)


def publish(outbox, state, remote, *, base_ref="main", issue_number=None):
    import fcntl
    checked_base_ref(base_ref)
    mission = export.mission_args(base_ref, issue_number)
    if type(remote) is Operator:
        require(remote.base_ref == base_ref, "publication base mismatch")
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    require(state.resolve() == state and state.stat().st_uid == os.geteuid()
            and stat.S_IMODE(state.stat().st_mode) == 0o700, "private journal required")
    if not outbox.exists():
        return
    lock = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(outbox.resolve() == outbox and outbox.stat().st_uid == WORKER_UID, "unexpected outbox")
        refused = False
        for folder in sorted(outbox.iterdir()):
            directory = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                meta = json.loads(read_file(directory, "manifest.json", export.MAX_MANIFEST),
                                  object_pairs_hook=api.unique_object)
                require(meta["run_id"] == folder.name, "wrong run directory")
                journal = state / (folder.name + ".json")
                started = journal.exists() if base_ref == "main" else os.path.lexists(journal)
                if started:
                    if base_ref == "main":
                        entry = json.loads(journal.read_bytes())
                    else:
                        entry = json.loads(read_file(lock, journal.name, 2 * export.MAX_MANIFEST,
                                                     uid=os.geteuid(), mode=0o600),
                                           object_pairs_hook=api.unique_object)
                else:
                    entry = dict(stage="new", manifest=meta)
                    if base_ref != "main":
                        entry["base_ref"] = base_ref
                require(entry.get("base_ref", "main") == base_ref, "journal base mismatch")
                require(json.dumps(entry["manifest"], sort_keys=True) == json.dumps(meta, sort_keys=True),
                        "manifest changed")
                if entry["stage"] == "reviewed" and base_ref == "main":
                    continue
                export.identity(meta, **export.profile_args(base_ref))
                if mission and meta["issue"] != issue_number:
                    keys = {"stage", "manifest", "number", "base_ref"}
                    retired = entry.get("retired") is True \
                        and set(entry) in (keys | {"retired"}, keys | {"retired", "reconciled"})
                    require(started and entry["stage"] == "reviewed"
                            and (set(entry) == keys or retired)
                            and type(entry["number"]) is int and entry["number"] > 0
                            and "files" in meta, "wrong mission issue")
                    if not retired:
                        # One remote proof per finished mission: the next ticks do not read GitHub again.
                        try:
                            reconciled = remote.completed_pr(entry["number"], meta)
                        except PreviousPullRequestOpen:
                            # The previous pull request is not merged: nothing is written and no result after it
                            # is published (one open pull request per stand); the next tick asks again.
                            raise
                        entry["retired"] = True
                        if reconciled:
                            # The head of the pull request moved by the base: the link of both heads stays in the journal.
                            entry["reconciled"] = reconciled
                        export.save(journal, entry)
                    continue
                if entry["stage"] == "reviewed":
                    continue
                data = read_file(directory, "change.bundle", 4 * export.MAX_OUTPUT)
            finally:
                os.close(directory)
            # Revocation of one issue must not stall unrelated runs. Only
            # isolate read-side refusals. Uncertain writes still stop here.
            try:
                issue = remote.issue(meta["issue"])
                require(all(meta[k] == v for k, v in export.binding(issue, meta["base"], **export.profile_args(base_ref)).items()), "issue changed")
            except (ValueError, RuntimeError):
                if base_ref != "main":
                    if started:
                        raise
                    branch = candidate_branch(meta, base_ref)
                    require(remote.branch(branch) is None and remote.pr(branch, any_base=True) is None,
                            "branch or pull already exists")
                refused = True
                continue
            with tempfile.TemporaryDirectory(dir=state) as temp:
                root = Path(temp)
                bundle, repo = root / "change.bundle", root / "repo"
                bundle.write_bytes(data)
                bundle.chmod(0o400)
                remote.clone(repo)
                try:
                    verify(repo, bundle, meta, issue, base_ref=base_ref)
                except TargetBaseChanged as exc:
                    if base_ref == "main" or started or entry["stage"] != "new":
                        raise
                    # Never move past an uncertain write. A stale, validated bundle
                    # without a journal is isolated only after fresh remote proof.
                    require(remote.branch(base_ref) == exc.tip, "target base changed again")
                    branch = candidate_branch(meta, base_ref)
                    require(remote.branch(branch) is None and remote.pr(branch, any_base=True) is None,
                            "branch or pull already exists")
                    refused = True
                    continue
                deliver(repo, meta, journal, entry, remote, base_ref=base_ref)
        require(not refused, "one or more issues refused")
    finally:
        os.close(lock)


def main():
    native = os.environ.get("FACTORY_NATIVE_DELIVERY_ENABLED", "false")
    if native == "true":
        # The existing operator timer consumes one configured native tick. Its
        # host profile refuses simultaneous legacy packet scope and missing custody.
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".getzilla"))
        from getzilla.native_delivery_authority import NativeDeliveryAuthority
        from getzilla.workflow_factory_port import NativeWorkflowPort
        from getzilla_factory.workflow import configure_native_workflow_port
        configure_native_workflow_port(NativeWorkflowPort)
        from getzilla_factory.native_delivery_controller import BoundedGitHubRunner
        from getzilla_factory.native_delivery_host import main as native_main
        from scripts.getzilla_native_release_host import compose_native_release
        return native_main(authority_port=NativeDeliveryAuthority(BoundedGitHubRunner()),
                           review_transport=NativeReviewTransport(), owner_gate_transport=NativeOwnerGateTransport(),
                           release_factory=compose_native_release)
    if native != "false" or "FACTORY_NATIVE_PACKET_SELECTOR" in os.environ:
        print("Factory publication failed invalid native profile", file=sys.stderr)
        return 1
    try:
        from getzilla_factory import continuation
        hold = continuation.hold(kind="publication")
        if hold is not None:
            # A release transition holds the publication from intake_off on; the coordinator starts
            # one publication itself at quiesce, and the path unit or the timer starts the next attempt.
            print("Factory publication held: " + hold, file=sys.stderr)
            return 1
        base = export.packet_scope.configured_base_ref()
        _, outbox = export.paths_for(base)
        publish(outbox, export.journal_for(base), Operator(base), base_ref=base,
                issue_number=export.packet_scope.configured_issue(base))
    except PreviousPullRequestOpen:
        # Exit 3 is the machine state WAIT_PREVIOUS_PR of the coordinator; nothing failed.
        print("Factory publication waiting: previous pull request open", file=sys.stderr)
        return 3
    except Exception as exc:
        print("Factory publication failed", type(exc).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
