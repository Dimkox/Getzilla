"""Pinned, bounded GitHub CLI adapter for T09's exact draft effect.

The host supplies the already-authorized CLI runner and private auth config.
Only an exact repository/default branch is allowed, and no merge or force
operation exists here. The caller owns durable preparation and reconciliation.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import stat

from .contracts import HEX40, HEX64
from .github_delivery import (DeliveryError, DeliverySubject, ProposalObservation, PublicationSnapshot,
                              _exact_proposal, selected_linux_delivery_base)


_MARKER = re.compile(r"<!-- getzilla-delivery:([0-9a-f]{64}) -->")
_AUTH_ENV = {"HOME", "GH_CONFIG_DIR", "XDG_CONFIG_HOME"}


class GhDraftTransport:
    def __init__(self, *, repository_id, base_ref, gh_path, gh_sha256, auth_environment, runner):
        self.repository_id, self.base_ref = repository_id, base_ref
        self.gh_path, self.gh_sha256 = Path(gh_path), gh_sha256
        self.auth_environment, self.runner = auth_environment, runner
        self._verify_pin()

    def _verify_pin(self):
        try:
            meta = self.gh_path.lstat()
            if (not self.gh_path.is_absolute() or not stat.S_ISREG(meta.st_mode)
                    or not meta.st_mode & 0o111 or not isinstance(self.gh_sha256, str)
                    or not HEX64.fullmatch(self.gh_sha256)
                    or sha256(self.gh_path.read_bytes()).hexdigest() != self.gh_sha256):
                raise DeliveryError("github_executable_binding")
        except OSError as exc:
            raise DeliveryError("github_executable_binding") from exc

    def _subject(self, value):
        if (not isinstance(value, DeliverySubject) or value.repository_id != self.repository_id
                or value.base_ref != self.base_ref):
            raise DeliveryError("github_repository_binding")
        return value

    def _environment(self):
        environment = dict(self.auth_environment())
        if (set(environment) - _AUTH_ENV or "HOME" not in environment
                or any(not isinstance(value, str) or not Path(value).is_absolute() or "\x00" in value
                       for value in environment.values())):
            raise DeliveryError("github_auth_binding")
        environment.update(PATH="/usr/bin:/bin", LC_ALL="C.UTF-8", GH_PROMPT_DISABLED="1",
            GH_NO_UPDATE_NOTIFIER="1", GH_PAGER="cat", GIT_TERMINAL_PROMPT="0")
        return environment

    def _run(self, method, endpoint, *, fields=(), payload=None, optional=False):
        self._verify_pin()
        environment = self._environment()
        argv = (str(self.gh_path), "api", "--hostname", "github.com", "--method", method, endpoint,
            *(item for field in fields for item in ("-f", field)))
        stdin = b""
        if payload is not None:
            argv += ("--input", "-")
            stdin = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        response = self.runner.run(argv=argv, cwd=Path("/"), environment=environment, stdin=stdin,
            timeout_seconds=30, max_output_bytes=1_048_576)
        if (type(response.returncode) is not int or not isinstance(response.stdout, bytes)
                or not isinstance(response.stderr, bytes)
                or len(response.stdout) + len(response.stderr) > 1_048_576):
            raise DeliveryError("github_response_invalid")
        if response.returncode != 0:
            # Missing optional branch alone is a valid observation, never turn
            # authentication, rate limiting or arbitrary CLI errors into absence.
            if optional and re.fullmatch(br"gh: Not Found \(HTTP 404\)\r?\n", response.stderr):
                if response.stdout == b"":
                    return None
                try:
                    missing = json.loads(response.stdout)
                except (TypeError, ValueError):
                    missing = None
                if isinstance(missing, dict) and missing.get("message") == "Not Found" and str(missing.get("status")) == "404":
                    return None
            raise DeliveryError("github_command_failed")
        try:
            return json.loads(response.stdout)
        except (TypeError, ValueError) as exc:
            raise DeliveryError("github_response_invalid") from exc

    def _ref(self, value, ref, *, optional=False):
        data = self._run("GET", f"repos/{value.repository_id}/git/ref/heads/{ref}", optional=optional)
        if data is None and optional:
            return None
        if not isinstance(data, dict) or data.get("ref") != "refs/heads/" + ref:
            raise DeliveryError("github_ref_observation_invalid")
        obj = data.get("object")
        if (not isinstance(obj, dict) or obj.get("type") != "commit"
                or not isinstance(obj.get("sha"), str) or not HEX40.fullmatch(obj["sha"])):
            raise DeliveryError("github_ref_observation_invalid")
        return obj["sha"]

    def observe(self, subject):
        value = self._subject(subject)
        repo = self._run("GET", f"repos/{value.repository_id}")
        if (not isinstance(repo, dict) or repo.get("full_name") != value.repository_id
                or (repo.get("default_branch") != value.base_ref
                    and not (repo.get("default_branch") == "main"
                             and selected_linux_delivery_base(value.repository_id, value.base_ref)))):
            raise DeliveryError("github_repository_binding")
        observed_base_sha = self._ref(value, value.base_ref)
        observed_head_sha = self._ref(value, value.head_ref, optional=True)
        owner = value.repository_id.split("/")[0]
        prs = self._run("GET", f"repos/{value.repository_id}/pulls",
            fields=("state=all", f"head={owner}:{value.head_ref}", "per_page=100"))
        if not isinstance(prs, list) or len(prs) >= 100:
            raise DeliveryError("github_proposal_inventory_unbounded")
        def proposal_facts(pr):
            number, state, draft = pr["number"], pr["state"], pr["draft"]
            body = pr.get("body")
            if (type(number) is not int or number <= 0 or state not in ("open", "closed")
                    or type(draft) is not bool or not (body is None or isinstance(body, str))):
                raise ValueError("invalid proposal")
            head, base = pr["head"], pr["base"]
            return (number, state, draft, body, head["repo"]["full_name"], head["ref"], head["sha"],
                    base["repo"]["full_name"], base["ref"], base["sha"])

        observations = []
        for pr in prs:
            try:
                listed = proposal_facts(pr)
                number, state, draft, body, head_repo, head_ref, head_sha, base_repo, base_ref, base_sha = listed
                # GitHub's pull-list shape omits maintainer_can_modify. Only the
                # exact individual PR supplies that field; reject a moving view.
                detail = self._run("GET", f"repos/{value.repository_id}/pulls/{number}")
                permission = detail["maintainer_can_modify"]
                if (proposal_facts(detail) != listed or type(permission) is not bool
                        or "maintainer_can_modify" in pr and pr["maintainer_can_modify"] is not permission):
                    raise ValueError("proposal detail mismatch")
                marks = _MARKER.findall(body) if isinstance(body, str) else []
                observations.append(ProposalObservation(number, head_repo, base_ref, base_sha, head_ref, head_sha,
                    marks[0] if len(marks) == 1 else "", state.upper(),
                    draft and permission is False and base_repo == value.repository_id))
            except (TypeError, ValueError, KeyError, AttributeError) as exc:
                raise DeliveryError("github_proposal_observation_invalid") from exc
        return PublicationSnapshot(value.repository_id, value.base_ref, observed_base_sha, value.head_ref,
            observed_head_sha, tuple(observations))

    def create_draft(self, subject, operation_key):
        value = self._subject(subject)
        if operation_key != value.operation_key:
            raise DeliveryError("delivery_operation_binding")
        current = self.observe(value)
        if (current.base_sha != value.base_sha or current.head_sha != value.head_sha
                or current.proposals):
            raise DeliveryError("delivery_precondition")
        # No model/user-provided body, shell argument or external repository.
        self._run("POST", f"repos/{value.repository_id}/pulls", payload={
            "title": f"Factory native candidate {value.workspace_result_digest[:12]}",
            "body": (f"<!-- getzilla-delivery:{operation_key} -->\n"
                     f"Verified candidate: {value.head_sha}\nBase: {value.base_sha}"),
            "head": value.head_ref, "base": value.base_ref, "draft": True,
            "maintainer_can_modify": False,
        })


    def _ready_snapshot(self, subject, number):
        value = self._subject(subject)
        value.ready_request(number)
        snapshot = self.observe(value)
        if (snapshot.base_sha != value.base_sha or snapshot.head_sha != value.head_sha
                or len(snapshot.proposals) != 1 or snapshot.proposals[0].number != number):
            return snapshot, None
        proposal = snapshot.proposals[0]
        if not (_exact_proposal(value, proposal) or _exact_proposal(value, proposal, draft=False)):
            return snapshot, None
        # A non-draft flag alone is ambiguous: independently refuse editable,
        # cross-repository or moving provider detail before returning readiness.
        detail = self._run("GET", f"repos/{value.repository_id}/pulls/{number}")
        try:
            node_id = detail["node_id"]
            base, head = detail["base"], detail["head"]
            marks = _MARKER.findall(detail["body"]) if isinstance(detail.get("body"), str) else []
            if (not isinstance(node_id, str) or not re.fullmatch(r"[A-Za-z0-9_+/=-]{1,256}", node_id)
                    or detail["number"] != number or detail["state"] != "open"
                    or detail["maintainer_can_modify"] is not False or type(detail["draft"]) is not bool
                    or base["repo"]["full_name"] != value.repository_id or head["repo"]["full_name"] != value.repository_id
                    or marks != [value.operation_key]):
                raise DeliveryError("github_ready_observation_invalid")
            actual = ProposalObservation(number, head["repo"]["full_name"], base["ref"], base["sha"],
                head["ref"], head["sha"], marks[0], "OPEN", detail["draft"])
            if actual != proposal:
                raise DeliveryError("github_ready_observation_invalid")
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise DeliveryError("github_ready_observation_invalid") from exc
        return snapshot, node_id

    def observe_ready(self, subject, number):
        snapshot, _ = self._ready_snapshot(subject, number)
        return snapshot

    def mark_ready(self, subject, number, operation_key):
        value = self._subject(subject)
        if operation_key != value.ready_operation_key(number):
            raise DeliveryError("delivery_operation_binding")
        snapshot, node_id = self._ready_snapshot(value, number)
        if (node_id is None or len(snapshot.proposals) != 1 or not _exact_proposal(value, snapshot.proposals[0])
                or self._ref(value, value.base_ref) != value.base_sha
                or self._ref(value, value.head_ref) != value.head_sha):
            raise DeliveryError("delivery_precondition")
        # GraphQL is the provider's draft promotion operation, not a merge.
        response = self._run("POST", "graphql", payload={
            "query": "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { id isDraft } } }",
            "variables": {"id": node_id},
        })
        if not isinstance(response, dict) or response.get("errors"):
            raise DeliveryError("github_ready_command_failed")


class GhBranchTransport(GhDraftTransport):
    """Push only the trusted host's anchored result ref, with normal Git checks."""
    def __init__(self, *, repository_root, git_path, git_sha256, **kwargs):
        super().__init__(**kwargs)
        self.repository_root = Path(repository_root)
        self.git_path, self.git_sha256 = Path(git_path), git_sha256
        if (not self.repository_root.is_absolute() or not self.repository_root.is_dir()
                or self.repository_root.resolve(strict=True) != self.repository_root
                or not re.fullmatch(r"/[A-Za-z0-9._/+@-]+", str(self.gh_path))):
            raise DeliveryError("github_git_repository_binding")
        self._verify_git()

    def _verify_git(self):
        try:
            meta = self.git_path.lstat()
            if (not self.git_path.is_absolute() or not stat.S_ISREG(meta.st_mode)
                    or not meta.st_mode & 0o111 or not isinstance(self.git_sha256, str)
                    or not HEX64.fullmatch(self.git_sha256)
                    or sha256(self.git_path.read_bytes()).hexdigest() != self.git_sha256):
                raise DeliveryError("github_git_executable_binding")
        except OSError as exc:
            raise DeliveryError("github_git_executable_binding") from exc

    def _git(self, *args, expected=0):
        self._verify_git()
        self._verify_pin()
        environment = self._environment()
        environment["GIT_NO_REPLACE_OBJECTS"] = "1"
        result = self.runner.run(argv=(str(self.git_path), "-C", str(self.repository_root), *args),
            cwd=self.repository_root, environment=environment, stdin=b"",
            timeout_seconds=30, max_output_bytes=1_048_576)
        if (type(result.returncode) is not int or not isinstance(result.stdout, bytes)
                or not isinstance(result.stderr, bytes)
                or len(result.stdout) + len(result.stderr) > 1_048_576
                or result.returncode != expected):
            raise DeliveryError("github_git_command_failed")
        return result.stdout.strip()

    def push_exact(self, subject, operation_key):
        from .launcher import result_ref

        value = self._subject(subject)
        if operation_key != value.branch_operation_key:
            raise DeliveryError("delivery_operation_binding")
        current = self.observe(value)
        if current.base_sha != value.base_sha or current.head_sha is not None or current.proposals:
            raise DeliveryError("delivery_precondition")
        if self._git("rev-parse", "--verify", result_ref(value.task_id, value.run_id)) != value.head_sha.encode():
            raise DeliveryError("delivery_native_result_ref_mismatch")
        if self._git("cat-file", "-t", value.head_sha) != b"commit":
            raise DeliveryError("delivery_native_result_ref_mismatch")
        self._git("merge-base", "--is-ancestor", value.base_sha, value.head_sha)
        target = self._checked_remote(value)
        self._git("-c", "credential.helper=", "-c",
            f"credential.https://github.com.helper=!{self.gh_path} auth git-credential",
            "push", "--porcelain", "--no-force", "--no-follow-tags", "--recurse-submodules=no", "--", target,
            f"{value.head_sha}:refs/heads/{value.head_ref}")


    def _checked_remote(self,value):
        # Disallow an effective URL rewrite before sending an exact public URL.
        # Neither Git hooks nor branch protection are disabled.
        self._git("config", "--get-regexp", r"^url\..*\.(insteadof|pushinsteadof)$", expected=1)
        target = f"https://github.com/{value.repository_id}.git"
        # Git accepts URL-shaped remote aliases. An alias can redirect even a
        # literal HTTPS argument without a url.insteadOf/pushInsteadOf rule.
        if target.encode("ascii") in self._git("remote").splitlines():
            raise DeliveryError("github_git_remote_alias")
        return target

    def fetch_merge_object(self,subject,merge_sha):
        value=self._subject(subject)
        if not isinstance(merge_sha,str) or not HEX40.fullmatch(merge_sha):
            raise DeliveryError('merge_object_invalid')
        target=self._checked_remote(value)
        # Fetch just the independently authorized object; no ref, checkout, tag or FETCH_HEAD mutation.
        self._git('-c','credential.helper=','-c',
            f'credential.https://github.com.helper=!{self.gh_path} auth git-credential',
            'fetch','--no-tags','--no-recurse-submodules','--no-write-fetch-head','--',target,merge_sha)
        if self._git('cat-file','-t',merge_sha)!=b'commit':
            raise DeliveryError('merge_local_commit_conflict')


    def advance_workflow_root(self,subject,merge_sha):
        value=self._subject(subject)
        if not isinstance(merge_sha,str) or not HEX40.fullmatch(merge_sha):
            raise DeliveryError('continuation_root_invalid')
        current=self._git('rev-parse','--verify','HEAD').decode('ascii')
        if self._git('status','--porcelain','--untracked-files=all'):
            raise DeliveryError('continuation_root_not_clean')
        if current==merge_sha:
            return
        if (current!=value.base_sha
                or self._git('cat-file','-t',merge_sha)!=b'commit'):
            raise DeliveryError('continuation_root_not_clean')
        try:
            branch=self._git('symbolic-ref','--quiet','HEAD')
        except DeliveryError:
            self._git('symbolic-ref','--quiet','HEAD',expected=1)
            branch=b''
        if branch and branch!=b'refs/heads/'+value.base_ref.encode('ascii'):
            raise DeliveryError('continuation_root_branch_mismatch')
        self._git('merge-base','--is-ancestor',value.base_sha,merge_sha)
        self._git('merge','--ff-only','--no-edit',merge_sha)
        if (self._git('rev-parse','--verify','HEAD')!=merge_sha.encode('ascii')
                or self._git('status','--porcelain','--untracked-files=all')):
            raise DeliveryError('continuation_root_readback_failed')
