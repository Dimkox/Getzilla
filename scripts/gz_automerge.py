#!/usr/bin/env python3
"""Deterministic Getzilla PR merger defined by GZDEV-258 decision 11243."""

from __future__ import annotations

import argparse
import base64
import fcntl
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

GITHUB = "Dimkox/Getzilla"
JIRA_ISSUE = "GZDEV-265"
JIRA_COMMENT_ISSUE = "GZDEV-258"
JIRA_BASE = os.environ.get("JIRA_URL", "https://ii-tonya.atlassian.net").rstrip("/")
REVIEW_PREFIX = re.compile(r"^Ревью (?P<reviewer>Claude|Codex|Grok),\s*#(?P<number>\d+)\s+на\b", re.IGNORECASE)
SHA_PATTERN = r"(?P<quote>`?)(?P<sha>[0-9a-f]{40})(?P=quote)"
REVIEW_DETAIL = re.compile(rf"\s+{SHA_PATTERN}\s+—\s+(?P<title>.+)", re.IGNORECASE)
APPROVAL_RE = re.compile(r"(одобрено с условиями|одобрено)\.?", re.IGNORECASE)
DENIAL_RE = re.compile(r"не одобрено\.?", re.IGNORECASE)
CONFIRMATION_RE = re.compile(
    rf"Подтверждаю слияние PR #(?P<number>\d+) на {SHA_PATTERN}\.?",
    re.IGNORECASE,
)
REVIEWER_ACCOUNT_ENV = "GZ_AUTOMERGE_REVIEWER_ACCOUNT_ID"
OWNER_ACCOUNT_ENV = "GZ_AUTOMERGE_OWNER_ACCOUNT_ID"
SHARED_ACCOUNT_ENV = "GZ_AUTOMERGE_ALLOW_SHARED_ACCOUNT"
BASE_REF_ENV = "GZ_AUTOMERGE_BASE_REF"
LINUX_ONLY_BRANCH = "l5/linux-only-20261225"
PROTECTED_DIRECTORIES = (
    ".github/",
    ".getzilla/",
    "factory/",
    "trust-ci/",
    "m0/",
    "fit/",
    "trust ci/",
)
PROTECTED_FILES = {
    ".getzilla/config/cost-providers.json",
    ".getzilla/getzilla/architecture_fitness.py",
    ".getzilla/getzilla/cost_guard.py",
    ".getzilla/getzilla/trust_ci_setup.py",
    "architecture/rules.yaml",
    "factory/src/getzilla_factory/m0_actions.py",
    "factory/src/getzilla_factory/pricing.py",
    "factory/src/getzilla_factory/resources/019_usage_token_components.sql",
    "factory/src/getzilla_factory/resources/020_execution_v2_priced_usage.sql",
    "factory/src/getzilla_factory/resources/034_canonical_priced_usage.sql",
    "factory/tests/test_m0_actions.py",
    "schemas/cost-contract-v1.schema.json",
    "scripts/getzilla_architecture.py",
    "scripts/getzilla_trust_ci.py",
    "tests/test_architecture_fitness.py",
    "tests/test_cost_guard_diff.py",
    "tests/test_cost_guard_prompt.py",
    "tests/test_governance_fitness.py",
}
GH_TOKEN_FILE = Path(os.environ.get("GH_TOKEN_FILE", "/home/pall/.config/gh/hosts.yml"))
STATE_FILE = Path("/home/pall/projects/getzilla/.getzilla/runtime/scratch/gz-automerge-state.json")
# Observed normal merge latency is 19–25s/PR. The 600s service hard stop
# remains a failsafe; leave a minute for the last operation and cleanup.
BATCH_PR_SECONDS = 30
BATCH_MIN_SECONDS = 90
BATCH_MAX_SECONDS = 540


class MergeAttemptUncertain(RuntimeError):
    """The merge request may have reached GitHub before the client failed."""


def flat(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(flat(item) for item in value)
    if isinstance(value, dict):
        kind = value.get("type")
        if kind == "hardBreak":
            return "\n"
        content = flat(value.get("text", value.get("content", "")))
        if kind == "blockquote":
            return f"> {content}\n"
        if kind in {"paragraph", "heading", "listItem"}:
            return content + "\n"
        return content
    return ""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_api_request(request: urllib.request.Request, *, timeout: int):
    address = urllib.parse.urlsplit(request.full_url)
    if address.scheme != "https" or not address.hostname:
        raise ValueError("API URL must use HTTPS and include a host")
    # Refuse redirects before a different endpoint can supply decision data.
    return urllib.request.build_opener(NoRedirect()).open(request, timeout=timeout)


def jira_url(path: str) -> str:
    url = JIRA_BASE + path
    address = urllib.parse.urlsplit(url)
    if address.scheme != "https" or not address.hostname:
        raise ValueError("Jira URL must use HTTPS and include a host")
    return url


def jira_credentials(*, reviewer=False) -> tuple[str, str]:
    """Use separate operator-custodied reviewer credentials; never switch process env."""
    if reviewer:
        owner = os.environ.get(OWNER_ACCOUNT_ENV)
        account = os.environ.get(REVIEWER_ACCOUNT_ENV)
        email = os.environ.get("JIRA_REVIEWER_EMAIL")
        token = os.environ.get("JIRA_REVIEWER_API_TOKEN")
        if email and token:
            return email, token
        if (email is not None or token is not None or not account or account != owner
                or os.environ.get(SHARED_ACCOUNT_ENV) != "1"):
            raise ValueError("native_reviewer_credentials_unavailable")
    return os.environ["JIRA_EMAIL"], os.environ["JIRA_API_TOKEN"]


def jira_get(path: str, *, reviewer=False) -> dict:
    url = jira_url(path)
    email, token = jira_credentials(reviewer=reviewer)
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    auth = (email + ":" + token).encode()
    request.add_unredirected_header("Authorization", "Basic " + base64.b64encode(auth).decode())
    with open_api_request(request, timeout=20) as response:
        return json.load(response)


def jira_comment(text: str) -> None:
    url = jira_url("/rest/api/3/issue/" + JIRA_COMMENT_ISSUE + "/comment")
    email = os.environ["JIRA_EMAIL"]
    token = os.environ["JIRA_API_TOKEN"]
    payload = json.dumps({"body": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]}}).encode()
    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
    )
    request.add_unredirected_header("Authorization", "Basic " + base64.b64encode((email + ":" + token).encode()).decode())
    with open_api_request(request, timeout=20):
        return


def github_token() -> str:
    for line in GH_TOKEN_FILE.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition(":")
        if key == "    oauth_token":
            token = value.strip()
            if token:
                return token
    raise RuntimeError("GitHub credential file has no oauth token")


def gh_api(path: str, method: str = "GET", fields: dict[str, object] | None = None) -> object:
    payload = None
    if fields is not None:
        payload = json.dumps(fields).encode()
    request = urllib.request.Request(
        "https://api.github.com/" + path,
        data=payload,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "getzilla-gz-automerge/1",
        },
    )
    request.add_unredirected_header("Authorization", "Bearer " + github_token())
    try:
        with open_api_request(request, timeout=30) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GitHub API failed: HTTP {exc.code}") from exc
    return json.loads(raw) if raw else {}


def comments(issue: str) -> list[dict]:
    result = []
    start = 0
    while True:
        page = jira_get(f"/rest/api/3/issue/{issue}/comment?startAt={start}&maxResults=100&orderBy=-created")
        entries = page["comments"]
        result.extend(entries)
        start += len(entries)
        if start >= int(page["total"]):
            return result
        if not entries:
            raise RuntimeError("Jira returned an incomplete comment listing")


def trusted_author(comment: dict, account_env: str) -> bool:
    account = os.environ.get(account_env, "").strip()
    return bool(account and (comment.get("author") or {}).get("accountId") == account)


def first_line(body: str) -> str:
    return body.split("\n", 1)[0].strip().replace("**", "")


def parse_verdict(title: str) -> str:
    denial = DENIAL_RE.fullmatch(title)
    if denial:
        return denial[0].rstrip(".").lower()
    approval = APPROVAL_RE.fullmatch(title)
    return approval[1].lower() if approval else ""


def verdicts() -> dict[int, dict]:
    found: dict[int, dict] = {}
    for comment in comments(JIRA_ISSUE):
        if not trusted_author(comment, REVIEWER_ACCOUNT_ENV):
            continue
        body = flat(comment.get("body", ""))
        line = first_line(body)
        header = REVIEW_PREFIX.match(line)
        if not header:
            continue
        number = int(header["number"])
        if number < 1 or number in found:
            continue
        detail = REVIEW_DETAIL.fullmatch(line[header.end():])
        found[number] = {
            "sha": detail["sha"].lower() if detail else "",
            "decision": parse_verdict(detail["title"]) if detail else "",
            "body": body,
            "created": comment.get("created", ""),
            "requires_owner_confirmation": header["reviewer"].lower() != "claude",
        }
    return found


def native_codex_review_time(number: int, sha: str, *, require_clean=False) -> datetime | None:
    """Independent review from the already installed GitHub Codex App, not user text."""
    # Pin identity by both the authenticated GitHub App and its immutable bot ID.
    candidates = []
    for page in range(1, 20):
        rows = gh_api(f"repos/{GITHUB}/issues/{number}/comments?per_page=100&page={page}")
        if not isinstance(rows, list) or len(rows) > 100:
            return None
        for row in rows:
            if not isinstance(row, dict):
                return None
            user, app = row.get("user"), row.get("performed_via_github_app")
            if (not isinstance(user, dict) or not isinstance(app, dict)
                    or user.get("id") != 199175422 or user.get("type") != "Bot"
                    or user.get("login") != "chatgpt-codex-connector[bot]"
                    or app.get("id") != 1144995 or app.get("slug") != "chatgpt-codex-connector"):
                continue
            body = row.get("body")
            if isinstance(body, str) and body.startswith("<!-- codex-pull-request-review-summary -->"):
                candidates.append(row)
        if len(rows) < 100:
            break
    else:
        return None
    if len(candidates) != 1:
        return None
    row = candidates[0]
    body = row["body"]
    if len(body) > 65536:
        return None
    markers = re.findall(r"^<!-- codex-review-state:v1 (.+) -->$", body, re.MULTILINE)
    if len(markers) != 1:
        return None

    def unique_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate review state")
        return result

    try:
        evidence = json.loads(markers[0], object_pairs_hook=unique_pairs)
        if not isinstance(evidence, dict) or set(evidence) != {"code_review", "security_review"}:
            return None
        review = evidence["code_review"]
        if (not isinstance(review, dict) or review.get("commit_sha") != sha
                or review.get("status") != "completed"
                or type(review.get("has_any_findings")) is not bool
                or (require_clean and review.get("has_any_findings") is not False)
                or review.get("has_unresolved_findings") is not False):
            return None
        # The independent code receipt does not attest optional security review.
        # Never accept a known unresolved security finding for this exact head.
        security = evidence["security_review"]
        if not isinstance(security, dict):
            return None
        if security.get("commit_sha") == sha and security.get("has_unresolved_findings") is True:
            return None
        observed = datetime.fromisoformat(row["updated_at"])
        return observed if observed.utcoffset() is not None else None
    except (ValueError, KeyError, TypeError, RecursionError):
        return None


def owner_confirmed(number: int, sha: str, review_created: str) -> bool:
    owner = os.environ.get(OWNER_ACCOUNT_ENV, "").strip()
    reviewer = os.environ.get(REVIEWER_ACCOUNT_ENV, "").strip()
    if not owner or not reviewer:
        return False
    # Owner explicitly permits shared Jira ownership only in opt-in deployments.
    # This never substitutes for the separate, later exact PR/SHA confirmation.
    if owner == reviewer and os.environ.get(SHARED_ACCOUNT_ENV) != "1":
        return False
    try:
        earliest = datetime.fromisoformat(review_created)
        if earliest.utcoffset() is None:
            return False
        if owner == reviewer:
            independent = native_codex_review_time(number, sha)
            if independent is None:
                return False
            earliest = max(earliest, independent)
    except (ValueError, TypeError):
        return False
    for comment in comments(JIRA_COMMENT_ISSUE):
        if not trusted_author(comment, OWNER_ACCOUNT_ENV):
            continue
        body = flat(comment.get("body", "")).strip().replace("**", "")
        match = CONFIRMATION_RE.fullmatch(body)
        if not match or (int(match["number"]), match["sha"].lower()) != (number, sha):
            continue
        try:
            if datetime.fromisoformat(comment["created"]) > earliest:
                return True
        except (KeyError, TypeError, ValueError):
            continue
    return False


def jira_comment_once(text: str) -> None:
    lock_path = STATE_FILE.with_name(STATE_FILE.name + ".jira.lock")
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for existing in comments(JIRA_COMMENT_ISSUE):
            if flat(existing.get("body", "")).strip() == text:
                return
        jira_comment(text)


def checks(sha: str) -> dict[str, str]:
    latest: dict[str, dict] = {}
    for page in range(1, 20):
        payload = gh_api(f"repos/{GITHUB}/commits/{sha}/check-runs?filter=all&per_page=100&page={page}")
        runs = payload["check_runs"]
        for item in runs:
            app = (item.get("app") or {}).get("slug", "")
            name = str(item.get("name", "")).lower()
            if app != "github-actions" or item.get("head_sha") != sha or name not in {"linux", "windows"}:
                continue
            if name not in latest or int(item["id"]) > int(latest[name]["id"]):
                latest[name] = item
        if len(runs) < 100:
            return {
                name: (item.get("conclusion") or "missing")
                if item["status"] == "completed"
                else f"not-completed ({item['status']})"
                for name, item in latest.items()
            }
    raise RuntimeError("GitHub returned an incomplete check listing")


def files(number: int) -> list[str]:
    result = []
    for page in range(1, 20):
        items = gh_api(f"repos/{GITHUB}/pulls/{number}/files?per_page=100&page={page}")
        result.extend((item.get("filename", "").lower() for item in items))
        result.extend((item.get("previous_filename", "").lower() for item in items if item.get("previous_filename")))
        if len(items) < 100:
            return result
    raise RuntimeError("GitHub returned an incomplete PR file listing")


def protected(names: list[str]) -> bool:
    return any(path in PROTECTED_FILES or path.startswith(PROTECTED_DIRECTORIES) for path in names)


def review_threads_resolved(number: int, sha: str) -> bool:
    query = """
        query($owner: String!, $name: String!, $number: Int!, $cursor: String) {
            repository(owner: $owner, name: $name) {
                pullRequest(number: $number) {
                    headRefOid
                    reviewThreads(first: 100, after: $cursor) {
                        nodes { isResolved }
                        pageInfo { hasNextPage endCursor }
                    }
                }
            }
        }
    """
    owner, name = GITHUB.split("/", 1)
    cursor = None
    seen_cursors = set()
    for _ in range(19):
        response = gh_api("graphql", "POST", {
            "query": query,
            "variables": {"owner": owner, "name": name, "number": number, "cursor": cursor},
        })
        if response.get("errors"):
            return False
        pull = response["data"]["repository"]["pullRequest"]
        if pull["headRefOid"] != sha:
            return False
        threads = pull["reviewThreads"]
        if not isinstance(threads["nodes"], list) or any(
            thread["isResolved"] is not True for thread in threads["nodes"]
        ):
            return False
        page = threads["pageInfo"]
        if page["hasNextPage"] is False:
            return True
        cursor = page["endCursor"]
        if page["hasNextPage"] is not True or not isinstance(cursor, str) or not cursor or cursor in seen_cursors:
            return False
        seen_cursors.add(cursor)
    return False


def merge(number: int, sha: str) -> dict:
    try:
        return gh_api(f"repos/{GITHUB}/pulls/{number}/merge", "PUT", {"merge_method": "merge", "sha": sha})
    except Exception as exc:
        raise MergeAttemptUncertain from exc


def evaluate(number: int, verdict: dict, dry_run: bool, *, expected_base_sha=None) -> str:
    sha = verdict["sha"]
    decision = verdict["decision"]
    if not decision:
        return f"# {number}: отказ последний вердикт не распознан"
    if decision == "не одобрено":
        return f"# {number}: отказ ревью не одобрено"
    pull = gh_api(f"repos/{GITHUB}/pulls/{number}")
    if pull.get("merged") is True:
        return f"# {number}: отказ уже слит"
    if pull.get("state") != "open":
        return f"# {number}: отказ state={pull.get('state')}"
    if pull.get("draft"):
        return f"# {number}: отказ draft"
    if pull.get("head", {}).get("sha") != sha:
        return f"# {number}: отказ head SHA не совпадает с ревью"
    base_ref = os.environ.get(BASE_REF_ENV, "main")
    if base_ref not in {"main", LINUX_ONLY_BRANCH} or pull.get("base", {}).get("ref") != base_ref:
        return f"# {number}: отказ base не {base_ref}"
    if expected_base_sha is not None and pull.get("base", {}).get("sha") != expected_base_sha:
        return f"# {number}: отказ expected base не совпадает"
    body = " ".join(verdict["body"].lower().split())
    explicit_owner_condition = any(
        word in body for word in ("не сливать", "после подтверждения владельца")
    )
    # Keep the existing protected conditional-approval rule. A reviewer label
    # is not an identity: every approval also needs a separate exact owner decision.
    if decision != "одобрено" and protected(files(number)) and not explicit_owner_condition:
        return f"# {number}: отказ защищённая область требует прямого одобрения"
    if not owner_confirmed(number, sha, verdict["created"]):
        return f"# {number}: отказ условие требует подтверждения владельца"
    result = checks(sha)
    if result.get("linux") != "success" or (base_ref == "main" and result.get("windows") != "success"):
        return f"# {number}: отказ linux={result.get('linux', 'missing')} windows={result.get('windows', 'missing')}"
    if not review_threads_resolved(number, sha):
        return f"# {number}: отказ проверка веток обсуждения не пройдена"
    if expected_base_sha is not None:
        # Narrow Linux-only precondition. This is observation, not an atomic base CAS.
        current = gh_api(f"repos/{GITHUB}/pulls/{number}")
        tip = gh_api(f"repos/{GITHUB}/git/ref/heads/{base_ref}")
        if (current.get("state") != "open" or current.get("draft") is not False
                or current.get("head", {}).get("sha") != sha or current.get("base", {}).get("ref") != base_ref
                or current.get("base", {}).get("sha") != expected_base_sha
                or tip.get("ref") != "refs/heads/" + base_ref or tip.get("object", {}).get("type") != "commit"
                or tip.get("object", {}).get("sha") != expected_base_sha):
            return f"# {number}: отказ expected base изменился"
    if dry_run:
        return f"# {number}: сухой прогон слияние разрешено SHA {sha}"
    response = merge(number, sha)
    if not isinstance(response, dict) or response.get("merged") is not True:
        # Without an explicit confirmation the outcome of the request stays unknown.
        raise MergeAttemptUncertain(RuntimeError("merge response without merged: true"))
    return f"# {number}: слит SHA {sha}"


def open_pull_numbers() -> set[int]:
    pulls = gh_api(f"repos/{GITHUB}/pulls?state=open&per_page=100")
    return {int(item["number"]) for item in pulls}


def deliver(number: int, state: dict) -> None:
    """Send the saved Jira line of one PR; the line stays saved until Jira has it."""
    pending_key = f"__jira_pending__:{number}"
    try:
        jira_comment_once(state[pending_key])
    except Exception as exc:
        print(f"# {number}: ошибка записи в Jira: {type(exc).__name__}", file=sys.stderr, flush=True)
    else:
        state.pop(pending_key, None)
        save_state(state)


def unique_object(pairs: list) -> dict:
    """Decode a JSON object; a repeated key is a refusal."""
    state = {}
    for key, value in pairs:
        if key in state:
            raise ValueError(f"repeated key {key}")
        state[key] = value
    return state


def canonical_number(key: str) -> str | None:
    """The PR number of a saved key, without leading zeros; None for any other text."""
    text = key.rsplit(":", 1)[-1]
    return text if re.fullmatch(r"[1-9][0-9]*", text) else None


def pr_argument(text: str) -> int:
    """One PR number as written by GitHub: a bare positive decimal without leading zeros."""
    if canonical_number(f"__:{text}") is None:
        raise argparse.ArgumentTypeError("a PR number has no leading zeros")
    return int(text)


def valid_state(state: object) -> bool:
    """A saved state is trusted only when every record has its closed shape."""
    if not isinstance(state, dict):
        return False
    for key, value in state.items():
        if key.startswith("__merge_attempt__:"):
            shape = (key.removeprefix("__merge_attempt__:") == canonical_number(key) and type(value) is dict
                     and set(value) == {"sha"} and type(value["sha"]) is str
                     and re.fullmatch(r"[0-9a-f]{40}", value["sha"]) is not None)
        elif key.startswith("__jira_pending__:"):
            shape = key.removeprefix("__jira_pending__:") == canonical_number(key) and type(value) is str
        else:
            shape = canonical_number(key) == key and type(value) is str
        if not shape:
            return False
    return True


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=STATE_FILE.parent, delete=False) as output:
        temporary_path = Path(output.name)
        try:
            json.dump(state, output, ensure_ascii=False, sort_keys=True)
            output.write("\n")
            output.close()
            temporary_path.replace(STATE_FILE)
        finally:
            temporary_path.unlink(missing_ok=True)


def batch_budget_seconds(count: int) -> int:
    return min(BATCH_MAX_SECONDS, max(BATCH_MIN_SECONDS, 60 + BATCH_PR_SECONDS * count))


def main(argv=None) -> int:
    # Full option names only: an abbreviation must not turn the dry run into execution.
    parser = argparse.ArgumentParser(allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", dest="dry_run", action="store_true")
    mode.add_argument("--execute", dest="dry_run", action="store_false")
    parser.set_defaults(dry_run=True)
    parser.add_argument("--pr", type=pr_argument)
    parser.add_argument("--expected-head")
    parser.add_argument("--expected-base-sha")
    args = parser.parse_args(argv)
    if args.expected_head is not None and (not args.pr or not re.fullmatch(r"[0-9a-f]{40}", args.expected_head)):
        parser.error("--expected-head requires one PR and exact SHA")
    if args.expected_base_sha is not None and (not args.expected_head
            or not re.fullmatch(r"[0-9a-f]{40}", args.expected_base_sha)
            or os.environ.get(BASE_REF_ENV) != LINUX_ONLY_BRANCH):
        parser.error("--expected-base-sha requires pinned Linux-only PR")
    batch_started_at = time.monotonic() if not args.dry_run and not args.pr else None
    merge_lock_file = None
    if not args.dry_run:
        merge_lock_path = STATE_FILE.with_name(STATE_FILE.name + ".merge.lock")
        merge_lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        merge_lock_file = merge_lock_path.open("a+", encoding="utf-8")
        fcntl.flock(merge_lock_file, fcntl.LOCK_EX)
    mapping_error = None
    try:
        mapping = verdicts()
    except Exception as exc:
        mapping = {}
        mapping_error = exc
    state = {}
    if not args.dry_run and (STATE_FILE.exists() or STATE_FILE.is_symlink()):
        # Fail closed: without the saved markers a merge could be asked for twice.
        try:
            if STATE_FILE.is_symlink() or not STATE_FILE.is_file():
                raise ValueError("state path is not a regular file")
            state = json.loads(STATE_FILE.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
            if not valid_state(state):
                raise ValueError("state has a record of an unknown shape")
        except (OSError, ValueError) as exc:
            print(f"state file unreadable: {type(exc).__name__}; merge refused", file=sys.stderr, flush=True)
            merge_lock_file.close()
            return 1
    # A merged PR leaves the open list with its unsent Jira line or its attempt marker.
    # The state was validated: every reserved key holds a canonical number.
    recovering = {
        int(key.rsplit(":", 1)[1]) for key in state
        if key.startswith(("__jira_pending__:", "__merge_attempt__:"))
    }
    if args.pr:
        selected = [args.pr]
    else:
        try:
            open_numbers = set(mapping) & open_pull_numbers()
        except Exception as exc:
            # Saved entries do not depend on the listing of open pull requests.
            open_numbers = set()
            print(f"# -: отказ ошибка списка PR: {type(exc).__name__}", file=sys.stderr, flush=True)
        selected = sorted(open_numbers | recovering)
    deadline = None if batch_started_at is None else batch_started_at + batch_budget_seconds(len(selected))
    for index, number in enumerate(selected):
        # Never cut off an active merge or write an attempt marker for a deferred PR.
        # The next timer run re-lists open work and reconciles saved entries as usual.
        if index and deadline is not None and time.monotonic() + BATCH_PR_SECONDS > deadline:
            print(f"# -: отложено {len(selected) - index} PR: бюджет пакета исчерпан", flush=True)
            break
        pending_key = f"__jira_pending__:{number}"
        attempt_key = f"__merge_attempt__:{number}"
        if args.expected_head is not None:
            pinned = state[attempt_key]["sha"] if attempt_key in state else mapping.get(number, {}).get("sha")
            if pinned is not None and pinned != args.expected_head:
                print(f"# {number}: отказ expected head не совпадает", flush=True)
                continue
        if attempt_key in state:
            attempt = state[attempt_key]
            try:
                pull = gh_api(f"repos/{GITHUB}/pulls/{number}")
            except Exception as exc:
                line = f"# {number}: отказ ошибка проверки: {type(exc).__name__}"
                if pending_key in state:
                    deliver(number, state)
                print(line, flush=True)
                continue
            if not isinstance(pull, dict) or not isinstance(pull.get("head"), dict):
                # An answer of another shape says nothing about the attempt.
                if pending_key in state:
                    deliver(number, state)
                print(f"# {number}: отказ незавершённая попытка merge требует reconciliation", flush=True)
                continue
            if (
                pull.get("state") == "closed"
                and pull.get("merged") is True
                and pull.get("head", {}).get("sha") == attempt["sha"]
            ):
                line = f"# {number}: слит SHA {attempt['sha']}"
                # The result and its undelivered Jira line replace the marker in one state update.
                state.pop(attempt_key, None)
                if state.get(str(number)) != line:
                    state[str(number)] = line
                    state[pending_key] = line
                elif pending_key in state and state[pending_key] != line:
                    # Only an older unsent refusal is obsolete; the result itself may still be undelivered.
                    state.pop(pending_key, None)
                save_state(state)
                if pending_key in state:
                    deliver(number, state)
                print(line, flush=True)
                continue
            if pull.get("state") == "open":
                # The attempt stays; its undelivered line does not.
                if pending_key in state:
                    deliver(number, state)
                print(f"# {number}: отказ незавершённая попытка merge требует reconciliation", flush=True)
                continue
            if pull.get("state") != "closed" or pull.get("merged") is not False:
                # Only an explicit outcome of GitHub ends the attempt.
                if pending_key in state:
                    deliver(number, state)
                print(f"# {number}: отказ незавершённая попытка merge требует reconciliation", flush=True)
                continue
            # Closed without a merge: the attempt is over, and its outcome is reported like any other.
            line = f"# {number}: отказ state={pull.get('state')}"
            state.pop(attempt_key, None)
            if state.get(str(number)) != line:
                state[str(number)] = line
                state[pending_key] = line
            elif pending_key in state and state[pending_key] != line:
                # Only an older unsent refusal is obsolete; the result itself may still be undelivered.
                state.pop(pending_key, None)
            save_state(state)
            if pending_key in state:
                deliver(number, state)
            print(line, flush=True)
            continue
        if pending_key in state:
            deliver(number, state)
            continue
        merge_uncertain = False
        if mapping_error is not None:
            line = f"# {number}: отказ ошибка проверки: {type(mapping_error).__name__}"
        elif number not in mapping:
            line = f"# {number}: отказ вердикт Claude не найден"
        elif not re.fullmatch(r"[0-9a-f]{40}", mapping[number]["sha"]):
            # The saved marker holds this SHA; a marker of another shape would spoil the state.
            line = f"# {number}: отказ последний вердикт не распознан"
        elif not args.dry_run and state.get(str(number)) == f"# {number}: слит SHA {mapping[number]['sha']}":
            # A recorded successful merge of this exact SHA is final; never call the merge API again.
            print(state[str(number)], flush=True)
            continue
        else:
            if not args.dry_run:
                state[attempt_key] = {"sha": mapping[number]["sha"]}
                save_state(state)
            try:
                line = evaluate(number, mapping[number], args.dry_run, expected_base_sha=args.expected_base_sha)
            except Exception as exc:
                merge_uncertain = isinstance(exc, MergeAttemptUncertain)
                error_name = "RuntimeError" if merge_uncertain else type(exc).__name__
                line = f"# {number}: отказ ошибка проверки: {error_name}"
        if not args.dry_run:
            # An uncertain merge request keeps its marker: only reconciliation removes it.
            # A new result and its undelivered Jira line are saved with the marker removal.
            if not merge_uncertain:
                state.pop(attempt_key, None)
            if state.get(str(number)) != line:
                state[str(number)] = line
                state[pending_key] = line
            save_state(state)
        print(line, flush=True)
        if not args.dry_run and state.get(pending_key) == line:
            deliver(number, state)
    if merge_lock_file is not None:
        merge_lock_file.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
