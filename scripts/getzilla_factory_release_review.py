"""Explicit, inactive release reviewer observation; never release authority."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import re
import struct
import time

from getzilla.github_metadata import (MetadataUnavailable, _json, _run_review_owned,
                                     valid_review_credential as valid_credential, valid_review_cursor as valid_cursor)
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent
from scripts.getzilla_factory_release_ci_policy import ReleaseCIPolicyError, load_release_ci_policy
from scripts.getzilla_factory_release_readback import ReleaseMergeSource, observe_current_main_merge


_REPOSITORY = "Dimkox/Getzilla"
_REPOSITORY_ID = 1404516308
_APP_ID = 1144995
_BOT_ID = 199175422
_MARKER = re.compile(r"^<!-- codex-review-state:v1 (.+) -->$", re.MULTILINE)


class ReviewUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class ReviewComment:
    comment_id: int
    updated_at: datetime
    body_sha256: str


@dataclass(frozen=True)
class ReleaseReviewFacts:
    source: ReleaseMergeSource
    policy_digest: str
    app_id: int
    bot_id: int
    comment: ReviewComment
    resolved_thread_ids: tuple[str, ...]


def _exchange(payload, deadline):
    """Use the existing owned, bounded worker implementation; no token/path argument."""

    try:
        return _run_review_owned(payload, deadline)
    except MetadataUnavailable as exc:
        raise ReviewUnavailable("release_review_unavailable") from exc


class BoundedReleaseReviewPort:
    """One explicit composition, 20 seconds, 14 calls, 4 MiB raw response total."""

    def __init__(self, credential):
        if not valid_credential(credential):
            raise ReviewUnavailable("release_review_credential_unavailable")
        self._credential = credential
        self._deadline = time.monotonic() + 20
        self._calls = self._bytes = 0

    def _request(self, operation, number, *, page=None, cursor=None):
        started = time.monotonic()
        deadline = min(self._deadline, started + 5)
        maximum = min(1048576, 4194304 - self._bytes)
        if self._calls >= 14 or maximum <= 0 or deadline <= started:
            raise ReviewUnavailable("release_review_budget")
        self._calls += 1
        payload = json.dumps(dict(operation=operation, number=number, page=page, cursor=cursor,
                                  credential=self._credential, remaining_ns=int((deadline - started) * 1_000_000_000),
                                  maximum=maximum), separators=(",", ":")).encode("ascii")
        try:
            output = _exchange(payload, deadline)
            if time.monotonic() > deadline or len(output) < 8:
                raise ReviewUnavailable("release_review_unavailable")
            status, length = struct.unpack("!II", output[:8])
            if status != 200 or not 0 < length == len(output) - 8 <= maximum:
                raise ReviewUnavailable("release_review_unavailable")
            self._bytes += length
            raw = output[8:]
            if operation == "comments":
                # Core's bounded decoder requires a JSON object; preserve the
                # raw array verbatim inside a fixed wrapper, never reparse loosely.
                wrapper = _json(b'{"rows":' + raw + b'}', maximum + 9)
                if set(wrapper) != {"rows"}:
                    raise ReviewUnavailable("release_review_unavailable")
                return wrapper["rows"]
            return _json(raw, maximum)
        except (MetadataUnavailable, ImportError, OSError, TypeError, ValueError) as exc:
            raise ReviewUnavailable("release_review_unavailable") from exc

    def comments(self, number, page):
        return self._request("comments", number, page=page)

    def threads(self, number, cursor):
        return self._request("threads", number, cursor=cursor)


def compose_review_port(credential_provider):
    """Explicit trusted-host composition; never invoked automatically.

    The host owns the existing credential lease/provider. No path, token
    creation, default provider, grant, or external write is introduced.
    """
    if not callable(credential_provider):
        raise ReviewUnavailable("release_review_credential_unavailable")
    try:
        credential = credential_provider()
    except Exception:
        raise ReviewUnavailable("release_review_credential_unavailable") from None
    return BoundedReleaseReviewPort(credential)


def _comment(port, source):
    candidates = []
    for page in range(1, 20):
        rows = port.comments(source.pr_number, page)
        if type(rows) is not list or len(rows) > 100 or any(type(row) is not dict for row in rows):
            raise ReviewUnavailable("release_review_comments")
        for row in rows:
            user, app = row.get("user"), row.get("performed_via_github_app")
            if (type(user) is not dict or type(app) is not dict or type(user.get("id")) is not int
                    or user["id"] != _BOT_ID or user.get("login") != "chatgpt-codex-connector[bot]"
                    or user.get("type") != "Bot" or type(app.get("id")) is not int or app["id"] != _APP_ID
                    or app.get("slug") != "chatgpt-codex-connector"):
                continue
            body = row.get("body")
            if type(body) is str and body.startswith("<!-- codex-pull-request-review-summary -->"):
                candidates.append(row)
        if len(rows) < 100:
            break
    else:
        raise ReviewUnavailable("release_review_comments")
    if len(candidates) != 1:
        raise ReviewUnavailable("release_review_comments")
    row = candidates[0]
    body, comment_id = row["body"], row.get("id")
    markers = _MARKER.findall(body)
    if len(body) > 65536 or len(markers) != 1 or type(comment_id) is not int or not 0 < comment_id < 2**63:
        raise ReviewUnavailable("release_review_comment_invalid")
    try:
        state = _json(markers[0].encode("utf-8"), 65536)
        moment = datetime.fromisoformat(row["updated_at"])
    except (MetadataUnavailable, KeyError, TypeError, ValueError) as exc:
        raise ReviewUnavailable("release_review_comment_invalid") from exc
    if moment.utcoffset() is None or set(state) != {"code_review", "security_review"}:
        raise ReviewUnavailable("release_review_comment_invalid")
    code, security = state["code_review"], state["security_review"]
    if (type(code) is not dict or code.get("commit_sha") != source.review_head or code.get("status") != "completed"
            or type(code.get("has_any_findings")) is not bool or code.get("has_unresolved_findings") is not False
            or type(security) is not dict
            or security.get("commit_sha") == source.review_head and security.get("has_unresolved_findings") is not False):
        raise ReviewUnavailable("release_review_unresolved")
    return ReviewComment(comment_id, moment, hashlib.sha256(body.encode("utf-8")).hexdigest())


def _threads(port, source):
    cursor, cursors, identifiers = None, set(), set()
    for _ in range(19):
        response = port.threads(source.pr_number, cursor)
        if type(response) is not dict or response.get("errors"):
            raise ReviewUnavailable("release_review_threads")
        try:
            repo = response["data"]["repository"]
            pull = repo["pullRequest"]
            threads = pull["reviewThreads"]
            page = threads["pageInfo"]
            nodes = threads["nodes"]
            if (repo["databaseId"] != _REPOSITORY_ID or type(repo["databaseId"]) is not int
                    or repo["nameWithOwner"] != _REPOSITORY or type(pull["number"]) is not int
                    or pull["number"] != source.pr_number or pull["headRefOid"] != source.review_head
                    or type(nodes) is not list or len(nodes) > 100):
                raise ReviewUnavailable("release_review_threads")
            for node in nodes:
                identity = node["id"]
                if not valid_cursor(identity) or identity is None or identity in identifiers or node["isResolved"] is not True:
                    raise ReviewUnavailable("release_review_unresolved")
                identifiers.add(identity)
            if page["hasNextPage"] is False:
                return tuple(sorted(identifiers))
            cursor = page["endCursor"]
            if (page["hasNextPage"] is not True or not nodes or not valid_cursor(cursor)
                    or cursor is None or cursor in cursors):
                raise ReviewUnavailable("release_review_threads")
            cursors.add(cursor)
        except (KeyError, TypeError) as exc:
            raise ReviewUnavailable("release_review_threads") from exc
    raise ReviewUnavailable("release_review_threads")


def observe_release_review(intent: ReleaseIntent, pr_number: int, *, credential_provider) -> ReleaseReviewFacts | None:
    """Exact source App/threads facts from a separately composed host credential.

    No caller observation is accepted and this function is not a release grant.
    All source and root policy checks are repeated around the bounded read.
    """
    if type(intent) is not ReleaseIntent:
        raise ReleaseDispatchError("release_intent_invalid")
    try:
        policy = load_release_ci_policy()
        source = observe_current_main_merge(intent, pr_number)
        if source is None or policy.reviewer_app_id != _APP_ID or policy.reviewer_bot_id != _BOT_ID:
            return None
        port = compose_review_port(credential_provider)
        comment, threads = _comment(port, source), _threads(port, source)
        if _comment(port, source) != comment or _threads(port, source) != threads:
            return None
        if load_release_ci_policy() != policy or observe_current_main_merge(intent, pr_number) != source:
            return None
    except (ReleaseCIPolicyError, ReleaseDispatchError, ReviewUnavailable):
        return None
    return ReleaseReviewFacts(source, policy.digest, _APP_ID, _BOT_ID, comment, threads)
