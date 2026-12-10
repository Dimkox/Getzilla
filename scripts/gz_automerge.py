#!/usr/bin/env python3
"""Deterministic Getzilla PR merger defined by GZDEV-258 decision 11243."""

from __future__ import annotations

import argparse
import json
import os
import re
import urllib.error
import urllib.request
import base64
from pathlib import Path

GITHUB = "Dimkox/Getzilla"
JIRA_ISSUE = "GZDEV-265"
JIRA_COMMENT_ISSUE = "GZDEV-258"
JIRA_BASE = os.environ.get("JIRA_URL", "https://ii-tonya.atlassian.net").rstrip("/")
VERDICT_RE = re.compile(r"^Ревью Claude,\s*#(\d+)\s+на\s+`?([0-9a-f]{40})`?\s+—\s+(одобрено|не одобрено)(?:\.|$)", re.IGNORECASE)
PROTECTED = (".github/", "m0", "fit", "trust-ci/", "usage", "расход")
GH_TOKEN_FILE = Path(os.environ.get("GH_TOKEN_FILE", "/home/pall/.config/gh/hosts.yml"))
STATE_FILE = Path("/home/pall/projects/getzilla/.getzilla/runtime/scratch/gz-automerge-state.json")


def flat(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(flat(item) for item in value)
    if isinstance(value, dict):
        return flat(value.get("text", value.get("content", "")))
    return ""


def jira_get(path: str) -> dict:
    email = os.environ["JIRA_EMAIL"]
    token = os.environ["JIRA_API_TOKEN"]
    request = urllib.request.Request(JIRA_BASE + path, headers={"Accept": "application/json"})
    auth = (email + ":" + token).encode()
    request.add_header("Authorization", "Basic " + base64.b64encode(auth).decode())
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def jira_comment(text: str) -> None:
    email = os.environ["JIRA_EMAIL"]
    token = os.environ["JIRA_API_TOKEN"]
    payload = json.dumps({"body": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]}}).encode()
    request = urllib.request.Request(
        JIRA_BASE + "/rest/api/3/issue/" + JIRA_COMMENT_ISSUE + "/comment",
        data=payload,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
    )
    request.add_header("Authorization", "Basic " + base64.b64encode((email + ":" + token).encode()).decode())
    with urllib.request.urlopen(request, timeout=20):
        return


def github_token() -> str:
    for line in GH_TOKEN_FILE.read_text(encoding="utf-8").splitlines():
        if line.startswith("    oauth_token:"):
            token = line.split(":", 1)[1].strip()
            if token:
                return token
    raise RuntimeError("GitHub credential file has no oauth token")


def gh_api(path: str, method: str = "GET", fields: dict[str, str] | None = None) -> object:
    payload = None
    if fields is not None:
        payload = json.dumps(fields).encode()
    request = urllib.request.Request(
        "https://api.github.com/" + path,
        data=payload,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + github_token(),
            "Content-Type": "application/json",
            "User-Agent": "getzilla-gz-automerge/1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GitHub API failed: HTTP {exc.code}") from exc
    return json.loads(raw) if raw else {}


def comments() -> list[dict]:
    result = []
    start = 0
    while True:
        page = jira_get(f"/rest/api/3/issue/{JIRA_ISSUE}/comment?startAt={start}&maxResults=100&orderBy=-created")
        result.extend(page.get("comments", []))
        if start + len(page.get("comments", [])) >= int(page.get("total", 0)):
            return result
        start += len(page.get("comments", []))


def verdicts() -> dict[int, dict]:
    found: dict[int, dict] = {}
    for comment in comments():
        body = flat(comment.get("body", ""))
        match = VERDICT_RE.match(body.splitlines()[0].strip() if body.splitlines() else "")
        if not match:
            continue
        number, sha, decision = int(match[1]), match[2].lower(), match[3].lower()
        if number not in found:
            found[number] = {"sha": sha, "decision": decision, "body": body, "comment": comment.get("id", "")}
    return found


def checks(sha: str) -> dict[str, str]:
    latest: dict[str, tuple[str, str]] = {}
    for page in range(1, 20):
        payload = gh_api(f"repos/{GITHUB}/commits/{sha}/check-runs?per_page=100&page={page}")
        runs = payload.get("check_runs", [])
        for item in runs:
            app = (item.get("app") or {}).get("slug", "")
            name = str(item.get("name", "")).lower()
            if app != "github-actions" or item.get("status") != "completed":
                continue
            stamp = str(item.get("completed_at") or item.get("started_at") or "")
            if name not in latest or stamp > latest[name][0]:
                latest[name] = (stamp, str(item.get("conclusion", "")).lower())
        if len(runs) < 100:
            break
    return {name: conclusion for name, (_, conclusion) in latest.items()}


def files(number: int) -> list[str]:
    result = []
    for page in range(1, 20):
        items = gh_api(f"repos/{GITHUB}/pulls/{number}/files?per_page=100&page={page}")
        result.extend((item.get("filename", "").lower() for item in items))
        result.extend((item.get("previous_filename", "").lower() for item in items if item.get("previous_filename")))
        if len(items) < 100:
            return result
    return result


def protected(number: int, names: list[str], body: str) -> bool:
    return any(any(path == marker.rstrip("/") or path.startswith(marker) for marker in PROTECTED) for path in names)


def merge(number: int, sha: str) -> dict:
    return gh_api(f"repos/{GITHUB}/pulls/{number}/merge", "PUT", {"merge_method": "merge", "sha": sha})


def evaluate(number: int, verdict: dict, dry_run: bool) -> str:
    pull = gh_api(f"repos/{GITHUB}/pulls/{number}")
    sha = verdict["sha"]
    if pull.get("state") != "open":
        return f"# {number}: отказ state={pull.get('state')}"
    if pull.get("draft"):
        return f"# {number}: отказ draft"
    if pull.get("head", {}).get("sha") != sha:
        return f"# {number}: отказ head SHA не совпадает с ревью"
    if pull.get("base", {}).get("ref") != "main":
        return f"# {number}: отказ base не main"
    decision = verdict["decision"]
    if decision == "не одобрено":
        return f"# {number}: отказ ревью не одобрено"
    if any(word in verdict["body"].lower() for word in ("не сливать", "после подтверждения владельца")):
        return f"# {number}: отказ условие требует подтверждения владельца"
    names = files(number)
    if protected(number, names, verdict["body"]) and decision != "одобрено":
        return f"# {number}: отказ защищённая область требует прямого одобрения"
    result = checks(sha)
    if result.get("linux") != "success" or result.get("windows") != "success":
        return f"# {number}: отказ linux={result.get('linux', 'missing')} windows={result.get('windows', 'missing')}"
    if dry_run:
        return f"# {number}: сухой прогон слияние разрешено SHA {sha}"
    response = merge(number, sha)
    if not response.get("merged"):
        return f"# {number}: отказ GitHub merge failed"
    return f"# {number}: слит SHA {sha}"


def open_pull_numbers() -> set[int]:
    pulls = gh_api(f"repos/{GITHUB}/pulls?state=open&per_page=100")
    return {int(item["number"]) for item in pulls}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pr", type=int)
    args = parser.parse_args()
    mapping = verdicts()
    selected = [args.pr] if args.pr else sorted(set(mapping) & open_pull_numbers())
    state = {}
    if not args.dry_run and STATE_FILE.is_file():
        try:
            state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            state = {}
    for number in selected:
        if number not in mapping:
            line = f"# {number}: отказ вердикт Claude не найден"
        else:
            try:
                line = evaluate(number, mapping[number], args.dry_run)
            except Exception as exc:
                line = f"# {number}: отказ ошибка проверки: {type(exc).__name__}"
        print(line, flush=True)
        if not args.dry_run and state.get(str(number)) != line:
            jira_comment(line)
            state[str(number)] = line
    if not args.dry_run:
        STATE_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
