#!/usr/bin/env python3
"""Select completed owner packets locally and export their exact commits offline."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from uuid import UUID

sys.dont_write_bytecode = True

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from getzilla_factory import packet_client, packet_scope
from getzilla_factory.contracts import TaskLimitsV1
from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
from getzilla_factory.launcher import result_ref
from getzilla_factory.store import PostgresFactoryStore, StoreError

REPO = Path("/var/lib/getzilla-factory/repo")
READY = Path("/var/lib/getzilla-factory-publish-select/ready.json")
OUTBOX = Path("/var/lib/getzilla-factory-publish/outbox")
LINUX_READY = Path("/var/lib/getzilla-factory-publish-select-linux-only/ready.json")
LINUX_OUTBOX = Path("/var/lib/getzilla-factory-publish-linux-only/outbox")
MAX_OUTPUT = TaskLimitsV1().max_output_bytes
MAX_MANIFEST = 4096
FIELDS = {"task_id", "run_id", "base", "head", "model", "max_output_bytes", "diff_sha256",
          "issue", "event_id", "labeled_at", "source_digest", "spec_digest"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def profile_args(base_ref):
    require(base_ref in ("main", LINUX_ONLY_BRANCH), "unsupported publication base")
    return {} if base_ref == "main" else {"base_ref": base_ref}


def mission_args(base_ref, issue_number):
    packet_scope.checked_issue(base_ref, issue_number)
    return {} if issue_number is None else {"issue": issue_number}


def paths_for(base_ref):
    return (LINUX_READY, LINUX_OUTBOX) if profile_args(base_ref) else (READY, OUTBOX)


def journal_for(base_ref):
    name = "gz-publish-linux-only" if profile_args(base_ref) else "gz-publish"
    return Path.home() / ".local/state" / name


def binding(issue, base, *, base_ref="main"):
    event, labeled_at = issue.owner_label
    return dict(issue=issue.number, event_id=event, labeled_at=labeled_at, source_digest=issue.source_digest,
                spec_digest=packet_scope.expected(base, issue, **profile_args(base_ref))["spec_digest"],
                **profile_args(base_ref))


def selected(cursor, *, base_ref="main", issue_number=None):
    # Apply the latest-generation and ambiguity rules independently for each issue.
    scope = profile_args(base_ref)
    mission = mission_args(base_ref, issue_number)
    batch = {"ready": [], "refused": False, **scope, **mission}

    def reject():
        batch["refused"] = True

    filter_args = {"number": issue_number} if mission else {}
    for issue, context in packet_scope.read_admissions(on_invalid=reject, **scope, **filter_args):
        try:
            require(not mission or issue.number == issue_number, "wrong mission issue")
            meta = _completed(cursor, issue, context, **scope)
            require(meta is None or not mission or meta["issue"] == issue_number, "wrong mission issue")
        except (ValueError, KeyError, TypeError, RecursionError, StoreError):
            # Invalid result data belongs to one issue. Database exceptions
            # still abort the entire read-only transaction.
            reject()
            continue
        if meta is not None:
            batch["ready"].append(meta)
    return batch


def _completed(cursor, issue, context, *, base_ref="main"):
    scope = profile_args(base_ref)
    expected = packet_scope.expected(context["exact_base_sha"], issue, **scope)
    if scope:
        require(context["spec_digest"] == expected["spec_digest"], "admission mismatch")
    cursor.execute("""
        WITH latest AS (
          SELECT * FROM factory.tasks WHERE repository_id='Dimkox/Getzilla'
            AND source_type='github_issue_projection' AND source_id=%s
          ORDER BY generation DESC LIMIT 1
        )
        SELECT t.task_id, r.run_id, i.exact_base_sha, t.output_limit_bytes, t.packet_digest,
               factory.execution_result_for_run(t.task_id, r.run_id)
        FROM latest t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
          JOIN factory.runs r ON r.task_id=t.task_id
        WHERE current_database()='factory_lab' AND current_setting('transaction_read_only')='on'
          AND t.state='ready_for_human' AND NOT t.accounting_blocked
          AND t.current_run_id IS NULL AND i.repository_id=t.repository_id
          AND i.source_id=t.source_id AND i.source_type=t.source_type
          AND t.intake_actor_kind='operator' AND t.intake_actor_id='claw-operator'
          AND i.source_digest=%s AND i.exact_base_sha=%s AND i.spec_digest=%s AND t.packet_digest=i.intent_digest
          AND r.role='writer' AND r.state='completed' AND r.released_at IS NOT NULL
        LIMIT 2""", (expected["source_id"], issue.source_digest,
                     context["exact_base_sha"], context["spec_digest"]))
    rows = cursor.fetchall()
    if not rows:
        return None
    require(len(rows) == 1, "ambiguous result")
    task, run, base, limit, intent, value = rows[0]
    result, snapshot, packet, _ = PostgresFactoryStore._workspace_bundle(value)
    require(packet_scope.verify_packet(packet, number=issue.number, **scope) == issue and packet.legacy_intent_digest == intent
            and result.task_id == str(task) == packet.task_id and result.run_id == str(run) == packet.run_id
            and result.m4_status == "ready_for_human" and result.terminal_stage == "completed"
            and snapshot.input_head_sha == base == packet.authority.exact_base_sha
            and limit == packet.limits.max_output_bytes, "result binding")
    cursor.execute("""SELECT factory.execution_proposal_by_key(%s,%s,%s::char(64))->'body'->>'summary'""",
                   (task, run, result.terminal_proposal_digest))
    summary, = cursor.fetchone()
    match = re.fullmatch(r"local writer checks passed \(model=([^()]+)\)", summary or "")
    require(match and packet_client.valid_response_model(match[1]), "actual free model missing")
    return dict(task_id=str(task), run_id=str(run), base=base, head=result.exact_head_sha, model=match[1],
                max_output_bytes=limit, diff_sha256=snapshot.diff_digest, **binding(issue, base, **scope))


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as pending:
        pending.write(json.dumps(data, sort_keys=True).encode())
        pending.flush()
        os.fsync(pending.fileno())
    os.replace(pending.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def git(repo, *args):
    env = dict(PATH="/usr/bin:/bin", HOME="/nonexistent", LANG="C", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
               GIT_ALLOW_PROTOCOL="file:https", GIT_OPTIONAL_LOCKS="0")
    return subprocess.run(["/usr/bin/git", "-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true",
                           *args], cwd=repo, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=120, check=True).stdout


def identity(meta, *, base_ref="main"):
    profile = profile_args(base_ref)
    fields = FIELDS | set(profile)
    require(set(meta) in (fields, fields | {"files"}) and all(meta[k] == v for k, v in profile.items()),
            "unexpected metadata")
    for key in ("task_id", "run_id"):
        require(str(UUID(meta[key])) == meta[key], "bad identity")
    for key in ("base", "head"):
        require(re.fullmatch("[0-9a-f]{40}", meta[key]), "bad commit")
    for key in ("issue", "event_id"):
        require(type(meta[key]) is int and 1 <= meta[key] <= 2**63 - 1, "bad issue identity")
    for key in ("diff_sha256", "source_digest", "spec_digest"):
        require(re.fullmatch("[0-9a-f]{64}", meta[key]), "bad digest")
    require(packet_client.valid_response_model(meta["model"]), "model unavailable")
    limit = meta["max_output_bytes"]
    require(type(limit) is int and 0 < limit <= MAX_OUTPUT, "invalid limit")
    return result_ref(meta["task_id"], meta["run_id"])


def validate(repo, meta, issue, *, base_ref="main"):
    """Check objects without checking out or executing any part of the change."""
    identity(meta, **profile_args(base_ref))
    # Recheck the full grant at both offline export and operator bundle verification.
    packet_scope.checks(issue.plan)
    base, head = meta["base"], meta["head"]
    require(all(meta[k] == v for k, v in binding(issue, base, **profile_args(base_ref)).items()), "issue mismatch")
    require(git(repo, "rev-list", "--parents", "-1", head).split() == [head.encode(), base.encode()],
            "expected one exact parent")
    options = ("diff", "--no-ext-diff", "--no-textconv")
    records = git(repo, *options, "--no-renames", "--raw", "-z", base, head).split(b"\0")
    files = []
    for entry, raw in zip(records[:-1:2], records[1::2], strict=True):
        name = raw.decode()
        require(name in issue.plan.files and entry.startswith(b":100644 100644 ")
                and entry.endswith(b" M"), "unsupported change")
        for revision in (base, head):
            obj = revision + ":" + name
            require(int(git(repo, "cat-file", "-s", obj)) <= MAX_OUTPUT, "large blob")
            require("\0" not in git(repo, "cat-file", "blob", obj).decode(), "binary change")
        files.append(name)
    require(files and all(not row.startswith(b"-\t") for row in
                          git(repo, *options, "--numstat", base, head).splitlines()), "empty or binary diff")
    diff = git(repo, *options, "--full-index", "--binary", base, head)
    require(len(diff) <= meta["max_output_bytes"] and hashlib.sha256(diff).hexdigest() == meta["diff_sha256"],
            "diff mismatch or too large")
    return sorted(files)


def export_result(repo, outbox, meta, *, base_ref="main", issue_number=None):
    scope = profile_args(base_ref)
    mission = mission_args(base_ref, issue_number)
    ref = identity(meta, **scope)
    require(not mission or meta["issue"] == issue_number, "wrong mission issue")
    require(git(repo, "rev-parse", "--verify", ref).decode().strip() == meta["head"], "missing anchor")
    matches = [issue for issue, context in packet_scope.read_admissions(number=meta["issue"], **scope)
               if issue.number == meta["issue"] and context["exact_base_sha"] == meta["base"]
               and (not scope or context["spec_digest"] == meta["spec_digest"])]
    require(len(matches) == 1, "admission unavailable")
    manifest = dict(meta, files=validate(repo, meta, matches[0], **scope))
    require(len(json.dumps(manifest, sort_keys=True).encode()) <= MAX_MANIFEST, "oversized manifest")
    outbox.mkdir(mode=0o755, exist_ok=True)
    require(not outbox.is_symlink(), "invalid outbox")
    outbox.chmod(0o755)
    target = outbox / meta["run_id"]
    if target.exists():
        require(stat.S_ISDIR(target.lstat().st_mode), "invalid run directory")
        for path in (target / "change.bundle", target / "manifest.json"):
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size
                    and stat.S_IMODE(info.st_mode) == 0o644, "invalid previous export")
        require((target / "manifest.json").read_bytes() == json.dumps(manifest, sort_keys=True).encode(),
                "conflicting export")
        return
    with tempfile.TemporaryDirectory(dir=outbox.parent) as tmp:
        stage = Path(tmp)
        bundle = stage / "change.bundle"
        git(repo, "bundle", "create", str(bundle), meta["base"] + ".." + ref)
        require(git(repo, "bundle", "list-heads", str(bundle)).decode().split() ==
                [meta["head"], ref], "anchor changed")
        save(stage / "manifest.json", manifest)
        bundle.chmod(0o644)
        (stage / "manifest.json").chmod(0o644)
        stage.chmod(0o755)
        stage.rename(target)


def main(args, *, base_ref=None, issue_number=None):
    if base_ref is None:
        base_ref = packet_scope.configured_base_ref()
        issue_number = packet_scope.configured_issue(base_ref)
    scope = profile_args(base_ref)
    mission = mission_args(base_ref, issue_number)
    mission_kwargs = {"issue_number": issue_number} if mission else {}
    from getzilla_factory import continuation
    # The export unit has no network and no database: its gate is the selector it requires, which
    # refuses first under the hold. The selector and the publisher read the hold from the store.
    hold = None if args == ["export"] else continuation.hold(kind="publication")
    if hold is not None:
        # A release transition holds the publication from intake_off on; the coordinator starts
        # one export itself at quiesce, and the path unit or the timer starts the next attempt.
        print("factory publish held: " + hold, file=sys.stderr)
        return 1
    ready, outbox = paths_for(base_ref)
    if args == ["select"]:
        from scripts.getzilla_factory_intake import lab_transaction
        # A failed or interrupted read must leave no previous batch eligible.
        save(ready, {"ready": [], "refused": True, **scope, **mission})
        with lab_transaction(consistent_read=True, connect_timeout=5, statement_timeout="10s") as cursor:
            batch = selected(cursor, **scope, **mission_kwargs)
        # systemd requires a successful selector before it can start export.
        # Carry individual refusals through to the final service exit code.
        save(ready, batch)
    elif args == ["export"]:
        batch = json.loads(ready.read_bytes())
        require(isinstance(batch, dict) and set(batch) == {"ready", "refused"} | set(scope) | set(mission)
                and all(batch[k] == v for k, v in (scope | mission).items())
                and isinstance(batch["ready"], list) and type(batch["refused"]) is bool, "invalid batch")
        for meta in batch["ready"]:
            try:
                export_result(REPO, outbox, meta, **scope, **mission_kwargs)
            except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
                batch["refused"] = True
        if batch["refused"]:
            print("factory publish refused one or more results", file=sys.stderr)
            return 1
    else:
        return 2
    print("factory publish ready" if batch["ready"] else "factory publish idle")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as exc:
        print("factory publish failed", type(exc).__name__, file=sys.stderr)
        raise SystemExit(1) from None
