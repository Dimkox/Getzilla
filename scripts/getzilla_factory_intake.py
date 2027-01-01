#!/usr/bin/env python3
"""Run one owner-labelled GitHub scan from the installed Factory release."""

import json
import os
import re
import sys
from contextlib import contextmanager
sys.dont_write_bytecode = True
from datetime import datetime, timezone
from pathlib import Path
from threading import Event

from getzilla_factory.github_intake import GitHubIssuePoller, GitHubPollResult, GitHubIssueRejection
from getzilla_factory.github_intake_context import HEADS_URL, LINUX_HEADS_URL, REPOSITORY, RepositoryIntakeContextSource
from getzilla_factory import packet_scope
from getzilla_factory.github_intake_preparer import run_installed
from getzilla_factory.github_transport import GitHubRateLimited, GitHubReaderTimeout, PublicGitHubTransport, read_public

RELEASE_ROOT = Path("/opt/getzilla-factory")
# The root-supervised retry operation was authorized for this exact historical
# admission only. Never use this fingerprint to select new issues.
_RETRY_PIN = (38921588843, "2026-12-10T17:43:20Z",
              "0121f2f8901adc75ae4275e3dbdf0aadb318200f4ebc71fd1a6fcc22d862ea1e")
# The stage that refused a scheduled scan. The journal gets one code of this closed list and never data.
SCHEDULE_STAGES = frozenset({
    "settings_rejected", "ledger_unavailable", "checkout_unavailable", "base_invalid", "release_mismatch",
    "sync_uid_rejected", "actors_unavailable", "context_unavailable", "governance_unavailable",
    "trusted_base_unavailable", GitHubReaderTimeout.code, "main_changed", "ledger_context_mismatch", "scan_unavailable",
    "continuation_hold",
})


def trusted():
    """Use the installed release. The input clone is data only."""
    from getzilla.architecture_fitness import architecture_evidence
    from getzilla.governance import build_governance_handoff, load_governance

    return architecture_evidence, build_governance_handoff, load_governance


def read_git(root, arguments, *, timeout):
    from getzilla.architecture_diff import run_git_read

    return run_git_read(root, arguments, timeout=timeout)


def read_main(url):
    if url != HEADS_URL:
        raise ValueError("unexpected GitHub reference")
    return read_public("/repos/Dimkox/Getzilla/git/ref/heads/main")


def read_linux(url):
    if url != LINUX_HEADS_URL:
        raise ValueError("unexpected GitHub reference")
    return read_public("/repos/Dimkox/Getzilla/git/ref/heads/l5/linux-only-20261225")


def selected_ledger(base_ref, *, scheduled):
    from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
    canonical = packet_scope.ledger_for(base_ref)
    path = Path(os.environ.get("FACTORY_INTAKE_LEDGER", str(canonical))) if scheduled else Path(
        os.environ["FACTORY_INTAKE_LEDGER"])
    if (((base_ref != "main" or "FACTORY_PACKET_BASE_REF" in os.environ) and path != canonical)
            or (base_ref == "main" and path == packet_scope.ledger_for(LINUX_ONLY_BRANCH))):
        raise ValueError("wrong branch ledger")
    return path


def utcnow():
    return datetime.now(timezone.utc)


def worker_properties():
    import subprocess
    names = ("ActiveState", "SubState", "MainPID", "ExecMainStartTimestampMonotonic", "DropInPaths",
             "InvocationID", "NeedDaemonReload", "StatusText", "NRestarts")
    result = subprocess.run(
        ["/usr/bin/systemctl", "--system", "show", "getzilla-factory-worker.service",
         "--property=" + ",".join(names)], timeout=10, check=True, env={"LANG": "C"},
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding='utf-8', close_fds=True,
    )
    return dict(line.split("=", 1) for line in result.stdout.splitlines())


def lab_transaction(**options):
    from urllib.parse import urlsplit
    from getzilla_factory.settings import FactorySettings
    from getzilla_factory.store import PostgresFactoryStore
    settings = FactorySettings.from_environment()
    target = urlsplit(settings.database_url)
    if (target.scheme not in {"postgres", "postgresql"} or target.hostname not in {"127.0.0.1", "::1", "localhost"}
            or target.path != "/factory_lab" or target.query or target.fragment):
        raise ValueError("lab database required")
    return PostgresFactoryStore(settings.database_url)._transaction(**options)


STABLE_AGE_SECONDS = 600
STABILITY_SECONDS = 5
STABILITY_OBSERVATIONS = 3
PROOF_SECONDS = 120
WAIT_SECONDS = 120
SELECTOR = "/etc/systemd/system/getzilla-factory-worker.service.d/99-packet-worker.conf"


def proof_path():
    directory = os.environ.get("STATE_DIRECTORY")
    return Path(directory) / "worker-stability.json" if directory else None


def worker_identity(facts, base):
    """Every check of the worker that does not depend on time; False when one fails."""
    try:
        base_ref = packet_scope.configured_base_ref()
        return (facts["ActiveState"] == "active" and facts["SubState"] == "running" and int(facts["MainPID"]) > 0
                and facts["NeedDaemonReload"] == "no" and re.fullmatch("[a-f0-9]{32}", facts["InvocationID"]) is not None
                and facts["StatusText"] == packet_scope.worker_status(
                    base, facts["InvocationID"], base_ref=base_ref, issue_number=packet_scope.configured_issue(base_ref))
                and SELECTOR in facts["DropInPaths"].split() and int(facts["ExecMainStartTimestampMonotonic"]) > 0)
    except (KeyError, TypeError, ValueError):
        return False


def process(facts):
    return facts["MainPID"], facts["InvocationID"], facts.get("NRestarts")


def proven(facts, path, *, monotonic):
    """A proof of an earlier call holds for the same process for PROOF_SECONDS."""
    try:
        proof = json.loads(path.read_bytes())
        return (type(proof) is dict and set(proof) == {"process", "monotonic"} and proof["process"] == list(process(facts))
                and type(proof["monotonic"]) in (int, float) and 0 <= monotonic() - proof["monotonic"] <= PROOF_SECONDS)
    except (OSError, ValueError, TypeError, KeyError):
        return False


def save_proof(facts, path, *, monotonic):
    temporary = path.with_name(".worker-stability.json")
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as stream:
        stream.write(json.dumps({"process": list(process(facts)), "monotonic": monotonic()}).encode())
    os.replace(temporary, path)


def schedule_guard(policy, *, wait=False, sleep=None):
    import time
    from getzilla_factory.service import _CLAW_LAB_EXCEPTION_EXPIRY
    sleep = time.sleep if sleep is None else sleep
    base = os.environ["FACTORY_PACKET_BASE"]
    facts = worker_properties()
    if not worker_identity(facts, base):
        if not wait:
            raise ValueError("stable packet worker required")
        # --check waits for a worker that starts: only the service manager is read here, no network.
        deadline = time.monotonic() + WAIT_SECONDS
        while not worker_identity(facts, base):
            if time.monotonic() >= deadline:
                raise ValueError("stable packet worker required")
            sleep(STABILITY_SECONDS)
            facts = worker_properties()
    started = int(facts["ExecMainStartTimestampMonotonic"])
    path = proof_path()
    if (time.monotonic() - started / 1_000_000 <= STABLE_AGE_SECONDS
            and not (path is not None and proven(facts, path, monotonic=time.monotonic))):
        # A worker younger than the fixed age is admitted after the same process passed every check in
        # three observations five seconds apart without one automatic restart. The proof holds for the
        # same process for PROOF_SECONDS, so the scan and the check before the delivery do not wait again.
        if facts.get("NRestarts") != "0":
            raise ValueError("stable packet worker required")
        for _ in range(STABILITY_OBSERVATIONS - 1):
            sleep(STABILITY_SECONDS)
            again = worker_properties()
            if not worker_identity(again, base) or process(again) != process(facts):
                raise ValueError("stable packet worker required")
            facts = again
        if path is not None:
            save_proof(facts, path, monotonic=time.monotonic)
    with lab_transaction(consistent_read=True, connect_timeout=5) as cursor:
        cursor.execute(
            """SELECT true FROM factory.m0_bootstrap_exceptions
               WHERE current_database()='factory_lab' AND exception_id='claw-lab-dev'
                 AND issuer='Dimkox' AND scope='Dimkox/Getzilla:claw-lab' AND action='task:intake'
                 AND repository_id='Dimkox/Getzilla' AND revoked_at IS NULL
                 AND expires_at>clock_timestamp() AND expires_at=%s AND policy_digest=%s""",
            (_CLAW_LAB_EXCEPTION_EXPIRY, policy))
        if cursor.fetchall() != [(True,)]:
            raise ValueError("current lab authority required")
    return facts["MainPID"], facts["InvocationID"], started


@contextmanager
def scan_lock(path):
    import fcntl
    from contextlib import closing
    from getzilla_factory.github_intake import _open_admission_state
    with closing(_open_admission_state(path)) as db, path.open("rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield db


def failed_packet_base():
    with lab_transaction(consistent_read=True, connect_timeout=5, statement_timeout="5s") as cursor:
        cursor.execute(
            """SELECT t.state,i.exact_base_sha,i.source_digest FROM factory.tasks t
               JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
               WHERE current_database()='factory_lab' AND t.repository_id=%s
                 AND t.source_type=%s AND t.source_id=%s
               ORDER BY t.generation DESC LIMIT 1""",
            (REPOSITORY, "github_issue_projection", "dimkox/getzilla/issues/857"))
        row = cursor.fetchone()
        if (not row or row[0] not in ("needs_human", "dead", "cancelled", "superseded")
                or row[2] != _RETRY_PIN[2]):
            raise ValueError("no failed packet")
        return row[1]


def _LINUX_ONLY():
    from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
    return LINUX_ONLY_BRANCH


def failed_issue_base(number):
    """The exact base of the newest generation of the selected issue, when its task stopped
    in needs_human. A task in any other state is not retried by this path."""
    packet_scope.checked_issue(_LINUX_ONLY(), number)
    with lab_transaction(consistent_read=True, connect_timeout=5, statement_timeout="5s") as cursor:
        cursor.execute(
            """SELECT t.state,i.exact_base_sha FROM factory.tasks t
               JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
               WHERE current_database()='factory_lab' AND t.repository_id=%s
                 AND t.source_type=%s AND t.source_id=%s
               ORDER BY t.generation DESC LIMIT 1""",
            (REPOSITORY, "github_issue_projection", f"dimkox/getzilla/issues/{number}"))
        row = cursor.fetchone()
        if not row or row[0] != "needs_human":
            raise ValueError("task is not in needs_human")
        return row[1]


def packet_row(db, number=857):
    return db.execute("SELECT event_id,labeled_at,digest,context FROM issue_admission "
                      "WHERE repository=? AND number=?", (REPOSITORY.lower(), number)).fetchone()


def backup_packet(path, original, number=857):
    from contextlib import closing
    import tempfile
    from getzilla_factory.github_intake import _connect_admission_state, _open_admission_state

    # Keep BEGIN IMMEDIATE on the writer. SQLite backup needs a separate reader.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix="admission-857-", suffix=".sqlite", delete=False) as file:
        backup = Path(file.name)
    with closing(_open_admission_state(path)) as reader, closing(_connect_admission_state(backup)) as copy:
        reader.backup(copy)
    with closing(_open_admission_state(backup)) as checked:
        if checked.execute("PRAGMA quick_check").fetchall() != [("ok",)] or packet_row(checked, number) != original:
            raise ValueError("invalid backup")
    return backup


def retry_packet(path, check):

    with scan_lock(path) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = packet_row(db)
        if not row or row[:3] != _RETRY_PIN or not row[3]:
            raise ValueError("missing packet admission")
        saved = json.loads(row[3])
        if "packet_version" in saved:
            saved = saved["context"]
        if saved["exact_base_sha"] != check():
            raise ValueError("different packet generation")
        backup = backup_packet(path, row)
        if db.execute("DELETE FROM issue_admission WHERE repository=? AND number=857",
                      (REPOSITORY.lower(),)).rowcount != 1:
            raise ValueError("unexpected admission count")
    return backup


def retry_issue(path, number, check):
    """Release the admission of the selected issue so that it is admitted again on the current
    release: a new task generation, a new run and a new fence. The ledger row is removed under
    the scan lock after a verified backup, and only after the lab probe answered (``check``).
    The task itself, its runs and the journals are not touched.
    """
    packet_scope.checked_issue(_LINUX_ONLY(), number)
    with scan_lock(path) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = packet_row(db, number)
        if not row or not row[3]:
            raise ValueError("missing issue admission")
        check()
        backup = backup_packet(path, row, number)
        if db.execute("DELETE FROM issue_admission WHERE repository=? AND number=?",
                      (REPOSITORY.lower(), number)).rowcount != 1:
            raise ValueError("unexpected admission count")
    return backup


def operator_retry(action, ref="main", number=None):
    import pwd
    import socket
    import struct
    if ((packet_scope.configured_base_ref() != "main"
         and action not in ("--retry-issue", "--failed-issue-base"))
            or os.geteuid() != 994 or pwd.getpwuid(994).pw_name != "getzilla-factory"):
        raise ValueError("unexpected retry account")
    if action == "--failed-packet-base":
        print(failed_packet_base())
        return
    if action == "--failed-issue-base":
        print(failed_issue_base(packet_scope.checked_issue(ref, number)))
        return

    def check():
        # The installed root supervisor starts the lab probe only after scan_lock.
        with socket.socket(fileno=0) as channel:
            if channel.family != socket.AF_UNIX or channel.type != socket.SOCK_SEQPACKET:
                raise ValueError("unexpected retry channel")
            credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            if struct.unpack("3i", credentials)[1] != 0:
                raise ValueError("operator required")
            channel.settimeout(25)
            channel.sendall(b"locked")
            base = channel.recv(41).decode("ascii")
            if len(base) != 40:
                raise ValueError("retry refused")
            return base

    # Commit is the last operation. Broken stdout must never report a failed deletion.
    if action == "--retry-issue":
        packet_scope.checked_issue(ref, number)
        retry_issue(packet_scope.ledger_for(ref), number, check)
        return
    retry_packet(Path("/var/lib/getzilla-factory-intake/admission.sqlite"), check)


@contextmanager
def locked_clone(state):
    import fcntl
    from getzilla_factory.intake_clone import check_state
    check_state(state)
    fd = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        yield state / "clone"
    finally:
        os.close(fd)


def check_ledger(db, source, base, policy, *, issue_number=None):
    from dataclasses import asdict
    from getzilla_factory import packet_scope
    from getzilla_factory.contracts import canonical_digest

    for issue, context in packet_scope.admissions(db, base_ref=source.base_ref, number=issue_number):
        if context["exact_base_sha"] != base:
            continue
        local = source._local_context(issue, base)
        expected = dict(asdict(local), contract_version=1, repository_id=REPOSITORY, exact_base_sha=base)
        if local.policy_digest != policy or canonical_digest(context) != canonical_digest(expected):
            raise ValueError("unexpected ledger context")


def scheduled_actors():
    from getzilla_factory.settings import read_private_file
    directory = Path(os.environ["CREDENTIALS_DIRECTORY"])
    path = directory / "actors"
    if (directory != Path("/run/credentials/getzilla-factory-intake.service")
            or path.resolve(strict=True) != path or not path.is_file()
            or not os.statvfs(path).f_flag & os.ST_RDONLY):
        raise ValueError("missing systemd credential")
    with path.open("rb") as stream:
        snapshot = stream.read(65_537)
    source = Path(os.environ["FACTORY_ACTORS_FILE"])
    if (source != Path("/etc/getzilla-factory/actors.json") or not snapshot
            or snapshot != read_private_file(source, 65_536, single_link=True)):
        raise ValueError("actor configuration changed")
    return snapshot


def schedule_refused(stage):
    # A fixed code of the stage and nothing else: no exception text, path, connection string or GitHub body.
    print(json.dumps({"error": "intake_schedule_unavailable",
                      "stage": stage if stage in SCHEDULE_STAGES else "unknown"}))
    return 2


def scheduled(*, check=False):
    from getzilla_factory.contracts import HEX40
    from getzilla_factory.intake_clone import state_for, sync_uid
    from getzilla.governance import governance_digests, load_governance
    stage = "settings_rejected"
    try:
        allowed = {"FACTORY_INTAKE_OWNER_UID", "FACTORY_INTAKE_LEDGER", "FACTORY_PACKET_BASE",
                   "FACTORY_ACTORS_FILE", "FACTORY_SOCKET_PATH", "FACTORY_DATABASE_URL", "FACTORY_PACKET_BASE_REF",
                   "FACTORY_LINUX_ONLY_ISSUE"}
        if any(key.startswith("FACTORY_") and key not in allowed for key in os.environ):
            raise ValueError("unexpected Factory setting")
        stage = "continuation_hold"
        from getzilla_factory import continuation
        # A release transition holds the intake; its coordinator starts the next intake itself.
        if continuation.hold() is not None:
            raise ValueError("continuation holds the intake")
        base_ref = packet_scope.configured_base_ref()
        issue_number = packet_scope.configured_issue(base_ref)
        stage = "ledger_unavailable"
        ledger = selected_ledger(base_ref, scheduled=True)
        with scan_lock(ledger) as db:
            stage = "checkout_unavailable"
            with locked_clone(state_for(base_ref)) as checkout:
                stage = "base_invalid"
                base = os.environ["FACTORY_PACKET_BASE"]
                if not HEX40.fullmatch(base):
                    raise ValueError("invalid base")
                stage = "release_mismatch"
                root = RELEASE_ROOT
                release = root / "releases" / base
                if ((root / "current").resolve(strict=True) != release or release.resolve() != release
                        or (release / "RELEASE_SHA").read_text(encoding='utf-8').strip() != base
                        or not os.statvfs(checkout).f_flag & os.ST_RDONLY or checkout.resolve() != checkout):
                    raise ValueError("release or checkout mismatch")
                stage = "sync_uid_rejected"
                owner = int(os.environ["FACTORY_INTAKE_OWNER_UID"])
                if owner != sync_uid() or owner == os.geteuid():
                    raise ValueError("untrusted sync uid")
                stage = "actors_unavailable"
                actors = scheduled_actors()
                stage = "context_unavailable"
                source = RepositoryIntakeContextSource(checkout, owner_uid=owner,
                                                       fetch=read_main if base_ref == "main" else read_linux,
                                                       read_git=read_git, trusted=trusted, clock=utcnow, base_ref=base_ref)
                stage = "governance_unavailable"
                policy = governance_digests(load_governance(release / "repository"))["governance_digest"]
                stage = "trusted_base_unavailable"
                if source.verified_base(REPOSITORY) != base:
                    stage = "main_changed"
                    raise ValueError("main changed")
                stage = "ledger_context_mismatch"
                check_ledger(db, source, base, policy, issue_number=issue_number)
                stage = "scan_unavailable"
                if check:
                    from getzilla_factory.github_intake_context import _checkout
                    _checkout(checkout, base, owner, read_git)
                    schedule_guard(policy, wait=True)
                    return 0
                return main(scheduled=True, policy=policy, source=source, actors=actors)
    except GitHubReaderTimeout:
        return schedule_refused(GitHubReaderTimeout.code)
    except GitHubRateLimited as exc:
        print(json.dumps(dict(submitted=0, skipped=0, rejected=0,
                              deferred="github_rate_limited", retry_at=exc.retry_at), sort_keys=True))
        return 0
    except Exception:
        return schedule_refused(stage)


def main(*, clock=utcnow, scheduled=False, policy=None, source=None, actors=None):
    poller = None
    stop = Event()
    result = {"submitted": 0, "skipped": 0, "rejected": 0}

    def observe(event):
        if isinstance(event, GitHubPollResult):
            result.update(submitted=event.submitted, skipped=event.skipped)
            if event.deferred_until is not None:
                result.update(deferred="github_rate_limited", retry_at=event.deferred_until)
        else:
            result["rejected"] += 1
            if event == GitHubReaderTimeout.code:
                result["reason_code"] = GitHubReaderTimeout.code
            if isinstance(event, GitHubIssueRejection):
                result.setdefault("rejections", []).append({
                    "issue_number": event.issue_number,
                    "stage": event.stage,
                    "reason_code": event.reason_code,
                })
        # The poller checks the event after the current scan, including on read failure.
        stop.set()

    try:
        base_ref = packet_scope.configured_base_ref()
        issue_number = packet_scope.configured_issue(base_ref)
        if base_ref != "main" and not scheduled:
            raise ValueError("branch intake requires scheduled custody")
        if scheduled:
            worker = schedule_guard(policy)
        ledger = selected_ledger(base_ref, scheduled=scheduled)
        with GitHubIssuePoller(REPOSITORY, admission_state=ledger,
                               transport=PublicGitHubTransport(), packet_only=scheduled, base_ref=base_ref, issue_number=issue_number) as poller:
            source = source or RepositoryIntakeContextSource(
                Path(os.environ["FACTORY_INTAKE_CHECKOUT"]), owner_uid=int(os.environ["FACTORY_INTAKE_OWNER_UID"]),
                fetch=read_main if base_ref == "main" else read_linux, read_git=read_git, trusted=trusted,
                clock=clock, base_ref=base_ref,
            )
            if scheduled:
                from getzilla_factory.github_intake import IssueRejected
                from getzilla_factory.github_intake_context import _checkout

                poller.packet_base = os.environ["FACTORY_PACKET_BASE"]

                def validate(intake, issue):
                    base = os.environ["FACTORY_PACKET_BASE"]
                    fields = dict(intake.to_dict(), exact_head_sha=intake.governance.exact_head_sha)
                    if (any(fields.get(key) != value for key, value in packet_scope.expected(base, issue, base_ref=base_ref).items())
                            or intake.policy_digest != policy or intake.governance.exact_base_sha != base
                            or source.verified_base(REPOSITORY) != base):
                        raise IssueRejected("stale packet")
                    _checkout(source.root, base, source._owner_uid, read_git)
                    if schedule_guard(policy) != worker:
                        raise IssueRejected("packet worker changed")

                poller.before_delivery = validate
            run_installed(poller, actor_snapshot=actors, source=source, observe=observe, clock=clock, stop=stop)
    except Exception:
        # Never log a driver exception, connection string, credential path or GitHub body.
        if poller is not None:
            result.update(submitted=poller.progress.submitted, skipped=poller.progress.skipped)
        print(json.dumps({**result, "error": "factory_intake_unavailable"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 1 if result["rejected"] else 0


def cli(args):
    if args in (["--scheduled"], ["--check"]):
        return scheduled(check=args == ["--check"])
    if args in (["--retry-packet"], ["--failed-packet-base"]):
        try:
            operator_retry(args[0])
            return 0
        except Exception:
            return 2
    if len(args) == 3 and args[0] in ("--retry-issue", "--failed-issue-base"):
        try:
            operator_retry(args[0], args[1], int(args[2]))
            return 0
        except Exception:
            return 2
    if len(args) == 3 and args[0] in ("--retry-issue", "--failed-issue-base"):
        try:
            operator_retry(args[0], args[1], int(args[2]))
            return 0
        except Exception:
            return 2
    if len(args) == 3 and args[0] in ("--retry-issue", "--failed-issue-base"):
        try:
            operator_retry(args[0], args[1], int(args[2]))
            return 0
        except Exception:
            return 2
    return 2 if args else main()


if __name__ == "__main__":
    # Run with the release venv and -IB. Never import from the input checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".getzilla"))
    raise SystemExit(cli(sys.argv[1:]))
