#!/usr/bin/env python3
"""Run one owner-labelled GitHub scan from the installed Factory release."""

import json
import os
import sys
from contextlib import contextmanager
sys.dont_write_bytecode = True
from datetime import datetime, timezone
from pathlib import Path
from threading import Event

from getzilla_factory.github_intake import GitHubIssuePoller, GitHubPollResult
from getzilla_factory.github_intake_context import HEADS_URL, REPOSITORY, RepositoryIntakeContextSource
from getzilla_factory.github_intake_preparer import run_installed
from getzilla_factory.github_transport import PublicGitHubTransport, read_public

RELEASE_ROOT = Path("/opt/getzilla-factory")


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


def utcnow():
    return datetime.now(timezone.utc)


def worker_properties():
    import subprocess
    names = ("ActiveState", "SubState", "MainPID", "ExecMainStartTimestampMonotonic", "DropInPaths",
             "InvocationID", "NeedDaemonReload", "StatusText")
    result = subprocess.run(
        ["/usr/bin/systemctl", "--system", "show", "getzilla-factory-worker.service",
         "--property=" + ",".join(names)], timeout=10, check=True, env={"LANG": "C"},
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, close_fds=True,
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


def schedule_guard(policy):
    import time
    import re
    from getzilla_factory.service import _CLAW_LAB_EXCEPTION_EXPIRY
    facts = worker_properties()
    selector = "/etc/systemd/system/getzilla-factory-worker.service.d/99-packet-worker.conf"
    start = int(facts["ExecMainStartTimestampMonotonic"])
    base = os.environ["FACTORY_PACKET_BASE"]
    invocation = facts["InvocationID"]
    if (facts["ActiveState"] != "active" or facts["SubState"] != "running" or int(facts["MainPID"]) <= 0
            or facts["NeedDaemonReload"] != "no" or not re.fullmatch("[a-f0-9]{32}", invocation)
            or facts["StatusText"] != f"Factory packet 857 {base} {invocation}"
            or selector not in facts["DropInPaths"].split() or start <= 0
            or time.monotonic() - start / 1_000_000 <= 600):
        raise ValueError("stable packet worker required")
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
    return facts["MainPID"], invocation, start


@contextmanager
def scan_lock(path):
    import fcntl
    from contextlib import closing
    from getzilla_factory.github_intake import _open_admission_state
    with closing(_open_admission_state(path)), path.open("rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def scheduled(*, check=False):
    from getzilla_factory.contracts import HEX40
    from getzilla.governance import governance_digests, load_governance
    try:
        with scan_lock(Path(os.environ["FACTORY_INTAKE_LEDGER"])):
            base = os.environ["FACTORY_PACKET_BASE"]
            if not HEX40.fullmatch(base):
                raise ValueError("invalid base")
            root = RELEASE_ROOT
            release = root / "releases" / base
            checkout = root / "intake" / base
            if ((root / "current").resolve(strict=True) != release or release.resolve() != release
                    or (release / "RELEASE_SHA").read_text().strip() != base
                    or not os.statvfs(checkout).f_flag & os.ST_RDONLY or checkout.resolve() != checkout):
                raise ValueError("release or checkout mismatch")
            os.environ["FACTORY_INTAKE_CHECKOUT"] = str(checkout)
            os.environ["FACTORY_INTAKE_OWNER_UID"] = str(checkout.stat().st_uid)
            policy = governance_digests(load_governance(release / "repository"))["governance_digest"]
            if check:
                from getzilla_factory.github_intake_context import _checkout
                _checkout(checkout, base, checkout.stat().st_uid, read_git)
                schedule_guard(policy)
                return 0
            return main(scheduled=True, policy=policy)
    except Exception:
        print('{"error":"intake_schedule_unavailable"}')
        return 2


def main(*, clock=utcnow, scheduled=False, policy=None):
    poller = None
    stop = Event()
    result = {"submitted": 0, "skipped": 0, "rejected": 0}

    def observe(event):
        if isinstance(event, GitHubPollResult):
            result.update(submitted=event.submitted, skipped=event.skipped)
        else:
            result["rejected"] += 1
        # The poller checks the event after the current scan, including on read failure.
        stop.set()

    try:
        if scheduled:
            worker = schedule_guard(policy)
        with GitHubIssuePoller(REPOSITORY, admission_state=Path(os.environ["FACTORY_INTAKE_LEDGER"]),
                               transport=PublicGitHubTransport(), packet_only=scheduled) as poller:
            source = RepositoryIntakeContextSource(
                Path(os.environ["FACTORY_INTAKE_CHECKOUT"]), owner_uid=int(os.environ["FACTORY_INTAKE_OWNER_UID"]),
                fetch=read_main, read_git=read_git, trusted=trusted, clock=clock,
            )
            if scheduled:
                from getzilla_factory import packet_scope
                from getzilla_factory.github_intake import IssueRejected
                from getzilla_factory.github_intake_context import _checkout

                def validate(intake):
                    base = os.environ["FACTORY_PACKET_BASE"]
                    fields = dict(intake.to_dict(), exact_head_sha=intake.governance.exact_head_sha)
                    if (any(fields.get(key) != value for key, value in packet_scope.expected(base).items())
                            or intake.policy_digest != policy or intake.governance.exact_base_sha != base
                            or source.verified_base(REPOSITORY) != base):
                        raise IssueRejected("stale packet")
                    _checkout(source.root, base, int(os.environ["FACTORY_INTAKE_OWNER_UID"]), read_git)
                    if schedule_guard(policy) != worker:
                        raise IssueRejected("packet worker changed")

                poller.before_delivery = validate
            run_installed(poller, source=source, observe=observe, clock=clock, stop=stop)
    except Exception:
        # Never log a driver exception, connection string, credential path or GitHub body.
        if poller is not None:
            result.update(submitted=poller.progress.submitted, skipped=poller.progress.skipped)
        print(json.dumps({**result, "error": "factory_intake_unavailable"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 1 if result["rejected"] else 0


if __name__ == "__main__":
    # Run with the release venv and -IB. Never import from the input checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".getzilla"))
    if sys.argv[1:] in (["--scheduled"], ["--check"]):
        raise SystemExit(scheduled(check=sys.argv[1] == "--check"))
    raise SystemExit(2 if sys.argv[1:] else main())
