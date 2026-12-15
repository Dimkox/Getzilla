#!/usr/bin/env python3
"""Run one owner-labelled GitHub scan from the installed Factory release."""

import json
import os
import sys
sys.dont_write_bytecode = True
from datetime import datetime, timezone
from pathlib import Path
from threading import Event

from getzilla_factory.github_intake import GitHubIssuePoller, GitHubPollResult
from getzilla_factory.github_intake_context import HEADS_URL, REPOSITORY, RepositoryIntakeContextSource
from getzilla_factory.github_intake_preparer import run_installed
from getzilla_factory.github_transport import PublicGitHubTransport, read_public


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


def main(*, clock=utcnow):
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
        with GitHubIssuePoller(REPOSITORY, admission_state=Path(os.environ["FACTORY_INTAKE_LEDGER"]),
                               transport=PublicGitHubTransport()) as poller:
            source = RepositoryIntakeContextSource(
                Path(os.environ["FACTORY_INTAKE_CHECKOUT"]), owner_uid=int(os.environ["FACTORY_INTAKE_OWNER_UID"]),
                fetch=read_main, read_git=read_git, trusted=trusted, clock=clock,
            )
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
    raise SystemExit(main())
