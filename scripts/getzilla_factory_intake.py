#!/usr/bin/env python3
"""Run one owner-labelled GitHub scan from the installed Factory release."""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from threading import Event

import httpx

from getzilla_factory.github_intake import GitHubIssuePoller, GitHubPollResult
from getzilla_factory.github_intake_context import HEADS_URL, MAX_ANSWER_BYTES, REPOSITORY, RepositoryIntakeContextSource
from getzilla_factory.github_intake_preparer import installed_actor_resolver, run
from getzilla_factory.service import FactoryService
from getzilla_factory.settings import FactorySettings
from getzilla_factory.store import PostgresFactoryStore


def trusted():
    """Use the installed release. The input clone is data only."""
    from getzilla.architecture_fitness import architecture_evidence
    from getzilla.governance import build_governance_handoff, load_governance

    return architecture_evidence, build_governance_handoff, load_governance


def read_main(client, url):
    if url != HEADS_URL:
        raise ValueError("unexpected GitHub reference")
    with client.stream("GET", HEADS_URL) as response:
        if response.status_code != 200 or response.headers.get("content-encoding", "identity").lower() != "identity":
            raise ValueError("main reference unavailable")
        body = bytearray()
        for part in response.iter_bytes(chunk_size=8192):
            if len(body) + len(part) > MAX_ANSWER_BYTES:
                raise ValueError("main reference too large")
            body.extend(part)
    return bytes(body)


def utcnow():
    return datetime.now(timezone.utc)


def main(*, transport=None, clock=utcnow):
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
        settings = FactorySettings.from_environment()
        actors = settings.actors_file
        resolve = installed_actor_resolver(actors, actors.parent / "tokens/operator.token")
        service = FactoryService(PostgresFactoryStore(settings.database_url))
        with (
            httpx.Client(headers={"Accept-Encoding": "identity"}, trust_env=False, follow_redirects=False,
                         timeout=10.0, transport=transport) as client,
            GitHubIssuePoller(REPOSITORY, admission_state=Path(os.environ["FACTORY_INTAKE_LEDGER"]),
                              transport=transport) as poller,
        ):
            source = RepositoryIntakeContextSource(
                Path(os.environ["FACTORY_INTAKE_CHECKOUT"]), owner_uid=int(os.environ["FACTORY_INTAKE_OWNER_UID"]),
                fetch=lambda url: read_main(client, url), trusted=trusted, clock=clock,
            )
            run(service, poller, resolve_actor=resolve, source=source, observe=observe, clock=clock,
                stop=stop, interval_seconds=1)
    except Exception:
        # Never log a driver exception, connection string, credential path or GitHub body.
        print(json.dumps({"error": "factory_intake_unavailable"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 1 if result["rejected"] else 0


if __name__ == "__main__":
    # Run with the release venv and -IB. Never import from the input checkout.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".getzilla"))
    raise SystemExit(main())
