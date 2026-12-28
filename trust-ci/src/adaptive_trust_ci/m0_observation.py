"""Verified M0 authority observations for Factory intake.

An observation row may only be written once the check-run evidence itself
confirms that the configured Trust CI GitHub App concluded ``success`` on the
exact commit under the deployed policy-epoch name. The write surface is one
INSERT-only statement against factory.m0_authority_observations through the
INSERT-only m0_observer role (trust-ci/ops/m0_observer_role.sql); nothing here
updates, deletes or reads existing observations.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime
from typing import Any, Callable, Mapping

from .models import canonical_json, require_repository, require_sha, utc_now
from .policy import Policy

# factory.m0_authority_observations only accepts rows whose check_name carries
# the deployed policy epoch in this exact shape (005_security_accounting_commands.sql).
OBSERVATION_CHECK_NAME_RE = re.compile(r'^adaptive-trust-ci/verified@[0-9a-f]{12}$')
MAX_EVIDENCE_BYTES = 1_000_000

# A conflict (same evidence_digest, or the same observed_at/check_name/exact_head_sha
# triple) keeps the existing row, so retries stay idempotent.
INSERT_OBSERVATION_SQL = """
            INSERT INTO factory.m0_authority_observations (
                observation_id, observed_at, check_name, exact_head_sha,
                issuer, evidence_digest, repository_id, policy_digest, revoked_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NULL)
            ON CONFLICT DO NOTHING
            """


class ObservationError(RuntimeError):
    pass


def response_digest(raw: bytes) -> str:
    """Digest of the exact HTTP response body received from the GitHub API."""
    return hashlib.sha256(raw).hexdigest()


def canonical_response_digest(response: Mapping[str, Any]) -> str:
    """Digest for an already decoded response; canonical JSON keeps it stable."""
    return hashlib.sha256(canonical_json(dict(response))).hexdigest()


def verified_check_run(response: Any, *, check_name: str, head_sha: str, app_id: int) -> dict[str, Any]:
    """Return the configured App's successful policy-epoch run for this exact SHA.

    Everything an operator could forge offline is re-checked here against the
    API response itself: the owning App id, the check name, the head SHA and
    the conclusion.
    """
    if not isinstance(response, Mapping):
        raise ObservationError('check-run response is not a JSON object')
    runs = response.get('check_runs')
    if not isinstance(runs, list):
        raise ObservationError('check-run response has no check_runs list')
    owned = []
    for run in runs:
        if not isinstance(run, Mapping) or run.get('name') != check_name:
            continue
        app = run.get('app')
        if not isinstance(app, Mapping):
            continue
        identifier = app.get('id')
        if isinstance(identifier, bool) or not isinstance(identifier, int) or identifier != app_id:
            continue
        owned.append(run)
    if not owned:
        raise ObservationError('the configured Trust CI App published no policy-epoch check run for this SHA')
    if len(owned) > 1:
        raise ObservationError('multiple policy-epoch check runs from the configured App are ambiguous')
    run = owned[0]
    if run.get('head_sha') != head_sha:
        raise ObservationError('check run head_sha does not match the observed commit')
    conclusion = run.get('conclusion')
    if conclusion != 'success':
        raise ObservationError(f'check run conclusion is {conclusion!r}, not success')
    return dict(run)


def build_observation_row(
    *,
    repository: str,
    head_sha: str,
    issuer: str,
    policy: Policy,
    evidence_bytes: bytes,
    observed_at: datetime | None = None,
) -> tuple[dict[str, Any], str]:
    try:
        repository_id = require_repository(repository)
    except ValueError as exc:
        raise ObservationError(f'repository: {exc}') from exc
    if repository_id != repository or len(repository_id.encode('utf-8')) > 128:
        raise ObservationError('repository must be an exact owner/name of at most 128 bytes')
    try:
        exact_head_sha = require_sha(head_sha, 'head-sha')
    except ValueError as exc:
        raise ObservationError(str(exc)) from exc
    if len(evidence_bytes) > MAX_EVIDENCE_BYTES:
        raise ObservationError(f'evidence exceeds {MAX_EVIDENCE_BYTES} bytes')
    issuer = issuer.strip()
    if not issuer or len(issuer) > 256:
        raise ObservationError('issuer must be 1..256 characters')
    if observed_at is not None and observed_at > utc_now():
        # Intake refuses a negative observation age, so a future timestamp
        # could never satisfy the contract.
        raise ObservationError('observed_at is in the future')
    check_name = policy.check_name
    if OBSERVATION_CHECK_NAME_RE.fullmatch(check_name) is None:
        raise ObservationError(
            f'deployed policy check name {check_name!r} is not accepted by factory.m0_authority_observations'
        )
    if re.fullmatch(r'[0-9a-f]{64}', policy.digest) is None or not check_name.endswith('@' + policy.digest[:12]):
        raise ObservationError('the full policy digest must match the check name epoch')
    if not policy.allows_repository(repository_id):
        raise ObservationError('repository is outside the deployed policy')
    row = {
        'observation_id': str(uuid.uuid4()),
        'observed_at': utc_now() if observed_at is None else observed_at,
        'check_name': check_name,
        'exact_head_sha': exact_head_sha,
        'issuer': issuer,
        'evidence_digest': hashlib.sha256(evidence_bytes).hexdigest(),
        'repository_id': repository_id,
        'policy_digest': policy.digest,
    }
    return row, policy.digest


def insert_observation(database_url: str, row: Mapping[str, Any]) -> bool:
    """Append one observation through the INSERT-only m0_observer role; True when new."""
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError('psycopg is required to record M0 observations') from exc
    parameters = (
        row['observation_id'],
        row['observed_at'],
        row['check_name'],
        row['exact_head_sha'],
        row['issuer'],
        row['evidence_digest'],
        row['repository_id'],
        row['policy_digest'],
    )
    with psycopg.connect(database_url, autocommit=True) as connection, connection.cursor() as cursor:
        cursor.execute(INSERT_OBSERVATION_SQL, parameters)
        return cursor.rowcount == 1


def build_worker_recorder(settings: Any) -> Callable[..., dict[str, Any]]:
    """Recorder the worker calls with the App's own completion response.

    Enabled only when TRUST_CI_M0_DATABASE_URL is configured. The evidence is
    the completion response the worker itself received from the GitHub API, so
    operator-supplied bytes can never create an observation.
    """
    database_url = settings.m0_database_url
    app_id = settings.github_app_id
    worker_id = settings.worker_id

    def recorder(*, job, policy, response) -> dict[str, Any]:
        # PATCH returns one run. Adapt only the verifier input so the
        # evidence digest still covers the worker's original response.
        verification_response = response
        if isinstance(response, Mapping) and 'check_runs' not in response:
            verification_response = {'check_runs': [response]}
        run = verified_check_run(
            verification_response,
            check_name=policy.check_name,
            head_sha=require_sha(job.head_sha, 'job head_sha'),
            app_id=app_id,
        )
        row, policy_digest = build_observation_row(
            repository=job.repository,
            head_sha=job.head_sha,
            issuer=f'trust-ci-worker/{worker_id}',
            policy=policy,
            evidence_bytes=canonical_json(dict(response)),
            observed_at=None,
        )
        recorded = insert_observation(database_url, row)
        report = {
            'recorded': recorded,
            'check_run_id': run.get('id'),
            'check_name': policy.check_name,
            'policy_digest': policy_digest,
            'head_sha': job.head_sha,
        }
        print(f'M0 observation: {report}')
        return report

    return recorder
