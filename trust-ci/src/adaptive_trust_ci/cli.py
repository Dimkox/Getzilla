from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
from contextlib import closing, nullcontext
from datetime import datetime
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='adaptive-trust-ci')
    sub = parser.add_subparsers(dest='command', required=True)

    api = sub.add_parser('api', help='Run the webhook and approval API')
    api.add_argument('--host', default='127.0.0.1')
    api.add_argument('--port', type=int, default=8080)

    worker = sub.add_parser('worker', help='Run a durable Trust CI worker')
    worker.add_argument('--once', action='store_true')
    for command in (api, worker):
        command.add_argument('--enable-public', action='store_true', help='Explicitly select default-off canonical public mode')
        command.add_argument('--public-config', type=Path)

    public_init = sub.add_parser('public-journal-init', help='Explicitly initialize or extend a public journal without erasing prior records')
    public_init.add_argument('--public-config', required=True, type=Path)

    public_prepare = sub.add_parser('public-prepare', help='Protected producer workflow: prepare unsigned qualified inputs for its actual run')
    public_prepare.add_argument('--public-config', required=True, type=Path)
    public_prepare.add_argument('--pr', required=True, type=int)

    public_preflight = sub.add_parser('public-preflight', help='Measure the delegated Linux producer profile without keys, transport or scanning')
    public_preflight.add_argument('--public-config', required=True, type=Path)

    sub.add_parser('migrate', help='Apply pending checksum-locked PostgreSQL migrations')
    sub.add_parser('migration-status', help='Report applied and pending migrations')
    sub.add_parser('policy-digest', help='Print the authoritative policy digest')
    sub.add_parser('doctor', help='Validate policy, database and role-specific files')

    observation = sub.add_parser(
        'record-observation',
        help='Record one M0 authority observation row for Factory intake',
    )
    observation.add_argument('--repository', required=True)
    observation.add_argument('--head-sha', required=True)
    observation.add_argument(
        '--issuer', required=True, help='Identity recording the observation, for example the operator account'
    )
    observation.add_argument(
        '--evidence', required=True, type=Path,
        help='Evidence file (for example the saved check-run response); its SHA-256 digest is stored as evidence_digest',
    )
    observation.add_argument('--policy', type=Path, help='Deployed policy file; defaults to TRUST_CI_POLICY_PATH')
    observation.add_argument('--observed-at', help='ISO-8601 observation time with timezone; defaults to now')

    holdout = sub.add_parser('holdout-digest', help='Print deterministic digest of a trusted holdout directory')
    holdout.add_argument('--path', required=True, type=Path)

    keygen = sub.add_parser('keygen', help='Generate an Ed25519 key pair')
    keygen.add_argument('--private', required=True, type=Path)
    keygen.add_argument('--public', required=True, type=Path)

    trust_store = sub.add_parser('trust-store-validate', help='Validate key lifecycle, revocation and scopes')
    trust_store.add_argument('--trust-store', required=True, type=Path)

    approval = sub.add_parser('approval-create', help='Create a human-signed exact-SHA approval')
    approval.add_argument('--private-key', required=True, type=Path)
    approval.add_argument('--policy', required=True, type=Path)
    approval.add_argument('--actor', required=True)
    approval.add_argument('--repository', required=True)
    approval.add_argument('--pr-number', required=True, type=int)
    approval.add_argument('--base-sha', required=True)
    approval.add_argument('--head-sha', required=True)
    approval.add_argument('--scope', required=True)
    approval.add_argument('--reason', required=True)
    approval.add_argument('--ttl', type=int, default=900, help='Approval lifetime in seconds')
    approval.add_argument('--output', required=True, type=Path)

    verify = sub.add_parser('approval-verify', help='Verify an approval envelope offline')
    verify.add_argument('--approval', required=True, type=Path)
    verify.add_argument('--trust-store', required=True, type=Path)
    verify.add_argument('--policy', required=True, type=Path)
    verify.add_argument('--repository', required=True)
    verify.add_argument('--pr-number', required=True, type=int)
    verify.add_argument('--base-sha', required=True)
    verify.add_argument('--head-sha', required=True)

    submit = sub.add_parser('approval-submit', help='Submit a signed approval to the API')
    submit.add_argument('--approval', required=True, type=Path)
    submit.add_argument('--url', required=True, help='Base URL, for example https://ci.example.com')

    attest = sub.add_parser('attestation-verify', help='Verify a signed CI attestation offline')
    attest.add_argument('--attestation', required=True, type=Path)
    attest.add_argument('--public-key', required=True, type=Path)

    protect = sub.add_parser('branch-protect', help='Bind required exact-SHA status to a GitHub App')
    protect.add_argument('--repository', required=True)
    protect.add_argument('--branch', default='main')
    protect.add_argument('--required-reviews', type=int, default=0)
    protect.add_argument('--context', help='Exact policy-epoch check name; defaults to policy.check_name')
    protect.add_argument('--policy', type=Path)
    protect.add_argument('--app-id', type=int)

    backup = sub.add_parser('backup-create', help='Create an integrity-checked custom-format PostgreSQL backup')
    backup.add_argument('--output-dir', type=Path)
    backup.add_argument('--database-label', required=True)

    backup_verify = sub.add_parser('backup-verify', help='Verify backup size and SHA-256 manifest')
    backup_verify.add_argument('--dump', required=True, type=Path)
    backup_verify.add_argument('--manifest', required=True, type=Path)

    backup_prune = sub.add_parser('backup-prune', help='Delete only verified backups outside retention policy')
    backup_prune.add_argument('--directory', type=Path)
    backup_prune.add_argument('--keep-last', type=int, default=14)
    backup_prune.add_argument('--max-age-days', type=int, default=30)

    restore = sub.add_parser('restore-drill', help='Restore a backup into an explicitly disposable database')
    restore.add_argument('--dump', required=True, type=Path)
    restore.add_argument('--manifest', required=True, type=Path)
    restore.add_argument('--confirm-disposable', action='store_true')

    kill = sub.add_parser('kill-switch', help='Manage the server-side emergency stop')
    kill.add_argument('action', choices=['on', 'off', 'status'])

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == 'api':
        import uvicorn

        from .api import create_app
        from .settings import ApiSettings

        if args.enable_public or args.public_config is not None:
            from .settings import PublicApiSettings
            from .public_runtime import load_ingress
            if not args.enable_public or args.public_config is None:
                raise ValueError('public mode requires --enable-public and --public-config')
            settings = PublicApiSettings.load()
            ingress = load_ingress(args.public_config, settings.webhook_secret.encode())
            app = create_app(settings, public_enabled=True, public_ingress=ingress)
        else:
            app = create_app(ApiSettings.load())
        uvicorn.run(app, host=args.host, port=args.port, access_log=True)
        return 0

    if args.command == 'worker':
        from .settings import WorkerSettings
        from .worker import Worker, install_signal_handlers

        if args.enable_public or args.public_config is not None:
            if not args.enable_public or args.public_config is None:
                raise ValueError('public mode requires --enable-public and --public-config')
            lifetime = nullcontext(Worker.build_public(args.public_config))
        else:
            lifetime = closing(Worker.build(WorkerSettings.load()))
        with lifetime as worker:
            install_signal_handlers(worker)
            return worker.run(once=args.once)

    if args.command == 'public-preflight':
        import time
        from .public_runtime import load_config
        from .public_process import ProducerEnvelope
        config = load_config(args.public_config, enabled=True)
        with ProducerEnvelope(config.producer['cgroup_root'], time.monotonic() + 5) as envelope:
            pass
        print(json.dumps({'kind': 'local-producer-profile', 'empty_confirmed': envelope.empty_confirmed, 'external_eligible': False}))
        return 0

    if args.command == 'public-prepare':
        from .public_producer import prepare_workflow
        prepare_workflow(args.public_config, args.pr)
        return 0

    if args.command == 'public-journal-init':
        from .public_runtime import initialize_journal
        initialize_journal(args.public_config)
        return 0

    if args.command == 'migrate':
        from .migrations import PostgresMigrator
        from .settings import CommonSettings

        settings = CommonSettings.load()
        plan = PostgresMigrator(settings.database_url).apply()
        print(json.dumps({'status': 'schema-applied', **plan.to_dict()}, ensure_ascii=False, indent=2))
        return 0

    if args.command == 'migration-status':
        from .migrations import PostgresMigrator
        from .settings import CommonSettings

        settings = CommonSettings.load()
        plan = PostgresMigrator(settings.database_url).status()
        print(json.dumps(plan.to_dict(), ensure_ascii=False, indent=2))
        return 1 if plan.pending else 0

    if args.command == 'policy-digest':
        from .policy import Policy
        from .settings import CommonSettings

        settings = CommonSettings.load()
        print(Policy.load(settings.policy_path).digest)
        return 0

    if args.command == 'holdout-digest':
        from .holdout import bundle_digest

        print(bundle_digest(args.path))
        return 0

    if args.command == 'doctor':
        return _doctor()

    if args.command == 'record-observation':
        from .models import parse_datetime, utc_now

        database_url = os.environ.get('TRUST_CI_M0_DATABASE_URL', '').strip()
        if not database_url:
            raise SystemExit('TRUST_CI_M0_DATABASE_URL is required only for this administration command')
        policy_path = args.policy or _required_path_env('TRUST_CI_POLICY_PATH')
        try:
            observed_at = None if args.observed_at is None else parse_datetime(args.observed_at)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        row, policy_digest = _build_observation_row(
            repository=args.repository,
            head_sha=args.head_sha,
            issuer=args.issuer,
            policy_path=policy_path,
            evidence_bytes=_read_evidence(args.evidence),
            observed_at=observed_at,
        )
        recorded = _insert_observation(database_url, row)
        print(json.dumps(
            {
                'recorded': recorded,
                'repository': args.repository,
                'policy_digest': policy_digest,
                'check_name': row['check_name'],
                'exact_head_sha': row['exact_head_sha'],
                'evidence_digest': row['evidence_digest'],
                'observed_at': row['observed_at'].isoformat(),
                'evidence_path': str(args.evidence),
            },
            ensure_ascii=False,
            indent=2,
        ))
        return 0

    if args.command == 'keygen':
        from .signing import Signer

        signer = Signer.generate()
        signer.write_keypair(args.private, args.public)
        print(json.dumps({'key_id': signer.key_id, 'private': str(args.private), 'public': str(args.public)}))
        return 0

    if args.command == 'trust-store-validate':
        from .models import utc_now
        from .signing import TrustStore

        report = TrustStore.load(args.trust_store).report(utc_now())
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1 if not any(item['status'] == 'active' for item in report['keys']) else 0

    if args.command == 'approval-create':
        from .models import ApprovalPayload
        from .policy import Policy
        from .signing import Signer, sign_approval

        policy = Policy.load(args.policy)
        if args.scope not in policy.approval_scopes:
            raise SystemExit(f'scope is not configured by policy: {args.scope}')
        if args.ttl > policy.max_approval_ttl_seconds:
            raise SystemExit('requested TTL exceeds policy')
        signer = Signer.from_private_file(args.private_key)
        payload = ApprovalPayload.new(
            actor=args.actor,
            key_id=signer.key_id,
            repository=args.repository,
            pr_number=args.pr_number,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            policy_digest=policy.digest,
            scope=args.scope,
            reason=args.reason,
            ttl_seconds=args.ttl,
        )
        envelope = sign_approval(payload, signer)
        _write_new_json(args.output, envelope.to_dict(), mode=0o600)
        print(json.dumps({'approval_id': payload.approval_id, 'key_id': signer.key_id, 'output': str(args.output)}))
        return 0

    if args.command == 'approval-verify':
        from .models import ApprovalEnvelope, utc_now
        from .policy import Policy
        from .signing import TrustStore, verify_approval

        policy = Policy.load(args.policy)
        envelope = ApprovalEnvelope.from_dict(_read_json(args.approval))
        verified = verify_approval(
            envelope,
            TrustStore.load(args.trust_store),
            expected_repository=args.repository,
            expected_pr_number=args.pr_number,
            expected_base_sha=args.base_sha,
            expected_head_sha=args.head_sha,
            expected_policy_digest=policy.digest,
            now=utc_now(),
            max_ttl_seconds=policy.max_approval_ttl_seconds,
        )
        print(json.dumps(verified.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.command == 'approval-submit':
        from .http_response import request_bytes

        payload = args.approval.read_bytes()
        request = urllib.request.Request(
            args.url.rstrip('/') + '/approvals',
            data=payload,
            method='POST',
            headers={'Content-Type': 'application/json', 'User-Agent': 'adaptive-trust-ci-human/2.1.0'},
        )
        try:
            status, response_body = request_bytes(request)
            if 200 <= status < 300:
                sys.stdout.buffer.write(response_body)
                sys.stdout.write('\n')
            else:
                sys.stderr.buffer.write(response_body)
                return 1
        except OSError as exc:
            print(f'approval request failed: {exc}', file=sys.stderr)
            return 1
        return 0

    if args.command == 'attestation-verify':
        from .models import AttestationEnvelope
        from .signing import verify_attestation

        envelope = AttestationEnvelope.from_dict(_read_json(args.attestation))
        verified = verify_attestation(envelope, args.public_key.read_bytes())
        print(json.dumps(verified.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.command == 'branch-protect':
        from .github import GitHubClient
        from .policy import PolicyCatalog, PolicyError

        policy_path = args.policy or _required_path_env('TRUST_CI_POLICY_PATH')
        if not policy_path.is_file():
            raise SystemExit('--policy or TRUST_CI_POLICY_PATH must name the deployed policy')
        try:
            policy = PolicyCatalog.load(policy_path).resolve_repository(args.repository)
        except PolicyError as exc:
            raise SystemExit(f'deployed policy does not cover {args.repository}: {exc}') from exc
        check_name = args.context or policy.check_name
        app_id = args.app_id or _required_int_env('TRUST_CI_GITHUB_APP_ID')
        admin_token = os.environ.get('TRUST_CI_GITHUB_ADMIN_TOKEN', '').strip()
        if not admin_token:
            raise SystemExit('TRUST_CI_GITHUB_ADMIN_TOKEN is required only for this administration command')
        result = GitHubClient(token=admin_token).configure_branch_protection(
            args.repository,
            args.branch,
            check_name=check_name,
            app_id=app_id,
            required_reviews=args.required_reviews,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    if args.command == 'backup-create':
        from .backup import create_backup
        from .settings import CommonSettings

        settings = CommonSettings.load()
        output_dir = args.output_dir.resolve() if args.output_dir else _required_path_env('TRUST_CI_BACKUP_DIR')
        result = create_backup(
            settings.database_url,
            output_dir,
            database_label=args.database_label,
        )
        print(
            json.dumps(
                {
                    'dump_path': str(result.dump_path),
                    'manifest_path': str(result.manifest_path),
                    'sha256': result.sha256,
                    'size_bytes': result.size_bytes,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.command == 'backup-verify':
        from .backup import verify_backup

        print(json.dumps(verify_backup(args.dump, args.manifest), ensure_ascii=False, indent=2))
        return 0

    if args.command == 'backup-prune':
        from .backup import prune_backups

        directory = args.directory.resolve() if args.directory else _required_path_env('TRUST_CI_BACKUP_DIR')
        report = prune_backups(
            directory,
            keep_last=args.keep_last,
            max_age_days=args.max_age_days,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.command == 'restore-drill':
        from .backup import restore_drill

        target = os.environ.get('TRUST_CI_RESTORE_DATABASE_URL', '').strip()
        if not target:
            raise SystemExit('TRUST_CI_RESTORE_DATABASE_URL is required for a disposable restore target')
        report = restore_drill(
            target,
            args.dump,
            args.manifest,
            confirm_disposable=args.confirm_disposable,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.command == 'kill-switch':
        from .models import utc_now
        from .settings import CommonSettings

        settings = CommonSettings.load()
        path = settings.kill_switch_path
        if args.action == 'status':
            print('on' if path.exists() else 'off')
            return 0
        if args.action == 'on':
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_text(f'stopped_at={utc_now().isoformat()}\n', encoding='utf-8')
                os.chmod(path, 0o600)
            print('on')
            return 0
        path.unlink(missing_ok=True)
        print('off')
        return 0

    raise AssertionError(args.command)


def _doctor() -> int:
    from .github_app import generate_app_jwt
    from .holdout import verify_bundle
    from .migrations import PostgresMigrator
    from .models import utc_now
    from .policy import Policy
    from .settings import ApiSettings, CommonSettings, WorkerSettings
    from .signing import Signer, TrustStore
    from .store import PostgresStore

    role = os.environ.get('TRUST_CI_ROLE', 'all').strip().lower()
    common = CommonSettings.load()
    policy = Policy.load(common.policy_path)
    checks: list[dict[str, str]] = [
        {'name': 'policy', 'status': 'pass', 'detail': policy.digest},
        {'name': 'required-check', 'status': 'pass', 'detail': policy.check_name},
        {'name': 'kill-switch', 'status': 'warn' if common.stopped else 'pass', 'detail': str(common.kill_switch_path)},
    ]
    try:
        actual_holdout = verify_bundle(policy.holdout.path, policy.holdout.digest)
        checks.append({'name': 'holdout', 'status': 'pass', 'detail': actual_holdout})
    except Exception as exc:
        checks.append({'name': 'holdout', 'status': 'fail', 'detail': str(exc)})
    try:
        PostgresStore(common.database_url).ping()
        checks.append({'name': 'postgres', 'status': 'pass', 'detail': 'reachable'})
        migrations = PostgresMigrator(common.database_url).status()
        checks.append(
            {
                'name': 'migrations',
                'status': 'fail' if migrations.pending else 'pass',
                'detail': f'applied={len(migrations.applied)} pending={len(migrations.pending)}',
            }
        )
    except Exception as exc:
        checks.append({'name': 'postgres', 'status': 'fail', 'detail': str(exc)})
    if role in {'all', 'api'}:
        api = ApiSettings.load()
        trust_store = TrustStore.load(api.trust_store_path)
        report = trust_store.report(utc_now())
        active_keys = sum(1 for item in report['keys'] if item['status'] == 'active')
        checks.append(
            {
                'name': 'trust-store',
                'status': 'pass' if active_keys else 'fail',
                'detail': f'{api.trust_store_path}; active_keys={active_keys}',
            }
        )
    if role in {'all', 'worker'}:
        worker = WorkerSettings.load()
        signer = Signer.from_private_file(worker.ci_signing_key_path)
        checks.append({'name': 'ci-signer', 'status': 'pass', 'detail': signer.key_id})
        checks.append(
            {
                'name': 'runner-image',
                'status': 'pass' if worker.runner_image == policy.sandbox.image else 'fail',
                'detail': worker.runner_image,
            }
        )
        try:
            generate_app_jwt(worker.github_app_id, worker.github_app_private_key_path.read_bytes(), now=utc_now())
            checks.append({'name': 'github-app-key', 'status': 'pass', 'detail': str(worker.github_app_id)})
        except Exception as exc:
            checks.append({'name': 'github-app-key', 'status': 'fail', 'detail': str(exc)})
        runtime = policy.sandbox.runtime
        found = any((Path(directory) / runtime).is_file() for directory in os.environ.get('PATH', '').split(os.pathsep))
        checks.append({'name': 'sandbox-runtime', 'status': 'pass' if found else 'fail', 'detail': runtime})
    print(json.dumps({'checks': checks}, ensure_ascii=False, indent=2))
    return 1 if any(item['status'] == 'fail' for item in checks) else 0


# factory.m0_authority_observations only accepts rows whose check_name carries the
# deployed policy epoch in this exact shape (005_security_accounting_commands.sql).
_OBSERVATION_CHECK_NAME_RE = re.compile(r'^adaptive-trust-ci/verified@[0-9a-f]{12}$')
_MAX_EVIDENCE_BYTES = 1_000_000

# One conflict-safe INSERT is the entire write surface: the command never updates,
# deletes or reads existing observations. A conflict (same evidence_digest, or the
# same observed_at/check_name/exact_head_sha triple) keeps the existing row.
_INSERT_OBSERVATION_SQL = """
            INSERT INTO factory.m0_authority_observations (
                observation_id, observed_at, check_name, exact_head_sha,
                issuer, evidence_digest, revoked_at
            ) VALUES (%s, %s, %s, %s, %s, %s, NULL)
            ON CONFLICT DO NOTHING
            """


def _read_evidence(path: Path) -> bytes:
    try:
        if path.stat().st_size > _MAX_EVIDENCE_BYTES:
            raise SystemExit(f'evidence file exceeds {_MAX_EVIDENCE_BYTES} bytes: {path}')
        return path.read_bytes()
    except OSError as exc:
        raise SystemExit(f'cannot read evidence file {path}: {exc}') from exc


def _build_observation_row(
    *,
    repository: str,
    head_sha: str,
    issuer: str,
    policy_path: Path,
    evidence_bytes: bytes,
    observed_at: datetime | None,
) -> tuple[dict, str]:
    from .models import require_repository, require_sha, utc_now
    from .policy import PolicyCatalog, PolicyError

    try:
        require_repository(repository)
    except ValueError as exc:
        raise SystemExit(f'repository: {exc}') from exc
    try:
        exact_head_sha = require_sha(head_sha, 'head-sha')
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if len(evidence_bytes) > _MAX_EVIDENCE_BYTES:
        raise SystemExit(f'evidence exceeds {_MAX_EVIDENCE_BYTES} bytes')
    issuer = issuer.strip()
    if not issuer or len(issuer) > 256:
        raise SystemExit('issuer must be 1..256 characters')
    if observed_at is not None and observed_at > utc_now():
        # Intake refuses a negative observation age, so a future timestamp could
        # never satisfy the contract.
        raise SystemExit('observed_at is in the future')
    try:
        profile = PolicyCatalog.load(policy_path).resolve_repository(repository)
    except PolicyError as exc:
        raise SystemExit(f'deployed policy does not cover {repository}: {exc}') from exc
    check_name = profile.check_name
    if _OBSERVATION_CHECK_NAME_RE.fullmatch(check_name) is None:
        raise SystemExit(
            f'deployed policy check name {check_name!r} is not accepted by factory.m0_authority_observations'
        )
    row = {
        'observation_id': str(uuid.uuid4()),
        'observed_at': utc_now() if observed_at is None else observed_at,
        'check_name': check_name,
        'exact_head_sha': exact_head_sha,
        'issuer': issuer,
        'evidence_digest': hashlib.sha256(evidence_bytes).hexdigest(),
    }
    return row, profile.digest


def _insert_observation(database_url: str, row: dict) -> bool:
    """Append one observation through the INSERT-only m0_observer role; True when the row is new."""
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
    )
    with psycopg.connect(database_url, autocommit=True) as connection, connection.cursor() as cursor:
        cursor.execute(_INSERT_OBSERVATION_SQL, parameters)
        return cursor.rowcount == 1


def _required_int_env(name: str) -> int:
    raw = os.environ.get(name, '').strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise SystemExit(f'{name} must be a positive integer') from exc
    if value <= 0:
        raise SystemExit(f'{name} must be a positive integer')
    return value


def _required_path_env(name: str) -> Path:
    raw = os.environ.get(name, '').strip()
    if not raw:
        raise SystemExit(f'{name} is required')
    return Path(raw).expanduser().resolve()


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f'cannot read JSON file {path}: {exc}') from exc
    if not isinstance(data, dict):
        raise SystemExit(f'JSON root must be an object: {path}')
    return data


def _write_new_json(path: Path, data: dict, *, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        descriptor = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise SystemExit(f'refusing to overwrite existing file: {path}') from exc
    with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())


if __name__ == '__main__':
    raise SystemExit(main())
