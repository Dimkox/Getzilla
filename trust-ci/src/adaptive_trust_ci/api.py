from __future__ import annotations

import hmac
from contextlib import asynccontextmanager
from typing import Any, Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse

from .metrics import collect_metrics, render_prometheus
from .models import ApprovalEnvelope, AttestationEnvelope, Job, parse_datetime, utc_now
from .operator_policy_file import OperatorPolicyFile
from .policy import Policy, PolicyCatalog, PolicyError, live_repository, read_operator_catalog
from .settings import ApiSettings
from .signing import ApprovalError, TrustStore, verify_approval
from .store import PostgresStore, ReplayError, Store
from .webhooks import WebhookError, parse_pull_request_event, verify_webhook_signature


def create_app(
    settings: ApiSettings,
    *,
    store: Store | None = None,
    policy: Policy | PolicyCatalog | None = None,
    trust_store: TrustStore | None = None,
    public_ingress=None,
    public_enabled: bool = False,
) -> FastAPI:
    if public_enabled is True:
        from .public_runtime import PublicIngress
        if type(public_ingress) is not PublicIngress:
            raise ValueError('canonical public ingress required; no legacy fallback')
        return _public_app(settings, public_ingress)
    if public_ingress is not None:
        raise ValueError('public mode requires explicit enable')
    if policy is None:
        active_catalog = PolicyCatalog.load(settings.common.policy_path)
    elif isinstance(policy, Policy):
        active_catalog = PolicyCatalog.from_policy(policy)
    else:
        active_catalog = policy
    repository = live_repository(active_catalog) if policy is None else None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if repository is None:
            yield {}
            return
        with OperatorPolicyFile.open(settings.common.policy_path) as source:
            app.state.policy = read_operator_catalog(source, repository)
            yield {'operator_source': source}

    def current_catalog(request: Request) -> PolicyCatalog:
        if repository is None:
            return active_catalog
        try:
            source = getattr(request.state, 'operator_source', None)
            if type(source) is not OperatorPolicyFile:
                raise PolicyError('operator source lifespan unavailable')
            return read_operator_catalog(source, repository)
        except (OSError, ValueError, TypeError, OverflowError, RecursionError) as exc:
            raise HTTPException(status_code=503, detail='operator policy unavailable') from exc

    active_store = store or PostgresStore(settings.common.database_url)
    if trust_store is None:
        TrustStore.load(settings.trust_store_path)

        def current_trust_store() -> TrustStore:
            return TrustStore.load(settings.trust_store_path)
    else:
        fixed_trust_store = trust_store

        def current_trust_store() -> TrustStore:
            return fixed_trust_store

    authorize_read = _bearer_authorizer(settings.read_token)

    app = FastAPI(
        title='Adaptive Trust CI',
        lifespan=lifespan,
        version='2.1.0',
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.policy = active_catalog if repository is None else None
    app.state.store = active_store

    @app.get('/health/live')
    def live() -> dict[str, Any]:
        return {'status': 'live', 'stopped': settings.common.stopped}

    @app.get('/health/ready')
    def ready(request: Request) -> dict[str, Any]:
        if settings.common.stopped:
            raise HTTPException(status_code=503, detail='global kill switch is active')
        active_catalog = current_catalog(request)
        try:
            active_store.ping()
            report = current_trust_store().report(utc_now())
            active_keys = sum(1 for item in report['keys'] if item['status'] == 'active')
            if active_keys == 0:
                raise RuntimeError('trust store has no active approval keys')
        except Exception as exc:
            raise HTTPException(status_code=503, detail='durable state or trust store is unavailable') from exc
        health = {
            'status': 'ready',
            'status_context': active_catalog.status_context,
            'active_approval_keys': active_keys,
            'status_publisher': 'worker-github-app',
        }
        if active_catalog.mode == 'legacy':
            health['policy_digest'] = active_catalog.digest
        else:
            health.update({
                'catalog_digest': active_catalog.digest,
                'policy_mode': active_catalog.mode,
                'profile_count': active_catalog.profile_count,
            })
        return health

    @app.post('/webhooks/github')
    async def github_webhook(
        request: Request,
        x_hub_signature_256: str | None = Header(default=None),
        x_github_event: str | None = Header(default=None),
    ) -> dict[str, Any]:
        body = await request.body()
        try:
            verify_webhook_signature(settings.webhook_secret, body, x_hub_signature_256)
            event = parse_pull_request_event(x_github_event, body)
        except WebhookError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        if event is None:
            return {'accepted': False, 'reason': 'ignored-event'}
        job_request = event.request
        try:
            selected = current_catalog(request).resolve_repository(job_request.repository)
        except PolicyError:
            raise HTTPException(status_code=403, detail='repository is not allowed by server policy')
        if event.closed:
            count = active_store.cancel_pr(job_request.repository, job_request.pr_number, now=utc_now())
            return {'accepted': True, 'cancelled_jobs': count}
        if settings.common.stopped:
            raise HTTPException(status_code=503, detail='global kill switch is active')
        job, created = active_store.enqueue(
            job_request,
            selected.digest,
            selected.max_attempts,
            now=utc_now(),
        )
        return {
            'accepted': True,
            'created': created,
            'job_id': job.job_id,
            'status': job.status,
            'status_publisher': 'worker-github-app',
        }

    @app.post('/approvals')
    async def submit_approval(request: Request) -> dict[str, Any]:
        if settings.common.stopped:
            raise HTTPException(status_code=503, detail='global kill switch is active')
        try:
            data = await request.json()
            envelope = ApprovalEnvelope.from_dict(data)
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail='malformed approval envelope') from exc
        payload = envelope.payload
        active_catalog = current_catalog(request)
        job = active_store.get_job_for_sha(payload.repository, payload.head_sha)
        if job is None:
            raise HTTPException(status_code=404, detail='no Trust CI job exists for this exact SHA')
        try:
            bound_policy = active_catalog.resolve_bound(job.repository, job.policy_digest)
            if payload.scope not in bound_policy.approval_scopes:
                raise HTTPException(status_code=400, detail='approval scope is not configured by server policy')
            verified = verify_approval(
                envelope,
                current_trust_store(),
                expected_repository=job.repository,
                expected_pr_number=job.pr_number,
                expected_base_sha=job.base_sha,
                expected_head_sha=job.head_sha,
                expected_policy_digest=job.policy_digest,
                now=utc_now(),
                max_ttl_seconds=bound_policy.max_approval_ttl_seconds,
            )
            active_store.record_approval(verified, envelope, now=utc_now())
        except ApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except PolicyError as exc:
            raise HTTPException(status_code=409, detail='job policy binding is not active') from exc
        requeued = active_store.requeue_for_approval(job.repository, job.head_sha, now=utc_now())
        return {
            'accepted': True,
            'approval_id': verified.approval_id,
            'scope': verified.scope,
            'requeued_jobs': requeued,
            'status_publisher': 'worker-github-app',
        }

    def read_job(job_id: str) -> Job:
        try:
            return active_store.get_job(job_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail='job not found') from exc

    def release_attestation(request: Request, job: Job, envelope: AttestationEnvelope | None) -> dict[str, Any]:
        if envelope is None:
            raise HTTPException(status_code=404, detail='attestation not found')
        data = envelope.to_dict()
        payload = envelope.payload
        if job.status not in {'passed', 'failed'} or job.status != payload.status or (
            payload.job_id, payload.repository, payload.pr_number, payload.base_sha, payload.head_sha,
            payload.policy_digest,
        ) != (job.job_id, job.repository, job.pr_number, job.base_sha, job.head_sha, job.policy_digest):
            raise HTTPException(status_code=404, detail='attestation not released')
        if job.result.get('attestation') != data:
            raise HTTPException(status_code=404, detail='attestation not released')
        if 'operator_review_grants' not in job.result:
            return data
        try:
            if repository is None:
                raise PolicyError('operator source unavailable')
            policy = current_catalog(request).resolve_bound(job.repository, job.policy_digest)
            operator_scopes = policy.required_scopes(
                payload.changed_files, authority_source='operator-standing-delegation-v2')
            now = utc_now()
            grants = policy.review_grants(job, operator_scopes, payload.key_id, now)
            saved = job.result['operator_review_grants']
            if not grants or not isinstance(saved, list) or len(saved) != len(grants):
                raise PolicyError('operator result binding unavailable')
            for recorded, current in zip(saved, grants, strict=True):
                if (not isinstance(recorded, dict) or recorded.keys() != current.keys()
                        or any(recorded[key] != current[key] for key in current if key not in {'issued_at', 'expires_at'})
                        or not parse_datetime(recorded['issued_at']) <= now < parse_datetime(recorded['expires_at'])
                        <= parse_datetime(current['expires_at'])):
                    raise PolicyError('operator result binding changed')
            human_scopes = policy.required_scopes(payload.changed_files, authority_source='human-signed-v1')
            if not human_scopes.issubset(payload.approved_scopes):
                raise PolicyError('attestation lacks required signed scopes')
        except (ValueError, TypeError, OverflowError) as exc:
            raise HTTPException(status_code=404, detail='attestation not released') from exc
        return data

    @app.get('/jobs/{job_id}', dependencies=[Depends(authorize_read)])
    def get_job(job_id: str, request: Request) -> dict[str, Any]:
        job = read_job(job_id)
        data = job.to_dict()
        data['result'] = _public_result(data.get('result'))
        claimed = data['result'].pop('attestation', None)
        if job.status == 'passed' or (job.status == 'failed' and claimed is not None):
            data['result']['attestation'] = release_attestation(request, job, active_store.get_attestation(job_id))
        return data

    @app.get('/attestations/{job_id}', dependencies=[Depends(authorize_read)])
    def get_attestation(job_id: str, request: Request) -> dict[str, Any]:
        return release_attestation(request, read_job(job_id), active_store.get_attestation(job_id))

    @app.get('/metrics', dependencies=[Depends(authorize_read)], response_class=PlainTextResponse)
    def metrics(request: Request) -> PlainTextResponse:
        active_catalog = current_catalog(request)
        snapshot = collect_metrics(
            active_store,
            now=utc_now(),
            stopped=settings.common.stopped,
            policy_digest=active_catalog.digest,
            check_name=f'{active_catalog.status_context}@{active_catalog.digest[:12]}',
        )
        return PlainTextResponse(
            render_prometheus(snapshot),
            media_type='text/plain; version=0.0.4; charset=utf-8',
        )

    return app


def _bearer_authorizer(expected_token: str) -> Callable[..., None]:
    expected = f'Bearer {expected_token}'

    def authorize(authorization: str | None = Header(default=None)) -> None:
        supplied = authorization or ''
        if not hmac.compare_digest(supplied, expected):
            raise HTTPException(
                status_code=401,
                detail='valid read bearer token required',
                headers={'WWW-Authenticate': 'Bearer'},
            )

    return authorize


def _public_result(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    public: dict[str, Any] = {}
    for key in (
        'expected_policy_digest',
        'job_policy_digest',
        'changed_files',
        'required_scopes',
        'missing_scopes',
        'infrastructure_error',
        'replayed',
        'attestation',
    ):
        if key in value:
            public[key] = value[key]
    commands = value.get('commands')
    if isinstance(commands, list):
        public['commands'] = [
            {
                key: item[key]
                for key in ('name', 'status', 'exit_code', 'duration_seconds', 'output_sha256')
                if isinstance(item, dict) and key in item
            }
            for item in commands
            if isinstance(item, dict)
        ]
    return public


async def public_webhook(settings, ingress, request, signature, event, delivery):
    """Existing API's explicit public-mode adapter; no legacy job fallback."""
    from .public_runtime import receive_webhook
    if settings.stopped:
        raise HTTPException(status_code=503, detail='global kill switch is active')
    try:
        return await receive_webhook(ingress, request, signature, event, delivery)
    except ValueError as exc:
        code = str(exc)
        status = (401 if code == 'public-webhook-authentication-refused' else
                  413 if code == 'public-webhook-body-bound' else
                  403 if code == 'public-webhook-repository-mismatch' else 400)
        raise HTTPException(status_code=status, detail='public wakeup refused') from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=408, detail='public wakeup deadline') from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail='public durable wakeup unavailable') from exc


def _public_app(settings, ingress):
    app = FastAPI(title='Adaptive Trust CI', version='2.1.0', docs_url=None, redoc_url=None, openapi_url=None)
    app.state.public_ingress = ingress

    @app.get('/health/live')
    def live_public():
        return {'status': 'live', 'mode': 'public', 'stopped': settings.stopped}

    @app.get('/health/ready')
    def ready_public():
        if settings.stopped:
            raise HTTPException(status_code=503, detail='global kill switch is active')
        try:
            ingress.queue.ready()
        except Exception as exc:
            raise HTTPException(status_code=503, detail='public journal unavailable') from exc
        return {'status': 'public-ingress-ready', 'admission': 'not-a-publication-or-merge-verdict'}

    @app.post('/webhooks/github')
    async def github_public(request: Request, x_hub_signature_256: str | None = Header(default=None),
                            x_github_event: str | None = Header(default=None),
                            x_github_delivery: str | None = Header(default=None)):
        return await public_webhook(settings, ingress, request, x_hub_signature_256, x_github_event, x_github_delivery)

    @app.get('/public/jobs/{job_id}', dependencies=[Depends(_bearer_authorizer(settings.read_token))])
    def public_job(job_id: str):
        try:
            return ingress.queue.get(job_id)
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=404, detail='public wakeup not found') from exc

    return app
