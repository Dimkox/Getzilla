from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import uuid

import httpx

from .acceptance import DECISIONS
from .settings import read_token_file


MAX_BODY_BYTES = 1_048_576


def _load(path: str) -> dict:
    raw = sys.stdin.buffer.read(MAX_BODY_BYTES + 1) if path == "-" else Path(path).read_bytes()
    if len(raw) > MAX_BODY_BYTES:
        raise SystemExit("input exceeds 1 MiB")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise SystemExit("JSON object required")
    return value


def _publish_product(args, native, publish):
    """Run the native half in this process as the task owner; the server publishes the root."""
    from .contracts import _closed
    from .product_delivery import publish_product_workflow
    from .product_intake import MAX_SOURCE_BYTES, normalize_product_intent

    request, observation = _load(args.file), _load(args.observation)
    _closed(request, {"bundle", "context", "snapshot", "expected_cut", "expected_state", "event_id", "m0_authority"})
    _closed(observation, {"document_id", "version", "facts", "requirements", "hard_bindings"})

    def observe(_root):
        # The original bytes come from the source file, not from the request that claims to contain them.
        with args.source.open("rb") as stream:
            raw = stream.read(MAX_SOURCE_BYTES + 1)
        if len(raw) > MAX_SOURCE_BYTES:
            raise ValueError("source_bundle_limit")
        document = {"id": observation["document_id"], "version": observation["version"],
                    "content": raw.decode("utf-8"), "sha256": hashlib.sha256(raw).hexdigest()}
        return {"documents": [document],
                **{name: observation[name] for name in ("facts", "requirements", "hard_bindings")}}

    return publish_product_workflow(
        native, args.repository, args.task_id,
        normalize_product_intent(request["bundle"], request["context"]), request["snapshot"],
        target=args.target, observe_sources=observe, expected_cut=request["expected_cut"],
        expected_state=request["expected_state"], event_id=request["event_id"],
        publish_root=lambda graph, authority: publish(
            {"graph_digest": graph, "authority_digest": authority, "m0_authority": request["m0_authority"]}),
    )["publication"]


def main(argv: list[str] | None = None, *, worker_process=None, native_product=None) -> int:
    parser = argparse.ArgumentParser(prog="getzilla-factory")
    parser.add_argument("--socket", default="/run/getzilla-factory/control.sock")
    parser.add_argument("--token-file")
    sub = parser.add_subparsers(dest="command", required=True)
    local = sub.add_parser('run-local', help='run one explicit local TaskPacket in a separate worktree')
    local.add_argument('--packet', required=True)
    local.add_argument('--prompt-file', required=True)
    local.add_argument('--repository', required=True, type=Path)
    local.add_argument('--runtime', required=True, type=Path)
    local.add_argument('--writer-command', required=True, help='JSON argv array for the explicitly selected client')
    local.add_argument('--check-command', action='append', required=True, help='JSON argv array; repeat for each check')
    sub.add_parser("run-worker", help="run the trusted local Factory consumer in the foreground")
    sub.add_parser("health")
    intake = sub.add_parser("intake")
    intake.add_argument("file")
    sub.add_parser("workflow-bindings", help="read the current workflow intake bindings as the worker")
    publish = sub.add_parser("publish-workflow", help="publish the native workflow under an admitted product root")
    publish.add_argument("task_id")
    publish.add_argument("file", help="graph digest, authority digest, and the M0 authority of the nodes: an observation or an installed exception, as JSON")
    product_workflow = sub.add_parser(
        "publish-product", help="record a product intent, compile its task graph and publish it under an admitted root",
    )
    product_workflow.add_argument("task_id", help="the admitted product root task")
    product_workflow.add_argument("file", help="closed JSON with bundle, context, snapshot, expected_cut, "
                                  "expected_state, event_id and the m0_authority of the nodes")
    product_workflow.add_argument("--repository", required=True)
    product_workflow.add_argument("--target", required=True, help="delivery target of this environment")
    product_workflow.add_argument("--source", required=True, type=Path, help="original requirements document")
    product_workflow.add_argument("--observation", required=True, help="independent JSON inventory of that document: "
                                  "document_id, version, facts, requirements and hard_bindings")
    show = sub.add_parser("show")
    show.add_argument("task_id")
    listing = sub.add_parser("list")
    listing.add_argument("repository_id")
    runs = sub.add_parser("runs")
    runs.add_argument("task_id")
    runs.add_argument("--limit", type=int, default=100)
    runs.add_argument("--cursor")
    events = sub.add_parser("events")
    events.add_argument("task_id")
    events.add_argument("--limit", type=int, default=100)
    events.add_argument("--cursor", type=int)
    report = sub.add_parser("product-report", help="read the product's task and attempt projection")
    report.add_argument("task_id")
    report.add_argument("--mission-attempts", action="store_true")
    report.add_argument("--attempt-details", action="store_true", help="include observed root attempt details")
    report.add_argument("--phase-timing", action="store_true", help="include root lifecycle and recovery timing")
    report.add_argument("--provider-usage", action="store_true", help="include observed mission provider usage")
    cancel = sub.add_parser("cancel")
    cancel.add_argument("task_id")
    cancel.add_argument("reason")
    claim = sub.add_parser("claim")
    claim.add_argument("role", choices=("reader", "writer"))
    claim.add_argument("repository", nargs="+")
    claim.add_argument("--lease-seconds", type=int, default=30)
    heartbeat = sub.add_parser("heartbeat")
    heartbeat.add_argument("grant_file")
    transition = sub.add_parser("transition")
    transition.add_argument("grant_file")
    transition.add_argument(
        "target", choices=("analyzing", "implementing", "verifying", "reviewing")
    )
    product = sub.add_parser("product-transition")
    product.add_argument("file", help="Closed lifecycle command JSON for POST /v1/product-transitions")
    product.add_argument("--idempotency-key", required=True)
    proposal = sub.add_parser("proposal")
    proposal.add_argument("grant_file")
    proposal.add_argument("outcome")
    reserve = sub.add_parser("reserve-budget")
    reserve.add_argument("grant_file")
    reserve.add_argument("cost_usd_micros", type=int)
    reserve.add_argument("token_units", type=int)
    reserve.add_argument("wall_seconds", type=int)
    reserve.add_argument("reason_digest")
    usage = sub.add_parser("observe-usage")
    usage.add_argument("grant_file")
    usage.add_argument("provider_call_id")
    usage.add_argument("price_table_digest")
    usage.add_argument("cost_usd_micros", type=int)
    usage.add_argument("token_units", type=int)
    usage.add_argument("output_bytes", type=int)
    kill = sub.add_parser("kill")
    kill.add_argument("scope_key")
    kill.add_argument("reason")
    unkill = sub.add_parser("unkill")
    unkill.add_argument("scope_key")
    unkill.add_argument("reason")
    accept = sub.add_parser("accept-node", help="accept one workflow node through the semantic path")
    accept.add_argument("task_id")
    accept.add_argument("--coordinator-token-file", required=True)
    accept.add_argument("--validator-token-file", required=True)
    accept.add_argument("--adjudicator-token-file", required=True)
    accept.add_argument("--validator-id", required=True, help="identifier of the validator actor")
    accept.add_argument("--note-file", required=True, help="what the person saw in the result")
    accept.add_argument("--decision", choices=DECISIONS, default="pass")
    reconcile = sub.add_parser("reconcile")
    reconcile.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    if args.command == 'run-local':
        if sys.platform != 'linux':
            parser.error('run-local currently supports Linux')
        from .execution_contracts import TaskPacketV1
        from .local_writer import LocalWriter
        def command(value):
            parsed = json.loads(value)
            if not isinstance(parsed, list) or not parsed or any(not isinstance(item, str) or not item for item in parsed):
                parser.error('commands must be nonempty JSON arrays of strings')
            return tuple(parsed)
        packet = TaskPacketV1.from_dict(_load(args.packet))
        prompt = Path(args.prompt_file).read_text(encoding='utf-8')
        runner = LocalWriter(args.repository, args.runtime, command(args.writer_command),
                             tuple(command(value) for value in args.check_command))
        result = runner.run(packet, prompt)
        print(json.dumps({'status': result.status, 'qualification': 'review_required',
                          'packet_digest': result.packet_digest, 'input_head_sha': result.input_head_sha,
                          'result_head_sha': result.result_head_sha, 'patch': str(result.patch),
                          'report': str(result.report), 'workspace': str(result.workspace)}, sort_keys=True))
        return 0 if result.status == 'checks_passed' else 1
    if args.command == "run-worker":
        from .settings import SettingsError
        from .worker import WorkerProcess, run_worker_foreground
        if worker_process is None:
            # The regular worker: composed from the environment under operator custody, or refused.
            from .launcher import LauncherError, worker_from_environment
            try:
                worker_process = worker_from_environment()
            except (LauncherError, SettingsError) as exc:
                parser.error(f"run-worker requires trusted worker composition from the environment: {exc}")
        if not isinstance(worker_process, WorkerProcess):
            parser.error("run-worker requires trusted worker composition")
        return run_worker_foreground(worker_process)
    if args.command == "accept-node":
        from .acceptance import AcceptanceError, ROLES, accept_node, completed_result
        tokens = {role: read_token_file(Path(getattr(args, f"{role}_token_file"))) for role in ROLES}
        with httpx.Client(transport=httpx.HTTPTransport(uds=args.socket), base_url="http://factory.local",
                          timeout=30.0) as client:
            def call(role, method, path, body, step):
                headers = {"Authorization": f"Bearer {tokens[role]}",
                           "X-Correlation-ID": "acceptance-" + args.task_id[:8]}
                if method == "POST":
                    headers["Idempotency-Key"] = str(uuid.uuid5(key_namespace, step))
                response = client.request(method, path, json=body, headers=headers)
                if not response.is_success:
                    raise AcceptanceError(f"{role} {path}: {response.status_code} {response.text[:300]}")
                return response.json()
            try:
                results = call("coordinator", "GET", f"/v1/tasks/{args.task_id}/results", None, "results")
                result = completed_result(results)
                key_namespace = uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"https://factory.local/acceptance/{args.task_id}/{result['workspace_result_digest']}/{args.decision}",
                )
                outcome = accept_node(
                    call, task_id=args.task_id, results=[result],
                    note=Path(args.note_file).read_text(encoding="utf-8"), validator_id=args.validator_id,
                    decision=args.decision)
            except AcceptanceError as exc:
                print(f"accept-node: {exc}", file=sys.stderr)
                return 2
        print(json.dumps(outcome, sort_keys=True, separators=(",", ":")))
        return 0 if outcome["decision"] == "pass" else 1
    if args.command == "publish-product" and native_product is None:
        parser.error("publish-product requires the native task composition; use scripts/getzilla_product_publish.py")
    if args.token_file is None:
        parser.error('--token-file is required for Factory service commands')
    token = read_token_file(Path(args.token_file))
    correlation = str(uuid.uuid4())
    key = str(uuid.uuid4())
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": key, "X-Correlation-ID": correlation}
    transport = httpx.HTTPTransport(uds=args.socket)
    with httpx.Client(transport=transport, base_url="http://factory.local", timeout=5.0) as client:
        if args.command == "health":
            response = client.get("/health/ready")
        elif args.command == "intake":
            body = _load(args.file)
            headers["Idempotency-Key"] = body.get("request_id", key)
            response = client.post("/v1/tasks", headers=headers, json=body)
        elif args.command == "workflow-bindings":
            response = client.post("/v2/workflow/intake-bindings", headers=headers, json={})
        elif args.command == "publish-workflow":
            response = client.post(f"/v2/workflow/{args.task_id}/publish", headers=headers, json=_load(args.file))
        elif args.command == "publish-product":
            try:
                response = _publish_product(args, native_product, lambda body: client.post(
                    f"/v2/workflow/{args.task_id}/publish", headers=headers, json=body))
            except (ValueError, KeyError, TypeError, OSError) as exc:
                print(f"publish-product: {exc}", file=sys.stderr)
                return 2
        elif args.command == "show":
            response = client.get(f"/v1/tasks/{args.task_id}", headers=headers)
        elif args.command == "list":
            response = client.get("/v1/tasks", headers=headers, params={"repository_id": args.repository_id})
        elif args.command == "runs":
            params = {"limit": args.limit}
            if args.cursor is not None:
                params["cursor"] = args.cursor
            response = client.get(f"/v1/tasks/{args.task_id}/runs", headers=headers, params=params)
        elif args.command == "events":
            params = {"limit": args.limit}
            if args.cursor is not None:
                params["cursor"] = args.cursor
            response = client.get(f"/v1/tasks/{args.task_id}/events", headers=headers, params=params)
        elif args.command == "product-report":
            params = {"mission_attempts": args.mission_attempts}
            for option in ("attempt_details", "phase_timing", "provider_usage"):
                if getattr(args, option):
                    params[option] = True
            response = client.get(f"/v1/tasks/{args.task_id}/product-report", headers=headers, params=params)
        elif args.command == "cancel":
            response = client.post(f"/v1/tasks/{args.task_id}/cancel", headers=headers, json={"reason": args.reason})
        elif args.command == "claim":
            response = client.post(
                "/v1/claims",
                headers=headers,
                json={
                    "role": args.role,
                    "repositories": args.repository,
                    "lease_seconds": args.lease_seconds,
                },
            )
        elif args.command == "heartbeat":
            response = client.post("/v1/heartbeats", headers=headers, json=_load(args.grant_file))
        elif args.command == "transition":
            response = client.post(
                "/v1/transitions",
                headers=headers,
                json={"grant": _load(args.grant_file), "target": args.target},
            )
        elif args.command == "product-transition":
            headers["Idempotency-Key"] = args.idempotency_key
            response = client.post("/v1/product-transitions", headers=headers, json=_load(args.file))
        elif args.command == "proposal":
            response = client.post(
                "/v1/proposals", headers=headers, json={"grant": _load(args.grant_file), "outcome": args.outcome}
            )
        elif args.command == "reserve-budget":
            response = client.post(
                "/v1/budget-reservations",
                headers=headers,
                json={
                    "grant": _load(args.grant_file),
                    "cost_usd_micros": args.cost_usd_micros,
                    "token_units": args.token_units,
                    "wall_seconds": args.wall_seconds,
                    "reason_digest": args.reason_digest,
                },
            )
        elif args.command == "observe-usage":
            response = client.post(
                "/v1/usage-observations",
                headers=headers,
                json={
                    "grant": _load(args.grant_file),
                    "provider_call_id": args.provider_call_id,
                    "price_table_digest": args.price_table_digest,
                    "cost_usd_micros": args.cost_usd_micros,
                    "token_units": args.token_units,
                    "output_bytes": args.output_bytes,
                },
            )
        elif args.command in {"kill", "unkill"}:
            response = client.post(
                "/v1/kill-switches",
                headers=headers,
                json={"scope_key": args.scope_key, "enabled": args.command == "kill", "reason": args.reason},
            )
        else:
            response = client.post("/v1/reconcile", headers=headers, json={"limit": args.limit})
    print(json.dumps(response.json(), sort_keys=True, separators=(",", ":")))
    return 0 if response.is_success else 1


if __name__ == "__main__":
    raise SystemExit(main())
