# Getzilla Factory M4-M8 control/evaluation and L5 landing runtime

## Run one local coding task

`run-local` executes an explicitly selected client in a new detached Git worktree,
feeds it the existing TaskPacket and the full task prompt on stdin, runs the
specified checks, and retains the patch, local commit, logs and JSON result.
The original checkout stays untouched. A repeated identical run returns its
saved result instead of invoking the client again.

```sh
getzilla-factory run-local \
  --packet packet.json --prompt-file task.txt \
  --repository /absolute/project --runtime /absolute/private/task-runs \
  --writer-command '["codex","exec","--oss","--local-provider","ollama","--sandbox","workspace-write","-"]' \
  --check-command '["python3","-m","unittest","discover"]'
```

Use an already configured local model and a trusted client command. The command
gets a fresh private HOME and does not inherit provider credentials. No Factory
server or GitHub App is needed for this explicit local launch. Commands are argv
arrays, not shell scripts. `result.json` records actual exit codes; failed checks
or edits outside packet paths cannot return `checks_passed`.

This command does not acquire a service lease, promote an adapter, finalize a
Factory claim, or publish changes. A Git worktree separates checkouts; the chosen
client must provide any required OS sandbox. Successful checks leave the result
at `review_required`, ready for independent review rather than automatic merge.

## 2.1.0 source-candidate contours

BB contracts, the model-rotator registry, VibeVM store, FPF snapshot, and Linux setup manager are source-only and default-off. Setup requires explicit opt-in and offline inputs; U4/macOS, live qualification, service activation, provider execution, deployment, and production authority are excluded.

The source includes `getzilla-landing-submit`, a durable command for text and safe DOCX with ordered Qwen → Grok → OpenAI → Claude → OpenRouter failover. It submits at most once per backend, advances only after proven pre-send unavailability or an eligible confirmed provider failure, and reconciles ambiguous delivery through the same child job. Hosts need the new capability/attempt API; installed Qwen/Grok revisions still provide single-provider operation. The three added providers and full chain remain unqualified for live inference. See the [operator guide](../engineering/runbooks/l5-provider-failover.md) and [example config](runtime/landing-failover.example.json).

Observed 2026-09-15: Qwen primary (`qwen-intl` / `qwen-plus`) `adaptive-l5.service` at `5f6f6ce` and Grok secondary `adaptive-l5-grok.service` at `61a05da` are installed and active/enabled. Both have authenticated artifact-generation evidence; Grok reached `artifact_ready` in 29.852 s with `live_url=null`. Source configuration still defaults to live execution off. See the [dated runtime observation](../engineering/runbooks/l5-runtime-observation-2026-09-15.md); full external pilot acceptance, M8 qualification and general M9 acceptance remain unproven.

The assembled L5 source adds offline snapshot/restore and inactive installation templates to the dedicated Unix host, bounded Qwen/Grok runtime and exact-authority publication wrapper. HTTP evidence emits v2; native and fixture evidence retain v1, and retained readers accept both. The sealed source is `fde60e040167c10975b00d11f578c4da6763069a` / `21817e70e079b772e1f3114a80dfc0320d1ada91` with 22 publishable files; renderer writes are limited to `index.html` and `content.css`. Rollback after v2 records exist requires a compatible reader or a consistent pre-v2 snapshot. See the [runtime handoff](../engineering/runbooks/l5-production-runtime.md) and [publication runbook](../engineering/runbooks/l5-filesystem-publication.md).


The M4-M8 portion of this nested Python package is a local control plane; the separately composed installed L5 host uses SQLite. It validates immutable M1/M2/M3/M0-bound intake, stores operational truth in an isolated PostgreSQL `factory` schema, schedules work with database leases and monotonic fences, enforces 20 global readers / 10 readers per repository / one writer, bounds retries and budgets, retains hash-chained audit, and performs restart-safe reconciliation.

The M4 control plane does not itself execute repository commands or acquire provider/Trust CI credentials. Default-off L5 composition stays unavailable; explicitly enabled L5 composition can send approved input to its selected provider and run bounded local Git rendering. Separate filesystem publication requires its exact operational grant. This source delivery does not activate a service or publish a site. `ready_for_human` remains M4's positive terminal state. M5 adds immutable execution packets/manifests, closed provider-neutral protocols and APIs, offline ineligible adapters, trusted proposal/workspace boundaries, atomic terminal finalization, and bounded factual recovery. Shipped execution remains disabled by default.

Current status is bounded by the [root current-state summary](../README.md), [program roadmap](../DARK_FACTORY_ROADMAP.md), and milestone change packages. This M4-M8 source was delivered to `main` by PR #22 and published in `v2.0.13`; the checked head was `b5eba759c309a92f92f4d4003d025795c7f8a1f9` and the merge was `8599d45f4f28285381b05a53feb3059de92eb2a8`. Repository delivery does not authorize deployment, live-provider action, persistent database mutation, M8 activation, or production acceptance.

Published `v2.0.14` introduced the separate L5 store and four authenticated local operations. The assembled source advances the exact source and current deploy inventory to 22 files while retaining historical 19/20-member layouts. Default-off composition can persist unavailable operation in SQLite; explicitly enabled HTTP composition normalizes, renders, evaluates and seals candidates. The landing API publication port still returns `live_url` null. A separate owner-controlled filesystem publication operation is available through its own versioned request/result protocol; `getzilla-landing-state` supplies offline same-path backup/restore, and `runtime/` contains an installer and default-off service/config templates; the installed instances are recorded separately above.

## Local disposable verification

Use a freshly created disposable PostgreSQL 17 database only. The reconciler uses PostgreSQL 17 `transaction_timeout` together with decreasing statement timeouts to bound one complete page. Never reuse a Trust CI/shared/production URL or inspect an existing `.env`.

```bash
python3 -m venv .venv
.venv/bin/pip install -e .
FACTORY_TEST_DATABASE_URL='postgresql://factory_test:replace@127.0.0.1:5432/factory_test' \
  .venv/bin/python -m unittest tests.test_postgres_integration -v
```

From the repository root, `python3 factory/tests/run_disposable_exit.py` runs the bound preflight, Factory suite and actual restart probe in its own disposable container. Its standalone `PASS` line appears only after the checks, virtual environment cleanup and container removal all succeed. The virtual environment and container finalizers run independently. A primary failure remains the original exception for callers of `main()`, with safe outcome notes for both finalizers. Cleanup failure after successful checks raises a cleanup error and produces no `PASS`.

The command-line boundary reports the primary phase, exception type, exit code, signal or timeout where applicable, plus each cleanup outcome and a validated full container ID when available. It omits exception messages, command arguments, passwords and database URLs. Exit codes are `0` for complete success, `1` for ordinary or cleanup failure, `124` for a primary subprocess timeout and `130` for `KeyboardInterrupt`. A cleanup timeout does not replace a primary failure or turn successful checks into a primary timeout.

Container removal still requires the exact ID, random name, image and nonce to match. Failed creation or binding never permits deletion by name. An inspect error, changed identity or failed removal is unconfirmed cleanup, not proof of absence. There is no automatic retry or broad cleanup fallback; inspect ownership before any manual retry. Docker cleanup retains its 10-second inspect and 30-second removal limits. The default command, suite and outer-verifier budgets remain 300, 720 and 900 seconds.

This outcome repair is partial progress on #168. Cooperative cancellation across the runner and outer verifier remains a separate integration obligation. SIGTERM, forced process termination, SIGKILL and host failure do not have a new cleanup guarantee. Unit controls do not establish live Docker deletion, descendant termination, volume cleanup or the required real 100-cycle resource measurements.

The migration runner uses a factory-only advisory lock and immutable packaged checksums. M4 migrations `001`-`013` remain unchanged. M5 migration `014` adds execution packets, manifests, stages and proposals; `015` adds canonical proposal, attestation and result persistence plus trusted finalization; `016` removes only superseded provisional constraints in the same migrator transaction; and `017` adds PostgreSQL-17 recovery jobs, claims, outcomes and fixed execution metrics. Recovery and migration paths do not fabricate proposals, results, snapshots or attestations. M6 begins at `018`. Migration `023` here is its first installable lineage; databases made from the preserved non-release monolithic v1.5 preview are unsupported and recreate-only.

The published M4 repair supports only a fresh PostgreSQL 17 database bootstrapped directly through schema `013` for the M4-only rollout boundary. Release publication did not authorize a persistent rollout, so there is no supported deployed schema-`013` upgrade population and this repair does not add a migration. A database created from an older candidate is unsupported as an operational target: preserve or restore it only into a separately named comparison database, keep it killed, and provision a fresh schema-`013` operational database. Readiness fails closed when legacy terminal accounting has unresolved evidence without an explicit quarantine marker. M5 migrations `014` through `017` and M6 migration `018` remain additive; any future persistent-data repair requires a separately reviewed, dependency-coordinated forward migration. Never down-migrate or delete evidence.

## Run the continuous worker

A trusted Factory launcher can pass `worker_factory` to `getzilla_factory.server.main`. The launcher supplies a PostgreSQL `worker_store` with its native workflow adapter, the execution registry and brokers. It composes a `WorkerProcess` from the Factory service that startup provides. The worker and its recovery runner must share that service's store. This invocation runs the worker in the foreground without opening a second control socket. Use a separate server invocation for HTTP.

The local `run-worker` command accepts a worker supplied by a trusted Python launcher through `worker_process`. It refuses to start without that composition. Worker identity and provider selection come from the launcher. The command accepts no model or credential options. SIGINT and SIGTERM request shutdown.

## Prepare a Factory issue

Create an issue in `Dimkox/Getzilla` as `Dimkox`. Apply the `factory` label
as the same account after the last edit. Keep the issue open. Use the format
of [#857](https://github.com/Dimkox/Getzilla/issues/857).

- Give each acceptance criterion an ID such as `AC-001` under `## AC`.
  Use up to 64 IDs. The worker keeps one copy of the complete specification.
  Intake checks the prompt and scope limits before recording an issue.
- Under `## FILES`, list one existing regular text file per line. Include
  the test file. Keep the list within the packet size and file limits.
- Under `## RED` and `## GREEN`, give one `python3 -m unittest` command
  with a dotted test selector. You can prefix it with `PYTHONPATH=factory/src`.
  Put the command in backticks if the section also includes instructions.
  The worker uses literal arguments. Shell syntax and extra options fail.

The worker runs the candidate `test_*.py` files against the original
implementation. RED must report an assertion failure. It then restores
the candidate and requires the named regression and GREEN suite to pass.
Checks run in a read-only sandbox without the model socket.

The private ledger keeps the title, body, owner label event and exact
intake context. The v2 profile grants no files or checks. The worker binds
each prompt and file list to its accepted task and the installed base.
Legacy pins and pins for an older base prevent duplicate submissions.
Use a new issue for new scope.

The offline exporter selects completed runs for each issue. It reports
invalid results after processing other eligible runs. A database failure
stops selection and leaves the previous batch unavailable. The operator
checks the live issue and its label again before publishing `factory/<issue>-<run prefix>`.
A stale issue causes a failure after the operator processes other valid runs.
Keep the private publication journal. A reviewed entry skips only the
identical manifest. Reconcile uncertain branch, PR and review requests before retry.

## Enable hourly issue intake

Use the approved main commit for the release, the worker clone and the intake
clone. Back up the release link, units and private admission ledger.
Keep the timer disabled during installation.

1. Use `gf_deploy.sh` to install the release, units and `packet-worker` profile.
   The v2 profile leaves the previous profile and prompt intact for rollback.
   Restart the server and worker. Verify bubblewrap and the approved free model.
2. Run `gf_deploy.sh intake SHA` as root. The installer creates the
   `getzilla-intake-sync` system account without login if absent. The sync
   service fetches public main anonymously into `/var/lib/getzilla-intake-sync/clone`.
   It checks the SHA against GitHub and the release and detaches HEAD.
   The poller runs as `getzilla-factory` with the checkout mounted read-only.
   Both services hide home directories.
3. Check that the timer is disabled. The final sync step runs as root.
   It checks the owner, mode and link count of `actors.json` and stages the
   checked bytes under `/run` for systemd to load as a read-only credential.
   The staging directory is root-owned (0700). Each successful sync atomically
   replaces the previous snapshot. It stays there until replacement or reboot.
   The poller runs all commands as `getzilla-factory`.
   The poller rejects a changed configuration. The installer moves
   `/var/lib/getzilla-factory/intake/admission.sqlite` to
   `/var/lib/getzilla-factory-intake/admission.sqlite` as UID 994. On a fresh
   installation it creates the ledger once. Restore missing state from backup.
   Stop all intake processes before migration. Recover SQLite sidecars before
   retrying an interrupted migration. Keep the ledger private (0600).
4. Wait for the same worker to run for more than ten minutes. Verify the
   current `claw-lab-dev` policy in `factory_lab`. After merge, run
   `systemctl start getzilla-factory-intake.service` once. Require exit 0.
   Check the reported JSON and the task in Factory before enabling the timer.
5. Run `systemctl enable --now getzilla-factory-intake.timer`. Check the
   first hourly result and the stored task count. A submission can be a replay.

`github_reader_timeout` means the isolated public reader exceeded 15 seconds.
The reader limits DNS waits inside its sandbox. The timeout alone does not
identify which part of the read stalled. A failed branch read reports
`trusted_base_unavailable`. A verified revision mismatch reports `main_changed`.
Check the selected issue, base, admission ledger and task count before resuming.
Keep the original pin and label. A read failure gives no evidence of a model refusal.

For an approved retry of #857, first install the new base and repeat the
worker stability checks. Run `gf_deploy.sh retry-packet SHA` as root.
The command runs the ledger change as UID 994 under the scan lock.
It checks the latest generation in `factory_lab` in read-only mode.
The old base must match the pin and differ from the installed base.
It verifies a private `admission-857-*.sqlite` backup beside the ledger
before removing only the #857 row. SQLite rolls back a failed transaction.
The command exits silently on success. Use the exit status and check the
new backup under `/var/lib/getzilla-factory-intake/`.
The next scan can create one generation if all prior generations are
`needs_human`, `dead`, `cancelled` or `superseded`. Check the task history
and ledger before restoring any backup after an interrupted retry.

On failure, disable and stop the timer. Stop the intake and sync services.
Run `gf_deploy.sh intake-off SHA` before restoring the previous release.
Keep the v2 ledger and publication journal. Leave older consumers disabled
if their readers cannot handle the new records. Use a compatible release
to resume without losing duplicate protection.
Preserve the ledger, checkout and sync account for reuse. If reverting to a
release with the old ledger path, move the latest stopped database back as
UID 994 after checking that no sidecars or conflicting ledger exist.
Restore the saved units and release. Reload the system manager and verify the previous services.
Check existing work before resuming.

## Linux-only profile cutover and rollback

The first Linux-only mission is one owner-approved issue on
`Dimkox/Getzilla:l5/linux-only-20261225`. The root-owned nonsecret
`/etc/systemd/system/getzilla-packet.conf` is the only host selector. It binds the
exact approved release SHA, ref and positive issue number. Do not copy these
settings into worker, Factory or Jira environment files. A profile is not a
publication grant, and it does not change M0, CI, review or approval rules.

1. Hold an approved quiescent window. Disable and stop the system intake and
   publish-export timers, and the repository operator's `gz-publish.timer`.
   Stop any automerge or other publication schedulers and prevent manual starts.
   Verify the complete authoritative task inventory, not the sampled report.
   No task may be active, leased or queued. Reconcile all outstanding branch,
   PR, review and release operations against independent exact remote evidence;
   no ambiguous or uncertain publication may remain. The local offline
   `getzilla_factory.publish_inventory` diagnostic for each relevant profile is
   supplemental only: its `idle` and `complete` flags are never authorization.
   Preserve all main and Linux ledger, clone, ready, outbox and journal state.
2. Stop the worker and server, intake and sync, selector/export, and operator
   publisher. Verify the units are inactive. With the old release still
   current, use its `gf_deploy.sh intake-off OLD_SHA` if intake was installed;
   the old installer must remove its own exact disabled unit templates and
   overrides before the selector changes. Back up the exact old release link,
   unit files, selector and private state. Stop and retain the publisher unit
   templates until their approved replacements are installed. Hold the window
   across the remaining steps; a missing manager, running unit, enabled timer,
   old intake unit, unknown task or remote effect blocks the switch.
3. Prepare the approved Linux release and worker clone by the existing
   qualified release procedure. While all services remain stopped, use
   `gf_deploy.sh packet-worker SHA l5/linux-only-20261225 ISSUE`. The command
   checks the fixed manager states and old intake unit absence before a ref or
   mission change. It does not prove complete remote quiescence. Read back the
   exact selector. Use `gf_deploy.sh intake-linux-ledger SHA` once to provision
   the separate `/var/lib/getzilla-factory-intake/admission-linux-only-20261225.sqlite`.
   Never reinitialize a lost ledger; restore its verified backup. Then use
   `gf_deploy.sh intake SHA` to install disabled intake units. Install the
   matching reviewed publisher selector/export/operator unit templates and
   read back their exact selector dependency. While the existing user
   `gz-automerge.service` and `gz-automerge.timer` remain stopped and disabled,
   install the reviewed `factory/runtime/gz-automerge-linux-only.conf.in` as
   the operator's `gz-automerge.service.d/90-linux-mvp.conf`. Preserve the other
   drop-ins; reload the user manager and read back the exact fixed release
   venv, repository and `--drive` ExecStart. The existing timer now selects the
   single published PR, invokes normal automerge and observes local delivery.
   Do not add a timer or enable either profile's timers yet.
4. Verify source and target identity. The selected clone is
   `/var/lib/getzilla-intake-sync-linux-only-20261225/clone`. Selector ready
   and export paths are `/var/lib/getzilla-factory-publish-select-linux-only/ready.json`
   and `/var/lib/getzilla-factory-publish-linux-only/outbox`, with the operator
   journal `~/.local/state/gz-publish-linux-only`. All consumers must agree on
   the same selected ref and issue. A missing selector stops all new publisher
   units; do not remove or guess it. Start only the approved worker/server,
   verify the exact `Factory packet v2 SHA INVOCATION l5/linux-only-20261225 issue=ISSUE`
   worker status, health and required stable-worker wait. Then run one bounded
   intake and normal verified publication for that issue. Actual independent
   review and required CI remain mandatory. Enable timers only after verifying
   the intended operation. A new issue number needs a new quiescent cutover.
5. Roll back in reverse under the same authoritative quiescence conditions.
   Disable and stop timers/services, reconcile exact effects and run
   `gf_deploy.sh intake-off CURRENT_SHA` using the current release **before**
   changing it. Then use `gf_deploy.sh packet-worker-off CURRENT_SHA l5/linux-only-20261225 ISSUE`
   with the exact active issue. This removes packet worker/server drop-ins
   and atomically retains `FACTORY_PACKET_BASE_REF=main` in the root-owned
   selector for the prior main/DAG publisher. Do not delete the selector or
   any ledger/outbox/journal. Restore the approved previous release, units and
   exact clone; restore the prior automerge ExecStart by removing only the
   Linux-specific drop-in after verifying its saved identity, then reload the
   user manager and check the previous command before resuming the same timer.
   If the prior worker was the ordinary main packet worker,
   select `gf_deploy.sh packet-worker OLD_SHA main`. For a previous DAG worker,
   leave the explicit main-only selector. Main/DAG-only installations of the
   new publisher units must provision that main-only selector with
   `gf_deploy.sh packet-worker-off SHA main` before starting them. Reinstall
   compatible prior intake units if needed; verify the previous worker, scope,
   pending operations and health before resuming timers. An uncertain or
   interrupted cutover blocks all service starts until the exact state is
   reconciled. Never infer main from a missing Linux selector.

## Event-driven cycle and automatic continuation

The Linux-only profile does not wait for a timer. Three path units start the work when
its input changes, and the timers stay as a bounded fallback of sixty seconds:

- `getzilla-factory-intake.path` starts the intake service when the packet selector
  changes. `gf_deploy.sh intake SHA` installs it with the other intake units; enable it
  when the timers are enabled.
- `getzilla-factory-publish-export.path` starts the selector and the export when a
  result reference appears under the worker clone.
- `gz-publish.path` (repository operator) starts the publisher when the outbox changes.

The intake guard admits a worker younger than ten minutes after the same process passed
every identity check in three observations five seconds apart without one automatic
restart; the proof holds for the same process for two minutes, and `--check` waits up to
two minutes for a worker that starts. An older worker is admitted at once, as before.

One row of the Factory database (`factory.cycle_state`, migration 037) holds the intake and
the publication while the continuation coordinator moves the stand to a merged base commit,
and one table (`factory.cycle_events`) keeps every step as a structured event — task, run,
stage, status (`PASS`, `RETRY`, `FAIL`, `BLOCKED`), exact SHA, time, evidence reference and
reason code; see `factory/runtime/gz_continue.md`. A stage other than `idle` makes the intake
refuse without any network read; the selector and the publisher refuse from `intake_off` on,
so a finished result still leaves the stand while its base is qualified or the stand waits for
its work (the export unit has no network: its gate is the selector it requires). An absent row
is `idle`; a row that cannot be read holds everything. The readers use the runtime role of the
database (`FACTORY_DATABASE_URL`; the operator's units read it from
`~/.config/getzilla/factory-runtime.env`). The publisher marks a finished mission folder as
retired in its journal and does not read GitHub for it again.

## Local API and CLI

The supported composition command is `getzilla-factory-server`. It builds the store, service, authenticator and ASGI application, then pre-binds only an operator-owned Unix socket (default `/run/getzilla-factory/control.sock`) at mode `0660`; there is no TCP option. The socket parent must be owned by the process user and not group/world writable. Actor configuration and every referenced token file require an absolute, owner-pinned, no-follow descriptor walk and a mode-`0600` leaf; see `actors.example.json`. The service login must be a `NOINHERIT` member of `factory_runtime`: every store connection executes `SET ROLE factory_runtime`, while migrations use a separate owner connection.

Before intake, an independently verified M0 observation (or separately approved bootstrap exception) must be provisioned into the matching immutable `factory.m0_*` table by the operator boundary. Caller JSON is only a lookup key and cannot originate authority. The stored `intent_digest` continues to bind the complete normalized request, including `request_id` and the full M0 proof, and remains the opaque task packet digest consumed by later milestones. Deduplication uses a separate `adaptive-factory.work-identity/v1` digest over semantic work fields only; transport `request_id` and the entire M0 proof are excluded so a new request with refreshed equivalent authority returns the existing task. A namespaced intake command key independently makes exact request replay stable and rejects reuse of one request ID with a different full body. Budget reservation and usage observation are authenticated worker endpoints; completion is rejected until accounting is present, settled and unblocked.

All mutations require `Idempotency-Key` and `X-Correlation-ID`; intake records that correlation independently in command/audit evidence without changing full-intent, semantic-work or replay identity. Bodies are at most 1 MiB; list/reconcile pages are at most 100 and execution recovery uses a bounded two-lane page of 2-100. Authenticated `runs` and `events` reads retain the immutable M4 history model. When fully injected into a local composition, `/v1/execution/*` and additive `/v2/execution/*` expose six logical operations each; both terminal routes use the same server-owned proposal, trusted snapshot, and finalization flow. Clients cannot supply trusted snapshots or select unregistered provider profiles.

Runtime-generated OpenAPI, Swagger and ReDoc routes are disabled. [`factory-control.v1.json`](contracts/openapi/factory-control.v1.json) remains the byte-identical 17-operation M4 control contract. M5 execution v1/v2 and the six-operation [`factory-semantic.v1.json`](contracts/openapi/factory-semantic.v1.json) are reviewed separately. Every response carries `X-Correlation-ID`; omitted read correlation is generated, normalized errors retain bounded `error`, `code` and `detail`, and 401 retains `WWW-Authenticate`. Credentials, raw bodies/prompts, reasoning, native streams, unrestricted output and task IDs as metric labels are prohibited.

Configuration names are documented in `.env.example`; it contains placeholders only. For a newly created, explicitly disposable local database, load those names into the shell, start `docker compose up -d postgres`, and run `getzilla-factory-admin bootstrap-local`. That command applies checksum migrations with `FACTORY_MIGRATOR_DATABASE_URL`, creates or validates the bounded `FACTORY_RUNTIME_LOGIN`, grants only `factory_runtime`, and proves `FACTORY_DATABASE_URL` reaches readiness under the effective role; `getzilla-factory-admin migrate` is the migration-only interface. Do not point either command at a shared, external, Trust CI or production database. Source delivery does not run either command or activate a service.

## Readiness, observation and recovery

`/health/ready` checks the isolated `factory_runtime` capability and the exact latest packaged schema version (currently `23`); the artifact attestor uses a separate non-inheriting login and capability. Recovery has bounded connection, lock, statement and transaction timeouts, a 30-second monotonic coordinator budget, exact-handle idempotent cleanup, durable claim fences and work-conserving fresh/retry lanes. Cancel and supersede project cleanup transactionally; stale completion is rejected and replacement M4 work receives a higher fence. Authenticated metrics remain fixed and low-cardinality, with additive execution, terminal, recovery and cleanup families. A disposable PostgreSQL 17 probe has passed two actual restarts and confirmed zero fabricated proposal/result/attestation evidence. Migration `023` adds append-only v1.5 decision records; corrections supersede rather than mutate prior facts.

For a separately approved local rollout, follow the [M4 / 2.0.13 local rollout and recovery runbook](../engineering/runbooks/m4-v2.0.13-local-control-plane.md). Provision PostgreSQL 17 and a fresh schema-`013` operational database, preserve the distinct owner and runtime DSNs, and start killed. Check readiness/metrics including capacity/allocation, retry-limit and claimable/positive-endpoint accounting agreement; run synthetic submit/claim/reserve/observe/release/restart/reconcile twice; then clear kill. On any invariant failure, enable global kill, stop the socket process, preserve state/audit/logs, and require a reviewed dependency-coordinated forward repair before reuse.

## Live landing executors (default off)

`landing_live_executors.py` owns bounded transport; `landing_http.py` defines closed profiles and response decoding. Existing Qwen/Grok profiles retain their models and modalities. `landing_extra_providers.py` adds OpenAI `gpt-4.1-mini-2025-04-14`, native Anthropic Messages `claude-haiku-4-5-20251001`, and OpenRouter `google/gemini-3.1-flash-lite` pinned to `google-vertex/global` with internal fallback disabled. These three profiles accept text/safe DOCX. Every host remains single-provider; the separate caller owns the bounded fallback policy. Region, policy, model and accounting failures stop that chain. These profiles do not establish live provider qualification.

PDF text extraction uses packaged `pypdf==7.4.2` in a bounded child process. Scanned, encrypted or oversized inputs remain `needs_human`, without OCR. Requests have an absolute asynchronous timeout and bounded streaming. SSE requires terminal text, final factual usage and DONE; invalid identity/usage, refusal and uncertain outcomes remain explicit failures. Automated executor tests use `httpx.MockTransport`.

The pinned PDF parser security update changes the sealed provider profiles. Current callers use capability schema v4 at authenticated `GET /v5/landing-backend`. The retained `/v2/landing-backend`, `/v3/landing-backend` and `/v4/landing-backend` handlers keep their authorization checks and declared 409 response when this release cannot satisfy their frozen v1/v2/v3 profiles. They return no current profile and execute no provider. This release does not run a legacy decoder to keep those old profiles available. Regenerate caller configuration with current profile digests and upgrade caller and backend together. Submission at `/v1/landing-inputs` and attempt receipts at `/v2/landing-jobs/{job_id}/attempt` keep their protocols. The v1/v2/v3 schemas and OpenAPI documents remain unchanged for historical validation.

Grok profiles use HTTP adapter `1.1.1` and a distinct decoder identity. Valid separately reported reasoning is included in output usage; legacy completion counts that already include reasoning are preserved without double counting. Malformed counters and unexplained totals fail closed. The unchanged `max_output_tokens` limit applies to aggregate generated usage after the response arrives; it cannot prevent xAI charges already incurred for reasoning beyond the visible wire limit. Qwen profiles retain adapter `1.1.0` and existing accounting. Retained v1/v2 evidence keeps its recorded identity and usage.

The existing `getzilla-factory-server` composes durable unavailable mode when `FACTORY_LANDING_STATE_PATH` and the private runtime paths are set. Explicit `FACTORY_LANDING_LIVE_ENABLED=true`, a named provider and complete state/quarantine/source/scratch/output paths select HTTP execution. The source is validated before credentials, and the SQLite lifetime writer lock precedes quarantine recovery and credential acquisition. Source delivery does not activate the server or call a provider.

`compose_server_landing` accepts an explicit `qwen_env_file` for Qwen profiles. It must remain outside the control repository and runtime/source roots and pass private-file validation. Only `DASHSCOPE_API_KEY` is selected; the file is not executed or imported into the process environment. Explicit file errors fail closed and disabled mode does not read it. Otherwise the selected provider uses its existing environment credential loader. The dedicated host accepts the same explicit file through `--qwen-env-file`.

### Explicit local Qwen connection

The explicit synthetic probe is available when separately invoked with factory dependencies installed:

```bash
PYTHONPATH=factory/src python -m getzilla_factory.landing_live_executors \
  --profile qwen-intl --qwen-env-file "$HOME/.qwen/.env"
```

`--profile` accepts `qwen`, `qwen-intl`, `qwen-omni` and `qwen-omni-intl`; use the omni variant matching the account region of the key. A failed probe prints one closed JSON object — `state`, `reason`, plus the allowlisted `category` (one of `authentication`, `rate_limit`, `permission`, `policy`, `protocol`, `deadline`, `transport`, `accounting`, `unavailable`) and the numeric `http_status` — and never an upstream body, exception text or the key.

It sends one fixed synthetic request and prints bounded status, profile/model, digests, usage and elapsed time. It does not start a service or publish a site. This command is documentation; the source extraction and automated tests do not execute it.

## Dedicated Unix landing host

`getzilla-landing-server --config /absolute/private/landing-host.json` loads a closed private configuration and composes authenticated landing routes and health endpoints. The dedicated host returns 404 for `/metrics`; Factory task, worker and metrics operations remain outside this host. It uses SQLite and an operator-owned Unix socket, with no PostgreSQL store or project database connection. Configuration validates absolute, non-overlapping control/runtime/source roots and credential placement before composition. SQLite ownership spans application lifetime; owned resources close after startup failure and normal or exceptional shutdown.

Provider execution requires explicit `live_enabled=true` and a selected profile. Default-off operation does not acquire a provider credential. For a regional Qwen profile the optional `--qwen-env-file /absolute/private/provider.env` selects the validated key file; otherwise the existing selected-provider environment loader applies. Installation/config templates are delivered in `runtime/`; installing a concrete instance requires its own operational authority.

The mutually exclusive `--provider-env-file` option selects only the named provider's `FACTORY_LANDING_*_API_KEY` assignment from a private file. The dedicated host exposes authenticated capability discovery at `/v4/landing-backend` and attempt receipts at `/v2/landing-jobs/{job_id}/attempt`; submission responses retain their v1 protocol. SQLite migration 002 atomically retains provider observations; historical rows remain unknown. Backup accepts schema 1/2, but old binaries require a consistent pre-upgrade snapshot. See the [failover recovery guide](../engineering/runbooks/l5-provider-failover.md).

## Owner-controlled filesystem publication

`python3 scripts/getzilla_landing_publish.py --help` describes the separate prepare/apply/reconcile/status/observe interface. `prepare` persists an immutable request bound to the artifact, target, baseline and tenant/repository identity. Apply requires `--live` and an injected authority callback before configuration or state access; the supported wrapper validates the exact current route/change/Git identity and singleton action/resource grant after loading that saved request and before its inflight transition or filesystem effects. The product CLI does not import the governance package or generate its own authority.

Stages are immutable and verified before pointer activation. Ambiguous effects are recorded and reconciliation observes their state without repeating publication. Observation-only reconciliation can update local intent records without a publication grant. SQLite status uses a read-only URI that preserves special characters and does not create a missing database. This source delivery uses temporary artifacts and synthetic grants in tests; it does not publish a site or establish an HTTP origin.

## Offline recovery and installation

`getzilla-landing-state backup` uses SQLite backup under the landing/publication lifetime locks, including committed WAL pages, retained artifacts and optional publication intent. Restore verifies the saved manifest digest and recreates only absent original paths with live mode disabled. The 4 GiB total I/O cap covers verification and copy, so restore payload must fit two passes (at most 2 GiB before other constraints); predictable insufficiency is refused before new roots. Partial failures remain inactive for inspection. State restore neither replays a provider nor restores the external publication pointer. See the runtime runbook for stopped-writer and reconciliation prerequisites.

The three files in `runtime/` implement immutable-release installation with separate control and exact landing checkouts. The installer creates default-off release files; credential provisioning and systemd activation are separate operator actions. The observed installed services are described in the dated runtime record. The template selects Qwen Omni for capabilities; actual billed development cost remains unknown.

Historical observation: a separately authorized `qwen-intl` / `qwen-plus` synthetic normalization used 735 input and 117 output units in 8,598 ms on the prior source. That does not establish current-HEAD connectivity or Omni/multimodal acceptance. The user's earlier `data_inspection_failed` is an observed rejection with undetermined trigger. Mocked refusal/SSE and defensive Unicode, path, DOCX and PDF fixtures prove local handling, without identifying live moderation triggers.

## Workflow DAG admission

Migration 028 adds a read-only proof function over existing tables. It grants
Factory runtime only function execution; semantic tables stay private.
The trusted `server.build_app` composition accepts `workflow_root` and
`workflow_repository`. Install the native `getzilla` runtime on its Python import
path and bind the native session to the authenticated worker principal. Pending
or stale scope acknowledgments block admission. The adapter reads the current
native route, specification, source manifest
and stored graph. It recompiles and converges them before admission. A missing
runtime or source cannot grant a task. No runner or provider becomes eligible
through this adapter.

Use ordinary Factory intake with `source_type=api`,
`source_id=workflow:v1:<change_id>:<node_key>`. Obtain the exact current
`source_digest` from `POST /v2/workflow/intake-bindings` with `{}` before intake.
This descriptor works before any Factory task exists. Its version 1 digest binds
the graph, node and native authority, including principal and authority epoch.
A handoff cannot relabel an earlier owner's accepted result as current.
Each node uses the exact current route, canonical native specification digest,
head and AC IDs. INV/FORBID and the complete specification remain in the bound
workflow context; the v1 Factory intake still accepts AC IDs only. Repeating an
intake uses existing idempotency and generation rules. A changed graph or native authority requires
fresh intake. A source ID longer than 128 characters requires scope enrichment.

`POST /v2/workflow/ready` with `{}` returns the deterministic ready/blocked set.
With `{"node_key":"a"}`, it returns a candidate containing only node key, existing
Factory task ID and snapshot digest. Send that object as `workflow_candidate` to
the existing execution claim endpoint. The ordinary claim path excludes workflow
intents, so it cannot bypass readiness or fall back to a different queued task.
The API accepts no result status or permission decision from a caller.

Admission holds the native transition lock, graph CAS lock, existing intake
identity advisory locks, and current task row locks through lease issuance.
Current source, owner and accepted evidence are checked again at packet material
and execution start. A dependency requires a current fenced workspace result and
a persisted deterministic semantic `pass` for that exact run/packet/specification.
Imported checkboxes and terminal proposals cannot satisfy it. Existing capacity,
budget, retries, leases and stale-fence rules remain in force.

`POST /v2/workflow/context` with the current `grant` restores context version 1.
It includes the complete specification, declared decision/source documents,
AC/INV/FORBID, graph and source digests, task/intent mapping, prerequisite proof,
verification and original limits. The packet's existing `legacy_intent_digest`
resolves to the same accepted intent; the packet schema stays at v1. Context over
1 MiB or unavailable mandatory scope is blocked without truncation. The trusted
source manifest must include the node's relevant decision documents. Direct file
edits do not publish a new active graph; use the existing graph CAS write path.

### Publish a product intent

`scripts/getzilla_product_publish.py` connects a normalized product intent to the claim path above. It records the
native intake, compiles the task graph from the current source manifest, stores the graph through
the graph CAS, and publishes it under an admitted product root with `/v2/workflow/{task_id}/publish`.

```text
python3 scripts/getzilla_product_publish.py --token-file TOKEN publish-product ROOT_TASK_ID request.json \
  --repository OWNER/NAME --target TARGET \
  --source original.md --observation observation.json
```

- `request.json` contains `bundle`, `context`, `snapshot`, `expected_cut`, `expected_state`,
  `event_id` and `m0_authority`.
- `observation.json` contains a separate inventory of the original document: `document_id`, `version`,
  `facts`, `requirements` and `hard_bindings`. The command reads the document bytes from `--source`.
- Run the script of the checkout that holds the native task, in the session that owns the task
  (`GETZILLA_SESSION_ID`). The worker and the server use the same owner, checkout and `ROOT_TASK_ID`.
- Each node must cover at least one `AC-` criterion.
- After an interruption, repeat the command with the same `event_id`. It adds no intake, graph or task.
- A changed document, intake cut, stored graph or delivery target stops the command before publication.
- One root admits one graph. A later intake needs a new root task; the worker refuses the old graph.

Controlled tests exercise native compile/converge, the production claim method,
packet creation, replay, contention, cancellation and handoff. The disposable
PostgreSQL case additionally exercises actual locks, task generations and retry
fences when `FACTORY_TEST_DATABASE_URL` is supplied. These fixtures do not qualify
a live writer or a production execution profile.

### Install the native free writer profile

The native writer runs the nodes of one published graph with a `:free` model. It is for `factory_lab` only.
The release must contain the native node binding and `publish-product`.

1. Publish the product graph. Stop the packet worker, because one model proxy serves one worker.
2. Run `python -m getzilla_factory.packet_install native /absolute/task-graph.json` as the service account.
   It reads `worker-profile.json` and writes `worker-profile-native-v1.json`. It does not select the profile.
3. For the server and the worker, set `FACTORY_WORKER_PROFILE_FILE` to the new profile and
   `FACTORY_WORKFLOW_ROOT_TASK` to the product root. For the worker, set `FACTORY_WORKER_ISOLATION=bubblewrap`.

The profile grants only the files and the distinct GREEN commands of the graph. The source profile must already grant all of them.
The release must include per-node GREEN selection so each node runs its own bound command.
The installer refuses a paid model, a price that is not zero, a client command without a final `{files}`,
a graph with any command outside the source grant, and a release with a different writer template.
The worker refuses to start without bubblewrap, without a product root, or on another database.

`factory/tests/native_writer_chain_case.py` runs the chain from the intent to the completed node on a disposable
PostgreSQL. The model answer in this case is fixed. The case does not qualify a live model.

### Select native delivery for the existing Linux publisher

The packet publisher keeps its ten-minute interval. Use the native settings only for
an approved graph on `l5/linux-only-20261225`. Require the separately provisioned
root-owned native profile, independent role settings, reviewed holdout and live M0
source. The timer supplies no authority.

1. Stop the packet schedulers in the quiescent window above. Reconcile outstanding
   operations and save the old units and timer states. Run the existing
   `gf_deploy.sh packet-worker-off` for the installed packet selection before
   installing the native writer. Keep the one-line `FACTORY_PACKET_BASE_REF=main`
   selector. Both packet worker and server drop-ins must be absent.
2. Install the release's `getzilla-native-handoff-sync.service.in` and
   `getzilla-native-handoff-sync.timer.in` as system units without the `.in`
   suffix. Use the existing independent sync account. Verify a successful sync
   of the protected tip before enabling the sync timer.
3. Install `gz-publish-native.service.conf.in` and `gz-publish-native.timer.conf.in`
   as `90-native.conf` under the operator's `gz-publish.service.d/` and
   `gz-publish.timer.d/`, respectively. Keep the original service and timer.
   Reload both managers after changing their units. Check the effective settings
   and operator role bindings before starting the existing publisher timer.
4. On an idle host the two timer waits including accuracy total at most 220 seconds.
   Job runtime and network delays can still exhaust the 300-second M0 window.
   On `continuation_waiting_m0`, check the external observation for the exact
   merge and policy. Never reuse an expired observation.

For rollback, stop both timers and reconcile in-flight work. Remove only the two
native overrides installed in this change. Restore the saved units and selected
profile under the same quiescence checks. Reload both managers and verify the
packet interval and selected SHA before restoring the previous timer states.
