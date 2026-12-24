# Exact Factory deployment coordinator — GZDEV-400/12416, 12433

This is the reviewed **offline execution transaction**, not an authorization producer and not an installed sudo rule.

- Fixed installation path: `/usr/local/sbin/getzilla-factory-deploy-next` (root-owned regular file, mode 0755, Python isolated interpreter). No positional arguments or caller environment. Only existing designated deployment operator, never a model worker. If approved after exact independent review, sudoers syntax for the single operator is `<operator> ALL=(root) NOPASSWD: NOSETENV: /usr/local/sbin/getzilla-factory-deploy-next ""`. Do not install a wildcard or grant this to the Factory worker identity.
- Root-owned `/opt/getzilla-factory/deploy-next` staging contains `qualified.json`, `release.bundle`, exact `gf_deploy.sh`, offline `gf_bootstrap.py`, constraints, wheel checksum manifest and wheels. Unprivileged callers cannot create or modify any of these. No credential, network, Docker, direct DB or arbitrary target access is acquired by the command.
- **Trust boundary:** a separate existing authorized qualification producer must independently observe exact current main, actual required Linux and Windows on that SHA, matching exact independent verdict for every merged PR, no active tasks (complete source, not sampled report), and a quiesced merge/intake window held across the transaction. Write the root-owned immutable approval only after these facts and artifacts are verified. The current unprivileged automerge JSON or a caller-created manifest is not proof; do not make it root-owned simply by copying its assertion. If a trusted producer cannot supply the evidence, the coordinator must refuse and no sudo permission is installed. No keys or credential access are added here. The first operational qualification may reuse the already owner-authorized and audited p0 preparation; that does not count as fully autonomous L5.
- Closed qualification includes previous live SHA, latest main and tree, exact artifact hashes, required checks and run id, ordered exact reviewed-head/merge identities, positive Jira verdict ids, trusted zero-active/merge/intake quiescence observations and TTL of at most five minutes. Proof is bound to the exact first-parent merge chain; no direct commits or extra unreviewed merges can be included.
- Acquire fixed root lock, verify inputs and current release, clone exact verified bundle and validate history/script, snapshot fixed public unit/selector/profile/prompt/bootstrap files and current link. Execute release offline, import immutable objects preserving worker refs, select packet-worker, install existing unit templates, restart just server/worker and verify exact invocation/SHA, health and service state. On any failure after complete backup restore fixed snapshot/current link, restart previous units and confirm former SHA. Failure during rollback is separately reported; do not auto retry an uncertain deploy. Keep archives.
- Report is supplemental (last 20 tasks only); do not infer global idle from it. Existing owner audit records remain source of truth. No new ledger, no changes to security/M0/FIT/Trust CI or cost accounting.
- After actual deploy, ordinary stable-worker guard and next qualified intake stay in existing scheduler. Publisher/automerge orchestration must preserve the no-new-merge window through that intake. No claim of zero-touch until actual trusted qualification and operational failure tests are demonstrated.

## Rejection and rollback guarantees (review 12444)

- Backup reads a bounded, single-link regular source through a non-following descriptor. Copies retain ownership and mode via descriptors in private staging. Restore creates its temporary file outside a service-owned destination directory, then atomically replaces the destination entry through its open parent descriptor; the service cannot substitute the protected staging file.
- Preflight uses unique source and backup directories; pre-mutation failure removes only directories created by the invocation. No predictable backup directory blocks retrying the same SHA.
- HUP, TERM and INT request rollback; further signals are ignored while rollback and old-release verification are executing. Systemctl has a 150-second timeout, beyond the unit stop deadline. A stop failure does not skip restoring files or the current pointer, but an incomplete restoration is not reported as success.
- Tests use real private temporary files and a Git bundle for mode/owner/content restore, source-link substitution, rejected staging names, failed stop, repeated attempts, checksum and unqualified history; signal handlers are invoked only within tests. No host service or sudo is exercised by these tests.

## Optional native deployment effect (local proposal, not activated)

Version 1 qualification and output remain unchanged. Version 2 is an opt-in
extension of the *same* independently produced root-owned qualification, not a
new source of authority. It requires the exact repository/root/intent, accepted
source and specification digests, lifecycle revision, and fixed target `claw`.
The actual independent qualification producer still needs to read and bind these
facts while maintaining complete-batch idle and holding the existing merge/intake
gates; do not generate this envelope from an unverified caller or stdout. No
producer or permission is installed by this proposal.

The designated operator would need to pre-provision the fixed root-owned,
non-writable-by-worker effect directory under the existing Factory installation,
readable by the explicitly authorized installed lifecycle reader. Version 2
preflight refuses absent/untrusted custody. No runtime configuration or
permissions are changed in this proposal.

Only after existing p0–4 successfully return, the fixed coordinator confirms
fresh exact release and both systemd invocation IDs around its bounded readiness
probe, and stores the closed canonical effect with the digest of the actual
qualification bytes. The data file is fsynced, read-only and published without
overwriting an existing reference, then the directory is fsynced. The returned
effect digest is only a locator, not evidence supplied by caller stdout. The
existing version-1 p1–4 rollback is unchanged; neither verified rollback nor a
failed rollback emits a native effect. If post-effect recording fails after
successful p4, report `deployment_effect_unavailable`; do not auto-retry or
silently roll back a possibly already published verified effect. An absent,
ambiguous or mutable effect is never accepted.

The proposed installed read-only `resolve_deployment_acceptance` checks the
content-addressed fixed file, exact live invocation/release and the matching
persisted accepted intent, source/spec digests and current lifecycle revision in
the existing transaction. It is not automatically composed with
`ClawTargetEvidence`, nor does it create or replace a product grant. The
controller must legitimately reacquire its root lease after deployment, then
the existing authorized product transition may use a separately reviewed and
explicitly composed resolver. The default packet profile is not altered.

## Local p0 observation is not the independent qualification (disabled)

The separate proposed `gf_native_p0_verifier.observe_local_p0` reads an already
independently staged root-owned version-2 input. It never writes that input,
reads no credentials, makes no API calls, and is not connected to the fixed
coordinator. It verifies the current previous release, immutable qualified
input and bundle digest, and the actual exact main/tree and first-parent
reviewed-head ancestry in the preflight-style bare clone. It also checks the
persisted exact native root/intent/source/spec/revision against a single
repeatable-read or serializable read-only `factory_runtime` database snapshot:
*all* repositories must have only terminal tasks, no live/unreleased run,
allocation or active capacity counter. The root must be `ready_for_human`, not
leased across the deployment. RLS-limited visibility is refused. This yields
only local facts; even a real snapshot becoming stale while admission begins
does not authorize an effect. Actual complete held merge/intake exclusion and
independent remote observations remain prerequisites.

The existing authenticated `scripts/gz_automerge.py` readers are the intended
separately reviewed authority reuse point, but are not a persisted p0 producer.
`verdicts()` discards Jira comment identifiers; `owner_confirmed()` only
returns a boolean; `checks()` only returns conclusions; `evaluate()` refuses
already-merged PRs. A reviewed **read-only** extension under the existing
authorized operator must recover exact positive/latest verdict ID and separate
owner confirmation for each exact PR head, with timestamps before the actual
merge, the pinned independent GitHub App evidence when accounts coincide,
resolved discussions, and actual protected merge identity/parents/current main.
It must independently read the actual exact-main GitHub Actions workflow run
identity and Linux/Windows job status on that SHA, with complete pagination and
trusted source bindings; neither a PR-head status nor caller status text proves
main CI. The anonymous installed intake reader is not this port. No credential
or new endpoint permission is added here. The orchestrator must hold the
existing merge and intake exclusion across the complete observation, qualified
artifact verification, transaction and stable intake handoff; service inactivity
or a sampled report is not enough. This producer, privilege/host configuration,
lease reacquisition and live qualification are still absent.

## Proven exclusion gap and prospective coordination design (not installed)

The source-defined locks today cover different processes, not the whole
deployment. `scripts/gz_automerge.py main --execute` holds
`gz-automerge-state.json.merge.lock` within the operator's scratch directory.
`scripts/getzilla_factory_intake.py scan_lock()` holds an exclusive nonblocking
flock of the existing private SQLite ledger for scheduled admission and the
owner retry; the sync service separately locks its checkout. Neither is
the coordinator's root-owned `deploy-next.lock`. The current
`HostOps.check_quiet()` checks only an incomplete report and intake service
inactivity. The hourly intake timer and separate ten-minute publication /
five-minute reconciliation timers are not coordinated by that root lock.
`gz_publish.py` has its own output-journal directory lock; it may create a
remote PR for a completed task without an active Factory lease. GitHub owner,
UI/API and independently authorized merges cannot honor a local POSIX flock.

The actual process/PG regression holds both the existing merge-file lock
protocol and real `scan_lock` in a separate process, observes a real core-idle
database cut, and then authenticates to the existing fixture `/v1/tasks` and
`/v1/claims`. Both succeed while those flocks exclude second contenders. This
is a negative characterization, not an authorization or a test of a production
merge. Local locks alone are not a deploy gate.

A four-table PostgreSQL `SHARE ROW EXCLUSIVE MODE NOWAIT` lock is self-exclusive
and prevents ordinary RowExclusive writers, but the migrated runtime/audit/
migrator roles cannot acquire it. Do not grant the service or deployer a
migration/owner/database-superuser capability. The disposable DB owner experiment
demonstrates real read health, refusal against an in-flight write, bounded
admission/claim/reconciliation refusal and resumed progress on release. It also
demonstrates the fatal coverage gap: after an execution is cancelled and its
run/allocation are released, `execution_recovery_claim` can still claim actual
cleanup under those core locks. That SQL uses RowShare-compatible
`SELECT ... FOR UPDATE` on core tables, then mutates execution manifests, stage
events, recovery jobs/claims and counters. The current local core-idle cut remains
true; it must not be interpreted as no asynchronous work. The runtime cannot
directly read all recovery job/claim rows (migration 017 deliberately revokes
that access); its due-candidate API is bounded and does not expose all future,
already claimed or failed cleanup. Do not bypass these privileges.

A prospective narrower cross-process protocol, **not an implementation or
approval**, could reserve a versioned two-int advisory namespace
`(0x475A5044, 1)` after checking the whole lock inventory (existing per-intent
locks use a separate bigint key space). In a disposable migrated fixture the
runtime can obtain exclusive and shared locks on that key, and they exclude
each other, yet the current API admits and claims under the exclusive lock:
a cooperative key is not a gate until every relevant mutator participates.

The minimum reviewable design has these requirements:

1. Acquire a transaction-scoped shared, nonblocking admission/activity fence
   **before** any existing command replay, intent, capacity or row lock in every
   actual activation/mutation entry. This includes ordinary intake, root
   workflow/repair-child intake and scheduled poller using `_intake_transaction`;
   ordinary and execution claims; heartbeat/renewal, cancellation, release,
   retry, reconciliation, and recovery. SQL definer functions and every other
   writer/privileged actor must enforce the same shared fence, not just Python
   call sites. Prove coverage from the actual schema and enabled runtime, and
   refuse an unrecognized write path, role or configuration. Read-only health
   and inspection must not acquire the writer fence. Use existing bounded
   transaction rollback and an explicit normal deferral/no-grant result, not a
   generic exception that restarts the worker or poisons idempotency.

2. Extend the *independent* complete-outstanding census beyond tasks/runs/
   allocation/counters. Recovery manifests with no terminal time, every
   non-succeeded recovery job (pending, claimed, failed, including those not
   due yet), and outstanding/ambiguous external effect claims must refuse.
   For `next_model_request_outbox_v1`, pending, claimed, sending, unknown and
   blocked dispatch phases are unresolved; result admission/claim/send/readback/
   reconcile operate through separate SQL capabilities and actor. Audit all
   enabled workspace cleanup, publishing, artifact, result, semantic, access
   and landing effects rather than assume they share the core lease. A reviewed
   minimal boolean census in the existing authorized data boundary is needed
   for restricted recovery/dispatcher data; no new raw-row read grant,
   credential exposure or sampled-count substitution. The actor handoff must
   hold a shared session fence through any external effect, or durably record
   its unresolved intent before releasing the transaction fence, so the complete
   census refuses even after the DB lease was released. Publisher and
   non-database filesystem/remote effects require their actual coordinated
   authority too. A statement-level DB fence or equivalent independently proven
   invariant would cover direct DML, but attaching triggers/migrating authority
   is a separate reviewed change, not proposed as an active mutation here.

3. A separately authorized deploy controller would acquire the matching
   exclusive fence NOWAIT with no new privilege and hold its actual session
   from fresh complete idle observation through independently qualified
   artifacts, p0–4 and the stable handoff. No root lease may be kept across zero
   active work. A lost session releases a DB advisory lock; the supervisor must
   independently prove continued custody and fail/roll back safely if the fence
   is lost. No caller `idle=true`, local process PID, stdout or expired snapshot
   proves it. Authenticating that controller and binding the existing fixed
   privileged deploy command to live held authority are still missing; the
   current runtime DB credential is not a deployer credential. Do not allocate
   additional roles or repurpose the migrator to fill this gap.

4. Even with proven database/local exclusion, independently reread the actual
   exact remote main commit/tree immediately before the first deployment
   mutation and after the verified host effect, and before acceptance. An
   intervening remote merge cannot be ruled out by the local gate; mismatch,
   timeout or ambiguous source observation refuses a current-source acceptance
   and enters explicit reviewed reconciliation/requalification rather than
   silently treating an older qualified deployment as current. Do not change
   branch protection or stop arbitrary services to simulate a remote lock.

5. Prove bounded concurrent mutation refusal, rollback/idempotent retry,
   complete-outstanding recovery/outbox refusal, process/session loss, genuine
   unchanged read health and worker startup/idle behavior, external source
   change and exact resumed progress before any live qualification. The tests
   here characterize missing coverage only; no shared-fence mutation,
   trigger, permission, timer or deployment is installed.

### Coverage inventory of the current source

| Path | Actual current boundary | Outstanding effect / missing coordination |
| --- | --- | --- |
| Scheduled GitHub intake/retry | getzilla_factory_intake.scheduled/scan_lock/retry_packet; SQLite ledger flock; locked_clone on checkout | Direct HTTP intake and other accepted sources do not honor this flock; live stage and sync are separate units. |
| Manual/API, root workflow and repair-child intake | api.submit/publish_root_workflow → FactoryService.intake/publish_root_workflow → PostgresFactoryStore._intake_transaction (including shared cursor in workflow publish); per-intent advisory lock | Acquire common shared fence before idempotency/replay and task insert across all paths and separate authorized repair actor. |
| Ordinary and native execution claims | /v1/claims, /v1/execution/claims, /v2/execution/claims → service.claim/claim_execution → store.claim; capacity_eligible_repositories/capacity_allocate | Actual run, attempt and allocation creation plus state update; common fence at entry and DB-enforced coverage of direct mutators. |
| Lease lifecycle and cancellation | store.heartbeat/transition_phase/_release_locked/cancel, canonical execution persistence (015_execution_canonical_persistence.sql), capacity functions (007_capacity_authority.sql) | Outstanding run/allocation/attempt/budget mutations; no bypass via SQL definer or release/retry paths. Normal idle/terminal claims must not crash the worker. |
| Deadline reconciliation | getzilla-factory-reconcile.service/timer → /v1/reconcile → store.reconcile; per-run capacity and row locks | In-flight candidate may mutate run/task/allocations or terminalize queued task; complete once or fail closed before exclusive gate acquisition. |
| Execution workspace cleanup | store.claim_execution_recovery/record_execution_cleanup_success/failure → execution_recovery_*() (017) | Existing cancelled/released run can claim cleanup while core tables idle. Check manifests with no terminal time, every recovery job except succeeded, claims and unresolved external cleanup; mere due-candidate scan excludes already-claimed/future work. |
| Native result/model dispatch | admit_result_v1 (024), claim_model_requests_v1, send/observation/reconcile (025), separate factory_result_dispatcher | Every unresolved phase (pending, claimed, sending, unknown, blocked) or claim not authoritatively terminal must refuse. Shared fence before SQL admissions and claims; durable intent until send/readback/reconcile, including ambiguous response. |
| Local export / remote PR publication | getzilla_factory_publish.py select/export services and gz_publish.py service, private output journal flock | Completed ready_for_human task can have unfinished export, branch/ref/PR effect even without lease; require verified journal/remote reconciliation and coordinated exclusion of those services. |
| Remote merge and exact source | gz_automerge.py main --execute local flock, GitHub protection and other authorized remote actors | Cannot universally lock remote branch with DB/OS; actual independent main reread before and after deployment and before acceptance, refusing stale/unknown. |
| Additional enabled semantic, artifact, access, landing or model workers | Separate DB/SQLite capability and process profiles | Inventory actual enabled actors and external-effect boundaries before choosing deploy scope; absence cannot be inferred from core tables or a fixture. |

The bounded report service uses the same restricted runtime capability via
lab_transaction, a repository-filtered query capped at 20 rows; it is not
a privileged full observation. Actual migrated PG capability tests show
factory_audit_reader sees tasks/runs but not core capacity, recovery tables,
execution manifests or native outbox; it cannot execute the recovery/combined
metrics/dispatch functions. factory_runtime sees core tables and the native
outbox but not recovery job/claim/outcome rows; its recovery candidates are
only due and bounded, and combined metrics are cumulative/saturating, not a
complete outstanding-effect projection. The dispatcher has a separate claim
port, not full recovery visibility. A real claimed cancelled-execution cleanup
can leave the candidate query empty. No current audit/report reader supplies
a complete coherent outstanding-effect census. Future reviewed read-only
aggregate/boolean function(s) in the existing capability boundary must cover
all unresolved states without exposing task details or adding broad table
permissions; they must be consumed under the actual independently held fence.

### Experimental cooperating runtime store (default disabled)

A separate local candidate adds only a constructor opt-in
`PostgresFactoryStore(..., native_deployment_gate=True)` for the existing runtime
capability. It is not wired into settings, server, launcher, separate intake
processes or deployment; default composition is unchanged. Before executing
any operation SQL inside its common transaction boundary, an opted-in store
tries the fixed two-int shared transaction lock, except for a genuine
PostgreSQL READ ONLY transaction. A refused lock is a specific bounded
`DeploymentGateHeld`, with no new command replay/partial effect; the existing
HTTP unavailable response remains retryable. The one private nested intake
cursor also participates. Health and selected read-only task/result/audit
inspection run in an actual read-only snapshot while opted in; product reports
already use one. The worker's scheduling and recovery-discovery entry points
defer only that specific error as normal idle with the usual delay, preserving
its recovery cursor. Other store failures are not swallowed.

The corresponding internal session-exclusive helper uses only the existing
runtime connection, tries the same key without waiting, commits setup (no
idle-in-transaction requirement), and closes its dedicated session on exit.
It creates no new login, DB grant, deploy authority, public API or evidence
that the connection remains alive throughout an external effect. The opt-in
does not reorder pre-existing workflow filesystem locks; the DB try-lock
does not wait behind them. Do not treat this partial local protocol as a
universal gate: ordinary constructors still function without it, direct SQL/
other capability roles, specialized semantic/artifact/dispatcher stores,
filesystem/external publisher and independently authorized merges remain
outside. A complete independently observed outstanding-effect census,
controller custody and remote main rereads are still required; none of those
are activated here.

### Exact outstanding-effect census remains unavailable (additional evidence)

A new local characterization demonstrates why no complete combiner can be
enabled against the current role contracts. A real cancelled execution has a
pending durable cleanup; setting its next eligible time into the future in a
disposable fixture makes the due-candidate API empty, while a later actual
claim and a failed future retry are also hidden by that API. The core-idle
snapshot remains true. Neither an empty due page nor cumulative/saturating
recovery counters establish that all cleanup is finished.

The runtime can see model outbox rows under its existing read-only capability,
but the independent dispatcher still advances actual claims and ambiguous
observations under the experimental runtime-exclusive key. A future-available
row is outstanding even when the dispatcher returns no claim; the real
ordinary row transitions pending → claimed → sending → unknown. The native
callback producer is not activated: these are disposable fixture rows, not
actual model calls or qualified handoff evidence.

A protected outbox is a different state machine. Migrations 027/029/030 keep
ordinary dispatch blocked irrespective of access/retirement progress.
The actual SQL fixture shows prepared, sending, unknown protected access and
independent retirement sending/unknown while dispatch remains blocked; it
uses a synthetic destination identity and payload, no recipient transport or
confirmed effect. A single filter on dispatch_phase would conflate protective
blocking, unresolved ordinary dispatch, protected native forward and eventual
retirement. A future complete aggregate must use source_grade and the domain's
authoritative phase and claim identities, including:

| Domain | Must refuse when outstanding or unknown |
| --- | --- |
| Ordinary model dispatch | pending/claimed/sending/unknown/blocked, future availability, stale/ambiguous claims or missing exact terminal observation. Delivered needs the exact independently observed postcondition; failed needs an authorized closed terminal outcome, not assumed failure from timeout. |
| Protected access/native forward | absent or malformed access binding/phase for a purported release, prepared/sending/unknown, or native-forward claim without exact resolved outcome. Ordinary blocked is expected and cannot prove delivery. |
| Protected retrieval retirement | retirement sending/unknown; unresolved source/destination identity; expired ephemeral capture without authorized local/recipient retirement completion; missing/mismatched retirement postcondition. Local payload retirement does not prove recipient erasure. |
| Execution recovery and cleanup | every non-succeeded cleanup job regardless of next_claim_at, unclosed execution manifest, outstanding/unknown cleanup claim, missing exact successful final outcome or inconsistent terminal manifest/job. |
| Intended delivery not yet staged | a qualified operation that requires a result/outbox/export effect but lacks its durable effect intent/terminal disposition. The dormant result callback does not automatically make every retained result a delivery; the independently verified active profile and exact operation scope must distinguish those cases, otherwise refuse. |

There is an additional non-database tail: launcher finalizes the ordinary
execution and releases its DB lease before calling janitor.release(handle)
in its finally block (launcher.py, after finalize_execution). That ordinary
cleanup does not itself create an execution_recovery_jobs outstanding row.
Even an exact query over recovery and outbox tables cannot establish this tail
is done. Cover the actual writer/launcher cleanup under a shared session fence
through the external cleanup acknowledgment, or durably record its exact
unresolved effect before finalization and require terminal reconciliation.
Do not infer workspace deletion from a terminal DB task. An in-memory access
queue before commit or send similarly needs a durable intent or held session
proof; the currently separate effect brokers and actors are not covered by
the experimental runtime gate.

The publisher fixture proves another missing projection with real local
Git/export files and journal, simulated remote only. Selection may have
written ready.json with no export; the publisher ignores that batch until
export. It scans existing outbox folders, not orphan journal files; removing
an exported folder from that scan leaves a real creating_ref uncertainty
journal. Subsequent opening_pr and requesting stages are ambiguous until
independent readback. A reviewed local stage is skipped on rescan; it is not
a fresh remote observation, approval or merge. No real GitHub/Jira write
is performed by this characterization.

A complete publisher census would need the actual authorized selector's full
admission ledger plus consistent read of all corresponding latest accepted
DB generations/results (invalid/refused/ambiguous pin is unknown, not zero),
the selector batch and exact exported manifest identities, the worker-owned
outbox, and the operator-private journal under their existing separately
verified custody/exclusion. Inventory both directories even if one is empty;
an orphan, missing export, missing journal, modified manifest, unresolved
stage or replaced identity refuses. The current ready batch can be
overwritten; it is not authoritative proof of all expected exports.
Reconcile remote branch/PR/head and review-request identities with the actual
authorized independent read port. A locally reviewed stage is terminal only
for that narrow exact publication request after appropriate verification; it
never substitutes for the separate exact protected merge and current-main
observation. No directory access or account credential is granted here.

**Missing safe aggregate/authority:** the restricted runtime cannot directly
read the complete recovery job/claim/outcome tables; its due scan and metrics
cannot substitute. The audit role lacks those views as well as native outbox
and capacity. A future independently reviewed bounded read-only aggregate
inside the existing capability boundary must return closed per-domain
zero/outstanding/unknown facts for the complete affected runtime (all
repositories sharing the restarted service), joined by actual run/attempt/
operation identity and exact root intent/source/spec/revision where applicable.
It must execute in one consistent READ ONLY snapshot under actual held
coordination, enforce fixed schema/search path/visibility and statement
bounds, and expose no payload, claim token, destination secret or raw source
row. Use a minimum authorized summary rather than granting direct protected
table access. Independently authenticated publisher/worker effect custody and
complete enabled-service participation are separate actual authority ports,
not caller-supplied booleans. Missing capability, malformed state, unrecognized
profile, timeout, unproven terminal observation or an unaccounted external
effect means unknown/refuse. No such complete aggregate or combined census is
implemented here; no privilege, accounting, route, state, receipt or deployed
configuration is changed.

### Worker effect-tail session proof and failure limit (fixture, not activated)

The normal scope for a cooperating worker's hypothetical shared session fence
would begin **before** each scheduler step/claim, encompass packet materialization,
external dispatch, fenced finalization and the launcher's finally-block janitor
cleanup, and end only after the actual effect returns, before idle wait
(the existing scheduler loop must not hold an exclusive-blocking session
while idling). Recovery needs an equivalent scope beginning before candidate
discovery and ending after claim, actual workspace release and durable outcome.
The currently opted common STORE transaction lock cannot cover these external
tails. No worker guard is installed by this proposal.

The disposable integrated fixture uses the existing runtime role's real
session-level shared advisory lock before an actual execution claim, commits
an actual failed canonical finalization (terminal needs_human and released DB
run/allocation), and creates a real private Git worktree for the corresponding
run. It pauses the existing WorkspaceJanitor at the real cleanup boundary.
While that session is alive, the exclusive key refuses both before the claim
and while the local cleanup remains pending, even though the core idle cut
is true. Normal cleanup actually removes the Git worktree then closes the
session; a real unanchored-result WorkspaceError preserves the directory but
the closed session releases the key. Neither key release proves a successful
terminal effect.

The third fixture deliberately terminates **only its own disposable PG
backend** while the existing janitor is paused. The exclusive key then
succeeds despite the pending local worktree, and the actual Git removal
executes while that exclusive lock is held. This is a counterexample to
assuming a connection-scoped advisory lock covers the full lifetime of a
filesystem/external operation. The fixture never invokes deployment, kills a
production process, claims cleanup for production or changes any authority.
A shared session helper alone would still permit this race, so none is
composed into the worker here.

A reviewed robust continuation must either durably record exact unresolved
workspace/effect intent before the DB lease can be released (bound to run,
manifest, workspace and effect identity, with only actual authoritative
cleanup acknowledgment settling it), or use an independently held second
trusted fence/supervisor that covers the real local/external process lifetime
and refuses if custody, process stop or effect readback becomes uncertain.
A DB session loss, worker crash or cleanup exception must leave a durable
unresolved obligation that the independent census can see; it must not be
treated as idle just because an advisory lock vanished. Recovery/retention
must reuse existing operator-owned cleanup rules, never remove quarantine
or reissue an uncertain external effect. The present root-only deployment
lock is not a worker-accessible lifetime port; do not broaden its permissions,
give the deployer runtime credentials or repurpose migration authority.
Exact scoped authority and durable reconciliation are still prerequisites,
along with remote main verification and complete non-core effect participation.

### Normal terminal cleanup is not an existing recovery job

The existing migration 017 contract cannot be reused for a completed or
failed canonical execution without changing its semantics. The authoritative
015 finalization transaction inserts the immutable workspace result, terminalizes
the manifest, releases the run and capacity, and clears the task's current
run/fence. That is the only transaction in which a new normal-cleanup obligation
could be recorded without a commit-to-record crash gap. It currently does not
write a recovery job. The existing recovery job has a closed terminal_stage
of orphaned/cancelled; a fresh claim requires no terminal manifest and no
workspace result, and retry claims require the existing orphan/cancel stage
and no workspace result. The cancel helper requires a cancelled/superseded
released run with a nonterminal manifest. Runtime has EXECUTE on these
specific functions, not direct recovery-table write access. In particular,
the context helper can return released=true for the exact normal terminal
identity; the subsequent actual claim still correctly refuses.

The disposable PG fixture exercises real canonical completed and failed
finalization with the existing snapshot fixture (not a qualified live result),
exact authoritative final manifest timestamps, empty due discovery, refused
normal recovery claim and cancel helper, no actual reconciler candidate,
unchanged idempotent finalization replay, and no job row before or after actual
local Git cleanup. A freshly constructed janitor with the exact fixture handle
removes the worktree and a second invocation reports already_absent; no
existing scan derives that handle as a cleanup obligation. The preceding
session-loss fixture exercises actual cleanup after the disposable DB backend
has vanished, and the cleanup error preserves the original worktree.

A future separately reviewed migration/contract would have to distinguish
normal terminal cleanup from abandonment, bind the original exact task/run/
lease fence, terminal immutable manifest/workspace and result identity under
the same canonical finalization transaction, and leave all terminal/result,
capacity, task status, and accounting decisions unchanged. Never reuse an
orphaned/cancelled label: that misrepresents a legitimate execution and would
change recovery counters/meaning. Preserve one stable obligation per run and
exact replay, including finalization commit/response loss. The claim authority
needs a distinct normal-cleanup transition and fresh fencing, not the expired
execution lease; the existing recovery claim/outcome, typed Python decoding,
reconcile scheduling, and complete idle census would need explicit compatible
handling. Never invoke the normal janitor outside that authority as a second
independent cleanup owner; the normal path and periodic recovery must coordinate
the same exact obligation, including claim expiry, session loss, and externally
unfinished cleanup. A stale claim cannot settle a newer one. A restarted
worker must use custody-verified exact local paths, anchor/verify retained
result refs and preserve quarantine; an absent run directory alone cannot prove
its retained ref or Git worktree metadata safe (current janitor intentionally
may defer Git pruning). Only successful actual cleanup/readback may settle an
obligation; a quarantine, ambiguous loss, cleanup error or absent/mismatched
identity cannot silently be treated as deployment idle. No cleanup authority,
protected result, schema, counter, state or production behavior is changed here.

### Disabled normal-cleanup capture proposal

This experiment is intentionally outside auto-discovered migrations. The SQL
proposal must not be installed on a deployed DB or included in a release
until independently reviewed and separately approved. Its insert trigger is
on the canonical workspace-result insert; it captures only authoritative
joined task/intent/source, execution packet/manifest/workspace, run owner and
original lease fence, input/result head and digest. The capture verifies the
run, capacity, task current fence and nonterminal manifest are still live
before lease release. It leaves the canonical result/manifest/release logic
and old orphan/cancel recovery rows and counters untouched. A capture refusal
must roll back canonical finalization rather than let cleanup disappear.
The immutable per-run identity is hashed with domain separation inside PG.
Finalization replay sees the existing canonical result; it cannot mint a
second obligation. A pre-existing estate needs explicit reconciliation of
historical completed runs; installing a trigger cannot retroactively prove
old effects finished.

A claim proposal binds the exact persisted identity, bounded request UUID,
actual runtime session principal and selected runtime capability. It reserves
one durable claim epoch and returns the token only for the same live request
and principal. No auto-reclaim after expiry, no clear-on-session-close, and
no automatic filesystem mutation. A lost session or ambiguous cleanup remains
outstanding indefinitely until independently reconciled; a retry must not
repeat uncertain work. The currently shared runtime credential authenticates
its capability, not a particular worker process. Consequently it cannot
alone qualify a Git/filesystem observation or authorize effect execution.
The new DB claim function is **not granted** in the SQL proposal. No test capability enablement is performed; real runtime invocation is
refused by existing privileges, and a disposable owner probe is not runtime
authority. Positive claim/reclaim behavior is unqualified.

The companion read-only local observer is an experimental factual probe, not
an authenticated settlement authority. It checks fixed trusted local paths,
exact task/run-derived directory absence, quarantine absence, actual Git
worktree registration absence, both exact commits, and exact retained result
ref. A mismatch or uncertain observation refuses; it cannot remove a path,
write a ref or mark an obligation settled. Its result binds the input identity
but cannot prove that the caller supplied a genuine persisted identity or
trusted path. The probe must ultimately be fed by the independently trusted
fixed host custody port under a live process/claim fence, with exact DB-bound
identity and repeated readback before authorized settlement. It does not
handle ownership of retained result refs, remnant quarantine, stale worktree
metadata or ambiguous effects by pruning/deleting data. No settlement function,
worker scheduling hook, enabled migration or grant is present here. A complete
aggregate must count these obligations unresolved until an independent
settlement port exists and must fail closed if this proposal is absent or not
qualified. The proposal is deliberately not a working deploy gate.

### Independent settlement readback proposal (no settlement authority)

There is no installed cleanup supervisor/effect producer or granted normal
cleanup claim/settlement port. The existing deploy coordinator's fixed
systemd invocation only identifies a service release; it cannot establish
an independently supervised per-run filesystem effect or the actual worker
process lifetime. The worker's own UID and mutable runtime profile are not
an independently trusted supervisor. Do not equate any current systemd
active status, PID, local Git ref, or runtime/model response with settlement.

The uninstalled `normal_cleanup_evidence.py` proposal provides two narrow
read-only components, deliberately not wired into production. A bounded
repeatable-read/serializable READ ONLY DB snapshot reads the actual durable
obligation and exact live claim identity, original execution fence, accepted
source/intent, manifest, packet, workspace result and released run/capacity.
It refuses absent authorization/table/claim, unclaimed or elapsed claim,
wrong identity, mismatched terminal result, writable/unbounded snapshot and
unknown state. The raw token stays inside SQL; its domain-separated digest
binds the proposed readback. The existing runtime role lacks these reads;
no grant is added. Two reads in one snapshot do NOT establish that another
transaction did not change the claim, so a future trusted settlement needs
fresh authoritative locking/recheck, not this snapshot alone.

The local candidate record format is strict canonical JSON (immutable 0444,
owner, regular file, single link, bounded size, digest-named, no symlink,
identity rechecked). An independently composed fixed supervisor custody port
would have to supply both the current epoch record and separate effect
observation binding exact obligation/claim fence/token digest, task/run,
repository and immutable result/input heads. The observer reads actual Linux
boot/PID/start ticks/UID, rejects zombie/dead/replaced process/epoch, and
requires fresh monotonic observation within the same boot. It rechecks
record/epoch and process after the actual Git reads. It also checks actual
absence of run and quarantine directory and matching Git worktree metadata,
and requires a direct owned loose result ref with exact SHA and actual commit
objects, not a mutable symbolic alias or absent/ambiguous packed ref. No
Git ref or path is written by the observer. A custody record and live PID
still do NOT prove an exclusive operation fence was held while the work was
performed or will stay held. The output is typed factual readback only, not
an authority/grant or confirmation. No caller-supplied PASS is accepted.

The fixture confirms the real persisted normal obligation remains unclaimed
and refused by the actual bounded DB reader after reconnect, runtime still
lacks SELECT, and finalization replay preserves the same result. Separately,
test-owned file-format records and a synthetic claim binding with an actual
local process and real Git worktree/ref demonstrate physical readback,
including stale fence/token, malformed/expired record, wrong ownership mode,
quarantine, symbolic ref, epoch replacement, dead process and actual new
process/epoch. This is explicitly NOT a qualified host supervisor, positive
DB claim, or trusted production acceptance. No synthetic claim is written to
PG. A missing independently composed custody port refuses by default.

Future independently reviewed integration requires an operator-qualified
supervisor separate from runtime/model, fixed recorded scope/ownership and a
real held process-lifetime fence that spans the exact claimed effect. Its
trusted reader must verify actual stopped/finished external callbacks before
recording facts, durably publish the canonical observation under its private
custody, and refuse loss/uncertainty. A distinct authorized settlement
transaction must then verify the independent fixed port and actual held
fence, lock the exact obligation and current unexpired claim epoch, reread
all exact source/result identities, accept only the verified complete
postcondition, and create a durable closed outcome exactly once. An expired
or disputed claim remains outstanding; no replay of uncertain external work,
no quarantine deletion, no inferred ref retention, no owner-role substitution,
no new ACL or SQL settlement permission. A separate complete affected-runtime
census and coordination proof remain prerequisites to deployment. Nothing in
this proposal installs that supervisor, grants its permissions, activates an
API or changes existing protected receipt/state/route/recovery contracts.

The Git probe deliberately requires the actual repository and loose ref's
existing owner (effective UID) and actual safe path ownership. On Claw the
worker repository is worker-owned while an independent supervisor must own
its own record custody. A future narrow read-only Git/broker channel under
existing authorized custody is needed if those identities cannot read both
sides legitimately; never make the repo/ref writable to the supervisor or
run the Git probe as root over an untrusted worker-configured checkout.
