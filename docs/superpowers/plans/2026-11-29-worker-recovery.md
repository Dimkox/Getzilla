# Dead-session worker recovery implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. The owner delegated execution decisions under L5; proceed without a new confirmation. Steps use checkbox syntax.

**Goal:** Recover a stale worker after its owning native session dies without SessionEnd, without impersonating the old session or releasing an unconfirmed live worker.

**Architecture:** Record an explicit controller-observed native process binding on the existing worker generation. A read-only Linux process probe binds PID, start ticks, boot and observer PID namespace. Reap requires an expired existing worker heartbeat lease, absence of both original native instances and no uncertain known execution; it atomically archives only that generation in the existing agent ledger. Normal continuation retains the route CAS/epoch transition.

**Tech stack:** Python 3.11+, standard library, existing task/agent locks and durable state writer. No service or database.

**Spec:** Owner request in issue #596, with the later explicit #601 P1 requirement taking precedence over the old issue's unconditional SessionEnd cleanup criterion. Delivery follows #616 (issue615 item3), then #598, then issue615 items1–2. Record outcomes in #585.

## Constraints and rulings

- SessionEnd does not prove native termination. Keep every #601 regression and release binding unchanged.
- A hook PID, guessed PPID, missing heartbeat or caller-declared `dead` flag cannot establish session death. `bind-native` is opt-in for a native controller that has actually observed the correspondence between its logical instances and long-lived OS processes. Record an opaque observation reference; it is local workflow evidence, not authenticated authority.
- Both processes must be observed alive when binding; binding is immutable for that generation. No retroactive binding of already absent PIDs. Native identities without a real local correspondence (including ordinary cloud logical workers) remain unbound and unreapable.
- Unknown, malformed, inaccessible, unsupported-platform, changed-boot or changed-observer-namespace observations refuse recovery. Windows keeps existing lifecycle behavior; this Linux native probe does not pretend to provide Windows process identity.
- Heartbeat lease is the existing last_heartbeat_at, with default 180 seconds × 3. Fresh/future/unavailable timestamps refuse reap. Recheck under existing serialization immediately before the durable write.
- Exact owner/worker absence proves those native instances stopped, not that every possible escaped external descendant disappeared. Refuse all known attempts of the logical task unless terminal, cleanup confirmed/not_required and operation outcome known. Preserve stop latch and execution registry. This is the existing native-termination boundary, not new OS isolation.
- Reap never writes the route, release marker, execution store or another session pointer. One atomic agent-ledger replacement carries abandoned history and generation fence. A later explicit continue performs the existing owner/epoch CAS.
- No Claw, credentials, production writes or external workflow dispatch. Local focused RED/GREEN plus independent selected reviews and required hosted exact-head linux/windows; full local PR/OSV stays NOT RUN under the committed cloud G0 exception.

## Review focus

1. Same numeric PID in another namespace or after reuse: only a same-domain full identity can prove absence (Task1).
2. Owner dead while worker lives, fresh worker lease, permission errors and identity-less legacy/cloud records: refuse without any state change (Task2).
3. Native instances absent but an execution is running, orphaned/unconfirmed or has unknown outcome: preserve the worker and all control state (Task2).
4. Delayed old-generation events, duplicate reap, heartbeat races and a resumed generation: reject stale input; never erase a replacement (Tasks2–3).
5. Crash around the single durable ledger write: before replacement remains blocked; after replacement retains an abandoned generation fence and normal explicit continuation remains required (Task3).

## Task1 — Native process observation and binding

**Files:** Create `.getzilla/getzilla/native_process.py`, `.getzilla/getzilla/agent_recovery.py`, `tests/test_agent_recovery.py`; update `scripts/getzilla_agent.py` only for `bind-native`.

**Interfaces:** `native_process.capture(pid: int) -> dict` returns bounded PID/start/boot/observer_namespace identity or raises ValueError; `native_process.status(identity: dict) -> str` returns exactly live/absent/unknown. `agent_recovery.bind_native(root, agent_id, generation, route_id, task_id, *, owner_pid, worker_pid, observation_id, now=None) -> dict` requires the current owned route/generation and records immutable live identities.

- [ ] RED: tests reject malformed identity, foreign boot/namespace, read errors, current CLI PID and dead-at-bind process; compare same PID with changed start ticks; prove successful binding cannot be replaced by another observation.
- [ ] Implement bounded metadata reads, observer/procfs PID consistency and Linux-only capability. Read no argv or environment. Reuse existing lifecycle validation and locks for binding.
- [ ] GREEN: focused binding/probe tests. Add a controlled native subprocess observation when the host supports the probe; unsupported hosts explicitly skip that native check and retain fixture coverage.
- [ ] Commit the tested observation/binding slice on the isolated issue596 branch; no public claim of recovery yet.

## Task2 — Exact stale generation recovery

**Files:** Extend `agent_recovery.py`, `execution.py`, `agent_lifecycle.py`, `tests/test_agent_recovery.py`.

**Interfaces:** `execution.reap_block_reason(root, route) -> str | None` reads existing registry and preserves its required-generation semantics. `agent_recovery.reap(root, agent_id, generation, route_id, task_id, *, heartbeat_seconds=180, now=None) -> dict` requires an identified current caller but does not impersonate the old owner. A shared read-only eligibility function provides reason codes to reap/watchdog.

- [ ] RED: stale+both absent can recover; each of live owner, live worker, fresh/future/missing heartbeat, unbound binding, foreign route/task/epoch and stale generation denies without ledger changes. Include running and orphaned/unconfirmed known executions plus required-store missing/corrupt cases.
- [ ] Implement one task→agents lock transaction, canonical foreign-route validation, bounded native evidence and existing execution cleanup semantics. Archive as abandoned, increment the generation fence, preserve original generation in the abandonment record, and refuse replay. Persist retired-generation protection without relying only on the 200-entry diagnostic history.
- [ ] GREEN: focused recovery/known-execution cases and existing lifecycle tests. No synthesized completed result or ended_session_binding.
- [ ] Commit the guarded recovery slice.

## Task3 — CLI, watchdog and end-to-end regression

**Files:** Update `scripts/getzilla_agent.py`, `agent_lifecycle.py`, `policy.py`, `tests/test_agent_recovery.py`, `engineering/runbooks/local-agent-watchdog.md`.

**Interfaces:** `getzilla_agent.py reap` accepts the same exact agent/generation/route/task binding as other lifecycle events, plus a bounded heartbeat budget. Watchdog reports native recovery eligibility and terminal-abandoned separately from stop/completed.

- [ ] RED: a controlled dead session without SessionEnd plus stale bound worker blocks handoff before reap and allows normal explicit continuation afterward; old-session/old-generation heartbeat and repeated reap cannot affect a replacement. Preserve the existing SessionEnd+interrupt-requested denial test.
- [ ] Implement CLI/reporting and a closed native recovery-command ingress: only canonical `python3 scripts/getzilla_agent.py reap` with exact identity flags, no compounds/redirects/env wrappers/root overrides. The CLI rechecks the complete recovery predicate; allowing this bounded control invocation does not grant ordinary task mutation or clear execution stop. Test foreign-session recovery ingress plus appended command, altered action and argument injection refusals. Document explicit native controller binding, Linux capability, unknown legacy/cloud limitations, known execution guard and normal continuation procedure.
- [ ] GREEN: `tests.test_agent_recovery`, `tests.test_agent_lifecycle_state`, `tests.test_agent_lifecycle_verification`, `tests.test_codex_thread_continuity`, `tests.test_task_continuity`, `tests.test_control_plane_sessions` serially on measured host capacity.
- [ ] Reconcile exact committed diff, independent code/security reviews including critical negative/mutation probes, publish through GitHub integration with exact tree parity, required exact-head checks, resolve threads, L5 merge. Update #596/#585 with scope, real/fixture evidence, remaining native adapter capability limits and full merge SHA.
