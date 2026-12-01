# Local agent heartbeat and acknowledged recovery

Issue #229 local lifecycle instrumentation is included in the 2.1.1 source slice. It exposes reported liveness, useful checkpoints and control deadlines. The native harness hang's cause remains unproven. These commands do not interrupt the native harness themselves.

SubagentStart records an explicit child ID and emits its route, task and generation. For integrations without this hook, register the known native child with `python3 scripts/getzilla_agent.py start --agent-id child-1 --agent-type general_implementer`. Save the returned generation and task identity. Duplicate registration returns the current instance. Only one writer may be active, including same-role writers.

Use the exact returned `task_id` for all commands. New tasks have a stable `logical_task_id`; package attachment, scope acknowledgment and review-plan reconciliation do not retag workers or change the progress bucket. Bind the real owner with `GETZILLA_SESSION_ID` (preferred over `CLAUDE_CODE_SESSION_ID`); global/manual discovery cannot start a modern task worker. Exact cross-session continuation rotates the authority epoch only when the worker ledger is provably idle.

For a consistent legacy route, the existing lifecycle identity is frozen once before package attachment. Valid ASCII change/session identifiers retain their token; a bounded Unicode identifier becomes `task:<SHA256 of its UTF-8 bytes>`. Identifier sources contain 1–128 letters, numbers, underscores or `. : / -` punctuation. Unknown or inconsistent active records require diagnosis and an explicit restart, never aliases or in-place worker retagging. If the native platform does not expose a child ID or generation, record that limitation; do not invent lifecycle proof.

The following commands use the same binding on every update:

```bash
python3 scripts/getzilla_agent.py heartbeat --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK
python3 scripts/getzilla_agent.py progress --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK --checkpoint implementation
python3 scripts/getzilla_agent.py activity --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK --activity test --duration-seconds 1200
python3 scripts/getzilla_agent.py watchdog
python3 scripts/getzilla_agent.py watch --iterations 12 --interval 5
```

Heartbeat reports liveness. Progress requires an explicit useful checkpoint: contract, evidence, implementation, test-result, review-result or handoff. Tool activity, polling, status requests and ACKs are not useful progress. Activity is a closed class; optional duration is at most 3600 seconds and explains progress age only. Report heartbeat during long work. The pre/post hooks update activity only when the payload contains a known child ID and its exact generation; parent events and missing tokens cannot renew a child.

Default warning budgets are 180 seconds for heartbeat, 600 for progress, and 60 for request acknowledgement. `watchdog --heartbeat-seconds N --progress-seconds N` configures the first two; each request supports `--ack-seconds N`. Budgets are positive and capped at 86400 seconds. Watch is finite: 1–120 iterations, interval 0–30 seconds and at most 3600 seconds total. Each iteration emits one JSON record. `getzilla_status.py` includes the same additive `agent_diagnostics` snapshot. No background daemon is installed.

Missing, future or malformed observation times are unavailable, never proof of health. Fresh heartbeat with overdue progress means suspected stalled progress. Absence of subprocesses is not a detector. A pending ACK still expires during bounded legitimate work. The watchdog never deletes, restarts or releases an owner.

When a warning needs investigation, request status for the exact child and send a native status message through the controller. Record the ACK only after the child response is observed:

```bash
python3 scripts/getzilla_agent.py status-request --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK
python3 scripts/getzilla_agent.py status-ack --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK --request-id REQUEST
```

For recovery, record interrupt-request, invoke the native controller's interrupt operation separately, and wait for actual interruption acknowledgement. Merely sending a request is insufficient. Use the matching returned request ID to record the observed ACK, then resume:

```bash
python3 scripts/getzilla_agent.py interrupt-request --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK
python3 scripts/getzilla_agent.py interrupt-ack --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK --request-id REQUEST
python3 scripts/getzilla_agent.py resume --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK
```

Resume retains the same agent, task, workspace, uncommitted files and writer reservation. Save the new generation returned by resume, then issue native same-agent followup in that workspace with the new token. Prior generation updates, ACKs and stops are refused. No second writer may take over during a request, acknowledged interruption or resume. The generation check fences local records; it does not provide OS isolation against an executor still running outside this workflow.

When final native termination is actually observed, record `terminated` with the exact binding to release the reservation. An initial legacy SubagentStop remains compatible and empty; interruption and resumed instances require explicit handling. Record a closed terminal outcome with `report --result completed|failed|cancelled`. A missing completion notification becomes `terminal-report-missing`, separately from a running stall, and a later matching report can classify it. History retains at most 200 observations, so terminal diagnostics are bounded history, not an archival result store.

## Native session death without SessionEnd

An opt-in Linux controller can bind a worker generation to the actual long-lived owner and worker processes while both are alive. It must have observed that logical-instance/process correspondence itself. Use the returned worker identity and an opaque controller observation reference:

```bash
python3 scripts/getzilla_agent.py bind-native --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK --owner-pid OWNER_PID --worker-pid WORKER_PID --observation-id OBSERVATION
```

The binding contains PID, process start ticks, boot identity and the observer PID namespace. It is immutable for that generation. A hook's own PID, a guessed parent PID, an already dead process or a caller's assertion that something stopped cannot supply this proof. Resume rotates the generation and requires a fresh observed binding. The record is local workflow evidence, not authenticated authority or an OS sandbox.

If SessionEnd never arrives, the new identified session may inspect `watchdog`. An `abandoned-candidate` requires a valid heartbeat older than three heartbeat budgets, absence of both original native instances in the same observation domain, and no uncertain known execution of the logical task. The default lease is 3 × 180 seconds. Fresh, future or malformed heartbeat timestamps, a live owner or worker, inaccessible metadata, changed boot/namespace and unknown observations refuse recovery. Known executions must be terminal with cleanup confirmed or not required and a known operation outcome; a missing or corrupt required execution store also refuses recovery. An orphaned attempt alone is insufficient.

The watchdog remains read-only. From the repository root, the identified successor uses this closed literal command to recheck the evidence under the task, worker and execution locks:

```bash
python3 scripts/getzilla_agent.py reap --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK
```

The hook admits only that exact interpreter/script/action and flag order, optionally followed by `--heartbeat-seconds N` (1–86400). Shell wrappers, compound commands, redirects, root overrides and session overrides are refused. Trust, secret/path and ordinary command policy still apply. Admission lets the recovery API validate its evidence; it grants no ordinary task-write authority and does not clear STOP.

Successful reap atomically archives the exact generation as `abandoned`, rotates its fence and removes its reservation. It preserves the canonical route, execution registry, stop latch and any other session's pointer. Then use the normal explicit session continuation with the observed route, expected authority epoch and expected state revision. Reap never impersonates the old owner or invents a SessionEnd release marker. Late old-generation events and duplicate reap are refused. Retired generations persist independently of the 200-entry diagnostic history; the bounded 1024-token fence fails closed at capacity and must not be erased to force recovery.

Absence proves that the two bound native instances stopped; it does not prove every escaped external descendant stopped. Existing known-execution cleanup checks remain mandatory. Ordinary cloud logical workers, legacy unbound records and unsupported native platforms (including Windows for this probe) remain blocked until actual native termination can be established through the existing controller workflow. This capability does not establish a Claw or other native harness acceptance result.

Do not put prompts, paths, provider responses, secrets or free-text diagnoses into events. The API admits only bounded identity tokens, timestamps and fixed classes. CLI failures return generic JSON without echoing argument values. Runtime records and lock files are excluded from installer payloads. See the active change package for tests and rollback; full verification and external exact-head Trust CI still govern delivery.
