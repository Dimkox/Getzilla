# Factory continuation coordinator (`scripts/gz_continue.py`)

The coordinator moves the dev stand from a merged base commit to the next Factory intake
without an operator (GZDEV-425, GZDEV-426). The user timer `gz-continue.timer` starts
`gz_continue.py step` (oneshot, `gz-continue.service`) every 20 seconds. Each run performs at
most one stage transition of the state document and is safe to repeat.

## Commands of the operator tool

- `python3 scripts/gz_continue.py step` — one transition; prints one JSON line with `stage`,
  `action`, `result`, `reason`; exit 0 when the step completed or nothing was to do, exit 1
  when the result is `blocked`.
- `status` — the state document; `{"stage": "idle"}` when none is stored.
- `journal` — the last 40 journal records, one JSON object per line.
- `hold` — create `~/.local/state/gz-continue/HOLD`. While it exists the coordinator does
  nothing in `idle` and prints `hold`. A transition that is already running is not stopped.
- `release` — remove the hold file and clear a `blocked` document back to `idle` (this is the
  operator acknowledgement after a blocked transition; the attempt bound restarts at 1).

## State document

Written only by this tool through `getzilla_factory.continuation` (`decode`, `read_state`,
`write_state`, `append_journal`), fixed path
`/var/lib/getzilla-factory-continuation/continuation.json`, journal `journal.jsonl` next to it.
Fields: `stage`, `target` (the base tip to install), `previous` (the release before the
transition), `previous_issue` (issue of the selector before the transition, or none), `issue`
(the issue to bind after the transition), `attempt` (1..3; `idle` stores 0), `since` (UNIX time
the transition started), `reason` (a fixed lowercase code). An absent document is `idle`; an
invalid document holds the intake and the publication and the coordinator refuses to overwrite
it (`blocked`, reason `continuation_invalid`).

Two transitions share the stages:

- Transition A — the base moved: `qualify -> quiesce -> intake_off -> release -> rebind ->
  restart -> resume -> idle`. The issue to bind is the previous issue (the worker idles on it)
  unless a next issue is chosen at `rebind`.
- Transition B — the base is installed, but another open issue labelled `factory` must be
  bound: `quiesce -> intake_off -> rebind -> restart -> resume -> idle`. `target` equals the
  installed release and `previous` equals it too.

## Stages and what they run

Every remote stage goes through the injected `Commands` callable (an argv list in, a
`(returncode, stdout)` pair out; stderr is discarded and never logged). The deployed stage call
is `sudo -n nsenter -t 1 -n env GF_SOURCE=/home/pall/projects/getzilla
GF_CONSTRAINTS=<constraints> GF_TOOL_DIR=<toolkit>/factory/runtime bash
<toolkit>/factory/runtime/gf_deploy.sh STAGE [SHA]`; `gf_deploy.sh` itself is never changed.

- `idle` — reads the public tip (`git ls-remote origin refs/heads/l5/linux-only-20261225`),
  the installed release (`readlink /opt/getzilla-factory/current`), the packet selector
  (`/etc/systemd/system/getzilla-packet.conf`) and the next open `factory` issue without a task.
  Hold file present: nothing. Tip differs from the installed release: `qualify` (attempt 1, or
  attempt + 1 when a blocked document exists for the same tip; past 3 attempts the tip is
  refused with `attempts_exhausted` until the operator runs `release`). Tip equal and a fresh
  labelled issue exists: transition B.
- `qualify` — the push run of the tip (`gh run list --event push`) must be `completed` with
  conclusion `success`; otherwise wait (`ci_running`, `ci_failed`; three failed observations
  block with `ci_failed`). The security evidence of the latest run attempt
  (`gh run download RUN -n getzilla-security-expanded-evidence-RUN-ATTEMPT`, `manifest.json`)
  must have `source.head == tip`, `status == pass` and `checker.selected_ref == tip`. When the
  selected ref is stale: wait while the job of the rerun is pending (`security_rerunning`) or
  other runs are queued or running (`pin_busy`); otherwise set the checker variable
  `GETZILLA_SECURITY_CHECKER_SHA` to the tip, read it back, rerun the `security-expanded` job
  (`gh run view --json jobs` + `gh api -X POST repos/Dimkox/Getzilla/actions/jobs/JOB/rerun`)
  and wait. Evidence that fails after the rerun blocks with `security_failed`. A tip that moved
  mid-qualification replaces the target (attempt 1, the older target is abandoned).
- `quiesce` — active tasks wait (`tasks_active`): the inventory
  `SELECT state, count(*) FROM factory.tasks GROUP BY state` counts every state outside the
  terminal set as active; the terminal set is `needs_human`, `dead`, `cancelled`, `superseded`
  — the same closed set the packet admission uses in
  `factory/src/getzilla_factory/store.py:2456`
  (`state NOT IN ('needs_human','dead','cancelled','superseded')`), of the full `TaskStatus`
  list in `factory/src/getzilla_factory/models.py:14`. Pending publications start the publisher
  once (`systemctl --user start gz-publish.service`), then wait (`publication_pending`). Clean:
  disable `getzilla-factory-publish-export.timer` (system), `gz-publish.timer` (user),
  `getzilla-factory-publish-export.path` and `getzilla-factory-intake.path` (system) and
  `gz-publish.path` (user; a missing path unit is tolerated, exit 5), stop
  `getzilla-factory-worker.service getzilla-factory.service getzilla-factory-intake.service
  getzilla-factory-intake-sync.service getzilla-factory-publish-select.service
  getzilla-factory-publish-export.service` (system), `reset-failed` the intake and the user
  publisher (errors ignored), then verify every unit reads inactive (`is-active`, exit 3).
- `intake_off` — `sudo -n bash
  /opt/getzilla-factory/releases/<previous>/repository/factory/runtime/gf_deploy.sh intake-off
  <previous>`. Exit 0: `release` (transition A) or `rebind` (transition B). This is the point
  of no return; a failure blocks with `intake_off_failed` and the stand still runs the previous
  release, so nothing is rolled back.
- `release` — toolkit of the tip in `~/.cache/gz-continue/toolkit-<sha>` (`git fetch`,
  `git cat-file -e <sha>^{commit}`, `git archive <sha> factory/runtime factory/uv.lock
  factory/pyproject.toml` to a temporary file and `tar -x -f` into the toolkit, the host
  `gf_bootstrap.py` copied into `factory/runtime/`, `chmod -R a+rX`, constraints from
  `/home/pall/.local/bin/uv export --frozen --no-hashes --no-dev --no-emit-project --format
  requirements.txt` with the toolkit `factory` directory as the working directory), then the
  deployed stages `release <sha>`, `clone <sha>`, `units <sha>`.
- `rebind` — the issue: the chosen one for transition B, otherwise the next open `factory`
  issue without a task or the previous issue. A new issue gets the label cycle: read
  `gh issue view N --json updatedAt` and the latest `labeled` event of
  `gh api repos/Dimkox/Getzilla/issues/N/events?per_page=100`; while the event is older than
  the update time (at most 6 cycles) remove the `factory` label, wait 3 s, add it, wait 3 s
  (through the injected sleep). Then the deployed stages `packet-worker <tip>
  l5/linux-only-20261225 <issue>` and `intake <tip>` with the toolkit of the installed release.
- `restart` — the deployed stage `restart` with the toolkit of the installed release; then
  within 60 s the worker must be `active` with
  `StatusText` exactly `Factory packet v2 <target> <invocation> l5/linux-only-20261225
  issue=<issue>` (`systemctl show ... -p ActiveState -p StatusText -p NRestarts`,
  `NRestarts=0`) and `curl --unix-socket /run/getzilla-factory/control.sock
  http://localhost/health/ready` must answer `"status":"ready"`. Otherwise rollback.
- `resume` — writes `idle` first (the intake and the publisher refuse while the document is
  active), then enables `getzilla-factory-publish-export.timer` (system), `gz-publish.timer`
  (user), the three path units (a missing unit is tolerated), and starts
  `getzilla-factory-intake.service` once (a non-zero exit is not a failure: the intake writes
  its own journal line). The journal line is the receipt and carries the `duration` since
  `since` and the bound `issue`.

## Rollback

A failed action from `release` on (or a failed `restart` verification) replays the same actions
with the previous release and the previous issue: the `release` stage only when the installed
release differs from `previous`, then `packet-worker` (without the issue arguments when the
previous issue is none), `intake`, `restart` (verified like the forward restart when an issue
is bound) and the `resume` commands. The document becomes `blocked` with the reason of the
failure (`release_failed`, `rebind_failed`, `restart_failed`). When the rollback fails too, the
document becomes `blocked` with `rollback_failed` and nothing else is started (fail-closed).
`no_issue` at `rebind` rolls back the same way. The attempt bound gives every tip three tries;
after that `idle` refuses the tip with `attempts_exhausted` until the operator runs `release`.

## Journal and receipts

One journal line per step that writes the document: `ts`, `stage`, `action`, `result`
(`ok`, `wait`, `blocked`), `reason`, `target`, `attempt`. The `resume` line is the receipt and
adds the `duration` of the whole transition and the bound `issue`. Nothing-to-do steps
(`nothing`, `hold`) write nothing.

## Reason codes

`hold`, `up_to_date`, `base_unavailable`, `release_unavailable`, `base_moved`,
`attempts_exhausted`, `tip_moved`, `ci_running`, `ci_failed`, `evidence_missing`,
`evidence_stale`, `security_rerunning`, `pin_busy`, `security_failed`, `security_rerun_failed`,
`qualified`, `tasks_active`, `publish_once`, `publish_failed`, `publication_pending`,
`quiesce_failed`, `quiesced`, `intake_off`, `intake_off_failed`, `released`, `release_failed`,
`rebound`, `rebind_failed`, `no_issue`, `restarted`, `restart_failed`, `resumed`,
`resume_failed`, `rollback_failed`, `released_by_operator`, `continuation_invalid`,
`step_failed`, `idle`.

## What the coordinator never does

- It never interrupts an active task: the `quiesce` inventory waits while any task sits in a
  non-terminal state, and a state outside the terminal set is never assumed finished.
- It never runs more than one stage transition per invocation and never repeats a failed stage
  inside one step; the timer provides the retry.
- It never prints or logs a secret, a path with a secret, an external exception text or a
  command's stderr or stdout: a failed command is recorded with its return code only, and the
  reason is always one of the fixed codes above.
- It never writes the state document outside `getzilla_factory.continuation.write_state`, never
  edits the journal in place, and never deletes or overwrites an invalid document.
- It never calls `gh` with side effects except the one documented rerun of the
  `security-expanded` job and its pin variable, and never touches the GitHub API otherwise.
- It never starts or stops a unit outside the documented `quiesce`, `resume`, rollback and
  stage commands, and it never changes `gf_deploy.sh` or calls an undocumented stage.
- It never binds an issue that already has a task, never binds while the operator holds the
  stand, and never releases the hold itself: only `release` clears a blocked document.
