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

The service runs `/opt/getzilla-factory/current/venv/bin/python` on
`/opt/getzilla-factory/current/repository/scripts/gz_continue.py`. The stage `release` moves
`current` to the new release, so every later step of the same transition runs the code of the
new release with the document of the old one: the document is validated against its
`schema_version` at every read, and a document of another version is refused, never rewritten.

The unit template `factory/runtime/gz-continue.service.in` sets no `NoNewPrivileges`. Every
privileged command of the coordinator is a `sudo -n nsenter -t 1 -n ...` of the stand, and with
that flag the service manager refuses exactly that privilege gain (proved on the dev stand with
`systemd-run --user -p NoNewPrivileges=yes sudo -n true`: exit 1). The hardening of the
coordinator is its fixed command set and its never-privileged `idle` read, not the unit flag.

## State document

Written only by this tool through `getzilla_factory.continuation` (`decode`, `read_state`,
`write_state`, `append_journal`), fixed path
`/var/lib/getzilla-factory-continuation/continuation.json`, journal `journal.jsonl` next to it.
Fields: `stage`, `target` (the base tip to install), `previous` (the release before the
transition), `previous_issue` (issue of the selector before the transition, or none), `issue`
(the issue to bind after the transition), `attempt` (1..3; `idle` stores 0), `since` (UNIX time
the transition started), `reason` (a fixed lowercase code). An absent document is `idle`; an
invalid document holds the intake and the publication and the coordinator refuses to overwrite
it (`blocked`, reason `continuation_invalid`). `decode` also refuses `since` later than the clock:
a step of the clock behind `since` (never a slew; a step larger than the age of the transition)
therefore holds everything until the clock passes `since` again, and nothing is rewritten.

Two kinds of hold read the same document (`continuation.hold`): the **intake** is held by every
stage other than `idle`; the **publication** (the publish selector, the export and the
publisher) is held by every stage outside `idle`, `qualify` and `quiesce`. A result that is
ready therefore still leaves the stand while the base is qualified or the stand waits for its
work, and nothing leaves it from `intake_off` on. `attempt` counts the tries a tip consumed:
one per transition attempt and one per rerun of its push run that the coordinator asked for.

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
  refused with `attempts_exhausted` until the operator runs `release`). Tip equal and a next
  issue exists: transition B. Tip equal, no next issue and an installed cycle unit (a timer or
  a path unit of the five that `resume` enables; a unit that is not installed is not one) is
  not enabled — read with `systemctl is-enabled`, which needs no privilege — the resume commands
  run again with one intake (`units_restored`): a step that was killed after `resume` wrote
  `idle` must not leave the stand without its timers.
- The next issue is the lowest number among the open labelled issues that have no task in
  `factory.tasks` **and that the intake itself would admit**: the REST list
  `gh api repos/Dimkox/Getzilla/issues?labels=factory&state=open` is read with the projection
  rule of the intake (`github_intake._project`: owner, open, not a pull request, a plan that
  builds) and the packet checks of its plan (`packet_scope.checks`). An issue that does not
  project (for example #831, #832 and #833 on the dev stand) is never bound. One API call per
  step, as before.
- `qualify` — the push run of the tip (`gh run list --event push`) must be `completed` with
  conclusion `success`; while it runs the stage waits (`ci_running`). A completed run that did
  not succeed is rerun by the coordinator (`gh run rerun RUN --failed`, one per attempt number,
  so at most twice; the run is polled for sixty seconds after the command): the document gets
  attempt = GitHub attempt + 1 and the stage waits (`ci_rerunning`). A rerun whose command
  fails is recorded (`ci_rerun_failed`); a rerun that was asked for and did not start is refused
  (`ci_rerun_refused`); a run that failed its third attempt blocks with `ci_failed`. The
  security evidence of the latest run attempt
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
  terminal set as active. The terminal set is every `TaskStatus` that is not active work:
  `ready_for_human` (a result that waits for its human), `needs_human`, `dead`, `cancelled`,
  `superseded`; `inbox`, `triaged`, `waiting_design_approval`, `queued`, `leased`, `analyzing`,
  `implementing`, `verifying`, `reviewing` and `retry` are active, and a state outside the
  terminal set is never assumed finished (a test pins the partition of `TaskStatus`). With no
  active task, one export (`systemctl start getzilla-factory-publish-export.service`) and one
  publication (`systemctl --user start gz-publish.service`) run, so a finished result reaches
  its pull request before anything is stopped; the publication kind of the hold is open in this
  stage. A failed publication run is repeated (`publish_failed`). Then the stand waits while the
  Linux-only outbox has a folder that is not reviewed (`publication_pending`). Clean: disable
  `getzilla-factory-publish-export.timer` (system), `gz-publish.timer` (user),
  `getzilla-factory-publish-export.path` and `getzilla-factory-intake.path` (system) and
  `gz-publish.path` (user; a missing path unit is tolerated, exit 5), stop
  `getzilla-factory-worker.service getzilla-factory.service getzilla-factory-intake.service
  getzilla-factory-intake-sync.service getzilla-factory-publish-select.service
  getzilla-factory-publish-export.service` (system), `reset-failed` the worker and the server
  (systemd 255 flushes `NRestarts` of a loaded unit only there: a stale count would refuse the
  restart verification below and the early admission of the intake for a worker that runs), the
  intake and the user publisher (errors ignored), then verify every unit reads inactive
  (`is-active`, exit 3).
- `intake_off` — `sudo -n nsenter -t 1 -n bash
  /opt/getzilla-factory/releases/<previous>/repository/factory/runtime/gf_deploy.sh intake-off
  <previous>`: the installed script of the previous release, which needs no toolkit values.
  Exit 0: `release` (transition A) or `rebind` (transition B). This is the point of no return;
  a failure blocks with `intake_off_failed` and the stand still runs the previous release, so
  nothing is rolled back.
- `release` — toolkit of the tip in `~/.cache/gz-continue/toolkit-<sha>` (`git fetch`,
  `git cat-file -e <sha>^{commit}`, `git archive <sha> factory/runtime factory/uv.lock
  factory/pyproject.toml` to a temporary file and `tar -x -f` into the toolkit, the host
  `gf_bootstrap.py` copied into `factory/runtime/`, `chmod -R a+rX`, constraints from
  `/home/pall/.local/bin/uv export --frozen --no-hashes --no-dev --no-emit-project --format
  requirements.txt` with the toolkit `factory` directory as the working directory), then the
  deployed stages `release <sha>`, `clone <sha>`, `units <sha>`.
- `rebind` — the issue: the chosen one for transition B, otherwise the next open `factory`
  issue without a task that the intake would admit, or the previous issue. A new issue gets the
  label cycle: read `gh issue view N --json updatedAt` and the latest `labeled` event of
  `gh api repos/Dimkox/Getzilla/issues/N/events?per_page=100`; while the event is older than
  the update time (at most 6 cycles) remove the `factory` label, wait 3 s, add it, wait 3 s
  (through the injected sleep). Then the deployed stages `packet-worker <tip>
  l5/linux-only-20261225 <issue>` and `intake <tip>` with the toolkit of the installed release.
- `restart` — the deployed stage `restart` with the toolkit of the installed release; then
  within 60 s the worker must be `active` with `StatusText` exactly `Factory packet v2 <target>
  <invocation> l5/linux-only-20261225 issue=<issue>` (systemctl show ... -p ActiveState -p
  StatusText -p NRestarts, `NRestarts=0`) and `curl --unix-socket
  /run/getzilla-factory/control.sock http://localhost/health/ready` must answer
  `"status":"ready"`. Otherwise rollback.
- `resume` — writes `idle` first (the intake and the publisher refuse while the document is
  active), then enables `getzilla-factory-publish-export.timer` (system), `gz-publish.timer`
  (user), the three path units (a missing unit is tolerated), and starts
  `getzilla-factory-intake.service` once (a non-zero exit is not a failure: the intake writes
  its own journal line). The journal line is the receipt and carries the `duration` since
  `since` and the bound `issue`.

## Preconditions of the stand

The Linux-only profile of `factory/README.md`: `gz-automerge.timer` and `gz-automerge.service`
stay stopped and disabled (the stage `packet-worker` refuses a cutover while they are not), the
intake timer is not enabled, and the operator holds the stand with the `hold` file, never by
disabling units: `idle` enables a disabled cycle unit again.

The coordinator is a user unit, so the directory of its document
(`/var/lib/getzilla-factory-continuation`) must exist and be writable by the user of the
coordinator: the first install creates it with mode 0755 owned by that user, and the directory
survives every release. With the directory missing or not writable the coordinator blocks with
`step_failed` and writes nothing.

## Rollback

A failed action from `release` on (or a failed `restart` verification) replays the same actions
with the previous release and the previous issue: the `release` stage only when the installed
release differs from `previous`, then `packet-worker` (without the issue arguments when the
previous issue is none), `intake`, `restart` (verified like the forward restart when an issue
is bound) and the `resume` commands. The document becomes `blocked` with the reason of the
failure (`release_failed`, `rebind_failed`, `restart_failed`). When the rollback fails too, the
document becomes `blocked` with `rollback_failed` and nothing else is started (fail-closed).
`no_issue` at `rebind` rolls back the same way. The attempt bound gives every tip three tries,
reruns of its push run included; after that `idle` refuses the tip with `attempts_exhausted`
until the operator runs `release`.

## Journal and receipts

One journal line per step that writes the document: `ts`, `stage`, `action`, `result`
(`ok`, `wait`, `blocked`), `reason`, `target`, `attempt`. The `resume` line is the receipt and
adds the `duration` of the whole transition and the bound `issue`. Nothing-to-do steps
(`nothing`, `hold`) write nothing.

## Reason codes

`hold`, `up_to_date`, `base_unavailable`, `release_unavailable`, `base_moved`,
`attempts_exhausted`, `tip_moved`, `ci_running`, `ci_rerunning`, `ci_rerun_failed`,
`ci_rerun_refused`, `ci_failed`, `evidence_missing`, `evidence_stale`, `security_rerunning`,
`pin_busy`, `security_failed`, `security_rerun_failed`, `qualified`, `tasks_active`,
`publish_once`, `publish_failed`, `publication_pending`, `quiesce_failed`, `quiesced`,
`intake_off`, `intake_off_failed`, `released`, `release_failed`, `rebound`, `rebind_failed`,
`no_issue`, `restarted`, `restart_failed`, `resumed`, `units_restored`, `resume_failed`,
`rollback_failed`, `released_by_operator`, `continuation_invalid`, `step_failed`, `idle`.

## What the coordinator never does

- It never interrupts an active task: the `quiesce` inventory waits while any task sits in a
  non-terminal state, and a state outside the terminal set is never assumed finished.
- It never binds an issue that already has a task or that the intake would not admit, never
  binds while the operator holds the stand, and never releases the hold itself: only `release`
  clears a blocked document.
- It never runs more than one stage transition per invocation and never repeats a failed stage
  inside one step; the timer provides the retry.
- It never prints or logs a secret, a path with a secret, an external exception text or a
  command's stderr or stdout: a failed command is recorded with its return code only, and the
  reason is always one of the fixed codes above.
- It never writes the state document outside `getzilla_factory.continuation.write_state`, never
  edits the journal in place, and never deletes or overwrites an invalid document.
- It never calls `gh` with side effects except the documented rerun of the push run, the one
  documented rerun of the `security-expanded` job with its pin variable, and the label cycle of
  the issue it binds; it never touches the GitHub API otherwise.
- It never starts or stops a unit outside the documented `quiesce`, `resume`, rollback and
  stage commands, and it never changes `gf_deploy.sh` or calls an undocumented stage.
