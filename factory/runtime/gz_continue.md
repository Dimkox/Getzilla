# Factory continuation coordinator (`scripts/gz_continue.py`)

The coordinator moves the dev stand from a merged base commit to the next Factory intake
without an operator (GZDEV-425, GZDEV-426). The user unit `gz-continue.service` runs
`gz_continue.py run`: one step, the wait for exactly the event its result waits for, the next step.
The user timer `gz-continue.timer` is the recovery only: it starts the service again five minutes
after it stopped. Every step performs at most one stage transition and is safe to repeat. No
wait inside one step is longer than thirty minutes (`WAIT_MAX`): then the step ends without a
record and the loop reads the store again, so a `release` or a `hold` of the operator is seen
during a long wait.

## The pull request of the previous mission

The publisher serves one mission at a time: the reviewed pull request of the previous mission
must be merged before the next result gets its pull request. While that pull request is open
(in review, in CI, or updated with the base) the publisher exits with code 3 and writes nothing;
the coordinator records the step as the wait `previous_pr_open` (WAIT_PREVIOUS_PR), asks the
publisher again on the next step without a second export, and stays in the quiesce. Any other
failed answer of the publisher is `publish_failed` as before.

A head that moved after the publication is retired only by evidence, read from GitHub when the
pull request is merged: same number, branch, base branch and title; the recorded head is an
ancestor of the head of the pull request; the head is one merge commit whose first parent is the
recorded head and whose other parent is on the line of the recorded base; the change of the pull
request (its files and patches) is the change of the recorded head against the recorded base; the
merge commit of the pull request has the head as its second parent and a first parent that
contains the recorded base; the Entire link in the body, when present, is verified against the
base the update brought in. The journal then keeps `retired` and `reconciled` (the new head and
that base), so both heads stay linked to the mission. Anything else is the refusal
`previous mission head changed`: the journal is never edited by hand, the operator decides.

## Commands of the operator tool

- `run` — the service loop (one JSON line per step on stdout, nothing else).
- `step` — one transition by hand; prints one JSON line with `stage`, `action`, `result`, `reason`
  (and `run_id` for a CI wait); exit 0 when the step completed or nothing was to do, exit 1 when
  the result is `blocked`. A defect of the coordinator prints the type of its exception on stderr
  and the fixed code `step_failed`; a traceback never reaches the journal.
- One step runs under an exclusive lock, `~/.local/state/gz-continue/step.lock` beside the hold
  file, that spans the read of the store, the action and the write. A second runner (the service
  and `step` by hand at the same moment) gets `step_locked` (RETRY) and reads, runs and writes
  nothing; a lock file that cannot be opened is `step_lock_unavailable` and runs nothing either.
  Under the same lock a step first completes a label refresh a stopped step left
  (`label-refresh.json` in the same directory; `label_refresh`, RETRY, while GitHub does not
  answer), so no decision sees an issue without the label the owner applied.
- `status` — the state row with its sequence; `{"stage": "idle", "seq": 0}` when none is stored.
- `journal` — the last 40 events of the cycle, oldest first.
- `hold` — create `~/.local/state/gz-continue/HOLD`. While it exists the coordinator does nothing
  in `idle` and prints `hold`. A transition that is already running is not stopped.
- `release` — remove the hold file and clear a `blocked` document back to `idle` (this is the
  operator acknowledgement after a blocked transition; the attempt bound restarts at 1). The
  release is written under the sequence it read: a state that moved in between is refused.

The service runs `/opt/getzilla-factory/current/venv/bin/python` on
`/opt/getzilla-factory/current/repository/scripts/gz_continue.py` with
`%h/.config/getzilla/factory-runtime.env` (the runtime role of the Factory database). The stage
`release` moves `current` to the new release, so every later step of the same transition runs the
code of the new release with the document of the old one: the document is validated against its
`schema_version` at every read, and a document of another version is refused, never rewritten.

## Store: PostgreSQL

The state lives in the Factory database (migration `037_cycle_continuation.sql`), never in a file:

- `factory.cycle_state` — one row (`id = 1`): `seq`, `schema_version`, `stage`, `target`,
  `previous`, `previous_issue`, `issue`, `attempt`, `since`, `reason`.
- `factory.cycle_events` — one append-only row per step: `seq`, `ts`, `task_id`, `run_id`,
  `stage`, `status`, `exact_sha`, `previous_sha`, `issue`, `attempt`, `evidence_ref`,
  `reason_code`, `action`, `duration`.
- `factory.cycle_record_v1(...)` — the only writer (SECURITY DEFINER, one transaction). It takes
  the sequence its writer read and refuses another one (`cycle_seq_mismatch`): a duplicate or a
  stale step writes nothing. It validates the shapes the Python contract validates (stage,
  attempt, forty-hex SHAs, `since` not later than the event time, fixed reason codes) and notifies
  the channel `factory_cycle`. `factory_runtime` executes it and reads both tables; nothing else
  is granted.

`getzilla_factory.continuation` speaks to it over psycopg with `FACTORY_DATABASE_URL`; a store
that is not configured or cannot be reached is `continuation_unreadable` and holds everything.
A step that changes nothing records nothing (a step that decides again what is stored). The status
of an event: **PASS** the stage did its work and the machine moved on; **RETRY** the stage runs
again by itself (a wait); **FAIL** the candidate was refused and the stand is back on its previous
release; **BLOCKED** the stand cannot continue without an operator. Free text is never an event.

A stored document is not a proof. The record function is written through the ordinary runtime
login of the Factory, so any process with that login can store a stage; the privileged stages
therefore observe the stand first and refuse a document that does not match it, before any
command runs (`stage_untrusted`, FAIL): the installed release must be the `previous` of the
document in `quiesce`, `intake_off` and `release`, its `target` from `rebind` on; the selector
must name the `previous_issue` until the rebind moves it and the `issue` after it. `release`
reads the whole qualification again (base tip, successful push run, security evidence of the
tip; `release_unqualified` otherwise). The issue of transition B must still be one the intake
would admit and that has no task when `rebind` runs (`issue_changed`, rollback to the previous
issue; `issue_unavailable` is a wait). A rollback deploys only a commit that is an ancestor of
the target (a former tip of the base branch or a commit merged into it; `rollback_failed`
otherwise). Two states are not mismatches, the record of a step that was stopped after it
changed the stand and before it could write (or whose write the database refused):

- a stored `release` whose target is already installed, which a step leaves that was stopped
  after the release stage of `gf_deploy.sh` moved `current` (before `clone`, `units` and
  `bootstrap` ran): it reads the qualification again and runs the deployment stages again — never
  skipped, they are idempotent (the release stage reuses the environment of a complete release and
  completes an interrupted one; `clone`, `units` and `bootstrap` complete what is missing) — and
  goes on to `rebind`;
- a stored `rebind` whose selector already names the issue this rebind binds (the issue of the
  document in transition B, the next issue in transition A): the bind ran; it runs again under
  its own checks and goes on to `restart` and `resume`.

What a forged document can still cause is a
refusal, a stop of the intake or a rollback to an earlier tip of the base branch; a dedicated
coordinator login is the structural fix and is tracked as its own issue.

Two kinds of hold read the same row (`continuation.hold`): the **intake** is held by every stage
other than `idle`; the **publication** (the publish selector and the publisher) is held by every
stage outside `idle`, `qualify` and `quiesce`. A result that is ready therefore still leaves the
stand while the base is qualified or the stand waits for its work, and nothing leaves it from
`intake_off` on. The export unit has no network and no database: its gate is the selector it
requires, which refuses first under the hold. `attempt` counts the tries a tip consumed: one per
transition attempt and one per rerun of its push run that GitHub started.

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
  a path unit of the six that `resume` enables; a unit that is not installed is not one) is
  not enabled — read with `systemctl is-enabled`, which needs no privilege — the resume commands
  run again (`units_restored`): a step that was killed after `resume` wrote `idle` must not leave
  the stand without its timers. A repair that fails is recorded once (the document becomes
  `blocked` with `resume_failed`, one FAIL event; `status` shows it) and is tried again by the
  next idle step until the units are enabled. Tip equal and the bound issue (the one the selector
  names) is itself the next issue, so it has no task: the intake did not take it (its start
  failed or a step was interrupted). The intake is started from idle (`intake_pending`, then
  `intake_started` with the issue as evidence) and the outcome is verified, never assumed: the
  service is a oneshot, so when `start` returns the issue has its task or the intake refused it
  or did not finish (exit 0 alone is not a success: a scan deferred under a GitHub rate limit ends
  with 0 and no task). A start that leaves the issue without a task is `blocked` / `intake_failed`
  (FAIL) and counts an attempt, like a transition: the next idle step clears the record to idle
  (`intake_retry`) and starts the intake again; after three starts the stand blocks with
  `attempts_exhausted` until the operator runs `release`. A database that does not answer after a
  start counts nothing (`intake_unverified`, RETRY).
- The next issue is the lowest number among the open labelled issues that have no task in
  `factory.tasks`, **that the intake itself would admit** and **whose `factory` label the owner
  applied**: the REST list
  `gh api repos/Dimkox/Getzilla/issues?labels=factory&state=open` is read with the projection
  rule of the intake (`github_intake._project`: owner, open, not a pull request, a plan that
  builds) and the packet checks of its plan (`packet_scope.checks`); then the label history of
  each candidate in order is read (`gh api …/issues/N/events?per_page=100 --paginate --slurp`,
  every page: an issue with more than 100 events keeps its newest label event on a later page)
  with the rule of the intake
  (`github_intake.owner_label`: the newest `factory` label event is a labeling by the owner).
  An issue that does not project (for example #831, #832 and #833 on the dev stand) is never
  bound; one whose label another actor applied is passed over, never bound and never cycled (the
  cycle would turn that label into an approval of the owner); one GitHub does not answer about
  is passed over too. Transition B reads the same rule again at its rebind (`issue_kept`).
- A task that stopped is admitted again by the coordinator, without an operator, only for a
  **typed recoverable refusal**: the newest generation of the issue is `needs_human`, its repair
  count is below its limit, its accounting is settled (`accounting_blocked` false, no cost or
  token reservation left), the terminal proposal of the run says failure class `validation`
  and its diagnostic carries a reason of `RECOVERABLE_FAILURES` (today `non_unique_edit`, the
  edit of the writer that named a file twice). The generations are read
  (`NEWEST_TASK_QUERY`: newest generation, state, repairs, limit, failure class, diagnostic
  and accounting facts of every issue task of the base branch — the identity of a task carries
  its branch, a refusal of another branch is not its evidence; a generation that still runs has
  no terminal proposal and keeps its line, which is the proof of a started intake) only when no
  fresh issue is next; a line that is not eleven fields
  with digits in its numbers is no answer and nothing is admitted. A fresh issue comes
  first. Past the bound the input must have changed after that generation ended: the owner
  changed the issue, or another release became current after it ended (the modification time of
  the `current` link; a generation ends after its own release became current, because the
  release waits for no active task). A release is a qualified code change: the stage
  `retry-issue` still proves that the release is newer than the base of the failed generation
  and refuses the same release, and its record asks once per release and issue, so one release
  admits one new generation. An unknown time of the release never counts as changed.
  The label of the chosen issue is cycled when the owner changed the issue after its
  label (the cycle of the rebind: GitHub silent is the wait `label_unavailable`, a refused
  cycle is `blocked` / `label_refused`; the stage and the intake do not run without a fresh
  label). The ledger row of the chosen issue is released through the deployed stage `retry-issue
  <installed release>` of the toolkit of the installed release (it proves the refusal and that
  the release is newer than the failed generation, backs up the ledger row and releases the
  issue); the release is recorded before the intake starts
  (`~/.local/state/gz-continue/reissue.json`: issue and release) and is asked once per release
  and issue — a start that failed or whose outcome is unknown runs the intake again without the
  stage; the record goes when the new generation is seen. The intake is started and verified
  like any start: a generation above the stopped one is the proof. A refusal of the stage is
  `blocked` / `reissue_refused` and counts an attempt like a failed start (at most three per
  release, then `attempts_exhausted` until the operator runs `release` or the release moves).
  Any other stopped task — another class, a repair count at its limit, a generation at or above
  `REISSUE_GENERATIONS`, accounting that is not settled, a state other than `needs_human` —
  stays where it is. Past the generation bound the typed refusal is admitted again in one case:
  the owner changed the issue after that generation ended (`updated_at` of the issue later than
  the last update of the task; an issue GitHub does not answer about never counts as changed):
  new input is not a blind retry, and the deployed stage still proves the newer release.
  The bound is decided before the intake step: a blocked document of the same
  release and issue (`intake_failed` or `reissue_refused`) counts, and past three attempts the
  step is `attempts_exhausted` without a call.
- `qualify` — the push run of the tip (`gh run list --event push`) must be `completed` with
  conclusion `success`; while it runs the stage waits (`ci_running`). A completed run that did
  not succeed is rerun by the coordinator (`gh run rerun RUN --failed`, one per attempt number,
  so at most twice; the run is polled for three minutes after the command): a rerun GitHub did
  not take or start consumes no attempt and is tried once more on the next step (`ci_rerun_retry`),
  then the tip is refused (`ci_rerun_failed`). A rerun that started and then shows the old attempt
  again is refused at once (`ci_rerun_refused`); a run that failed its third attempt blocks with
  `ci_failed`. The security evidence of the latest run attempt
  (`gh run download RUN -n getzilla-security-expanded-evidence-RUN-ATTEMPT`, `manifest.json`)
  must have `source.head == tip` and `status == pass`. The checker the evidence names is the one
  the workflow's rule selected (the operator variable `GETZILLA_SECURITY_CHECKER_SHA` or the
  accepted base commit, `docs/security-image-producer.md`); the coordinator does not choose it,
  never reads the variable and never writes it: a checker SHA is a security approval, which stays
  with the operator. Every qualify event carries the run id and
  `github.com/Dimkox/Getzilla/actions/runs/RUN/attempts/N` as its evidence. A tip that moved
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
  `getzilla-factory-publish-export.timer` (system), `gz-publish.timer`, `gz-automerge.timer`
  and stop `gz-automerge.service` (user), disable `getzilla-factory-publish-export.path` and
  `getzilla-factory-intake.path` (system) and `gz-publish.path` (user), stop
  `getzilla-factory-worker.service getzilla-factory.service getzilla-factory-intake.service
  getzilla-factory-intake-sync.service getzilla-factory-publish-select.service
  getzilla-factory-publish-export.service` (system), `reset-failed` the worker and the server
  (systemd 255 flushes `NRestarts` of a loaded unit only there: a stale count would refuse the
  restart verification below and the early admission of the intake for a worker that runs), the
  intake and the user publisher (errors ignored), then verify every unit reads inactive
  (`is-active`: exit 3, or 4 for a unit that is not installed — the export path unit is one the
  operator installs; neither runs; any other answer is `quiesce_failed`). A quiesce that failed
  and is tried again does not run the export and the publication a second time.
- `intake_off` — `sudo -n nsenter -t 1 -n bash
  /opt/getzilla-factory/releases/<previous>/repository/factory/runtime/gf_deploy.sh intake-off
  <previous>`: the installed script of the previous release, which needs no toolkit values.
  Exit 0: `release` (transition A) or `rebind` (transition B). This is the point of no return;
  a failure blocks with `intake_off_failed` and the stand still runs the previous release, so
  nothing is rolled back.
- `release` — the qualification is read again first (the base tip is the target, its push run is
  completed and successful, the security evidence of that attempt says pass for the target; its
  run id and evidence go into the event): a document that does not pass is refused with
  `release_unqualified` before any deployment command. A target that is already installed (a
  step that was interrupted after the release stage) gets every stage again, never a skip: they
  are idempotent, so nothing stays half deployed. Then
  toolkit of the tip in
  `~/.cache/gz-continue/toolkit-<sha>` (`git fetch`,
  `git cat-file -e <sha>^{commit}`, `git archive <sha> factory/runtime factory/uv.lock
  factory/pyproject.toml` to a temporary file and `tar -x -f` into the toolkit, the host
  `gf_bootstrap.py` copied into `factory/runtime/`, `chmod -R a+rX`, constraints from
  `/home/pall/.local/bin/uv export --frozen --no-hashes --no-dev --no-emit-project --format
  requirements.txt` with the toolkit `factory` directory as the working directory), then the
  deployed stages `release <sha>`, `clone <sha>`, `units <sha>` and `bootstrap factory_lab`
  (the migrations of the database of the stand: the server answers ready only on a complete
  schema, so they are applied before `restart` verifies the worker).
- `rebind` — the issue: the chosen one for transition B (the tip of the base is read first: a
  tip that moved while the transition ran sends the document back to idle with one PASS event
  `tip_moved`, nothing is bound and the idle rules qualify the new tip — a new issue is never
  bound to the release the next transition leaves; an answer git does not give is the wait
  `base_unavailable`; read again at this stage: the issue must still
  be open, labelled, without a task and admitted by the intake rule; `issue_changed` rolls back
  to the previous issue, an answer GitHub does not give is the wait `issue_unavailable`),
  otherwise the next open `factory` issue without a task that the intake would admit, or the
  previous issue. A new issue gets the
  label cycle — only for a `factory` label the owner applied (`owner_label` is read first; any
  other label is refused, the rebind fails and rolls back; an answer GitHub does not give is the
  wait `label_unavailable`, never a rollback: an unknown is not a refusal): the latest `labeled`
  event **of the `factory` label** and the update time of the issue are read, and while the event
  is older than the update time (at most 6 cycles) the `factory` label is removed, 3 s, added
  (a request GitHub refuses is asked again, at most three times), 3 s; the update time is read
  again after every cycle (the cycle itself moves it, and the intake compares the event with the
  time it reads itself). Every removal is recorded before it runs
  (`~/.local/state/gz-continue/label-refresh.json`: the issue and the id of the owner label event
  the cycle verified): a step that stops between the removal and the addition leaves the issue
  without its label, which neither the coordinator nor the intake would take again. The next step
  completes the refresh before anything is read or decided, and only from the history of the
  issue: the recorded owner event, then one removal by the same account, then nothing — the label
  is added again (`label_refresh`, RETRY while GitHub does not answer). Any other history (a
  label another actor applied, a newer labeling by the owner), a closed issue or a record that is
  not of this contract replaces the record; the record alone never adds a label.
  Then the deployed stages `packet-worker <tip> l5/linux-only-20261225 <issue>` and
  `intake <tip>` with the toolkit of the installed release.
- `restart` — the deployed stage `restart` with the toolkit of the installed release; then
  within 60 s the worker must be `active` with `StatusText` exactly `Factory packet v2 <target>
  <invocation> l5/linux-only-20261225 issue=<issue>` (systemctl show ... -p ActiveState -p
  StatusText -p NRestarts, `NRestarts=0`) and `curl --unix-socket
  /run/getzilla-factory/control.sock http://localhost/health/ready` must answer
  `"status":"ready"`. Otherwise rollback. The status text is the evidence of the event.
- `resume` — the receipt first (event of stage `resume`: PASS, the bound `issue`, the
  `duration` of the whole transition), then `idle` (the intake and the publisher refuse while the
  document is active), then enables `getzilla-factory-publish-export.timer` (system),
  `gz-publish.timer`, the three path units and `gz-automerge.timer` (user; a missing unit is
  tolerated). The intake is not started here: the intake refuses an active document, and a start
  whose result nobody verified is not a success. The next step starts it from idle while the
  bound issue has no task (see the idle rules). A resume that fails is recorded as `blocked` /
  `resume_failed` right after.

## What the loop waits for

A step that moved the machine is followed by the next step at once. After the restart of a
release (`resume` / `restarted`) the loop ends: the process keeps the code it loaded when the
unit started it, so the unit (`Restart=always`) starts the loop again, and that process reads
the script of the installed release. A step that waits is
followed by a look at exactly its event, then the next step: the CI run every 20 s until GitHub
says it is over (`ci_running`, `ci_rerunning`); the task inventory every 10 s until no task is
active (`tasks_active`); the outbox every 5 s until nothing is pending (`publication_pending`);
the base tip and the open labelled issues every 15 s until the tip moves or an issue appears,
disappears or changes (its update time; idle with nothing to do; after 60 calm looks the idle
step runs again by itself). What has no event of its own is looked
at again after 15–20 s (the hold file, the security evidence that is not yet visible, the issue
read that GitHub did not answer), a blocked stand after 60 s, a store that cannot be reached
after 20 s.

## Preconditions of the stand

The Linux-only profile of `factory/README.md`: the intake timer is not enabled, and the operator
holds the stand with the `hold` file, never by disabling units: `idle` enables a disabled cycle
unit again. The automerge (`gz-automerge.timer` with the reviewed Linux drop-in) is one of the
cycle units: it merges a reviewed pull request into the base while the stand is idle and is
stopped and disabled while the stand moves to a release (the stage `packet-worker` refuses a
cutover otherwise).

The system units of the publication are installed by the operator of the stand, not by a stage
of `gf_deploy.sh` (its `units` stage installs the server and the worker only):
`getzilla-factory-publish-export.path` comes from the template of the release
(`factory/runtime/getzilla-factory-publish-export.path.in`, no placeholders) as
`/etc/systemd/system/getzilla-factory-publish-export.path`; the service and the timer of the
export exist from the Linux-only profile. A missing path unit is not a failure of `quiesce`; the
export then runs by its timer only.

The coordinator and the publisher are user units of the operator and read the store with the
runtime role: `%h/.config/getzilla/factory-runtime.env` (mode 0600) holds the
`FACTORY_DATABASE_URL` of `/etc/getzilla-factory/factory.env`; the first install writes it and
it survives every release. Without it every reader answers `continuation_unreadable` and holds.
The runtime login is created `NOINHERIT`: every connection of the contract module takes the role
`factory_runtime` itself (`SET ROLE`) and reads the session back, as the store does; a login that
cannot take the role holds everything.
The directory of the hold file and of the lock file is created by the first step and by `hold`.
The coordinator unit sets no
`NoNewPrivileges`: every privileged stage is a `sudo -n nsenter -t 1 -n ...` of the stand, and
with that flag the service manager refuses exactly that privilege gain (proved on the stand).

A unit without a unit file (`systemctl is-enabled` answers 4) is tolerated for the automerge
timer and the three path units, in `resume` as in `quiesce`; systemd 255 answers exit 1 for
`enable` or `disable` of such a unit, so the exit code alone does not tell it from a failure: the
coordinator asks `is-enabled` and fails on every other exit 1.

## Rollback

A failed action from `release` on (or a failed `restart` verification) replays the same actions
with the previous release and the previous issue: the `release` stage only when the installed
release differs from `previous`, then the quiesce commands and the deployed stage
`intake-off <previous>` — `gf_deploy.sh` refuses a change of the issue while the intake units
exist or a service of the stand runs (`packet cutover not quiescent`), and a rebind that ran
installed them — then `packet-worker` (without the issue arguments when the
previous issue is none), `intake`, `restart` (verified like the forward restart when an issue
is bound) and the `resume` commands. The document becomes `blocked` with the reason of the
failure (`release_failed`, `rebind_failed`, `restart_failed`) — status FAIL. When the rollback
fails too, the document becomes `blocked` with `rollback_failed` and nothing else is started
(fail-closed) — status BLOCKED. `no_issue` at `rebind` rolls back the same way. The attempt
bound gives every tip three tries, reruns of its push run included; after that `idle` refuses
the tip with `attempts_exhausted` until the operator runs `release`. Transition B has the same
bound per release and issue: a blocked document for the same release and the same issue counts
its attempt, the fourth try is refused the same way (the stand stays on the previous issue). Migrations are
forward-only: after a release that carried one, the previous release is not ready on the newer
schema (its readiness refuses an applied migration that its package does not hold), so a
rollback then ends as `rollback_failed` and the operator decides; the migration of this package
only adds tables, so the previous release can be started by hand.

## Reason codes

The reason codes of the step lines of `run` and `step` and of the events (the hold that the
readers answer is named in the section on preconditions):

`hold`, `up_to_date`, `base_unavailable`, `release_unavailable`, `base_moved`,
`attempts_exhausted`, `tip_moved`, `ci_running`, `ci_rerunning`, `ci_rerun_retry`,
`ci_rerun_failed`, `ci_rerun_refused`, `ci_failed`, `evidence_missing`, `evidence_stale`,
`security_failed`, `qualified`, `tasks_active`, `publish_once`, `publish_failed`,
`publication_pending`, `quiesce_failed`, `quiesced`, `intake_off`, `intake_off_failed`,
`release_unqualified`, `stage_untrusted`, `released`, `release_failed`, `rebound`,
`issue_unavailable`, `issue_changed`, `label_unavailable`, `label_refresh`, `rebind_failed`,
`no_issue`, `restarted`, `restart_failed`, `resumed`, `idle`, `units_restored`, `intake_pending`,
`intake_started`, `intake_retry`, `intake_unverified`, `intake_failed`, `resume_failed`,
`rollback_failed`, `released_by_operator`, `continuation_invalid`, `store_unavailable`,
`step_failed`, `step_locked`, `step_lock_unavailable`.

## What the coordinator never does

- It never interrupts an active task: the `quiesce` inventory waits while any task sits in a
  non-terminal state, and a state outside the terminal set is never assumed finished.
- It never binds an issue that already has a task, that the intake would not admit or whose
  `factory` label the owner did not apply (it never cycles such a label), never
  binds while the operator holds the stand, and never releases the hold itself: only `release`
  clears a blocked document.
- It never runs more than one stage transition per step and never repeats a failed stage
  inside one step; the loop provides the retry.
- It never prints or logs a secret, a path with a secret, an external exception text or a
  command's stderr or stdout: a failed command is recorded with its return code only, and the
  reason is always one of the fixed codes above.
- It never writes the store outside `factory.cycle_record_v1`, never edits an event, and never
  deletes or overwrites an invalid document.
- It never reads or writes the checker variable `GETZILLA_SECURITY_CHECKER_SHA` and never reruns
  the `security-expanded` job: the checker of a run is the operator's decision.
- It never runs a stage of a document that does not match the stand (`stage_untrusted`) and
  never deploys a tip whose qualification it has not read itself (`release_unqualified`).
- It never calls `gh` with side effects except the documented rerun of the push run and the
  label cycle of the issue it binds; it never touches the GitHub API otherwise.
- It never starts or stops a unit outside the documented `quiesce`, `resume`, rollback and
  stage commands, and it never changes `gf_deploy.sh` or calls an undocumented stage.
