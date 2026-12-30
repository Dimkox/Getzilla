# Factory operations

Use this runbook for executor and reviewer prompts. Link to it instead of copying
the operating rules into each prompt. The source of current work is GitHub and
Jira, not this runbook or an old chat. Read [the engineering contract](../AGENTS.md)
for repository-wide requirements.

## Roles and channels

- The Dot is the primary executor. Codex and zcode are reserves, not concurrent
  operators for the same task.
- Review is independent of the executor. The executor does not approve its own
  work and does not manually merge. GitHub automerge handles eligible changes.
- Read [STATUS](https://github.com/Dimkox/Getzilla/blob/ops/status/STATUS) on
  `ops/status`. Append one line per material action or verified result:
  `<UTC> <step> <code> <SHA|PR#N|#issue> <detail>`. Keep the detail within
  80 characters. Do not write unverified results as successes or overwrite history.
- Request review with `<UTC> review 0 PR#N <full HEAD SHA>`. Add the repository
  name for a PR outside Getzilla. Use `ask` for a decision, then read the latest
  owner reply in GZDEV-400. Read the reviewer (Claude) verdict in GZDEV-265
  and verify it names the exact PR head. Put the daily merge/refusal totals and the privileged deployment
  audit in GZDEV-258. Do not repeat an unchanged incident or daily summary.

## Factory intake

Use Factory first for every eligible step in the cycle. Open an executor-owned
PR only for work Factory cannot take: protected paths, changes that require more
than two files, or changes to the operating rules. These limits do not grant
permission to change any prohibited path or rule.

1. Choose one small, non-duplicate, demonstrable defect from the existing backlog.
   Keep the change within 50 lines and one or two authorized files. Do not take
   protected files into a Factory packet. At most one third of the tasks may be of
   one type. Do not enqueue more non-string/unhashable-value corrections until
   the shared contract helper is merged.
2. Follow [issue #857](https://github.com/Dimkox/Getzilla/issues/857): include
   `AC`, `FILES`, `FORBID`, `RED` and `GREEN`. Pin an exact unittest selector.
   Before labeling, validate the final issue locally with the planner and
   packet scope. Run both selectors on current `main` to confirm that the module
   imports and the command actually runs. A broken selector or import is not RED.
3. Set `factory` after the last edit. Do not submit a duplicate while an
   equivalent task is queued, active or has a PR. Use only `:free` models.
4. For a Factory PR, reproduce the proposed regression test on `main` and on the
   PR's exact head while CI runs. The test must fail on `main` for the expected
   defect and pass on the PR. If it does not, write `ask`; do not clear review
   or CI gates with a smoke test.
5. On a confirmed model refusal, make one replacement issue with the same body
   and a second-generation title. Link and close the original with its refusal
   code. Verify the replacement before labeling it. If the second generation is
   refused for the same task, close it with the verified code and take the next
   suitable backlog item. A generic `needs_human`, a count with no issue number,
   or `packet-unavailable` is not proof of model refusal. Record the evidence
   and do not reset task state or retry on a guess.

## Executor-owned changes and CI

- Use an isolated branch. Run the tests for the changed modules and
  `tests/test_text_writes.py`. Before the `review` line, require a pass from
  `python3 scripts/getzilla_architecture.py fitness --base <full main SHA> --head <full PR head SHA>`.
  A result from a different SHA is not valid.
- When CI fails, read the failed job and identify the test first. Rerun at most
  twice and only for the owner's confirmed unstable tests: T21,
  `test_economics_protected_reader`, or `test_retrieval_trace`. Do not rerun
  `security-expanded` as part of this exception. If a changed behavior breaks a
  real test, record the test name in `ask`. An unknown diagnostic is not evidence
  of either a flaky test or a regression in the PR.
- Automerge requires a positive reviewer (Claude) verdict in GZDEV-265 and
  both required `linux` and `windows` checks on the same full head SHA. Do not use
  `--admin`, force push, or `--no-verify`. Re-run local gates and request review
  again if the head changes.
- Independent authorized work may continue while CI runs. Do not start a
  dependent deployment, a duplicate Factory task, or a duplicate release.

## Deploy an approved merge to claw

Follow GZDEV-258 comment 11552, steps 1–4, only after GitHub confirms the merge.
Confirm the exact `main` release and required checks. Keep release, packet
worker and units on that same base. Restart the worker and confirm its reported
packet base and invocation identifier. Do not cite a GitHub merge as evidence
that the host was updated.

Before each privileged change, record the step in GZDEV-258 with its backup and
rollback. Do not run two deployments at once. If a step fails, stop and use the
recorded rollback, then verify the restored release. Write `deploy` only with
the actual verified result. Routine intake and read-only diagnostics can omit
the separate sudo audit line only when the owner has explicitly permitted it.

The approved report installs separately from the publisher. After its merge and
deployment, enable `getzilla-factory-report.timer`, with rollback
`systemctl disable --now getzilla-factory-report.timer` and restoration of any
replaced unit files. Read `/var/lib/getzilla-factory-report/report.json` over the
approved SSH route without sudo. Check freshness, mode `0644` and at most
20 entries containing only issue, generation, state, failure detail, model and
time. Keep this main report for the deployment check. For a selected Linux-only
issue, read `report-linux-only.json` in the same directory. Check its own
freshness, mode and exact issue number. The same field and row limits apply.
An empty or stale report cannot prove a refusal. A result of
`model_writer_usage_unavailable` means that the worker could not establish
usage. Preserve the quarantine. Do not retry or report zero usage. When the main profile is
active, the next successful refresh clears the Linux view.
Do not change the publish or publish-select state directories. The local
report does not make claw reachable when the approved SSH route is unavailable.

Do not change sudo scope or deploy networking to work around an offline host.
Do not use Docker, production units, `sshd`, `authorized_keys`, `cloudflared`,
the root STOP file or hooks; do not touch protected Docker networks, receipts,
state, routes, M0, FIT, security or Trust CI limits, #831, or #874. Do not expose
secrets. Escalate only cost, limit or data deletion decisions to the owner.

The model rotator is a separate change under GZDEV-258 comment 12024. It does
not authorize changes to `qwen-rot-proxy` outside that approved scope. Keep
the rotator's deployment separate from the Factory release.

Decision trail: GZDEV-258 comments 11546, 11547, 11552, 11673, 12024 and 12032;
GZDEV-400 comment 12033; GZDEV-265 comments 12034 and 12035.

### Linux-only qualification branch

The owner-designated isolated qualification branch `l5/linux-only-20261225` runs the existing Ubuntu/Linux checks without provisioning Windows or macOS runners. Set `GZ_AUTOMERGE_BASE_REF=l5/linux-only-20261225` only for that branch; exact Linux, independent review, owner confirmation and resolved threads remain mandatory. Main keeps its existing policy until an independently reviewed migration. The existing main M0 signing criteria are unchanged; Linux-only evidence does not claim Windows qualification or M0 certification.
