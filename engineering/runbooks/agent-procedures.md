# Agent procedures: startup, verification and review

`AGENTS.md` gives the binding summary of each rule below and links here.
This runbook gives the complete procedure.
Open the section that you need before the step that it controls.
You do not need to read this file at session start.

The text below moved verbatim from `AGENTS.md` and `START_HERE.md` at commit `8b83b97a` (2026-11-29).
If this file and `AGENTS.md` disagree, apply the stricter rule and record the mismatch as a Getzilla defect.

## Startup preflight: check OSV freshness

At the start of each development session, after CPU discovery and before heavy verification, run the native OSV checker from the Getzilla checkout. For an inventory-bound query snapshot, select the controlled local store and keep the same settings for later verification commands:

```bash
export GETZILLA_OSV_DB="${GETZILLA_OSV_DB:-$PWD/.getzilla/runtime/security-inputs/osv}"
export GETZILLA_OSV_ONLINE=1
python3 scripts/getzilla_vulns.py
```

This check reads the configured snapshot without network access. It uses verified acquisition time with an inclusive 72-hour limit and validates source, bytes, dependency inventory and store custody. If the query snapshot is missing, stale or bound to a different inventory, refresh it explicitly from the official OSV API and repeat the read-only check:

```bash
python3 scripts/getzilla_vulns.py --online --db "$GETZILLA_OSV_DB"
python3 scripts/getzilla_vulns.py
```

Investigate a failed refresh, an invalid store or blocking advisories before treating OSV as ready. For a store configured with ecosystem catalogs, keep that source mode and follow the [catalog refresh and custody rules](../../docs/osv-snapshots.md#acquisition-and-layout).

## Mandatory startup algorithm: measure, then dispatch

**Step zero precedes all other startup work, including backlog/route inspection, dependency planning, agent spawning and CPU-heavy commands.** Complete resource discovery below and record its snapshot locally first; attach it to the change package after selecting the route. `python3 scripts/getzilla_startup_cpu.py` performs items 1-4 below and records `.getzilla/runtime/startup-capacity.json` (it keeps two logical CPUs free by default, the owner's n-2 reserve; `--reserve N` changes that; rerun with `--attach` after routing to copy it into the active package evidence). Do not compute capacity with inline interpreter code; the command guard denies it. Only then inspect backlog/routes, plan dependencies, dispatch work, assign isolated writers and apply verification/delivery gates, in that order.

1. Observe host physical-core and online logical-CPU topology (`lscpu`, `nproc --all`), current process capacity (`nproc`) and affinity (`taskset -pc <pid>`). Physical cores, logical CPUs and allowed CPUs are different quantities.
2. Resolve the process's actual cgroup membership/mounts, effective cpuset and finite CPU quota, including applicable ancestor limits. Do not infer usable capacity from host CPU count alone; if a bound cannot be established, report the uncertainty and use a conservative capacity.
3. When affinity appears narrower than the effective cpuset and policy permits it, run one bounded child-only affinity-widening probe over the candidate allowed CPU IDs. For example, `taskset -c 0-27 nproc` previously exposed 28 CPUs where default `nproc` showed 22. Recheck that child's affinity and quotas; a failed probe leaves the existing limits in force. Never assume this example's CPU IDs exist on another host or change the controller/system affinity as a shortcut.
4. Compute verified effective CPU capacity from the child/process allowed online CPUs, effective cpuset and finite quota (conservatively round quota capacity down, with one worker minimum). Record timestamp, commands/results, topology, affinity, cpuset/quota bounds, probe result and chosen capacity. Remeasure at every startup and when the execution environment changes. The September 26 host observation was **14 physical cores / 28 logical CPUs**, not a permanent capacity guarantee.
5. After the CPU snapshot is recorded, inspect repository handoff/backlog/routes and build the dependency plan. Separately observe the current platform's available agent slots; a prior **one controller plus 12 child-agent slots** observation is not a capacity guarantee. Route `max_parallel_analysis=10` remains the routing cap, and test-process worker counts are a third independent limit. Never manufacture route permissions or add unselected agents to fill slots.
6. Dispatch all independent route-permitted analyses, checks and reviews in parallel when their prerequisites are satisfied, scheduling available slots in waves. Spread eligible CPU-heavy child work across the verified effective CPU capacity, using the successfully probed affinity when needed and coordinating worker totals to avoid oversubscription. Record dependencies, isolation or resource limits that require serialization.
   Size the agent pool to the hardware: run many independent reviewers and implementers, up to one per verified effective logical CPU (bounded by the agent-slot and route caps). Workers share any idle cores and threads. Never leave verified capacity idle while independent work waits, and never oversubscribe it.
   Run independent shell commands with `getzilla par -j <capacity> -- "cmd1" "cmd2"` (or `--each "<glob>" -- cmd {}`); the PreToolUse hook refuses serial batches of heavy commands (`a && b && c`, loops, `find -exec`) and test runners forced into one process, and answers with the parallel command. Prefix `GETZILLA_SERIAL=1` only when order truly matters, and say why.
7. Keep exactly one write owner per isolated task/route/branch/worktree. Independent writers may run concurrently only on separate isolated task contours and worktrees; no two writers share a mutable candidate. Reviews remain independent and read-only.

An explicitly delegated push of an exact isolated branch/HEAD before verification is **UNVERIFIED transport only**: materialize the exact action/resource grant and label the handoff unverified. It does not establish completion, authorize direct push to `main` or another protected/shared branch, or confer merge authority. Merge still requires a pull request, the required external checks on the exact up-to-date head and all required approvals. Public repositories use GitHub Actions; private repositories use the App-owned policy-epoch Trust CI check.

## Second mandatory startup step: select verification scope before heavy work

After capacity discovery and route/dependency scheduling, record the trusted exact comparison base/HEAD and staged, unstaged and untracked inventory/statuses. Run bounded committed-HEAD controls as observations before independent reviews; they create no verification receipt or scope admission. After all selected reviews are persisted and the source candidate is committed and runtime reports are saved, run the final qualifying local gate from the delivery contract with the verified CPU allocation. For full delivery, `python3 scripts/getzilla_verify.py --mode pr` uses its fail-closed selector (`.getzilla/getzilla/verification_scope.py`, issue #205 / PR #207) before heavy checks; a route label or an agent's assertion that factory is unaffected is not scope evidence. Refresh an outdated comparison base only to the actual agreed PR base, never to hide candidate changes.

The selector's closed focused inventory admits its named documentation/state paths, tracked `packages/**` release bytes, and exactly five binding test modules: `tests/test_structure.py`, `tests/test_project_state.py`, `tests/test_manifest_package.py`, `tests/test_workflow_sources.py` and `tests/test_repo_router.py`. For that admitted inventory, `docs-state-focused` skips the replaced full-discovery runner, `coverage` and `factory-postgres-exit` while retaining the other selected checks, including factory-unit checks. All other executable changes (including factory runtime/tests, database/migrations/schema/contracts and the selector itself), non-admitted paths or ambiguous inventories retain the full PR suite. The measured historical comparison is **629 s for serial Core coverage versus about 14 s for the five focused modules**, not a promise about total verifier duration or this host.

Record the exact base/head, dirty inventory, selected profile/reason, checked paths, changed-path digest and every skipped check from the report/receipt. Skipped is not passed or reused: prior component evidence may be referenced only with its original exact Git identities and scope, explicitly labelled historical/reused, and never authorizes an extra skip or fresh completion claim. `--full-scope` forces full verification. This local selector does not bypass independent review, required exact-head external checks or applicable approvals.

## Review repair and final gate order

Named smoke uses `getzilla_verify.py --mode fast --no-record --test tests.test_module --budget 180` on clean committed HEAD; its subprocess timeout permits bounded cleanup afterward and creates no verification receipt or scope admission.

- Persist all complete review reports under `.getzilla/runtime`; keep the reviewed source commit unchanged. After exact delegated UNVERIFIED branch transport, run the final local gate selected by the delivery contract in parallel with required exact-head external checks (public Actions or private Trust CI); keep their outcomes separate. No preliminary full local gate is required before review. A ten-minute delivery cycle is an unconfirmed target; Core/PostgreSQL overlap is not implemented. A fetched identical merged tree with no new product changes is a no-op and requires no repeated full gate.

## Local verification and completion

For static side-project changes, classify the final product changed-file inventory before selecting a verifier. A positive focused classification may contain only `side-projects/seo-landings/**` plus one explicitly named focused landing test; the active runtime package (or historical `engineering/changes/<id>/` package) is workflow evidence and is ignored by that product classification. Require exactly one landing directory and fail closed for multiple directories, mixed, unknown, malformed, or incomplete inventory. The focused contract is the safe default for a positive landing-only classification. `--mode pr` always remains full PR verification and must never silently downgrade. Any product diff touching runtime, contracts, Trust CI, packages, architecture, workflow/configuration, the SEO skill, or the checked-in showcase uses full PR verification. This scope rule does not replace required exact-SHA external merge checks.

For successors within the closed admitted inventory, `--mode pr` and `--mode release` classify the changed-path inventory and may select the disclosed `docs-state-focused` profile instead of the full-suite coverage run. Admission is by explicit content role, not by directory name alone: named prose/dated state, tracked release bytes and exactly the five binding test modules below; admitted content is re-derived by those modules or has no machine binding to lose. The admitted inventory is the named prose file set (root documentation files, `docs/INVESTOR_DEMO.md`, `docs/package-status.md`, `engineering/decisions.md`, `engineering/mistakes.md`, `docs/superpowers/plans|specs/**` and the `engineering/` prose directories), `PROJECT_STATE.json`, `VERSION`, tracked `packages/**` release bytes, and five admitted modules — the lockstep trio `tests/test_structure.py`, `tests/test_project_state.py`, `tests/test_manifest_package.py` plus the binding tests `tests/test_workflow_sources.py` and `tests/test_repo_router.py`, which always run because they re-derive admitted content. Rejected despite living under a documentation path: `docs/bitrix-local-AGENTS.md` (installed verbatim as `local/AGENTS.md` into every consumer Bitrix install, so it is executed product) and any `**/evidence/historical-*` bundle (bytes `tests/test_history.py` pins literally). Every other path, plus an empty or invalid or unnormalized inventory, a deleted/renamed/copied/unmerged Git status, a status channel not positively reported as trusted, an unresolvable comparison base, an absent route or an absent admitted module, keeps the full PR suite. The profile name, reason code, admitted paths and each omitted check — the replaced full-discovery runner (`python-unittest`, or `pytest` where that is the install's runner), `coverage`, `factory-postgres-exit` — are reported by the `docs-state-scope` check and stored in the fingerprint-bound receipt as `docs_state_scope.evidence_kind`, so the reduction is disclosed rather than silent; `--full-scope` or `GETZILLA_VERIFY_FORCE_FULL=1` forces the full suite. The "never silently downgrade" duty above is preserved: the landing focused contract remains a separate explicit mode, and neither profile relaxes independent review or required exact-SHA external checks.

Before reviews, run bounded committed-HEAD controls as observations:

```bash
python3 scripts/getzilla_verify.py --mode fast --no-record --test tests.test_quality_gates --budget 180
```

Then dispatch every independent review agent listed by the active route. Keep each report lean (see Lean reviews). Store new reports in the runtime package evidence directory or `.getzilla/runtime/reviews/<route-id>/`. Keep the reviewed source commit unchanged. Run the final local gate selected by the delivery contract with its fail-closed scope and selected checks, in parallel with required exact-head external checks after exact delegated UNVERIFIED branch transport. On a passing final local gate, record each review against the current candidate:

```bash
python3 scripts/getzilla_review.py code_review --status pass --report <path> --reviewed-commit <exact-full-sha> --reviewed-context <observed-context-digest>
```

Use the exact local evidence kind requested by the route. Modern reports contain exactly one standalone `reviewed-context-digest: <64 lowercase hex>` line from the scope actually reviewed, matching `--reviewed-context`. Source, task/epoch, scope revision, selected package/spec/requirements and report bytes are all rechecked. Pending or rejected scope blocks qualification even without a source change. The Stop hook reports gaps and never closes a ready task automatically.

For merge eligibility, open or update the pull request and require the configured external checks on the exact head SHA. Public repositories use GitHub Actions; private repositories require the App-owned check named by deployed policy, shaped as `adaptive-trust-ci/verified@<policy-sha12>`. Local receipts and delegated grants cannot create those checks.

Reviewers return their short reports to the coordinator out-of-band and do not write into the candidate worktree. After all reviews finish, the coordinator persists reports under the change evidence directory, keeps that source commit unchanged, then runs the single final qualifying verification and records fresh fingerprint-bound receipts. A source change after review invalidates all receipts and requires the same writer's repair, fresh controls and independent reviews, a new source candidate and fresh exact-head gates; an older or historical PASS never substitutes for that run.

### Reviewer mutation evidence

Mutation probes are required only for critical code.
Critical code is security checks, policy and permission parsers, authentication, money or external-write paths (for example ads or API mutations), and data deletion.
For other changes, reviewers skip mutation probes and state `mutation: skipped (non-critical)`.

Every review requires a clean committed candidate. Return dirty candidates to their writer before review. Record the exact reviewed HEAD, tree fingerprint and clean-source observations before and after, `reviewed-tree-modified: no`, exact commands, observed output and unexecuted claims, even when mutation is skipped. When probes are done, code and test reviewers use a reviewer-owned private scratch copy outside the reviewed worktree. Never edit, restore, or generate artifacts in the reviewed candidate. Keep scratch under a trusted non-sticky parent with mode `0700`. Make the copy with `getzilla cleanup snapshot <commit>`, using the exact full reviewed SHA. In a standalone clone or a main worktree the snapshot cannot default inside the candidate: pass `--base DIR` naming a trusted non-sticky directory with mode `0700` outside the reviewed worktree, or run the command from a linked worktree. Snapshots contain committed content only; staged, unstaged and untracked changes are not copied. If the snapshot cannot be reproduced, scratch safety cannot be established, or the candidate fingerprint changes, report the review as inconclusive/stale rather than clean. Remove the copy with `getzilla cleanup snapshot --remove <path>` when the report is returned; a review never leaves a repository copy behind. These are workflow requirements; read-only reviewer configuration and prompts do not provide OS-enforced filesystem isolation.

For each report with probes, list the claims probed, exact commands and concise observed output, and each mutant's killed/survived/inconclusive result. Identify unexecuted claims and why, give the scratch path and source identity, and include the literal `reviewed-tree-modified: no`. A surviving mutant is a finding or explicit limitation; do not imply a blanket mutation-score threshold unless a scoped policy requires one. Static claims without an executable probe remain unexecuted.

## Workflow state and legacy review reports

New workflow state is ignored runtime data and may transition to `ready` without changing reviewed source. Fresh receipts, zero status gaps and exact-head external PR results record completion. No report-only or workflow freeze commit is required. Preserve historical tracked packages unchanged.

Legacy tracked report-only deltas use exactly `code-review.md`, `test-review.md`, `bitrix-review.md`, `security-review.md`, `data-review.md` or `release-review.md` directly under `engineering/reviews/` or the valid active change evidence directory. New routes store conventional reports in `.getzilla/runtime/reviews/<route-id>/` or the runtime package evidence directory. They require exact reviewed HEAD/tree and content hashes without a report commit. Malformed or unsafe selected package metadata fails closed. Analysis, README/index, checkpoint and arbitrary custom Markdown files are source changes, not saved review reports.

## Measured small-change delivery

The light lane requires a complete clean Git diff with at most 50 added plus deleted code lines, excluding ordinary tests and non-executable prose. Check sensitive paths before exclusions. Control files, runtime, hooks, Trust CI, migrations, dependencies, locks and workflows always retain the full lane. Binary, rename, submodule, unknown or incomplete inventories fail closed. Medium/high risk or a larger diff restores full reviews. The admitted lane needs one ordinary independent code review plus any configured or explicitly retained additional reviews, qualifying `--mode fast` verification, no change package and no freeze commits. Fast may still run full test discovery; named `--no-record --test` smoke is only an observation. Full CI and external exact-head merge checks remain unchanged.

## CI gate selection

The CI gate follows repository visibility (owner decision 2026-10-06): a public repository is gated by GitHub Actions, a private repository by Trust CI. `python3 scripts/getzilla_ci.py --plan` reports the selection and `--write` renders the pinned public-repository workflow; it never writes a workflow for a private repository. Public repositories get the GitHub Actions gate for free; Trust CI runs on owned hardware and is a paid service for private repositories, granted per GitHub account as an explicit owner profile after payment (`adaptive_trust_ci.customers`); never add an open profile for every App installation. Getzilla is public, so `.github/workflows/getzilla.yml` runs its tests on every pull request; workflow actions are pinned to full commit SHAs, use read-only `contents` permission and never receive repository secrets. Agents never dispatch workflows. Trust CI is operated from `trust-ci/` with PostgreSQL durable state, isolated exact-SHA runners, external holdout validation, source-mutation detection, signed attestations and human-signed scoped approvals.

## Harness sources and adapters

This repository uses an adaptive, task-routed workflow for Grok Build, Qwen Code, Claude Code, Codex, Gemini CLI and Copilot CLI. Shared hooks live in `.getzilla/hooks/`. Canonical event declarations, agent roles and Cursor inputs live in `.getzilla/config/`, `.getzilla/agents/` and `.getzilla/cursor-rules/`. Each client loads its generated adapter from its own directory; `.grok/` contains only the Grok Build adapter. Edit these neutral sources and `.agents/skills/`, then run `python3 scripts/getzilla_harness.py --repository-all --write` in this source checkout. Installed projects generate only their selected adapters. The `UserPromptSubmit` hook routes initial tasks and appends substantive amendments to the unfinished canonical `routes/<route-id>.json`. The selected canonical route governs local skills, agents, quality profiles, human gates and evidence. `active-route.json` is a discovery projection and does not confer owner authority or merge authority.

## Grant binding

Every new grant names explicit actions/resources and binds the exact route, stable logical task, real owner session and authority epoch. `GETZILLA_SESSION_ID` takes precedence over `CLAUDE_CODE_SESSION_ID` for CLI callers. Protected-path grants additionally bind repository, change, full branch ref, anchor ancestry, unchanged files outside the grant set and TTL. Approved-file commits may retain the grant within the same task/epoch; a new task, handoff, branch change or out-of-scope edit invalidates it. Both old and new callers reject pre-handoff grants; unbound discovery never consumes them. Production/external grants retain exact HEAD/tree binding. Legacy records apply only to proven unchanged, unamended legacy authority without handoff; do not copy or upgrade grants.

## Workspace lease and session takeover

The worktree has one `workspace_lease` in the existing durable agent ledger.
It selects one canonical route and task, with a monotone epoch, owner identity,
heartbeat and startup correlation. The route keeps a required lease generation;
missing or damaged authority blocks writes. Session and active-route pointers
remain discovery data. Starting another task also increases the workspace epoch.

Codex SessionStart automatically takes a released lease or one whose former
native owner is proven absent. Ordinary `codex` needs no launcher to perform this
transfer. Without a native claim, the new lease records `owner.process: null` and
uses the current harness session only to correlate this already acquired holder.
It never invents a PID. Another session cannot take this unobserved holder's lease
by timeout. Its matching SessionEnd must release it. A session ID is not native
process evidence and cannot take a live native lease, even when the ID matches.

A controller that needs reliable process identity calls
`native_owner.prepare_environment(root, name)` before directly executing the
client with `exec`, preserving its PID and start time. Hooks validate the explicit
claim, boot and PID namespace, full live process identity and bounded actual
ancestry. A guessed hook PID or parent PID is not an owner. This native mode lets
one real controller keep its epoch across transport session changes. Ordinary
unobserved holders retain only their current session correlation. Unsupported or
uncertain native observations never prove death. Heartbeat age alone does not
allow transfer; proven owner absence needs no worker timeout when no worker exists.

SessionEnd releases only the latest startup correlation. Running,
interrupt-requested and interrupted workers remain in the registry and block
release or transfer. Known execution attempts must be terminal, with known
outcome and confirmed or unnecessary cleanup, even if no worker remains. A lost
required execution store also blocks transfer. STOP is preserved. The separate
dead-worker recovery rules still require their recorded native absence and stale
heartbeat; a new owner never silently marks workers stopped.

Publication holds the existing task transition. It saves an exact pending target
in the worker ledger, fences ordinary admission, pins its generation in the
monotone `workspace-lease-required.json` marker, and publishes the canonical route
and discovery projections, and finalizes the lease. Retry completes that exact
intent without another epoch increase. Changed scope or damaged intent blocks
repair. The marker survives a lost ledger without making global discovery an
authority source; readers never create or repair it.

Accepted native SubagentStart atomically enrolls its CLI harness, session and
child ID in the worker ledger. Tool, post and stop hooks resolve that fixed issued
generation; native payloads need no manual generation field. Resume or epoch
changes cannot refresh the enrollment, and a replayed Start cannot reuse its
tuple. Stop retains tombstones; the map refuses new starts at 512 entries or
256 KiB without evicting old bindings. Its required retained-entry count rejects
a missing, empty or shortened map. This is local consistency checking, not proof
against an actor able to rewrite all local state. Generated Codex hooks include
Getzilla SubagentStart and SubagentStop alongside the optional Entire callbacks,
as supported by the [Codex hook contract](https://learn.chatgpt.com/docs/hooks).
Explicit manual workflows keep their supplied generation. Old-epoch heartbeat,
ACK, resume, terminal reports and execution events are refused.
Execution callers retain their real transport diagnostic. Existing grants survive
native transport rotation but remain bound to task, epoch, source, resources and
TTL; adoption invalidates the previous epoch's grants.

SessionStart also migrates a genuine canonical legacy route whose identified
owner matches the current caller, after worker and execution cleanup checks.
Every known unresolved or cleanup-unknown registry execution blocks workspace
transfer, including foreign/orphan tasks; this does not prove absence of processes
outside that registry. Task-scoped #596 recovery keeps its existing default.
It preserves the full original task, identity frozen before package attachment,
package and history. Its first lease uses epoch 0 without a fictional predecessor
handoff. An exactly released modern unleased route can acquire a lease while
preserving pending/rejected scope. Both paths use the same pending publication.
Plain Codex needs no launcher for these supported cases; an unobserved holder
still cannot supply death proof. Foreign/manual/unknown legacy ownership,
projection-only authority, conflicting packages and damaged modern records
(including missing epoch) refuse. Explicit manual normalization remains separate.

This first #619 slice neither reaps/retags workers nor deletes pointers. Automatic
#596 worker recovery and pointer reconciliation remain pending in #619, the
emergency adopt command in #620, and the Claw supervisor in #621. Local process
and hook tests do not qualify the live three-restart/kill acceptance in #595 or
the unattended run in #568.
