# Getzilla v2.3.1

> **Origin.** Getzilla is the renamed successor of the [predecessor project](https://github.com/Dimkox/adaptive-grok-build-pro/tree/c4e506f3d3a45e000f5b9f9121f698c1d16814e3). This repository was started on 2026-10-05 from that project's final PR #242 head (identical to its merged main commit `f97966c`) `c4e506f3d3a45e000f5b9f9121f698c1d16814e3` without its git history. Pull-request numbers, releases, tags and checks mentioned in historical sections below belong to the predecessor repository. Renamed: the core package and stack (`.getzilla/getzilla`), `scripts/getzilla_*.py`, `getzilla_factory`, `getzilla_delivery` and the `GETZILLA_*` test variables. Kept on purpose: the Grok Build CLI contract (`.grok/`), Grok provider settings, the deployed Trust CI identity (`adaptive-trust-ci/verified`, App `adaptive-trust-ci`) and L5 runtime paths (`adaptive-l5`). Installs made before the rename are upgraded through `scripts/install_into.py --plan`, which reports the pre-rename stack files for retirement.

MIT-licensed tooling for task-routed AI-assisted development, external verification and human-controlled delivery with your coding agent: Qwen Code (default), Codex, Claude Code, Gemini CLI, GitHub Copilot CLI or Grok Build.

## What it does in five minutes

The initial route is provisional. Commit source, then run `python3 scripts/getzilla_route.py --reconcile --json` before dispatching reviewers. A complete assessment binds the trusted base, exact HEAD/tree, policy digest and plan. One ordinary code reviewer covers correctness and test adequacy; security/data/release audits require both a changed sensitivity category and its configured risk threshold. Prompt words and background repository domains do not select audits. Add and retain an explicitly requested reviewer with `--add-reviewer test_reviewer` (repeat for other roles). Existing legacy selections remain. A file Git identifies as binary with a regular, non-executable file mode (an image, a PDF; not a library, bytecode or archive) is high risk and takes the full review profile. Dirty, unknown or otherwise incomplete source inventory, including source code that turned binary, cannot qualify; final verification rederives the plan and receipts bind its digest.

`python3 scripts/getzilla_report.py --since all --json` reports bounded local observations by route and session. Successful grant materializations are counts of persisted grants, not counts of human interventions. Fast-lane coverage uses measured admission with an explicit known/unknown denominator. Failed check/review outcomes are not confirmed defects. Exact commit/line denominators require a complete Git inventory. Costs, CI minutes, confirmed before-merge findings and introduced tracked evidence at the actual merged head remain null when their evidence is unavailable; session end is not merge evidence.

Import provider facts explicitly with `python3 scripts/getzilla_report.py --import-observations .getzilla/runtime/scratch/observations.json --json`. The bounded JSON list uses schema_version 2, stable event_id, UTC at, event (`ci`, `merge`, `cost`, `finding`), route_id, session_id, exact head/base/tree, source (`github`, `codex`, `bandit`, `review`) and source_ref (a stable provider ID). CI uses seconds; cost uses amount and currency USD; a finding uses finding_id and confirmed. No automatic provider call or authority is created. Unknown costs remain null; an observed zero is zero. Malformed rows, conflicting replays and unsafe files are disclosed as coverage gaps. The journal is ignored runtime evidence; these observations do not establish savings or the issue's empirical targets by themselves.

Historical mistakes are preserved byte-for-byte in [dated incidents](../engineering/incidents/README.md), with source ranges and hashes. [Recurring lessons](../engineering/mistakes.md) link distinct occurrences and countermeasures. Root [mistakes.md](../mistakes.md) retains the compatibility entrypoint and exact governance projection.

Getzilla installs a local Grok/Codex-style agent workflow into another repository. The short path is:

1. inspect a target repository without changing it;
2. apply the accepted plan as a reviewed branch change in the target repository;
3. let the agent route the task on its own branch; create a runtime change package when the selected delivery lane requires one;
4. run local verification and review evidence;
5. ship through a pull request instead of trusting chat output.

External merge checks follow repository visibility: GitHub Actions for public repositories, paid Trust CI with its configured signed approvals and holdout checks for private repositories. Local exploration and installation planning do not grant merge authority.

The historical issue170 publication has one narrow source-data catalogue entry:
`engineering/benchmarks/issue170/upstream-source.tar.gz`. Admission requires original
commit `b106b5cc5acc0dbbe4d3112446512a077cea546f` in the candidate ancestry, the unchanged
complete publication tree, exact original blob/size/SHA-256 and checksum manifest, and
bounded complete gzip/tar validation. The assessment retains every member path,
size, mode and digest. It does not extract or execute archived source. This entry
forces high risk, the full profile and code/security/data/release reviews. The four
original binary artifacts retain their high-risk classifications. Other archives,
renamed copies, substitutions and missing provenance remain incomplete; this is not
a general binary exception or a current runtime/source execution permission.

## Working order

Route the task automatically and explore on its own branch. Keep bounded low-risk exploration free of a change package or review wave until delivery needs them. Commit the candidate and reconcile the route with its exact diff before selecting reviews and final verification. The [delivery contract](../AGENTS.md#delivery-contract) defines light, full and release qualification; [QUICKSTART.md](../QUICKSTART.md) shows the commands. Nothing merges without the selected reviews, qualifying local evidence and required external exact-head checks.

## First run: simple path

```bash
git clone https://github.com/Dimkox/Getzilla.git
cd Getzilla
python3 scripts/getzilla_doctor.py --offer-install
python3 scripts/install_into.py --plan /absolute/path/to/your/repo
```

For an existing repository the installer only reads and reports a plan. Apply that plan manually as a reviewed change in a normal branch of the target repository. For a brand-new Linux target, use an absent path:

```bash
python3 scripts/install_into.py --materialize-new /absolute/path/to/new/repo
```

Then open the target in your selected coding agent (`qwen`, `codex`, `claude`, `gemini`, `copilot` or `grok`), trust the project folder and its hooks, and give one concrete task. The local loop is:

```bash
cd /absolute/path/to/your/repo
python3 scripts/getzilla_route.py "Добавить поведение с явными критериями приёмки" --session first-task --json
python3 scripts/getzilla_status.py
```

This starts the local task. Follow the [quickstart delivery steps](../QUICKSTART.md) to select a package, reviews and final verifier from the actual diff. An admitted light change uses `--mode fast` without a package; full delivery uses `--mode pr` and a typed runtime package unless the existing low-risk docs/micro exemption applies. Fast can still discover the full test suite. Local work does not grant merge, deployment or production authority.

## What this repository contains

The [ADLC handoff map](adlc-handoffs.md) records phases, owners, existing artifacts and evidence gaps. The [media design](media-production.md) and [ADR](../engineering/adr/0002-media-production.md) include a bounded offline synthetic example under `examples/media-design/`. It is available in the source checkout/archive; the consumer installer does not install it. It performs planning only, with execution and paid operations disabled.

- `scripts/install_into.py`: read-only install planning for existing repos and no-replace materialization for absent repos.
- `.agents/skills/`: domain skills for agent work, including Bitrix, API/events, frontend, data, security and release tasks.
- `.getzilla/`: local routing, verification, architecture, governance and receipt code.
- `factory/`, `delivery/`, `pilot/`: default-off factory, staged delivery and pilot boundaries.
- `trust-ci/`: separately deployed merge authority for private repositories. Public repositories use GitHub Actions; local installation does not deploy either service.
- `.getzilla/runtime/changes/` and `.getzilla/runtime/reviews/`: ignored local task packages and evidence. Historical tracked `engineering/changes/` records stay unchanged; `decisions.md` and `mistakes.md` retain durable lessons.

## What this is not

- It is not a hosted SaaS.
- It is not a CI service. `python3 scripts/getzilla_ci.py --plan|--write --target <repo>` selects the gate by repository visibility: public → a pinned, read-only GitHub Actions workflow; private → Trust CI (no workflow).
- It is not an automatic merge bot.
- It does not make the agent a production operator by default.
- It does not turn local receipts into merge authority.

## Fail-closed boundaries and current limits

Fail-closed here means that unclear, unknown or out-of-policy input is rejected instead of guessed through.

Boundaries that currently cut execution:

- The installer plans existing repositories read-only. New-target materialization refuses existing targets, symlinks, special files and platforms without the required no-replace filesystem primitives.
- Closed schemas reject unknown keys, malformed JSON and unsupported versions.
- Workflow-source adapters parse bounded artifacts. They do not execute imported shell commands, call networks or ask an LLM to interpret foreign workflow text.
- PR verification leaves the `docs-state-focused` profile when a changed path is outside the explicit allowlist, when Git status is ambiguous, or when the comparison base cannot be trusted. This profile is distinct from measured light-lane admission.
- Merge authority is outside chat and local receipts. It requires a pull request and the configured external checks on its exact head SHA: public GitHub Actions or private App-owned `adaptive-trust-ci/verified@<policy-sha12>`, plus applicable approvals.
- Providers, pilot flows, Linux setup and factory publication are default-off unless a separate operator action enables them.

Known weak seams this line is closing:

- A prose claim is not evidence that a live check exercised the risky path.
- An empty acceptance-criteria set is not coverage.
- A receipt fingerprint without the bound file is not durable evidence.
- A timeout or interrupted verifier is incomplete, not a pass.
- A restarted attempt cannot reuse an old model/config/profile identity without requalification.

Current source admits a light lane for a complete clean low-risk diff of at most 50 added plus deleted code lines, with sensitive paths checked before ordinary tests and prose exclusions. It needs no change package and keeps one ordinary code review as the floor; configured or explicitly retained additional reviews still apply. Full CI remains required. The light lane ships in published `v2.3.1`. Liqvera is a completed owner-accepted factory-built product; empirical autonomy qualification and production authority remain separate.

## Advanced startup baseline

**Step zero, before all other startup work:** [measure resources](../AGENTS.md#mandatory-startup-algorithm-measure-then-dispatch)—physical/online logical CPUs, process affinity, effective cpuset and finite cgroup quotas; try a bounded child-only affinity expansion when appropriate, derive verified effective capacity and record the snapshot. Only then inspect backlog/routes, build dependencies and dispatch all independent route-permitted work in parallel, spreading eligible heavy work across that capacity. Isolated writer ownership comes next, followed by verification/delivery gates. Remeasure every startup: the September 26 observation of **14 physical / 28 logical CPUs**, with default affinity exposing 22 and a verified `taskset -c 0-27` child exposing 28, is not a permanent guarantee.

The second startup step records trusted base/HEAD and dirty inventory. The merged [fail-closed scope selector](#verification-scope-selection) runs inside the final PR/release gate, after source commit and runtime report persistence and before that gate's heavy checks. Light delivery instead requires positive admission in its final `--mode fast` gate; release mode remains separate. Its closed focused inventory admits named docs/state paths, tracked `packages/**` release bytes, and exactly five binding test modules: `tests/test_structure.py`, `tests/test_project_state.py`, `tests/test_manifest_package.py`, `tests/test_workflow_sources.py` and `tests/test_repo_router.py`. Only that inventory may skip coverage/full discovery/PostgreSQL; all other executable changes, non-admitted paths or ambiguous inventories require full verification.

The past observation of **controller + 12 child-agent slots**, the route's routing cap and test-process workers are separate limits; discover the current harness slots at startup. Keep one writer per isolated task/route/branch/worktree; independent isolated writers may run concurrently. An exact delegated branch push before verification is labelled **UNVERIFIED transport only**. Protected/shared branches prohibit direct pushes; merge requires a PR, the configured public Actions or private Trust CI checks on the exact head and all applicable approvals.

## Task continuity and context binding

The canonical task envelope is `.getzilla/runtime/routes/<route-id>.json`. Session and global active-route files are projections; a global read is discovery, not permission to mutate a modern task. Bind the actual caller with `GETZILLA_SESSION_ID` (preferred over `CLAUDE_CODE_SESSION_ID`) or the route CLI's `--session`. Missing or `manual` session identity cannot authorize worker start, grant issue/consumption, reconciliation, completion or cancellation.

Ordinary substantive input continues the same unfinished task, including `ready`, without replacing its original text, source/base or writer. Each amendment remains ordered until explicitly synchronized into the selected typed package. A bare status/continue, empty input or system notice adds no amendment. Identical text is retained unless an actual stable input event ID proves exact replay; session IDs are not event IDs. A collision is refused.

```bash
python3 scripts/getzilla_route.py --show --session SESSION --json
python3 scripts/getzilla_route.py "An additional acceptance condition" --session SESSION --event-id INPUT_EVENT
python3 scripts/getzilla_route.py --continue ROUTE_ID --session SESSION
python3 scripts/getzilla_route.py --continue ROUTE_ID --session NEW_SESSION --expected-epoch EPOCH --expected-revision REVISION --request-id HANDOFF_ID
python3 scripts/getzilla_route.py --new-task "A deliberately new task" --session SESSION
```

Cross-session handoff uses the exact observed route epoch and state revision, requires a provably idle worker ledger and rotates authority once. Retry the same request after partial projection publication; never copy an old grant or change a worker's task identity. A new task always receives fresh route/logical identities, even with identical text, and refuses an open package or active/interrupted worker. Close the prior package/task through the normal lifecycle first. `Stop` reports unresolved scope/evidence and never completes a ready task automatically.

Supported automatic legacy startup has narrower admission than explicit normalization: it requires a canonical route and an identified matching owner, preserves stored long originals and never retags workers or acknowledges pending/rejected scope. Exact released modern routes can also acquire a lease. See [workspace lease and SessionStart admission](../engineering/runbooks/agent-procedures.md#workspace-lease-and-session-takeover) for refusal, replay and remaining #619 work.

| Field or boundary | Meaning |
| --- | --- |
| `task`, `logical_task_id`, `origin_session_id` | Original task and originating identity; unchanged across package attachment, acknowledgement and reconciliation |
| `session_id`, `authority_epoch` | Session owner for unleased routes; transport correlation and lease epoch for leased routes. Old authority fails after handoff |
| `state_revision` | Canonical route compare-and-swap revision; handoff expects the exact observed value |
| `context.revision` | Scope revision; intake, rejection and acknowledgement invalidate earlier context evidence |
| Pending queue | At most 16 entries, 8192 UTF-8 bytes each and 65536 bytes in total |
| Original input | New task at most 65536 UTF-8 bytes; larger stored legacy originals remain intact |
| Rejected input | One bounded NOT-admitted digest/byte-count latch; qualification remains blocked until exact resolution |
| Display | At most 16384 UTF-8 bytes, with omitted-byte count and a full canonical recovery path |

Overflow does not discard earlier scope or imply that the new input was accepted. After making queue capacity available, an exact rejected queue input can be resubmitted. An oversized input requires its original UTF-8 bytes again, either in the acknowledgement request or a safe repository-relative file of at most 8 MiB. Incorporation names existing typed IDs; withdrawal names a genuine current user decision and event. Do not invent withdrawal, summarize away scope or infer approval from incorporation.

For a package route, update both `change-spec.yaml` and `requirements.md`, validate their real contents, then submit a repository-relative JSON file with `python3 scripts/getzilla_route.py --session SESSION --ack-scope PATH`. The closed request has these fields; replace all illustrative identities and digests with the observed values:

```json
{
  "version": 1,
  "operation_id": "scope-sync-1",
  "route_id": "ROUTE_ID",
  "logical_task_id": "LOGICAL_TASK_ID",
  "authority_epoch": 0,
  "revision": 1,
  "spec_digest": "<64 lowercase hex>",
  "requirements_digest": "<64 lowercase hex>",
  "items": {
    "original": ["OBJ-001"],
    "scope-item-id": ["AC-001", "INV-001"]
  }
}
```

Only named pending IDs clear. Every mapping names an objective, acceptance criterion, invariant or forbidden-outcome ID in the validated current spec. Original scope also needs explicit mapping; this is incorporation metadata, not semantic acceptance or a passing checkpoint. The raw requirements digest and canonical typed-spec digest bind the same selected package. A package-first interrupted transaction is recoverable only by exact retry; altered/ahead transactions remain blocked. Scope acknowledgements live outside the bounded source-checkpoint collection.

Optional `resolve_rejected` contains `id`, `action`, and exactly one of `text` or `text_path`. For `action: incorporated`, add `targets`; for `action: withdrawn`, add the actual `user_event_id` and a nonempty `decision` of at most 4096 UTF-8 bytes. The resupplied input's digest and byte count must match the rejection. Its raw bytes are not copied into the route metadata.

Python consumers use the shared APIs after adding the repository's `.getzilla` directory to their module path:

```python
from getzilla import continuity, state

state.bind_session(actual_session_id)
route = state.get_active_route(root)
task_id = continuity.task_identity(route)
observed = continuity.context_binding(root, route)
```

`context_binding(root, route=None, *, discovery=False)` returns a fresh versioned value containing `route_id`, `logical_task_id`, `authority_epoch`, `context_revision`, `change_id`, explicit package/no-package `variant`, `package_path`, `spec_digest`, `requirements_digest` and canonical `digest`. `discovery=True` is read-only and grants no mutation authority. Keep the captured value unchanged. A no-package binding is allowed only for an actually eligible low-risk light/docs-micro route, never as fallback for unsafe or mismatched package state. Lifecycle/progress consumers use `task_identity` across package attachment; a one-time consistent legacy migration freezes its prior identity and never retags active workers.

Verification captures context before work and compares it under the task transition lock at publication, storing the observed value unchanged. Pending/rejected scope, stale acknowledgements and changed package documents block qualifying fast/full/focused evidence even at unchanged HEAD. Every receipt consumer and completion-claim check revalidates that binding. Cancelled/interrupted observations never become PASS.

Each modern review report contains exactly one standalone line `reviewed-context-digest: <64 lowercase hex>` from the context actually inspected. Registration passes that same digest using `--reviewed-context`, together with `--reviewed-commit`. The hash binds those actual report bytes. Missing, duplicate or old markers are refused; a current CLI argument cannot relabel an old report. Existing report/source/architecture/review-plan and security checks remain in force. Legacy evidence is compatible only with a proven unchanged, unamended legacy task without handoff; draining an amended queue does not restore legacy compatibility.

## Current state

Identity: **2.3.1**, published as [v2.3.1](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.1) on 2026-11-24T21:54:59Z from main commit `bf82ca5c7c26331baa7e86d947057d56179cc753` (tree `630c703be6d5f5251ea115da2b313adb28bc5dda`, annotated tag `a5ec4d0380ace424e02784386a11c021e475ed6a`), with ZIP and checksum assets. This publication does not establish installation, provider activation or production acceptance. `main` is ahead of the tag; the Unreleased section of [CHANGELOG.md](../CHANGELOG.md) lists those changes. Fetch current refs to establish the source head; dated observations below do not cap the current source inventory. The prior release [v2.3.0](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.0) stays immutable: published 2026-10-21T11:01:37Z, annotated tag `815aeabc5d215d65e72651692a6457920de9fa71`, commit `2bb417431f1e4b9494e4af71ebf27adb1d04d898`, tree `81076df2cd7db8713f7178ead66ebaa2728f861e`.

Current observation on 2026-11-30: `main` was `196fc8cba793b629618d8de38cc6f1b7c118de9a`, 103 merged pull requests after the v2.3.1 tag; refresh refs before continuing. The live source of current work is the L5 program [#563](https://github.com/Dimkox/Getzilla/issues/563), and [START_HERE.md](../START_HERE.md) owns the handoff. Merges require exact-head Actions `linux` and `windows` checks on an up-to-date PR head and an independent review. Historical observation on 2026-11-19: `main` was `e99548d7cefca730cfad63c2f8cea1afe67bacd8`. `PROJECT_STATE.json.current_continuation` then scoped all 64 originally inventoried open issues, regressions #433 and #434 and open PRs #425, #411, #393 and #318 on `integration/all-fixes-20261117` for one combined PR and the 2.3.1 release. Release PR #425 delivered v2.3.1; the reconciliation left 51 of 68 issues open. Public Actions `linux` and `windows`, App ID `15368`, were the required checks observed then; this is a settings observation, not a successful exact-head verdict or completed independent security rollout. The old October 24 issue #134 handoff is preserved separately as historical provenance.

The finished PR #79 contour (`fix/codex-cmd-hooks-20261011`, route `43786cadd549`, [source package](../engineering/changes/20261012-task-43786c/brief.md)) is kept in `historical_pr79_continuation`. Today, reports and receipts live in ignored runtime storage under `.getzilla/runtime` and in portable evidence exports, not in committed Markdown. PASS receipts require `--reviewed-commit <exact-full-sha>`; runtime consumers recheck exact reviewed HEAD/tree and the report-content hash. Historical tracked receipts retain their legacy compatibility rules. Public Actions linux/windows provide the required exact-head checks. The historical private Trust CI identity is `adaptive-trust-ci/verified@06ecf1c875bc`, App ID `<redacted-app-id>`; this record is not fresh verification. Conditional AGENTS L5 covers exact-grant merge/tag/release after checks, independent review and resolved threads; production mutation, deploy, external writes and human security approvals remain separate.

The native harness executes local tasks. Local source work does not require daemon or provider activation. Claw production work follows the owner's current task and exact scoped authority; finish available preparation and actual permitted operations without re-requesting existing authority. Missing legal wording approval, human security approval or exact operation access still blocks only its dependent action. The [historical M8 package](../engineering/changes/20261004-task-b25860/brief.md) and predecessor release records remain dated provenance.

Historical pre-publication core observation: the conditional source included the frozen test-only025 [cursor reset seam](../factory/tests/postgres_fixture_reset.py), its two unchanged-boundary callers and narrowly typed lock-refusal acceptance controls. Pending joined-fitness/source-acceptance statements in that old record remain dated provenance, not current release instructions. F's026 inventory/runtime work remains absent.

The source tree also carries closed default-off BB contracts, an authenticated offline-only model-rotator registry, a bounded explicit-root VibeVM package store, and an opt-in offline Linux setup manager. U4/macOS remains excluded; no component activates providers, models, services, deployment, or production authority.

| Layer | Dated source and runtime observations |
| --- | --- |
| Historical core observation | Historical `main` was `3f41be92161fef451a2dfa7451eb458ce8f022b3`; the pre-publication core comparison base was `63799f8760d3a55028d83ab5ff0116ececf8f7d1`, with source/PR/check/merge/tag unknown in that dated candidate record. The predecessor publication is preserved in `historical_v2_1_1_published_release`; current Getzilla publication is in `published_release`. Historical `2.1.0` custody retains exact source `e5856acfd4bc7a186f40a740b54ec86459462db5`, tree `0dfa04f3ec3ea9c7a04c723e9d127603fc72999b` and its unchanged ZIP/sidecar hashes in `PROJECT_STATE.json`. |
| 2.1.0 candidate capabilities | U5 prediction artifacts are observation-only and require declared history before they can report availability. U6's pinned FPF snapshot can only emit deterministic evaluation evidence; external qualification remains `not_qualified`/not established and all authority effects remain `none`. |
| Installed L5 (September 19) | Primary Qwen is accepted at `f12807c2` / `qwen-omni-intl`; Grok stays accepted at `26a0d3d`. Both are **active and enabled**. Separate Omni remains at `e7d0f72`. |
| Proven runtime result (September 19) | Primary Qwen Omni produced `artifact_ready` in **4.991 s**, usage **766/195**; separate readback made zero POSTs. Grok previously completed in **26.947 s**. [Exact evidence and limits](../engineering/runbooks/l5-primary-continuation-2026-09-19.md). |
| Completed product | M8 **DONE**: owner confirms the working Liqvera Mezo Buildathon demo was built by this factory. Released `v0.0.5` source `19284fb07fedd4909672c7e9a641cb066efbb7cc` pins factory `v2.0.19` / `cb9af4073ba6c3d515145164d771c75ebdfa3224`. Accepted-product dependencies and M8/M9 follow-up planning are unblocked; [exact provenance and boundaries](../PROJECT_STATE.json) distinguish owner acceptance from runtime telemetry. |
| Bounded owner autonomy | One accepted Liqvera case qualifies the enabled local M8 owner policy. Accounting and human readiness are complete by explicit owner confirmation; numeric totals remain unknown. The policy expired on 2026-11-04, so activation now denies until a new owner policy exists; see [Bounded local M8](#bounded-local-m8). Initial L1 admits only local reads/tests; ceiling L2 confers no external authority. |
| Remaining acceptance | Empirical M7 durable current lookup and exact-profile evidence, general M9 signed environment/recovery qualification, and factory-runtime public-site publication remain unestablished. Another first completed pilot is not required. |

Historical `v2.0.19` delivery records the source line through PR #193 in release-sync PR #189. Its [release-sync change package](../engineering/changes/20260922-release-v2-0-19-from-candidate-5d93fc3-0ea342/brief.md) and [artifact-child package](../engineering/changes/20260924-build-v2-0-19-artifact-child-from-merged-release-09407b/brief.md) preserve separate source verification, artifact provenance and publication; they do not instruct another artifact build, tag or release of published `v2.1.1`.

Source templates default to live execution off. The observed Qwen and Grok services use separately provisioned configurations with live execution explicitly enabled.

- Current source adds [`getzilla-landing-submit`](../engineering/runbooks/l5-provider-failover.md): durable text/safe-DOCX submission through Qwen → Grok → OpenAI → Claude → OpenRouter, authenticated capability/attempt APIs, and atomic SQLite observations. Ambiguous submissions reconcile the same child; existing artifacts prevent further generation. Grok and primary Qwen now have accepted direct runtime results; the three added providers/full chain remain unqualified for inference. Monetary cost remains unknown; publication stays separate.
- Trust CI repository-scoped immutable profiles are implemented in code and documented by the example catalog; the worker uses `TRUST_CI_HOLDOUT_PATH` and `TRUST_CI_HOLDOUT_HOST_PATH` as independently configured trusted roots, validated binary-first before dependency construction. The capability is pending a separately reviewed and approved server-side policy/holdout installation; no deployed policy or branch protection is changed by it.

Start with [START_HERE.md](../START_HERE.md) and [PROJECT_STATE.json](../PROJECT_STATE.json). Runtime operation is described in the [L5 runbook](../engineering/runbooks/l5-production-runtime.md); milestone acceptance remains in the [roadmap](../DARK_FACTORY_ROADMAP.md). Delivery is PR-only. Public Getzilla requires Actions linux/windows on the exact head; private installations use the App-owned policy-epoch Trust CI check. Local receipts are preflight evidence and never create external attestation or bypass branch protection.

## Optional Python test workers

Without opt-in, fast verification and the Trust runner keep their existing behavior. Unconfigured Core PR/release verification selects `min(6, max(1, capacity - 2))` workers from live affinity or CPU-count fallback and the visible finite Linux quota. It subtracts a two-CPU margin, keeps at least one worker and caps the request at six. A private test child runs sequentially. Saved startup records do not widen the current affinity or increase this default.

To select the existing automatic policy, create `.getzilla-test-runner.json` containing `{"schema_version":1,"workers":"auto"}`; `GETZILLA_TEST_WORKERS` overrides the requested value after the configuration file is validated. Accepted requests are `auto` or an integer from 0 through 64. Explicit integers are not quota-clamped, and `GETZILLA_TEST_WORKERS=0` selects sequential execution. An explicit allocation takes precedence over the PR/release default, so a coordinator can share its measured CPU budget across concurrent tasks.

The common budget reserves two from total host logical CPUs, then caps by actual process affinity (which includes online/cpuset constraints) and finite visible ancestor quotas. Host28 with affinity22 gives22; a verified26-CPU child gives26. Explicit28 also caps at26. Unknown affinity uses one worker. Finite quotas use `max(1, quota // period)`; unknown quota also caps at one. The helper does not widen affinity or establish hidden limits, reserved CPU time, PID or memory capacity. All concurrent heavy workers share this budget.

On Windows, `auto` uses the minimum of 28 and the logical CPU count; Windows has no cgroup quotas or `sched_getaffinity`. Each owned child starts suspended, joins its own Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and no breakaway right, and only then runs. Cancellation, timeout, the output limit, normal child exit and controller exit therefore end the whole process tree, including descendants whose parent already exited. This is the counterpart of the POSIX session that the runner stops with `SIGTERM`, then `SIGKILL`.

Where this runner cannot provide its required parallel-process cleanup (a POSIX session or a Windows Job Object), a positive request selects the existing `unittest-degraded` engine before execution. Supported parallel execution retains its strict pins; measured serial execution retains pinned coverage. An actual failed parallel run is never retried serially. The implementation lives in `.getzilla/getzilla/python_test_runner.py` and its private `_cpu_capacity.py` helper; native Windows and older-interpreter qualification remain separate from fixture-based evidence.

Core reports show the selection source, requested and effective worker allocation, observed bounded capacity when read, backend, test budget and terminal state. Zero workers denotes sequential execution; the module-based coverage fallback caps its allocation by the module count. An allocation is a ceiling, not reserved CPU time or available PID/memory capacity. The Core test budget defaults to 900 seconds. An operator can set `GETZILLA_TEST_TIMEOUT` to whole seconds from 1 through 86400, or to the literal `unlimited` for no deadline; any other value is refused before tests start. The `test_timeout=` summary and the `test_timeout_seconds` detail of the `python-unittest` check name the budget that the tests ran with: `<N>s` and `N`, or `unlimited` and `null`. The same setting replaces the 720-second budget of the full Factory live suite inside the local factory live cell; that cell keeps its own bounded deadline. CI does not set it, so CI keeps its own job limits. A timeout fails verification and cannot qualify partial coverage. Inspect the allocation and start a fresh full PR gate with `GETZILLA_TEST_WORKERS=N python3 scripts/getzilla_verify.py --mode pr`, where `N` fits the task's available measured allocation. The runner does not retry automatically or increase the timeout.

## Bounded local M8

The owner-approved policy requires **one** completed owner-accepted factory task; Liqvera supplies that case with immutable product/factory provenance. `factory/src/getzilla_factory/owner_autonomy.py` consumes the typed policy, case and activation contracts in `factory/contracts/jsonschema/owner-autonomy.v1.schema.json`; `scripts/getzilla_m8.py` invokes the actual admission consumer. This is an additive offline control. It does not invoke providers or execute arbitrary commands. Owner-confirmed accounting and human readiness are not external signed Trust CI approvals; unavailable cost/intervention totals remain `null`.

The separate cohort evaluator explicitly supports legacy `CohortEvidenceV1` (minimum30, unchanged schema/digest domain) and `CohortEvidenceV2` (minimum1, `earned-autonomy.v2.schema.json` and distinct V2 domain). Nested M7/tuple/task and recommendation/profile records remain V1; M9's exact-V1 handoff does not accept V2. Neither cohort version bypasses blocked empirical M7 currentness.

From a source checkout with an actual compatible active route, run:

```bash
python3 scripts/getzilla_m8.py status
python3 scripts/getzilla_m8.py activate
python3 scripts/getzilla_m8.py admit --action local_read
python3 scripts/getzilla_m8.py admit --action local_test
python3 scripts/getzilla_m8.py revoke
python3 scripts/getzilla_m8.py admit --action local_test
```

The first status denies with L0 if activation is absent; activate and eligible admissions return L1. Revoke succeeds and subsequent admission denies with L0 and exit 2. Records live only in ignored `.getzilla/runtime/owner-autonomy/`, are immutable, expire after at most one hour, and bind this clone/worktree, current Git HEAD and complete Git-visible tracked/untracked bytes/modes, authoritative route semantics, policy and accepted case. Ignored runtime/dist files do not invalidate activation; unsafe links, credential paths and inventory/read bounds fail closed. A fresh clone with no active route denies: continue or route the task through the normal workflow, never fabricate a route for activation. Medium-risk API work with base/contracts profiles and no human gates permits only local reads/tests; high risk, security/production scope or required gates are unsupported. Phase/timestamps alone are not authority changes. The policy in `factory/runtime/owner-autonomy-policy.v1.json` expired at 2026-11-04T00:00:00Z. Since then every activation and admission denies (with `policy_expired` once its inputs load) until the owner approves a new policy with a later expiry. Changed, missing, malformed, disabled, expired or revoked inputs deny each use. To renew an expired activation, remove only that clone's ignored `activation.json` and activate against its current source; a revocation tombstone requires a new explicitly authorized owner policy. L2 is a ceiling, not automatic promotion: local edits or expanded actions require a separately reviewed policy/consumer change and owner authorization. Roll back by revoking activation and disabling the owner policy; legacy V1 consumers continue to require thirty. Merge, provider execution, deployment, publication and production retain their independent exact grants and external gates.

M9 already evaluates one-step preview/staging/bounded-canary decisions with an in-memory adapter and stop/reduce/previous-artifact recovery. Actual M9 qualification still requires signed artifact inputs, the applicable environment/provider deployment, exercised recovery and human production authority; this M8 change does not activate M9.

Version 2.3.1 was published as v2.3.1 on 2026-11-24. The next version stays a candidate until its exact merged tested source passes the required gates and GitHub Release publication occurs. ZIP/checksum assets are published through GitHub Releases; ZIPs are not source Git content. Published releases and their checksums remain immutable history.

## Как пользоваться опубликованной версией 2.3.1

v2.3.1 опубликован 2026-11-24 из коммита main `bf82ca5c7c26331baa7e86d947057d56179cc753` (релизный PR #425); ZIP и контрольная сумма доступны в GitHub Releases. Установщики из [README](../README.md#try-it) и [QUICKSTART](../QUICKSTART.md) ставят этот тег. Предыдущие релизы, включая v2.1.1 из PR #238, остаются неизменяемой историей. Наличие исходников F/G не означает их принятие, развёртывание Trust CI или готовую автономную фабрику. BB, rotator, VibeVM, FPF, prediction и Linux setup остаются выключенными по умолчанию; полный внешний пилот и эксплуатационная квалификация не подтверждены. U4/macOS в этот объём не входят.

1. Получите исходники и зафиксируйте, что именно проверяете:

   ```bash
   git clone https://github.com/Dimkox/Getzilla.git
   cd Getzilla
   git fetch --all --prune
   git switch --detach v2.3.1
   git rev-parse HEAD
   ```

   Это неизменяемый опубликованный снимок `bf82ca5c7c26331baa7e86d947057d56179cc753`. `main` уже ушёл вперёд: неопубликованные изменения перечислены в разделе Unreleased файла [CHANGELOG.md](../CHANGELOG.md). Для новой задачи создайте отдельную ветку от актуального `main`. Перед дальнейшей работой выполните измерение CPU/affinity/cgroup по AGENTS.md и сохраните результат локально; затем прочитайте START_HERE.md, PROJECT_STATE.json и AGENTS.md. Команды Git создают локальную копию/обновляют refs, но не меняют удалённый репозиторий.

2. Проверьте инструменты:

   ```bash
   python3 scripts/getzilla_doctor.py --offer-install
   ```

   Doctor выводит состояние и предложения установки; он не устанавливает зависимости за вас. Для локального стека нужны Python ≥3.10 и Git ≥2.34; для Python-пакета factory — Python ≥3.11. Нужен один агент: Qwen Code (по умолчанию), Codex, Claude Code, Gemini CLI, GitHub Copilot CLI или Grok Build. Установщик из README ставит выбранного агента; `getzilla setup-agent --agent <name>` настраивает его модели. Node/npm, PHP/Composer нужны соответствующим профилям, Docker — отдельному операторскому/проверочному окружению. Старый `scripts/bootstrap.sh` удалён; используйте явные команды doctor/install из этого README.

3. Сначала получите план для явно выбранного своего репозитория:

   ```bash
   python3 scripts/install_into.py --dry-run /absolute/path/to/your/repo
   # Эквивалентный явный режим:
   python3 scripts/install_into.py --plan /absolute/path/to/your/repo
   ```

   План — JSON с управляемыми файлами, конфликтами и советами по зависимостям. Эти режимы читают существующую цель, не переписывают её и не запускают dependency runner. Примените план обычным проверяемым изменением в отдельной ветке своего репозитория. `--force` запрещён.

   Для нового проекта на поддерживаемом Linux выберите ещё не существующий путь:

   ```bash
   python3 scripts/install_into.py --materialize-new /absolute/path/to/new/repo
   ```

   Эта команда создаёт файлы: сначала проверенный соседний staging-каталог, затем атомарно публикует новую цель. Существующая цель, symlink или отсутствие требуемых no-follow/renameat2 возможностей приводят к отказу. Установка доставляет ядро (scripts/, .getzilla/, AGENTS.md) и адаптеры выбранных агентов; factory/ и другие компоненты добавляются по требованию (`getzilla components add factory`); не запускает сервис, миграции или inference. trust-ci/ и GitHub Actions не устанавливаются. Архитектурные system.yaml/rules.yaml/adoption.json принадлежат целевому проекту и требуют отдельного ручного принятия.

4. Откройте целевой проект в выбранном агенте (`qwen`, `codex`, `claude`, `gemini`, `copilot` или `grok`), доверьте папку проекта и проверенные project hooks (в Grok Build — один раз через `/hooks-trust`) и сформулируйте одну конкретную задачу. UserPromptSubmit создаёт локальный маршрут. Если интеграция не вызвала hook, создайте его явно:

   ```bash
   cd /absolute/path/to/your/repo
   python3 scripts/getzilla_route.py "Добавить нужное поведение с указанными критериями приёмки" --session first-task --json
   python3 scripts/getzilla_route.py --show --json
   python3 scripts/getzilla_gate.py status
   python3 scripts/getzilla_status.py
   ```

   `getzilla_route.py` создаёт предварительный маршрут. Для полного пути создайте пакет командой `getzilla change start`; при существующем пакете повторный `start` пропустите. Измеренный light lane не требует пакета; сохранено и существующее исключение для low-risk docs/micro. Создание маршрута/пакета пишет локальное состояние .getzilla/runtime/active-route.json и .getzilla/runtime/changes/<id>/ (старые пакеты в engineering/changes/ — история). Не перезаписывайте уже активную задачу новым маршрутом. Используйте `/getzilla-delivery`: только выбранные allowed_agents, один write_agent на изолированную ветку/worktree, проверки и независимые reviewers. Если route.human_gates содержит scope_and_design_approval, человек сначала утверждает конкретный scope/design; `getzilla_gate.py decide` лишь фиксирует уже принятое решение, не выдаёт внешнее разрешение. Production/external actions требуют собственного точного делегирования и применимых внешних approvals.

5. Для уже реально созданного дочернего агента heartbeat/watchdog дают наблюдаемость. Hook SubagentStart регистрирует его автоматически; при отсутствии hook:

   ```bash
   python3 scripts/getzilla_agent.py start --agent-id child-1 --agent-type SELECTED_ROLE
   ```

   SELECTED_ROLE берите из маршрута; сохраните возвращённые generation, route_id и task_id. Ниже замените GENERATION/ROUTE/TASK точными значениями ответа, а не названием задачи:

   ```bash
   python3 scripts/getzilla_agent.py heartbeat --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK
   python3 scripts/getzilla_agent.py progress --agent-id child-1 --generation GENERATION --route-id ROUTE --task-id TASK --checkpoint implementation
   python3 scripts/getzilla_agent.py watchdog
   python3 scripts/getzilla_agent.py watch --iterations 12 --interval 5
   python3 scripts/getzilla_status.py
   ```

   heartbeat/progress обновляют локальный agent-state.json; watchdog/watch читают диагностические записи и печатают JSON. По умолчанию предупреждения начинаются после 180 секунд без heartbeat и 600 секунд без полезного checkpoint. Watch ограничен числом итераций; фонового daemon нет. Свежий heartbeat не доказывает продвижение. При зависании: status-request → реальное сообщение контроллера → status-ack после ответа. Для восстановления: interrupt-request → реальное native interrupt → interrupt-ack после наблюдаемого подтверждения → resume → native followup тому же агенту с новой generation. Watchdog сам никого не прерывает и не заменяет writer; подробные команды — engineering/runbooks/local-agent-watchdog.md.

   Отдельный детектор замечает три одинаковых завершённых провала теста, сборки или линтера при неизменном исходном коде. Следующий точный повтор останавливается. `getzilla agent progress-inspect --session-id SESSION` показывает наблюдения; `progress-recover` разрешает одну попытку после новой диагностики. Длительности, время, адреса и временные каталоги в выводе не делают провалы разными. Второй детектор следит за `gh`: повтор нерешённого `gh run rerun` или `cancel` останавливается до наблюдения `completed`; rerun с тем же провалом в двух последних попытках на текущем head останавливается; сетевой сбой получает 2 повтора с паузой 30 и 120 с; 4-й неизменный опрос статуса останавливается и предлагает `gh run watch`. Логи и состояния другого head или старой попытки считаются историческими и ничего не считают. Команды, границы поддержки и восстановление — [session progress](../engineering/runbooks/session-progress.md).

6. Проверяйте результат по файлам и свежему evidence, а не по сообщениям агента:

   ```bash
   git status --short
   git diff
   python3 scripts/getzilla_verify.py --mode fast --no-record --test tests.test_quality_gates --test tests.test_python_test_runner.NamedSmokeTests --budget 180
   python3 scripts/getzilla_status.py
   ```

   PR/release по умолчанию останавливают последующие проверки при первом отказе, неизвестном статусе или недопустимом skip. Отчёт сохраняет реальный результат и явно помечает незапущенные проверки; source-stability и финальный QG остаются обязательными. `--keep-going` собирает диагностику, сохраняя архитектурный preflight и правила admission. Именованный fast smoke требует чистый committed HEAD, `--no-record` и явные unittest-имена; бюджет subprocess — 1–180 секунд (по умолчанию 180), после таймаута добавляется ограниченная очистка процесса и проверка идентичности. Он не создаёт и не заменяет receipt. Полный успешный PR gate может занять больше 180 секунд; smoke или таймаут не заменяют его.

   После CPU-снимка и маршрутизации зафиксируйте trusted base/HEAD и staged/unstaged/untracked inventory. Именованные controls выше — observation, без receipt и scope admission. Затем все независимые route-selected reviewers проверяют кандидат; полные отчёты сохраняются вне Git: в папке evidence пакета `.getzilla/runtime/changes/<id>/` или в `.getzilla/runtime/reviews/<route-id>/`. Коммит отчётов и заморозка дерева не нужны. Выберите один финальный local gate: `python3 scripts/getzilla_verify.py --mode fast` для положительно допущенного light lane либо `--mode pr` для полного пути. PR/release selector выбирает scope по действительному base..HEAD и dirty inventory до тяжёлых checks; release сохраняет `--mode release`. Fast не обещает запуск только изменённых тестов. Зафиксируйте profile/reason, проверенные пути и skips; skipped не означает passed. Этот gate пишет локальный receipt в .getzilla/runtime/receipts/<route-id>/ и может идти параллельно с внешними exact-head checks — public Actions или private Trust CI — после точного delegated UNVERIFIED branch transport. Полный local gate до review не требуется. Status показывает evidence_gaps, package_incomplete и agent_diagnostics; изменение дерева делает прежние receipts устаревшими.

7. Доставка — отдельная ветка и PR. Условное AGENTS L5 разрешает merge/tag/release своего репозитория после зелёных exact-head checks, независимого review и закрытых threads, с точными action/resource grants. Прямой push в main запрещён. Public Getzilla требует Actions linux/windows; private consumer требует настроенный App-owned Trust CI и применимые подписанные approvals. Локальный PASS не заменяет внешнюю проверку. Production, deploy и external writes требуют отдельного точного разрешения.

   При отказе verifier изучите конкретный failed check, соберите связанные замечания в один ремонт тому же writer и повторите затронутые короткие controls. После независимого review сохраните полные отчёты вне Git, не меняя проверенный коммит; финальные локальная проверка и внешний exact-head check могут идти параллельно после явно делегированного UNVERIFIED branch transport. Identical merged tree без новых product changes — no-op, без нового полного прогона. При отказе установщика сохраните указанный stage для ручной инспекции, если сообщено `manual cleanup required`; не удаляйте неизвестную цель. При неоднозначном runtime/provider результате сохраните состояние и audit, выполните документированное reconcile, не повторяйте публикацию/inference вслепую. Для реального factory control plane и L5 нужны отдельные операторские конфигурация, зависимости, authority и rollout/recovery runbooks; установка локального стека сама их не активирует и не выдаёт live URL.

## Verification scope selection

At [startup](../AGENTS.md#second-mandatory-startup-step-select-verification-scope-before-heavy-work), after measured capacity and route/dependency scheduling, record trusted base/HEAD plus the staged/unstaged/untracked inventory. Bounded committed-HEAD controls are observations, without scope admission or verification receipts. Independent selected reviews precede the final qualifying local gate on the unchanged committed source candidate. Reports stay in ignored runtime storage; no report-only or freeze commit is needed. An admitted light change uses `--mode fast`; full delivery uses `--mode pr`, and release verification uses `--mode release`. The PR/release selector derives its disclosed scope before heavy checks. A named `--mode fast --no-record --test ... --budget 180` run is only a bounded observation, without a receipt or lane admission. Record profile/reason, exact identities, path digest and skips; no manual "factory unaffected" heuristic or historical component pass expands its closed allowlist. Historical evidence retains its original exact Git identity and scope and never becomes a fresh pass. The configured external exact-head checks (public Actions or private Trust CI) and applicable approvals remain mandatory. Ten minutes is an unconfirmed delivery target; serial PostgreSQL and Core/PostgreSQL overlap have not been optimized by this change.

`getzilla_verify --mode pr` and `--mode release` classify the changed-path inventory before choosing what to run. A release documentation/state successor changes only prose, the dated state model, tracked release bytes, and the modules that bind them; it cannot move an executed product statement, so it does not owe a full-suite coverage run.

Admission is decided by **explicit content role, never by the directory name alone**: named prose/dated state, tracked release bytes and exactly the five binding test modules listed below. Admitted content is re-derived by a module this lane itself runs (root identity, the dated state model and package bytes from the lockstep trio; README's Workflow-sources table from `tests/test_workflow_sources.py`; a delivered change package's route record from `tests/test_repo_router.py`), or has no machine binding to lose (per-change workflow records, ADRs, backlogs, reviews, runbooks). Two prose-looking classes are rejected even though they live under a documentation path — `docs/bitrix-local-AGENTS.md`, which `scripts/install_into.py` installs verbatim as `local/AGENTS.md` into every consumer Bitrix install (agent-executed instructions shipped as product), and any `<anything>/evidence/historical-*` bundle, whose bytes `tests/test_history.py` pins to a literal sha256 (declared-immutable evidence). There is accordingly no `docs/` prefix: admitted documentation is a named file set plus `docs/superpowers/plans/`, `docs/superpowers/specs/` and the `engineering/` prose directories, and a new prose file is not admitted until it is declared.

The focused profile `docs-state-focused` still runs the spec, architecture, governance, workflow-artifact, secret, contract, SQL, Ruff, Bandit, pilot and factory-unit checks, plus five admitted modules: the lockstep trio `tests/test_structure.py`, `tests/test_project_state.py`, `tests/test_manifest_package.py` and the two binding tests whose subject is admitted content, `tests/test_workflow_sources.py` (README's Workflow-sources table) and `tests/test_repo_router.py` (a delivered change package's route record). It skips three checks and says so: the full-discovery runner it replaced (`python-unittest` here, `pytest` in a consumer install whose runner is pytest), `coverage`, and `factory-postgres-exit`. Measured on this checkout: the serial `coverage run -m unittest discover -s tests` path costs 629 s, the five admitted modules about 14 s.

Selection is closed and fail-closed. Any path outside the explicit allowlist — every `.getzilla/`, `scripts/`, `trust-ci/`, `factory/`, `pilot/`, `architecture/`, `schemas/`, `governance/`, `engineering/contracts/`, hook, `Makefile`, config and dotfile path, every `tests/` module outside the five, and any unnormalized path — keeps the full PR suite, as do an empty or invalid inventory, a deleted/renamed/copied/unmerged Git status, a status channel not positively reported as trusted, an unresolvable comparison base, an absent route, and an absent admitted module. The classifier's own modules sit outside its allowlist, so a change to the shortcut can never be verified by the shortcut.

The profile, its reason code, the exact admitted paths and each skipped check are reported by the `docs-state-scope` check and stored as `docs_state_scope` in the receipt with `evidence_kind` `verification:docs-state-focused` or `verification:full-pr-suite`. `python3 scripts/getzilla_verify.py --mode pr --full-scope` (or `GETZILLA_VERIFY_FORCE_FULL=1`) forces the full suite regardless of classification. Exact-tree fingerprint binding, independent reviews and the configured external exact-head checks are unchanged by scope selection; the implementation is `.getzilla/getzilla/verification_scope.py`.

## Delivery history

<details>
<summary>Published releases, source lineage and earlier evidence</summary>

- `v2.3.1`: published `2026-11-24T21:54:59Z` from main commit `bf82ca5c7c26331baa7e86d947057d56179cc753` after release PR #425; annotated tag `a5ec4d0380ace424e02784386a11c021e475ed6a`, ZIP SHA-256 `24401bc11eefdb2c6e1b394f2b3bd6a610b468c420a80f5a9865a72a8d47e344`. Public Actions `linux` and `windows` are the exact-head gate. The record is in `PROJECT_STATE.json.published_release`.
- `v2.3.0`: published `2026-10-21T11:01:37Z` from merge `2bb417431f1e4b9494e4af71ebf27adb1d04d898`; annotated tag `815aeabc5d215d65e72651692a6457920de9fa71`, ZIP SHA-256 `782219f8f74525a882f14ff2f457ee553ee725a6ba9ae434296c39be77946c11`. Getzilla v2.2.x and v2.1.1 records are in [CHANGELOG.md](../CHANGELOG.md) and `PROJECT_STATE.json`.
- `v2.0.16`: PR #79 checked head `2b1517986b9b5b83a95b1286baac161074c58175`, App check `103797448701`, attestation `90cb34aa-6eb5-49ca-a0ec-104e11c5e722`; tag object `8486ddb648f97e79a5f3a81d9b539378d2d4b301` binds merge `969c4f65f54ef9230f3f94587e228098d1c2ecb9`. ZIP SHA-256 `71f63a1089f4009cc65ed0afb5b755418fa5a8bf1dd4ce2aebae2f1b8cc746d7`. Candidate wording inside the released archive is its historical build snapshot.
- L5 source landing: PR #75 merged the union of slices #65-#71 on `2026-09-13T17:35:51Z` as `eb9df64bca333f30ec58f8c725a021360e22ed92`, tree `1c8d72a50c0631c0222d111de1403ace4347aab2`, identical to attested final-slice head `e6a813e4c16543f262ced2d9ea353caaad9452d1`. Union head `ac7ae2def67a267c227ab5703843337d4bb6f4be` passed App check `103760385178`, attestation `e859743f-d0ed-48f0-a389-f5637e645c30`; #65 landed separately and the remaining slices closed by content. [Exact slice ledger](../engineering/reviews/l5-delivery-stack.json) and [evidence policy](../engineering/changes/20260913-l5-split-g-final-base-offline-recovery-and-assem-2a890b/evidence/README.md) preserve each check. PR #72 landed that evidence; PR #77 delivered contract-inventory, prohibited deploy-member and PDF-worker hardening. Installation and provider activation followed this source landing separately.
- `v2.0.15`: PR #27 checked head `9fcc9d943c74260c02a920a59490143f91cb38b2`, App check `101365945968`, merged as `fd51dcfed6b33f4a8707c0db602328146df17cc9`; published `2026-09-05T20:17:20Z`, ZIP SHA-256 `1f0f64557fd258df7e533f674bb4e7c55d4a1a51454d48bcfecfa5487d08e9d7`. GitGuardian was `SKIPPED` after the operator classified its public CSP digest finding as a false positive. The separate default-off [`pilot/`](../pilot/) targets one pinned issue/repository through one Codex turn and separately granted branch/draft-PR transports. The [pilot handoff](../engineering/runbooks/design-partner-pilot-v2.0.15.md) records the initial target drift and review repairs; it is not external maintainer acceptance.
- `v2.0.14`: PR #24 checked head `66a7fe5c4a59b3ea7e1350b34e0a547faf5a9f57`, App check `101099224099`, merged as `1751b5855e46782b9a1bfceb6e1ab0102cba03b0`; published `2026-09-04T16:58:48Z`, ZIP SHA-256 `b03c64e67ac757f7d84abfed407cbd0ace2771afd960c67e24684099b3cc0264`. This was the offline L5 19-member artifact epoch, retained alongside later 20/22-member epochs.
- `v2.0.13`: PR #22 delivered M1-M9 repository source, preserving migrations `001`-`018`. Checked head `b5eba759c309a92f92f4d4003d025795c7f8a1f9`, App check `100955508827`, attestation `74f1bbb2-3098-4d35-a42f-d49351d81c4a`, merged `2026-09-04T08:31:49Z` as `8599d45f4f28285381b05a53feb3059de92eb2a8`. Earlier M1-M3 stack and M4-M9 checkpoints remain in `PROJECT_STATE.json`.
- M0 Live Trust Authority and the PR #7/#6 runtime/policy-loop repairs are delivered. Independent [`trust-ci/`](../trust-ci/) has service identity **2.1.0**, separate from the product version; it owns PostgreSQL jobs, isolated runners, external holdout checks and signed attestations. Deployed policy and credentials stay outside the PR trust domain.
- PR #12 delivered the approval CLI repair; PR #19 delivered the optional SEO side project. Open/unresolved work has a dated inventory in `PROJECT_STATE.json`; historical check success requires fresh base/head validation before merge.

</details>
## Read first

1. [START_HERE.md](../START_HERE.md)
2. [PROJECT_STATE.json](../PROJECT_STATE.json)
3. [AGENTS.md](../AGENTS.md)
4. [decisions.md](../decisions.md)
5. [mistakes.md](../mistakes.md)
6. [DARK_FACTORY_ROADMAP.md](../DARK_FACTORY_ROADMAP.md)
7. [CHANGELOG.md](../CHANGELOG.md)
8. [QUICKSTART.md](../QUICKSTART.md)
9. [`trust-ci/README.md`](../trust-ci/README.md)
10. [`factory/README.md`](../factory/README.md)
11. [delivered design-partner pilot package](../engineering/changes/20260905-feature-implement-a-single-operator-codex-github-0ce2d6/brief.md)
12. `.getzilla/runtime/active-route.json` if present (machine-local route; it may be absent in a clean clone and is not merge authority)
13. This README’s [map](#map) and [executable architecture](#executable-architecture)

## How work runs

Source-of-truth order is in AGENTS.md. Typed M1 intent is validated first, executable M2 architecture second, and target-owned M3 governance third; local receipts bind all configured layers to one worktree fingerprint but remain preflight evidence. Canonical governance JSON and exact handoffs outrank generated `decisions.md` / `mistakes.md` projections, while the external merge gate remains independent: public Actions, or private Trust CI policy, holdout, signed approvals and exact-SHA attestation as described in AGENTS.md. Large work is split into small subtasks that share `decisions.md` / `mistakes.md`. Local loop: recorded startup capacity → route/dependency plan → parallel independent work → one write owner per isolated task/route/branch/worktree → independent local reviews of a committed source candidate with ignored runtime state → persist reports outside Git → one final qualifying gate → pull request (runtime state may move to `ready` without changing source). An exact delegated isolated-branch push may happen earlier only as explicitly UNVERIFIED transport; it establishes no completion or merge authority. For private repositories, the deployed Trust CI service verifies the exact PR SHA under server-side policy, executes an external holdout bundle before repository checks, rejects source mutation, checks signed human approval scopes, signs the attestation, and publishes `adaptive-trust-ci/verified@<policy-sha12>` through its GitHub App. Conditional AGENTS L5 covers exact-grant repository merge, tag and release after green exact-head checks, independent review and resolved threads. Production promotion remains separately scoped.

For a fresh clone, bootstrap state comes from `START_HERE.md` / `PROJECT_STATE.json` first. Runtime route files are not expected to be committed; when no route exists, continue the explicitly named active PR/branch or route a new task before implementation.

## Map

- [START_HERE.md](../START_HERE.md) — zero-context agent/human entrypoint
- [PROJECT_STATE.json](../PROJECT_STATE.json) — machine-readable milestone handoff
- [AGENTS.md](../AGENTS.md)
- [decisions.md](../decisions.md)
- [mistakes.md](../mistakes.md)
- [DARK_FACTORY_ROADMAP.md](../DARK_FACTORY_ROADMAP.md)
- [CHANGELOG.md](../CHANGELOG.md)
- [QUICKSTART.md](../QUICKSTART.md)
- [VERSION](../VERSION)
- [`.grok/skills/`](../.grok/skills/)
- [`.getzilla/agents/`](../.getzilla/agents/)
- [`.getzilla/hooks/`](../.getzilla/hooks/)
- [Hook compatibility template](../.getzilla/templates/hook_root_shim.py) — root aliases for older consumer installs only; a fresh install keeps every hook entry script in `.getzilla/hooks/`, the canonical source.
- [`scripts/getzilla_route.py`](../scripts/getzilla_route.py)
- [`scripts/getzilla_change.py`](../scripts/getzilla_change.py)
- [`scripts/getzilla_agent.py`](../scripts/getzilla_agent.py) — local heartbeat, checkpoints, watchdog and recovery; [watchdog runbook](../engineering/runbooks/local-agent-watchdog.md), [repeated-failure guard](../engineering/runbooks/session-progress.md)
- [`scripts/getzilla_spec.py`](../scripts/getzilla_spec.py)
- [`scripts/getzilla_artifacts.py`](../scripts/getzilla_artifacts.py)
- [`schemas/change-spec.schema.json`](../schemas/change-spec.schema.json)
- [workflow source schema](../schemas/workflow-source-v1.schema.json)
- [workflow task graph schema](../schemas/workflow-task-graph-v1.schema.json)
- [Workflow task graph v2](../schemas/workflow-task-graph-v2.schema.json) is emitted when a graph binds an adapter source. Keep a copy of the active graph and review receipts before rollback. The v1 reader will refuse a v2 graph. Restore the matching v1 source and graph through normal publication, or recompile from unchanged v1-compatible inputs. Do not relabel v2 evidence as v1. Adapter-bound publication can return `workspace_lease_required` until the task has a current workspace lease.
- [workflow convergence report schema](../schemas/workflow-convergence-report-v1.schema.json)
- [architecture model](../architecture/system.yaml)
- [architecture rules](../architecture/rules.yaml)
- [architecture adoption marker](../architecture/adoption.json)
- [architecture system schema](../schemas/architecture-system.schema.json)
- [architecture rules schema](../schemas/architecture-rules.schema.json)
- [architecture CLI](../scripts/getzilla_architecture.py)
- [generated architecture views](../architecture/generated/context.mmd)
- [governance rules](../governance/rules/index.json)
- [governance debt](../governance/debt/index.json)
- [canonical-example registry](../governance/canonical-examples/index.json)
- [governance rule schema](../schemas/governance-rule.schema.json)
- [debt schema](../schemas/debt-entry.schema.json)
- [canonical-example schema](../schemas/canonical-example.schema.json)
- [governance handoff schema](../schemas/governance-handoff-v1.schema.json)
- [governance CLI](../scripts/getzilla_governance.py)
- [`scripts/getzilla_verify.py`](../scripts/getzilla_verify.py)
- [`scripts/getzilla_review.py`](../scripts/getzilla_review.py)
- [`scripts/getzilla_approve.py`](../scripts/getzilla_approve.py) — exact action/resource delegated local grant only. Before editing a new protected file, explicitly extend one current grant with `protected-path --extend <grant-id> --request-id <32-lowercase-hex> --action protected-path-write --resource <old-file> --resource <new-file> --reason <delegation>`. Repeat `--resource` for the complete literal strict superset. This requires existing delegation for every new path. It retains the original branch/task/owner/epoch/anchor and caps expiry at the earlier parent deadline or requested TTL. It replaces the parent with supported non-authority history in the same store. An exact current replay returns the same grant; stale, revoked or pruned requests never remint or follow a larger successor. Uncertain publication returns no grant and requires inspection. Other grants do not contribute resources or TTL. Production, external-write, release and human-signed approval boundaries retain their existing rules.
- [`scripts/getzilla_deploy.py`](../scripts/getzilla_deploy.py) — [local deployment preflight](deploy-preflight.md) and release preparation
- [`scripts/getzilla_doctor.py`](../scripts/getzilla_doctor.py)
- [`scripts/getzilla_demo.py`](../scripts/getzilla_demo.py)
- [local demo assets and fixtures](../.getzilla/demo/index.html)
- [local demo OpenAPI v1 contract](../engineering/contracts/openapi/adaptive-demo.v1.json)
- [investor demo guide](../docs/INVESTOR_DEMO.md)
- [`scripts/install_into.py`](../scripts/install_into.py)
- [`trust-ci/`](../trust-ci/) — external merge trust, deployed independently
- [`factory/`](../factory/) — delivered M4-M8 control/evaluation source plus the L5 HTTP/media normalizer, dedicated SQLite/Unix host, deterministic artifacts and offline recovery; operational providers remain disabled by default
- [`delivery/`](../delivery/) — delivered M9 staged-delivery/recovery source plus the explicit owner-controlled filesystem publication adapter and durable reconciliation; operational effects require exact authority
- [`pilot/`](../pilot/) — published single-operator exact-issue/Codex/candidate/validation/draft-proposal vertical; disabled by default and without merge/deploy authority
- [`DARK_FACTORY_ROADMAP.md`](../DARK_FACTORY_ROADMAP.md) — dependency-ordered M0-M9 program status and acceptance-relative schedule
- [`engineering/runbooks/`](../engineering/runbooks/)
- [`packages/`](../packages/)
- [`examples/bitrix-module/`](../examples/bitrix-module/)
- [`.agents/skills/seo-landing/`](../.agents/skills/seo-landing/) — optional Codex SEO landing skill
- [`side-projects/seo-landing-showcase/`](../side-projects/seo-landing-showcase/) — non-indexable Russian showcase
- [LICENSE](../LICENSE)

## Advanced control planes

The first run above is intentionally small. These subsystems exist for teams that need stricter autonomous-delivery controls:

- Zero-context handoff through `START_HERE.md` and `PROJECT_STATE.json`.
- Task routing plus domain skills for Bitrix, API/events, data, frontend, security, incidents and releases.
- New change packages under `.getzilla/runtime/changes/`; tracked `engineering/changes/` packages remain history.
- Typed change intent with stable criterion/evidence IDs and deterministic spec fingerprints.
- Executable architecture checks with deterministic digests, exact-state diff, drift, fitness and projection-only diagrams.
- Governance checks for candidate-owned inputs, reviewed lifecycle, exact evidence digests, canonical examples and intentional-debt records.
- Advisory Spec Kit, BMAD and Superpowers imports. These are parsed as workflow artifacts; they never become route, approval, receipt, governance or merge authority.
- Default-off factory, delivery and pilot boundaries under `factory/`, `delivery/` and `pilot/`.
- Local verification and review receipts via `scripts/getzilla_*.py`.
- Offline [historical evidence accounting](../engineering/runbooks/historical-autonomy-evidence.md).
- Separately deployed Trust CI for private repositories, with GitHub App-owned policy checks, external holdout validation and signed exact-SHA attestations; public repositories use GitHub Actions.

## Executable architecture

The M1 typed change spec remains business-intent and acceptance authority. The separate architecture authority is the canonical [system model](../architecture/system.yaml) plus [fitness rules](../architecture/rules.yaml), validated by the [system schema](../schemas/architecture-system.schema.json) and [rules schema](../schemas/architecture-rules.schema.json). This repository explicitly records adoption in [architecture/adoption.json](../architecture/adoption.json). Generated Mermaid files under [`architecture/generated/`](../architecture/generated/context.mmd) are sorted text projections only:

Declared repository paths are exclusive ownership boundaries. A more-specific nested path owns its subtree; equal-specificity ties are invalid. The shared `trust-ci/compose.yaml` configuration is owned once by the Trust CI worker node, while the Docker engine remains a separately modeled runtime node connected by the explicit Docker API deployment edge.

- [context](../architecture/generated/context.mmd)
- [container](../architecture/generated/container.mmd)
- [deployment](../architecture/generated/deployment.mmd)
- [data flow](../architecture/generated/data-flow.mmd)
- [trust boundary](../architecture/generated/trust-boundary.mmd)

The [architecture CLI](../scripts/getzilla_architecture.py) is dependency-free and bounded. `validate`, `summary`, and `drift` inspect the current target-owned model. `diagram` renders all five literal artifacts to stdout without mutating the repository; `diagram --check` performs a no-follow comparison against the checked-in projections. `diff` and `fitness` require an explicit base plus an exact 40-character head SHA or `--worktree`; exact inputs are read from Git objects and do not consult mutable route state. Worktree evidence is diagnostic and never claims an exact head SHA.

Git input binding uses one scope for discovery, ordinary and streamed reads, component reads, and cache admission. Harmless neighboring files can change while the covered directory identities and protected registrations stay valid.

| Backend and read graph | Directory churn behavior |
| --- | --- |
| Linux x86-64, overlayfs on every named directory, closed supported Git configuration | Inotify history and stable directory identities permit harmless neighbor creation/removal. Local overlayfs controls cover ordinary and attached/detached linked worktrees. |
| Other Linux filesystems or ABIs; Windows; macOS | Original strict directory metadata checks. No relaxed native support is claimed. |
| Includes, worktree config, alternates, promisor stores, aliases, unhandled configuration/reference targets or incomplete setup capability | Discard partial setup and acquire a fresh strict binding. Detected mutation or a failed live guard always rejects the operation. |
| Unclassified command forms or arbitrary pseudoref selectors | Use strict binding before discovery. Guarded reads use HEAD or exact object identities and closed tree, batch, ancestry and diff forms. |

The supported config set is deliberately small: basic core metadata, user identity, remote URL/fetch and branch remote/merge entries, plus SHA-1 or SHA-256 object format. Git parses the config syntax; quoted and conditional includes do not bypass fallback. Selector subtrees and config files must have bounded, link-free coverage. Safe refusal is finite and names the affected registration class. This Linux delivery does not close the remaining portable directory-churn work. See [Git input binding](SECURITY.md#git-input-binding) for budgets and mount/network limits.

Architecture change growth is governed by six finite overlapping error rules. The original M2 rule remains unchanged over its exact six non-factory prefixes (`1,000,000` bytes / `10,820` lines / `5,000` AST); separate rules bound the seven-prefix aggregate and the `factory`, `factory/src`, `factory/contracts`, and `factory/tests` scopes. Every matching rule is enforced independently with complete path-segment matching, and unknown line metrics fail closed; minification and stacked-route partitioning are not budget substitutes.

```bash
python3 scripts/getzilla_architecture.py validate --json
python3 scripts/getzilla_architecture.py summary --json
python3 scripts/getzilla_architecture.py drift --json
python3 scripts/getzilla_architecture.py diagram --json
python3 scripts/getzilla_architecture.py diagram --check --json
python3 scripts/getzilla_architecture.py diff --base <40-char-sha> --head <40-char-sha> --json
python3 scripts/getzilla_architecture.py fitness --base <40-char-sha> --head <40-char-sha> --pre-risk red --json
```

Diagram rendering is stdout-only and repository-read-only. To update a checked-in projection, apply the reviewed rendered text through the normal source-edit workflow and then run `diagram --check`; projections are never authority. Malformed, unknown, unsafe, excessive, partially missing, or applicable-but-unsupported adopted architecture fails closed. Installer-delivered examples live under [`.getzilla/templates/architecture/`](../.getzilla/templates/architecture/system.example.yaml), but every plan and payload excludes the consumer-owned `architecture/system.yaml`, `architecture/rules.yaml`, and `architecture/adoption.json`; follow the manual review-and-adopt sequence in [QUICKSTART.md](../QUICKSTART.md).

The M4 factory is modeled as an isolated local-preflight trust domain with only Unix HTTP and its own PostgreSQL edge. Installer payloads include its source, migrations, OpenAPI contract, locked dependency solution, mandatory disposable verification harness and placeholder-only local configuration, but never credentials, sockets, databases or runtime state. Installation does not run migrations, run verification or activate a service.

The queue and installer safety boundary is specified in the [approved pivot design](../docs/superpowers/specs/2026-08-27-m2a-queue-installer-pivot-design.md) and its [implementation plan](../docs/superpowers/plans/2026-08-27-m2a-queue-installer-pivot.md). Queue fitness and `new_queue` risk consume one bounded abstract-interpreter result: relevant uncertainty fails closed, while unrelated common method names remain non-queue. The queue AST scan starts from changed product Python files and resolves their imports against the full module inventory.

## Controlled governance

The canonical M3 authority is the three target-owned JSON registries under [`governance/`](../governance/rules/index.json), validated against the four closed governance schemas. Registry content, repository text, agent notes, reviewer names, and `actor_kind` values are untrusted claims until the required independent external authority binds the exact record and digest. Agents can create candidates only; expired, deprecated, revoked, conflicted, stale, or unsupported records do not become effective.

Validation runs after typed-spec and architecture validation. A configured governance failure prevents any local verification or review receipt from being recorded. Successful local receipt cores include `governance_contract_version`, `governance_digest`, and a domain-separated `governance_evidence_digest` bound to current rule/debt/example/schema state, M2 architecture digest, applicable Git commits, and the worktree fingerprint. These local bindings are not the exact committed `GovernanceHandoffV1` and are never merge authority.

```bash
python3 scripts/getzilla_governance.py validate --json
python3 scripts/getzilla_governance.py summary --json
python3 scripts/getzilla_governance.py check-projections
python3 scripts/getzilla_governance.py handoff --base <40-char-sha> --head <40-char-sha> --architecture-evidence <path> --json
```

`project` prints proposed non-authoritative `decisions.md` and `mistakes.md` content without writing; `check-projections` compares those views without mutation. Exact handoff publication additionally requires a clean exact Git state, independently rederived M2 evidence, matching base/head SHAs, and zero governance findings.

## Requirements

Pins are **minimum or newer**. `built` is the version this local stack was verified on. If a tool is missing or older than minimum, `python3 scripts/getzilla_doctor.py` prints an **install offer** for the fallback (or install a newer version).

| Tool | Minimum | Built | Fallback | Required |
| --- | --- | --- | --- | --- |
| Python 3 | 3.10 | 3.12.3 | 3.12 | yes |
| Git | 2.34 | 2.43.0 | 2.43 | yes |
| Grok Build CLI | 1.0.0 | 1.0.5 | 1.0.5 | for the TUI |
| GitHub CLI (`gh`) | 2.40 | 2.86.0 | 2.86 | for exact-grant GitHub Release |
| Node.js | 18 | 24.19.0 | 20 LTS | frontend profiles |
| npm | 9 | 11.17.0 | 10 | frontend profiles |
| PHP | 8.1 | 8.2 | 8.2 | PHP/Bitrix profiles |
| Composer | 2.2 | 2.7 | 2.7 | PHP/Bitrix profiles |
| Docker Engine | 24.0 | 29.7.2 | 29 | Trust CI host (optional) |
| Syft | 1.0 | 1.51.0 | 1.51 | supply-chain SBOM (optional) |
| Trivy | 0.50 | 0.74.0 | 0.74 | supply-chain vuln scan (optional) |
| Cosign | 2.0 | — | 2.4 | supply-chain sign/verify (optional) |

```bash
python3 scripts/getzilla_doctor.py --offer-install
```

Machine-readable local pins: `.getzilla/config/toolchain.json` (its `workflow_sources` block pins the advisory workflow-document parsers). Trust CI uses separately built API, worker and runner images pinned by immutable SHA-256 digest in deployment and server policy.

`getzilla trust audit --json` hashes a closed inventory of existing public source declarations. It requires an owner-matching, single-link regular file with public mode `0444`, `0644`, `0555` or `0755`; it checks anchored no-follow ancestry and stable metadata before and after reading. Private, linked, unsupported or changed inputs remain `unqualified`, with no digest or byte count. Missing optional sources remain missing; an incomplete inventory returns exit 1. The command does not look up credentials, contact endpoints or verify installed components. These are local metadata observations, not authenticated group membership, Windows ACL proof or protection against same-UID/group writers. Windows custody remains unqualified. Source hashes, model lists and aliases do not prove endpoint provenance or pin served model weights.

The canonical policy and shared hook refuse external MCP calls with `mcp_identity_unverified` until a supported host adapter can prove endpoint identity and provenance. Read-shaped names, `mcp_read_tools` exceptions, configured trust labels and exact operation grants do not provide that proof. Local tools retain their existing policy and grant checks. This source guard does not stop an existing external process or provider request and does not establish OS isolation.

### Workflow sources (dated advisory-parser compatibility pins)

| Component | Pinned | Upstream | Observed latest | Observed |
| --- | --- | --- | --- | --- |
| Superpowers | 7.0.2 | obra/superpowers | 7.0.2 | 2026-11-09 |
| BMAD Method | 6.12.4 | bmad-code-org/BMAD-METHOD | 6.12.4 | 2026-11-09 |
| GitHub Spec Kit | 1.3.2 | github/spec-kit | 1.3.2 | 2026-11-09 |

These rows are dated currency observations for the workflow artifact adapters. The required installed Superpowers, BMAD, Spec Kit and OSV/OpenGrep baseline has its own pinned manifest. `getzilla baseline status --project /path/to/repo` inspects installation and project wiring; `getzilla baseline apply --project /path/to/repo` connects an installed workflow baseline. See [baseline setup](baseline.md) for user-level installation and security tools. Optional tool updates are separate from that requirement. `tests/test_workflow_sources.py` keeps them bound to `.getzilla/config/toolchain.json` and to named parser tests. Accepted document shapes and the known-unparsed list are defined in the upstream format amendments of [2026-09-15](../docs/superpowers/specs/2026-09-15-workflow-artifact-adapters-upstream-amendment.md) and [2026-10-06](../docs/superpowers/specs/2026-10-06-workflow-artifact-adapters-upstream-amendment.md).

### Supplemental source adapter tasks

Run `getzilla artifacts intake inspect --product-sources` as the task owner. If the committed supplemental source reports a missing adapter, copy its `adapter_candidate.candidate_id` into `adapter_candidate_id` in one owner-defined `AGB-TASK` annotation. Set `status` to `pending`. Supply the task's files, interfaces, red and green commands, and all reported criterion IDs in `covers`. Keep the supplemental path and copies with the same digest out of the workflow manifest.

Run `getzilla artifacts compile --change-id <id>` to inspect the graph. Use `--write --expected-digest <digest>` to publish it through the graph CAS. The compiler checks the current intake cut and records the verified source binding on the task. If the write acknowledgment is lost, retry with the same expected digest. CAS checks the retained publication evidence and the current sources. Recompile after an intake cut change. Criterion trace can report the task, while acceptance still requires its usual evidence.

## Install into a project

Existing repositories are read-only installer inputs. Generate a deterministic manifest and dependency advice, then apply an update through a normal reviewed source-change commit:

```bash
python3 scripts/install_into.py --plan /path/to/your/repo
```

The historical positional form and `--dry-run` are planning aliases. `--force` is rejected; dependency advice is output only and no dependency runner is executed.

To create a complete installation, the target must be absent:

```bash
python3 scripts/install_into.py --materialize-new /path/to/new/repo
```

This materialization mode is supported only on Linux with descriptor-relative `O_NOFOLLOW`/`O_DIRECTORY` operations and both libc and the target filesystem supporting `renameat2(RENAME_NOREPLACE)`. If any required capability is unavailable or the filesystem rejects it, materialization exits nonzero and fails closed without publishing the target; there is no fallback to replace, merge, or in-place copying. Use `--plan` plus a normal reviewed source-change for an existing consumer or for a platform/filesystem without those capabilities.

Materialization builds and verifies one owned sibling stage and publishes it with fail-closed no-replace semantics. If constructor identity becomes unresolved, it preserves the entry for manual inspection and reports `manual cleanup required: installer ownership is unresolved`; it never deletes an unproven replacement. It refuses an existing, symlink, or special-file target. The payload includes:

```text
.grok/            → project .grok/          (config, hooks, agents, skills)
.agents/skills/   → project .agents/skills/
.getzilla/      → project .getzilla/
scripts/          → project scripts/
AGENTS.md         → project AGENTS.md
decisions.md      → project decisions.md
mistakes.md       → project mistakes.md
engineering/      → project engineering/  (if empty scaffold needed)
```

It includes the governance engine, CLI, four closed schemas, and explicitly non-authoritative change-package templates. It excludes `trust-ci/`, `.github/workflows/`, `architecture/adoption.json`, `architecture/system.yaml`, `architecture/rules.yaml`, and every target-owned `governance/**/index.json` registry. The installer never creates or overwrites a target governance registry. Adopt architecture and governance manually only after reviewing target truth as described in [QUICKSTART.md](../QUICKSTART.md).

Then in the project:

```bash
cd /path/to/your/repo
grok inspect    # should see skills + AGENTS.md
grok            # start TUI
```

Invoke the main controller skill:

```text
/getzilla-delivery
```

or just describe a development task — Grok should pick up skills from `.grok/skills/`.

The independent `trust-ci/` service is deployed once as infrastructure; it is not copied into every consumer unless that repository will use the same external check protocol.

### Managed adapter selection

The unpublished source candidate uses one state file, `.getzilla/managed-components.json`, for adapter membership and managed-file ownership. Schema `getzilla-managed-components-v2` requires an `agents` array with unique exact names from `claude`, `codex`, `qwen`, `gemini`, `grok`, `copilot`, and `cursor`. An empty array is a complete, intentional selection. Invalid state fails with an error; it is never reset or treated as all adapters.

| State shown by `getzilla components status` | Meaning |
| --- | --- |
| `absent` | No complete adapter choice has been recorded for this existing project. |
| `legacy` | A v1 additions ledger exists, but it cannot establish the complete old selection. |
| `selected` | A valid v2 manifest supplies the complete choice, including `[]`. |

A fresh install accepts `--agents 'qwen,codex'` or `--agents ''`; without that option it uses `GETZILLA_AGENT`, then `qwen`. `--full-layout` and `--agents` cannot be combined. After selection exists, adapter directories and environment variables do not change it. The source checkout's component manifest is excluded from the consumer payload. Each fresh target gets a new v2 ledger derived from the files actually delivered, including its chosen engine packaging.

For an existing project in the absent or legacy state, declare the complete intended list explicitly:

```bash
getzilla components status
getzilla components adopt --agents 'qwen,codex'
git add -- .getzilla/managed-components.json
git diff --cached -- .getzilla/managed-components.json
```

Use `--agents ''` instead of the second command when selecting no adapters. Adoption writes the selection without installing or deleting adapter files. It does not declare arbitrary old files owned. Repeating the exact established list is a no-op; a different list cannot replace a valid v2 selection through adoption. This command is separate from `getzilla adopt`, which handles folders without Git. Review and commit the manifest before running the project phase of `getzilla update`, for example `getzilla update --no-self --no-tools`.

The [optional module lifecycle](optional-modules.md) uses `getzilla components module registry|status|install|update|enable|disable|uninstall|recover|rollback`. Modules use trusted local checksummed artifacts, stay disabled after install/update, and require explicit project grants. Generic lifecycle performs no provider registration, network or worker launch.

`getzilla components add agent:codex` adds to the existing choice and preserves other selected adapters. Adapter-dependent extras also require a complete selection; non-adapter additions may preserve a legacy ledger without inventing membership. `getzilla setup-agent --agent codex`, run from the installed project or a subdirectory, completes project validation and addition before changing user-level configuration. A later global-configuration failure reports that the project phase already completed. `--forget-key` remains global-only.

Use `getzilla harness` to check selected outputs and `getzilla harness --write` to generate them from the installed canonical inputs. The installed `scripts/getzilla_harness.py` works from a project subdirectory, including with the engine in a ZIP. To regenerate this full source checkout, run `python3 scripts/getzilla_harness.py --repository-all --write`. Repository mode requires the full source markers and cannot override an established subset selection.

Each owned file has a SHA-256 and mode under `components[...].owned`. A writer records ownership only after publishing the file or positively matching its bytes and mode to the desired baseline. Custom files remain custom. Generation, component addition and update honor `.getzilla/AGBP_SYNC.json` keep declarations and remove old owned proofs for the kept paths they process. A changed declared digest stops the operation even when the current bytes match the new canonical source. Generation preserves declared absent outputs. Component addition refuses the complete batch if a requested kept file is absent, or a kept compliance configuration does not enable the requested layer. Generation may remove a stale selected generated file only when its recorded ownership still matches and the path is not kept; unselected outputs, unknown files and unknown directories remain. Codex hooks, configuration and the canonical overlay are validated together; incompatible custom state stops the operation. If either half of the Codex hooks/config pair is kept, the writer requires an existing complete pair compatible with its current guards, overlay and configuration rules. It does not activate or rebuild the other half automatically. Existing overlay order and Entire entries are preserved. Selection does not activate [Entire recording or transport](git-platforms.md#install-entire-support-explicitly).

A keep declaration can include the component manifest itself. Add, adoption, generation and update validate its digest and planned publication before product writes or Git ref changes. If selection or ownership must change that kept manifest, the complete operation refuses; a valid unchanged-state no-op remains allowed. On Windows, legacy keep prefixes and managed path aliases are matched without case differences; POSIX path spelling remains significant.

The project update requires a committed valid v2 manifest and a clean Git checkout. It builds the selected files and target ledger in one private-index commit, checks the original HEAD and observations before creating a new branch, then checks the branch and actual file contents after checkout. Existing kept-local settings retain their separate `.getzilla/AGBP_SYNC.json` contract, including when legacy migration adds a sync record or log. An ownership conflict still needs reviewed resolution; `--accept-local` only acknowledges changed declared kept-local digests and does not grant ownership or permission to replace the kept files.

Component writers share a persistent advisory guard. It coordinates cooperating writers, not operating-system isolation from other processes. Preflight conflicts stop before product writes. A later I/O failure can leave partial files with the old manifest or uncertain final publication; inspect the reported residue and retry explicitly. Update failures after branch creation retain that branch and report an incomplete checkout; no automatic rollback discards concurrent work. Adapter removal and native-hook deactivation require separate checks. An empty selection does not prove that native hooks are disabled in an existing repository. See [neutral source migration](../engineering/runbooks/getzilla-neutral-hooks.md) for proof-checked relocation.

## Scripts

Local loop: measured route → change package when required → bounded committed-HEAD observations → independent selected reviews → persist reports outside Git → one final local gate selected by the delivery lane, parallel with the required exact-head external gate (public Actions or private Trust CI) after exact delegated UNVERIFIED branch transport → current receipts/protected PR eligibility. The release branch of `scripts/getzilla_deploy.py` is prepare-only and must not bypass protected-branch or exact-SHA requirements. Its explicit-root [preflight](deploy-preflight.md) observes local package consistency and grants no execution or merge authority.

MCP tools fail closed: a tool of any server is an external write, and needs an exact external-write grant, unless its name, in plain ASCII, starts or ends with a read verb (`get`, `list`, `search`, `read`, `lookup`, `describe`, `download`) and holds no write verb anywhere (`get_or_create_user` is a write); a name that starts with `run` or `request` is a write, and `query`/`fetch` tools are writes unless listed. A project lists its own read tools with other names, exactly, in `.getzilla/config/policy.json` under `"mcp_read_tools": {"Server": ["tool"]}`. A GitHub write is also checked against this repository; a GitHub proxy whose server name does not contain `github` gets the grant check only.

Declared route `human_gates` are flags: their decisions are recorded in the active change package and their open state is shown (gate status and the `open_human_gates` entry in the change history), but they never block a change transition or an action. The one exception is `paid_run_approval`: the first live paid run stays blocked until an approved decision names its exact resource, and a missing or changed declaration of that gate fails closed. Inspect gate status with `python3 scripts/getzilla_gate.py status`; record only an explicit operator decision with `python3 scripts/getzilla_gate.py decide <gate> <approved|rejected> --reason "..." --actor "..."` (production decisions also require `--action`; approve the migration plan with `--action migration-plan`; external-write decisions require exact `--action external-write --resource ...`). Decisions are bound to the active route, change, gate and scope digest. They are mutable local workflow evidence, not authenticated human identity, delegated grants, Trust CI signed approvals or merge authority. Production and external-write operations still require their exact delegated grants.

Every command runs as `getzilla <command>` through `bin/getzilla` (`bin\getzilla.cmd` on Windows), or as `python3 scripts/getzilla_cli.py <command>`. `getzilla <command> --help` shows its options. The [README command table](../README.md#commands) groups them by task.

| Command | Script | Role |
|--------|------|------|
| `doctor` | `scripts/getzilla_doctor.py` | Local health check; `--offer-install` offers missing tools |
| `setup-agent` | `scripts/getzilla_setup_agent.py` | Add the adapter in the current installed project before user-level agent/provider setup; `--forget-key` only removes the stored user key |
| `install-into` | `scripts/install_into.py` | Plan an existing repository read-only, or atomically materialize an absent new target |
| `adopt` | `scripts/adopt_existing.py` | Adopt a folder without Git into a new local workspace (`plan`, `apply`, `status`, `resume`, `abort`) |
| `components` | `scripts/getzilla_components.py` | Show selection, add components (`agent:<name>`, extras, compliance, factory), or declare a legacy complete choice with `adopt --agents <complete-list>` |
| `uninstall` | `scripts/getzilla_components.py` | Same as `components uninstall`: remove all selected adapters in a clean Git consumer; `components remove agent:<name>` removes one. The shared engine stays |
| `install-managed` | `scripts/getzilla_install_managed.py` | Resolve, install and verify current managed tools for `--agent`/`--tool`; `--environment-only` and `--verify-only` ([current managed software](current-managed-software.md)) |
| `self-uninstall` | `scripts/getzilla_self_uninstall.py` | `--dry-run` lists machine installation paths; `--keep-checkout` and `--keep-state` narrow the preview. It changes nothing (on `main` after v2.3.1) |
| `baseline` | `scripts/getzilla_baseline.py` | Inspect with `status --project <repo>`; connect installed workflow tools with `apply --project <repo>` |
| `harness` | `scripts/getzilla_harness.py` | Check or regenerate selected adapters (`--write`); full-source generation requires `--repository-all` |
| `hook` | `scripts/getzilla_hook.py` | Run one native hook from a source checkout (`--script`, `--harness`) with unchanged stdin and exit status ([hooks](hooks.md)) |
| `update` | `scripts/getzilla_upgrade.py` | Update Getzilla, commit selected project files and their ledger on a `getzilla-update-<version>` branch, then update third-party tools; requires a committed v2 selection and preserves the project's own lint and coverage configuration |
| — | `scripts/getzilla_update.py` | Third-party tools only (agent CLIs, Superpowers, BMAD, Spec Kit, vibevm, CVE database, OpenGrep); `--status` shows the last results |
| `cpu` | `scripts/getzilla_startup_cpu.py` | Startup step zero: measure and record usable CPUs (`--reserve`, `--attach`) |
| `par` | `scripts/getzilla_par.py` | Run independent commands in parallel on the measured CPUs (`-j`, `--each`) |
| `route` | `scripts/getzilla_route.py` | Continue ordinary input; explicit `--new-task`, exact `--continue`, `--ack-scope`, show/reconcile/complete/cancel under the real session; `--reconcile --add-reviewer <role>` retains an extra reviewer |
| `status` | `scripts/getzilla_status.py` | Local runtime status: route, change package, evidence gaps, agents; `--model-continuation` and `--onboarding` show only [model continuation](model-continuation.md) or [opt-in free/local profiles](free-onboarding.md) |
| `change` | `scripts/getzilla_change.py` | Start, transition or show the change package |
| `spec` | `scripts/getzilla_spec.py` | Validate and summarize typed change specifications |
| `agent` | `scripts/getzilla_agent.py` | Agent heartbeat, checkpoints, watchdog, `progress-inspect` and one-shot `progress-recover` |
| `evals` | `scripts/getzilla_evals.py` | [Offline agent replay](agent-evals.md), paired baseline comparison and explicit acceptance |
| `test` | `scripts/getzilla_cli.py` | Run the test suite with pytest-xdist on the measured CPUs, otherwise serial unittest |
| `verify` | `scripts/getzilla_verify.py` | Local verification preflight (unittest, Ruff, Bandit, known vulnerabilities, measured coverage in `pr`/`release`) |
| `review` | `scripts/getzilla_review.py` | Record a local review receipt bound to `--reviewed-commit` and the report's matching `--reviewed-context` marker |
| `gate` | `scripts/getzilla_gate.py` | Inspect or record route-bound local human-gate decisions |
| `vulns` | `scripts/getzilla_vulns.py` | Known vulnerabilities in pinned dependencies from OSV (`--online`, `--db DIR`, `--download-db DIR`) |
| `duplicates` | `scripts/getzilla_duplicates.py` | Read-only source duplication analysis; uses jscpd when it is installed |
| `graph` | `scripts/getzilla_graph.py` | Read-only Python code graph: `build`, `status`, `impact`, `export`, `history` ([contract](code-graph.md)) |
| `test-tools` | `scripts/getzilla_verification_tools.py` | Optional [executed test and mutation evidence](verification-tools.md): `catalog`, `plan`, `run` |
| `architecture` | `scripts/getzilla_architecture.py` | Validate, diff and draw the architecture model |
| `governance` | `scripts/getzilla_governance.py` | Validate/summarize target-owned governance, check read-only projections, and emit an exact clean-state handoff |
| `artifacts` | `scripts/getzilla_artifacts.py` | Import, compile and converge Spec Kit, BMAD and Superpowers artifacts |
| `risk-terms` | `scripts/getzilla_risk_terms.py` | Risk vocabulary language packs: `check`, `languages`, `scaffold` |
| `compliance` | `scripts/getzilla_compliance.py` | Scaffold an EU AI Act adapter for a registered AI system (optional layer) |
| — | `scripts/getzilla_audit_bundle.py` | EU AI Act release audit bundle (optional layer) |
| `approve` | `scripts/getzilla_approve.py` | Delegated local grant for exact actions and resources. Protected-path grants bind repository, caller session, change, branch, anchor and file set; other scopes bind route, exact HEAD and tree. Not accepted by Trust CI |
| `protected-write` | `scripts/getzilla_protected_write.py` | Apply an approved protected-path write from a manifest (`--dry-run` first) |
| `ci` | `scripts/getzilla_ci.py` | Select the CI gate by visibility; `--write` renders the pinned public workflow; `--protect-plan` shows branch protection |
| `trust-ci` | `scripts/getzilla_trust_ci.py` | Trust CI host: `init`, `status`, `github-app`, `trust-key` |
| `git` | `scripts/getzilla_git.py` | [Git platform](git-platforms.md) `catalog` and offline `inspect --json` of a remote |
| `entire` | `scripts/getzilla_entire.py` | Optional Entire transport and Trails (`extra:entire`); writes need explicit grants |
| `trust` | `scripts/getzilla_trust.py` | `audit` hashes the bounded public source inventory offline; `provision`, `status`, `stop`, `recover`, `run`, `get`, `cancel` control the explicitly provisioned [execution registry](execution-registry.md) |
| `execution` | `scripts/getzilla_execution.py` | [Owned bounded Linux execution](supervised-execution.md) of a pinned tool: `start`, `get`, `wait`, `cancel` |
| `context` | `scripts/getzilla_context.py` | Optional [shared source context](shared-context370.md): `query`, and `deliver` of plain text to an explicit client |
| `search` | `scripts/getzilla_search_gateway.py` | Optional [universal web search](search-gateway.md): module lifecycle, `query`, loopback `http`, `mcp-stdio` |
| `design-reference` | `scripts/getzilla_design_reference.py` | Optional [local design-token reference](design-reference.md): module lifecycle, `capture`, `diff` |
| `reverse` | `scripts/getzilla_reverse.py` | Optional [static ELF reconstruction](reverse-engineering.md): `providers`, `analyze` |
| `deploy` | `scripts/getzilla_deploy.py` | Prepare-only release commands; `preflight --root PATH --manifest REL --json` performs a [local observation](deploy-preflight.md) |
| — | `scripts/getzilla_evidence.py` | Export bounded local workflow evidence, without approvals or secrets, with `--output <file>` |
| `cleanup` | `scripts/getzilla_cleanup.py` | `inventory` (read-only disk report with repository copies), `worktrees [--remove]` (guarded removal), `snapshot <commit>` / `snapshot --remove <path>` (review copies) |
| `branches` | `scripts/branch_lifecycle.py` | Branch retention `report`; `apply` deletes only from a reviewed plan with `--allow-delete` |
| `report` | `scripts/getzilla_report.py` | Per-profile overhead, observation gaps and defects caught before merge |
| `history` | `scripts/getzilla_history.py` | Offline historical evidence accounting from a snapshot file (`getzilla history <snapshot.json>`) |
| — | `scripts/getzilla_m8.py` | Bounded local M8 owner policy: `status`, `activate`, `admit --action <action>`, `revoke` |
| `demo` | `scripts/getzilla_demo.py` | Start the loopback-only read-only product tour using bundled sample and checkout-derived evidence |
| — | `scripts/package_stack.py` | Build the release ZIP and its checksum sidecar |
| — | `adaptive-trust-ci` | External API, worker, migration, signed approvals, holdout verification, attestation verification and app-bound branch protection |

## Reviewed verification dispositions

The optional target-owned `engineering/verification-dispositions.json` classifies two narrow observations from `secret-scan` and `git-diff-check`. The installer does not own this file, and Getzilla ships no active dispositions. Absence preserves strict detection. These records are local review evidence, not authenticated approvals or merge authority. Independent review must check the public identity or historical origin, rationale, and evidence before adding an entry.

Version 1 has exactly two top-level fields: `schema_version` (integer `1`) and `dispositions` (an array). Each entry has `id`, `check`, `kind`, `rule`, `path`, `sha256`, `line`, `reason`, and `evidence`. The `evidence` object has exactly `path` and `sha256`. A public-token entry additionally requires `column` and `match_sha256`. All hashes are lowercase SHA-256 of complete raw bytes; the match hash covers the exact UTF-8 scanner match, including assignment and quotes. Positions are one-based Unicode text line/column positions. No matched secret value is included in the report.

| Check | Kind | Rule | Eligible observation |
|---|---|---|---|
| `secret-scan` | `public-token-address` | `generic-secret` | An exact lowercase standalone `token` assignment whose entire quoted value is `0x` plus 40 hexadecimal digits |
| `git-diff-check` | `immutable-markdown-whitespace` | `new-blank-line-at-eof` | Git's exact `new blank line at EOF.` diagnostic on a regular, nonexecutable `.md` file |

Public-address shape alone grants no disposition. The entry must identify the exact occurrence, file bytes, and separate review evidence. Credential variable names such as `auth_token`, `password`, `secret`, and `api_key` do not qualify. Private-key and AWS rules never qualify. Every match is retained, so another credential or another occurrence still fails. An immutable Markdown entry covers only its exact EOF diagnostic. Trailing whitespace, other files, unknown output, Git errors, and range-selection errors remain blocking.

Standalone-token admission uses a limited source-prefix grammar. The entire prefix must be ASCII, including completed strings and comments; even harmless Unicode text before the occurrence makes it ineligible. The name must start the source or follow ASCII whitespace (space, tab, CR, LF, form feed or vertical tab) or one of `{`, `[`, `(`, `,`, `;`. Completed single/double-quoted strings and line/block comments are recognized while inspecting preceding context. Member-access punctuation across whitespace or comments and occurrences inside strings or comments are ineligible. Code outside strings and comments permits ASCII letters, digits, whitespace and `_ $ ( ) [ ] { } . , : ; = + - * ! & | % ? ^ ~ < >`. Legacy HTML comments, regex/division syntax, templates, code escapes and unsupported code characters before the occurrence are conservatively refused. This is an eligibility check, not a language parser. Ordinary standalone declarations and comma-separated object fields remain eligible; unsupported context keeps the raw finding blocking.

This is an inert shape example. Replace every placeholder with reviewed source information; do not copy it as active policy:

```json
{
  "schema_version": 1,
  "dispositions": [
    {
      "id": "public-contract",
      "check": "secret-scan",
      "kind": "public-token-address",
      "rule": "generic-secret",
      "path": "src/protocol.ts",
      "sha256": "<full-file-sha256>",
      "line": 12,
      "column": 3,
      "match_sha256": "<exact-assignment-sha256>",
      "reason": "Review establishes the chain and public token contract identity.",
      "evidence": {"path": "engineering/reviews/public-contract.md", "sha256": "<review-sha256>"}
    },
    {
      "id": "historical-eof",
      "check": "git-diff-check",
      "kind": "immutable-markdown-whitespace",
      "rule": "new-blank-line-at-eof",
      "path": "docs/evidence/historical-report.md",
      "sha256": "<full-file-sha256>",
      "line": 42,
      "reason": "Review establishes that these historical evidence bytes are immutable.",
      "evidence": {"path": "engineering/reviews/historical-report.md", "sha256": "<review-sha256>"}
    }
  ]
}
```

The loader rejects unknown fields, versions, rules and kinds, duplicate JSON keys, duplicate IDs or finding identities, invalid hashes, stale occurrences, missing or changed evidence, and unsafe paths. Every entry is validated, including entries outside the changed-file selection. Paths use ASCII letters, digits, underscores, dots and hyphens separated by single `/` characters; absolute paths, dot components, traversal, globs, symlinks and runtime paths are refused. Configuration, evidence and targets must be tracked regular source files without assume-unchanged or skip-worktree flags. Evidence must be separate nonexecutable `.md` source. Configuration is also nonexecutable. These requirements keep the inputs in the normal source fingerprint; ignored or untracked review policy is not authority.

Limits are 128 KiB of configuration, 128 entries, 2,000,000 bytes per target/evidence file, and 32,000,000 aggregate source bytes. IDs use an ASCII letter followed by at most 63 letters, digits, underscores or hyphens. Reasons contain 1–2,000 characters of nonempty single-line text. A change to reviewed bytes requires a new review and new hashes; removal of the policy restores ordinary failures.

For whitespace, the worktree must still contain the reviewed target bytes. Each command also checks the actual worktree, index or HEAD blob it inspected, including its executable mode. A current worktree hash cannot authorize a different staged or committed blob. All existing selected ranges run. Full stdout, stderr, command and original exit code are retained in `diff-check-command` details; the combined output is not truncated before classification or reporting. Source and Git-layer bytes are checked again during classification. Unexpected or incomplete output cannot produce a disposition.

The verification report keeps schema version 1 with additive detail fields. Original `severity`, rule, path and observation remain visible; `effective_severity` becomes `info` only for a matched reviewed disposition. Its `disposition` object contains ID, kind, reason, evidence, configuration path/hash and file hash. Text output includes the disposition ID in the finding message. The `disposition-summary` detail reports the configuration hash and counts of configured entries, observed findings, disposed findings, and unresolved error records (including configuration or command errors). A check can pass with raw error observations only when every blocking observation has a valid disposition and no unresolved error remains. Report consumers must use check status or effective severity for that outcome; raw severity continues to describe what the scanner or Git observed. The mandatory quality gates and receipt binding stay in force.

## Known vulnerabilities

`getzilla_verify.py` runs a `known-vulnerabilities` check next to Ruff, Bandit, Semgrep and Trivy. It reads exact pins from `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `go.mod`, `Cargo.lock`, `composer.lock` and `Gemfile.lock` (tracked files; `tests/**`, `**/fixtures/**`, `node_modules` and `vendor` are excluded by default) and looks every version up in [OSV](https://osv.dev), which merges the GitHub Advisory Database, PyPA, RustSec, the Go vulnerability database, npm and NVD-derived records. An unaccepted finding fails the lockfile check when OSV lists a fixed package version, regardless of severity. Findings without a fixed version remain in the report.

It never touches the network unless asked: `GETZILLA_OSV_ONLINE=1` (or `--online`) queries `api.osv.dev`; `GETZILLA_OSV_DB=<dir>` (or `--db`) reads an offline mirror made with `python3 scripts/getzilla_vulns.py --download-db <dir>`. With neither, the check is skipped and says how many dependencies went unchecked; `--mode pr`/`release` refuse that skip (only a repository without pinned dependencies may skip), so set one of them for those modes. The generated workflow keeps its existing `GETZILLA_OSV_ONLINE=1` legacy selector. The new public-input runtime capability is unactivated: later structured-security CI integration needs separately qualified offline inputs and any missing family adapters. The online flag supplies no structured feed or license evidence. See [public input preparation](security-checker-bootstrap.md#explicit-public-input-preparation). Missing, stale, unsupported or unqualified inputs refuse; a profile or `prepared` report is not a scan PASS, receipt or external attestation. Trust CI mounts its host mirror read-only at `/vulndb` when the sandbox policy sets `vulnerability_db_host_path`.

A finding can be accepted for a limited time in `.getzilla/config/known-vulnerabilities.json`:

```json
{
  "exclude": ["tests/**", "**/fixtures/**", "**/node_modules/**", "**/vendor/**"],
  "accept": [{"id": "CVE-2024-22195", "reason": "templates are trusted input", "expires": "2026-12-31"}]
}
```

`id` matches the OSV id or any alias; after expiry the usual fixed-version rule applies again. Offline range matching uses the advisory's enumerated versions first and a generic version order otherwise, so the online API is the reference when they disagree.

## Local browser demo

```bash
python3 scripts/getzilla_demo.py --open
```

The command binds only `127.0.0.1`, prints `http://127.0.0.1:8765/`, and needs no frontend build, package installation, database, credential or Git query. The tour computes route and typed-spec previews in memory, reads architecture and governance summaries from this checkout, and shows bundled sample verification evidence. Nothing is written and nothing leaves the host. Press `Ctrl-C` to stop.

Browser assets are same-origin only under `default-src 'self'`, render text through `textContent`, and use system font stacks, so the page works offline. See [docs/INVESTOR_DEMO.md](../docs/INVESTOR_DEMO.md) for the five-minute walkthrough, expected states and port troubleshooting.

## Hooks

Shared lifecycle code lives in `.getzilla/hooks/`. `.getzilla/config/hooks.json` declares its events. The generator writes each selected adapter, including Grok project discovery at `.grok/hooks.json`. Codex overlays live in `.getzilla/config/codex-hooks.json`.

An empty managed selection does not prove native hooks are disabled in an existing repository. See [managed adapter selection](#managed-adapter-selection) for generation, ownership and explicit legacy adoption.

Trust the folder once (`/hooks-trust` or `grok --trust`). Hooks classify prompts and enforce local policy (secrets, Bitrix core, destructive commands, control-plane mutations, and exact delegated side-effect grants). Hook failure remains fail-open to avoid locking an interactive agent; this is why hooks are not merge authority. External gates retain their own enforcement: public GitHub Actions or the private App-owned Trust CI required Check Run.

## Package

```bash
python3 scripts/package_stack.py
```

Creates `dist/getzilla-v<VERSION>.zip` and its checksum sidecar. See the [release package and operator guide](../packages/README.md) for published artifacts and packaging requirements.

## Bitrix

See skills under `.grok/skills/bitrix-development/` and example module in `examples/bitrix-module/`.

## Live verification history

`getzilla verify` and `getzilla test` publish a private history index on stderr before work starts. JSON stdout remains JSON. The final verifier report includes `diagnostics.index` and a health status. Journals live under `.getzilla/runtime/verification-history/<run-id>/`, outside temporary coverage and test-fixture cleanup. Follow a named actor stream with `tail -f` on the index's directory. Each actor has its own sequence, process attempt and invocation ordinals. Compare monotonic times only within that actor's process attempt; UTC is an observation, not proof of cross-process order.

History records actual check/command boundaries and pytest or unittest collection, setup, call, teardown and outcomes. Skip entries include a safe source location when available and a closed dependency/platform/opt-in classification. Other skip reasons are `redacted-unknown`. Error classes and bounded relative source frames replace arbitrary exception messages. Parameters are removed before test identity hashing. Arguments, environment values, captured output, locals and source text are not journal data.

Measured unittest attachment requires literal coverage omissions for both exact private SDK helper origins. If those omissions are absent or unproved, including a co-located consumer-owned SDK, test detail is explicitly unavailable before either helper executes. Parent command history and counted test results remain available; application files and public SDK imports remain measured. No coverage threshold or exclusion is changed to obtain journal detail.

Storage follows the selected project/test working directory, not an installed SDK's interpreter home. The verifier binds its observed source fingerprint and a validated canonical-route session ID. A bare test CLI without that established binding labels source/session `unavailable`; it does not invent Git or account identities. These are integrity observations, never authenticated external authority.

The fixed bounds are 2048 bytes/event, four 128KiB segments per actor including rotation, 65 actors, 33MiB per run including metadata/transients, and four retained runs/132MiB overall. Rotation discloses discarded-event counts. Only precisely owned closed runs with closed streams can be evicted. Active, incomplete and unknown runs remain protected; saturation makes new diagnostics unavailable. Explicit loss/unavailable status uses metadata or a fixed stderr fallback when the disk cannot store its own error marker.

Writes are immediately visible and survive process termination; power-loss durability is not promised. Missing end events remain unknown. Journals never change test selection, results, coverage, cleanup or the 900-second budget. They confer no receipt or merge authority. Export `run_status` preserves actual active/closed/incomplete/unavailable health separately from `export_status` and subset limits. Source/session and expected/missing actors remain explicit. Exporters compare the selected report's exact latest run, source fingerprint, Git head and session against current observations. Unmatched data is refused; bare CLI history stays visibly unbound. A source/run match is integrity correlation, not current execution approval or a complete-history claim.

## License

[MIT License](../LICENSE).

Explicit owner overrides of local workflow rules must record the exact rule, scope, reason, deferred checks and follow-up validation. Keep the result UNVERIFIED until those checks run. Do not fabricate passing evidence, external attestation, branch-protection bypass or human-key authority.

New workflow state stays under ignored runtime and can move to `ready` without changing source. Reports bind exact reviewed HEAD/tree and content hashes. No report-only or workflow freeze commit is needed. Historical tracked evidence remains unchanged.

Saved report-only deltas use exactly `code-review.md`, `test-review.md`, `bitrix-review.md`, `security-review.md`, `data-review.md` or `release-review.md` directly under the active change evidence directory. Analysis, README/index, checkpoint and arbitrary custom Markdown files are source changes, not saved review reports.

For signature or holdout digest failures, preserve evidence and use the [security recovery handoff](../engineering/runbooks/security-handoff.md).

The mandatory PreToolUse bootstrap uses the standard-library bounded request decoder even when `_lib.py` is absent or cannot import. Malformed or ambiguous requests produce the fixed `invalid_tool_request` denial. Bootstrap refusals emit the selected native verdict schema and exit 2; exit 1 is not a blocking contract across all supported clients. Valid bounded public reads retain the existing fallback checks and return normally with exit 0 when admitted. Required semantic intake, protected paths, unknown MCP identities and namespaced tool fences still apply. The generated native launcher and source entrypoint preserve this status; legacy root shims translate a bootstrap failure to their own native denial with exit 2. Historical tests that expected exit 0 for bootstrap refusals now assert this blocking status.
