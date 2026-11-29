# START_HERE history snapshot (2026-11-26 state)

This file keeps the previous full `START_HERE.md` from commit `8b83b97a`.
It is dated evidence, not current instructions.
Its "Active delivery" route was stale when it was archived: see `PROJECT_STATE.json.current_continuation.live_work_source`.
For current work, start at [`START_HERE.md`](../../START_HERE.md).

## Previous START_HERE.md

> **Origin.** Getzilla is the renamed successor of the [predecessor project](https://github.com/Dimkox/adaptive-grok-build-pro/tree/c4e506f3d3a45e000f5b9f9121f698c1d16814e3). This repository was started on 2026-10-05 from that project's final PR #242 head (identical to its merged main commit `f97966c`) `c4e506f3d3a45e000f5b9f9121f698c1d16814e3` without its git history. Pull-request numbers, releases, tags and checks mentioned in historical sections below belong to the predecessor repository. Renamed: the core package and stack (`.getzilla/getzilla`), `scripts/getzilla_*.py`, `getzilla_factory`, `getzilla_delivery` and the `GETZILLA_*` test variables. Kept on purpose: the Grok Build CLI contract (`.grok/`), Grok provider settings, the deployed Trust CI identity (`adaptive-trust-ci/verified`, App `adaptive-trust-ci`) and L5 runtime paths (`adaptive-l5`). Installs made before the rename are upgraded through `scripts/install_into.py --plan`, which classifies pre-rename files and preserves their bytes. Removal and quarantine require a separate scoped operation.

Getzilla [v2.3.1](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.1) was published on 2026-11-24 UTC from main commit `bf82ca5c7c26331baa7e86d947057d56179cc753`, tree `630c703be6d5f5251ea115da2b313adb28bc5dda`. The release ZIP has SHA-256 `24401bc11eefdb2c6e1b394f2b3bd6a610b468c420a80f5a9865a72a8d47e344`. Start with `PROJECT_STATE.json.current_continuation` for post-release work.

This file is the zero-context entrypoint for any new agent, human, Codex/Grok/Claude session, or clean clone of this repository. Do not depend on chat history to continue the project.

### First action: measure resources and schedule independent work

**Step zero, before all other startup work:** complete and record CPU/capacity discovery before inspecting backlog/routes, planning dependencies, spawning agents or running heavy commands. Store the snapshot locally first; after routing, attach it if the task has an active package. Follow the [mandatory startup algorithm](../../AGENTS.md#mandatory-startup-algorithm-measure-then-dispatch):

1. Measure physical/online logical topology (`lscpu`, `nproc --all`), current capacity (`nproc`) and affinity. Resolve actual cgroup membership/mounts, effective cpuset and finite quota, including ancestor limits.
2. If permitted and appropriate, run a bounded child-only affinity-widening probe over verified CPU IDs, then inspect the child's affinity and limits. Derive effective CPU capacity from allowed online CPUs, cpuset and quota; unknown bounds require a conservative choice. Record timestamp, commands/results, bounds and chosen capacity in the runtime snapshot, attach it to an active package when applicable, and remeasure when the environment changes.
3. Only after recording effective capacity, inspect the repository handoff/backlog/routes, build dependencies and dispatch all independent route-permitted work in parallel after its prerequisites. Spread eligible heavy child work over measured capacity without oversubscribing it. The observed host had **14 physical cores / 28 logical CPUs**; default affinity could expose 22, while `taskset -c 0-27 nproc` exposed 28 in a verified child. These are dated September 26 observations, not permanent guarantees.
4. Count the current harness agent slots separately; **one controller + 12 child slots** is a past observation, not a platform guarantee. The route cap and test-process worker count are separate limits. Use only route-selected agents. Then keep one writer per isolated task/route/branch/worktree; independent isolated writers may run concurrently. Verification and delivery gates follow implementation.
5. Treat an explicitly delegated exact isolated-branch push before verification as **UNVERIFIED transport only**, with its exact local action/resource grant and unverified handoff label. Direct push to protected/shared branches remains forbidden. Merge requires a PR, the required external exact-head checks (public Actions or private App-owned Trust CI) and all applicable approvals.

### Second mandatory startup step: select the verification scope

After the capacity snapshot and route/dependency scheduling above, record the trusted exact base/HEAD plus staged, unstaged and untracked inventory/statuses. Run bounded committed-HEAD observations before the independent selected reviews; observations create no verification receipt or scope admission. Persist complete reports outside Git and keep the reviewed source commit unchanged. Run one final qualifying local gate with the verified CPU allocation: `--mode fast` for a positively admitted light change, `--mode pr` for full delivery, or the existing explicit focused landing mode when its closed inventory qualifies. Release verification remains `--mode release`. No report-only or freeze commit is needed. The issue #205 / PR #207 [closed selector](../../.getzilla/getzilla/verification_scope.py) selects scope inside PR/release verification before heavy checks; use the actual agreed PR base, not a shortened range that hides changes.

Its closed focused inventory admits the named docs/state paths, tracked `packages/**` release bytes, and exactly five binding test modules: `tests/test_structure.py`, `tests/test_project_state.py`, `tests/test_manifest_package.py`, `tests/test_workflow_sources.py` and `tests/test_repo_router.py`. For that admitted inventory, `docs-state-focused` skips the replaced full-discovery runner, coverage and `factory-postgres-exit`, not factory-unit or the other selected checks. All other executable changes (including factory/database/schema/contract/selector changes), non-admitted paths or ambiguous inventories require the full suite; "factory unaffected" is not a separate shortcut. Historical measurements were **629 s serial Core coverage versus about 14 s for the five focused modules**, not the complete verifier or a future timing guarantee.

Record exact base/head, dirty paths, profile/reason, changed-path digest and all skipped checks. Do not call skips passes or reuse: references to prior component evidence must retain their original exact Git identities and scope and be explicitly marked historical/reused; they grant no additional skips or current completion. `--full-scope` forces full. After exact delegated UNVERIFIED branch transport, the single final local gate and required external exact-head checks (public Actions or private Trust CI) can run in parallel; required approvals and protected PR delivery remain mandatory. Ten minutes is an unconfirmed target, and Core/PostgreSQL overlap is not implemented; see [the complete startup rule](../../AGENTS.md#second-mandatory-startup-step-select-verification-scope-before-heavy-work).

### Startup preflight: check OSV freshness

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

### Current project state

The release commit is `bf82ca5c7c26331baa7e86d947057d56179cc753`. Release PR #425 and PRs #393 and #318 are merged. PR #411 was closed as absorbed into the release. The issue inventory contains 68 unique issues, including #433–#436. The historical private check was `adaptive-trust-ci/verified@06ecf1c875bc` (App ID `<redacted-app-id>`).

Historical core observation (pre-publication snapshot **2026-10-03**): historical `main` was `3f41be92161fef451a2dfa7451eb458ce8f022b3`, and the core comparison base was `63799f8760d3a55028d83ab5ff0116ececf8f7d1`; accepted packaging identity was unknown in that dated record. The known published identity is now bound separately by `historical_v2_1_1_published_release`: PR #238 and target `97a7581238022356b2de8d193a9bd8363fc92dc3`. Prior `2.1.0` custody was built twice from source `e5856acfd4bc7a186f40a740b54ec86459462db5` / tree `0dfa04f3ec3ea9c7a04c723e9d127603fc72999b`; fetch refs before assuming remote state.

- **Historical predecessor published release:** `v2.1.1` binds PR #238 head `4c5be3ab2370792e71bfa43a031d7f074cfb78f5` and merged/tag target `97a7581238022356b2de8d193a9bd8363fc92dc3`. App-owned check `111167969839` succeeded on that PR head; ZIP SHA-256 is `f5116c5e1303232ae883ed7a3aa804b71f0b5654d2c385924653b5ffd2d631c1`. Publication does not establish deployment or activation. Historical `2.1.0` custody retains its original hashes.
- **Source:** M0-M9 implementation is delivered. The seven-slice L5 production runtime landed through PR #75, with a [delivery ledger](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/reviews/l5-delivery-stack.json); the durable Qwen→Grok→OpenAI→Claude→OpenRouter failover arrived through PR #91 and the workflow artifact adapters plus the `workflow_sources` upstream version contract through PR #93 (change `20260915-update-third-party-workflow-components-superpowe-1b0c02`), all of them inside the observed source named above. Source defaults keep provider execution off.
- **Historical runtime (September 15–16):** on Claw, Qwen primary `adaptive-l5.service` at `5f6f6ce1ecb0cef8e1b3910b037af983c5fb8f8a` and Grok secondary `adaptive-l5-grok.service` at `61a05da2bd0c9fb09db5307f53ebc99e4e94040d` were active and enabled. Both have authenticated `artifact_ready` evidence; Grok took **29.852 s** with `live_url=null`. Read the [dated runtime observation](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/runbooks/l5-runtime-observation-2026-09-15.md) for exact boundaries.
- **Latest runtime operation (September 19):** primary Qwen is accepted at `f12807c2b75750072ba768fc95ed492362ae6489` / `qwen-omni-intl`: one POST, `artifact_ready` in 4.991 s, usage 766/195, separate zero-POST readback. Grok stays accepted at `26a0d3d`; separate Omni remains unchanged. All three units are active/enabled. Read the [successful continuation record](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/runbooks/l5-primary-continuation-2026-09-19.md). The earlier failure/rollback remains historical, not the current installation.
- **Completed product:** M8 **DONE** — the owner accepts the completed working Liqvera Mezo Buildathon demo built by this factory. Released `v0.0.5` source `19284fb07fedd4909672c7e9a641cb066efbb7cc` pins factory `v2.0.19` / `cb9af4073ba6c3d515145164d771c75ebdfa3224`. `milestones.M8.completed_product_case` records exact provenance, owner-confirmation scope and satisfied dependencies; accepted-product follow-up planning is unblocked.
- **Bounded owner M8:** one accepted Liqvera case qualifies; accounting and human readiness are complete by explicit owner confirmation, with unknown numeric totals `null`. `python3 scripts/getzilla_m8.py activate` persists per-clone ignored activation; `admit --action local_test` consumes it on every use; `revoke` demotes to L0. Initial L1 permits local reads/tests, ceiling L2 grants no external authority. See [commands and boundaries](../../docs/REFERENCE.md#bounded-local-m8).
- **Next unmet outcomes:** empirical executable M7 durable current lookup/exact-profile evidence, general M9 signed environment/recovery qualification, and factory-runtime site publication remain separate. They do not require another first completed pilot or thirty owner cases.
- **Merge authority:** public Getzilla requires Actions `linux` and `windows` on the exact up-to-date PR head. Private repositories require their configured App-owned Trust CI policy check and applicable approvals. The historical `adaptive-trust-ci/verified@06ecf1c875bc`, App ID `<redacted-app-id>`, is a dated private-CI identity, not this public repository's current gate. Local tests and runtime success do not replace external checks.
- **Active delivery:** The owner deferred Claw acceptance on 2026-11-26. The [v2.3.1 reconciliation](https://github.com/Dimkox/Getzilla/pull/475#issuecomment-7175448144) leaves 51 issues open. Work proceeds through #461, #477, the design decision for #450, and #478. Merges require exact-head Linux and Windows checks and independent review.

Historical planning links: the [core package](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/changes/20261002-assemble-2-1-1-factory-source-with-heartbeat-and-ffb3d8/brief.md) and [release-wide ledger](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/changes/20261002-assemble-2-1-1-factory-source-with-heartbeat-and-ffb3d8/release-scope-ledger.md) retain the dated conditional design, not current delivery instructions. F/G successors remain unaccepted; the accepted Liqvera product satisfies the existing-product prerequisite. PR #173 and PR #12 remain historical delivered work; the optional SEO side project was delivered through PR #19.

Machine-readable handoff: [`PROJECT_STATE.json`](../../PROJECT_STATE.json). `fresh_clone.continuation_record` selects `current_continuation`; the finished PR #79 contour is kept in `historical_pr79_continuation`; `active_delivery`, `current_unreleased_change` and `active_source_delivery` are labelled historical, so their old next-action fields are not instructions. `published_release` binds immutable Getzilla `v2.3.1`; `historical_getzilla_v2_3_0_published_release` keeps `v2.3.0`; `historical_getzilla_v2_2_1_published_release` keeps `v2.2.1`; `historical_v2_1_1_published_release` binds predecessor `v2.1.1`; the prior `v2.0.19` record is preserved verbatim in `prior_published_releases`. `local_candidate` is explicitly historical pre-publication provenance. `historical_v2_1_0_artifact_custody` preserves all three original custody/delivery records exactly. Historical source, delivery and runtime records remain dated evidence and do not imply operational activation.

The earlier [dated backlog](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/changes/20260921-research-open-backlog-map-each-item-to-its-sourc-d54d3a/issue-queue.json) remains historical; the latest recorded counts and scope live in `PROJECT_STATE.json` (its nested issue inventory is dated separately). The [accepted CI ingress operation](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/changes/20260921-fix-production-trust-ci-webhook-ingress-and-rest-68274c/evidence/operational-acceptance.md) restored actual GitHub intake; [PR #173 delivery](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/changes/20260921-fix-the-combined-source-delivery-of-issue165-int-cf2384/evidence/pr173-delivery.json) records the later external result. Separate #158 source has focused and complete Trust CI suite evidence but still needs current-main integration, the full route gate, reviews and eventual separately authorized live acceptance.

### Bootstrap from a clean clone

1. Start on the default branch and read, in order:
   - `START_HERE.md`
   - `PROJECT_STATE.json`
   - `AGENTS.md`
   - `decisions.md`
   - `mistakes.md`
   - `DARK_FACTORY_ROADMAP.md`
   - `README.md`
2. Run `git fetch --all --prune` before reasoning about active branches or pull requests.
3. Continue from `PROJECT_STATE.json.current_continuation` after fetching remote state, then inspect its dated source/runtime/release observations, the open-work inventory and [runtime runbook](../../engineering/runbooks/l5-production-runtime.md). Historical milestone branches and release-preparation records are evidence, not current continuation instructions.
4. If starting a different software-development task, create/resolve the local route first. `.getzilla/runtime/active-route.json` is runtime state and may legitimately be absent in a fresh clone; do not fabricate it.
5. Follow `AGENTS.md`: measured parallel-first scheduling, one write owner per isolated task/route/branch/worktree, route-selected agents, local verification as evidence, and PR-only merge through the required external exact-head checks and applicable approvals. Explicitly delegated pre-verification branch transport remains labelled UNVERIFIED.
6. CI follows repository visibility: public → GitHub Actions (`scripts/getzilla_ci.py --write`), private → Trust CI. Never dispatch workflows.
7. Never bypass the configured exact-head checks or branch protection; for a private repository, this includes the App-owned Trust CI check.

### What is intentionally not in Git

A clean clone contains all source, contracts, roadmap, durable change artifacts, runbooks, public operational facts, and agent handoff needed to understand and continue development. It intentionally does **not** contain secrets or machine-local runtime material, including:

- `.env` files and credentials;
- GitHub App private keys;
- human approval private keys;
- Trust CI signing keys or trust-store private material;
- PostgreSQL runtime state;
- new task packages, analyses, reviews, approvals and receipts under ignored runtime directories;
- host-local Docker/socket overlays and other machine-specific deployment scratch.

Do not try to reconstruct missing secrets from repository history or chat. Public/operator-safe deployment facts belong in `engineering/runbooks/`; secrets remain outside Git.

### Live Trust CI orientation

The source and runbooks for the private-repository merge authority are under `trust-ci/` and `engineering/runbooks/`. The following host details are historical operator context, not evidence of current service state. The live CI host is `<ci-host>`; its public inbound GitHub App webhook reaches the service through the documented Tailscale Funnel, while the API listener itself is loopback-bound on the host. These are operator-safe facts only; credentials are not repository content.

Before changing Trust CI behavior, read the current deployed-policy/holdout constraints in `AGENTS.md` and the activation/rollout runbooks. Repository code cannot itself alter deployed trust material.

### Current milestone delivery handoff

1. Continue from fetched source and the dated state model. M0 is delivered and live; M1-M9 are delivered repository source. Keep their historical exact-head evidence and migrations `001`-`018` intact.
2. Preserve tag-bound ZIPs and sidecars for `v2.0.16`, `v2.0.15`, `v2.0.14` and `v2.0.13`; the machine-readable release records carry their hashes. Documentation successors do not rebuild released artifacts.
3. Treat the installed Qwen and Grok service SHAs separately from the latest source and release tag. Source defaults remain off; these observed instances were explicitly enabled. New provider, installation, publication or hosting effects require their own exact authority.
4. Use the DONE Liqvera case for all accepted-product dependencies; proceed with M8/M9 follow-up planning without requiring another first pilot. The [September 21 target investigation](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/changes/20260920-fix-issue-155-guards-inside-the-semantic-bind-re-c4e47e/next-pilot/README.md) and `next_external_pilot` are historical/superseded planning for a different landing target, whose acceptance remains false. Its browser-audit gap may be separately routed if desired; the [old pilot package](https://github.com/Dimkox/Getzilla/blob/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8/engineering/changes/20260905-feature-implement-a-single-operator-codex-github-0ce2d6/brief.md) and [pilot runbook](../../engineering/runbooks/design-partner-pilot-v2.0.15.md) retain their original evidence.
5. Current owner-local M8 uses the one accepted case and explicit accounting/human readiness; actual activation is per clone and finite, with source/profile/policy/case binding and revocation checked each use. Empirical M7 remains recommendation-only. General M9 requires signed inputs, the applicable environment/provider deployment, exercised recovery and human production authority; local readiness is not a signed external security approval.
6. Refresh exact head/base and required external checks before extracting or delivering retained PR work. After every protected-main merge, update the dated state and recheck branches whose base changed. Never promote a historical success into current authority.

### No chat dependency

A new agent must be able to continue from GitHub alone. If a future decision, blocker, milestone handoff, or non-secret operational fact matters to the next agent, commit it to the repository or the active pull request before ending the session. Chat is the lowest-priority source of truth.
