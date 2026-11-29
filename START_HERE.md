# Fresh-agent bootstrap

This file is the zero-context entrypoint for a new agent, a human or a clean clone of this repository. Do not depend on chat history.

## Start here

1. Measure CPU capacity before any other startup work: `python3 scripts/getzilla_startup_cpu.py`. See [the startup algorithm](AGENTS.md#mandatory-startup-algorithm-measure-then-dispatch).
2. Fetch remote state with `git fetch --all --prune`. Record the `origin/main` SHA.
3. Find the current work as the next section tells you. Do not take it from this file, from chat or from an old `next_action`.
4. Read [`AGENTS.md`](AGENTS.md), the engineering contract. Most clients load it automatically.
5. Route the task that you were given: `python3 scripts/getzilla_route.py "<task>"`. Then invoke `/getzilla-delivery`.
6. Before heavy verification, check OSV freshness with `python3 scripts/getzilla_vulns.py` ([procedure](engineering/runbooks/agent-procedures.md#startup-preflight-check-osv-freshness)).

`.getzilla/runtime/active-route.json` is machine-local and may be absent in a fresh clone. Never fabricate it.

## Find the current work

`PROJECT_STATE.json.current_continuation` is a dated snapshot. Its `live_work_source` names the live source of current work: the open L5 program [#563](https://github.com/Dimkox/Getzilla/issues/563).

1. Read #563. Take the first unchecked T-task whose issue is open. Look for an open PR or draft for that task.
2. Report the source, the time that you read it, the branch or PR, the next step and any blocker.
3. If the snapshot names work that is now closed, ignore that work and use the live source.
4. If you cannot read the live source, say so. Give the snapshot date and mark the next work as unconfirmed. Ask the owner before you start work that nobody requested.

At startup, read only the identity fields and `current_continuation` at the top of `PROJECT_STATE.json`. The rest of that file is release, milestone and history data. Open a field only when your task needs it.

## Current project state

Dated snapshot from 2026-11-26. Verify it before you rely on it.

- **Release:** Getzilla [v2.3.1](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.1) was published on 2026-11-24 UTC from main commit `bf82ca5c7c26331baa7e86d947057d56179cc753`. The release ZIP has SHA-256 `24401bc11eefdb2c6e1b394f2b3bd6a610b468c420a80f5a9865a72a8d47e344`.
- **Active delivery:** The owner deferred Claw acceptance on 2026-11-26. The [v2.3.1 reconciliation](https://github.com/Dimkox/Getzilla/pull/475#issuecomment-7175448144) left 51 issues open. Current work follows the live source above. Merges require exact-head Linux and Windows checks and independent review.
- **Merge authority:** public Getzilla requires Actions `linux` and `windows` on the exact up-to-date PR head. The historical `adaptive-trust-ci/verified@06ecf1c875bc`, App ID `<redacted-app-id>`, is a dated private-CI identity, not this public repository's current gate. Local tests and runtime success do not replace external checks.

## Read by situation

| When | Read |
| --- | --- |
| Before a startup, verification or review step | [agent procedures](engineering/runbooks/agent-procedures.md) |
| The route has a Bitrix, API/event, data or AI domain | [domain rules](engineering/runbooks/domain-rules.md) |
| Bounded local M8 | [commands and boundaries](docs/REFERENCE.md#bounded-local-m8) |
| L5 runtime | [runtime runbook](engineering/runbooks/l5-production-runtime.md) |
| Release identity or artifact provenance | `PROJECT_STATE.json` fields `published_release`, `prior_published_releases` and `historical_*`; [CHANGELOG.md](CHANGELOG.md) |
| Milestones and roadmap | [DARK_FACTORY_ROADMAP.md](DARK_FACTORY_ROADMAP.md) and `PROJECT_STATE.json.milestones` |
| Past decisions or lessons | Search [decisions.md](decisions.md) and [mistakes.md](mistakes.md). Do not read them whole. |
| Product overview | [README.md](README.md) and [docs/REFERENCE.md](docs/REFERENCE.md) |
| Origin, release, runtime, Trust CI and milestone history | [START_HERE history snapshot](engineering/runbooks/start-here-history.md) |

## What is intentionally not in Git

A clean clone holds all source, contracts, roadmap, durable change artifacts, runbooks, public operational facts and the agent handoff. It does not hold secrets or machine-local runtime material: `.env` files and credentials, GitHub App and human approval private keys, Trust CI signing keys and trust-store private material, PostgreSQL runtime state, new task packages, reviews, approvals and receipts under ignored runtime directories, or host-local deployment scratch. Do not reconstruct missing secrets from repository history or chat.

Historical change packages under `engineering/changes/`, old plans and old reports were removed on 2026-11-30. `PROJECT_STATE.json` still names some of them as historical records. Read them in Git history at commit [`99a7ad5`](https://github.com/Dimkox/Getzilla/tree/99a7ad5ad04d2ea21361eb2acb531c92e0d100a8).

## No chat dependency

A new agent must be able to continue from GitHub alone. Before you end a session, commit each decision, blocker, milestone handoff or non-secret operational fact that the next agent needs to the repository or the active pull request. Chat is the lowest-priority source of truth.

## Session takeover

Codex identifies each launch with its hook `session_id`. Confirm native worker
termination and record it before closing the owning session. SessionEnd releases
its exact route revision only when the worker registry is idle; running,
interrupt-requested, interrupted or unreadable workers block release and remain
registered. SessionStart in the same checkout consumes the release through the
existing epoch-checked handoff. A live owner's route stays assigned. Stop ends a
turn and does not release it. After an abrupt exit without a recorded release,
automatic takeover stays blocked.
