# Trust CI for Dimkox/Getzilla and the M0 observation path (GZDEV-343)

Status as of 2026-12-06: the `adaptive-trust-ci` GitHub App is installed on
`Dimkox/Getzilla` and its webhooks reach claw, but the API backend on claw has
been down since 2026-11-28 (issue #766: no `api`/`worker` container, no image,
no compose file at the systemd unit's working directory). This document is the
restore and verification runbook for serving `Dimkox/Getzilla` and for writing
the M0 authority observation that Factory intake requires. The pull request that
adds this document deployed nothing; every command that touches the running
stack is an owner step.

## What serves Dimkox/Getzilla

* Policy: [`trust-ci/config/policy.getzilla.example.json`](../trust-ci/config/policy.getzilla.example.json)
  is a repository-scoped catalog with exactly one `Dimkox/Getzilla` profile. Its
  commands match the Getzilla layout (`scripts/getzilla_verify.py`, the root and
  `trust-ci/tests` unit suites, `compileall` over `.getzilla/getzilla`,
  `scripts`, `trust-ci/src`); sandbox image digest and holdout digest are
  shape-valid placeholders. The deployed `runtime/policy.json` on claw still
  pairs the Getzilla repository with the command set of the predecessor
  product (its own verify script and package paths), which fails on a Getzilla
  checkout; re-verify the deployed file before relying on it.
* Check name: the worker publishes `adaptive-trust-ci/verified@<first 12 hex of
  the effective policy digest>` (`policy.py` check-name epoch). A change to the
  policy, the holdout, or the runner image rotates the epoch and invalidates
  old jobs and approvals by design.
* Factory intake reads one row from `factory.m0_authority_observations` through
  `factory.m0_observation_valid`: exact `observed_at`, `check_name`,
  `exact_head_sha`, case-sensitive `repository_id`, full `policy_digest`,
  `revoked_at IS NULL`, and `check_name =
  'adaptive-trust-ci/verified@' || left(policy_digest, 12)`. The intake payload
  itself must be 0–300 seconds old at intake time (`contracts.py`
  `M0AuthorityV1`). The write path below makes the INSERT an explicit,
  least-privilege act that only follows evidence the GitHub API itself produced.

## How an M0 observation gets written

The evidence chain is enforced in code (`trust-ci/src/adaptive_trust_ci/m0_observation.py`):
before any row is written, a check-run response must show the configured Trust
CI App (`app.id == TRUST_CI_GITHUB_APP_ID`), the deployed policy-epoch name,
the exact head SHA, and `conclusion == "success"`, for the exact repository.
`evidence_digest` stores the SHA-256 of that API response: the raw HTTP body
for the CLI path, its canonical JSON for the worker path. Operator-supplied
files never become evidence. Both paths insert the admitted repository name
and the full active policy digest. Rows written without those fields cannot
qualify for intake. A retry leaves an existing row unchanged.

Preferred path — automatic, no human step. When the owner configures
`TRUST_CI_M0_DATABASE_URL` in the worker environment, the worker appends the
observation right after it publishes a successful App-owned check run, using
the single check run returned by GitHub's PATCH request as the evidence.
Failures to record never invalidate an already published check; the worker
prints `M0 observation not recorded: ...` and the operator can repair with the
command below. This needs the owner to provision the INSERT-only role and the
network path from the worker to the Factory database — see the role step and
`trust-ci/env/worker.env.example`.

Fallback path — operator command. `adaptive-trust-ci record-observation`
fetches the check runs for the exact SHA from the GitHub API itself (a read
token in `TRUST_CI_GITHUB_TOKEN`, the App id in `TRUST_CI_GITHUB_APP_ID`),
re-verifies the same four facts, and only then writes. It prints `recorded`,
`check_name`, `policy_digest`, `evidence_digest` and the check-run identity.
It is idempotent (`recorded: false` when the exact row already exists) and
refuses rows the table or intake would reject: wrong-length or non-hex SHA,
future `observed_at`, repository outside the deployed policy, a check name
with a foreign status context.

## Restore and run on claw (owner)

`TRUST_CI_DIR` is the directory of the Trust CI compose project on claw (in
the home directory of the operator, not tracked in this repository).

The compose project lives in `"$TRUST_CI_DIR"`
and claw starts it with the host-socket overlay
`~/adaptive-trust-ci-host/compose.host-socket.yaml` (claw-only, deliberately
untracked). The overlay replaces the DinD service with the host Docker socket
(`profiles: ["isolated-dind"]` disables `docker-engine`), adds the proxy
through `host.docker.internal:1080`, and requires `DOCKER_GID`,
`TRUST_CI_WORKSPACE_HOST_ROOT` and `TRUST_CI_HOLDOUT_SOURCE_PATH` in the
environment.

Order of operations:

1. Placeholders present and real: `env/*.env`, `.env` with immutable image
   references (`TRUST_CI_POSTGRES_IMAGE`, `TRUST_CI_API_IMAGE`,
   `TRUST_CI_WORKER_IMAGE`, `TRUST_CI_RUNNER_IMAGE`, `TRUST_CI_DIND_IMAGE`),
   `runtime/policy.json`, `runtime/trust-store.json` (at least one active human
   key — currently the missing piece after the key loss of 2026-11-26),
   `runtime/trust-ci-signing-key.pem`, `runtime/github-app-private-key.pem`,
   and the reviewed holdout directory.
2. Build or pull and pin the images, then verify the supply chain the way the
   systemd unit does (`trust-ci/scripts/verify-supply-chain.sh`), or rebuild
   locally per `trust-ci/README.md` ("Build and pin the images").
3. Deploy the Getzilla policy: derive `runtime/policy.json` from the Getzilla
   example with the real runner-image digest, the real holdout digest
   (`holdout-digest --path <reviewed holdout>`), and the real
   `holdout.host_path`; sign and release it through the supply-chain flow the
   same way as the previous policy.
4. Start the stack (this is the exact compose command with the overlay):

   ```bash
   cd "$TRUST_CI_DIR"
   docker compose \
     -f compose.yaml \
     -f ~/adaptive-trust-ci-host/compose.host-socket.yaml \
     up -d --wait --wait-timeout 300 postgres migrate api runner-loader worker
   ```

   What starts, in dependency order: `postgres` → `migrate` (one-shot, applies
   checksum-locked Trust CI migrations) → `api` (listens on
   `127.0.0.1:${TRUST_CI_API_HOST_PORT:-18080}` inside the compose network,
   published on loopback) → `runner-loader` (one-shot, pins the runner image on
   the host daemon) → `worker` (claims jobs, checks out, runs policy commands
   in containers, publishes the Check Run with the GitHub App token).

   `docker-engine` is intentionally absent under the overlay; do not add it
   unless the DinD topology is restored. The systemd unit
   (`adaptive-trust-ci-compose.service`) still references
   `/opt/adaptive-grok-build-pro/trust-ci` and the DinD service; reconciling
   that unit is an owner decision and is out of scope here.
5. Readiness, in order:

   ```bash
   docker compose -f compose.yaml -f ~/adaptive-trust-ci-host/compose.host-socket.yaml ps
   curl -fsS http://127.0.0.1:18080/health/live
   curl -fsS http://127.0.0.1:18080/health/ready
   ```

   Then the offline diagnostics (API role checks policy, trust store, Postgres
   and migrations; worker role additionally checks the CI signer, the runner
   image against the policy, and the GitHub App key):

   ```bash
   docker compose -f compose.yaml -f ~/adaptive-trust-ci-host/compose.host-socket.yaml run --rm --no-deps api doctor
   docker compose -f compose.yaml -f ~/adaptive-trust-ci-host/compose.host-socket.yaml run --rm --no-deps worker doctor
   ```

   `doctor` fails while the trust store has no active key; that is the honest
   signal of the current blocker, not a tooling error.
6. Webhook bridge (host systemd unit, restored separately per issue #766):
   confirm the loopback listener the bridge forwards to:

   ```bash
   sudo nsenter -t 1 -n ss -tlnp | grep 18080
   journalctl -u adaptive-trust-ci-webhook-bridge.service -n 20
   ```

7. End-to-end proof on a disposable pull request. The Check Run must exist on
   the exact head SHA, be owned by the App, and carry the exact policy-epoch
   name:

   ```bash
   gh api repos/Dimkox/Getzilla/commits/<sha>/check-runs --jq '[.check_runs[].app.slug]|unique'
   gh api repos/Dimkox/Getzilla/commits/<sha>/check-runs \
     --jq '.check_runs[]|select(.app.slug=="adaptive-trust-ci")|[.name,.status,.conclusion]'
   ```

   The expected name comes from the deployed policy, not from this document:

   ```bash
   docker compose -f compose.yaml -f ~/adaptive-trust-ci-host/compose.host-socket.yaml \
     exec api python -c "from adaptive_trust_ci.policy import PolicyCatalog; p = PolicyCatalog.load('/etc/adaptive-trust-ci/policy.json').resolve_repository('Dimkox/Getzilla'); print(p.check_name, p.digest)"
   ```

   Compare the `@<12 hex>` suffix with the `.name` observed above; a green
   check from an older epoch does not satisfy a newer gate.
8. Only after a real App-owned Check Run is observed: bind branch protection
   with the exact context (temporary administration token, per
   `trust-ci/README.md` "GitHub configuration" — `branch-protect` reads the
   effective protection back and fails closed).

## M0 observation role and runs (owner)

One-time role grant on the Factory database. The command runs against the
Factory PostgreSQL instance, creates the `m0_observer` login role with exactly
one privilege (INSERT on `factory.m0_authority_observations`) and changes no
existing role; `factory_runtime` keeps its SELECT-only access. This is not a
Factory migration and the Trust CI migrator never applies it.

```bash
psql -h <factory-db-host> -d <factory-db> \
  -f trust-ci/ops/m0_observer_role.sql
```

Then set the password in an interactive psql on the same database:

```
\password m0_observer
```

psql asks for the password twice and sends to the server only the SCRAM
verifier. The password stays out of the shell history, of the process list and
of the server log.

Verify the grant surface afterwards:

```sql
SELECT privilege_type, table_name FROM information_schema.role_table_grants
WHERE grantee = 'm0_observer' AND table_schema = 'factory';
-- expect exactly one row: INSERT | m0_authority_observations
```

Then choose the write path:

* Automatic: add `TRUST_CI_M0_DATABASE_URL` to the worker environment
  (placeholder in `trust-ci/env/worker.env.example`) and give the worker
  network reachability to the Factory database. From then on every published
  success records its own observation.
* Fallback, per observation, immediately before the intake that consumes it
  (remember the 300-second intake window):

  ```bash
  TRUST_CI_M0_DATABASE_URL=postgresql://m0_observer:<password>@<factory-db-host>/<factory-db> \
  TRUST_CI_GITHUB_TOKEN=<read token> \
  TRUST_CI_GITHUB_APP_ID=<Trust CI app id> \
  adaptive-trust-ci record-observation \
    --repository Dimkox/Getzilla \
    --head-sha <40-hex head sha> \
    --issuer <operator identity> \
    --policy runtime/policy.json
  ```

  Run it from a context that has the Trust CI code and `psycopg` available —
  for example a checkout with `PYTHONPATH=trust-ci/src`; reaching both the
  GitHub API and the Factory database from that context is an owner network
  decision.

## Why M0 is not independent on claw (yet)

Trust CI runs on claw, and on claw the coding agents hold root: the GitHub App
private key, the CI signing key and the trust store all live on that host.
Any writer with host root can publish a green App-owned check run, so today an
M0 observation proves "the claw Trust CI stack concluded success", not an
independent statement from a party outside the agent boundary. Full
independence requires moving the Trust CI control plane — keys included — to
a separate, closed host that agents cannot reach.

Until that move happens, the honest mechanism for L5 admission runs is a
one-off bootstrap exception, not a self-issued observation:
`factory.m0_bootstrap_exceptions` (the `bootstrap_exception` form of the M0
authority contract, action `task:intake`) is granted by the Factory database
owner against a recorded human approval, with an explicit expiry, for one
exact run. An exception says "a human accepted the risk for this run"; an M0
observation recorded under the claw topology does not yet say what it will say
after the closed-host move.

## Owner steps, in order

1. Restore the API backend on claw (steps 1–6 above; the trust store needs at
   least one new active human key — the owner key ceremony, not this PR).
2. Deploy the Getzilla policy profile with real digests and the supply-chain
   release flow; restart the stack.
3. Run `trust-ci/ops/m0_observer_role.sql` on the Factory database and set the
   password with `\password m0_observer`.
4. Decide the M0 write path: provision `TRUST_CI_M0_DATABASE_URL` for the
   worker (automatic), or keep the `record-observation` fallback per run.
5. Open a disposable PR; confirm the App-owned Check Run with the exact epoch
   name (step 7); verify a signed attestation offline.
6. Configure branch protection with the exact context and App id (step 8).
7. For a real M0 intake: verify the check run, ensure the observation exists
   (automatic recording or `record-observation`), start intake within
   300 seconds.

## Boundaries

* Nothing in the linked pull request was executed against claw, GitHub or the
  Factory database; no key was created, moved or requested; the trust store was
  not modified; the approved `m0_observer` role definition is unchanged.
* The pull request contains no Factory changes: no migration, no schema or role
  change, no change to `factory_runtime`.
* Open owner questions: reconcile the stale systemd unit with the actual
  compose project and overlay; add the standing "port 18080 has no listener"
  guard requested in issue #766 (host-level, not compose); plan the closed-host
  move that would make M0 observations independent.
