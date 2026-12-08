# Quickstart — Getzilla

Use this page for the simple path. It gives you a local candidate and evidence. It does not merge, deploy, publish, or grant production authority.

These commands install the published [Getzilla v2.3.1 release](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.1).

**One-command install.** These installers add whatever is missing (Git, Python 3.10+, your coding agent: Qwen Code by default, or Codex, Claude Code, Gemini CLI, GitHub Copilot CLI, Grok Build), point the agent at its models (OpenRouter with your own key from https://openrouter.ai/keys by default, or the agent's own sign-in), download Getzilla to `~/Getzilla` (override with `GETZILLA_HOME`) and run the health check. They change nothing in your projects; set `GETZILLA_PROJECT` to also print the read-only plan for an existing project, or `GETZILLA_NEW_PROJECT` to create a new project at that path. Both installers, and the engine and hooks they install, run natively on Windows, Linux and macOS.

```powershell
# Windows: winget when available (installed from github.com/microsoft/winget-cli when missing, e.g. on Windows 10), otherwise official per-user downloads (no admin rights needed)
$f = Join-Path $env:TEMP 'getzilla-install.ps1'
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/Dimkox/Getzilla/v2.3.1/scripts/install.ps1 -OutFile $f
if ((Get-FileHash $f -Algorithm SHA256).Hash -eq '2D61A5EFA2267E07BE4F61016ACC99D29D3FFAFF0588D4D4B2EA171DD14FF5CF') { $env:GETZILLA_REF = 'v2.3.1'; Invoke-Expression (Get-Content -Raw $f) } else { throw 'install.ps1 SHA-256 mismatch: do not run it' }
```

```bash
# Linux (apt, dnf, yum, pacman, zypper, apk)
curl -fsSLo getzilla-install.sh https://raw.githubusercontent.com/Dimkox/Getzilla/v2.3.1/scripts/install.sh
echo "8ce2a62a057a75f4c38017bf58d11be293d65e46815d5b6c1cea604c69b86b62  getzilla-install.sh" | sha256sum -c - && GETZILLA_REF=v2.3.1 bash getzilla-install.sh
```

```bash
# macOS (Homebrew or Command Line Tools)
curl -fsSLo getzilla-install.sh https://raw.githubusercontent.com/Dimkox/Getzilla/v2.3.1/scripts/install.sh
echo "8ce2a62a057a75f4c38017bf58d11be293d65e46815d5b6c1cea604c69b86b62  getzilla-install.sh" | shasum -a 256 -c - && GETZILLA_REF=v2.3.1 bash getzilla-install.sh
```

The installer is verified before it runs: the commands download it from the `v2.3.1` release tag, compare its SHA-256 with the digest published here (the test suite keeps this digest equal to the shipped `scripts/install.sh` / `scripts/install.ps1`), run it only when the digest matches (the check and the run are one command, so a failed check stops it), and install Getzilla from the same tag. Never pipe the installer straight into `bash` or `iex`. If the check fails, do not run the file: re-download it and report the mismatch.

**Known issue in v2.3.1.** The v2.3.1 installer accepts only the BMAD release that it pins (6.12.4). BMAD 7 is now the latest stable release, so a fresh v2.3.1 install stops at the workflow-baseline step with `no qualified closed adapter`, after OSV and OpenGrep. `main` qualifies BMAD 7.0.0–7.1.0 (#610, #632, #647); no published release contains that fix yet.

Without a terminal to ask in, the installers use `GETZILLA_AGENT` (`qwen` default, `codex`, `claude`, `gemini`, `copilot`, `grok`), `GETZILLA_PROVIDER` (`openrouter` default, `native`), `GETZILLA_MODEL` and `OPENROUTER_API_KEY`. The key becomes the user environment variable `OPENROUTER_API_KEY` (and `ANTHROPIC_AUTH_TOKEN` for Claude Code) that every agent reads: an owner-only `~/.getzilla/openrouter.env` sourced from your shell profiles on Linux/macOS, persistent user variables on Windows. Open a new terminal afterwards. `--forget-key` removes it. Minimum versions: Python 3.10, Node.js 20 (Qwen Code, Codex), PowerShell 7.4 on Windows (the installer adds it). Re-run the setup any time with `python3 scripts/getzilla_setup_agent.py --agent <agent>`.

Every installer run, first install or re-run, refreshes the OSV CVE database, installs the current verified OpenGrep release and resolves the current verified workflow baseline (Superpowers, BMAD, Spec Kit). These steps are not optional and do not ask: a failure stops the installer and prints the command to retry. To refresh all third-party tools later (agent CLIs, workflow sources, the CVE database, OpenGrep, jscpd), run `python3 scripts/getzilla_update.py`, or `getzilla update` inside a project, which also updates Getzilla and writes the project files on a new branch. `--status` shows the last results; `--quiet` keeps the short output without progress lines. Agents remind you when the update has not run for a day, but never start it themselves.

Installed projects require the current verified Superpowers, BMAD, Spec Kit and OSV/OpenGrep baseline. Inspect installation and project wiring with `getzilla baseline status --project /path/to/repo`. After installing the user-level tools, connect the workflow baseline with `getzilla baseline apply --project /path/to/repo`; it does not install the user-level tools or security data. See [baseline setup](docs/baseline.md), including the manual `python3 scripts/getzilla_update.py --only osv --only opengrep --only baseline` installation command. The later tool update refreshes tools; it does not make the baseline optional. Domain components, architecture adoption and the factory remain separate choices.

With the installer done, continue at step 3. The manual steps below are the same path by hand.

Every `python3 scripts/...` command below also runs through the launcher, for example `getzilla verify --mode pr` or `getzilla install-into --plan <repo>` (the installer links it to `~/.local/bin/getzilla`; on Windows use `bin\getzilla.cmd`). The [command table in README.md](README.md#commands) lists all commands.

0. Check tools (minimum or newer; doctor offers a fallback install if something is missing):
   ```bash
   python3 scripts/getzilla_doctor.py --offer-install
   ```

1. Install one coding agent:
   - Qwen Code: `npm install -g @qwen-code/qwen-code@latest` (Node.js 20+)
   - Codex: `npm install -g @openai/codex@latest` (Node.js 20+)
   - Claude Code: `curl -fsSL https://claude.ai/install.sh | bash` (Windows: `irm https://claude.ai/install.ps1 | iex`)
   - Gemini CLI: `npm install -g @google/gemini-cli@latest` (Google sign-in or `GEMINI_API_KEY`)
   - GitHub Copilot CLI: `npm install -g @github/copilot@latest` (Node.js 22+; `/login` or `COPILOT_GITHUB_TOKEN`)
   - Grok Build: `curl -fsSL https://x.ai/cli/install.sh | bash` (Windows: `irm https://x.ai/cli/install.ps1 | iex`)

2. Models: `python3 scripts/getzilla_setup_agent.py --agent qwen` (or `codex`, `claude`) asks for your OpenRouter key and writes your user settings; `--provider native` uses the agent's own sign-in instead. Grok Build always signs in with your xAI account.

3. Plan an update for an existing repository without changing it:
   ```bash
   python3 scripts/install_into.py --plan /path/to/your/repo
   ```

   To apply the update, run `getzilla update` inside the repository. It needs a clean work tree, writes the planned files on a new branch `getzilla-update-<version>`, commits them there and never pushes; keep the project's own text in `AGENTS.md` outside the managed block. Review that branch like any other change.

   Existing repositories are read-only installer inputs. The plan is a deterministic managed-file manifest plus dependency advice; it performs no writes and executes no dependency command. The historical positional command and `--dry-run` are planning aliases. `--force` is rejected; update an existing consumer by applying the plan through a normal reviewed source-change commit.

   To create a complete installation, choose an absent path:

   ```bash
   python3 scripts/install_into.py --materialize-new /path/to/new/repo
   ```

   This materialization mode is supported only on Linux with descriptor-relative `O_NOFOLLOW`/`O_DIRECTORY` operations and both libc and the target filesystem supporting `renameat2(RENAME_NOREPLACE)`. If any required capability is unavailable or the filesystem rejects it, materialization exits nonzero and fails closed without publishing the target; there is no fallback to replace, merge, or in-place copying. Use `--plan` plus a normal reviewed source-change for an existing consumer or for a platform/filesystem without those capabilities.

   `MANAGED_DIRS`/`MANAGED_FILES` in `scripts/install_into.py` answer *what the stack owns*; a consumer answers the different question — *what this repo overrode* — in `.getzilla/AGBP_SYNC.json` (`{"schema_version": 1, "kept_local": [".coveragerc", "bandit.yaml", ".getzilla/config/routing.json"]}`). Declared paths appear in the plan as `KEEP <path> (declared by target)` and are never delivered. For an intentional managed-file divergence, add `kept_local_sha256` with the SHA-256 of each local file; the installer reports `divergent` and fails closed if those bytes later change. A kept path whose bytes differ from the stack’s without that binding remains a named conflict.

   New-target materialization uses an owned sibling stage and fail-closed no-replace publication. It refuses an existing, symlink, or special-file target. If the original identity of a newly created staging entry cannot be proven after a constructor failure, the installer preserves that unresolved entry, reports `manual cleanup required: installer ownership is unresolved`, and never deletes a same-named replacement.

   The payload delivers the architecture CLI, parser/evaluators, strict schemas, and non-authoritative examples. Every plan and payload excludes the target-owned `architecture/system.yaml`, `architecture/rules.yaml`, and `architecture/adoption.json`. It also excludes `trust-ci/` and `.github/workflows/`.

   In current source, pass `--agents 'qwen,codex'` to choose a complete fresh selection, or `--agents ''` to choose none. With no option, a fresh install uses `GETZILLA_AGENT` or `qwen`. An installed project uses its own `.getzilla/managed-components.json`; existing folders and later environment changes do not alter that selection. Older installations need [explicit selection adoption](docs/REFERENCE.md#managed-adapter-selection) before adapter additions, generation or project update.

4. Work:
   ```bash
   cd /path/to/repo
   qwen      # or: codex, claude, gemini, copilot, grok
   ```
   Each selected agent loads the same Getzilla hooks, agents and skills from `.qwen/`, `.codex/`, `.claude/`, `.gemini/`, `.github/hooks/` + `.github/agents/` or `.grok/`. Add an adapter with `getzilla components add agent:codex`; use `getzilla harness --write` inside the project to regenerate selected outputs. An empty selection does not prove native hooks are disabled in an existing repository. Trust the project folder when the agent asks; Grok Build also needs `/hooks-trust` once.

   A project gets only what it uses. Domain skills come with their domain: the Bitrix skill when the project has `bitrix/`, `local/modules` or `local/components`, and the SEO-landing skill when it has `side-projects/seo-landings/`. Add one later with `getzilla components add extra:bitrix` or `extra:seo-landing`, or choose at install time with `--extras`. Hook entry scripts stay inside `.getzilla/hooks/`; only an older installation keeps its copies in the repository root.
   Prompt example: `Добавь обработчик события OnAfterUserAdd в local-модуль`

   If hooks did not create a route, create one explicitly:

   ```bash
   python3 scripts/getzilla_route.py "Добавить обработчик события OnAfterUserAdd в local-модуль" --session first-task --json
   python3 scripts/getzilla_status.py
   ```

   Keep bounded exploration on the task branch. The initial route is provisional; it does not prove light-lane admission. Full-lane work uses `getzilla change start` for scope, acceptance and typed specifications in ignored `.getzilla/runtime/changes/<id>/`. Existing tracked packages under `engineering/changes/` remain history. The package requirement has the existing measured-light and low-risk docs/micro exemptions.

5. Complete delivery checks once:

   Commit the candidate and bind the route to the complete diff. Run controls that fit the changed behavior, then let the independent route-selected reviewers inspect that exact commit. A reviewer that needs its own copy makes one with `getzilla cleanup snapshot <commit>` and removes it with `getzilla cleanup snapshot --remove <path>` when the report is returned. Save reports outside Git, in the runtime package evidence folder or `.getzilla/runtime/reviews/<route-id>/`. No report commit or freeze commit is needed.

   ```bash
   python3 scripts/getzilla_route.py --reconcile --json
   ```

   Select one final local qualifier after review:

   | Measured delivery lane | Package and reviews | Final local command |
   | --- | --- | --- |
   | Light: complete clean diff, low risk, at most 50 added plus deleted code lines, no sensitive changes | No package; ordinary code review plus any configured or explicitly retained additional reviews | `python3 scripts/getzilla_verify.py --mode fast` |
   | Full | Runtime package and typed spec unless the existing low-risk docs/micro exemption applies; selected independent reviews | `python3 scripts/getzilla_verify.py --mode pr` |

   The light selector checks sensitive paths before excluding ordinary tests and non-executable prose. Unknown, binary, rename, submodule or incomplete inventories do not qualify. `fast` is a verifier mode, not a promise to run only changed tests; it can still discover the full suite. The PR verifier retains its disclosed docs/state scope selector, and the existing focused landing mode requires its own closed inventory. Release verification remains `--mode release`.

   An explicit bounded observation, such as `getzilla verify --mode fast --no-record --test tests.test_quality_gates --budget 180` in this source repository, creates no receipt or lane admission. Choose test names that exist in the target project.

   After the selected final gate passes, record each actual passing review and inspect status:

   ```bash
   python3 scripts/getzilla_review.py code_review --status pass --report .getzilla/runtime/reviews/<route-id>/code-review.md --reviewed-commit <exact-full-sha>
   python3 scripts/getzilla_status.py
   ```

   Repeat the receipt command for every selected review kind. A source change requires new independent reviews and a new final gate. Local receipts are preflight evidence. Public repositories use pinned Actions checks; private ones use the external Trust CI gate. Require green exact-head checks before merge.

6. Follow `/getzilla-delivery` and `/release-readiness`. Conditional AGENTS L5 covers merge, tag and release of the project's own repository after required checks, independent review and resolved threads. Record exact action/resource grants. Production writes, deployment and external writes need separate scoped authority. `getzilla_deploy.py` prepares commands.

Explicit owner overrides of local workflow rules must name the rule, scope, reason, deferred checks and follow-up validation. Keep the result UNVERIFIED until deferred checks run; do not create fake passing evidence or bypass external checks.

## Advanced configuration

### Optional manual executable-architecture adoption

An installed repository without `architecture/adoption.json` remains backward-compatible and reports architecture as `not_configured`. Adoption is an explicit repository-owner decision: copy the examples, replace every example identity/path/policy with reviewed target truth, validate them, render/review the projections, and create the marker last. Use the reviewed model and rules as architecture input; generated diagrams are projections only.

```bash
cd /path/to/repo
mkdir -p architecture
cp .getzilla/templates/architecture/system.example.yaml architecture/system.yaml
cp .getzilla/templates/architecture/rules.example.yaml architecture/rules.yaml

# Review and replace ARCH-REPLACE-ME, owners, paths, contracts, trust/data/secret
# declarations, and every applicable policy before continuing.
python3 scripts/getzilla_architecture.py validate --json
python3 scripts/getzilla_architecture.py summary --json
python3 scripts/getzilla_architecture.py drift --json
# This prints all five bounded artifacts and does not write repository files.
python3 scripts/getzilla_architecture.py diagram --json
# Apply approved projection text through normal reviewed source edits, then compare.
python3 scripts/getzilla_architecture.py diagram --check --json
```

After review succeeds, create `architecture/adoption.json` manually with exactly the same `architecture_id` as both model documents. For the unmodified examples, the strict canonical marker bytes are exactly:

```json
{
  "architecture_id": "ARCH-REPLACE-ME",
  "schema_version": 1,
  "state": "adopted"
}
```

The marker requires sorted keys, two-space JSON, and exactly one final newline. Commit the marker with both reviewed target documents; marker present plus either missing/invalid document fails closed. The diagram command is read-only: checked-in projection changes are ordinary reviewed source edits. The marker, diagrams, Markdown, and receipts do not replace the system/rules authority, and local checks do not replace the required external exact-head checks: public Actions or private Trust CI.

Exact-state evidence uses literal 40-character commit SHAs. Use `--worktree` only for diagnostics; it never claims an exact head SHA:

```bash
python3 scripts/getzilla_architecture.py diff --base <40-char-sha> --head <40-char-sha> --json
python3 scripts/getzilla_architecture.py fitness --base <40-char-sha> --head <40-char-sha> --pre-risk red --json
```


### Optional workflow artifact convergence

Create an explicit `.getzilla/runtime/changes/<active-id>/workflow/manifest.json` listing allowlisted GitHub Spec Kit, BMAD, or Superpowers files (accepted shapes and the known-unparsed list live in [docs/superpowers/specs/2026-09-15-workflow-artifact-adapters-upstream-amendment.md](docs/superpowers/specs/2026-09-15-workflow-artifact-adapters-upstream-amendment.md)). Inspect without writing first:

```bash
python3 scripts/getzilla_artifacts.py import --change-id <active-id>
python3 scripts/getzilla_artifacts.py compile --change-id <active-id>
python3 scripts/getzilla_artifacts.py converge --change-id <active-id>
```

Persist the exact derived `workflow/task-graph.json` / `workflow/convergence-report.json` files or marked framework projections/exports only with `--write --expected-digest <sha256>`; use 64 zeroes only to create a missing target. The graph stores source-status hints, while current canonical receipts derive ephemeral effective status without a tracked rewrite. Per-target runtime locks serialize cooperating writers. Missing targets use atomic no-clobber creation; existing targets require platform atomic exchange. Any post-exchange mismatch rolls back before displaced content is read, and a second racing entry is retained under a bounded recovery/temp name for manual forward recovery rather than deleted. Imported documents and their tightly allowlisted RED/GREEN argv are never executed and never become route, governance, approval, receipt, or merge authority. `getzilla_verify` checks stored graph/report read-only when the manifest exists and skips this check for historical packages. The `workflow_sources` currency observation is valid for 90 days after `observed_at`: before the freshness test fails, re-observe upstream latest releases, refresh `.getzilla/config/toolchain.json` and the README table, and re-point any renamed shape test.

## Keep the disk clean

Getzilla never deletes work on its own. These commands show what it keeps and remove only what holds no unique work:

```bash
getzilla cleanup inventory            # what is on disk, by class, with repository copies; deletes nothing
getzilla cleanup worktrees            # every worktree and the reasons to keep it (dry run)
getzilla cleanup worktrees --remove   # removes only worktrees with no changes, no unique files and no unpushed commits
getzilla cleanup snapshot --remove <path>   # removes one review copy made by `cleanup snapshot <commit>`
getzilla branches report --repo . --policy <policy.json> --output <plan.json>   # old branches; deletes nothing
```

`getzilla branches apply` deletes branches only from a reviewed plan, with `--plan`, `--plan-id` and `--allow-delete`. See [docs/branch-lifecycle.md](docs/branch-lifecycle.md).

`inventory` lists repository copies under `.getzilla/runtime/` (old review copies, for example) with their sizes. It keeps them until you decide: delete one only after you have checked it holds nothing you need.

## Try the local browser demo

From this checkout, start the Python-only dashboard with no install and no frontend build:

```bash
python3 scripts/getzilla_demo.py --open
```

It serves `http://127.0.0.1:8765/` on loopback only. The tour uses bundled sample evidence, a fixed non-authoritative route seed, in-memory computed previews and read-only summaries from this checkout; it invokes no Git command and makes no external request or write. `--open` may ask the operating system to open your local browser. Press `Ctrl-C` to stop. See [docs/INVESTOR_DEMO.md](docs/INVESTOR_DEMO.md) for the walkthrough and port troubleshooting.

## Scope split

`install_into.py --plan` inspects an existing target read-only. On Linux with the descriptor and `renameat2(RENAME_NOREPLACE)` capabilities stated above, `install_into.py --materialize-new` publishes the local Grok stack (skills, agents, hooks, scripts, `AGENTS.md`) only at an absent target. It does **not** copy `trust-ci/`, `.github/workflows/`, target-owned architecture authority, this repository’s `README.md`, `QUICKSTART.md`, or `VERSION`. Consumer laptops do not stand up PostgreSQL.

The selected local verifier (`--mode fast` for admitted light work, `--mode pr` for full delivery) produces preflight evidence. Merge requires the external checks on the exact pull-request SHA: pinned GitHub Actions for public repositories, or the configured App-owned `adaptive-trust-ci/verified@<policy-sha12>` check and applicable approvals for private repositories.

This repository is **PR-only**. Do not `git push origin main`. Ship product changes on an isolated branch and a pull request.

Local PR quality checks can require Ruff, Bandit and coverage (`fail_under` 74) under the selected profile. Absence from the doctor tool list does not make a selected verifier check optional; inspect the verifier report for required tools and disclosed skips.

## Bitrix example

```bash
cd examples/bitrix-module
composer install
composer test
```

## Operator: Trust CI host

Dedicated Linux CI host with Docker Engine and Compose v2. Do not colocate privileged rootless DinD with production workloads. Terminate TLS in a reverse proxy (none is in-tree). Full operator contract: [`trust-ci/README.md`](trust-ci/README.md) and [`engineering/runbooks/trust-ci-rollout.md`](engineering/runbooks/trust-ci-rollout.md). Commands below match the Makefile; do not build against `compose.yaml` alone.

### One command

From a Getzilla checkout on the CI host:

```bash
getzilla trust-ci init
```

`init` does every machine-side step. You can run it again at any time: it fills only what is missing and never overwrites a secret, a key or an image pin that exists. It never prints a secret value.

1. Creates `trust-ci/.env` and `trust-ci/env/*.env` from their templates (mode `0600`, untracked). It generates each machine secret with `secrets.token_urlsafe`: the PostgreSQL admin password, the four role passwords (URL-encoded into each role's database URL), the webhook secret and the read token.
2. Pins the Python, PostgreSQL and rootless DinD base images by digest. It pulls an image only when it is not local.
3. Builds api, worker and runner with `compose.build.yaml`. It pins their digests into `.env` and the runner digest into `runtime/policy.json` `sandbox.image`. `runtime/policy.json` and `runtime/trust-store.json` start as copies of `config/*.example.json`.
4. Generates the CI attestation key with `adaptive-trust-ci keygen` into `runtime/trust-ci-signing-key.pem` (`0600`, worker only).
5. Starts PostgreSQL, waits until it is healthy, applies the migrations with the migrator role and runs the live harness `trust-ci/scripts/postgres-integration.sh` on a disposable database.
6. Prints the human steps that are still open.

Options:

- `--project-name <name>`: use when a Compose project with the default name `adaptive-trust-ci` already runs from another directory. `init` refuses to touch that project. The name goes into `.env` as `COMPOSE_PROJECT_NAME`, so plain `docker compose` in `trust-ci/` and later runs use it.
- `--public-url https://<ci-host>`: sets `TRUST_CI_PUBLIC_BASE_URL` (the webhook goes to `<public-url>/webhooks/github`).
- `--rebuild`: rebuilds and re-pins the three images. This starts a new policy epoch.
- `--skip-harness`: does not run the live harness.

Each command's output is kept in `trust-ci/runtime/logs/`, with secrets redacted. Before `init` makes a new database password, it looks for the volume `<project>_trust-ci-postgres`. If that volume exists, the roles keep their old passwords, so `init` stops: restore the previous `env/postgres.env`, or remove the volume on purpose.

### Human steps

Only these three need a person. `init` and agents never do them.

1. **GitHub App (worker only).** Create a GitHub App with Checks read and write, Contents read-only and Pull requests read-only, subscribed to Pull request events. Webhook URL: `https://<ci-host>/webhooks/github`. Webhook secret: read it on the host with `sed -n 's/^TRUST_CI_WEBHOOK_SECRET=//p' trust-ci/env/api.env`. Install the App and generate its private key. Then, on the host:

   ```bash
   getzilla trust-ci github-app --app-id <APP_ID> --installation-id <INSTALLATION_ID|auto> --private-key <downloaded.pem>
   ```

   It writes `env/worker.env` and `runtime/github-app-private-key.pem` (`0600`) only. The API never receives the App ID, the installation ID or the private key.
2. **Human approval key**, on your own workstation. Never make it on the CI host or in an agent workspace. An agent must not generate, read or submit it:

   ```bash
   adaptive-trust-ci keygen \
     --private ~/.config/adaptive-trust-ci/operator.pem \
     --public ~/.config/adaptive-trust-ci/operator.pub.pem
   ```

   Keep the private key on the workstation. Note the printed `key_id`. Copy only `operator.pub.pem` to the host.
3. **Trust the public key**, on the host:

   ```bash
   getzilla trust-ci trust-key --public-key operator.pub.pem --key-id <key_id> --actor operator
   ```

   It checks the `key_id` against the key, refuses a private key and adds the entry to `runtime/trust-store.json` (mounted into the API only).

Then:

```bash
getzilla trust-ci status
```

`status` is read-only and never prints a secret. Exit `0`: ready to start the services. Exit `3`: a step is still open; the output names it. Exit `1`: something is broken, for example a role password that differs from its database URL, or a GitHub App value in `env/api.env`. `--json` gives the same report for automation. `status` also reports the external holdout bundle at `TRUST_CI_HOLDOUT_SOURCE_PATH`; the operator installs it from a reviewed source ([`trust-ci/README.md`](trust-ci/README.md), "Install the external holdout bundle").

### PostgreSQL

One logical database `trust_ci`. Four login roles (`trust_ci_api`, `trust_ci_worker`, `trust_ci_migrator`, `trust_ci_backup`) are created by `trust-ci/postgres/init/001_roles.sh`. Schema is `sql/001_schema.sql` + `002_operational_indexes.sql` + `003_database_roles.sql`, applied by the `migrate` oneshot. The admin password is not the API/worker/migrator/backup password. The server is the Compose image `postgres:17.6-bookworm` (digest pinned at deploy), not a host `postgresql` package. Durable volume: `trust-ci-postgres`.

`getzilla trust-ci init` creates and fills the env files. Do not commit them; `.gitignore` excludes them.

### Live harness

From the repository root (exit code from `postgres-integration`, not `tests`):

```bash
make trust-ci-postgres-test
# or
./trust-ci/scripts/postgres-integration.sh
./trust-ci/scripts/postgres-restart-drill.sh
```

### Build and pin images

`init` (and `init --rebuild`) does this step. The commands are here for audit and manual recovery. From the `trust-ci/` directory. `compose.yaml` has no `build:`; merge the build override:

```bash
docker compose -f compose.yaml -f compose.build.yaml --profile build build api worker runner-image
docker image inspect "$TRUST_CI_API_IMAGE" --format '{{.Id}} {{index .RepoDigests 0}}'
docker image inspect "$TRUST_CI_WORKER_IMAGE" --format '{{.Id}} {{index .RepoDigests 0}}'
docker image inspect "$TRUST_CI_RUNNER_IMAGE" --format '{{.Id}} {{index .RepoDigests 0}}'
PYTHONPATH=src python3 -m adaptive_trust_ci.cli holdout-digest --path /absolute/reviewed/holdout
```

Inspect `$TRUST_CI_*_IMAGE`. Do not inspect `adaptive-trust-ci-api:2.1.0` / `adaptive-trust-ci-worker:2.1.0` — `compose.build.yaml` does not set those tags for api/worker. Put immutable digests into `.env` and `runtime/policy.json`. Rebuilding the runner or changing policy/holdout changes the policy digest and the required check name.

### Keys

Keep the split. Never commit private keys.

- CI attestation key: worker-only. `init` generates it with `adaptive-trust-ci keygen` (`0600`).
- GitHub App RSA key: worker-only. The API must not receive App ID, installation ID, or the App private key. Human step 1 installs it.
- Human Ed25519 approval key: human workstation only. An agent must not generate, read, or submit it. Human steps 2 and 3 make it and trust its public key.

### Start and health

The worker runs as uid `10001` and reads its two keys through bind mounts. Before the first start, give the keys to that uid (`status` reminds you):

```bash
cd trust-ci
sudo chown 10001:10001 runtime/trust-ci-signing-key.pem runtime/github-app-private-key.pem
sudo chmod 0400 runtime/trust-ci-signing-key.pem runtime/github-app-private-key.pem
docker compose -f compose.yaml up -d postgres migrate api worker
curl -fsS http://<loopback-trust-ci>/health/ready
```

The API listens on `127.0.0.1:${TRUST_CI_API_HOST_PORT:-18080}`; set `TRUST_CI_API_HOST_PORT` in `.env` when another deployment holds that port.

`/health/ready` stays **503** until PostgreSQL is up **and** the trust store has an active human public key. The systemd unit `trust-ci/systemd/adaptive-trust-ci-compose.service` also starts `docker-engine` + `runner-loader` after `verify-supply-chain.sh`. Manual `up` of `postgres migrate api worker` is enough to exercise API readiness; jobs that need a runner require the systemd set (or `docker-engine` and `runner-loader` as well).

### Webhook, then prove, then branch-protect

1. Deploy API, PostgreSQL and worker.
2. Register the HMAC GitHub webhook on `/webhooks/github` (pull-request events).
3. Prove the App-owned check first on a disposable docs PR (draft or not). Do not treat a draft as the first live proof of branch protection.
4. Confirm Check Run `adaptive-trust-ci/verified@<policy-sha12>` on the exact head SHA, owned by the Trust CI GitHub App.
5. Verify the signed attestation offline.
6. Only then consider `adaptive-trust-ci branch-protect`. Applying branch protection before the App-owned check exists can lock the repository.

### Backup, kill-switch, supply-chain

```bash
adaptive-trust-ci backup-create
adaptive-trust-ci restore-drill --confirm-disposable
adaptive-trust-ci kill-switch on
adaptive-trust-ci kill-switch status
adaptive-trust-ci kill-switch off
```

A systemd timer runs daily backup. Operator-only image release:

```bash
trust-ci/scripts/supply-chain-release.sh --confirm-push
```

That script requires host tools **docker**, **trivy**, **syft**, and **cosign**. Optional extra scanner (not a product pin, not in `toolchain.json`): grype. Pointers: [`trust-ci/README.md`](trust-ci/README.md), [`engineering/runbooks/trust-ci-rollout.md`](engineering/runbooks/trust-ci-rollout.md).

### Scanner host install

Official commands (also offered by `python3 scripts/getzilla_doctor.py --offer-install` for optional tools):

```bash
# Docker Engine + Compose v2 (Ubuntu 24.04)
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2

# Syft
curl -sSfL https://get.anchore.io/syft | sudo sh -s -- -b /usr/local/bin

# Trivy (Aqua contrib install script)
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin v0.74.0

# Cosign (Sigstore GitHub releases; pin fallback 2.4.x)
curl -sSfL https://github.com/sigstore/cosign/releases/download/v2.4.3/cosign-linux-amd64 -o /tmp/cosign
sudo install -m 0755 /tmp/cosign /usr/local/bin/cosign
```

New workflow state is ignored runtime data and may move to `ready` without changing reviewed source. Fresh final receipts, zero status gaps and exact-head external PR results record completion. No report-only or freeze commit is needed. The old prepare-only command printer's ready prerequisite grants no authority and does not restrict separately authorized exact L5 operations.

Legacy tracked report-only deltas use exactly `code-review.md`, `test-review.md`, `bitrix-review.md`, `security-review.md`, `data-review.md` or `release-review.md` directly under the active change evidence directory. Analysis, README/index, checkpoint and arbitrary custom Markdown files are source changes, not saved review reports.

Factory checks the exact writer result before delivery.
