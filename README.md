<p align="center">
  <a href="https://getzilla.app"><img src="docs/assets/brand/getzilla-banner.webp" alt="Getzilla: AI speed. Engineering discipline." width="100%"></a>
</p>

<p align="center">
  <a href="https://getzilla.app"><b>getzilla.app</b></a> ·
  <a href="https://github.com/Dimkox/Getzilla/releases/latest">Latest release</a> ·
  <a href="QUICKSTART.md">Quick start</a> ·
  <a href="docs/SECURITY.md">Security model</a>
</p>

# Getzilla

**Quality gates for AI-written code.**

Build with your coding agent. Getzilla selects checks for each change, runs verification, and records test and review evidence tied to the code that was checked.

Before a change joins your project, you can inspect what passed, what failed, and what still needs attention. Your configured CI gates and repository rules control whether it can merge.

**For enterprise teams, Getzilla can be deployed in a closed environment with locally hosted models.** Code analysis, verification, and evidence storage run inside the customer’s infrastructure, without sending source code or prompts to external model providers. The customer controls model selection, access permissions, and the rules for accepting changes.

### What you get

- **Checks selected for the change:** verification requirements follow its scope and risk.
- **Evidence tied to the reviewed code:** test results and review reports remain associated with the version they cover.
- **An inspectable path to merge:** a task branch, a pull request, and explicit verification requirements.

**Build → Check → Review → Merge under your repository’s rules.**

### Preview the workflow

From a complete Getzilla checkout, run `python3 scripts/getzilla_demo.py --open`.

The local tour shows task routing, verification requirements, and evidence. It uses bundled examples and read-only previews; it does not run checks on your project or approve a merge.

[Explore the five-minute tour](docs/INVESTOR_DEMO.md)

### Current release

**Latest published: [v2.3.1](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.1).**

Fresh installations have a documented BMAD baseline compatibility issue. Read the [installation status and known limitations](QUICKSTART.md) before installing. Changes on `main` are tracked separately from the published release.

### What enforces the gate

Merge blocking requires configured required checks and branch protection. Informational checks report findings without blocking a merge. Local reports alone do not enforce repository rules.

[Quickstart](QUICKSTART.md) · [Security model](docs/SECURITY.md) · [Releases](https://github.com/Dimkox/Getzilla/releases)

## The short version

With "vibe coding", you ask an AI for something, it writes the code, and you hope it works. It is fast and fun. You usually find out later what it broke.

Getzilla keeps the fast part and adds a checking part. The AI still builds what you asked for. Before that work joins the real project, it gets checked: tests run, a second AI reviews it, and the required checks and review decide whether it can merge.

Think of a child building a LEGO tower. Building is the fun part, and nobody should slow it down. But before the tower goes on the shelf next to everything else, someone makes sure it is steady, so it does not knock the whole shelf over. Getzilla is that someone.

## Vibe coding vs. Getzilla

| | Plain vibe coding | With Getzilla |
| --- | --- | --- |
| "It works" | The AI says so | Tests and checks really ran, and the results are saved |
| Who checks the work | The same AI that wrote it | A different AI reviewer. The author cannot approve itself |
| Where changes go | Wherever the AI puts them, sometimes straight into `main` | Every task gets its own branch and pull request |
| Memory | Gone when the chat ends | Scope stays in the task or PR; local results and reviews stay in ignored runtime storage. Full-lane work also has a change package |
| Mistakes | The next session repeats them | [Recurring lessons](engineering/mistakes.md) link to [dated incidents](engineering/incidents/README.md); decisions remain in `decisions.md` |
| Small vs. risky tasks | Treated the same | Eligible small tasks take a short path. Risky ones get the selected audits and applicable human approvals |
| Something unclear | The AI guesses | The agent resolves routine choices within scope. Missing evidence blocks qualification; named human decisions need approval |
| Who ships | The AI | The agent uses a pull request. Under conditional L5, it merges after checks and independent review |

You do not give up vibe coding. The rule is **vibe first, check second**: build it fast, then run it through Getzilla before it is kept.

## How a task goes

1. **Start it.** Getzilla routes the task automatically; build the feature on its own branch.
2. **Measure it.** After the candidate is committed, Getzilla reconciles the route with the actual diff to select the delivery lane and independent reviews. Named human decisions keep their own approval requirements.
3. **Check it.** Bounded controls check the changed behavior. The results stay in local runtime storage.
4. **Review it.** Separate AI reviewers read the change and write down what they find.
5. **Ship it.** Run the lane's final local verifier and open a pull request. Conditional L5 permits agent merge after exact-head checks, independent review and resolved threads. The external gate follows repository visibility: GitHub Actions for public repositories, paid Trust CI for private repositories.

## What it costs

- **Getzilla itself** is free.
- **Public repositories** are gated by GitHub Actions for free: `python3 scripts/getzilla_ci.py --write` adds a pinned, read-only workflow.
- **Private repositories** are gated by Trust CI, which runs on dedicated hardware. It is paid, priced on request: [ask for access](https://github.com/Dimkox/Getzilla/issues/new?template=trust-ci-access.yml).

## Try it

Latest published: [v2.3.1](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.1) from main commit `bf82ca5c7c26331baa7e86d947057d56179cc753`. The installation commands below use this tag. Production acceptance on Claw is pending. [Release and checksums](https://github.com/Dimkox/Getzilla/releases/tag/v2.3.1) · [Post-release handoff](START_HERE.md)

One command installs everything that is missing (Git, Python and a coding agent of your choice), downloads Getzilla to `~/Getzilla` and checks the machine.

**What you need.** Getzilla is free; the AI models are yours to pay for. The installer asks which coding agent to use (Qwen Code by default, or Codex, Claude Code, Gemini CLI, GitHub Copilot CLI, Grok Build) and where its models come from: [OpenRouter](https://openrouter.ai/keys) with your own key (the default for Qwen Code, Codex and Claude Code), or the agent's own sign-in (ChatGPT for Codex, Anthropic for Claude Code). Gemini CLI, Copilot CLI and Grok Build always use their own accounts (Google or `GEMINI_API_KEY`, GitHub Copilot or `COPILOT_GITHUB_TOKEN`, xAI). Your key is kept as the user environment variable `OPENROUTER_API_KEY` (plus `ANTHROPIC_AUTH_TOKEN` for Claude Code), so every agent process sees it; it never goes into a project, and Getzilla never ships or shares its own keys. On Windows, Getzilla needs PowerShell 7.4 or newer; the installer adds it with winget (Windows PowerShell 5.1 is enough to start the installer).

Windows (PowerShell):

```powershell
$f = Join-Path $env:TEMP 'getzilla-install.ps1'
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/Dimkox/Getzilla/v2.3.1/scripts/install.ps1 -OutFile $f
if ((Get-FileHash $f -Algorithm SHA256).Hash -eq '2D61A5EFA2267E07BE4F61016ACC99D29D3FFAFF0588D4D4B2EA171DD14FF5CF') { $env:GETZILLA_REF = 'v2.3.1'; Invoke-Expression (Get-Content -Raw $f) } else { throw 'install.ps1 SHA-256 mismatch: do not run it' }
```

Linux:

```bash
curl -fsSLo getzilla-install.sh https://raw.githubusercontent.com/Dimkox/Getzilla/v2.3.1/scripts/install.sh
echo "8ce2a62a057a75f4c38017bf58d11be293d65e46815d5b6c1cea604c69b86b62  getzilla-install.sh" | sha256sum -c - && GETZILLA_REF=v2.3.1 bash getzilla-install.sh
```

macOS:

```bash
curl -fsSLo getzilla-install.sh https://raw.githubusercontent.com/Dimkox/Getzilla/v2.3.1/scripts/install.sh
echo "8ce2a62a057a75f4c38017bf58d11be293d65e46815d5b6c1cea604c69b86b62  getzilla-install.sh" | shasum -a 256 -c - && GETZILLA_REF=v2.3.1 bash getzilla-install.sh
```

The installer is verified before it runs: the commands download it from the `v2.3.1` release tag, compare its SHA-256 with the digest published here (the test suite binds this digest to the installer bytes at the published tag), run it only when the digest matches (the check and the run are one command, so a failed check stops it), and install Getzilla from the same tag. Never pipe the installer straight into `bash` or `iex`. If the check fails, do not run the file: re-download it and report the mismatch.

**Known issue in v2.3.1.** The v2.3.1 installer accepts only the BMAD release that it pins (6.12.4). BMAD 7 is now the latest stable release, so a fresh v2.3.1 install stops at the workflow-baseline step with `no qualified closed adapter`, after OSV and OpenGrep. `main` qualifies BMAD 7.0.0–7.1.0 (#610, #632, #647); no published release contains that fix yet.

To choose without being asked, set `GETZILLA_AGENT` (`qwen`, `codex`, `claude`, `gemini`, `copilot`, `grok`), `GETZILLA_PROVIDER` (`openrouter`, `native`) and `OPENROUTER_API_KEY` first. To configure another agent later, run `getzilla setup-agent --agent codex` (or `python3 scripts/getzilla_setup_agent.py --agent codex` from the Getzilla folder). In current source, running this inside an installed project or its subdirectory adds the adapter to that project's selection before configuring the user-level agent. Existing selections remain; `--forget-key` changes only user-level configuration. See [managed adapter selection](docs/REFERENCE.md#managed-adapter-selection) for legacy projects.

Current source resolves and verifies the latest stable Superpowers, BMAD, Spec Kit and OpenGrep releases on every installer run, including new major versions. It also refreshes the required OSV security data. Incompatible or unverifiable current targets stop the install. Inspect installation and project wiring with `getzilla baseline status --project /path/to/repo`. After installing the user-level tools, connect the workflow baseline with `getzilla baseline apply --project /path/to/repo`; this command does not install the user-level tools or security data. See [baseline setup](docs/baseline.md). This requirement is separate from optional project components. See [current managed software](docs/current-managed-software.md) for exact release, integrity and activation rules.

Run `getzilla install-managed --agent qwen` from the Getzilla checkout to resolve and verify current selected tools. Run `getzilla update` for the workflow and security updater. The installer performs its required current baseline and security updates on every run; it does not offer an optional stale-baseline path.

To update everything with one command, run `getzilla update` inside your project. It updates Getzilla itself, then writes the new Getzilla files into the project on a new branch `getzilla-update-<version>` and commits them there, then updates the third-party tools. The project must have no uncommitted changes and must have a committed valid v2 component selection; [adopt the complete selection](docs/REFERENCE.md#managed-adapter-selection) first for older installations. The project phase uses that selection, never environment or directory guesses, and stops on ownership conflicts before publishing its branch. Nothing is pushed, and nothing is deleted unless you pass `--retire-legacy`; review the branch and open a pull request. `--no-self` and `--no-tools` skip the first and the last step. If a file your project keeps as its own (`.getzilla/AGBP_SYNC.json`) changed since its digest was recorded, the update stops; `getzilla update --accept-local` records the committed version as the one to keep and continues. This option applies to declared kept-local files, not arbitrary ownership conflicts. The project's own `ruff.toml`, `bandit.yaml` and `.coveragerc` stay as they are. A project without a sync record gets one. On a pre-rename project the update lists the old pre-rename stack files and any file that still imports the old engine; `--retire-legacy` removes the old files in the same commit once nothing imports them.

In current source, run `getzilla self-uninstall --dry-run` to inspect the machine installation paths. Omit `--dry-run` to review the current removal plan before confirming it. `--yes` skips the prompt and approves the plan generated during that invocation. You can also run `sh ~/Getzilla/scripts/uninstall.sh`. The launcher uses its own checkout, including from another project's directory; `GETZILLA_HOME` cannot select another deletion target. On Windows, run `getzilla self-uninstall` or `& "$HOME/Getzilla/scripts/uninstall.ps1"`. Removing a Windows checkout requires both checkout PATH entries, an external Python and transactional access to the user registry. Its managed state/bin PATH entry is removed when that directory is selected for removal. Unverified portable runtimes, native agent settings and credentials are retained. Existing processes retain their inherited PATH. Signing out and back in reloads the saved value.

Use `--keep-checkout`, `--keep-state` and `--keep-agent-config` to retain the selected checkout, managed state and toolchains, or provider settings. Locally held commits, stash, reflogs, shared worktrees and unreadable Git metadata stop checkout removal even with `--force`. That option permits discarding only the displayed uncommitted changes. A custom state directory without verified ownership is retained. The command checks the plan again before changes, preserves unrelated project and sign-in files, and returns a nonzero status if removal stops partway through. Review the retained paths before retrying.

Then, from the Getzilla folder, take the read-only tour in your browser:

```bash
python3 scripts/getzilla_demo.py --open
```

On Windows, use `py -3` instead of `python3`.

To add Getzilla to your own project, start by asking for a plan. This only reads your project and changes nothing:

```bash
python3 scripts/install_into.py --plan /absolute/path/to/your/repo
```

Then follow [QUICKSTART.md](QUICKSTART.md).

## Commands

All commands go through one launcher, `getzilla <command>`. The Linux and macOS installer links it to `~/.local/bin/getzilla`; add `~/.local/bin` to `PATH` if the shell does not find it. On Windows, use `bin\getzilla.cmd`. Without the launcher, run `python3 scripts/getzilla_cli.py <command>` from the Getzilla folder. `getzilla --help` lists the commands, and `getzilla <command> --help` shows the options of one command.

| Area | Command | What it does |
| --- | --- | --- |
| Set up | `getzilla doctor [--offer-install]` | Checks this machine and the repository, and offers to install missing tools |
| | `getzilla setup-agent --agent <name>` | Sets the coding agent (`qwen`, `codex`, `claude`, `gemini`, `copilot`, `grok`) and where its models come from |
| | `getzilla install-into --plan <repo>` | Shows, read-only, what Getzilla would add to a project; `--materialize-new <path>` creates a new project |
| | `getzilla adopt plan\|apply\|status\|resume\|abort` | Adopts a folder without Git into a new local workspace |
| | `getzilla components status`, `components add <name>`, `components module <operation>`, `components adopt --agents <complete-list>` | Shows selection and manages [optional modules](docs/optional-modules.md); `adopt` declares a legacy project's complete adapter list (`--agents ''` selects none) |
| | `getzilla components remove agent:<name>`, `components uninstall` (also `getzilla uninstall`) | Removes one or all selected adapters on a recoverable Git branch in a clean installed project; the shared engine stays ([details](engineering/runbooks/getzilla-neutral-hooks.md)) |
| | `getzilla install-managed --agent <name> [--tool <tool>]` | Resolves, installs and verifies the current managed tools for the selected agent; `--environment-only` builds Getzilla's own Python environment, `--verify-only` checks the installed managed tools without changing them ([current managed software](docs/current-managed-software.md)) |
| | `getzilla baseline status --project <repo>` | Shows the installed baseline and project wiring |
| | `getzilla baseline apply --project <repo>` | Connects the installed workflow baseline to a project |
| | `getzilla harness [--write]` | Checks or regenerates the installed project's selected adapters; source generation uses `--repository-all --write` |
| | `getzilla hook --script <script> --harness <name>` | Runs one native hook from a source checkout with unchanged stdin and exit status ([hooks](docs/hooks.md)) |
| Update | `getzilla update [--no-self] [--no-tools] [--accept-local] [--retire-legacy]` | Updates Getzilla, writes the new files into the project on a new branch, then updates third-party tools |
| | `getzilla self-uninstall --dry-run [--keep-checkout] [--keep-state]` | Lists the machine installation paths; changes nothing (on `main` after v2.3.1) |
| A task | `getzilla cpu` | Measures and records the usable CPUs (startup step zero) |
| | `getzilla route "<task>"` | Creates the task route; `--show` prints it, `--reconcile` binds it to the committed diff, `--reconcile --add-reviewer <role>` keeps an extra reviewer |
| | `getzilla status [--model-continuation] [--onboarding]` | Shows the route, the change package, open evidence gaps and agents; the options show only [model continuation](docs/model-continuation.md) or the opt-in [free/local model profiles](docs/free-onboarding.md) |
| | `getzilla change start\|transition\|show` | Manages the change package of the task |
| | `getzilla spec validate\|summary\|coverage\|map\|generate` | Checks typed change specifications |
| | `getzilla agent start\|heartbeat\|progress\|watchdog\|watch\|...` | Records agent heartbeats and checkpoints, and finds stuck agents |
| | `getzilla par -j <n> -- "cmd1" "cmd2"` | Runs independent commands in parallel on the measured CPUs |
| Check | `getzilla test` | Runs the test suite with pytest-xdist on the measured CPUs, otherwise serial unittest |
| | `getzilla verify --mode fast\|pr\|release` | Runs the checks the route selects and records a receipt |
| | `getzilla evals run\|accept` | [Offline agent replay](docs/agent-evals.md) with pinned cases and explicit baseline acceptance |
| | `getzilla test-tools catalog\|plan\|run` | Optional [executed test and mutation evidence](docs/verification-tools.md) for seven open-source tools |
| | `getzilla review <kind> --status pass\|fail --report <file> --reviewed-commit <sha>` | Records an independent review |
| | `getzilla gate status`, `gate decide <gate> approved\|rejected` | Shows or records a human-gate decision |
| | `getzilla vulns [--online]` | Checks pinned dependencies against known vulnerabilities (OSV) |
| | `getzilla duplicates` | Finds duplicated source code (read-only; jscpd is optional) |
| | `getzilla graph build\|status\|impact\|export\|history --root <dir>` | Builds a Python code graph, shows change impact, or reports bounded committed-history metrics ([contract](docs/code-graph.md)) |
| | `getzilla architecture validate\|summary\|drift\|diagram\|diff\|fitness` | Checks the architecture model and draws its diagrams |
| | `getzilla governance validate\|summary\|handoff\|project\|check-projections` | Checks governance rules and evidence |
| | `getzilla artifacts import\|compile\|converge\|validate\|export` | Reads Spec Kit, BMAD and Superpowers files as advisory input |
| | `getzilla risk-terms check\|languages\|scaffold` | Checks the risk vocabulary language packs |
| | `getzilla compliance scaffold` | Creates an EU AI Act adapter for a registered AI system (optional layer) |
| | `getzilla trust audit` | Hashes the bounded public source inventory and its trust declarations offline ([audit](docs/security/model-tool-mcp-trust-audit.md)) |
| Run and extend | `getzilla execution start\|get\|wait\|cancel` | Owned, bounded local execution of a pinned tool on Linux ([owned execution](docs/supervised-execution.md)) |
| | `getzilla trust provision\|status\|stop\|recover\|run\|get\|cancel` | Controls the explicitly provisioned local execution registry and its emergency stop ([registry contract](docs/execution-registry.md)) |
| | `getzilla context query\|deliver` | Optional shared source context and explicit plain-text delivery to a client ([shared context](docs/shared-context370.md)) |
| | `getzilla search install\|enable\|status\|query\|http\|mcp-stdio\|...` | Optional universal web search through CLI, loopback HTTP and MCP stdio ([search](docs/search-gateway.md)) |
| | `getzilla design-reference install\|enable\|capture\|diff\|...` | Optional local design-token reference ([design reference](docs/design-reference.md)) |
| | `getzilla reverse providers\|analyze` | Optional static ELF interface and dependency reconstruction ([reverse engineering](docs/reverse-engineering.md)) |
| Deliver | `getzilla approve <scope> --reason "<why>" --action <action> --resource <exact>` | Records a delegated local grant for one exact operation; no wildcard |
| | `getzilla protected-write --manifest <file>` | Applies an approved write to a protected path |
| | `getzilla ci --plan\|--write` | Selects the CI gate by repository visibility and writes the pinned public workflow |
| | `getzilla git catalog\|inspect --json` | Shows the evidence-qualified Git platform catalog or identifies a local remote offline |
| | `getzilla entire --context <name> status\|clone\|fetch\|push\|trails\|checks` | Optional Entire adapter; explicit grants for writes, no automated merge or session upload |
| | `getzilla trust-ci init\|status\|github-app\|trust-key` | Sets up and checks a self-hosted Trust CI host |
| | `getzilla deploy` | Prints, never runs, the publish commands a person runs |
| | `getzilla deploy preflight --root PATH --manifest REL --json` | [Observe a local deployment package](docs/deploy-preflight.md); grants no execution |
| Keep clean | `getzilla cleanup inventory` | Lists what Getzilla keeps on disk, with sizes and repository copies; deletes nothing |
| | `getzilla cleanup worktrees [--remove]` | Lists worktrees and the reasons to keep them; `--remove` removes only those with no unique work |
| | `getzilla cleanup snapshot <commit>`, `snapshot --remove <path>` | Makes a review copy of one commit and removes it after the review |
| | `getzilla branches report\|apply` | Reports old branches; `apply` deletes only from a reviewed plan ([branch lifecycle](docs/branch-lifecycle.md)) |
| Look back | `getzilla report [--since all]` | Shows per-profile overhead and the defects caught before merge |
| | `getzilla history <snapshot.json>` | Offline accounting of historical evidence from a snapshot file |
| | `getzilla demo --open` | Opens the read-only local demo in your browser |

## What is inside

- `scripts/`: the commands you run, such as `getzilla_route.py` and `getzilla_verify.py`
- `.getzilla/hooks/`, `.getzilla/config/`, `.getzilla/agents/` and `.agents/skills/`: shared hooks, configuration, agent roles and skills (the canonical sources)
- `.grok/`, `.qwen/`, `.claude/`, `.codex/`, `.gemini/`, `.github/hooks/`, `.github/agents/`: the same hooks, agents and skills for Qwen Code, Claude Code, Codex, Gemini CLI and Copilot CLI. Regenerate this source checkout with `python3 scripts/getzilla_harness.py --repository-all --write`; installed projects generate only their selected adapters.
- `.cursor/rules/getzilla/`: prompt-only Cursor rules from `.getzilla/cursor-rules/`. The installer delivers canonical inputs; a consumer that selects Cursor can generate its rules with `getzilla harness --write`. Cursor also reads `AGENTS.md` and `.agents/skills/` itself.
- `.getzilla/`: the engine that sorts tasks, runs checks and saves the evidence
- `.getzilla/runtime/`: ignored task state, plans, analyses and reviews; `engineering/changes/` retains historical packages. Change packages are created on demand at `.getzilla/runtime/changes/<id>/`.
- In current source, an admitted low-risk diff of at most 50 added plus deleted code lines needs no package or report-only commit. Sensitive paths are checked before ordinary tests and prose are excluded. One ordinary code review is the floor; configured or explicitly retained extra reviews still apply. Final local qualification uses `getzilla verify --mode fast`, which can still discover the full test suite. Full CI remains required.
- `scripts/getzilla_evidence.py`: portable local evidence archive; CI keeps its own actual run artifacts for 30 days.
- Disk use: review copies go to the runtime `snapshots` folder (created on first use) and are removed with `getzilla cleanup snapshot --remove`; test runs keep their temporary files inside their own run folder. `getzilla cleanup inventory` shows what is left.
- `architecture/`: a map of the system ([system.yaml](architecture/system.yaml), [rules.yaml](architecture/rules.yaml), [diagrams](architecture/generated/))
- `trust-ci/`: the separate external checker used for private repositories; public repositories use GitHub Actions
- `factory/`, `delivery/`, `pilot/`: bigger automation pieces, switched off by default

## Advanced capabilities

The [Git platform matrix](docs/git-platforms.md) distinguishes local-checkout compatibility,
implemented GitHub CI and optional provider adapters. `getzilla git catalog` shows the current
capabilities; `getzilla git inspect --json` identifies a remote offline. Entire native repositories
and GitHub mirrors have an experimental adapter: `getzilla components add extra:entire`.
It supports explicit transport and Trails with scoped grants. Automated merge, session capture
and hosted end-to-end certification remain unsupported; a listed host never inherits GitHub's CI authority.

The optional [EU AI Act layer](docs/eu-ai-act.md) includes matrix freshness checks, risk records,
Python and Node transparency adapters, and audit evidence. Run `getzilla compliance scaffold`
to create an adapter for a registered system on platforms with descriptor-relative file creation.
Install the layer first with `getzilla components add compliance:eu-ai-act`. Lean project installs
omit its audit and scaffold scripts; the CLI gives the installation command before any adapter write.
On Windows, copy the installed template manually; the scaffold command refuses before writing.
Read-only CI checks and a trusted installed verifier
can record signed audit execution. Normal audit bundles still need local verification receipts.
The ISO/IEC 42001 map is informational. These are engineering evidence tools, not legal advice.
Trust CI signed-argv emission and policy wiring ship in a separate successor; legacy attestations
without argv cannot establish EU execution evidence.

The local command guard checks Codex `exec_command.cmd` before policy and workdir checks. It rejects malformed native input and conflicting `cmd`/`command` fields. Legacy `command` string/list inputs remain supported. Generated hooks use the nearest installed project, so nested worktrees keep their own route and denial state. Task scratch stays under the canonical project root `.getzilla/runtime`.

Model continuation currently provides [passive startup status](docs/model-continuation.md).
Run `getzilla status --model-continuation --harness codex` to inspect the shared policy.
All six harness adapters remain unqualified; this slice never dispatches a fallback request.

## What it is not

- Not a hosted service. It runs on your machine, inside your repository.
- Not a CI service. CI follows repository visibility: public repositories run the pinned GitHub Actions workflow from `scripts/getzilla_ci.py`, private ones use Trust CI.
- Conditional L5 covers repository merge, tag and release with exact grants after required checks and independent review. Deploy and production writes require separate scoped authority.

## Learn more

- [QUICKSTART.md](QUICKSTART.md): setup, step by step
- [docs/REFERENCE.md](docs/REFERENCE.md): the full technical reference, with the current state, every subsystem and the release history
- [docs/SECURITY.md](docs/SECURITY.md): the security model: threats, keys, what to do when a check fails, reviewer independence and their limits
- [docs/eu-ai-act.md](docs/eu-ai-act.md): the optional EU AI Act evidence layer (off by default): AI system register, draft risk class confirmed by a person, Art. 5/50/9-15 gates and the release audit bundle
- [START_HERE.md](START_HERE.md): where a new AI agent or contributor starts
- [AGENTS.md](AGENTS.md): the rules every agent follows
- [docs/INVESTOR_DEMO.md](docs/INVESTOR_DEMO.md): a five-minute demo walkthrough
- [docs/](docs/): one page per topic, for example the [mandatory baseline](docs/baseline.md), [current managed software](docs/current-managed-software.md), [optional modules](docs/optional-modules.md), [hooks](docs/hooks.md) and [free and local models](docs/free-onboarding.md)
- [CHANGELOG.md](CHANGELOG.md): what changed in each release, and what is on `main` but not released yet

Getzilla grew out of an [earlier project](https://github.com/Dimkox/adaptive-grok-build-pro/tree/c4e506f3d3a45e000f5b9f9121f698c1d16814e3) and was renamed. Older pull-request numbers and releases mentioned in the docs belong to that project.

Current version: [VERSION](VERSION). License: [MIT](LICENSE).

Shared hook code lives in `.getzilla/hooks/`. Harness sources live in `.getzilla/config/hooks.json`, `.getzilla/config/codex-hooks.json`, `.getzilla/agents/`, and `.getzilla/cursor-rules/`. `.grok/` contains only the Grok Build adapter. See [the migration contract](engineering/runbooks/getzilla-neutral-hooks.md).

Optional [universal web search](docs/search-gateway.md): `getzilla search` provides guarded CLI, loopback HTTP and MCP 2025-11-25 stdio. Core excludes provider artifacts; module admission and a separate explicit operator live policy are required. Provider fixtures and local transports are tested; real-account qualification is separate. Socket deadlines are bounded; system DNS resolution can overrun before the pre-send deadline check.
