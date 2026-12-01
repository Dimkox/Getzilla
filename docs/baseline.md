# Mandatory baseline

Every Getzilla install has the same baseline, with no option to skip any part of it:

| Part | What | Online install (every installer run) | Offline mirror and fixtures |
|---|---|---|---|
| Security | OSV CVE database, OpenGrep scanner with Getzilla rules | current OSV data; current OpenGrep release with official integrity | OpenGrep version and SHA-256 in `updater.py` |
| Superpowers | skills for brainstorming, plans, TDD, debugging, review | latest stable release, exact tag and commit, bounded data payload | tag + commit in `toolchain.json` |
| BMAD | `_bmad/` method files and the agent's BMAD skills | latest stable release only when its exact tag, commit and source inventory are qualified (now 7.0.0, 7.0.1, 7.1.0); otherwise the step fails | full source commit, dependency lock, fixed generation command and asset hash |
| Spec Kit | `.specify/` and the agent's `/speckit-*` skills | latest stable release, exact tag and commit, bounded data payload | full source commit, hashed dependency closure, sh/ps variant and asset hash |

The online path never falls back to older assets. When the latest release commit equals the pin in `toolchain.json`, the shipped generated assets are used. No upstream installer, `npx` or ambient `specify` runs. The resolved identities are stored in `~/.getzilla/workflow-current.json` (or under `GETZILLA_STATE_HOME`). When that file exists, `getzilla baseline status` rederives the official source and reports `freshness` as `fresh-official-source` or `incomplete`; the file itself grants no authority.

The pinned workflow baseline observed on 2026-11-09 is Superpowers 7.0.2,
BMAD Method 6.12.4 and GitHub Spec Kit 1.3.2. Exact commits, source archive hashes,
locked dependency hashes and all 24 selected-agent manifests are bound in
`toolchain.json`. The source archives were checked against their exact Git trees;
annotated tag metadata is not a signed attestation. The Spec Kit lock includes
its current MCP, Pydantic and Lark dependency closure, used only in the isolated
generation environment. Ordinary project onboarding still copies fixed assets.

## Installer

`install.sh` / `install.ps1` install the security data, then the workflow baseline:

1. Agent runtimes remain separate from workflow asset installation.
2. Ordinary project onboarding requires neither an ambient BMAD/Spec Kit executable nor Bubblewrap.
3. `scripts/getzilla_update.py --only baseline` (online, the same step as `--only sources`) resolves the latest
   stable release of each source with its exact tag and commit and builds a bounded data payload, as the
   table above says. BMAD accepts only a qualified exact identity. This step does not install a `specify` CLI.

If any step fails, the installer stops with an error and the command to retry. A new project
(`GETZILLA_NEW_PROJECT`) is connected right after it is created.

The pins in `toolchain.json` (`pinned`, `upstream_tag`, `pinned_commit`, `asset_inputs`, `generated_assets`)
still bind the shipped generated assets, the offline mirror below and the test fixtures. With
`GETZILLA_UPDATE_MIRROR` set, each source is cloned at its pinned tag into `~/.getzilla/baseline/<id>` and
must resolve to the pinned commit (`PINNED_COMMIT_MISMATCH` otherwise), and the result adds
`freshness: fail` because an offline snapshot cannot establish current official targets. A Git pin alone
is not semantic approval.

## Offline mirror

`GETZILLA_UPDATE_MIRROR=/absolute/dir` makes `getzilla_update.py` (and so both installers) take every
download from a local directory. Nothing is downloaded while it is set; agent CLI updates are skipped.

```text
<dir>/osv/<Ecosystem>/all.zip          same layout as GETZILLA_OSV_DB
<dir>/opengrep/v<version>/<asset>      the pinned OpenGrep release assets
<dir>/git/<owner>/<repo>.git           Git repositories with the pinned upstream tags
<dir>/getzilla-mirror.json             optional: pins for stand-in files
```

The checks do not change: OSV archives must be complete zips, OpenGrep must match its SHA-256 and each
source must resolve to its commit. With real files the pins are those in `updater.py` and `toolchain.json`.
A mirror of small stand-in files (the installer tests use one, built by `tests/_support.offline_mirror`)
names its own pins in `getzilla-mirror.json` (`{"opengrep": {"<asset>": "<sha256>"}, "baseline":
{"<id>": "<commit>"}}`), and every result line says `pin from getzilla-mirror.json`. Do not use such a
mirror for a real install: run `getzilla_update.py --only osv --only opengrep --only baseline` without
the variable to replace stand-ins with current OSV data, the current verified OpenGrep release and
the latest qualified workflow sources described above.

The installer end-to-end tests use a stand-in mirror and need no network. To run them once against the
real download hosts as well: `GETZILLA_E2E_TOOLCHAINS=1 python3 -m pytest tests/test_install_scripts.py`.

## Connecting a project

```text
getzilla baseline apply --project DIR [--agent claude|codex|qwen|gemini|grok|copilot]
getzilla baseline status [--project DIR] [--agent NAME]
```

- `getzilla baseline apply` acquires the latest qualified workflow sources for the selected agent and
  writes their bounded data payload into the project. It uses the shipped generated assets when the
  resolved source commit equals the corresponding pin. It does not run `npx`, an upstream installer or
  an ambient `specify` executable.
- Each component keeps a ledger of owned paths, content hashes and modes. A repeated apply may update
  those paths or remove owned paths that the new payload no longer needs, including paths under
  `_bmad/` and `.specify/`. Existing content must match the new desired bytes or the prior owned bytes;
  a user edit or unsafe path causes refusal. Each write and removal rechecks the observed file identity.
- Shipped fallback assets retain their exact source, dependency, generation-command and per-file
  bindings in `toolchain.json` and the variant manifests. They use readable UTF-8 content-addressed
  blobs whose hashes preserve original bytes, including upstream CRLF. BMAD project-name rendering
  produces a separate materialized digest.
- Workflow files become discoverable in native skill paths. Copying them does not qualify their semantic
  safety or grant network, secret or tool permissions. Copilot receives canonical context only; this
  path does not install or trust a marketplace plugin.
- The entire asset path is code-bearing supply-chain data. Asset-only `.txt`/`.json` edits retain full
  executable verification and security/release risk reviews; they cannot use docs-focused or light lanes.
- Six agent adapters are covered. Spec Kit has separate `sh` and `ps` assets. Native Windows/macOS
  script execution and sandbox behavior require their own qualification; data-copy tests do not prove it.

New external skills use the separate [preflight and interview](skill-preflight.md) path. The shipped
catalog is source custody, not a claim that arbitrary instructions are safe. Interrupted multi-file
materialization can leave copied files; it never reports success for an incomplete copy. Reconcile
partial state explicitly before retrying. There is no automatic execution fallback.
An incomplete bounded runtime diagnostic blocks a retry from treating its partial directory as existing
user data, including after changing agent adapters. Reused identical bytes must match the platform mode contract; incompatible modes refuse without chmod. Successful custody digests use actual observed bytes and modes. This record can only cause refusal; it grants no authority and is not a permission ledger.

## Verify

In a project Getzilla was installed into (`.getzilla/AGBP_SYNC.json`), `verify --mode pr|release`
fails with `WORKFLOW_BASELINE_MISSING` / `PROJECT_BASELINE_MISSING` until the baseline is installed
and connected; `fast` mode warns. CI runners skip this check (the baseline belongs to the agent's
machine). Security tools were already mandatory in `pr`/`release`: a skipped OpenGrep or an
unconfigured vulnerability check fails the quality gate there.

Exact immutable upstream whitespace uses source-bound reviewed dispositions. Each finding binds its whole blob, line, rule, mode, pinned Git commit/tree path proof, consumer inventory and separate custody evidence. Worktree, index and HEAD proofs must agree. Raw error severity/output stay visible. Unlisted or changed findings and missing/stale/foreign proofs fail. This classifies exact preserved bytes; it grants no permission or safety/legal approval and skips no other check.
