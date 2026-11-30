# BMAD 7.1.0 source-data qualification

The current-workflow adapter admits one additional exact source identity as data. This admission grants no permission to execute upstream code. Both payload flags remain false, and publication retains `semantic safety unqualified; permissions not granted`.

## Immutable source

| Field | Value |
| --- | --- |
| Repository | `bmad-code-org/BMAD-METHOD` |
| Release/tag | `v7.1.0` |
| Annotated tag object | `7418e39a9a9e460ce97f912bf76c9f2d21147e3f` |
| Peeled commit | `d3861524fe06d70d3acfe28e993b6671f50ee022` |
| Tree | `fe73c2895a3949014f0621163b368ba746ed9d52` |
| Selection | `skills/core-tools/`, `skills/method/`, `skills/toolsmith/`, `LICENSE`, `CONTRIBUTORS.md`, `TRADEMARK.md` |
| Selected content | 465 regular files; 3,111,940 bytes; Git modes 464 × 100644 and 1 × 100755 |
| Inventory SHA-256 | `7427f1e846c36d2bd6bdfac201434ca681117bb86afcfa10213e7f7e7958cc53` |

The inventory hashes canonical JSON of sorted `[source_path, SHA256(body)]` rows. The existing 7.0.0 and 7.0.1 bindings remain unchanged. Unknown or cross-paired identities fail before source acquisition; wrong-version, missing or altered bytes fail before publication. No old-assets fallback applies to an unqualified version.

## Complete output contract

All selected bytes remain data. Mapping removes `skills/<module>/`; the three notices map to `bmad/upstream-notices/`. Only `bmad/scripts/resolve_customization.py` receives mode 0755. Every other output has mode 0644. The added references are `bmad-customize/references/central-and-rules.md` and `bmad-customize/references/document-templates.md`.

| Prefix | SHA-256 of sorted `[output_path, SHA256(body), mode]` rows |
| --- | --- |
| `.agents/skills` | `f51ae916400c79a8cd0bdf9bf1bbf1c3cc4300f6422bae482bb57a074203d96e` |
| `.claude/skills` | `4445fe2a31bf230f39f9edc493c764d04d8e5f1ce204dd4c3fdff1e9360b8fbc` |
| `.grok/skills` | `bfb41c9341c48cae15bd31bf2ef2b3b9f01689b1fb8aeda3dd0d518278215179` |
| `.qwen/skills` | `398db9066fae8b1b5652b9eea34cee7b954ce480ba09361bce034fe23c2291f6` |

The fixture controls in `tests/test_installer_current_workflows.py` require `GETZILLA_TEST_BMAD_GIT_SOURCE` to point to a local Git repository containing all three exact pins. Qualification requires those full controls to execute without skips or patched inventory functions. They cover six agents, both OS flags, real prepare/apply/reapply/inspect, actual custody, recorded v6 and 7.0.1 upgrades, custom data, and user-edit CAS refusal. OS-flag coverage is separate from native Windows validation.

The data-only control rejects corpus compilation/execution and unexpected child processes around real publication, permits local Git object reads, and snapshots complete owned ancestor/sibling and controlled home/cache trees, including new paths. No upstream installer, script or module runs. Independent exact-candidate CODE/SECURITY review and required hosted/native exact-head checks remain delivery gates.

## Runtime limits

Upstream `config_utils.py` can discover ancestor, workspace and main-worktree roots. `include_workspace=False` still permits main-worktree fallback. `read_store.py`, `tickets.py` and `eval_common.py` can later import or execute code from discovered roots. `setup.py` and `startup_check.py` have limited CLI root fences; these do not constrain every imported function, configured output or machine-cache write.

Those runtime semantics remain unqualified. Installing the corpus does not establish safe later execution or authority for external writes. A qualification rollback reverts this exact identity addition through review while preserving the previous pins and custody/CAS rules.
