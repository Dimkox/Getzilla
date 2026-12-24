# Exact Factory deployment coordinator — GZDEV-400/12416, 12433

This is the reviewed **offline execution transaction**, not an authorization producer and not an installed sudo rule.

- Fixed installation path: `/usr/local/sbin/getzilla-factory-deploy-next` (root-owned regular file, mode 0755, Python isolated interpreter). No positional arguments or caller environment. Only existing designated deployment operator, never a model worker. If approved after exact independent review, sudoers syntax for the single operator is `<operator> ALL=(root) NOPASSWD: NOSETENV: /usr/local/sbin/getzilla-factory-deploy-next ""`. Do not install a wildcard or grant this to the Factory worker identity.
- Root-owned `/opt/getzilla-factory/deploy-next` staging contains `qualified.json`, `release.bundle`, exact `gf_deploy.sh`, offline `gf_bootstrap.py`, constraints, wheel checksum manifest and wheels. Unprivileged callers cannot create or modify any of these. No credential, network, Docker, direct DB or arbitrary target access is acquired by the command.
- **Trust boundary:** a separate existing authorized qualification producer must independently observe exact current main, actual required Linux and Windows on that SHA, matching exact independent verdict for every merged PR, no active tasks (complete source, not sampled report), and a quiesced merge/intake window held across the transaction. Write the root-owned immutable approval only after these facts and artifacts are verified. The current unprivileged automerge JSON or a caller-created manifest is not proof; do not make it root-owned simply by copying its assertion. If a trusted producer cannot supply the evidence, the coordinator must refuse and no sudo permission is installed. No keys or credential access are added here. The first operational qualification may reuse the already owner-authorized and audited p0 preparation; that does not count as fully autonomous L5.
- Closed qualification includes previous live SHA, latest main and tree, exact artifact hashes, required checks and run id, ordered exact reviewed-head/merge identities, positive Jira verdict ids, trusted zero-active/merge/intake quiescence observations and TTL of at most five minutes. Proof is bound to the exact first-parent merge chain; no direct commits or extra unreviewed merges can be included.
- Acquire fixed root lock, verify inputs and current release, clone exact verified bundle and validate history/script, snapshot fixed public unit/selector/profile/prompt/bootstrap files and current link. Execute release offline, import immutable objects preserving worker refs, select packet-worker, install existing unit templates, restart just server/worker and verify exact invocation/SHA, health and service state. On any failure after complete backup restore fixed snapshot/current link, restart previous units and confirm former SHA. Failure during rollback is separately reported; do not auto retry an uncertain deploy. Keep archives.
- Report is supplemental (last 20 tasks only); do not infer global idle from it. Existing owner audit records remain source of truth. No new ledger, no changes to security/M0/FIT/Trust CI or cost accounting.
- After actual deploy, ordinary stable-worker guard and next qualified intake stay in existing scheduler. Publisher/automerge orchestration must preserve the no-new-merge window through that intake. No claim of zero-touch until actual trusted qualification and operational failure tests are demonstrated.

## Rejection and rollback guarantees (review 12444)

- Backup reads a bounded, single-link regular source through a non-following descriptor. Copies retain ownership and mode via descriptors in private staging. Restore creates its temporary file outside a service-owned destination directory, then atomically replaces the destination entry through its open parent descriptor; the service cannot substitute the protected staging file.
- Preflight uses unique source and backup directories; pre-mutation failure removes only directories created by the invocation. No predictable backup directory blocks retrying the same SHA.
- HUP, TERM and INT request rollback; further signals are ignored while rollback and old-release verification are executing. Systemctl has a 150-second timeout, beyond the unit stop deadline. A stop failure does not skip restoring files or the current pointer, but an incomplete restoration is not reported as success.
- Tests use real private temporary files and a Git bundle for mode/owner/content restore, source-link substitution, rejected staging names, failed stop, repeated attempts, checksum and unqualified history; signal handlers are invoked only within tests. No host service or sudo is exercised by these tests.

## Optional native deployment effect (local proposal, not activated)

Version 1 qualification and output remain unchanged. Version 2 is an opt-in
extension of the *same* independently produced root-owned qualification, not a
new source of authority. It requires the exact repository/root/intent, accepted
source and specification digests, lifecycle revision, and fixed target `claw`.
The actual independent qualification producer still needs to read and bind these
facts while maintaining complete-batch idle and holding the existing merge/intake
gates; do not generate this envelope from an unverified caller or stdout. No
producer or permission is installed by this proposal.

The designated operator would need to pre-provision the fixed root-owned,
non-writable-by-worker effect directory under the existing Factory installation,
readable by the explicitly authorized installed lifecycle reader. Version 2
preflight refuses absent/untrusted custody. No runtime configuration or
permissions are changed in this proposal.

Only after existing p0–4 successfully return, the fixed coordinator confirms
fresh exact release and both systemd invocation IDs around its bounded readiness
probe, and stores the closed canonical effect with the digest of the actual
qualification bytes. The data file is fsynced, read-only and published without
overwriting an existing reference, then the directory is fsynced. The returned
effect digest is only a locator, not evidence supplied by caller stdout. The
existing version-1 p1–4 rollback is unchanged; neither verified rollback nor a
failed rollback emits a native effect. If post-effect recording fails after
successful p4, report `deployment_effect_unavailable`; do not auto-retry or
silently roll back a possibly already published verified effect. An absent,
ambiguous or mutable effect is never accepted.

The proposed installed read-only `resolve_deployment_acceptance` checks the
content-addressed fixed file, exact live invocation/release and the matching
persisted accepted intent, source/spec digests and current lifecycle revision in
the existing transaction. It is not automatically composed with
`ClawTargetEvidence`, nor does it create or replace a product grant. The
controller must legitimately reacquire its root lease after deployment, then
the existing authorized product transition may use a separately reviewed and
explicitly composed resolver. The default packet profile is not altered.

## Local p0 observation is not the independent qualification (disabled)

The separate proposed `gf_native_p0_verifier.observe_local_p0` reads an already
independently staged root-owned version-2 input. It never writes that input,
reads no credentials, makes no API calls, and is not connected to the fixed
coordinator. It verifies the current previous release, immutable qualified
input and bundle digest, and the actual exact main/tree and first-parent
reviewed-head ancestry in the preflight-style bare clone. It also checks the
persisted exact native root/intent/source/spec/revision against a single
repeatable-read or serializable read-only `factory_runtime` database snapshot:
*all* repositories must have only terminal tasks, no live/unreleased run,
allocation or active capacity counter. The root must be `ready_for_human`, not
leased across the deployment. RLS-limited visibility is refused. This yields
only local facts; even a real snapshot becoming stale while admission begins
does not authorize an effect. Actual complete held merge/intake exclusion and
independent remote observations remain prerequisites.

The existing authenticated `scripts/gz_automerge.py` readers are the intended
separately reviewed authority reuse point, but are not a persisted p0 producer.
`verdicts()` discards Jira comment identifiers; `owner_confirmed()` only
returns a boolean; `checks()` only returns conclusions; `evaluate()` refuses
already-merged PRs. A reviewed **read-only** extension under the existing
authorized operator must recover exact positive/latest verdict ID and separate
owner confirmation for each exact PR head, with timestamps before the actual
merge, the pinned independent GitHub App evidence when accounts coincide,
resolved discussions, and actual protected merge identity/parents/current main.
It must independently read the actual exact-main GitHub Actions workflow run
identity and Linux/Windows job status on that SHA, with complete pagination and
trusted source bindings; neither a PR-head status nor caller status text proves
main CI. The anonymous installed intake reader is not this port. No credential
or new endpoint permission is added here. The orchestrator must hold the
existing merge and intake exclusion across the complete observation, qualified
artifact verification, transaction and stable intake handoff; service inactivity
or a sampled report is not enough. This producer, privilege/host configuration,
lease reacquisition and live qualification are still absent.
