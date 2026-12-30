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

## Explicit runtime-only model effect inventory

`PostgresFactoryStore.runtime_effect_inventory()` is a read-only diagnostic
primitive under the existing `factory_runtime` capability, not a deployment
gate or a new endpoint. It uses a bounded PostgreSQL repeatable-read READ
ONLY transaction, checks actual selected runtime role, exact installed
migration inventory, unrestricted row visibility on the already-readable
result-source/outbox tables, and hashes actual DB/snapshot provenance. Counts
cover all visible rows and all repositories, not just due candidates, one
profile or the latest report. Missing capability/schema, an unbounded or
writable snapshot or exceeded count bound returns unavailable, never a
truncated zero. Database errors abandon the transaction. No model payload,
claim token, recipient identity or credential is returned.

Ordinary dispatch pending/future/claimed/sending/unknown/blocked, expired
claims and recorded/unproven terminal states are separate from protected
access's unbound/prepared/sending/unknown state and native forward. Protected
retirement sending/unknown/unproven and expired retention without confirmed
retirement are tracked independently; an outbox's ordinary blocked state
cannot prove protected delivery or retirement. A source lacking an outbox
or retired source without confirmed recipient retirement is unqualified:
the existing dormant producer does not establish that no effect was intended.
Diagnostic axes overlap; do not sum them as a count of unique effects.

This scope does not include execution recovery jobs/claims/outcomes (existing
runtime SELECT unavailable), the normal execution janitor tail, selector,
publisher, trusted remote state or external process exclusion. Recovery count
is always unknown; an empty due page can hide future/claimed/ambiguous
cleanup. `complete` and `idle` are always false. A fresh snapshot may reveal
an effect admitted concurrently with a previous snapshot; even an unchanged
count is not an exclusive gate. No migration, ACL, new role, runtime activation,
review/merge/deployment behavior or accounting/receipt/state contract is
changed. A future complete independently qualified census requires separate
reviewed authority over every affected effect/mutator plus a held supervisor
and exact remote re-observation; do not substitute a database owner session.

## Explicit local publisher diagnostic

Once the corresponding reviewed package is available, the existing
repository operator can run `python -m getzilla_factory.publish_inventory`
with the Factory venv. This is read-only and offline, never needs sudo,
creates no directories/files or credentials, and does not change the
publisher's existing delivery/retry behavior. It separately inventories
actual worker outbox and operator-private journal (including journal entries
whose export is missing) with bounded all-entry double reads, exact manifest
identity, actual bundle header and stale fingerprint comparison. It reports
run/issue and coarse stage/condition only, no source payload, and distinguishes
ambiguous publication, mismatched export and locally reviewed-but-unverified
remote. Unknown/missing scope or malformed/over-limit scans are not empty or
idle. The selector's private admissions and actual GitHub/Jira state are
unobserved by this tool. `complete` and `idle` are always false. Do not use
this local diagnostic to authorize deployment, reset a journal, or replay an
uncertain operation; independently verify the authoritative remote and
existing operational custody. No service, timer, permission or production
configuration is installed or modified by this diagnostic.
