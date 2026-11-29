# T01 stories 1.2a and 1.2b — private policy identity and source

**Story 1.2a shipped in PR 606.** Private jobs bind approval-rule authority into the effective policy digest. Omitted and explicit human authority retain the historical V1 digest and check name. An explicit V2 marker changes the job epoch. Both values still require existing human approvals.

**Story 1.2b file reader shipped in PR 607.** A context-managed POSIX reader pins the effective operator directory and reads at most 1 MiB. Atomic replacement of a regular child file can rotate the policy while the directory stays in place.

**Private API producer shipped in PR 608.** The inherited startup load discovers an explicit V2 marker. A marked, single-repository legacy file then gets an independent, strict read from the pinned directory before service starts. Signed webhooks, human approvals, readiness and authenticated metrics each use a current snapshot. Source loss returns 503. A valid rotation leaves old jobs intact and refuses an old approval binding with 409. V1 files and explicit injected policies keep their fixed snapshots. The initial discovery read remains unbounded.

**Next deliveries, in order**

1. The private Worker pins the operator directory at startup and validates the source, runner image and holdout paths before each claim and again before dispatch. This intermediate Worker accepts only its strict startup epoch. Restart it after a valid rotation. A missing source after claim fails the job with an unknown expected digest. The next delivery allows a running Worker to adopt a valid new epoch and verifies the resulting signed attestation.
2. Prepare a dedicated read-only policy-directory mount. Qualify ownership and host replacement visibility at D4.
3. Check the authenticated parent at use and release, and enforce revocation. Open machine admission only after these controls qualify.

The runner calls `ensure_check_run` before its policy-digest guard and can use GitHub App credentials there. The guard precedes the explicit checkout-token request, workspace preparation and commands.

[Accepted authority inventory and ADR](2026-11-29-t01-authority-inventory.md) · [Proposed L5 contracts](../specs/2026-11-29-l5-contracts.md)
