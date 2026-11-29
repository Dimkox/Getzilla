# T01 stories 1.2a and 1.2b — private policy identity and source

**Story 1.2a shipped in PR 606.** Private jobs bind approval-rule authority into the effective policy digest. Omitted and explicit human authority retain the historical V1 digest and check name. An explicit V2 marker changes the job epoch. Both values still require existing human approvals.

**Story 1.2b, first candidate.** A context-managed POSIX file reader pins the effective operator directory and reads at most 1 MiB. The process can observe an atomic replacement of a regular child file while the original directory remains in place. This candidate has filesystem controls only. API and Worker still use startup policy snapshots.

**Next deliveries, in order**

1. Select the real file source at private API startup only for an opted-in exact single-repository legacy profile. Strictly parse current bytes per webhook, approval, readiness or metrics operation. Prove rotation, old-epoch approval refusal and fixed V1/injection behavior. Close the source with the application lifespan.
2. Connect the Worker to the same source. Validate image, holdout and job binding on every fresh policy.
3. Prepare a dedicated read-only policy-directory mount. Qualify ownership and host replacement visibility at D4.
4. Check the authenticated parent at use and release, and enforce revocation. Open machine admission only after these controls qualify.

The runner calls `ensure_check_run` before its policy-digest guard and can use GitHub App credentials there. The guard precedes the explicit checkout-token request, workspace preparation and commands.

[Accepted authority inventory and ADR](2026-11-29-t01-authority-inventory.md) · [Proposed L5 contracts](../specs/2026-11-29-l5-contracts.md)
