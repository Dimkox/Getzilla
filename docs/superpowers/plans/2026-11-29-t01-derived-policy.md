# T01 story 1.2a — bind approval authority to policy identity

> Implement with Superpowers TDD. Follow each checkbox in order.

**Goal.** A private CI job records which approval-rule authority its policy names. A policy that omits the authority keeps its historical check name and can replay V1 signed results.

**Spec.** [Accepted authority inventory and ADR](2026-11-29-t01-authority-inventory.md) · [Proposed L5 contracts](../specs/2026-11-29-l5-contracts.md)

**Architecture.** The existing Python dataclass `ApprovalRule` serializes into `Policy.digest`. Catalog selection, check names, job deduplication and runner mismatch checks already consume that digest. The tests use Python unittest, the in-memory store and the offline runner fixture.

- [ ] Pin omitted and explicit human authority to the existing golden digest. Exercise catalog selection, real job deduplication and stale-job rejection in `test_delegation_policy_identity.py` and `test_runner.py`.
- [ ] In `trust-ci/src/adaptive_trust_ci/policy.py`, add the trailing `ApprovalRule.authority_source` field. Accept exactly `human-signed-v1` and `operator-standing-delegation-v2`. Omit the human default on serialization. Reject malformed explicit input at construction.
- [ ] Run the affected policy, store, runner and admission tests. Reconcile the committed diff, obtain all selected independent reviews including security, and run the required external checks on the exact commit.

**Review focus.** Verify that a stale job publishes a failed check before checkout, token use or commands. Verify that an exact replay reuses the job and a change in authority creates another. Both source values retain required human approvals.

**Remaining work.** Story 1.2 still needs the operational policy model, standing-delegation parsing and derived grants. Story 1.3 must recheck parent freshness and revocation before reading, applying an effect and releasing the result.
