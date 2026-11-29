# T01 authority inventory and decision

Story 1.1 · Refs #150 and #563 · Baseline fa0ada60

## Decision

Retain V1 grants, human gates and human signatures with their current meanings. Place standing policy, issuer trust and revocation under operator control. Derive a short-lived grant for one operation, principal and target. The consumer obtains the actual target and current parent independently. A local decision never becomes an external approval. Reuse existing stores, gate transitions and publication identities.

## Inventory

| Path and consumer | Check today | T01 work |
| --- | --- | --- |
| Core human_gates.py → state.py and _policy_legacy.py | Route-bound decision flags and gate status; explicit live-paid gate. Ordinary production/external-write flags alone do not block operations | Keep human-only decisions; identify routine gate transitions eligible for a derived grant |
| Core grant_authoring.py → local grant consumers | Route owner, operation, repository, target, validity and revision bindings | Preserve existing local grants and exact resource checks |
| Factory owner_autonomy.py → OwnerRuntime.admit | Rechecks status, expiry, revocation, activation context and allowed action. Decision explicitly has no external authority | Introduce a separate V2 derivation path; retain the existing V1 ceiling |
| Factory access_authority.py → authorize | _release_binding checks source:release, destination and all recipients; _queue_cut revalidates before effect | Bind the V2 parent to these existing checks and preserve recipient filtering |
| Public Trust CI public_merge.py → execute and reconcile | Current public owner signature and producer evidence; snapshot, commit_once and lookup form an AtomicBackend protocol. Test backends implement commit_once; live writer qualification is outstanding | Bind V2 authorization to the actual operation; re-evaluate before publication and on resume |
| Private Trust CI policy.py, signing.py, api.py → store.py | Operator policy selects approval scopes; API checks signed approvals before recording | Define a distinct machine child under external standing policy. Preserve human approval rules |
| Private runner.py → worker execution, publication and attestation recovery | Verifies existing attestation against the job; normal execution separately checks stored approvals | Require fresh parent and exact job at each V2 consumer. Retain V1 replay behavior |

The old private candidate referenced in #150 has no active consumer. Signature verification alone cannot satisfy this ADR. Decide the envelope implementation after the positive private consumer test exists. No private deployment or key access is needed for the inventory.

## RED contracts and delivery sequence

1. Factory: a policy permitting one routine action produces an exact, bounded child for that action. Reject revoked or expired parents, foreign targets, stale observations and indeterminate policy state. Preserve local-only V1 decisions.
2. Public: pass the child through the actual operation, re-evaluate on resume, and reconcile a lost response using the existing receipt. Repeated delivery must produce one effect.
3. Private: a valid machine delegation permits one routine job within operator policy. A child cannot satisfy an explicitly human scope. Recheck on worker execution, positive publication and replay. Qualify on the real private target only after D4.
4. Core: use existing transition and grant consumers for routine grants. Preserve production, secret and security approval boundaries. Recheck at the point of use for direct and nested actions.
5. Measure existing and new paths with identical fixtures. Record median and tail latency, call count and parent refreshes separately from network and queue time.

## Baseline cost

On a local synthetic Factory fixture, OwnerRuntime.admit for local_test took 141.1 microseconds per call (median of five batches of 100 after activation). This includes a fresh V1 status check. Added V2 overhead and live-target latency remain unmeasured.
