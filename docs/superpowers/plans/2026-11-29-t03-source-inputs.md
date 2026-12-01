# T03 source inputs and adapter qualification

Story 1.7 · Refs #158, #152, #563 · Original baseline fa0ada60

## Decision and ownership

Core owns the source snapshot consumed by requirements intake. Extend workflow_artifacts.py for source references and requirements_intake.py for mapping obligations to locators. Introduce product_sources.py for collection and adapter selection. Preserve the existing publication identity and recovery path in intake_publication.py. Do not create a second ledger.

Use the existing native publication_id and recover_intake path for publication and restart. Join source and requirement identities through current intake and the read-only trace_requirement projection. Preserve its authority:false, receipt_eligible:false and accepted:false semantics; product acceptance is a separate downstream observation. Adapter work and retries retain existing Factory task, event and command identities. Reuse command_results replay checks: an exact retry returns the stored result, while the same key with a different actor, action or request is rejected. An unknown external outcome remains unresolved until it is reconciled.

#158 owns the link from source revision and locator to an obligation, contradiction or decision. #152 owns reconstruction of execution attempts, bounded telemetry, export and retention. Join the records by stable identifiers. Trace loss must not promote a partial read to complete. A retry of the exporter must not repeat extraction. Keep source bytes, restricted locators and credentials out of telemetry. Review the join using two tenants with different permissions and a revoked reader.

Reuse extraction controls from factory landing_intake.py, landing_media.py and landing_normalizer.py only behind compatibility tests. Keep the landing-specific product schema in Factory. The L5 scope includes drawings, audio, OCR, sites, mixed sources and previously unseen accessible formats.

## Proposed contracts

The new types and interfaces in this section remain proposed. Reuse the [existing L5 contracts](../specs/2026-11-29-l5-contracts.md); this plan defines no second schema.

SourceAdapter.read(source_handle, *, capability_context) returns SourceReadResult with original_ref, extracted_content, derived_refs, locators, read_status and explicit gaps. Bind the capability to the actual resource and permitted reader. Source content has no execution authority.

original_ref and each entry in derived_refs use the proposed [SourceRefV2 contract](../specs/2026-11-29-l5-contracts.md#sourcerefv2--proposed). Preserve its source identity, revision, snapshot digest, media type, locators and permitted-use boundary. Each derived reference retains the exact original source revision; extracted content does not replace the original. A missing lineage binding or a digest mismatch leaves an explicit gap and invalidates dependent mappings until the source is read and mapped again.

collect_product_sources(inputs, adapters, *, previous_bundle=None) returns SourceBundleV2. Preserve source order, original goal and revision lineage. Distinguish unreadable, partial, complete and changed sources. A changed snapshot invalidates dependent mappings. Separate conflicting readings and retain their locators.

qualify_source_adapter(candidate, conformance_cases, live_probe) returns AdapterQualification recorded by the existing component/profile owner. Retain independent real positive and material-negative probe outcomes for the exact adapter version and capability scope. The candidate cannot approve itself; a successful fixture is one input to qualification. Qualification does not expand parent authority. A later mission may reuse that qualified version within its retained scope and current access; a changed version or capability cannot inherit the old qualification.

## Test and delivery order

| Slice | Behavioral check in tests/test_product_sources.py | Acceptance |
| --- | --- | --- |
| Collection | Text, drawing and document express a shared requirement and an image-only obligation | Both obligations retain the relevant original locators |
| Failure | Partial read, inaccessible source, contradictory versions, mismatched snapshot digest or original-revision link, and embedded instructions | Explicit gaps or conflict; dependent mappings cannot remain current; input cannot authorize an action |
| Replay | Restart after extraction; retry same revision; amend one site snapshot | Preserve goal and prior revision; reuse native and Factory operation identities with no duplicate publication |
| Extension | Independently record that an accessible documented format has no admitted adapter at mission start; create the missing adapter and run real positive and material-negative probes | Retain independent qualification for the exact version and capability; resume the original mission with its source obligations intact |
| Repair | Generated extractor passes a simple fixture but fails the original material or a material-negative probe | Reject qualification, bound retries and preserve the outstanding source |
| Reuse | A subsequent mission encounters the same capability; separately exercise a changed adapter version or capability scope | Reuse the retained qualified capability with current access; do not rebuild it or duplicate tasks/publication; changed qualification bindings require new qualification |
| Compatibility | Existing landing documents, media and intake projections | Existing landing behavior and provenance remain valid |

For each slice, demonstrate the failing case before implementation and run tests/test_workflow_sources.py and tests/test_requirements_intake.py alongside it. Exercise actual OCR, vision or ASR only for inputs that require them. Record original and derived revisions, measured read latency, failure and retry outcomes. Qualify against the original material in an authorized environment before claiming real-target coverage.

The planned [FR-37](https://github.com/Dimkox/Getzilla/issues/563#issuecomment-7243998684) and [A25 evidence](https://github.com/Dimkox/Getzilla/issues/563#issuecomment-7244002430) continues beyond successful extraction. Retain the initial absence observation, independent confirmation that the documented input is accessible, the qualified adapter version and capability, the original requirement set, and the downstream product-acceptance result on the actual target. T07 and T16 evaluate that original product through the proposed [ProductAcceptanceV1 contract](../specs/2026-11-29-l5-contracts.md#productacceptancev1--proposed). Record the next mission's reuse of the qualified capability.

Story 1.7 delivers proposed interfaces and test criteria. Runtime implementation and real-adapter or product acceptance belong to later stories. T03 implementation retains its T01 dependency; this documentation follow-up does not start that implementation or claim those acceptance results.
