# T03 source inputs and adapter qualification

Story 1.7 · Refs #158, #152, #563 · Baseline fa0ada60

## Decision and ownership

Core owns the source snapshot consumed by requirements intake. Extend workflow_artifacts.py for source references and requirements_intake.py for mapping obligations to locators. Introduce product_sources.py for collection and adapter selection. Preserve the existing publication identity and recovery path in intake_publication.py. Do not create a second ledger.

#158 owns the link from source revision and locator to an obligation, contradiction or decision. #152 owns reconstruction of execution attempts, bounded telemetry, export and retention. Join the records by stable identifiers. Trace loss must not promote a partial read to complete. A retry of the exporter must not repeat extraction. Keep source bytes, restricted locators and credentials out of telemetry. Review the join using two tenants with different permissions and a revoked reader.

Reuse extraction controls from factory landing_intake.py, landing_media.py and landing_normalizer.py only behind compatibility tests. Keep the landing-specific product schema in Factory. The L5 scope includes drawings, audio, OCR, sites, mixed sources and previously unseen accessible formats.

## Proposed contracts

SourceAdapter.read(source_handle, *, capability_context) returns original reference, revision, extracted content, derived references, locators, read status and explicit gaps. Bind the capability to the actual resource and permitted reader. Source content has no execution authority.

collect_product_sources(inputs, adapters, *, previous_bundle=None) returns SourceBundleV2. Preserve source order, original goal and revision lineage. Distinguish unreadable, partial, complete and changed sources. A changed snapshot invalidates dependent mappings. Separate conflicting readings and retain their locators.

qualify_source_adapter(candidate, conformance_cases, live_probe) returns a decision recorded by the existing component/profile owner. Bind qualification to adapter version and capability scope. The candidate cannot approve itself. A successful fixture is one input to qualification.

## Test and delivery order

| Slice | Behavioral check in tests/test_product_sources.py | Acceptance |
| --- | --- | --- |
| Collection | Text, drawing and document express a shared requirement and an image-only obligation | Both obligations retain the relevant original locators |
| Failure | Partial read, inaccessible source, contradictory versions and embedded instructions | Explicit gaps or conflict; input cannot authorize an action |
| Replay | Restart after extraction; retry same revision; amend one site snapshot | Preserve goal and prior revision; no duplicate publication |
| Extension | Accessible novel format has no admitted adapter | Controller creates one implementation subtask; independent conformance and real read precede resume |
| Repair | Generated extractor passes a simple fixture but fails the original material | Reject qualification, bound retries, preserve the outstanding source |
| Compatibility | Existing landing documents, media and intake projections | Existing landing behavior and provenance remain valid |

For each slice, demonstrate the failing case before implementation and run tests/test_workflow_sources.py and tests/test_requirements_intake.py alongside it. Exercise actual OCR, vision or ASR only for inputs that require them. Record original and derived revisions, measured read latency, failure and retry outcomes. Qualify against the original material in an authorized environment before claiming real-target coverage.

Story 1.7 proposes interfaces and test criteria. Runtime delivery and real-adapter qualification belong to later stories.
