import hashlib
import unittest

from getzilla_factory import product_intake
from getzilla_factory.contracts import ContractError


class ProductIntakeTests(unittest.TestCase):
    def setUp(self):
        content = (
            "Shoppers need a quick price check.\r\n"
            "Show the total before checkout.\r\n"
            "Use the same currency throughout.\r\n"
            "Never charge the shopper.\r\n"
            "A compact layout could work.\r\n"
        )
        self.document = {
            "id": "requirements",
            "version": "rev-2",
            "content": content,
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        }
        self.bundle = {
            "goal": "let shoppers see what they'll pay",
            "documents": [self.document],
            "facts": [
                {"id": fact_id, "document_id": "requirements", "locator": f"L{line}"}
                for line, fact_id in enumerate(
                    ("FACT-04", "AC-007", "INV-002", "FORBID-009", "FACT-05"), start=1
                )
            ],
        }
        self.context = {
            "outcome": "Shoppers can check their order total.",
            "users": ["Shopper"],
            "scenarios": [{"id": "SCN-01", "statement": "Check the total before checkout."}],
            "delivery_target": "shop-preview",
            "assumptions": [{
                "id": "ASM-01",
                "statement": "Start with a compact layout.",
                "fact_id": "FACT-05",
                "reversal": "Switch to the expanded layout.",
            }],
        }

    def normalize(self):
        self.assertTrue(hasattr(product_intake, "normalize_product_intent"), "normalizer missing")
        return product_intake.normalize_product_intent(self.bundle, self.context).to_dict()

    def test_normalizes_goal_and_preserves_every_hard_requirement(self):
        intent = self.normalize()
        self.assertEqual(self.bundle["goal"], intent["goal"])
        for field in ("outcome", "users", "scenarios", "delivery_target"):
            self.assertEqual(self.context[field], intent[field])
        for group, requirement_id, line in (
            ("acceptance_criteria", "AC-007", 2),
            ("invariants", "INV-002", 3),
            ("forbidden_outcomes", "FORBID-009", 4),
        ):
            self.assertEqual([requirement_id], [row["id"] for row in intent[group]])
            self.assertEqual(self.document["content"].splitlines()[line - 1], intent[group][0]["statement"])

    def test_carries_exact_document_revision_digest_and_locator(self):
        fact = self.normalize()["facts"][0]
        self.assertEqual("Shoppers need a quick price check.", fact["statement"])
        self.assertEqual(
            {"document_id": "requirements", "version": "rev-2", "sha256": self.document["sha256"],
             "locator": "L1"},
            fact["source"],
        )

    def test_copies_assumptions_with_a_reversal_and_fact_reference(self):
        intent = self.normalize()
        self.assertEqual(self.context["assumptions"], intent["assumptions"])
        self.assertEqual([], intent["owner_decisions"])
        self.assertTrue(any(fact["id"] == "FACT-05" for fact in intent["facts"]))

    def test_rejects_an_assumption_cast_as_an_owner_decision(self):
        self.context["assumptions"][0]["owner_decision"] = True
        with self.assertRaises(ContractError):
            self.normalize()

    def test_rejects_owner_decisions_from_fixture_context(self):
        self.context["owner_decisions"] = self.context["assumptions"]
        with self.assertRaises(ContractError):
            self.normalize()

    def test_rejects_a_source_document_with_changed_bytes(self):
        self.document["content"] = self.document["content"].replace("\r\n", "\n")
        with self.assertRaisesRegex(ContractError, "source_digest_mismatch"):
            self.normalize()

    def test_rejects_a_locator_outside_the_document(self):
        self.bundle["facts"][0]["locator"] = "L100"
        with self.assertRaisesRegex(ContractError, "invalid_fact_locator"):
            self.normalize()

    def test_rejects_a_duplicate_hard_id(self):
        self.bundle["facts"].append({**self.bundle["facts"][1], "locator": "L1"})
        with self.assertRaisesRegex(ContractError, "duplicate_fact"):
            self.normalize()

    def test_rejects_an_assumption_with_no_bound_source_fact(self):
        self.context["assumptions"][0]["fact_id"] = "FACT-99"
        with self.assertRaisesRegex(ContractError, "unknown_assumption_fact"):
            self.normalize()

    def test_revision_cannot_drop_a_previous_hard_requirement(self):
        previous = product_intake.normalize_product_intent(self.bundle, self.context)
        self.bundle["facts"] = [row for row in self.bundle["facts"] if row["id"] != "INV-002"]
        with self.assertRaisesRegex(ContractError, "missing_hard_requirement: INV-002"):
            product_intake.normalize_product_intent(self.bundle, self.context, previous=previous)

    def test_normalized_snapshot_is_isolated_from_input_and_export_mutation(self):
        intent = product_intake.normalize_product_intent(self.bundle, self.context)
        self.context["users"].clear()
        exported = intent.to_dict()
        exported["facts"].clear()
        self.assertEqual(["Shopper"], intent.to_dict()["users"])
        self.assertEqual(5, len(intent.to_dict()["facts"]))

    def test_revision_cannot_reuse_a_hard_id_for_an_unrelated_source_fact(self):
        previous = product_intake.normalize_product_intent(self.bundle, self.context)
        self.bundle["facts"][1]["locator"] = "L5"
        with self.assertRaisesRegex(ContractError, "missing_hard_requirement: AC-007"):
            product_intake.normalize_product_intent(self.bundle, self.context, previous=previous)

    def test_new_source_version_does_not_authorize_replacing_a_hard_requirement(self):
        previous = product_intake.normalize_product_intent(self.bundle, self.context)
        content = self.document["content"].replace("Show the total before checkout.", "Show a confirmation after payment.")
        self.document.update(version="rev-3", content=content, sha256=hashlib.sha256(content.encode()).hexdigest())
        with self.assertRaisesRegex(ContractError, "missing_hard_requirement: AC-007"):
            product_intake.normalize_product_intent(self.bundle, self.context, previous=previous)

    def test_assumption_cannot_override_a_hard_requirement(self):
        self.context["assumptions"][0]["fact_id"] = "FORBID-009"
        with self.assertRaisesRegex(ContractError, "assumption_on_hard_requirement"):
            self.normalize()

    def test_requires_located_sources_and_a_delivery_audience(self):
        for target, key in (
            (self.bundle, "documents"),
            (self.bundle, "facts"),
            (self.context, "users"),
            (self.context, "scenarios"),
        ):
            with self.subTest(field=key):
                original = target[key]
                target[key] = []
                try:
                    with self.assertRaisesRegex(ContractError, f"invalid_intake_items: {key}"):
                        self.normalize()
                finally:
                    target[key] = original

    def test_independent_inventory_accepts_exact_facts_in_any_order(self):
        intent = product_intake.normalize_product_intent(self.bundle, self.context)
        observed = [
            {"id": "requirements", "version": "rev-2", "content": self.document["content"],
             "sha256": self.document["sha256"]},
        ]
        observations = [
            {"id": fact_id, "document_id": "requirements", "locator": f"L{line}"}
            for line, fact_id in ((5, "FACT-05"), (4, "FORBID-009"), (3, "INV-002"),
                                  (2, "AC-007"), (1, "FACT-04"))
        ]
        product_intake.verify_source_inventory(intent, observed, observations)

    def test_independent_inventory_rejects_missing_fact_on_first_extraction(self):
        observed_facts = [fact.copy() for fact in self.bundle["facts"]]
        self.bundle["facts"].pop(3)
        intent = product_intake.normalize_product_intent(self.bundle, self.context)
        with self.assertRaisesRegex(ContractError, "source_inventory_mismatch: FORBID-009"):
            product_intake.verify_source_inventory(intent, [self.document], observed_facts)

    def test_independent_inventory_rejects_same_id_from_a_different_line(self):
        observed_facts = [fact.copy() for fact in self.bundle["facts"]]
        self.bundle["facts"][1]["locator"] = "L3"
        intent = product_intake.normalize_product_intent(self.bundle, self.context)
        with self.assertRaisesRegex(ContractError, "source_inventory_mismatch: AC-007"):
            product_intake.verify_source_inventory(intent, [self.document], observed_facts)

    def test_independent_inventory_rejects_stale_document_even_with_same_text(self):
        intent = product_intake.normalize_product_intent(self.bundle, self.context)
        observed = [{**self.document, "version": "rev-3"}]
        with self.assertRaisesRegex(ContractError, "source_inventory_documents_mismatch"):
            product_intake.verify_source_inventory(intent, observed, self.bundle["facts"])

    def test_native_record_uses_verified_text_and_rejects_dropped_projection(self):
        intent = product_intake.normalize_product_intent(self.bundle, self.context)
        path = ".getzilla/runtime/changes/test/requirements.md"
        source = {
            "id": "source-ac", "uri": "native:" + path, "version": self.document["version"],
            "sha256": self.document["sha256"],
            "locator": {"kind": "lines", "path": path, "start": 2, "end": 2},
        }
        requirement = {
            "id": "REQ-001", "source_id": "source-ac", "criterion_ids": ["AC-007"],
            "facts": [{"subject": "total", "scope": "checkout", "facet": "visibility",
                       "operator": "requires", "value": "visible", "unit": None}],
            "owner_ref": None,
        }
        snapshot = {
            "sources": [source, *[
                {**source, "id": label, "locator": {**source["locator"], "start": line, "end": line}}
                for label, line in (("source-inv", 3), ("source-forbid", 4))
            ]],
            "requirements": [requirement, *[
                {**requirement, "id": req_id, "source_id": label, "criterion_ids": []}
                for req_id, label in (("REQ-002", "source-inv"), ("REQ-003", "source-forbid"))
            ]],
            "spec": {
                group: [{"id": row["id"], "statement": row["statement"]} for row in intent.to_dict()[group]]
                for group in ("acceptance_criteria", "invariants", "forbidden_outcomes")
            },
        }
        from copy import deepcopy
        observed_requirements = deepcopy(snapshot["requirements"])
        observed_hard_bindings = {"AC-007": "REQ-001", "INV-002": "REQ-002", "FORBID-009": "REQ-003"}
        request = product_intake.verified_native_intake_request(
            intent, [self.document], self.bundle["facts"], snapshot, observed_requirements=observed_requirements,
                observed_hard_bindings=observed_hard_bindings, path=path, event_id="record-1",
        )
        self.assertEqual(request["requirements"], self.document["content"])
        self.assertEqual(request["event"], {"kind": "record", "id": "record-1"})
        requirement["facts"][0]["value"] = "hidden"
        with self.assertRaisesRegex(ContractError, "native_structured_requirements_mismatch"):
            product_intake.verified_native_intake_request(
                intent, [self.document], self.bundle["facts"], snapshot,
                observed_requirements=observed_requirements,
                observed_hard_bindings=observed_hard_bindings, path=path, event_id="record-1",
            )
        requirement["facts"][0]["value"] = "visible"
        requirement["owner_ref"] = "unreviewed-owner-reference"
        with self.assertRaisesRegex(ContractError, "native_structured_requirements_mismatch"):
            product_intake.verified_native_intake_request(
                intent, [self.document], self.bundle["facts"], snapshot,
                observed_requirements=observed_requirements,
                observed_hard_bindings=observed_hard_bindings, path=path, event_id="record-1",
            )
        requirement["owner_ref"] = None
        snapshot["sources"][0]["locator"]["end"] = 3
        self.assertEqual(request["snapshot"]["sources"][0]["locator"]["end"], 2)
        with self.assertRaisesRegex(ContractError, "native_hard_requirement_source_mismatch: AC-007"):
            product_intake.verified_native_intake_request(
                intent, [self.document], self.bundle["facts"], snapshot, observed_requirements=observed_requirements,
                observed_hard_bindings=observed_hard_bindings, path=path, event_id="record-1",
            )
        snapshot["sources"][0]["locator"]["end"] = 2
        snapshot["sources"][2]["locator"]["start"] = 3
        with self.assertRaisesRegex(ContractError, "native_hard_requirement_source_mismatch: FORBID-009"):
            product_intake.verified_native_intake_request(
                intent, [self.document], self.bundle["facts"], snapshot,
                observed_requirements=observed_requirements,
                observed_hard_bindings=observed_hard_bindings, path=path, event_id="record-1",
            )
        snapshot["sources"][2]["locator"]["start"] = 4
        extra = {**requirement, "id": "REQ-004", "source_id": "source-inv"}
        snapshot["requirements"].append(extra)
        observed_requirements.append(deepcopy(extra))
        with self.assertRaisesRegex(ContractError, "native_hard_requirement_source_mismatch: AC-007"):
            product_intake.verified_native_intake_request(
                intent, [self.document], self.bundle["facts"], snapshot, observed_requirements=observed_requirements,
                observed_hard_bindings=observed_hard_bindings, path=path, event_id="record-1",
            )
        snapshot["spec"]["forbidden_outcomes"].clear()
        with self.assertRaisesRegex(ContractError, "native_requirement_projection_mismatch"):
            product_intake.verified_native_intake_request(
                intent, [self.document], self.bundle["facts"], snapshot, observed_requirements=observed_requirements,
                observed_hard_bindings=observed_hard_bindings, path=path, event_id="record-1",
            )

    def test_late_source_addition_preserves_previous_requirement_and_updates_affected_scenario(self):
        checkout = {"id": "SCN-01", "statement": "Check the total before checkout.", "criterion_ids": ["AC-007"]}
        receipt = {"id": "SCN-02", "statement": "Check the displayed receipt total.", "criterion_ids": ["AC-007"]}
        self.context["scenarios"] = [checkout, receipt]
        original = product_intake.normalize_product_intent(self.bundle, self.context)
        content = "Show the same total on the receipt.\n"
        self.bundle["documents"].append({
            "id": "receipt-addon", "version": "rev-1", "content": content,
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        })
        self.bundle["facts"].append({"id": "AC-008", "document_id": "receipt-addon", "locator": "L1"})
        receipt["criterion_ids"] = ["AC-007", "AC-008"]
        revised = product_intake.normalize_product_intent(self.bundle, self.context, previous=original)
        before, after = original.to_dict(), revised.to_dict()
        self.assertEqual(after["acceptance_criteria"][0], before["acceptance_criteria"][0])
        self.assertEqual(after["scenarios"][0], before["scenarios"][0])
        self.assertEqual(after["scenarios"][1]["criterion_ids"], ["AC-007", "AC-008"])
        self.assertEqual(after["acceptance_criteria"][1]["source"]["document_id"], "receipt-addon")

    def test_scenario_rejects_duplicate_or_unknown_criterion(self):
        for ids in (["AC-007", "AC-007"], ["AC-999"]):
            with self.subTest(ids=ids):
                self.context["scenarios"][0]["criterion_ids"] = ids
                with self.assertRaisesRegex(ContractError, "invalid_scenario_criteria: SCN-01"):
                    self.normalize()

    def test_native_publisher_is_not_called_after_independent_inventory_mismatch(self):
        from pathlib import Path
        from unittest.mock import Mock

        intent = product_intake.normalize_product_intent(self.bundle, self.context)
        observer = Mock(return_value={
            "documents": [self.document],
            "facts": [row for row in self.bundle["facts"] if row["id"] != "FORBID-009"],
            "requirements": [],
            "hard_bindings": {},
        })
        publisher = Mock()
        root = Path("fixture")
        with self.assertRaisesRegex(ContractError, "source_inventory_mismatch: FORBID-009"):
            product_intake.publish_product_intake(
                root, intent, {}, observe_sources=observer, native_publish=publisher,
                expected_cut=None, expected_state="0" * 64, path="requirements.md", event_id="record",
            )
        observer.assert_called_once_with(root)
        publisher.assert_not_called()
