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
