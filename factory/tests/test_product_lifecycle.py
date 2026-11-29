"""T02 projections over confirmed Factory events. All observations are fixtures."""
import unittest

from getzilla_factory import state


class ProductLifecycleTests(unittest.TestCase):
    def project(self, *events, legacy="inbox"):
        reducer = getattr(state, "project_product_lifecycle", None)
        self.assertIsNotNone(reducer, "Factory has no product lifecycle projection")
        return reducer("root", "intent-1", "target-1", 10, events, legacy_state=legacy)

    def event(self, kind, revision=0, **fields):
        return dict(kind=kind, expected_revision=revision, key=f"event-{revision}",
                    root="root", intent="intent-1", target="target-1", **fields)

    def acceptance(self):
        return self.event("acceptance", release="v1", acceptance_ref="proof-1")

    def observation(self):
        return self.event("target_observed", 1, release="v1", observation_ref="probe-1",
                          checks_passed=True)

    def test_v1_ready_for_human_is_not_product_ready(self):
        self.assertEqual(self.project(legacy="ready_for_human")["phase"], "received")

    def test_ready_requires_current_acceptance_and_target(self):
        self.assertNotEqual(self.project(self.acceptance())["phase"], "ready")
        self.assertEqual(self.project(self.acceptance(), self.observation())["phase"], "ready")
        for field in ("intent", "target", "release"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.project(self.acceptance(), self.observation() | {field: "stale"})

    def test_replay_has_one_transition(self):
        event = self.event("child_usage", child="task-2", cost=2)
        self.assertEqual(self.project(event, event), self.project(event))
        with self.assertRaises(ValueError):
            self.project(event, event | {"cost": 3})

    def test_conflicting_revision_is_rejected(self):
        with self.assertRaises(ValueError):
            self.project(self.event("child_usage", 1, child="task-2", cost=2))

    def test_root_budget_survives_child_run(self):
        first = self.event("child_usage", child="task-2", cost=6)
        self.assertEqual(self.project(first)["remaining_budget"], 4)
        with self.assertRaises(ValueError):
            self.project(first, self.event("child_usage", 1, child="task-3", cost=5))

    def test_ready_becomes_degraded_on_product_failure(self):
        result = self.project(self.acceptance(), self.observation(),
                              self.event("product_failure", 2, release="v1", observation_ref="probe-2"))
        self.assertNotEqual(result["phase"], "ready")
        self.assertEqual(result["operational_health"], "degraded")
        self.assertEqual(result["last_accepted_release"], "v1")

    def test_malformed_events_are_rejected_even_when_the_key_matches(self):
        event = self.event("child_usage", child="task-2", cost=1)
        for fields in ({"expected_revision": False}, {"cost": True}, {"unknown": 1}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.project(event, event | fields)
        with self.assertRaises(ValueError):
            self.project(self.acceptance() | {"acceptance_ref": ["proof-1"]})

    def test_recovery_requires_fresh_acceptance_and_observation(self):
        history = (self.acceptance(), self.observation(),
                   self.event("product_failure", 2, release="v1", observation_ref="probe-2"))
        acceptance = self.event("acceptance", 3, release="v1", acceptance_ref="proof-2")
        observation = self.event("target_observed", 4, release="v1", observation_ref="probe-3",
                                 checks_passed=True)
        with self.assertRaises(ValueError):
            self.project(*history, acceptance | {"acceptance_ref": "proof-1"})
        with self.assertRaises(ValueError):
            self.project(*history, acceptance, observation | {"observation_ref": "probe-1"})
        result = self.project(*history, acceptance, observation)
        self.assertEqual((result["phase"], result["operational_health"]), ("ready", "healthy"))

    def test_failure_of_active_release_preserves_pending_new_release(self):
        acceptance = self.event("acceptance", 2, release="v2", acceptance_ref="proof-2")
        failure = self.event("product_failure", 3, release="v1", observation_ref="probe-2")
        observation = self.event("target_observed", 4, release="v2", observation_ref="probe-3",
                                 checks_passed=True)
        history = (self.acceptance(), self.observation(), acceptance, failure)
        degraded = self.project(*history)
        self.assertEqual(degraded["active_release"], "v1")
        self.assertEqual(degraded["last_accepted_release"], "v1")
        self.assertEqual(degraded["operational_health"], "degraded")
        recovered = self.project(*history, observation)
        self.assertEqual(recovered["active_release"], "v2")
        self.assertEqual(recovered["phase"], "ready")
