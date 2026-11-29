"""T01 baseline contract for the effective private policy identity."""
from copy import deepcopy
import unittest

from _support import policy_data
from adaptive_trust_ci.policy import Policy


class PrivatePolicyIdentityTests(unittest.TestCase):
    def setUp(self):
        human = policy_data()
        routine = deepcopy(human)
        routine["approval_rules"][0]["authority_source"] = "operator-standing-delegation-v2"
        self.human_policy = Policy.from_dict(human)
        self.routine_policy = Policy.from_dict(routine)

    @unittest.expectedFailure
    def test_machine_delegation_changes_effective_policy_identity(self):
        self.assertNotEqual(
            self.human_policy.digest,
            self.routine_policy.digest,
            "Private jobs must distinguish a machine-delegated rule from the historical human rule",
        )


if __name__ == "__main__":
    unittest.main()
