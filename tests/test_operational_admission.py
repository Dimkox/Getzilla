"""Operational rows use the ordinary host gate, never legacy authority."""
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import json
import unittest
from unittest.mock import patch

from tests.test_approval_resources import github_project
from tests.test_operational_policy import ROOT_TASK, OperationalPolicyV2, OperationalRuleV2
from getzilla import operational_admission, state


class OperationalAdmissionTests(unittest.TestCase):
    def exercise(self, root):
        return state.has_valid_approval(root, "external-write", action="factory-product-transition", resource=ROOT_TASK)

    def test_exact_native_admission_rechecks_current_parent(self):
        with github_project() as root:
            parent = OperationalPolicyV2(
                2, "owner", 1, state.current_session(), "Dimkox/Getzilla", "claw",
                (OperationalRuleV2("external-write", "factory-product-transition", ROOT_TASK),),
                300, datetime.now(timezone.utc) + timedelta(hours=1), "revocation-1",
            )
            context = {"context_revision": 0, "digest": "a" * 64}
            with patch("getzilla.operational_admission.scope_gaps", return_value=[]), patch(
                "getzilla.operational_admission.context_binding", return_value=context,
            ), patch("getzilla.operational_admission.current_policy", return_value=parent) as read:
                grant = state.add_approval(
                    root, "external-write", "test exact operation", 1,
                    actions=["factory-product-transition"], resources=[ROOT_TASK], policy_id="owner",
                )
                self.assertEqual(state.approval_record_kind(grant), "operational")
                self.assertNotEqual(grant["authorization"], "delegated-local-grant")
                with self.assertRaises(ValueError):
                    state.approval_record_kind({key: value for key, value in grant.items() if key != "kind"})
                self.assertTrue(self.exercise(root))
                with patch("getzilla.operational_admission.datetime", wraps=datetime) as clock:
                    clock.now.return_value = datetime.fromisoformat(grant["expires_at"])
                    self.assertFalse(self.exercise(root), "grant expired during live checks")
                with patch("getzilla.human_gates.gate_block_reason", return_value="existing human gate"):
                    self.assertFalse(self.exercise(root))
                self.assertFalse(state.has_valid_approval(root, "external-write", action="factory-product-transition"))
                self.assertFalse(state.has_valid_approval(
                    root, "external-write", action="factory-product-transition", resource=ROOT_TASK[:-1] + "0",
                ))
                context["digest"] = "b" * 64
                self.assertFalse(self.exercise(root))
                context["digest"] = "a" * 64
                for replacement in (None, replace(parent, revision=2), replace(
                    parent, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
                )):
                    with self.subTest(replacement=replacement):
                        read.return_value = replacement
                        self.assertFalse(self.exercise(root))
                read.side_effect = OSError("operator read failed")
                self.assertFalse(self.exercise(root))

    def test_native_continuation_readback_under_task_lock_is_exact_and_read_only(self):
        from unittest.mock import Mock
        from getzilla.native_delivery_authority import NativeDeliveryAuthority

        resource="mcp__factory__native_continuation"
        key="a"*64
        with github_project() as root:
            parent=OperationalPolicyV2(
                2,"owner",1,state.current_session(),"Dimkox/Getzilla","claw",
                (OperationalRuleV2("external-write","external-write",resource),),
                300,datetime.now(timezone.utc)+timedelta(hours=1),"revocation-1",
            )
            with patch("getzilla.operational_admission.scope_gaps",return_value=[]), patch(
                "getzilla.operational_admission.context_binding",return_value={"context_revision":0,"digest":"a"*64},
            ), patch("getzilla.operational_admission.current_policy",return_value=parent) as read:
                state.add_approval(root,"external-write","Native delivery exact operation "+key,1,
                    actions=["external-write"],resources=[resource],policy_id="owner")
                runner=Mock()
                port=NativeDeliveryAuthority(runner)
                with state.task_transition(root):
                    # The actual same-process task lock is reentrant; no child
                    # process is needed to read the exact operational grant.
                    self.assertTrue(port.recheck(root,"owner",resource,key))
                    self.assertFalse(port.recheck(root,"other",resource,key))
                    self.assertFalse(port.recheck(root,"owner",resource,"b"*64))
                    self.assertTrue(state.has_valid_approval(root,"external-write",action="external-write",resource=resource))
                    read.return_value=None
                    self.assertFalse(port.recheck(root,"owner",resource,key))
                runner.run.assert_not_called()

    def test_operator_snapshot_requires_explicit_revocation_state(self):
        parent = asdict(OperationalPolicyV2(
            2, "owner", 1, "operator", "Dimkox/Getzilla", "claw",
            (OperationalRuleV2("external-write", "factory-product-transition", ROOT_TASK),),
            300, datetime.now(timezone.utc) + timedelta(hours=1), "revocation-1",
        ))
        parent["expires_at"] = parent["expires_at"].isoformat()
        with patch("getzilla.operational_admission._OPERATOR_ROOT") as custody, patch(
            "getzilla.operational_admission.read_package_file",
        ) as read:
            custody.lstat.return_value.st_uid = 0
            read.return_value = json.dumps({"policy": parent, "revoked": False}).encode()
            self.assertEqual(operational_admission.current_policy("owner").revision, 1)
            self.assertIsNone(operational_admission.current_policy("other"))
            read.return_value = json.dumps({"policy": parent, "revoked": True}).encode()
            self.assertIsNone(operational_admission.current_policy("owner"))
            for value in (b'{"revoked": false, "revoked": true}', b'{"revoked": 0}', b'{}'):
                read.return_value = value
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "unavailable"):
                    operational_admission.current_policy("owner")
            custody.lstat.return_value.st_uid = 1000
            read.reset_mock()
            with self.assertRaisesRegex(ValueError, "unavailable"):
                operational_admission.current_policy("owner")
            read.assert_not_called()
