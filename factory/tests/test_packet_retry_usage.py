"""Focused packet JSON retry attribution through the existing launcher fixture."""
from dataclasses import replace
import unittest

from factory.tests import test_launcher as fixtures
from getzilla_factory import launcher


class PacketRetryUsageTests(unittest.TestCase):
    def setUp(self):
        self.case = fixtures.ModelUsageTests("test_the_usage_proposal_comes_from_the_journal_of_the_proxy")
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()

    def test_packet_retry_records_both_token_counts_and_final_answer_model(self):
        self.case.profile = replace(self.case.profile, model=replace(self.case.profile.model, client_id=launcher.packet_client.CLIENT))
        first = dict(self.case.record(input_tokens=11, output_tokens=7), model="vendor/first:free")
        second = dict(self.case.record(input_tokens=5, output_tokens=3), model="vendor/second:free")
        dispatch = self.case.dispatch(journal_records=[first, second])
        dispatch(fixtures.EXECUTION, fixtures.PACKET, self.case.renew)
        self.assertIsNone(dispatch.last_error)
        payload = self.case.usage_commits()[0][2]["payload"]
        self.assertEqual((payload["input_tokens"], payload["output_tokens"]), (16, 10))
        completed = [call for call in self.case.service.method_calls
                     if call[0] == "commit_execution_proposal" and call[2]["event_type"] == "run.completed"]
        self.assertEqual(completed[-1][2]["payload"]["summary"], "local writer checks passed (model=vendor/second:free)")

    def test_packet_single_usage_record_keeps_model_attribution(self):
        self.case.profile = replace(self.case.profile, model=replace(self.case.profile.model, client_id=launcher.packet_client.CLIENT))
        dispatch = self.case.dispatch(journal_records=[dict(self.case.record(input_tokens=11, output_tokens=7), model="vendor/first:free")])
        dispatch(fixtures.EXECUTION, fixtures.PACKET, self.case.renew)
        self.assertIsNone(dispatch.last_error)
        completed = [call for call in self.case.service.method_calls
                     if call[0] == "commit_execution_proposal" and call[2]["event_type"] == "run.completed"]
        self.assertEqual(completed[-1][2]["payload"]["summary"], "local writer checks passed (model=vendor/first:free)")
