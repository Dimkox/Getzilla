from contextlib import redirect_stdout
from io import StringIO
import json
from unittest import TestCase, mock
from uuid import uuid4

import httpx

from getzilla_factory import cli


class AcceptNodeRetryTests(TestCase):
    def test_exact_retries_reuse_keys_and_new_acceptances_use_new_keys(self):
        task_id = str(uuid4())
        first_run = str(uuid4())
        second_run = str(uuid4())
        results = []
        writes = []

        def respond(request):
            if request.method == "GET":
                return httpx.Response(200, json=results)
            body = json.loads(request.content)
            writes.append((request.headers["Idempotency-Key"], body))
            if request.url.path == "/v1/semantic/subjects":
                return httpx.Response(200, json={"subject_digest": "1" * 64})
            if request.url.path.endswith("/assignments"):
                return httpx.Response(200, json={"assignment_digest": "2" * 64})
            if request.url.path.endswith("/evidence"):
                return httpx.Response(200, json={})
            has_proven = writes[-2][1]["coverage"]["entries"][0]["status"] == "proven"
            return httpx.Response(200, json={"verdict_digest": "3" * 64,
                                             "verdict": {"decision": "pass" if has_proven else "repair"}})

        command = ["accept-node", task_id, "--note-file", "note.txt", "--validator-id", "human-validator",
                   "--coordinator-token-file", "c", "--validator-token-file", "v", "--adjudicator-token-file", "a"]

        def accept(decision):
            writes.clear()
            with redirect_stdout(StringIO()) as output:
                status = cli.main([*command, "--decision", decision])
            return status, json.loads(output.getvalue()), tuple(writes)

        with (mock.patch.object(cli, "read_token_file", return_value="test-token"),
              mock.patch.object(cli.Path, "read_text", return_value="Reviewed."),
              mock.patch.object(cli.httpx, "HTTPTransport", return_value=httpx.MockTransport(respond))):
            results.append({"run_id": first_run, "fence": 1, "terminal_stage": "completed",
                            "workspace_result_digest": "a" * 64, "acceptance_ids": ["AC-001"]})
            first = accept("fail")
            self.assertEqual(accept("fail"), first)
            corrected = accept("pass")
            results.append({**results[0], "run_id": second_run, "fence": 2, "workspace_result_digest": "b" * 64})
            second = accept("pass")
            self.assertEqual(accept("pass"), second)

        self.assertEqual((first[0], corrected[0], second[0]), (1, 0, 0))
        self.assertEqual((first[1]["run_id"], second[1]["run_id"]), (first_run, second_run))
        all_keys = {key for acceptance in (first, corrected, second) for key, _ in acceptance[2]}
        self.assertEqual(len(all_keys), 12)
