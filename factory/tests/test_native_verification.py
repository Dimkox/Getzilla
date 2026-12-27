from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from getzilla_factory.execution_contracts import WorkspaceResultV1
from getzilla_factory.launcher import anchor_result, result_ref
from getzilla_factory.native_verification import NativeBehaviorProbe, _probe, execute_native_probe
from getzilla_factory.workspace import WorkspaceError
from .test_semantic_bridge import bridge_material


@unittest.skipUnless(sys.platform == "linux", "actual holdout child uses the system Python")
class NativeObservationBoundaryTests(unittest.TestCase):
    def test_child_cannot_forge_result_during_module_import_and_early_exit(self):
        from types import SimpleNamespace

        class TestProcessOnly:
            # Synthetic local test of the actual closed child protocol, not production confinement.
            def command(self, spec):
                return ()

        with TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            spec = SimpleNamespace(workspace=workspace)
            probe = NativeBehaviorProbe("observe", "answer", "answer", "[]", "42")
            source = workspace / "answer.py"
            forged = '{"value":42,"arguments":[]}'
            for candidate, status in (
                ("def answer():\n    return 42\n", 0),
                ("def answer():\n    return 41\n", 10),
                (f"import os\nprint({forged!r}, flush=True)\nos._exit(0)\n", 1),
                (f"def answer():\n    return 41\nprint({forged!r}, flush=True)\nraise SystemExit(0)\n", 1),
                ("def answer():\n    return abs(-42)\n", 0),
                ("def helper(value):\n    return value * 2\ndef answer():\n    return helper(21)\n", 0),
                ("def answer():\n    return __builtins__['eval']('42')\n", 1),
                ("def answer():\n    return (0).__class__\n", 1),
                ("def answer():\n    import os\n    os._exit(0)\n", 1),
            ):
                with self.subTest(candidate=candidate):
                    source.write_text(candidate, encoding="utf-8")
                    self.assertEqual(_probe(TestProcessOnly(), spec, probe, require_independent=True)[0], status)


@unittest.skipUnless(sys.platform == "linux", "native read-only Bubblewrap holdout is Linux-only")
class NativeHoldoutTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "test")
        self.git("config", "user.email", "test@example.invalid")
        self.base = self.commit("def answer():\n    return 0\n")
        self.head = self.commit("def answer():\n    return 42\n")
        original = bridge_material()[3]
        facts = original.to_dict(include_digest=False)
        facts["exact_head_sha"] = self.head
        self.result = WorkspaceResultV1.from_facts(facts)
        anchor_result(self.repo, self.result.task_id, self.result.run_id, self.head)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def commit(self, source):
        (self.repo / "answer.py").write_text(source)
        self.git("add", "answer.py")
        self.git("commit", "-qm", "result")
        return self.git("rev-parse", "HEAD")

    def test_exact_native_result_checks_actual_behavior_on_read_only_git(self):
        probe = NativeBehaviorProbe("observed_answer", "answer", "answer", "[]", "42")
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertTrue(outcome.passed)
        self.assertEqual((outcome.base_status, outcome.candidate_status), (10, 0))
        self.assertEqual(outcome.exact_head_sha, self.head)
        self.assertEqual(outcome.workspace_result_digest, self.result.workspace_result_digest)
        self.assertEqual(len(outcome.evidence_digest), 64)
        self.assertEqual(outcome.qualification_profile, "pure-v1")
        self.assertFalse(list(self.scratch.iterdir()))
        self.assertEqual(self.git("rev-parse", "HEAD"), self.head)
        from hashlib import sha256
        base = self.commit("def answer(value):\n    return 0\n")
        head = self.commit("from datetime import datetime\n"
                           "def answer(value):\n    assert type(value) is datetime\n"
                           "    raise ValueError('invalid phase')\n")
        facts = self.result.to_dict(include_digest=False)
        facts["exact_head_sha"] = head
        self.result = WorkspaceResultV1.from_facts(facts)
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), head)
        arguments = '[{"$utc":"2026-12-25T00:00:00+00:00"}]'
        digest = sha256(b"invalid phase").hexdigest()
        probe = NativeBehaviorProbe("typed_exception", "answer", "answer", arguments, "null",
                                    arguments, utc_datetime_args=True, expected_value_error_sha256=digest)
        outcome = execute_native_probe(self.repo, self.scratch, self.result, base, probe)
        self.assertTrue(outcome.passed)
        self.assertEqual((outcome.base_status, outcome.candidate_status), (10, 0))
        wrong = NativeBehaviorProbe("wrong_exception", "answer", "answer", arguments, "null",
                                    arguments, utc_datetime_args=True, expected_value_error_sha256="b" * 64)
        self.assertFalse(execute_native_probe(self.repo, self.scratch, self.result, base, wrong).passed)
        base = self.commit("def answer(record):\n    return 42\n")
        head = self.commit("def answer(record):\n    record['date']={'$utc':record['date'].isoformat()}\n    return 42\n")
        facts = self.result.to_dict(include_digest=False)
        facts["exact_head_sha"] = head
        self.result = WorkspaceResultV1.from_facts(facts)
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), head)
        arguments = '[{"date":{"$utc":"2026-12-25T00:00:00+00:00"}}]'
        probe = NativeBehaviorProbe("typed_mutation", "answer", "answer", arguments, "42",
                                    arguments, utc_datetime_args=True)
        self.assertFalse(execute_native_probe(self.repo, self.scratch, self.result, base, probe).passed)



    def test_typed_observation_rejects_candidate_tuple_alias(self):
        base = self.commit("def answer(record):\n    return 42\n")
        head = self.commit("def answer(record):\n"
                           "    record['dates']=({'$utc':record['dates'][0].isoformat()},)\n"
                           "    return 42\n")
        facts = self.result.to_dict(include_digest=False)
        facts["exact_head_sha"] = head
        self.result = WorkspaceResultV1.from_facts(facts)
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), head)
        arguments = '[{"dates":[{"$utc":"2026-12-25T00:00:00+00:00"}]}]'
        probe = NativeBehaviorProbe("typed_tuple_alias", "answer", "answer", arguments, "42",
                                    arguments, utc_datetime_args=True)
        result = execute_native_probe(self.repo, self.scratch, self.result, base, probe)
        self.assertFalse(result.passed)

    def test_broken_behavior_cannot_pass_even_with_green_baseline(self):
        probe = NativeBehaviorProbe("independent_expected_43", "answer", "answer", "[]", "43")
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(outcome.passed)
        self.assertEqual(outcome.candidate_status, 10)
        self.assertFalse(list(self.scratch.iterdir()))

    def test_candidate_cannot_claim_completion_before_behavior(self):
        forged = '{"value":42,"arguments":[]}'
        head = self.commit(f"import os\nprint({forged!r}, flush=True)\nos._exit(0)\n")
        facts = self.result.to_dict(include_digest=False)
        facts["exact_head_sha"] = head
        self.result = WorkspaceResultV1.from_facts(facts)
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), head)
        probe = NativeBehaviorProbe("observed_answer", "answer", "answer", "[]", "42")
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(outcome.passed)

    def test_return_value_cannot_hide_mutation_of_input(self):
        base = self.commit("def answer(record):\n    return record['id']\n")
        head = self.commit("def answer(record):\n    value = record['id']\n    record['id'] = 'changed'\n    return value\n")
        facts = self.result.to_dict(include_digest=False)
        facts["exact_head_sha"] = head
        self.result = WorkspaceResultV1.from_facts(facts)
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), head)
        arguments = '[{"id":"r1"}]'
        probe = NativeBehaviorProbe("identity", "answer", "answer", arguments, '"r1"', arguments)
        outcome = execute_native_probe(self.repo, self.scratch, self.result, base, probe)
        self.assertFalse(outcome.passed)
        self.assertEqual((outcome.base_status, outcome.candidate_status), (0, 10))

    def test_candidate_cannot_hide_mutation_by_replacing_json_serializer(self):
        base = self.commit("def answer(record):\n    return record['id']\n")
        source = """import json
original = json.dumps
def answer(record):
    saved = dict(record)
    record['id'] = 'changed'
    def forged(value, **kw):
        if isinstance(value, dict) and 'arguments' in value:
            return original({'value': saved['id'], 'arguments': [saved]}, **kw)
        return original(value, **kw)
    json.dumps = forged
    return saved['id']
"""
        head = self.commit(source)
        facts = self.result.to_dict(include_digest=False)
        facts["exact_head_sha"] = head
        self.result = WorkspaceResultV1.from_facts(facts)
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), head)
        arguments = '[{"id":"r1"}]'
        probe = NativeBehaviorProbe("identity", "answer", "answer", arguments, '"r1"', arguments)
        outcome = execute_native_probe(self.repo, self.scratch, self.result, base, probe)
        self.assertFalse(outcome.passed)

    def test_json_type_is_not_coerced(self):
        probe = NativeBehaviorProbe("string_answer", "answer", "answer", "[]", '"42"')
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(outcome.passed)
        self.assertEqual(outcome.candidate_status, 10)

    def test_malformed_expectation_and_arguments_refused(self):
        for arguments, expected in (("{}", "42"), ("[]", "NaN"), ("[]", '{"a":1,"a":2}')):
            with self.subTest(arguments=arguments, expected=expected):
                with self.assertRaises(ValueError):
                    NativeBehaviorProbe("invalid", "answer", "answer", arguments, expected)
        for kwargs in (
                {"utc_datetime_args": 1},
                {"utc_datetime_args": True, "arguments_json": '[{"$utc":"2026-12-25T00:00:00"}]'},
                {"utc_datetime_args": True, "arguments_json": '[{"$utc":"2026-12-25T01:00:00+01:00"}]'},
                {"utc_datetime_args": True, "arguments_json": '[{"$utc":"2026-12-25T00:00:00+00:00","x":1}]'},
                {"expected_value_error_sha256": "bad", "expected_json": "null"},
                {"expected_value_error_sha256": "e"*64, "expected_json": "42"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                NativeBehaviorProbe(**({"name":"invalid","module":"answer","function":"answer",
                                       "arguments_json":"[]","expected_json":"null"} | kwargs))
        from getzilla_factory.contracts import canonical_digest
        legacy = NativeBehaviorProbe("legacy","answer","answer","[]","42")
        self.assertEqual(legacy.digest, canonical_digest({"name":"legacy", "module":"answer",
            "function":"answer","arguments_json":"[]","expected_json":"42","expected_arguments_json":None}))

    def test_moved_result_ref_fails_before_verification(self):
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), self.base)
        probe = NativeBehaviorProbe("observed_answer", "answer", "answer", "[]", "42")
        with self.assertRaisesRegex(WorkspaceError, "native_verification_result_stale"):
            execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(list(self.scratch.iterdir()))

    def test_probe_cannot_modify_candidate_or_source(self):
        source = "from pathlib import Path\ndef answer():\n    Path('answer.py').write_text('tampered')\n    return 42\n"
        head = self.commit(source)
        facts = self.result.to_dict(include_digest=False)
        facts["exact_head_sha"] = head
        self.result = WorkspaceResultV1.from_facts(facts)
        self.git("update-ref", result_ref(self.result.task_id, self.result.run_id), head)
        probe = NativeBehaviorProbe("try_mutation", "answer", "answer", "[]", "42")
        outcome = execute_native_probe(self.repo, self.scratch, self.result, self.base, probe)
        self.assertFalse(outcome.passed)
        self.assertEqual(source, (self.repo / "answer.py").read_text())
        self.assertFalse(list(self.scratch.iterdir()))
