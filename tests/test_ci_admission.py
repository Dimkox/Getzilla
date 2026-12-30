"""Fail-closed required Linux aggregation across jobs and source identities."""
from contextlib import redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import importlib
import importlib.util
import io
import json
import subprocess
import tempfile
from unittest.mock import patch
from pathlib import Path
import sys
import unittest
import re

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".getzilla"))
HEAD, TREE, CHECKER = "a" * 40, "b" * 40, "c" * 40
INVENTORY, POLICY = "d" * 64, "e" * 64
NOW = datetime(2026, 11, 3, 12, tzinfo=timezone.utc)
NAMES = ("security-inventory", "known-vulnerabilities", "security-kev", "security-epss",
         "security-malicious-packages", "security-licenses", "security-container-images", "opengrep",
         "secret-scan", "bandit", "trivy-config")


def unit_fixture(*, include_skip=False):
    """New tiny public sources; these records never represent a real CI run."""
    import hashlib
    from getzilla.factory_tests import declared_ids, skip_allowance
    contents = {
        "factory/tests/test_disposable_exit.py": b"class DisposableExitTests:\n def test_cleanup(self): pass\n",
        "factory/tests/test_postgres_fixture_reset.py": b"class FixtureResetTests:\n def test_reset(self): pass\n",
    }
    if include_skip:
        contents["factory/tests/test_postgres_integration.py"] = b"class PostgresFactoryTests:\n def test_public_fixture_skip(self): pass\n"
    identifiers = declared_ids(Path("/owned-fixture"), contents=contents)
    context = {"unit_database_bindings": "scrubbed", "host_supported": False,
               "linux_kernel": True, "posix_source_custody": True, "unix_peer_credentials": True,
               "procfs_descriptor_reopen": False, "pypdf_version": None, "jsonschema_cli": None}
    expected_source = {"source_inventory": {name: hashlib.sha256(raw).hexdigest() for name, raw in contents.items()},
                       "declared_ids": identifiers, "engine_sha256": "f" * 64}
    binding = {**expected_source, "root": "/owned-fixture", "python": "/fixture/python",
               "invocation_id": "0" * 32, "source_bindings": {"ancestry": {}, "directories": {}, "files": {}},
               "context": context}
    skipped = [{"id": item, "reason": skip_allowance(item, context)[1],
                "applicability": skip_allowance(item, context)[0]}
               for item in identifiers if skip_allowance(item, context)]
    executed = [item for item in identifiers if not skip_allowance(item, context)]
    unit = {"schema_version": 3, "check_id": "factory-unit", "status": "pass", "binding": binding,
            "collected": len(identifiers), "collected_ids": identifiers, "expected_ids": identifiers,
            "required_ids": executed, "tests_run": len(identifiers), "started": identifiers,
            "executed": executed, "failures": 0, "errors": 0, "loader_errors": 0, "skipped": skipped,
            "unqualified_skips": [], "missing_required": [], "source_stable": True,
            "database_obligations": "not_run_in_unit_mode", "problems": []}
    return unit, expected_source


class CiSchema3RepairTests(unittest.TestCase):
    def test_owned_three_started_two_executed_one_qualified_skip(self):
        from getzilla.ci_admission import _factory_unit_valid
        unit, source = unit_fixture(include_skip=True)
        self.assertTrue(_factory_unit_valid(unit, source))

    def test_factory_linux_report_requires_current_platform_evidence(self):
        from getzilla.ci_admission import _factory_unit_valid
        for field in ("linux_kernel", "posix_source_custody", "unix_peer_credentials"):
            for invalid in (None, False, 1, "true"):
                with self.subTest(field=field, invalid=invalid):
                    unit, source = unit_fixture()
                    context = unit["binding"]["context"]
                    if invalid is None:
                        del context[field]
                    else:
                        context[field] = invalid
                    self.assertFalse(_factory_unit_valid(unit, source))
        unit, source = unit_fixture()
        unit["binding"]["context"]["extra"] = True
        self.assertFalse(_factory_unit_valid(unit, source))

    def test_owned_accounting_and_skip_provenance_refuse(self):
        from getzilla.ci_admission import _factory_unit_valid
        unit, source = unit_fixture(include_skip=True)
        changed = deepcopy(unit)
        changed["executed"].append(changed["skipped"][0]["id"])
        self.assertFalse(_factory_unit_valid(changed, source))
        changed = deepcopy(unit)
        changed["skipped"][0]["reason"] = "unmeasured skip"
        self.assertFalse(_factory_unit_valid(changed, source))
        changed = deepcopy(unit)
        changed["started"].append("factory.tests.test_owned.Unaccounted.test_case")
        self.assertFalse(_factory_unit_valid(changed, source))

    def test_owned_source_and_missing_evidence_refuse(self):
        from getzilla.ci_admission import _factory_unit_valid
        unit, source = unit_fixture()
        self.assertTrue(_factory_unit_valid(unit, source))
        changed = deepcopy(source)
        changed["engine_sha256"] = "e" * 64
        self.assertFalse(_factory_unit_valid(unit, changed))
        changed = deepcopy(source)
        changed["source_inventory"][next(iter(changed["source_inventory"]))] = "d" * 64
        self.assertFalse(_factory_unit_valid(unit, changed))
        self.assertFalse(_factory_unit_valid(unit, None))


class CiAdmissionTests(unittest.TestCase):

    def test_installed_admission_entrypoint_includes_its_attempt_helper(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            installed = Path(temporary) / "consumer"
            subprocess.run(
                [sys.executable, "-B", str(source / "scripts/install_into.py"),
                 "--materialize-new", "--full-layout", str(installed)],
                cwd=source, check=True, capture_output=True, text=True, timeout=120,
            )
            result = subprocess.run(
                [sys.executable, "-I", "-B", "scripts/getzilla_ci_admission.py", "--help"],
                cwd=installed, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("usage:", result.stdout)

    def test_required_linux_depends_on_every_new_mandatory_job(self):
        source = (Path(__file__).resolve().parents[1] / ".github/workflows/getzilla.yml").read_text()
        jobs = dict(re.findall(r"^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:|\Z)", source, re.M | re.S))
        self.assertIn("linux-core", jobs)
        self.assertIn("live-acceptance", jobs)
        self.assertIn("security-expanded", jobs)
        self.assertIn("needs: [linux-core, linux-core-tests, live-acceptance, security-expanded, platform-install-results]", jobs["linux"])
        self.assertIn("if: always()", jobs["linux"])
        self.assertIn("getzilla_ci_admission.py", jobs["linux"])
        self.assertIn("fail-fast: false", jobs["live-acceptance"])
        self.assertIn("GETZILLA_SECURITY_CHECKER_SHA", jobs["security-expanded"])
        producer = jobs['security-expanded']
        self.assertIn('trusted-checker/.getzilla/getzilla/security_image_provision.py', producer)
        self.assertIn('from getzilla.security_image_provision import provision;provision(sys.argv[2])', producer)
        self.assertIn('from getzilla.security_cli import main;raise SystemExit(main())', producer)
        self.assertIn('\"$selected_python\" -I -S -B', producer)
        self.assertIn('--produce-images --ci-image-corpus', producer)
        self.assertIn('--backend-tool-pins', producer)
        self.assertIn('candidate HEAD is never selected automatically', producer)
        self.assertNotIn('--provision-tools', producer)
        self.assertNotIn("continue-on-error", source)

    def module(self):
        self.assertIsNotNone(importlib.util.find_spec("getzilla.ci_admission"))
        return importlib.import_module("getzilla.ci_admission")

    def records(self):
        common = {"source": {"head": HEAD, "tree": TREE}, "run_id": "123", "attempt": "2", "status": "pass"}
        records = {name: deepcopy(common) for name in ("linux-core", "factory", "trust-ci", "lifecycle", "security-expanded")}
        unit, source = unit_fixture()
        records["linux-core"].update(unit=unit, unit_source=source)
        for cell, names in (("factory", ["factory-postgres-exit"]), ("trust-ci", ["trust-ci-postgres", "trust-ci-postgres-restart"]),
                            ("lifecycle", ["factory-lifecycle"])):
            records[cell].update(primary_outcome="passed", cleanup_outcome="confirmed",
                                 checks=[{"id": name, "status": "pass"} for name in names])
        records["security-expanded"]["checker"] = {"head": CHECKER, "tree": TREE, "selected_ref": CHECKER,
            "selection": "operator-variable", "boundary": "separate-checkout"}
        records["security-expanded"]["report"] = {"schema_version": 1, "kind": "security-expanded", "status": "pass",
            "source": {"head_sha": HEAD, "tree_sha": TREE, "checker_sha": CHECKER, "checker_tree_sha": TREE,
                       "candidate_clean": True, "checker_clean": True, "same_project": True},
            "assurance": "local-input-integrity-only",
            "created_at_utc": NOW.isoformat(), "valid_until_utc": (NOW + timedelta(hours=72)).isoformat(),
            "policy_sha256": POLICY, "inventory_sha256": INVENTORY,
            "checks": [{"name": name, "status": "pass", "details": [{"kind": "security-result", "schema_version": 1,
                "outcome": "pass"}]} for name in NAMES]}
        return records

    def evaluate(self, records=None, needs=None):
        module = self.module()
        return module.evaluate(needs or {name: "success" for name in ("linux-core", "linux-core-tests", "platform-install-results", "live-acceptance", "security-expanded")},
            records or self.records(), head=HEAD, tree=TREE, run_id="123", attempt="2")

    def test_linux_admission_ignores_expanded_outcome_and_absent_artifact(self):
        needs = dict.fromkeys(("linux-core", "linux-core-tests", "platform-install-results", "live-acceptance"), "success")
        records = self.records()
        del records["security-expanded"]
        for state in ("failure", "success", "skipped", "cancelled"):
            result = self.module().admission_result(dict(needs, **{"security-expanded": state}), records,
                head=HEAD, tree=TREE, run_id="123", attempt="2", secret_scan_passed=True)
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["security-expanded"], "informational")

    def test_changed_file_secrets_gate(self):
        from scripts import getzilla_ci_admission as module
        fixture = Path("tests/test_execution_public_certificate.py")
        needs = dict.fromkeys(("linux-core", "linux-core-tests", "platform-install-results", "live-acceptance"), "success")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.check_output(["git", "-c", "user.name=test", "-c",
                    "user.email=test@example.invalid", *args], cwd=root).decode().strip()

            def admitted(event, base):
                head = git("rev-parse", "HEAD")
                source = {"head": head, "tree": git("rev-parse", "HEAD^{tree}")}
                records = self.records()
                for record in records.values():
                    record["source"] = source
                env = {"GITHUB_EVENT_NAME": event, "GETZILLA_BASE_SHA": base, "GETZILLA_EXPECTED_HEAD": head,
                       "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2",
                       "GETZILLA_NEEDS": json.dumps({name: {"result": result} for name, result in needs.items()})}
                output = io.StringIO()
                with (patch.dict(module.os.environ, env), patch.object(module, "load_records", return_value=records),
                      patch.object(module, "select_artifact", return_value=(root, "2"))):
                    with redirect_stdout(output):
                        rc = module.main(["--root", str(root), "--artifacts", str(root)])
                result = json.loads(output.getvalue())
                self.assertEqual(rc, int(result["status"] == "fail"))
                self.assertEqual(result["status"] == "pass", result["secret-scan"] == "pass")
                return result["secret-scan"]

            git("init", "-q")
            git("commit", "--allow-empty", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (root / fixture.parent).mkdir()
            (root / fixture).write_bytes((Path(__file__).resolve().parents[1] / fixture).read_bytes())
            git("add", "--", str(fixture))
            git("commit", "-qm", "reviewed fixture")
            self.assertEqual(admitted("pull_request", base), "pass")
            self.assertEqual(admitted("push", "0" * 40), "pass")
            reviewed = git("rev-parse", "HEAD")
            git("mv", str(fixture), "moved fixture.py")
            git("commit", "-qm", "rename fixture")
            self.assertEqual(admitted("pull_request", reviewed), "fail")
            git("rm", "moved fixture.py")
            git("commit", "-qm", "delete")
            self.assertEqual(admitted("push", git("rev-parse", "HEAD^")), "pass")
            (root / "input").write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----")
            git("add", "input")
            git("commit", "-qm", "unreviewed marker")
            self.assertEqual(admitted("push", base), "fail")
            (root / "input").write_bytes(b"\x00opaque")
            git("commit", "-qam", "unscannable replacement")
            self.assertEqual(admitted("push", git("rev-parse", "HEAD^")), "fail")
            self.assertEqual(admitted("pull_request", "0" * 40), "unavailable")
            self.assertEqual(admitted("push", ""), "unavailable")

    def test_all_required_evidence_passes_on_the_exact_source(self):
        self.assertEqual(self.evaluate(), [])

    def test_required_unit_classes_cannot_be_counted_as_executed_when_skipped(self):
        records = self.records()
        records['linux-core']['unit']['skipped'] = [{"id": records['linux-core']['unit']['executed'][0], "reason": "unavailable"}]
        self.assertTrue(self.evaluate(records))

    def test_missing_skipped_cancelled_or_failed_job_cannot_admit(self):
        for state in ("skipped", "cancelled", "failure", None):
            needs = {name: "success" for name in ("linux-core", "linux-core-tests", "platform-install-results", "live-acceptance", "security-expanded")}
            needs["live-acceptance"] = state
            self.assertTrue(self.evaluate(needs=needs), state)

    def test_missing_skipped_cancelled_or_failed_core_test_shards_cannot_admit(self):
        self.assertFalse(self.evaluate())
        for state in ("skipped", "cancelled", "failure", None):
            needs = {name: "success" for name in ("linux-core", "linux-core-tests", "platform-install-results", "live-acceptance", "security-expanded")}
            needs["linux-core-tests"] = state
            self.assertIn("required job linux-core-tests did not succeed", self.evaluate(needs=needs), state)

    def test_installer_result_must_succeed(self):
        needs = dict.fromkeys(("linux-core", "linux-core-tests", "live-acceptance"), "success")
        refusal = "required job platform-install-results did not succeed"
        self.assertIn(refusal, self.evaluate(needs=needs))
        for state in ("skipped", "cancelled", "failure"):
            with self.subTest(state=state):
                self.assertIn(refusal, self.evaluate(needs={**needs, "platform-install-results": state}))

    def test_wrong_source_or_attempt_or_missing_cell_is_rejected(self):
        for key, value in (("source", {"head": "f" * 40, "tree": TREE}), ("attempt", "1")):
            records = self.records()
            records["factory"][key] = value
            self.assertTrue(self.evaluate(records))
        records = self.records()
        del records["lifecycle"]
        self.assertTrue(self.evaluate(records))

    def security_problems(self, records=None, now=NOW):
        return self.module()._security((records or self.records())["security-expanded"], HEAD, TREE, now)

    def test_security_missing_duplicate_or_summary_only_na_is_rejected(self):
        for mutation in ("missing", "duplicate", "na"):
            records = self.records()
            checks = records["security-expanded"]["report"]["checks"]
            if mutation == "missing":
                checks.pop()
            elif mutation == "duplicate":
                checks.append(deepcopy(checks[0]))
            else:
                checks[-1].update(status="skip", summary="not applicable", details=[])
            self.assertTrue(self.security_problems(records), mutation)

    def test_security_unknown_extra_pass_is_rejected_and_named_ruff_is_optional(self):
        records = self.records()
        records["security-expanded"]["report"]["checks"].append({"name": "unexpected-check", "status": "pass"})
        self.assertTrue(self.security_problems(records))
        records["security-expanded"]["report"]["checks"][-1]["name"] = "ruff"
        self.assertEqual(self.security_problems(records), [])

    def test_security_cannot_invent_assurance_or_omit_source_cleanliness(self):
        for value in (None, "externally-qualified"):
            records = self.records()
            records["security-expanded"]["report"]["assurance"] = value
            self.assertTrue(self.security_problems(records), value)
        for field in ("candidate_clean", "checker_clean", "same_project"):
            for value in (None, False, "true", 1):
                records = self.records()
                records["security-expanded"]["report"]["source"][field] = value
                self.assertTrue(self.security_problems(records), (field, value))

    def test_security_structural_na_is_inventory_bound(self):
        records = self.records()
        check = records["security-expanded"]["report"]["checks"][-1]
        check.update(status="skip", details=[{"kind": "security-result", "schema_version": 1, "outcome": "not_applicable",
            "applicability_evidence": {"complete": True, "inventory_sha256": INVENTORY, "reason": "complete-inventory-no-objects"}}])
        self.assertEqual(self.security_problems(records), [])
        check["details"][0]["applicability_evidence"]["inventory_sha256"] = "0" * 64
        self.assertTrue(self.security_problems(records))

    def test_security_license_waiver_reason_admits_only_the_license_check(self):
        from getzilla import security_license_contracts as contracts

        def waived(records, name):
            check = next(c for c in records["security-expanded"]["report"]["checks"] if c["name"] == name)
            check.update(status="skip", details=[{"kind": "security-result", "schema_version": 1, "outcome": "not_applicable",
                "applicability_evidence": {"complete": True, "inventory_sha256": INVENTORY,
                                           "reason": "license-review-not-required"}}])

        records = self.records()
        waived(records, "security-licenses")
        self.assertEqual(self.security_problems(records), [])
        waived(records, "security-kev")
        self.assertIn("security-kev: required check unavailable or failed", self.security_problems(records))
        records = self.records()
        waived(records, "security-licenses")
        with patch.object(contracts, "LICENSE_REVIEW_REQUIRED", True):
            self.assertIn("security-licenses: required check unavailable or failed", self.security_problems(records))

    def test_security_expires_strictly_after_72_hours(self):
        self.assertEqual(self.security_problems(now=NOW + timedelta(hours=72)), [])
        self.assertTrue(self.security_problems(now=NOW + timedelta(hours=72, microseconds=1)))
        records = self.records()
        records["security-expanded"]["report"]["valid_until_utc"] = None
        self.assertTrue(self.security_problems(records))


    def test_selected_producer_attempts_preserve_run_identity_and_dependency_status(self):
        admission = self.module()
        records = self.records()
        cases = ('linux-core', 'factory', 'trust-ci', 'lifecycle')
        selected = dict.fromkeys(cases, '1')
        selected['factory'] = '2'
        for name in cases:
            records[name]['attempt'] = selected[name]
        needs = dict.fromkeys(('linux-core', 'linux-core-tests', 'platform-install-results', 'live-acceptance'), 'success')
        binding = dict(head=HEAD, tree=TREE, run_id='123', attempt='2', producer_attempts=selected)
        self.assertEqual(admission.evaluate(needs, records, **binding), [])
        self.assertIn('required job live-acceptance did not succeed',
                      admission.evaluate({**needs, 'live-acceptance': 'cancelled'}, records, **binding))
        records['trust-ci']['attempt'] = '2'
        self.assertIn('trust-ci: source/run identity or outcome mismatch',
                      admission.evaluate(needs, records, **binding))


    def test_aggregation_entrypoint_imports_from_an_isolated_process(self):
        script = Path(__file__).resolve().parents[1] / 'scripts/getzilla_ci_admission.py'
        with tempfile.TemporaryDirectory() as workdir:
            result = subprocess.run([sys.executable, '-I', str(script), '--help'],
                                    cwd=workdir, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--artifacts', result.stdout)


if __name__ == "__main__":
    unittest.main()
