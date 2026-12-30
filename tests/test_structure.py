from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import shutil
import unittest
from pathlib import Path

from tests.json_schema_subset import SubsetValidator

ROOT = Path(__file__).resolve().parents[1]

ROOT_ENTRIES = frozenset(
    {
        ".agents", ".claude", ".codex", ".coveragerc", ".cursor", ".gemini", ".gitattributes", ".github", ".gitignore", ".getzilla", ".grok",
        ".entire", ".qwen", ".specify", ".superpowers",
        "AGENTS.md", "CHANGELOG.md", "DARK_FACTORY_ROADMAP.md", "GROK_BUILD_HANDOFF.md",
        "FACTORY_TZ_v1.5_ADDENDUM_BB-01.md", "FACTORY_TZ_v1.5_ADDENDUM_QG-01.md",
        "LICENSE", "Makefile", "PROJECT_STATE.json", "PSScriptAnalyzerSettings.psd1", "QUICKSTART.md", "README.md", "RELEASE_STATE.json", "SECURITY.md",
        "START_HERE.md", "VERSION", "architecture", "bandit.yaml", "bin", "decisions.md",
        "delivery", "docs", "engineering", "examples", "factory", "governance",
        "mistakes.md", "packages", "pilot", "ruff.toml", "schemas", "scripts",
        "side-projects", "tests", "trust-ci",
    }
)


class StructureTests(unittest.TestCase):
    def test_cancelled_preflight_public_projection_preserves_scope_without_home_paths(self) -> None:
        path = ROOT / 'engineering/changes/20261004-trust-ci-public-operator-documentation-bindings-e5372e/evidence/scope-preflight-cancelled.json'
        raw = path.read_text(encoding='utf-8')
        self.assertFalse(bool(re.search(r'/home/[^/\s"]+/', raw)), 'cancelled historical report contains an operator-home path')
        report = json.loads(raw)
        note = report.pop('public_projection')
        self.assertEqual(set(note), {'record_scope', 'source_commit', 'source_git_blob', 'private_original', 'redacted_field', 'receipt_authority', 'current_verification', 'complete_verification'})
        self.assertEqual(note['record_scope'], 'historical_cancelled_public_projection')
        self.assertEqual(note['source_commit'], '6dbbc7dbe81812d919851c2300db6f4917033d43')
        self.assertEqual(note['source_git_blob'], '6334c167ac00bf35bafa37e441f087d4de685c33')
        self.assertEqual(note['private_original'], {'sha256': '4350077c2590c484ac063fca91decb6e1b9b503e1bfa8149f3e1c9f3b0e30096', 'bytes': 25603, 'private_content_persisted': True, 'publicly_dereferenceable': False})
        self.assertEqual(note['redacted_field'], 'checks[13].command[23]')
        for field in ('receipt_authority', 'current_verification', 'complete_verification'):
            self.assertIs(note[field], False)
        self.assertEqual(report['status'], 'fail')
        self.assertEqual(report['terminal_state'], 'cancelled')
        self.assertEqual(report['check_status'], 'incomplete')
        self.assertEqual(report['checks'][13]['command'][23], '--cov-config=<local-project-path>/.coveragerc')
        # Pin every original scope/identity/result/log value, changing only that argv.
        canonical = json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), 'e6d8aac7464caec8fa20e8def25db074ec377a5fdf35c2a42cc3b2e9326d2ab3')

    def test_historical_source_audit_remains_parseable_after_path_redaction(self) -> None:
        import ast

        path = ROOT / 'engineering/changes/20260913-l5-split-c-compatible-provider-evidence-v2-reade-00652f/evidence/split-c-source-audit.py'
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=path.name)
        commands = [
            node.args[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'run' and node.args and isinstance(node.args[0], ast.List)
        ]
        self.assertTrue(any(
            len(command.elts) >= 2 and isinstance(command.elts[0], ast.Constant)
            and command.elts[0].value == 'ruff' and isinstance(command.elts[1], ast.Constant)
            and command.elts[1].value == 'check'
            for command in commands
        ))

    def test_repository_root_holds_only_canonical_entries(self):
        tracked = subprocess.run(
            ("git", "ls-tree", "--name-only", "HEAD"),
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout.split()
        self.assertEqual(sorted(set(tracked) - ROOT_ENTRIES), [])
        self.assertEqual(sorted(ROOT_ENTRIES - set(tracked)), [])

    @staticmethod
    def _resolve_openapi_schema(openapi: dict, schema: dict) -> dict:
        reference = schema.get("$ref")
        if reference is None:
            return schema
        prefix = "#/components/schemas/"
        if not reference.startswith(prefix) or "/" in reference[len(prefix):]:
            raise AssertionError(f"unsafe OpenAPI schema reference: {reference!r}")
        return openapi["components"]["schemas"][reference[len(prefix):]]

    def test_factory_control_v1_retains_exact_m4_baseline(self) -> None:
        baseline = ROOT / "factory/contracts/openapi/factory-control.v1.json"
        raw = baseline.read_bytes()
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "566209fdcf4db042ba4b7fa0c349d3308b86832208849dd4cbe3b8bf86ecec9e",
        )
        git_blob = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
        self.assertEqual(
            hashlib.sha1(git_blob, usedforsecurity=False).hexdigest(),
            "78365e2367c31b22fbdcab16133ff0973f4460b5",
        )

    def test_m3_route_binds_exact_reviewed_m2_fingerprint(self) -> None:
        route_path = (
            ROOT
            / "engineering/changes/20260826-m3-m9-production-delivery-continuation-355689/route.json"
        )
        route = json.loads(
            route_path.read_text(encoding="utf-8")
        )
        expected_commit = "635c9ddf2d63c1ea823074106976a8f3de6299a9"
        expected_fingerprint = (
            "6b4212f06a6c095db1a9e9c6eeb8c51d731dfa900e596bc915f98c012a4ac59c"
        )

        self.assertEqual(route["base_commit"], expected_commit)
        self.assertEqual(len(route["base_fingerprint"]), 64)
        self.assertEqual(route["base_fingerprint"], expected_fingerprint)
        self.assertEqual(
            route["base_fingerprint"],
            hashlib.sha256(expected_commit.encode("ascii")).hexdigest(),
        )
        package = route_path.parent
        state = json.loads((package / "state.json").read_text(encoding="utf-8"))
        change_spec = json.loads(
            (package / "change-spec.yaml").read_text(encoding="utf-8")
        )
        expected_change_id = package.name
        self.assertEqual(route["change_id"], expected_change_id)
        self.assertEqual(state["change_id"], expected_change_id)
        self.assertEqual(change_spec["change_id"], expected_change_id)

        roadmap = (ROOT / "DARK_FACTORY_ROADMAP.md").read_text(encoding="utf-8")
        self.assertIn(
            "Require independent review and explicit human approval before promotion to `active`.",
            roadmap,
        )
        self.assertNotIn(
            "Require independent review or explicit human approval before promotion to `active`.",
            roadmap,
        )

    def test_frozen_m2_handoff_digests_match_canonical_summary(self) -> None:
        frozen = ROOT / 'tests/fixtures/frozen-m2-635c9dd'
        manifest = json.loads((frozen / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(
            set(manifest),
            {'schema_version', 'source_commit', 'files', 'summary_digests'},
        )
        self.assertEqual(manifest['schema_version'], 1)
        self.assertEqual(
            manifest['source_commit'],
            '635c9ddf2d63c1ea823074106976a8f3de6299a9',
        )
        expected_paths = {
            'architecture/adoption.json',
            'architecture/rules.yaml',
            'architecture/system.yaml',
            'schemas/architecture-rules.schema.json',
            'schemas/architecture-system.schema.json',
            'engineering/contracts/openapi/trust-ci.v1.json',
            'engineering/contracts/schemas/github-pull-request-projection.v1.json',
            'engineering/contracts/schemas/trust-ci-approval-envelope.v1.json',
            'engineering/contracts/schemas/trust-ci-attestation-envelope.v1.json',
        }
        records = manifest['files']
        self.assertIsInstance(records, list)
        self.assertEqual([record['path'] for record in records], sorted(expected_paths))
        for record in records:
            self.assertEqual(set(record), {'path', 'sha256', 'git_blob_id'})
            relative = record['path']
            path = Path(relative)
            self.assertFalse(path.is_absolute())
            self.assertNotIn('..', path.parts)
            raw = (frozen / path).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), record['sha256'], relative)
            git_blob = b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw
            self.assertEqual(
                hashlib.sha1(git_blob, usedforsecurity=False).hexdigest(),
                record['git_blob_id'],
                relative,
            )

        expected_digests = manifest['summary_digests']
        self.assertEqual(
            set(expected_digests),
            {
                'architecture_digest',
                'system_digest',
                'rules_digest',
                'schema_digest',
                'contract_inventory_digest',
            },
        )
        self.assertTrue(
            all(re.fullmatch(r'[0-9a-f]{64}', value) for value in expected_digests.values())
        )
        with tempfile.TemporaryDirectory(prefix='owned-frozen-summary-') as directory:
            project = Path(directory) / 'project'
            shutil.copytree(frozen, project)
            result = subprocess.run(
                [sys.executable, str(ROOT / 'scripts/getzilla_architecture.py'),
                 '--root', str(project), 'summary', '--json'],
                cwd=ROOT, text=True, capture_output=True, check=True,
            )
        summary = json.loads(result.stdout)
        self.assertEqual(
            {field: summary[field] for field in expected_digests},
            expected_digests,
        )

    def test_core_product_files_exist(self) -> None:
        required = (
            "AGENTS.md",
            "README.md",
            "VERSION",
            "CHANGELOG.md",
            "decisions.md",
            "mistakes.md",
            "Makefile",
            ".getzilla/config/hooks.json",
            ".getzilla/config/routing.json",
            ".getzilla/config/policy.json",
            "scripts/getzilla_route.py",
            "scripts/getzilla_change.py",
            "scripts/getzilla_spec.py",
            "scripts/getzilla_artifacts.py",
            "scripts/getzilla_verify.py",
            "scripts/getzilla_review.py",
            "scripts/getzilla_approve.py",
            "scripts/getzilla_deploy.py",
            "scripts/install_into.py",
            "architecture/adoption.json",
            "architecture/system.yaml",
            "architecture/rules.yaml",
            "architecture/generated/context.mmd",
            "architecture/generated/container.mmd",
            "architecture/generated/deployment.mmd",
            "architecture/generated/data-flow.mmd",
            "architecture/generated/trust-boundary.mmd",
            ".getzilla/templates/architecture/system.example.yaml",
            ".getzilla/templates/architecture/rules.example.yaml",
            "schemas/architecture-system.schema.json",
            "schemas/architecture-rules.schema.json",
            "scripts/getzilla_architecture.py",
            "governance/rules/index.json",
            "governance/debt/index.json",
            "governance/canonical-examples/index.json",
            "schemas/governance-rule.schema.json",
            "schemas/debt-entry.schema.json",
            "schemas/canonical-example.schema.json",
            "schemas/governance-handoff-v1.schema.json",
            "scripts/getzilla_governance.py",
            ".getzilla/getzilla/workflow_artifacts.py",
            "schemas/workflow-source-v1.schema.json",
            "schemas/workflow-task-graph-v1.schema.json",
            "schemas/workflow-task-graph-v2.schema.json",
            "schemas/workflow-convergence-report-v1.schema.json",
            "factory/src/getzilla_factory/semantic_contracts.py",
            "factory/src/getzilla_factory/semantic_adjudication.py",
            "factory/src/getzilla_factory/semantic_bridge.py",
            "factory/src/getzilla_factory/semantic_repair.py",
            "factory/contracts/jsonschema/repair-directive.v1.schema.json",
            "factory/contracts/jsonschema/semantic-coverage.v1.schema.json",
            "factory/contracts/jsonschema/semantic-execution-binding.v1.schema.json",
            "factory/contracts/jsonschema/semantic-finding.v1.schema.json",
            "factory/contracts/jsonschema/semantic-subject.v1.schema.json",
            "factory/contracts/jsonschema/semantic-validation-inputs.v1.schema.json",
            "factory/contracts/jsonschema/semantic-verdict.v1.schema.json",
            "factory/contracts/openapi/factory-semantic.v1.json",
            "factory/contracts/openapi/landing-dogfood.v1.json",
            "factory/contracts/jsonschema/landing-attempt.v1.schema.json",
            "factory/contracts/jsonschema/landing-evaluation.v1.schema.json",
            "factory/contracts/jsonschema/landing-input.v1.schema.json",
            "factory/contracts/jsonschema/landing-provider-evidence.v1.schema.json",
            "factory/contracts/jsonschema/landing-site-artifact.v1.schema.json",
            "factory/contracts/jsonschema/static-landing-spec.v1.schema.json",
            "factory/src/getzilla_factory/landing_artifact.py",
            "factory/src/getzilla_factory/landing_artifact_retention.py",
            "factory/src/getzilla_factory/landing_contracts.py",
            "factory/src/getzilla_factory/landing_coordinator.py",
            "factory/src/getzilla_factory/landing_evaluation.py",
            "factory/src/getzilla_factory/landing_intake.py",
            "factory/src/getzilla_factory/landing_normalizer.py",
            "factory/src/getzilla_factory/landing_provider.py",
            "factory/src/getzilla_factory/landing_renderer.py",
            "factory/src/getzilla_factory/landing_runtime.py",
            "factory/src/getzilla_factory/landing_service.py",
            "factory/src/getzilla_factory/landing_sqlite_store.py",
            "factory/src/getzilla_factory/resources/landing-normalization-draft.v1.schema.json",
            "delivery/src/getzilla_delivery/landing_publisher.py",
        )
        for relative in required:
            self.assertTrue((ROOT / relative).exists(), relative)

    def test_agent_contract_starts_with_self_learning(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertLess(text.index("## Agent self-learning"), text.index("## README before push"))
        self.assertIn("decisions.md", text)
        self.assertIn("mistakes.md", text)

    def test_task_workspace_rule_is_canonical_and_consumer_safe(self) -> None:
        for relative in ('AGENTS.md', '.getzilla/templates/consumer-AGENTS.md.tmpl',
                         '.agents/skills/getzilla-delivery/SKILL.md',
                         '.agents/skills/verification-evidence/SKILL.md',
                         '.grok/agents/code_reviewer.md', '.getzilla/agents/code_reviewer.toml',
                         '.grok/agents/test_reviewer.md', '.getzilla/agents/test_reviewer.toml'):
            text = (ROOT / relative).read_text()
            self.assertIn('canonical project root', text, relative)
            self.assertIn('.getzilla/runtime', text, relative)
            self.assertIn('outside the reviewed candidate', text, relative)
            self.assertNotIn('/home/pall/', text, relative)

    def test_reviewer_mutation_probes_are_scratch_only_and_reported(self) -> None:
        common_requirements = (
            "private scratch",
            "outside the reviewed worktree",
            "reviewed-tree-modified: no",
            "tree fingerprint",
            "unexecuted",
            "killed",
            "survived",
            "inconclusive",
        )
        for role in ("code_reviewer", "test_reviewer"):
            with self.subTest(role=role):
                brief = (ROOT / f".grok/agents/{role}.md").read_text(encoding="utf-8")
                policy = (ROOT / f".getzilla/agents/{role}.toml").read_text(encoding="utf-8")
                self.assertIn("mode = \"read-only\"", policy)
                for content in (brief, policy):
                    for requirement in common_requirements:
                        self.assertIn(requirement, content.lower())
                    self.assertIn("command", content.lower())
                    self.assertIn("output", content.lower())
                    self.assertIn("scratch path", content.lower())
                    self.assertIn("non-sticky", content.lower())
                    self.assertIn("0700", content)
                    lowered = content.lower()
                    for forbidden_action in ("edit", "restore", "generate artifacts"):
                        self.assertIn(forbidden_action, lowered)
                    self.assertIn("reviewed candidate", lowered)
                    isolation_text = content.lower()
                    self.assertIn("os-enforced", isolation_text)
                    self.assertTrue(
                        "not os-enforced" in isolation_text
                        or "not an os-enforced" in isolation_text
                        or "do not provide os-enforced" in isolation_text
                    )

        for relative in (
            ".agents/skills/getzilla-delivery/SKILL.md",
            ".grok/skills/getzilla-delivery/SKILL.md",
            ".agents/skills/verification-evidence/SKILL.md",
            ".grok/skills/verification-evidence/SKILL.md",
            ".getzilla/templates/change/evidence/README.md",
            "AGENTS.md",
        ):
            with self.subTest(document=relative):
                content = (ROOT / relative).read_text(encoding="utf-8").lower()
                for requirement in common_requirements:
                    self.assertIn(requirement, content)
                self.assertIn("outside the reviewed worktree", content)
                self.assertIn("os-enforced", content)
                self.assertTrue(
                    "not os-enforced" in content
                    or "not an os-enforced" in content
                    or "do not provide os-enforced" in content
                )

        for relative in (
            ".agents/skills/verification-evidence/SKILL.md",
            ".grok/skills/verification-evidence/SKILL.md",
        ):
            with self.subTest(review_report_workflow=relative):
                content = (ROOT / relative).read_text(encoding="utf-8").lower()
                self.assertIn("complete report to the coordinator", content)
                self.assertIn("out-of-band", content)
                self.assertIn("after all reviews finish", content)
                self.assertIn("save reports outside git", content)
                self.assertNotIn("write a report", content)
                self.assertTrue(
                    "fingerprint before/after" in content
                    or "fingerprint before and after" in content
                )

        for relative in (
            ".agents/skills/getzilla-delivery/SKILL.md",
            ".grok/skills/getzilla-delivery/SKILL.md",
            ".getzilla/templates/change/evidence/README.md",
        ):
            with self.subTest(report_workflow=relative):
                content = (ROOT / relative).read_text(encoding="utf-8").lower()
                self.assertIn("complete report to the coordinator", content)
                self.assertIn("out-of-band", content)
                self.assertIn("after all reviews finish", content)
                self.assertIn("one final qualifying", content)
                self.assertTrue(
                    "fingerprint before/after" in content
                    or "fingerprint before and after" in content
                )

        report_template = (ROOT / ".getzilla/templates/change/evidence/README.md").read_text(encoding="utf-8").lower()
        for requirement in (
            "head and tree fingerprint before/after",
            "scratch path",
            "exact command",
            "observed output",
            "mutant outcome",
        ):
            with self.subTest(evidence_template=requirement):
                self.assertIn(requirement, report_template)

    def test_merge_trust_is_external_and_pr_only(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("adaptive-trust-ci/verified", text)
        self.assertIn("Direct push to `main`", text)
        self.assertIn("GitHub Actions", text)
        self.assertIn("local receipts", text.lower())
        self.assertIn("not merge authority", text.lower())
        self.assertNotIn("git push origin main", text)

    def test_command_tables_list_every_cli_command(self) -> None:
        # The README and REFERENCE command tables drifted behind the launcher once; keep them complete.
        import ast

        tree = ast.parse((ROOT / "scripts/getzilla_cli.py").read_text(encoding="utf-8"))
        registry = next(
            node.value for node in tree.body
            if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "COMMANDS"
        )
        commands = [key.value for key in registry.keys] + ["test"]
        self.assertGreater(len(commands), 40)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        readme_table = "\n".join(line for line in readme.splitlines() if line.startswith("|"))
        reference = (ROOT / "docs/REFERENCE.md").read_text(encoding="utf-8")
        for name in commands:
            with self.subTest(command=name):
                self.assertRegex(readme_table, rf"`getzilla {re.escape(name)}[ `\\]")
                self.assertIn(f"| `{name}` |", reference)

    def test_version_identity_matches_readme(self) -> None:
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        readme = (ROOT / "docs/REFERENCE.md").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "DARK_FACTORY_ROADMAP.md").read_text(encoding="utf-8")
        self.assertEqual(version, "2.3.1")
        self.assertTrue(readme.startswith(f"# Getzilla v{version}\n"))
        self.assertIn("Identity: **2.3.1**, published as [v2.3.1]", readme)
        self.assertNotIn("Identity: **2.3.1 source candidate**", readme)
        # Unreleased work stays in its own section above the published version.
        self.assertTrue(changelog.startswith("# Changelog\n\n## Unreleased — `main` after v2.3.1\n"))
        self.assertIn("\n## Observed v2.3.1 publication — 2026-11-24\n", changelog)
        self.assertIn("\n## 2.3.1 — 2026-10-21 (source candidate)\n", changelog)
        self.assertNotIn("**Unreleased change after v2.3.1.**", changelog)
        self.assertIn(
            "product version: 2.3.1 (published as v2.3.1 on 2026-11-24; U5/U6 default-off and not live-qualified)",
            roadmap,
        )
        sys.path.insert(0, str(ROOT / ".getzilla"))
        try:
            import getzilla

            self.assertEqual(getzilla.__version__, version)
        finally:
            sys.path.pop(0)

    def test_m5_execution_openapi_v1_is_immutable_and_v2_is_closed_additive(self) -> None:
        control = json.loads(
            (ROOT / "factory/contracts/openapi/factory-control.v1.json").read_text(
                encoding="utf-8"
            )
        )
        v1_path = ROOT / "factory/contracts/openapi/factory-execution.v1.json"
        self.assertEqual(
            hashlib.sha256(v1_path.read_bytes()).hexdigest(),
            "30bb6feab2623052fffe099d66fb758cd60c76b69ad13d85610791ae70c83e61",
        )
        execution_v1 = json.loads(v1_path.read_text(encoding="utf-8"))
        execution = json.loads(
            (ROOT / "factory/contracts/openapi/factory-execution.v2.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(execution_v1["info"]["version"], "1.0.0")
        self.assertEqual(execution["info"]["version"], "2.0.0")
        expected = {
            ("POST", "/v2/execution/claims", "claimExecution"),
            ("POST", "/v2/execution/stages", "advanceExecution"),
            ("POST", "/v2/execution/notes", "proposeExecutionNote"),
            ("POST", "/v2/execution/artifacts", "proposeExecutionArtifact"),
            ("POST", "/v2/execution/usage", "reportExecutionUsage"),
            ("POST", "/v2/execution/terminal", "completeExecutionTerminal"),
        }

        def operations(document: dict) -> set[tuple[str, str, str]]:
            return {
                (method.upper(), path, operation.get("operationId"))
                for path, path_item in document["paths"].items()
                for method, operation in path_item.items()
                if method in {"get", "post", "put", "patch", "delete"}
            }

        def reachable_components(root_schema_name: str) -> dict:
            all_schemas = execution["components"]["schemas"]
            selected = {}
            pending = [root_schema_name]
            reference_prefix = "#/components/schemas/"
            while pending:
                schema_name = pending.pop()
                if schema_name in selected:
                    continue
                selected[schema_name] = all_schemas[schema_name]
                nodes = [selected[schema_name]]
                while nodes:
                    node = nodes.pop()
                    if isinstance(node, dict):
                        reference = node.get("$ref")
                        if isinstance(reference, str) and reference.startswith(
                            reference_prefix
                        ):
                            encoded_name = reference.removeprefix(reference_prefix)
                            pending.append(
                                encoded_name.replace("~1", "/").replace("~0", "~")
                            )
                        nodes.extend(node.values())
                    elif isinstance(node, list):
                        nodes.extend(node)
            return {"schemas": selected}

        execution_operations = operations(execution)
        v1_operations = operations(execution_v1)
        control_operations = operations(control)
        self.assertEqual(execution_operations, expected)
        self.assertEqual(
            v1_operations,
            {
                ("POST", "/v1/execution/claims", "claimExecution"),
                ("POST", "/v1/execution/stages", "advanceExecution"),
                ("POST", "/v1/execution/notes", "proposeExecutionNote"),
                ("POST", "/v1/execution/artifacts", "proposeExecutionArtifact"),
                ("POST", "/v1/execution/usage", "reportExecutionUsage"),
                ("POST", "/v1/execution/terminal", "proposeExecutionTerminal"),
            },
        )
        self.assertEqual(
            execution_v1["paths"]["/v1/execution/terminal"]["post"]["responses"]
            ["200"]["content"]["application/json"]["schema"],
            {"$ref": "#/components/schemas/ProposalResponse"},
        )
        self.assertFalse(
            {path for _, path, _ in execution_operations}
            & {path for _, path, _ in control_operations}
        )
        self.assertFalse(
            {operation_id for _, _, operation_id in execution_operations}
            & {operation_id for _, _, operation_id in control_operations}
        )
        self.assertEqual(
            sum(
                len(operation["responses"])
                for path_item in execution["paths"].values()
                for method, operation in path_item.items()
                if method in {"get", "post", "put", "patch", "delete"}
            ),
            54,
        )

        for method, path, operation_id in sorted(execution_operations):
            operation = execution["paths"][path][method.lower()]
            self.assertEqual(
                set(operation["responses"]),
                {"200", "400", "401", "403", "409", "413", "422", "500", "503"},
                operation_id,
            )
            parameters = {
                (parameter["in"], parameter["name"]): parameter
                for parameter in operation.get("parameters", [])
            }
            self.assertEqual(operation.get("security"), [{"bearerAuth": []}])
            self.assertEqual(
                operation["responses"]["500"],
                {
                    "description": "internal integrity failure",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/Error"}
                        }
                    },
                },
                operation_id,
            )
            self.assertNotIn(("header", "Authorization"), parameters)
            for name in ("Idempotency-Key", "X-Correlation-ID"):
                self.assertTrue(
                    parameters[("header", name)]["required"], operation_id
                )
            body = operation.get("requestBody", {})
            self.assertTrue(body.get("required"), operation_id)
            request_schema = self._resolve_openapi_schema(
                execution, body["content"]["application/json"]["schema"]
            )
            request_variants = request_schema.get("oneOf", [request_schema])
            self.assertTrue(request_variants, operation_id)
            for request_variant in request_variants:
                self.assertEqual(request_variant.get("type"), "object", operation_id)
                self.assertIs(
                    request_variant.get("additionalProperties"), False, operation_id
                )
            for status, response in operation["responses"].items():
                self.assertRegex(status, r"^[1-5][0-9]{2}$")
                self.assertIn("content", response, f"{operation_id}:{status}")
                for media in response["content"].values():
                    self.assertIn("schema", media, f"{operation_id}:{status}")
            success = next(
                response
                for status, response in operation["responses"].items()
                if status.startswith("2")
            )
            self.assertIn(
                "X-Correlation-ID", success.get("headers", {}), operation_id
            )

        def assert_closed_objects(value, label: str) -> None:
            if isinstance(value, dict):
                if value.get("type") == "object":
                    self.assertIs(value.get("additionalProperties"), False, label)
                    self.assertTrue(
                        set(value.get("required", []))
                        <= set(value.get("properties", {})),
                        label,
                    )
                for key, child in value.items():
                    assert_closed_objects(child, f"{label}/{key}")
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    assert_closed_objects(child, f"{label}/{index}")

        self.assertEqual(len(execution["components"]["schemas"]), 23)
        response_schemas = {
            "notes": "NoteProposalResponse",
            "artifacts": "ArtifactProposalResponse",
            "usage": "UsageProposalResponse",
        }
        for route, schema_name in response_schemas.items():
            self.assertEqual(
                execution["paths"][f"/v2/execution/{route}"]["post"]["responses"]
                ["200"]["content"]["application/json"]["schema"],
                {"$ref": f"#/components/schemas/{schema_name}"},
            )
        self.assertEqual(
            execution["paths"]["/v2/execution/terminal"]["post"]["responses"]["200"]
            ["content"]["application/json"]["schema"],
            {"$ref": "#/components/schemas/TerminalCompletionResponse"},
        )
        self.assertEqual(
            execution["components"]["schemas"]["TerminalCompletionResponse"]
            ["properties"]["proposal"],
            {"$ref": "#/components/schemas/TerminalProposal"},
        )
        assert_closed_objects(
            execution["components"]["schemas"], "execution/components/schemas"
        )

        common_proposal = {
            "task_id": "00000000-0000-0000-0000-000000000001",
            "run_id": "00000000-0000-0000-0000-000000000002",
            "packet_digest": "d" * 64,
            "fence": 7,
            "sequence": 3,
            "author_role": "writer",
            "idempotency_key": "e" * 64,
        }
        proposals = {
            "NoteProposalResponse": {
                **common_proposal,
                "note_type": "finding",
                "body": "bounded",
                "evidence": ["factory/change.patch"],
            },
            "ArtifactProposalResponse": {
                **common_proposal,
                "artifact_class": "patch",
                "path": "factory/change.patch",
                "sha256": "a" * 64,
                "size_bytes": 12,
                "media_type": "text/plain",
                "artifact_attestation_digest": "b" * 64,
            },
            "UsageProposalResponse": {
                **common_proposal,
                "provider_call_id": "call-1",
                "price_table_digest": "c" * 64,
                "input_tokens": 1,
                "output_tokens": 2,
                "reasoning_tokens": 0,
                "cost_usd_micros": 3,
                "output_bytes": 4,
            },
        }
        for schema_name, proposal in proposals.items():
            bundled_components = reachable_components(schema_name)
            self.assertIn(schema_name, bundled_components["schemas"])
            self.assertNotIn("WorkspaceResultV1", bundled_components["schemas"])
            validator = SubsetValidator(
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$ref": f"#/components/schemas/{schema_name}",
                    "components": bundled_components,
                }
            )
            response = {"proposal": proposal}
            with self.subTest(valid_response=schema_name):
                validator.validate(response)
            with self.subTest(common_only=schema_name):
                self.assertFalse(
                    validator.is_valid({"proposal": common_proposal}), schema_name
                )
            wrong = next(
                value for name, value in proposals.items() if name != schema_name
            )
            with self.subTest(wrong_subtype=schema_name):
                self.assertFalse(validator.is_valid({"proposal": wrong}), schema_name)

        terminal_proposal_validator = SubsetValidator(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": "#/components/schemas/TerminalProposal",
                "components": reachable_components("TerminalProposal"),
            }
        )
        terminal_proposal = {
            **common_proposal,
            "terminal_type": "run.completed",
            "summary": "complete",
            "failure_class": None,
            "reason": None,
            "diagnostic": None,
        }
        terminal_proposal_validator.validate(terminal_proposal)
        self.assertFalse(terminal_proposal_validator.is_valid(common_proposal))
        self.assertFalse(
            terminal_proposal_validator.is_valid(
                {**common_proposal, "note_type": "finding", "body": "wrong", "evidence": []}
            )
        )
        terminal_response_invalid = (
            {
                **terminal_proposal,
                "terminal_type": "run.failed",
                "summary": "unknown: bounded",
                "failure_class": "unknown",
                "diagnostic": "bounded",
            },
            {
                **terminal_proposal,
                "terminal_type": "run.failed",
                "summary": "validation: bounded",
                "failure_class": "validation",
                "diagnostic": "x" * 4097,
            },
            {
                **terminal_proposal,
                "terminal_type": "run.needs_human",
                "summary": "review: bounded",
                "reason": "x" * 4097,
                "diagnostic": "bounded",
            },
        )
        for proposal in terminal_response_invalid:
            with self.subTest(invalid_terminal_proposal=proposal["terminal_type"]):
                self.assertFalse(terminal_proposal_validator.is_valid(proposal))
        response_contract_negatives = {
            "NoteProposalResponse": {**proposals["NoteProposalResponse"], "note_type": "free-form"},
            "ArtifactProposalResponse": {**proposals["ArtifactProposalResponse"], "author_role": "reader"},
            "ArtifactProposalResponse/media": {**proposals["ArtifactProposalResponse"], "media_type": "Text/Plain"},
        }
        for label, proposal in response_contract_negatives.items():
            schema_name = label.split("/", 1)[0]
            validator = SubsetValidator(
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$ref": f"#/components/schemas/{schema_name}",
                    "components": reachable_components(schema_name),
                }
            )
            with self.subTest(response_parity=label):
                self.assertFalse(validator.is_valid({"proposal": proposal}))

        terminal_validator = SubsetValidator(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": "#/components/schemas/TerminalRequest",
                "components": reachable_components("TerminalRequest"),
            }
        )
        grant = {
            "task_id": "00000000-0000-0000-0000-000000000001",
            "run_id": "00000000-0000-0000-0000-000000000002",
            "owner": "worker-01",
            "role": "writer",
            "fence": 7,
            "expires_at": "2026-09-02T01:00:00Z",
            "packet_digest": "0" * 64,
        }
        common = {"grant": grant, "packet_digest": "d" * 64, "sequence": 3}
        valid_terminal_payloads = (
            {**common, "terminal_type": "run.completed", "summary": "complete"},
            {
                **common,
                "terminal_type": "run.failed",
                "failure_class": "validation",
                "diagnostic": "bounded",
            },
            {
                **common,
                "terminal_type": "run.needs_human",
                "reason": "review",
                "diagnostic": "bounded",
            },
        )
        for payload in valid_terminal_payloads:
            with self.subTest(valid=payload["terminal_type"]):
                terminal_validator.validate(payload)
        invalid_terminal_payloads = (
            {
                **common,
                "terminal_type": "run.completed",
                "summary": "complete",
                "diagnostic": "cross-shape",
            },
            {
                **common,
                "terminal_type": "run.failed",
                "summary": "wrong variant",
            },
            {
                **common,
                "terminal_type": "run.needs_human",
                "failure_class": "validation",
                "diagnostic": "wrong variant",
            },
            {
                **common,
                "terminal_type": "run.failed",
                "failure_class": "unknown",
                "diagnostic": "bounded",
            },
            {
                **common,
                "terminal_type": "run.failed",
                "failure_class": "validation",
                "diagnostic": "x" * 4097,
            },
            {
                **common,
                "terminal_type": "run.needs_human",
                "reason": "x" * 4097,
                "diagnostic": "bounded",
            },
        )
        for payload in invalid_terminal_payloads:
            with self.subTest(invalid=payload["terminal_type"]):
                self.assertFalse(terminal_validator.is_valid(payload))

    def test_m6_semantic_control_openapi_is_closed_additive(self) -> None:
        document = json.loads(
            (ROOT / "factory/contracts/openapi/factory-semantic.v1.json").read_text(
                encoding="utf-8"
            )
        )
        operations = {
            (method.upper(), path, operation.get("operationId"))
            for path, path_item in document["paths"].items()
            for method, operation in path_item.items()
            if method in {"get", "post", "put", "patch", "delete"}
        }
        semantic = {
            operation for operation in operations if operation[1].startswith("/v1/semantic/")
        }
        self.assertEqual(
            semantic,
            {
                ("POST", "/v1/semantic/subjects", "publishSemanticSubject"),
                ("GET", "/v1/semantic/subjects/{subject_digest}", "getSemanticSubject"),
                (
                    "POST",
                    "/v1/semantic/subjects/{subject_digest}/assignments",
                    "createSemanticAssignment",
                ),
                (
                    "POST",
                    "/v1/semantic/assignments/{assignment_digest}/evidence",
                    "submitSemanticEvidence",
                ),
                (
                    "POST",
                    "/v1/semantic/subjects/{subject_digest}/adjudications",
                    "adjudicateSemanticSubject",
                ),
                (
                    "GET",
                    "/v1/semantic/subjects/{subject_digest}/verdict",
                    "getSemanticVerdict",
                ),
            },
        )
        self.assertEqual(len(operations), 6)
        for method, path, operation_id in semantic:
            operation = document["paths"][path][method.lower()]
            self.assertEqual(operation.get("security"), [{"bearerAuth": []}], operation_id)
            if method == "POST":
                self.assertTrue(operation.get("requestBody", {}).get("required"), operation_id)
            for status, response in operation["responses"].items():
                self.assertRegex(status, r"^[1-5][0-9]{2}$")
                self.assertIn("content", response, f"{operation_id}:{status}")

    def test_m6_semantic_openapi_has_supported_exact_baseline_semantics(self) -> None:
        sys.path.insert(0, str(ROOT / ".getzilla"))
        from getzilla.architecture import (
            compare_contracts,
            contract_inventory,
            load_architecture,
        )

        snapshot = load_architecture(ROOT)
        inventory = contract_inventory(ROOT, snapshot)
        contract = next(
            item
            for item in inventory
            if item.id == "CONTRACT-FACTORY-SEMANTIC-OPENAPI"
        )
        result = compare_contracts(
            contract,
            contract,
            "bidirectional",
            base_inventory=inventory,
            head_inventory=inventory,
        )
        self.assertEqual(result.status, "compatible", result.reasons)

    def test_architecture_authority_and_manual_adoption_are_documented(self) -> None:
        readme = (ROOT / "docs/REFERENCE.md").read_text(encoding="utf-8")
        quickstart = (ROOT / "QUICKSTART.md").read_text(encoding="utf-8")
        for relative in (
            "architecture/system.yaml",
            "architecture/rules.yaml",
            "architecture/generated/context.mmd",
            "schemas/architecture-system.schema.json",
            "schemas/architecture-rules.schema.json",
            "scripts/getzilla_architecture.py",
        ):
            self.assertIn(f"](../{relative})", readme, relative)
        self.assertIn("architecture/adoption.json", quickstart)
        self.assertIn('"architecture_id": "ARCH-REPLACE-ME"', quickstart)
        self.assertIn('"schema_version": 1', quickstart)
        self.assertIn('"state": "adopted"', quickstart)
        self.assertIn("marker last", quickstart.lower())

    def test_installer_safety_pivot_is_documented(self) -> None:
        readme = (ROOT / "docs/REFERENCE.md").read_text(encoding="utf-8")
        quickstart = (ROOT / "QUICKSTART.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "DARK_FACTORY_ROADMAP.md").read_text(encoding="utf-8")
        package = ROOT / "engineering/changes/20260826-m2-executable-architecture-015603"
        architecture = (package / "architecture.md").read_text(encoding="utf-8")
        release = (package / "release.md").read_text(encoding="utf-8")
        test_plan = (package / "test-plan.md").read_text(encoding="utf-8")
        package_text = "\n".join(
            (package / name).read_text(encoding="utf-8")
            for name in (
                "architecture.md",
                "requirements.md",
                "test-plan.md",
                "tasks.md",
                "release.md",
                "rollback.md",
            )
        )

        for text in (readme, quickstart):
            self.assertIn("scripts/install_into.py --plan /path/to/your/repo", text)
            materialize = "scripts/install_into.py --materialize-new /path/to/new/repo"
            self.assertEqual(text.count(materialize), 1)
            adjacent_contract = text[text.index(materialize):text.index(materialize) + 1400]
            self.assertIn("Linux", adjacent_contract)
            self.assertIn("descriptor-relative", adjacent_contract)
            self.assertIn("renameat2(RENAME_NOREPLACE)", adjacent_contract)
            self.assertIn("fails closed", adjacent_contract)
            self.assertIn("no fallback", adjacent_contract)
            self.assertIn("--plan", adjacent_contract)
            self.assertIn("normal reviewed source-change", adjacent_contract)
            self.assertIn("`--force` is rejected", text)
            self.assertIn("existing repositories are read-only", text.lower())
            self.assertIn("dependency advice", text.lower())
            self.assertIn("architecture/adoption.json", text)
            self.assertIn("architecture/system.yaml", text)
            self.assertIn("architecture/rules.yaml", text)
            for pattern in (
                r"\b(?:the )?installer (?:updates?|overwrites?|modifies?|merges into) "
                r"(?:an? )?existing (?:repository|checkout|target|consumer)",
                r"\b(?:use|using|with) `?--force`? to "
                r"(?:update|overwrite|modify|merge)",
                r"`--materialize-new` (?:updates?|overwrites?|modifies?|merges) "
                r"(?:an? )?existing (?:repository|checkout|target|consumer)",
            ):
                self.assertIsNone(re.search(pattern, text, re.I), pattern)

        for surface in (architecture, release):
            self.assertIn("Linux", surface)
            self.assertIn("descriptor-relative", surface)
            self.assertIn("renameat2(RENAME_NOREPLACE)", surface)
            self.assertIn("fails closed", surface)
            self.assertIn("no fallback", surface)
            self.assertIn("--plan", surface)
            self.assertIn("normal reviewed source-change", surface)

        reviewed_head = "<reviewed-40-character-head-sha>"
        adoption_base = "25bfbe59ea188d9687b20a9caad19e7db3d031f8"
        # The M2 change package is a frozen record and names the predecessor CLI.
        architecture_cli = "python3 scripts/grok_architecture.py"  # predecessor-record
        self.assertIn(f"{architecture_cli} summary --json", test_plan)
        self.assertIn(
            f"{architecture_cli} diff --base {adoption_base} "
            f"--head {reviewed_head} --json",
            test_plan,
        )
        self.assertIn(
            f"{architecture_cli} fitness --base {adoption_base} "
            f"--head {reviewed_head} --pre-risk red --json",
            test_plan,
        )
        self.assertIn("replace the placeholder", test_plan.lower())
        self.assertIn("never use `head` or `--worktree`", test_plan.lower())

        self.assertIn(
            "docs/superpowers/specs/2026-08-27-m2a-queue-installer-pivot-design.md",
            readme,
        )
        self.assertIn(
            "docs/superpowers/plans/2026-08-27-m2a-queue-installer-pivot.md",
            readme,
        )
        self.assertNotIn(
            "copies the local stack and installs missing required tools",
            readme,
        )
        self.assertNotIn("installs the stack and missing required tools", quickstart)
        self.assertIn("bounded abstract interpreter", roadmap.lower())
        self.assertIn("bounded abstract interpreter", package_text.lower())
        self.assertIn("manual cleanup required: installer ownership is unresolved", package_text)
        self.assertIn("AC-007 remains open", package_text)
        self.assertIn("M2-B", package_text)
        self.assertIn("App-owned", package_text)

    def test_github_actions_workflows_are_pinned_and_read_only(self) -> None:
        import re
        import yaml

        sources = {
            ".github/workflows/getzilla.yml": (ROOT / ".github/workflows/getzilla.yml").read_text(encoding="utf-8"),
            ".github/workflows/getzilla-macos.yml": (ROOT / ".github/workflows/getzilla-macos.yml").read_text(encoding="utf-8"),
            ".github/workflows/windows-full-suite.yml": (
                ROOT / ".github/workflows/windows-full-suite.yml"
            ).read_text(encoding="utf-8"),
            ".getzilla/templates/ci/github-actions-verify.yml": (
                ROOT / ".getzilla/templates/ci/github-actions-verify.yml"
            ).read_text(encoding="utf-8"),
        }
        self.assertEqual(
            sorted(path.name for path in (ROOT / ".github/workflows").iterdir()),
            ["getzilla-macos.yml", "getzilla-public-producer.yml", "getzilla.yml", "windows-full-suite.yml"],
        )
        self.assertFalse((ROOT / ".github/dependabot.yml").exists())
        for rel, source in sources.items():
            with self.subTest(workflow=rel):
                self.assertIn("permissions:\n  contents: read\n", source)
                self.assertIn("persist-credentials: false", source)
                if rel == ".github/workflows/getzilla.yml":
                    jobs = yaml.safe_load(source)["jobs"]
                    signer = jobs["factory-m0-observation"]
                    self.assertEqual(signer["permissions"], {"id-token": "write"})
                    self.assertEqual(signer["needs"], ["linux", "windows"])
                    self.assertEqual(
                        signer["if"],
                        "github.event_name == 'push' && github.ref == 'refs/heads/main' && "
                        "github.repository_id == '1404516308' && needs.linux.result == 'success' && "
                        "needs.windows.result == 'success'",
                    )
                    self.assertEqual(
                        [step["uses"].split("@")[0] for step in signer["steps"] if "uses" in step],
                        ["sigstore/cosign-installer", "actions/upload-artifact"],
                    )
                    self.assertEqual(source.count("\n      id-token: write\n"), 1)
                    source = source.replace("\n      id-token: write\n", "\n")
                for forbidden in ("pull_request_target", "workflow_dispatch", "secrets.", ": write"):
                    self.assertNotIn(forbidden, source)
                references = re.findall(r"uses:\s*(\S+)", source)
                self.assertTrue(references)
                for reference in references:
                    self.assertRegex(reference, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

        # This separate protected control workflow has an explicit dispatch and
        # read-only API token; candidate verification never receives this port.
        producer = (ROOT / '.github/workflows/getzilla-public-producer.yml').read_text(encoding='utf-8')
        self.assertIn('workflow_dispatch:', producer)
        self.assertIn('types: [public-ci-refresh]', producer)
        self.assertIn('permissions:\n  contents: read\n  actions: read\n  pull-requests: read\n', producer)
        self.assertIn('runs-on: [self-hosted, linux, x64, getzilla-public-producer]', producer)
        self.assertIn('timeout-minutes: 10', producer)
        self.assertIn('GITHUB_TOKEN: ${{ github.token }}', producer)
        self.assertIn('"$PUBLIC_PRODUCER_IMAGE" public-prepare', producer)
        self.assertIn('@sha256:[0-9a-f]{64}', producer)
        self.assertIn('--read-only --user 10001:10001', producer)
        self.assertIn('--cap-drop ALL --security-opt no-new-privileges --pids-limit 128', producer)
        for forbidden in ('pull_request_target', ': write', 'secrets.', 'actions/checkout', 'candidate repository commands\n        run:'):
            self.assertNotIn(forbidden, producer)

    def test_linux_only_ci_branch_preserves_main_and_platform_boundaries(self) -> None:
        import yaml

        branch = "l5/linux-only-20261225"
        workflows = ROOT / ".github/workflows"
        gate = yaml.safe_load((workflows / "getzilla.yml").read_text())
        trigger = gate.get("on", gate.get(True))
        self.assertEqual(trigger["push"]["branches"], ["main", branch])
        self.assertEqual(gate["jobs"]["windows"]["if"],
                         "github.ref != 'refs/heads/l5/linux-only-20261225' && "
                         "github.base_ref != 'l5/linux-only-20261225'")
        self.assertEqual(gate["jobs"]["linux"]["needs"],
                         ["linux-core", "linux-core-tests", "live-acceptance",
                          "security-expanded", "platform-install-results"])
        mac = yaml.safe_load((workflows / "getzilla-macos.yml").read_text())
        mac_trigger = mac.get("on", mac.get(True))
        self.assertEqual(mac_trigger["pull_request"]["branches-ignore"], [branch])
        self.assertEqual(mac_trigger["push"]["branches"], ["main"])

    def test_security_pipeline_deadline_ends_before_the_step_timeout(self) -> None:
        import yaml
        from getzilla.security_oci import LIMITS

        gate = yaml.safe_load((ROOT / ".github/workflows/getzilla.yml").read_text(encoding="utf-8"))
        steps = gate["jobs"]["security-expanded"]["steps"]
        main = next(step for step in steps if step.get("name") == "Run all expanded checks with trusted tools and fresh security data")
        # A step that ends at its own timeout leaves no evidence of the cause. The deadline of the owned
        # pipeline must end first and leave the job three minutes for its setup and its evidence.
        self.assertLessEqual(LIMITS["deadline_seconds"], main["timeout-minutes"] * 60 - 180)

    def test_pr_workflow_gates_quickly_and_the_windows_full_suite_runs_nightly(self) -> None:
        # The informational module-by-module Windows suite took ~36 of the ~37 minutes every PR
        # waited for the required `windows` check, while gating nothing (#51). It runs on a
        # schedule instead; the PR jobs keep their names and gating steps.
        import re

        workflows = ROOT / ".github/workflows"
        gate = (workflows / "getzilla.yml").read_text(encoding="utf-8")
        nightly_path = workflows / "windows-full-suite.yml"
        self.assertTrue(nightly_path.is_file())
        nightly = nightly_path.read_text(encoding="utf-8")

        self.assertIn("\n  linux:\n", gate)
        self.assertIn("\n  windows:\n", gate)
        for step in ("Doctor", "Windows-ported tests", "Hooks and CLI smoke", "Annotate smoke failure"):
            self.assertIn(f"- name: {step}\n", gate)
        ported_step = gate.split("- name: Windows-ported tests\n", 1)[1].split("- name:", 1)[0]
        self.assertIn("tests.test_review_source", ported_step)
        self.assertNotIn("module by module", gate)
        self.assertNotIn("continue-on-error", gate)

        self.assertIn("module by module", nightly)
        self.assertIn("runs-on: windows-latest", nightly)
        triggers = nightly.split("\npermissions:", 1)[0]
        self.assertNotIn("workflow_dispatch", triggers)
        self.assertNotIn("pull_request", triggers)
        self.assertNotIn("push:", triggers)
        cron = re.search(r"- cron: \"(\d+) (\S+) \* \* \*\"", triggers)
        self.assertIsNotNone(cron, triggers)
        self.assertNotEqual(int(cron.group(1)), 0)
        self.assertIn("permissions:\n  contents: read\n", nightly)
        self.assertIn("persist-credentials: false", nightly)
        self.assertTrue(set(re.findall(r"uses:\s*(\S+)", nightly)) <= set(re.findall(r"uses:\s*(\S+)", gate)))

    def test_trust_ci_control_plane_is_complete(self) -> None:
        required = (
            "trust-ci/pyproject.toml",
            "trust-ci/README.md",
            "trust-ci/compose.yaml",
            "trust-ci/Dockerfile.api",
            "trust-ci/Dockerfile.worker",
            "trust-ci/runner.Dockerfile",
            "trust-ci/config/policy.example.json",
            "trust-ci/config/trust-store.example.json",
            "trust-ci/sql/001_schema.sql",
            "trust-ci/src/adaptive_trust_ci/api.py",
            "trust-ci/src/adaptive_trust_ci/runner.py",
            "trust-ci/src/adaptive_trust_ci/store.py",
            "trust-ci/src/adaptive_trust_ci/signing.py",
            "trust-ci/tests/test_runner.py",
            "engineering/runbooks/trust-ci-rollout.md",
        )
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), relative)

    def test_local_policy_protects_control_plane(self) -> None:
        policy = json.loads((ROOT / ".getzilla/config/policy.json").read_text(encoding="utf-8"))
        protected = set(policy["protected_paths"])
        for expected in (
            ".github/**",
            ".grok/**",
            ".cursor/**",
            ".getzilla/**",
            "AGENTS.md",
            "trust-ci/**",
        ):
            self.assertIn(expected, protected)
        self.assertTrue(
            "scripts/getzilla_verify.py" in protected or "scripts/getzilla_*.py" in protected,
            "local policy must protect scripts/getzilla_verify.py",
        )

    def test_trust_ci_policy_uses_immutable_sandbox_and_external_status(self) -> None:
        policy = json.loads((ROOT / "trust-ci/config/policy.example.json").read_text(encoding="utf-8"))
        self.assertEqual(policy["authority"], "illustrative-example-only")
        trust_readme = (ROOT / "trust-ci/README.md").read_text(encoding="utf-8")
        self.assertIn("cannot install approval scopes", trust_readme)
        self.assertIn("change branch protection", trust_readme)
        self.assertIn("satisfy the App-owned check", trust_readme)
        self.assertIn("server-mounted policy epoch", trust_readme)
        self.assertIn("exact App-owned Check Run", trust_readme)
        self.assertIn("authoritative", trust_readme.lower())
        self.assertEqual(policy["status_context"], "adaptive-trust-ci/verified")
        image = str(policy["sandbox"]["image"])
        self.assertTrue(
            image.endswith("@sha256:REPLACE_WITH_IMMUTABLE_RUNNER_DIGEST")
            or re.search(r"(?:^sha256:|@sha256:)[0-9a-f]{64}$", image),
            image,
        )
        self.assertEqual(policy["sandbox"]["runtime"], "docker")
        if "repository_profiles" in policy:
            commands = [
                command
                for profile in policy["repository_profiles"]
                for command in profile["commands"]
            ]
        else:
            commands = policy["commands"]
        self.assertTrue(all(command.get("required") is True for command in commands))

    def test_l5_runtime_observation_marks_provider_probes_non_rederivable(self) -> None:
        runbook = (ROOT / "engineering/runbooks/l5-runtime-observation-2026-09-15.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("operator-attested observations", runbook)
        self.assertIn("not durable job rows", runbook)
        self.assertIn("not re-derivable by local verification", runbook)
        self.assertIn("Durable artifact jobs and their source digests are recorded separately", runbook)

    def test_hook_registration_has_required_lifecycle_events(self) -> None:
        hooks = json.loads((ROOT / ".getzilla/config/hooks.json").read_text(encoding="utf-8"))["hooks"]
        for event in (
            "SessionStart",
            "UserPromptSubmit",
            "PreToolUse",
            "PostToolUse",
            "PreCompact",
            "SubagentStart",
            "SubagentStop",
            "Stop",
            "SessionEnd",
        ):
            self.assertIn(event, hooks)

    def test_root_has_no_packaging_marker(self) -> None:
        for name in ("pyproject.toml", "requirements.txt", "setup.py"):
            self.assertFalse((ROOT / name).exists(), name)
        self.assertTrue((ROOT / "trust-ci/pyproject.toml").is_file())



class CommunicationRuleTests(unittest.TestCase):
    def test_ste100_rule_precedes_every_other_rule_in_agents_md(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        sections = [line for line in text.splitlines() if line.startswith("## ")]
        self.assertEqual(sections[0], "## Rule 0: how agents write to people")
        for sentence in (
            "This rule comes before every other rule, including the startup algorithm.",
            "Every message to a person follows ASD-STE100 Simplified Technical English.",
            "In Russian, apply the same rules to Russian text.",
            "- Use simple, common words.",
            "- Put one idea in each sentence.",
        ):
            self.assertIn(sentence, text)

    def test_getzilla_defects_go_to_issues_here_and_in_consumers(self) -> None:
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("## Getzilla defects go to issues", agents)
        self.assertIn("Every defect in Getzilla itself goes to a GitHub issue in `Dimkox/Getzilla`.", agents)
        self.assertIn("and creating, updating, commenting on and closing its own GitHub issues.", agents)
        self.assertIn("- Never put secrets, private data or copy-paste exploit commands into an issue.", agents)
        consumer = (ROOT / ".getzilla/templates/consumer-AGENTS.md.tmpl").read_text(encoding="utf-8")
        self.assertIn("## Getzilla defects", consumer)
        self.assertIn("file it only when the owner explicitly allows that", consumer)
        self.assertIn("Never include secrets, customer data, proprietary code of this repository", consumer)
        skill = (ROOT / ".agents/skills/getzilla-delivery/SKILL.md").read_text(encoding="utf-8")
        self.assertIn('Follow the "Getzilla defects" rule in `AGENTS.md`', skill)

    def test_agent_pool_scales_to_one_worker_per_logical_cpu(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("up to one per verified effective logical CPU", text)
        self.assertIn("share any idle cores and threads", text)

    def test_l5_autonomy_keeps_exact_grants_and_human_risk_decisions(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for phrase in (
            "## L5 autonomy",
            "The agent decides process calls itself.",
            "standing consent covers merge, tag and release of the project's own repository",
            "green on the exact head SHA",
            "The wildcard scope stays forbidden.",
            "Production mutation, deploy, other external writes and security approvals still need an explicit human decision.",
            "## Local delegated grants",
        ):
            self.assertIn(phrase, text)

    def test_mutation_probes_only_for_critical_code(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for phrase in (
            "Mutation probes are required only for critical code.",
            "policy and permission parsers",
            "data deletion",
            "mutation: skipped (non-critical)",
            "reviewed-tree-modified: no",
        ):
            self.assertIn(phrase, text)

    def test_reviews_are_lean(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for phrase in ("## Lean reviews", "security, double writes and tests", "idempotency", "Give findings as a short list."):
            self.assertIn(phrase, text)
        self.assertNotIn("Store every complete report", text)

    def test_low_severity_findings_are_batched(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for phrase in (
            "Collect Low-severity findings into one issue.",
            "Fix them together in one later PR.",
            "Low-severity findings do not block a merge.",
        ):
            self.assertIn(phrase, text)

    def test_merge_discipline_and_no_public_exploits(self) -> None:
        text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for phrase in (
            "## Merge discipline",
            "gh pr merge --match-head-commit",
            "including threads from bot reviewers such as Codex",
            "Never use `--admin`.",
            "Never bypass branch protection.",
            "Describe the hole, not the weapon.",
        ):
            self.assertIn(phrase, text)


STARTUP_DOCUMENTS = (
    "AGENTS.md",
    "START_HERE.md",
    "engineering/runbooks/agent-procedures.md",
    "engineering/runbooks/domain-rules.md",
    "engineering/runbooks/start-here-history.md",
)


def _heading_slugs(text: str) -> set[str]:
    slugs = set()
    for line in text.splitlines():
        match = re.match(r"^#{1,6} (.+)$", line)
        if match:
            slug = re.sub(r"[^\w\- ]", "", match.group(1).strip().lower())
            slugs.add(slug.replace(" ", "-"))
    return slugs


class StartupContextBudgetTests(unittest.TestCase):
    def test_always_loaded_startup_files_stay_inside_client_budgets(self) -> None:
        # Codex stops reading project instructions after project_doc_max_bytes (32 KiB by
        # default); a longer AGENTS.md silently loses its tail. START_HERE is read on every
        # fresh start, so history belongs in the linked snapshot instead.
        self.assertLessEqual(len((ROOT / "AGENTS.md").read_bytes()), 32 * 1024)
        self.assertLessEqual(len((ROOT / "START_HERE.md").read_bytes()), 6 * 1024)

    def test_startup_documents_link_to_existing_files_and_headings(self) -> None:
        for relative in STARTUP_DOCUMENTS:
            source = ROOT / relative
            text = source.read_text(encoding="utf-8")
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if re.match(r"^[a-z]+://", target) or target.startswith("mailto:"):
                    continue
                path_part, _, anchor = target.partition("#")
                resolved = (source.parent / path_part).resolve() if path_part else source
                with self.subTest(document=relative, target=target):
                    self.assertTrue(resolved.exists(), target)
                    if anchor and resolved.suffix == ".md":
                        self.assertIn(anchor, _heading_slugs(resolved.read_text(encoding="utf-8")))

    def test_moved_procedures_keep_their_complete_text(self) -> None:
        procedures = (ROOT / "engineering/runbooks/agent-procedures.md").read_text(encoding="utf-8")
        for phrase in (
            "taskset -c 0-27 nproc",
            "conservatively round quota capacity down, with one worker minimum",
            "docs_state_scope.evidence_kind",
            "`GETZILLA_VERIFY_FORCE_FULL=1`",
            "getzilla cleanup snapshot --remove <path>",
            "reviewed-context-digest: <64 lowercase hex>",
            "Legacy tracked report-only deltas",
            "at most 50 added plus deleted code lines",
            "an inclusive 72-hour limit",
            "`adaptive_trust_ci.customers`",
            "Installed projects generate only their selected adapters.",
            "Both old and new callers reject pre-handoff grants",
        ):
            self.assertIn(phrase, procedures)
        domain = (ROOT / "engineering/runbooks/domain-rules.md").read_text(encoding="utf-8")
        for phrase in ("## Bitrix rules", "Prefer D7 APIs", "outbox", "Destructive migrations require",
                       "## AI engineering rules"):
            self.assertIn(phrase, domain)
        skill = (ROOT / ".agents/skills/getzilla-delivery/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Pending scope is bounded to 16 entries", skill)
        self.assertIn("--expected-epoch N --expected-revision N --request-id ID", skill)
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for target in ("engineering/runbooks/agent-procedures.md", "engineering/runbooks/domain-rules.md",
                       ".agents/skills/getzilla-delivery/SKILL.md#unfinished-task-and-scope"):
            self.assertIn(target, agents)


if __name__ == "__main__":
    unittest.main()
