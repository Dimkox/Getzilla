from __future__ import annotations

import contextlib
import hashlib
import json
import importlib.util
import io
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests._support import public_source_copy
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
# The child of test_archived_engine_verifier_runs_complete_installed_factory_inventory runs the complete
# installed Factory inventory. On the GitHub runner that inventory took 150-172 s on 2026-12-07
# (linux-core: "Ran 1667 tests in 172.388s", run 47825801958) and it grows with every pull request that
# adds Factory tests; the earlier fixed limit of 180 s made linux-core-tests (3) fail three times in a row
# on main f6430ff0 and on #789 (issue #799). Owner's decision 2026-12-07: 900 s, the same as the outer
# limit of the Factory PostgreSQL cell (_FACTORY_POSTGRES_EXIT_TIMEOUT_SECONDS).
INSTALLED_FACTORY_UNIT_TIMEOUT_SECONDS = 900
CLOSED_BASELINE_METADATA = b'{"tools":[],"workflow_sources":{"components":[]}}\n'
SPEC = importlib.util.spec_from_file_location("install_into", ROOT / "scripts/install_into.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def _snapshot(root: Path) -> tuple[tuple[object, ...], ...]:
    if not os.path.lexists(root):
        return ((".", "absent"),)
    records: list[tuple[object, ...]] = []
    paths = [root, *sorted(root.rglob("*"), key=lambda item: item.as_posix())]
    for path in paths:
        metadata = os.lstat(path)
        relative = "." if path == root else path.relative_to(root).as_posix()
        kind = (
            "symlink"
            if stat.S_ISLNK(metadata.st_mode)
            else "file"
            if stat.S_ISREG(metadata.st_mode)
            else "directory"
            if stat.S_ISDIR(metadata.st_mode)
            else "special"
        )
        content: object = None
        if kind == "file":
            content = path.read_bytes()
        elif kind == "symlink":
            content = os.readlink(path)
        records.append(
            (
                relative,
                kind,
                stat.S_IMODE(metadata.st_mode),
                metadata.st_dev,
                metadata.st_ino,
                metadata.st_size,
                metadata.st_mtime_ns,
                content,
            )
        )
    return tuple(records)


def _stage_names(parent: Path) -> list[str]:
    return sorted(path.name for path in parent.glob(".adaptive-install-*"))


def _broken_local_links(document: Path, root: Path) -> list[str]:
    broken = []
    for destination in re.findall(r"\[[^\]]*\]\(([^\s)]+)\)", document.read_text()):
        link = urlsplit(destination)
        if link.scheme or link.netloc or not link.path:
            continue
        target = (document.parent / unquote(link.path)).resolve()
        if not target.is_relative_to(root.resolve()) or not target.exists():
            broken.append(destination)
    return broken


class InstallerTests(unittest.TestCase):
    def test_live_entrypoints_have_install_closure_and_target_owned_architecture(self) -> None:
        with patch('subprocess.Popen', side_effect=AssertionError('unmocked child forbidden')), \
                patch('socket.socket.connect', side_effect=AssertionError('unmocked network forbidden')):
            required = {'scripts/getzilla_live.py', 'scripts/getzilla_live_lifecycle.py',
                        'docs/isolated-ci-acceptance.md'}
            self.assertTrue(required <= set(MODULE.MANAGED_FILES))
            config = json.loads((ROOT/'.getzilla/config/managed.json').read_text())
            self.assertTrue({'getzilla_live.py','getzilla_live_lifecycle.py'} <= set(config['scripts']))
            self.assertNotIn('architecture/system.yaml', MODULE.MANAGED_FILES)
            self.assertNotIn('architecture/rules.yaml', MODULE.MANAGED_FILES)
            self.assertFalse(any(path.startswith('trust-ci/') for path in MODULE.MANAGED_DIRS))
            core = MODULE.PayloadSelection(())
            factory = MODULE.PayloadSelection((), factory=True)
            for path in required:
                self.assertTrue(core.includes(path))
                self.assertTrue(factory.includes(path))
            self.assertFalse(core.includes('factory/tests/run_live_suite.py'))
            self.assertTrue(factory.includes('factory/tests/run_live_suite.py'))

    def test_factory_support_has_exact_component_ownership(self) -> None:
        support = {
            'engineering/contracts/openapi/factory-result-admission.v2.json',
            'scripts/getzilla_m8.py',
            'scripts/getzilla_landing_publish.py',
            'scripts/getzilla_factory_intake.py',
            'scripts/getzilla_product_acceptance.py',
            'scripts/getzilla_native_release_host.py',
            'scripts/getzilla_native_release_package.py',
            'scripts/package_stack.py',
            'delivery/src/getzilla_delivery/application_recovery.py',
            'delivery/src/getzilla_delivery/application_target.py',
            'delivery/src/getzilla_delivery/landing_filesystem.py',
            'delivery/src/getzilla_delivery/landing_publication.py',
            'delivery/src/getzilla_delivery/landing_publication_contracts.py',
        }
        full = {entry.path for entry in MODULE.build_payload(ROOT)}
        factory = {entry.path for entry in MODULE.build_payload(ROOT, selection=MODULE.PayloadSelection((), factory=True))}
        core = {entry.path for entry in MODULE.build_payload(ROOT, selection=MODULE.PayloadSelection(()))}
        self.assertTrue(support <= full)
        self.assertTrue(support <= factory)
        self.assertFalse(support & core)
        for path in support:
            self.assertEqual(MODULE.component_of(path), 'factory', path)
        from getzilla import factory_tests
        self.assertEqual(set(factory_tests._INPUT_FILES), support | {'factory/pyproject.toml','factory/uv.lock'})
        self.assertEqual({path for path in full if path.startswith('delivery/')},
                         {path for path in support if path.startswith('delivery/')})
        core_proofs = {'engineering/verification-dispositions.json',
                       'engineering/vendor-custody/bmad-whitespace.json',
                       'engineering/vendor-custody/bmad-whitespace.md'}
        self.assertTrue(core_proofs <= core)
        self.assertTrue(core_proofs.isdisjoint(support))
        self.assertEqual({path for path in full if path.startswith('engineering/')},
                         {path for path in support if path.startswith('engineering/')} | core_proofs)
        self.assertIn('factory/tests/json_schema_subset.py', full)
        self.assertNotIn('PROJECT_STATE.json', full)
        self.assertFalse(any(path.startswith(('tests/', 'side-projects/')) for path in full))

    @unittest.skipUnless(os.name == 'posix' and sys.version_info >= (3, 11),
                         'Factory publication controls require POSIX and Python >=3.11')
    def test_installed_factory_controls_use_only_their_payload(self) -> None:
        # Isolated Python disables ambient PYTHONPATH and the source checkout.
        # Collect every module, then execute the affected offline contracts.
        code = '''
import importlib, pathlib, sys, unittest
root = pathlib.Path(sys.argv[1]).resolve()
sys.path[:0] = [str(root / path) for path in ('.', '.getzilla', 'factory/src', 'delivery/src')]
loader = unittest.TestLoader()
suite = loader.discover(str(root / 'factory/tests'), top_level_dir=str(root))
assert not loader.errors, '\\n'.join(loader.errors)
expected = {'factory.tests.' + path.stem for path in (root / 'factory/tests').glob('test_*.py')}
assert expected and expected <= set(sys.modules)
for name in expected | {'getzilla_factory.owner_autonomy', 'getzilla_delivery.landing_filesystem',
                        'getzilla_delivery.landing_publication', 'getzilla_delivery.landing_publication_contracts',
                        'scripts.getzilla_m8', 'scripts.getzilla_landing_publish', 'scripts.getzilla_factory_intake',
                        'scripts.getzilla_product_acceptance','scripts.getzilla_native_release_host',
                        'scripts.getzilla_native_release_package','scripts.package_stack',
                        'getzilla_delivery.application_recovery','getzilla_delivery.application_target'}:
    module = importlib.import_module(name)
    assert pathlib.Path(module.__file__).resolve().is_relative_to(root), name
assert suite.countTestCases() > 0
targets = sys.argv[2:] or ['factory.tests.test_owner_autonomy', 'factory.tests.test_decision_contracts',
    'factory.tests.test_landing_publication_cli',
    'factory.tests.test_product_loop_e2e',
    'factory.tests.test_native_release_package', 'factory.tests.test_native_release_host',
    'factory.tests.test_result_admission_api.ResultEnvelopeV2Tests.test_v2_schema_and_openapi_embed_the_same_canonical_contract']
result = unittest.TextTestRunner(verbosity=1).run(loader.loadTestsFromNames(targets))
raise SystemExit(0 if result.wasSuccessful() and result.testsRun and not result.skipped else 1)
'''
        with public_source_copy(ROOT) as source, tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'consumer'
            MODULE.materialize_new(source, target, selection=MODULE.PayloadSelection.full_layout())

            def run(*targets):
                # The publisher validates every ancestor. A checkout may have a
                # shared parent, so only this child's owned runtime fixture uses
                # the OS temporary filesystem; process-wide TMPDIR is unchanged.
                with tempfile.TemporaryDirectory(prefix='factory-installed-control-', dir=os.path.realpath('/tmp')) as child_temp:
                    environment = dict(os.environ, TMPDIR=child_temp, TEMP=child_temp, TMP=child_temp)
                    return subprocess.run([sys.executable, '-I', '-c', code, str(target), *targets],
                                          cwd=target, env=environment, text=True, capture_output=True, timeout=90)

            def run_acceptance():
                with tempfile.TemporaryDirectory(prefix='factory-installed-control-', dir=os.path.realpath('/tmp')) as child_temp:
                    environment = dict(os.environ, TMPDIR=child_temp, TEMP=child_temp, TMP=child_temp)
                    return subprocess.run([sys.executable, '-I', str(target / 'scripts/getzilla_product_acceptance.py'),
                                           '--fixture-only'], cwd=target, env=environment,
                                          text=True, capture_output=True, timeout=90)

            self.assertFalse((target / 'tests').exists())
            acceptance = run_acceptance()
            self.assertEqual(acceptance.returncode, 0, acceptance.stdout + acceptance.stderr)
            report = json.loads(acceptance.stdout)
            self.assertEqual(report['fixture_status'], 'pass')
            self.assertIs(report['qualified'], False)
            self.assertEqual(report['live']['status'], 'not_run')
            self.assertEqual({row['stage']: row['executed'] for row in report['stages']},
                             {'source_graph': 1, 'claim': 3, 'lifecycle_recovery': 3, 'telemetry': 3})
            self.assertTrue(all(row['status'] == 'pass' and row['errors'] == 0 for row in report['stages']))
            source_fixture = target / 'factory/tests/test_product_source_fixture.py'
            fixture_bytes = source_fixture.read_bytes()
            source_fixture.unlink()
            try:
                incomplete = run_acceptance()
                self.assertEqual(incomplete.returncode, 1, incomplete.stdout + incomplete.stderr)
                failed = json.loads(incomplete.stdout)
                self.assertIs(failed['qualified'], False)
                self.assertEqual(failed['fixture_status'], 'fail')
                source_stage, = (row for row in failed['stages'] if row['stage'] == 'source_graph')
                self.assertEqual((source_stage['status'], source_stage['errors']), ('fail', 1))
            finally:
                source_fixture.write_bytes(fixture_bytes)
            result = run()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            helper = target / 'factory/tests/json_schema_subset.py'
            content = helper.read_bytes()
            helper.unlink()
            missing_helper = run()
            self.assertNotEqual(missing_helper.returncode, 0, 'missing helper silently used another checkout')
            self.assertIn('json_schema_subset', missing_helper.stderr)
            helper.write_bytes(content)
            contract = target / 'engineering/contracts/openapi/factory-result-admission.v2.json'
            contract.unlink()
            missing_contract = run('factory.tests.test_result_admission_api.ResultEnvelopeV2Tests.test_v2_schema_and_openapi_embed_the_same_canonical_contract')
            self.assertNotEqual(missing_contract.returncode, 0, 'missing OpenAPI input silently passed')
            self.assertIn('factory-result-admission.v2.json', missing_contract.stderr)

    @unittest.skipUnless(os.name == 'posix' and sys.version_info >= (3, 11),
                         'Factory publication controls require POSIX and Python >=3.11')
    def test_archived_engine_verifier_runs_complete_installed_factory_inventory(self):
        code = """
import hashlib, json, pathlib, sys
root = pathlib.Path.cwd()
sys.path.insert(0, str(root / '.getzilla'))
from getzilla import verification
from getzilla.verification_failure_excerpt import factory_diagnostic
assert 'getzilla.zip' in verification.__file__, verification.__file__
result = verification._factory_unit(root)[0]
evidence = result.details[0] if result.details else {}
digests = {'collected_ids': hashlib.sha256(json.dumps(evidence.get('collected_ids'), sort_keys=True).encode()).hexdigest(),
           'source_inventory': hashlib.sha256(json.dumps(evidence.get('binding', {}).get('source_inventory'), sort_keys=True).encode()).hexdigest()}
print(json.dumps({'status': result.status, 'summary': result.summary,
                  'factory_diagnostic': factory_diagnostic(evidence, outcome=result.status, digests=digests),
                  'problems': evidence.get('problems'),
                  'collected': evidence.get('collected'),
                  'executed': len(evidence.get('executed', [])),
                  'qualified_skips': len(evidence.get('skipped', [])),
                  'required': len(evidence.get('required_ids', [])),
                  'collected_ids_digest': digests['collected_ids'],
                  'source_inventory_digest': digests['source_inventory'],
                  'unqualified_skips': evidence.get('unqualified_skips')}))
"""
        with public_source_copy(ROOT) as source, \
                tempfile.TemporaryDirectory(prefix='g315-', dir=os.path.realpath('/tmp')) as temporary, \
                tempfile.TemporaryDirectory(prefix='g-', dir=os.path.realpath('/tmp')) as child_temp:
            target = Path(temporary) / 'c'
            selection = MODULE.PayloadSelection((), factory=True, engine_archive=True)
            MODULE.materialize_new(source, target, selection=selection)
            self.assertTrue((target / MODULE.ENGINE_ARCHIVE).is_file())
            vendor = Path('.getzilla/config/license-exception-inputs/factory-source-delivery-v1/vendor')
            retained = {p.relative_to(source) for p in (source / vendor).rglob('*') if p.is_file()}
            installed = {p.relative_to(target) for p in (target / vendor).rglob('*') if p.is_file()}
            self.assertTrue(retained)
            self.assertEqual(installed, retained)
            for relative in sorted(retained):
                self.assertEqual((target / relative).read_bytes(), (source / relative).read_bytes(), relative)
            environment = dict(os.environ, TMPDIR=child_temp, TEMP=child_temp, TMP=child_temp)
            started = time.monotonic()
            result = subprocess.run([sys.executable, '-I', '-c', code], cwd=target,
                                    env=environment, text=True, capture_output=True,
                                    timeout=INSTALLED_FACTORY_UNIT_TIMEOUT_SECONDS)
            elapsed = round(time.monotonic() - started, 1)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            evidence = json.loads(result.stdout)
            from getzilla.verification_failure_excerpt import factory_assertion_message
            with patch.object(self, 'longMessage', False):
                self.assertEqual(evidence['status'], 'pass', factory_assertion_message(evidence))
            self.assertGreater(evidence['collected'], 0)
            self.assertGreater(evidence['executed'], 0)
            self.assertEqual(evidence['unqualified_skips'], [])
            print('installed-factory-unit ' + json.dumps(dict(evidence, child_seconds=elapsed), sort_keys=True))

    @unittest.skipUnless(sys.version_info >= (3, 11), "Factory controls require Python >=3.11")
    def test_archived_engine_verifier_rejects_consumer_package_shadowing(self):
        code = """
import json, pathlib, sys
root = pathlib.Path.cwd()
sys.path.insert(0, str(root / '.getzilla'))
from getzilla import verification
from getzilla.verification_failure_excerpt import factory_diagnostic
assert 'getzilla.zip' in verification.__file__, verification.__file__
result = verification._factory_unit(root)[0]
evidence = result.details[0] if result.details else {}
print(json.dumps({'status': result.status, 'summary': result.summary,
                  'factory_diagnostic': factory_diagnostic(evidence, outcome=result.status),
                  'stderr': result.stderr[-1000:], 'collected': evidence.get('collected'),
                  'executed': len(evidence.get('executed', []))}))
"""
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'consumer'
            selection = MODULE.PayloadSelection((), factory=True, engine_archive=True)
            MODULE.materialize_new(ROOT, target, selection=selection)
            # Bound the launch regression to one real case; complete installed
            # source discovery has its own archive control above.
            import shutil
            shutil.rmtree(target / 'factory/tests')
            (target / 'factory/tests').mkdir()
            (target / 'factory/tests/__init__.py').touch()
            (target / 'factory/tests/test_probe.py').write_text(
                "import unittest\nclass Probe(unittest.TestCase):\n def test_probe(self): pass\n")
            (target / 'getzilla').mkdir()
            (target / 'getzilla/__init__.py').write_text("raise RuntimeError('consumer shadowed selected engine')\n")
            result = subprocess.run([sys.executable, '-I', '-c', code], cwd=target,
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            evidence = json.loads(result.stdout)
            from getzilla.verification_failure_excerpt import factory_assertion_message
            with patch.object(self, 'longMessage', False):
                self.assertEqual(evidence['status'], 'pass', factory_assertion_message(evidence))
            self.assertEqual(evidence['collected'], 1)
            self.assertEqual(evidence['executed'], 1)

    def test_factory_consumer_payload_keeps_complete_discovery_sources(self) -> None:
        entries = MODULE.build_payload(ROOT)
        names = [entry.path for entry in entries]
        expected = {path.relative_to(ROOT).as_posix() for path in (ROOT / 'factory/tests').rglob('*.py')
                    if '__pycache__' not in path.parts}
        self.assertTrue(expected <= set(names), sorted(expected - set(names)))
        self.assertEqual(len(names), len(set(names)), 'a managed file must be published only once')
        self.assertTrue({'scripts/getzilla_security.py', 'scripts/getzilla_live.py',
                         'scripts/getzilla_live_lifecycle.py', 'scripts/getzilla_ci_admission.py'} <= set(names))

    def test_factory_procfs_applicability_names_only_the_ten_existing_dependent_cases(self):
        from getzilla.factory_tests import skip_allowance
        dependent = (
            'test_crc_and_encrypted_members_fail_closed',
            'test_descriptor_lifecycle_close_constructor_rollback_and_hostile_replay_are_bounded',
            'test_exact_archive_bounds_are_admitted',
            'test_external_hardlinks_in_object_generation_manifest_and_active_fail_closed',
            'test_hostile_zip_matrix_preserves_old_active',
            'test_manifest_tamper_and_generation_symlink_are_rejected',
            'test_registry_callback_cannot_redirect_object_writes_or_reads',
            'test_replay_rechecks_digest_origin_and_lifecycle_authority',
            'test_restart_and_tenant_repository_symlink_isolation',
            'test_thread_and_process_competitors_converge_and_reconcile',
        )
        prefix = 'factory.tests.test_vibevm_store.VibeVMStoreTests.'
        reason = ('unsupported-procfs-store', 'requires Linux procfs descriptor reopening')
        for method in dependent:
            with self.subTest(method=method):
                self.assertEqual(skip_allowance(prefix + method, {'procfs_descriptor_reopen': False}), reason)
                for fact in (True, None, 0, 'false'):
                    self.assertIsNone(skip_allowance(prefix + method, {'procfs_descriptor_reopen': fact}))
                self.assertIsNone(skip_allowance(prefix + method, {}))
        portable = ('test_provenance_is_exact_and_data_only', 'test_resolve_rechecks_authoritative_graph',
                    'test_boot_marker_injection_and_corruption_fail',
                    'test_root_must_be_owner_pinned_and_not_writable_by_others',
                    'test_missing_procfs_refuses_before_registry_callback_or_data_writes',
                    'test_procfs_probe_closes_owned_descriptors_and_refuses_wrong_identity', 'test_future_unlisted')
        for method in portable:
            self.assertIsNone(skip_allowance(prefix + method, {'procfs_descriptor_reopen': False}))

    def test_factory_procfs_fact_is_measured_and_closes_its_owned_descriptors(self):
        from getzilla import factory_tests
        probe = getattr(factory_tests, '_procfs_descriptor_reopen', None)
        self.assertTrue(callable(probe), 'report applicability requires an independent native fact')
        opened, actual_open = [], os.open
        def track(*args, **kwargs):
            descriptor = actual_open(*args, **kwargs)
            opened.append(descriptor)
            return descriptor
        with patch.object(factory_tests.os, 'open', side_effect=track):
            self.assertIs(type(probe()), bool)
        for descriptor in set(opened):
            with self.assertRaises(OSError):
                os.fstat(descriptor)
        with patch.object(factory_tests.os, 'open', side_effect=FileNotFoundError):
            self.assertFalse(probe())
        # Controlled descriptor backends prove both outcomes even on a host
        # without procfs. This is not a native Linux qualification claim.
        with tempfile.TemporaryDirectory(prefix='public-procfs-identity-') as temporary:
            for same in (True, False):
                opened.clear()
                def controlled_open(path, flags):
                    if not opened:
                        self.assertEqual(path, '/')
                        descriptor = actual_open(temporary, flags)
                    else:
                        self.assertEqual(path, f'/proc/self/fd/{opened[0]}')
                        descriptor = os.dup(opened[0]) if same else actual_open('/', flags)
                    opened.append(descriptor)
                    return descriptor
                with patch.object(factory_tests.sys, 'platform', 'linux'), \
                        patch.object(factory_tests.os, 'open', side_effect=controlled_open):
                    self.assertIs(probe(), same)
                self.assertEqual(len(opened), 2)
                for descriptor in set(opened):
                    with self.assertRaises(OSError):
                        os.fstat(descriptor)

    def test_factory_payload_contains_every_bound_regular_input(self):
        from getzilla.factory_tests import source_inventory
        selection = MODULE.PayloadSelection((), factory=True, engine_archive=True)
        payload = {entry.path: entry for entry in MODULE.build_payload(ROOT, selection=selection)}
        inventory = source_inventory(ROOT)
        self.assertIn('factory/tests/fixtures/codex-0.152.1/success.jsonl', inventory)
        for name, digest in inventory.items():
            with self.subTest(path=name):
                self.assertIn(name, payload)
                self.assertEqual(hashlib.sha256(payload[name].content).hexdigest(), digest)

    def test_runtime_state_is_never_walked_or_counted(self) -> None:
        # A Getzilla checkout used as a workspace fills .getzilla/runtime with worktrees and receipts.
        # They are not payload and must not hit the managed-source entry limit (install plans failed with
        # "managed source entry limit exceeded" on a checkout with ~578k runtime entries). The source is a
        # private copy of the tracked files, so parallel tests never see the bulk runtime.
        listing = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "getzilla"
            for raw in listing.split(b"\0"):
                if not raw:
                    continue
                relative = raw.decode("utf-8")
                origin = ROOT / relative
                if not origin.is_file() or origin.is_symlink():
                    continue
                destination = source / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(origin.read_bytes())
                destination.chmod(origin.stat().st_mode & 0o777)
            nested = source / ".getzilla" / "runtime" / "worktrees" / "big"
            nested.mkdir(parents=True)
            for index in range(MODULE.MAX_MANAGED_SOURCE_ENTRIES + 10):
                (nested / f"f{index}").touch()
            payload = MODULE.build_payload(source)
        runtime_paths = sorted(entry.path for entry in payload if entry.path.startswith(".getzilla/runtime/"))
        self.assertEqual(runtime_paths, [".getzilla/runtime/.gitignore", ".getzilla/runtime/.gitkeep"])

    def test_installed_grok_skills_equal_canonical_sources(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'consumer'
            MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            for source in (target / '.agents/skills').rglob('*'):
                if source.is_file():
                    relative = source.relative_to(target / '.agents/skills')
                    self.assertEqual((target / '.grok/skills' / relative).read_bytes(), source.read_bytes(), str(relative))


    def test_installed_root_hook_aliases_delegate_and_preserve_fallback(self) -> None:
        names = {
            'session_start.py', 'user_prompt_submit.py', 'pre_tool_use.py',
            'post_tool_use.py', 'pre_compact.py', 'subagent_start.py',
            'subagent_stop.py', 'stop_gate.py', 'session_end.py',
        }
        template = ROOT / MODULE.ROOT_HOOK_SHIM_TEMPLATE
        expected_bytes = template.read_bytes()
        expected_mode = stat.S_IMODE(template.stat().st_mode)
        self.assertEqual(MODULE.ROOT_HOOK_SHIMS, names)
        for profile in ('generic', 'bitrix'):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                payload = MODULE.build_payload(ROOT, profile_kind=profile)
                entries = {entry.path: entry for entry in payload}
                self.assertTrue(names <= entries.keys())
                root = Path(tmp) / 'consumer'
                with patch.object(MODULE, 'build_payload', return_value=payload):
                    MODULE.materialize_new(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
                for name in sorted(names):
                    with self.subTest(name=name):
                        self.assertEqual(entries[name].content, expected_bytes)
                        self.assertEqual(entries[name].mode, expected_mode)
                        alias = root / name
                        self.assertFalse(alias.is_symlink())
                        self.assertEqual(alias.read_bytes(), expected_bytes)
                        self.assertEqual(stat.S_IMODE(alias.stat().st_mode), expected_mode)
                        canonical = root / '.getzilla/hooks' / name
                        canonical.write_text('import json, sys\nfrom pathlib import Path\nprint(json.dumps({"name": Path(sys.argv[0]).name, "payload": json.load(sys.stdin)}))\n')
                        result = subprocess.run([sys.executable, name], cwd=root, input='{"sentinel": 1}', text=True, capture_output=True, timeout=10)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(json.loads(result.stdout), {'name': name, 'payload': {'sentinel': 1}})
                        canonical.unlink()
                        fallback = subprocess.run([sys.executable, name], cwd=root, input='{}', text=True, capture_output=True, timeout=10)
                        if name == 'pre_tool_use.py':
                            self.assertEqual(fallback.returncode, 2, fallback.stderr)
                            refusal = json.loads(fallback.stdout)
                            self.assertEqual(refusal['decision'], 'deny')
                            self.assertEqual(refusal['hookSpecificOutput']['permissionDecision'], 'deny')
                        else:
                            self.assertEqual(fallback.returncode, 0, fallback.stderr)
                            self.assertEqual(json.loads(fallback.stdout), {})

    def test_hook_aliases_use_the_inventoried_template_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source'
            template = source / MODULE.ROOT_HOOK_SHIM_TEMPLATE
            template.parent.mkdir(parents=True)
            old = (ROOT / MODULE.ROOT_HOOK_SHIM_TEMPLATE).read_bytes()
            template.write_bytes(old)
            template.chmod(0o640)
            (source / MODULE.CONSUMER_AGENTS_TEMPLATE).write_text('fixture consumer contract\n')
            metadata = source / '.getzilla/config/toolchain.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_bytes(CLOSED_BASELINE_METADATA)
            original_read = MODULE._SourceTree.read
            reads = []
            def mutate_after_bound_read(tree, relative, limit, expected_identity=None):
                result = original_read(tree, relative, limit, expected_identity)
                if relative == MODULE.ROOT_HOOK_SHIM_TEMPLATE:
                    reads.append(expected_identity)
                    template.write_bytes(old + b'\n# changed after validated inventory read\n')
                    template.chmod(0o600)
                return result
            with patch.object(MODULE, 'MANAGED_DIRS', ('.getzilla',)), \
                 patch.object(MODULE, 'MANAGED_FILES', tuple(sorted(MODULE.ROOT_HOOK_SHIMS))), \
                 patch.object(MODULE._SourceTree, 'read', mutate_after_bound_read):
                payload = {entry.path: entry for entry in MODULE.build_payload(source)}
            self.assertEqual(len(reads), 1)
            self.assertIsNotNone(reads[0])
            for name in MODULE.ROOT_HOOK_SHIMS:
                self.assertEqual(payload[name].content, payload[MODULE.ROOT_HOOK_SHIM_TEMPLATE].content)
                self.assertEqual(payload[name].content, old)
                if os.name == 'posix':  # Windows keeps only a read-only bit
                    self.assertEqual(payload[name].mode, 0o640)

    def test_installed_fixture_reset_leaf_is_byte_identical_and_importable(self) -> None:
        relative = "factory/tests/postgres_fixture_reset.py"
        for profile in ("generic", "bitrix"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                payload = MODULE.build_payload(ROOT, profile_kind=profile)
                self.assertIn(relative, {entry.path for entry in payload})
                target = Path(tmp) / "consumer"
                with patch.object(MODULE, "build_payload", return_value=payload):
                    MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                self.assertEqual((target / relative).read_bytes(), (ROOT / relative).read_bytes())
                for directory, module in ((target, "factory.tests.postgres_fixture_reset"),
                                          (target / "factory/tests", "postgres_fixture_reset")):
                    result = subprocess.run([sys.executable, "-c",
                        f"import {module} as m; assert callable(m.reset_fixture_tables)"],
                        cwd=directory, capture_output=True, text=True, timeout=10,
                        env={key: value for key, value in os.environ.items() if key != "PYTHONPATH"})
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_disposable_exit_full_suite_timeout_is_bounded_and_has_growth_margin(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "disposable_exit_timeout_contract",
            ROOT / "factory/tests/run_disposable_exit.py",
        )
        runner = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(runner)

        self.assertEqual(300, runner._DEFAULT_COMMAND_TIMEOUT_SECONDS)
        self.assertEqual(720, runner._FULL_SUITE_TIMEOUT_SECONDS)
        self.assertGreaterEqual(
            runner._FULL_SUITE_TIMEOUT_SECONDS,
            2 * runner._DEFAULT_COMMAND_TIMEOUT_SECONDS,
        )
        self.assertLessEqual(runner._FULL_SUITE_TIMEOUT_SECONDS, 15 * 60)

    def test_installed_link_audit_detects_missing_and_escaping_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "consumer"
            root.mkdir()
            (root / "present.md").write_text("present\n")
            (root.parent / "outside.md").write_text("outside\n")
            document = root / "README.md"
            document.write_text(
                "[valid](present.md#section) [missing](missing.md) "
                "[escape](../outside.md) [upstream](https://example.com/docs)\n"
            )
            self.assertEqual(_broken_local_links(document, root),
                             ["missing.md", "../outside.md"])

    def test_materialized_consumer_documentation_is_portable(self) -> None:
        for profile in ("generic", "bitrix"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "consumer"
                # The public absent-target installer defaults to generic; exercise
                # its real writer with each explicitly constructed profile payload.
                payload = MODULE.build_payload(ROOT, profile_kind=profile)
                with patch.object(MODULE, "build_payload", return_value=payload):
                    MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                readme = target / "factory/README.md"
                self.assertEqual(_broken_local_links(readme, target), [])
                self.assertIn("Upstream-only", readme.read_text())
                self.assertIn("https://github.com/Dimkox/Getzilla/",
                              readme.read_text())
                agents = target / "AGENTS.md"
                self.assertEqual(_broken_local_links(agents, target), [])
                text = agents.read_text()
                self.assertIn("## Required installed entrypoints", text)
                self.assertIn("## Optional consumer-owned files", text)
                optional = text.split("## Optional consumer-owned files", 1)[1].split("\n## ", 1)[0]
                for path in ("START_HERE.md", "PROJECT_STATE.json", "VERSION",
                             "decisions.md", "mistakes.md", "architecture/system.yaml"):
                    self.assertIn(path, optional)
                    self.assertFalse((target / path).exists(), path)
                for safeguard in ("one write agent", "independent review", "pull request",
                                  "exact head SHA", "not merge authority",
                                  "explicit consent", "human approval private key"):
                    self.assertIn(safeguard, text)
                for factory_identity in ("<redacted-app-id>", "06ecf1c875bc", "<ci-host>", "trust-ci/"):
                    self.assertNotIn(factory_identity, text)
                self.assertIn("Never fabricate", text)
                self.assertEqual(agents.read_bytes(), MODULE.managed_agents_text(ROOT).encode())

    def test_consumer_documentation_is_deterministic_and_manifest_bound(self) -> None:
        for profile in ("generic", "bitrix"):
            with self.subTest(profile=profile):
                payload = MODULE.build_payload(ROOT, profile_kind=profile)
                self.assertEqual(payload, MODULE.build_payload(ROOT, profile_kind=profile))
                by_path = {entry.path: entry for entry in payload}
                for destination, template in (
                    ("AGENTS.md", MODULE.CONSUMER_AGENTS_TEMPLATE),
                    ("factory/README.md", MODULE.CONSUMER_FACTORY_README_TEMPLATE),
                ):
                    template_bytes = (ROOT / template).read_bytes()
                    expected = template_bytes if destination != "AGENTS.md" else (
                        MODULE.MANAGED_START + "\n" + template_bytes.decode().rstrip() +
                        "\n" + MODULE.MANAGED_END + "\n"
                    ).encode()
                    entry = by_path[destination]
                    self.assertEqual(entry.content, expected)
                    self.assertEqual(entry.manifest()["sha256"], hashlib.sha256(expected).hexdigest())
                    self.assertNotEqual(entry.content, (ROOT / destination).read_bytes())

    def test_installed_template_artifacts_are_explicit_reusable_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "consumer"
            payload = MODULE.build_payload(ROOT)
            MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            templates = target / ".getzilla/templates"
            template_paths = {path.name for path in templates.glob("consumer-*")}
            self.assertEqual(template_paths, {
                "consumer-AGENTS.md.tmpl", "consumer-factory-README.md.tmpl",
            })
            for source, destination in (
                ("consumer-AGENTS.md.tmpl", "AGENTS.md"),
                ("consumer-factory-README.md.tmpl", "factory/README.md"),
            ):
                template = templates / source
                self.assertTrue(template.read_text().startswith(
                    f"<!-- Template source for {destination}; links are relative to its output directory. -->\n"
                ))
                self.assertEqual(_broken_local_links(target / destination, target), [])
            # Required rendering inputs stay in the installed inventory: a
            # consumer remains a complete source for the generic payload.
            self.assertEqual(MODULE.build_payload(target), payload)
            self.assertEqual(MODULE.managed_agents_text(target),
                             (target / "AGENTS.md").read_text())

    def test_existing_consumer_documentation_plans_preserve_user_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self._consumer_with_record(Path(tmp) / "consumer", [])
            agents = target / "AGENTS.md"
            original = (b"User prefix\r\n\xff\r\n" + MODULE.MANAGED_START.encode() +
                        b"\r\nOld managed instructions\r\n" + MODULE.MANAGED_END.encode() +
                        b"\r\nUser suffix\t\r\n")
            agents.write_bytes(original)
            readme = target / "factory/README.md"
            readme.parent.mkdir()
            readme.write_bytes((ROOT / "factory/README.md").read_bytes())
            before = _snapshot(target)
            plan = MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertIn("factory/README.md", {entry["path"] for entry in plan["entries"]})
            self.assertEqual(_snapshot(target), before)
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(_snapshot(target), before)
            (target / ".getzilla/AGBP_SYNC.json").write_text(
                json.dumps({"schema_version": 1, "kept_local": ["factory/README.md"]})
            )
            before_conflict = _snapshot(target)
            with self.assertRaisesRegex(MODULE.UnsafeInstallTarget, "factory/README.md"):
                MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(_snapshot(target), before_conflict)
            self.assertEqual(agents.read_bytes(), original)

    def _consumer_with_record(self, root: Path, kept: list[str] | object) -> Path:
        record = root / ".getzilla"
        record.mkdir(parents=True)
        payload = {"schema_version": 1, "kept_local": kept} if isinstance(kept, list) else kept
        (record / "AGBP_SYNC.json").write_text(json.dumps(payload), encoding="utf-8")
        return root

    def test_legacy_grok_stack_record_is_honoured_and_legacy_files_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "t"
            legacy = target / ".grok-stack"
            (legacy / "adaptive_grok").mkdir(parents=True)
            (legacy / "adaptive_grok/state.py").write_text("# old\n", encoding="utf-8")
            routing = legacy / "config/routing.json"
            routing.parent.mkdir()
            routing.write_bytes((ROOT / ".getzilla/config/routing.json").read_bytes())
            (legacy / "AGBP_SYNC.json").write_text(
                json.dumps({"schema_version": 1, "kept_local": [".grok-stack/config/routing.json"]}),
                encoding="utf-8",
            )
            (target / "scripts").mkdir()
            (target / "scripts/grok_verify.py").write_text("# old\n", encoding="utf-8")
            (target / "scripts/custom_tool.py").write_text("# theirs\n", encoding="utf-8")
            before = _snapshot(target)
            plan = MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(_snapshot(target), before)
            self.assertEqual(
                {item["path"]: item["state"] for item in plan["kept"]},
                {".getzilla/config/routing.json": "absent"},
            )
            self.assertNotIn(".getzilla/config/routing.json", {entry["path"] for entry in plan["entries"]})
            retire = {item["path"]: item["replacement"] for item in plan["legacy_migration"]}
            self.assertEqual(retire[".grok-stack/adaptive_grok/state.py"], ".getzilla/getzilla/state.py")
            self.assertEqual(retire[".grok-stack/config/routing.json"], ".getzilla/config/routing.json")
            self.assertEqual(retire["scripts/grok_verify.py"], "scripts/getzilla_verify.py")
            self.assertNotIn("scripts/custom_tool.py", retire)
            self.assertEqual(MODULE.legacy_to_current_path("factory/src/adaptive_factory/cli.py"),
                             "factory/src/getzilla_factory/cli.py")
            self.assertEqual(MODULE.legacy_to_current_path(".agents/skills/adaptive-delivery/SKILL.md"),
                             ".agents/skills/getzilla-delivery/SKILL.md")
            self.assertTrue(all(item["action"] == "PRESERVE" for item in plan["legacy_migration"]))

    def test_current_sync_record_wins_over_legacy_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "t"
            self._consumer_with_record(root, [".coveragerc"])
            legacy = root / ".grok-stack"
            legacy.mkdir()
            (legacy / "AGBP_SYNC.json").write_text(
                json.dumps({"schema_version": 1, "kept_local": ["factory/README.md"]}), encoding="utf-8"
            )
            plan = MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual([item["path"] for item in plan["kept"]], [".coveragerc"])
            self.assertEqual(MODULE.legacy_to_current_path("scripts/grok_status.py"), "scripts/getzilla_status.py")
            self.assertEqual(MODULE.legacy_to_current_path("README.md"), "README.md")

    def test_previous_release_install_upgrades_with_a_replacement_for_every_retired_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "consumer"
            for relative in (
                ".grok-stack/adaptive_grok/state.py",
                ".grok-stack/config/routing.json",
                "scripts/grok_status.py",
                "factory/src/adaptive_factory/cli.py",
                ".agents/skills/adaptive-delivery/SKILL.md",
                ".grok/skills/adaptive-delivery/SKILL.md",
            ):
                path = target / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("# previous release\n", encoding="utf-8")
            before = _snapshot(target)
            plan = MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(_snapshot(target), before)
            delivered = {entry["path"] for entry in plan["entries"]}
            retired = plan["legacy_migration"]
            self.assertEqual(len(retired), 6)
            for item in retired:
                self.assertIn(item["replacement"], delivered, item)

    def test_fresh_target_plan_has_empty_legacy_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = MODULE.plan_install(ROOT, Path(tmp) / "absent", selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(plan["legacy_migration"], [])

    def test_keep_list_absent_file_is_reported_and_never_created(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self._consumer_with_record(Path(tmp) / "t", [".coveragerc"])
            plan = MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(
                plan["kept"],
                [{"action": "KEEP", "path": ".coveragerc", "reason": "declared by target",
                  "state": "absent"}],
            )
            self.assertNotIn(".coveragerc", {entry["path"] for entry in plan["entries"]})
            self.assertEqual(plan["target_state"], "directory")

    def test_keep_list_identical_file_is_kept_not_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "t"
            self._consumer_with_record(root, [".coveragerc"])
            (root / ".coveragerc").write_bytes((ROOT / ".coveragerc").read_bytes())
            plan = MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(plan["kept"][0]["state"], "identical")
            self.assertEqual(plan["target_state"], "directory")
            self.assertNotIn(".coveragerc", {entry["path"] for entry in plan["entries"]})

    def test_keep_list_drift_fails_the_plan_naming_the_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "t"
            self._consumer_with_record(root, ["bandit.yaml"])
            (root / "bandit.yaml").write_text("# consumer-specific skips\n", encoding="utf-8")
            before = _snapshot(root)
            with self.assertRaises(MODULE.UnsafeInstallTarget) as raised:
                MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            self.assertIn("bandit.yaml", str(raised.exception))
            self.assertEqual(_snapshot(root), before)

    def test_keep_list_covers_a_managed_dir_file_and_multiple_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "t"
            self._consumer_with_record(root, [".coveragerc", "bandit.yaml",
                                              ".getzilla/config/routing.json"])
            for path in (".coveragerc", "bandit.yaml"):
                (root / path).write_bytes((ROOT / path).read_bytes())
            actions = {item["path"]: item["state"] for item in MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())["kept"]}
            self.assertEqual(actions[".coveragerc"], "identical")
            self.assertEqual(actions["bandit.yaml"], "identical")
            self.assertEqual(actions[".getzilla/config/routing.json"], "absent")

    def test_declared_divergence_digest_is_bound_to_kept_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "t"
            self._consumer_with_record(root, {
                "schema_version": 1,
                "kept_local": [".coveragerc"],
                "kept_local_sha256": {".coveragerc": hashlib.sha256(b"local\n").hexdigest()},
            })
            (root / ".coveragerc").write_bytes(b"local\n")
            plan = MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(plan["kept"][0]["state"], "divergent")
            (root / ".coveragerc").write_bytes(b"tampered\n")
            with self.assertRaisesRegex(MODULE.UnsafeInstallTarget, "digest"):
                MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            (root / ".coveragerc").write_bytes((ROOT / ".coveragerc").read_bytes())
            with self.assertRaisesRegex(MODULE.UnsafeInstallTarget, "digest"):
                MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())

    def test_keep_record_validation_fails_closed(self) -> None:
        cases = (
            ("unknown key", {"schema_version": 1, "kept_local": [], "extra": 1}),
            ("bad schema", {"schema_version": 2, "kept_local": []}),
            ("boolean schema", {"schema_version": True, "kept_local": []}),
            ("kept_local not list", {"kept_local": ".coveragerc"}),
            ("non-string entry", {"kept_local": [1]}),
            ("absolute path", {"kept_local": ["/etc/passwd"]}),
            ("traversal", {"kept_local": ["../x"]}),
            ("non-canonical", {"kept_local": ["./.coveragerc"]}),
            ("duplicates", {"kept_local": ["bandit.yaml", "bandit.yaml"]}),
            ("case aliases", {"kept_local": ["bandit.yaml", "BANDIT.yaml"]}),
        )
        for label, payload in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = self._consumer_with_record(Path(tmp) / "t", payload)
                with self.assertRaises(MODULE.UnsafeInstallTarget):
                    MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())

    def test_symlinked_keep_record_or_path_is_not_silently_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "t"
            stack_dir = root / ".getzilla"
            stack_dir.mkdir(parents=True)
            outside = Path(tmp) / "outside.json"
            outside.write_text('{"schema_version": 1, "kept_local": [".coveragerc"]}', encoding="utf-8")
            (stack_dir / "AGBP_SYNC.json").symlink_to(outside)
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())

    def test_keep_states_target_owned_and_unmanaged_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._consumer_with_record(Path(tmp) / "t",
                                              ["architecture/adoption.json", "never-managed.yaml"])
            plan = MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            states = {item["path"]: (item["action"], item["state"]) for item in plan["kept"]}
            self.assertEqual(states["architecture/adoption.json"], ("KEEP", "target-owned"))
            self.assertEqual(states["never-managed.yaml"], ("KEEP", "unmanaged"))
            self.assertEqual(plan["target_state"], "directory")

    def test_nested_managed_dir_path_kept_across_states(self) -> None:
        routing = ".getzilla/config/routing.json"
        with tempfile.TemporaryDirectory() as tmp:
            root = self._consumer_with_record(Path(tmp) / "t", [routing])
            (root / "plan").mkdir()
            plan = MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual({item["path"]: item["state"] for item in plan["kept"]}, {routing: "absent"})
            source = (ROOT / routing).read_bytes()
            nested_dir = root / ".getzilla" / "config"
            nested_dir.mkdir(parents=True)
            (nested_dir / "routing.json").write_bytes(source)
            plan = MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(plan["kept"][0]["state"], "identical")
            self.assertNotIn(routing, {entry["path"] for entry in plan["entries"]})
            (nested_dir / "routing.json").write_text('{"max_parallel_analysis_units": 3}\n', encoding="utf-8")
            with self.assertRaises(MODULE.UnsafeInstallTarget) as raised:
                MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())
            self.assertIn(routing, str(raised.exception))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "host lacks mkfifo")
    def test_fifo_at_a_kept_path_fails_closed_instead_of_hanging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._consumer_with_record(Path(tmp) / "t", [".coveragerc"])
            os.mkfifo(root / ".coveragerc")
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())

    def test_oversized_sync_record_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "t"
            stack = root / ".getzilla"
            stack.mkdir(parents=True)
            (stack / "AGBP_SYNC.json").write_text(
                json.dumps({"schema_version": 1, "kept_local": ["x" * 40000, "y" * 40000]}), encoding="utf-8")
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.plan_install(ROOT, root, selection=MODULE.PayloadSelection.full_layout())

    def test_target_without_record_delivers_every_source_managed_path_intact(self) -> None:
        # No-record parity is an in-tree property, not a snapshot: the checkout feeding
        # the plan differs by branch, so the test recomputes the source inventory and
        # verifies every delivered entry against its source file or synthesized
        # hook template - dropping any payload path breaks it anywhere.
        with tempfile.TemporaryDirectory() as tmp:
            plan = MODULE.plan_install(ROOT, Path(tmp) / "t", selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual(plan["kept"], [])
            self.assertEqual(plan["target_state"], "absent")
            expected = {relative for relative, _ in MODULE.iter_source_files(ROOT)} - {MODULE.COMPONENT_MANIFEST}
            delivered = {entry["path"] for entry in plan["entries"]}
            self.assertEqual(delivered - {"AGENTS.md", MODULE.STACK_SYNC_RECORD, MODULE.COMPONENT_MANIFEST, MODULE.OWNERSHIP_PATH}, expected)
            for entry in plan["entries"]:
                if entry["path"] == MODULE.STACK_SYNC_RECORD:  # synthesized: a fresh install keeps nothing local
                    self.assertEqual(entry["sha256"], hashlib.sha256(MODULE.FRESH_SYNC_RECORD).hexdigest())
                    continue
                if entry['path'] == MODULE.OWNERSHIP_PATH:
                    continue  # synthesized exact installed-file inventory; covered by OwnershipPlanTests
                if entry['path'] == MODULE.COMPONENT_MANIFEST:
                    continue  # target-owned selection/ownership is verified against actual files in its regressions
                if entry["path"] in {"AGENTS.md", "factory/README.md"}:
                    continue
                source_path = MODULE.ROOT_HOOK_SHIM_TEMPLATE if entry["path"] in MODULE.ROOT_HOOK_SHIMS else entry["path"]
                source = (ROOT / source_path).read_bytes()
                from getzilla import harnesses
                source = harnesses.platform_hook_payload(entry["path"], source, source_launcher=False)
                self.assertEqual(entry["sha256"], hashlib.sha256(source).hexdigest(), entry["path"])
                self.assertEqual(entry["size"], len(source), entry["path"])

    def test_existing_target_modes_are_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            nested = target / "existing/data.txt"
            nested.parent.mkdir(parents=True)
            nested.write_bytes(b"keep exactly\n")
            nested.chmod(0o640)
            before = _snapshot(target)
            runner_calls: list[str] = []
            real_open = os.open

            def read_only_open(path, flags, *args, **kwargs):
                write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
                if flags & write_flags:
                    raise AssertionError(f"planning opened for mutation: {path}")
                return real_open(path, flags, *args, **kwargs)

            invocations = (
                lambda: MODULE.install(
                    ROOT,
                    target,
                    force=False,
                    dry_run=False,
                    runner=lambda command: runner_calls.append(command),
                    selection=MODULE.PayloadSelection.full_layout(),
                ),
                lambda: MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout()),
                lambda: MODULE.install(
                    ROOT,
                    target,
                    force=False,
                    dry_run=True,
                    runner=lambda command: runner_calls.append(command),
                    selection=MODULE.PayloadSelection.full_layout(),
                ),
            )
            plans = []
            output = io.StringIO()
            with (
                patch.object(MODULE.os, "open", side_effect=read_only_open),
                patch.object(MODULE.os, "mkdir", side_effect=AssertionError("mkdir")),
                patch.object(MODULE.os, "unlink", side_effect=AssertionError("unlink")),
                patch.object(MODULE.os, "rename", side_effect=AssertionError("rename")),
                patch.object(MODULE.os, "replace", side_effect=AssertionError("replace")),
                patch.object(MODULE.os, "chmod", side_effect=AssertionError("chmod")),
                contextlib.redirect_stdout(output),
            ):
                for invoke in invocations:
                    plans.append(invoke())
                    self.assertEqual(_snapshot(target), before)

            self.assertEqual(plans[0], plans[1])
            self.assertEqual(plans[1], plans[2])
            self.assertEqual(plans[0]["version"], 1)
            self.assertEqual(plans[0]["target_state"], "directory")
            entries = plans[0]["entries"]
            self.assertEqual(
                [item["path"].encode("utf-8") for item in entries],
                sorted(item["path"].encode("utf-8") for item in entries),
            )
            self.assertEqual(len({item["path"] for item in entries}), len(entries))
            for item in entries:
                self.assertEqual(len(item["sha256"]), 64)
                self.assertGreaterEqual(item["size"], 0)
            self.assertEqual(runner_calls, [])
            self.assertIn("read-only plan", output.getvalue().lower())

    def test_force_is_rejected_without_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            authority = target / "architecture/system.yaml"
            authority.parent.mkdir(parents=True)
            authority.write_bytes(b"target authority\n")
            before = _snapshot(target)
            with self.assertRaises(SystemExit) as raised:
                MODULE.install(ROOT, target, force=True, dry_run=False, selection=MODULE.PayloadSelection.full_layout())
            self.assertIn("--force", str(raised.exception))
            self.assertIn("no longer supported", str(raised.exception).lower())
            self.assertEqual(_snapshot(target), before)

    def test_payload_is_sorted_safe_duplicate_free_and_profile_explicit(self) -> None:
        generic = MODULE.build_payload(ROOT)
        bitrix = MODULE.build_payload(ROOT, profile_kind="bitrix")
        generic_paths = [entry.path for entry in generic]
        bitrix_paths = [entry.path for entry in bitrix]
        self.assertEqual(
            [path.encode("utf-8") for path in generic_paths],
            sorted(path.encode("utf-8") for path in generic_paths),
        )
        self.assertEqual(len(generic_paths), len(set(generic_paths)))
        self.assertIn("AGENTS.md", generic_paths)
        for expected in (
            ".getzilla/getzilla/governance.py",
            ".getzilla/getzilla/deploy_preflight.py",
            "schemas/deploy-preflight-manifest-v1.schema.json",
            "docs/deploy-preflight.md",
            ".getzilla/templates/change/architecture.md",
            ".getzilla/templates/change/requirements.md",
            "scripts/getzilla_governance.py",
            "scripts/getzilla_artifacts.py",
            "scripts/getzilla_history.py",
            ".getzilla/getzilla/history.py",
            "schemas/canonical-example.schema.json",
            "schemas/debt-entry.schema.json",
            "schemas/governance-handoff-v1.schema.json",
            "schemas/governance-rule.schema.json",
            "schemas/workflow-source-v1.schema.json",
            "schemas/workflow-task-graph-v1.schema.json",
            "schemas/workflow-task-graph-v2.schema.json",
            "schemas/workflow-convergence-report-v1.schema.json",
            "schemas/requirement-intake-v3.schema.json",
            "factory/README.md",
            "factory/compose.yaml",
            "factory/contracts/openapi/factory-control.v1.json",
            "factory/contracts/openapi/factory-execution.v1.json",
            "factory/pyproject.toml",
            "factory/uv.lock",
            "factory/src/getzilla_factory/store.py",
            "factory/src/getzilla_factory/admin.py",
            "factory/src/getzilla_factory/resources/003_budgets_kills_reconciliation.sql",
            "factory/src/getzilla_factory/resources/008_allocation_release_authority.sql",
            "factory/src/getzilla_factory/resources/009_authority_audit_and_history_indexes.sql",
            "factory/src/getzilla_factory/resources/010_authority_accounting_and_cleanup.sql",
            "factory/src/getzilla_factory/resources/011_legacy_accounting_quarantine.sql",
            "factory/tests/run_disposable_exit.py",
            "factory/tests/postgres_restart_probe.py",
            "factory/tests/test_postgres_integration.py",
        ):
            self.assertIn(expected, generic_paths)
        self.assertEqual(
            {path for path in generic_paths if path.startswith("factory/tests/")},
            {
                path.relative_to(ROOT).as_posix()
                for path in (ROOT / "factory/tests").rglob("*")
                if path.is_file() and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"}
            },
        )
        self.assertFalse(any("__pycache__" in path for path in generic_paths))
        self.assertFalse(set(MODULE.TARGET_OWNED_GOVERNANCE) & set(generic_paths))
        self.assertNotIn("local/AGENTS.md", generic_paths)
        self.assertIn("local/AGENTS.md", bitrix_paths)
        local_guidance = next(entry for entry in bitrix if entry.path == "local/AGENTS.md")
        self.assertEqual(local_guidance.content, (ROOT / "docs/bitrix-local-AGENTS.md").read_bytes())
        self.assertFalse(set(MODULE.TARGET_OWNED_ARCHITECTURE) & set(generic_paths))
        for entry in generic:
            self.assertEqual(entry.size, len(entry.content))
            self.assertEqual(entry.sha256, hashlib.sha256(entry.content).hexdigest())
        with patch.object(
            MODULE,
            "MANAGED_FILES",
            (*MODULE.MANAGED_FILES, "architecture/system.yaml"),
        ):
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.build_payload(ROOT)
        with patch.object(
            MODULE,
            "MANAGED_FILES",
            (*MODULE.MANAGED_FILES, "governance/rules/index.json"),
        ):
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.build_payload(ROOT)
        with patch.object(
            MODULE,
            "MANAGED_FILES",
            (*MODULE.MANAGED_FILES, MODULE.MANAGED_FILES[0]),
        ):
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.build_payload(ROOT)

    def test_materialize_new_publishes_verified_payload_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            target = parent / "target"
            plan = MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            old_umask = os.umask(0o077)
            try:
                with patch("subprocess.Popen", side_effect=AssertionError("dependency runner")):
                    result = MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            finally:
                os.umask(old_umask)

            self.assertEqual(result, plan)
            self.assertEqual(result["target_state"], "absent")
            for item in result["entries"]:
                installed = target / item["path"]
                self.assertTrue(installed.is_file(), item["path"])
                self.assertEqual(installed.stat().st_size, item["size"])
                self.assertEqual(
                    hashlib.sha256(installed.read_bytes()).hexdigest(), item["sha256"]
                )
                if os.name == "posix":  # Windows keeps only a read-only bit
                    self.assertEqual(stat.S_IMODE(installed.stat().st_mode), item["mode"])
            for relative in (
                "engineering/changes",
                "engineering/adr",
                "engineering/runbooks",
                "engineering/reviews",
                "engineering/contracts/openapi",
                "engineering/contracts/asyncapi",
                "engineering/contracts/schemas",
            ):
                self.assertTrue((target / relative).is_dir(), relative)
            for authority in (
                "architecture/adoption.json",
                "architecture/rules.yaml",
                "architecture/system.yaml",
                "governance/rules/index.json",
                "governance/debt/index.json",
                "governance/canonical-examples/index.json",
            ):
                self.assertFalse((target / authority).exists(), authority)
            self.assertEqual(_stage_names(parent), [])
            result = subprocess.run(
                [sys.executable, "scripts/getzilla_architecture.py", "--help"],
                cwd=target,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            history_help = subprocess.run(
                [sys.executable, "scripts/getzilla_history.py", "--help"],
                cwd=target,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(history_help.returncode, 0, history_help.stdout + history_help.stderr)
            self.assertIn("Offline historical evidence", history_help.stdout)

    def test_materialize_new_rejects_existing_symlink_and_special_targets(self) -> None:
        for kind in ("directory", "symlink", *(("fifo",) if hasattr(os, "mkfifo") else ())):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                parent = Path(tmp)
                target = parent / "target"
                outside = parent / "outside"
                outside.mkdir()
                sentinel = outside / "sentinel.txt"
                sentinel.write_bytes(b"outside unchanged\n")
                if kind == "directory":
                    target.mkdir()
                    (target / "owned.txt").write_bytes(b"existing\n")
                elif kind == "symlink":
                    target.symlink_to(outside, target_is_directory=True)
                else:
                    os.mkfifo(target)
                before = _snapshot(target)
                with self.assertRaises(MODULE.UnsafeInstallTarget):
                    MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                self.assertEqual(_snapshot(target), before)
                self.assertEqual(sentinel.read_bytes(), b"outside unchanged\n")
                self.assertEqual(_stage_names(parent), [])

    @unittest.skipUnless(os.name == "posix", 'POSIX descriptor-relative race hardening; Windows has no dir_fd')
    def test_materialize_new_loses_target_creation_race_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            target = parent / "target"
            real_rename = MODULE._rename_noreplace

            def create_target(parent_fd: int, stage_name: str, target_name: str) -> None:
                os.mkdir(target_name, dir_fd=parent_fd)
                target_fd = os.open(
                    target_name,
                    os.O_RDONLY | os.O_DIRECTORY,
                    dir_fd=parent_fd,
                )
                try:
                    descriptor = os.open(
                        "winner.txt",
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                        dir_fd=target_fd,
                    )
                    try:
                        os.write(descriptor, b"winner\n")
                    finally:
                        os.close(descriptor)
                finally:
                    os.close(target_fd)
                real_rename(parent_fd, stage_name, target_name)

            with patch.object(MODULE, "_rename_noreplace", side_effect=create_target):
                with self.assertRaises(MODULE.UnsafeInstallTarget):
                    MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual((target / "winner.txt").read_bytes(), b"winner\n")
            self.assertEqual(_stage_names(parent), [])

    def test_materialize_new_failure_injections_clean_owned_stage(self) -> None:
        injections = (
            ("write", "_write_all", OSError("write failed")),
            ("manifest", "_verify_stage", MODULE.UnsafeInstallTarget("bad manifest")),
            ("publication", "_rename_noreplace", OSError("publish failed")),
        )
        for label, attribute, failure in injections:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                parent = Path(tmp)
                target = parent / "target"
                sentinel = parent / "outside.txt"
                sentinel.write_bytes(b"outside unchanged\n")
                with patch.object(MODULE, attribute, side_effect=failure):
                    with self.assertRaises((OSError, MODULE.UnsafeInstallTarget)):
                        MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                self.assertFalse(os.path.lexists(target))
                self.assertEqual(sentinel.read_bytes(), b"outside unchanged\n")
                self.assertEqual(_stage_names(parent), [])

    def test_materialize_new_fsync_failure_cleans_owned_stage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            target = parent / "target"
            with patch.object(MODULE.os, "fsync", side_effect=OSError("fsync failed")):
                with self.assertRaises(OSError):
                    MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertFalse(os.path.lexists(target))
            self.assertEqual(_stage_names(parent), [])

    @unittest.skipUnless(os.name == "posix", 'POSIX descriptor-relative race hardening; Windows has no dir_fd')
    def test_materialize_new_parent_relocation_does_not_touch_outside_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parent = root / "parent"
            parent.mkdir()
            target = parent / "target"
            sentinel = parent / "outside.txt"
            sentinel.write_bytes(b"outside unchanged\n")
            relocated = root / "relocated"

            def relocate_parent(*_args) -> None:
                parent.rename(relocated)
                parent.mkdir()
                raise MODULE.UnsafeInstallTarget("parent relocated")

            with patch.object(MODULE, "_rename_noreplace", side_effect=relocate_parent):
                with self.assertRaises(MODULE.UnsafeInstallTarget):
                    MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
            self.assertEqual((relocated / "outside.txt").read_bytes(), b"outside unchanged\n")
            self.assertEqual(_stage_names(relocated), [])
            self.assertEqual(_stage_names(parent), [])
            self.assertFalse(os.path.lexists(target))

    @unittest.skipUnless(os.name == "posix", 'POSIX descriptor-relative race hardening; Windows has no dir_fd')
    def test_materialize_new_rejects_ancestor_swaps_during_parent_binding(self) -> None:
        for boundary in ("intermediate ancestor", "final parent"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                anchor = root / "anchor"
                container = anchor / "container"
                parent = container / "parent"
                parent.mkdir(parents=True)
                outside_container = root / "outside-container"
                outside_parent = outside_container / "parent"
                outside_parent.mkdir(parents=True)
                outside_sentinel = outside_parent / "sentinel.txt"
                outside_sentinel.write_bytes(b"outside unchanged\n")
                relocated = root / "relocated"
                target = parent / "target"
                real_open = os.open
                swapped = False

                def swap_before_open(path, flags, *args, **kwargs):
                    nonlocal swapped
                    component = os.fsdecode(path)
                    old_full_parent_open = Path(component) == parent
                    if not swapped and (
                        old_full_parent_open
                        or boundary == "intermediate ancestor"
                        and component == "container"
                        or boundary == "final parent"
                        and component == "parent"
                    ):
                        swapped = True
                        if boundary == "intermediate ancestor":
                            container.rename(relocated)
                            container.symlink_to(
                                outside_container,
                                target_is_directory=True,
                            )
                        else:
                            parent.rename(relocated)
                            parent.symlink_to(outside_parent, target_is_directory=True)
                    return real_open(path, flags, *args, **kwargs)

                with patch.object(MODULE.os, "open", side_effect=swap_before_open):
                    with self.assertRaises(MODULE.UnsafeInstallTarget):
                        MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                self.assertTrue(swapped)
                self.assertEqual(outside_sentinel.read_bytes(), b"outside unchanged\n")
                self.assertFalse((outside_parent / "target").exists())
                self.assertEqual(_stage_names(outside_parent), [])
                self.assertEqual(_stage_names(relocated), [])

    def test_plan_rejects_symlinked_target_ancestry_without_mutation(self) -> None:
        for boundary in ("intermediate ancestor", "final parent"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                anchor = root / "anchor"
                anchor.mkdir()
                # A root-owned, non-writable ancestor is intentionally trusted
                # as a system link. This fixture models untrusted ancestry even
                # when the test runner itself is UID 0.
                anchor.chmod(0o777)
                outside = root / "outside"
                outside.mkdir()
                if boundary == "intermediate ancestor":
                    (outside / "container").mkdir()
                    (anchor / "link").symlink_to(outside, target_is_directory=True)
                    target = anchor / "link/container/target"
                else:
                    (anchor / "parent").symlink_to(outside, target_is_directory=True)
                    target = anchor / "parent/target"
                before = _snapshot(outside)
                plan = MODULE.plan_install(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                self.assertEqual(plan["target_state"], "unsafe")
                self.assertEqual(_snapshot(outside), before)
                self.assertEqual(_stage_names(anchor), [])

    def test_source_inventory_rejects_bound_root_or_managed_dir_relocation(self) -> None:
        for boundary in ("source root", "managed directory"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / "source"
                managed = source / ".grok"
                managed.mkdir(parents=True)
                template = source / MODULE.CONSUMER_AGENTS_TEMPLATE
                template.parent.mkdir(parents=True)
                template.write_text("managed agents\n", encoding="utf-8")
                (managed / "required.md").write_text("required\n", encoding="utf-8")
                metadata = source / '.getzilla/config/toolchain.json'
                metadata.parent.mkdir(parents=True)
                metadata.write_bytes(CLOSED_BASELINE_METADATA)
                target = root / "target"
                relocated = root / "relocated"
                outside = root / "outside.txt"
                outside.write_bytes(b"outside unchanged\n")
                real_init = MODULE._SourceTree.__init__
                swapped = False

                def bind_then_relocate(tree, source_path, **options):
                    nonlocal swapped
                    real_init(tree, source_path, **options)
                    if swapped:
                        return
                    swapped = True
                    if boundary == "source root":
                        source.rename(relocated)
                        source.mkdir()
                        (source / ".grok").mkdir()
                    else:
                        managed.rename(relocated)
                        managed.mkdir()

                with (
                    patch.object(MODULE, "MANAGED_DIRS", (".grok",)),
                    patch.object(MODULE, "MANAGED_FILES", (MODULE.CONSUMER_AGENTS_TEMPLATE, ".getzilla/config/toolchain.json")),
                ):
                    positive = root / "unrelocated"
                    MODULE._materialize_new(
                        source, positive, include_dependencies=False,
                        include_optional=False,
                        selection=MODULE.PayloadSelection.full_layout(),
                    )
                    self.assertEqual((positive / ".grok/required.md").read_text(), "required\n")
                    self.assertEqual((positive / "AGENTS.md").read_text(),
                                     MODULE.managed_agents_text(source))
                    with patch.object(MODULE._SourceTree, "__init__", bind_then_relocate):
                        component = "source" if boundary == "source root" else ".grok"
                        with self.assertRaisesRegex(
                            MODULE.UnsafeInstallTarget,
                            rf"^directory component is unsafe: {re.escape(component)}$",
                        ):
                            MODULE._materialize_new(
                                source,
                                target,
                                include_dependencies=False,
                                include_optional=False,
                                selection=MODULE.PayloadSelection.full_layout(),
                            )
                self.assertTrue(swapped)
                self.assertFalse(os.path.lexists(target))
                self.assertEqual(_stage_names(root), [])
                self.assertEqual(outside.read_bytes(), b"outside unchanged\n")

    @unittest.skipUnless(os.name == "posix", 'POSIX descriptor-relative race hardening; Windows has no dir_fd')
    @unittest.skipUnless(os.path.isdir('/proc/self/fd'), 'fault injection resolves descriptors through /proc/self/fd')
    def test_source_reads_are_nofollow_and_bounded_at_the_descriptor(self) -> None:
        cases = ("managed", "agents", "agents helper", "factory readme", "bitrix", "toolchain")
        for family in cases:
            with self.subTest(family=family), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / "source"
                source.mkdir()
                agents = source / MODULE.CONSUMER_AGENTS_TEMPLATE
                agents.parent.mkdir(parents=True)
                agents.write_text("managed agents\n", encoding="utf-8")
                readme = source / MODULE.CONSUMER_FACTORY_README_TEMPLATE
                readme.write_text("consumer factory docs\n", encoding="utf-8")
                factory_readme = source / "factory/README.md"
                factory_readme.parent.mkdir()
                factory_readme.write_text("upstream factory docs\n", encoding="utf-8")
                guidance = source / "docs/bitrix-local-AGENTS.md"
                guidance.parent.mkdir(parents=True)
                guidance.write_text("bitrix guidance\n", encoding="utf-8")
                payload = source / "payload.bin"
                payload.write_bytes(b"managed payload\n")
                toolchain = source / ".getzilla/config/toolchain.json"
                toolchain.parent.mkdir(parents=True)
                self.assertLessEqual(len(CLOSED_BASELINE_METADATA), 256)
                source_cap = max(32, len(CLOSED_BASELINE_METADATA))
                toolchain.write_bytes(CLOSED_BASELINE_METADATA)
                victim = {
                    "managed": payload,
                    "agents": agents,
                    "agents helper": agents,
                    "factory readme": readme,
                    "bitrix": guidance,
                    "toolchain": toolchain,
                }[family]
                outside = root / "outside.bin"
                outside.write_bytes(b'x' * (source_cap + 2))
                saved = root / "saved-source"
                swapped = False
                path_bytes_read = 0
                real_open = os.open
                real_read_bytes = Path.read_bytes
                real_read_text = Path.read_text

                def swap() -> None:
                    nonlocal swapped
                    if swapped:
                        return
                    swapped = True
                    victim.rename(saved)
                    victim.symlink_to(outside)

                def race_descriptor_open(path, flags, *args, **kwargs):
                    parent_fd = kwargs.get("dir_fd")
                    if parent_fd is not None:
                        parent = Path(os.readlink(f"/proc/self/fd/{parent_fd}"))
                        if parent / os.fsdecode(path) == victim:
                            swap()
                    return real_open(path, flags, *args, **kwargs)

                def race_path_bytes(path: Path) -> bytes:
                    nonlocal path_bytes_read
                    if path == victim:
                        swap()
                        data = real_read_bytes(path)
                        path_bytes_read += len(data)
                        return data
                    return real_read_bytes(path)

                def race_path_text(path: Path, *args, **kwargs) -> str:
                    nonlocal path_bytes_read
                    if path == victim:
                        swap()
                        text = real_read_text(path, *args, **kwargs)
                        path_bytes_read += len(text.encode("utf-8"))
                        return text
                    return real_read_text(path, *args, **kwargs)

                managed_files = (MODULE.CONSUMER_AGENTS_TEMPLATE, ".getzilla/config/toolchain.json")
                if family == "managed":
                    managed_files += ("payload.bin",)
                if family == "factory readme":
                    managed_files += ("factory/README.md", MODULE.CONSUMER_FACTORY_README_TEMPLATE)
                if family == "toolchain":

                    def invocation() -> object:
                        return MODULE.plan_install(source, root / "target", selection=MODULE.PayloadSelection.full_layout())

                elif family == "agents helper":

                    def invocation() -> object:
                        return MODULE.managed_agents_text(source)

                else:

                    def invocation() -> object:
                        return MODULE.build_payload(
                            source,
                            profile_kind=(
                                "bitrix" if family == "bitrix" else "generic"
                            ),
                        )
                with (
                    patch.object(MODULE, "MANAGED_DIRS", ()),
                    patch.object(MODULE, "MANAGED_FILES", managed_files),
                    patch.object(MODULE, "MAX_SOURCE_FILE_BYTES", source_cap),
                ):
                    # Admit the complete benign source before injecting the race.
                    # The advisory32 negative bound below is distinct from source admission.
                    self.assertIsNotNone(invocation())
                    self.assertFalse(swapped)
                    with (
                        patch.object(MODULE, "MAX_TOOLCHAIN_BYTES", 32),
                        patch.object(MODULE.os, "open", side_effect=race_descriptor_open),
                        patch.object(Path, "read_bytes", race_path_bytes),
                        patch.object(Path, "read_text", race_path_text),
                    ):
                        relative = victim.relative_to(source).as_posix()
                        with self.assertRaisesRegex(
                            MODULE.UnsafeInstallTarget,
                            rf"^cannot read managed source {re.escape(relative)}:",
                        ):
                            invocation()
                self.assertTrue(swapped)
                self.assertLessEqual(path_bytes_read, source_cap + 1)

    @unittest.skipUnless(os.name == "posix", 'POSIX descriptor-relative race hardening; Windows has no dir_fd')
    @unittest.skipUnless(os.path.isdir('/proc/self/fd'), 'fault injection resolves descriptors through /proc/self/fd')
    def test_known_owned_constructor_failures_remove_every_created_entry(self) -> None:
        for boundary in ("stage fstat", "directory fstat", "file fstat"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as tmp:
                parent = Path(tmp)
                target = parent / "target"
                sentinel = parent / "outside.txt"
                sentinel.write_bytes(b"outside unchanged\n")
                real_fstat = os.fstat
                injected = False

                def fail_fstat(descriptor):
                    nonlocal injected
                    metadata = real_fstat(descriptor)
                    resolved = Path(os.readlink(f"/proc/self/fd/{descriptor}"))
                    stage_gap = (
                        boundary == "stage fstat"
                        and resolved.parent == parent
                        and resolved.name.startswith(".adaptive-install-")
                        and stat.S_ISDIR(metadata.st_mode)
                    )
                    directory_gap = (
                        boundary == "directory fstat"
                        and resolved.name == "engineering"
                        and resolved.parent.name.startswith(".adaptive-install-")
                        and stat.S_ISDIR(metadata.st_mode)
                    )
                    file_gap = (
                        boundary == "file fstat"
                        and ".adaptive-install-" in resolved.as_posix()
                        and stat.S_ISREG(metadata.st_mode)
                    )
                    if (
                        not injected
                        and (stage_gap or directory_gap or file_gap)
                    ):
                        injected = True
                        raise OSError(f"injected {boundary}")
                    return metadata

                with patch.object(MODULE.os, "fstat", side_effect=fail_fstat):
                    with self.assertRaises((OSError, MODULE.UnsafeInstallTarget)):
                        MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                self.assertTrue(injected)
                self.assertFalse(os.path.lexists(target))
                self.assertEqual(sentinel.read_bytes(), b"outside unchanged\n")
                self.assertEqual(_stage_names(parent), [])

    @unittest.skipUnless(os.name == "posix", 'POSIX descriptor-relative race hardening; Windows has no dir_fd')
    @unittest.skipUnless(os.path.isdir('/proc/self/fd'), 'fault injection resolves descriptors through /proc/self/fd')
    def test_constructor_gap_swaps_preserve_unproven_replacements(self) -> None:
        for boundary in ("stage", "nested directory", "file"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as tmp:
                parent = Path(tmp)
                target = parent / "target"
                outside = parent / "outside.txt"
                outside.write_bytes(b"outside unchanged\n")
                real_open = os.open
                real_stat = os.stat
                real_fstat = os.fstat
                replacement: Path | None = None
                replacement_identity: tuple[int, int, int] | None = None
                original_file_identity: tuple[int, int] | None = None

                def swap_directory(path: Path) -> None:
                    nonlocal replacement, replacement_identity
                    original = path.with_name(f"{path.name}.original-owned")
                    path.rename(original)
                    path.mkdir(mode=0o711)
                    metadata = os.lstat(path)
                    replacement = path
                    replacement_identity = (
                        metadata.st_dev,
                        metadata.st_ino,
                        stat.S_IMODE(metadata.st_mode),
                    )

                def race_stat(path, *args, **kwargs):
                    name = os.fsdecode(path)
                    parent_fd = kwargs.get("dir_fd")
                    if parent_fd is not None and replacement is None:
                        directory_path = Path(os.readlink(f"/proc/self/fd/{parent_fd}"))
                        if (
                            boundary == "stage"
                            and name.startswith(".adaptive-install-")
                            and directory_path == parent
                        ) or (
                            boundary == "nested directory"
                            and name == "engineering"
                            and directory_path.name.startswith(".adaptive-install-")
                        ):
                            swap_directory(directory_path / name)
                            raise OSError(f"injected {boundary} identity failure")
                    return real_stat(path, *args, **kwargs)

                def race_open(path, flags, *args, **kwargs):
                    name = os.fsdecode(path)
                    parent_fd = kwargs.get("dir_fd")
                    if parent_fd is not None and replacement is None:
                        directory_path = Path(os.readlink(f"/proc/self/fd/{parent_fd}"))
                        if (
                            boundary == "stage"
                            and name.startswith(".adaptive-install-")
                            and directory_path == parent
                        ) or (
                            boundary == "nested directory"
                            and name == "engineering"
                            and directory_path.name.startswith(".adaptive-install-")
                        ):
                            swap_directory(directory_path / name)
                            raise OSError(f"injected {boundary} open failure")
                    return real_open(path, flags, *args, **kwargs)

                def race_fstat(descriptor):
                    nonlocal replacement, replacement_identity, original_file_identity
                    metadata = real_fstat(descriptor)
                    resolved = Path(os.readlink(f"/proc/self/fd/{descriptor}"))
                    if (
                        boundary == "file"
                        and stat.S_ISREG(metadata.st_mode)
                        and ".adaptive-install-" in resolved.as_posix()
                    ):
                        identity = (metadata.st_dev, metadata.st_ino)
                        if original_file_identity is None:
                            original_file_identity = identity
                            original = resolved.with_name(
                                f"{resolved.name}.original-owned"
                            )
                            resolved.rename(original)
                            resolved.write_bytes(b"concurrent replacement\n")
                            resolved.chmod(0o640)
                            current = os.lstat(resolved)
                            replacement = resolved
                            replacement_identity = (
                                current.st_dev,
                                current.st_ino,
                                stat.S_IMODE(current.st_mode),
                            )
                        if identity == original_file_identity:
                            raise OSError("injected file identity failure")
                    return metadata

                with (
                    patch.object(MODULE.os, "stat", side_effect=race_stat),
                    patch.object(MODULE.os, "open", side_effect=race_open),
                    patch.object(MODULE.os, "fstat", side_effect=race_fstat),
                ):
                    with self.assertRaises(MODULE.UnsafeInstallTarget) as raised:
                        MODULE.materialize_new(ROOT, target, selection=MODULE.PayloadSelection.full_layout())
                self.assertIsNotNone(replacement)
                self.assertIsNotNone(replacement_identity)
                assert replacement is not None
                self.assertTrue(os.path.lexists(replacement))
                current = os.lstat(replacement)
                self.assertEqual(
                    (
                        current.st_dev,
                        current.st_ino,
                        stat.S_IMODE(current.st_mode),
                    ),
                    replacement_identity,
                )
                if boundary == "file":
                    self.assertEqual(
                        replacement.read_bytes(),
                        b"concurrent replacement\n",
                    )
                self.assertIn("manual cleanup required", str(raised.exception))
                self.assertEqual(outside.read_bytes(), b"outside unchanged\n")
                self.assertFalse(os.path.lexists(target))

    def test_cli_modes_plan_by_default_and_materialize_only_when_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing = root / "existing"
            existing.mkdir()
            sentinel = existing / "sentinel.txt"
            sentinel.write_bytes(b"unchanged\n")
            before = _snapshot(existing)
            default = subprocess.run(
                [sys.executable, "scripts/install_into.py", str(existing)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            explicit = subprocess.run(
                [sys.executable, "scripts/install_into.py", "--plan", str(existing)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            target = root / "new"
            materialized = subprocess.run(
                [sys.executable, "scripts/install_into.py", "--materialize-new", str(target)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(default.returncode, 0, default.stdout + default.stderr)
            self.assertEqual(explicit.returncode, 0, explicit.stdout + explicit.stderr)
            self.assertEqual(materialized.returncode, 0, materialized.stdout + materialized.stderr)
            self.assertIn("read-only plan", default.stdout.lower())
            self.assertEqual(default.stdout.count(MODULE.LEGACY_PLAN_NOTICE), 1)
            self.assertEqual(_snapshot(existing), before)
            self.assertTrue((target / "scripts/getzilla_verify.py").is_file())
            self.assertFalse((target / "factory").exists())  # factory/ is added on demand (F03)
            self.assertFalse((target / ".github/workflows").exists())
            self.assertTrue((target / "scripts/getzilla_agent.py").is_file())
            self.assertFalse((target / ".getzilla/runtime/agent-state.json").exists())
            self.assertFalse((target / ".getzilla/runtime/.agents.guard").exists())
            self.assertFalse((target / ".getzilla/runtime/session-progress.json").exists())
            self.assertFalse((target / ".getzilla/runtime/.session-progress.guard").exists())
            progress = subprocess.run(
                [sys.executable, "scripts/getzilla_agent.py", "progress-inspect", "--session-id", "installed"],
                cwd=target, text=True, capture_output=True, check=False,
            )
            self.assertEqual(progress.returncode, 0, progress.stderr)
            self.assertEqual(json.loads(progress.stdout)["status"], "scope-unavailable")
            command = subprocess.run(
                [sys.executable, "scripts/getzilla_agent.py", "watchdog"], cwd=target,
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(command.returncode, 0, command.stderr)
            self.assertEqual(json.loads(command.stdout)["agents"], [])
            full = root / "full"
            full_layout = subprocess.run(
                [sys.executable, "scripts/install_into.py", "--materialize-new", "--full-layout", str(full)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
            self.assertEqual(full_layout.returncode, 0, full_layout.stdout + full_layout.stderr)
            self.assertTrue((full / "factory/runtime/setup_manager.py").is_file())

    def test_with_ci_redirects_to_the_ci_gate_without_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.mkdir()
            before = _snapshot(target)
            with self.assertRaises(SystemExit) as raised:
                MODULE.install(
                    ROOT,
                    target,
                    force=False,
                    dry_run=False,
                    with_ci=True,
                    selection=MODULE.PayloadSelection.full_layout(),
                )
            self.assertIn("scripts/getzilla_ci.py --write", str(raised.exception))
            self.assertEqual(_snapshot(target), before)


class GeneratedFactoryMetadataTests(unittest.TestCase):
    @contextlib.contextmanager
    def _source(self):
        # Exercise the real builder on a new, Git-free source with only its
        # required templates/config and representative Factory assets.
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source'
            files = {
                MODULE.CONSUMER_AGENTS_TEMPLATE: b'fixture consumer contract\n',
                '.getzilla/config/toolchain.json': CLOSED_BASELINE_METADATA,
                'factory/src/getzilla_factory/resources/fixture.json': b'{"asset": true}\n',
                'factory/src/getzilla_factory/resources/fixture.sql': b'SELECT 1;\n',
                'factory/src/getzilla_factory/landing_pdf_worker.py': b'# owned source\n',
                'factory/src/getzilla_factory/tests/getzilla_factory.egg-info/fixture.txt': b'test asset\n',
                'factory/src/getzilla_factory.egg-info-assets/fixture.txt': b'required asset\n',
            }
            for relative, content in files.items():
                path = source / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            with patch.object(MODULE, 'MANAGED_DIRS', ('factory/src',)), \
                 patch.object(MODULE, 'MANAGED_FILES', (
                     MODULE.CONSUMER_AGENTS_TEMPLATE, '.getzilla/config/toolchain.json')):
                yield source, files

    def test_generated_egg_info_does_not_change_payload_or_source_files(self):
        from getzilla.factory_tests import source_inventory

        with self._source() as (source, files):
            baseline = MODULE.build_payload(source)
            baseline_inventory = source_inventory(source)
            expected = {**files, 'AGENTS.md':
                b'<!-- ADAPTIVE-GROK-PRO:START -->\nfixture consumer contract\n<!-- ADAPTIVE-GROK-PRO:END -->\n'}
            self.assertEqual({entry.path: entry.content for entry in baseline}, expected)
            self.assertEqual(baseline_inventory, {
                name: hashlib.sha256(content).hexdigest()
                for name, content in files.items() if name.startswith('factory/')
            })
            metadata = source / 'factory/src/getzilla_factory.egg-info'
            metadata.mkdir()
            for name in ('PKG-INFO', 'SOURCES.txt', 'dependency_links.txt',
                         'entry_points.txt', 'requires.txt', 'top_level.txt'):
                (metadata / name).write_bytes((name + '\n').encode())
            before = _snapshot(source)
            self.assertEqual(MODULE.build_payload(source), baseline)
            self.assertEqual(source_inventory(source), baseline_inventory)
            self.assertEqual(_snapshot(source), before)
            self.assertFalse((source / '.git').exists())

    def test_regular_file_at_egg_info_path_is_still_delivered(self):
        from getzilla.factory_tests import source_inventory

        with self._source() as (source, _files):
            path = source / 'factory/src/getzilla_factory.egg-info'
            path.write_bytes(b'regular source asset\n')
            payload = {entry.path: entry.content for entry in MODULE.build_payload(source)}
            self.assertEqual(payload['factory/src/getzilla_factory.egg-info'], b'regular source asset\n')
            self.assertEqual(source_inventory(source)['factory/src/getzilla_factory.egg-info'],
                             hashlib.sha256(b'regular source asset\n').hexdigest())
            self.assertEqual(path.read_bytes(), b'regular source asset\n')

    def test_egg_info_symlink_is_rejected_without_touching_target(self):
        from getzilla.factory_tests import source_inventory

        for target_kind in ('directory', 'file', 'missing'):
            with self.subTest(target_kind=target_kind), self._source() as (source, _files):
                target = source / 'private-target'
                if target_kind == 'directory':
                    target.mkdir()
                    (target / 'sentinel').write_bytes(b'private content\n')
                elif target_kind == 'file':
                    target.write_bytes(b'private content\n')
                link = source / 'factory/src/getzilla_factory.egg-info'
                try:
                    link.symlink_to(target, target_is_directory=target_kind == 'directory')
                except (NotImplementedError, OSError) as exc:
                    if os.name != 'nt':
                        raise
                    self.skipTest(f'symlink creation is unavailable: {exc}')
                before = _snapshot(source)
                with self.assertRaises(MODULE.UnsafeInstallTarget):
                    MODULE.build_payload(source)
                with self.assertRaises(ValueError):
                    source_inventory(source)
                self.assertEqual(_snapshot(source), before)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'FIFO creation requires POSIX')
    def test_egg_info_special_file_is_rejected_without_opening(self):
        from getzilla.factory_tests import source_inventory

        with self._source() as (source, _files):
            path = source / 'factory/src/getzilla_factory.egg-info'
            os.mkfifo(path)
            before = _snapshot(source)
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.build_payload(source)
            with self.assertRaises(ValueError):
                source_inventory(source)
            self.assertEqual(_snapshot(source), before)


class TransientRuntimeInventoryTests(unittest.TestCase):
    @contextlib.contextmanager
    def _source(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source'
            files = {
                MODULE.CONSUMER_AGENTS_TEMPLATE: b'fixture consumer contract\n',
                '.getzilla/config/toolchain.json': CLOSED_BASELINE_METADATA,
                '.getzilla/config/required.json': b'{"required": true}\n',
                '.getzilla/runtime/.gitignore': b'*\n!.gitignore\n!.gitkeep\n',
                '.getzilla/runtime/.gitkeep': b'',
                '.getzilla/runtime/record.gitkeep': b'required suffix sentinel\n',
            }
            for relative, content in files.items():
                path = source / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            with patch.object(MODULE, 'MANAGED_DIRS', ('.getzilla',)), \
                 patch.object(MODULE, 'MANAGED_FILES', ()):
                yield source

    @contextlib.contextmanager
    def _remove_after_listing(self, victim, *, directory=False):
        parent = victim.parent.stat()
        parent_identity = (parent.st_dev, parent.st_ino)
        actual_listdir = MODULE.fsx.listdir
        removed = []

        def list_then_remove(descriptor):
            names = actual_listdir(descriptor)
            info = MODULE._fstat_directory(descriptor)
            if (info.st_dev, info.st_ino) == parent_identity and not removed:
                self.assertIn(victim.name, names)
                victim.rmdir() if directory else victim.unlink()
                removed.append(victim.name)
            return names

        with patch.object(MODULE.fsx, 'listdir', side_effect=list_then_remove):
            yield
        self.assertEqual(removed, [victim.name])

    def _link(self, link, target, *, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (NotImplementedError, OSError) as exc:
            if os.name != 'nt':
                raise
            self.skipTest(f'symlink creation is unavailable: {exc}')

    def test_ignored_runtime_entries_can_disappear_after_enumeration(self):
        for directory in (False, True):
            with self.subTest(directory=directory), self._source() as source:
                baseline = MODULE.build_payload(source)
                victim = source / '.getzilla/runtime/ephemeral'
                if directory:
                    victim.mkdir()
                else:
                    victim.write_bytes(b'transient state\n')
                with self._remove_after_listing(victim, directory=directory):
                    self.assertEqual(MODULE.build_payload(source), baseline)
                self.assertFalse(os.path.lexists(victim))

    def test_ignored_runtime_links_and_special_entries_do_not_enter_payload(self):
        cases = ('file-link', 'directory-link', 'missing-link',
                 *(('fifo',) if hasattr(os, 'mkfifo') else ()))
        for kind in cases:
            with self.subTest(kind=kind), self._source() as source:
                baseline = MODULE.build_payload(source)
                outside = source.parent / 'private-target'
                victim = source / '.getzilla/runtime/ignored'
                if kind == 'fifo':
                    os.mkfifo(victim)
                else:
                    if kind == 'file-link':
                        outside.write_bytes(b'private content\n')
                    elif kind == 'directory-link':
                        outside.mkdir()
                        (outside / 'sentinel').write_bytes(b'private content\n')
                    self._link(victim, outside, directory=kind == 'directory-link')
                before, outside_before = _snapshot(source), _snapshot(outside)
                self.assertEqual(MODULE.build_payload(source), baseline)
                self.assertEqual(_snapshot(source), before)
                self.assertEqual(_snapshot(outside), outside_before)

    def test_runtime_root_link_is_rejected_without_touching_target(self):
        with self._source() as source:
            runtime = source / '.getzilla/runtime'
            outside = source.parent / 'private-runtime'
            runtime.rename(outside)
            self._link(runtime, outside, directory=True)
            before, outside_before = _snapshot(source), _snapshot(outside)
            with self.assertRaises(MODULE.UnsafeInstallTarget):
                MODULE.build_payload(source)
            self.assertEqual(_snapshot(source), before)
            self.assertEqual(_snapshot(outside), outside_before)

    def test_required_runtime_files_cannot_disappear_after_enumeration(self):
        for name in ('.gitkeep', '.gitignore', 'record.gitkeep'):
            with self.subTest(name=name), self._source() as source:
                victim = source / '.getzilla/runtime' / name
                with self._remove_after_listing(victim):
                    with self.assertRaisesRegex(MODULE.UnsafeInstallTarget,
                                                '^managed source changed during enumeration:'):
                        MODULE.build_payload(source)

    def test_required_runtime_files_reject_links_and_special_files(self):
        cases = ('link', *(('fifo',) if hasattr(os, 'mkfifo') else ()))
        for name in ('.gitkeep', '.gitignore', 'record.gitkeep'):
            for kind in cases:
                with self.subTest(name=name, kind=kind), self._source() as source:
                    victim = source / '.getzilla/runtime' / name
                    victim.unlink()
                    outside = source.parent / 'private-sentinel'
                    outside.write_bytes(b'private content\n')
                    if kind == 'fifo':
                        os.mkfifo(victim)
                    else:
                        self._link(victim, outside)
                    before, outside_before = _snapshot(source), _snapshot(outside)
                    with self.assertRaises(MODULE.UnsafeInstallTarget):
                        MODULE.build_payload(source)
                    self.assertEqual(_snapshot(source), before)
                    self.assertEqual(_snapshot(outside), outside_before)

    def test_real_managed_source_cannot_disappear_after_enumeration(self):
        with self._source() as source:
            victim = source / '.getzilla/config/required.json'
            with self._remove_after_listing(victim):
                with self.assertRaisesRegex(MODULE.UnsafeInstallTarget,
                                            '^managed source changed during enumeration:'):
                    MODULE.build_payload(source)


if __name__ == "__main__":
    unittest.main()


class OwnershipPlanTests(unittest.TestCase):
    def test_incident_paths_have_preserved_requirement_evidence_and_user_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'consumer'
            target.mkdir()
            expected={
                'client-consent.factory.json':'requirements',
                '_bmad-output/client-consent.factory.json':'requirements',
                '.qwen/pr-draft.md':'user-change',
                '.qwen/helper.py':'user-change',
                'factory/src/adaptive_factory.egg-info/PKG-INFO':'generated-metadata',
                'docs/test-evidence/claw/'+'a'*40+'/summary.json':'evidence',
                '_bmad-output/other.factory.json':'unknown',
            }
            for name in expected:
                path=target/name
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text('synthetic retained bytes')
            before=_snapshot(target)
            plan=MODULE.plan_install(ROOT,target)
            rows={row['path']:row for row in plan['consumer_inventory']['entries']}
            for name,role in expected.items():
                with self.subTest(path=name):
                    self.assertEqual(rows[name]['classification'],role)
                    self.assertEqual(rows[name]['action'],'preserve')
            self.assertEqual(before,_snapshot(target))
            self.assertEqual(plan['quarantine_plan']['entries'],[])

    def test_plan_preserves_requirements_evidence_metadata_and_user_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'consumer'
            target.mkdir()
            for name in ('requirements.json', '.grok-stack/evidence/result.json',
                         'factory/demo.egg-info/PKG-INFO', 'AGENTS.md', '.github/workflows/custom.yml'):
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('user bytes')
            before = _snapshot(target)
            plan = MODULE.plan_install(ROOT, target)
            rows = {row['path']: row for row in plan['consumer_inventory']['entries']}
            self.assertEqual(rows['requirements.json']['classification'], 'requirements')
            self.assertEqual(rows['.grok-stack/evidence/result.json']['classification'], 'evidence')
            self.assertEqual(rows['factory/demo.egg-info/PKG-INFO']['classification'], 'generated-metadata')
            self.assertEqual(next(row for row in plan['entries'] if row['path'] == 'AGENTS.md')['action'], 'preserve-conflict')
            self.assertTrue(all(row['action'] == 'PRESERVE' for row in plan['legacy_migration']))
            self.assertEqual(before, _snapshot(target))

    def test_fresh_manifest_identifies_only_unchanged_installed_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'consumer'
            MODULE.materialize_new(ROOT, target)
            manifest = json.loads((target / '.getzilla/install-ownership.json').read_text())
            self.assertEqual(manifest['schema_version'], 1)
            self.assertNotIn('.getzilla/install-ownership.json', [row['path'] for row in manifest['files']])
            (target / 'AGENTS.md').write_text('changed')
            plan = MODULE.plan_install(ROOT, target)
            rows = {row['path']: row for row in plan['consumer_inventory']['entries']}
            self.assertEqual(rows['AGENTS.md']['classification'], 'user-change')
            self.assertEqual(rows['.getzilla/getzilla/state.py']['classification'], 'owned-unchanged')


    def test_invalid_manifest_and_unsafe_links_never_establish_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'consumer'
            (target / '.getzilla').mkdir(parents=True)
            (target / '.getzilla/install-ownership.json').write_text('{"schema_version": 1, "files": [{"path": "../../outside"}]}')
            (target / 'requirements.json').write_text('retain')
            (target / 'unsafe').symlink_to('/does-not-exist')
            before = _snapshot(target)
            inventory = MODULE.plan_install(ROOT, target)['consumer_inventory']
            self.assertFalse(inventory['complete'])
            self.assertIn('invalid-or-unsafe-ownership-manifest', inventory['uncertainty'])
            self.assertFalse(any(row['classification'] == 'owned-unchanged' for row in inventory['entries']))
            self.assertEqual(before, _snapshot(target))

    def test_dirty_git_tree_is_read_only_and_inventory_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'consumer'
            target.mkdir()
            subprocess.run(['git', 'init', '-q', str(target)], check=True)
            (target / 'requirements.json').write_text('untracked')
            before = _snapshot(target)
            with patch.object(MODULE, 'MAX_LEGACY_REPORT_ENTRIES', 1):
                (target / 'second').write_text('user')
                before = _snapshot(target)
                plan = MODULE.plan_install(ROOT, target)
                inventory = plan['consumer_inventory']
            self.assertEqual(plan['consumer_git_status'], {
                'state': 'unknown', 'reason': 'not-run-for-untrusted-config', 'records': []})
            self.assertIn('requirements.json', {row['path'] for row in inventory['entries']})
            self.assertFalse(inventory['complete'])
            self.assertIn('inventory-limit', inventory['uncertainty'])
            self.assertEqual(before, _snapshot(target))


    def test_source_payload_excludes_generated_packaging_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            for name in ('factory/src/pkg.egg-info/PKG-INFO', 'factory/src/.pytest_cache/result', 'factory/src/pkg/module.py'):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('data')
            with MODULE._SourceTree(source) as tree:
                paths = {relative for relative, _ in tree.inventory()}
            self.assertIn('factory/src/pkg/module.py', paths)
            self.assertNotIn('factory/src/pkg.egg-info/PKG-INFO', paths)
            self.assertNotIn('factory/src/.pytest_cache/result', paths)


    def test_quarantine_plan_requires_exact_unchanged_ownership_and_detects_race(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'consumer'
            relative = '.grok-stack/adaptive_grok/state.py'
            payload = MODULE._ownership_payload((MODULE.InstallEntry(relative, b'old', 0o644),))
            for entry in payload:
                path = target / entry.path
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(entry.content)
                path.chmod(entry.mode)
            plan = MODULE.plan_install(ROOT, target)
            recovery = plan['quarantine_plan']['entries']
            self.assertEqual(len(recovery), 1)
            self.assertEqual(recovery[0]['path'], relative)
            self.assertEqual(recovery[0]['sha256'], hashlib.sha256(b'old').hexdigest())
            self.assertTrue(plan['quarantine_plan']['approval_required'])
            real_read = MODULE._read_target_relative
            def mutate_after_read(root, path, **kwargs):
                data = real_read(root, path, **kwargs)
                if path == relative:
                    (target / relative).write_bytes(b'user change')
                return data
            with patch.object(MODULE, '_read_target_relative', side_effect=mutate_after_read):
                changed = MODULE.plan_install(ROOT, target)
            self.assertEqual(changed['quarantine_plan']['entries'], [])
            self.assertEqual((target / relative).read_bytes(), b'user change')


class OwnershipPlanCustodyTests(unittest.TestCase):
    def fixture(self, target):
        relative = '.grok-stack/adaptive_grok/state.py'
        for entry in MODULE._ownership_payload((MODULE.InstallEntry(relative, b'owned', 0o644),)):
            path = target / entry.path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(entry.content)
            path.chmod(entry.mode)
        return relative

    def test_duplicate_manifest_keys_cannot_establish_quarantine_ownership(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'consumer'
            self.fixture(target)
            manifest = target / MODULE.OWNERSHIP_PATH
            raw = manifest.read_text()
            manifest.write_text(raw.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1'))
            before = _snapshot(target)
            plan = MODULE.plan_install(ROOT, target)
            self.assertFalse(plan['consumer_inventory']['complete'])
            self.assertIn('invalid-or-unsafe-ownership-manifest', plan['consumer_inventory']['uncertainty'])
            self.assertEqual(plan['quarantine_plan']['entries'], [])
            self.assertEqual(_snapshot(target), before)

    @unittest.skipUnless(hasattr(os, 'symlink'), 'symlinks unavailable')
    def test_owned_directory_replacement_cannot_supply_quarantine_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            target = parent / 'consumer'
            relative = self.fixture(target)
            foreign = parent / 'foreign'
            (foreign / 'adaptive_grok').mkdir(parents=True)
            sentinel = foreign / 'adaptive_grok/state.py'
            sentinel.write_bytes(b'foreign retained bytes')
            read = MODULE._read_target_relative
            swapped = []
            def replace_before_read(root, name, **kwargs):
                if name == relative and not swapped:
                    (target / '.grok-stack').rename(target / 'retained-stack')
                    try:
                        (target / '.grok-stack').symlink_to(foreign, target_is_directory=True)
                    except OSError as error:
                        self.skipTest(str(error))
                    swapped.append(True)
                return read(root, name, **kwargs)
            with patch.object(MODULE, '_read_target_relative', side_effect=replace_before_read):
                plan = MODULE.plan_install(ROOT, target)
            self.assertTrue(swapped)
            self.assertFalse(plan['consumer_inventory']['complete'])
            self.assertEqual(plan['quarantine_plan']['entries'], [])
            self.assertEqual(sentinel.read_bytes(), b'foreign retained bytes')
