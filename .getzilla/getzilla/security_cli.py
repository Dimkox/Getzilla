"""Expanded security entry point for a separately selected checker checkout.

The caller chooses that checkout by an externally reviewed commit. This module
cannot promote its own report into provider or human authority. It accepts a
candidate only as source data, never imports it, and keeps all eleven outcomes.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from contextlib import contextmanager

from .expanded_security import CHECK_FAMILIES, _policy_digest, known_vulnerability_check, run_checks, security_obligations
from .python_test_runner import execute
from .verification_actions import stop_details
from .security_acquisition import _atomic, provision_tools, refresh_feeds
from .security_data import MAX_AGE_SECONDS, SOURCE_URLS, SecurityDataError, _coverage, _acquisition, _json
from .security_inventory import collect_inventory, declared_inventory, read_image_selection, canonical_digest
from .security_license_acquisition import acquire_pypi
from .security_licenses import evaluate_artifacts
from .security_license_contracts import ALLOWED, LICENSE_REVIEW_REASON, LICENSE_REVIEW_REQUIRED, _select_expression, load_policy
from .security_artifacts import MAX_INDEX_BYTES, read_file, ArtifactError as ArtifactError
from .security_osv_snapshot import VulnerabilityError as VulnerabilityError
from .security_oci import source_bindings, bound_fault, _bound_detail, _BOUND_KEYS
from .public_security_context import current_context as current_context, bind_context, validate_context
from .public_security_context import (  # noqa: F401 compatibility exports for source declarations
    _PREPARATION_SEAL,
    _PREPARATION_STAGES,
    _PREPARATION_KINDS,
    _PREPARATION_CODES,
    _preparation_detail,
    _preparation_fault,
    _preparation_step,
    _clock,
    _digest,
    _git,
    _image_refusal,
    _profile_declaration,
    ci_run_context,
    input_profile,
    source_binding,
    validate_input_profile,
    validate_selection_authority,
)
from .security_tools import TRUSTED_ROOT, TRIVY_DB_URL, _environment, refresh_images, refresh_image_database, scan_source

REQUIRED_CHECKS = ('security-inventory', 'known-vulnerabilities', 'security-kev', 'security-epss',
                   'security-malicious-packages', 'security-licenses', 'security-container-images',
                   'opengrep', 'secret-scan', 'bandit', 'trivy-config')
_INPUT_BOOTSTRAP = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
                    'from getzilla.security_cli import main;raise SystemExit(main())')
def _input_fault(error):
    detail = bound_fault(error)
    preparation = _preparation_fault(error)
    if preparation:
        detail['preparation'] = preparation
    return detail


def _input_fault_detail(value):
    if type(value) is not dict or 'preparation' not in value:
        return _bound_detail(value)
    preparation = _preparation_detail(value['preparation'])
    if not preparation:
        return {}
    rest = {key: item for key, item in value.items() if key != 'preparation'}
    detail = _bound_detail(rest) if rest else {}
    detail['preparation'] = preparation
    return detail



def catalog_acquisition(bundle: dict) -> dict:
    """The artifact catalog is license evidence for tools and dependencies.

    Its gaps (unsupported ecosystems, unproved component closures, license texts)
    are kept as diagnostics. They refuse the preparation only while a license
    review is required; a failed or falsified download raises before this point.
    """
    gaps = bundle.get('gaps') if isinstance(bundle, dict) else None
    gaps = list(gaps) if isinstance(gaps, list) else []
    return {'kind': 'artifact-acquisition', 'status': 'fail' if gaps and LICENSE_REVIEW_REQUIRED else 'pass', 'gaps': gaps}


def preparation_result(profile: dict, before: dict, after: dict, obligations: list[dict],
                       acquisitions: list[dict], license_result: dict, *, now=None) -> dict:
    """Preparation is not a scan verdict, receipt, or independent authority."""
    gaps = []
    if before != after or before != profile.get('source'):
        gaps.append('source-changed')
    if (not isinstance(obligations, list) or len(obligations) != len(CHECK_FAMILIES)
            or {item.get('check_id') for item in obligations} != set(CHECK_FAMILIES)):
        gaps.append('required-source-plan-incomplete')
    else:
        for item in obligations:
            if item.get('applicability') not in {'required', 'not_applicable'}:
                gaps.append('source-applicability-unknown')
            evidence = item.get('evidence', {})
            if (evidence.get('inventory_sha256') != profile.get('inventory_sha256') or evidence.get('complete') is not True
                    or evidence.get('policy_sha256') != profile.get('policy_sha256')):
                gaps.append('source-plan-binding-mismatch')
            sources = item.get('data_sources')
            expected = profile.get('required_sources', {}).get(item.get('check_id'))
            if (not isinstance(sources, list) or expected is None
                    or sorted(source.get('source_id', '') for source in sources) != sorted(expected)):
                gaps.append('required-source-set-mismatch')
                continue
            required = item.get('check_id') == 'security-inventory' or bool(expected)
            if item.get('applicability') != ('required' if required else 'not_applicable'):
                gaps.append('source-applicability-mismatch')
            for source in sources:
                if not _source_valid(source):
                    gaps.append('required-source-unavailable')
                    continue
                from .security_data import _timestamp
                if not 0 <= (_clock(now) - _timestamp(source['acquisition']['last_verified_sync_utc'])).total_seconds() <= MAX_AGE_SECONDS:
                    gaps.append('required-source-stale')
    if any(item.get('status') != 'pass' for item in acquisitions):
        gaps.append('acquisition-incomplete')
    count = sum(profile.get('observed_counts', {}).values())
    selected=license_result.get('selected_run')
    scoped_ok=False
    if selected is not None:
        from .security_license_scope import validate_result
        scoped_ok=(type(license_result.get('gaps')) is list and type(license_result.get('raw_coverage')) is dict
            and validate_result(selected,profile=profile,inventory_sha256=profile.get('inventory_sha256'),now=_clock(now),
                diagnostics=license_result['gaps'],raw_coverage=license_result['raw_coverage'])
            and selected.get('status')=='pass-for-selected-run' and not selected.get('gaps'))
    # License diagnostics refuse a preparation only while a license review is required.
    if LICENSE_REVIEW_REQUIRED and not scoped_ok and (selected is not None or license_result.get('status') != ('pass' if count else 'skip')):
        gaps.append('artifact-license-input-unverified')
    return {'schema_version': 1, 'kind': 'public-security-input-preparation',
            'status': 'unavailable' if gaps else 'prepared', 'qualification': 'UNVERIFIED',
            'profile': profile, 'profile_sha256': profile.get('profile_sha256'),
            'before': before, 'after': after, 'required_sources': obligations,
            'acquisitions': acquisitions, 'license_inputs': license_result, 'gaps': sorted(set(gaps)),
            'retained_image_layouts': [item for item in acquisitions if item.get('kind') == 'oci-image-acquisition'],
            'checked_at': _clock(now).isoformat(), 'scan_outcomes': [],
            'assurance': 'local-input-integrity-only-not-external-attestation',
            **({'preparation_scope':'selected-native-security-run','overall_coverage_complete':False,
                'selected_run':selected} if selected is not None else {})}


def _prepare_families(inventory,artifacts,tools,families,*,now=None,run_context=None):
    """Acquire finite source data; the common catalog reader owns all charging."""
    from .security_release_tool_inputs import prepare as prepare_release
    from .security_action_inputs import prepare_actions
    providers=[]
    selected=list(families or [])
    if run_context is not None:
        from .security_license_scope import Scope
        if not isinstance(run_context, Scope):
            raise SecurityDataError('checker source preparation needs actual selected-run scope')
        run_context.validate(inventory, run_context.binding)
        if any(row.get('kind') == 'checker-tool' for row in run_context.required.values()):
            from .security_go_tool_producer import prepare_tools
            with _preparation_step('checker-tool-source'):
                checker = prepare_tools(TRUSTED_ROOT, artifacts, inventory_digest=inventory['digest'], now=now)
                providers.append(dict(kind='go-checker-tools-v1', report=checker))
    if run_context is not None and inventory['images']:
        from .security_license_scope import Scope
        from .security_image_licenses import prepare_families as prepare_images
        if not isinstance(run_context, Scope):
            raise SecurityDataError('image family preparation needs actual selected-run scope')
        run_context.validate(inventory,run_context.binding)
        selected.extend(prepare_images(artifacts,inventory,run_context.binding['source'],run_context.binding['run'],now=now))
    if any(row.get('kind')=='release-tool' for row in inventory['tools']):
        with _preparation_step('release-tool-source'):
            release=prepare_release(inventory,artifacts,tools,now=now)
            providers.append(dict(kind='opengrep-release-v1',frontiers=release['frontiers']))
            selected.extend(release['records'])
    if any(row.get('kind')=='github-action' for row in inventory['tools']):
        with _preparation_step('action-source'):
            actions=prepare_actions(inventory,artifacts,now=now)
            providers.append(dict(kind='github-action-source-v1',report=actions))
            selected.extend(actions['records'])
    return selected,dict(schema_version=1,providers=providers)


def prepare_inputs(root: Path, database: Path, artifacts: Path, tools: Path, *, profile=None,
                   run=None, write_profile=False, refresh=False, provision=False, families=None, now=None, image_artifacts=None, image_selection=None,
                   package_target=None, network_selection=None, snapshot_cache=None) -> dict:
    """Reuse existing producers for explicit inputs; never run vulnerability/scanner callbacks."""
    if not write_profile and not isinstance(profile, dict):
        raise SecurityDataError('explicit current public input profile required before preparation')
    if write_profile and (refresh or provision or families is not None):
        raise SecurityDataError('profile declaration cannot execute acquisition')
    if os.name != 'posix':
        raise SecurityDataError('public snapshot preparation requires a qualified POSIX reader; platform unavailable')
    action_deadline = time.monotonic() + 600
    with _preparation_step('setup'):
        root = root.resolve()
        roots = {key: str(path.absolute()) for key, path in
                                      (('database', database), ('artifacts', artifacts), ('tools', tools))}
        tools.mkdir(parents=True, exist_ok=True, mode=0o700)
        env = {'GETZILLA_SECURITY_DB': roots['database'], 'GETZILLA_SECURITY_ARTIFACTS': roots['artifacts'],
               'GETZILLA_SECURITY_TOOLS': roots['tools']}
        catalog = _json(read_file(image_artifacts.parent, image_artifacts.name, MAX_INDEX_BYTES)) if image_artifacts else None
        selection = read_image_selection(image_selection)
        if selection is not None:
            env['GETZILLA_SECURITY_IMAGE_SELECTION'] = str(Path(image_selection).absolute())
        inventory = declared_inventory(root, selection) if selection is not None else collect_inventory(root, image_bindings=source_bindings(catalog))
        policy = _policy_digest(root)
        package_pins = None
        package_graphs = None
        observed_target = package_target if package_target is not None else profile.get('python_target') if profile else None
        if observed_target is not None and any(dep['ecosystem']=='PyPI' for dep in inventory['dependencies']):
            from .security_python_target import source_pins, validate_target, closure_graphs
            package_pins = source_pins(root,inventory,validate_target(observed_target))
            package_graphs=closure_graphs(root,inventory)
        factory_inputs=None
        if observed_target is not None:
            from .security_factory_inputs import declaration
            factory_inputs=declaration(root,inventory,load_policy(TRUSTED_ROOT),scratch=tools)
    with tempfile.TemporaryDirectory(prefix='input-binding-', dir=tools) as temporary:
        with _preparation_step('source-binding'):
            before = source_binding(root, TRUSTED_ROOT, Path(temporary))
        package_ci_uses=None
        if package_graphs is not None:
            from .security_image_authority import ci_use_observations
            package_ci_uses=ci_use_observations(root,inventory,before,run,package_graphs)
        if write_profile:
            with _preparation_step('profile-declaration'):
                declared = input_profile(before, inventory, roots, run, policy, now=now, image_artifacts=catalog, image_selection=selection,
                                         package_target=package_target,package_pins=package_pins,factory_inputs=factory_inputs,package_graphs=package_graphs,package_ci_uses=package_ci_uses, network_selection=network_selection)
                if source_bindings(catalog):
                    refresh_images(inventory, tools, now=now, profile=declared['image_profile'], image_artifacts=image_artifacts)
                    if (_json(read_file(image_artifacts.parent, image_artifacts.name, MAX_INDEX_BYTES)) != catalog
                            or source_binding(root, TRUSTED_ROOT, Path(temporary)) != before):
                        raise SecurityDataError('Source or OCI selection changed during declaration')
            return declared
        with _preparation_step('profile-validation'):
            validate_input_profile(profile, before, inventory, roots, run, policy, now=now, image_artifacts=catalog, image_selection=selection,
                                   package_pins=package_pins,factory_inputs=factory_inputs,package_graphs=package_graphs,package_ci_uses=package_ci_uses)
            if package_target is not None and profile.get('python_target') != package_target:
                raise SecurityDataError('Python target differs from the current input profile')
            from .security_python_target import binding
            python_binding = binding(profile)
            python_options = {'target_binding': python_binding} if python_binding is not None else {}
            from .security_license_scope import current as current_run_scope
            run_context=current_run_scope(root,inventory,python_binding)
            required_dependencies=run_context.acquisition_dependencies() if run_context is not None else inventory['dependencies']
        if refresh and inventory['images'] and image_artifacts is None and not profile.get('image_network_selection'):
            raise _image_refusal('bounded-image-transport-unavailable', 'bounded immutable image acquisition unavailable; declarations are not qualified artifacts')
        if families is not None:
            if (not isinstance(families, dict) or set(families) != {'schema_version', 'inventory_sha256', 'records'}
                    or type(families['schema_version']) is not int or families['schema_version'] != 1
                    or families['inventory_sha256'] != inventory['digest']):
                raise SecurityDataError('selected family descriptor file differs from current source inventory')
            families = families['records']
        if image_artifacts is not None:
            env['GETZILLA_SECURITY_IMAGE_ARTIFACTS'] = str(image_artifacts.absolute())
            env['GETZILLA_SECURITY_IMAGE_PROFILE'] = json.dumps(profile['image_profile'], sort_keys=True)
        if profile is not None:
            env['GETZILLA_SECURITY_INPUT_PROFILE'] = json.dumps(profile, sort_keys=True)
        acquisitions = []
        if provision:
            with _preparation_step('tool-provision'):
                acquisitions.extend(provision_tools(tools))
        if refresh:
            with _preparation_step('snapshot-cache'):
                from .security_snapshot_cache import import_bundle
                trusted, cache_record = import_bundle(TRUSTED_ROOT, database, tools, snapshot_cache, now=now)
            acquisitions.append(cache_record)
            if inventory['dependencies'] or inventory['images']:
                with _preparation_step('feeds'):
                    acquisitions.extend(refresh_feeds(database, sorted({item['ecosystem'] for item in inventory['dependencies']}), now=now,
                                                      trusted=trusted))
            if inventory['dependencies'] or inventory['tools'] or inventory['images']:
                with _preparation_step('package-artifacts'):
                    family_options={}
                    if run_context is not None:
                        families,preparation=_prepare_families(inventory,artifacts,tools,families,now=now,run_context=run_context)
                        family_options={'family_preparation':preparation}
                    bundle = acquire_pypi(required_dependencies, artifacts, inventory_digest=inventory['digest'], now=now, families=families,
                                          **python_options,**family_options)
                    acquisitions.append(catalog_acquisition(bundle))
                    if python_binding is not None and 'factory_inputs' in python_binding:
                        from .security_factory_inputs import prepare
                        prepare(root,artifacts,tools,python_binding,TRUSTED_ROOT,now=now)
                    if python_binding is not None and 'ci_uses' in python_binding:
                        from .security_ci_inputs import prepare as prepare_ci
                        prepare_ci(artifacts,python_binding,now=now)
            if inventory['images']:
                # No daemon pull can silently bypass the image storage ceiling.
                with _preparation_step('image-artifacts'):
                    acquisitions.extend(refresh_images(inventory, tools, now=now, profile=profile['image_profile'], image_artifacts=image_artifacts,
                        binding={'source': before, 'inventory_sha256': inventory['digest'], 'policy_sha256': policy, 'run': run},
                        deadline=action_deadline, network_selection=profile.get('image_network_selection'), trusted=trusted))
                if image_artifacts is not None:
                    with _preparation_step('image-database'):
                        acquisitions.extend(refresh_image_database(tools, now=now, trusted=trusted))
        elif families is not None:
            raise SecurityDataError('family publication requires explicit refresh selection')
        with _preparation_step('obligations'):
            obligations = security_obligations(root, inventory, environ=env, now=now, policy_root=root)
        with _preparation_step('licenses'):
            licenses = evaluate_artifacts(inventory, artifacts, load_policy(root), now=now, **python_options,
                **({'run_context':run_context} if run_context is not None else {}))
        with _preparation_step('final-binding'):
            if image_artifacts is not None and _json(read_file(image_artifacts.parent, image_artifacts.name, MAX_INDEX_BYTES)) != catalog:
                raise SecurityDataError('Selected OCI catalog changed during preparation')
            after_selection = read_image_selection(image_selection)
            after_inventory = declared_inventory(root, after_selection) if after_selection is not None else collect_inventory(root, image_bindings=source_bindings(catalog))
            after = source_binding(root, TRUSTED_ROOT, Path(temporary))
            if after_inventory != inventory or after_selection != selection:
                raise SecurityDataError('source inventory changed during public input preparation')
        with _preparation_step('prepare-result'):
            return preparation_result(profile, before, after, obligations, acquisitions, licenses, now=now)


def _output_identity(path):
    try:
        value = path.stat(follow_symlinks=False)
        if stat.S_ISREG(value.st_mode):
            return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    except OSError:
        pass
    return None


def _failed_input_fault(path, previous):
    """Refusal data only, read fresh and bounded; never grants success/authority."""
    current = _output_identity(path)
    if current is None or current == previous:
        return {}
    try:
        report = _json(read_file(path.parent, path.name, MAX_INDEX_BYTES))
        if (current != _output_identity(path) or type(report) is not dict
                or report.get('kind') != 'public-security-input-refusal'
                or report.get('status') != 'fail' or report.get('qualification') != 'UNVERIFIED'):
            return {}
        return _input_fault_detail(report.get('fault'))
    except (OSError, ValueError, TypeError, RuntimeError):
        return {}


def _supervised_preparation(args, profile):
    """Reuse the existing runner's deadline/group cleanup, never a shell timeout."""
    import getzilla
    args.tools.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix='input-supervisor-', dir=args.tools) as directory:
        temporary = Path(directory)
        nonce = os.urandom(16).hex()  # Recursion tag only, never action authority.
        environment = _environment(temporary)
        for name in ('GITHUB_REPOSITORY', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_SHA'):
            if name in os.environ:
                environment[name] = os.environ[name]
        environment['GETZILLA_PUBLIC_INPUT_CHILD'] = nonce
        command = [sys.executable, '-I', '-B', '-c', _INPUT_BOOTSTRAP, str(Path(getzilla.__file__).parents[1]),
                   '--root', str(args.root), '--database', str(args.database), '--artifacts', str(args.artifacts),
                   '--tools', str(args.tools), '--input-profile', str(args.input_profile), '--prepare-inputs',
                   '--json-out', str(args.json_out), '--input-worker', nonce]
        for name in ('refresh', 'provision_tools'):
            if getattr(args, name):
                command.append('--' + name.replace('_', '-'))
        if getattr(args, 'image_artifacts', None) is not None:
            command.extend(['--image-artifacts', str(args.image_artifacts)])
        if getattr(args, 'image_selection', None) is not None:
            command.extend(['--image-selection', str(args.image_selection)])
        if args.family_records is not None:
            command.extend(['--family-records', str(args.family_records)])
        if getattr(args, 'snapshot_cache', None) is not None:
            command.extend(['--snapshot-cache', str(args.snapshot_cache)])
        previous = _output_identity(args.json_out)
        process = execute(command, args.root, environment, timeout=600)
        if process.returncode == 0 and process.terminal_state == 'completed' and not process.cleanup_error:
            report = _json(read_file(args.json_out.parent, args.json_out.name, MAX_INDEX_BYTES))
            if (report.get('kind') == 'public-security-input-preparation' and report.get('status') == 'prepared'
                    and report.get('qualification') == 'UNVERIFIED' and report.get('profile') == profile
                    and report.get('profile_sha256') == profile.get('profile_sha256')):
                return report
        refusal = {'kind': 'public-security-input-refusal', 'status': 'unavailable', 'qualification': 'UNVERIFIED',
                'gaps': ['input-worker-incomplete'], 'returncode': process.returncode,
                'stop': stop_details(process),
                'terminal_state': process.terminal_state if process.terminal_state in {'completed', 'timeout', 'interrupted'} else 'unknown',
                'cleanup_uncertain': bool(process.cleanup_error),
                'publication_state': 'reconcile selected roots before further publication; no automatic retry'}
        if process.returncode != 0 and process.terminal_state == 'completed' and not process.cleanup_error:
            fault = _failed_input_fault(args.json_out, previous)
            if fault:
                refusal['fault'] = fault
        return refusal


def _check(name: str, outcome: str, summary: str, inventory: dict, policy: str,
           *, sources=(), findings=(), gaps=(), extra=None) -> dict:
    detail = {'kind': 'security-result', 'schema_version': 1, 'outcome': outcome,
              'inventory_sha256': inventory['digest'], 'policy_sha256': policy,
              'data_sources': list(sources), 'findings': list(findings), 'gaps': list(gaps),
              'assurance': 'local-input-integrity-only'}
    if extra:
        detail.update(extra)
    if outcome == 'not_applicable':
        detail['applicability_evidence'] = {'complete': inventory['complete'], 'inventory_sha256': inventory['digest'],
                                          'reason': 'complete-inventory-no-objects'}
    return {'name': name, 'status': 'pass' if outcome == 'pass' else 'skip' if outcome == 'not_applicable' else 'fail',
            'summary': summary, 'details': [detail]}


def _source_valid(source: dict) -> bool:
    if not isinstance(source, dict) or set(source) != {'database', 'source_id', 'source_url',
            'content_sha256', 'payload_size', 'acquisition', 'coverage'}:
        return False
    identifier = source['source_id']
    urls = {**SOURCE_URLS, 'trivy-db': TRIVY_DB_URL,
            'artifact-license-catalog': 'urn:getzilla:artifact-license-catalog:1'}
    if (not isinstance(identifier, str) or identifier not in urls or source['source_url'] != urls[identifier]
            or not isinstance(source['database'], str) or not source['database']
            or not _digest(source['content_sha256']) or type(source['payload_size']) is not int
            or source['payload_size'] <= 0 or not isinstance(source['acquisition'], dict)):
        return False
    try:
        acquisition = source['acquisition']
        if identifier == 'artifact-license-catalog':
            required = {'last_verified_sync_utc', 'retrieval_kind'}
            if (not required <= set(acquisition) <= required | {'producer', 'source_revision', 'source_published_at'}
                    or acquisition['retrieval_kind'] != 'catalog-binding'):
                return False
        else:
            _acquisition(acquisition)
        coverage = _coverage(source['coverage'])
        scope = identifier.removeprefix('osv:') if identifier.startswith('osv:') else {
            'kev':'CVE', 'epss':'CVE', 'trivy-db':'container-images', 'artifact-license-catalog':'catalog'}[identifier]
        return scope in coverage['scopes'] and coverage['record_count'] > 0
    except (SecurityDataError, KeyError, TypeError):
        return False


def _findings_consistent(name: str, detail: dict, current: datetime) -> bool:
    from .security_data import osv_decision_ids, SecurityDataError
    findings, accepted = detail['findings'], detail.get('accepted', [])
    if name == 'known-vulnerabilities':
        fields = {'ecosystem', 'package', 'version', 'manifest', 'id', 'aliases', 'summary',
                  'severity', 'fixed', 'accepted_until'}
        if findings or not isinstance(accepted, list):
            return False
        for finding in accepted:
            if (not isinstance(finding, dict) or set(finding) not in (fields, fields | {'raw_aliases'})
                    or not all(isinstance(finding.get(k), str) and finding[k] for k in
                               ('ecosystem', 'package', 'version', 'manifest', 'id', 'accepted_until'))
                    or not all(isinstance(finding.get(k), list) and all(isinstance(v, str) for v in finding[k])
                               for k in ('aliases', 'fixed'))):
                return False
            try:
                identifiers = set(osv_decision_ids(finding))
                if any(alias not in identifiers for alias in finding['aliases']):
                    return False
                if date.fromisoformat(finding['accepted_until']) < current.date():
                    return False
            except (ValueError, SecurityDataError):
                return False
        return True
    if name == 'secret-scan':
        fields = {'rule', 'path', 'line', 'column', 'file_sha256', 'disposition'}
        from .verification_dispositions import SECRET_PATTERNS
        # The rule table of the scanner names every rule a finding may carry.
        return all(isinstance(f, dict) and fields <= set(f) <= fields | {'byte_offset'}
                   and f['rule'] in SECRET_PATTERNS and _digest(f['file_sha256'])
                   and isinstance(f['disposition'], str)
                   and re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', f['disposition']) is not None
                   and isinstance(f['path'], str) and type(f['line']) is int and f['line'] > 0
                   and type(f['column']) is int and f['column'] > 0 for f in findings)
    if name == 'security-epss':
        fields = {'ecosystem', 'package', 'version', 'manifest', 'id', 'aliases', 'summary', 'severity',
                  'fixed', 'accepted_until', 'image', 'target', 'intelligence', 'enrichment_reason', 'raw_aliases'}
        try:
            for finding in findings:
                identifiers = set(osv_decision_ids(finding))
                if any(alias not in identifiers for alias in finding.get('aliases', [])):
                    return False
        except SecurityDataError:
            return False
        return all(isinstance(f, dict) and not set(f) - fields and isinstance(f.get('id'), str)
                   and isinstance(f.get('intelligence'), dict) and isinstance(f.get('aliases'), list)
                   and f.get('enrichment_reason') in {'cve-aliases', 'no-cve-alias'} for f in findings)
    if name == 'security-licenses':
        fields = {'ecosystem', 'package', 'version', 'manifest', 'status', 'expression', 'selected_expression',
                  'distribution', 'artifact_sha256', 'origin', 'license_files', 'notice_files', 'obligations'}
        for finding in findings:
            if isinstance(finding,dict) and 'kind' in finding:
                from .security_license_families import finding_consistent
                if not finding_consistent(finding,list(ALLOWED),_select_expression):
                    return False
                continue
            if (not isinstance(finding, dict) or not fields <= set(finding) <= fields | {'artifact_id', 'context', 'delivery', 'policy_exception'}
                    or finding['status'] != 'pass' or finding['distribution'] not in {'internal', 'redistributed'}
                    or not _digest(finding['artifact_sha256']) or not isinstance(finding['license_files'], list)
                    or not finding['license_files'] or not isinstance(finding['notice_files'], list)):
                return False
            if 'policy_exception' in finding:
                from .security_license_exceptions import detail_consistent
                if not detail_consistent(finding):
                    return False
                continue
            try:
                selected, _ = _select_expression(finding['selected_expression'], list(ALLOWED))
                chosen, _ = _select_expression(finding['expression'], selected, require_all=True)
                if (finding['selected_expression'] != ' AND '.join(selected)
                        or set(chosen) != set(selected)):
                    return False
            except ValueError:
                return False
            if any(not isinstance(f, dict) or not _digest(f.get('sha256'))
                   for f in finding['license_files'] + finding['notice_files']):
                return False
        return True
    if name == 'security-container-images':
        fields = {'id', 'aliases', 'package', 'version', 'fixed', 'severity', 'image', 'target', 'accepted_until'}
        try:
            # A pass holds no open finding; each third-party exception is bounded by its date.
            return not findings and all(
                isinstance(finding, dict) and {'id', 'aliases', 'image', 'accepted_until'} <= set(finding) <= fields
                and all(isinstance(finding[key], str) for key in set(finding) - {'aliases'})
                and finding['id'] and '@sha256:' in finding['image'] and isinstance(finding['aliases'], list)
                and date.fromisoformat(finding['accepted_until']) >= current.date()
                for finding in accepted)
        except (ValueError, TypeError, KeyError):
            return False
    return not findings


def _detail_consistent(name: str, detail: dict, inventory: str, policy: str, current: datetime) -> bool:
    required = {'kind', 'schema_version', 'outcome', 'inventory_sha256', 'policy_sha256',
                'data_sources', 'findings', 'gaps', 'assurance'}
    extra = {'family', 'reason_code', 'applicability_evidence'}
    extra |= ({'accepted'} if name in {'known-vulnerabilities', 'security-container-images'} else
              {'factory_offline_use','selected_run','raw_coverage','raw_license_diagnostics'} if name == 'security-licenses' else
              {'binary_inputs'} if name == 'secret-scan' else
              {'coverage'} if name in {'opengrep', 'bandit', 'trivy-config'} else set())
    if (not required <= set(detail) <= required | extra or type(detail.get('schema_version')) is not int
            or detail['schema_version'] != 1 or detail['kind'] != 'security-result'
            or detail['inventory_sha256'] != inventory
            or detail['policy_sha256'] != policy or detail['assurance'] != 'local-input-integrity-only'
            or detail.get('family', CHECK_FAMILIES.get(name, name)) != CHECK_FAMILIES.get(name, name)
            or any(not isinstance(detail[k], list) for k in ('data_sources', 'findings', 'gaps'))
            or detail['gaps']):
        return False
    if detail['outcome'] == 'not_applicable':
        return (not detail['findings'] and not detail['data_sources']
                and isinstance(detail.get('accepted', []), list) and not detail.get('accepted'))
    if ('applicability_evidence' in detail or detail['outcome'] != 'pass'
            or not _findings_consistent(name, detail, current)):
        return False
    if name=='security-licenses' and 'selected_run' in detail:
        from .security_license_scope import validate_result
        selected=detail['selected_run']
        raw=detail.get('raw_coverage')
        if (type(detail.get('raw_license_diagnostics')) is not list or type(raw) is not dict
                or not validate_result(selected,inventory_sha256=inventory,now=current,
                    diagnostics=detail['raw_license_diagnostics'],raw_coverage=raw)
                or selected.get('status')!='pass-for-selected-run' or selected.get('gaps')
                or selected.get('details')!=detail['findings']
                or raw.get('complete') is not False):
            return False
    identifiers = [s.get('source_id') for s in detail['data_sources'] if isinstance(s, dict)]
    if (len(identifiers) != len(detail['data_sources']) or any(not isinstance(i, str) for i in identifiers)
            or len(identifiers) != len(set(identifiers)) or not all(_source_valid(s) for s in detail['data_sources'])):
        return False
    allowed = ({'kev', 'trivy-db'} if name == 'security-kev' else
               {'epss', 'trivy-db'} if name == 'security-epss' else
               {'artifact-license-catalog'} if name == 'security-licenses' else
               {'trivy-db'} if name == 'security-container-images' else set())
    osv_family = name in {'known-vulnerabilities', 'security-malicious-packages', 'security-kev', 'security-epss'}
    if any(i not in allowed and not (osv_family and i.startswith('osv:')) for i in identifiers):
        return False
    required_source = {'known-vulnerabilities':'osv:', 'security-malicious-packages':'osv:',
                       'security-kev':'kev', 'security-epss':'epss',
                       'security-licenses':'artifact-license-catalog', 'security-container-images':'trivy-db'}.get(name)
    if required_source and not any(i.startswith('osv:') if required_source == 'osv:' else i == required_source
                                   for i in identifiers):
        return False
    if name in {'opengrep', 'bandit', 'trivy-config'}:
        coverage = detail.get('coverage')
        if (not isinstance(coverage, dict) or set(coverage) != {'expected', 'observed'}
                or any(not isinstance(coverage[k], list) or not all(isinstance(p, str) and p for p in coverage[k])
                       for k in ('expected', 'observed')) or not coverage['expected']
                or not set(coverage['expected']) <= set(coverage['observed'])):
            return False
    return True


def finalize_report(before: dict, after: dict, checks: list[dict], inventory_digest: str,
                     policy_digest: str, *, now=None) -> dict:
    current = _clock(now)
    gaps = []
    if not isinstance(checks, list) or not all(isinstance(c, dict) for c in checks):
        gaps.append('expanded check records are malformed')
        checks = []
    if not _digest(inventory_digest) or not _digest(policy_digest):
        gaps.append('inventory or policy binding is malformed')
    names = [item.get('name') for item in checks]
    if (len(names) != len(REQUIRED_CHECKS) or any(not isinstance(name, str) for name in names)
            or set(names) != set(REQUIRED_CHECKS)):
        gaps.append('expanded check set is missing, duplicated or unknown')
    if not isinstance(before, dict) or not isinstance(after, dict):
        gaps.append('source identity envelope is malformed')
        before, after = {}, {}
    identity_fields = ('head_sha', 'tree_sha', 'checker_sha', 'checker_tree_sha')
    if not all(isinstance(after.get(k), str) and re.fullmatch(r'[0-9a-f]{40}', after[k]) for k in identity_fields):
        gaps.append('source identity digest is malformed')
    if before != after or not all(after.get(key) is True for key in ('candidate_clean', 'checker_clean', 'same_project')):
        gaps.append('source changed, is not clean, or checker policy belongs to another project')
    expiry = current + timedelta(seconds=MAX_AGE_SECONDS)
    for check in checks:
        if not isinstance(check.get('name'), str) or check['name'] not in REQUIRED_CHECKS:
            continue
        if not isinstance(check.get('details'), list):
            gaps.append(f'{check.get("name")}: malformed structured details')
            continue
        details = [value for value in check['details'] if isinstance(value, dict)
                   and value.get('kind') == 'security-result' and value.get('schema_version') == 1]
        if len(details) != 1:
            gaps.append(f'{check.get("name")}: missing unique structured result')
            continue
        detail = details[0]
        consistent = _detail_consistent(check.get('name'), detail, inventory_digest, policy_digest, current)
        if not consistent:
            gaps.append(f'{check.get("name")}: contradictory or incomplete per-check evidence')
        if consistent and check['name'] in {'known-vulnerabilities', 'security-container-images'}:
            for finding in detail.get('accepted', []):
                accepted_date = date.fromisoformat(finding['accepted_until'])
                # Avoid adding a day to a far-future maximum date: it cannot shorten this report.
                if accepted_date < expiry.date():
                    boundary = datetime.combine(accepted_date + timedelta(days=1),
                                                datetime.min.time(), tzinfo=timezone.utc)
                    expiry = min(expiry, boundary)
        if check.get('status') == 'skip':
            reason = (LICENSE_REVIEW_REASON if check.get('name') == 'security-licenses' and not LICENSE_REVIEW_REQUIRED
                      else 'complete-inventory-no-objects')
            expected = {'complete': True, 'inventory_sha256': inventory_digest, 'reason': reason}
            if detail.get('outcome') != 'not_applicable' or detail.get('applicability_evidence') != expected:
                gaps.append(f'{check.get("name")}: no applicable-object proof')
        elif check.get('status') != 'pass' or detail.get('outcome') != 'pass':
            gaps.append(f'{check.get("name")}: did not pass')
        sources = detail.get('data_sources')
        if not isinstance(sources, list):
            continue
        for source in sources:
            try:
                acquisition = source['acquisition']
                times = [acquisition['last_verified_sync_utc']]
                if source['source_id'] in {'epss', 'trivy-db'}:
                    times.append(acquisition['source_published_at'])
                for value in times:
                    instant = datetime.fromisoformat(value.replace('Z', '+00:00'))
                    if instant.tzinfo is None or not 0 <= (current - instant).total_seconds() <= MAX_AGE_SECONDS:
                        raise ValueError('source outside its age bound')
                    expiry = min(expiry, instant + timedelta(seconds=MAX_AGE_SECONDS))
            except (KeyError, TypeError, ValueError, AttributeError):
                gaps.append(f'{check.get("name")}: missing, future or stale source timestamp')
    scoped=[detail['selected_run'] for check in checks for detail in check.get('details',[])
        if isinstance(detail,dict) and 'selected_run' in detail]
    if scoped and (len(scoped)!=1 or not isinstance(scoped[0],dict) or scoped[0].get('source')!=after):
        gaps.append('selected-run scope differs from actual source or is duplicated')
    return {'schema_version': 1, 'kind': 'security-expanded',
            'status': ('fail-for-selected-run' if gaps else 'pass-for-selected-run') if scoped else 'fail' if gaps else 'pass',
            'source': after, 'created_at_utc': current.isoformat(),
            'valid_until_utc': None if gaps else expiry.isoformat(), 'checks': checks,
            'inventory_sha256': inventory_digest, 'policy_sha256': policy_digest,
            'assurance': 'local-input-integrity-only', 'qualification_gaps': gaps,
            **({'acceptance_scope':scoped[0],'overall_coverage_complete':False} if scoped else {})}


def evaluate(root: Path, database: Path, artifacts: Path, tools: Path, *, refresh=False,
             provision=False, now=None, profile=None, run=None, image_artifacts=None, image_selection=None,
             package_target=None) -> dict:
    if (refresh or provision) and not isinstance(profile, dict):
        raise SecurityDataError('acquisition requires an explicit current public input profile')
    action_deadline = time.monotonic() + 600
    root, artifacts, tools = (path.resolve() for path in (root, artifacts, tools))
    database = database.absolute()  # Keep named links visible to descriptor snapshot I/O.
    env = {'GETZILLA_SECURITY_DB': str(database), 'GETZILLA_SECURITY_ARTIFACTS': str(artifacts),
           'GETZILLA_SECURITY_TOOLS': str(tools)}
    catalog = _json(read_file(image_artifacts.parent, image_artifacts.name, MAX_INDEX_BYTES)) if image_artifacts else None
    if image_artifacts is not None and not isinstance(profile, dict):
        raise SecurityDataError('Offline OCI input requires an exact current profile')
    if image_artifacts is not None:
        env['GETZILLA_SECURITY_IMAGE_ARTIFACTS'] = str(image_artifacts.absolute())
        env['GETZILLA_SECURITY_IMAGE_PROFILE'] = json.dumps(profile['image_profile'], sort_keys=True)
    if image_selection is not None and profile is None:
        raise SecurityDataError('explicit image selection requires a current source/run input profile')
    selection = read_image_selection(image_selection)
    if selection is not None:
        env['GETZILLA_SECURITY_IMAGE_SELECTION'] = str(Path(image_selection).absolute())
    if profile is not None:
        env['GETZILLA_SECURITY_INPUT_PROFILE'] = json.dumps(profile, sort_keys=True)
    from .security_python_target import binding
    if package_target is not None and (not isinstance(profile,dict) or profile.get('python_target') != package_target):
        raise SecurityDataError('Python target differs from the current input profile')
    python_binding = binding(profile) if profile is not None else None
    python_options = {'target_binding':python_binding} if python_binding is not None else {}
    inventory = declared_inventory(root, selection) if selection is not None else collect_inventory(root, image_bindings=source_bindings(catalog))
    package_pins = None
    package_graphs = None
    if profile is not None and 'python_source_pins' in profile:
        from .security_python_target import source_pins,validate_target,closure_graphs
        package_pins=source_pins(root,inventory,validate_target(profile['python_target']))
        package_graphs=closure_graphs(root,inventory)
    factory_inputs=None
    if profile is not None and 'factory_inputs' in profile:
        from .security_factory_inputs import declaration
        factory_inputs=declaration(root,inventory,load_policy(TRUSTED_ROOT),scratch=tools)
    policy = _policy_digest(TRUSTED_ROOT)
    acquisitions = []
    checks = []
    before = after = {}
    tools.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='expanded-', dir=tools) as directory:
        scratch = Path(directory)
        try:
            before = source_binding(root, TRUSTED_ROOT, scratch)
            package_ci_uses=None
            if package_graphs is not None:
                from .security_image_authority import ci_use_observations
                package_ci_uses=ci_use_observations(root,inventory,before,run,package_graphs)
            if profile is not None:
                validate_input_profile(profile, before, inventory, {'database': str(database), 'artifacts': str(artifacts),
                                       'tools': str(tools)}, run, policy, now=now, image_artifacts=catalog, image_selection=selection,
                                       package_pins=package_pins,factory_inputs=factory_inputs,package_graphs=package_graphs,package_ci_uses=package_ci_uses)
            if profile is not None and profile.get('image_network_selection'):
                env['GETZILLA_SECURITY_OCI_BINDING'] = json.dumps({'source': before,
                    'inventory_sha256': inventory['digest'], 'policy_sha256': policy, 'run': run}, sort_keys=True)
                env['GETZILLA_SECURITY_OCI_PROFILE'] = json.dumps(profile['image_profile'], sort_keys=True)
                env['GETZILLA_SECURITY_OCI_NETWORK_SELECTION'] = json.dumps(profile['image_network_selection'], sort_keys=True)
            from .security_license_scope import current as current_run_scope
            run_context=current_run_scope(root,inventory,python_binding)
            required_dependencies=run_context.acquisition_dependencies() if run_context is not None else inventory['dependencies']
            if refresh and inventory['images'] and image_artifacts is None and not profile.get('image_network_selection'):
                raise _image_refusal('bounded-image-transport-unavailable', 'bounded immutable image acquisition unavailable; declarations remain unqualified')
            def acquire(label, operation):
                try:
                    acquisitions.extend(operation())
                except (ImportError, OSError, ValueError, RuntimeError) as exc:
                    acquisitions.append({'kind': label, 'status': 'fail', 'reason': str(exc)})
            if provision:
                acquire('tool-acquisition', lambda: provision_tools(tools))
            if refresh:
                ecosystems = sorted({item['ecosystem'] for item in inventory['dependencies']})
                if inventory['dependencies'] or inventory['images']:
                    acquire('feed-acquisition', lambda: refresh_feeds(database, ecosystems, now=now))
                if inventory['dependencies'] or inventory['tools'] or inventory['images']:
                    def package_artifacts():
                        family_options={}
                        if run_context is not None:
                            selected,preparation=_prepare_families(inventory,artifacts,tools,None,now=now,run_context=run_context)
                            family_options=dict(families=selected,family_preparation=preparation)
                        bundle = acquire_pypi(required_dependencies, artifacts, inventory_digest=inventory['digest'], now=now,
                            **python_options,**family_options)
                        if python_binding is not None and 'factory_inputs' in python_binding:
                            from .security_factory_inputs import prepare
                            prepare(root,artifacts,tools,python_binding,TRUSTED_ROOT,now=now)
                        if python_binding is not None and 'ci_uses' in python_binding:
                            from .security_ci_inputs import prepare as prepare_ci
                            prepare_ci(artifacts,python_binding,now=now)
                        return [{'kind': 'artifact-acquisition', 'status': 'fail' if bundle.get('gaps') else 'pass',
                                 'records': len(bundle.get('records', [])), 'gaps': bundle.get('gaps', [])}]
                    acquire('artifact-acquisition', package_artifacts)
                if inventory['images']:
                    def image_inputs():
                        observations = refresh_images(inventory, tools, now=now,
                            profile=profile.get('image_profile') if profile else None, image_artifacts=image_artifacts,
                            binding=json.loads(env.get('GETZILLA_SECURITY_OCI_BINDING', 'null')), deadline=action_deadline,
                            network_selection=profile.get('image_network_selection') if profile else None)
                        if image_artifacts is not None:
                            observations.extend(refresh_image_database(tools, now=now))
                        return observations
                    acquire('image-acquisition', image_inputs)
            initial_plan = security_obligations(root, inventory, environ=env, now=now, policy_root=TRUSTED_ROOT)
            checks.extend(run_checks(root, environ=env, now=now, inventory=inventory, policy_root=TRUSTED_ROOT))
            checks.append(known_vulnerability_check(root, environ=env, now=now, inventory=inventory,
                                                    policy_root=TRUSTED_ROOT))
            for value in scan_source(root, inventory, environ=env, trusted_root=TRUSTED_ROOT):
                outcome = value['outcome']
                if outcome == 'not_applicable' and not inventory['complete']:
                    outcome = 'blocked'
                checks.append(_check(value['name'], outcome, value['summary'], inventory, policy,
                                     findings=value.get('findings', []), gaps=value.get('gaps', []),
                                     extra={key: value[key] for key in ('coverage', 'binary_inputs', 'factory_offline_use') if key in value}))
            if image_artifacts is not None and _json(read_file(image_artifacts.parent, image_artifacts.name, MAX_INDEX_BYTES)) != catalog:
                raise SecurityDataError('Selected OCI catalog changed during evaluation')
            final_selection = read_image_selection(image_selection)
            final_inventory = declared_inventory(root, final_selection) if final_selection is not None else collect_inventory(root, image_bindings=source_bindings(catalog))
            final_plan = security_obligations(root, final_inventory, environ=env, now=now, policy_root=TRUSTED_ROOT)
            if final_plan != initial_plan or final_inventory['digest'] != inventory['digest'] or final_selection != selection:
                raise SecurityDataError('required inputs, source age or inventory changed during security execution')
            expected_sources = {item['check_id']: item['data_sources'] for item in final_plan}
            for check in checks:
                if check['name'] in expected_sources and check['status'] == 'pass':
                    if check['details'][0]['data_sources'] != expected_sources[check['name']]:
                        raise SecurityDataError('observed security sources differ from the required plan')
            after = source_binding(root, TRUSTED_ROOT, scratch)
        except (ImportError, OSError, ValueError, RuntimeError) as exc:
            observed = {item['name'] for item in checks}
            for name in REQUIRED_CHECKS:
                if name not in observed:
                    checks.append(_check(name, 'blocked', str(exc), inventory, policy,
                                         gaps=[{'code': 'execution-incomplete', 'message': str(exc)}]))
            # Preserve completed observations, but make acceptance explicitly fail.
            after = {**before, 'execution_error': str(exc)}
    checks.sort(key=lambda item: REQUIRED_CHECKS.index(item['name']))
    report = finalize_report(before, after, checks, inventory['digest'], policy, now=now)
    report['acquisitions'] = acquisitions
    if python_binding is not None:
        report['python_target_scope'] = dict(target=python_binding['target'],
            assurance='current-interpreter-only; no unobserved target or final-delivery credit')
    return report


@contextmanager
def public_input_scope(root, database, artifacts, tools, *, context, image_artifacts=None,
                       declared_at=None, now=None):
    """Protected caller supplies independent identities; source stays DATA.

    Nothing here proves scanning or image provenance. The original selected OCI
    catalog must already bind actual current source before its inventory digest
    can be projected to include the independently current run declaration.
    """
    from .public_security_context import selection_document, project_catalog
    from .security_oci import validate_selection
    root, database, artifacts, tools = (Path(p).absolute() for p in (root, database, artifacts, tools))
    snapshot = database.parent
    if artifacts.parent != snapshot or tools.parent != snapshot or tuple(p.name for p in (database,artifacts,tools)) != ('database','artifacts','tools'):
        raise SecurityDataError('public input roots require one explicit complete snapshot')
    if image_artifacts is not None and not Path(image_artifacts).absolute().is_relative_to(snapshot):
        raise SecurityDataError('public OCI catalog must remain within the bound snapshot')
    # The control directory is outside candidate and snapshot trees. It is never
    # eligible snapshot/source evidence and is removed by this owned scope.
    with tempfile.TemporaryDirectory(prefix='public-inputs-', dir=root.parent) as directory:
        control = Path(directory)
        source = source_binding(root, TRUSTED_ROOT, control)
        run = validate_context(context, source)
        with bind_context(context, source):
            catalog = (_json(read_file(Path(image_artifacts).parent, Path(image_artifacts).name, MAX_INDEX_BYTES))
                       if image_artifacts is not None else None)
            original_catalog = catalog
            if catalog is not None and any(not Path(row['layout']).is_relative_to(snapshot) for row in catalog.get('records', [])):
                raise SecurityDataError('public OCI graphs must remain within the bound snapshot')
            base = collect_inventory(root, image_bindings=source_bindings(catalog))
            roots = dict(database=str(database), artifacts=str(artifacts), tools=str(tools))
            policy = _policy_digest(TRUSTED_ROOT)
            stamp = datetime.fromisoformat(declared_at) if isinstance(declared_at, str) else _clock(declared_at if declared_at is not None else now)
            raw_profile = input_profile(source, base, roots, run, policy, now=stamp, image_artifacts=catalog)
            selection = None
            selection_path = catalog_path = None
            inventory = base
            if base['images']:
                if catalog is None:
                    raise _image_refusal('bounded-image-transport-unavailable', 'public images require explicit complete local OCI artifacts')
                validate_selection(catalog, base, raw_profile['image_profile'])
                selection = selection_document(base, source, run, stamp.isoformat())
                selection_path = control / 'selection.json'
                _atomic(selection_path, json.dumps(selection, sort_keys=True).encode())
                inventory = declared_inventory(root, selection)
                catalog = project_catalog(catalog, inventory['digest'])
                catalog_path = control / 'catalog.json'
                _atomic(catalog_path, json.dumps(catalog, sort_keys=True).encode())
            profile = input_profile(source, inventory, roots, run, policy, now=stamp,
                                    image_artifacts=catalog, image_selection=selection)
            validate_input_profile(profile, source, inventory, roots, run, policy, now=now,
                                   image_artifacts=catalog, image_selection=selection)
            env = {'GETZILLA_SECURITY_DB': str(database), 'GETZILLA_OSV_DB': str(database),
                   'GETZILLA_SECURITY_ARTIFACTS': str(artifacts), 'GETZILLA_SECURITY_TOOLS': str(tools),
                   'GETZILLA_SECURITY_INPUT_PROFILE': json.dumps(profile, sort_keys=True)}
            if catalog_path is not None:
                env.update(GETZILLA_SECURITY_IMAGE_ARTIFACTS=str(catalog_path),
                           GETZILLA_SECURITY_IMAGE_SELECTION=str(selection_path),
                           GETZILLA_SECURITY_IMAGE_PROFILE=json.dumps(profile['image_profile'], sort_keys=True))
            binding = dict(context=context, declared_at=stamp.isoformat(),
                           source_catalog_sha256=(catalog.get('source_catalog_sha256') if catalog else None),
                           selection_sha256=canonical_digest(selection) if selection is not None else None,
                           profile_sha256=profile['profile_sha256'])
            yield dict(inventory=inventory, environ=env, profile=profile, run=run,
                       image_artifacts=catalog_path, image_selection=selection_path, binding=binding)
            if image_artifacts is not None and _json(read_file(Path(image_artifacts).parent, Path(image_artifacts).name, MAX_INDEX_BYTES)) != original_catalog:
                raise SecurityDataError('public original OCI catalog changed during consumption')


def evaluate_public(root, database, artifacts, tools, *, context, image_artifacts=None, declared_at=None, now=None):
    """Independently pinned checker entry; no candidate import or acquisition."""
    with public_input_scope(root, database, artifacts, tools, context=context,
                            image_artifacts=image_artifacts, declared_at=declared_at, now=now) as inputs:
        report = evaluate(root, database, artifacts, tools, refresh=False, provision=False, now=now,
                          profile=inputs['profile'], run=inputs['run'],
                          image_artifacts=inputs['image_artifacts'], image_selection=inputs['image_selection'])
        report['public_inputs'] = inputs['binding']
        return report

def _evaluation_kwargs(args, profile, run) -> dict:
    options = {'refresh': args.refresh, 'provision': args.provision_tools}
    if args.input_profile is not None:
        options.update(profile=profile, run=run)
    if getattr(args, 'image_artifacts', None) is not None:
        options['image_artifacts'] = args.image_artifacts
    if getattr(args, 'image_selection', None) is not None:
        options['image_selection'] = args.image_selection
    return options


def _refused_entry_measurement(detail):
    """The per-image TAR entry measurement of a refused image job, from the worker fault.

    A diagnostic of image size that grants no profile authority.
    """
    if not isinstance(detail, dict):
        return None
    inner = detail.get('inner_fault')
    worker = inner.get('worker_fault') if isinstance(inner, dict) else None
    measurement = worker.get('entry_measurement') if isinstance(worker, dict) else None
    return measurement if isinstance(measurement, dict) else None


def _refused_unpacked_measurement(detail):
    inner = detail.get('inner_fault')
    worker = inner.get('worker_fault') if isinstance(inner, dict) else None
    if not isinstance(worker, dict) or 'unpacked_measurement' not in worker:
        return None
    fields = _BOUND_KEYS | {'unpacked_measurement', 'entry_measurement'}
    return _bound_detail({key: worker[key] for key in fields if key in worker})['unpacked_measurement']


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Run expanded security with a separately selected trusted checker checkout.')
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--refresh', action='store_true', help='explicitly acquire current feeds, artifacts and immutable images')
    parser.add_argument('--provision-tools', action='store_true', help='download only reviewed digest-pinned scanner assets')
    preparation = parser.add_mutually_exclusive_group()
    preparation.add_argument('--write-input-profile', type=Path, help='write a current source/run declaration without acquisition or scans')
    preparation.add_argument('--prepare-inputs', action='store_true', help='prepare explicit selected inputs; never grants scan or attestation credit')
    preparation.add_argument('--produce-images', action='store_true', help='owned Linux OCI builds and all three input stages; needs qualified ephemeral root backend')
    parser.add_argument('--ci-image-corpus', action='store_true', help='request approved CI8GiB/12GiB job; actual kernel and memory admission required')
    parser.add_argument('--backend-tool-pins', type=Path, help='bounded source-pinned BuildKit distribution selector; never resource or build-completion authority')
    parser.add_argument('--input-profile', type=Path, help='exact current source/run/attempt/roots profile')
    parser.add_argument('--oci-network-selection', type=Path,
                        help='explicit fixed-host global numeric peer map for profile declaration; automatic DNS unavailable')
    parser.add_argument('--family-records', type=Path, help='selected retained family record descriptors whose proof bytes already exist in --artifacts')
    parser.add_argument('--snapshot-cache', type=Path, help='restored trusted security snapshot bundle; the pinned publisher verifies it before any reuse')
    parser.add_argument('--snapshot-publish', type=Path, help='image producer only: the new directory of the refreshed snapshot bundle for the save step of the workflow')
    parser.add_argument('--image-selection', type=Path, help='bounded source/run/currentness declarations; never image execution credit')
    parser.add_argument('--image-artifacts', type=Path, help='explicit local OCI layout catalog bound to complete inventory/profile; no daemon or registry acquisition')
    parser.add_argument('--input-worker', help=argparse.SUPPRESS)
    parser.add_argument('--json-out', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.ci_image_corpus and not args.produce_images:
        parser.error('--ci-image-corpus requires the live --produce-images path')
    if args.produce_images:
        if (args.backend_tool_pins is None or args.input_profile is None or args.image_artifacts is not None
                or args.image_selection is not None or args.family_records is not None or args.input_worker is not None
                or args.refresh or args.provision_tools):
            parser.error('--produce-images requires backend tool pins and profile output; it owns preparation and image inputs')
        from .security_image_producer import run_pipeline
        try:
            report = run_pipeline(args, ci_run_context(os.environ))
        except (OSError, ValueError, RuntimeError) as error:
            report = {'kind': 'public-security-input-refusal', 'status': 'fail', 'qualification': 'UNVERIFIED',
                      'gaps': ['bounded-image-producer-unavailable'], 'reason': 'owned image producer or ordinary security stage refused'}
            if isinstance(getattr(error, 'detail', None), dict):
                try:
                    unpacked = _refused_unpacked_measurement(error.detail)
                except (ValueError, KeyError, TypeError):
                    # The nested fault and captured stderr can both echo invalid input.
                    report['reason'] = 'invalid OCI unpacked measurement'
                else:
                    report['fault'] = error.detail
                    measurement = _refused_entry_measurement(error.detail)
                    if measurement is not None:
                        report['image_entry_measurement'] = measurement
                    if unpacked is not None:
                        report['image_unpacked_measurement'] = unpacked
        _atomic(args.json_out, (json.dumps(report, sort_keys=True) + '\n').encode())
        if os.geteuid() == 0 and os.environ.get('SUDO_UID', '').isdecimal() and os.environ.get('SUDO_GID', '').isdecimal():
            os.chown(args.json_out, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']), follow_symlinks=False)
        return 0 if report.get('status') in {'pass','pass-for-selected-run'} else 1
    if args.backend_tool_pins is not None:
        parser.error('--backend-tool-pins requires --produce-images')
    if args.image_artifacts is not None:
        args.image_artifacts = args.image_artifacts.absolute()
    if args.image_selection is not None:
        args.image_selection = args.image_selection.absolute()
    if args.family_records is not None and not (args.prepare_inputs and args.refresh):
        parser.error('--family-records requires explicit input preparation and refresh')
    if args.snapshot_cache is not None and not ((args.prepare_inputs and args.refresh) or args.produce_images):
        parser.error('--snapshot-cache requires explicit input preparation with refresh')
    if args.snapshot_cache is not None:
        args.snapshot_cache = args.snapshot_cache.absolute()
    if args.snapshot_publish is not None and not args.produce_images:
        parser.error('--snapshot-publish requires the image producer')
    if args.snapshot_publish is not None:
        args.snapshot_publish = args.snapshot_publish.absolute()
    if args.write_input_profile is not None and args.input_profile is not None:
        parser.error('profile declaration and profile consumption are separate operations')
    if args.input_worker is not None and (not args.prepare_inputs or not re.fullmatch('[0-9a-f]{32}', args.input_worker)
            or args.input_worker != os.environ.pop('GETZILLA_PUBLIC_INPUT_CHILD', None)):
        parser.error('invalid internal preparation dispatch')
    try:
        profile = _json(read_file(args.input_profile.parent, args.input_profile.name, MAX_INDEX_BYTES)) if args.input_profile else None
        network_selection = _json(read_file(args.oci_network_selection.parent, args.oci_network_selection.name, 16384)) if args.oci_network_selection else None
        if args.oci_network_selection is not None and args.write_input_profile is None and (
                not isinstance(profile, dict) or network_selection != profile.get('image_network_selection')):
            raise SecurityDataError('OCI numeric selection differs from explicit input profile')
        families = _json(read_file(args.family_records.parent, args.family_records.name, MAX_INDEX_BYTES)) if args.family_records else None
        run = ci_run_context(os.environ)
        if args.prepare_inputs and args.input_worker is None:
            if not isinstance(profile, dict):
                raise SecurityDataError('current input profile required before supervised preparation')
            report = _supervised_preparation(args, profile)
        elif args.prepare_inputs or args.write_input_profile is not None:
            report = prepare_inputs(args.root, args.database, args.artifacts, args.tools,
                profile=profile, run=run, write_profile=args.write_input_profile is not None,
                refresh=args.refresh, provision=args.provision_tools, families=families, image_artifacts=args.image_artifacts, image_selection=args.image_selection, network_selection=network_selection,
                snapshot_cache=args.snapshot_cache)
            if args.write_input_profile is not None:
                _atomic(args.write_input_profile, (json.dumps(report, sort_keys=True) + '\n').encode())
        else:
            report = evaluate(args.root, args.database, args.artifacts, args.tools,
                              **_evaluation_kwargs(args, profile, run))
    except (OSError, ValueError, RuntimeError) as error:
        report = {'kind': 'public-security-input-refusal', 'status': 'fail', 'qualification': 'UNVERIFIED',
                  'gaps': ['input-preparation-unavailable'], 'reason': 'selected public input/profile/source validation refused'}
        fault = _input_fault(error)
        if fault:
            report['fault'] = fault
    body = (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n').encode()
    if len(body) > MAX_INDEX_BYTES:
        raise SecurityDataError('public input report exceeds the existing metadata byte bound')
    _atomic(args.json_out, body)
    if args.prepare_inputs or args.write_input_profile is not None or report.get('kind') == 'public-security-input-refusal':
        print('INPUTS ' + str(report.get('status', 'declared')) + '; scan qualification UNVERIFIED')
        return 0 if report.get('status') == 'prepared' or report.get('kind') == 'public-security-input-profile' else 1
    for check in report['checks']:
        print(f'{check["status"].upper()} {check["name"]}: {check["summary"]}')
    for gap in report['qualification_gaps']:
        print(f'BLOCKED: {gap}')
    return 0 if report['status'] in {'pass','pass-for-selected-run'} else 1
