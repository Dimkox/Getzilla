"""Real native data-project context; process isolation and I/O policy belong to its caller."""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from time import monotonic
import uuid


TASK = ('Update the owned local data from value 1 to value 3 while preserving its '
        'adopted model and original task anchor. Obtain the ordinary complete '
        'verification receipt for the final candidate and observe its existing '
        'non-HEAD comparison after acceptance.')


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _environment(values):
    os.environ.clear()
    os.environ.update(values)


@contextmanager
def native_witness_project(source, run_parent):
    """Yield detached observations while this caller's genuine native controller is live."""
    _require(sys.platform == 'linux', 'native witness fixture requires actual Linux')
    source, run_parent = Path(source), Path(run_parent)
    _require(source.is_absolute() and source == source.resolve(strict=True), 'physical source required')
    _require(run_parent.is_absolute() and run_parent == run_parent.resolve(strict=True),
             'physical private run parent required')
    _require(Path(__file__).resolve() == source / 'tests/_native_witness.py', 'loaded source differs')

    def loaded_source():
        for name, module in tuple(sys.modules.items()):
            if name == 'getzilla' or name.startswith('getzilla.'):
                origin = getattr(module, '__file__', None)
                _require(origin and Path(origin).resolve().is_relative_to(source / '.getzilla/getzilla'),
                         'loaded source differs: ' + name)
        model = sys.modules.get('tests.test_architecture_model')
        _require(model is None or Path(model.__file__).resolve() == source / 'tests/test_architecture_model.py',
                 'loaded source model differs')

    loaded_source()
    import_path = sys.path[:]
    try:
        from getzilla import architecture, architecture_diagrams, change, continuity, native_owner
        from getzilla import receipts, review_plan, session_takeover, spec, state, verification
        from getzilla import verification_plan, workspace_lease
        from getzilla.architecture_diff import _run_capped
        from tests import test_architecture_model as model_source
    finally:
        sys.path[:] = import_path

    loaded_source()
    parent_stat = run_parent.stat()
    _require(parent_stat.st_uid == os.getuid() and stat.S_IMODE(parent_stat.st_mode) == 0o700,
             'run parent must be privately owned')
    executable = shutil.which('git')
    _require(executable is not None, 'Git unavailable')
    executable = str(Path(executable).resolve(strict=True))
    deadline = monotonic() + 80

    def remaining():
        value = 8 if deadline is None else min(8, deadline - monotonic())
        _require(value > 0, 'native witness establishment budget elapsed')
        return value

    def git(where, *arguments):
        command = [executable, '--no-optional-locks', '--no-replace-objects',
                   '-c', 'core.hooksPath=' + os.devnull, '-c', 'core.fsmonitor=false',
                   '-c', 'commit.gpgsign=false', '-c', 'maintenance.auto=false', '-c', 'gc.auto=0',
                   '-c', 'user.name=Owned witness controller',
                   '-c', 'user.email=owned-witness@example.invalid', *arguments]
        code, output, _error = _run_capped(command, cwd=where, env=dict(os.environ),
                                         stdout_limit=262144, stderr_limit=262144, timeout=remaining())
        _require(code == 0, 'owned Git operation failed: ' + arguments[0])
        return output.decode('utf-8').strip()

    def source_identity():
        _require(git(source, 'status', '--porcelain=v1', '--untracked-files=all') == '',
                 'source worktree is not clean')
        return tuple(git(source, 'rev-parse', 'HEAD', 'HEAD^{tree}').splitlines())

    def write_json(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n', encoding='utf-8')

    armed, original_source = False, None
    with ExitStack() as restore:
        descriptor = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
        restore.callback(os.close, descriptor)
        restore.callback(os.fchdir, descriptor)
        restore.callback(os.umask, os.umask(0o077))
        restore.callback(_environment, dict(os.environ))
        restore.callback(state._SESSION.reset, state._SESSION.set(state._SESSION.get()))
        for name in tuple(os.environ):
            if name.startswith('GIT_'):
                del os.environ[name]
        os.environ.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                          GIT_TERMINAL_PROMPT='0', GIT_NO_LAZY_FETCH='1')
        try:
            original_source = source_identity()
            root = Path(tempfile.mkdtemp(prefix='project-', dir=run_parent))
            template = source / '.getzilla/templates/change'
            _require(template.is_dir() and not template.is_symlink()
                     and not any(path.is_symlink() for path in template.rglob('*')), 'unsafe template')
            shutil.copytree(template, root / '.getzilla/templates/change', copy_function=shutil.copyfile)
            for name in ('architecture-system.schema.json', 'architecture-rules.schema.json',
                         'change-spec.schema.json'):
                original = source / 'schemas' / name
                _require(original.is_file() and not original.is_symlink(), 'unsafe schema')
                destination = root / 'schemas' / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(original, destination)
            for directory, _, _ in os.walk(root):
                Path(directory).chmod(0o700)
            (root / '.gitignore').write_text('.getzilla/runtime/\n__pycache__/\n*.pyc\n', encoding='utf-8')
            write_json(root / 'data/value.json', {'value': 1})
            model = model_source._system()
            model['nodes'] = [model['nodes'][1]]
            model['nodes'][0]['repository_paths'] = ['data/value.json']
            model['edges'] = []
            write_json(root / 'architecture/system.yaml', model)
            write_json(root / 'architecture/rules.yaml', model_source._rules())
            write_json(root / 'architecture/adoption.json', {
                'schema_version': 1, 'architecture_id': model['architecture_id'], 'state': 'adopted'})
            for name, contents in architecture_diagrams.render_diagrams(architecture.load_architecture(root)).items():
                destination = root / 'architecture/generated' / (name + '.mmd')
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(contents, encoding='utf-8')
            git(root, 'init', '-q', '--initial-branch=candidate')
            git(root, 'add', '--all')
            git(root, 'commit', '-qm', 'owned adopted route anchor')
            route_base = git(root, 'rev-parse', 'HEAD')
            git(root, 'update-ref', 'refs/remotes/origin/main', route_base)
            git(root, 'symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main')
            os.chdir(root)
            for name in (native_owner.ENV_NAME, 'GETZILLA_SESSION_ID', 'CLAUDE_CODE_SESSION_ID'):
                os.environ.pop(name, None)
            session = 'native-witness-' + uuid.uuid4().hex
            os.environ.update(native_owner.prepare_environment(root, 'OwnedWitnessController'))
            observed = native_owner.observe(root)
            _require(observed is not None and observed['process']['pid'] == os.getpid(),
                     'actual controller was not observed')
            state.bind_session(session)
            os.environ['GETZILLA_SESSION_ID'] = session
            owned_environment = dict(os.environ)
            # Submit can publish authority before raising; cleanup must already be armed.
            armed = True
            session_takeover.acquire(root)
            route = continuity.submit(root, TASK, session, new_task=True)
            _require(route is not None and route['base_commit'] == route_base, 'original anchor differs')
            change.start_change(root, 'Owned native witness fixture')
            route = state.require_route_owner(root)
            package = root / state.get_active_change(root)['path']
            document = spec.load_spec(package / 'change-spec.yaml')
            document['objective'].update(success_metric='ordinary producer and current native witness',
                                         target='complete final verification and accepted non-HEAD base')
            document['acceptance_criteria'] = [{
                'id': 'AC-001', 'statement': 'The adopted model and generated diagrams remain valid.',
                'evidence': [{'attestation': 'check:architecture'}]}]
            document['invariants'] = [{
                'id': 'INV-001', 'statement': 'The actual task context stays current during verification.',
                'evidence': [{'attestation': 'check:task-context'}]}]
            if document['risk']['tier'] == 'red':
                document['forbidden_outcomes'] = [{
                    'id': 'FORBID-001', 'statement': 'Changed source must not retain current verification.',
                    'evidence': [{'attestation': 'check:source-stability'}]}]
                document['approvals']['required_scopes'] = ['scope_and_design_approval']
            (package / 'change-spec.yaml').write_text(spec.dump_canonical_spec(document), encoding='utf-8')
            (package / 'requirements.md').write_text(TASK + '\n', encoding='utf-8')
            documents = continuity.package_documents(root, route, durable=True)
            continuity.ack_scope(root, {
                'version': 1, 'operation_id': 'scope-' + uuid.uuid4().hex,
                'route_id': route['route_id'], 'logical_task_id': route['logical_task_id'],
                'authority_epoch': route['authority_epoch'], 'revision': route['context']['revision'],
                'spec_digest': documents['spec_digest'], 'requirements_digest': documents['requirements_digest'],
                'items': {'original': [document['objective']['id'], 'AC-001', 'INV-001']}})
            for value, message in ((2, 'owned accepted prerequisite'), (3, 'owned final candidate')):
                write_json(root / 'data/value.json', {'value': value})
                git(root, 'add', 'data/value.json')
                git(root, 'commit', '-qm', message)
                if value == 2:
                    comparison = git(root, 'rev-parse', 'HEAD')
                    git(root, 'update-ref', 'refs/remotes/origin/main', comparison)
            head, tree = git(root, 'rev-parse', 'HEAD', 'HEAD^{tree}').splitlines()
            review_plan.reconcile_route(root)
            route = state.require_route_owner(root)
            context = continuity.context_binding(root, route)
            _require(route['base_commit'] == route_base and not continuity.scope_gaps(root, route),
                     'native reconciliation lost original context')
            plan = verification_plan.current_required_plan(root, mode='pr')
            report = verification.verify(root, mode='pr', record=True)
            remaining()
            _require(report['status'] == 'pass' and report['terminal_state'] == 'completed'
                     and report['evidence_status'] == 'recorded', 'ordinary verification did not qualify')
            _require(report['architecture'].get('status') == 'pass'
                     and report['architecture'].get('fitness_status') == 'pass'
                     and not verification_plan.report_gaps(root, report), 'full producer has gaps')
            receipt = receipts.get_receipt(root, route['route_id'], 'verification')
            _require(receipt is not None and receipt['status'] == 'pass' and receipt['git_head'] == head
                     and receipt['details']['required_plan'] == report['required_plan']
                     and not verification_plan.report_gaps(root, receipt['details']), 'receipt did not hydrate')
            _require(receipt['architecture_comparison_witness']['comparison_base_sha'] == comparison,
                     'receipt lacks the real non-HEAD comparison')
            git(root, 'update-ref', 'refs/remotes/origin/main', head)
            _require(source_identity() == original_source, 'source changed during establishment')
            # The caller owns post-yield lifetime; establishment cannot expire later cleanup.
            deadline = None
            yield deepcopy({'root': root, 'session_id': session, 'route': route, 'context': context,
                            'plan': plan, 'report': report, 'receipt': receipt,
                            'route_base': route_base, 'comparison_base': comparison,
                            'head': head, 'tree': tree, 'source_identity': original_source})
        finally:
            deadline = None
            try:
                if armed:
                    _environment(owned_environment)
                    state.bind_session(session)
                    os.chdir(root)
                    session_takeover.release(root)
                    lease = workspace_lease.load(root)
                    _require(lease is None or lease['state'] == 'released', 'actual lease was not released')
            finally:
                if original_source is not None:
                    _require(source_identity() == original_source, 'source changed during context')
