"""Trusted product filesystem and authority-read port for native Factory workflows.

The native host owns the task transition and graph CAS lock. Factory owns SQL
admission and semantic result acceptance; no model, task body or HTTP request
chooses this port.
"""
from contextlib import contextmanager
from pathlib import Path


class NativeWorkflowPortError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.workflow_code = code


class NativeWorkflowPort:
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)

    def owner(self):
        from . import workflow_artifacts as artifacts

        return artifacts.load_runtime_authority(self.root, 'route').get('session_id')

    @contextmanager
    def locked(self):
        try:
            from .state import task_transition
            from . import workflow_artifacts as artifacts
        except ImportError as exc:
            raise NativeWorkflowPortError('native-runtime-unavailable') from exc
        with task_transition(self.root):
            try:
                change = artifacts.load_runtime_authority(self.root, 'change')['change_id']
                descriptor, directory = artifacts._acquire_cas_lock(self.root, change, 'task-graph.json')
            except artifacts.WorkflowArtifactError as exc:
                raise NativeWorkflowPortError('native-' + exc.code) from exc
            try:
                yield
            finally:
                artifacts.fsx.unlock_file(descriptor)
                import os
                os.close(descriptor)
                artifacts.fsx.close_dir(directory)

    def verify_merge_identity(self, base, candidate, merge, tree):
        """Independently read the exact two-parent Git effect, never a caller assertion."""
        import re
        from .util import git_output, git_head

        if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value)
                   for value in (base, candidate, merge, tree)):
            return False
        raw = git_output(self.root, 'cat-file', '-p', merge)
        if raw is None or git_output(self.root, 'cat-file', '-t', merge) != 'commit':
            return False
        headers = raw.split('\n\n', 1)[0].splitlines()
        return ([line for line in headers if line.startswith('tree ')] == ['tree ' + tree]
                and [line for line in headers if line.startswith('parent ')] ==
                ['parent ' + base, 'parent ' + candidate]
                and git_output(self.root, 'rev-parse', '--verify', candidate + '^{tree}') == tree
                and git_output(self.root, 'merge-base', '--all', base, candidate) == base
                and git_head(self.root) == merge)

    def verify_continuation_sources(self, current, merge):
        """The preview may change HEAD only, never the published source bundle."""
        import re
        from .architecture_diff import run_git_read

        base = current['head']
        if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) for value in (base, merge)):
            return False
        paths = {source.identity['path'].casefold() for source in current['bundle'].sources}
        # The first Linux application continuation may advance source code,
        # never native engine/config/runtime, architecture, or a tracked package.
        paths.update({'.getzilla', 'architecture', 'engineering/changes', 'schemas'})
        try:
            code, names, _error = run_git_read(
                self.root, ['diff', '--name-only', '--no-renames', '-z', base, merge])
            if code or (names and not names.endswith(b'\0')):
                return False
            parts = names[:-1].decode('utf-8', 'strict').split('\0') if names else []
            if any(not name for name in parts):
                return False
            changed = {name.casefold() for name in parts}
        except (OSError, ValueError):
            return False
        if any(path == name or path.startswith(name + '/') or name.startswith(path + '/')
               for path in paths for name in changed):
            return False
        # Typed spec contracts and evidence test references must remain regular
        # files with the same mode, but their ordinary application bytes may change.
        native = current['native']
        references = {Path(raw).as_posix() for group in (native.get('contracts') or {}).values()
                      for raw in group or []}
        references.update(Path(ref['test'].split('::', 1)[0]).as_posix()
                          for group in ('acceptance_criteria', 'invariants', 'forbidden_outcomes')
                          for item in native.get(group, []) for ref in item.get('evidence', []) if 'test' in ref)
        if not references:
            return True
        try:
            old = self._contract_modes(base, references)
            return old is not None and old == self._contract_modes(merge, references)
        except (OSError, ValueError):
            return False

    def _contract_modes(self, commit, references):
        from .architecture_diff import run_git_read

        code, raw, _error = run_git_read(self.root, ['--literal-pathspecs', 'ls-tree', '-r', '-z',
                                                       commit, '--', *sorted(references)])
        if code or (raw and not raw.endswith(b'\0')):
            return None
        result = {}
        for record in raw[:-1].decode('utf-8', 'strict').split('\0') if raw else []:
            metadata, name = record.split('\t', 1)
            mode, kind, _sha = metadata.split(' ')
            if name in result or name not in references or kind != 'blob' or mode not in {'100644', '100755'}:
                return None
            result[name] = mode
        return result if set(result) == references else None

    def read_product_intake(self):
        """Read the current owner-bound intake cut; never publish or authorize it."""
        from .intake_publication import read_intake_cut

        return read_intake_cut(self.root, include_product_sources=True)

    def read(self, product_root, digest):
        from . import workflow_artifacts as artifacts
        from .spec import canonical_spec_digest
        from .util import git_head

        try:
            route = artifacts.load_runtime_authority(self.root, 'route')
            from .continuity import scope_gaps
            if scope_gaps(self.root, route):
                raise NativeWorkflowPortError('scope-sync-required')
            change = artifacts.load_runtime_authority(self.root, 'change')['change_id']
            native = artifacts._load_native_spec(self.root, change)
            paths = artifacts.workflow_paths(self.root, change)
            bundle = artifacts.load_source_manifest(self.root, paths['manifest'])
            stored = artifacts.validate_task_graph(artifacts._load_stored(self.root, paths['graph']))
            graph = artifacts.compile_task_graph(self.root, change, bundle, route, stored_graph=stored)
            intake = self.read_product_intake()
            supplemental = intake.get('product_sources', {}).get('supplemental_source')
            if (graph['schema_version'] == 2 or (supplemental is not None
                    and supplemental['projection']['mapping_current'] is not True)):
                raise NativeWorkflowPortError('source-adapter-qualification-not-composed')
            head = git_head(self.root)
            authority = dict(route=route, spec_digest=canonical_spec_digest(native), head_sha=head)
            if product_root is not None:
                authority['product_root_task_id'] = product_root
            authority_digest = digest(authority)
            report = artifacts.converge(
                self.root, change, bundle, graph, route,
                current_fingerprint=authority_digest,
                # Native/imported status never grants execution completion here.
                receipt_errors=['Factory semantic acceptance is required per node'],
            )
            if stored != graph:
                raise NativeWorkflowPortError('stale-source')
        except NativeWorkflowPortError:
            raise
        except artifacts.WorkflowArtifactError as exc:
            raise NativeWorkflowPortError('native-' + exc.code) from exc
        except (ValueError, OSError, KeyError, TypeError) as exc:
            raise NativeWorkflowPortError('native-source-unavailable') from exc
        if not head or not route.get('session_id') or route.get('status') in {'cancelled', 'complete', 'completed', 'released', 'archived'}:
            raise NativeWorkflowPortError('owner-unavailable')
        return dict(route=route, change=change, native=native, graph=graph, head=head,
                    authority=authority, authority_digest=authority_digest, report=report, bundle=bundle)
