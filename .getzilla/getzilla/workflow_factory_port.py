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

    def delivery_context(self, route, repository, input_head, result_ref, candidate_head):
        """Re-read the owned context and detached result. This conveys no grant."""
        from . import state
        from .continuity import context_binding, has_task_context, scope_gaps
        from .util import git_output

        try:
            if (not has_task_context(route) or state.current_session() != route['session_id']
                    or state.require_route_owner(self.root) != route
                    or scope_gaps(self.root, route)
                    or state._repository_identity(self.root) != repository
                    or git_output(self.root, 'rev-parse', 'HEAD') != input_head
                    or git_output(self.root, 'rev-parse', '--verify', result_ref) != candidate_head
                    or git_output(self.root, 'cat-file', '-t', candidate_head) != 'commit'
                    or git_output(self.root, 'merge-base', '--is-ancestor', input_head, candidate_head) is None):
                raise ValueError('native delivery source mismatch')
            return context_binding(self.root, route)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            raise NativeWorkflowPortError('native-delivery-context-unavailable') from exc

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
