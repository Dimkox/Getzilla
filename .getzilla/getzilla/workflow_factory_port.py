"""Trusted product filesystem and authority-read port for native Factory workflows.

The native host owns the task transition and graph CAS lock. Factory owns SQL
admission and semantic result acceptance; no model, task body or HTTP request
chooses this port.
"""
from contextlib import contextmanager
from pathlib import Path

_DELIVERY_OPERATOR_ROOT = Path("/etc")
_DELIVERY_GRANTS = "getzilla/native-delivery-grants.json"


def _read_delivery_grant_file():
    from .package_status import read_package_file

    return read_package_file(_DELIVERY_OPERATOR_ROOT, _DELIVERY_GRANTS,
                             limit=65_536, single_link=True, public_source=True)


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

    def delivery_grant(self, binding, scope, action, resource):
        """Independent explicit candidate grant, except no installed policy means deny.

        Only the trusted Factory native adapter supplies the verified binding.
        A root checkout grant remains necessary but cannot suffice by itself.
        This reader has no authoring or installation capability.
        """
        import json
        from datetime import datetime, timezone

        from . import state
        from .operational_policy_reader import current_policy
        from .operational_policy_facts import OperationalRuleV2
        from .spec import _pairs_object, _reject_constant

        def load():
            if _DELIVERY_OPERATOR_ROOT.lstat().st_uid != 0:
                raise ValueError('operator root is not root-owned')
            raw = _read_delivery_grant_file()
            data = json.loads(raw, object_pairs_hook=_pairs_object, parse_constant=_reject_constant)
            if (type(data) is not dict or set(data) != {'schema_version', 'grants'}
                    or type(data['schema_version']) is not int or data['schema_version'] != 1
                    or type(data['grants']) is not list or not 1 <= len(data['grants']) <= 16):
                raise ValueError('invalid native delivery grant configuration')
            return data

        def exact(value):
            return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)

        def same_shape(value, exemplar):
            return type(value) is type(exemplar) and (type(value) is not dict or (
                set(value) == set(exemplar) and all(same_shape(value[key], exemplar[key]) for key in exemplar)))

        def timestamp(value):
            if type(value) is not str or len(value) > 40:
                raise ValueError('invalid grant timestamp')
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise ValueError('invalid grant timestamp')
            return parsed

        try:
            expected_fields = {'binding', 'scope', 'action', 'resource', 'policy_id', 'policy_revision',
                               'policy_digest', 'environment_id', 'revocation_ref', 'issued_at', 'expires_at', 'revoked'}
            data = load()
            grants = data['grants']
            if any(type(row) is not dict or set(row) != expected_fields
                   or not same_shape(row['binding'], binding) or type(row['revoked']) is not bool
                   or type(row['policy_revision']) is not int or row['policy_revision'] < 1
                   or any(type(row[key]) is not str or not row[key] for key in expected_fields - {
                       'binding', 'revoked', 'policy_revision'}) for row in grants):
                return False
            keys = [row['binding']['operation_key'] for row in grants]
            if len(set(keys)) != len(keys):
                return False
            matches = [row for row in grants if row['binding']['operation_key'] == binding['operation_key']]
            if len(matches) != 1:
                return False
            grant = matches[0]
            if (grant['revoked'] or exact(grant['binding']) != exact(binding)
                    or (grant['scope'], grant['action'], grant['resource']) != (scope, action, resource)):
                return False
            parent = current_policy(grant['policy_id'])
            if parent is None:
                return False
            issued, expires = timestamp(grant['issued_at']), timestamp(grant['expires_at'])
            now = datetime.now(timezone.utc)
            if (not issued <= now < expires <= parent.expires_at
                    or not 0 < (expires-issued).total_seconds() <= parent.max_grant_ttl_seconds
                    or (grant['policy_revision'], grant['policy_digest'], grant['environment_id'], grant['revocation_ref'])
                    != (parent.revision, parent.digest, parent.environment_id, parent.revocation_ref)
                    or (binding['principal'], binding['subject']['repository_id'])
                    != (parent.principal, parent.repository)
                    or OperationalRuleV2(scope, action, resource) not in parent.rules
                    or state.current_session() != binding['principal']
                    or not state.has_valid_approval(self.root, scope, action=action, resource=resource)):
                return False
            # Re-observe both independently protected files; no cached grant or stale revocation.
            return (exact(load()) == exact(data) and current_policy(grant['policy_id']) == parent
                    and state.has_valid_approval(self.root, scope, action=action, resource=resource)
                    and issued <= datetime.now(timezone.utc) < expires)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
            return False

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
