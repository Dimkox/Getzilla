"""Dedicated trusted-host native delivery composition.

This module is a programmatic, disabled-by-default operator operation. It
provides no CLI, API route, credentials, grant authoring, merge or worker hook.
The existing product intake/serve path does not import it.
"""
from pathlib import Path


class NativeDeliveryHost:
    def __init__(self, repository_root):
        self.root = Path(repository_root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("native delivery repository root must be a directory")

    def deliver_verified(self, service, result, subject_digest, actor, transport, stage, *,
                         enabled=False, reconcile_only=True):
        """Explicit trusted-host composition; not a CLI option or default server behavior.

        The trusted caller provisions the pinned transport and existing grants. The
        native package never constructs credentials, grants or merge authority here.
        """
        from getzilla.workflow_factory_port import NativeWorkflowPort
        from getzilla_factory.github_delivery import (
            DeliveryError, DeliverySubject, GitHubBranchDelivery, GitHubDelivery,
            NativeDeliveryGrantReader, PostgresDeliveryJournal, VerifiedDeliveryAuthority,
        )
        from getzilla_factory.github_delivery_transport import GhBranchTransport
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import PostgresFactoryStore
        from getzilla_factory.workflow import NativeWorkflowBoundary

        if enabled is not True:
            raise DeliveryError('native_delivery_disabled')
        if (type(reconcile_only) is not bool or stage not in ('branch', 'draft')
                or type(service) is not FactoryService or type(service.store) is not PostgresFactoryStore
                or type(transport) is not GhBranchTransport
                or transport.repository_root != self.root):
            raise DeliveryError('native_delivery_host_binding')
        boundary = service.store.workflow_boundary
        if (type(boundary) is not NativeWorkflowBoundary or boundary.root != self.root
                or type(boundary.native_port) is not NativeWorkflowPort
                or boundary.native_port.root != self.root or not boundary.product_root
                or boundary.repository_id != transport.repository_id):
            raise DeliveryError('native_delivery_host_binding')
        subject = DeliverySubject.from_verified(service, result, subject_digest,
            base_ref=transport.base_ref, actor=actor)
        if subject.repository_id != boundary.repository_id:
            raise DeliveryError('native_delivery_host_binding')
        journal = PostgresDeliveryJournal(service.store, actor)
        authority = VerifiedDeliveryAuthority(service, result, actor,
            NativeDeliveryGrantReader(service, result, actor))
        delivery = (GitHubBranchDelivery if stage == 'branch' else GitHubDelivery)(journal, transport)
        operation = delivery.reconcile if reconcile_only else delivery.advance
        return operation(subject, authority=authority)
