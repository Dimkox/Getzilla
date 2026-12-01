"""Observe registered PDF pages through the real, read-only Factory boundary."""

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import select
import socketserver
import tempfile
import time
import unittest
from unittest.mock import patch

from factory.tests import test_postgres_integration as postgres_fixture
from factory.tests.test_access_authority import authority_fixture
from factory.tests.test_execution_contracts import valid_packet
from factory.tests.test_execution_service import trusted_registry
from getzilla.factory_pdf_observation import describe_pdf_pages
from getzilla.native_access import NativeAccessError
from getzilla_factory import landing_media
from getzilla_factory.access_release import AccessReleaseService, LocalSourceAdapter
from getzilla_factory.api import Authenticator
from getzilla_factory.models import RunRole
from getzilla_factory.native_access import FactoryNativeAccessHost, FactoryTaskBinding, factory_source_scope
from getzilla_factory.result_dispatch import UdsResultHandoffClient
from getzilla_factory.server import load_actors
from getzilla_factory.service import FactoryService


@unittest.skipUnless(postgres_fixture.DATABASE_URL, 'owned disposable PostgreSQL is required')
class PdfProvenancePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        postgres_fixture.PostgresFactoryTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        postgres_fixture.PostgresFactoryTests.tearDownClass()

    def setUp(self):
        from pypdf import PdfWriter
        from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

        fixture = postgres_fixture.PostgresFactoryTests('runTest')
        fixture.setUp()
        task = fixture.submit(source='owned-pdf-provenance').task
        packet = valid_packet()
        packet['provider']['capabilities'] = ['text']
        selection = {key: packet[key] for key in ('provider', 'capability_policy', 'plan', 'workspace_handle')}
        selection.update(prompt_template_digest='7' * 64, role_definition_digest='8' * 64,
                         tool_policy_digest='9' * 64, output_schema_digest='a' * 64)
        worker_actor = postgres_fixture.WORKER
        execution = FactoryService(fixture.store, execution_registry=trusted_registry(selection)).claim_execution(
            owner=worker_actor.actor_id, role=RunRole.WRITER, repositories=(task.repository_id,),
            lease_seconds=60, selection=selection, actor=worker_actor, now=postgres_fixture.NOW)
        self.assertIsNotNone(execution)

        directory = tempfile.TemporaryDirectory(prefix='getzilla-pdf-provenance-')
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        path, self.policy, key_for = authority_fixture(root)
        repositories = [task.repository_id, 'other/repository']
        for actor in self.policy['actors']:
            actor['repositories'] = repositories
            for project, repository in zip(actor['projects'], repositories, strict=True):
                project['repository_id'] = repository
        for source, repository in zip(self.policy['sources'], repositories, strict=True):
            source['repository_id'] = repository
        self.policy['destinations'][0]['repository_id'] = task.repository_id
        credential = root / 'worker-credential'
        credential.write_text('synthetic-owned-credential-worker')
        credential.chmod(0o600)
        worker = copy.deepcopy(self.policy['actors'][0])
        worker.update(actor_id=worker_actor.actor_id, kind='worker', scopes=['source:read', 'task:execute'],
                      delegation_owner='user-a', delegation_expires_at=4102444800, token_file=str(credential))
        self.policy['actors'].append(worker)
        path.write_text(json.dumps(self.policy))
        self.auth = Authenticator(load_actors(path))
        self.session = self.auth.access_session('Bearer synthetic-owned-credential-worker', 'source:read')
        self.assertNotIn('source:release', self.auth.access_authority.actor(self.session).scopes)

        socket_path = root / 'pdf-sink.sock'
        self.sink = socketserver.UnixStreamServer(str(socket_path), socketserver.BaseRequestHandler)
        self.addCleanup(self.sink.server_close)
        socket_path.chmod(0o600)
        client = UdsResultHandoffClient(socket_path, 'synthetic-owned-sink-credential', timeout_seconds=0.2)

        writer = PdfWriter()
        for marker in (b'PRIVATE PDF FIRST', b'', b'PRIVATE PDF LAST'):
            page = writer.add_blank_page(width=200, height=200)
            if marker:
                font = DictionaryObject({NameObject('/Type'): NameObject('/Font'),
                    NameObject('/Subtype'): NameObject('/Type1'), NameObject('/BaseFont'): NameObject('/Helvetica')})
                page[NameObject('/Resources')] = DictionaryObject({
                    NameObject('/Font'): DictionaryObject({NameObject('/F1'): font})})
                stream = DecodedStreamObject()
                stream.set_data(b'BT /F1 12 Tf 25 100 Td (' + marker + b') Tj ET')
                page.replace_contents(stream)
        self.source = root / 'owned.pdf'
        with self.source.open('wb') as stream:
            writer.write(stream)
        self.source.chmod(0o600)
        self.digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        key = key_for('a')
        registered = {'key': key, 'version': 'v1', 'repository_id': task.repository_id,
            'workspace_handle': execution.workspace_handle, 'relative_path': 'factory/src/owned.pdf',
            'file': str(self.source), 'content_digest': self.digest}
        self.pdf_service = AccessReleaseService(fixture.store, self.auth.access_authority,
            LocalSourceAdapter([registered]), {'private-a': client})
        self.host = FactoryNativeAccessHost(self.pdf_service)
        self.workflow = FactoryTaskBinding(execution.lease, execution.packet_digest)
        self.scope = factory_source_scope(key)
        self.baseline = self._write_counts()

    @staticmethod
    def _write_counts():
        import psycopg

        with psycopg.connect(postgres_fixture.DATABASE_URL) as connection:
            return connection.execute('''SELECT
                (SELECT count(*) FROM factory.result_sources_v1),
                (SELECT count(*) FROM factory.next_model_request_outbox_v1),
                (SELECT count(*) FROM factory.command_results),
                (SELECT count(*) FROM factory.task_events)''').fetchone()

    def tearDown(self):
        self.assertEqual(self._write_counts(), self.baseline)
        self.assertEqual(self.pdf_service._prepared, {})
        readable, _, _ = select.select([self.sink.socket], [], [], 0)
        self.assertEqual(readable, [])

    def test_pdf_page_provenance_uses_owned_bytes_without_release_scope(self):
        self.assertEqual(describe_pdf_pages(self.host, self.session, self.workflow, self.scope), {
            'source_scope': self.scope, 'source_version': 'v1', 'source_sha256': self.digest,
            'decoder_sha256': landing_media.PDF_PAGES_DECODER_DIGEST, 'authority': False,
            'pages': ({'page': 1, 'blank': False}, {'page': 2, 'blank': True}, {'page': 3, 'blank': False}),
        })

    def test_pdf_page_provenance_refuses_wrong_scope_and_lease_before_decode(self):
        for resource, requested_scope in (
            (self.workflow, 'factory-source:' + '0' * 64),
            (replace(self.workflow, grant=replace(self.workflow.grant, owner='other-worker')), self.scope),
            (replace(self.workflow, grant=replace(self.workflow.grant, fence=self.workflow.grant.fence - 1)), self.scope),
        ):
            with self.subTest(resource=resource, scope_matches=self.scope == requested_scope):
                with patch.object(landing_media, 'extract_pdf_pages') as decode, self.assertRaises(NativeAccessError):
                    describe_pdf_pages(self.host, self.session, resource, requested_scope)
                decode.assert_not_called()

    def _assert_refuses_after_decode(self, change, *, code=None):
        original = landing_media.extract_pdf_pages

        def decode_then_change(payload, *, absolute_deadline):
            pages = original(payload, absolute_deadline=absolute_deadline)
            self.assertEqual(len(pages), 3)
            change(absolute_deadline)
            return pages

        with patch.object(landing_media, 'extract_pdf_pages', side_effect=decode_then_change) as decode:
            with self.assertRaises(NativeAccessError) as raised:
                describe_pdf_pages(self.host, self.session, self.workflow, self.scope)
        decode.assert_called_once()
        if code is not None:
            self.assertEqual(raised.exception.code, code)

    def test_pdf_page_provenance_rechecks_read_revocation_after_decode(self):
        def revoke(_deadline):
            operator = self.auth.access_session(
                'Bearer synthetic-owned-credential-operator', 'factory:access-admin')
            updated = copy.deepcopy(self.policy)
            updated['revision'] += 1
            updated['groups'][0]['members'] = []
            self.auth.access_authority.update(operator, self.policy['revision'], updated)

        self._assert_refuses_after_decode(revoke)

    def test_pdf_page_provenance_rechecks_source_digest_after_decode(self):
        self._assert_refuses_after_decode(lambda deadline: self.source.write_bytes(b'changed registered source'))

    def test_pdf_page_provenance_refuses_expiration_after_decode(self):
        self._assert_refuses_after_decode(lambda deadline: time.sleep(max(0, deadline - time.monotonic())),
                                         code='native_access_expired')
