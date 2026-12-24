"""Exercise the whole-database idle observation using disposable PostgreSQL."""
import os
import unittest

DATABASE_URL = os.getenv("FACTORY_TEST_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class DeployIdlePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_postgres_integration import PostgresFactoryTests

        cls.fixture_type = PostgresFactoryTests
        cls.fixture_type.setUpClass()
        cls.addClassCleanup(cls.fixture_type.tearDownClass)

    def setUp(self):
        self.fixture = self.fixture_type()
        self.fixture.setUp()

    def test_exact_query_counts_other_repository_and_open_run(self):
        from factory.tests.test_postgres_integration import NOW, WORKER
        from getzilla_factory.models import RunRole
        from scripts.getzilla_factory_report import DEPLOYMENT_IDLE_QUERY

        self.fixture.submit(source="deploy-root")
        self.fixture.submit(repository="owner/foreign", source="deploy-other")
        lease = self.fixture.service.claim(
            owner=WORKER.actor_id, role=RunRole.WRITER, repositories=("owner/repository",),
            lease_seconds=60, actor=WORKER, now=NOW,
        )
        self.assertIsNotNone(lease)
        with self.fixture_type.runtime_store()._transaction(consistent_read=True) as cursor:
            cursor.execute(DEPLOYMENT_IDLE_QUERY)
            observed = cursor.fetchall()
            cursor.execute("SELECT current_database()='factory_lab'")
            is_lab = cursor.fetchone()[0]
        # The same SQL must report exact counts independently of the test DB name.
        self.assertEqual(observed, [(is_lab, 2, 1, 0)])
