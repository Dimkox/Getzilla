"""Read committed T02 evidence through a fresh PostgreSQL connection."""
import hashlib
import json
import os
import unittest
import uuid

from getzilla_factory.migrations import PostgresMigrator
from getzilla_factory.product_lifecycle import read_product_lifecycle


DATABASE_URL = os.getenv("FACTORY_TEST_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ProductLifecyclePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        PostgresMigrator(DATABASE_URL).apply()

    def seed_history(self, pairing="valid"):
        import psycopg

        root, intent = str(uuid.uuid4()), str(uuid.uuid4())
        key = hashlib.sha256(root.encode()).hexdigest()
        actor = "fixture-controller"
        event = dict(kind="child_usage", expected_revision=0, key=key, root=root,
                     intent=intent, target="fixture-target", child="child-1", cost=3)
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("INSERT INTO factory.intake_identities VALUES ('fixture','manual',%s)", (root,))
            cur.execute("""INSERT INTO factory.accepted_intents
                (intent_id,intent_digest,idempotency_key,repository_id,source_type,source_id,source_digest,
                 exact_base_sha,spec_digest,architecture_digest,governance_digest,policy_digest,body)
                VALUES (%s,%s,%s,'fixture','manual',%s,%s,%s,%s,%s,%s,%s,'{}')""",
                        (intent,key,key,root,key,key[:40],key,key,key,key))
            cur.execute("""INSERT INTO factory.tasks
                (task_id,intent_id,repository_id,source_type,source_id,state,generation,packet_digest,
                 deadline_at,cost_limit_micros,token_limit,output_limit_bytes,event_limit,
                 repair_limit,wall_limit_seconds,infrastructure_retries,intake_actor_kind,intake_actor_id)
                VALUES (%s,%s,'fixture','manual',%s,'ready_for_human',1,%s,now()+interval '1 minute',
                        10,10,10,10,1,60,0,'operator',%s)""", (root,intent,root,key,actor))
            cur.execute("""INSERT INTO factory.task_events
                (event_id,task_id,event_sequence,idempotency_key,actor_id,action)
                VALUES (%s,%s,1,%s,%s,'product.transition.v1')""", (str(uuid.uuid4()), root, key, actor))
            if pairing != "missing":
                command_actor = "wrong-controller" if pairing == "wrong_actor" else actor
                cur.execute("""INSERT INTO factory.command_results
                    (idempotency_key,actor_id,action,request_digest,correlation_id,result)
                    VALUES (%s,%s,'product.transition.v1',%s,%s,%s::jsonb)""",
                            (key, command_actor, key, key, json.dumps(event)))
        return root, intent

    def test_history_survives_controller_reconnect(self):
        import psycopg

        root, intent = self.seed_history()
        with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE factory_runtime")
            state = read_product_lifecycle(cur, root, intent, "fixture-target", 10)
            self.assertEqual((state["revision"], state["remaining_budget"], state["phase"]), (1, 7, "received"))
            cur.execute("SELECT state FROM factory.tasks WHERE task_id=%s", (root,))
            self.assertEqual(cur.fetchone()[0], "ready_for_human")

    def test_rejects_missing_or_mismatched_command_pair(self):
        import psycopg

        for pairing in ("missing", "wrong_actor"):
            with self.subTest(pairing=pairing):
                root, intent = self.seed_history(pairing)
                with psycopg.connect(DATABASE_URL) as conn, conn.cursor() as cur:
                    cur.execute("SET LOCAL ROLE factory_runtime")
                    with self.assertRaisesRegex(ValueError, "command missing or inconsistent"):
                        read_product_lifecycle(cur, root, intent, "fixture-target", 10)
