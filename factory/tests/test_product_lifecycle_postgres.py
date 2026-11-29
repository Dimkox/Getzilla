"""Read committed T02 evidence through a fresh PostgreSQL connection."""
import hashlib
import json
import os
import unittest
import uuid

from getzilla_factory.product_lifecycle import read_product_lifecycle


@unittest.skipUnless(os.getenv("FACTORY_TEST_DATABASE_URL"), "requires disposable Factory PostgreSQL")
class ProductLifecyclePostgresTests(unittest.TestCase):
    def test_history_survives_controller_reconnect(self):
        import psycopg
        dsn = os.environ["FACTORY_TEST_DATABASE_URL"]
        root, intent = str(uuid.uuid4()), str(uuid.uuid4())
        key = hashlib.sha256(root.encode()).hexdigest()
        actor = "fixture-controller"
        event = dict(kind="child_usage", expected_revision=0, key=key, root=root,
                     intent=intent, target="fixture-target", child="child-1", cost=3)
        with psycopg.connect(dsn) as conn, conn.cursor() as cur:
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
                VALUES (%s,%s,1,%s,%s,'product.transition.v1')""",(str(uuid.uuid4()),root,key,actor))
            cur.execute("""INSERT INTO factory.command_results
                (idempotency_key,actor_id,action,request_digest,correlation_id,result)
                VALUES (%s,%s,'product.transition.v1',%s,%s,%s::jsonb)""",(key,actor,key,key,json.dumps(event)))
        with psycopg.connect(dsn) as conn, conn.cursor() as cur:
            state = read_product_lifecycle(cur, root, intent, "fixture-target", 10)
            self.assertEqual((state["revision"], state["remaining_budget"], state["phase"]), (1, 7, "received"))
            cur.execute("SELECT state FROM factory.tasks WHERE task_id=%s",(root,))
            self.assertEqual(cur.fetchone()[0],"ready_for_human")
