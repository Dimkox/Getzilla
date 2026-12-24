"""T14 fixture evidence: fabricated inputs stay confined to tests."""

from dataclasses import replace
import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from getzilla_factory.contracts import canonical_digest
from getzilla_factory.gf_target_observation import TargetObservation
from getzilla_factory.product_lifecycle import project_product_lifecycle
from getzilla_factory.product_target_evidence import ClawTargetEvidence


DATABASE_URL = os.environ.get("FACTORY_TEST_DATABASE_URL")
SHA = "a" * 40


class ClawTargetEvidenceUnitTests(unittest.TestCase):
    def setUp(self):
        self.root, self.intent = str(uuid4()), str(uuid4())
        self.rows, self.events = [], []
        self.observed = TargetObservation(SHA, "b" * 32, "c" * 32, 1)
        outer = self

        class Cursor:
            def execute(self, query, values):
                if "accepted_intents" in query:
                    assert values == (outer.root, "Dimkox/Getzilla")
                else:
                    assert values == (outer.root, 1001)

            def fetchone(self):
                return outer.intent, 10

            def __iter__(self):
                return iter(outer.rows)

        self.cursor = Cursor()
        self.provider = ClawTargetEvidence(("Dimkox/Getzilla", self.root, "claw", ()))
        self.addCleanup(patch.stopall)
        self.probe = patch("getzilla_factory.gf_target_observation.observe_factory_target",
                           side_effect=lambda sha: self.observed).start()
        patch("getzilla_factory.gf_target_observation.recheck_factory_target", side_effect=lambda o: o).start()

    def append(self, kind, release, **details):
        rev = len(self.events)
        ref = details["acceptance_ref"] if kind == "acceptance" else details["observation_ref"]
        key = canonical_digest(dict(root=self.root, revision=rev))
        event = dict(kind=kind, expected_revision=rev, key=key, root=self.root, intent=self.intent,
                     target="claw", release=release, **details)
        self.events.append(event)
        projection = project_product_lifecycle(self.root, self.intent, "claw", 10, self.events)
        metadata = dict(evidence_digest=canonical_digest(dict(kind=kind,evidence_ref=ref)))
        digest = canonical_digest(dict(root=self.root, expected_revision=rev, kind=kind,
                                       evidence_ref=ref, target="claw"))
        self.rows.append((key,metadata,digest,dict(event=event,projection=projection)))

    def test_server_default_only_for_explicit_native_profile(self):
        from pathlib import Path
        from getzilla_factory.server import build_app
        from getzilla_factory.settings import FactorySettings

        settings = FactorySettings("postgresql://runtime", Path("/run/factory.sock"), Path("/run/actors.json"))
        cases = (None, (Path("/repo"),"Dimkox/Getzilla",self.root,"claw",""),
                 (Path("/repo"),"Dimkox/Getzilla",self.root,"other",""),
                 (Path("/repo"),"other/repo",self.root,"claw",""))
        with (
            patch("getzilla_factory.server.PostgresFactoryStore"),
            patch("getzilla_factory.server._runtime_readiness"),
            patch("getzilla_factory.server.load_actors",return_value={}),
            patch("getzilla_factory.server.Authenticator"),
            patch("getzilla_factory.server.create_app",side_effect=lambda service, _auth, **options: service),
        ):
            for profile in cases:
                service=build_app(settings,product_profile=profile)
                self.assertEqual(isinstance(service.product_evidence,ClawTargetEvidence),profile==cases[1])
            def existing(cursor,root,kind,ref):
                return None
            self.assertIs(build_app(settings,product_profile=cases[1],
                                    product_evidence=existing).product_evidence,existing)
        self.probe.assert_not_called()

    def test_exact_native_scope_and_unaccepted_reference_never_probe(self):
        for scope in (("other/repo",self.root,"claw",()), ("Dimkox/Getzilla",self.root,"other",())):
            with self.assertRaises(ValueError):
                ClawTargetEvidence(scope)
        self.assertIsNone(self.provider.reference(self.cursor,self.root))
        self.assertIsNone(self.provider(self.cursor,self.root,"target_observed","a"*64))
        self.probe.assert_not_called()

    def test_reference_is_bound_to_current_accepted_release_and_invocations(self):
        self.append("acceptance",SHA,acceptance_ref="verified-fixture")
        ref=self.provider.reference(self.cursor,self.root)
        self.assertEqual(self.provider(self.cursor,self.root,"target_observed",ref),
                         dict(target="claw",release=SHA,observation_ref=ref,checks_passed=True))
        self.assertIsNone(self.provider(self.cursor,self.root,"acceptance",ref))
        self.assertIsNone(self.provider(self.cursor,str(uuid4()),"target_observed",ref))
        self.observed=replace(self.observed,server_invocation="d"*32)
        self.assertIsNone(self.provider(self.cursor,self.root,"target_observed",ref))
        fresh=self.provider.reference(self.cursor,self.root)
        self.assertNotEqual(ref,fresh)
        self.append("target_observed",SHA,observation_ref=fresh,checks_passed=True)
        self.assertIsNone(self.provider.reference(self.cursor,self.root))

    def test_paired_immutable_evidence_and_foreign_target_required(self):
        self.append("acceptance",SHA,acceptance_ref="verified-fixture")
        key, metadata, digest, result=self.rows[-1]
        self.rows[-1]=(key,metadata,digest,None)
        self.assertIsNone(self.provider.reference(self.cursor,self.root))
        result["event"]["target"]="foreign"
        self.rows[-1]=(key,metadata,digest,result)
        self.assertIsNone(self.provider.reference(self.cursor,self.root))
        self.probe.assert_not_called()

    def test_new_pending_release_and_unready_refuse_old_reference(self):
        from getzilla_factory.gf_target_observation import DeployRefused

        self.append("acceptance",SHA,acceptance_ref="first-fixture")
        old=self.provider.reference(self.cursor,self.root)
        new="e"*40
        self.append("acceptance",new,acceptance_ref="later-fixture")
        self.assertIsNone(self.provider(self.cursor,self.root,"target_observed",old))
        self.observed=replace(self.observed,release_sha=new)
        self.assertNotEqual(self.provider.reference(self.cursor,self.root),old)
        self.probe.side_effect=DeployRefused("server_unready")
        self.assertIsNone(self.provider.reference(self.cursor,self.root))


@unittest.skipUnless(DATABASE_URL, "requires disposable Factory PostgreSQL")
class ClawTargetEvidencePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from factory.tests.test_execution_persistence_postgres import ExecutionPersistencePostgresTests

        cls.fixture_type = ExecutionPersistencePostgresTests
        cls.fixture_type.setUpClass()
        cls.addClassCleanup(cls.fixture_type.tearDownClass)

    def setUp(self):
        import psycopg
        self.fixture = self.fixture_type()
        self.fixture.setUp()
        self.root, self.intent = str(uuid4()), str(uuid4())
        self.repository, self.target = "Dimkox/Getzilla", "claw"
        self.key = canonical_digest(self.root)
        self.observed = TargetObservation(SHA, "b" * 32, "c" * 32, 1)
        self.conn = psycopg.connect(DATABASE_URL)
        self.addCleanup(self.conn.close)
        self.cursor = self.conn.cursor()
        self.addCleanup(self.cursor.close)
        key = self.key
        self.cursor.execute("INSERT INTO factory.intake_identities VALUES (%s,'manual',%s)",
                            (self.repository, self.root))
        self.cursor.execute("""INSERT INTO factory.accepted_intents
            (intent_id,intent_digest,idempotency_key,repository_id,source_type,source_id,source_digest,
             exact_base_sha,spec_digest,architecture_digest,governance_digest,policy_digest,body)
            VALUES (%s,%s,%s,%s,'manual',%s,%s,%s,%s,%s,%s,%s,'{}')""",
            (self.intent,key,key,self.repository,self.root,key,key[:40],key,key,key,key))
        self.cursor.execute("""INSERT INTO factory.tasks
            (task_id,intent_id,repository_id,source_type,source_id,state,generation,packet_digest,
             deadline_at,cost_limit_micros,token_limit,output_limit_bytes,event_limit,
             repair_limit,wall_limit_seconds,infrastructure_retries,intake_actor_kind,intake_actor_id)
            VALUES (%s,%s,%s,'manual',%s,'ready_for_human',1,%s,now()+interval '1 minute',
                    10,10,10,10,1,60,0,'operator','fixture-controller')""",
            (self.root,self.intent,self.repository,self.root,key))
        self.conn.commit()
        self.provider = ClawTargetEvidence((self.repository, self.root, self.target, ()))
        self.events = []
        patchers = (
            patch("getzilla_factory.gf_target_observation.observe_factory_target", side_effect=self.probe),
            patch("getzilla_factory.gf_target_observation.recheck_factory_target", side_effect=lambda o: o),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def probe(self, sha):
        self.assertEqual(sha, self.observed.release_sha)
        return self.observed

    def append(self, kind, release, *, target=None, command=True, **details):
        import json
        rev = len(self.events)
        reference = details["acceptance_ref"] if kind == "acceptance" else details["observation_ref"]
        key = canonical_digest({"root": self.root, "revision": rev})
        event = dict(kind=kind, expected_revision=rev, key=key, root=self.root, intent=self.intent,
                     target=target or self.target, release=release, **details)
        projection = project_product_lifecycle(self.root, self.intent, event["target"], 10, [*self.events,event])
        action = "product.transition.v1"
        request = dict(root=self.root, expected_revision=rev, kind=kind, evidence_ref=reference, target=event["target"])
        self.cursor.execute("""INSERT INTO factory.task_events
            (event_id,task_id,event_sequence,idempotency_key,actor_id,action,metadata)
            VALUES (%s,%s,%s,%s,'fixture-controller',%s,%s::jsonb)""",
            (str(uuid4()),self.root,rev+1,key,action,
             json.dumps({"evidence_digest":canonical_digest(dict(kind=kind,evidence_ref=reference))})))
        if command:
            self.cursor.execute("""INSERT INTO factory.command_results
                (idempotency_key,actor_id,action,request_digest,correlation_id,result)
                VALUES (%s,'fixture-controller',%s,%s,%s,%s::jsonb)""",
                (key,action,canonical_digest(request),key,json.dumps(dict(event=event,projection=projection))))
        self.conn.commit()
        self.events.append(event)

    def read(self, function, *args):
        with self.conn.transaction():
            self.cursor.execute("SET LOCAL ROLE factory_runtime")
            return function(self.cursor, *args)

    def test_exact_persisted_acceptance_and_observation_reference(self):
        self.assertIsNone(self.read(self.provider.reference,self.root))
        self.append("acceptance",SHA,acceptance_ref="verified-fixture")
        ref=self.read(self.provider.reference,self.root)
        self.assertIsNotNone(ref)
        self.assertEqual(self.read(self.provider,self.root,"target_observed",ref),
            dict(target="claw", release=SHA, observation_ref=ref, checks_passed=True))
        self.assertIsNone(self.read(self.provider,self.root,"acceptance",ref))
        self.assertIsNone(self.read(self.provider,str(uuid4()),"target_observed",ref))
        self.observed=replace(self.observed,worker_invocation="d"*32)
        self.assertIsNone(self.read(self.provider,self.root,"target_observed",ref))

    def test_native_p0_database_cut_requires_actual_readonly_snapshot_and_global_idle(self):
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.runtime.gf_deploy_next import DeployRefused
        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        def read_cut(value):
            with self.conn.transaction():
                self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self.cursor.execute("SET LOCAL ROLE factory_runtime")
                return observe_database_cut(self.cursor,value)
        with self.assertRaises(DeployRefused):
            self.read(observe_database_cut,scope)
        first=read_cut(scope)
        self.assertEqual((first.root,first.intent,first.source_digest,first.spec_digest,first.revision),
                         (self.root,self.intent,self.key,self.key,0))
        for changed in (dict(root=str(uuid4())),dict(intent=str(uuid4())),dict(source_digest="f"*64),
                        dict(spec_digest="e"*64),dict(revision=1),dict(target="foreign")):
            with self.subTest(changed=changed), self.assertRaises(DeployRefused):
                read_cut({**scope,**changed})
        # A foreign repository's queued task also blocks deployment. A
        # snapshot can intentionally remain stable while another transaction
        # admits work: this cut is not proof of held external gates.
        with self.conn.transaction():
            self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            self.cursor.execute("SET LOCAL ROLE factory_runtime")
            self.assertEqual(observe_database_cut(self.cursor,scope),first)
            self.fixture.submit("unrelated-active")
            self.assertEqual(observe_database_cut(self.cursor,scope),first)
        with self.assertRaisesRegex(DeployRefused,"native_p0_not_idle"):
            read_cut(scope)

    @unittest.skipUnless(os.name=="posix","POSIX process flock characterization")
    def test_native_p0_existing_process_locks_do_not_exclude_authenticated_api(self):
        """Characterize the real coordination gap; change when a universal gate exists."""
        import fcntl
        from pathlib import Path
        import selectors
        import subprocess
        import sys
        from tempfile import TemporaryDirectory
        from fastapi.testclient import TestClient
        from factory.runtime.gf_deploy_next import DeployRefused
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.tests.test_contracts import valid_intake
        from factory.tests.test_postgres_integration import OPERATOR, WORKER, NOW
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.github_intake import initialize_admission_state
        from scripts import gz_automerge
        from scripts.getzilla_factory_intake import scan_lock

        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        def read_cut():
            with self.conn.transaction():
                self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self.cursor.execute("SET LOCAL ROLE factory_runtime")
                return observe_database_cut(self.cursor,scope)

        # Real local lock files and separate processes. The child invokes
        # only the actual SQLite scan lock, never the scheduled network
        # intake or executable automerge. Its merge flock is the exact lock
        # protocol from gz_automerge.main, on a private fixture inode.
        hold = """
import fcntl, sys
from pathlib import Path
from scripts.getzilla_factory_intake import scan_lock
with open(sys.argv[1],"a+",encoding="utf-8") as merge:
    fcntl.flock(merge,fcntl.LOCK_EX)
    with scan_lock(Path(sys.argv[2])):
        print("held",flush=True)
        sys.stdin.buffer.read(1)
"""
        repository=Path(__file__).resolve().parents[2]
        with TemporaryDirectory() as directory:
            base=Path(directory).resolve()
            ledger=base/"admission.sqlite"
            initialize_admission_state(ledger)
            state=base/gz_automerge.STATE_FILE.name
            merge_path=state.with_name(state.name+".merge.lock")
            process=subprocess.Popen([sys.executable,"-c",hold,str(merge_path),str(ledger)],
                cwd=repository,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8",
                    "PYTHONPATH":os.pathsep.join(str(repository/p) for p in ("factory/src",".getzilla",".")),
                    "PYTHONDONTWRITEBYTECODE":"1"},
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout,selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=10),"fixture lock holder not ready")
                self.assertEqual(process.stdout.readline().strip(),"held")
                self.assertIsNone(process.poll())
                with merge_path.open("a+",encoding="utf-8") as stream:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(stream,fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError), scan_lock(ledger):
                    self.fail("scheduled intake lock must exclude the second process")

                self.assertEqual(read_cut().root,self.root)
                # Same actual service API/authorization/store database, but
                # this legitimate fixture admission does not touch either file.
                app=create_app(self.fixture.service,Authenticator({
                    "fixture-operator":OPERATOR,"fixture-worker":WORKER}))
                with TestClient(app) as client:
                    payload=valid_intake()
                    payload.update(request_id="p0-lock-race-intake",source_id="p0-lock-race-source")
                    payload["m0_authority"]["observed_at"]=NOW.isoformat()
                    response=client.post("/v1/tasks",json=payload,headers={
                        "Authorization":"Bearer fixture-operator","Idempotency-Key":payload["request_id"],
                        "X-Correlation-ID":"p0-lock-race-admission"})
                    self.assertEqual(response.status_code,201,response.text)
                    admitted=response.json()["task"]["task_id"]
                    response=client.post("/v1/claims",json={"role":"writer",
                        "repositories":[payload["repository_id"]],"lease_seconds":60},headers={
                        "Authorization":"Bearer fixture-worker","Idempotency-Key":"p0-lock-race-claim",
                        "X-Correlation-ID":"p0-lock-race-worker"})
                    self.assertEqual(response.status_code,200,response.text)
                    self.assertEqual(response.json()["grant"]["task_id"],admitted)
                self.assertIsNone(process.poll(),"locks must be held during actual intake and claim")
                with self.assertRaisesRegex(DeployRefused,"native_p0_not_idle"):
                    read_cut()
            finally:
                if process.poll() is None:
                    process.stdin.write("x")
                    process.stdin.flush()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                process.stdin.close()
                process.stdout.close()
            self.assertEqual(process.returncode,0)
            # Locks really are released when the holding process exits.
            with merge_path.open("a+",encoding="utf-8") as stream, scan_lock(ledger):
                fcntl.flock(stream,fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_native_p0_relation_lock_requires_unavailable_operational_privilege(self):
        """Actual migrated runtime/audit roles cannot hold this prospective gate."""
        import psycopg
        for role in ("factory_runtime","factory_audit_reader","factory_migrator"):
            for table in ("tasks","runs","capacity_allocations","capacity_counters"):
                with self.subTest(role=role,table=table), psycopg.connect(DATABASE_URL) as gate:
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege), gate.transaction():
                        gate.execute("SET LOCAL ROLE "+role)
                        gate.execute("LOCK TABLE factory."+table+" IN SHARE ROW EXCLUSIVE MODE NOWAIT")

    def test_native_p0_relation_lock_fixture_owner_conflict_health_and_admission_liveness(self):
        """Disposable DB owner only, not an available production deploy grant."""
        import psycopg
        import time
        from fastapi.testclient import TestClient
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.tests.test_contracts import valid_intake
        from factory.tests.test_postgres_integration import OPERATOR, WORKER, NOW
        from getzilla_factory.api import Authenticator, create_app

        lock_sql="""LOCK TABLE factory.tasks,factory.runs,factory.capacity_allocations,
                    factory.capacity_counters IN SHARE ROW EXCLUSIVE MODE NOWAIT"""
        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        def read_cut():
            with self.conn.transaction():
                self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self.cursor.execute("SET LOCAL ROLE factory_runtime")
                return observe_database_cut(self.cursor,scope)
        with psycopg.connect(DATABASE_URL) as gate, psycopg.connect(DATABASE_URL) as inflight:
            try:
                inflight.execute("SET LOCAL ROLE factory_runtime")
                inflight.execute("UPDATE factory.tasks SET state=state WHERE task_id=%s",(self.root,))
                started=time.monotonic()
                with self.assertRaises(psycopg.errors.LockNotAvailable), gate.transaction():
                    gate.execute(lock_sql)
                self.assertLess(time.monotonic()-started,3.0)
            finally:
                inflight.rollback()

            app=create_app(self.fixture.service,Authenticator({
                "fixture-operator":OPERATOR,"fixture-worker":WORKER}))
            payload=valid_intake()
            payload.update(request_id="p0-rel-lock-intake",source_id="p0-rel-lock-source")
            payload["m0_authority"]["observed_at"]=NOW.isoformat()
            headers={"Authorization":"Bearer fixture-operator","Idempotency-Key":payload["request_id"],
                     "X-Correlation-ID":"p0-rel-lock-admission"}
            worker_headers={"Authorization":"Bearer fixture-worker","Idempotency-Key":"p0-rel-lock-claim",
                            "X-Correlation-ID":"p0-rel-lock-worker"}
            claim={"role":"writer","repositories":[payload["repository_id"]],"lease_seconds":60}
            with TestClient(app) as client:
                with gate.transaction():
                    # Existing disposable database owner, **never** grant
                    # this identity to a deployed service/deployer.
                    gate.execute(lock_sql)
                    self.assertEqual(read_cut().root,self.root)
                    health=client.get("/health/ready")
                    self.assertEqual(health.status_code,200,health.text)
                    self.assertEqual(health.json()["status"],"ready")
                    started=time.monotonic()
                    refused=client.post("/v1/tasks",json=payload,headers=headers)
                    self.assertEqual(refused.status_code,503,refused.text)
                    self.assertLess(time.monotonic()-started,12.0)
                    # Idle claim does not activate anything. It may return
                    # no work normally, or the pre-existing capacity path
                    # may fail promptly while the lock is held.
                    started=time.monotonic()
                    attempt=client.post("/v1/claims",json=claim,headers=worker_headers)
                    self.assertIn(attempt.status_code,(200,503),attempt.text)
                    if attempt.status_code==200:
                        self.assertIsNone(attempt.json()["grant"])
                    self.assertLess(time.monotonic()-started,12.0)
                    self.assertEqual(read_cut().root,self.root)
                # Same idempotent admission succeeds after rollback/release;
                # no partial task was created during the timed out request.
                accepted=client.post("/v1/tasks",json=payload,headers=headers)
                self.assertEqual(accepted.status_code,201,accepted.text)
                worker_headers["Idempotency-Key"]="p0-rel-lock-claim-after"
                granted=client.post("/v1/claims",json=claim,headers=worker_headers)
                self.assertEqual(granted.status_code,200,granted.text)
                self.assertEqual(granted.json()["grant"]["task_id"],accepted.json()["task"]["task_id"])

    def test_native_p0_relation_lock_fixture_owner_nonidle_claim_and_recovery_refused(self):
        """Negative feasibility test only; a real qualifier must refuse this nonidle cut."""
        import psycopg
        import time
        from fastapi.testclient import TestClient
        from factory.runtime.gf_deploy_next import DeployRefused
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.tests.test_postgres_integration import OPERATOR, WORKER, NOW
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.models import RunRole

        first=self.fixture.submit("p0-recovery-fixture")
        lease=self.fixture.service.claim(owner=WORKER.actor_id,role=RunRole.WRITER,
            repositories=(first.repository_id,),lease_seconds=60,actor=WORKER,now=NOW)
        self.assertEqual(lease.task_id,first.task_id)
        second=self.fixture.submit("p0-claim-fixture")
        # Expire only this disposable lease to create a real recovery candidate.
        self.cursor.execute("UPDATE factory.runs SET lease_expires_at=now()-interval '1 second' WHERE run_id=%s",
                            (lease.run_id,))
        self.conn.commit()
        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        with self.conn.transaction():
            self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            self.cursor.execute("SET LOCAL ROLE factory_runtime")
            with self.assertRaisesRegex(DeployRefused,"native_p0_not_idle"):
                observe_database_cut(self.cursor,scope)

        app=create_app(self.fixture.service,Authenticator({
            "fixture-operator":OPERATOR,"fixture-worker":WORKER}))
        worker_headers={"Authorization":"Bearer fixture-worker","Idempotency-Key":"p0-rel-lock-active-claim",
                        "X-Correlation-ID":"p0-rel-lock-active-worker"}
        reconcile_headers={"Authorization":"Bearer fixture-operator","Idempotency-Key":"p0-rel-lock-recovery",
                           "X-Correlation-ID":"p0-rel-lock-recovery-run"}
        claim={"role":"reader","repositories":[second.repository_id],"lease_seconds":60}
        with psycopg.connect(DATABASE_URL) as gate, TestClient(app) as client:
            with gate.transaction():
                gate.execute("""LOCK TABLE factory.tasks,factory.runs,factory.capacity_allocations,
                                factory.capacity_counters IN SHARE ROW EXCLUSIVE MODE NOWAIT""")
                time_started=time.monotonic()
                attempt=client.post("/v1/claims",json=claim,headers=worker_headers)
                self.assertEqual(attempt.status_code,503,attempt.text)
                self.assertLess(time.monotonic()-time_started,12.0)
                time_started=time.monotonic()
                recovery=client.post("/v1/reconcile",json={"limit":10},headers=reconcile_headers)
                self.assertIn(recovery.status_code,(200,503),recovery.text)
                if recovery.status_code==200:
                    self.assertEqual(recovery.json()["repaired"],0)
                self.assertLess(time.monotonic()-time_started,12.0)
                self.cursor.execute("SELECT state,released_at FROM factory.runs WHERE run_id=%s",(lease.run_id,))
                self.assertEqual(self.cursor.fetchone(),("leased",None))
                self.cursor.execute("SELECT count(*) FROM factory.runs WHERE task_id=%s",(second.task_id,))
                self.assertEqual(self.cursor.fetchone(),(0,))
                self.conn.commit()
            worker_headers["Idempotency-Key"]="p0-rel-lock-active-after"
            claim_result=client.post("/v1/claims",json=claim,headers=worker_headers)
            self.assertEqual(claim_result.status_code,200,claim_result.text)
            self.assertEqual(claim_result.json()["grant"]["task_id"],second.task_id)
            reconcile_headers["Idempotency-Key"]="p0-rel-lock-recovery-after"
            repaired=client.post("/v1/reconcile",json={"limit":10},headers=reconcile_headers)
            self.assertEqual(repaired.status_code,200,repaired.text)
            self.assertGreaterEqual(repaired.json()["repaired"],1)

    def test_native_p0_relation_lock_does_not_exclude_cancelled_execution_cleanup(self):
        """Four core tables are not all of the asynchronous recovery authority."""
        import psycopg
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.tests.test_postgres_integration import OPERATOR, NOW

        task,execution=self.fixture.claim_execution(
            "p0-cancelled-execution",capabilities=["notes","structured_output"])
        cancelled=self.fixture.service.cancel(task.task_id,reason="fixture cancellation",
            idempotency_key="8"*64,actor=OPERATOR,now=NOW)
        self.assertEqual(cancelled.status.value,"cancelled")
        store=self.fixture.runtime_store()
        candidates=store.execution_recovery_candidates(limit=10,cursor=None).candidates
        self.assertEqual(len(candidates),1)
        self.assertEqual(candidates[0].run_id,execution.lease.run_id)
        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        def read_cut():
            with self.conn.transaction():
                self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self.cursor.execute("SET LOCAL ROLE factory_runtime")
                return observe_database_cut(self.cursor,scope)
        # Task cancelled and lease/capacity released; the current local cut
        # only describes these core tables, not cleanup jobs or effects.
        self.assertEqual(read_cut().root,self.root)
        with psycopg.connect(DATABASE_URL) as gate, gate.transaction():
            gate.execute("""LOCK TABLE factory.tasks,factory.runs,factory.capacity_allocations,
                            factory.capacity_counters IN SHARE ROW EXCLUSIVE MODE NOWAIT""")
            claim=store.claim_execution_recovery(candidates[0],OPERATOR)
            self.assertIsNotNone(claim)
            self.assertEqual(claim.transition,"cancelled")
            self.assertEqual(read_cut().root,self.root)
            self.cursor.execute("SELECT status FROM factory.execution_recovery_jobs WHERE run_id=%s",
                                (execution.lease.run_id,))
            self.assertEqual(self.cursor.fetchone(),("claimed",))
            self.conn.commit()
            # Existing due-candidate API can be empty even while the actual
            # cleanup claim is outstanding; it is not a full idle census.
            self.assertEqual(store.execution_recovery_candidates(limit=10,cursor=None).candidates,())
            # This creates only a real local claim. No workspace cleanup
            # effect is executed or recorded; the disposable DB is discarded.

    def test_optin_store_gate_acquires_shared_before_mutation_and_exclusive_is_bounded(self):
        import psycopg
        from fastapi.testclient import TestClient
        from factory.tests.test_contracts import valid_intake
        from factory.tests.test_postgres_integration import OPERATOR, WORKER, NOW
        from getzilla_factory.api import Authenticator, create_app
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import DeploymentGateHeld, PostgresFactoryStore, StoreError

        store=PostgresFactoryStore(self.fixture.runtime_url,native_deployment_gate=True)
        other=PostgresFactoryStore(self.fixture.runtime_url,native_deployment_gate=True)
        legacy=self.fixture.runtime_store()
        from getzilla_factory.store import PostgresResultDispatcherStore
        for rejected_flag in (1,"true",None):
            with self.assertRaises(StoreError):
                PostgresFactoryStore(self.fixture.runtime_url,native_deployment_gate=rejected_flag)
        with self.assertRaises(StoreError):
            PostgresResultDispatcherStore(self.fixture.runtime_url,native_deployment_gate=True)
        with self.assertRaises(StoreError), legacy._native_deployment_exclusion():
            self.fail("default store cannot act as experimental controller")
        # A real shared transaction precedes all existing command/row locks.
        with store._transaction() as db:
            db.execute("SELECT current_user")
            self.assertEqual(db.fetchone(),("factory_runtime",))
            with self.assertRaises(DeploymentGateHeld), other._native_deployment_exclusion():
                self.fail("exclusive controller must refuse an in-flight writer")
        with self.assertRaisesRegex(RuntimeError,"fixture abort"), store._native_deployment_exclusion():
            raise RuntimeError("fixture abort")
        service=FactoryService(store)
        app=create_app(service,Authenticator({"fixture-operator":OPERATOR,"fixture-worker":WORKER}))
        payload=valid_intake()
        payload.update(request_id="optin-gate-intake",source_id="optin-gate-source")
        payload["m0_authority"]["observed_at"]=NOW.isoformat()
        operator_headers={"Authorization":"Bearer fixture-operator","Idempotency-Key":payload["request_id"],
                          "X-Correlation-ID":"optin-gate-admission"}
        worker_headers={"Authorization":"Bearer fixture-worker","Idempotency-Key":"optin-gate-claim",
                        "X-Correlation-ID":"optin-gate-worker"}
        with TestClient(app) as client:
            with store._native_deployment_exclusion():
                with self.assertRaises(DeploymentGateHeld), other._native_deployment_exclusion():
                    self.fail("exclusive controller cannot overlap")
                self.assertEqual(client.get("/health/ready").status_code,200)
                self.assertEqual(store.get_task(self.root).task_id,self.root)
                self.assertTrue(any(task.task_id==self.root for task in store.list_tasks()))
                self.assertEqual(store.product_report(self.root,self.repository,self.target)["phase"],"received")
                store.list_task_runs(self.root,limit=10,cursor_run_id=None)
                store.list_task_events(self.root,limit=10,cursor_sequence=None)
                self.assertEqual(store.task_results(self.root),[])
                self.assertFalse(store.verify_audit_chain(self.root))
                self.assertIsInstance(store.metrics(),dict)
                # An exempt actual READ ONLY transaction cannot mutate.
                with self.assertRaises(psycopg.errors.ReadOnlySqlTransaction), store._transaction(consistent_read=True) as db:
                    db.execute("UPDATE factory.tasks SET state=state WHERE task_id=%s",(self.root,))
                # A private shared cursor cannot evade the opted store gate
                # even if supplied by an unopted transaction.
                from getzilla_factory.contracts import TaskIntakeV1
                intake=TaskIntakeV1.from_dict(payload,now=NOW)
                with self.assertRaises(DeploymentGateHeld), legacy._transaction() as db:
                    store._intake_transaction(intake,OPERATOR,correlation_id="gated-shared-cursor",
                                              shared_cursor=db)
                rejected=client.post("/v1/tasks",json=payload,headers=operator_headers)
                self.assertEqual(rejected.status_code,503,rejected.text)
                rejected=client.post("/v1/claims",json={"role":"writer",
                    "repositories":[payload["repository_id"]],"lease_seconds":60},headers=worker_headers)
                self.assertEqual(rejected.status_code,503,rejected.text)
                with self.assertRaises(DeploymentGateHeld):
                    store.reconcile(OPERATOR,NOW,10,None,idempotency_key="a"*64)
            # Same request IDs were not consumed by a denied gate.
            accepted=client.post("/v1/tasks",json=payload,headers=operator_headers)
            self.assertEqual(accepted.status_code,201,accepted.text)
            claimed=client.post("/v1/claims",json={"role":"writer",
                "repositories":[payload["repository_id"]],"lease_seconds":60},headers=worker_headers)
            self.assertEqual(claimed.status_code,200,claimed.text)
            self.assertEqual(claimed.json()["grant"]["task_id"],accepted.json()["task"]["task_id"])
        # Explicitly demonstrate the current deployment is NOT coordinated:
        # a legacy, nonopted composition still admits while this key is held.
        with store._native_deployment_exclusion():
            self.assertIsNotNone(self.fixture.submit("default-store-still-uncoordinated"))

    def test_optin_store_gate_refuses_lease_replay_and_recovery_then_resumes(self):
        from factory.tests.test_postgres_integration import OPERATOR, WORKER, NOW
        from getzilla_factory.models import RunRole
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import DeploymentGateHeld, PostgresFactoryStore

        store=PostgresFactoryStore(self.fixture.runtime_url,native_deployment_gate=True)
        service=FactoryService(store)
        task=self.fixture.submit("gated-live-lease")
        key="a"*64
        claim_args=dict(owner=WORKER.actor_id,role=RunRole.WRITER,repositories=(task.repository_id,),
                        lease_seconds=60,actor=WORKER,now=NOW,idempotency_key=key)
        lease=service.claim(**claim_args)
        self.assertEqual(lease.task_id,task.task_id)
        with store._native_deployment_exclusion():
            # Even exact command replay is deferred before any M4 lock.
            with self.assertRaises(DeploymentGateHeld):
                service.claim(**claim_args)
            with self.assertRaises(DeploymentGateHeld):
                store.heartbeat(lease,WORKER,NOW,idempotency_key="b"*64)
            with self.assertRaises(DeploymentGateHeld):
                service.cancel(task.task_id,reason="fixture",idempotency_key="c"*64,actor=OPERATOR,now=NOW)
        self.assertEqual(service.claim(**claim_args),lease)
        self.assertEqual(store.heartbeat(lease,WORKER,NOW,idempotency_key="b"*64).run_id,lease.run_id)
        service.cancel(task.task_id,reason="fixture",idempotency_key="c"*64,actor=OPERATOR,now=NOW)
        task,execution=self.fixture.claim_execution(
            "gated-recovery",capabilities=["notes","structured_output"])
        self.fixture.service.cancel(task.task_id,reason="fixture cancellation",idempotency_key="d"*64,
                                   actor=OPERATOR,now=NOW)
        candidates=store.execution_recovery_candidates(limit=10,cursor=None).candidates
        self.assertEqual(len(candidates),1)
        self.assertEqual(candidates[0].run_id,execution.lease.run_id)
        with store._native_deployment_exclusion():
            with self.assertRaises(DeploymentGateHeld):
                store.claim_execution_recovery(candidates[0],OPERATOR)
        claimed=store.claim_execution_recovery(candidates[0],OPERATOR)
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.transition,"cancelled")

    def test_optin_store_gate_worker_defers_without_restart_at_real_db_boundary(self):
        from contextlib import nullcontext
        from threading import Event
        from unittest.mock import Mock
        from factory.tests.test_postgres_integration import OPERATOR, WORKER, NOW
        from getzilla_factory.models import RunRole
        from getzilla_factory.recovery import ExecutionRecovery, ExecutionRecoveryCursor
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import PostgresFactoryStore
        from getzilla_factory.worker import FactoryWorker, WorkerProcess

        boundary=Mock()
        boundary.repository_id="owner/repository"
        boundary.locked.return_value=nullcontext()
        store=PostgresFactoryStore(self.fixture.runtime_url,workflow_boundary=boundary,
                                   native_deployment_gate=True)
        worker=FactoryWorker(FactoryService(store),actor=WORKER,repository=boundary.repository_id,
            role=RunRole.WRITER,selection=self.fixture.selection(capabilities=["notes"]),lease_seconds=60,
            max_steps=1,clock=lambda:NOW)
        workspace=Mock()
        dispatch=Mock()
        recovery=ExecutionRecovery(store,workspace,OPERATOR)
        process=WorkerProcess(worker,recovery,dispatch)
        saved_cursor=ExecutionRecoveryCursor(NOW,str(uuid4()))
        process.cursor=saved_cursor
        with store._native_deployment_exclusion():
            step=worker.step(NOW)
            self.assertEqual((step.transition,step.reason),("idle","deployment-gate-held"))
            boundary._snapshot.assert_not_called()
            steps=process.cycle(Event())
            self.assertEqual([(item.transition,item.reason) for item in steps],
                             [("idle","deployment-gate-held")])
            self.assertEqual(process.cursor,saved_cursor)
            workspace.release.assert_not_called()
            dispatch.assert_not_called()
        boundary._snapshot.return_value=({"owner":WORKER.actor_id},{})
        boundary.ready.return_value={"ready":[],"blocked":{},"snapshot_digest":"a"*64}
        steps=process.cycle(Event())
        self.assertEqual([(item.transition,item.reason) for item in steps],
                         [("idle","no-ready-task")])
        boundary._snapshot.assert_called_once()
        workspace.release.assert_not_called()
        dispatch.assert_not_called()

    @unittest.skipUnless(os.name=="posix","POSIX local Git and process coordination")
    def test_worker_effect_session_lock_covers_live_session_but_not_backend_loss(self):
        """Actual PG claim/finalize + local janitor, no worker/deploy activation."""
        import json
        import psycopg
        from concurrent.futures import ThreadPoolExecutor
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from threading import Event
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.tests.test_execution_persistence_postgres import TrustedSnapshotBroker
        from factory.tests.test_execution_service import trusted_registry
        from factory.tests.test_launcher import init_repository,git_strict
        from factory.tests.test_postgres_integration import WORKER,NOW
        from getzilla_factory.launcher import WorkspaceJanitor
        from getzilla_factory.models import RunRole
        from getzilla_factory.service import FactoryService
        from getzilla_factory.store import DeploymentGateHeld,PostgresFactoryStore
        from getzilla_factory.workspace import TrustedWorkspaceBroker,WorkspaceError,WorkspaceHandle,WorkspacePolicy

        runtime=PostgresFactoryStore(self.fixture.runtime_url,native_deployment_gate=True)
        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        def core_cut():
            with self.conn.transaction():
                self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self.cursor.execute("SET LOCAL ROLE factory_runtime")
                return observe_database_cut(self.cursor,scope)
        for scenario in ("success","cleanup-error","session-loss"):
            with self.subTest(scenario=scenario), TemporaryDirectory() as directory:
                root=Path(directory).resolve()
                repository=root/"repo"
                head=init_repository(repository)
                task=self.fixture.submit("effect-session-"+scenario)
                selection=self.fixture.selection(capabilities=["notes","structured_output"])
                service=FactoryService(runtime,execution_registry=trusted_registry(selection),
                                       snapshot_broker=TrustedSnapshotBroker())
                broker=TrustedWorkspaceBroker()
                janitor=WorkspaceJanitor(root/"runs",broker,repository=repository)
                held,allow_claim,cleanup_started,allow_cleanup=Event(),Event(),Event(),Event()
                witness={}
                def worker_effect():
                    # Existing least-privilege runtime connection, fixture
                    # guard only. Session-level shared lock before any claim.
                    connection=runtime._connect()
                    try:
                        with connection.cursor() as cursor:
                            cursor.execute("SELECT pg_try_advisory_lock_shared(%s,%s)",runtime._NATIVE_DEPLOYMENT_KEY)
                            self.assertEqual(cursor.fetchone(),(True,))
                        connection.commit()
                        witness["backend_pid"]=connection.info.backend_pid
                        held.set()
                        self.assertTrue(allow_claim.wait(5))
                        execution=service.claim_execution(owner=WORKER.actor_id,role=RunRole.WRITER,
                            repositories=(task.repository_id,),lease_seconds=60,selection=selection,
                            actor=WORKER,now=NOW)
                        self.assertEqual(execution.lease.task_id,task.task_id)
                        handle=WorkspaceHandle(task.task_id,execution.lease.run_id,execution.workspace_handle)
                        run=janitor.run_directory(handle)
                        run.mkdir(parents=True,mode=0o700)
                        git_strict(repository,"worktree","add","-q","--detach",str(run/"workspace"),head)
                        broker.register(handle,WorkspacePolicy(("factory",),(),(),()),run/"workspace")
                        # Actual finalized DB failure, then actual janitor
                        # tail, matching the ordering of launcher finally.
                        service.commit_execution_proposal(execution.lease,
                            packet_digest=execution.packet_digest,sequence=1,event_type="run.failed",
                            payload={"failure_class":"validation","diagnostic":"fixture failed checks"},
                            actor=WORKER)
                        result=service.finalize_execution(execution.lease,
                            packet_digest=execution.packet_digest,actor=WORKER)
                        self.assertEqual(result.m4_status,"needs_human")
                        if scenario=="cleanup-error":
                            report={"status":"checks_passed","input_head_sha":head,"result_head_sha":"9"*40}
                        else:
                            report={"status":"checks_failed"}
                        (run/"result.json").write_text(json.dumps(report),encoding="utf-8")
                        witness["run"]=run
                        original=janitor._remove
                        def barrier(*args):
                            cleanup_started.set()
                            self.assertTrue(allow_cleanup.wait(5))
                            return original(*args)
                        with patch.object(janitor,"_remove",side_effect=barrier):
                            return janitor.release(handle,timeout_seconds=15)
                    finally:
                        connection.close()

                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending=pool.submit(worker_effect)
                    try:
                        self.assertTrue(held.wait(5))
                        # No lease yet. The session fence prevents the gap
                        # between scheduler claim and external dispatch.
                        with self.assertRaises(DeploymentGateHeld), runtime._native_deployment_exclusion():
                            self.fail("exclusive acquired before claim")
                        allow_claim.set()
                        self.assertTrue(cleanup_started.wait(10))
                        self.assertEqual(core_cut().root,self.root)
                        run=witness["run"]
                        self.assertTrue((run/"workspace").is_dir())
                        self.assertEqual(git_strict(repository,"worktree","list","--porcelain").count("worktree "),2)
                        with self.assertRaises(DeploymentGateHeld), runtime._native_deployment_exclusion():
                            self.fail("exclusive acquired during live held cleanup")
                        if scenario=="session-loss":
                            # Kill only the known disposable fixture backend.
                            # Worker Git/filesystem tail is paused and alive,
                            # so DB session lock alone cannot prove exclusion.
                            with psycopg.connect(DATABASE_URL) as owner:
                                self.assertEqual(owner.execute("SELECT pg_terminate_backend(%s,5000)",
                                    (witness["backend_pid"],)).fetchone(),(True,))
                            with runtime._native_deployment_exclusion():
                                self.assertTrue(run.exists())
                                self.assertFalse(pending.done())
                                self.assertEqual(core_cut().root,self.root)
                                allow_cleanup.set()
                                self.assertEqual(pending.result(timeout=10).status,"released")
                                self.assertFalse(run.exists())
                        elif scenario=="cleanup-error":
                            allow_cleanup.set()
                            with self.assertRaises(WorkspaceError):
                                pending.result(timeout=10)
                            self.assertTrue(run.exists())
                            # The local failure releases the DB session lock
                            # but does not prove a terminal cleanup result.
                            with runtime._native_deployment_exclusion():
                                self.assertEqual(core_cut().root,self.root)
                                self.assertTrue(run.exists())
                        else:
                            allow_cleanup.set()
                            self.assertEqual(pending.result(timeout=10).status,"released")
                            self.assertFalse(run.exists())
                            self.assertEqual(git_strict(repository,"worktree","list","--porcelain").count("worktree "),1)
                            with runtime._native_deployment_exclusion():
                                self.assertEqual(core_cut().root,self.root)
                    finally:
                        allow_claim.set()
                        allow_cleanup.set()

    @unittest.skipUnless(os.name=="posix","POSIX local Git and cleanup")
    def test_normal_terminal_results_cannot_enter_existing_recovery_queue(self):
        """Existing normal finalization is not an orphan/cancel recovery job."""
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from factory.tests.test_execution_persistence_postgres import RecordingSnapshotBroker
        from factory.tests.test_launcher import init_repository,git_strict
        from factory.tests.test_postgres_integration import OPERATOR,WORKER
        from getzilla_factory.models import ExecutionStage
        from getzilla_factory.launcher import WorkspaceJanitor
        from getzilla_factory.recovery import ExecutionRecovery,ExecutionRecoveryCandidate
        from getzilla_factory.service import FactoryService
        from getzilla_factory.workspace import TrustedWorkspaceBroker,WorkspaceHandle,WorkspacePolicy

        runtime=self.fixture.runtime_store()
        for stage in ("completed","failed"):
            with self.subTest(stage=stage), TemporaryDirectory() as directory:
                root=Path(directory).resolve()
                repository=root/"repo"
                head=init_repository(repository)
                task,execution=self.fixture.claim_execution("normal-cleanup-"+stage,
                    capabilities=["notes","structured_output","usage"])
                lease=execution.lease
                handle=WorkspaceHandle(task.task_id,lease.run_id,execution.workspace_handle)
                broker=TrustedWorkspaceBroker()
                janitor=WorkspaceJanitor(root/"runs",broker,repository=repository)
                run=janitor.run_directory(handle)
                run.mkdir(parents=True,mode=0o700)
                git_strict(repository,"worktree","add","-q","--detach",str(run/"workspace"),head)
                broker.register(handle,WorkspacePolicy(("factory",),(),(),()),run/"workspace")
                snapshot=RecordingSnapshotBroker()
                service=FactoryService(runtime,snapshot_broker=snapshot)
                sequence=1
                if stage=="completed":
                    # The normal completed contract requires independently observed
                    # usage. Local synthetic fixture only; no provider request.
                    service.commit_execution_proposal(lease,packet_digest=execution.packet_digest,
                        sequence=1,event_type="usage.reported",actor=WORKER,
                        payload={"provider_call_id":"normal-cleanup-fixture","price_table_digest":"d"*64,
                            "input_tokens":10,"output_tokens":5,"reasoning_tokens":0,
                            "cost_usd_micros":25,"output_bytes":20})
                    service.observe_usage(lease,provider_call_id="normal-cleanup-fixture",
                        price_table_digest="d"*64,cost_usd_micros=25,token_units=15,output_bytes=20,
                        actor=WORKER,idempotency_key=canonical_digest({"usage":lease.run_id}))
                    sequence=2
                service.commit_execution_proposal(lease,packet_digest=execution.packet_digest,
                    sequence=sequence,event_type="run."+stage,
                    payload=({"summary":"fixture completed"} if stage=="completed" else
                        {"failure_class":"validation","diagnostic":"fixture failed"}),actor=WORKER)
                if stage=="completed":
                    for next_stage in (ExecutionStage.RUNNING,ExecutionStage.COLLECTING):
                        service.advance_execution(lease,packet_digest=execution.packet_digest,
                                                  stage=next_stage,actor=WORKER)
                finalization_key=canonical_digest({"fixture":lease.run_id})
                def finalize():
                    return service.finalize_execution(lease,packet_digest=execution.packet_digest,
                        actor=WORKER,idempotency_key=finalization_key)
                result=finalize()
                self.assertEqual(result.terminal_stage,stage)
                # Observe authoritative fixture DB identity; no writes to protected rows.
                self.cursor.execute("""SELECT trim(m.manifest_digest),m.workspace_handle,m.updated_at,
                    m.terminal_at IS NOT NULL,r.released_at IS NOT NULL,a.released_at IS NOT NULL,
                    EXISTS(SELECT 1 FROM factory.workspace_results w WHERE w.run_id=r.run_id),
                    EXISTS(SELECT 1 FROM factory.execution_recovery_jobs j WHERE j.run_id=r.run_id)
                    FROM factory.execution_manifests m JOIN factory.runs r USING(run_id)
                    JOIN factory.capacity_allocations a USING(run_id) WHERE r.run_id=%s""",(lease.run_id,))
                digest,workspace,updated,*facts=self.cursor.fetchone()
                self.conn.commit()
                self.assertEqual(facts,[True,True,True,True,False])
                self.assertTrue(run.exists())
                self.assertEqual(runtime.execution_recovery_candidates(limit=10,cursor=None).candidates,())
                candidate=ExecutionRecoveryCandidate(task.task_id,lease.run_id,digest,workspace,updated)
                self.assertIsNone(runtime.claim_execution_recovery(candidate,OPERATOR))
                # The actual cancellation helper does not qualify a normal terminal result.
                with runtime._transaction() as cursor:
                    cursor.execute("SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; "
                                   "SET LOCAL transaction_timeout='3s'")
                    cursor.execute("SELECT factory.execution_recovery_cancel_task(%s)",(task.task_id,))
                    self.assertEqual(cursor.fetchone(),("no_execution",))
                reconcile=ExecutionRecovery(runtime,janitor,OPERATOR).reconcile(limit=10)
                self.assertEqual(reconcile.candidates,0)
                self.assertTrue(run.exists())
                self.assertEqual(finalize().workspace_result_digest,result.workspace_result_digest)
                self.assertEqual(snapshot.calls,1)
                # Actual local cleanup is possible after a lost in-memory broker, but cannot
                # discover its authority from the queue. This is a manually supplied test handle.
                report={"status":"checks_failed"} if stage=="failed" else {
                    "status":"checks_passed","input_head_sha":head,"result_head_sha":head}
                (run/"result.json").write_text(json.dumps(report),encoding="utf-8")
                restarted=WorkspaceJanitor(root/"runs",TrustedWorkspaceBroker(),repository=repository)
                self.assertEqual(restarted.release(handle,timeout_seconds=15).status,"released")
                self.assertFalse(run.exists())
                self.assertEqual(restarted.release(handle,timeout_seconds=15).status,"already_absent")
                self.assertEqual(git_strict(repository,"worktree","list","--porcelain").count("worktree "),1)
                self.assertEqual(finalize().workspace_result_digest,result.workspace_result_digest)
                self.cursor.execute("SELECT count(*) FROM factory.execution_recovery_jobs WHERE run_id=%s",
                                    (lease.run_id,))
                self.assertEqual(self.cursor.fetchone(),(0,))
                self.conn.commit()

    def test_native_p0_due_recovery_projection_hides_future_and_claimed_work(self):
        """Actual cancelled run creates durable cleanup outside the core idle cut."""
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.tests.test_postgres_integration import OPERATOR, NOW

        task,execution=self.fixture.claim_execution(
            "census-future-cleanup",capabilities=["notes","structured_output"])
        cancelled=self.fixture.service.cancel(task.task_id,reason="fixture cancellation",
            idempotency_key="7"*64,actor=OPERATOR,now=NOW)
        self.assertEqual(cancelled.status.value,"cancelled")
        store=self.fixture.runtime_store()
        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        def core_cut():
            with self.conn.transaction():
                self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self.cursor.execute("SET LOCAL ROLE factory_runtime")
                return observe_database_cut(self.cursor,scope)
        def hidden_status(expected):
            self.cursor.execute("SELECT status FROM factory.execution_recovery_jobs WHERE run_id=%s",
                                (execution.lease.run_id,))
            self.assertEqual(self.cursor.fetchone(),(expected,))
            self.conn.commit()
            self.assertEqual(core_cut().root,self.root)
        hidden_status("pending")
        self.cursor.execute("UPDATE factory.execution_recovery_jobs SET next_claim_at=now()+interval '1 hour' "
                            "WHERE run_id=%s",(execution.lease.run_id,))
        self.conn.commit()
        self.assertEqual(store.execution_recovery_candidates(limit=10,cursor=None).candidates,())
        hidden_status("pending")
        self.cursor.execute("UPDATE factory.execution_recovery_jobs SET next_claim_at=now() "
                            "WHERE run_id=%s",(execution.lease.run_id,))
        self.conn.commit()
        candidate=store.execution_recovery_candidates(limit=10,cursor=None).candidates[0]
        claim=store.claim_execution_recovery(candidate,OPERATOR)
        self.assertIsNotNone(claim)
        hidden_status("claimed")
        self.assertEqual(store.execution_recovery_candidates(limit=10,cursor=None).candidates,())
        # Synthetic failure outcome only: do not execute or assert cleanup.
        store.record_execution_cleanup_failure(claim)
        self.cursor.execute("UPDATE factory.execution_recovery_jobs SET next_claim_at=now()+interval '1 hour' "
                            "WHERE run_id=%s",(execution.lease.run_id,))
        self.conn.commit()
        hidden_status("failed")
        self.assertEqual(store.execution_recovery_candidates(limit=10,cursor=None).candidates,())

    def test_native_p0_existing_audit_report_roles_cannot_observe_complete_effect_census(self):
        import psycopg
        tables=("tasks","runs","capacity_allocations","capacity_counters","execution_manifests",
                "execution_recovery_jobs","execution_recovery_claims","execution_recovery_outcomes",
                "next_model_request_outbox_v1")
        functions=("factory.execution_recovery_candidates(integer,timestamptz,uuid)",
                   "factory.read_combined_metrics_snapshot()",
                   "factory.claim_model_requests_v1(text,integer,integer)")
        with psycopg.connect(DATABASE_URL) as conn:
            def permissions(role):
                with conn.transaction():
                    conn.execute("SET LOCAL ROLE "+role)
                    # Inspect actual migrated privileges; never read restricted rows.
                    table_rights={name:conn.execute(
                        "SELECT has_table_privilege(current_user,%s,'SELECT')",
                        ("factory."+name,)).fetchone()[0] for name in tables}
                    function_rights={name:conn.execute(
                        "SELECT has_function_privilege(current_user,%s,'EXECUTE')",
                        (name,)).fetchone()[0] for name in functions}
                    return table_rights,function_rights
            audit,af=permissions("factory_audit_reader")
            self.assertTrue(audit["tasks"] and audit["runs"])
            self.assertFalse(any(audit[name] for name in tables[2:]))
            self.assertFalse(any(af.values()))
            runtime,rf=permissions("factory_runtime")
            self.assertTrue(all(runtime[name] for name in tables[:4]))
            self.assertTrue(runtime["next_model_request_outbox_v1"])
            self.assertFalse(any(runtime[name] for name in
                ("execution_recovery_jobs","execution_recovery_claims","execution_recovery_outcomes")))
            self.assertTrue(rf[functions[0]] and rf[functions[1]])
            self.assertFalse(rf[functions[2]])
            dispatcher,df=permissions("factory_result_dispatcher")
            self.assertFalse(dispatcher["execution_recovery_jobs"])
            self.assertTrue(df[functions[2]])
            self.assertFalse(df[functions[0]] or df[functions[1]])

    def test_native_p0_unwired_runtime_advisory_namespace_does_not_exclude_api(self):
        """The proposed fixed key is usable but not a gate the mutators honor."""
        import psycopg
        from fastapi.testclient import TestClient
        from factory.tests.test_contracts import valid_intake
        from factory.tests.test_postgres_integration import OPERATOR, WORKER, NOW
        from getzilla_factory.api import Authenticator, create_app

        # Hypothetical versioned two-int namespace (GZPD,1), fixture only.
        # Avoid collisions with existing one-bigint per-intent locks.
        namespace=(0x475A5044,1)
        app=create_app(self.fixture.service,Authenticator({
            "fixture-operator":OPERATOR,"fixture-worker":WORKER}))
        with psycopg.connect(DATABASE_URL) as gate, psycopg.connect(DATABASE_URL) as peer, TestClient(app) as client:
            with gate.transaction():
                gate.execute("SET LOCAL ROLE factory_runtime")
                self.assertEqual(gate.execute("SELECT pg_try_advisory_xact_lock(%s,%s)",namespace).fetchone(),(True,))
                with peer.transaction():
                    peer.execute("SET LOCAL ROLE factory_runtime")
                    self.assertEqual(peer.execute("SELECT pg_try_advisory_xact_lock_shared(%s,%s)",namespace).fetchone(),
                                     (False,))
                payload=valid_intake()
                payload.update(request_id="p0-advisory-race-intake",source_id="p0-advisory-race-source")
                payload["m0_authority"]["observed_at"]=NOW.isoformat()
                accepted=client.post("/v1/tasks",json=payload,headers={
                    "Authorization":"Bearer fixture-operator","Idempotency-Key":payload["request_id"],
                    "X-Correlation-ID":"p0-advisory-race-admission"})
                self.assertEqual(accepted.status_code,201,accepted.text)
                claimed=client.post("/v1/claims",json={"role":"writer",
                    "repositories":[payload["repository_id"]],"lease_seconds":60},headers={
                    "Authorization":"Bearer fixture-worker","Idempotency-Key":"p0-advisory-race-claim",
                    "X-Correlation-ID":"p0-advisory-race-worker"})
                self.assertEqual(claimed.status_code,200,claimed.text)
                self.assertEqual(claimed.json()["grant"]["task_id"],accepted.json()["task"]["task_id"])
                with peer.transaction():
                    peer.execute("SET LOCAL ROLE factory_runtime")
                    self.assertEqual(peer.execute("SELECT pg_try_advisory_xact_lock_shared(%s,%s)",namespace).fetchone(),
                                     (False,))
            with peer.transaction():
                peer.execute("SET LOCAL ROLE factory_runtime")
                self.assertEqual(peer.execute("SELECT pg_try_advisory_xact_lock_shared(%s,%s)",namespace).fetchone(),
                                 (True,))

    @unittest.skipUnless(os.name=="posix","POSIX fixture custody")
    def test_native_p0_local_cut_real_git_root_input_and_postgres(self):
        from hashlib import sha256
        from pathlib import Path
        import json
        import subprocess
        import time
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        from factory.runtime import gf_deploy_next as coordinator
        from factory.runtime.gf_native_p0_verifier import observe_local_p0
        from tests.test_gf_deploy_next import qualification

        real_lstat=Path.lstat
        real_fstat=os.fstat
        def owned(info):
            return SimpleNamespace(**{key:getattr(info,key) for key in
                ("st_ino","st_size","st_mode","st_nlink","st_mtime_ns","st_ctime_ns")},st_uid=0)
        def local_git(repo,*args):
            return subprocess.check_output(["/usr/bin/git","-C",str(repo),*args],
                                           stderr=subprocess.DEVNULL).decode().strip()
        with TemporaryDirectory() as directory:
            base=Path(directory).resolve()
            root=base/"installation"
            inbox=root/"deploy-next"
            inbox.mkdir(parents=True)
            repo=base/"repository"
            repo.mkdir()
            local_git(repo,"init","-b","main")
            local_git(repo,"config","user.email","fixture@example.invalid")
            local_git(repo,"config","user.name","Fixture")
            local_git(repo,"commit","--allow-empty","-m","base")
            previous=local_git(repo,"rev-parse","HEAD")
            local_git(repo,"checkout","-b","review")
            local_git(repo,"commit","--allow-empty","-m","review")
            head=local_git(repo,"rev-parse","HEAD")
            local_git(repo,"checkout","main")
            local_git(repo,"merge","--no-ff","review","-m","merge")
            release=local_git(repo,"rev-parse","HEAD")
            tree=local_git(repo,"rev-parse","HEAD^{tree}")
            old=root/"releases"/previous
            old.mkdir(parents=True)
            (old/"RELEASE_SHA").write_bytes(previous.encode("ascii")+b"\n")
            (root/"current").symlink_to(old)
            bundle=inbox/"release.bundle"
            local_git(repo,"bundle","create",str(bundle),"main")
            source=inbox/("source-"+release+"-fixture")
            subprocess.check_call(["/usr/bin/git","clone","-q","--bare",str(bundle),str(source)])
            bundle_digest=sha256(bundle.read_bytes()).hexdigest()
            data=qualification()
            now=int(time.time())
            data.update(schema_version=2,previous_sha=previous,main_sha=release,tree=tree,
                bundle_sha256=bundle_digest,verified_at=now-1,expires_at=now+120,
                approvals=[dict(pr=77,head_sha=head,merge_sha=release,verdict_id=1234)],
                native_scope=dict(repository=self.repository,root=self.root,intent=self.intent,
                    source_digest=self.key,spec_digest=self.key,target=self.target,revision=0))
            approval=inbox/"qualified.json"
            def write(value):
                approval.write_text(json.dumps(value),encoding="utf-8")
                approval.chmod(0o600)
            write(data)
            def read(path=source):
                with self.conn.transaction():
                    self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    self.cursor.execute("SET LOCAL ROLE factory_runtime")
                    return observe_local_p0(self.cursor,path)
            def simulate_lstat(path,*args,**kwargs):
                info=real_lstat(path,*args,**kwargs)
                return owned(info) if path==root or root in path.parents else info
            # Actual Git/PG/files, only UID=0 simulated on this executor.
            with (patch.object(coordinator,"ROOT",root),patch.object(coordinator,"INBOX",inbox),
                  patch.object(Path,"lstat",simulate_lstat),
                  patch.object(os,"fstat",side_effect=lambda fd:owned(real_fstat(fd)))):
                result=read()
                self.assertEqual((result.release,result.previous_release,result.source_tree,result.bundle_digest),
                                 (release,previous,tree,bundle_digest))
                self.assertEqual(result.qualification_digest,sha256(approval.read_bytes()).hexdigest())
                self.assertEqual(result.database.root,self.root)
                self.assertFalse(hasattr(result,"qualified"))
                with self.assertRaisesRegex(coordinator.DeployRefused,"native_p0_source_invalid"):
                    read(repo)
                wrong={**data,"approvals":[dict(pr=77,head_sha=previous,merge_sha=release,verdict_id=1234)]}
                write(wrong)
                with self.assertRaisesRegex(coordinator.DeployRefused,"native_p0_history_mismatch"):
                    read()
                write(data)
                approval.chmod(0o666)
                with self.assertRaises(coordinator.DeployRefused):
                    read()
                write(data)
                bundle.write_bytes(bundle.read_bytes()+b"changed")
                with self.assertRaisesRegex(coordinator.DeployRefused,"native_p0_bundle_mismatch"):
                    read()
                write({k:v for k,v in {**data,"schema_version":1}.items() if k!="native_scope"})
                with self.assertRaisesRegex(coordinator.DeployRefused,"native_p0_scope_required"):
                    read()

    def test_native_p0_database_cut_refuses_residual_lease_with_terminal_task(self):
        from factory.runtime.gf_native_p0_verifier import observe_database_cut
        from factory.runtime.gf_deploy_next import DeployRefused

        scope=dict(repository=self.repository,root=self.root,intent=self.intent,
            source_digest=self.key,spec_digest=self.key,target=self.target,revision=0)
        run=str(uuid4())
        self.cursor.execute("""INSERT INTO factory.runs
            (run_id,task_id,owner_id,role,packet_digest,fence,state,lease_expires_at,deadline_at)
            VALUES (%s,%s,'fixture-owner','writer',%s,1,'leased',now()+interval '1 minute',now()+interval '1 minute')""",
            (run,self.root,self.key))
        self.conn.commit()

        def refused_idle():
            with self.conn.transaction():
                self.cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self.cursor.execute("SET LOCAL ROLE factory_runtime")
                with self.assertRaisesRegex(DeployRefused,"native_p0_not_idle"):
                    observe_database_cut(self.cursor,scope)

        refused_idle()
        self.cursor.execute("UPDATE factory.runs SET state='completed',released_at=now() WHERE run_id=%s",(run,))
        self.cursor.execute("""INSERT INTO factory.capacity_allocations
            (allocation_id,run_id,task_id,repository_id,role)
            VALUES (%s,%s,%s,%s,'writer')""",(str(uuid4()),run,self.root,self.repository))
        self.conn.commit()
        refused_idle()
        self.cursor.execute("UPDATE factory.capacity_allocations SET released_at=now() WHERE run_id=%s",(run,))
        self.cursor.execute("UPDATE factory.capacity_counters SET active_count=1 WHERE scope_key='global:writer'")
        self.conn.commit()
        refused_idle()

    @unittest.skipUnless(os.name=="posix","POSIX deployment effect file custody")
    def test_native_deploy_effect_exact_real_file_and_database_binding(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        import json
        from factory.runtime import gf_deploy_next as coordinator
        from tests.test_gf_deploy_next import qualification, NOW
        from getzilla_factory import native_deploy_effect as reader

        device_uid = os.getuid()
        real_fstat = os.fstat

        def simulated_custody(fd):
            info = real_fstat(fd)
            # Executor is not root. Preserve every actual file/mutation
            # attribute, simulating only the custody identity in this test.
            fields = ("st_ino","st_size","st_mode","st_nlink","st_mtime_ns","st_ctime_ns")
            return SimpleNamespace(**{key:getattr(info,key) for key in fields},
                                   st_uid=0 if info.st_uid==device_uid else info.st_uid)

        data = qualification()
        data.update(schema_version=2,native_scope=dict(repository=self.repository,root=self.root,
            intent=self.intent,source_digest=self.key,spec_digest=self.key,target=self.target,revision=0))
        q=coordinator.Qualification.decode(json.dumps(data).encode(),now=NOW)
        ops=coordinator.HostOps()
        product_scope=(self.repository,self.root,self.target,())
        with TemporaryDirectory() as directory:
            effects=Path(directory)
            with (patch.object(coordinator,"NATIVE_EFFECTS",effects),
                  patch.object(coordinator,"root_directory"),
                  patch.object(ops,"_native_identity",return_value=("b"*32,"c"*32)),
                  patch.object(ops,"_native_health")):
                ref=ops.publish_native_effect(q,"6"*64)
                wrong=coordinator.Qualification.decode(json.dumps({
                    **data,"native_scope":{**data["native_scope"],"source_digest":"f"*64}}).encode(),now=NOW)
                wrong_ref=ops.publish_native_effect(wrong,"7"*64)
                stale=coordinator.Qualification.decode(json.dumps({
                    **data,"native_scope":{**data["native_scope"],"revision":1}}).encode(),now=NOW)
                stale_ref=ops.publish_native_effect(stale,"8"*64)
            with (patch.object(reader,"_EFFECTS",effects),
                  patch.object(reader.host,"root_directory"),
                  patch.object(reader.os,"fstat",side_effect=simulated_custody)):
                resolve=reader.resolve_deployment_acceptance
                self.assertEqual(self.read(resolve,product_scope,self.root,ref),
                    dict(target="claw",release=SHA,acceptance_ref=ref))
                self.assertIsNone(self.read(resolve,product_scope,self.root,wrong_ref))
                self.assertIsNone(self.read(resolve,product_scope,self.root,stale_ref))
                self.assertIsNone(self.read(resolve,product_scope,str(uuid4()),ref))
                self.assertIsNone(self.read(resolve,product_scope,self.root,"a"*64))
                self.observed=replace(self.observed,worker_invocation="d"*32)
                self.assertIsNone(self.read(resolve,product_scope,self.root,ref))
                self.observed=replace(self.observed,worker_invocation="b"*32)
                file=effects/(ref+".json")
                file.chmod(0o644)
                self.assertIsNone(self.read(resolve,product_scope,self.root,ref))
                file.chmod(0o444)
                hardlink=effects/"linked"
                os.link(file,hardlink)
                self.assertIsNone(self.read(resolve,product_scope,self.root,ref))
                hardlink.unlink()
                self.append("acceptance",SHA,acceptance_ref=ref)
                self.assertIsNone(self.read(resolve,product_scope,self.root,ref))
                # Default target resolver remains incapable of creating
                # acceptance from an effect record until explicitly wired.
                self.assertIsNone(self.read(self.provider,self.root,"acceptance",ref))

    def test_terminal_failure_requires_active_release_and_fresh_host_proof(self):
        from getzilla_factory.gf_target_observation import DeployRefused, TargetFailureObservation

        failure = TargetFailureObservation(SHA, "b" * 32, 5, 123456, 1)
        with (
            patch("getzilla_factory.gf_target_observation.observe_factory_failure", return_value=failure) as probe,
            patch("getzilla_factory.gf_target_observation.recheck_factory_failure", return_value=failure) as recheck,
        ):
            self.assertIsNone(self.read(self.provider.failure_reference,self.root))
            self.append("acceptance",SHA,acceptance_ref="verified-fixture")
            self.assertIsNone(self.read(self.provider.failure_reference,self.root))
            probe.assert_not_called()
            ready=self.read(self.provider.reference,self.root)
            self.append("target_observed",SHA,observation_ref=ready,checks_passed=True)
            ref=self.read(self.provider.failure_reference,self.root)
            self.assertIsNotNone(ref)
            self.assertEqual(self.read(self.provider,self.root,"product_failure",ref),
                dict(target="claw",release=SHA,observation_ref=ref))
            self.assertIsNone(self.read(self.provider,self.root,"target_observed",ref))
            self.assertIsNone(self.read(self.provider,str(uuid4()),"product_failure",ref))
            recheck.return_value=replace(failure,failure_epoch=654321)
            self.assertIsNone(self.read(self.provider,self.root,"product_failure",ref))
            recheck.return_value=failure
            probe.side_effect=DeployRefused("target_failure_unavailable")
            self.assertIsNone(self.read(self.provider,self.root,"product_failure",ref))
            probe.side_effect=None
            self.append("product_failure",SHA,observation_ref=ref)
            self.assertIsNone(self.read(self.provider.failure_reference,self.root))
            self.assertIsNone(self.read(self.provider,self.root,"product_failure",ref))

    def test_terminal_failure_refuses_unpaired_or_foreign_acceptance(self):
        with patch("getzilla_factory.gf_target_observation.observe_factory_failure") as probe:
            self.append("acceptance",SHA,acceptance_ref="verified-fixture")
            ready=self.read(self.provider.reference,self.root)
            self.append("target_observed",SHA,observation_ref=ready,checks_passed=True,command=False)
            self.assertIsNone(self.read(self.provider.failure_reference,self.root))
            self.assertIsNone(self.read(self.provider,self.root,"product_failure","a"*64))
            probe.assert_not_called()

    def test_terminal_failure_refuses_new_pending_and_foreign_host_release(self):
        from getzilla_factory.gf_target_observation import TargetFailureObservation

        failure = TargetFailureObservation(SHA, "b" * 32, 5, 123456, 1)
        with (
            patch("getzilla_factory.gf_target_observation.observe_factory_failure", return_value=failure) as probe,
            patch("getzilla_factory.gf_target_observation.recheck_factory_failure", return_value=failure) as recheck,
        ):
            self.append("acceptance",SHA,acceptance_ref="verified-fixture")
            ready=self.read(self.provider.reference,self.root)
            self.append("target_observed",SHA,observation_ref=ready,checks_passed=True)
            ref=self.read(self.provider.failure_reference,self.root)
            probe.return_value=recheck.return_value=replace(failure,release_sha="f"*40)
            self.assertIsNone(self.read(self.provider,self.root,"product_failure",ref))
            probe.return_value=recheck.return_value=failure
            self.append("acceptance","e"*40,acceptance_ref="second-fixture")
            self.assertIsNone(self.read(self.provider,self.root,"product_failure",ref))
            self.assertIsNone(self.read(self.provider.failure_reference,self.root))

    def test_consumed_acceptance_cannot_be_reused(self):
        self.append("acceptance",SHA,acceptance_ref="verified-fixture")
        ref=self.read(self.provider.reference,self.root)
        self.append("target_observed",SHA,observation_ref=ref,checks_passed=True)
        self.assertIsNone(self.read(self.provider.reference,self.root))
        self.assertIsNone(self.read(self.provider,self.root,"target_observed",ref))

    def test_foreign_acceptance_refused(self):
        self.append("acceptance",SHA,target="foreign-target",acceptance_ref="fixture")
        self.assertIsNone(self.read(self.provider.reference,self.root))

    def test_missing_command_pair_refused(self):
        self.append("acceptance",SHA,acceptance_ref="fixture",command=False)
        self.assertIsNone(self.read(self.provider.reference,self.root))

    def test_older_release_invalid_after_new_acceptance(self):
        self.append("acceptance",SHA,acceptance_ref="first-fixture")
        old=self.read(self.provider.reference,self.root)
        new="e"*40
        self.append("acceptance",new,acceptance_ref="later-fixture")
        self.observed=replace(self.observed,release_sha=new)
        self.assertIsNone(self.read(self.provider,self.root,"target_observed",old))
        self.assertNotEqual(self.read(self.provider.reference,self.root),old)
