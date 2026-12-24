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
