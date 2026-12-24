"""Disposable PostgreSQL/Git tests for the uninstalled normal-cleanup proposal."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4
import os

from factory.tests.test_execution_persistence_postgres import DATABASE_URL, RecordingSnapshotBroker
from factory.tests.test_postgres_integration import WORKER
from getzilla_factory.models import ExecutionStage
from getzilla_factory.service import FactoryService
from getzilla_factory.store import IntegrityError

PROPOSAL = Path(__file__).resolve().parents[1] / "runtime" / "proposals" / "normal_cleanup.sql"


@unittest.skipUnless(DATABASE_URL, "disposable PG database required")
class NormalCleanupProposalTests(unittest.TestCase):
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
        self.conn = psycopg.connect(DATABASE_URL)
        self.addCleanup(self.conn.close)
        self.addCleanup(self.drop_proposal)
        if PROPOSAL.is_file():
            self.conn.execute(PROPOSAL.read_text(encoding="utf-8"))
            self.conn.commit()

    def drop_proposal(self):
        self.conn.rollback()
        self.conn.execute("DROP TRIGGER IF EXISTS normal_cleanup_proposal_capture ON factory.workspace_results;"
                          "DROP FUNCTION IF EXISTS factory.normal_cleanup_proposal_capture();"
                          "DROP FUNCTION IF EXISTS factory.normal_cleanup_proposal_claim(uuid,char,uuid,integer);"
                          "DROP TABLE IF EXISTS factory.normal_cleanup_proposal")
        self.conn.commit()

    def prepare(self, stage):
        task, execution = self.fixture.claim_execution("normal-obligation-"+stage,
            capabilities=["notes","structured_output","usage"])
        lease = execution.lease
        broker = RecordingSnapshotBroker()
        service = FactoryService(self.fixture.runtime_store(), snapshot_broker=broker)
        sequence = 1
        if stage == "completed":
            service.commit_execution_proposal(lease,packet_digest=execution.packet_digest,sequence=1,
                event_type="usage.reported",actor=WORKER,
                payload={"provider_call_id":"normal-obligation-fixture","price_table_digest":"d"*64,
                    "input_tokens":10,"output_tokens":5,"reasoning_tokens":0,
                    "cost_usd_micros":25,"output_bytes":20})
            service.observe_usage(lease,provider_call_id="normal-obligation-fixture",
                price_table_digest="d"*64,cost_usd_micros=25,token_units=15,output_bytes=20,
                actor=WORKER,idempotency_key="1"*64)
            sequence = 2
        service.commit_execution_proposal(lease,packet_digest=execution.packet_digest,sequence=sequence,
            event_type="run."+stage,actor=WORKER,payload=({"summary":"fixture completed"}
                if stage=="completed" else {"failure_class":"validation","diagnostic":"fixture failed"}))
        if stage=="completed":
            for next_stage in (ExecutionStage.RUNNING, ExecutionStage.COLLECTING):
                service.advance_execution(lease,packet_digest=execution.packet_digest,stage=next_stage,actor=WORKER)
        def finalize():
            return service.finalize_execution(lease,packet_digest=execution.packet_digest,actor=WORKER,
                idempotency_key=("2" if stage=="completed" else "3")*64)
        return task,execution,broker,finalize

    def test_normal_finalize_captures_exact_obligation_and_replay(self):
        for stage in ("completed","failed"):
            with self.subTest(stage=stage):
                task,execution,broker,finalize=self.prepare(stage)
                result=finalize()
                self.assertIsNotNone(self.conn.execute("SELECT to_regclass('factory.normal_cleanup_proposal')").fetchone()[0],
                                     "normal terminal cleanup obligation is missing")
                row=self.conn.execute("""SELECT j.task_id::text,j.run_id::text,j.execution_fence,
                    trim(j.result_digest),j.workspace_handle,trim(j.result_head_sha),trim(j.source_digest),
                    j.created_at<=r.released_at,j.claim_fence,j.claim_token,j.claim_request,
                    trim(i.source_digest),trim(j.manifest_digest),trim(j.packet_digest),
                    j.repository_id,j.intent_id=t.intent_id
                    FROM factory.normal_cleanup_proposal j JOIN factory.runs r USING(run_id)
                    JOIN factory.tasks t ON t.task_id=j.task_id JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
                    WHERE j.run_id=%s""",(execution.lease.run_id,)).fetchone()
                self.assertEqual(row,(task.task_id,execution.lease.run_id,execution.lease.fence,
                    result.workspace_result_digest,execution.workspace_handle,result.exact_head_sha,row[11],
                    True,0,None,None,row[11],result.run_manifest_digest,execution.packet_digest,task.repository_id,True))
                self.assertEqual(finalize().workspace_result_digest,result.workspace_result_digest)
                self.assertEqual(broker.calls,1)
                self.assertEqual(self.conn.execute("SELECT count(*) FROM factory.normal_cleanup_proposal WHERE run_id=%s",
                    (execution.lease.run_id,)).fetchone(),(1,))
                self.assertEqual(self.conn.execute("SELECT count(*) FROM factory.execution_recovery_jobs WHERE run_id=%s",
                    (execution.lease.run_id,)).fetchone(),(0,))
                self.conn.commit()

    def test_capture_failure_rolls_back_canonical_finalize(self):
        _task,execution,_broker,finalize=self.prepare("failed")
        self.assertIsNotNone(self.conn.execute("SELECT to_regclass('factory.normal_cleanup_proposal')").fetchone()[0])
        self.conn.execute("ALTER TABLE factory.normal_cleanup_proposal ADD CONSTRAINT fixture_refusal CHECK(false)")
        self.conn.commit()
        with self.assertRaises(IntegrityError):
            finalize()
        self.assertEqual(self.conn.execute("""SELECT r.released_at,t.current_run_id::text,
            EXISTS(SELECT 1 FROM factory.workspace_results w WHERE w.run_id=r.run_id)
            FROM factory.runs r JOIN factory.tasks t ON t.task_id=r.task_id WHERE r.run_id=%s""",
            (execution.lease.run_id,)).fetchone(),(None,execution.lease.run_id,False))
        self.conn.execute("ALTER TABLE factory.normal_cleanup_proposal DROP CONSTRAINT fixture_refusal")
        self.conn.commit()
        self.assertEqual(finalize().terminal_stage,"failed")

    def test_claim_ungranted_and_owner_probe_is_not_runtime_authority(self):
        import psycopg
        _task,execution,_broker,finalize=self.prepare("failed")
        finalize()
        self.assertIsNotNone(self.conn.execute("SELECT to_regclass('factory.normal_cleanup_proposal')").fetchone()[0])
        run=execution.lease.run_id
        digest=self.conn.execute("SELECT trim(identity_digest) FROM factory.normal_cleanup_proposal WHERE run_id=%s",(run,)).fetchone()[0]
        signature="factory.normal_cleanup_proposal_claim(uuid,char,uuid,integer)"
        self.assertFalse(self.conn.execute("SELECT has_function_privilege('factory_runtime',%s,'EXECUTE')",(signature,)).fetchone()[0])
        self.assertFalse(self.conn.execute("SELECT has_table_privilege('factory_runtime','factory.normal_cleanup_proposal','SELECT')").fetchone()[0])
        self.conn.commit()
        request=str(uuid4())
        # Actual runtime role has no permission to invoke this unused port.
        with psycopg.connect(self.fixture.runtime_url) as runtime:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege), runtime.transaction():
                runtime.execute("SET LOCAL ROLE factory_runtime")
                runtime.execute("SELECT factory.normal_cleanup_proposal_claim(%s,%s,%s,30)", (run,digest,request))
        # Existing disposable database owner can invoke the proposal, but is
        # not the selected runtime principal, and cannot create a claim.
        self.conn.execute("SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; "
                          "SET LOCAL transaction_timeout='3s'")
        for identity in (digest,"0"*64):
            self.assertEqual(self.conn.execute("SELECT factory.normal_cleanup_proposal_claim(%s,%s,%s,30)",
                (run,identity,request)).fetchone(),(None,))
        self.conn.commit()
        with psycopg.connect(DATABASE_URL) as reader:
            self.assertEqual(reader.execute("SELECT claim_fence,claim_token::text FROM factory.normal_cleanup_proposal WHERE run_id=%s",
                (run,)).fetchone(),(0,None))
        self.assertEqual(finalize().terminal_stage,"failed")

    def test_actual_unclaimed_durable_obligation_refuses_readback(self):
        import psycopg
        from factory.runtime.proposals.normal_cleanup_evidence import (
            ReadbackCustody, inspect_claimed_readback, read_durable_claim,
        )
        _task,execution,_broker,finalize=self.prepare("failed")
        result=finalize()
        run=execution.lease.run_id
        # Actual runtime cannot inspect the proposal; no permission changes.
        with psycopg.connect(self.fixture.runtime_url) as runtime, runtime.transaction():
            runtime.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            runtime.execute("SET LOCAL ROLE factory_runtime")
            runtime.execute("SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; SET LOCAL transaction_timeout='3s'")
            self.assertIsNone(read_durable_claim(runtime.cursor(),run))
        with psycopg.connect(DATABASE_URL) as owner:
            self.assertIsNone(read_durable_claim(owner.cursor(),run))  # writable transaction refused
        with psycopg.connect(DATABASE_URL) as owner, owner.transaction():
            owner.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            owner.execute("SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; SET LOCAL transaction_timeout='3s'")
            self.assertIsNone(read_durable_claim(owner.cursor(),run))
            self.assertIsNone(read_durable_claim(owner.cursor(),str(uuid4())))
            self.assertIsNone(inspect_claimed_readback(owner.cursor(),run,"b"*64))
            with TemporaryDirectory() as directory:
                empty=Path(directory).resolve()
                self.assertIsNone(inspect_claimed_readback(owner.cursor(),run,"b"*64,
                    custody=ReadbackCustody(empty,empty,empty,os.geteuid())))
        # Connection loss/reconnect cannot fabricate a missing claim.
        with psycopg.connect(DATABASE_URL) as owner, owner.transaction():
            owner.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            owner.execute("SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; SET LOCAL transaction_timeout='3s'")
            self.assertIsNone(read_durable_claim(owner.cursor(),run))
            self.assertEqual(owner.execute("SELECT claim_fence,claim_token FROM factory.normal_cleanup_proposal WHERE run_id=%s",(run,)).fetchone(),(0,None))
        self.assertEqual(finalize().workspace_result_digest,result.workspace_result_digest)


@unittest.skipUnless(os.name=="posix","local Git fixture")
class CleanupReadbackProposalTests(unittest.TestCase):
    def test_actual_git_postcondition_refuses_unfinished_stale_and_wrong_scope(self):
        from factory.tests.test_launcher import init_repository,git_strict,orphan_commit
        from getzilla_factory.launcher import WorkspaceJanitor,anchor_result
        from getzilla_factory.workspace import TrustedWorkspaceBroker,WorkspaceHandle
        from factory.runtime.proposals.normal_cleanup_observation import observe_local_cleanup
        with TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            repository=root/"repo"
            head=init_repository(repository)
            result=orphan_commit(repository)
            runtime_root=root/"runs"
            runtime_root.mkdir(mode=0o700)
            task,run=str(uuid4()),str(uuid4())
            handle=WorkspaceHandle(task,run,"workspace:"+"a"*64)
            janitor=WorkspaceJanitor(runtime_root,TrustedWorkspaceBroker(),repository=repository)
            run_path=janitor.run_directory(handle)
            run_path.mkdir(mode=0o700)
            git_strict(repository,"worktree","add","-q","--detach",str(run_path/"workspace"),head)
            scope=dict(repository=repository,runtime_root=runtime_root,task_id=task,run_id=run,
                       identity_digest="b"*64,input_head_sha=head,result_head_sha=result)
            anchor_result(repository,task,run,result)
            self.assertIsNone(observe_local_cleanup(**scope))
            # Missing directory does not prove Git registration is gone.
            parked=root/"parked-fixture-worktree"
            run_path.rename(parked)
            self.assertIsNone(observe_local_cleanup(**scope))
            parked.rename(run_path)
            self.assertEqual(janitor.release(handle,timeout_seconds=15).status,"released")
            observed=observe_local_cleanup(**scope)
            self.assertIsNotNone(observed)
            self.assertEqual(observed.identity_digest,"b"*64)
            self.assertEqual(observed.result_head_sha,result)
            quarantine=runtime_root/"quarantine"
            quarantine.mkdir(mode=0o700)
            (quarantine/run_path.name).mkdir(mode=0o700)
            self.assertIsNone(observe_local_cleanup(**scope))
            (quarantine/run_path.name).rmdir()  # empty synthetic test directory only
            self.assertIsNone(observe_local_cleanup(**{**scope,"result_head_sha":"f"*40}))
            self.assertIsNone(observe_local_cleanup(**{**scope,"run_id":str(uuid4())}))
            anchor_result(repository,task,run,head)
            self.assertIsNone(observe_local_cleanup(**scope))


@unittest.skipUnless(os.name=="posix" and Path("/proc/sys/kernel/random/boot_id").is_file(),"Linux process/Git fixture")
class CleanupEvidenceContractTests(unittest.TestCase):
    def test_independent_record_readback_is_factual_and_refuses_stale_process_or_ref(self):
        import hashlib
        import subprocess
        import sys
        import time
        from dataclasses import replace
        from factory.tests.test_launcher import init_repository,git_strict,orphan_commit
        from getzilla_factory.contracts import canonical_json
        from getzilla_factory.launcher import WorkspaceJanitor,anchor_result,result_ref
        from getzilla_factory.workspace import TrustedWorkspaceBroker,WorkspaceHandle
        from factory.runtime.proposals.normal_cleanup_evidence import (
            ClaimBinding, ReadbackCustody, _process_identity, _read_candidate,
        )
        # Claim/supervisor custody modelled for the file-format verifier only.
        # No PG row, capability, runtime grant or claim is fabricated.
        with TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            repository=root/"repo"
            head=init_repository(repository)
            result=orphan_commit(repository)
            runtime=root/"runs"
            runtime.mkdir(mode=0o700)
            custody=root/"supervisor"
            custody.mkdir(mode=0o700)
            records=custody/"records"
            records.mkdir(mode=0o700)
            task,run=str(uuid4()),str(uuid4())
            binding=ClaimBinding(task,run,"Dimkox/Getzilla","a"*64,"b"*64,head,result,1,"c"*64)
            config=ReadbackCustody(custody,repository,runtime,os.geteuid())
            handle=WorkspaceHandle(task,run,"workspace:"+"d"*64)
            janitor=WorkspaceJanitor(runtime,TrustedWorkspaceBroker(),repository=repository)
            local=janitor.run_directory(handle)
            local.mkdir(mode=0o700)
            git_strict(repository,"worktree","add","-q","--detach",str(local/"workspace"),head)
            anchor_result(repository,task,run,result)
            supervisor=subprocess.Popen([sys.executable,"-c","import time; time.sleep(30)"],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                process=_process_identity(supervisor.pid,os.geteuid())
                self.assertIsNotNone(process)
                epoch={"schema":"getzilla.normal-cleanup-supervisor/v1","supervisor_id":"cleanup-supervisor",
                       "epoch":str(uuid4()),**process}
                def write(path,body):
                    # Test-owned records only; fixed read-only descriptor contract.
                    if path.exists():
                        path.chmod(0o600)
                    path.write_bytes(canonical_json(body))
                    path.chmod(0o444)
                write(custody/"epoch.json",epoch)
                def record(**overrides):
                    data={"schema":"getzilla.normal-cleanup-observation/v1","binding":binding.to_dict(),
                          "supervisor":epoch,"observed_monotonic_ns":time.monotonic_ns(),**overrides}
                    reference=hashlib.sha256(canonical_json(data)).hexdigest()
                    write(records/(reference+".json"),data)
                    return reference
                reference=record()
                self.assertIsNone(_read_candidate(config,binding,reference))
                self.assertEqual(janitor.release(handle,timeout_seconds=15).status,"released")
                reference=record()
                facts=_read_candidate(config,binding,reference)
                self.assertIsNotNone(facts)
                self.assertEqual((facts.obligation_identity,facts.claim_fence,facts.supervisor_epoch),
                                 (binding.identity_digest,1,epoch["epoch"]))
                self.assertIsNone(_read_candidate(config,replace(binding,claim_token_digest="e"*64),reference))
                self.assertIsNone(_read_candidate(config,replace(binding,claim_fence=2),reference))
                self.assertIsNone(_read_candidate(config,binding,record(binding={**binding.to_dict(),"claim_fence":True})))
                self.assertIsNone(_read_candidate(config,binding,"f"*64))
                record_path=records/(reference+".json")
                record_path.chmod(0o644)
                self.assertIsNone(_read_candidate(config,binding,reference))
                record_path.chmod(0o444)
                self.assertIsNone(_read_candidate(config,binding,record(observed_monotonic_ns=time.monotonic_ns()-60_000_000_000)))
                self.assertIsNone(_read_candidate(config,binding,record(binding={"checks_passed":True})))
                quarantine=runtime/"quarantine"
                quarantine.mkdir(mode=0o700)
                (quarantine/local.name).mkdir(mode=0o700)
                self.assertIsNone(_read_candidate(config,binding,reference))
                (quarantine/local.name).rmdir()
                # Ref resolves to the same SHA, but a mutable symbolic alias is not this run's direct ref.
                git_strict(repository,"update-ref","refs/heads/fixture-retained",result)
                git_strict(repository,"symbolic-ref",result_ref(task,run),"refs/heads/fixture-retained")
                self.assertIsNone(_read_candidate(config,binding,reference))
                git_strict(repository,"update-ref","--no-deref",result_ref(task,run),result)
                self.assertIsNotNone(_read_candidate(config,binding,reference))
                write(custody/"epoch.json",{**epoch,"epoch":str(uuid4())})
                self.assertIsNone(_read_candidate(config,binding,reference))
                write(custody/"epoch.json",epoch)
                supervisor.terminate()
                supervisor.wait(timeout=5)
                self.assertIsNone(_read_candidate(config,binding,reference))
                supervisor=subprocess.Popen([sys.executable,"-c","import time; time.sleep(30)"],
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                process=_process_identity(supervisor.pid,os.geteuid())
                self.assertIsNotNone(process)
                epoch={**epoch,"epoch":str(uuid4()),**process}
                write(custody/"epoch.json",epoch)
                self.assertIsNone(_read_candidate(config,binding,reference))
                self.assertIsNotNone(_read_candidate(config,binding,record()))
            finally:
                if supervisor.poll() is None:
                    supervisor.terminate()
                    supervisor.wait(timeout=5)
