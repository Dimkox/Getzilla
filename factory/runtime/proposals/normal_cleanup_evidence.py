"""Uninstalled normal-cleanup readback contract, not settlement authority.

No existing qualified supervisor port supplies this contract in production.
No code here issues claims, installs permissions, deletes paths, or settles an
obligation. A local candidate readback is not proof of process exclusion.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from uuid import UUID

from getzilla_factory.contracts import canonical_json
from factory.runtime.proposals.normal_cleanup_observation import observe_local_cleanup

_MAX_RECORD = 4096
_MAX_AGE_NS = 30_000_000_000


def _hex(value, size):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % size,value) is not None


def _uuid(value):
    try:
        return type(value) is str and str(UUID(value))==value
    except (ValueError,TypeError):
        return False


@dataclass(frozen=True)
class ClaimBinding:
    task_id: str
    run_id: str
    repository_id: str
    identity_digest: str
    result_digest: str
    input_head_sha: str
    result_head_sha: str
    claim_fence: int
    claim_token_digest: str

    def to_dict(self):
        return asdict(self)

    def valid(self):
        return (_uuid(self.task_id) and _uuid(self.run_id) and type(self.repository_id) is str and 1<=len(self.repository_id)<=128
                and all(_hex(v,64) for v in (self.identity_digest,self.result_digest,self.claim_token_digest))
                and all(_hex(v,40) for v in (self.input_head_sha,self.result_head_sha))
                and type(self.claim_fence) is int and self.claim_fence>0)


def read_durable_claim(cursor,run_id):
    """Existing read-only DB authority only. No raw claim token leaves SQL.

    There is currently no runtime permission to read the proposal. Missing
    authority/claim, expiry, inconsistent binding or writable snapshot refuses.
    DB failures are not readiness evidence; callers must abandon/rollback.
    """
    if not _uuid(run_id):
        return None
    cursor.execute("""SELECT current_setting('transaction_read_only'),current_setting('transaction_isolation'),
        current_setting('statement_timeout')::interval BETWEEN interval '1 millisecond' AND interval '5 seconds',
        current_setting('lock_timeout')::interval BETWEEN interval '1 millisecond' AND interval '500 milliseconds',
        current_setting('transaction_timeout')::interval BETWEEN interval '1 millisecond' AND interval '3 seconds'""")
    readonly,isolation,statement_bound,lock_bound,transaction_bound=cursor.fetchone()
    if readonly!="on" or isolation not in {"repeatable read","serializable"} or not all((statement_bound,lock_bound,transaction_bound)):
        return None
    tables=("normal_cleanup_proposal","runs","capacity_allocations","execution_manifests",
            "workspace_results","tasks","accepted_intents","execution_packets")
    for table in tables:
        cursor.execute("SELECT to_regclass(%s)",(f"factory.{table}",))
        if cursor.fetchone()[0] is None:
            return None
        cursor.execute("SELECT has_table_privilege(current_user,%s,'SELECT')",(f"factory.{table}",))
        if cursor.fetchone()!=(True,):
            return None
    cursor.execute("""SELECT j.task_id::text,j.run_id::text,j.repository_id,
        trim(j.identity_digest),trim(j.result_digest),trim(j.input_head_sha),trim(j.result_head_sha),j.claim_fence,
        encode(sha256(convert_to('getzilla.normal-cleanup.claim/v1','UTF8')||decode('00','hex')||
            convert_to(j.claim_token::text,'UTF8')),'hex')
        FROM factory.normal_cleanup_proposal j JOIN factory.runs r ON r.run_id=j.run_id AND r.task_id=j.task_id
        JOIN factory.capacity_allocations a ON a.run_id=r.run_id AND a.task_id=r.task_id
        JOIN factory.tasks t ON t.task_id=j.task_id AND t.intent_id=j.intent_id AND t.repository_id=j.repository_id
        JOIN factory.accepted_intents i ON i.intent_id=t.intent_id AND i.source_digest=j.source_digest
        JOIN factory.execution_manifests m ON m.run_id=r.run_id AND m.manifest_digest=j.manifest_digest
        JOIN factory.execution_packets p ON p.run_id=r.run_id AND p.packet_digest=j.packet_digest AND p.task_id=j.task_id
        JOIN factory.workspace_results w ON w.run_id=r.run_id AND w.workspace_result_digest=j.result_digest
        WHERE j.run_id=%s AND r.released_at IS NOT NULL AND a.released_at IS NOT NULL
          AND r.fence=j.execution_fence AND r.owner_id=j.execution_owner
          AND m.terminal_at IS NOT NULL AND m.stage=j.terminal_stage AND m.workspace_handle=j.workspace_handle
          AND w.task_packet_digest=j.packet_digest AND w.run_manifest_digest=j.manifest_digest
          AND w.exact_head_sha=j.result_head_sha AND w.terminal_stage=j.terminal_stage
          AND w.workspace_snapshot->>'input_head_sha'=trim(j.input_head_sha)
          AND w.workspace_snapshot->>'workspace_handle'=j.workspace_handle
          AND j.claim_fence>0 AND j.claim_token IS NOT NULL AND j.claim_principal IS NOT NULL
          AND j.claim_request IS NOT NULL AND j.claim_expires_at>clock_timestamp()""",(run_id,))
    row=cursor.fetchone()
    if row is None:
        return None
    binding=ClaimBinding(*row)
    return binding if binding.valid() else None


@dataclass(frozen=True)
class ReadbackCustody:
    """Experimental injected fixed custody, never supplied by a request.

    No production constructor is composed; fixture uses its own UID and paths.
    A future independent supervisor must own the record directory and attest the
    process lifetime/held-fence authority outside this read-only probe.
    """
    directory: Path
    repository: Path
    runtime_root: Path
    supervisor_uid: int


@dataclass(frozen=True)
class LocalEffectReadback:
    obligation_identity: str
    claim_fence: int
    supervisor_epoch: str
    record_digest: str
    result_head_sha: str
    retained_ref: str


def _directory_identity(path,uid):
    info=path.lstat()
    if (not path.is_absolute() or path.resolve(strict=True)!=path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=uid or info.st_mode & 0o022):
        raise ValueError("untrusted supervisor directory")
    return info.st_dev,info.st_ino,info.st_uid,info.st_mode


def _owned_json(path,uid):
    before=_directory_identity(path.parent,uid)
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(directory)
        if (info.st_dev,info.st_ino,info.st_uid,info.st_mode)!=before:
            raise ValueError("supervisor custody changed")
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        with os.fdopen(fd,"rb") as stream:
            info=os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1
                    or stat.S_IMODE(info.st_mode)!=0o444 or not 1<=info.st_size<=_MAX_RECORD):
                raise ValueError("untrusted supervisor record")
            raw=stream.read(_MAX_RECORD+1)
            after=os.fstat(stream.fileno())
            if (len(raw)!=info.st_size or (after.st_ino,after.st_size,after.st_mode,after.st_uid,
                    after.st_nlink,after.st_mtime_ns,after.st_ctime_ns)!=(info.st_ino,info.st_size,
                    info.st_mode,info.st_uid,info.st_nlink,info.st_mtime_ns,info.st_ctime_ns)):
                raise ValueError("supervisor record changed")
    finally:
        os.close(directory)
    if _directory_identity(path.parent,uid)!=before:
        raise ValueError("supervisor custody changed")
    data=json.loads(raw)
    if type(data) is not dict or canonical_json(data)!=raw:
        raise ValueError("noncanonical supervisor record")
    return data,hashlib.sha256(raw).hexdigest()


def _process_identity(pid,uid):
    """Read actual boot/PID/start identity; liveness is not held authority."""
    try:
        if type(pid) is not int or not 1<=pid<2**31 or type(uid) is not int or uid<0:
            return None
        proc=Path("/proc")/str(pid)
        if proc.stat().st_uid!=uid:
            return None
        boot=Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        status=(proc/"status").read_text(encoding="ascii").splitlines()
        found=[line.split()[1:] for line in status if line.startswith("Uid:")]
        if len(found)!=1 or found[0]!=[str(uid)]*4 or not _uuid(boot):
            return None
        fields=(proc/"stat").read_text(encoding="ascii").rsplit(")",1)[1].split()
        start=int(fields[19])
        if fields[0] in {"Z","X","x"} or start<=0:
            return None
        return {"pid":pid,"boot_id":boot,"start_ticks":start,"uid":uid}
    except (OSError,ValueError,IndexError,UnicodeError):
        return None


def _read_candidate(custody,binding,reference):
    """Check isolated record-format/actual Git facts, never authorize settlement."""
    if not isinstance(custody,ReadbackCustody) or not isinstance(binding,ClaimBinding) or not binding.valid() or binding.repository_id!="Dimkox/Getzilla" or not _hex(reference,64):
        return None
    try:
        if type(custody.supervisor_uid) is not int or custody.supervisor_uid<0:
            return None
        root_identity=_directory_identity(custody.directory,custody.supervisor_uid)
        epoch_path=custody.directory/"epoch.json"
        effect_path=custody.directory/"records"/(reference+".json")
        epoch,epoch_digest=_owned_json(epoch_path,custody.supervisor_uid)
        if (set(epoch)!={"schema","supervisor_id","epoch","pid","boot_id","start_ticks","uid"}
                or epoch["schema"]!="getzilla.normal-cleanup-supervisor/v1"
                or epoch["supervisor_id"]!="cleanup-supervisor" or not _uuid(epoch["epoch"])
                or not all(type(epoch[key]) is int for key in ("pid","start_ticks","uid"))):
            return None
        expected={key:epoch[key] for key in ("pid","boot_id","start_ticks","uid")}
        if _process_identity(epoch["pid"],custody.supervisor_uid)!=expected:
            return None
        effect,digest=_owned_json(effect_path,custody.supervisor_uid)
        if (digest!=reference or set(effect)!={"schema","binding","supervisor","observed_monotonic_ns"}
                or effect["schema"]!="getzilla.normal-cleanup-observation/v1"
                or canonical_json(effect["binding"])!=canonical_json(binding.to_dict())
                or canonical_json(effect["supervisor"])!=canonical_json(epoch)
                or type(effect["observed_monotonic_ns"]) is not int
                or not 0<=time.monotonic_ns()-effect["observed_monotonic_ns"]<=_MAX_AGE_NS):
            return None
        facts=observe_local_cleanup(repository=custody.repository,runtime_root=custody.runtime_root,
            task_id=binding.task_id,run_id=binding.run_id,identity_digest=binding.identity_digest,
            input_head_sha=binding.input_head_sha,result_head_sha=binding.result_head_sha)
        if (facts is None or _process_identity(epoch["pid"],custody.supervisor_uid)!=expected
                or _owned_json(epoch_path,custody.supervisor_uid)!=(epoch,epoch_digest)
                or _owned_json(effect_path,custody.supervisor_uid)!=(effect,digest)
                or _directory_identity(custody.directory,custody.supervisor_uid)!=root_identity
                or not 0<=time.monotonic_ns()-effect["observed_monotonic_ns"]<=_MAX_AGE_NS):
            return None
        return LocalEffectReadback(binding.identity_digest,binding.claim_fence,epoch["epoch"],reference,
                                   facts.result_head_sha,facts.retained_ref)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        return None


def inspect_claimed_readback(cursor,run_id,reference,*,custody=None):
    """Read-only composition. Missing independently composed custody refuses.

    Even a matching local record does not authorize settlement or deployment.
    No production caller exists. DB snapshot and actual supervisor must be
    independently fenced and freshly rechecked before a future settlement.
    """
    if custody is None:
        return None
    binding=read_durable_claim(cursor,run_id)
    if binding is None:
        return None
    facts=_read_candidate(custody,binding,reference)
    if facts is None or read_durable_claim(cursor,run_id)!=binding:
        return None
    return facts
