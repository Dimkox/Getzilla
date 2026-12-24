"""Disabled read-only local p0 verifier for independently staged native input.

This module never supplies CI/review evidence or proves a quiescence window,
never produces qualified.json, and is not composed into deployment. A
point-in-time local observation is insufficient to authorize deployment.
"""
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
import time
from uuid import UUID

from factory.runtime import gf_deploy_next as deploy
from getzilla_factory.product_lifecycle import read_product_lifecycle

_SCOPE_FIELDS=frozenset({"repository","root","intent","source_digest","spec_digest","revision","target"})
_TERMINAL=("ready_for_human","needs_human","dead","cancelled","superseded")


@dataclass(frozen=True)
class NativeP0DatabaseCut:
    root: str
    intent: str
    source_digest: str
    spec_digest: str
    revision: int


@dataclass(frozen=True)
class NativeP0LocalObservation:
    qualification_digest: str
    previous_release: str
    release: str
    source_tree: str
    bundle_digest: str
    database: NativeP0DatabaseCut


def _check_scope(scope):
    if (type(scope) is not dict or set(scope)!=_SCOPE_FIELDS
            or (scope["repository"],scope["target"])!=("Dimkox/Getzilla","claw")
            or not all(type(scope[k]) is str and str(UUID(scope[k]))==scope[k]
                       for k in ("root","intent"))
            or not all(deploy.hex_string(scope[k],64) for k in ("source_digest","spec_digest"))
            or type(scope["revision"]) is not int or not 0<=scope["revision"]<=1000):
        raise deploy.DeployRefused("native_p0_scope_invalid")


def observe_database_cut(cursor,scope):
    """Observe a consistent, all-repository DB cut, not a held idle grant."""
    try:
        _check_scope(scope)
    except (ValueError,TypeError,KeyError) as exc:
        raise deploy.DeployRefused("native_p0_scope_invalid") from exc
    cursor.execute("SHOW transaction_isolation")
    if cursor.fetchone()[0] not in ("repeatable read","serializable"):
        raise deploy.DeployRefused("native_p0_snapshot_required")
    cursor.execute("SHOW transaction_read_only")
    if cursor.fetchone()[0]!="on":
        raise deploy.DeployRefused("native_p0_snapshot_required")
    cursor.execute("SELECT current_user")
    if cursor.fetchone()[0]!="factory_runtime":
        raise deploy.DeployRefused("native_p0_runtime_reader_required")
    # Do not infer idle from a repository-filtered or RLS-limited view.
    full_tables=("tasks","runs","capacity_allocations","capacity_counters",
                 "accepted_intents","task_events","command_results")
    cursor.execute("""SELECT c.relname,c.relrowsecurity,c.relkind
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='factory' AND c.relname=ANY(%s)""",(list(full_tables),))
    if {tuple(entry) for entry in cursor}!={(name,False,"r") for name in full_tables}:
        raise deploy.DeployRefused("native_p0_global_visibility_unconfirmed")
    cursor.execute("""SELECT
         NOT EXISTS (SELECT 1 FROM factory.tasks WHERE NOT (state=ANY(%s))),
         NOT EXISTS (SELECT 1 FROM factory.runs WHERE state='leased' OR released_at IS NULL),
         NOT EXISTS (SELECT 1 FROM factory.capacity_allocations WHERE released_at IS NULL),
         NOT EXISTS (SELECT 1 FROM factory.capacity_counters WHERE active_count<>0)""",
        (list(_TERMINAL),))
    if cursor.fetchone()!=(True,True,True,True):
        raise deploy.DeployRefused("native_p0_not_idle")
    cursor.execute("""SELECT i.intent_id,i.source_digest,i.spec_digest,t.state,t.cost_limit_micros
        FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
        AND i.repository_id=t.repository_id WHERE t.task_id=%s AND t.repository_id=%s""",
        (scope["root"],scope["repository"]))
    row=cursor.fetchone()
    if (row is None or (str(row[0]),row[1],row[2],row[3])!=
            (scope["intent"],scope["source_digest"],scope["spec_digest"],"ready_for_human")):
        raise deploy.DeployRefused("native_p0_root_mismatch")
    try:
        lifecycle=read_product_lifecycle(cursor,scope["root"],scope["intent"],scope["target"],
                                         row[4],max_events=1000)
    except ValueError as exc:
        raise deploy.DeployRefused("native_p0_lifecycle_invalid") from exc
    if lifecycle["revision"]!=scope["revision"]:
        raise deploy.DeployRefused("native_p0_revision_mismatch")
    return NativeP0DatabaseCut(scope["root"],scope["intent"],scope["source_digest"],
                               scope["spec_digest"],scope["revision"])


def _read_qualification():
    deploy.root_directory(deploy.ROOT)
    deploy.root_directory(deploy.INBOX)
    path=deploy.INBOX/"qualified.json"
    deploy.root_regular(path)
    fd=os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1
                or info.st_mode & 0o022 or not 1<=info.st_size<=65536):
            raise deploy.DeployRefused("native_p0_custody_invalid")
        raw=stream.read(65537)
        after=os.fstat(stream.fileno())
        if (len(raw)!=info.st_size or
                (after.st_ino,after.st_mode,after.st_uid,after.st_nlink,after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=
                (info.st_ino,info.st_mode,info.st_uid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)):
            raise deploy.DeployRefused("native_p0_custody_invalid")
    q=deploy.Qualification.decode(raw,now=int(time.time()))
    if q.schema_version!=2 or q.native_scope is None:
        raise deploy.DeployRefused("native_p0_scope_required")
    return q,sha256(raw).hexdigest()


def _previous_release(q):
    target=deploy.ROOT/"releases"/q.previous_sha
    for directory in (deploy.ROOT,deploy.ROOT/"releases",target):
        deploy.root_directory(directory)
    link=deploy.ROOT/"current"
    info=link.lstat()
    marker=target/"RELEASE_SHA"
    if (not stat.S_ISLNK(info.st_mode) or info.st_uid!=0 or link.resolve(strict=True)!=target
            or deploy.root_regular(marker).st_size not in (40,41)
            or marker.read_bytes() not in (q.previous_sha.encode("ascii"),q.previous_sha.encode("ascii")+b"\n")):
        raise deploy.DeployRefused("native_p0_previous_release_mismatch")


def _source_facts(source,q):
    # The caller is the future trusted operator, never an API/model worker.
    # Only a pre-existing, verified preflight-style bare clone under the
    # fixed root-owned staging directory can be inspected; no clone/fetch.
    if (not isinstance(source,Path) or source.parent!=deploy.INBOX
            or not source.name.startswith("source-"+q.main_sha+"-")):
        raise deploy.DeployRefused("native_p0_source_invalid")
    deploy.root_directory(source)
    if (deploy.git(source,"rev-parse","--is-bare-repository")!="true"
            or deploy.git(source,"rev-parse","refs/heads/main")!=q.main_sha
            or deploy.git(source,"rev-parse",q.main_sha+"^{tree}")!=q.tree):
        raise deploy.DeployRefused("native_p0_source_mismatch")
    history=deploy.git(source,"rev-list","--first-parent","--reverse","--max-count=65",
                       q.previous_sha+".."+q.main_sha).splitlines()
    if history!=[item["merge_sha"] for item in q.approvals]:
        raise deploy.DeployRefused("native_p0_history_mismatch")
    previous=q.previous_sha
    for approval in q.approvals:
        parents=deploy.git(source,"rev-list","--parents","-n","1",approval["merge_sha"]).split()
        if parents!=[approval["merge_sha"],previous,approval["head_sha"]]:
            raise deploy.DeployRefused("native_p0_history_mismatch")
        previous=approval["merge_sha"]
    if deploy.file_digest(deploy.INBOX/"release.bundle")!=q.bundle_sha256:
        raise deploy.DeployRefused("native_p0_bundle_mismatch")


def observe_local_p0(cursor,source):
    """Read the local portion of an independently staged v2 input only.

    It does not activate or write qualification, does not verify CI/Jira or
    prove gates held, and must never be treated as permission to deploy.
    """
    q,digest=_read_qualification()
    _previous_release(q)
    _source_facts(source,q)
    database=observe_database_cut(cursor,q.native_scope)
    # Detect custody/source drift while the database snapshot was read.
    if _read_qualification()!=(q,digest):
        raise deploy.DeployRefused("native_p0_qualification_changed")
    _previous_release(q)
    _source_facts(source,q)
    return NativeP0LocalObservation(digest,q.previous_sha,q.main_sha,q.tree,q.bundle_sha256,database)
