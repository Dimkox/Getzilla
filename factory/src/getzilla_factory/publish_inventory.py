"""Explicit, offline diagnostic for local Factory publisher artifacts.

Does not replay publication or establish remote/selector state or deploy idle.
Run as the existing repository operator, never as root or the worker.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
from uuid import UUID

from getzilla_factory.contracts import TaskLimitsV1, canonical_digest, canonical_json
from getzilla_factory.github_intake_context import LINUX_ONLY_BRANCH
from getzilla_factory.launcher import result_ref
from getzilla_factory.packet_client import valid_response_model

_OUTBOX=Path("/var/lib/getzilla-factory-publish/outbox")
_LINUX_OUTBOX=Path("/var/lib/getzilla-factory-publish-linux-only/outbox")
_WORKER_UID=994  # matches existing publisher custody; never change ownership
_MAX_ENTRIES=128
_MAX_BYTES=64*1024*1024
_MAX_NS=10_000_000_000
_MAX_MANIFEST=4096
_MAX_OUTPUT=TaskLimitsV1().max_output_bytes
_FIELDS={"task_id","run_id","base","head","model","max_output_bytes","diff_sha256",
         "issue","event_id","labeled_at","source_digest","spec_digest","files"}


@dataclass(frozen=True)
class Entry:
    run_id: str
    issue: int | None
    journal_stage: str | None
    conditions: tuple[str,...]


@dataclass(frozen=True)
class Inventory:
    entries: tuple[Entry,...]
    outbox_visible: bool
    journal_visible: bool
    fingerprint: str

    @property
    def complete(self):
        return False

    @property
    def idle(self):
        return False


def _identity(info):
    return (info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_size,info.st_nlink,info.st_mtime_ns,info.st_ctime_ns)


def _directory(path,uid,*,private=False):
    try:
        info=path.lstat()
    except FileNotFoundError:
        return None
    if (not path.is_absolute() or path.resolve(strict=True)!=path or info.st_uid!=uid
            or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022
            or (private and stat.S_IMODE(info.st_mode)!=0o700)):
        raise ValueError("untrusted inventory directory")
    return _identity(info)


def _read(path,uid,limit,mode,contents=True):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=uid or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)!=mode or not 1<=before.st_size<=limit):
            raise ValueError("invalid inventory file")
        digest=hashlib.sha256()
        size=0
        chunks=[]
        while chunk:=stream.read(min(65536,limit+1-size)):
            size+=len(chunk)
            if size>limit:
                raise ValueError("inventory file limit")
            digest.update(chunk)
            if contents:
                chunks.append(chunk)
        if size!=before.st_size or _identity(before)!=_identity(os.fstat(stream.fileno())):
            raise ValueError("inventory file changed")
    if _identity(before)!=_identity(path.lstat()):
        raise ValueError("inventory file replaced")
    return b"".join(chunks),digest.hexdigest(),_identity(before)


def _unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):
        raise ValueError("duplicate inventory metadata key")
    return result


def _profile(base_ref):
    if base_ref not in ("main",LINUX_ONLY_BRANCH):
        raise ValueError("unsupported publication base")
    return {} if base_ref=="main" else {"base_ref":base_ref}


def _meta(value,base_ref="main",issue_number=None):
    scope=_profile(base_ref)
    if (type(value) is not dict or set(value)!=_FIELDS|set(scope)
            or any(value[key]!=expected for key,expected in scope.items())
            or (scope and value["issue"]!=issue_number)):
        raise ValueError("unknown manifest shape")
    for key in ("task_id","run_id"):
        if type(value[key]) is not str or str(UUID(value[key]))!=value[key]:
            raise ValueError("invalid manifest identity")
    for key in ("base","head","diff_sha256","source_digest","spec_digest"):
        size=40 if key in {"base","head"} else 64
        if type(value[key]) is not str or not re.fullmatch(r"[0-9a-f]{%d}"%size,value[key]):
            raise ValueError("invalid manifest digest")
    if (any(type(value[key]) is not int or not 1<=value[key]<=2**63-1 for key in ("issue","event_id"))
            or type(value["max_output_bytes"]) is not int or not 0<value["max_output_bytes"]<=_MAX_OUTPUT
            or type(value["model"]) is not str or not valid_response_model(value["model"])
            or type(value["files"]) is not list or not value["files"]
            or not all(type(name) is str and name for name in value["files"])):
        raise ValueError("invalid manifest shape")
    return value


def _entries(path):
    with os.scandir(path) as iterator:
        files=[]
        for entry in iterator:
            if len(files)>=_MAX_ENTRIES:
                raise ValueError("inventory entry limit")
            files.append(Path(entry.path))
    return sorted(files)


def _bundle_matches(folder,bundle,meta,remaining):
    if remaining<=0:
        raise ValueError("inventory probe expired")
    # Header only, never fetch/import or contact a remote repository.
    raw=subprocess.run(["/usr/bin/git","bundle","list-heads",str(bundle)],cwd=folder,
        env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LANG":"C","GIT_CONFIG_NOSYSTEM":"1",
             "GIT_CONFIG_GLOBAL":"/dev/null","GIT_OPTIONAL_LOCKS":"0","GIT_ALLOW_PROTOCOL":"file"},
        stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=min(2,remaining)).stdout
    return raw.decode("ascii").split()==[meta["head"],result_ref(meta["task_id"],meta["run_id"])]


def _scan(outbox,journal,worker_uid,base_ref="main",issue_number=None):
    scope=_profile(base_ref)
    if (scope and (type(issue_number) is not int or not 1<=issue_number<=2**63-1)
            or not scope and issue_number is not None):
        raise ValueError("invalid inventory mission")
    started=time.monotonic_ns()
    operator_uid=os.geteuid()
    outbox_id=_directory(outbox,worker_uid)
    journal_id=_directory(journal,operator_uid,private=True)
    fingerprints=[outbox_id,journal_id]
    if scope:
        fingerprints.append(dict(scope,issue=issue_number))
    exports={}
    journals={}
    bad_bundle=set()
    used=0
    for folder in _entries(outbox) if outbox_id is not None else ():
        if time.monotonic_ns()-started>_MAX_NS or str(UUID(folder.name))!=folder.name:
            raise ValueError("unknown export identity")
        folder_id=_directory(folder,worker_uid)
        if folder_id is None or {path.name for path in _entries(folder)}!={"manifest.json","change.bundle"}:
            raise ValueError("unknown export contents")
        raw,digest,info=_read(folder/"manifest.json",worker_uid,_MAX_MANIFEST,0o644)
        meta=_meta(json.loads(raw,object_pairs_hook=_unique),base_ref,issue_number)
        if meta["run_id"]!=folder.name:
            raise ValueError("export identity mismatch")
        used+=len(raw)
        bundle=folder/"change.bundle"
        _,bundle_hash,bundle_info=_read(bundle,worker_uid,min(4*_MAX_OUTPUT,_MAX_BYTES-used),0o644,False)
        used+=bundle_info[4]
        if not _bundle_matches(folder,bundle,meta,(_MAX_NS-(time.monotonic_ns()-started))/1_000_000_000):
            bad_bundle.add(folder.name)
        exports[folder.name]=meta
        fingerprints.append(("export",folder.name,folder_id,digest,info,bundle_hash,bundle_info))
    for path in _entries(journal) if journal_id is not None else ():
        if time.monotonic_ns()-started>_MAX_NS or path.suffix!=".json" or str(UUID(path.stem))!=path.stem:
            raise ValueError("unknown journal file")
        raw,digest,info=_read(path,operator_uid,2*_MAX_MANIFEST,0o600)
        used+=len(raw)
        item=json.loads(raw,object_pairs_hook=_unique)
        if (type(item) is not dict or set(item)!={"stage","manifest","number"}|set(scope)
                or any(item[key]!=expected for key,expected in scope.items())):
            raise ValueError("unknown journal shape")
        meta=_meta(item["manifest"],base_ref,issue_number)
        stage=item["stage"]
        if meta["run_id"]!=path.stem:
            raise ValueError("journal identity mismatch")
        if stage in {"staging","creating_ref","ref_created","opening_pr"} and item["number"] is None:
            pass
        elif not (stage in {"pr_open","requesting","reviewed"} and type(item["number"]) is int and item["number"]>0):
            raise ValueError("unknown journal stage")
        journals[path.stem]=(meta,stage)
        fingerprints.append(("journal",path.stem,digest,info))
    if (used>_MAX_BYTES or time.monotonic_ns()-started>_MAX_NS
            or _directory(outbox,worker_uid)!=outbox_id or _directory(journal,operator_uid,private=True)!=journal_id):
        raise ValueError("inventory changed or exceeded bounds")
    entries=[]
    for run in sorted(exports.keys()|journals.keys()):
        meta=exports.get(run)
        journal_meta,stage=journals.get(run,(None,None))
        conditions=[]
        if meta is None:
            conditions.append("journal_without_export" if outbox_id is not None else "export_scope_unobserved")
        if journal_meta is None:
            conditions.append("export_without_journal" if journal_id is not None else "journal_scope_unobserved")
        elif stage in {"creating_ref","opening_pr","requesting"}:
            conditions.append("ambiguous_publication")
        elif stage=="reviewed":
            conditions.append("reviewed_unverified_remote")
        else:
            conditions.append("pending_publication")
        if meta is not None and journal_meta is not None and canonical_json(meta)!=canonical_json(journal_meta):
            conditions.append("manifest_mismatch")
        if run in bad_bundle:
            conditions.append("bundle_head_mismatch")
        source=meta or journal_meta
        issue=source["issue"] if not (meta and journal_meta and meta["issue"]!=journal_meta["issue"]) else None
        entries.append(Entry(run,issue,stage,tuple(sorted(conditions))))
    return Inventory(tuple(entries),outbox_id is not None,journal_id is not None,canonical_digest(fingerprints))


def inspect_inventory(outbox: Path,journal: Path,*,worker_uid: int=_WORKER_UID,base_ref: str="main",issue_number: int|None=None):
    """Two bounded full local scans. Missing/invalid scope is never idle."""
    try:
        if type(worker_uid) is not int or worker_uid<0:
            return None
        first=_scan(outbox,journal,worker_uid,base_ref,issue_number)
        return first if _scan(outbox,journal,worker_uid,base_ref,issue_number)==first else None
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,subprocess.SubprocessError):
        return None


def recheck_inventory(outbox: Path,journal: Path,prior: Inventory,*,worker_uid: int=_WORKER_UID,base_ref: str="main",issue_number: int|None=None):
    current=inspect_inventory(outbox,journal,worker_uid=worker_uid,base_ref=base_ref,issue_number=issue_number)
    return current if isinstance(prior,Inventory) and current==prior else None


def main():
    # Read only under the existing operator's permissions, not an elevated role.
    from getzilla_factory.packet_scope import configured_base_ref, configured_issue
    base_ref=configured_base_ref()
    issue_number=configured_issue(base_ref)
    outbox=_LINUX_OUTBOX if _profile(base_ref) else _OUTBOX
    name="gz-publish-linux-only" if _profile(base_ref) else "gz-publish"
    result=None if os.geteuid() in (0,_WORKER_UID) else inspect_inventory(
        outbox,Path.home()/".local/state"/name,base_ref=base_ref,issue_number=issue_number)
    data={"complete":False,"idle":False,"selector_scope":"unobserved","remote_scope":"unobserved"}
    if base_ref!="main":
        data.update(base_ref=base_ref,issue=issue_number)
    if result is None:
        data["status"]="inventory_unavailable"
    else:
        data.update(asdict(result),status="local_inventory_only")
    print(json.dumps(data,sort_keys=True))
    return 2 if result is None else 0


if __name__=="__main__":
    raise SystemExit(main())
