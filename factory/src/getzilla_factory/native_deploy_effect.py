"""Read a fixed root-owned deployment effect; never grant or write acceptance.

Activation is deliberately external to this module. Only the reviewed fixed
coordinator produces these records after an independently qualified v2 input.
"""
from hashlib import sha256
import json
import os
import stat
from uuid import UUID

from .contracts import HEX40, HEX64, canonical_json
from . import gf_target_observation as host
from .product_lifecycle import read_product_lifecycle

_EFFECTS = host.ROOT / "native-deploy-effects"
_MAX_BYTES = 4096


def _read_effect(reference):
    if not isinstance(reference,str) or not HEX64.fullmatch(reference):
        return None
    host.root_directory(_EFFECTS.parent)
    host.root_directory(_EFFECTS)
    directory = os.open(_EFFECTS,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return None
        fd = os.open(reference+".json",os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,dir_fd=directory)
        with os.fdopen(fd,"rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o444 or not 1 <= info.st_size <= _MAX_BYTES):
                return None
            raw=stream.read(_MAX_BYTES+1)
            # Reading may update access time. All other identity and
            # mutation-relevant attributes must still be identical.
            after=os.fstat(stream.fileno())
            if (len(raw)!=info.st_size or
                    (after.st_ino,after.st_size,after.st_mode,after.st_uid,after.st_nlink,
                     after.st_mtime_ns,after.st_ctime_ns) !=
                    (info.st_ino,info.st_size,info.st_mode,info.st_uid,info.st_nlink,
                     info.st_mtime_ns,info.st_ctime_ns)):
                return None
    finally:
        os.close(directory)
    if sha256(raw).hexdigest()!=reference:
        return None
    data=json.loads(raw)
    if type(data) is not dict or canonical_json(data)!=raw or set(data)!={
            "schema","scope","qualification_digest","previous_release","release","tree","bundle_sha256",
            "worker_invocation","server_invocation"} or data["schema"]!="factory.native-deploy-effect/v1":
        return None
    if (not all(isinstance(data[k],str) and HEX64.fullmatch(data[k])
                for k in ("qualification_digest","bundle_sha256"))
            or not all(isinstance(data[k],str) and HEX40.fullmatch(data[k])
                       for k in ("previous_release","release","tree"))
            or data["previous_release"]==data["release"]
            or not all(host.hex_string(data[k],32) for k in ("worker_invocation","server_invocation"))):
        return None
    return data


def resolve_deployment_acceptance(cursor, product_scope, root, reference):
    """Return the existing acceptance evidence shape only from actual readback.

    Must be called under the existing store transaction, root lease, and exact
    native grant. This helper cannot mint the grant or record a transition.
    """
    try:
        repository, scoped_root, target, _ = product_scope
        if (repository,target)!=("Dimkox/Getzilla","claw") or root!=scoped_root or str(UUID(root))!=root:
            return None
        effect=_read_effect(reference)
        if effect is None:
            return None
        scope=effect["scope"]
        if (type(scope) is not dict or set(scope)!={
                "repository","root","intent","source_digest","spec_digest","revision","target"}
                or (scope["repository"],scope["root"],scope["target"])!=(repository,root,target)
                or str(UUID(scope["intent"]))!=scope["intent"]
                or not all(isinstance(scope[k],str) and HEX64.fullmatch(scope[k])
                           for k in ("source_digest","spec_digest"))
                or type(scope["revision"]) is not int or not 0 <= scope["revision"] <= 1000):
            return None
        cursor.execute("""SELECT i.intent_id,i.source_digest,i.spec_digest,t.cost_limit_micros
            FROM factory.tasks t JOIN factory.accepted_intents i ON i.intent_id=t.intent_id
            AND i.repository_id=t.repository_id WHERE t.task_id=%s AND t.repository_id=%s""",
            (root,repository))
        row=cursor.fetchone()
        if row is None or (str(row[0]),row[1],row[2])!=(scope["intent"],scope["source_digest"],scope["spec_digest"]):
            return None
        lifecycle=read_product_lifecycle(cursor,root,str(row[0]),target,row[3],max_events=1000)
        if lifecycle["revision"]!=scope["revision"]:
            return None
        first=host.observe_factory_target(effect["release"])
        current=host.recheck_factory_target(first)
        for observation in (first,current):
            if (not isinstance(observation,host.TargetObservation) or
                    (observation.release_sha,observation.worker_invocation,observation.server_invocation)!=
                    (effect["release"],effect["worker_invocation"],effect["server_invocation"])):
                return None
        if _read_effect(reference)!=effect:
            return None
        return dict(target=target,release=effect["release"],acceptance_ref=reference)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,host.DeployRefused):
        return None
