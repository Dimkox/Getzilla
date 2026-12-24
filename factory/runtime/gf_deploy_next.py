#!/usr/bin/python3 -I
"""Fixed, offline Factory deployment transaction (GZDEV-400/12416).

Only a root-owned independently qualified input may authorize a transaction.
The caller cannot provide a path, executable, environment, or approval.
"""
import contextlib
import tempfile
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from uuid import UUID


ROOT = Path("/opt/getzilla-factory")
INBOX = ROOT / "deploy-next"
BACKUPS = ROOT / "deploy-next-backups"
NATIVE_EFFECTS = ROOT / "native-deploy-effects"
CLONE = Path("/var/lib/getzilla-factory/repo")
REPORT = Path("/var/lib/getzilla-factory-report/report.json")
SERVER = "getzilla-factory.service"
WORKER = "getzilla-factory-worker.service"
FILES = (
    ROOT / "tool/gf_bootstrap.py",
    Path("/etc/systemd/system/getzilla-factory.service"),
    Path("/etc/systemd/system/getzilla-factory-worker.service"),
    Path("/etc/systemd/system/getzilla-packet.conf"),
    Path("/etc/systemd/system/getzilla-factory.service.d/99-packet-worker.conf"),
    Path("/etc/systemd/system/getzilla-factory-worker.service.d/99-packet-worker.conf"),
    Path("/etc/systemd/system/getzilla-factory-worker.service.d/99-model-boundary.conf"),
    Path("/etc/getzilla-factory/worker-profile-packet-v2.json"),
    Path("/etc/getzilla-factory/worker-profile-packet-v2.prompt"),
)
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ALLOW_PROTOCOL": "file",
       "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}


class DeployRefused(RuntimeError):
    """Fixed failure codes; never print an external exception or secret."""


def closed_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise DeployRefused("qualification_invalid")
    return result


def positive(value):
    return type(value) is int and value > 0


def hex_string(value, length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%d}" % length, value) is not None


@dataclasses.dataclass(frozen=True)
class Qualification:
    schema_version: int
    previous_sha: str
    main_sha: str
    tree: str
    bundle_sha256: str
    deploy_sha256: str
    bootstrap_sha256: str
    constraints_sha256: str
    wheels_sha256: str
    verified_at: int
    expires_at: int
    ci_run: int
    required_checks: dict
    approvals: list
    active_tasks: int
    merge_quiesced: bool
    intake_quiesced: bool
    native_scope: dict | None = None

    @classmethod
    def decode(cls, raw, *, now):
        try:
            if type(raw) is not bytes or len(raw) > 65536:
                raise ValueError()
            d = json.loads(raw, object_pairs_hook=closed_pairs)
            required = {f.name for f in dataclasses.fields(cls)} - {"native_scope"}
            if type(d) is not dict or type(d.get("schema_version")) is not int:
                raise ValueError()
            version = d["schema_version"]
            if version == 1 and set(d) == required:
                pass
            elif version == 2 and set(d) == required | {"native_scope"}:
                scope = d["native_scope"]
                if (type(scope) is not dict or set(scope) != {
                        "repository", "root", "intent", "source_digest", "spec_digest", "revision", "target"}
                        or scope["repository"] != "Dimkox/Getzilla" or scope["target"] != "claw"
                        or not all(type(scope[k]) is str and str(UUID(scope[k])) == scope[k]
                                   for k in ("root", "intent"))
                        or not all(hex_string(scope[k], 64) for k in ("source_digest","spec_digest"))
                        or type(scope["revision"]) is not int or not 0 <= scope["revision"] <= 1000):
                    raise ValueError()
            else:
                raise ValueError()
            if not all(hex_string(d[x], 40) for x in ("previous_sha", "main_sha", "tree")):
                raise ValueError()
            if d["previous_sha"] == d["main_sha"]:
                raise ValueError()
            if not all(hex_string(d[x], 64) for x in ("bundle_sha256", "deploy_sha256",
                       "bootstrap_sha256", "constraints_sha256", "wheels_sha256")):
                raise ValueError()
            if (not all(positive(d[x]) for x in ("verified_at", "expires_at", "ci_run"))
                    or not d["verified_at"] <= now < d["expires_at"]
                    or d["expires_at"] - d["verified_at"] > 300):
                raise ValueError()
            if d["required_checks"] != {"linux": "success", "windows": "success"}:
                raise ValueError()
            if (type(d["active_tasks"]) is not int or d["active_tasks"] != 0
                    or d["merge_quiesced"] is not True or d["intake_quiesced"] is not True):
                raise ValueError()
            reviews = d["approvals"]
            if type(reviews) is not list or not 1 <= len(reviews) <= 64:
                raise ValueError()
            for item in reviews:
                if (type(item) is not dict or set(item) != {"pr", "head_sha", "merge_sha", "verdict_id"}
                        or not positive(item["pr"]) or not positive(item["verdict_id"])
                        or not hex_string(item["head_sha"], 40) or not hex_string(item["merge_sha"], 40)):
                    raise ValueError()
            if (len({x["pr"] for x in reviews}) != len(reviews)
                    or len({x["merge_sha"] for x in reviews}) != len(reviews)
                    or reviews[-1]["merge_sha"] != d["main_sha"]):
                raise ValueError()
            return cls(**d)
        except (ValueError, TypeError, RecursionError, KeyError) as exc:
            raise DeployRefused("qualification_invalid") from exc


def deployment_signals():
    """Install handlers only in the privileged command's main thread."""
    @contextlib.contextmanager
    def scope():
        def interrupted(_signum, _frame):
            raise DeployRefused("deployment_interrupted")
        previous = {}
        try:
            for sig in (getattr(signal, name) for name in ("SIGHUP", "SIGTERM", "SIGINT") if hasattr(signal, name)):
                previous[sig] = signal.signal(sig, interrupted)
            yield
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
    return scope()


@contextlib.contextmanager
def rollback_signals():
    previous = {}
    try:
        for sig in (getattr(signal, name) for name in ("SIGHUP", "SIGTERM", "SIGINT") if hasattr(signal, name)):
            previous[sig] = signal.signal(sig, signal.SIG_IGN)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def deploy(ops, manifest, *, qualification_digest=None):
    """No mutation until p0 is verified; rollback on any partial p1–4 failure."""
    if manifest.native_scope is not None and not hex_string(qualification_digest, 64):
        raise DeployRefused("qualification_invalid")
    try:
        ops.preflight(manifest)
        ops.backup(manifest)
    except BaseException:
        ops.discard_preflight()
        raise
    try:
        ops.release(manifest)
        ops.import_bundle(manifest)
        ops.packet_worker(manifest)
        ops.units(manifest)
        ops.restart(manifest.main_sha)
        ops.verify(manifest.main_sha)
    except BaseException as exc:
        try:
            with rollback_signals():
                ops.rollback(manifest)
                ops.verify(manifest.previous_sha)
        except BaseException:
            raise DeployRefused("rollback_failed") from None
        raise DeployRefused("deployment_rolled_back") from exc
    if manifest.native_scope is not None:
        # p1–4 already verified successfully. A recording fault is not a
        # failed deployment; report a separate uncertain evidence outcome,
        # never roll back an already published effect or auto-retry.
        try:
            return ops.publish_native_effect(manifest, qualification_digest)
        except Exception as exc:
            raise DeployRefused("deployment_effect_unavailable") from exc


def root_regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o022 or path.resolve(strict=True) != path):
        raise DeployRefused("untrusted_input")
    return info


def root_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or path.resolve(strict=True) != path):
        raise DeployRefused("untrusted_input")


def file_digest(path):
    root_regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(argv, *, env=None, timeout=60):
    return subprocess.run(argv, env=ENV if env is None else env, cwd="/", stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                          timeout=timeout).stdout


def git(repo, *args):
    return command(["/usr/bin/git", "-C", str(repo), *args]).decode().strip()


def systemctl(*args):
    return command(["/usr/bin/systemctl", *args], timeout=150)


def properties(unit, *names):
    raw = systemctl("show", unit, "-p", ",".join(names)).decode()
    return dict(line.split("=", 1) for line in raw.splitlines())


def copy_descriptor(source, destination, *, expected_uid=None):
    """No following links, no chown by pathname, no read of special files."""
    with contextlib.ExitStack() as stack:
        parent = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, parent)
        fd = os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size > 2 * 1024 * 1024
                or (expected_uid is not None and before.st_uid != expected_uid)):
            raise DeployRefused("backup_source_invalid")
        out = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        stack.callback(os.close, out)
        with os.fdopen(os.dup(fd), "rb") as reader, os.fdopen(os.dup(out), "wb") as writer:
            data = reader.read(2 * 1024 * 1024 + 1)
            if len(data) != before.st_size:
                raise DeployRefused("backup_source_changed")
            writer.write(data)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise DeployRefused("backup_source_changed")
        os.fchown(out, before.st_uid, before.st_gid)
        os.fchmod(out, stat.S_IMODE(before.st_mode))
        os.fsync(out)
        os.lseek(out, 0, os.SEEK_SET)
        with os.fdopen(os.dup(out), "rb") as reader:
            if reader.read(2 * 1024 * 1024 + 1) != data:
                raise DeployRefused("backup_compare_failed")


def protected_staging_parent(path):
    try:
        root_directory(path.parent)
        return path.parent
    except DeployRefused:
        # The only non-root-owned destination directory is the service profile
        # directory; its parent is root-owned. Stage outside the service's reach.
        root_directory(path.parent.parent)
        return path.parent.parent


class HostOps:
    """Fixed local deployment operations; no network, direct DB, or secret reads."""

    def __init__(self):
        self.source = None
        self.backup_dir = None
        self.restart_started = False

    def preflight(self, q):
        root_directory(ROOT)
        root_directory(INBOX)
        if q.native_scope is not None:
            root_directory(NATIVE_EFFECTS)
        for name, digest in (
            ("release.bundle", q.bundle_sha256), ("gf_deploy.sh", q.deploy_sha256),
            ("gf_bootstrap.py", q.bootstrap_sha256), ("constraints", q.constraints_sha256),
            ("wheels.sha256", q.wheels_sha256),
        ):
            if file_digest(INBOX / name) != digest:
                raise DeployRefused("digest_mismatch")
        root_directory(INBOX / "wheels")
        entries = (INBOX / "wheels.sha256").read_text(encoding="ascii").splitlines()
        seen = set()
        for line in entries:
            match = re.fullmatch(r"([a-f0-9]{64}) [ *](?:wheels/)?([A-Za-z0-9_.+-]+[.]whl)", line)
            if not match or match[2] in seen or file_digest(INBOX / "wheels" / match[2]) != match[1]:
                raise DeployRefused("wheel_manifest_invalid")
            seen.add(match[2])
        if not seen or seen != {p.name for p in (INBOX / "wheels").iterdir()}:
            raise DeployRefused("wheel_manifest_invalid")
        if (ROOT / "current").resolve(strict=True) != ROOT / "releases" / q.previous_sha:
            raise DeployRefused("previous_release_changed")
        if (ROOT / "current/RELEASE_SHA").read_text().strip() != q.previous_sha:
            raise DeployRefused("previous_release_changed")
        self.check_quiet()
        # Clone into a new root-owned directory, never execute a user-owned checkout.
        self.source = Path(tempfile.mkdtemp(prefix="source-" + q.main_sha + "-", dir=INBOX))
        command(["/usr/bin/git", "clone", "--bare", str(INBOX / "release.bundle"), str(self.source)], timeout=120)
        if git(self.source, "rev-parse", "refs/heads/main") != q.main_sha or git(
                self.source, "rev-parse", q.main_sha + "^{tree}") != q.tree:
            raise DeployRefused("source_mismatch")
        if hashlib.sha256(command(["/usr/bin/git", "-C", str(self.source), "show",
                                   q.main_sha + ":factory/runtime/gf_deploy.sh"])).hexdigest() != q.deploy_sha256:
            raise DeployRefused("deploy_script_mismatch")
        expected = [item["merge_sha"] for item in q.approvals]
        history = git(self.source, "rev-list", "--first-parent", "--reverse",
                      q.previous_sha + ".." + q.main_sha).splitlines()
        if history != expected:
            raise DeployRefused("unqualified_history")
        previous = q.previous_sha
        for approval in q.approvals:
            parents = git(self.source, "rev-list", "--parents", "-n", "1", approval["merge_sha"]).split()
            if parents != [approval["merge_sha"], previous, approval["head_sha"]]:
                raise DeployRefused("review_merge_mismatch")
            previous = approval["merge_sha"]
        if time.time() >= q.expires_at:
            raise DeployRefused("qualification_expired")

    def check_quiet(self):
        # Recent report is supplemental; the independent qualification producer owns full
        # active-task visibility and must not issue its root-owned proof for an active batch.
        info = REPORT.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536 or time.time() - info.st_mtime > 330:
            raise DeployRefused("report_stale")
        rows = json.loads(REPORT.read_bytes())
        terminal = {"ready_for_human", "needs_human", "dead", "cancelled", "superseded"}
        if type(rows) is not list or any(type(row) is not dict or row.get("state") not in terminal for row in rows):
            raise DeployRefused("active_tasks_or_unknown")
        if properties("getzilla-factory-intake.service", "ActiveState").get("ActiveState") != "inactive":
            raise DeployRefused("intake_active")

    def backup(self, q):
        self.check_quiet()
        BACKUPS.mkdir(mode=0o700, exist_ok=True)
        root_directory(BACKUPS)
        self.backup_dir = Path(tempfile.mkdtemp(prefix=q.main_sha + "-", dir=BACKUPS))
        for index, path in enumerate(FILES):
            protected_staging_parent(path)
            info = path.parent.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise DeployRefused("backup_source_invalid")
            destination = self.backup_dir / str(index)
            try:
                copy_descriptor(path, destination, expected_uid=info.st_uid)
            except OSError as exc:
                raise DeployRefused("backup_source_invalid") from exc
        (self.backup_dir / "previous").write_text(q.previous_sha + "\n")

    def discard_preflight(self):
        # Both directories are unique names created by this invocation under
        # verified root-owned parents; no live files or prior backups touched.
        for directory in (self.source, self.backup_dir):
            if directory is not None:
                root_directory(directory.parent)
                shutil.rmtree(directory)
        self.source = self.backup_dir = None

    def invoke(self, action, q):
        env = dict(ENV, GF_SOURCE=str(self.source), GF_CONSTRAINTS=str(INBOX / "constraints"),
                   GF_TOOL_DIR=str(INBOX), PIP_FIND_LINKS=str(INBOX / "wheels"))
        command(["/usr/bin/bash", str(INBOX / "gf_deploy.sh"), action, q.main_sha], env=env, timeout=600)

    def release(self, q):
        self.invoke("release", q)
        target = ROOT / "releases" / q.main_sha
        if (ROOT / "current").resolve(strict=True) != target or (target / "RELEASE_SHA").read_text().strip() != q.main_sha:
            raise DeployRefused("release_mismatch")
        command([str(target / "venv/bin/python"), "-m", "pip", "check"], timeout=60)

    def import_bundle(self, q):
        # The installed release root is already traversable by the worker
        # and root-owned/non-writable. Reverify before allocating the private
        # bundle directory so no unprivileged user can replace its top level.
        root_directory(ROOT)

        def worker_git(*args):
            return command(["/usr/sbin/runuser", "-u", "getzilla-factory", "--", "/usr/bin/git",
                            "-C", str(CLONE), *args], timeout=120)
        before = (worker_git("rev-parse", "HEAD"), worker_git("show-ref"))
        # Bundle copy is readable by only the existing worker identity.
        import pwd
        identity = pwd.getpwnam("getzilla-factory")
        with tempfile.TemporaryDirectory(prefix="gf-deploy-next-", dir=ROOT) as work:
            folder = Path(work)
            path = folder / "release.bundle"
            # Copy while the directory is root-only; ownership changes last.
            shutil.copyfile(INBOX / "release.bundle", path)
            path.chmod(0o600)
            os.chown(path, identity.pw_uid, identity.pw_gid)
            os.chown(folder, identity.pw_uid, identity.pw_gid)
            worker_git("bundle", "verify", str(path))
            worker_git("bundle", "unbundle", str(path))
            worker_git("cat-file", "-e", q.main_sha + "^{commit}")
        if (worker_git("rev-parse", "HEAD"), worker_git("show-ref")) != before:
            raise DeployRefused("worker_refs_changed")

    def packet_worker(self, q):
        self.invoke("packet-worker", q)
        selector = Path("/etc/systemd/system/getzilla-packet.conf").read_text()
        if f"FACTORY_PACKET_BASE={q.main_sha}" not in selector.splitlines():
            raise DeployRefused("packet_base_mismatch")

    def units(self, q):
        self.invoke("units", q)
        templates = ROOT / "releases" / q.main_sha / "repository/factory/runtime"
        for unit in (SERVER, WORKER):
            if (templates / (unit + ".in")).read_bytes() != (Path("/etc/systemd/system") / unit).read_bytes():
                raise DeployRefused("unit_mismatch")

    def readiness(self):
        for _ in range(20):
            try:
                status = command(["/usr/sbin/runuser", "-u", "getzilla-factory", "--", "/usr/bin/curl",
                                  "--silent", "--show-error", "--max-time", "3", "--unix-socket",
                                  "/run/getzilla-factory/control.sock", "--output", "/dev/null",
                                  "--write-out", "%{http_code}", "http://localhost/health/ready"])
                if status == b"200":
                    return
            except subprocess.SubprocessError:
                pass
            time.sleep(1)
        raise DeployRefused("server_unready")

    def restart(self, sha):
        self.check_quiet()
        self.restart_started = True
        systemctl("stop", WORKER)
        systemctl("restart", SERVER)
        self.readiness()
        systemctl("start", WORKER)

    def verify(self, sha):
        self.readiness()
        for _ in range(30):
            worker = properties(WORKER, "ActiveState", "SubState", "NRestarts", "StatusText", "InvocationID")
            server = properties(SERVER, "ActiveState", "SubState", "NRestarts")
            invocation = worker.get("InvocationID", "")
            if (worker.get("ActiveState") == server.get("ActiveState") == "active"
                    and worker.get("SubState") == server.get("SubState") == "running"
                    and worker.get("NRestarts") == server.get("NRestarts") == "0"
                    and hex_string(invocation, 32)
                    and worker.get("StatusText") == f"Factory packet v2 {sha} {invocation}"
                    and (ROOT / "current").resolve() == ROOT / "releases" / sha):
                return
            time.sleep(1)
        raise DeployRefused("worker_unready")

    def _native_properties(self, unit, *fields):
        raw = command(["/usr/bin/systemctl","show",unit,"-p",",".join(fields)],timeout=3)
        if len(raw)>4096:
            raise DeployRefused("deployment_effect_changed")
        pairs=[line.split("=",1) for line in raw.decode("ascii").splitlines()]
        result=dict(pairs)
        if set(result)!=set(fields) or len(pairs)!=len(fields):
            raise DeployRefused("deployment_effect_changed")
        return result

    def _native_health(self):
        status=command(["/usr/sbin/runuser","-u","getzilla-factory","--","/usr/bin/curl",
                        "--disable","--silent","--show-error","--max-time","3","--unix-socket",
                        "/run/getzilla-factory/control.sock","--output","/dev/null",
                        "--write-out","%{http_code}","http://localhost/health/ready"],timeout=4)
        if status!=b"200":
            raise DeployRefused("server_unready")

    def _native_identity(self, sha):
        target = ROOT / "releases" / sha
        for directory in (ROOT, ROOT / "releases", target):
            root_directory(directory)
        current = ROOT / "current"
        link = current.lstat()
        if (not stat.S_ISLNK(link.st_mode) or link.st_uid != 0
                or current.resolve(strict=True) != target):
            raise DeployRefused("release_mismatch")
        marker = target / "RELEASE_SHA"
        if root_regular(marker).st_size not in (40,41) or marker.read_bytes() not in (
                sha.encode("ascii"), sha.encode("ascii")+b"\n"):
            raise DeployRefused("release_mismatch")
        worker = self._native_properties(WORKER, "ActiveState", "SubState", "NRestarts", "StatusText", "InvocationID")
        server = self._native_properties(SERVER, "ActiveState", "SubState", "NRestarts", "InvocationID")
        invocations = worker.get("InvocationID"), server.get("InvocationID")
        if (worker.get("ActiveState") != "active" or server.get("ActiveState") != "active"
                or worker.get("SubState") != "running" or server.get("SubState") != "running"
                or worker.get("NRestarts") != "0" or server.get("NRestarts") != "0"
                or not all(hex_string(invocation,32) for invocation in invocations)
                or worker.get("StatusText") != f"Factory packet v2 {sha} {invocations[0]}"):
            raise DeployRefused("worker_unready")
        return invocations

    def publish_native_effect(self, q, qualification_digest):
        # This method is called only by the fixed root command under its
        # deployment lock, after p0–4. Directory provisioning is a separate
        # reviewed operation and never performed by this command.
        root_directory(NATIVE_EFFECTS)
        start = time.monotonic_ns()
        before = self._native_identity(q.main_sha)
        self._native_health()
        after = self._native_identity(q.main_sha)
        if before != after or not 0 <= time.monotonic_ns()-start <= 15_000_000_000:
            raise DeployRefused("deployment_effect_changed")
        value = dict(schema="factory.native-deploy-effect/v1", scope=q.native_scope,
            qualification_digest=qualification_digest, previous_release=q.previous_sha,
            release=q.main_sha, tree=q.tree, bundle_sha256=q.bundle_sha256,
            worker_invocation=after[0], server_invocation=after[1])
        raw = json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        destination = NATIVE_EFFECTS / (digest + ".json")
        # A same-digest file is not overwritten; incomplete or ambiguous I/O
        # is reported as unavailable. Atomic link publishes only a completed
        # file. The reader requires canonical bytes, mode, owner and nlink=1.
        fd, name = tempfile.mkstemp(prefix=".effect-", dir=NATIVE_EFFECTS)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fchmod(stream.fileno(),0o444)
                os.fsync(stream.fileno())
            os.link(name,destination,follow_symlinks=False)
        finally:
            os.unlink(name)
        directory_fd = os.open(NATIVE_EFFECTS,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return digest

    def rollback(self, q):
        # If p4 never started, the previous processes are still running. In
        # particular, do not stop an unexpectedly active worker merely to undo p0–3.
        stop_error = False
        if self.restart_started:
            try:
                systemctl("stop", WORKER)
            except (OSError, subprocess.SubprocessError):
                stop_error = True
        restore_error = False
        for index, path in enumerate(FILES):
            source = self.backup_dir / str(index)
            try:
                staging_parent = protected_staging_parent(path)
                with tempfile.TemporaryDirectory(prefix=".deploy-restore-", dir=staging_parent) as stage:
                    temporary = Path(stage) / "data"
                    copy_descriptor(source, temporary)
                    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.replace(temporary, path.name, dst_dir_fd=parent)
                    finally:
                        os.close(parent)
            except (OSError, DeployRefused):
                restore_error = True
        temporary = ROOT / ".current-deploy-restore"
        temporary.symlink_to(ROOT / "releases" / q.previous_sha)
        os.replace(temporary, ROOT / "current")
        systemctl("daemon-reload")
        if stop_error or restore_error:
            raise DeployRefused("rollback_incomplete")
        if self.restart_started:
            systemctl("restart", SERVER)
            self.readiness()
            systemctl("start", WORKER)


def main():
    if (os.geteuid() != 0 or len(sys.argv) != 1
            or Path(__file__).resolve() != Path("/usr/local/sbin/getzilla-factory-deploy-next")):
        raise DeployRefused("root_fixed_command_required")
    import fcntl
    root_regular(Path(__file__))
    root_directory(ROOT)
    # A root-owned, separately qualified envelope is mandatory. Never accept a JSON
    # manifest from the unprivileged caller or use its environment/credentials.
    with contextlib.ExitStack() as stack:
        fd = os.open(ROOT / "deploy-next.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise DeployRefused("lock_untrusted")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_directory(INBOX)
        approval = INBOX / "qualified.json"
        if root_regular(approval).st_size > 65536:
            raise DeployRefused("qualification_invalid")
        raw = approval.read_bytes()
        q = Qualification.decode(raw, now=int(time.time()))
        with deployment_signals():
            effect_ref = deploy(HostOps(), q, qualification_digest=hashlib.sha256(raw).hexdigest())
        result = {"result": "deployed", "sha": q.main_sha}
        if q.native_scope is not None:
            # Locator only. Native acceptance must read the independently
            # protected canonical record and verify current host/database.
            result["effect_ref"] = effect_ref
        print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except DeployRefused as exc:
        print(json.dumps({"error": str(exc)}))
        raise SystemExit(2)
    except Exception:
        print(json.dumps({"error": "deploy_unavailable"}))
        raise SystemExit(2)
