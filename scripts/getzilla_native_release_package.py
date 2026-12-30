"""Private host producer for an exact, previously observed native merge.

The caller owns release authority and provider version absence checks. This
port never publishes; each invocation stages a fresh deterministic artifact
from a private detached local checkout, never running candidate code.
"""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
sys.dont_write_bytecode = True
from tempfile import TemporaryDirectory

# The host entry point is installed trusted code, including when -I is used
# by the bounded child. Never add the detached candidate to sys.path.
_ROOT=Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path[:0]=[str(_ROOT),str(_ROOT/'factory/src')]

from getzilla_factory.github_delivery import DeliveryError
from getzilla_factory.native_delivery_controller import BoundedGitHubRunner
from getzilla_factory.release_dispatch import ReleaseDispatchError, ReleaseIntent

_MAX_ARCHIVE=128*1024*1024
_MAX_TRACKED=512*1024*1024
_MAX_FILES=20_000
_GIT='/usr/bin/git'
_ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8','GIT_CONFIG_GLOBAL':os.devnull,
      'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_SYSTEM':os.devnull,'GIT_CONFIG_COUNT':'0',
      'GIT_GRAFT_FILE':os.devnull,'GIT_NO_REPLACE_OBJECTS':'1','GIT_OPTIONAL_LOCKS':'0',
      'GIT_TERMINAL_PROMPT':'0','GIT_ALLOW_PROTOCOL':'file'}


def _git(root,*args):
    try:
        result=BoundedGitHubRunner().run(argv=(_GIT,'--no-replace-objects','-c','core.hooksPath=/dev/null',
            '-c','core.fsmonitor=false','-C',str(root),*args),cwd=Path('/'),environment=dict(_ENV),
            stdin=b'',timeout_seconds=30,max_output_bytes=1_048_576)
    except (OSError,ValueError,DeliveryError) as exc:
        raise ReleaseDispatchError('native_release_git_unavailable') from exc
    if result.returncode!=0:
        raise ReleaseDispatchError('native_release_git_unavailable')
    return result.stdout


def _directory(path,*,private=False):
    if not isinstance(path,Path) or not path.is_absolute():
        raise ReleaseDispatchError('native_release_directory')
    try:
        info=path.lstat()
        if (path.resolve(strict=True)!=path or not stat.S_ISDIR(info.st_mode)
                or (private and (info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700))):
            raise ReleaseDispatchError('native_release_directory')
    except OSError as exc:
        raise ReleaseDispatchError('native_release_directory') from exc


def _check_source(repository,commit,tree,version):
    if (_git(repository,'cat-file','-t',commit)!=b'commit\n'
            or _git(repository,'rev-parse','--verify',commit+'^{tree}')!=tree.encode()+b'\n'
            or _git(repository,'show',commit+':VERSION') not in (version.encode(),version.encode()+b'\n')):
        raise ReleaseDispatchError('native_release_source_mismatch')
    # Bound checkout allocation before materializing any candidate content.
    raw=_git(repository,'ls-tree','-r','--format=%(objectmode) %(objectsize)',tree)
    rows=raw.splitlines()
    if not 1<=len(rows)<=_MAX_FILES:
        raise ReleaseDispatchError('native_release_source_limit')
    total=0
    for row in rows:
        fields=row.split()
        if len(fields)!=2 or fields[0] not in (b'100644',b'100755') or not fields[1].isdigit():
            raise ReleaseDispatchError('native_release_source_inventory')
        size=int(fields[1])
        total+=size
        if size>_MAX_ARCHIVE or total>_MAX_TRACKED:
            raise ReleaseDispatchError('native_release_source_limit')


def _worker(checkout,output,commit,tree):
    from scripts import package_stack

    # Bound expansion even if compressed output is unusually large. The
    # source checkout inventory is independently bounded by the parent.
    resource.setrlimit(resource.RLIMIT_FSIZE,(_MAX_ARCHIVE,_MAX_ARCHIVE))
    snapshot=package_stack._release_snapshot_from_tracked_head(checkout)
    if (snapshot.head_oid,snapshot.tree_oid)!=(commit,tree):
        raise ReleaseDispatchError('native_release_source_mismatch')
    package_stack.write_release_archive(checkout,output,snapshot)


def _package(checkout,output,commit,tree):
    argv=(sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker',str(checkout),str(output),commit,tree)
    with subprocess.Popen(argv,cwd=Path('/'),env=dict(_ENV),stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True) as process:
        try:
            if process.wait(timeout=180)!=0:
                raise ReleaseDispatchError('native_release_package_failed')
        except subprocess.TimeoutExpired as exc:
            raise ReleaseDispatchError('native_release_package_timeout') from exc
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()


def _read_package(output):
    digest=sha256()
    try:
        with os.fdopen(os.open(output,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),'rb') as stream:
            before=os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid()
                    or before.st_nlink!=1 or not 0<before.st_size<=_MAX_ARCHIVE):
                raise ReleaseDispatchError('native_release_package_custody')
            remaining=before.st_size
            while remaining:
                chunk=stream.read(min(remaining,1024*1024))
                if not chunk:
                    raise ReleaseDispatchError('native_release_package_custody')
                digest.update(chunk)
                remaining-=len(chunk)
            if stream.read(1):
                raise ReleaseDispatchError('native_release_package_custody')
            after=os.fstat(stream.fileno())
            if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(
                    after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                raise ReleaseDispatchError('native_release_package_custody')
            os.fchmod(stream.fileno(),0o400)
            os.fsync(stream.fileno())
        sidecar=output.with_name(output.name+'.sha256')
        with os.fdopen(os.open(sidecar,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),'rb') as stream:
            if stream.read(256)!=f'{digest.hexdigest()}  {output.name}\n'.encode():
                raise ReleaseDispatchError('native_release_package_digest')
        named=output.lstat()
        if (named.st_dev,named.st_ino,named.st_size,stat.S_IMODE(named.st_mode))!=(
                before.st_dev,before.st_ino,before.st_size,0o400):
            raise ReleaseDispatchError('native_release_package_custody')
        return digest.hexdigest(),before.st_size
    except OSError as exc:
        raise ReleaseDispatchError('native_release_package_unavailable') from exc


@contextmanager
def prepare_native_release(repository_root,*,merge_sha,merge_tree,scratch,expected_version):
    """Yield the exact locally-produced (ReleaseIntent, immutable private path)."""
    _directory(repository_root)
    _directory(scratch,private=True)
    if (not all(type(value) is str and re.fullmatch(r'[0-9a-f]{40}',value) for value in (merge_sha,merge_tree))
            or type(expected_version) is not str or len(expected_version)>40
            or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',expected_version) is None):
        raise ReleaseDispatchError('native_release_intent_invalid')
    _check_source(repository_root,merge_sha,merge_tree,expected_version)
    with TemporaryDirectory(prefix='native-release-',dir=scratch) as name:
        root=Path(name)
        checkout=root/'checkout'
        output_dir=root/'artifact'
        output_dir.mkdir(mode=0o700)
        output=output_dir/f'getzilla-v{expected_version}.zip'
        # Shared object storage is read-only here: no hard links to files, no
        # source refs changed, no hooks, no checkout of source's current HEAD.
        _git(root,'clone','--shared','--no-checkout','--no-recurse-submodules','--template=',
             '--',str(repository_root),str(checkout))
        _git(checkout,'checkout','--detach','--force',merge_sha)
        if (_git(checkout,'rev-parse','--verify','HEAD')!=merge_sha.encode()+b'\n'
                or _git(checkout,'branch','--show-current')!=b''
                or _git(checkout,'status','--porcelain','--untracked-files=all')!=b''):
            raise ReleaseDispatchError('native_release_checkout_mismatch')
        _check_source(checkout,merge_sha,merge_tree,expected_version)
        if os.path.lexists(output):
            raise ReleaseDispatchError('native_release_package_exists')
        _package(checkout,output,merge_sha,merge_tree)
        hashed,size=_read_package(output)
        intent=ReleaseIntent(expected_version,merge_sha,merge_tree,output.name,hashed,size)
        yield intent,output


if __name__=='__main__':
    if len(sys.argv)!=6 or sys.argv[1]!='--worker':
        raise SystemExit(2)
    _worker(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],sys.argv[5])
