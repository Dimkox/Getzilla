"""Prepare one anonymous GitHub checkout before the read-only poll."""
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from .contracts import HEX40
from .github_intake_context import branch_sha, checked_base_ref, LINUX_ONLY_BRANCH
from .packet_scope import configured_base_ref, configured_issue
from .github_transport import GitHubReaderTimeout, read_public

STATE = Path("/var/lib/getzilla-intake-sync")
NATIVE_HANDOFF_STATE = Path("/var/lib/getzilla-native-handoff-sync-linux-only-20261225")
URL = "https://github.com/Dimkox/Getzilla.git"
_CONFIG = ('[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n'
           '[remote "origin"]\n\turl = ' + URL + '\n').encode()
# The stage that refused the checkout. stderr gets one code of this closed list and never data.
CHECKOUT_STAGES = frozenset({"state_rejected", "state_invalid", "busy", "release_mismatch", "main_changed",
                             "clone_unavailable", "trusted_base_unavailable", GitHubReaderTimeout.code})


class _BranchChanged(ValueError):
    """Two verified revisions disagree."""


def state_for(base_ref):
    return STATE if checked_base_ref(base_ref) == "main" else STATE.with_name("getzilla-intake-sync-linux-only-20261225")


def sync_uid():
    import pwd
    account = pwd.getpwnam("getzilla-intake-sync")
    if (account.pw_uid <= 0 or account.pw_uid == pwd.getpwnam("getzilla-factory").pw_uid
            or account.pw_shell != "/usr/sbin/nologin"):
        raise ValueError("invalid checkout account")
    return account.pw_uid


def check_state(state):
    info = state.stat()
    if (info.st_uid != sync_uid() or not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o755 or state.resolve() != state):
        raise ValueError("separate sync state required")
    # Check the effective view before either unit makes a network request.
    try:
        Path("/home/pall").lstat()
    except (FileNotFoundError, PermissionError):
        return
    raise ValueError("home directory is visible")


def _git(root, *args):
    # Only the fixed public fetches and the native ref probe can use the network.
    network = []
    if args[0] in ("fetch", "ls-remote"):
        if args not in (_FETCH, _LINUX_FETCH, _LINUX_PROBE):
            raise ValueError(f"unexpected GitHub {args[0]}")
        network = ["--share-net", "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf",
                   "--ro-bind", "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt"]
    # ls-remote needs no checkout, including its local Git configuration.
    workspace = (["--chdir", "/scratch"] if args == _LINUX_PROBE
                 else ["--bind", str(root), "/clone", "--chdir", "/clone"])
    argv = [
        "/usr/bin/bwrap", "--unshare-all", "--unshare-user", *network, "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
        "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
        "--dev", "/dev", "--tmpfs", "/scratch", "--setenv", "TMPDIR", "/scratch",
        *workspace,
        "--setenv", "HOME", "/nonexistent", "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "GIT_CONFIG_NOSYSTEM", "1", "--setenv", "GIT_CONFIG_GLOBAL", "/dev/null",
        "--setenv", "GIT_TERMINAL_PROMPT", "0", "--setenv", "GIT_ALLOW_PROTOCOL", "https",
        "--", "/usr/bin/git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null",
        "-c", "credential.helper=", "-c", "http.followRedirects=false", "-c", "fetch.fsckObjects=true",
        "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false", *args,
    ]
    output = subprocess.run(argv, env={}, cwd="/", close_fds=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                            timeout=240).stdout.decode("ascii")
    return output.removesuffix("\n") if args == _LINUX_PROBE else output.strip()


def _validate(root):
    # A previous scan must not supply configuration, redirects or an alternate object store.
    if root.resolve() != root or stat.S_IMODE(root.stat().st_mode) != 0o755:
        raise ValueError("unsafe clone")
    pending = [root]
    while pending:
        path = pending.pop()
        info = path.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("unsafe clone owner")
        if stat.S_ISDIR(info.st_mode):
            pending.extend(path.iterdir())
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("unexpected clone entry")
    meta = root / ".git"
    if (not meta.is_dir() or (meta / "config").read_bytes() != _CONFIG
            or any((meta / name).exists() for name in (
                "commondir", "config.worktree", "objects/info/alternates", "objects/info/http-alternates",
                "info/grafts", "shallow", "refs/replace"))):
        raise ValueError("unexpected clone metadata")


_FETCH = ("fetch", "--no-auto-maintenance", "--no-tags", "--no-recurse-submodules",
          "--no-write-fetch-head", URL, "refs/heads/main:refs/remotes/origin/main")
_LINUX_FETCH = _FETCH[:-1] + (f"refs/heads/{LINUX_ONLY_BRANCH}:refs/remotes/origin/{LINUX_ONLY_BRANCH}",)
_LINUX_PROBE = ("ls-remote", "--refs", "--exit-code", URL, "refs/heads/" + LINUX_ONLY_BRANCH)


def _native_update_sha(state):
    """Skip REST only for a clean, unchanged clone under the sync lock."""
    root = state / "clone"
    tip = None
    if os.path.lexists(root):
        _validate(root)
        tip, _, ref = _git(root, *_LINUX_PROBE).partition("\t")
        if not HEX40.fullmatch(tip) or ref != _LINUX_PROBE[-1]:
            raise ValueError("unexpected public Git ref")
        if (root / ".git/HEAD").read_bytes() == (tip + "\n").encode("ascii"):
            remote = "refs/remotes/origin/" + LINUX_ONLY_BRANCH
            if (_git(root, "rev-parse", "--verify", remote + "^{commit}") != tip
                    or _git(root, "status", "--porcelain", "--untracked-files=all", "--ignored")):
                raise ValueError("unclean native checkout")
            return None
    sha = branch_sha(read_public("/repos/Dimkox/Getzilla/git/ref/heads/" + LINUX_ONLY_BRANCH),
                     base_ref=LINUX_ONLY_BRANCH)
    if tip is not None and sha != tip:
        raise _BranchChanged("public branch changed during sync")
    return sha


def _update(root, base, *, base_ref="main"):
    checked_base_ref(base_ref)
    _validate(root)
    remote_ref = "refs/remotes/origin/" + base_ref
    fetch = _FETCH if base_ref == "main" else _LINUX_FETCH
    _git(root, *fetch)
    fetched = _git(root, "rev-parse", "--verify", remote_ref + "^{commit}")
    if not HEX40.fullmatch(fetched):
        raise ValueError("invalid fetched commit")
    if fetched != base:
        raise _BranchChanged("public branch changed during fetch")
    _git(root, "checkout", "--detach", "--no-recurse-submodules", base)
    _validate(root)
    if ((root / ".git/HEAD").read_text() != base + "\n"
            or _git(root, "status", "--porcelain", "--untracked-files=all", "--ignored")):
        raise ValueError("unclean intake checkout")


def prepare(state, base, *, base_ref="main"):
    checked_base_ref(base_ref)
    if not HEX40.fullmatch(base):
        raise ValueError("invalid main")
    root = state / "clone"
    if os.path.lexists(root):
        _update(root, base, base_ref=base_ref)
        return
    with tempfile.TemporaryDirectory(dir=state) as folder:
        stage = Path(folder) / "clone"
        stage.mkdir(mode=0o755)
        _git(stage, "init", "--template=", "-q")
        (stage / ".git/config").write_bytes(_CONFIG)
        (stage / ".git/info").mkdir(exist_ok=True)
        _update(stage, base, base_ref=base_ref)
        stage.rename(root)


def main(*, native_handoffs=False):
    stage = "state_rejected"
    try:
        if native_handoffs:
            # This isolated clone is only read by the native continuation operator.
            # It never enables packet intake or shares its installed-release selector.
            if any(os.environ.get(key) is not None for key in (
                    "FACTORY_PACKET_BASE", "FACTORY_PACKET_BASE_REF", "FACTORY_LINUX_ONLY_ISSUE")):
                raise ValueError("packet scope not allowed for native handoffs")
            base_ref = LINUX_ONLY_BRANCH
            state = NATIVE_HANDOFF_STATE
            allowed_directories = (str(state),)
        else:
            base_ref = configured_base_ref()
            configured_issue(base_ref)
            state = state_for(base_ref)
            dual = str(STATE) + ":" + str(state_for(LINUX_ONLY_BRANCH))
            allowed_directories = (str(state), dual)
        directories = os.environ.get("STATE_DIRECTORY")
        if os.geteuid() != sync_uid() or directories not in allowed_directories:
            raise ValueError("unexpected state directory")
        stage = "state_invalid"
        check_state(state)
        fd = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            stage = "busy"
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if native_handoffs:
                stage = "trusted_base_unavailable"
                sha = _native_update_sha(state)
                if sha is None:
                    return 0
            else:
                stage = "release_mismatch"
                release = Path(sys.prefix).resolve().parent
                sha = (release / "RELEASE_SHA").read_text(encoding="ascii").strip()
                if release.name != sha:
                    raise ValueError("release differs from its stamp")
                stage = "trusted_base_unavailable"
                if branch_sha(read_public("/repos/Dimkox/Getzilla/git/ref/heads/" + base_ref),
                              base_ref=base_ref) != sha:
                    raise _BranchChanged("release differs from public main")
            stage = "clone_unavailable"
            if base_ref == "main":
                prepare(state, sha)
            else:
                prepare(state, sha, base_ref=base_ref)
        finally:
            os.close(fd)
    except Exception as exc:
        if isinstance(exc, GitHubReaderTimeout):
            stage = GitHubReaderTimeout.code
        elif isinstance(exc, _BranchChanged):
            stage = "main_changed"
        print(json.dumps({"error": "checkout_unavailable",
                          "stage": stage if stage in CHECKOUT_STAGES else "unknown"}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--native-handoffs"]):
        sys.exit(2)
    sys.exit(main(native_handoffs=bool(sys.argv[1:])))
