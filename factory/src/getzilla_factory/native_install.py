"""Stage the native writer client for an offline lab, and prove that a trusted profile runs exactly it.

``stage`` copies ``native_client.py`` of this release to a root-owned file whose name carries its sha256.
``verify PROFILE`` reads the staged bytes and the profile, and refuses any difference between them. Run
``stage`` as root and ``verify`` as the service account that owns the profile.

Neither command writes or selects a profile, grants a file or a check, changes a unit, opens a socket or starts
a process. An operator still supplies the profile. A profile that does not match is refused, never corrected.
"""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

from .launcher import MAX_PROFILE_BYTES, load_worker_profile
from .model_writer import FILES_PLACEHOLDER, MODEL_PROXY_SOCKET_PLACEHOLDER
from .packet_client import PROXY
from .native_client import LOCAL_MODEL, LOCAL_PROXY, valid_native_model
from .packet_install import TOOLS
from .pricing import PriceTableV1
from .settings import read_private_file

CLIENT = "getzilla-native"
CLIENT_VERSION = "1.0.0"
SOURCE = Path(__file__).with_name("native_client.py")
OWNER = 0
MODE = 0o644
MAX_CLIENT_BYTES = 1024 * 1024


def _read(path, code):
    """The bytes and the status of one regular file with one name. The status is of the file that was read."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with open(descriptor, "rb") as stream:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(code)
            raw = stream.read(MAX_CLIENT_BYTES + 1)
    except OSError as exc:
        raise ValueError(code) from exc
    if not raw or len(raw) > MAX_CLIENT_BYTES:
        raise ValueError(code)
    return raw, info


def _source():
    raw, _ = _read(SOURCE, "native_client_source_unavailable")
    digest = hashlib.sha256(raw).hexdigest()
    return raw, digest, TOOLS / f"getzilla-native-{digest}.py"


def _verify_directory(directory):
    """Refuse a directory in which another account could replace the staged file."""
    for path in (directory, *directory.parents):
        try:
            info = path.lstat()
        except OSError as exc:
            raise ValueError("native_client_directory_untrusted") from exc
        root_sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX and path != directory
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, OWNER}
                or (info.st_mode & 0o022 and not root_sticky)):
            raise ValueError("native_client_directory_untrusted")


def verify_client():
    """Return the staged file and its sha256 when it holds exactly the client of this release."""
    expected, digest, tool = _source()
    _verify_directory(tool.parent)
    raw, info = _read(tool, "native_client_not_staged")
    if info.st_uid != OWNER or stat.S_IMODE(info.st_mode) != MODE:
        raise ValueError("native_client_custody_invalid")
    if raw != expected:
        raise ValueError("native_client_bytes_mismatch")
    return tool, digest


def stage_client():
    """Install the client once. An existing file is verified and never replaced."""
    raw, _, tool = _source()
    _verify_directory(tool.parent)
    if not os.path.lexists(tool):
        with tempfile.NamedTemporaryFile(dir=tool.parent) as staged:
            staged.write(raw)
            staged.flush()
            os.fchmod(staged.fileno(), MODE)
            os.fsync(staged.fileno())
            os.link(staged.name, tool)
    return verify_client()


def verify_loaded_binding(loaded):
    """Return the staged client and its sha256 when an already loaded profile runs exactly it, or refuse.

    The caller passes the profile object that it loaded and will use. This function reads no profile file, so
    the verified facts are the facts of that one snapshot.
    """
    tool, digest = verify_client()
    provider = loaded.selection.provider
    trusted = loaded.registry._profiles.get(provider.provider_id)
    roles = () if trusted is None else trusted.allowed_roles
    model = loaded.model
    if (roles != ("writer",) or model is None or (model.client_id, provider.adapter_id) != (CLIENT, CLIENT)
            or {model.client_version, provider.adapter_version, provider.native_version} != {CLIENT_VERSION}):
        raise ValueError("native_client_identity_mismatch")
    if (provider.adapter_digest, provider.native_digest) != (digest, digest):
        raise ValueError("native_client_digest_mismatch")
    if model.client_command != ("/usr/bin/python3", "-IBS", str(tool), MODEL_PROXY_SOCKET_PLACEHOLDER,
                                FILES_PLACEHOLDER):
        raise ValueError("native_client_command_mismatch")
    expected_proxy = LOCAL_PROXY if model.model_id == LOCAL_MODEL else PROXY
    if tuple(map(str, model.sandbox_ro_paths)) != (str(tool),) or str(model.proxy_socket) != expected_proxy:
        raise ValueError("native_client_mount_mismatch")
    if (model.model_id != provider.model_id or not valid_native_model(model.model_id)
            or model.price_table != PriceTableV1(1, 0, 0, 0, 0, 0)):
        raise ValueError("native_client_model_not_free")
    return tool, digest


def verify_binding(profile):
    """Return the staged client and its sha256 when the trusted profile runs exactly it, or refuse."""
    read_private_file(profile, MAX_PROFILE_BYTES, single_link=True)
    return verify_loaded_binding(load_worker_profile(profile))


def main(arguments):
    if arguments == ["stage"]:
        tool, digest = stage_client()
    elif len(arguments) == 2 and arguments[0] == "verify":
        tool, digest = verify_binding(Path(arguments[1]))
    else:
        raise SystemExit("usage: native_install stage | verify PROFILE")
    print(json.dumps({"client": str(tool), "sha256": digest}))


if __name__ == "__main__":
    main(sys.argv[1:])
