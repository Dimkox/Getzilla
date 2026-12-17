"""Install the ordinary worker profile as the service account. Keep the prototype intact."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from . import packet_client, packet_scope
from .launcher import MAX_PROFILE_BYTES, load_worker_profile
from .settings import read_private_file

TOOLS = Path("/usr/local/libexec")


def _create(path, raw):
    if path.exists() or path.is_symlink():
        if read_private_file(path, MAX_PROFILE_BYTES, single_link=True) != raw:
            raise ValueError("conflicting packet profile")
        return
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(raw)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)


def _replace(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(raw)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.replace(tmp.name, path)


def _installed(data, digest, prompt_file):
    """The bytes of the packet profile for the packet client with this sha256."""
    data = json.loads(json.dumps(data))
    model = data["model"]
    selection = data["selection"]
    provider = selection["provider"]
    tool = f"{TOOLS}/getzilla-packet-{digest}.py"
    model.update(client_id=packet_client.CLIENT, client_version="1.0.0", sandbox_ro_paths=[tool],
                 client_command=["/usr/bin/python3", "-IBS", tool, "{model_proxy_socket}", "{files}"])
    provider.update(adapter_id=packet_client.CLIENT, adapter_version="1.0.0", adapter_digest=digest,
                    native_version="1.0.0", native_digest=digest)
    # A template cannot grant files. Only a separate approved task can supply them.
    selection["capability_policy"]["allowed_paths"] = []
    selection["prompt_template_digest"] = hashlib.sha256(packet_scope.TEMPLATE).hexdigest()
    data.update(prompt_file=str(prompt_file), checks=[])
    return (json.dumps(data, sort_keys=True) + "\n").encode()


def _earlier(data, digest, destination, previous):
    """True when the installed profile is the form of this source profile for an earlier packet client.

    The tool of that client must still be installed under the name that the profile carries, with the
    sha256 that it names. Any other difference is a conflict.
    """
    try:
        old = json.loads(previous)
        tool = old["model"]["client_command"][2]
        old_digest = old["selection"]["provider"]["adapter_digest"]
        native = old["selection"]["provider"]["native_digest"]
    except (ValueError, KeyError, IndexError, TypeError):
        return False
    if (tool != f"{TOOLS}/getzilla-packet-{old_digest}.py" or not isinstance(old_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", old_digest) or old_digest == digest or native != old_digest):
        return False
    try:
        info = Path(tool).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
        if hashlib.sha256(Path(tool).read_bytes()).hexdigest() != old_digest:
            return False
    except OSError:
        return False
    return _installed(data, old_digest, destination.with_suffix(".prompt")) == previous


def install_profile(source, destination):
    data = json.loads(read_private_file(source, MAX_PROFILE_BYTES, single_link=True))
    model = data["model"]
    selection = data["selection"]
    provider = selection["provider"]
    if (model["model_id"] != packet_client.MODEL or provider["model_id"] != packet_client.MODEL
            or model["proxy_socket"] != packet_client.PROXY or data["allowed_roles"] != ["writer"]
            or data["writer"] is not None or not data["execution_eligible"]):
        raise ValueError("unsupported worker profile")
    digest = hashlib.sha256(Path(packet_client.__file__).read_bytes()).hexdigest()
    prompt_file = destination.with_suffix(".prompt")
    with tempfile.TemporaryDirectory(dir=destination.parent) as stage:
        candidate = Path(stage) / "candidate.json"
        _create(Path(stage) / "candidate.prompt", packet_scope.TEMPLATE)
        _create(candidate, _installed(data, digest, Path(stage) / "candidate.prompt"))
        load_worker_profile(candidate)
    raw = _installed(data, digest, prompt_file)
    if len(raw) > MAX_PROFILE_BYTES:
        raise ValueError("oversized packet profile")
    earlier = False
    if destination.exists() or destination.is_symlink():
        previous = read_private_file(destination, MAX_PROFILE_BYTES, single_link=True)
        if previous != raw:
            # A new release of the packet client replaces its own earlier profile. Nothing else does.
            if not _earlier(data, digest, destination, previous):
                raise ValueError("conflicting packet profile")
            earlier = True
    # Both files are proven before either is written: a conflicting prompt must not stay beside a new profile.
    if ((prompt_file.exists() or prompt_file.is_symlink())
            and read_private_file(prompt_file, MAX_PROFILE_BYTES, single_link=True) != packet_scope.TEMPLATE):
        raise ValueError("conflicting packet profile")
    if earlier:
        _replace(destination, raw)
    _create(prompt_file, packet_scope.TEMPLATE)
    _create(destination, raw)
    load_worker_profile(destination)


if __name__ == "__main__":
    root = Path("/etc/getzilla-factory")
    install_profile(root / "worker-profile.json", root / "worker-profile-packet-v2.json")
