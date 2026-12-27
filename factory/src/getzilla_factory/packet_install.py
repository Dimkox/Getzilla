"""Install a worker profile as the service account. Keep the source profile intact.

Without arguments this installs the ordinary packet profile. ``native GRAPH`` writes the :free profile of the
native DAG writer for one task graph. It selects no profile, unit or environment: the operator does that.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from . import execution_contracts, native_client, packet_client, packet_scope
from .launcher import MAX_PROFILE_BYTES, NATIVE_PROFILE_TEMPLATE_DIGEST, load_worker_profile
from .model_writer import FILES_PLACEHOLDER
from .pricing import PriceTableV1
from .settings import read_private_file

TOOLS = Path("/usr/local/libexec")
MAX_GRAPH_BYTES = 1024 * 1024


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
    # The prompt is written first, and its creation refuses a prompt that is not the template: if that
    # fails, the earlier profile is still complete, and a new profile is never left without its prompt.
    _create(prompt_file, packet_scope.TEMPLATE)
    if earlier:
        _replace(destination, raw)
    _create(destination, raw)
    load_worker_profile(destination)


def _native_template():
    """The template of this release, or a refusal when the release binds no node or another template."""
    text = getattr(execution_contracts, "NATIVE_WRITER_TEMPLATE", None)
    if not isinstance(text, str) or hashlib.sha256(text.encode()).hexdigest() != NATIVE_PROFILE_TEMPLATE_DIGEST:
        raise ValueError("native_writer_binding_unavailable")
    return text.encode()


def _native_scope(graph, granted, checks):
    """The exact files and check union of a graph. Both only narrow what the source profile holds."""
    try:
        nodes = json.loads(graph)["tasks"]
        files = sorted({name for node in nodes for name in node["files"]})
        commands = {tuple(node[key]) for node in nodes for key in ('red', 'green')}
        if (not all(execution_contracts.native_unittest_command(cmd) for cmd in commands)
                or not all(execution_contracts.native_red_command(node['red'], node['files']) for node in nodes)):
            raise ValueError('unsupported native verification command')
        packet_client.validate_names(files)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError("native_profile_graph_invalid") from exc
    if any(not any(name == path or name.startswith(path + "/") for path in granted) for name in files):
        raise ValueError("native_profile_files_outside_grant")
    if any(list(command) not in checks for command in commands):
        raise ValueError("native_profile_check_outside_grant")
    return files, [list(command) for command in sorted(commands)]


def _native(data, files, checks, prompt_file):
    data = json.loads(json.dumps(data))
    data["selection"]["capability_policy"]["allowed_paths"] = files
    data["selection"]["prompt_template_digest"] = NATIVE_PROFILE_TEMPLATE_DIGEST
    data.update(prompt_file=str(prompt_file), checks=checks)
    return (json.dumps(data, sort_keys=True) + "\n").encode()


def install_native_profile(source, destination, graph):
    """Derive the native :free profile of one graph from the qualified source profile, or refuse.

    The client, the proxy, the prices and the limits of the source stay as they are. A source with a paid model,
    a price, another role or an open file list is refused, never corrected.
    """
    template = _native_template()
    data = json.loads(read_private_file(source, MAX_PROFILE_BYTES, single_link=True))
    loaded = load_worker_profile(source)
    model, provider = loaded.model, loaded.selection.provider
    if data["allowed_roles"] != ["writer"] or model is None or packet_client.CLIENT in (
            model.client_id, provider.adapter_id):
        raise ValueError("unsupported worker profile")
    if (model.model_id != provider.model_id or not native_client.valid_native_model(model.model_id)
            or model.price_table != PriceTableV1(1, 0, 0, 0, 0, 0)):
        raise ValueError("native_profile_model_not_free")
    if model.model_id == native_client.LOCAL_MODEL and str(model.proxy_socket) != native_client.LOCAL_PROXY:
        raise ValueError("native_profile_local_proxy_required")
    if model.client_command[-1] != FILES_PLACEHOLDER:
        raise ValueError("native_profile_files_marker_required")
    with Path(graph).open("rb") as stream:
        content = stream.read(MAX_GRAPH_BYTES + 1)
    if len(content) > MAX_GRAPH_BYTES:
        raise ValueError("native_profile_graph_invalid")
    files, checks = _native_scope(content, loaded.selection.capability_policy.allowed_paths, data["checks"])
    prompt_file = destination.with_suffix(".prompt")
    raw = _native(data, files, checks, prompt_file)
    if len(raw) > MAX_PROFILE_BYTES:
        raise ValueError("oversized native profile")
    with tempfile.TemporaryDirectory(dir=destination.parent) as stage:
        candidate = Path(stage) / "candidate.json"
        _create(Path(stage) / "candidate.prompt", template)
        _create(candidate, _native(data, files, checks, Path(stage) / "candidate.prompt"))
        load_worker_profile(candidate)
    # An installed profile of another graph is a conflict. The operator removes it with its worker stopped.
    if (destination.exists() or destination.is_symlink()) and read_private_file(
            destination, MAX_PROFILE_BYTES, single_link=True) != raw:
        raise ValueError("conflicting native profile")
    _create(prompt_file, template)
    _create(destination, raw)
    load_worker_profile(destination)


def main(arguments):
    root = Path("/etc/getzilla-factory")
    if not arguments:
        install_profile(root / "worker-profile.json", root / "worker-profile-packet-v2.json")
    elif len(arguments) == 2 and arguments[0] == "native":
        install_native_profile(root / "worker-profile.json", root / "worker-profile-native-v1.json", Path(arguments[1]))
    else:
        raise SystemExit("usage: packet_install [native GRAPH]")


if __name__ == "__main__":
    main(sys.argv[1:])
