"""Install the ordinary worker profile as the service account. Keep the prototype intact."""

import hashlib
import json
import os
from pathlib import Path
import tempfile

from . import packet_client, packet_scope
from .launcher import MAX_PROFILE_BYTES, load_worker_profile
from .settings import read_private_file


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
    tool = f"/usr/local/libexec/getzilla-packet-{digest}.py"
    model.update(client_id=packet_client.CLIENT, client_version="1.0.0", sandbox_ro_paths=[tool],
                 client_command=["/usr/bin/python3", "-IBS", tool, "{model_proxy_socket}", "{files}"])
    provider.update(adapter_id=packet_client.CLIENT, adapter_version="1.0.0", adapter_digest=digest,
                    native_version="1.0.0", native_digest=digest)
    # A template cannot grant files. Only a separate approved task can supply them.
    selection["capability_policy"]["allowed_paths"] = []
    prompt = packet_scope.PROMPT
    selection["prompt_template_digest"] = hashlib.sha256(prompt).hexdigest()
    prompt_file = destination.with_suffix(".prompt")
    data.update(prompt_file=str(prompt_file), checks=[
        ["/usr/bin/env", "PYTHONPATH=factory/src", "/usr/bin/python3", "-B", "-m", "unittest",
         "factory.tests.test_landing_renderer"]])
    with tempfile.TemporaryDirectory(dir=destination.parent) as stage:
        candidate = Path(stage) / "candidate.json"
        trial_prompt = Path(stage) / "candidate.prompt"
        _create(trial_prompt, prompt)
        _create(candidate, json.dumps(dict(data, prompt_file=str(trial_prompt))).encode())
        load_worker_profile(candidate)
    raw = (json.dumps(data, sort_keys=True) + "\n").encode()
    if len(raw) > MAX_PROFILE_BYTES:
        raise ValueError("oversized packet profile")
    if destination.exists() or destination.is_symlink():
        if read_private_file(destination, MAX_PROFILE_BYTES, single_link=True) != raw:
            raise ValueError("conflicting packet profile")
    _create(prompt_file, prompt)
    _create(destination, raw)
    load_worker_profile(destination)


if __name__ == "__main__":
    root = Path("/etc/getzilla-factory")
    install_profile(root / "worker-profile.json", root / "worker-profile-packet-v1.json")
