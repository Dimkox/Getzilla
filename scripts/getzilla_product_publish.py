"""Repository entrypoint that publishes a product intent as a claimable Factory graph.

It supplies the operations of the current native task to the Factory command. The Factory package
does not import the governance package, and this script opens no database and no network client.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
for component in (ROOT / ".getzilla", ROOT / "factory/src"):
    sys.path.insert(0, str(component))

from getzilla import workflow_artifacts as artifacts
from getzilla.intake_publication import ZERO, _raw, cut_digest, read_intake_cut
from getzilla.state import current_session, task_transition
from getzilla.util import tree_fingerprint
from getzilla.workflow_factory_port import NativeWorkflowPort

GRAPH = "task-graph.json"


class NativeProduct(NativeWorkflowPort):
    """The native intake, compiler and CAS of one checkout; the native code keeps every authority check."""

    read_intake = staticmethod(read_intake_cut)
    cut_digest = staticmethod(cut_digest)
    compile_graph = staticmethod(artifacts.compile_task_graph)
    converge = staticmethod(artifacts.converge)

    def prepare_intake(self, root, request, expected_cut, expected_state):
        """Record the intake through the native owner command of this checkout, in the current session."""
        environment = dict(os.environ)
        environment.pop("GETZILLA_SESSION_ID", None)
        session = current_session()
        if session is not None:
            environment["GETZILLA_SESSION_ID"] = session
        with TemporaryDirectory(prefix="product-intake-", dir=root / ".getzilla/runtime") as private:
            path = Path(private) / "request.json"
            path.write_bytes(artifacts.canonical_json(request))
            done = subprocess.run(
                [sys.executable, str(root / "scripts/getzilla_artifacts.py"), "intake", "apply",
                 "--request", path.relative_to(root).as_posix(),
                 "--expected-cut", "none" if expected_cut is None else expected_cut,
                 "--expected-state", expected_state],
                cwd=root, env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=300, check=False,
            )
        try:
            result = json.loads(done.stdout)
        except ValueError:
            raise ValueError("native_intake_command_failed") from None
        if done.returncode != 0:
            raise ValueError(f"native_intake_refused: {result.get('error')}")
        return result

    def transition(self):
        return task_transition(self.root)

    def package(self):
        change_id = artifacts.load_runtime_authority(self.root, "change")["change_id"]
        package = artifacts.workflow_paths(self.root, change_id)["base"].parent
        return change_id, (package / "requirements.md").relative_to(self.root).as_posix()

    def route(self):
        return artifacts.load_runtime_authority(self.root, "route")

    def source_bundle(self, change_id):
        return artifacts.load_source_manifest(self.root, artifacts.workflow_paths(self.root, change_id)["manifest"])

    def fingerprint(self):
        return tree_fingerprint(self.root)

    def stored_graph(self, change_id):
        """The stored graph and the digest of its bytes, or the CAS value of an absent file."""
        package = artifacts.workflow_paths(self.root, change_id)["base"].parent
        raw = _raw(self.root, package, "workflow/" + GRAPH, missing=True)
        if raw is None:
            return None, ZERO
        graph = artifacts.validate_task_graph(artifacts._strict_json(raw, limit=artifacts.MAX_SOURCE_BYTES))
        if artifacts.digest_without(graph, "graph_digest") != graph["graph_digest"]:
            raise artifacts.WorkflowArtifactError("stored task graph digest does not match its content", code="stale-source")
        return graph, sha256(raw).hexdigest()

    def store_graph(self, change_id, graph, expected_digest):
        return artifacts.cas_write(self.root, change_id, GRAPH, artifacts.canonical_json(graph), expected_digest)


def main(argv=None):
    from getzilla_factory.cli import main as factory_main

    from getzilla_factory.workflow import configure_native_workflow_port

    configure_native_workflow_port(NativeWorkflowPort)
    args = sys.argv[1:] if argv is None else argv
    if args == ["serve-native"]:
        from getzilla_factory.server import main as serve
        return serve()
    return factory_main(args, native_product=NativeProduct(ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
