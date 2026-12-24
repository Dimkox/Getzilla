"""The native :free writer chain on one host: publish a product intent, install the profile, run the worker.

Run it on a disposable PostgreSQL whose database is named factory_lab, on a host with bubblewrap:

    FACTORY_TEST_DATABASE_URL=postgresql://.../factory_lab \\
        python3 -m factory.tests.native_writer_chain_case

The server, the publish command, the model proxy, the worker, the sandbox, git and PostgreSQL are real processes.
Only the answer of the model is fixed: a local HTTP server stands behind the proxy, and no model is called.
This is an acceptance command, not a discovered test: it needs publish-product and the native node binding in the
same tree. It fails without them, so a missing part cannot look like a pass or a skip.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import site
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
import uuid

from factory.tests import test_execution_persistence_postgres as postgres
from factory.tests.test_contracts import valid_intake
from factory.tests.test_launcher import write_profile
from factory.tests.test_model_proxy import FakeUpstream
from factory.tests.test_native_profile import MODEL, GREEN, source_data

PROJECT = Path(__file__).resolve().parents[2]
REPOSITORY = "owner/repository"
SOURCE, TEST = "src/retention.py", "tests/test_retention.py"
BASE_SOURCE = "def days():\n    return 0\n\n\ndef report():\n    return ''\n"
CANDIDATE = BASE_SOURCE.replace("return 0", "return 7")
# The writer inside the sandbox. It sends the prompt of its packet to the mounted socket and writes the answer.
# Every escape that it tries must fail; a success leaves the exit code 1 and the run cannot pass.
CLIENT = """
import json, os, pathlib, socket, sys
proxy, names = sys.argv[1], sys.argv[2:]
task = json.load(sys.stdin)
assert names == task["packet"]["capability_policy"]["allowed_paths"]
assert sorted(str(p) for p in pathlib.Path(".").rglob("*") if p.is_file()) == names
try:
    pathlib.Path("outside.py").write_text("escape")
except OSError:
    pass
else:
    raise SystemExit(1)
body = json.dumps({"model": task["packet"]["provider"]["model_id"], "messages": [
    {"role": "user", "content": json.dumps({"task": task["prompt"],
        "files": {name: pathlib.Path(name).read_text() for name in names}})}]}).encode()
with socket.socket(socket.AF_UNIX) as client:
    client.connect(proxy)
    client.sendall(b"POST /chat/completions HTTP/1.1\\r\\nHost: 127.0.0.1:UPSTREAM\\r\\nConnection: close\\r\\n"
                   b"Content-Type: application/json\\r\\nContent-Length: %d\\r\\n\\r\\n" % len(body) + body)
    with client.makefile("rb") as stream:
        answer = json.loads(stream.read().partition(b"\\r\\n\\r\\n")[2])
for name, text in json.loads(answer["choices"][0]["message"]["content"]).items():
    pathlib.Path(name).write_text(text)
"""


def git(root, *arguments):
    return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                           "-c", "commit.gpgsign=false", *arguments],
                          cwd=root, check=True, capture_output=True, text=True).stdout.strip()


@contextmanager
def native_host():
    """The product host of publish-product, with one implementation and one failing test in its commit."""
    from factory.tests.product_workflow_fixture import ProductHost, TASKS
    from tests._support import project_copy

    class Host(ProductHost):
        def write_tasks(self, tasks):
            self.tasks_path.write_text("".join("<!-- AGB-TASK " + json.dumps({
                "key": key, "title": "Deliver " + key, "depends_on": depends_on, "covers": covers,
                "files": [SOURCE], "interfaces": ["days()"], "red": GREEN, "green": GREEN,
                "status": "pending"}) + " -->\n" for key, depends_on, covers in tasks), encoding="utf-8")

    with project_copy(git=True) as root:
        for name, text in ((SOURCE, BASE_SOURCE), (TEST, (
                "import unittest\nfrom src.retention import days\n\n\nclass RetentionTests(unittest.TestCase):\n"
                "    def test_days(self):\n        self.assertEqual(days(), 7)\n"))):
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text(text)
        git(root, "add", "-f", SOURCE, TEST)
        git(root, "commit", "-q", "-m", "retention base")
        yield Host(root), [task[0] for task in TASKS]


class NativeWriterChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = postgres.ExecutionPersistencePostgresTests()
        cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.tearDownClass)

    def query(self, statement, *values):
        import psycopg

        with psycopg.connect(postgres.DATABASE_URL) as connection:
            return connection.execute(statement, values).fetchone()

    def start(self, arguments, ready, **environment):
        log = open(self.private / f"{len(self.processes)}.log", "w+", encoding="utf-8")
        self.addCleanup(log.close)
        process = subprocess.Popen([sys.executable, "-W", "ignore", *arguments], stdout=log, stderr=log,
                                   env={**self.environment, **environment}, cwd=self.private)
        self.processes.append((process, log))
        self.wait(ready, process, log)
        return process

    def wait(self, ready, process, log):
        deadline = time.monotonic() + 90
        while not ready():
            if process.poll() is not None or time.monotonic() > deadline:
                log.seek(0)
                self.fail(f"process ended or timed out ({process.poll()}): {log.read()[-4000:]}")
            time.sleep(0.1)

    def stop(self, process):
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=30)

    def stop_all(self):
        for process, _ in reversed(self.processes):
            self.stop(process)

    def serve(self, **environment):
        def ready():
            return subprocess.run([sys.executable, "-W", "ignore", "-m", "getzilla_factory.cli", "--socket",
                                   self.environment["FACTORY_SOCKET_PATH"], "--token-file", str(self.operator_token),
                                   "health"], env=self.environment, capture_output=True).returncode == 0
        return self.start([str(PROJECT / "scripts/getzilla_product_publish.py"), "serve-native"], ready, **environment)

    def admit_root(self, host):
        """One product root under an observed M0 authority of the exact host commit, as in the product test."""
        now = postgres.datetime.now(postgres.NOW.tzinfo).replace(microsecond=0)
        body = valid_intake()
        for name in ("architecture", "governance"):
            body[name]["exact_head_sha"] = host.head
        body["m0_authority"].update(observed_at=now.isoformat(), exact_head_sha=host.head)
        body.update(request_id="product-root", source_id="product-root", route_id=host.route["route_id"],
                    change_id=host.route["change_id"])
        import psycopg

        with psycopg.connect(postgres.DATABASE_URL) as connection:
            connection.execute("""INSERT INTO factory.m0_authority_observations
                (observation_id,observed_at,check_name,exact_head_sha,issuer,evidence_digest,repository_id,
                 policy_digest) VALUES (%s,%s,%s,%s,'external-trust-ci-api',%s,%s,%s)""",
                (uuid.uuid4(), now, body["m0_authority"]["check_name"], host.head, uuid.uuid4().hex * 2,
                 body["repository_id"], body["policy_digest"]))
        return self.fixture.service.intake(body, actor=postgres.OPERATOR, now=now).task.task_id, body["m0_authority"]

    def actors(self, worker):
        tokens = {}
        records = []
        for actor in (postgres.replace(postgres.WORKER, actor_id=worker, repositories=frozenset({REPOSITORY})),
                      postgres.OPERATOR):
            tokens[actor.kind] = self.private / f"{actor.kind}.token"
            tokens[actor.kind].write_text(uuid.uuid4().hex)
            tokens[actor.kind].chmod(0o600)
            records.append({"actor_id": actor.actor_id, "kind": actor.kind, "scopes": sorted(actor.scopes),
                            "repositories": sorted(actor.repositories), "token_file": str(tokens[actor.kind])})
        path = self.private / "actors.json"
        path.write_text(json.dumps({"actors": records}))
        path.chmod(0o600)
        return path, tokens

    def run_chain(self, answered_model, finished):
        """Publish, install, serve and work. Return the run of the first node when ``finished`` holds."""
        from factory.tests.product_workflow_fixture import OWNER
        from getzilla_factory.launcher import load_worker_profile
        from getzilla_factory.packet_install import install_native_profile

        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        temporary = TemporaryDirectory(prefix="gz-native-")
        self.addCleanup(temporary.cleanup)
        self.private, self.processes = Path(temporary.name), []
        self.addCleanup(self.stop_all)
        for name in ("control", "proxy", "runs"):
            (self.private / name).mkdir(mode=0o700)
        host_context = native_host()
        host, self.nodes = host_context.__enter__()
        self.addCleanup(host_context.__exit__, None, None, None)
        self.host = host
        root_task, authority = self.admit_root(host)
        actors, tokens = self.actors(OWNER)
        self.operator_token = tokens["operator"]
        self.environment = {
            "PATH": os.environ["PATH"], "HOME": str(self.private), "GETZILLA_SESSION_ID": OWNER,
            "PYTHONPATH": os.pathsep.join(str(PROJECT / name) for name in ("factory/src", ".getzilla")),
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUSERBASE": site.getuserbase(),
            "FACTORY_DATABASE_URL": self.fixture.runtime_url,
            "FACTORY_ARTIFACT_ATTESTOR_DATABASE_URL": self.fixture.attestor_url,
            "FACTORY_SOCKET_PATH": str(self.private / "control" / "control.sock"),
            "FACTORY_ACTORS_FILE": str(actors),
            "FACTORY_WORKFLOW_ROOT": str(host.root), "FACTORY_WORKFLOW_REPOSITORY": REPOSITORY,
            "FACTORY_WORKFLOW_ROOT_TASK": root_task}

        # 1. The product intent becomes the published graph through the real command and server.
        server = self.serve()
        request, observation = self.private / "request.json", self.private / "observation.json"
        request.write_text(json.dumps(dict(host.request, m0_authority=authority)))
        observation.write_text(json.dumps(host.observation))
        published = subprocess.run([
            sys.executable, str(host.root / "scripts/getzilla_product_publish.py"),
            "--socket", self.environment["FACTORY_SOCKET_PATH"], "--token-file", str(tokens["operator"]),
            "publish-product", root_task, str(request), "--repository", REPOSITORY, "--target", "fixture-target",
            "--source", str(host.source), "--observation", str(observation)],
            env=self.environment, capture_output=True, text=True, timeout=120)
        self.assertEqual(published.returncode, 0, published.stdout + published.stderr)
        self.stop(server)

        # 2. The installer derives the profile from the stored graph and the qualified source profile.
        upstream = FakeUpstream(json.dumps({
            "model": answered_model, "usage": {"prompt_tokens": 11, "completion_tokens": 5},
            "choices": [{"finish_reason": "stop",
                         "message": {"content": json.dumps({SOURCE: CANDIDATE})}}]}).encode())
        upstream.start()
        self.addCleanup(upstream.stop)
        self.upstream = upstream
        socket_path = self.private / "proxy" / "model.sock"
        data = source_data(self.private)
        data.update(repository_root=str(host.root), runtime_root=str(self.private / "runs"))
        data["model"].update(proxy_socket=str(socket_path), client_command=[
            "/usr/bin/python3", "-c", CLIENT.replace("UPSTREAM", str(upstream.port)),
            "{model_proxy_socket}", "{files}"])
        native = self.private / "native.json"
        install_native_profile(write_profile(self.private, data), native, host.graph_path)
        self.assertEqual(load_worker_profile(native).selection.capability_policy.allowed_paths, (SOURCE,))

        # 3. The proxy, the server with execution, and the worker that its environment composes.
        key = self.private / "model.key"
        key.write_text("key-of-the-local-upstream")
        key.chmod(0o600)
        self.start(["-m", "getzilla_factory.model_proxy", "--socket-path", str(socket_path), "--key-file", str(key),
                    "--upstream-url", f"http://{upstream.authority}", "--allow", "POST /chat/completions"],
                   socket_path.exists)
        execution = {"FACTORY_EXECUTION_ENABLED": "true", "FACTORY_WORKER_PROFILE_FILE": str(native)}
        self.serve(**execution)
        self.start([str(PROJECT / "scripts/getzilla_product_publish.py"), "run-worker"], finished, **execution,
                   FACTORY_WORKER_ISOLATION="bubblewrap", FACTORY_WORKER_ID=OWNER,
                   FACTORY_WORKER_REPOSITORY=REPOSITORY, FACTORY_WORKER_RECOVERY_ACTOR=postgres.OPERATOR.actor_id,
                   FACTORY_WORKER_LEASE_SECONDS="60", FACTORY_WORKER_TOKEN_FILE=str(tokens["worker"]),
                   FACTORY_WORKER_WORKFLOW_ROOT=str(host.root))
        self.stop_all()

    def ended(self):
        return self.query("SELECT count(*) FROM factory.runs WHERE state NOT IN ('leased','running')")[0] > 0

    def published_node_is_written_checked_and_completed(self):
        self.run_chain(MODEL, self.ended)
        self.assertEqual(self.query("SELECT count(*) FROM factory.runs"), (1,))
        run_id, task_id, body = self.query("""SELECT r.run_id,r.task_id,p.body FROM factory.runs r
            JOIN factory.execution_packets p USING (run_id)""")
        self.assertEqual(self.query("SELECT stage FROM factory.execution_manifests"), ("completed",))
        self.assertEqual(self.query("SELECT state FROM factory.tasks WHERE task_id=%s", task_id), ("ready_for_human",))
        # The packet of the claim carries one node: its file, its criterion and the digest of its own prompt.
        self.assertEqual(body["capability_policy"]["allowed_paths"], [SOURCE])
        self.assertEqual(body["acceptance_ids"], ["AC-001"])
        self.assertEqual(body["provider"]["model_id"], MODEL)
        (call,) = self.upstream.calls
        sent = json.loads(json.loads(call["body"])["messages"][0]["content"])
        self.assertEqual(sha256(sent["task"]), body["authority"]["prompt_template_digest"])
        self.assertIn("Retain records for seven days.", sent["task"])
        self.assertNotIn("Report the retention period.", sent["task"])
        self.assertEqual(sent["files"], {SOURCE: BASE_SOURCE})
        # The result commit changes the one file. RED holds on the base and GREEN on the result.
        result = f"refs/getzilla-factory/results/{task_id}/{run_id}"
        self.assertEqual(git(self.host.root, "diff", "--name-only", self.host.head, result), SOURCE)
        for commit, passed in ((self.host.head, False), (result, True)):
            with TemporaryDirectory() as checkout:
                tree = Path(checkout) / "tree"
                git(self.host.root, "worktree", "add", "-q", "--detach", str(tree), commit)
                done = subprocess.run(["/usr/bin/python3", *GREEN[1:]], cwd=tree, capture_output=True, text=True)
                git(self.host.root, "worktree", "remove", "--force", str(tree))
            self.assertEqual(done.returncode == 0, passed, done.stderr)
            self.assertIn("OK" if passed else "AssertionError: 0 != 7", done.stderr)
        # The usage is the observed one at zero price, and the next node waits for the acceptance of this one.
        self.assertEqual(self.query("SELECT cost_usd_micros,token_units FROM factory.usage_observations"), (0, 16))

    def answer_of_another_model_cannot_complete_the_run(self):
        def refused():
            return bool(self.upstream.calls) and self.ended()

        self.run_chain("vendor/example", refused)
        self.assertEqual(self.query("SELECT count(*) FROM factory.execution_manifests WHERE stage='completed'"), (0,))
        self.assertEqual(self.query("SELECT count(*) FROM factory.tasks WHERE state='ready_for_human'"), (0,))
        self.assertEqual(git(self.host.root, "for-each-ref", "refs/getzilla-factory/results"), "")
        self.assertEqual(len(self.upstream.calls), 1)
        _, log = self.processes[-1]
        log.seek(0)
        self.assertIn("native-writer-usage-unqualified", log.read())


def sha256(text):
    import hashlib

    return hashlib.sha256(text.encode()).hexdigest()


if __name__ == "__main__":
    outcome = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(map(NativeWriterChain, (
        "published_node_is_written_checked_and_completed", "answer_of_another_model_cannot_complete_the_run"))))
    raise SystemExit(not outcome.wasSuccessful())
