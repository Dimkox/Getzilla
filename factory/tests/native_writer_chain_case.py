"""The native :free writer chain on one host: publish a product intent, install the profile, run the worker.

Run only in a disposable, private mount namespace (unshare --mount --propagation private),
with a fresh tmpfs over /run, mount mode 0700 owned by the non-root lab user, and the exact native
client staged in an isolated tool directory/mount at the approved path. Never use a host /run or
stage into a host system tool directory. After creating the private mounts, run as the lab user
against a disposable PostgreSQL database named factory_lab:

    GETZILLA_NATIVE_CHAIN_LAB=1 FACTORY_TEST_DATABASE_URL=postgresql://.../factory_lab python3 -m factory.tests.native_writer_chain_case

The harness checks the private /run mount and refuses an existing approved proxy parent before
starting the database fixture; it does not create, unlink or reuse any host proxy path.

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
import stat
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
BASE_SOURCE = ("def days():\n    return 0\n\n\ndef report():\n    return ''\n"
               "\n\ndef retain(record):\n    if record.get('deleted'):\n        return None\n"
               "    return {'id': record['id'], 'days': days()}\n")
CANDIDATE = BASE_SOURCE.replace("return 0", "return 7")
# The writer is the staged native client of this release: native_install stage, run as root, puts it in
# /usr/local/libexec. The profile names exactly that file, its digest and the approved proxy socket.


def validate_lab_run(mountinfo, run_stat, uid, explicit):
    """Require the actual /run mount to be a private, lab-owned tmpfs."""
    if (not explicit or uid == 0 or run_stat.st_uid != uid
            or stat.S_IMODE(run_stat.st_mode) != 0o700 or not stat.S_ISDIR(run_stat.st_mode)):
        raise RuntimeError("native chain requires explicit non-root private lab /run")
    device = f"{os.major(run_stat.st_dev)}:{os.minor(run_stat.st_dev)}"
    matches = []
    for line in mountinfo.splitlines():
        left, sep, right = line.partition(" - ")
        fields, filesystem = left.split(), right.split()
        if sep and len(fields) >= 6 and fields[2:5] == [device, "/", "/run"] and filesystem:
            matches.append((fields[6:], filesystem[0]))
    if (len(matches) != 1 or matches[0][1] != "tmpfs"
            or any(x.startswith(("shared:", "master:", "propagate_from:")) for x in matches[0][0])):
        raise RuntimeError("native chain requires private tmpfs mounted at /run")


def require_lab_preflight():
    """Validate the lab before any fixture writes, and again before each chain."""
    from getzilla_factory import native_install

    if os.environ.get("GETZILLA_NATIVE_CHAIN_LAB") != "1":
        raise RuntimeError("native chain requires explicit non-root private lab /run")
    validate_lab_run(Path("/proc/self/mountinfo").read_text(), Path("/run").stat(),
                     os.geteuid(), True)
    socket_path = Path(native_install.PROXY)
    lab = socket_path.parent
    if os.path.lexists(lab):
        raise FileExistsError(f"native lab proxy parent already exists: {lab}")
    tool, digest = native_install.verify_client()
    return socket_path, lab, tool, digest


def create_lab_proxy_link(parent, target):
    """Create exclusively and return cleanup for this link, never another."""
    parent.symlink_to(target)  # EEXIST refuses an existing link, file, or directory.
    # Pin the symlink inode even if it is removed, so inode reuse cannot make
    # a replacement at the same path look like the link that we created.
    fd = os.open(parent, os.O_PATH | os.O_NOFOLLOW)
    created = os.fstat(fd)

    def cleanup():
        nonlocal fd
        if fd is None:
            return
        try:
            current = parent.lstat()
            if ((current.st_dev, current.st_ino) == (created.st_dev, created.st_ino)
                    and stat.S_ISLNK(current.st_mode) and os.readlink(parent) == str(target)):
                parent.unlink()
        except FileNotFoundError:
            pass
        finally:
            os.close(fd)
            fd = None

    return cleanup


def git(root, *arguments):
    return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                           "-c", "commit.gpgsign=false", *arguments],
                          cwd=root, check=True, capture_output=True, text=True).stdout.strip()


REPORT_TEST = "tests/test_report.py"
REPORT_SOURCE = "src/report.py"
BASE_REPORT_FILE = "from src.retention import days\n\n\ndef report():\n    return ''\n"
B_REPORT_FILE = BASE_REPORT_FILE.replace("return ''", "return f'retention {days()}'")
REPORT_GREEN = ["python3", "-m", "unittest", "tests.test_report"]
A_SOURCE = BASE_SOURCE.replace("return 0", "return 7")
B_SOURCE = A_SOURCE.replace("def report():\n    return ''", "def report():\n    return f'retention {days()}'")


@contextmanager
def native_host(dag=None):
    """The product host of publish-product, with one implementation and one failing test in its commit."""
    from factory.tests.product_workflow_fixture import ProductHost, TASKS
    from tests._support import project_copy

    class Host(ProductHost):
        def write_tasks(self, tasks):
            self.tasks_path.write_text("".join("<!-- AGB-TASK " + json.dumps({
                "key": key, "title": "Deliver " + key, "depends_on": depends_on, "covers": covers,
                "files": ([SOURCE, TEST] if dag == "repair" and key == "retention" else
                          [REPORT_SOURCE] if dag == "disjoint" and key == "report" else [SOURCE]),
                "interfaces": ["days()"],
                "red": REPORT_GREEN if dag and key == "report" else GREEN,
                "green": REPORT_GREEN if dag and key == "report" else GREEN,
                "status": "pending"}) + " -->\n" for key, depends_on, covers in tasks), encoding="utf-8")

    with project_copy(git=True) as root:
        for name, text in ((SOURCE, BASE_SOURCE), (TEST, (
                "import unittest\nfrom src.retention import days\n\n\nclass RetentionTests(unittest.TestCase):\n"
                "    def test_days(self):\n        self.assertEqual(days(), 7)\n"))):
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text(text)
        # Make the generated product importable independently of the harness
        # repository's own tests package or inherited Python search paths.
        for package in ("src/__init__.py", "tests/__init__.py"):
            (root / package).write_text("")
        files = [SOURCE, TEST, "src/__init__.py", "tests/__init__.py"]
        if dag == "disjoint":
            (root / REPORT_SOURCE).write_text(BASE_REPORT_FILE)
            files.append(REPORT_SOURCE)
        if dag:
            # The report test passes only on the report of seven days: it needs the change of the first node.
            (root / REPORT_TEST).write_text(
                "import unittest\nfrom " + ("src.report" if dag == "disjoint" else "src.retention") +
                " import report\n\n\nclass ReportTests(unittest.TestCase):\n"
                "    def test_report(self):\n        self.assertEqual(report(), 'retention 7')\n")
            files.append(REPORT_TEST)
        git(root, "add", "-f", *files)
        git(root, "commit", "-q", "-m", "retention base")
        yield Host(root), [task[0] for task in TASKS]


class NativeWriterChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_lab_preflight()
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
        return self.start(["-m", "getzilla_factory.server"], ready, **environment)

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

    def run_chain(self, answered_model, finished, dag=None):
        """Publish, install, serve and work. Return the run of the first node when ``finished`` holds."""
        from factory.tests.product_workflow_fixture import OWNER
        from getzilla_factory.launcher import load_worker_profile
        from getzilla_factory.packet_install import install_native_profile
        from getzilla_factory import native_client, native_install

        socket_path, lab, tool, digest = require_lab_preflight()

        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        temporary = TemporaryDirectory(prefix="gz-native-")
        self.addCleanup(temporary.cleanup)
        self.private, self.processes = Path(temporary.name), []
        self.addCleanup(self.stop_all)
        for name in ("control", "proxy", "runs"):
            (self.private / name).mkdir(mode=0o700)
        host_context = native_host(dag)
        host, self.nodes = host_context.__enter__()
        self.addCleanup(host_context.__exit__, None, None, None)
        self.host, self.dag = host, dag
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
                         "message": {"content": json.dumps({"files": {SOURCE: CANDIDATE}})}}]}).encode())
        upstream.start()
        self.addCleanup(upstream.stop)
        self.upstream = upstream
        # Exclusively create the approved lab proxy parent, after the preflight above.
        self.addCleanup(create_lab_proxy_link(lab, self.private / "proxy"))
        data = source_data(self.private)
        data["selection"]["provider"].update(adapter_id=native_client.CLIENT, adapter_digest=digest,
                                             native_digest=digest, adapter_version="1.0.0", native_version="1.0.0")
        data["model"].update(client_id=native_client.CLIENT, client_version="1.0.0")
        if dag:
            data["checks"] = [*data["checks"], REPORT_GREEN]
        data.update(repository_root=str(host.root), runtime_root=str(self.private / "runs"))
        data["model"].update(proxy_socket=str(socket_path), sandbox_ro_paths=[str(tool)], client_command=[
            "/usr/bin/python3", "-IBS", str(tool), "{model_proxy_socket}", "{files}"])
        native = self.private / "native.json"
        install_native_profile(write_profile(self.private, data), native, host.graph_path)
        expected_paths = ((SOURCE, TEST) if dag == "repair" else
                          (REPORT_SOURCE, SOURCE) if dag == "disjoint" else (SOURCE,))
        self.assertEqual(load_worker_profile(native).selection.capability_policy.allowed_paths, expected_paths)
        native_install.verify_binding(native)

        # 3. The proxy, the server with execution, and the worker that its environment composes.
        key = self.private / "model.key"
        key.write_text("key-of-the-local-upstream")
        key.chmod(0o600)
        self.start(["-m", "getzilla_factory.model_proxy", "--socket-path", str(socket_path), "--key-file", str(key),
                    "--upstream-url", f"http://{upstream.authority}", "--allow", "POST /chat/completions",
                    "--client-host", native_client.HOST],
                   socket_path.exists)
        execution = {"FACTORY_EXECUTION_ENABLED": "true", "FACTORY_WORKER_PROFILE_FILE": str(native)}
        self.serve(**execution)
        self.start(["-m", "getzilla_factory.cli", "run-worker"], finished, **execution,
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
        sent = json.loads(json.loads(call["body"])["messages"][-1]["content"])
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
                done = subprocess.run(["/usr/bin/python3", *GREEN[1:]], cwd=tree, capture_output=True, text=True,
                                      env={"PATH": "/usr/bin:/bin", "PYTHONNOUSERSITE": "1"})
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


SEMANTIC_ROLES = {
    "coordinator": ("coordinator", "operator", ["semantic:assign", "semantic:publish",
                                               "semantic:read", "semantic:repair", "task:read"]),
    "validator": ("independent-validator", "validator", ["semantic:validate"]),
    "adjudicator": ("adjudicator", "adjudicator", ["semantic:adjudicate", "task:read"]),
}


def independent_holdout_plan(source, *, disjoint):
    """Independent, explicit probes for the actual original lab obligations."""
    from factory.tests.product_workflow_fixture import FACTS
    from getzilla_factory.contracts import ContractError, canonical_digest
    from getzilla_factory.native_verification import NativeBehaviorProbe, NativeProbeBinding
    from getzilla_factory.semantic_contracts import RequirementRefV1

    kinds = {"acceptance_criteria": "acceptance_criterion", "invariants": "invariant",
             "forbidden_outcomes": "forbidden_outcome"}
    statements = {f"{kinds[group]}:{key}": statement for key, group, statement, _ in FACTS}
    module = "src.report" if disjoint else "src.retention"
    r1 = '[{"id":"r1"}]'
    r2 = '[{"id":"r2","deleted":false}]'
    r3 = '[{"id":"r3","deleted":true}]'
    probes = {
        "AC-001": NativeBehaviorProbe("AC_001", "src.retention", "retain", r1,
                                      '{"id":"r1","days":7}', r1),
        "AC-002": NativeBehaviorProbe("AC_002", module, "report", "[]", '"retention 7"'),
        "INV-001": NativeBehaviorProbe("INV_001", "src.retention", "retain", r2,
                                       '{"id":"r2","days":7}', r2),
        "FORBID-001": NativeBehaviorProbe("FORBID_001", "src.retention", "retain", r3, "null", r3),
    }
    selected = []
    for key, record in sorted(source.items()):
        if key not in statements or record.get("statement") != statements[key]:
            raise ContractError("native_lab_source_mismatch")
        kind, requirement_id = key.split(":", 1)
        selected.append(NativeProbeBinding(RequirementRefV1(kind, requirement_id),
            canonical_digest(record), probes[requirement_id]))
    return tuple(selected)


class NativeDagChain(NativeWriterChain):
    """The two-node native DAG retention -> report: B waits for the acceptance of A and starts from A's result."""

    def actors(self, worker):
        path, tokens = super().actors(worker)
        records = json.loads(path.read_text())["actors"]
        for role, (actor_id, kind, scopes) in SEMANTIC_ROLES.items():
            tokens[role] = self.private / f"{role}.token"
            tokens[role].write_text(uuid.uuid4().hex)
            tokens[role].chmod(0o600)
            records.append({"actor_id": actor_id, "kind": kind, "scopes": scopes,
                            "repositories": [REPOSITORY], "token_file": str(tokens[role])})
        path.write_text(json.dumps({"actors": records}))
        self.tokens = tokens
        return path, tokens

    def serve(self, **environment):
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
        from getzilla_factory import admin

        if not hasattr(type(self), "semantic_urls"):
            urls = {}
            for capability in SEMANTIC_ROLES:
                login = f"factory_chain_{capability}_{os.getpid()}"
                password = f"local-chain-{capability}-password"
                getattr(admin, f"provision_semantic_{capability}_login")(postgres.DATABASE_URL, login, password)
                urls[capability] = make_conninfo(**{**conninfo_to_dict(postgres.DATABASE_URL),
                                                   "user": login, "password": password})
            type(self).semantic_urls = urls
        return super().serve(**environment, **{
            f"FACTORY_SEMANTIC_{capability.upper()}_DATABASE_URL": url
            for capability, url in type(self).semantic_urls.items()})

    def rows(self, statement, *values):
        import psycopg

        with psycopg.connect(postgres.DATABASE_URL) as connection:
            return connection.execute(statement, values).fetchall()

    def accept(self, task_id, expected="pass"):
        """Use an independently authenticated verifier and real read-only behavioral checks."""
        from getzilla_factory.acceptance import completed_result
        from getzilla_factory.api import Authenticator
        from getzilla_factory.contracts import canonical_digest
        from getzilla_factory.native_verification import verify_native_result
        from getzilla_factory.semantic_contracts import ValidatorIdentityV1
        from getzilla_factory.server import load_actors
        from getzilla_factory.store import (PostgresFactoryStore, PostgresSemanticCoordinatorStore,
            PostgresSemanticValidatorStore, PostgresSemanticAdjudicatorStore)
        from getzilla_factory.service import FactoryService

        auth = Authenticator(load_actors(Path(self.environment["FACTORY_ACTORS_FILE"])))
        def role(name, scope):
            return auth.authenticate("Bearer " + self.tokens[name].read_text().strip(), scope)

        coordinator, validator, adjudicator = (role("coordinator", "semantic:publish"),
            role("validator", "semantic:validate"), role("adjudicator", "semantic:adjudicate"))
        store = PostgresFactoryStore(self.fixture.runtime_url, workflow_root=self.host.root,
            workflow_repository=REPOSITORY, workflow_product_root=self.environment["FACTORY_WORKFLOW_ROOT_TASK"])
        service = FactoryService(store, semantic_store=PostgresSemanticCoordinatorStore(self.semantic_urls["coordinator"]),
            semantic_validator_store=PostgresSemanticValidatorStore(self.semantic_urls["validator"]),
            semantic_adjudicator_store=PostgresSemanticAdjudicatorStore(self.semantic_urls["adjudicator"]))
        finished = completed_result(service.list_task_results(task_id, actor=coordinator))
        material, source = service.native_verification_source(task_id, finished["workspace_result_digest"], actor=coordinator)
        plan = independent_holdout_plan(source, disjoint=self.dag == "disjoint")
        identity = ValidatorIdentityV1.from_dict({"validator_id": validator.actor_id, "role": "semantic_validator",
            "capabilities": ["repository_read", "semantic_validate"],
            "definition_digest": canonical_digest([item.probe.__dict__ for item in plan]),
            "model_digest": canonical_digest({"executor": "deterministic-native-holdout", "model": "none"}),
            "context_digest": canonical_digest(source)})
        scratch = self.private / "verification"
        scratch.mkdir(mode=0o700, exist_ok=True)
        verdict = verify_native_result(service, material["result"], self.host.root, scratch, plan,
            verifier=identity, validator_actor=validator, adjudicator_actor=adjudicator, actor=coordinator,
            risk_level="medium", diff_limit=100)
        self.assertEqual(verdict.decision, expected)
        outcome = {"decision": verdict.decision, "run_id": material["result"].run_id,
                   "subject_digest": verdict.subject_digest, "verdict_digest": verdict.digest}
        if expected == "repair":
            from datetime import datetime, timezone
            from getzilla_factory.models import Actor
            from getzilla_factory.repair_child_broker import FactoryRepairChildBroker
            from getzilla_factory.service import REPAIR_CHILD_BROKER_ACTOR_ID, REPAIR_CHILD_BROKER_ACTOR_KIND
            import psycopg
            subject_record = service.get_semantic_subject(task_id, verdict.subject_digest, actor=coordinator)
            subject = subject_record.subject
            # Explicit disposable lab authority for the exact actual parent result;
            # never write to a production authority store.
            now = datetime.now(timezone.utc)
            policy = material["packet"].authority.policy_digest
            with psycopg.connect(postgres.DATABASE_URL) as connection:
                connection.execute("""INSERT INTO factory.m0_authority_observations
                    (observation_id,observed_at,check_name,exact_head_sha,issuer,evidence_digest,repository_id,policy_digest)
                    VALUES (%s,%s,%s,%s,'external-trust-ci-api',%s,%s,%s)""",
                    (uuid.uuid4(), now, "adaptive-trust-ci/verified@" + policy[:12],
                     subject.exact_head_sha, uuid.uuid4().hex * 2, REPOSITORY, policy))
            broker_actor = Actor(REPAIR_CHILD_BROKER_ACTOR_ID, REPAIR_CHILD_BROKER_ACTOR_KIND,
                                 frozenset({"task:submit"}), frozenset({REPOSITORY}))
            service.repair_child_broker = FactoryRepairChildBroker(
                service, actor=broker_actor, prepare=store.prepare_repair_child_intake)
            request = {"schema_version": 1, "subject_digest": subject.digest,
                       "verdict_digest": verdict.digest, "requested_cycle": 1,
                       "previous_child_proposal_digest": None, "writer_id": subject.original_writer_id,
                       "context_digest": canonical_digest({"repair": subject.digest, "verdict": verdict.digest}),
                       "expected_workspace_result_digest": material["result"].workspace_result_digest,
                       "expected_fence": subject_record.binding.fence, "expected_head_sha": subject.exact_head_sha,
                       "expected_base_sha": subject.exact_base_sha,
                       "expected_architecture_digest": subject.architecture_digest,
                       "expected_authority_digest": subject.authority_digest,
                       "expected_diff_digest": subject.diff_digest, "expected_risk_level": subject.risk_level}
            repair = service.request_semantic_repair(task_id, request, actor=coordinator,
                idempotency_key=canonical_digest({"repair_request": request}))
            self.assertEqual(repair.decision, "repair")
            binding = store.repair_child_binding(repair.child_proposal, repository_id=REPOSITORY)
            self.assertIsNotNone(binding)
            outcome["child_task_id"] = binding.child_task_id
        return outcome

    def node_states(self):
        return dict(self.rows("SELECT task_id::text, state FROM factory.tasks "
                              "WHERE starts_with(source_id, 'workflow:v1:')"))

    def ended_runs(self):
        return self.query("SELECT count(*) FROM factory.runs WHERE state NOT IN ('leased','running')")[0]

    def check(self, commit, command):
        with TemporaryDirectory() as checkout:
            tree = Path(checkout) / "tree"
            git(self.host.root, "worktree", "add", "-q", "--detach", str(tree), commit)
            done = subprocess.run(["/usr/bin/python3", *command[1:]], cwd=tree, capture_output=True, text=True,
                                      env={"PATH": "/usr/bin:/bin", "PYTHONNOUSERSITE": "1"})
            git(self.host.root, "worktree", "remove", "--force", str(tree))
        return done.returncode, done.stderr

    def actual_repair_child_reverified_before_next_node(self):
        seen = {}
        original_test = ("import unittest\nfrom src.retention import days\n\n\n"
                         "class RetentionTests(unittest.TestCase):\n"
                         "    def test_days(self):\n        self.assertEqual(days(), 7)\n")
        repair_test = original_test + ("\n    def test_repair_r1(self):\n        from src.retention import retain\n"
                                       "        self.assertEqual(retain({'id':'r1'})['days'], 7)\n")
        bad = A_SOURCE.replace("'days': days()", "'days': 6 if record['id']=='r1' else days()")
        answers = [{SOURCE: bad, TEST: original_test}, {SOURCE: A_SOURCE, TEST: repair_test}, {SOURCE: B_SOURCE}]
        class RepairUpstream(FakeUpstream):
            @property
            def payload(self):
                content = json.dumps({"files": answers[min(max(len(self.calls)-1,0),2)]})
                return json.dumps({"model": MODEL, "usage": {"prompt_tokens": 11, "completion_tokens": 5},
                                   "choices": [{"finish_reason": "stop", "message": {"content": content}}]}).encode()

            @payload.setter
            def payload(self, value):
                pass

        def progress():
            if not hasattr(self, "upstream"):
                return False
            ended = self.ended_runs()
            if "a" not in seen and ended >= 1:
                states = self.node_states()
                (a,) = [task for task, state in states.items() if state == "ready_for_human"]
                (b,) = [task for task in states if task != a]
                self.assertEqual(states[b], "queued")
                seen.update(a=a,b=b)
                seen["a_verdict"] = self.accept(a, expected="repair")
                seen["child"] = seen["a_verdict"]["child_task_id"]
                return False
            if "child" in seen and "child_verdict" not in seen and ended >= 2:
                self.assertEqual(self.node_states()[seen["b"]], "queued")
                seen["child_verdict"] = self.accept(seen["child"])
                return False
            if "child_verdict" in seen and ended >= 3:
                seen["b_verdict"] = self.accept(seen["b"])
                return True
            return False

        original = globals()["FakeUpstream"]
        globals()["FakeUpstream"] = RepairUpstream
        try:
            self.run_chain(MODEL, progress, dag="repair")
        finally:
            globals()["FakeUpstream"] = original
        runs = dict(self.rows("SELECT task_id::text,run_id::text FROM factory.runs"))
        self.assertEqual(set(runs), {seen["a"],seen["child"],seen["b"]})
        refs = {name: git(self.host.root,"rev-parse",f"refs/getzilla-factory/results/{seen[name]}/{runs[seen[name]]}")
                for name in ("a","child","b")}
        self.assertEqual(git(self.host.root,"rev-parse",refs["child"]+"^"),refs["a"])
        self.assertEqual(git(self.host.root,"rev-parse",refs["b"]+"^"),refs["child"])
        self.assertEqual(len(self.upstream.calls),3)
        prompt = json.loads(json.loads(self.upstream.calls[1]["body"])["messages"][-1]["content"])["task"]
        self.assertIn("repair_evidence",prompt)
        self.assertIn("AC-001",prompt)
        self.assertEqual(seen["child_verdict"]["decision"],"pass")
        self.assertEqual(seen["b_verdict"]["decision"],"pass")

    def dependent_node_starts_from_the_accepted_result_of_its_parent(self):
        self.dag_scenario("shared")

    def dependent_node_with_its_own_file_inherits_the_parent_file(self):
        self.dag_scenario("disjoint")

    def dag_scenario(self, dag):
        seen = {}

        def progress():
            if not hasattr(self, "upstream"):
                return False
            ended = self.ended_runs()
            if "a" not in seen and ended >= 1:
                time.sleep(3)
                states = self.node_states()
                (a,) = [task for task, state in states.items() if state == "ready_for_human"]
                (b,) = [task for task in states if task != a]
                seen.update(a=a, b=b, b_before_acceptance=states[b], runs_before_acceptance=ended,
                            calls_before_acceptance=len(self.upstream.calls))
                seen["accept_a"] = self.accept(a)
                return False
            if "a" in seen and ended >= 2:
                time.sleep(2)
                seen["accept_b"] = self.accept(seen["b"])
                return True
            if "a" in seen and time.monotonic() - seen.setdefault("waited", time.monotonic()) > 60:
                self.fail("the dependent node did not finish after the acceptance of its parent")
            return False

        # The fixed upstream answers the first node with A's file and the second node with B's file.
        answers = ([{SOURCE: A_SOURCE}, {REPORT_SOURCE: B_REPORT_FILE}] if dag == "disjoint"
                   else [{SOURCE: A_SOURCE}, {SOURCE: B_SOURCE}])

        class DagUpstream(FakeUpstream):
            @property
            def payload(self):
                source = answers[min(max(len(self.calls) - 1, 0), 1)]
                content = json.dumps({"files": source})
                return json.dumps({"model": MODEL, "usage": {"prompt_tokens": 11, "completion_tokens": 5},
                                   "choices": [{"finish_reason": "stop", "message": {
                                       "content": content}}]}).encode()

            @payload.setter
            def payload(self, value):
                pass

        original = globals()["FakeUpstream"]
        globals()["FakeUpstream"] = DagUpstream
        try:
            self.run_chain(MODEL, progress, dag=dag)
        finally:
            globals()["FakeUpstream"] = original
        a, b = seen["a"], seen["b"]
        # B is not claimed while A is only ready_for_human: the dependent node waits for the acceptance.
        self.assertEqual((seen["b_before_acceptance"], seen["runs_before_acceptance"],
                          seen["calls_before_acceptance"]), ("queued", 1, 1))
        runs = dict(self.rows("SELECT task_id::text, run_id::text FROM factory.runs"))
        self.assertEqual(set(runs), {a, b})
        for task in (a, b):
            self.assertEqual(self.rows("SELECT stage FROM factory.execution_manifests WHERE run_id=%s", runs[task]),
                             [("completed",)])
            self.assertEqual(self.node_states()[task], "ready_for_human")
        refs = {task: f"refs/getzilla-factory/results/{task}/{runs[task]}" for task in (a, b)}
        outputs = {task: git(self.host.root, "rev-parse", refs[task]) for task in (a, b)}
        self.assertEqual((seen["accept_a"]["run_id"], seen["accept_b"]["run_id"]), (runs[a], runs[b]))
        # A starts from the host head. B's result commit is a child of A's exact result commit.
        self.assertEqual(git(self.host.root, "rev-parse", outputs[a] + "^"), self.host.head)
        self.assertEqual(git(self.host.root, "rev-parse", outputs[b] + "^"), outputs[a])
        self.assertEqual(git(self.host.root, "show", outputs[a] + ":" + SOURCE).rstrip("\n"), A_SOURCE.rstrip("\n"))
        if dag == "disjoint":
            # B writes only its own file and keeps the file of A as A left it.
            self.assertEqual(git(self.host.root, "show", outputs[b] + ":" + SOURCE).rstrip("\n"), A_SOURCE.rstrip("\n"))
            self.assertEqual(git(self.host.root, "show", outputs[b] + ":" + REPORT_SOURCE).rstrip("\n"),
                             B_REPORT_FILE.rstrip("\n"))
            self.assertEqual(git(self.host.root, "diff", "--name-only", outputs[a], outputs[b]), REPORT_SOURCE)
            # The aggregate snapshot of B against the packet head holds the inherited file of A and B's own file.
            self.assertEqual(sorted(git(self.host.root, "diff", "--name-only", self.host.head, outputs[b]).split()),
                             [REPORT_SOURCE, SOURCE])
        else:
            self.assertEqual(git(self.host.root, "show", outputs[b] + ":" + SOURCE).rstrip("\n"), B_SOURCE.rstrip("\n"))
        # The model of B received the file as A left it, not the host base.
        self.assertEqual(len(self.upstream.calls), 2)
        files = [json.loads(json.loads(call["body"])["messages"][-1]["content"])["files"] for call in self.upstream.calls]
        if dag == "disjoint":
            # B may write only its own file, so its model sees that file as the host left it. The file of A
            # is in the workspace of B because B starts from the result commit of A.
            self.assertEqual(files, [{SOURCE: BASE_SOURCE}, {REPORT_SOURCE: BASE_REPORT_FILE}])
        else:
            self.assertEqual(files, [{SOURCE: BASE_SOURCE}, {SOURCE: A_SOURCE}])
        # The stored snapshot of B records the packet head as input and B's result as output.
        snapshot = self.rows("SELECT workspace_snapshot FROM factory.workspace_results WHERE run_id=%s", runs[b])[0][0]
        self.assertEqual((snapshot["input_head_sha"], snapshot["result_head_sha"]), (self.host.head, outputs[b]))
        # RED holds on the input of each node and GREEN on its result.
        self.assertEqual(self.check(self.host.head, GREEN)[0], 1)
        self.assertEqual(self.check(outputs[a], GREEN)[0], 0)
        self.assertEqual(self.check(outputs[a], REPORT_GREEN)[0], 1)
        self.assertEqual(self.check(outputs[b], REPORT_GREEN)[0], 0)


def sha256(text):
    import hashlib

    return hashlib.sha256(text.encode()).hexdigest()


if __name__ == "__main__":
    outcome = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([
        *map(NativeWriterChain, ("published_node_is_written_checked_and_completed",
                                 "answer_of_another_model_cannot_complete_the_run")),
        NativeDagChain("dependent_node_starts_from_the_accepted_result_of_its_parent"),
        NativeDagChain("dependent_node_with_its_own_file_inherits_the_parent_file")]))
    raise SystemExit(not outcome.wasSuccessful())
