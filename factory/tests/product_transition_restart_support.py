"""Run a disposable lifecycle command in a separate controller process."""

import json
import os
import subprocess
import sys
from datetime import datetime

from getzilla_factory.models import Actor, LeaseGrant, RunRole
from getzilla_factory.service import FactoryService
from getzilla_factory.store import PostgresFactoryStore


def transition_in_fresh_process(runtime_url, lease, actor):
    command = {
        "lease": [lease.task_id, lease.run_id, lease.owner, lease.role.value,
                  lease.fence, lease.expires_at.isoformat(), lease.packet_digest],
        "actor": [actor.actor_id, actor.kind, sorted(actor.scopes), sorted(actor.repositories)],
    }
    return json.loads(subprocess.run(
        [sys.executable, "-m", "factory.tests.product_transition_restart_support"],
        input=json.dumps(command), text=True, stdout=subprocess.PIPE,
        env=dict(os.environ, FACTORY_PRODUCT_PROBE_RUNTIME_URL=runtime_url), check=True, timeout=30,
    ).stdout)


def assert_one_product_transition(owner_url, root):
    import psycopg

    with psycopg.connect(owner_url) as conn:
        counts = conn.execute("""SELECT count(*), count(c.idempotency_key)
            FROM factory.task_events e LEFT JOIN factory.command_results c
            ON c.idempotency_key=e.idempotency_key AND c.actor_id=e.actor_id AND c.action=e.action
            WHERE e.task_id=%s AND e.action='product.transition.v1'""", (root,)).fetchone()
    if counts != (1, 1):
        raise RuntimeError("lifecycle restart must retain one event and one command result")


if __name__ == "__main__":
    from getzilla_factory.contracts import canonical_digest

    command = json.load(sys.stdin)
    root, run, owner, role, fence, expiry, packet = command["lease"]
    name, kind, scopes, repositories = command["actor"]
    lease = LeaseGrant(root, run, owner, RunRole(role), fence, datetime.fromisoformat(expiry), packet)
    actor = Actor(name, kind, frozenset(scopes), frozenset(repositories))
    control = FactoryService(
        PostgresFactoryStore(os.environ["FACTORY_PRODUCT_PROBE_RUNTIME_URL"]),
        product_grant_check=lambda actor, root: True,
        product_evidence=lambda cursor, root, kind, reference: {
            "target": "disposable", "child": "probe-child", "cost": 1,
        },
    )
    result = control.record_product_transition(
        lease, actor=actor, expected_revision=0, kind="child_usage", evidence_ref="probe-usage",
        idempotency_key=canonical_digest({"restart_probe": "product-transition", "root": root}),
    )
    print(json.dumps(result))
