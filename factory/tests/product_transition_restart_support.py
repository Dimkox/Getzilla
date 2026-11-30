"""Run a disposable lifecycle command in a separate controller process."""

from multiprocessing import get_context

from getzilla_factory.contracts import canonical_digest
from getzilla_factory.service import FactoryService
from getzilla_factory.store import PostgresFactoryStore


def _transition(output, runtime_url, lease, actor):
    control = FactoryService(
        PostgresFactoryStore(runtime_url), product_grant_check=lambda actor, root: True,
        product_evidence=lambda *args: {"target": "disposable", "child": "probe-child", "cost": 1},
    )
    result = control.record_product_transition(
        lease, actor=actor, expected_revision=0, kind="child_usage", evidence_ref="probe-usage",
        idempotency_key=canonical_digest({"restart_probe": "product-transition", "root": lease.task_id}),
    )
    with control.store._transaction() as cursor:
        cursor.execute("""SELECT count(*), count(c.idempotency_key)
            FROM factory.task_events e LEFT JOIN factory.command_results c
            ON c.idempotency_key=e.idempotency_key AND c.actor_id=e.actor_id AND c.action=e.action
            WHERE e.task_id=%s AND e.action='product.transition.v1'""", (lease.task_id,))
        if cursor.fetchone() != (1, 1):
            raise RuntimeError("expected one stored lifecycle event and command")
    output.put(result)


def transition_in_fresh_process(runtime_url, lease, actor):
    context = get_context("spawn")
    with context.Manager() as manager:
        output = manager.Queue()
        process = context.Process(target=_transition, args=(output, runtime_url, lease, actor))
        process.start()
        process.join(30)
        if process.is_alive():
            process.kill()
            process.join()
        if process.exitcode != 0:
            raise RuntimeError("disposable lifecycle controller failed")
        return output.get(timeout=1)
