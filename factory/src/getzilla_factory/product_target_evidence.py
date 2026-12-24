"""Resolve a current native Claw observation from confirmed lifecycle history.

The existing product-transition store remains the sole owner of lease, grant,
replay and external-write decisions. This resolver cannot accept a release.
"""
from uuid import UUID

from .contracts import HEX40, HEX64, canonical_digest
from .gf_target_observation import DeployRefused
from . import gf_target_observation as host
from .product_lifecycle import project_product_lifecycle


_REPOSITORY = "Dimkox/Getzilla"
_TARGET = "claw"
_MAX_EVENTS = 1000


class ClawTargetEvidence:
    """Trusted composition for the exact configured first native target."""

    def __init__(self, scope):
        repository, root, target, _ = scope
        if repository != _REPOSITORY or target != _TARGET or str(UUID(root)) != root:
            raise ValueError("native target scope invalid")
        self.root = root

    def _pending(self, cursor, root, *, failure=False):
        if root != self.root:
            return None
        cursor.execute("""SELECT i.intent_id,t.cost_limit_micros FROM factory.tasks t
            JOIN factory.accepted_intents i ON i.intent_id=t.intent_id AND i.repository_id=t.repository_id
            WHERE t.task_id=%s AND t.repository_id=%s""", (root, _REPOSITORY))
        row = cursor.fetchone()
        if row is None:
            return None
        intent, budget = str(row[0]), row[1]
        cursor.execute("""SELECT e.idempotency_key,e.metadata,c.request_digest,c.result
            FROM factory.task_events e
            LEFT JOIN factory.command_results c ON c.idempotency_key=e.idempotency_key
                AND c.actor_id=e.actor_id AND c.action=e.action
            WHERE e.task_id=%s AND e.action='product.transition.v1'
            ORDER BY e.event_sequence LIMIT %s""", (root, _MAX_EVENTS + 1))
        events, records = [], []
        pending = active = None
        for key, metadata, request_digest, result in cursor:
            if (len(events) >= _MAX_EVENTS or not isinstance(result, dict)
                    or set(result) != {"event", "projection"} or not isinstance(metadata, dict)
                    or not isinstance(request_digest, str) or not HEX64.fullmatch(request_digest.strip())
                    or not isinstance(metadata.get("evidence_digest"), str)
                    or not HEX64.fullmatch(metadata["evidence_digest"])):
                return None
            event, recorded_projection = result["event"], result["projection"]
            if (not isinstance(event, dict) or event.get("key") != key
                    or not isinstance(recorded_projection, dict)
                    or recorded_projection.get("revision") != len(events) + 1):
                return None
            kind = event.get("kind")
            if kind in ("acceptance", "target_observed", "product_failure"):
                reference = event.get("acceptance_ref" if kind == "acceptance" else "observation_ref")
                if not isinstance(reference, str) or not reference:
                    return None
                if metadata["evidence_digest"] != canonical_digest(dict(kind=kind, evidence_ref=reference)):
                    return None
                if request_digest.strip() != canonical_digest(dict(root=root,
                        expected_revision=event.get("expected_revision"), kind=kind,
                        evidence_ref=reference, target=_TARGET)):
                    return None
            if kind == "acceptance":
                release = event.get("release")
                if not isinstance(release, str) or not HEX40.fullmatch(release):
                    return None
                if recorded_projection.get("phase") != "observing":
                    return None
                pending = event
            elif (kind in ("target_observed", "product_failure") and pending is not None
                    and event.get("release") == pending["release"]):
                if kind == "target_observed":
                    active = pending
                pending = None
            events.append(event)
            records.append(recorded_projection)
        if not events:
            return None
        state = project_product_lifecycle(root, intent, _TARGET, budget, events)
        if records[-1] != state:
            return None
        if failure:
            # Only a successfully observed active release can fail.
            # Do not blame the old release for a new unresolved deployment.
            if (state["phase"] != "ready" or state["operational_health"] != "healthy"
                    or active is None or state["active_release"] != active["release"]):
                return None
            pending = active
        elif pending is None or state["phase"] != "observing":
            return None
        return dict(repository=_REPOSITORY, root=root, intent=intent, target=_TARGET,
                    revision=state["revision"], acceptance_ref=pending["acceptance_ref"],
                    release=pending["release"])

    def _reference(self, cursor, root):
        pending = self._pending(cursor, root)
        if pending is None:
            return None
        first = host.observe_factory_target(pending["release"])
        observed = host.recheck_factory_target(first)
        if (not isinstance(first, host.TargetObservation) or not isinstance(observed, host.TargetObservation)
                or first.release_sha != pending["release"] or observed.release_sha != pending["release"]
                or (first.worker_invocation, first.server_invocation) !=
                   (observed.worker_invocation, observed.server_invocation)):
            return None
        reference = canonical_digest(dict(contract="factory.claw.target-observation/v1", **pending,
            worker_invocation=observed.worker_invocation, server_invocation=observed.server_invocation))
        return pending, reference

    def reference(self, cursor, root):
        """Read-only reference preview; this conveys no authorization."""
        try:
            result = self._reference(cursor, root)
            return result[1] if result is not None else None
        except (ValueError, KeyError, TypeError, DeployRefused):
            return None

    def _failure_reference(self, cursor, root):
        active = self._pending(cursor, root, failure=True)
        if active is None:
            return None
        first = host.observe_factory_failure(active["release"])
        observed = host.recheck_factory_failure(first)
        if (not isinstance(first, host.TargetFailureObservation)
                or not isinstance(observed, host.TargetFailureObservation)
                or first.release_sha != active["release"] or observed.release_sha != active["release"]
                or (first.worker_invocation, first.restart_count, first.failure_epoch) !=
                   (observed.worker_invocation, observed.restart_count, observed.failure_epoch)):
            return None
        reference = canonical_digest(dict(contract="factory.claw.target-failure/v1", **active,
            worker_invocation=observed.worker_invocation, restart_count=observed.restart_count,
            failure_epoch=observed.failure_epoch, reason="worker.start-limit-hit"))
        return active, reference

    def failure_reference(self, cursor, root):
        """Read-only terminal failure reference; unknown and transient refuse."""
        try:
            result = self._failure_reference(cursor, root)
            return result[1] if result is not None else None
        except (ValueError, KeyError, TypeError, DeployRefused):
            return None

    def __call__(self, cursor, root, kind, evidence_ref):
        if (kind not in ("target_observed", "product_failure") or not isinstance(evidence_ref, str)
                or not HEX64.fullmatch(evidence_ref)):
            return None
        try:
            result = (self._failure_reference(cursor, root) if kind == "product_failure"
                      else self._reference(cursor, root))
            if result is not None and result[1] == evidence_ref:
                pending, reference = result
                evidence = dict(target=_TARGET, release=pending["release"], observation_ref=reference)
                if kind == "target_observed":
                    evidence["checks_passed"] = True
                return evidence
            return None
        except (ValueError, KeyError, TypeError, DeployRefused):
            return None
