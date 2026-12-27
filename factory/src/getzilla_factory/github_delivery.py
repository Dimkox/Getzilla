"""Exact candidate PR delivery with immutable preparation and observed effects.

This first T09 slice creates a draft only after the candidate branch already
exists at the exact verified SHA. Merge, branch publication and external
authority are distinct stages; this module never grants them.
"""
from dataclasses import asdict, dataclass
import re

from .contracts import HEX40, HEX64, canonical_digest
from .execution_contracts import WorkspaceResultV1
from .models import Actor
from .semantic_contracts import SemanticVerdictV1


class DeliveryError(RuntimeError):
    pass


_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")


def selected_linux_delivery_base(repository_id, base_ref):
    """The only authorized nondefault slash-qualified profile is existing Linux intake."""
    from .github_intake_context import REPOSITORY, LINUX_ONLY_BRANCH

    return repository_id == REPOSITORY and base_ref == LINUX_ONLY_BRANCH


@dataclass(frozen=True)
class DeliverySubject:
    repository_id: str
    task_id: str
    run_id: str
    fence: int
    workspace_result_digest: str
    subject_digest: str
    verdict_digest: str
    base_sha: str
    head_sha: str
    base_ref: str

    def __post_init__(self):
        if (not isinstance(self.repository_id, str) or not _REPO.fullmatch(self.repository_id)
                or any(not isinstance(value, str) or not _ID.fullmatch(value)
                       for value in (self.task_id, self.run_id))
                or type(self.fence) is not int or self.fence <= 0
                or any(not isinstance(value, str) or not HEX64.fullmatch(value)
                       for value in (self.workspace_result_digest, self.subject_digest, self.verdict_digest))
                or any(not isinstance(value, str) or not HEX40.fullmatch(value)
                       for value in (self.base_sha, self.head_sha))
                or self.base_sha == self.head_sha
                or not isinstance(self.base_ref, str) or (not _REF.fullmatch(self.base_ref)
                    and not selected_linux_delivery_base(self.repository_id, self.base_ref))
                or ".." in self.base_ref or self.base_ref.endswith((".", ".lock"))):
            raise DeliveryError("delivery_subject_invalid")

    @property
    def head_ref(self):
        return "factory/native/" + self.workspace_result_digest

    @property
    def operation_key(self):
        return canonical_digest(self.request())

    def request(self):
        return {"contract": "factory.github.proposal-create/v1", "subject": asdict(self)}

    @property
    def branch_operation_key(self):
        return canonical_digest(self.branch_request())

    def branch_request(self):
        return {"contract": "factory.github.branch-push/v1", "subject": asdict(self)}

    def ready_request(self, proposal_number):
        if type(proposal_number) is not int or proposal_number <= 0:
            raise DeliveryError("delivery_proposal_invalid")
        return {"contract": "factory.github.proposal-ready/v1", "subject": asdict(self),
                "proposal_number": proposal_number}

    def ready_operation_key(self, proposal_number):
        return canonical_digest(self.ready_request(proposal_number))

    @classmethod
    def from_verified(cls, service, result, subject_digest, *, base_ref, actor):
        if (not isinstance(result, WorkspaceResultV1) or not isinstance(actor, Actor)
                or actor.kind != "operator" or "semantic:read" not in actor.scopes
                or result.terminal_stage != "completed"
                or WorkspaceResultV1.from_facts(result.to_dict(include_digest=False)) != result):
            raise DeliveryError("delivery_verified_candidate_required")
        record = service.get_semantic_subject(result.task_id, subject_digest, actor=actor)
        binding, subject = record.binding, record.subject
        verdict_record = service.get_semantic_verdict(result.task_id, subject_digest, actor=actor)
        verdict = SemanticVerdictV1.from_dict(verdict_record["verdict"])
        verdict.validate_for(subject)
        if (verdict.decision != "pass" or verdict.digest != verdict_record["verdict_digest"]
                or verdict.subject_digest != subject_digest
                or (binding.task_id, binding.run_id, binding.workspace_result_digest, binding.exact_head_sha)
                != (result.task_id, result.run_id, result.workspace_result_digest, result.exact_head_sha)
                or subject.exact_head_sha != result.exact_head_sha
                or subject.exact_base_sha != binding.exact_base_sha
                or binding.repository_id not in actor.repositories):
            raise DeliveryError("delivery_verified_candidate_required")
        return cls(binding.repository_id, result.task_id, result.run_id, binding.fence,
            result.workspace_result_digest, subject_digest, verdict.digest,
            subject.exact_base_sha, result.exact_head_sha, base_ref)


class VerifiedDeliveryAuthority:
    """Trusted composition binds independent stored acceptance and external grant."""
    def __init__(self, service, result, actor, external_grant, *, proposal_number=None):
        self.service, self.result, self.actor, self.external_grant = service, result, actor, external_grant
        self.proposal_number = proposal_number

    def __call__(self, subject, operation_key):
        current = DeliverySubject.from_verified(self.service, self.result, subject.subject_digest,
            base_ref=subject.base_ref, actor=self.actor)
        allowed = {subject.operation_key, subject.branch_operation_key}
        if self.proposal_number is not None:
            allowed.add(subject.ready_operation_key(self.proposal_number))
        if current != subject or operation_key not in allowed:
            raise DeliveryError("delivery_subject_stale")
        return self.external_grant(subject, operation_key) is True


@dataclass(frozen=True)
class ProposalObservation:
    number: int
    repository_id: str
    base_ref: str
    base_sha: str
    head_ref: str
    head_sha: str
    operation_key: str
    state: str
    draft: bool


@dataclass(frozen=True)
class BranchObservation:
    repository_id: str
    base_ref: str
    base_sha: str
    head_ref: str
    head_sha: str


@dataclass(frozen=True)
class PublicationSnapshot:
    repository_id: str
    base_ref: str
    base_sha: str
    head_ref: str
    head_sha: str | None
    proposals: tuple[ProposalObservation, ...]


@dataclass(frozen=True)
class DeliveryStepResult:
    state: str
    operation_key: str
    repository_id: str
    base_sha: str
    head_sha: str
    proposal_number: int | None = None


def _exact_proposal(subject, pr, *, draft=True):
    return (isinstance(pr, ProposalObservation) and type(pr.number) is int and pr.number > 0
            and (pr.repository_id, pr.base_ref, pr.base_sha, pr.head_ref, pr.head_sha, pr.operation_key)
            == (subject.repository_id, subject.base_ref, subject.base_sha,
                subject.head_ref, subject.head_sha, subject.operation_key)
            and pr.state == "OPEN" and pr.draft is draft)


class PostgresDeliveryJournal:
    """Use Factory's existing immutable command_results, not a second ledger."""
    def __init__(self, store, actor: Actor):
        if not isinstance(actor, Actor) or actor.kind != "operator" or "semantic:read" not in actor.scopes:
            raise DeliveryError("delivery_actor_invalid")
        self.store, self.actor = store, actor

    def _validate(self, key, request):
        if not isinstance(request, dict) or set(request) not in ({"contract", "subject"},
                                                                {"contract", "subject", "proposal_number"}):
            raise DeliveryError("delivery_request_invalid")
        subject = DeliverySubject(**request["subject"])
        if request == subject.request() and key == subject.operation_key:
            kind = "proposal"
        elif request == subject.branch_request() and key == subject.branch_operation_key:
            kind = "branch"
        elif ("proposal_number" in request and request == subject.ready_request(request["proposal_number"])
              and key == subject.ready_operation_key(request["proposal_number"])):
            kind = "ready"
        else:
            raise DeliveryError("delivery_request_invalid")
        if subject.repository_id not in self.actor.repositories:
            raise DeliveryError("delivery_request_invalid")
        return subject, kind

    def _require_proposal(self, cursor, subject, number):
        expected = ProposalObservation(number, subject.repository_id, subject.base_ref, subject.base_sha,
            subject.head_ref, subject.head_sha, subject.operation_key, "OPEN", True)
        done_key = canonical_digest({"contract": "github.delivery.observed/v1", "operation_key": subject.operation_key})
        replay, result, _ = self.store._command_replay(cursor, done_key, self.actor,
            "github.delivery.observed/v1", {"request": subject.request(), "observation": asdict(expected)})
        if not replay or result != {"state": "proposal_observed", "observation": asdict(expected)}:
            raise DeliveryError("delivery_draft_unverified")
        return True

    def require_proposal(self, subject, number):
        self._validate(subject.operation_key, subject.request())
        subject.ready_request(number)
        with self.store._transaction() as cursor:
            return self._require_proposal(cursor, subject, number)

    def prepare(self, key, request):
        subject, kind = self._validate(key, request)
        with self.store._transaction() as cursor:
            if kind == "ready":
                self._require_proposal(cursor, subject, request["proposal_number"])
            replay, _, digest = self.store._command_replay(
                cursor, key, self.actor, "github.delivery.prepare/v1", request)
            if replay:
                return False
            self.store._record_command(cursor, key, self.actor, "github.delivery.prepare/v1",
                digest, key, {"state": "prepared", "request": request})
            return True

    def complete(self, key, request, observation):
        subject, kind = self._validate(key, request)
        exact_branch = BranchObservation(subject.repository_id, subject.base_ref, subject.base_sha,
            subject.head_ref, subject.head_sha)
        if kind == "ready":
            valid = (_exact_proposal(subject, observation, draft=False)
                     and observation.number == request["proposal_number"])
        else:
            valid = _exact_proposal(subject, observation) if kind == "proposal" else observation == exact_branch
        if not valid:
            raise DeliveryError("delivery_observation_invalid")
        done_key = canonical_digest({"contract": "github.delivery.observed/v1", "operation_key": key})
        data = {"request": request, "observation": asdict(observation)}
        with self.store._transaction() as cursor:
            if kind == "ready":
                self._require_proposal(cursor, subject, request["proposal_number"])
            prepared, _, _ = self.store._command_replay(
                cursor, key, self.actor, "github.delivery.prepare/v1", request)
            if not prepared:
                raise DeliveryError("delivery_prepare_missing")
            replay, _, digest = self.store._command_replay(
                cursor, done_key, self.actor, "github.delivery.observed/v1", data)
            if not replay:
                self.store._record_command(cursor, done_key, self.actor, "github.delivery.observed/v1",
                    digest, key, {"state": kind + "_observed", "observation": asdict(observation)})


class GitHubDelivery:
    def __init__(self, journal, transport):
        self.journal, self.transport = journal, transport

    def advance(self, subject: DeliverySubject, *, authority):
        return self._advance(subject, authority=authority, allow_create=True)

    def reconcile(self, subject: DeliverySubject, *, authority):
        """Read back an exact operation without initiating another external write."""
        return self._advance(subject, authority=authority, allow_create=False)

    def _advance(self, subject, *, authority, allow_create):
        if not isinstance(subject, DeliverySubject):
            raise DeliveryError("delivery_subject_invalid")
        key, request = subject.operation_key, subject.request()
        # The trusted host must independently bind its explicit external grant
        # and persisted verification to this exact operation before any write.
        if authority(subject, key) is not True:
            raise DeliveryError("delivery_authority_refused")

        def result(state, number=None):
            return DeliveryStepResult(state, key, subject.repository_id, subject.base_sha,
                subject.head_sha, number)

        def observe():
            try:
                snapshot = self.transport.observe(subject)
            except Exception:
                return result("unknown"), None
            if (not isinstance(snapshot, PublicationSnapshot)
                    or (snapshot.repository_id, snapshot.base_ref, snapshot.head_ref)
                    != (subject.repository_id, subject.base_ref, subject.head_ref)):
                return result("conflict"), None
            if snapshot.base_sha != subject.base_sha or snapshot.head_sha != subject.head_sha:
                return result("revalidate"), None
            if type(snapshot.proposals) is not tuple:
                return result("conflict"), None
            if not snapshot.proposals:
                return None, None
            if len(snapshot.proposals) != 1:
                return result("conflict"), None
            pr = snapshot.proposals[0]
            if not _exact_proposal(subject, pr):
                return result("conflict"), None
            return result("proposal_observed", pr.number), pr

        before, proposal = observe()
        if before is not None:
            if proposal is not None:
                self.journal.prepare(key, request)
                self.journal.complete(key, request, proposal)
            return before
        # Reservation is atomic and committed before the external call. A
        # restarted or concurrent worker may only observe; never create twice.
        if not allow_create or not self.journal.prepare(key, request):
            return result("unknown")
        # A concurrent external change during reservation must not create a
        # stale PR. Re-read before the one authorized attempt.
        current, proposal = observe()
        if current is not None:
            if proposal is not None:
                self.journal.complete(key, request, proposal)
            return current
        if authority(subject, key) is not True:
            raise DeliveryError("delivery_authority_refused")
        def reconcile_create_effect():
            after, proposal = observe()
            if proposal is not None:
                self.journal.complete(key, request, proposal)
            return after if after is not None else result("unknown")

        try:
            self.transport.create_draft(subject, key)
        except Exception:
            # A failed response does not prove that the external write failed.
            # Read back the exact effect without attempting creation again.
            return reconcile_create_effect()
        return reconcile_create_effect()


    def promote(self, subject, number, *, authority):
        return self._promote(subject, number, authority=authority, allow_write=True)

    def reconcile_ready(self, subject, number, *, authority):
        return self._promote(subject, number, authority=authority, allow_write=False)

    def _promote(self, subject, number, *, authority, allow_write):
        if not isinstance(subject, DeliverySubject):
            raise DeliveryError("delivery_subject_invalid")
        key, request = subject.ready_operation_key(number), subject.ready_request(number)
        if authority(subject, key) is not True:
            raise DeliveryError("delivery_authority_refused")
        if self.journal.require_proposal(subject, number) is not True:
            raise DeliveryError("delivery_draft_unverified")

        def result(state):
            return DeliveryStepResult(state, key, subject.repository_id, subject.base_sha, subject.head_sha, number)

        def observe():
            try:
                current = self.transport.observe_ready(subject, number)
            except Exception:
                return result("unknown"), None
            if (not isinstance(current, PublicationSnapshot)
                    or (current.repository_id, current.base_ref, current.head_ref)
                    != (subject.repository_id, subject.base_ref, subject.head_ref)
                    or current.head_sha != subject.head_sha):
                return result("conflict"), None
            if current.base_sha != subject.base_sha:
                return result("revalidate"), None
            if type(current.proposals) is not tuple or len(current.proposals) != 1:
                return result("conflict"), None
            proposal = current.proposals[0]
            if _exact_proposal(subject, proposal, draft=False) and proposal.number == number:
                return result("ready_observed"), proposal
            if not _exact_proposal(subject, proposal) or proposal.number != number:
                return result("conflict"), None
            return None, None

        def complete(observed, proposal):
            if proposal is not None:
                self.journal.prepare(key, request)
                self.journal.complete(key, request, proposal)
            return observed

        before, proposal = observe()
        if before is not None:
            return complete(before, proposal)
        if not allow_write or not self.journal.prepare(key, request):
            return result("unknown")
        current, proposal = observe()
        if current is not None:
            return complete(current, proposal)
        if authority(subject, key) is not True:
            raise DeliveryError("delivery_authority_refused")
        def reconcile_ready_effect():
            observed, proposal = observe()
            return complete(observed, proposal) if observed is not None else result("unknown")

        try:
            self.transport.mark_ready(subject, number, key)
        except Exception:
            # Lost response is not proof of failure; explicitly reconcile, never repeat.
            return reconcile_ready_effect()
        return reconcile_ready_effect()


class GitHubBranchDelivery:
    """One exact non-force branch publication, with the same durable journal."""
    def __init__(self, journal, transport):
        self.journal, self.transport = journal, transport

    def advance(self, subject: DeliverySubject, *, authority):
        return self._advance(subject, authority=authority, allow_push=True)

    def reconcile(self, subject: DeliverySubject, *, authority):
        return self._advance(subject, authority=authority, allow_push=False)

    def _advance(self, subject, *, authority, allow_push):
        if not isinstance(subject, DeliverySubject):
            raise DeliveryError("delivery_subject_invalid")
        key, request = subject.branch_operation_key, subject.branch_request()
        if authority(subject, key) is not True:
            raise DeliveryError("delivery_authority_refused")

        def result(state):
            return DeliveryStepResult(state, key, subject.repository_id, subject.base_sha, subject.head_sha)

        def observe():
            try:
                current = self.transport.observe(subject)
            except Exception:
                return result("unknown"), None
            if (not isinstance(current, PublicationSnapshot)
                    or (current.repository_id, current.base_ref, current.head_ref)
                    != (subject.repository_id, subject.base_ref, subject.head_ref)
                    or type(current.proposals) is not tuple
                    or any(not _exact_proposal(subject, pr) for pr in current.proposals)
                    or len(current.proposals) > 1):
                return result("conflict"), None
            if current.base_sha != subject.base_sha:
                return result("revalidate"), None
            if current.head_sha is None and not current.proposals:
                return None, None
            if current.head_sha != subject.head_sha:
                return result("conflict"), None
            return result("branch_observed"), BranchObservation(
                subject.repository_id, subject.base_ref, subject.base_sha, subject.head_ref, subject.head_sha)

        before, ref = observe()
        if before is not None:
            if ref is not None:
                self.journal.prepare(key, request)
                self.journal.complete(key, request, ref)
            return before
        if not allow_push or not self.journal.prepare(key, request):
            return result("unknown")
        current, ref = observe()
        if current is not None:
            if ref is not None:
                self.journal.complete(key, request, ref)
            return current
        if authority(subject, key) is not True:
            raise DeliveryError("delivery_authority_refused")
        def reconcile_push_effect():
            after, ref = observe()
            if ref is not None:
                self.journal.complete(key, request, ref)
            return after if after is not None else result("unknown")

        try:
            self.transport.push_exact(subject, key)
        except Exception:
            # The response may be lost after the write; observe without retrying.
            return reconcile_push_effect()
        return reconcile_push_effect()
