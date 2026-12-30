"""Read-only native merge effect after independent protected authorization.

No merge mutation is provided. Only an exact two-parent integration preserving
the reviewed candidate tree is observed. A caller must bind the expectation
to its trusted authorization and persist the returned evidence if needed.
"""
from dataclasses import asdict, dataclass

from .contracts import HEX40, canonical_digest
from .github_delivery import DeliveryError, DeliverySubject
from .github_delivery_transport import GhBranchTransport, _MARKER
from .models import Actor


@dataclass(frozen=True)
class MergeExpectation:
    subject: DeliverySubject
    proposal_number: int
    merge_sha: str
    merge_tree: str

    def __post_init__(self):
        if (not isinstance(self.subject, DeliverySubject)
                or type(self.proposal_number) is not int or self.proposal_number <= 0
                or any(not isinstance(value, str) or not HEX40.fullmatch(value)
                       for value in (self.merge_sha, self.merge_tree))
                or self.merge_sha in (self.subject.base_sha, self.subject.head_sha)):
            raise DeliveryError("merge_expectation_invalid")

    def record(self):
        return {"contract": "factory.github.merge-observe/v1", "subject": asdict(self.subject),
                "proposal_number": self.proposal_number, "merge_sha": self.merge_sha,
                "merge_tree": self.merge_tree}

    @property
    def operation_key(self):
        return canonical_digest(self.record())


@dataclass(frozen=True)
class MergedEffectObservation:
    expectation: MergeExpectation
    observed_base_tip: str

    def __post_init__(self):
        if (not isinstance(self.expectation, MergeExpectation)
                or not isinstance(self.observed_base_tip, str) or not HEX40.fullmatch(self.observed_base_tip)):
            raise DeliveryError("merge_observation_invalid")

    @property
    def operation_key(self):
        return self.expectation.operation_key

    def to_dict(self):
        return {**self.expectation.record(), "observed_base_tip": self.observed_base_tip}


class VerifiedMergeAuthority:
    """Independently read the finalized workspace and semantic verdict.

    This is composed by the trusted host with existing role-separated service
    access and its external merge authority. It does not derive a grant from
    a continuation command, an observation's JSON or the model's claims.
    """

    def __init__(self, service, actor: Actor, external_grant):
        if (not isinstance(actor, Actor) or actor.kind != "operator"
                or not {"task:read", "semantic:read"} <= actor.scopes
                or not callable(external_grant)):
            raise DeliveryError("merge_verified_authority_unavailable")
        self.service, self.actor, self.external_grant = service, actor, external_grant

    def __call__(self, expectation):
        if not isinstance(expectation, MergeExpectation):
            raise DeliveryError("merge_expectation_invalid")
        subject = expectation.subject
        material = self.service.get_workspace_result(subject.task_id,
            subject.workspace_result_digest, actor=self.actor)
        if not isinstance(material, dict) or "result" not in material:
            raise DeliveryError("merge_verified_candidate_required")
        current = DeliverySubject.from_verified(self.service, material["result"],
            subject.subject_digest, base_ref=subject.base_ref, actor=self.actor)
        if current != subject:
            raise DeliveryError("merge_verified_candidate_mismatch")
        return self.external_grant(expectation, expectation.operation_key) is True


class GhMergeObserver:
    """Use the existing pinned transport only for read-only observation methods."""
    def __init__(self, transport):
        if not isinstance(transport, GhBranchTransport):
            raise DeliveryError("merge_transport_invalid")
        self.transport = transport

    def observe_merged(self, expectation, *, authority):
        if not isinstance(expectation, MergeExpectation) or authority(expectation) is not True:
            raise DeliveryError("merge_authority_refused")
        value = self.transport._subject(expectation.subject)
        current = self.transport.observe(value)
        if (current.repository_id != value.repository_id or current.base_ref != value.base_ref
                or current.head_ref != value.head_ref or current.head_sha not in (None, value.head_sha)
                or len(current.proposals) != 1):
            raise DeliveryError("merge_inventory_conflict")
        proposal = current.proposals[0]
        if (proposal.number, proposal.repository_id, proposal.base_ref, proposal.base_sha,
                proposal.head_ref, proposal.head_sha, proposal.operation_key, proposal.state) != (
                expectation.proposal_number, value.repository_id, value.base_ref, value.base_sha,
                value.head_ref, value.head_sha, value.operation_key, "CLOSED"):
            raise DeliveryError("merge_inventory_conflict")
        pr = self.transport._run("GET", f"repos/{value.repository_id}/pulls/{expectation.proposal_number}")
        commit = self.transport._run("GET", f"repos/{value.repository_id}/git/commits/{expectation.merge_sha}")
        try:
            base, head = pr["base"], pr["head"]
            marks = _MARKER.findall(pr["body"]) if isinstance(pr["body"], str) else []
            if (type(pr["number"]) is not int or pr["number"] != expectation.proposal_number
                    or pr["merged"] is not True or pr["state"] != "closed" or pr["draft"] is not False
                    or pr["merge_commit_sha"] != expectation.merge_sha
                    or base["repo"]["full_name"] != value.repository_id or head["repo"]["full_name"] != value.repository_id
                    or (base["ref"], base["sha"], head["ref"], head["sha"], marks) != (
                        value.base_ref, value.base_sha, value.head_ref, value.head_sha, [value.operation_key])):
                raise DeliveryError("merge_proposal_conflict")
            if (commit["sha"] != expectation.merge_sha or commit["tree"]["sha"] != expectation.merge_tree
                    or not isinstance(commit["parents"], list)
                    or [item["sha"] for item in commit["parents"]] != [value.base_sha, value.head_sha]):
                raise DeliveryError("merge_commit_conflict")
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise DeliveryError("merge_response_invalid") from exc
        git = self.transport._git
        if git("cat-file", "-t", expectation.merge_sha) != b"commit":
            raise DeliveryError("merge_local_commit_conflict")
        headers = git("cat-file", "-p", expectation.merge_sha).split(b"\n\n", 1)[0].splitlines()
        trees = [line for line in headers if line.startswith(b"tree ")]
        parents = [line for line in headers if line.startswith(b"parent ")]
        if (trees != [b"tree " + expectation.merge_tree.encode("ascii")]
                or parents != [b"parent " + sha.encode("ascii") for sha in (value.base_sha, value.head_sha)]
                or git("rev-parse", "--verify", value.head_sha + "^{tree}") != expectation.merge_tree.encode("ascii")):
            raise DeliveryError("merge_local_commit_conflict")
        git("merge-base", "--is-ancestor", value.base_sha, value.head_sha)
        # The independently observed protected base can have advanced since
        # this exact merge. Fetch only that observed object if not yet local;
        # ancestry and final ref identity still have to pass.
        try:
            tip_type=git("cat-file","-t",current.base_sha)
        except DeliveryError:
            self.transport.fetch_merge_object(value,current.base_sha)
            tip_type=git("cat-file","-t",current.base_sha)
        if tip_type!=b"commit":
            raise DeliveryError("merge_local_commit_conflict")
        git("merge-base", "--is-ancestor", expectation.merge_sha, current.base_sha)
        if self.transport._ref(value, value.base_ref) != current.base_sha:
            raise DeliveryError("merge_base_changed_during_observation")
        if authority(expectation) is not True:
            raise DeliveryError("merge_authority_refused")
        return MergedEffectObservation(expectation, current.base_sha)
