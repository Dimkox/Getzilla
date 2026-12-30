"""Private host release reservation over Factory's immutable command ledger.

No transport, grant issuer or public endpoint is implemented here. A
reservation only records a one-shot intent; it is not release authorization.
The trusted host must compose authority and independent readback ports before
it can reserve work. An existing reservation always prevents redispatch.
"""

from dataclasses import asdict, dataclass
from hashlib import sha256
import re

from .contracts import HEX40, HEX64, canonical_digest
from .models import Actor


_REPOSITORY = "Dimkox/Getzilla"
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_STAGES = ("tag", "release", "observed", "asset_verified")


class ReleaseDispatchError(ValueError):
    pass


@dataclass(frozen=True)
class ReleaseIntent:
    version: str
    source_commit: str
    source_tree: str
    artifact_name: str
    artifact_sha256: str
    artifact_size: int

    def __post_init__(self):
        if (type(self.version) is not str or len(self.version) > 40 or not _VERSION.fullmatch(self.version)
                or any(type(value) is not str or not HEX40.fullmatch(value)
                       for value in (self.source_commit, self.source_tree))
                or type(self.artifact_name) is not str or self.artifact_name != f"getzilla-v{self.version}.zip"
                or type(self.artifact_sha256) is not str or not HEX64.fullmatch(self.artifact_sha256)
                or type(self.artifact_size) is not int or not 0 < self.artifact_size < 2**63):
            raise ReleaseDispatchError("release_intent_invalid")

    @property
    def tag(self):
        return "v" + self.version

    def key(self, stage):
        if stage not in _STAGES:
            raise ReleaseDispatchError("release_stage_invalid")
        # Never include the artifact in the key: a different artifact for the
        # same immutable version must conflict, not reserve another operation.
        return canonical_digest(dict(contract="factory.github.release-dispatch/v1",
                                     repository=_REPOSITORY, tag=self.tag, stage=stage))

    def request(self):
        return dict(repository=_REPOSITORY, tag=self.tag, **asdict(self))


@dataclass(frozen=True)
class ReleaseTagObservation:
    repository: str
    tag: str
    tag_object: str
    source_commit: str
    source_tree: str

    def matches(self, intent):
        return (all(type(value) is str for value in (self.repository, self.tag, self.source_commit, self.source_tree))
                and (self.repository, self.tag, self.source_commit, self.source_tree)
                == (_REPOSITORY, intent.tag, intent.source_commit, intent.source_tree)
                and type(self.tag_object) is str and HEX40.fullmatch(self.tag_object) is not None)


class ReleaseDispatchJournal:
    """Only trusted host code may construct the ports; never pass request callbacks.

    Authority is checked both before and under the existing transaction lock.
    The readback ports must independently observe exact provider state and
    return None when unavailable. No default capability or external write is
    installed by this module.
    """

    def __init__(self, store, actor, *, authority, observe_tag=None, observe_release=None):
        if (not isinstance(actor, Actor) or actor.kind != "operator"
                or "semantic:read" not in actor.scopes or _REPOSITORY not in actor.repositories
                or not callable(authority)
                or any(port is not None and not callable(port) for port in (observe_tag, observe_release))):
            raise ReleaseDispatchError("release_dispatch_host_invalid")
        self.store, self.actor = store, actor
        self.authority, self.observe_tag, self.observe_release = authority, observe_tag, observe_release

    @staticmethod
    def _action(stage):
        return f"github.release.{stage}/v1"

    @staticmethod
    def _require_intent(intent):
        if type(intent) is not ReleaseIntent:
            raise ReleaseDispatchError("release_intent_invalid")

    def _authorize(self, intent, stage):
        try:
            allowed = self.authority(intent, stage) is True
        except Exception as exc:
            raise ReleaseDispatchError("release_authority_refused") from exc
        if not allowed:
            raise ReleaseDispatchError("release_authority_refused")

    def _replay(self, cursor, intent, stage, *, authorize=None, request=None):
        return self.store._command_replay(
            cursor, intent.key(stage), self.actor, self._action(stage),
            intent.request() if request is None else request, authorize=authorize,
        )

    def _record(self, cursor, intent, stage, digest, result):
        self.store._record_command(cursor, intent.key(stage), self.actor, self._action(stage),
                                   digest, intent.key(stage), result)

    def _require_reservation(self, cursor, intent, stage):
        replay, prior, _ = self._replay(cursor, intent, stage)
        if not replay:
            raise ReleaseDispatchError(f"{stage}_reservation_missing")
        return self._checked_reservation(prior,intent,stage)

    @staticmethod
    def _checked_reservation(prior,intent,stage):
        fields = {"state", "request"} | ({"tag_object"} if stage == "release" else set())
        if (type(prior) is not dict or set(prior) != fields or prior["state"] != "reserved"
                or prior["request"] != intent.request()
                or (stage == "release" and (type(prior["tag_object"]) is not str
                                            or not HEX40.fullmatch(prior["tag_object"])))):
            raise ReleaseDispatchError("release_reservation_invalid")
        return prior

    def reservation_state(self,intent,stage):
        """Read exact ledger identity before preflight; never reserve or authorize a write."""
        self._require_intent(intent)
        if stage not in ("tag","release"):
            raise ReleaseDispatchError("release_stage_invalid")
        with self.store._transaction() as cursor:
            replay,prior,_=self._replay(cursor,intent,stage)
            if not replay:
                return "absent"
            self._checked_reservation(prior,intent,stage)
            return "unknown"

    def reserve(self, intent, stage):
        """Return reserved once; all matching retries are unknown, never dispatch."""
        self._require_intent(intent)
        if stage not in ("tag", "release"):
            raise ReleaseDispatchError("release_stage_invalid")
        self._authorize(intent, stage)
        with self.store._transaction() as cursor:
            if stage == "release":
                self._require_reservation(cursor, intent, "tag")
            replay, prior, digest = self._replay(
                cursor, intent, stage, authorize=lambda: self._authorize(intent, stage))
            if replay:
                self._checked_reservation(prior,intent,stage)
                return "unknown"
            result = dict(state="reserved", request=intent.request())
            if stage == "release":
                # Never create a release while the tag is absent or ambiguous.
                observation = self.observe_tag(intent) if self.observe_tag is not None else None
                if type(observation) is not ReleaseTagObservation or not observation.matches(intent):
                    raise ReleaseDispatchError("release_tag_readback_required")
                result["tag_object"] = observation.tag_object
                # A bounded provider observation can still cross the grant's
                # expiry window. Reserve only while the exact grant remains.
                self._authorize(intent, stage)
            self._record(cursor, intent, stage, digest, result)
        return "reserved"

    def _checked_observation(self, intent, prior):
        observed = self.observe_release(intent) if self.observe_release is not None else None
        if observed is None:
            return None
        facts = intent.request()
        expected = {key: value for key, value in facts.items() if key != "version"}
        expected.update(tag_object=prior["tag_object"],
                        url=f"https://github.com/{_REPOSITORY}/releases/tag/{intent.tag}")
        if (type(observed) is not dict or set(observed) != set(expected) | {"release_id", "asset_id"}
                or any(type(observed[key]) is not type(value) or observed[key] != value
                       for key, value in expected.items())
                or any(type(observed[key]) is not int or not 0 < observed[key] < 2**63
                       for key in ("release_id", "asset_id"))):
            raise ReleaseDispatchError("release_readback_invalid")
        return observed

    def _record_observed(self,cursor,intent,observed):
        request=dict(request=intent.request(),observation=observed)
        replay,_,digest=self._replay(cursor,intent,"observed",request=request)
        if not replay:
            self._record(cursor,intent,"observed",digest,dict(state="observed",observation=observed))

    def complete(self, intent):
        """Record exact metadata observation (legacy readback, not verified bytes)."""
        self._require_intent(intent)
        with self.store._transaction() as cursor:
            prior=self._require_reservation(cursor,intent,"release")
            observed=self._checked_observation(intent,prior)
            if observed is None:
                return "unknown"
            self._record_observed(cursor,intent,observed)
        return "observed"

    def complete_bytes(self,intent,reader):
        """Qualify bytes and exact provider IDs before any final journal write."""
        self._require_intent(intent)
        if not callable(reader):
            raise ReleaseDispatchError("release_asset_observer_required")
        with self.store._transaction() as cursor:
            prior=self._require_reservation(cursor,intent,"release")
            observed=self._checked_observation(intent,prior)
            if observed is None:
                return "unknown",None
            # A release and asset identity is immutable for this receipt; the
            # independent downloader must read that exact observation, not a
            # new same-name asset encountered after the metadata check.
            raw=reader(intent,dict(observed))
            if raw is None:
                return "unknown",None
            if type(raw) is not bytes or len(raw)!=intent.artifact_size or sha256(raw).hexdigest()!=intent.artifact_sha256:
                raise ReleaseDispatchError("release_asset_bytes_mismatch")
            if self._checked_observation(intent,prior)!=observed:
                raise ReleaseDispatchError("release_asset_observation_changed")
            self._record_observed(cursor,intent,observed)
            proof=dict(state="asset_verified",observation=observed,bytes_sha256=intent.artifact_sha256,
                       bytes_size=intent.artifact_size)
            request=dict(request=intent.request(),proof=proof)
            replay,previous,digest=self._replay(cursor,intent,"asset_verified",request=request)
            if replay and previous!=proof:
                raise ReleaseDispatchError("release_asset_receipt_conflict")
            if not replay:
                self._record(cursor,intent,"asset_verified",digest,proof)
        return "observed",raw

    def verified_observation(self,intent):
        """Independently re-read the exact same byte-qualified provider identity."""
        self._require_intent(intent)
        with self.store._transaction() as cursor:
            prior=self._require_reservation(cursor,intent,"release")
            observed=self._checked_observation(intent,prior)
            if observed is None:
                raise ReleaseDispatchError("release_readback_unavailable")
            proof=dict(state="asset_verified",observation=observed,bytes_sha256=intent.artifact_sha256,
                       bytes_size=intent.artifact_size)
            request=dict(request=intent.request(),proof=proof)
            replay,previous,_=self._replay(cursor,intent,"asset_verified",request=request)
            if not replay or previous!=proof:
                raise ReleaseDispatchError("release_asset_receipt_unavailable")
            return observed
