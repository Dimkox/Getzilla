
"""Explicit text-only landing normalization on an isolated, qualified free proxy.

The trusted host must independently provision the dedicated free-only rotator
slot and its current catalog. This module neither provides authority nor
selects a paid provider, credentials, or an external endpoint.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import socket
import threading
import time

from .contracts import canonical_json
from .factory_stop import FactoryStopError, require_stop_capability
from .landing_contracts import LandingContractError, LandingProviderEvidenceV2, landing_digest, strict_json_object
from .landing_http import HTTP_NORMALIZER_PROMPT, HTTP_NORMALIZER_PROMPT_SHA256
from .landing_intake import PrivateLandingBlobStore
from .landing_media import LandingMediaError, media_preflight, prepare_landing_media
from .landing_normalizer import LANDING_NORMALIZATION_DRAFT_SCHEMA_SHA256, decode_landing_draft
from .landing_observation import LandingProviderObservation
from .landing_provider import LandingNormalizationOutcome, LandingProviderError, MAX_PROVIDER_OUTPUT_BYTES
from .model_proxy import (
    ModelProxyError, require_healthy_usage_journal, snapshot_usage_journal, trusted_proxy_socket,
)
from .packet_client import PROXY
from .settings import read_private_file

_FREE_MODEL = re.compile(r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*:free")
_SHARED_PROXY_DIR = Path(PROXY).parent
_ROUTE = "/chat/completions"
_HOST = "127.0.0.1:18791"
_MAX_BODY = 1_048_576
_MAX_HEAD = 16_384
_TOOL_DIGEST = hashlib.sha256(b"free-landing-v1:unix-only;no-tools;no-redirect;no-retry").hexdigest()
_DECODER_DIGEST = hashlib.sha256(b"free-landing-v1:strict-single-stop;matching-isolated-journal").hexdigest()


def _free_model(value):
    return isinstance(value, str) and len(value) <= 128 and _FREE_MODEL.fullmatch(value) is not None


def read_free_models(path):
    """Read the existing private, updater-qualified free candidate catalog."""
    try:
        lines = read_private_file(path, 65_536, single_link=True).decode("ascii").splitlines()
    except (UnicodeError, OSError, RuntimeError) as exc:
        raise ValueError("free_catalog_unavailable") from exc
    return tuple(line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#"))


@dataclass(frozen=True)
class FreeProxyLandingProfile:
    socket_path: Path
    models: tuple[str, ...]
    timeout_seconds: int = 60
    models_path: Path | None = None

    def __post_init__(self):
        if (type(self.models) is not tuple or not 1 <= len(self.models) <= 128
                or any(not _free_model(model) for model in self.models)
                or len(set(self.models)) != len(self.models)):
            raise ValueError("free_profile_models")
        if (type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= 300):
            raise ValueError("free_profile_deadline")
        if (not isinstance(self.socket_path, Path) or not self.socket_path.is_absolute()
                or ".." in self.socket_path.parts
                or self.socket_path.parent == _SHARED_PROXY_DIR
                or _SHARED_PROXY_DIR in self.socket_path.parents):
            raise ValueError("free_profile_socket")
        if self.models_path is not None and (
            not isinstance(self.models_path, Path) or not self.models_path.is_absolute()
            or ".." in self.models_path.parts or read_free_models(self.models_path) != self.models
        ):
            raise ValueError("free_catalog_mismatch")

    @classmethod
    def from_catalog(cls, socket_path, models_path):
        return cls(socket_path, read_free_models(models_path), models_path=models_path)

    @property
    def profile_digest(self):
        return landing_digest("free-proxy-profile", {
            "schema_version": 1, "socket_path": str(self.socket_path), "models": list(self.models),
            "models_path": str(self.models_path) if self.models_path is not None else None,
            "timeout_seconds": self.timeout_seconds, "media_kinds": ["text"],
            "request_bytes": _MAX_BODY, "response_bytes": _MAX_BODY, "output_tokens": 4096,
            "prompt_template_digest": HTTP_NORMALIZER_PROMPT_SHA256,
            "tool_policy_digest": _TOOL_DIGEST, "decoder_digest": _DECODER_DIGEST,
            "output_schema_digest": LANDING_NORMALIZATION_DRAFT_SCHEMA_SHA256,
        })


def _exchange(path, payload, timeout):
    deadline = time.monotonic() + timeout

    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError("free_deadline")
        return seconds

    head = (f"POST {_ROUTE} HTTP/1.1\r\nHost: {_HOST}\r\n"
            "Content-Type: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n").encode("ascii")
    raw = bytearray()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(remaining())
        client.connect(str(path))
        client.settimeout(remaining())
        client.sendall(head + payload)
        while True:
            client.settimeout(remaining())
            chunk = client.recv(min(65536, _MAX_BODY + _MAX_HEAD + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) > _MAX_BODY + _MAX_HEAD:
                raise LandingProviderError("free_response_size")
    headers, delimiter, body = bytes(raw).partition(b"\r\n\r\n")
    lines = headers.split(b"\r\n")
    if (not delimiter or len(headers) > _MAX_HEAD or len(body) > _MAX_BODY
            or lines[0].split()[:2] != [b"HTTP/1.1", b"200"]):
        raise LandingProviderError("free_response_http")
    fields = {}
    for line in lines[1:]:
        key, separator, value = line.partition(b":")
        key = key.lower()
        if not separator or key in fields or not re.fullmatch(rb"[a-z0-9-]+", key):
            raise LandingProviderError("free_response_header")
        fields[key] = value.strip()
    if (fields.get(b"content-length") != str(len(body)).encode()
            or b"transfer-encoding" in fields
            or fields.get(b"content-encoding", b"identity").lower() != b"identity"):
        raise LandingProviderError("free_response_header")
    return body


def _response_usage(answer):
    usage = answer.get("usage")
    if not isinstance(usage, dict):
        raise LandingProviderError("free_usage")
    details = usage.get("prompt_tokens_details", {})
    output = usage.get("completion_tokens_details", {})
    if not isinstance(details, dict) or not isinstance(output, dict):
        raise LandingProviderError("free_usage")
    counts = {
        "input_tokens": usage.get("prompt_tokens"),
        "output_tokens": usage.get("completion_tokens"),
        "reasoning_tokens": output.get("reasoning_tokens", 0),
        "cached_input_tokens": details.get("cached_tokens", 0),
        "cache_write_tokens": details.get("cache_write_tokens", 0),
    }
    if any(type(value) is not int or not 0 <= value <= 10_000_000 for value in counts.values()):
        raise LandingProviderError("free_usage")
    return counts


class FreeProxyLandingNormalizer:
    def __init__(self, profile: FreeProxyLandingProfile, *, clock=None):
        if type(profile) is not FreeProxyLandingProfile:
            raise ValueError("free_profile_required")
        from .model_writer import ModelProxyLock

        resolved = trusted_proxy_socket(profile.socket_path)
        if resolved.parent == _SHARED_PROXY_DIR or _SHARED_PROXY_DIR in resolved.parents:
            raise ValueError("free_profile_socket")
        self._profile = profile
        self._proxy_lock = ModelProxyLock(resolved)
        self._socket = resolved
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._serial = threading.Lock()

    @property
    def profile(self):
        return self._profile

    def close(self):
        """End the isolated slot's lifetime; no journal mutation."""
        with self._serial:
            if self._proxy_lock is not None:
                # The existing lifetime lock owns this read-only descriptor.
                self._proxy_lock._stream.close()
                self._proxy_lock = None

    def normalize(self, request, read_blob):
        with self._serial:
            return self._normalize(request, read_blob)

    def _normalize(self, request, read_blob):
        if request.profile_digest != self._profile.profile_digest:
            raise LandingProviderError("free_profile_mismatch")
        start = self._clock()
        request_digest = landing_digest("provider-request", {
            "profile_digest": request.profile_digest, "input_digest": request.source.input_digest,
        })
        response_digest = None
        dispatched = False
        counts = None
        actual_model = "unavailable"

        def terminal(reason, category):
            evidence = self._evidence(request, start, request_digest, response_digest,
                                      actual_model, counts, "provider_unavailable", reason)
            observation = LandingProviderObservation(
                evidence, category, dispatched,
                "reported" if counts is not None else "unavailable" if dispatched else "not_dispatched",
                counts["input_tokens"] if counts is not None else None if dispatched else 0,
                counts["output_tokens"] if counts is not None else None if dispatched else 0,
            )
            return LandingNormalizationOutcome(None, evidence, "needs_human", reason, observation)

        try:
            capability = require_stop_capability(request.stop_capability, input_digest=request.source.input_digest)
            media_preflight(request.source, ("text",))
            blob = read_blob()
            if (not isinstance(blob, bytes) or len(blob) != request.source.byte_length
                    or hashlib.sha256(blob).hexdigest() != request.source.content_sha256):
                raise LandingContractError("blob_digest_mismatch")
            PrivateLandingBlobStore._validate_shape(request.source.media_kind, request.source.media_type, blob)
            source_text = prepare_landing_media(request.source, blob)
        except FactoryStopError:
            return terminal("factory_stop_binding_required", "permission")
        except (LandingMediaError, LandingContractError, OSError):
            return terminal("free_input_unavailable", "input")

        payload = canonical_json({
            "model": self._profile.models[0], "stream": False, "max_tokens": 4096,
            "messages": [
                {"role": "system", "content": HTTP_NORMALIZER_PROMPT},
                {"role": "user", "content": canonical_json({
                    "protocol_version": 1, "profile_digest": request.profile_digest,
                    "input_digest": request.source.input_digest, "source_payload": source_text,
                    "source_content_sha256": request.source.content_sha256,
                }).decode("utf-8")},
            ],
        })
        if len(payload) > _MAX_BODY:
            return terminal("free_request_size", "input")
        request_digest = landing_digest("provider-request", {
            "profile_digest": request.profile_digest, "payload_sha256": hashlib.sha256(payload).hexdigest(),
        })
        try:
            if self._proxy_lock is None or trusted_proxy_socket(self._profile.socket_path) != self._socket:
                raise ModelProxyError("model_proxy_socket_untrusted")
            self._proxy_lock.verify_current()
            require_healthy_usage_journal(self._socket)
            _, offset, identity = snapshot_usage_journal(self._socket)
            if (self._profile.models_path is not None
                    and read_free_models(self._profile.models_path) != self._profile.models):
                return terminal("free_catalog_changed", "configuration")
        except (ModelProxyError, OSError, ValueError):
            return terminal("free_proxy_unavailable", "accounting")
        try:
            capability.check(input_digest=request.source.input_digest)
        except FactoryStopError:
            return terminal("factory_stop_changed", "permission")

        dispatched = True  # A failed exchange may already have reached the upstream.
        try:
            raw = _exchange(self._socket, payload, self._profile.timeout_seconds)
            response_digest = hashlib.sha256(raw).hexdigest()
            try:
                capability.check(input_digest=request.source.input_digest)
                stopped = False
            except FactoryStopError:
                stopped = True
            answer = strict_json_object(raw, maximum=_MAX_BODY)
            model = answer.get("model")
            if not _free_model(model) or model not in self._profile.models:
                return terminal("free_model_mismatch", "policy")
            observed = _response_usage(answer)
            self._proxy_lock.verify_current()
            records, _, _ = snapshot_usage_journal(self._socket, offset, expected_identity=identity)
            if (len(records) != 1 or records[0].get("complete") is not True
                    or records[0].get("method") != "POST" or records[0].get("path") != _ROUTE
                    or records[0].get("status") != 200 or records[0].get("model") != model
                    or records[0].get("usage") != observed):
                return terminal("free_usage_unconfirmed", "accounting")
            require_healthy_usage_journal(self._socket)
            actual_model, counts = model, observed
            if stopped:
                return terminal("factory_stop_changed", "permission")
            choices = answer.get("choices")
            if (not isinstance(choices, list) or len(choices) != 1
                    or not isinstance(choices[0], dict) or choices[0].get("finish_reason") != "stop"):
                return terminal("free_finish_reason", "protocol")
            message = choices[0].get("message")
            if (not isinstance(message, dict) or message.get("role", "assistant") != "assistant"
                    or message.get("tool_calls") or message.get("function_call")
                    or not isinstance(message.get("content"), str)):
                return terminal("free_answer_shape", "protocol")
            try:
                spec = decode_landing_draft(request.source.input_digest, message["content"].encode("utf-8"),
                                            maximum=MAX_PROVIDER_OUTPUT_BYTES)
            except (LandingContractError, LandingProviderError, ValueError):
                return terminal("free_draft_invalid", "draft")
            capability.check(input_digest=request.source.input_digest)
        except FactoryStopError:
            return terminal("factory_stop_changed", "permission")
        except (ModelProxyError, OSError, LandingContractError, LandingProviderError, ValueError):
            return terminal("free_outcome_unusable", "unknown")

        evidence = self._evidence(request, start, request_digest, response_digest,
                                  actual_model, counts, "normalized", "normalized")
        observation = LandingProviderObservation(evidence, "normalized", True, "reported",
                                                 counts["input_tokens"], counts["output_tokens"], 200)
        return LandingNormalizationOutcome(spec, evidence, "normalized", "normalized", observation)

    def _evidence(self, request, start, request_digest, response_digest, model, counts, disposition, reason):
        return LandingProviderEvidenceV2.from_facts({
            "schema_version": 2, "input_digest": request.source.input_digest,
            "profile_digest": self._profile.profile_digest, "provider_id": "openrouter-free",
            "model_id": model, "adapter_id": "unix-free-chat-completions", "adapter_version": "1.0.0",
            "prompt_template_digest": HTTP_NORMALIZER_PROMPT_SHA256, "tool_policy_digest": _TOOL_DIGEST,
            "output_schema_digest": LANDING_NORMALIZATION_DRAFT_SCHEMA_SHA256, "decoder_digest": _DECODER_DIGEST,
            "request_digest": request_digest, "response_digest": response_digest or landing_digest(
                "provider-response", {"reason": reason}),
            # V2 unavailable evidence has zero-valued placeholders; observation
            # distinguishes unknown from a verified zero and never reports it as such.
            "usage_input_units": counts["input_tokens"] if counts is not None else 0,
            "usage_output_units": counts["output_tokens"] if counts is not None else 0,
            "started_at": start.isoformat(), "completed_at": self._clock().isoformat(),
            "disposition": disposition,
        })
