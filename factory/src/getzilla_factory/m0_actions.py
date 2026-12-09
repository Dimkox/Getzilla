"""Verify signed GitHub Actions observations without admitting them to M0.

The trusted verifier environment must provide /usr/bin/cosign with support
for Sigstore bundles and the installed cryptography X.509 parser. Neither
tool is selected from candidate configuration or PATH.
"""

import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import httpx


_REPOSITORY = "Dimkox/Getzilla"
_REPOSITORY_ID = 1404516308
_WORKFLOW = ".github/workflows/getzilla.yml"
_REF = "refs/heads/main"
_ISSUER = "https://token.actions.githubusercontent.com"
_IDENTITY = f"https://github.com/{_REPOSITORY}/{_WORKFLOW}@{_REF}"
_SHA = re.compile(r"[0-9a-f]{40}")
_MAX_SUBJECT = 4096
_MAX_BUNDLE = 256 * 1024
_MAX_RUN = 256 * 1024


class EvidenceError(ValueError):
    """The observation could not be authenticated."""


@dataclass(frozen=True)
class VerifiedActionsEvidence:
    sha: str
    run_id: int
    run_attempt: int
    subject_sha256: str


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("actions_evidence_duplicate_field")
        result[key] = value
    return result


def _decode(raw: bytes) -> dict:
    try:
        result = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError):
        raise EvidenceError("actions_evidence_invalid_json") from None
    if not isinstance(result, dict):
        raise EvidenceError("actions_evidence_invalid_json")
    return result


def _positive_id(value: object) -> bool:
    return type(value) is int and 1 <= value <= 2**63 - 1


def _read_run(run_id: int, attempt: int, transport: httpx.BaseTransport | None) -> dict:
    url = f"https://api.github.com/repos/{_REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}"
    headers = {"Accept": "application/vnd.github+json", "Accept-Encoding": "identity"}
    try:
        with httpx.Client(timeout=10, trust_env=False, follow_redirects=False, transport=transport) as client:
            with client.stream("GET", url, headers=headers) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise EvidenceError("actions_evidence_run_unavailable")
                raw = bytearray()
                for chunk in response.iter_bytes(chunk_size=16 * 1024):
                    if len(raw) + len(chunk) > _MAX_RUN:
                        raise EvidenceError("actions_evidence_run_too_large")
                    raw.extend(chunk)
    except httpx.HTTPError:
        raise EvidenceError("actions_evidence_run_unavailable") from None
    return _decode(bytes(raw))


def _certificate_values(bundle: bytes, expected: dict[int, str]) -> None:
    # Cryptography is provisioned in the trusted verifier environment. Never
    # substitute certificate-shape checks when the parser is unavailable.
    try:
        from cryptography import x509

        envelope = _decode(bundle)
        material = envelope.get("verificationMaterial")
        if (set(envelope) != {"mediaType", "verificationMaterial", "messageSignature"}
                or envelope["mediaType"] != "application/vnd.dev.sigstore.bundle.v0.3+json"
                or not isinstance(material, dict)
                or set(material) - {"certificate", "tlogEntries", "timestampVerificationData"}):
            raise EvidenceError("actions_evidence_bundle_shape_refused")
        if set(material["certificate"]) != {"rawBytes"}:
            raise EvidenceError("actions_evidence_bundle_shape_refused")
        encoded = material["certificate"]["rawBytes"]
        certificate = x509.load_der_x509_certificate(base64.b64decode(encoded, validate=True))
        for suffix, value in expected.items():
            oid = x509.ObjectIdentifier(f"1.3.6.1.4.1.57264.1.{suffix}")
            claim = certificate.extensions.get_extension_for_oid(oid).value
            encoded_value = value.encode("ascii")
            # Fulcio's emitted values here are shorter than 128 bytes.
            der_value = bytes((0x0C, len(encoded_value))) + encoded_value
            if not isinstance(claim, x509.UnrecognizedExtension) or claim.value != der_value:
                raise EvidenceError("actions_evidence_certificate_mismatch")
    except ImportError:
        raise EvidenceError("actions_evidence_certificate_parser_unavailable") from None
    except (ValueError, TypeError, KeyError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise EvidenceError("actions_evidence_certificate_refused") from None


def _verify_signature(subject: bytes, bundle: bytes) -> None:
    with TemporaryDirectory(prefix="factory-actions-evidence-") as directory:
        root = Path(directory)
        subject_path, bundle_path = root / "subject.json", root / "bundle.json"
        subject_path.write_bytes(subject)
        bundle_path.write_bytes(bundle)
        try:
            result = subprocess.run(
                (
                    "/usr/bin/cosign", "verify-blob",
                    "--certificate-identity", _IDENTITY,
                    "--certificate-oidc-issuer", _ISSUER,
                    "--bundle", str(bundle_path), str(subject_path),
                ),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
                env={"PATH": "/usr/bin:/bin", "HOME": str(root)}, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise EvidenceError("actions_evidence_signature_refused") from None
        if result.returncode:
            raise EvidenceError("actions_evidence_signature_refused")


def verify_actions_evidence(
    subject: bytes, bundle: bytes, *, expected_sha: str, transport: httpx.BaseTransport | None = None,
) -> VerifiedActionsEvidence:
    """Authenticate candidate evidence. The result is not a Factory intake authority."""
    if not (0 < len(subject) <= _MAX_SUBJECT and 0 < len(bundle) <= _MAX_BUNDLE):
        raise EvidenceError("actions_evidence_size_refused")
    if _SHA.fullmatch(expected_sha) is None:
        raise EvidenceError("actions_evidence_invalid_sha")
    data = _decode(subject)
    expected = {
        "schema_version": 1, "repository_id": _REPOSITORY_ID, "workflow": _WORKFLOW,
        "ref": _REF, "event": "push", "sha": expected_sha, "linux": "success", "windows": "success",
    }
    run_id, attempt = data.get("run_id"), data.get("run_attempt")
    if (set(data) != expected.keys() | {"run_id", "run_attempt"}
            or any(type(data[key]) is not type(value) or data[key] != value for key, value in expected.items())
            or not _positive_id(run_id) or not _positive_id(attempt)):
        raise EvidenceError("actions_evidence_subject_refused")
    _certificate_values(bundle, {
        8: _ISSUER, 9: _IDENTITY, 10: expected_sha, 11: "github-hosted",
        12: f"https://github.com/{_REPOSITORY}", 13: expected_sha, 14: _REF,
        15: str(_REPOSITORY_ID), 18: _IDENTITY, 19: expected_sha, 20: "push",
        21: f"https://github.com/{_REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}",
    })
    _verify_signature(subject, bundle)
    run = _read_run(run_id, attempt, transport)
    expected_run = {
        "id": run_id, "run_attempt": attempt, "head_sha": expected_sha, "event": "push",
        "path": _WORKFLOW, "head_branch": "main", "status": "completed",
    }
    if any(type(run.get(key)) is not type(value) or run[key] != value for key, value in expected_run.items()):
        raise EvidenceError("actions_evidence_run_mismatch")
    for field in ("repository", "head_repository"):
        repo = run.get(field)
        if not isinstance(repo, dict) or type(repo.get("id")) is not int or repo["id"] != _REPOSITORY_ID:
            raise EvidenceError("actions_evidence_repository_mismatch")
    return VerifiedActionsEvidence(expected_sha, run_id, attempt, hashlib.sha256(subject).hexdigest())
