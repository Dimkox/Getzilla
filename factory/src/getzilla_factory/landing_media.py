"""Bounded media preparation; PDF parsing runs in a separate constrained process."""

from __future__ import annotations

import base64
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time

from .landing_contracts import LandingContractError, strict_json_object
from .landing_normalizer import normalize_landing_text


PDF_WORKER = Path(__file__).resolve().parent / "resources/landing_pdf_worker.py"
PDF_DECODER_DIGEST = hashlib.sha256(PDF_WORKER.read_bytes()).hexdigest()
PDF_PAGES_WORKER = PDF_WORKER.with_name("landing_pdf_pages_worker.py")
PDF_PAGES_DECODER_DIGEST = "5ac10527f22d11646c0c3c657d62fcb78296a8f3666c9cdd091daf4c9ae9fd01"
PDF_PYPDF_VERSION = "7.4.2"
MAX_AUDIO_BASE64_BYTES = 10_000_000
MAX_IMAGE_BYTES = 20 * 1_048_576
_PDF_WORKER_ERRORS = frozenset({"pdf_encrypted", "pdf_page_limit", "pdf_empty_or_scanned", "pdf_text_limit",
                                "pdf_parser_unavailable", "pdf_sandbox_unavailable", "pdf_invalid"})


class LandingMediaError(RuntimeError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def media_preflight(source, media_kinds):
    if source.media_kind not in media_kinds:
        raise LandingMediaError("http_media_unsupported")
    if source.media_kind == "image" and (
        source.media_type not in {"image/png", "image/jpeg"} or source.byte_length > MAX_IMAGE_BYTES
    ):
        raise LandingMediaError("http_image_format_or_size")
    if source.media_kind == "audio" and (
        source.media_type not in {"audio/wav", "audio/mpeg"}
        or 4 * ((source.byte_length + 2) // 3) >= MAX_AUDIO_BASE64_BYTES
    ):
        raise LandingMediaError("http_audio_format_or_size")


def prepare_landing_media(source, blob):
    if source.media_kind in {"text", "docx"}:
        return normalize_landing_text(source.media_kind, blob)
    if source.media_kind == "pdf":
        return extract_pdf_text(blob)
    if source.media_kind in {"image", "audio"}:
        return {"media_type": source.media_type,
                "data_base64": base64.b64encode(blob).decode("ascii")}
    raise LandingMediaError("http_media_unsupported")


def _check_pdf_deadline(absolute_deadline: float | None) -> None:
    if absolute_deadline is not None and (type(absolute_deadline) not in (int, float)
                                          or not time.monotonic() < absolute_deadline < float("inf")):
        raise LandingMediaError("pdf_decoder_timeout")


def _run_pdf_worker(payload: bytes, worker: Path, worker_digest: str,
                    *, absolute_deadline: float | None = None) -> bytes:
    _check_pdf_deadline(absolute_deadline)
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= 20 * 1_048_576:
        raise LandingMediaError("pdf_input_limit")
    try:
        worker_bytes = worker.read_bytes()
    except OSError:
        raise LandingMediaError("pdf_decoder_unavailable") from None
    if hashlib.sha256(worker_bytes).hexdigest() != worker_digest:
        raise LandingMediaError("pdf_decoder_drift")
    _check_pdf_deadline(absolute_deadline)
    try:
        process = subprocess.Popen(
            (str(Path(sys.executable).absolute()), "-B", "-I", str(worker)),
            cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, close_fds=True,
        )
    except OSError:
        raise LandingMediaError("pdf_decoder_unavailable") from None
    with ExitStack() as cleanup:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                cleanup.callback(stream.close)
        cleanup.callback(process.wait)
        cleanup.callback(lambda: process.kill() if process.poll() is None else None)
        deadline = time.monotonic() + 20
        if absolute_deadline is not None:
            deadline = min(deadline, absolute_deadline)
        output = bytearray()
        stderr_bytes = 0
        offset = 0
        selector = selectors.DefaultSelector()
        cleanup.callback(selector.close)
        for stream, role, event in ((process.stdin, "input", selectors.EVENT_WRITE),
                                    (process.stdout, "output", selectors.EVENT_READ),
                                    (process.stderr, "error", selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event, role)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LandingMediaError("pdf_decoder_timeout")
            for key, _events in selector.select(min(remaining, 0.25)):
                stream, role = key.fileobj, key.data
                if role == "input":
                    try:
                        offset += os.write(stream.fileno(), payload[offset:offset + 65_536])
                    except BrokenPipeError:
                        offset = len(payload)
                    if offset == len(payload):
                        selector.unregister(stream)
                        stream.close()
                    continue
                chunk = os.read(stream.fileno(), 65_536)
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                elif role == "output":
                    output.extend(chunk)
                    if len(output) > 131_072:
                        raise LandingMediaError("pdf_decoder_output_limit")
                else:
                    stderr_bytes += len(chunk)
                    if stderr_bytes > 16_384:
                        raise LandingMediaError("pdf_decoder_error_limit")
        try:
            code = process.wait(timeout=max(0.001, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise LandingMediaError("pdf_decoder_timeout") from None
        if code != 0:
            raise LandingMediaError("pdf_decoder_unavailable")
        _check_pdf_deadline(absolute_deadline)
        return bytes(output)


def extract_pdf_text(payload: bytes) -> str:
    output = _run_pdf_worker(payload, PDF_WORKER, PDF_DECODER_DIGEST)
    try:
        document = strict_json_object(output, maximum=131_072)
    except (ValueError, RecursionError):
        raise LandingMediaError("pdf_decoder_protocol") from None
    version = document.get("schema_version")
    if type(version) is not int or version != 1:
        raise LandingMediaError("pdf_decoder_protocol")
    if set(document) == {"schema_version", "error"}:
        reason = document["error"]
        if type(reason) is str and reason in _PDF_WORKER_ERRORS:
            raise LandingMediaError(reason)
    if set(document) != {"schema_version", "text"}:
        raise LandingMediaError("pdf_decoder_protocol")
    text = document["text"]
    if not isinstance(text, str):
        raise LandingMediaError("pdf_decoder_protocol")
    try:
        encoded_text = text.encode("utf-8")
    except UnicodeError:
        raise LandingMediaError("pdf_decoder_protocol") from None
    try:
        return normalize_landing_text("text", encoded_text)
    except LandingContractError:
        raise LandingMediaError("pdf_decoder_protocol") from None


def extract_pdf_pages(payload: bytes, *, absolute_deadline: float | None = None) -> tuple[str, ...]:
    """Return page text in source order, including empty pages."""
    output = _run_pdf_worker(payload, PDF_PAGES_WORKER, PDF_PAGES_DECODER_DIGEST,
                             absolute_deadline=absolute_deadline)
    try:
        document = strict_json_object(output, maximum=131_072)
    except (ValueError, RecursionError):
        raise LandingMediaError("pdf_decoder_protocol") from None
    version = document.get("schema_version")
    if type(version) is not int or version != 2:
        raise LandingMediaError("pdf_decoder_protocol")
    if set(document) == {"schema_version", "error"}:
        reason = document["error"]
        if type(reason) is str and reason in _PDF_WORKER_ERRORS:
            raise LandingMediaError(reason)
    if set(document) != {"schema_version", "pages"}:
        raise LandingMediaError("pdf_decoder_protocol")
    pages = document["pages"]
    if type(pages) is not list or not 1 <= len(pages) <= 100 or any(type(page) is not str for page in pages):
        raise LandingMediaError("pdf_decoder_protocol")
    try:
        text = "\n".join(pages).encode("utf-8")
        if len(text) + 1 > 65_536:
            raise LandingMediaError("pdf_decoder_protocol")
        normalize_landing_text("text", text)
    except (UnicodeError, LandingContractError):
        raise LandingMediaError("pdf_decoder_protocol") from None
    _check_pdf_deadline(absolute_deadline)
    return tuple(pages)
