"""Bounded child lifetime tests; no complex PDF input or real model calls."""

import selectors
import subprocess
import sys
import unittest
from unittest.mock import patch

from getzilla_factory import landing_media


class PdfChildLifetimeTests(unittest.TestCase):
    def test_successful_child_exchange_returns_text_and_closes_pipes(self):
        real_popen = subprocess.Popen
        children = []

        def dispose(process):
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()

        def spawn(*args, **kwargs):
            process = real_popen(
                (sys.executable, "-c", "import sys,json; sys.stdin.buffer.read(); "
                 "print(json.dumps({'schema_version':1,'text':'A bounded PDF brief'}))"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, close_fds=True,
            )
            children.append(process)
            self.addCleanup(dispose, process)
            return process

        with patch.object(landing_media.subprocess, "Popen", side_effect=spawn):
            self.assertEqual("A bounded PDF brief", landing_media.extract_pdf_text(b"%PDF-1.7\nsynthetic\n%%EOF"))
        self.assertEqual(0, children[0].poll())
        self.assertTrue(all(stream.closed for stream in
                            (children[0].stdin, children[0].stdout, children[0].stderr)))

    def test_selector_failures_terminate_reap_child_and_close_every_pipe(self):
        real_popen = subprocess.Popen
        real_selector = selectors.DefaultSelector
        for stage in ("construct", "register", "close"):
            with self.subTest(stage=stage):
                children = []

                def dispose(process):
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
                    for stream in (process.stdin, process.stdout, process.stderr):
                        stream.close()

                def spawn(*args, **kwargs):
                    process = real_popen(
                        (sys.executable, "-c", "import time; time.sleep(30)"),
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        start_new_session=True, close_fds=True,
                    )
                    children.append(process)
                    self.addCleanup(dispose, process)
                    return process

                class FailingSelector:
                    def __init__(self):
                        if stage == "construct":
                            raise OSError("selector construction")
                        self.inner = real_selector()

                    def register(self, *args):
                        if stage == "register":
                            raise OSError("selector registration")
                        return self.inner.register(*args)

                    def get_map(self):
                        return self.inner.get_map()

                    def select(self, timeout):
                        raise OSError("selector selection")

                    def close(self):
                        self.inner.close()
                        if stage == "close":
                            raise OSError("selector close")

                with patch.object(landing_media.subprocess, "Popen", side_effect=spawn), patch.object(
                    landing_media.selectors, "DefaultSelector", FailingSelector,
                ):
                    with self.assertRaises(OSError):
                        landing_media.extract_pdf_text(b"%PDF-1.7\nsynthetic\n%%EOF")
                self.assertEqual(1, len(children))
                self.assertIsNotNone(children[0].poll(), "PDF child survived the failure")
                self.assertTrue(all(stream.closed for stream in
                                    (children[0].stdin, children[0].stdout, children[0].stderr)))


class ExtractPdfTextProtocolFailureTests(unittest.TestCase):
    def test_corrupt_worker_output_raises_landing_media_error(self):
        with patch.object(landing_media, "_run_pdf_worker", return_value=b"no-json-here"):
            try:
                landing_media.extract_pdf_text(b"%PDF-corrupt")
            except landing_media.LandingMediaError as exc:
                self.assertEqual(exc.code, "pdf_decoder_protocol")
            except Exception:
                # No chained context: the printed failure starts with the frame of this method.
                raise AssertionError("extract_pdf_text did not raise LandingMediaError") from None
            else:
                raise AssertionError("extract_pdf_text did not raise")

    def test_invalid_normalized_pdf_text_uses_protocol_error(self):
        import json
        for invalid in ("   ", "a\x01b"):
            with self.subTest(invalid=invalid):
                output = json.dumps(
                    {"schema_version": 1, "text": invalid}
                ).encode("utf-8")
                with patch.object(landing_media, "_run_pdf_worker", return_value=output):
                    try:
                        landing_media.extract_pdf_text(b"%PDF-1.7")
                    except landing_media.LandingMediaError as exc:
                        self.assertEqual(exc.code, "pdf_decoder_protocol")
                    except Exception:
                        raise AssertionError(
                            "extract_pdf_text leaked non-domain error"
                        ) from None
                    else:
                        self.fail("extract_pdf_text accepted invalid text")
class SurrogatePdfTextTests(unittest.TestCase):
    def test_lone_surrogate_in_pdf_text_is_refused_with_protocol_error(self):
        output = b'{"schema_version": 1, "text": "line-\\ud800"}'
        with patch.object(landing_media, "_run_pdf_worker", return_value=output):
            try:
                landing_media.extract_pdf_text(b"%PDF-1.7")
            except landing_media.LandingMediaError as exc:
                self.assertEqual(exc.code, "pdf_decoder_protocol")
            except Exception:
                # No chained context: the printed failure starts with the frame of this method.
                raise AssertionError("extract_pdf_text did not raise LandingMediaError") from None
            else:
                raise AssertionError("extract_pdf_text did not raise")


class WorkerErrorValueTests(unittest.TestCase):
    def test_unhashable_worker_error_value_is_refused_with_protocol_error(self):
        for output in (b'{"schema_version": 1, "error": []}', b'{"schema_version": 1, "error": {}}'):
            with patch.object(landing_media, "_run_pdf_worker", return_value=output):
                try:
                    landing_media.extract_pdf_text(b"%PDF-1.7")
                except landing_media.LandingMediaError as exc:
                    self.assertEqual(exc.code, "pdf_decoder_protocol")
                except Exception:
                    # No chained context: the printed failure starts with the frame of this method.
                    raise AssertionError("extract_pdf_text did not raise LandingMediaError") from None
                else:
                    raise AssertionError("extract_pdf_text did not raise")


class PdfTextVersionTests(unittest.TestCase):
    def test_worker_version_must_be_integer_one(self):
        for version in (b"true", b"1.0"):
            for field in (b'"text":"Valid PDF brief"', b'"error":"pdf_invalid"'):
                with self.subTest(version=version, field=field):
                    output = b'{"schema_version":' + version + b',' + field + b'}'
                    with patch.object(landing_media, "_run_pdf_worker", return_value=output):
                        try:
                            landing_media.extract_pdf_text(b"%PDF-1.7")
                        except landing_media.LandingMediaError as exc:
                            self.assertEqual(exc.code, "pdf_decoder_protocol")
                        else:
                            self.fail("non-integer schema version accepted")

    def test_integer_version_preserves_text_and_known_error(self):
        with patch.object(landing_media, "_run_pdf_worker",
                          return_value=b'{"schema_version":1,"text":"Valid PDF brief"}'):
            self.assertEqual(landing_media.extract_pdf_text(b"%PDF-1.7"), "Valid PDF brief")
        with patch.object(landing_media, "_run_pdf_worker",
                          return_value=b'{"schema_version":1,"error":"pdf_invalid"}'):
            with self.assertRaisesRegex(landing_media.LandingMediaError, "^pdf_invalid$"):
                landing_media.extract_pdf_text(b"%PDF-1.7")


class PdfWorkerAvailabilityTests(unittest.TestCase):
    def test_missing_worker_is_domain_error_before_spawn(self):
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing-worker.py"
            for extractor, field in ((landing_media.extract_pdf_text, "PDF_WORKER"),
                                     (landing_media.extract_pdf_pages, "PDF_PAGES_WORKER")):
                with self.subTest(field=field), patch.object(landing_media, field, missing), patch.object(
                    landing_media.subprocess, "Popen"
                ) as spawn:
                    with self.assertRaisesRegex(landing_media.LandingMediaError, "^pdf_decoder_unavailable$"):
                        extractor(b"%PDF-1.7")
                    spawn.assert_not_called()

    def test_spawn_oserror_is_domain_error(self):
        for extractor in (landing_media.extract_pdf_text, landing_media.extract_pdf_pages):
            with self.subTest(extractor=extractor), patch.object(
                landing_media.subprocess, "Popen", side_effect=OSError("unavailable")
            ):
                with self.assertRaisesRegex(landing_media.LandingMediaError, "^pdf_decoder_unavailable$"):
                    extractor(b"%PDF-1.7")


if __name__ == "__main__":
    unittest.main()
