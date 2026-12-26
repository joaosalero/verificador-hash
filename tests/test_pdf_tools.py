"""Tests for PDF structural inspection, metadata stripping, and DoS-hardened marking."""

from __future__ import annotations

import importlib.util
import tempfile
import threading
import unittest
from pathlib import Path

from verificador_hash.hashing import HashingCancelledError, compute_file_hash
from verificador_hash.pdf_tools import inspect_pdf, mark_pdf, strip_pdf_metadata

_HAS_PDF_DEPS = (
    importlib.util.find_spec("pypdf") is not None
    and importlib.util.find_spec("reportlab") is not None
)


@unittest.skipUnless(_HAS_PDF_DEPS, "pypdf and reportlab not installed")
class TestPdfTools(unittest.TestCase):
    def _create_dirty_pdf(self, path: Path) -> None:
        from pypdf import PdfReader, PdfWriter
        from pypdf.generic import (
            DictionaryObject,
            NameObject,
            StreamObject,
            TextStringObject,
        )
        from reportlab.pdfgen import canvas

        base = path.with_suffix(".tmp.pdf")
        c = canvas.Canvas(str(base))
        c.setAuthor("Fulano de Tal")
        c.setTitle("Contrato Confidencial")
        c.setSubject("Dados Pessoais")
        c.setCreator("Editor Secreto")
        c.drawString(72, 720, "Pagina 1")
        c.showPage()
        c.drawString(72, 720, "Pagina 2")
        c.save()

        reader = PdfReader(str(base))
        writer = PdfWriter()
        writer.clone_document_from_reader(reader)
        writer.add_metadata(
            {
                "/Author": "Fulano de Tal",
                "/Title": "Contrato Confidencial",
                "/Subject": "Dados Pessoais",
                "/Creator": "Editor Secreto",
            }
        )
        js_action = DictionaryObject(
            {
                NameObject("/S"): NameObject("/JavaScript"),
                NameObject("/JS"): TextStringObject("app.alert('test');"),
            }
        )
        writer._root_object[NameObject("/OpenAction")] = js_action
        xmp_stream = StreamObject()
        xmp_stream._data = b"<x:xmpmeta>Fulano</x:xmpmeta>"
        xmp_stream[NameObject("/Type")] = NameObject("/Metadata")
        xmp_stream[NameObject("/Subtype")] = NameObject("/XML")
        writer._root_object[NameObject("/Metadata")] = writer._add_object(xmp_stream)

        with path.open("wb") as out:
            writer.write(out)
        base.unlink()

    def test_inspect_and_strip_pdf_metadata_and_active_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "cliente.pdf"
            clean = root / "cliente-limpo.pdf"
            self._create_dirty_pdf(dirty)
            original_bytes = dirty.read_bytes()
            original_hash = compute_file_hash(dirty, "SHA-256")

            before = inspect_pdf(dirty)
            self.assertEqual(before.page_count, 2)
            self.assertTrue(before.has_xmp_metadata)
            self.assertEqual(before.metadata.get("/Author"), "Fulano de Tal")
            self.assertEqual(before.metadata.get("/Creator"), "Editor Secreto")
            self.assertTrue(any("OpenAction" in f for f in before.risk_flags))
            self.assertTrue(any("JavaScript" in f for f in before.risk_flags))

            # Must refuse to overwrite original
            with self.assertRaises(ValueError):
                strip_pdf_metadata(dirty, dirty)

            out_path = strip_pdf_metadata(dirty, clean, remove_active_actions=True)
            self.assertEqual(out_path, clean.resolve())
            self.assertEqual(dirty.read_bytes(), original_bytes)

            after = inspect_pdf(clean)
            self.assertEqual(after.page_count, 2)
            self.assertFalse(after.has_xmp_metadata)
            for personal_key in ("/Author", "/Creator", "/Title", "/Subject", "/Keywords"):
                self.assertNotIn(personal_key, after.metadata)
            self.assertEqual(after.risk_flags, ())

            # Clean PDF hash must differ from dirty PDF hash
            clean_hash = compute_file_hash(clean, "SHA-256")
            self.assertNotEqual(clean_hash, original_hash)

    def test_mark_pdf_progress_cancel_and_max_pages_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "doc.pdf"
            marked = root / "doc-marcado.pdf"
            self._create_dirty_pdf(dirty)

            # Max pages guard
            with self.assertRaises(ValueError):
                mark_pdf(dirty, marked, "rec-1", max_pages=1)

            # Progress callback
            progress: list[float] = []
            hashes = mark_pdf(dirty, marked, "rec-1", progress_callback=progress.append)
            self.assertEqual(len(hashes), 2)
            self.assertTrue(progress)
            self.assertEqual(progress[-1], 100.0)

            # Cancellation removes/avoids partial output
            cancel = threading.Event()
            cancelled_out = root / "cancelled.pdf"

            def _cancel_midway(_pct: float) -> None:
                cancel.set()

            with self.assertRaises(HashingCancelledError):
                mark_pdf(
                    dirty,
                    cancelled_out,
                    "rec-2",
                    progress_callback=_cancel_midway,
                    cancel_event=cancel,
                )
            self.assertFalse(cancelled_out.exists())


if __name__ == "__main__":
    unittest.main()
