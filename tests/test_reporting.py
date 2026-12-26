"""Unit tests for verificador_hash.reporting."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from verificador_hash.hashing import compute_file_hash
from verificador_hash.reporting import export_report, mark_pdf, write_certificate
from verificador_hash.storage import EvidenceStore

_HAS_PDF_DEPS = (
    importlib.util.find_spec("pypdf") is not None
    and importlib.util.find_spec("reportlab") is not None
)


class _MemoryTestProtector:
    def protect(self, data: bytes) -> bytes:
        return b"ENC:" + data if data else b""

    def unprotect(self, data: bytes) -> bytes:
        if not data:
            return b""
        return data[4:]


class TestReporting(unittest.TestCase):
    def test_export_report_and_signed_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "imagem.iso"
            sample.write_bytes(b"fake-iso-content")

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                digest = compute_file_hash(sample, "SHA-256")
                record = store.add(
                    sample, "SHA-256", digest, owner="Analista", notes="Ubuntu ISO"
                )
                row = store.get(record["id"])
                assert row is not None

                report_path = root / "evidencia-1.json"
                export_report(store, row, report_path)
                report_data = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report_data["registro"]["digest"], digest)
                self.assertEqual(
                    report_data["dados_privados"]["responsavel_declarado"], "Analista"
                )
                self.assertEqual(
                    report_data["dados_privados"]["observacoes"], "Ubuntu ISO"
                )

                cert_path = root / "imagem.iso.hash.json"
                saved_path, cert = write_certificate(
                    store,
                    sample,
                    record,
                    cert_path,
                    owner="Analista",
                    notes="Ubuntu ISO",
                )
                self.assertEqual(saved_path, cert_path.resolve())
                self.assertEqual(cert["source"]["format"], "Imagem ISO")

                # Verify local HMAC-SHA-256 signature on certificate
                sig = cert["local_hmac_sha256_signature"]
                unsigned = {
                    k: v for k, v in cert.items() if k != "local_hmac_sha256_signature"
                }
                self.assertEqual(sig, store.sign_certificate(unsigned))

    @unittest.skipUnless(_HAS_PDF_DEPS, "pypdf and reportlab not installed")
    def test_mark_pdf_creates_marked_copy_and_protects_original(self) -> None:
        from pypdf import PdfReader
        from reportlab.pdfgen import canvas

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_pdf = root / "contrato.pdf"
            c = canvas.Canvas(str(source_pdf))
            c.drawString(72, 720, "Pagina 1")
            c.showPage()
            c.drawString(72, 720, "Pagina 2")
            c.save()

            original_bytes = source_pdf.read_bytes()
            marked_pdf = root / "contrato-com-hashes.pdf"

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                digest = compute_file_hash(source_pdf, "SHA-256")
                record = store.add(source_pdf, "SHA-256", digest, owner="Autor")

                # Must refuse to overwrite the original PDF
                with self.assertRaises(ValueError):
                    mark_pdf(source_pdf, source_pdf, record["id"], store=store)

                page_hashes = mark_pdf(source_pdf, marked_pdf, record["id"], store=store)
                self.assertEqual(len(page_hashes), 2)
                self.assertEqual(source_pdf.read_bytes(), original_bytes)
                self.assertTrue(marked_pdf.is_file())
                self.assertEqual(len(PdfReader(str(marked_pdf)).pages), 2)

                stored_pages = store.get_page_hashes(record["id"])
                self.assertEqual(len(stored_pages), 2)
                self.assertEqual(stored_pages[0]["digest"], page_hashes[0])
                self.assertEqual(stored_pages[1]["digest"], page_hashes[1])


if __name__ == "__main__":
    unittest.main()
