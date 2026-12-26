"""Tests for privacy inspection and metadata stripping (Office/ODF stdlib + Images Pillow)."""

from __future__ import annotations

import importlib.util
import io
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from verificador_hash.cli import main as cli_main
from verificador_hash.constants import SUPPORTED_DOCUMENTS
from verificador_hash.hashing import compute_file_hash, compute_file_hash_result
from verificador_hash.privacy_tools import (
    inspect_file,
    inspect_image,
    inspect_office,
    strip_file_metadata,
    strip_image_metadata,
    strip_office_metadata,
    supports_inspection,
    supports_metadata_stripping,
)
from verificador_hash.storage import EvidenceStore

_HAS_PILLOW = importlib.util.find_spec("PIL") is not None


class _MemoryTestProtector:
    def protect(self, data: bytes) -> bytes:
        return b"ENC:" + data if data else b""

    def unprotect(self, data: bytes) -> bytes:
        if not data:
            return b""
        return data[4:]


class TestOfficeAndOdfPrivacy(unittest.TestCase):
    def _create_dirty_docx(self, path: Path) -> None:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
            )
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0" encoding="UTF-8"?><w:document><w:body>Conteudo real</w:body></w:document>',
            )
            zf.writestr(
                "docProps/core.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<cp:coreProperties '
                'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                '<dc:creator>Maria Secreta</dc:creator>'
                '<cp:lastModifiedBy>Joao Editor</cp:lastModifiedBy>'
                '<dc:title>Contrato Privado</dc:title>'
                '</cp:coreProperties>',
            )
            zf.writestr(
                "docProps/app.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                '<Company>Empresa XYZ</Company>'
                '<Manager>Diretor Secreto</Manager>'
                '</Properties>',
            )
            zf.writestr(
                "docProps/custom.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties">'
                '<property name="Cliente"><vt:lpwstr xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">Sigiloso</vt:lpwstr></property>'
                '</Properties>',
            )
            zf.writestr("word/vbaProject.bin", b"fake-macro-binary")
            zf.writestr(
                "word/_rels/document.xml.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Target="https://example.com/template.dotm" TargetMode="External"/>'
                '</Relationships>',
            )
            zf.writestr("word/comments.xml", "<comments/>")

    def _create_dirty_odt(self, path: Path) -> None:
        with zipfile.ZipFile(path, "w") as zf:
            mime_info = zipfile.ZipInfo("mimetype")
            mime_info.compress_type = zipfile.ZIP_STORED
            zf.writestr(mime_info, b"application/vnd.oasis.opendocument.text")
            zf.writestr("content.xml", "<office:document-content>Texto</office:document-content>")
            zf.writestr(
                "meta.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<office:document-meta '
                'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/" '
                'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" '
                'office:version="1.2">'
                '<office:meta>'
                '<meta:initial-creator>Autor ODT</meta:initial-creator>'
                '<dc:creator>Editor ODT</dc:creator>'
                '</office:meta>'
                '</office:document-meta>',
            )

    def test_expanded_supported_documents_and_capabilities(self) -> None:
        for ext in (".pptx", ".odt", ".ods", ".odp", ".jpg", ".png", ".webp", ".tiff", ".exe", ".deb", ".tar", ".eml", ".p7s", ".mp4"):
            self.assertIn(ext, SUPPORTED_DOCUMENTS)
        self.assertTrue(supports_inspection("relatorio.docx"))
        self.assertTrue(supports_metadata_stripping("foto.jpg"))
        self.assertFalse(supports_metadata_stripping("instalador.exe"))
        self.assertFalse(supports_metadata_stripping("assinatura.p7s"))

    def test_docx_inspect_strip_and_end_to_end_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "contrato.docx"
            clean = root / "contrato-limpo.docx"
            self._create_dirty_docx(dirty)
            original_bytes = dirty.read_bytes()
            original_hash = compute_file_hash(dirty, "SHA-256")

            before = inspect_office(dirty)
            self.assertEqual(before.kind, "office")
            self.assertIn("core.xml:creator", before.metadata)
            self.assertIn("app.xml:Company", before.metadata)
            self.assertTrue(any("Macros" in f for f in before.risk_flags))
            self.assertTrue(any("External" in f for f in before.risk_flags))
            self.assertTrue(any("Comentários" in f for f in before.risk_flags))

            # Must refuse overwrite
            with self.assertRaises(ValueError):
                strip_office_metadata(dirty, dirty)

            out = strip_office_metadata(dirty, clean)
            self.assertEqual(out, clean.resolve())
            self.assertEqual(dirty.read_bytes(), original_bytes)

            after = inspect_office(clean)
            self.assertEqual(after.metadata, {})

            # Document content must stay intact
            with zipfile.ZipFile(clean, "r") as zf:
                self.assertIn(b"Conteudo real", zf.read("word/document.xml"))

            clean_result = compute_file_hash_result(clean, "SHA-256")
            self.assertNotEqual(clean_result.digest, original_hash)

            # Catalog clean file and verify chain
            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                rec = store.add(
                    clean_result.path,
                    clean_result.algorithm,
                    clean_result.digest,
                    hash_result=clean_result,
                )
                self.assertEqual(rec["digest"], clean_result.digest)
                self.assertTrue(store.audit_catalog().ok)

    def test_odt_preserves_mimetype_stored_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "nota.odt"
            clean = root / "nota-limpo.odt"
            self._create_dirty_odt(dirty)

            before = inspect_file(dirty)
            self.assertTrue(any("initial-creator" in k for k in before.metadata))

            strip_file_metadata(dirty, clean)
            after = inspect_office(clean)
            self.assertEqual(after.metadata, {})

            with zipfile.ZipFile(clean, "r") as zf:
                infos = zf.infolist()
                self.assertEqual(infos[0].filename, "mimetype")
                self.assertEqual(infos[0].compress_type, zipfile.ZIP_STORED)
                self.assertIn(b"Texto", zf.read("content.xml"))

    def test_zip_slip_detected_and_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evil = root / "evil.docx"
            clean = root / "out.docx"
            with zipfile.ZipFile(evil, "w") as zf:
                zf.writestr("../escape.txt", b"boom")

            info = inspect_office(evil)
            self.assertTrue(any("Zip Slip" in f for f in info.risk_flags))

            with self.assertRaises(ValueError):
                strip_office_metadata(evil, clean)
            self.assertFalse(clean.exists())

    def test_zip_bomb_entry_limit_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bomb = root / "bomb.docx"
            clean = root / "out.docx"
            with zipfile.ZipFile(bomb, "w") as zf:
                zf.writestr("a.xml", b"<a/>")
                zf.writestr("b.xml", b"<b/>")

            with mock.patch("verificador_hash.privacy_tools.MAX_OFFICE_ZIP_ENTRIES", 1):
                with self.assertRaises(ValueError):
                    inspect_office(bomb)
                with self.assertRaises(ValueError):
                    strip_office_metadata(bomb, clean)

    def test_xml_dtd_xxe_flagged_and_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xxe = root / "xxe.docx"
            clean = root / "out.docx"
            with zipfile.ZipFile(xxe, "w") as zf:
                zf.writestr(
                    "docProps/core.xml",
                    b'<?xml version="1.0"?>'
                    b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                    b'<cp:coreProperties>&xxe;</cp:coreProperties>',
                )

            info = inspect_office(xxe)
            self.assertTrue(any("DTD/ENTITY" in f for f in info.risk_flags))

            with self.assertRaises(ValueError):
                strip_office_metadata(xxe, clean)
            self.assertFalse(clean.exists())

    def test_cli_inspect_and_strip_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "cli.docx"
            clean = root / "cli-limpo.docx"
            self._create_dirty_docx(dirty)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--inspect", str(dirty)])
            self.assertEqual(rc, 0)
            self.assertIn("KIND=office", buf.getvalue())
            self.assertIn("core.xml:creator", buf.getvalue())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--strip-metadata", str(dirty), str(clean)])
            self.assertEqual(rc, 0)
            self.assertIn("SHA256=", buf.getvalue())
            self.assertTrue(clean.is_file())
            self.assertEqual(inspect_office(clean).metadata, {})


@unittest.skipUnless(_HAS_PILLOW, "Pillow not installed")
class TestImagePrivacy(unittest.TestCase):
    def test_jpeg_exif_gps_inspect_and_strip(self) -> None:
        from PIL import Image

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "foto.jpg"
            clean = root / "foto-limpo.jpg"

            img = Image.new("RGB", (64, 48), color=(45, 212, 160))
            exif = img.getexif()
            exif[315] = "Fotografo Secreto"  # Artist
            exif[271] = "Camera Marca X"  # Make
            exif[272] = "Modelo Y"  # Model
            exif[305] = "Editor Z"  # Software
            # Add GPSInfo IFD pointer / tag
            exif[34853] = {1: "N", 2: (40.0, 25.0, 0.0)}
            img.save(dirty, format="JPEG", exif=exif.tobytes())

            original_bytes = dirty.read_bytes()
            original_hash = compute_file_hash(dirty, "SHA-256")

            before = inspect_image(dirty)
            self.assertEqual(before.kind, "image")
            self.assertIn("EXIF:Artist", before.metadata)
            self.assertIn("EXIF:Make", before.metadata)
            self.assertTrue(any("GPS" in f for f in before.risk_flags))

            # Refuse overwrite
            with self.assertRaises(ValueError):
                strip_image_metadata(dirty, dirty)

            out = strip_image_metadata(dirty, clean)
            self.assertEqual(out, clean.resolve())
            self.assertEqual(dirty.read_bytes(), original_bytes)

            after = inspect_image(clean)
            self.assertEqual(after.summary_fields["Dimensões"], "64 × 48 px")
            self.assertEqual(after.metadata, {})
            self.assertEqual(after.risk_flags, ())
            self.assertNotEqual(compute_file_hash(clean, "SHA-256"), original_hash)

    def test_png_text_and_xmp_strip(self) -> None:
        from PIL import Image, PngImagePlugin

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "captura.png"
            clean = root / "captura-limpo.png"

            img = Image.new("RGBA", (32, 32), color=(109, 124, 255, 255))
            pnginfo = PngImagePlugin.PngInfo()
            pnginfo.add_text("Author", "Usuario Privado")
            pnginfo.add_text("Software", "Ferramenta Secreta")
            pnginfo.add_text("XML:com.adobe.xmp", "<x:xmpmeta>Dados</x:xmpmeta>")
            img.save(dirty, format="PNG", pnginfo=pnginfo)

            before = inspect_image(dirty)
            self.assertIn("INFO:Author", before.metadata)
            self.assertTrue(any("XMP" in f for f in before.risk_flags))

            strip_image_metadata(dirty, clean)
            after = inspect_image(clean)
            self.assertEqual(after.summary_fields["Dimensões"], "32 × 32 px")
            self.assertEqual(after.metadata, {})
            self.assertEqual(after.risk_flags, ())


if __name__ == "__main__":
    unittest.main()
