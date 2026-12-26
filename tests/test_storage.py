"""Unit tests for verificador_hash.storage."""

from __future__ import annotations

import hashlib
import hmac
import tempfile
import unittest
from pathlib import Path

from verificador_hash.hashing import compute_file_hash
from verificador_hash.storage import EvidenceStore


class _MemoryTestProtector:
    """Deterministic reversible protector for cross-platform unit tests."""

    def protect(self, data: bytes) -> bytes:
        return b"ENC:" + data if data else b""

    def unprotect(self, data: bytes) -> bytes:
        if not data:
            return b""
        if not data.startswith(b"ENC:"):
            raise ValueError("Invalid test ciphertext")
        return data[4:]


class TestEvidenceStore(unittest.TestCase):
    def test_add_verify_chain_and_reveal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file_a = root / "a.txt"
            file_b = root / "b.iso"
            file_a.write_text("alpha", encoding="utf-8")
            file_b.write_bytes(b"beta-image")

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                rec1 = store.add(
                    file_a,
                    "SHA-256",
                    compute_file_hash(file_a, "SHA-256"),
                    owner="Alice",
                    notes="Primeira evidência",
                )
                rec2 = store.add(
                    file_b,
                    "SHA-512",
                    compute_file_hash(file_b, "SHA-512"),
                    owner="Bob",
                    notes="ISO Linux",
                )

                self.assertEqual(rec1["sequence"], 1)
                self.assertEqual(rec1["previous_signature"], "GENESIS")
                self.assertEqual(rec2["sequence"], 2)
                self.assertEqual(rec2["previous_signature"], rec1["signature"])

                ok, count, detail = store.verify_chain()
                self.assertTrue(ok)
                self.assertEqual(count, 2)
                self.assertEqual(detail, "Catálogo íntegro")

                fetched = store.get(rec1["id"])
                self.assertIsNotNone(fetched)
                assert fetched is not None
                self.assertEqual(store.reveal(fetched["private_owner"]), "Alice")
                self.assertEqual(store.reveal(fetched["private_notes"]), "Primeira evidência")
                self.assertEqual(store.reveal(fetched["private_path"]), str(file_a.resolve()))

                matches = store.recent("b.iso")
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["id"], rec2["id"])

    def test_detects_tampered_digest_and_broken_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "doc.txt"
            sample.write_text("original", encoding="utf-8")

            store_dir = root / "store"
            with EvidenceStore(data_dir=store_dir, protector=_MemoryTestProtector()) as store:
                rec1 = store.add(sample, "SHA-256", compute_file_hash(sample, "SHA-256"))
                store.add(sample, "SHA-256", compute_file_hash(sample, "SHA-256"))

                # Tamper with digest of record #1
                store.db.execute(
                    "UPDATE records SET digest = ? WHERE id = ?",
                    ("0" * 64, rec1["id"]),
                )
                store.db.commit()

                ok, count, detail = store.verify_chain()
                self.assertFalse(ok)
                self.assertEqual(count, 1)
                self.assertIn("assinatura inválida", detail.lower())

    def test_detects_broken_previous_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "doc.txt"
            sample.write_text("original", encoding="utf-8")

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                store.add(sample, "SHA-256", compute_file_hash(sample, "SHA-256"))
                rec2 = store.add(sample, "SHA-256", compute_file_hash(sample, "SHA-256"))
                store.db.execute(
                    "UPDATE records SET previous_signature = 'TAMPERED' WHERE id = ?",
                    (rec2["id"],),
                )
                store.db.commit()

                ok, count, detail = store.verify_chain()
                self.assertFalse(ok)
                self.assertEqual(count, 1)
                self.assertIn("encadeamento interrompido", detail.lower())

    def test_page_hashes_and_backward_compatibility_v20_v221(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store_dir = root / "store"
            protector = _MemoryTestProtector()

            # Create store and insert synthetic v2.0 and v2.2.1 records using legacy canonical format
            with EvidenceStore(data_dir=store_dir, protector=protector) as store:
                key = store.key
                rec_v20 = {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "sequence": 1,
                    "cataloged_utc": "2026-08-26T10:00:00Z",
                    "file_name": "legacy-v20.pdf",
                    "extension": ".pdf",
                    "size_bytes": 1234,
                    "file_created_utc": "2026-08-26T09:00:00Z",
                    "file_modified_utc": "2026-08-26T09:30:00Z",
                    "algorithm": "SHA-256",
                    "digest": "A" * 64,
                    "private_path": protector.protect(b"C:\\legacy\\v20.pdf"),
                    "private_owner": protector.protect(b"operador-teste"),
                    "private_notes": protector.protect(b"v2.0 record"),
                    "previous_signature": "GENESIS",
                    "app_version": "2.0",
                }
                rec_v20["signature"] = (
                    hmac.new(key, EvidenceStore.canonical(rec_v20), hashlib.sha256)
                    .hexdigest()
                    .upper()
                )

                rec_v221 = {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "sequence": 2,
                    "cataloged_utc": "2026-11-28T12:00:00Z",
                    "file_name": "legacy-v221.iso",
                    "extension": ".iso",
                    "size_bytes": 5678,
                    "file_created_utc": "2026-11-28T11:00:00Z",
                    "file_modified_utc": "2026-11-28T11:30:00Z",
                    "algorithm": "SHA-256",
                    "digest": "B" * 64,
                    "private_path": protector.protect(b"C:\\legacy\\v221.iso"),
                    "private_owner": protector.protect(b"operador-teste"),
                    "private_notes": protector.protect(b"v2.2.1 record"),
                    "previous_signature": rec_v20["signature"],
                    "app_version": "2.2.1",
                }
                rec_v221["signature"] = (
                    hmac.new(key, EvidenceStore.canonical(rec_v221), hashlib.sha256)
                    .hexdigest()
                    .upper()
                )

                for rec in (rec_v20, rec_v221):
                    store.db.execute(
                        "INSERT INTO records ("
                        "id, sequence, cataloged_utc, file_name, extension, size_bytes, "
                        "file_created_utc, file_modified_utc, algorithm, digest, "
                        "private_path, private_owner, private_notes, previous_signature, "
                        "signature, app_version"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            rec["id"],
                            rec["sequence"],
                            rec["cataloged_utc"],
                            rec["file_name"],
                            rec["extension"],
                            rec["size_bytes"],
                            rec["file_created_utc"],
                            rec["file_modified_utc"],
                            rec["algorithm"],
                            rec["digest"],
                            rec["private_path"],
                            rec["private_owner"],
                            rec["private_notes"],
                            rec["previous_signature"],
                            rec["signature"],
                            rec["app_version"],
                        ),
                    )
                store.db.commit()

                store.add_page_hashes(rec_v20["id"], ["C" * 64, "D" * 64])
                pages = store.get_page_hashes(rec_v20["id"])
                self.assertEqual(len(pages), 2)
                self.assertEqual(pages[0]["page_number"], 1)
                self.assertEqual(pages[1]["digest"], "D" * 64)

                # Append a v2.3.0 record onto the existing v2.0 -> v2.2.1 chain
                new_file = root / "v230.txt"
                new_file.write_text("v2.3.0", encoding="utf-8")
                rec_v230 = store.add(
                    new_file, "SHA-256", compute_file_hash(new_file, "SHA-256")
                )
                self.assertEqual(rec_v230["sequence"], 3)
                self.assertEqual(rec_v230["previous_signature"], rec_v221["signature"])

            # Verify strictly in read-only mode
            with EvidenceStore(data_dir=store_dir, protector=protector, read_only=True) as ro_store:
                ok, count, detail = ro_store.verify_chain()
                self.assertTrue(ok, msg=detail)
                self.assertEqual(count, 3)
                with self.assertRaises(PermissionError):
                    ro_store.add(new_file, "SHA-256", "E" * 64)


if __name__ == "__main__":
    unittest.main()
