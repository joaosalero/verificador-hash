"""Security, privacy, concurrency, and CLI hardening tests."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from verificador_hash.cli import main as cli_main
from verificador_hash.dpapi import CRYPTPROTECT_UI_FORBIDDEN
from verificador_hash.hashing import compute_file_hash_result
from verificador_hash.reporting import (
    export_report,
    verify_certificate,
    write_certificate,
    write_certificate_from_record,
)
from verificador_hash.storage import EvidenceStore
from verificador_hash.validation import parse_expected_hash


class _MemoryTestProtector:
    def protect(self, data: bytes) -> bytes:
        return b"ENC:" + data if data else b""

    def unprotect(self, data: bytes) -> bytes:
        if not data:
            return b""
        if not data.startswith(b"ENC:"):
            raise ValueError("Invalid test ciphertext")
        return data[4:]


class TestSecurityAndHardening(unittest.TestCase):
    def test_dpapi_ui_forbidden_flag_constant(self) -> None:
        self.assertEqual(CRYPTPROTECT_UI_FORBIDDEN, 0x01)

    def test_hash_result_atomic_fstat_metadata(self) -> None:
        payload = b"atomic-snapshot-payload"
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "evidence.bin"
            sample.write_bytes(payload)
            res = compute_file_hash_result(sample, "SHA-256")
            self.assertEqual(res.digest, hashlib.sha256(payload).hexdigest().upper())
            self.assertEqual(res.size_bytes, len(payload))
            self.assertEqual(res.path, sample.resolve())

            with EvidenceStore(data_dir=Path(tmp) / "store", protector=_MemoryTestProtector()) as store:
                rec = store.add(res.path, res.algorithm, res.digest, hash_result=res)
                self.assertEqual(rec["size_bytes"], len(payload))
                self.assertEqual(rec["digest"], res.digest)

    def test_concurrent_add_uses_begin_immediate_without_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "shared.bin"
            sample.write_bytes(b"concurrent")
            digest = hashlib.sha256(b"concurrent").hexdigest().upper()
            store_dir = root / "store"
            protector = _MemoryTestProtector()

            # Initialize store before spinning up threads
            with EvidenceStore(data_dir=store_dir, protector=protector):
                pass

            errors: list[Exception] = []

            def _worker(idx: int) -> None:
                try:
                    with EvidenceStore(data_dir=store_dir, protector=protector) as worker_store:
                        for j in range(5):
                            worker_store.add(
                                sample,
                                "SHA-256",
                                digest,
                                owner=f"w{idx}",
                                notes=f"item-{j}",
                            )
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            with EvidenceStore(data_dir=store_dir, protector=protector, read_only=True) as ro:
                audit = ro.audit_catalog()
                self.assertTrue(audit.ok, msg=audit.summary)
                self.assertEqual(audit.total_records, 20)
                self.assertEqual(audit.valid_records, 20)

    def test_audit_catalog_does_not_short_circuit_and_checks_page_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "doc.pdf"
            sample.write_bytes(b"%PDF-1.4")
            digest = hashlib.sha256(b"%PDF-1.4").hexdigest().upper()

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                rec1 = store.add(sample, "SHA-256", digest)
                rec2 = store.add(sample, "SHA-256", digest)
                store.add(sample, "SHA-256", digest)
                store.add(sample, "SHA-256", digest)
                store.add_page_hashes(rec1["id"], ["A" * 64, "B" * 64])

                # Tamper record #2 digest (signature invalid, link still intact)
                store.db.execute(
                    "UPDATE records SET digest = ? WHERE id = ?",
                    ("F" * 64, rec2["id"]),
                )
                # Tamper page #1 hash
                store.db.execute(
                    "UPDATE page_hashes SET digest = ? WHERE record_id = ? AND page_number = 1",
                    ("0" * 64, rec1["id"]),
                )
                # Insert orphan page_hash (bypassing FK enforcement check for forensic simulation)
                store.db.execute("PRAGMA foreign_keys=OFF")
                store.db.execute(
                    "INSERT INTO page_hashes VALUES (?, ?, ?, ?, ?, ?)",
                    ("orphan-id", "missing-record-id", 1, "SHA-256", "C" * 64, "BAD"),
                )

                audit = store.audit_catalog()
                self.assertFalse(audit.ok)
                self.assertEqual(audit.total_records, 4)
                self.assertEqual(audit.valid_records, 3)
                self.assertEqual(audit.invalid_record_sequences, (2,))
                self.assertEqual(audit.broken_link_sequences, ())
                self.assertEqual(audit.total_page_hashes, 3)
                self.assertEqual(audit.valid_page_hashes, 1)
                self.assertEqual(len(audit.invalid_page_hash_ids), 2)
                self.assertEqual(audit.orphan_page_hash_ids, ("orphan-id",))

    def test_sql_like_wildcards_are_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = root / "report_100%.txt"
            f2 = root / "reportX1000.txt"
            f1.write_text("1", encoding="utf-8")
            f2.write_text("2", encoding="utf-8")

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                store.add(f1, "SHA-256", hashlib.sha256(b"1").hexdigest().upper())
                store.add(f2, "SHA-256", hashlib.sha256(b"2").hexdigest().upper())
                hits = store.recent("100%")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["file_name"], "report_100%.txt")

    def test_parse_expected_hash_supports_gnu_bsd_and_spaced(self) -> None:
        digest = hashlib.sha256(b"linux-iso").hexdigest()
        # Raw lowercase
        val, note = parse_expected_hash(digest, 64)
        self.assertEqual(val, digest.upper())
        self.assertIsNone(note)
        # GNU SHA256SUMS line (binary marker *)
        val, note = parse_expected_hash(f"{digest} *ubuntu-24.04.iso", 64)
        self.assertEqual(val, digest.upper())
        self.assertEqual(note, "Linha de arquivo SUMS detectada")
        # BSD line
        val, note = parse_expected_hash(f"SHA256 (ubuntu.iso) = {digest}", 64)
        self.assertEqual(val, digest.upper())
        self.assertEqual(note, "Formato BSD detectado")
        # Spaced (certutil)
        spaced = " ".join(digest[i : i + 2] for i in range(0, 64, 2))
        val, note = parse_expected_hash(spaced, 64)
        self.assertEqual(val, digest.upper())
        self.assertEqual(note, "Espaços removidos")
        # Invalid inputs rejected
        with self.assertRaises(ValueError):
            parse_expected_hash("SHA256 (bad.iso) = NOTHEX", 64)
        with self.assertRaises(ValueError):
            parse_expected_hash("1234  short.iso", 64)

    def test_export_report_redacted_omits_all_private_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_file = root / "cliente-sigiloso.txt"
            secret_file.write_text("dados", encoding="utf-8")

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                rec = store.add(
                    secret_file,
                    "SHA-256",
                    hashlib.sha256(b"dados").hexdigest().upper(),
                    owner="SECRET_OWNER_TOKEN",
                    notes="SECRET_NOTES_TOKEN",
                )
                row = store.get(rec["id"])
                assert row is not None

                redacted_path = root / "redigido.json"
                export_report(store, row, redacted_path, redact_private=True)
                raw = redacted_path.read_text(encoding="utf-8")
                self.assertNotIn("SECRET_OWNER_TOKEN", raw)
                self.assertNotIn("SECRET_NOTES_TOKEN", raw)
                self.assertNotIn(str(secret_file.resolve()), raw)
                data = json.loads(raw)
                self.assertEqual(data["dados_privados"], {"redigido": True})

    def test_verify_certificate_valid_tampered_and_mismatched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "contrato.txt"
            sample.write_text("versao-1", encoding="utf-8")
            digest = hashlib.sha256(b"versao-1").hexdigest().upper()

            with EvidenceStore(data_dir=root / "store", protector=_MemoryTestProtector()) as store:
                rec = store.add(sample, "SHA-256", digest, owner="Alice")
                cert_path = root / "contrato.txt.hash.json"
                write_certificate(store, sample, rec, cert_path, owner="Alice")

                # Valid cert + matching file
                res = verify_certificate(store, cert_path, target_file=sample)
                self.assertTrue(res.signature_valid)
                self.assertTrue(res.in_catalog)
                self.assertTrue(res.file_matches)

                # Certificate from record works too
                rec_cert_path = root / "from-record.hash.json"
                write_certificate_from_record(store, rec, rec_cert_path, include_private=False)
                res_rec = verify_certificate(store, rec_cert_path)
                self.assertTrue(res_rec.signature_valid)
                self.assertTrue(res_rec.in_catalog)
                self.assertEqual(res_rec.certificate["owner_declared"], "")

                # File modified on disk
                sample.write_text("versao-ADULTERADA", encoding="utf-8")
                res_mod = verify_certificate(store, cert_path, target_file=sample)
                self.assertTrue(res_mod.signature_valid)
                self.assertFalse(res_mod.file_matches)

                # Tampered certificate HMAC
                cert_data = json.loads(cert_path.read_text(encoding="utf-8"))
                cert_data["notes"] = "injected"
                cert_path.write_text(json.dumps(cert_data), encoding="utf-8")
                res_bad = verify_certificate(store, cert_path)
                self.assertFalse(res_bad.signature_valid)

    def test_cli_algo_verify_and_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "f.bin"
            sample.write_bytes(b"hello-cli")
            sha512 = hashlib.sha512(b"hello-cli").hexdigest().upper()

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--version"])
            self.assertEqual(rc, 0)
            self.assertIn("Verificador Hash", buf.getvalue())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--algo", "SHA-512", str(sample), "--verify", f"{sha512}  f.bin"])
            self.assertEqual(rc, 0)
            self.assertIn("MATCH", buf.getvalue())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--algo", "SHA-512", str(sample), "--verify", "0" * 128])
            self.assertEqual(rc, 1)
            self.assertIn("MISMATCH", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
