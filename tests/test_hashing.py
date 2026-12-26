"""Unit tests for verificador_hash.hashing."""

from __future__ import annotations

import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from verificador_hash.constants import ALGORITHMS, HASHLIB_NAMES
from verificador_hash.hashing import (
    HashingCancelledError,
    UnsupportedAlgorithmError,
    compare_digests,
    compute_file_hash,
    create_hasher,
    get_expected_hex_length,
)


class TestHashing(unittest.TestCase):
    def test_all_14_algorithms_match_hashlib(self) -> None:
        self.assertEqual(len(ALGORITHMS), 14)
        payload = b"Verificador Hash test payload 0123456789\n"
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(payload)

            for algorithm in ALGORITHMS:
                expected = (
                    hashlib.new(HASHLIB_NAMES[algorithm], payload).hexdigest().upper()
                )
                actual = compute_file_hash(sample, algorithm)
                self.assertEqual(actual, expected, msg=f"Mismatch for {algorithm}")
                self.assertEqual(len(actual), get_expected_hex_length(algorithm))

    def test_empty_file_and_progress_callback(self) -> None:
        progress: list[float] = []
        with tempfile.TemporaryDirectory() as tmp:
            empty_file = Path(tmp) / "empty.txt"
            empty_file.write_bytes(b"")
            digest = compute_file_hash(
                empty_file, "SHA-256", progress_callback=progress.append
            )
        self.assertEqual(digest, hashlib.sha256(b"").hexdigest().upper())
        self.assertEqual(progress, [100.0])

    def test_chunked_progress_reporting(self) -> None:
        progress: list[float] = []
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "chunked.bin"
            sample.write_bytes(b"A" * 100)
            digest = compute_file_hash(
                sample,
                "SHA-256",
                chunk_size=25,
                progress_callback=progress.append,
            )
        self.assertEqual(digest, hashlib.sha256(b"A" * 100).hexdigest().upper())
        self.assertEqual(progress, [25.0, 50.0, 75.0, 100.0])

    def test_cancellation_stops_hashing(self) -> None:
        cancel = threading.Event()
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "large.bin"
            sample.write_bytes(b"B" * 200)

            def cancel_after_first_chunk(_pct: float) -> None:
                cancel.set()

            with self.assertRaises(HashingCancelledError):
                compute_file_hash(
                    sample,
                    "SHA-256",
                    chunk_size=50,
                    progress_callback=cancel_after_first_chunk,
                    cancel_event=cancel,
                )

    def test_unknown_algorithm_raises(self) -> None:
        with self.assertRaises(UnsupportedAlgorithmError):
            create_hasher("BLAKE3")

    def test_unavailable_algorithm_in_hashlib_raises(self) -> None:
        with (
            mock.patch("verificador_hash.hashing.hashlib.new", side_effect=ValueError("disabled")),
            self.assertRaises(UnsupportedAlgorithmError),
        ):
            create_hasher("SHA-256")

    def test_invalid_chunk_size_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.bin"
            with self.assertRaises(FileNotFoundError):
                compute_file_hash(missing, "SHA-256")

            sample = Path(tmp) / "ok.bin"
            sample.write_bytes(b"ok")
            with self.assertRaises(ValueError):
                compute_file_hash(sample, "SHA-256", chunk_size=0)

    def test_compare_digests_constant_time(self) -> None:
        digest = hashlib.sha256(b"abc").hexdigest()
        self.assertTrue(compare_digests(digest.lower(), digest.upper()))
        self.assertTrue(compare_digests(f"  {digest} \n", digest.upper()))
        self.assertFalse(compare_digests("0" * 64, digest.upper()))


if __name__ == "__main__":
    unittest.main()
