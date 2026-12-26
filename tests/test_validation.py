"""Unit tests for verificador_hash.validation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from verificador_hash.validation import (
    format_human_size,
    normalize_expected_hash,
    validate_input_file,
    validate_output_path,
)


class TestValidation(unittest.TestCase):
    def test_validate_input_file_resolves_and_strips_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "doc.txt"
            target.write_text("conteudo", encoding="utf-8")
            resolved = validate_input_file(f'  "{target}"  ')
            self.assertEqual(resolved, target.resolve())

    def test_validate_input_file_rejects_directory_empty_and_null_byte(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                validate_input_file(tmp)
            with self.assertRaises(ValueError):
                validate_input_file("   ")
            with self.assertRaises(ValueError):
                validate_input_file(f"{tmp}/bad\x00name.txt")
            with self.assertRaises(FileNotFoundError):
                validate_input_file(Path(tmp) / "missing.txt")

    def test_validate_output_path_prevents_overwriting_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "original.pdf"
            source.write_bytes(b"%PDF-1.4")
            with self.assertRaises(ValueError):
                validate_output_path(source, disallow_same_as=source)

            other = Path(tmp) / "original-com-hashes.pdf"
            self.assertEqual(
                validate_output_path(other, disallow_same_as=source),
                other.resolve(strict=False),
            )

    def test_validate_output_path_rejects_directory_and_missing_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                validate_output_path(tmp)
            with self.assertRaises(ValueError):
                validate_output_path(Path(tmp) / "no_such_dir" / "out.json")

    def test_normalize_expected_hash_accepts_whitespace_and_mixed_case(self) -> None:
        raw = "  a1b2 c3d4\n" + ("e5f6" * 14)
        normalized = normalize_expected_hash(raw, 64)
        self.assertEqual(len(normalized), 64)
        self.assertEqual(normalized, normalized.upper())
        self.assertEqual(normalize_expected_hash("   ", 64), "")

    def test_normalize_expected_hash_rejects_invalid_length_or_chars(self) -> None:
        with self.assertRaises(ValueError):
            normalize_expected_hash("ABCD", 64)
        with self.assertRaises(ValueError):
            normalize_expected_hash("Z" * 64, 64)
        with self.assertRaises(ValueError):
            normalize_expected_hash("SHA256=" + ("A" * 57), 64)

    def test_format_human_size(self) -> None:
        self.assertEqual(format_human_size(0), "0 B")
        self.assertEqual(format_human_size(512), "512 B")
        self.assertEqual(format_human_size(1024), "1.0 KB")
        self.assertEqual(format_human_size(1024 * 1024), "1.0 MB")
        with self.assertRaises(ValueError):
            format_human_size(-1)


if __name__ == "__main__":
    unittest.main()
