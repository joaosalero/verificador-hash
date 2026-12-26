"""Unit tests for verificador_hash.dpapi."""

from __future__ import annotations

import sys
import unittest

from verificador_hash.dpapi import (
    DpapiError,
    DpapiUnavailableError,
    WindowsDpapiProtector,
)


class TestWindowsDpapiProtector(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "Fail-closed non-Windows test")
    def test_fail_closed_outside_windows(self) -> None:
        protector = WindowsDpapiProtector()
        with self.assertRaises(DpapiUnavailableError):
            protector.protect(b"segredo")
        with self.assertRaises(DpapiUnavailableError):
            protector.unprotect(b"segredo")
        with self.assertRaises(DpapiUnavailableError):
            protector.protect(b"")

    @unittest.skipUnless(sys.platform == "win32", "Real Windows DPAPI round-trip test")
    def test_real_windows_dpapi_round_trip(self) -> None:
        protector = WindowsDpapiProtector()
        secret = b"Verificador Hash DPAPI round-trip test \xc3\xa7\xc3\xa3o"
        protected = protector.protect(secret)
        self.assertNotEqual(protected, secret)
        self.assertGreater(len(protected), len(secret))
        self.assertEqual(protector.unprotect(protected), secret)
        self.assertEqual(protector.protect(b""), b"")
        self.assertEqual(protector.unprotect(b""), b"")

        with self.assertRaises(DpapiError):
            protector.unprotect(b"not-a-valid-dpapi-blob")


if __name__ == "__main__":
    unittest.main()
