"""Windows DPAPI data protection with fail-closed behavior outside Windows."""

from __future__ import annotations

import ctypes
import sys
from typing import Protocol, runtime_checkable

from .constants import DPAPI_DESCRIPTION

CRYPTPROTECT_UI_FORBIDDEN: int = 0x01


class DpapiError(RuntimeError):
    """Raised when DPAPI encryption or decryption fails."""


class DpapiUnavailableError(DpapiError):
    """Raised when Windows DPAPI is invoked on a non-Windows platform."""


@runtime_checkable
class DataProtector(Protocol):
    """Protocol for protecting and unprotecting sensitive byte payloads."""

    def protect(self, data: bytes) -> bytes:
        """Encrypt or protect raw bytes."""
        ...

    def unprotect(self, data: bytes) -> bytes:
        """Decrypt or unprotect previously protected bytes."""
        ...


class WindowsDpapiProtector:
    """Native Windows DPAPI protector using CryptProtectData / CryptUnprotectData.

    Fails closed (raises DpapiUnavailableError) when called on non-Windows platforms.
    """

    def __init__(self, description: str = DPAPI_DESCRIPTION) -> None:
        self._description = description

    @staticmethod
    def _ensure_windows() -> None:
        if sys.platform != "win32" or not hasattr(ctypes, "windll"):
            raise DpapiUnavailableError(
                "A proteção DPAPI está disponível apenas no Windows."
            )

    @staticmethod
    def _make_blob_class() -> type[ctypes.Structure]:
        from ctypes import wintypes

        class _DataBlob(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_byte)),
            ]

        return _DataBlob

    def protect(self, data: bytes) -> bytes:
        """Protect bytes using Windows DPAPI tied to the current Windows user account."""
        self._ensure_windows()
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Os dados para proteção DPAPI devem ser bytes.")
        if not data:
            return b""

        blob_cls = self._make_blob_class()
        raw = ctypes.create_string_buffer(bytes(data), len(data))
        source = blob_cls(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_byte)))
        output = blob_cls()

        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(source),
            self._description,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output),
        )
        if not ok:
            raise DpapiError("Falha ao proteger dados com Windows DPAPI.") from ctypes.WinError()

        try:
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(output.pbData)

    def unprotect(self, data: bytes) -> bytes:
        """Unprotect bytes previously protected with Windows DPAPI."""
        self._ensure_windows()
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Os dados protegidos para DPAPI devem ser bytes.")
        if not data:
            return b""

        blob_cls = self._make_blob_class()
        raw = ctypes.create_string_buffer(bytes(data), len(data))
        source = blob_cls(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_byte)))
        output = blob_cls()

        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(source),
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output),
        )
        if not ok:
            raise DpapiError(
                "Falha ao descriptografar dados com Windows DPAPI."
            ) from ctypes.WinError()

        try:
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(output.pbData)
