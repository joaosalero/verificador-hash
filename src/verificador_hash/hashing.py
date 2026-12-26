"""Streaming file hashing with progress reporting, cancellation, and constant-time comparison."""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .constants import CHUNK_SIZE, HASHLIB_NAMES
from .validation import validate_input_file


class HashingCancelledError(Exception):
    """Raised when a file hashing operation is cancelled via a threading.Event."""


class UnsupportedAlgorithmError(ValueError):
    """Raised when a requested hash algorithm is unknown or unavailable in hashlib."""


@dataclass(frozen=True)
class HashResult:
    """Atomic snapshot of a file digest and its open-descriptor stat metadata."""

    path: Path
    algorithm: str
    digest: str
    size_bytes: int
    created_timestamp: float
    modified_timestamp: float


def create_hasher(algorithm: str) -> Any:
    """Return a new hashlib object for the configured algorithm name."""
    internal_name = HASHLIB_NAMES.get(algorithm)
    if internal_name is None:
        raise UnsupportedAlgorithmError(
            f"{algorithm} não é um algoritmo suportado. Selecione uma das opções disponíveis."
        )
    try:
        return hashlib.new(internal_name)
    except ValueError as exc:
        raise UnsupportedAlgorithmError(
            f"{algorithm} não está disponível nesta instalação do Python. "
            "Selecione outro algoritmo somente se a fonte publicar o hash correspondente."
        ) from exc


def get_expected_hex_length(algorithm: str) -> int:
    """Return the expected hexadecimal digest length for the given algorithm."""
    return create_hasher(algorithm).digest_size * 2


def compute_file_hash_result(
    path: str | Path,
    algorithm: str = "SHA-256",
    *,
    chunk_size: int = CHUNK_SIZE,
    progress_callback: Callable[[float], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> HashResult:
    """Compute the digest and capture stat metadata from the same open file descriptor."""
    if chunk_size <= 0:
        raise ValueError("chunk_size deve ser um inteiro positivo.")

    resolved_path = validate_input_file(path)
    hasher = create_hasher(algorithm)
    bytes_read = 0

    with resolved_path.open("rb") as handle:
        stat = os.fstat(handle.fileno())
        total_size = stat.st_size
        while chunk := handle.read(chunk_size):
            if cancel_event is not None and cancel_event.is_set():
                raise HashingCancelledError("Cálculo cancelado pelo usuário.")
            hasher.update(chunk)
            bytes_read += len(chunk)
            if progress_callback is not None:
                percent = (
                    100.0 if total_size == 0 else min(100.0, bytes_read * 100.0 / total_size)
                )
                progress_callback(percent)

    if cancel_event is not None and cancel_event.is_set():
        raise HashingCancelledError("Cálculo cancelado pelo usuário.")

    if total_size == 0 and progress_callback is not None:
        progress_callback(100.0)

    return HashResult(
        path=resolved_path,
        algorithm=algorithm,
        digest=hasher.hexdigest().upper(),
        size_bytes=stat.st_size,
        created_timestamp=stat.st_ctime,
        modified_timestamp=stat.st_mtime,
    )


def compute_file_hash(
    path: str | Path,
    algorithm: str = "SHA-256",
    *,
    chunk_size: int = CHUNK_SIZE,
    progress_callback: Callable[[float], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> str:
    """Compute the uppercase hexadecimal digest of a file using streaming reads."""
    return compute_file_hash_result(
        path,
        algorithm,
        chunk_size=chunk_size,
        progress_callback=progress_callback,
        cancel_event=cancel_event,
    ).digest


def compare_digests(expected: str, actual: str) -> bool:
    """Compare two hexadecimal digests in constant time."""
    return hmac.compare_digest(expected.strip().upper(), actual.strip().upper())
