"""Input validation, path sanitization, and formatting helpers."""

from __future__ import annotations

import os
import re
from pathlib import Path

_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")
_BSD_HASH_PATTERN = re.compile(
    r"^(?:SHA-?(?:256|512|384|224|1)|SHA3-?(?:224|256|384|512)|"
    r"SHA512/(?:224|256)|BLAKE2[bs](?:-(?:256|512))?|MD5)"
    r"\s*\(.*\)\s*=\s*([0-9a-fA-F\s]+)$",
    re.IGNORECASE,
)
_GNU_SUMS_PATTERN = re.compile(r"^([0-9a-fA-F]+)\s+\*?(.+)$")


def normalize_expected_hash(value: str, hex_length: int) -> str:
    """Normalize an optional expected hexadecimal hash and validate its length and characters."""
    if not isinstance(value, str):
        raise TypeError("O hash esperado deve ser uma string.")
    if hex_length <= 0 or hex_length % 2 != 0:
        raise ValueError("O comprimento hexadecimal esperado deve ser um inteiro par positivo.")

    expected = re.sub(r"\s+", "", value)
    if expected and (len(expected) != hex_length or _HEX_PATTERN.fullmatch(expected) is None):
        raise ValueError(
            f"Informe somente os {hex_length} caracteres hexadecimais do hash, "
            "sem o nome do arquivo. Confira o algoritmo selecionado."
        )
    return expected.upper()


def parse_expected_hash(value: str, hex_length: int) -> tuple[str, str | None]:
    """Parse an optional expected hash from raw hex, spaced hex (certutil), BSD, or GNU SUMS lines.

    Returns a tuple of ``(normalized_uppercase_hex, extraction_note_or_none)``.
    Raises ``ValueError`` if the input cannot be cleanly parsed to exactly ``hex_length`` hex chars.
    """
    if not isinstance(value, str):
        raise TypeError("O hash esperado deve ser uma string.")
    if hex_length <= 0 or hex_length % 2 != 0:
        raise ValueError("O comprimento hexadecimal esperado deve ser um inteiro par positivo.")

    stripped = value.strip()
    if not stripped:
        return "", None

    bsd_match = _BSD_HASH_PATTERN.fullmatch(stripped)
    if bsd_match is not None:
        candidate = re.sub(r"\s+", "", bsd_match.group(1))
        if len(candidate) == hex_length and _HEX_PATTERN.fullmatch(candidate) is not None:
            return candidate.upper(), "Formato BSD detectado"
        raise ValueError(
            f"Linha BSD inválida: eram esperados {hex_length} caracteres hexadecimais."
        )

    sums_match = _GNU_SUMS_PATTERN.fullmatch(stripped)
    if sums_match is not None:
        candidate = sums_match.group(1)
        if len(candidate) == hex_length and _HEX_PATTERN.fullmatch(candidate) is not None:
            return candidate.upper(), "Linha de arquivo SUMS detectada"

    normalized = normalize_expected_hash(stripped, hex_length)
    note = "Espaços removidos" if normalized != stripped.upper() else None
    return normalized, note


def _clean_raw_path(raw_path: str | Path) -> str:
    if isinstance(raw_path, Path):
        cleaned = str(raw_path).strip()
    elif isinstance(raw_path, str):
        cleaned = raw_path.strip().strip('"').strip()
    else:
        raise TypeError("O caminho informado deve ser uma string ou pathlib.Path.")

    if not cleaned:
        raise ValueError("Nenhum caminho de arquivo foi informado.")
    if "\x00" in cleaned:
        raise ValueError("O caminho informado contém caractere nulo inválido.")
    return cleaned


def validate_input_file(raw_path: str | Path) -> Path:
    """Resolve and validate that an input path exists and points to a regular file."""
    cleaned = _clean_raw_path(raw_path)
    try:
        resolved = Path(cleaned).resolve(strict=True)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Arquivo não encontrado: {cleaned}") from exc
    except OSError as exc:
        raise ValueError(f"Caminho inválido ou inacessível: {cleaned}") from exc

    if not resolved.is_file():
        raise ValueError(f"O caminho informado não é um arquivo regular: {resolved}")
    return resolved


def validate_output_path(
    raw_path: str | Path,
    *,
    disallow_same_as: Path | None = None,
) -> Path:
    """Resolve and validate a destination file path, preventing overwrites of a protected source."""
    cleaned = _clean_raw_path(raw_path)
    try:
        resolved = Path(cleaned).resolve(strict=False)
    except OSError as exc:
        raise ValueError(f"Caminho de destino inválido: {cleaned}") from exc

    if resolved.exists() and resolved.is_dir():
        raise ValueError(f"O destino informado é um diretório, não um arquivo: {resolved}")

    if not resolved.parent.exists() or not resolved.parent.is_dir():
        raise ValueError(f"A pasta de destino não existe: {resolved.parent}")

    if disallow_same_as is not None:
        source_resolved = disallow_same_as.resolve(strict=False)
        same_target = os.path.normcase(str(resolved)) == os.path.normcase(str(source_resolved))
        if not same_target and resolved.exists() and source_resolved.exists():
            try:
                same_target = resolved.samefile(source_resolved)
            except OSError:
                same_target = False
        if same_target:
            raise ValueError("O arquivo de destino não pode sobrescrever o arquivo original.")

    return resolved


def format_human_size(size_bytes: int) -> str:
    """Format a byte count into a human-readable string."""
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
        raise ValueError("O tamanho em bytes deve ser um inteiro não negativo.")

    value = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"
