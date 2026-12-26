"""JSON report export (full or redacted), signed .hash.json certificates, and verification."""

from __future__ import annotations

import hmac
import json
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .constants import SUPPORTED_DOCUMENTS
from .hashing import compare_digests, compute_file_hash
from .pdf_tools import mark_pdf  # re-exported for backward compatibility
from .storage import EvidenceStore
from .validation import validate_input_file, validate_output_path

__all__ = [
    "CertificateVerificationResult",
    "build_certificate",
    "export_report",
    "mark_pdf",
    "verify_certificate",
    "write_certificate",
]

_PUBLIC_REPORT_FIELDS: tuple[str, ...] = (
    "id",
    "sequence",
    "cataloged_utc",
    "file_name",
    "extension",
    "size_bytes",
    "file_created_utc",
    "file_modified_utc",
    "algorithm",
    "digest",
    "previous_signature",
    "signature",
    "app_version",
)


@dataclass(frozen=True)
class CertificateVerificationResult:
    """Result of verifying a local .hash.json certificate."""

    signature_valid: bool
    in_catalog: bool
    file_matches: bool | None
    certificate: dict[str, Any]
    details: tuple[str, ...]


def export_report(
    store: EvidenceStore,
    row: Mapping[str, Any] | sqlite3.Row,
    destination: str | Path,
    *,
    redact_private: bool = False,
) -> Path:
    """Export a local integrity report for a catalog record as UTF-8 JSON.

    When ``redact_private=True``, omits the original path, owner, and notes.
    """
    dest_path = validate_output_path(destination)
    if redact_private:
        report_type = "Relatório local de integridade (redigido)"
        private_section: dict[str, Any] = {"redigido": True}
    else:
        report_type = "Relatório local de integridade"
        private_section = {
            "caminho_original": store.reveal(row["private_path"]),
            "responsavel_declarado": store.reveal(row["private_owner"]),
            "observacoes": store.reveal(row["private_notes"]),
        }

    report: dict[str, Any] = {
        "tipo": report_type,
        "aviso": "Detecta adulteração local; não equivale a carimbo do tempo certificado.",
        "registro": {field: row[field] for field in _PUBLIC_REPORT_FIELDS},
        "dados_privados": private_section,
        "exportado_utc": EvidenceStore.utc(),
    }
    dest_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return dest_path


def build_certificate(
    store: EvidenceStore,
    source: str | Path,
    record: Mapping[str, Any] | sqlite3.Row,
    *,
    owner: str = "",
    notes: str = "",
    page_hashes: Sequence[str] = (),
    marked_path: Path | None = None,
    marked_digest: str | None = None,
    marked_record: Mapping[str, Any] | sqlite3.Row | None = None,
) -> dict[str, Any]:
    """Build and sign a VerificadorHash-Certificate/1 dictionary."""
    source_path = validate_input_file(source)
    stat = source_path.stat()
    suffix = source_path.suffix.lower()

    certificate: dict[str, Any] = {
        "format": "VerificadorHash-Certificate/1",
        "created_utc": EvidenceStore.utc(),
        "source": {
            "name": source_path.name,
            "format": SUPPORTED_DOCUMENTS.get(suffix, "Arquivo genérico"),
            "extension": suffix,
            "size_bytes": stat.st_size,
            "created_utc": EvidenceStore.utc(stat.st_ctime),
            "modified_utc": EvidenceStore.utc(stat.st_mtime),
            "algorithm": record["algorithm"],
            "digest": record["digest"],
            "catalog_record_id": record["id"],
        },
        "page_hash_method": (
            "SHA-256 da serialização PDF da página original, antes do rodapé"
            if page_hashes
            else None
        ),
        "pages": [
            {"page": index + 1, "algorithm": "SHA-256", "digest": page_digest}
            for index, page_digest in enumerate(page_hashes)
        ],
        "marked_pdf": (
            None
            if marked_path is None or marked_record is None
            else {
                "name": marked_path.name,
                "algorithm": "SHA-256",
                "digest": marked_digest,
                "catalog_record_id": marked_record["id"],
            }
        ),
        "owner_declared": owner.strip(),
        "notes": notes.strip(),
        "privacy": "Gerado localmente; nenhum dado foi enviado à internet.",
        "evidence_notice": (
            "Registro local assinado; não equivale a carimbo do tempo certificado."
        ),
    }
    certificate["local_hmac_sha256_signature"] = store.sign_certificate(certificate)
    return certificate


def build_certificate_from_record(
    store: EvidenceStore,
    record: Mapping[str, Any] | sqlite3.Row,
    *,
    include_private: bool = True,
) -> dict[str, Any]:
    """Build and sign a certificate directly from a stored catalog record."""
    suffix = str(record["extension"] or "").lower()
    pages = store.get_page_hashes(str(record["id"]))
    owner = store.reveal(record["private_owner"]) if include_private else ""
    notes = store.reveal(record["private_notes"]) if include_private else ""

    certificate: dict[str, Any] = {
        "format": "VerificadorHash-Certificate/1",
        "created_utc": EvidenceStore.utc(),
        "source": {
            "name": record["file_name"],
            "format": SUPPORTED_DOCUMENTS.get(suffix, "Arquivo genérico"),
            "extension": suffix,
            "size_bytes": int(record["size_bytes"]),
            "created_utc": record["file_created_utc"],
            "modified_utc": record["file_modified_utc"],
            "algorithm": record["algorithm"],
            "digest": record["digest"],
            "catalog_record_id": record["id"],
        },
        "page_hash_method": (
            "SHA-256 da serialização PDF da página original, antes do rodapé"
            if pages
            else None
        ),
        "pages": [
            {
                "page": int(page["page_number"]),
                "algorithm": str(page["algorithm"]),
                "digest": str(page["digest"]),
            }
            for page in pages
        ],
        "marked_pdf": None,
        "owner_declared": owner.strip(),
        "notes": notes.strip(),
        "privacy": "Gerado localmente; nenhum dado foi enviado à internet.",
        "evidence_notice": (
            "Registro local assinado; não equivale a carimbo do tempo certificado."
        ),
    }
    certificate["local_hmac_sha256_signature"] = store.sign_certificate(certificate)
    return certificate


def write_certificate(
    store: EvidenceStore,
    source: str | Path,
    record: Mapping[str, Any] | sqlite3.Row,
    destination: str | Path,
    *,
    owner: str = "",
    notes: str = "",
    page_hashes: Sequence[str] = (),
    marked_path: Path | None = None,
    marked_digest: str | None = None,
    marked_record: Mapping[str, Any] | sqlite3.Row | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Build, sign, and save a .hash.json certificate to disk."""
    source_path = validate_input_file(source)
    dest_path = validate_output_path(destination, disallow_same_as=source_path)
    certificate = build_certificate(
        store,
        source_path,
        record,
        owner=owner,
        notes=notes,
        page_hashes=page_hashes,
        marked_path=marked_path,
        marked_digest=marked_digest,
        marked_record=marked_record,
    )
    dest_path.write_text(
        json.dumps(certificate, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return dest_path, certificate


def write_certificate_from_record(
    store: EvidenceStore,
    record: Mapping[str, Any] | sqlite3.Row,
    destination: str | Path,
    *,
    include_private: bool = True,
) -> tuple[Path, dict[str, Any]]:
    """Build, sign, and save a .hash.json certificate from an existing catalog record."""
    dest_path = validate_output_path(destination)
    certificate = build_certificate_from_record(
        store, record, include_private=include_private
    )
    dest_path.write_text(
        json.dumps(certificate, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return dest_path, certificate


def verify_certificate(
    store: EvidenceStore,
    certificate_path: str | Path,
    target_file: str | Path | None = None,
) -> CertificateVerificationResult:
    """Verify a .hash.json certificate signature, catalog presence, and optional target file."""
    cert_file = validate_input_file(certificate_path)
    raw_text = cert_file.read_text(encoding="utf-8")
    certificate = json.loads(raw_text)
    if not isinstance(certificate, dict):
        raise ValueError("Formato de certificado inválido: esperado objeto JSON.")

    provided_sig = certificate.get("local_hmac_sha256_signature")
    unsigned = {
        key: value
        for key, value in certificate.items()
        if key != "local_hmac_sha256_signature"
    }
    expected_sig = store.sign_certificate(unsigned)
    signature_valid = isinstance(provided_sig, str) and hmac.compare_digest(
        expected_sig, provided_sig.strip().upper()
    )

    details: list[str] = []
    if signature_valid:
        details.append("✓ Assinatura HMAC-SHA-256 local válida.")
    else:
        details.append("✕ Assinatura HMAC-SHA-256 local inválida ou adulterada.")

    source_info = certificate.get("source")
    if not isinstance(source_info, dict):
        raise ValueError("Certificado sem seção 'source' válida.")

    record_id = str(source_info.get("catalog_record_id", ""))
    cert_digest = str(source_info.get("digest", "")).strip().upper()
    cert_algo = str(source_info.get("algorithm", "")).strip()

    row = store.get(record_id) if record_id else None
    in_catalog = (
        row is not None
        and str(row["algorithm"]) == cert_algo
        and compare_digests(str(row["digest"]), cert_digest)
    )
    if in_catalog and row is not None:
        details.append(f"✓ Encontrado no catálogo local como evidência #{row['sequence']}.")
    elif row is not None:
        details.append("✕ ID encontrado no catálogo, mas algoritmo ou hash divergem.")
    else:
        details.append("✕ Registro não encontrado neste catálogo local.")

    file_matches: bool | None = None
    if target_file is not None:
        actual_digest = compute_file_hash(target_file, cert_algo)
        file_matches = compare_digests(cert_digest, actual_digest)
        if file_matches:
            details.append(f"✓ O arquivo no disco confere com o hash ({cert_algo}).")
        else:
            details.append(f"✕ O arquivo no disco NÃO confere com o hash ({cert_algo}).")

    return CertificateVerificationResult(
        signature_valid=signature_valid,
        in_catalog=in_catalog,
        file_matches=file_matches,
        certificate=certificate,
        details=tuple(details),
    )
