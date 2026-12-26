"""Verificador Hash — private digital evidence catalog and hash verifier."""

from .constants import (
    ALGORITHMS,
    APP_NAME,
    APP_VERSION,
    HASHLIB_NAMES,
    LEGACY_ALGORITHMS,
    SUPPORTED_DOCUMENTS,
)
from .hashing import (
    HashResult,
    compare_digests,
    compute_file_hash,
    compute_file_hash_result,
)
from .pdf_tools import PdfInspectionResult, inspect_pdf, strip_pdf_metadata
from .privacy_tools import (
    PrivacyInspectionResult,
    inspect_file,
    inspect_image,
    inspect_office,
    strip_file_metadata,
    strip_image_metadata,
    strip_office_metadata,
)
from .reporting import CertificateVerificationResult, export_report, verify_certificate
from .storage import CatalogAuditResult, EvidenceStore
from .validation import parse_expected_hash

__all__ = [
    "ALGORITHMS",
    "APP_NAME",
    "APP_VERSION",
    "HASHLIB_NAMES",
    "LEGACY_ALGORITHMS",
    "SUPPORTED_DOCUMENTS",
    "CatalogAuditResult",
    "CertificateVerificationResult",
    "EvidenceStore",
    "HashResult",
    "PdfInspectionResult",
    "PrivacyInspectionResult",
    "compare_digests",
    "compute_file_hash",
    "compute_file_hash_result",
    "export_report",
    "inspect_file",
    "inspect_image",
    "inspect_office",
    "inspect_pdf",
    "parse_expected_hash",
    "strip_file_metadata",
    "strip_image_metadata",
    "strip_office_metadata",
    "strip_pdf_metadata",
    "verify_certificate",
]
