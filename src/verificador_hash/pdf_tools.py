"""PDF structural inspector, metadata stripper, and DoS-hardened page marker."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .hashing import HashingCancelledError
from .storage import EvidenceStore
from .validation import validate_input_file, validate_output_path

MAX_PDF_SIZE_BYTES: int = 200 * 1024 * 1024  # 200 MiB
MAX_PDF_PAGES: int = 1000

_PERSONAL_INFO_KEYS: tuple[str, ...] = (
    "/Author",
    "/Creator",
    "/Producer",
    "/Title",
    "/Subject",
    "/Keywords",
    "/CreationDate",
    "/ModDate",
    "/Trapped",
)


@dataclass(frozen=True)
class PdfInspectionResult:
    """Read-only structural inspection summary for a PDF file."""

    path: Path
    size_bytes: int
    page_count: int
    is_encrypted: bool
    metadata: dict[str, str]
    has_xmp_metadata: bool
    risk_flags: tuple[str, ...]


def pypdf_available() -> bool:
    """Return True if the optional pypdf dependency is installed."""
    return importlib.util.find_spec("pypdf") is not None


def pdf_dependencies_available() -> bool:
    """Return True if both pypdf and reportlab are installed for PDF marking."""
    return (
        importlib.util.find_spec("pypdf") is not None
        and importlib.util.find_spec("reportlab") is not None
    )


def _resolve_pdf_object(obj: Any) -> Any:
    """Dereference pypdf IndirectObject instances safely without raising on broken refs."""
    try:
        return obj.get_object() if hasattr(obj, "get_object") else obj
    except Exception:  # noqa: BLE001 — malformed PDF references must not crash inspection
        return obj


def _add_flag(flags: list[str], seen: set[str], label: str) -> None:
    if label not in seen:
        seen.add(label)
        flags.append(label)


def _inspect_action_dict(
    action: Any,
    flags: list[str],
    seen: set[str],
    context: str,
) -> None:
    action_obj = _resolve_pdf_object(action)
    if not isinstance(action_obj, dict):
        return

    action_type = str(action_obj.get("/S", ""))
    if action_type == "/JavaScript" or "/JS" in action_obj or "/JavaScript" in action_obj:
        _add_flag(flags, seen, f"JavaScript detectado ({context})")
    if action_type == "/Launch" or "/Launch" in action_obj:
        _add_flag(flags, seen, f"Ação de execução /Launch detectada ({context})")
    if action_type == "/SubmitForm" or "/SubmitForm" in action_obj:
        _add_flag(flags, seen, f"Envio de formulário /SubmitForm detectado ({context})")
    if action_type == "/URI" or "/URI" in action_obj:
        _add_flag(flags, seen, f"Link externo /URI detectado ({context})")
    if action_type == "/RichMediaExecute" or "/RichMedia" in action_obj:
        _add_flag(flags, seen, f"Conteúdo /RichMedia detectado ({context})")

    next_action = action_obj.get("/Next")
    if next_action is not None:
        next_obj = _resolve_pdf_object(next_action)
        if isinstance(next_obj, list):
            for item in next_obj:
                _inspect_action_dict(item, flags, seen, context)
        else:
            _inspect_action_dict(next_obj, flags, seen, context)


def _enforce_limits(source_path: Path, max_size_bytes: int) -> int:
    size_bytes = source_path.stat().st_size
    if size_bytes > max_size_bytes:
        limit_mb = max_size_bytes / (1024 * 1024)
        raise ValueError(
            f"O PDF excede o limite de segurança ({limit_mb:.0f} MB) para processamento estrutural."
        )
    return size_bytes


def inspect_pdf(
    source: str | Path,
    *,
    max_size_bytes: int = MAX_PDF_SIZE_BYTES,
    max_pages: int = MAX_PDF_PAGES,
) -> PdfInspectionResult:
    """Perform read-only structural triage of a PDF for metadata and active/risky objects."""
    source_path = validate_input_file(source)
    size_bytes = _enforce_limits(source_path, max_size_bytes)

    if not pypdf_available():
        raise RuntimeError(
            "A biblioteca opcional 'pypdf' é necessária para inspecionar PDFs."
        )

    from pypdf import PdfReader

    reader = PdfReader(str(source_path))
    is_encrypted = bool(reader.is_encrypted)
    if is_encrypted:
        return PdfInspectionResult(
            path=source_path,
            size_bytes=size_bytes,
            page_count=0,
            is_encrypted=True,
            metadata={},
            has_xmp_metadata=False,
            risk_flags=("PDF criptografado: inspeção interna requer descriptografia prévia.",),
        )

    page_count = len(reader.pages)
    if page_count > max_pages:
        raise ValueError(
            f"O PDF possui {page_count} páginas e excede o limite de segurança ({max_pages})."
        )

    metadata: dict[str, str] = {}
    raw_meta = reader.metadata
    if raw_meta:
        for key, value in raw_meta.items():
            text = str(value).strip() if value is not None else ""
            if text:
                metadata[str(key)] = text

    flags: list[str] = []
    seen: set[str] = set()
    root = _resolve_pdf_object(reader.root_object)
    has_xmp_metadata = False

    if isinstance(root, dict):
        has_xmp_metadata = "/Metadata" in root and root.get("/Metadata") is not None

        if "/OpenAction" in root:
            _add_flag(flags, seen, "Ação automática /OpenAction no catálogo")
            _inspect_action_dict(root["/OpenAction"], flags, seen, "/OpenAction")

        if "/AA" in root:
            _add_flag(flags, seen, "Ações adicionais automáticas /AA no catálogo")
            aa_obj = _resolve_pdf_object(root["/AA"])
            if isinstance(aa_obj, dict):
                for val in aa_obj.values():
                    _inspect_action_dict(val, flags, seen, "/AA")

        if "/JavaScript" in root or "/JS" in root:
            _add_flag(flags, seen, "JavaScript detectado no catálogo")

        names = _resolve_pdf_object(root.get("/Names"))
        if isinstance(names, dict):
            if "/JavaScript" in names:
                _add_flag(flags, seen, "JavaScript detectado em /Names")
            if "/EmbeddedFiles" in names:
                _add_flag(flags, seen, "Arquivos embutidos /EmbeddedFiles detectados")

        acroform = _resolve_pdf_object(root.get("/AcroForm"))
        if isinstance(acroform, dict) and "/XFA" in acroform:
            _add_flag(flags, seen, "Formulário dinâmico /XFA detectado")

        if "/RichMedia" in root:
            _add_flag(flags, seen, "Conteúdo /RichMedia detectado no catálogo")

    for page_index, page in enumerate(reader.pages, 1):
        page_ctx = f"página {page_index}"
        if "/AA" in page:
            _add_flag(flags, seen, "Ações adicionais automáticas /AA em página")
            aa_obj = _resolve_pdf_object(page["/AA"])
            if isinstance(aa_obj, dict):
                for val in aa_obj.values():
                    _inspect_action_dict(val, flags, seen, f"/AA {page_ctx}")

        if "/RichMedia" in page:
            _add_flag(flags, seen, "Conteúdo /RichMedia detectado em página")

        annots = _resolve_pdf_object(page.get("/Annots"))
        if isinstance(annots, list):
            for annot in annots:
                annot_obj = _resolve_pdf_object(annot)
                if not isinstance(annot_obj, dict):
                    continue
                if "/A" in annot_obj:
                    _inspect_action_dict(annot_obj["/A"], flags, seen, page_ctx)
                if "/AA" in annot_obj:
                    aa_obj = _resolve_pdf_object(annot_obj["/AA"])
                    if isinstance(aa_obj, dict):
                        for val in aa_obj.values():
                            _inspect_action_dict(val, flags, seen, f"/AA {page_ctx}")
                if "/RichMediaContent" in annot_obj or str(annot_obj.get("/Subtype", "")) == "/RichMedia":
                    _add_flag(flags, seen, "Conteúdo /RichMedia detectado em anotação")

    return PdfInspectionResult(
        path=source_path,
        size_bytes=size_bytes,
        page_count=page_count,
        is_encrypted=False,
        metadata=metadata,
        has_xmp_metadata=has_xmp_metadata,
        risk_flags=tuple(flags),
    )


def _strip_active_keys(container: dict[str, Any]) -> None:
    for key in ("/OpenAction", "/AA", "/JavaScript", "/JS"):
        container.pop(key, None)


def strip_pdf_metadata(
    source: str | Path,
    destination: str | Path,
    *,
    remove_active_actions: bool = True,
    max_size_bytes: int = MAX_PDF_SIZE_BYTES,
    max_pages: int = MAX_PDF_PAGES,
) -> Path:
    """Create a clean copy of a PDF without personal /Info or XMP metadata (and optionally active actions).

    Never overwrites the original source PDF.
    """
    source_path = validate_input_file(source)
    dest_path = validate_output_path(destination, disallow_same_as=source_path)
    _enforce_limits(source_path, max_size_bytes)

    if not pypdf_available():
        raise RuntimeError(
            "A biblioteca opcional 'pypdf' é necessária para remover metadados de PDFs."
        )

    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import NameObject

    reader = PdfReader(str(source_path))
    if reader.is_encrypted:
        raise ValueError(
            "Não é possível remover metadados de um PDF criptografado sem descriptografá-lo antes."
        )
    if len(reader.pages) > max_pages:
        raise ValueError(
            f"O PDF possui {len(reader.pages)} páginas e excede o limite de segurança ({max_pages})."
        )

    writer = PdfWriter()
    for page in reader.pages:
        if remove_active_actions:
            _strip_active_keys(page)
            annots = _resolve_pdf_object(page.get("/Annots"))
            if isinstance(annots, list):
                for annot in annots:
                    annot_obj = _resolve_pdf_object(annot)
                    if isinstance(annot_obj, dict):
                        _strip_active_keys(annot_obj)
                        action = _resolve_pdf_object(annot_obj.get("/A"))
                        if isinstance(action, dict):
                            action_type = str(action.get("/S", ""))
                            if action_type in ("/JavaScript", "/Launch", "/SubmitForm"):
                                del annot_obj["/A"]
        writer.add_page(page)

    # Clear XMP metadata and active catalog entries
    root = writer._root_object  # pypdf root dictionary API
    if NameObject("/Metadata") in root:
        del root[NameObject("/Metadata")]

    if remove_active_actions:
        _strip_active_keys(root)
        names = _resolve_pdf_object(root.get(NameObject("/Names")))
        if isinstance(names, dict) and NameObject("/JavaScript") in names:
            del names[NameObject("/JavaScript")]

    # Ensure no personal /Info fields remain (replace info dict with empty dictionary)
    writer.metadata = None
    if hasattr(writer, "_info") and writer._info is not None:
        info_obj = _resolve_pdf_object(writer._info)
        if isinstance(info_obj, dict):
            for key in list(info_obj.keys()):
                del info_obj[key]

    with dest_path.open("wb") as output_file:
        writer.write(output_file)

    return dest_path


def mark_pdf(
    source: str | Path,
    destination: str | Path,
    record_id: str,
    store: EvidenceStore | None = None,
    *,
    progress_callback: Callable[[float], None] | None = None,
    cancel_event: threading.Event | None = None,
    max_size_bytes: int = MAX_PDF_SIZE_BYTES,
    max_pages: int = MAX_PDF_PAGES,
) -> list[str]:
    """Create a marked copy of a PDF with each original page's SHA-256 printed in the footer.

    Never overwrites the original source PDF. Enforces size/page limits and supports
    progress callbacks and cancellation (removing partial output files on cancel).
    """
    source_path = validate_input_file(source)
    dest_path = validate_output_path(destination, disallow_same_as=source_path)
    _enforce_limits(source_path, max_size_bytes)

    if not pdf_dependencies_available():
        raise RuntimeError(
            "As bibliotecas opcionais 'pypdf' e 'reportlab' são necessárias "
            "para marcar páginas de PDF."
        )

    from pypdf import PdfReader, PdfWriter
    from reportlab.pdfgen import canvas

    reader = PdfReader(str(source_path))
    if reader.is_encrypted:
        raise ValueError(
            "Não é possível marcar um PDF criptografado sem descriptografá-lo antes."
        )
    total_pages = len(reader.pages)
    if total_pages > max_pages:
        raise ValueError(
            f"O PDF possui {total_pages} páginas e excede o limite de segurança ({max_pages})."
        )

    page_hashes: list[str] = []
    for index, page in enumerate(reader.pages, 1):
        if cancel_event is not None and cancel_event.is_set():
            raise HashingCancelledError("Marcação de PDF cancelada pelo usuário.")
        single = PdfWriter()
        single.add_page(page)
        buffer = io.BytesIO()
        single.write(buffer)
        page_hashes.append(hashlib.sha256(buffer.getvalue()).hexdigest().upper())
        if progress_callback is not None:
            progress_callback(index * 50.0 / max(1, total_pages))

    writer = PdfWriter()
    writer.clone_document_from_reader(reader)
    short_id = record_id.split("-")[0].upper()

    for index, page in enumerate(writer.pages):
        if cancel_event is not None and cancel_event.is_set():
            raise HashingCancelledError("Marcação de PDF cancelada pelo usuário.")
        width = float(page.mediabox.width)
        height = float(page.mediabox.height)
        overlay_buffer = io.BytesIO()
        pdf_canvas = canvas.Canvas(overlay_buffer, pagesize=(width, height))
        pdf_canvas.setFillColorRGB(0.28, 0.31, 0.38)
        pdf_canvas.setFont("Helvetica", 6.2)
        footer = (
            f"SHA-256 pagina original {index + 1}/{total_pages}: "
            f"{page_hashes[index]}  |  Registro {short_id}"
        )
        pdf_canvas.drawCentredString(width / 2, 8, footer)
        pdf_canvas.save()
        overlay_buffer.seek(0)
        overlay = PdfReader(overlay_buffer).pages[0]
        page.merge_page(overlay)
        if progress_callback is not None:
            progress_callback(50.0 + (index + 1) * 50.0 / max(1, total_pages))

    if cancel_event is not None and cancel_event.is_set():
        raise HashingCancelledError("Marcação de PDF cancelada pelo usuário.")

    try:
        with dest_path.open("wb") as output_file:
            writer.write(output_file)
    except Exception:
        if dest_path.exists():
            try:
                dest_path.unlink()
            except OSError:
                pass
        raise

    if store is not None:
        store.add_page_hashes(record_id, page_hashes)

    return page_hashes
