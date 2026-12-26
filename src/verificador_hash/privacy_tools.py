"""Privacy inspection and metadata stripping for PDF, images (Pillow), and Office/ODF (stdlib)."""

from __future__ import annotations

import importlib.util
import re
import warnings
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .constants import (
    IMAGE_PRIVACY_EXTENSIONS,
    OFFICE_PRIVACY_EXTENSIONS,
    PDF_PRIVACY_EXTENSIONS,
)
from .pdf_tools import inspect_pdf, pypdf_available, strip_pdf_metadata
from .validation import validate_input_file, validate_output_path

# Image safety limits
MAX_IMAGE_SIZE_BYTES: int = 100 * 1024 * 1024  # 100 MiB
MAX_IMAGE_PIXELS: int = 89_478_485  # ~89 MP (Pillow default bomb limit)

# Office / OpenDocument ZIP safety limits
MAX_OFFICE_SIZE_BYTES: int = 100 * 1024 * 1024  # 100 MiB
MAX_OFFICE_UNCOMPRESSED_BYTES: int = 250 * 1024 * 1024  # 250 MiB
MAX_OFFICE_ZIP_ENTRIES: int = 5000
MAX_OFFICE_COMPRESSION_RATIO: float = 100.0
_RATIO_CHECK_MIN_BYTES: int = 1024 * 1024  # 1 MiB

_DTD_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_EXTERNAL_REL_RE = re.compile(rb'TargetMode\s*=\s*["\']External["\']', re.IGNORECASE)

_TECHNICAL_IMAGE_KEYS: frozenset[str] = frozenset(
    {
        "dpi",
        "gamma",
        "compression",
        "transparency",
        "jfif",
        "jfif_version",
        "jfif_unit",
        "jfif_density",
        "progressive",
        "progression",
        "adobe",
        "adobe_transform",
        "loop",
        "duration",
        "background",
        "aspect",
    }
)

_CLEAN_OOXML_CORE = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<cp:coreProperties '
    b'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    b'xmlns:dc="http://purl.org/dc/elements/1.1/" '
    b'xmlns:dcterms="http://purl.org/dc/terms/" '
    b'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>'
)

_CLEAN_OOXML_APP = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"/>'
)

_CLEAN_OOXML_CUSTOM = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"/>'
)

_CLEAN_ODF_META = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<office:document-meta '
    b'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    b'office:version="1.2">'
    b'<office:meta/>'
    b'</office:document-meta>'
)

_GPS_EXIF_TAG = 34853


@dataclass(frozen=True)
class PrivacyInspectionResult:
    """Unified read-only privacy and risk inspection summary."""

    path: Path
    kind: str  # "pdf", "image", "office"
    size_bytes: int
    summary_fields: dict[str, str]
    metadata: dict[str, str]
    risk_flags: tuple[str, ...]


def pillow_available() -> bool:
    """Return True if Pillow (PIL) is installed."""
    return importlib.util.find_spec("PIL") is not None


def supports_inspection(path: str | Path) -> bool:
    """Return True if the file extension supports privacy/structural inspection."""
    suffix = Path(str(path).strip().strip('"')).suffix.lower()
    return (
        suffix in PDF_PRIVACY_EXTENSIONS
        or suffix in IMAGE_PRIVACY_EXTENSIONS
        or suffix in OFFICE_PRIVACY_EXTENSIONS
    )


def supports_metadata_stripping(path: str | Path) -> bool:
    """Return True if the file extension supports metadata stripping before hashing."""
    return supports_inspection(path)


def _add_unique(items: list[str], seen: set[str], message: str) -> None:
    if message not in seen:
        seen.add(message)
        items.append(message)


def _enforce_size(source_path: Path, max_size_bytes: int, label: str) -> int:
    size_bytes = source_path.stat().st_size
    if size_bytes > max_size_bytes:
        limit_mb = max_size_bytes / (1024 * 1024)
        raise ValueError(
            f"O arquivo {label} excede o limite de segurança ({limit_mb:.0f} MB)."
        )
    return size_bytes


# ---------------------------------------------------------------------------
# Images (Pillow)
# ---------------------------------------------------------------------------


def _format_metadata_value(value: Any) -> str:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes binários>"
    text = str(value).strip()
    if len(text) > 180:
        return text[:177] + "…"
    return text


def inspect_image(
    source: str | Path,
    *,
    max_size_bytes: int = MAX_IMAGE_SIZE_BYTES,
    max_pixels: int = MAX_IMAGE_PIXELS,
) -> PrivacyInspectionResult:
    """Inspect an image file for EXIF, GPS, XMP, and textual metadata."""
    source_path = validate_input_file(source)
    size_bytes = _enforce_size(source_path, max_size_bytes, "de imagem")

    if not pillow_available():
        raise RuntimeError(
            "A biblioteca opcional 'Pillow' é necessária para inspecionar imagens."
        )

    from PIL import ExifTags, Image

    Image.MAX_IMAGE_PIXELS = max_pixels
    metadata: dict[str, str] = {}
    risk_flags: list[str] = []
    seen: set[str] = set()

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(source_path) as img:
                img_format = str(img.format or source_path.suffix.lstrip(".").upper())
                summary = {
                    "Formato": img_format,
                    "Dimensões": f"{img.width} × {img.height} px",
                    "Modo de cor": str(img.mode),
                }

                exif = img.getexif()
                if exif:
                    for tag_id, value in exif.items():
                        tag_name = str(ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}"))
                        if tag_id == _GPS_EXIF_TAG or tag_name == "GPSInfo":
                            _add_unique(
                                risk_flags,
                                seen,
                                "Coordenadas GPS (EXIF GPSInfo) presentes na imagem",
                            )
                            metadata["EXIF:GPSInfo"] = "Presente (dados de localização)"
                        else:
                            formatted = _format_metadata_value(value)
                            if formatted:
                                metadata[f"EXIF:{tag_name}"] = formatted

                    try:
                        gps_ifd = exif.get_ifd(_GPS_EXIF_TAG)
                        if gps_ifd:
                            _add_unique(
                                risk_flags,
                                seen,
                                "Coordenadas GPS (EXIF GPSInfo) presentes na imagem",
                            )
                            metadata["EXIF:GPSInfo"] = (
                                f"Presente ({len(gps_ifd)} campo(s) de localização)"
                            )
                    except (KeyError, ValueError, TypeError):
                        pass

                    # Check Exif sub-IFD (e.g., UserComment, BodySerialNumber)
                    try:
                        exif_ifd = exif.get_ifd(34665)
                        for sub_id, sub_val in exif_ifd.items():
                            sub_name = str(ExifTags.TAGS.get(sub_id, f"ExifIFD_{sub_id}"))
                            if sub_name in (
                                "UserComment",
                                "BodySerialNumber",
                                "LensSerialNumber",
                                "CameraOwnerName",
                                "DateTimeOriginal",
                                "DateTimeDigitized",
                            ):
                                formatted = _format_metadata_value(sub_val)
                                if formatted:
                                    metadata[f"EXIF:{sub_name}"] = formatted
                    except (KeyError, ValueError, TypeError):
                        pass

                for key, value in img.info.items():
                    key_str = str(key)
                    if key_str.lower() in _TECHNICAL_IMAGE_KEYS:
                        continue
                    if key_str.lower() in ("xmp", "xml:com.adobe.xmp"):
                        _add_unique(
                            risk_flags,
                            seen,
                            "Metadados XMP encontrados na imagem",
                        )
                    metadata[f"INFO:{key_str}"] = _format_metadata_value(value)
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError(
            "A imagem excede o limite de segurança de pixels (possível decompression bomb)."
        ) from exc

    return PrivacyInspectionResult(
        path=source_path,
        kind="image",
        size_bytes=size_bytes,
        summary_fields=summary,
        metadata=metadata,
        risk_flags=tuple(risk_flags),
    )


def strip_image_metadata(
    source: str | Path,
    destination: str | Path,
    *,
    max_size_bytes: int = MAX_IMAGE_SIZE_BYTES,
    max_pixels: int = MAX_IMAGE_PIXELS,
) -> Path:
    """Create a pixel-only copy of an image with EXIF, GPS, XMP, and text chunks stripped.

    Preserves visual orientation via EXIF transpose before discarding metadata.
    Never overwrites the original image.
    """
    source_path = validate_input_file(source)
    dest_path = validate_output_path(destination, disallow_same_as=source_path)
    _enforce_size(source_path, max_size_bytes, "de imagem")

    if not pillow_available():
        raise RuntimeError(
            "A biblioteca opcional 'Pillow' é necessária para remover metadados de imagens."
        )

    from PIL import Image, ImageOps

    Image.MAX_IMAGE_PIXELS = max_pixels

    ext_to_format = {
        ".jpg": "JPEG",
        ".jpeg": "JPEG",
        ".png": "PNG",
        ".webp": "WEBP",
        ".tiff": "TIFF",
        ".tif": "TIFF",
    }

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(source_path) as img:
                transposed = ImageOps.exif_transpose(img)
                if transposed.mode == "P":
                    mode_target = "RGBA" if "transparency" in transposed.info else "RGB"
                    working = transposed.convert(mode_target)
                else:
                    working = transposed

                target_format = ext_to_format.get(
                    dest_path.suffix.lower(),
                    str(img.format or "PNG").upper(),
                )
                if target_format == "JPEG" and working.mode not in ("RGB", "L"):
                    working = working.convert("RGB")

                # Rebuild strictly from raw pixel bytes (zero exif/xmp/info/icc_profile)
                clean = Image.frombytes(working.mode, working.size, working.tobytes())
                save_kwargs: dict[str, Any] = {}
                if target_format in ("JPEG", "WEBP"):
                    save_kwargs["quality"] = 95
                clean.save(dest_path, format=target_format, **save_kwargs)
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError(
            "A imagem excede o limite de segurança de pixels (possível decompression bomb)."
        ) from exc

    return dest_path


# ---------------------------------------------------------------------------
# Office & OpenDocument (100% stdlib: zipfile + xml.etree.ElementTree)
# ---------------------------------------------------------------------------


def _validate_zip_entry_name(name: str) -> None:
    if "\x00" in name:
        raise ValueError(f"Entrada ZIP contém caractere nulo inválido: {name!r}")
    if name.startswith(("/", "\\")):
        raise ValueError(f"Entrada ZIP com caminho absoluto não permitida (Zip Slip): {name}")
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    if any(part == ".." for part in parts):
        raise ValueError(f"Entrada ZIP com path traversal não permitida (Zip Slip): {name}")
    if parts and ":" in parts[0]:
        raise ValueError(f"Entrada ZIP com letra de unidade não permitida (Zip Slip): {name}")


def _validate_zip_limits(
    zf: zipfile.ZipFile,
    *,
    strict_zip_slip: bool,
) -> tuple[int, list[str]]:
    infos = zf.infolist()
    if len(infos) > MAX_OFFICE_ZIP_ENTRIES:
        raise ValueError(
            f"O documento possui {len(infos)} entradas internas e excede o limite de segurança "
            f"({MAX_OFFICE_ZIP_ENTRIES})."
        )

    total_uncompressed = 0
    zip_slip_entries: list[str] = []
    for info in infos:
        try:
            _validate_zip_entry_name(info.filename)
        except ValueError:
            if strict_zip_slip:
                raise
            zip_slip_entries.append(info.filename)

        total_uncompressed += info.file_size
        if total_uncompressed > MAX_OFFICE_UNCOMPRESSED_BYTES:
            limit_mb = MAX_OFFICE_UNCOMPRESSED_BYTES / (1024 * 1024)
            raise ValueError(
                f"O conteúdo descompactado do documento excede o limite de segurança ({limit_mb:.0f} MB)."
            )

        if info.file_size > _RATIO_CHECK_MIN_BYTES:
            compressed = max(1, info.compress_size)
            ratio = info.file_size / compressed
            if ratio > MAX_OFFICE_COMPRESSION_RATIO:
                raise ValueError(
                    f"Taxa de compressão suspeita ({ratio:.1f}x) em '{info.filename}' (possível Zip Bomb)."
                )

    return total_uncompressed, zip_slip_entries


def _parse_xml_safe(raw: bytes, entry_name: str) -> ET.Element:
    if _DTD_OR_ENTITY_RE.search(raw) is not None:
        raise ValueError(
            f"XML com declaração DTD/ENTITY não permitido por segurança em '{entry_name}'."
        )
    return ET.fromstring(raw)


def _local_xml_tag(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _extract_xml_metadata(raw: bytes, entry_name: str, out: dict[str, str]) -> None:
    root = _parse_xml_safe(raw, entry_name)
    prefix = Path(entry_name).name
    for elem in root.iter():
        if elem is root:
            continue
        text = (elem.text or "").strip()
        if not text:
            continue
        tag_name = _local_xml_tag(elem.tag)
        if tag_name in ("meta", "document-meta", "coreProperties", "Properties"):
            continue
        attr_name = elem.attrib.get("name") or elem.attrib.get(
            "{urn:oasis:names:tc:opendocument:xmlns:meta:1.0}name"
        )
        key = f"{prefix}:{tag_name}[{attr_name}]" if attr_name else f"{prefix}:{tag_name}"
        out[key] = text[:177] + "…" if len(text) > 180 else text


def inspect_office(
    source: str | Path,
    *,
    max_size_bytes: int = MAX_OFFICE_SIZE_BYTES,
) -> PrivacyInspectionResult:
    """Inspect OOXML (.docx/.xlsx/.pptx) or OpenDocument (.odt/.ods/.odp) files using stdlib."""
    source_path = validate_input_file(source)
    size_bytes = _enforce_size(source_path, max_size_bytes, "Office/OpenDocument")

    suffix = source_path.suffix.lower()
    is_odf = suffix in (".odt", ".ods", ".odp")
    metadata: dict[str, str] = {}
    risk_flags: list[str] = []
    seen: set[str] = set()

    try:
        with zipfile.ZipFile(source_path, "r") as zf:
            total_uncompressed, zip_slip_entries = _validate_zip_limits(
                zf, strict_zip_slip=False
            )
            for bad_name in zip_slip_entries:
                _add_unique(
                    risk_flags,
                    seen,
                    f"Caminho inseguro (Zip Slip) detectado no contêiner: {bad_name}",
                )

            names = zf.namelist()
            for name in names:
                lower = name.replace("\\", "/").lower()
                if (
                    lower.endswith("vbaproject.bin")
                    or "/basic/" in lower
                    or lower.startswith(("basic/", "scripts/"))
                ):
                    _add_unique(
                        risk_flags,
                        seen,
                        "Macros embutidas (VBA/Basic/Scripts) detectadas",
                    )
                if "/embeddings/" in lower or lower.startswith("embeddings/"):
                    _add_unique(
                        risk_flags,
                        seen,
                        "Objetos embutidos (/embeddings/) detectados",
                    )
                if lower.endswith(("comments.xml", "people.xml")):
                    _add_unique(
                        risk_flags,
                        seen,
                        "Comentários ou lista de revisores/autores detectados",
                    )

                if lower.endswith(".rels"):
                    raw_rels = zf.read(name)
                    if _DTD_OR_ENTITY_RE.search(raw_rels) is not None:
                        _add_unique(
                            risk_flags,
                            seen,
                            f"XML com DTD/ENTITY suspeito em {name}",
                        )
                    elif _EXTERNAL_REL_RE.search(raw_rels) is not None:
                        _add_unique(
                            risk_flags,
                            seen,
                            "Vínculo externo (TargetMode=\"External\") detectado",
                        )

            meta_entries = (
                ("meta.xml",)
                if is_odf
                else ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml")
            )
            name_map = {n.replace("\\", "/").lower(): n for n in names}
            for target in meta_entries:
                actual = name_map.get(target.lower())
                if actual is None:
                    continue
                raw = zf.read(actual)
                try:
                    _extract_xml_metadata(raw, actual, metadata)
                except ValueError as exc:
                    _add_unique(risk_flags, seen, str(exc))
                except ET.ParseError:
                    _add_unique(risk_flags, seen, f"XML malformado em {actual}")

            summary = {
                "Tipo": "OpenDocument" if is_odf else "OOXML (Microsoft Office)",
                "Entradas ZIP": str(len(names)),
                "Tamanho descompactado": f"{total_uncompressed} bytes",
            }
    except zipfile.BadZipFile as exc:
        raise ValueError(
            "O arquivo não é um contêiner Office/OpenDocument (ZIP) válido."
        ) from exc

    return PrivacyInspectionResult(
        path=source_path,
        kind="office",
        size_bytes=size_bytes,
        summary_fields=summary,
        metadata=metadata,
        risk_flags=tuple(risk_flags),
    )


def strip_office_metadata(
    source: str | Path,
    destination: str | Path,
    *,
    max_size_bytes: int = MAX_OFFICE_SIZE_BYTES,
) -> Path:
    """Create a clean copy of an OOXML/ODF file with personal metadata XML stripped.

    Enforces Zip Slip, Zip Bomb, and DTD/XXE protections and never overwrites the original.
    """
    source_path = validate_input_file(source)
    dest_path = validate_output_path(destination, disallow_same_as=source_path)
    _enforce_size(source_path, max_size_bytes, "Office/OpenDocument")

    suffix = source_path.suffix.lower()
    is_odf = suffix in (".odt", ".ods", ".odp")

    replacements: dict[str, bytes] = (
        {"meta.xml": _CLEAN_ODF_META}
        if is_odf
        else {
            "docprops/core.xml": _CLEAN_OOXML_CORE,
            "docprops/app.xml": _CLEAN_OOXML_APP,
            "docprops/custom.xml": _CLEAN_OOXML_CUSTOM,
        }
    )

    try:
        with zipfile.ZipFile(source_path, "r") as zin:
            _validate_zip_limits(zin, strict_zip_slip=True)

            # Validate metadata XML files do not carry DTD/XXE payloads
            for info in zin.infolist():
                key = info.filename.replace("\\", "/").lower()
                if key in replacements:
                    raw = zin.read(info.filename)
                    if _DTD_OR_ENTITY_RE.search(raw) is not None:
                        raise ValueError(
                            f"XML com declaração DTD/ENTITY não permitido por segurança em '{info.filename}'."
                        )

            infos = list(zin.infolist())
            if is_odf:
                # ODF specification requires 'mimetype' to be first and uncompressed (ZIP_STORED)
                infos.sort(key=lambda i: (0 if i.filename == "mimetype" else 1))

            with zipfile.ZipFile(dest_path, "w") as zout:
                for info in infos:
                    key = info.filename.replace("\\", "/").lower()
                    new_info = zipfile.ZipInfo(
                        filename=info.filename,
                        date_time=info.date_time,
                    )
                    if is_odf and info.filename == "mimetype":
                        new_info.compress_type = zipfile.ZIP_STORED
                    else:
                        new_info.compress_type = info.compress_type
                    new_info.external_attr = info.external_attr

                    if key in replacements:
                        zout.writestr(new_info, replacements[key])
                    else:
                        zout.writestr(new_info, zin.read(info.filename))
    except zipfile.BadZipFile as exc:
        raise ValueError(
            "O arquivo não é um contêiner Office/OpenDocument (ZIP) válido."
        ) from exc
    except Exception:
        if dest_path.exists():
            try:
                dest_path.unlink()
            except OSError:
                pass
        raise

    return dest_path


# ---------------------------------------------------------------------------
# Unified dispatchers
# ---------------------------------------------------------------------------


def inspect_file(source: str | Path) -> PrivacyInspectionResult:
    """Dispatch read-only inspection for PDF, image, or Office/OpenDocument files."""
    source_path = validate_input_file(source)
    suffix = source_path.suffix.lower()

    if suffix in PDF_PRIVACY_EXTENSIONS:
        pdf_res = inspect_pdf(source_path)
        return PrivacyInspectionResult(
            path=pdf_res.path,
            kind="pdf",
            size_bytes=pdf_res.size_bytes,
            summary_fields={
                "Páginas": str(pdf_res.page_count),
                "Criptografado": "Sim" if pdf_res.is_encrypted else "Não",
                "Metadados XMP": "Sim" if pdf_res.has_xmp_metadata else "Não",
            },
            metadata=pdf_res.metadata,
            risk_flags=pdf_res.risk_flags,
        )

    if suffix in IMAGE_PRIVACY_EXTENSIONS:
        return inspect_image(source_path)

    if suffix in OFFICE_PRIVACY_EXTENSIONS:
        return inspect_office(source_path)

    raise ValueError(
        f"Inspeção estrutural/privacidade não suportada para arquivos '{suffix or '(sem extensão)'}'."
    )


def strip_file_metadata(source: str | Path, destination: str | Path) -> Path:
    """Dispatch metadata stripping for PDF, image, or Office/OpenDocument files."""
    source_path = validate_input_file(source)
    suffix = source_path.suffix.lower()

    if suffix in PDF_PRIVACY_EXTENSIONS:
        return strip_pdf_metadata(source_path, destination, remove_active_actions=True)

    if suffix in IMAGE_PRIVACY_EXTENSIONS:
        return strip_image_metadata(source_path, destination)

    if suffix in OFFICE_PRIVACY_EXTENSIONS:
        return strip_office_metadata(source_path, destination)

    raise ValueError(
        f"Remoção de metadados não suportada para arquivos '{suffix or '(sem extensão)'}'."
    )


def missing_privacy_dependency(path: str | Path) -> str | None:
    """Return the missing optional package name needed to inspect/strip the file, or None."""
    suffix = Path(str(path).strip().strip('"')).suffix.lower()
    if suffix in PDF_PRIVACY_EXTENSIONS and not pypdf_available():
        return "pypdf"
    if suffix in IMAGE_PRIVACY_EXTENSIONS and not pillow_available():
        return "Pillow"
    return None
