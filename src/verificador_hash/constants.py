"""Constants and default configuration for Verificador Hash."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME: str = "Verificador Hash"
APP_VERSION: str = "2.3.0"

CHUNK_SIZE: int = 4 * 1024 * 1024  # 4 MiB
DPAPI_DESCRIPTION: str = "Verificador Hash"
GENESIS_SIGNATURE: str = "GENESIS"

HASHLIB_NAMES: dict[str, str] = {
    "SHA-256": "sha256",
    "SHA-512": "sha512",
    "SHA-384": "sha384",
    "SHA-224": "sha224",
    "SHA-512/224": "sha512_224",
    "SHA-512/256": "sha512_256",
    "SHA3-224": "sha3_224",
    "SHA3-256": "sha3_256",
    "SHA3-384": "sha3_384",
    "SHA3-512": "sha3_512",
    "BLAKE2b-512": "blake2b",
    "BLAKE2s-256": "blake2s",
    "SHA-1": "sha1",
    "MD5": "md5",
}

ALGORITHMS: tuple[str, ...] = tuple(HASHLIB_NAMES)
LEGACY_ALGORITHMS: frozenset[str] = frozenset({"SHA-1", "MD5"})

SUPPORTED_DOCUMENTS: dict[str, str] = {
    # Documents
    ".txt": "Texto",
    ".docx": "Microsoft Word",
    ".xlsx": "Microsoft Excel",
    ".xlsb": "Excel binário",
    ".xlsm": "Excel com macros",
    ".pptx": "Microsoft PowerPoint",
    ".odt": "Texto OpenDocument",
    ".ods": "Planilha OpenDocument",
    ".odp": "Apresentação OpenDocument",
    ".csv": "Dados CSV",
    ".pdf": "Documento PDF",
    ".ipynb": "Jupyter Notebook",
    # Images
    ".jpg": "Imagem JPEG",
    ".jpeg": "Imagem JPEG",
    ".png": "Imagem PNG",
    ".webp": "Imagem WebP",
    ".tiff": "Imagem TIFF",
    ".tif": "Imagem TIFF",
    # Disk images & installers
    ".iso": "Imagem ISO",
    ".img": "Imagem de disco",
    ".dmg": "Imagem de disco macOS",
    ".exe": "Executável Windows",
    ".msi": "Instalador MSI",
    ".deb": "Pacote Debian",
    ".rpm": "Pacote RPM",
    ".appimage": "Pacote AppImage",
    # Archives
    ".7z": "Arquivo 7z",
    ".zip": "Arquivo ZIP",
    ".tar": "Arquivo TAR",
    ".gz": "Arquivo Gzip",
    ".xz": "Arquivo XZ",
    ".bz2": "Arquivo Bzip2",
    ".zst": "Arquivo Zstandard",
    ".rar": "Arquivo RAR",
    # Email, proofs & media
    ".eml": "E-mail EML",
    ".msg": "E-mail Outlook",
    ".p7s": "Assinatura PKCS#7",
    ".mp4": "Vídeo MP4",
    ".mov": "Vídeo MOV",
    ".mp3": "Áudio MP3",
    ".wav": "Áudio WAV",
}

PDF_PRIVACY_EXTENSIONS: frozenset[str] = frozenset({".pdf"})
IMAGE_PRIVACY_EXTENSIONS: frozenset[str] = frozenset(
    {".jpg", ".jpeg", ".png", ".webp", ".tiff", ".tif"}
)
OFFICE_PRIVACY_EXTENSIONS: frozenset[str] = frozenset(
    {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}
)

DB_FILENAME: str = "catalogo.db"
KEY_FILENAME: str = "integridade.key"


def get_default_data_dir() -> Path:
    """Return the canonical local data directory (%LOCALAPPDATA%\\VerificadorHash on Windows)."""
    base = os.getenv("LOCALAPPDATA")
    return (Path(base) if base else Path.home()) / "VerificadorHash"
