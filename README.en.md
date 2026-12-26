# Verificador Hash

🌐 [Português (pt-BR)](README.md) | **English** | [Español](README.es.md)

Local desktop and CLI application for hashing, comparison, pre-hash metadata removal (PDF, images, and Office/OpenDocument files), and private local cataloging of digital evidence.

## Key features

- **14 hash algorithms:** SHA-2 family (`SHA-256`, `SHA-512`, `SHA-384`, `SHA-224`, `SHA-512/224`, `SHA-512/256`), SHA-3 family (`SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`), `BLAKE2b-512`, `BLAKE2s-256`, plus legacy `SHA-1` and `MD5` (flagged in the UI).
- **Recognized formats (in addition to `*`):**
  - **Documents:** `.pdf`, `.txt`, `.docx`, `.xlsx`, `.xlsb`, `.xlsm`, `.pptx`, `.odt`, `.ods`, `.odp`, `.csv`, `.ipynb`
  - **Images:** `.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`
  - **Disk images and installers:** `.iso`, `.img`, `.dmg`, `.exe`, `.msi`, `.deb`, `.rpm`, `.appimage`
  - **Archives:** `.7z`, `.zip`, `.tar`, `.gz`, `.xz`, `.bz2`, `.zst`, `.rar`
  - **Email, proofs, and media:** `.eml`, `.msg`, `.p7s`, `.mp4`, `.mov`, `.mp3`, `.wav`
- **Pre-hash privacy and structural inspection:**
  - **PDF (`.pdf`, `pypdf`):** inspects `/Info` and XMP metadata and flags active objects (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/URI`); strips metadata and active actions before hashing.
  - **Images (`.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`, `Pillow`):** detects EXIF, GPS coordinates, and XMP/text chunks; rebuilds a pixel-only copy (preserving orientation via `exif_transpose`) with *decompression bomb* protection.
  - **Office/OpenDocument (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, pure *stdlib*):** inspects `core.xml`, `app.xml`, `custom.xml`, and `meta.xml`, flags macros (`vbaProject.bin`, `Basic/`, `Scripts/`), embedded objects, comments, and external links; removes personal metadata while preserving content and structure (keeping `mimetype` as `ZIP_STORED` in ODF), with protections against **Zip Slip**, **Zip Bomb**, and **XML DTD/XXE**.
- **Asynchronous PDF page stamping:** prints each original page's SHA-256 in the footer on a background thread, with progress bar, cancellation, and size/page limits.
- **Chained local catalog and full audit:** SQLite database in WAL mode (`BEGIN IMMEDIATE`, `busy_timeout=5000`) with an HMAC-SHA-256 chain (`GENESIS` at record `#1`). The audit checks **every** entry in `records` and `page_hashes` without stopping at the first error.
- **Atomic capture (anti-TOCTOU):** file size and timestamps are captured via `os.fstat` on the same open descriptor used for hashing.
- **Privacy via Windows DPAPI:** full path, declared owner, and notes are encrypted with `CRYPTPROTECT_UI_FORBIDDEN`, bound to the Windows user account.
- **Reports and certificates:** JSON export (full or **redacted** without private fields), signed `.hash.json` certificates, and a certificate verifier.
- **Smart paste:** accepts raw hex, spaced hex (`certutil`), GNU `SHA256SUMS`/`SHA512SUMS` lines, and BSD format.
- **Standard-library core:** zero external dependencies in the core (`pypdf>=6.21.3`, `reportlab>=5.1.3`, and `Pillow` are optional).

## Repository structure

```text
verificador-hash/
├── docs/
│   └── guia-de-uso.md          # Detailed usage guide, privacy, formats, and evidentiary limits (pt-BR)
├── src/
│   └── verificador_hash/
│       ├── __init__.py         # Metadata and public exports
│       ├── __main__.py         # Entry point for `python -m verificador_hash`
│       ├── launcher.pyw        # Silent entry point for a Windows shortcut
│       ├── assets/icon.ico     # Multi-resolution app icon (16x16 to 256x256)
│       ├── constants.py        # Algorithms, supported formats, and privacy extensions
│       ├── validation.py       # Path sanitization and hash/SUMS/BSD parsing
│       ├── hashing.py          # Chunked hashing (4 MiB), HashResult (fstat), and cancellation
│       ├── dpapi.py            # DataProtector and WindowsDpapiProtector (fail-closed)
│       ├── storage.py          # EvidenceStore (SQLite WAL, audit_catalog, page_hashes)
│       ├── pdf_tools.py        # PDF inspection, metadata stripping, and async page stamping
│       ├── privacy_tools.py    # Inspection and stripping for images (Pillow) and Office/ODF (stdlib)
│       ├── reporting.py        # JSON reports (full/redacted), certificates, and verification
│       ├── ui_dialogs.py       # Dialogs (details, audit, unified inspection, verify certificate)
│       ├── ui.py               # Tkinter desktop UI (dark theme, shortcuts, sorting, menus)
│       └── cli.py              # Expanded CLI (--sha256, --algo/--verify, --check-catalog, --inspect, --strip-metadata)
└── tests/                      # Unit, security, PDF, and privacy test suite
```

## Production data (outside the repository)

Local data is never stored in this repository or sent over the internet. On Windows, it lives in:

```text
%LOCALAPPDATA%\VerificadorHash\
├── catalogo.db
├── integridade.key
└── icon.ico
```

## Installation

```bash
git clone https://github.com/joaosalero/verificador-hash.git
cd verificador-hash

# Core (Python >= 3.11 standard library only)
pip install -e .

# Optional extras
pip install -e ".[pdf]"     # PDF inspection, stripping, and stamping (pypdf + reportlab)
pip install -e ".[images]"  # Image inspection and stripping (Pillow)
pip install -e ".[all]"     # PDF + images
pip install -e ".[dev]"     # pytest, ruff, and pip-audit
```

## Usage

### Desktop GUI

After installing, run:

```bash
verificador-hash
# or
python -m verificador_hash
```

On Windows, you can also create a Desktop shortcut pointing `pythonw.exe` to `<repository-path>\src\verificador_hash\launcher.pyw`.

Useful UI shortcuts: `Ctrl+O` (choose file), `Ctrl+Enter` (calculate), `Ctrl+F` (search catalog).

### Command-line interface (CLI)

```bash
# Quick SHA-256
verificador-hash --sha256 "file.iso"

# Another algorithm + optional verification (accepts SUMS/BSD lines)
verificador-hash --algo SHA-512 "file.iso" --verify "<hash>"

# Full read-only catalog audit
verificador-hash --check-catalog

# Privacy and risk inspection (PDF, image, or Office/ODF)
verificador-hash --inspect "document.docx"

# Strip personal metadata and compute SHA-256 of the clean copy
verificador-hash --strip-metadata "photo.jpg" "photo-clean.jpg"
```

## Tests

On Linux/WSL or Windows with `pytest`:

```bash
pytest -v
```

On Windows with `unittest` (without `pytest`, exercising real DPAPI, PDF, and image tests):

```powershell
$env:PYTHONPATH = "<repository-path>\src"
python -m unittest discover -s "<repository-path>\tests" -v
```

## Documentation and governance

- [docs/guia-de-uso.md](docs/guia-de-uso.md) — detailed usage instructions, algorithm table, and evidentiary limits (pt-BR).
- [SECURITY.md](SECURITY.md) — responsible disclosure policy, threat model, and implemented protections (pt-BR).
- [CHANGELOG.md](CHANGELOG.md) — public version history (pt-BR).
- [LICENSE](LICENSE) — MIT license.
