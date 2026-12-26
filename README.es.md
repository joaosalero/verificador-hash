# Verificador Hash

🌐 [Português (pt-BR)](README.md) | [English](README.en.md) | **Español**

Aplicación local para el cálculo, comparación, limpieza de metadatos (PDF, imágenes y documentos Office/OpenDocument) y catalogación privada de evidencias digitales.

## Principales características

- **14 algoritmos de hash:** familia SHA-2 (`SHA-256`, `SHA-512`, `SHA-384`, `SHA-224`, `SHA-512/224`, `SHA-512/256`), familia SHA-3 (`SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`), `BLAKE2b-512`, `BLAKE2s-256`, además de los heredados `SHA-1` y `MD5` (señalizados en la interfaz).
- **Formatos reconocidos (además de `*`):**
  - **Documentos:** `.pdf`, `.txt`, `.docx`, `.xlsx`, `.xlsb`, `.xlsm`, `.pptx`, `.odt`, `.ods`, `.odp`, `.csv`, `.ipynb`
  - **Imágenes:** `.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`
  - **Imágenes de disco e instaladores:** `.iso`, `.img`, `.dmg`, `.exe`, `.msi`, `.deb`, `.rpm`, `.appimage`
  - **Comprimidos:** `.7z`, `.zip`, `.tar`, `.gz`, `.xz`, `.bz2`, `.zst`, `.rar`
  - **Correo, pruebas y multimedia:** `.eml`, `.msg`, `.p7s`, `.mp4`, `.mov`, `.mp3`, `.wav`
- **Privacidad e inspección estructural antes del hash:**
  - **PDF (`.pdf`, `pypdf`):** inspecciona metadatos `/Info` y XMP y alerta sobre objetos activos (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/URI`); elimina metadatos y acciones activas antes de calcular el hash.
  - **Imágenes (`.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`, `Pillow`):** detecta EXIF, coordenadas GPS y XMP/fragmentos de texto; reconstruye una copia solo con píxeles (preservando la orientación mediante `exif_transpose`) y con protección contra *decompression bomb*.
  - **Office/OpenDocument (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, 100% *stdlib*):** inspecciona `core.xml`, `app.xml`, `custom.xml` y `meta.xml`, alerta sobre macros (`vbaProject.bin`, `Basic/`, `Scripts/`), objetos incrustados, comentarios y vínculos externos; elimina metadatos personales preservando contenido y estructura (con `mimetype` en `ZIP_STORED` en ODF) y protecciones contra **Zip Slip**, **Zip Bomb** y **XML DTD/XXE**.
- **Marcado asíncrono de PDF:** imprime el SHA-256 de cada página original en el pie de página en un hilo separado, con barra de progreso, cancelación y límites de tamaño/páginas.
- **Catálogo local encadenado y auditoría completa:** base SQLite en modo WAL (`BEGIN IMMEDIATE`, `busy_timeout=5000`) con cadena HMAC-SHA-256 (`GENESIS` en el registro `#1`). La auditoría verifica **todos** los registros en `records` y `page_hashes` sin detenerse en el primer error.
- **Captura atómica (anti-TOCTOU):** tamaño y marcas de tiempo capturados mediante `os.fstat` en el mismo descriptor abierto durante el hash.
- **Privacidad mediante Windows DPAPI:** ruta completa, responsable declarado y observaciones se cifran con `CRYPTPROTECT_UI_FORBIDDEN`, vinculados a la cuenta de Windows.
- **Informes y certificados:** exportación JSON (completa o **censurada** sin datos privados), certificados firmados `.hash.json` y verificador de certificados.
- **Pegado inteligente:** acepta hash puro, hexadecimal espaciado (`certutil`), líneas `SHA256SUMS`/`SHA512SUMS` (GNU) y formato BSD.
- **Núcleo en biblioteca estándar:** cero dependencias externas en el núcleo (`pypdf>=6.21.3`, `reportlab>=5.1.3` y `Pillow` son opcionales).

## Estructura del repositorio

```text
verificador-hash/
├── docs/
│   └── guia-de-uso.md          # Guía completa de uso, privacidad, formatos y límites probatorios (pt-BR)
├── src/
│   └── verificador_hash/
│       ├── __init__.py         # Metadatos y exportaciones públicas
│       ├── __main__.py         # Ejecución mediante `python -m verificador_hash`
│       ├── launcher.pyw        # Punto de entrada silencioso para acceso directo en Windows
│       ├── assets/icon.ico     # Ícono multirresolución de la app (16x16 a 256x256)
│       ├── constants.py        # Algoritmos, formatos soportados y extensiones de privacidad
│       ├── validation.py       # Sanitización de rutas y análisis de hashes/SUMS/BSD
│       ├── hashing.py          # Cálculo por bloques (4 MiB), HashResult (fstat) y cancelación
│       ├── dpapi.py            # DataProtector y WindowsDpapiProtector (fail-closed)
│       ├── storage.py          # EvidenceStore (SQLite WAL, audit_catalog, page_hashes)
│       ├── pdf_tools.py        # Inspección, limpieza y marcado asíncrono de PDF
│       ├── privacy_tools.py    # Inspección y limpieza para imágenes (Pillow) y Office/ODF (stdlib)
│       ├── reporting.py        # Informes JSON (completo/censurado), certificados y verificación
│       ├── ui_dialogs.py       # Diálogos (detalles, auditoría, inspección unificada, verificar cert.)
│       ├── ui.py               # Interfaz Tkinter (tema oscuro, atajos, ordenación, menú)
│       └── cli.py              # CLI ampliada (--sha256, --algo/--verify, --check-catalog, --inspect, --strip-metadata)
└── tests/                      # Suite de pruebas unitarias, seguridad, PDF y privacidad
```

## Datos en producción (fuera del repositorio)

Los datos locales nunca se almacenan en este repositorio ni se envían por internet. En Windows, permanecen en:

```text
%LOCALAPPDATA%\VerificadorHash\
├── catalogo.db
├── integridade.key
└── icon.ico
```

## Instalación

```bash
git clone https://github.com/joaosalero/verificador-hash.git
cd verificador-hash

# Núcleo (solo biblioteca estándar Python >= 3.11)
pip install -e .

# Extras opcionales
pip install -e ".[pdf]"     # inspección, limpieza y marcado de PDF (pypdf + reportlab)
pip install -e ".[images]"  # inspección y limpieza de imágenes (Pillow)
pip install -e ".[all]"     # PDF + imágenes
pip install -e ".[dev]"     # pytest, ruff y pip-audit
```

## Ejecución

### Interfaz gráfica

Después de instalar, ejecute:

```bash
verificador-hash
# o
python -m verificador_hash
```

En Windows, también es posible crear un acceso directo en el Escritorio apuntando `pythonw.exe` a `<ruta-del-repositorio>\src\verificador_hash\launcher.pyw`.

Atajos útiles en la interfaz: `Ctrl+O` (elegir archivo), `Ctrl+Enter` (calcular), `Ctrl+F` (buscar en el catálogo).

### Línea de comandos (CLI)

```bash
# SHA-256 rápido
verificador-hash --sha256 "archivo.iso"

# Otro algoritmo + verificación opcional (acepta línea SUMS/BSD)
verificador-hash --algo SHA-512 "archivo.iso" --verify "<hash>"

# Auditoría completa de solo lectura del catálogo
verificador-hash --check-catalog

# Inspección de privacidad y riesgos (PDF, imagen u Office/ODF)
verificador-hash --inspect "documento.docx"

# Eliminar metadatos personales y calcular SHA-256 de la copia limpia
verificador-hash --strip-metadata "foto.jpg" "foto-limpia.jpg"
```

## Pruebas

En Linux/WSL o Windows con `pytest`:

```bash
pytest -v
```

En Windows con `unittest` (sin depender de `pytest`, ejercitando DPAPI real, PDF e imágenes):

```powershell
$env:PYTHONPATH = "<ruta-del-repositorio>\src"
python -m unittest discover -s "<ruta-del-repositorio>\tests" -v
```

## Documentación y gobernanza

- [docs/guia-de-uso.md](docs/guia-de-uso.md) — instrucciones detalladas de uso, tabla de algoritmos y límites probatorios (pt-BR).
- [SECURITY.md](SECURITY.md) — política de divulgación responsable, modelo de amenazas y protecciones implementadas (pt-BR).
- [CHANGELOG.md](CHANGELOG.md) — historial público de versiones (pt-BR).
- [LICENSE](LICENSE) — licencia MIT.
