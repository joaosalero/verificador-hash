# Changelog

Todas as mudanças relevantes deste projeto são documentadas neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [2.3.0] - 2026-12-26

### Adicionado

- Arquitetura modular sob `src/verificador_hash/` (`constants`, `validation`, `hashing`, `dpapi`, `storage`, `pdf_tools`, `privacy_tools`, `reporting`, `ui_dialogs`, `ui`, `cli`).
- Suporte unificado a **14 algoritmos de hash**: `SHA-256`, `SHA-512`, `SHA-384`, `SHA-224`, `SHA-512/224`, `SHA-512/256`, `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `BLAKE2b-512`, `BLAKE2s-256`, além dos legados `SHA-1` e `MD5`.
- Inspeção e remoção rápida de metadados pré-hash para:
  - **PDF** (`.pdf` via `pypdf`/`reportlab`), incluindo detecção e remoção opcional de ações ativas e marcação assíncrona de páginas com progresso e cancelamento;
  - **Imagens** (`.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif` via `Pillow`), detectando EXIF, GPS e XMP com reconstrução apenas por pixels e limite contra *decompression bomb*;
  - **Office e OpenDocument** (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp` via *stdlib* pura), com proteções contra **Zip Slip**, **Zip Bomb** e **XML DTD/XXE**, preservando `mimetype` em `ZIP_STORED` no ODF.
- CLI expandida com `--version`, `--sha256`, `--algo` / `--verify`, `--check-catalog`, `--inspect-pdf`, `--inspect` e `--strip-metadata`.
- Colagem inteligente de hashes aceitando hex puro, hex espaçado (`certutil`), linhas `SHA256SUMS`/`SHA512SUMS` (GNU) e formato BSD.
- Captura atômica de metadados via `os.fstat` (anti-TOCTOU) e comparação em tempo constante (`hmac.compare_digest`).
- SQLite em modo WAL com `BEGIN IMMEDIATE`, `busy_timeout=5000`, escape de wildcards em `LIKE` e auditoria completa somente leitura (`audit_catalog`) cobrindo `records` e `page_hashes` sem *short-circuit*.
- Exportação de relatórios JSON completos ou redigidos (sem dados privados) e verificador de certificados assinados `.hash.json`.
- Empacotamento completo em `pyproject.toml` (incluindo `assets/icon.ico` e extras `pdf`, `images`, `all`, `dev`), documentação pública (`LICENSE`, `SECURITY.md`, `CHANGELOG.md`) e workflow CI multiplataforma (Linux e Windows, Python 3.11–3.13).

### Alterado

- Padronização de caminhos e comandos nos exemplos e na documentação para uso portável.
- Remoção de duplicação interna em `validation.py` e conformidade integral com `ruff check src tests`.

## [2.2.1] - 2026-11-28

### Adicionado

- Suporte à tabela `page_hashes` e marcação de PDFs mantendo compatibilidade retroativa com a cadeia HMAC-SHA-256 de registros anteriores.

## [2.0.0] - 2026-08-26

### Adicionado

- Catálogo local SQLite com cadeia HMAC-SHA-256 (`GENESIS`), proteção de campos privados via Windows DPAPI, interface gráfica Tkinter e exportação de certificados `.hash.json`.
