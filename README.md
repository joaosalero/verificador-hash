# Verificador Hash

🌐 **Português (pt-BR)** | [English](README.en.md) | [Español](README.es.md)

Aplicativo local para cálculo, comparação, higienização de metadados (PDF, imagens e documentos Office/OpenDocument) e catalogação privada de evidências digitais.

## Principais recursos

- **14 algoritmos de hash:** família SHA-2 (`SHA-256`, `SHA-512`, `SHA-384`, `SHA-224`, `SHA-512/224`, `SHA-512/256`), família SHA-3 (`SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`), `BLAKE2b-512`, `BLAKE2s-256`, além dos legados `SHA-1` e `MD5` (sinalizados na interface).
- **Formatos reconhecidos (além de `*`):**
  - **Documentos:** `.pdf`, `.txt`, `.docx`, `.xlsx`, `.xlsb`, `.xlsm`, `.pptx`, `.odt`, `.ods`, `.odp`, `.csv`, `.ipynb`
  - **Imagens:** `.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`
  - **Imagens de disco e instaladores:** `.iso`, `.img`, `.dmg`, `.exe`, `.msi`, `.deb`, `.rpm`, `.appimage`
  - **Compactados:** `.7z`, `.zip`, `.tar`, `.gz`, `.xz`, `.bz2`, `.zst`, `.rar`
  - **E-mail, provas e mídia:** `.eml`, `.msg`, `.p7s`, `.mp4`, `.mov`, `.mp3`, `.wav`
- **Privacidade e inspeção estrutural antes do hash:**
  - **PDF (`.pdf`, `pypdf`):** inspeciona metadados `/Info`, XMP e alerta objetos ativos (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/URI`); remove metadados e ações ativas antes de calcular o hash.
  - **Imagens (`.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`, `Pillow`):** detecta EXIF, coordenadas GPS e XMP/chunks de texto; reconstrói cópia apenas com pixels (preservando orientação via `exif_transpose`) e com proteção contra *decompression bomb*.
  - **Office/OpenDocument (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, 100% *stdlib*):** inspeciona `core.xml`, `app.xml`, `custom.xml` e `meta.xml`, alerta macros (`vbaProject.bin`, `Basic/`, `Scripts/`), objetos embutidos, comentários e vínculos externos; remove metadados pessoais preservando conteúdo e estrutura (com `mimetype` em `ZIP_STORED` no ODF) e proteções contra **Zip Slip**, **Zip Bomb** e **XML DTD/XXE**.
- **Marcação assíncrona de PDF:** imprime o SHA-256 de cada página original no rodapé em thread separada, com barra de progresso, cancelamento e limites de tamanho/páginas.
- **Catálogo local encadeado e auditoria completa:** banco SQLite em modo WAL (`BEGIN IMMEDIATE`, `busy_timeout=5000`) com cadeia HMAC-SHA-256 (`GENESIS` no registro `#1`). A auditoria verifica **todos** os registros em `records` e `page_hashes` sem interromper no primeiro erro.
- **Captura atômica (anti-TOCTOU):** tamanho e timestamps capturados via `os.fstat` no mesmo descritor aberto durante o hash.
- **Privacidade via Windows DPAPI:** caminho completo, responsável declarado e observações são criptografados com `CRYPTPROTECT_UI_FORBIDDEN`, vinculados à conta do Windows.
- **Relatórios e certificados:** exportação JSON (completa ou **redigida** sem dados privados), certificados assinados `.hash.json` e verificador de certificados.
- **Colagem inteligente:** aceita hash puro, hex espaçado (`certutil`), linhas `SHA256SUMS`/`SHA512SUMS` (GNU) e formato BSD.
- **Núcleo em biblioteca padrão:** zero dependências externas no núcleo (`pypdf>=6.21.3`, `reportlab>=5.1.3` e `Pillow` são opcionais).

## Estrutura do repositório

```text
verificador-hash/
├── docs/
│   └── guia-de-uso.md          # Guia completo de uso, privacidade, formatos e limites probatórios
├── src/
│   └── verificador_hash/
│       ├── __init__.py         # Metadados e exports públicos
│       ├── __main__.py         # Execução via `python -m verificador_hash`
│       ├── launcher.pyw        # Ponto de entrada silencioso para atalho Windows
│       ├── assets/icon.ico     # Ícone multirresolução do app (16x16 a 256x256)
│       ├── constants.py        # Algoritmos, formatos suportados e extensões de privacidade
│       ├── validation.py       # Sanitização de caminhos e parsing de hashes/SUMS/BSD
│       ├── hashing.py          # Cálculo em blocos (4 MiB), HashResult (fstat) e cancelamento
│       ├── dpapi.py            # DataProtector e WindowsDpapiProtector (fail-closed)
│       ├── storage.py          # EvidenceStore (SQLite WAL, audit_catalog, page_hashes)
│       ├── pdf_tools.py        # Inspeção, limpeza e marcação assíncrona de PDFs
│       ├── privacy_tools.py    # Inspeção e limpeza para imagens (Pillow) e Office/ODF (stdlib)
│       ├── reporting.py        # Relatórios JSON (completo/redigido), certificados e verificação
│       ├── ui_dialogs.py       # Diálogos (detalhes, auditoria, inspeção unificada, verificar cert.)
│       ├── ui.py               # Interface Tkinter (tema escuro, atalhos, ordenação, menu)
│       └── cli.py              # CLI expandida (--sha256, --algo/--verify, --check-catalog, --inspect, --strip-metadata)
└── tests/                      # Suíte de testes unitários, segurança, PDF e privacidade
```

## Dados em produção (fora do repositório)

Os dados locais nunca são armazenados neste repositório nem enviados à internet. No Windows, permanecem em:

```text
%LOCALAPPDATA%\VerificadorHash\
├── catalogo.db
├── integridade.key
└── icon.ico
```

## Instalação

```bash
git clone https://github.com/joaosalero/verificador-hash.git
cd verificador-hash

# Núcleo (apenas biblioteca padrão Python >= 3.11)
pip install -e .

# Extras opcionais
pip install -e ".[pdf]"     # inspeção, limpeza e marcação de PDF (pypdf + reportlab)
pip install -e ".[images]"  # inspeção e limpeza de imagens (Pillow)
pip install -e ".[all]"     # PDF + imagens
pip install -e ".[dev]"     # pytest, ruff e pip-audit
```

## Execução

### Interface gráfica

Após instalar, execute:

```bash
verificador-hash
# ou
python -m verificador_hash
```

No Windows, também é possível criar um atalho na Área de Trabalho apontando `pythonw.exe` para `<caminho-do-repositorio>\src\verificador_hash\launcher.pyw`.

Atalhos úteis na interface: `Ctrl+O` (escolher arquivo), `Ctrl+Enter` (calcular), `Ctrl+F` (buscar no catálogo).

### Linha de comando (CLI)

```bash
# SHA-256 rápido
verificador-hash --sha256 "arquivo.iso"

# Outro algoritmo + verificação opcional (aceita linha SUMS/BSD)
verificador-hash --algo SHA-512 "arquivo.iso" --verify "<hash>"

# Auditoria completa somente leitura do catálogo
verificador-hash --check-catalog

# Inspeção de privacidade e riscos (PDF, imagem ou Office/ODF)
verificador-hash --inspect "documento.docx"

# Remover metadados pessoais e calcular SHA-256 da cópia limpa
verificador-hash --strip-metadata "foto.jpg" "foto-limpo.jpg"
```

## Testes

No Linux/WSL ou Windows com `pytest`:

```bash
pytest -v
```

No Windows com `unittest` (sem depender do `pytest`, exercitando DPAPI real, PDF e imagens):

```powershell
$env:PYTHONPATH = "<caminho-do-repositorio>\src"
python -m unittest discover -s "<caminho-do-repositorio>\tests" -v
```

## Documentação e governança

- [docs/guia-de-uso.md](docs/guia-de-uso.md) — instruções detalhadas de uso, tabela de algoritmos e limites probatórios.
- [SECURITY.md](SECURITY.md) — política de divulgação responsável, modelo de ameaça e proteções implementadas.
- [CHANGELOG.md](CHANGELOG.md) — histórico público de versões.
- [LICENSE](LICENSE) — licença MIT.
