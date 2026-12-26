# Política de Segurança

## Versões suportadas

| Versão | Suportada |
| --- | :---: |
| `2.3.x` | Sim |
| `< 2.3` | Não |

## Divulgação responsável de vulnerabilidades

**Não abra issues públicas para relatar falhas de segurança.**

Caso encontre uma vulnerabilidade, envie um relato privado via GitHub Security Advisories:

<https://github.com/joaosalero/verificador-hash/security/advisories/new>

Inclua, sempre que possível:

- Versão afetada e sistema operacional;
- Descrição do problema e impacto esperado;
- Passos mínimos para reprodução (sem dados reais ou arquivos pessoais).

## Modelo de ameaça e proteções implementadas

O **Verificador Hash** opera 100% localmente, sem telemetria ou envio de arquivos à internet.

- **Confidencialidade local (Windows DPAPI):** caminho completo do arquivo, responsável declarado e observações são criptografados com `CRYPTPROTECT_UI_FORBIDDEN`, vinculados à conta do Windows e armazenados fora do repositório em `%LOCALAPPDATA%\VerificadorHash`. Fora do Windows, o protetor DPAPI adota comportamento *fail-closed*.
- **Integridade do catálogo (SQLite WAL + HMAC-SHA-256):** registros em `records` são encadeados via HMAC-SHA-256 a partir de `GENESIS`, utilizando transações `BEGIN IMMEDIATE` e `busy_timeout=5000`. A auditoria (`audit_catalog`) é somente leitura e valida todos os registros em `records` e `page_hashes` sem interromper no primeiro erro.
- **Anti-TOCTOU e comparação em tempo constante:** tamanho e timestamps do arquivo são capturados via `os.fstat` no mesmo descritor aberto durante o cálculo do hash; verificações de digest e assinatura usam `hmac.compare_digest`.
- **Proteções na inspeção e remoção de metadados pré-hash:**
  - **Office/OpenDocument (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, *stdlib*):** validação contra **Zip Slip** (caminhos absolutos, `..`, letras de unidade e caractere nulo), **Zip Bomb** (limites de número de entradas, tamanho descompactado e taxa de compressão) e **XML DTD/XXE** (bloqueio de `<!DOCTYPE` e `<!ENTITY`).
  - **Imagens (`.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`, `Pillow`):** limites de tamanho (`100 MiB`) e pixels (`~89 MP`) contra *decompression bomb*; reconstrução estrita a partir dos pixels preservando orientação EXIF.
  - **PDF (`.pdf`, `pypdf` / `reportlab`):** limites de tamanho (`200 MiB`) e páginas (`1000`), remoção opcional de ações ativas (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, etc.) e piso de dependências corrigidas (`pypdf>=6.21.3`, `reportlab>=5.1.3`).
- **Prevenção de sobrescrita:** funções de limpeza e marcação bloqueiam gravação sobre o arquivo de origem.

## Limites probatórios e escopo

- A cadeia HMAC-SHA-256 demonstra integridade **local** do catálogo e detecta alterações posteriores no banco de dados. Ela **não** substitui assinatura digital qualificada nem carimbo do tempo certificado (ex.: RFC 3161) para comprovação independente de autoria ou data perante terceiros.
- A inspeção estrutural é somente leitura e auxilia na triagem pré-hash. Para arquivos de origem altamente não confiável, recomenda-se reconstrução em sandbox isolada (CDR).

## Nota sobre dependências opcionais

- O núcleo do projeto tem **zero** dependências externas.
- `Pillow` é opcional (extras `[images]` e `[all]`). O aviso `CVE-2026-137940` (sem versão corrigida publicada até `pillow 13.0.0`) afeta exclusivamente operações de divisão/módulo em `PIL.ImageMath` sobre imagens TIFF modo `I` malformadas; o **Verificador Hash** não importa nem utiliza `PIL.ImageMath`.
