# Guia de Uso — Verificador Hash

Catálogo privado de evidências digitais para cálculo, comparação e registro local de hashes de arquivos.

Execute o aplicativo via `verificador-hash`, `python -m verificador_hash` ou por um atalho configurado na Área de Trabalho do Windows.

---

## Recursos (v2.3.0)

- **14 algoritmos de hash:** família SHA-2, família SHA-3, BLAKE2b-512, BLAKE2s-256, SHA-1 e MD5. `SHA-256` é o padrão; `SHA-1` e `MD5` são sinalizados como legados.
- **Catalogação automática:** compara hashes e registra automaticamente todo resultado calculado.
- **Metadados completos:** registra nome, tamanho, datas do arquivo, data do catálogo (UTC), algoritmo, hash, responsável declarado, observações, ID único e assinatura de integridade.
- **Cadeia HMAC-SHA-256:** encadeia os registros a partir de `GENESIS` para detectar alterações ou corrupção no catálogo local.
- **Privacidade via Windows DPAPI:** criptografa caminho original, responsável declarado e observações usando a proteção vinculada à conta do Windows.
- **Relatórios e certificados:** exporta relatórios JSON para auditoria e cria certificados de hash assinados (`.hash.json`) para qualquer tipo de arquivo.
- **Formatos reconhecidos:** identifica explicitamente `TXT`, `DOCX`, `XLSX`, `CSV`, `XLSB`, `XLSM`, `PDF`, `IPYNB`, `ISO`, `7Z`, `ZIP`, `XZ` e `GZ`, mantendo compatibilidade com qualquer outro tipo de arquivo.
- **Marcação opcional de PDF:** gera uma cópia marcada com o SHA-256 de cada página original impresso no rodapé, sem alterar o PDF original; o hash da cópia marcada também é catalogado e registrado no certificado externo.

---

## Armazenamento e backup

Os dados ficam armazenados exclusivamente em `%LOCALAPPDATA%\VerificadorHash` (`catalogo.db` e `integridade.key`) e nunca são enviados à internet.

- Faça backup periódico dessa pasta.
- A chave `integridade.key` é protegida pela DPAPI e vinculada à conta/perfil do Windows; inclua o perfil e as credenciais do Windows na estratégia de recuperação.

---

## Uso recomendado

1. Escolha o arquivo desejado (o seletor abre em **Todos os arquivos**).
2. Mantenha **SHA-256**, salvo quando a fonte de referência publicar outro algoritmo.
3. Informe o responsável/autor declarado e eventuais observações.
4. Clique em **Analisar ou gerar hash e catalogar**.
   - Os campos de entrada são fixados no início da operação: alterações durante uma leitura longa não alteram o resultado em andamento.
   - Ao concluir, os campos de entrada são limpos para a próxima verificação, mantendo o último resultado e suas ações disponíveis.
5. Consulte a aba **Catálogo** para inspecionar detalhes e exportar relatórios JSON.
6. Use **Verificar catálogo** periodicamente para validar toda a cadeia HMAC-SHA-256.

É possível analisar quantos arquivos desejar em sequência, sem fechar ou reiniciar o aplicativo.

---

## Certificados e PDFs marcados

Após gerar o hash, clique em **Criar certificado / marcar PDF**:

- Para qualquer arquivo é gerado um certificado `.hash.json` assinado localmente com HMAC-SHA-256.
- Para arquivos `.pdf`, o aplicativo oferece também a criação de uma cópia marcada com o SHA-256 de cada página original no rodapé.
- O arquivo original nunca é alterado (o sistema bloqueia a gravação sobre o mesmo caminho do PDF de origem).
- Os hashes das páginas correspondem à serialização das páginas originais antes da inserção dos rodapés, evitando autorreferência.

---

## Orientações por tipo de arquivo

### Jupyter Notebook (`.ipynb`)

- Use o filtro **Jupyter Notebook** ou **Documentos compatíveis**.
- O hash abrange todos os bytes salvos: código, Markdown, saídas e metadados. Salvar novas saídas ou alterar metadados altera o hash mesmo sem editar o código.
- As células nunca são executadas; o arquivo é apenas lido.

### Imagens ISO (`.iso`), incluindo distribuições Linux

1. Clique em **Escolher arquivo** e selecione a imagem baixada.
2. Obtenha o hash no site oficial da distribuição para exatamente o mesmo arquivo, versão e arquitetura. Em arquivos `SHA256SUMS` ou `SHA512SUMS`, copie apenas o valor hexadecimal, sem o nome do arquivo.
3. Selecione o algoritmo correspondente (por exemplo, `SHA-256` ou `SHA-512`) e cole o valor em **HASH ESPERADO (OPCIONAL)**.
4. Clique em **Analisar ou gerar hash e catalogar**.
   - **HASH CONFERE:** igualdade em tempo constante com o valor informado.
   - **HASH DIFERENTE:** divergência em relação ao valor informado.
5. A ISO é lida em blocos de 4 MiB, sem montar, extrair ou executar seu conteúdo, com barra de progresso e cancelamento disponíveis.

### Arquivos compactados (`.7z`, `.zip`, `.xz`, `.gz`)

- O seletor abre em **Todos os arquivos** e oferece o filtro **Arquivos compactados**.
- O cálculo lê os bytes do pacote compactado sem extrair, montar ou executar seu conteúdo.
- O hash de um pacote `.7z` não equivale ao hash dos arquivos extraídos nem ao de uma ISO de outra edição.

---

## Algoritmos e referências de comparação

| Algoritmo | Caracteres hexadecimais | Observação |
| --- | :---: | --- |
| `SHA-256` | 64 | Padrão recomendado |
| `SHA-512` | 128 | Comum em ISOs Linux |
| `SHA-384` | 96 | Família SHA-2 |
| `SHA-224` | 56 | Família SHA-2 |
| `SHA-512/224` | 56 | Algoritmo próprio (não é corte de SHA-512) |
| `SHA-512/256` | 64 | Algoritmo próprio (não é corte de SHA-512) |
| `SHA3-224` | 56 | Família SHA-3 |
| `SHA3-256` | 64 | Não comparável a SHA-256 |
| `SHA3-384` | 96 | Família SHA-3 |
| `SHA3-512` | 128 | Família SHA-3 |
| `BLAKE2b-512` | 128 | Saída de 512 bits sem chave |
| `BLAKE2s-256` | 64 | Saída de 256 bits sem chave |
| `SHA-1` | 40 | Legado — falhas de resistência a colisões |
| `MD5` | 32 | Legado — falhas de resistência a colisões |

- O campo de hash esperado aceita maiúsculas, minúsculas e espaços/quebras de linha, mas rejeita caracteres não hexadecimais e comprimentos incompatíveis antes da leitura do arquivo.
- Não cole a linha inteira de `SHA256SUMS`, nomes de arquivos ou prefixos como `SHA256=`.
- Não há detecção automática de algoritmo, pois vários compartilham o mesmo comprimento de saída.
- A igualdade do hash confirma a correspondência com o valor informado, mas não verifica assinaturas GPG da distribuição.

Referências técnicas:
- Ubuntu: <https://documentation.ubuntu.com/security/software-integrity/image-verification/>
- Debian: <https://www.debian.org/CD/verify>
- Python `hashlib`: <https://docs.python.org/3.13/library/hashlib.html>

---

## Arquitetura modular (v2.3.0)

O aplicativo foi reorganizado em módulos separados sob `src/verificador_hash/`:

- `constants.py`: catálogo de algoritmos, documentos suportados e caminhos padrão.
- `validation.py`: resolução segura de caminhos (`Path.resolve`), parsing inteligente de hashes (`SHA256SUMS`, BSD, `certutil`) e formatação de tamanhos.
- `hashing.py`: leitura em blocos de 4 MiB com captura atômica de metadados (`HashResult` via `os.fstat`), progresso, cancelamento e comparação em tempo constante (`hmac.compare_digest`).
- `dpapi.py`: protocolo `DataProtector` e implementação nativa `WindowsDpapiProtector` (*fail-closed* fora do Windows, usando `CRYPTPROTECT_UI_FORBIDDEN`).
- `storage.py`: `EvidenceStore` com SQLite WAL (`BEGIN IMMEDIATE`, `busy_timeout`), escape de wildcards em `LIKE`, auditoria completa sem *short-circuit* (`audit_catalog`) cobrindo `records` e `page_hashes`.
- `pdf_tools.py`: inspeção estrutural somente leitura (`inspect_pdf`), remoção de metadados pessoais/ações ativas antes do hash (`strip_pdf_metadata`) e marcação assíncrona com limites de segurança (`mark_pdf`).
- `reporting.py`: relatórios JSON (completos ou redigidos sem dados privados), certificados assinados `.hash.json` e verificação de certificados (`verify_certificate`).
- `ui_dialogs.py`, `ui.py` e `cli.py`: diálogos modais, interface Tkinter aprimorada e CLI expandida (`--sha256`, `--algo`, `--verify`, `--check-catalog`, `--inspect-pdf`).

## Fluxo de privacidade antes de enviar arquivos (PDF, Imagens e Office/ODF)

Ao selecionar um arquivo **PDF** (`.pdf`), **imagem** (`.jpg`, `.jpeg`, `.png`, `.webp`, `.tiff`, `.tif`) ou **documento Office/OpenDocument** (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`), você pode:

1. Clicar em **Inspecionar arquivo** para visualizar metadados pessoais e eventuais alertas de segurança/privacidade:
   - **PDF:** `/Info`, XMP, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, `/XFA`, `/URI`.
   - **Imagens:** tags EXIF, coordenadas GPS (`GPSInfo`), XMP e chunks de texto.
   - **Office/OpenDocument:** `core.xml`, `app.xml`, `custom.xml`, `meta.xml`, macros (`vbaProject.bin`, `Basic/`, `Scripts/`), objetos embutidos, comentários/revisores e vínculos externos.
2. Marcar **Remover metadados pessoais antes de gerar o hash** e clicar em **Analisar ou gerar hash e catalogar**. O aplicativo gera primeiro uma cópia limpa (`<nome>-limpo.<ext>`, sem alterar o original) e, em seguida, calcula e cataloga o hash já da cópia higienizada.
3. Para arquivos de origem não confiável, a inspeção estrutural serve como triagem; para máxima segurança contra exploits desconhecidos, prefira reconstrução em sandbox isolada (CDR, como o Dangerzone).

> **Nota sobre instaladores, compactados e assinaturas:** formatos como `.exe`, `.msi`, `.deb`, `.rpm`, `.dmg`, `.iso`, `.p7s`, `.eml`, `.msg` e mídia (`.mp4`, `.mov`, `.mp3`, `.wav`) são reconhecidos explicitamente no certificado, mas não têm metadados alterados para não quebrar assinaturas digitais ou exigir ferramentas externas como `ffmpeg`.

## Proteções de segurança na inspeção e limpeza

- **Imagens (`Pillow`):** limite de tamanho (`100 MB`) e pixels (`~89 MP`) contra *decompression bomb*; reconstrução estrita a partir dos bytes de pixel preservando orientação EXIF.
- **Office/OpenDocument (*stdlib* pura):** validação prévia contra **Zip Slip** (caminhos absolutos, `..`, letras de unidade), **Zip Bomb** (limite de entradas, tamanho descompactado e taxa de compressão) e **XML DTD/XXE** (bloqueio de `<!DOCTYPE` e `<!ENTITY`).
- **PDF (`pypdf` / `reportlab`):** limite de tamanho (`200 MB`) e páginas (`1000`), processamento assíncrono com cancelamento e versões corrigidas contra CVEs (`pypdf >= 6.21.3`, `reportlab >= 5.1.3`).

---

## Limite probatório

O catálogo demonstra localmente que determinado conteúdo foi registrado e detecta alterações posteriores no banco de dados. Ele **não** prova sozinho, de forma jurídica absoluta, autoria ou data perante terceiros. Para evidência independente, utilize também assinatura digital qualificada e/ou carimbo do tempo de uma autoridade certificadora.
