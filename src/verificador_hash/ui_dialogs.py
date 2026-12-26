"""Modal dialog helpers for Verificador Hash Tkinter UI."""

from __future__ import annotations

import sqlite3
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Any

from .constants import APP_NAME
from .hashing import UnsupportedAlgorithmError
from .pdf_tools import PdfInspectionResult
from .privacy_tools import PrivacyInspectionResult
from .reporting import verify_certificate
from .storage import CatalogAuditResult, EvidenceStore
from .validation import format_human_size

BG = "#0b1020"
CARD = "#141b2d"
CARD_2 = "#1b2438"
TEXT = "#f3f6ff"
MUTED = "#98a5bd"
ACCENT = "#6d7cff"
ACCENT_HOVER = "#8290ff"
GREEN = "#2dd4a0"
RED = "#ff647c"
BORDER = "#2a3550"


def _make_dialog(parent: tk.Misc, title: str, geometry: str) -> tk.Toplevel:
    dialog = tk.Toplevel(parent)
    dialog.title(title)
    dialog.geometry(geometry)
    dialog.configure(bg=BG)
    dialog.transient(parent.winfo_toplevel())
    return dialog


def _make_button(
    parent: tk.Widget,
    text: str,
    command: Any,
    *,
    primary: bool = False,
) -> tk.Button:
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=ACCENT if primary else CARD_2,
        fg=TEXT,
        activebackground=ACCENT_HOVER if primary else BORDER,
        activeforeground=TEXT,
        relief="flat",
        bd=0,
        cursor="hand2",
        font=("Segoe UI Semibold", 10),
        padx=14,
        pady=7,
    )


def show_record_details_dialog(
    parent: tk.Misc,
    store: EvidenceStore,
    row: sqlite3.Row,
) -> None:
    """Display decrypted catalog record details with a copy-hash action."""
    owner = store.reveal(row["private_owner"])
    notes = store.reveal(row["private_notes"])
    path = store.reveal(row["private_path"])
    digest = str(row["digest"])

    text = (
        f"Registro: #{row['sequence']}\n"
        f"ID: {row['id']}\n"
        f"Versão do app: {row['app_version']}\n\n"
        f"Arquivo: {row['file_name']}\n"
        f"Caminho: {path}\n"
        f"Tamanho: {format_human_size(int(row['size_bytes']))} ({row['size_bytes']} bytes)\n"
        f"Criado (UTC): {row['file_created_utc']}\n"
        f"Modificado (UTC): {row['file_modified_utc']}\n"
        f"Catalogado (UTC): {row['cataloged_utc']}\n\n"
        f"Algoritmo: {row['algorithm']}\n"
        f"Hash: {digest}\n\n"
        f"Responsável declarado: {owner or 'Não informado'}\n"
        f"Observações: {notes or 'Nenhuma'}\n\n"
        f"Assinatura anterior: {row['previous_signature']}\n"
        f"Assinatura de integridade: {row['signature']}"
    )

    dialog = _make_dialog(parent, f"Evidência #{row['sequence']}", "760x620")
    box = tk.Text(
        dialog,
        bg=CARD,
        fg=TEXT,
        relief="flat",
        padx=18,
        pady=18,
        wrap="word",
        font=("Segoe UI", 10),
    )
    box.pack(fill="both", expand=True, padx=18, pady=(18, 10))
    box.insert("1.0", text)
    box.configure(state="disabled")

    actions = tk.Frame(dialog, bg=BG)
    actions.pack(fill="x", padx=18, pady=(0, 16))

    copy_btn: dict[str, tk.Button] = {}

    def _copy() -> None:
        dialog.clipboard_clear()
        dialog.clipboard_append(digest)
        copy_btn["btn"].configure(text="✓ Copiado")
        dialog.after(1500, lambda: copy_btn["btn"].configure(text="Copiar hash"))

    copy_btn["btn"] = _make_button(actions, "Copiar hash", _copy, primary=True)
    copy_btn["btn"].pack(side="left")
    _make_button(actions, "Fechar", dialog.destroy).pack(side="right")


def show_audit_dialog(parent: tk.Misc, audit: CatalogAuditResult) -> None:
    """Display full non-short-circuiting forensic audit results for records and page_hashes."""
    dialog = _make_dialog(parent, "Auditoria completa do catálogo", "700x520")
    header_color = GREEN if audit.ok else RED
    header_text = "✓ Catálogo íntegro" if audit.ok else "✕ Divergências detectadas"

    tk.Label(
        dialog,
        text=header_text,
        fg=header_color,
        bg=BG,
        font=("Segoe UI Semibold", 15),
    ).pack(anchor="w", padx=20, pady=(18, 6))

    lines = [
        f"Resumo: {audit.summary}",
        "",
        "Registros principais (tabela records):",
        f"  • Total analisado: {audit.total_records}",
        f"  • Válidos: {audit.valid_records}",
        "  • Encadeamento quebrado: "
        + (
            ", ".join(f"#{s}" for s in audit.broken_link_sequences)
            if audit.broken_link_sequences
            else "nenhum"
        ),
        "  • Assinatura HMAC inválida: "
        + (
            ", ".join(f"#{s}" for s in audit.invalid_record_sequences)
            if audit.invalid_record_sequences
            else "nenhuma"
        ),
        "",
        "Hashes por página de PDF (tabela page_hashes):",
        f"  • Total analisado: {audit.total_page_hashes}",
        f"  • Válidos: {audit.valid_page_hashes}",
        f"  • Assinatura HMAC inválida: {len(audit.invalid_page_hash_ids)}",
        f"  • Registros órfãos: {len(audit.orphan_page_hash_ids)}",
        "",
        (
            "Observação: a auditoria é somente leitura e verifica todos os registros "
            "sem interromper no primeiro erro."
        ),
    ]

    box = tk.Text(
        dialog,
        bg=CARD,
        fg=TEXT,
        relief="flat",
        padx=16,
        pady=16,
        wrap="word",
        font=("Consolas", 10),
    )
    box.pack(fill="both", expand=True, padx=20, pady=(4, 12))
    box.insert("1.0", "\n".join(lines))
    box.configure(state="disabled")

    actions = tk.Frame(dialog, bg=BG)
    actions.pack(fill="x", padx=20, pady=(0, 16))
    _make_button(actions, "Fechar", dialog.destroy, primary=True).pack(side="right")


def show_privacy_inspection_dialog(
    parent: tk.Misc,
    result: PrivacyInspectionResult,
) -> None:
    """Display unified read-only privacy and risk inspection results."""
    kind_labels = {
        "pdf": "PDF",
        "image": "Imagem",
        "office": "Office / OpenDocument",
    }
    kind_label = kind_labels.get(result.kind, result.kind.upper())
    dialog = _make_dialog(
        parent,
        f"Inspeção ({kind_label}) — {result.path.name}",
        "760x580",
    )

    has_risk = bool(result.risk_flags)
    banner_color = RED if has_risk else GREEN
    banner_text = (
        f"⚠ {len(result.risk_flags)} alerta(s) encontrado(s)"
        if has_risk
        else "✓ Nenhum alerta estrutural ou de localização detectado"
    )

    tk.Label(
        dialog,
        text=banner_text,
        fg=banner_color,
        bg=BG,
        font=("Segoe UI Semibold", 14),
    ).pack(anchor="w", padx=20, pady=(18, 4))

    lines = [
        f"Arquivo: {result.path.name} ({kind_label})",
        f"Tamanho: {format_human_size(result.size_bytes)} ({result.size_bytes} bytes)",
    ]
    for label, value in result.summary_fields.items():
        lines.append(f"{label}: {value}")

    lines.extend(["", "Alertas de segurança e privacidade:"])
    if result.risk_flags:
        for flag in result.risk_flags:
            lines.append(f"  [!] {flag}")
    else:
        lines.append("  • Nenhum alerta detectado.")

    lines.extend(["", "Metadados pessoais/estruturais encontrados:"])
    if result.metadata:
        for key, value in sorted(result.metadata.items()):
            lines.append(f"  • {key}: {value}")
    else:
        lines.append("  • Nenhum metadado pessoal encontrado.")

    lines.extend(
        [
            "",
            (
                "Nota de segurança: esta inspeção é somente leitura e auxilia na triagem. "
                "Para arquivos de origem não confiável, prefira reconstrução em sandbox isolada."
            ),
        ]
    )

    box = tk.Text(
        dialog,
        bg=CARD,
        fg=TEXT,
        relief="flat",
        padx=16,
        pady=16,
        wrap="word",
        font=("Consolas", 10),
    )
    box.pack(fill="both", expand=True, padx=20, pady=(8, 12))
    box.insert("1.0", "\n".join(lines))
    box.configure(state="disabled")

    actions = tk.Frame(dialog, bg=BG)
    actions.pack(fill="x", padx=20, pady=(0, 16))
    _make_button(actions, "Fechar", dialog.destroy, primary=True).pack(side="right")


def show_pdf_inspection_dialog(parent: tk.Misc, result: PdfInspectionResult) -> None:
    """Display read-only structural PDF inspection results (compatibility wrapper)."""
    converted = PrivacyInspectionResult(
        path=result.path,
        kind="pdf",
        size_bytes=result.size_bytes,
        summary_fields={
            "Páginas": str(result.page_count),
            "Criptografado": "Sim" if result.is_encrypted else "Não",
            "Metadados XMP": "Sim" if result.has_xmp_metadata else "Não",
        },
        metadata=result.metadata,
        risk_flags=result.risk_flags,
    )
    show_privacy_inspection_dialog(parent, converted)


def show_verify_certificate_dialog(parent: tk.Misc, store: EvidenceStore) -> None:
    """Interactive dialog to verify a .hash.json certificate and optionally its target file."""
    dialog = _make_dialog(parent, "Verificar certificado (.hash.json)", "740x480")

    cert_var = tk.StringVar()
    file_var = tk.StringVar()

    container = tk.Frame(dialog, bg=BG)
    container.pack(fill="both", expand=True, padx=20, pady=18)

    tk.Label(
        container,
        text="CERTIFICADO (.hash.json)",
        fg=MUTED,
        bg=BG,
        font=("Segoe UI Semibold", 8),
    ).pack(anchor="w")
    cert_row = tk.Frame(container, bg=BG)
    cert_row.pack(fill="x", pady=(4, 12))
    tk.Entry(
        cert_row,
        textvariable=cert_var,
        bg=CARD_2,
        fg=TEXT,
        insertbackground=TEXT,
        relief="flat",
        highlightthickness=1,
        highlightbackground=BORDER,
        highlightcolor=ACCENT,
    ).pack(side="left", fill="x", expand=True, ipady=7)

    def _pick_cert() -> None:
        selected = filedialog.askopenfilename(
            parent=dialog,
            title="Escolher certificado de hash",
            filetypes=(("Certificado de hash", "*.hash.json"), ("JSON", "*.json")),
        )
        if selected:
            cert_var.set(selected)

    _make_button(cert_row, "Escolher", _pick_cert).pack(side="left", padx=(8, 0))

    tk.Label(
        container,
        text="ARQUIVO ORIGINAL PARA CONFERÊNCIA (OPCIONAL)",
        fg=MUTED,
        bg=BG,
        font=("Segoe UI Semibold", 8),
    ).pack(anchor="w")
    file_row = tk.Frame(container, bg=BG)
    file_row.pack(fill="x", pady=(4, 14))
    tk.Entry(
        file_row,
        textvariable=file_var,
        bg=CARD_2,
        fg=TEXT,
        insertbackground=TEXT,
        relief="flat",
        highlightthickness=1,
        highlightbackground=BORDER,
        highlightcolor=ACCENT,
    ).pack(side="left", fill="x", expand=True, ipady=7)

    def _pick_file() -> None:
        selected = filedialog.askopenfilename(
            parent=dialog,
            title="Escolher arquivo para comparar com o certificado",
            filetypes=(("Todos os arquivos", "*"),),
        )
        if selected:
            file_var.set(selected)

    _make_button(file_row, "Escolher", _pick_file).pack(side="left", padx=(8, 0))

    status_label = tk.Label(
        container,
        text="Selecione um certificado para iniciar a verificação.",
        fg=MUTED,
        bg=BG,
        font=("Segoe UI Semibold", 10),
    )
    status_label.pack(anchor="w", pady=(0, 8))

    output = tk.Text(
        container,
        bg=CARD,
        fg=TEXT,
        relief="flat",
        padx=14,
        pady=14,
        wrap="word",
        font=("Consolas", 10),
        height=10,
    )
    output.pack(fill="both", expand=True)
    output.configure(state="disabled")

    def _run_verify() -> None:
        cert_path = cert_var.get().strip()
        if not cert_path:
            messagebox.showwarning(APP_NAME, "Escolha um arquivo de certificado.", parent=dialog)
            return
        target = file_var.get().strip() or None
        try:
            res = verify_certificate(store, cert_path, target_file=target)
        except (FileNotFoundError, ValueError, OSError, UnsupportedAlgorithmError) as exc:
            messagebox.showerror(APP_NAME, f"Não foi possível verificar:\n\n{exc}", parent=dialog)
            return

        all_ok = res.signature_valid and res.in_catalog and (res.file_matches is not False)
        status_label.configure(
            text="✓ Certificado válido" if all_ok else "✕ Atenção: falha na verificação",
            fg=GREEN if all_ok else RED,
        )
        source_info = res.certificate.get("source", {})
        lines = [
            *res.details,
            "",
            f"Arquivo: {source_info.get('name', 'N/D')}",
            f"Algoritmo: {source_info.get('algorithm', 'N/D')}",
            f"Hash: {source_info.get('digest', 'N/D')}",
            f"ID no catálogo: {source_info.get('catalog_record_id', 'N/D')}",
        ]
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("1.0", "\n".join(lines))
        output.configure(state="disabled")

    actions = tk.Frame(container, bg=BG)
    actions.pack(fill="x", pady=(12, 0))
    _make_button(actions, "Verificar agora", _run_verify, primary=True).pack(side="left")
    _make_button(actions, "Fechar", dialog.destroy).pack(side="right")
