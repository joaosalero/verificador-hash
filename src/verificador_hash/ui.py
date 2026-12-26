"""Tkinter desktop user interface for Verificador Hash."""

from __future__ import annotations

import getpass
import os
import queue
import sqlite3
import sys
import threading
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from .constants import ALGORITHMS, APP_NAME, LEGACY_ALGORITHMS
from .dpapi import DpapiError
from .hashing import (
    HashingCancelledError,
    HashResult,
    UnsupportedAlgorithmError,
    compare_digests,
    compute_file_hash_result,
    get_expected_hex_length,
)
from .pdf_tools import mark_pdf, pdf_dependencies_available
from .privacy_tools import (
    inspect_file,
    missing_privacy_dependency,
    strip_file_metadata,
    supports_inspection,
    supports_metadata_stripping,
)
from .reporting import export_report, write_certificate, write_certificate_from_record
from .storage import EvidenceStore
from .ui_dialogs import (
    ACCENT,
    ACCENT_HOVER,
    BG,
    BORDER,
    CARD,
    CARD_2,
    GREEN,
    MUTED,
    RED,
    TEXT,
    show_audit_dialog,
    show_privacy_inspection_dialog,
    show_record_details_dialog,
    show_verify_certificate_dialog,
)
from .validation import (
    format_human_size,
    parse_expected_hash,
    validate_input_file,
    validate_output_path,
)


class HashApp(tk.Tk):
    """Dark-themed Tkinter application for calculating and cataloging file hashes."""

    def __init__(self, store: EvidenceStore | None = None) -> None:
        super().__init__()
        self.title(f"{APP_NAME} — Catálogo privado")
        self.geometry("1080x810")
        self.minsize(900, 680)
        self.configure(bg=BG)
        self.option_add("*Font", ("Segoe UI", 10))
        self._apply_window_icon()

        self.file_path = tk.StringVar()
        self.algorithm = tk.StringVar(value="SHA-256")
        self.expected = tk.StringVar()
        self.owner = tk.StringVar(value=getpass.getuser())
        self.notes = tk.StringVar()
        self.search = tk.StringVar()
        self.status = tk.StringVar(value="Catálogo seguro pronto")
        self.strip_pdf_meta_var = tk.BooleanVar(value=False)

        self.current_hash: str = ""
        self.current_path: str = ""
        self.current_record: dict[str, Any] | None = None
        self.current_request: dict[str, Any] | None = None

        self.worker_queue: queue.Queue[tuple[Any, ...]] = queue.Queue()
        self.cancel_event = threading.Event()
        self._owns_store = store is None
        self._sort_state: dict[str, bool] = {}

        try:
            self.store: EvidenceStore = store if store is not None else EvidenceStore()
        except (DpapiError, OSError, sqlite3.Error) as exc:
            messagebox.showerror(
                APP_NAME,
                f"Não foi possível abrir o catálogo seguro.\n\n{exc}",
            )
            self.destroy()
            return

        self._configure_styles()
        self._build_ui()
        self.file_path.trace_add("write", lambda *_: self._update_pdf_controls())

        self.bind("<Control-o>", lambda _event: self.choose_file())
        self.bind("<Control-Return>", lambda _event: self.start_hash())
        self.bind("<Control-f>", lambda _event: self._focus_catalog_search())
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self.after(100, self.poll)
        self.refresh_catalog()
        self._update_pdf_controls()

    def _apply_window_icon(self) -> None:
        if sys.platform != "win32":
            return
        icon_path = Path(__file__).resolve().parent / "assets" / "icon.ico"
        if icon_path.is_file():
            try:
                self.iconbitmap(default=str(icon_path))
            except (tk.TclError, OSError):
                pass

    def _on_close(self) -> None:
        self.cancel_event.set()
        if self._owns_store:
            self.store.close()
        self.destroy()

    def _focus_catalog_search(self) -> None:
        self.show_page("catalog")
        self.search_entry.focus_set()

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "TProgressbar",
            troughcolor=CARD_2,
            background=ACCENT,
            borderwidth=0,
            thickness=7,
        )
        style.configure(
            "Modern.TCombobox",
            fieldbackground=CARD_2,
            background=CARD_2,
            foreground=TEXT,
            arrowcolor=TEXT,
            bordercolor=BORDER,
            padding=7,
        )
        style.map(
            "Modern.TCombobox",
            fieldbackground=[("readonly", CARD_2)],
            foreground=[("readonly", TEXT)],
        )
        style.configure(
            "Treeview",
            background=CARD,
            fieldbackground=CARD,
            foreground=TEXT,
            rowheight=30,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background=CARD_2,
            foreground=MUTED,
            relief="flat",
            padding=8,
        )
        style.map(
            "Treeview",
            background=[("selected", ACCENT)],
            foreground=[("selected", TEXT)],
        )

    def _button(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], Any],
        *,
        primary: bool = False,
        wide: bool = False,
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
            padx=22 if wide else 13,
            pady=8,
        )

    def _label(self, parent: tk.Widget, text: str) -> tk.Label:
        return tk.Label(
            parent,
            text=text,
            fg=MUTED,
            bg=parent.cget("bg"),
            font=("Segoe UI Semibold", 8),
        )

    def _entry(
        self,
        parent: tk.Widget,
        variable: tk.StringVar,
        *,
        mono: bool = False,
    ) -> tk.Entry:
        return tk.Entry(
            parent,
            textvariable=variable,
            bg=CARD_2,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=("Consolas", 10) if mono else ("Segoe UI", 10),
        )

    def _build_ui(self) -> None:
        outer = tk.Frame(self, bg=BG)
        outer.pack(fill="both", expand=True, padx=28, pady=20)

        head = tk.Frame(outer, bg=BG)
        head.pack(fill="x", pady=(0, 14))
        tk.Label(
            head,
            text="#",
            font=("Segoe UI Semibold", 23),
            fg=TEXT,
            bg=ACCENT,
            width=2,
        ).pack(side="left", padx=(0, 13))

        titles = tk.Frame(head, bg=BG)
        titles.pack(side="left")
        tk.Label(
            titles,
            text=APP_NAME,
            font=("Segoe UI Semibold", 21),
            fg=TEXT,
            bg=BG,
        ).pack(anchor="w")
        tk.Label(
            titles,
            text="Calcule, compare, higienize PDFs e catalogue evidências digitais com privacidade",
            fg=MUTED,
            bg=BG,
        ).pack(anchor="w")

        header_actions = tk.Frame(head, bg=BG)
        header_actions.pack(side="right")
        self.health_badge = tk.Label(
            header_actions,
            text="Catálogo: …",
            fg=MUTED,
            bg=CARD_2,
            font=("Segoe UI Semibold", 9),
            padx=10,
            pady=6,
        )
        self.health_badge.pack(side="left", padx=(0, 8))
        self._button(
            header_actions,
            "Verificar certificado",
            lambda: show_verify_certificate_dialog(self, self.store),
        ).pack(side="left", padx=(0, 8))
        self._button(header_actions, "Verificar catálogo", self.check_catalog).pack(
            side="left"
        )

        tabs = tk.Frame(outer, bg=BG)
        tabs.pack(fill="x", pady=(0, 10))
        self.work_btn = self._button(
            tabs,
            "Calcular e registrar",
            lambda: self.show_page("work"),
            primary=True,
        )
        self.work_btn.pack(side="left")
        self.catalog_btn = self._button(
            tabs,
            "Catálogo",
            lambda: self.show_page("catalog"),
        )
        self.catalog_btn.pack(side="left", padx=(8, 0))

        self.pages = tk.Frame(outer, bg=BG)
        self.pages.pack(fill="both", expand=True)
        self.work_page = self._build_work_ui()
        self.catalog_page = self._build_catalog_ui()
        self.show_page("work")

    def _build_work_ui(self) -> tk.Frame:
        page = tk.Frame(self.pages, bg=BG)
        card = tk.Frame(page, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x")
        box = tk.Frame(card, bg=CARD)
        box.pack(fill="x", padx=22, pady=18)

        self._label(box, "ARQUIVO").pack(anchor="w")
        row = tk.Frame(box, bg=CARD)
        row.pack(fill="x", pady=(6, 12))
        self.file_entry = self._entry(row, self.file_path)
        self.file_entry.pack(side="left", fill="x", expand=True, ipady=9)
        self._button(row, "Escolher arquivo", self.choose_file, primary=True).pack(
            side="left", padx=(9, 0)
        )
        self.inspect_file_btn = self._button(
            row, "Inspecionar arquivo", self.inspect_selected_file
        )
        self.inspect_file_btn.configure(state="disabled")
        self.inspect_file_btn.pack(side="left", padx=(9, 0))

        self.strip_meta_check = tk.Checkbutton(
            box,
            text="Remover metadados pessoais antes de gerar o hash (cria cópia limpa — PDF, Imagens, Office/ODF)",
            variable=self.strip_pdf_meta_var,
            bg=CARD,
            fg=TEXT,
            selectcolor=CARD_2,
            activebackground=CARD,
            activeforeground=TEXT,
            font=("Segoe UI", 9),
        )
        self.strip_meta_check.pack(anchor="w", pady=(0, 10))
        self.strip_meta_check.configure(state="disabled")

        opts = tk.Frame(box, bg=CARD)
        opts.pack(fill="x")
        left = tk.Frame(opts, bg=CARD)
        left.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self._label(left, "ALGORITMO").pack(anchor="w")
        ttk.Combobox(
            left,
            textvariable=self.algorithm,
            values=ALGORITHMS,
            state="readonly",
            style="Modern.TCombobox",
        ).pack(fill="x", pady=(6, 0))

        right = tk.Frame(opts, bg=CARD)
        right.pack(side="left", fill="x", expand=True, padx=(8, 0))
        self._label(right, "HASH ESPERADO / LINHA SUMS (OPCIONAL)").pack(anchor="w")
        self._entry(right, self.expected, mono=True).pack(fill="x", pady=(6, 0), ipady=7)

        self.algorithm_hint = tk.Label(
            box,
            text="",
            fg=MUTED,
            bg=CARD,
            font=("Segoe UI", 9),
            wraplength=760,
            justify="left",
        )
        self.algorithm_hint.pack(anchor="w", pady=(7, 0))
        self.algorithm.trace_add("write", self.update_algorithm_hint)
        self.update_algorithm_hint()

        private = tk.Frame(box, bg=CARD)
        private.pack(fill="x", pady=(12, 0))
        for index, (label_text, variable) in enumerate(
            (
                ("RESPONSÁVEL / AUTOR DECLARADO  🔒", self.owner),
                ("OBSERVAÇÕES  🔒", self.notes),
            )
        ):
            column = tk.Frame(private, bg=CARD)
            column.pack(
                side="left",
                fill="x",
                expand=True,
                padx=(0, 8) if index == 0 else (8, 0),
            )
            self._label(column, label_text).pack(anchor="w")
            self._entry(column, variable).pack(fill="x", pady=(6, 0), ipady=8)

        actions = tk.Frame(box, bg=CARD)
        actions.pack(fill="x", pady=(16, 0))
        self.verify_btn = self._button(
            actions,
            "Analisar ou gerar hash e catalogar",
            self.start_hash,
            primary=True,
            wide=True,
        )
        self.verify_btn.pack(side="left")
        self.cancel_btn = self._button(actions, "Cancelar", self.cancel_operation)
        self.cancel_btn.configure(state="disabled")
        self.cancel_btn.pack(side="left", padx=(9, 0))
        self._button(actions, "Limpar", self.clear_inputs).pack(side="left", padx=(9, 0))
        tk.Label(
            actions,
            text="Todo hash é catalogado automaticamente",
            fg=GREEN,
            bg=CARD,
            font=("Segoe UI Semibold", 9),
        ).pack(side="right")

        output_actions = tk.Frame(box, bg=CARD)
        output_actions.pack(fill="x", pady=(10, 0))
        self.certificate_btn = self._button(
            output_actions,
            "Salvar certificado (.hash.json)",
            self.create_certificate,
        )
        self.certificate_btn.configure(state="disabled")
        self.certificate_btn.pack(side="left")
        self.mark_pdf_btn = self._button(
            output_actions,
            "Marcar PDF (hash por página)",
            self.start_mark_pdf,
        )
        self.mark_pdf_btn.configure(state="disabled")
        self.mark_pdf_btn.pack(side="left", padx=(9, 0))

        self.result_card = tk.Frame(
            page, bg=CARD, highlightthickness=1, highlightbackground=BORDER
        )
        self.result_card.pack(fill="x", pady=(14, 0))
        inner = tk.Frame(self.result_card, bg=CARD)
        inner.pack(fill="x", padx=22, pady=16)

        top = tk.Frame(inner, bg=CARD)
        top.pack(fill="x")
        self._label(top, "RESULTADO").pack(side="left")
        self.result_context_label = tk.Label(
            top, text="", fg=MUTED, bg=CARD, font=("Segoe UI", 9)
        )
        self.result_context_label.pack(side="left", padx=(12, 0))
        self.match_label = tk.Label(
            top, text="", fg=MUTED, bg=CARD, font=("Segoe UI Semibold", 9)
        )
        self.match_label.pack(side="right")

        hash_row = tk.Frame(
            inner, bg=CARD_2, highlightthickness=1, highlightbackground=BORDER
        )
        hash_row.pack(fill="x", pady=(7, 10))
        self.hash_label = tk.Label(
            hash_row,
            text="O hash aparecerá aqui",
            anchor="w",
            wraplength=820,
            fg=MUTED,
            bg=CARD_2,
            font=("Consolas", 10),
            padx=11,
            pady=11,
        )
        self.hash_label.pack(side="left", fill="x", expand=True)
        self.copy_btn = self._button(hash_row, "Copiar", self.copy_hash)
        self.copy_btn.configure(state="disabled")
        self.copy_btn.pack(side="right", padx=7)

        self.progress = ttk.Progressbar(inner, maximum=100)
        self.progress.pack(fill="x")

        status_row = tk.Frame(inner, bg=CARD)
        status_row.pack(fill="x", pady=(7, 0))
        self.status_dot = tk.Label(status_row, text="●", fg=MUTED, bg=CARD)
        self.status_dot.pack(side="left")
        tk.Label(
            status_row,
            textvariable=self.status,
            fg=MUTED,
            bg=CARD,
            font=("Segoe UI", 9),
        ).pack(side="left", padx=(5, 0))

        tk.Label(
            page,
            text="🔒 Caminho, responsável e observações são criptografados pelo Windows DPAPI e vinculados à sua conta.",
            fg=MUTED,
            bg=BG,
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(10, 0))
        return page

    def _build_catalog_ui(self) -> tk.Frame:
        page = tk.Frame(self.pages, bg=BG)
        bar = tk.Frame(page, bg=BG)
        bar.pack(fill="x", pady=(0, 10))
        self.search_entry = self._entry(bar, self.search)
        self.search_entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.search.trace_add("write", lambda *_: self.refresh_catalog())
        self._button(bar, "Atualizar", self.refresh_catalog).pack(
            side="left", padx=(8, 0)
        )
        self._button(
            bar, "Exportar redigido", lambda: self.export_selected(redact=True)
        ).pack(side="left", padx=(8, 0))
        self._button(
            bar, "Exportar relatório", lambda: self.export_selected(redact=False), primary=True
        ).pack(side="left", padx=(8, 0))

        frame = tk.Frame(
            page, bg=CARD, highlightthickness=1, highlightbackground=BORDER
        )
        frame.pack(fill="both", expand=True)
        cols = ("seq", "date", "name", "algo", "hash", "size")
        self.tree = ttk.Treeview(
            frame, columns=cols, show="headings", selectmode="browse"
        )
        labels = ("#", "Catalogado (UTC)", "Arquivo", "Algoritmo", "Hash", "Tamanho")
        widths = (50, 150, 230, 85, 330, 85)
        for col, title, width in zip(cols, labels, widths):
            self.tree.heading(
                col,
                text=title,
                command=lambda c=col: self._sort_catalog_column(c),
            )
            self.tree.column(col, width=width, minwidth=40)

        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda _event: self.show_details())
        self.tree.bind("<Button-3>", self._show_catalog_context_menu)

        self.catalog_menu = tk.Menu(
            self, tearoff=0, bg=CARD_2, fg=TEXT, activebackground=ACCENT, activeforeground=TEXT
        )
        self.catalog_menu.add_command(label="Ver detalhes", command=self.show_details)
        self.catalog_menu.add_command(label="Copiar hash", command=self._copy_selected_hash)
        self.catalog_menu.add_separator()
        self.catalog_menu.add_command(
            label="Salvar certificado (.hash.json)",
            command=self._certificate_from_selected,
        )
        self.catalog_menu.add_command(
            label="Exportar relatório completo",
            command=lambda: self.export_selected(redact=False),
        )
        self.catalog_menu.add_command(
            label="Exportar relatório redigido",
            command=lambda: self.export_selected(redact=True),
        )
        self.catalog_menu.add_separator()
        self.catalog_menu.add_command(
            label="Abrir pasta do arquivo", command=self._open_selected_folder
        )

        bottom = tk.Frame(page, bg=BG)
        bottom.pack(fill="x", pady=(9, 0))
        self.catalog_count = tk.Label(bottom, text="", fg=MUTED, bg=BG)
        self.catalog_count.pack(side="left")
        self._button(bottom, "Ver detalhes", self.show_details).pack(side="right")
        return page

    def _sort_catalog_column(self, col: str) -> None:
        reverse = self._sort_state.get(col, False)
        items = list(self.tree.get_children(""))

        def _sort_key(item_id: str) -> Any:
            val = self.tree.set(item_id, col)
            if col == "seq":
                try:
                    return int(val)
                except ValueError:
                    return 0
            if col == "size":
                row = self.store.get(item_id)
                return int(row["size_bytes"]) if row is not None else 0
            return str(val).lower()

        items.sort(key=_sort_key, reverse=reverse)
        for index, item_id in enumerate(items):
            self.tree.move(item_id, "", index)
        self._sort_state[col] = not reverse

    def _show_catalog_context_menu(self, event: tk.Event[Any]) -> None:
        item = self.tree.identify_row(event.y)
        if not item:
            return
        self.tree.selection_set(item)
        self.catalog_menu.tk_popup(event.x_root, event.y_root)

    def _copy_selected_hash(self) -> None:
        row = self.selected()
        if row is None:
            return
        self.clipboard_clear()
        self.clipboard_append(str(row["digest"]))
        self.status.set(f"Hash do registro #{row['sequence']} copiado")

    def _open_selected_folder(self) -> None:
        row = self.selected()
        if row is None:
            return
        original = self.store.reveal(row["private_path"])
        if not original:
            messagebox.showinfo(APP_NAME, "Caminho original não disponível neste registro.")
            return
        parent = Path(original).parent
        if not parent.exists():
            messagebox.showwarning(APP_NAME, f"Pasta não encontrada:\n{parent}")
            return
        if sys.platform == "win32" and hasattr(os, "startfile"):
            os.startfile(str(parent))  # type: ignore[attr-defined]
        else:
            messagebox.showinfo(APP_NAME, f"Pasta do arquivo:\n{parent}")

    def _certificate_from_selected(self) -> None:
        row = self.selected()
        if row is None:
            return
        cert_path = filedialog.asksaveasfilename(
            title="Salvar certificado do registro",
            defaultextension=".hash.json",
            initialfile=f"{row['file_name']}.hash.json",
            filetypes=(("Certificado de hash", "*.hash.json"), ("JSON", "*.json")),
        )
        if not cert_path:
            return
        try:
            write_certificate_from_record(self.store, row, cert_path)
            messagebox.showinfo(APP_NAME, "Certificado criado com sucesso.")
        except (DpapiError, OSError, ValueError) as exc:
            messagebox.showerror(
                APP_NAME, f"Não foi possível salvar o certificado.\n\n{exc}"
            )

    def _update_pdf_controls(self) -> None:
        raw = self.file_path.get().strip().strip('"')
        can_inspect = supports_inspection(raw) if raw else False
        can_strip = supports_metadata_stripping(raw) if raw else False
        if hasattr(self, "inspect_file_btn"):
            self.inspect_file_btn.configure(state="normal" if can_inspect else "disabled")
        if hasattr(self, "strip_meta_check"):
            self.strip_meta_check.configure(state="normal" if can_strip else "disabled")
            if not can_strip:
                self.strip_pdf_meta_var.set(False)

    def _set_busy(self, busy: bool) -> None:
        self.verify_btn.configure(state="disabled" if busy else "normal")
        self.cancel_btn.configure(state="normal" if busy else "disabled")
        if busy:
            self.copy_btn.configure(state="disabled")
            self.certificate_btn.configure(state="disabled")
            self.mark_pdf_btn.configure(state="disabled")

    def show_page(self, name: str) -> None:
        self.work_page.pack_forget()
        self.catalog_page.pack_forget()
        page = self.work_page if name == "work" else self.catalog_page
        page.pack(fill="both", expand=True)
        self.work_btn.configure(bg=ACCENT if name == "work" else CARD_2)
        self.catalog_btn.configure(bg=ACCENT if name == "catalog" else CARD_2)
        if name == "catalog":
            self.refresh_catalog()

    def choose_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="Escolha um arquivo para calcular ou comparar o hash",
            filetypes=(
                ("Todos os arquivos", "*"),
                ("PDF", "*.pdf"),
                ("Office e OpenDocument", "*.docx *.xlsx *.pptx *.odt *.ods *.odp *.xlsb *.xlsm"),
                ("Imagens", "*.jpg *.jpeg *.png *.webp *.tiff *.tif"),
                ("Imagens de disco e instaladores", "*.iso *.img *.dmg *.exe *.msi *.deb *.rpm *.appimage"),
                ("Arquivos compactados", "*.7z *.zip *.tar *.gz *.xz *.bz2 *.zst *.rar"),
                ("E-mail e provas digitais", "*.eml *.msg *.p7s"),
                ("Mídia", "*.mp4 *.mov *.mp3 *.wav"),
                ("Jupyter Notebook", "*.ipynb"),
                ("Texto e CSV", "*.txt *.csv"),
            ),
        )
        if selected:
            self.file_path.set(selected)
            self.status.set(f"Selecionado: {Path(selected).name}")
            self.status_dot.configure(fg=ACCENT)

    def inspect_selected_file(self) -> None:
        raw = self.file_path.get()
        missing = missing_privacy_dependency(raw)
        if missing is not None:
            messagebox.showerror(
                APP_NAME,
                f"A biblioteca opcional '{missing}' não está instalada neste Python.",
            )
            return
        try:
            result = inspect_file(raw)
        except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
            messagebox.showerror(
                APP_NAME, f"Não foi possível inspecionar o arquivo.\n\n{exc}"
            )
            return
        show_privacy_inspection_dialog(self, result)

    def update_algorithm_hint(self, *_args: Any) -> None:
        algorithm = self.algorithm.get()
        if algorithm in LEGACY_ALGORITHMS:
            text = (
                f"{algorithm}: legado, com falhas de resistência a colisões. "
                "Use apenas para comparar referências antigas."
            )
        else:
            text = (
                "Use o mesmo algoritmo publicado pela fonte; você pode colar apenas o hash "
                "ou uma linha completa de SHA256SUMS/BSD."
            )
        self.algorithm_hint.configure(
            text=text, fg=RED if algorithm in LEGACY_ALGORITHMS else MUTED
        )

    def start_hash(self) -> None:
        try:
            resolved_path = validate_input_file(self.file_path.get())
        except (FileNotFoundError, ValueError, TypeError):
            messagebox.showwarning(APP_NAME, "Escolha um arquivo válido.")
            return

        algorithm = self.algorithm.get()
        try:
            hex_length = get_expected_hex_length(algorithm)
        except UnsupportedAlgorithmError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return

        try:
            expected, parse_note = parse_expected_hash(self.expected.get(), hex_length)
        except ValueError as exc:
            messagebox.showwarning(APP_NAME, str(exc))
            return

        clean_dest: Path | None = None
        if supports_metadata_stripping(resolved_path) and self.strip_pdf_meta_var.get():
            missing = missing_privacy_dependency(resolved_path)
            if missing is not None:
                messagebox.showerror(
                    APP_NAME,
                    f"A biblioteca opcional '{missing}' é necessária para remover metadados deste tipo de arquivo.",
                )
                return
            ext = resolved_path.suffix.lower()
            chosen = filedialog.asksaveasfilename(
                title="Salvar cópia limpa (sem metadados pessoais)",
                defaultextension=ext,
                initialfile=f"{resolved_path.stem}-limpo{ext}",
                filetypes=((f"Arquivo {ext.upper()}", f"*{ext}"), ("Todos os arquivos", "*")),
            )
            if not chosen:
                return
            try:
                clean_dest = validate_output_path(
                    chosen, disallow_same_as=resolved_path
                )
            except ValueError as exc:
                messagebox.showwarning(APP_NAME, str(exc))
                return

        request: dict[str, Any] = {
            "source_path": str(resolved_path),
            "clean_dest": str(clean_dest) if clean_dest is not None else "",
            "algorithm": algorithm,
            "expected": expected,
            "parse_note": parse_note or "",
            "owner": self.owner.get(),
            "notes": self.notes.get(),
        }
        self.file_path.set(str(resolved_path))
        self.cancel_event.clear()
        self.current_hash = ""
        self.current_path = ""
        self.current_record = None
        self.current_request = None
        self.progress["value"] = 0
        self.result_card.configure(highlightbackground=BORDER)
        self.result_context_label.configure(text="")
        self.hash_label.configure(
            text=(
                "Removendo metadados e calculando hash…"
                if clean_dest is not None
                else "Calculando e preparando o registro…"
            ),
            fg=MUTED,
        )
        self.match_label.configure(text="")
        self.status.set(
            "Higienizando arquivo e lendo localmente…"
            if clean_dest is not None
            else "Lendo o arquivo localmente…"
        )
        self.status_dot.configure(fg=ACCENT)
        self._set_busy(True)

        threading.Thread(
            target=self._hash_worker, args=(request,), daemon=True
        ).start()

    def _hash_worker(self, request: dict[str, Any]) -> None:
        try:
            target_path = Path(request["source_path"])
            clean_dest = request["clean_dest"]
            if clean_dest:
                target_path = strip_file_metadata(target_path, Path(clean_dest))
            result = compute_file_hash_result(
                target_path,
                request["algorithm"],
                progress_callback=lambda pct: self.worker_queue.put(("progress", pct)),
                cancel_event=self.cancel_event,
            )
            self.worker_queue.put(("done", result, request))
        except HashingCancelledError:
            self.worker_queue.put(("cancelled",))
        except (OSError, ValueError, RuntimeError, UnsupportedAlgorithmError) as exc:
            self.worker_queue.put(("error", str(exc)))

    def start_mark_pdf(self) -> None:
        if (
            self.current_record is None
            or self.current_request is None
            or not Path(self.current_path).is_file()
        ):
            messagebox.showinfo(
                APP_NAME, "Primeiro gere e catalogue o hash do arquivo PDF."
            )
            return

        source = Path(self.current_path)
        if source.suffix.lower() != ".pdf":
            messagebox.showinfo(APP_NAME, "A marcação de páginas é exclusiva para arquivos PDF.")
            return

        if not pdf_dependencies_available():
            messagebox.showerror(
                APP_NAME,
                "As bibliotecas opcionais 'pypdf' e 'reportlab' são necessárias "
                "para marcar páginas de PDF.",
            )
            return

        marked = filedialog.asksaveasfilename(
            title="Salvar PDF marcado",
            defaultextension=".pdf",
            initialfile=f"{source.stem}-com-hashes.pdf",
            filetypes=(("Documento PDF", "*.pdf"),),
        )
        if not marked:
            return

        try:
            dest_path = validate_output_path(marked, disallow_same_as=source)
        except ValueError as exc:
            messagebox.showwarning(APP_NAME, str(exc))
            return

        record_id = str(self.current_record["id"])
        owner = str(self.current_request["owner"])
        self.cancel_event.clear()
        self.progress["value"] = 0
        self.status.set("Marcando páginas do PDF…")
        self.status_dot.configure(fg=ACCENT)
        self._set_busy(True)

        threading.Thread(
            target=self._mark_pdf_worker,
            args=(source, dest_path, record_id, owner),
            daemon=True,
        ).start()

    def _mark_pdf_worker(
        self,
        source: Path,
        dest_path: Path,
        record_id: str,
        owner: str,
    ) -> None:
        try:
            page_hashes = mark_pdf(
                source,
                dest_path,
                record_id,
                store=None,
                progress_callback=lambda pct: self.worker_queue.put(("progress", pct)),
                cancel_event=self.cancel_event,
            )
            marked_result = compute_file_hash_result(dest_path, "SHA-256")
            self.worker_queue.put(
                ("mark_done", source, dest_path, record_id, owner, page_hashes, marked_result)
            )
        except HashingCancelledError:
            self.worker_queue.put(("cancelled",))
        except (OSError, ValueError, RuntimeError, UnsupportedAlgorithmError) as exc:
            self.worker_queue.put(("error", str(exc)))

    def poll(self) -> None:
        try:
            while True:
                message = self.worker_queue.get_nowait()
                kind = message[0]
                if kind == "progress":
                    self.progress["value"] = message[1]
                elif kind == "done":
                    self.finish(message[1], message[2])
                elif kind == "mark_done":
                    self._finish_mark_pdf(*message[1:])
                elif kind == "cancelled":
                    self.reset("Operação cancelada", MUTED)
                    self.hash_label.configure(text="Operação cancelada", fg=MUTED)
                    self._restore_action_buttons()
                elif kind == "error":
                    self.reset("Falha ao processar", RED)
                    self._restore_action_buttons()
                    messagebox.showerror(APP_NAME, message[1])
        except queue.Empty:
            pass
        except tk.TclError:
            return
        except Exception as exc:  # noqa: BLE001 — keep UI loop alive on unexpected errors
            self.reset("Ocorreu uma falha; pronto para tentar novamente", RED)
            messagebox.showerror(
                APP_NAME, f"Falha inesperada na interface.\n\n{exc}"
            )
        finally:
            if self.winfo_exists():
                self.after(100, self.poll)

    def _restore_action_buttons(self) -> None:
        if self.current_hash:
            self.copy_btn.configure(state="normal")
            self.certificate_btn.configure(state="normal")
            is_pdf = Path(self.current_path).suffix.lower() == ".pdf"
            self.mark_pdf_btn.configure(state="normal" if is_pdf else "disabled")

    def finish(self, result: HashResult, request: dict[str, Any]) -> None:
        notes = str(request["notes"])
        cleaned = bool(request["clean_dest"])
        if cleaned:
            suffix_note = f"Cópia limpa sem metadados derivada de {Path(request['source_path']).name}"
            notes = f"{notes} | {suffix_note}".strip(" |")

        try:
            record = self.store.add(
                result.path,
                result.algorithm,
                result.digest,
                str(request["owner"]),
                notes,
                hash_result=result,
            )
        except (DpapiError, OSError, sqlite3.Error, ValueError) as exc:
            self.reset("Hash calculado, mas o registro seguro falhou", RED)
            messagebox.showerror(
                APP_NAME,
                f"O hash foi calculado, mas não pôde ser catalogado.\n\n{exc}",
            )
            return

        self.current_request = {**request, "notes": notes}
        self.current_hash = result.digest
        self.current_path = str(result.path)
        self.current_record = record
        self.progress["value"] = 100
        self.hash_label.configure(text=result.digest, fg=TEXT)

        cleaned_tag = " • cópia limpa" if cleaned else ""
        self.result_context_label.configure(
            text=f"{result.path.name} • {format_human_size(result.size_bytes)} • {result.algorithm}{cleaned_tag}"
        )

        self._restore_action_buttons()
        extra = f" ({request['parse_note']})" if request["parse_note"] else ""
        self.reset(
            f"Registrado com segurança como evidência #{record['sequence']} ({result.algorithm}){extra}",
            GREEN,
        )
        self.compare(str(request["expected"]))
        self.refresh_catalog()

    def _finish_mark_pdf(
        self,
        source: Path,
        dest_path: Path,
        record_id: str,
        owner: str,
        page_hashes: list[str],
        marked_result: HashResult,
    ) -> None:
        try:
            self.store.add_page_hashes(record_id, page_hashes)
            marked_record = self.store.add(
                dest_path,
                "SHA-256",
                marked_result.digest,
                owner,
                f"PDF marcado derivado de {source.name}",
                hash_result=marked_result,
            )
        except (DpapiError, OSError, sqlite3.Error, ValueError) as exc:
            self.reset("PDF marcado criado, mas falha ao catalogar", RED)
            self._restore_action_buttons()
            messagebox.showerror(APP_NAME, f"Erro ao catalogar PDF marcado:\n\n{exc}")
            return

        self.progress["value"] = 100
        self._restore_action_buttons()
        self.reset(
            f"PDF marcado salvo e catalogado como evidência #{marked_record['sequence']}",
            GREEN,
        )
        self.refresh_catalog()
        messagebox.showinfo(
            APP_NAME,
            f"PDF marcado salvo com {len(page_hashes)} página(s) e catalogado como evidência #{marked_record['sequence']}.",
        )

    def reset(self, text: str, color: str) -> None:
        self.status.set(text)
        self.status_dot.configure(fg=color)
        self.verify_btn.configure(state="normal")
        self.cancel_btn.configure(state="disabled")

    def cancel_operation(self) -> None:
        self.cancel_event.set()
        self.status.set("Cancelando…")

    def copy_hash(self) -> None:
        if self.current_hash:
            self.clipboard_clear()
            self.clipboard_append(self.current_hash)
            self.status.set("Hash copiado")
            self.copy_btn.configure(text="✓ Copiado")
            self.after(1500, lambda: self.copy_btn.configure(text="Copiar"))

    def compare(self, expected: str) -> None:
        if not expected or not self.current_hash or self.current_record is None:
            self.result_card.configure(highlightbackground=BORDER)
            return
        ok = compare_digests(expected, self.current_hash)
        algorithm = str(self.current_record["algorithm"])
        legacy = " • algoritmo legado" if algorithm in LEGACY_ALGORITHMS else ""
        self.match_label.configure(
            text=f"{algorithm}{legacy}: "
            + ("✓ HASH CONFERE" if ok else "✕ HASH DIFERENTE"),
            fg=GREEN if ok else RED,
        )
        self.result_card.configure(highlightbackground=GREEN if ok else RED)
        self.status.set(
            "Hash idêntico ao informado; a assinatura da distribuição não foi verificada"
            if ok
            else "Atenção: o hash informado não corresponde"
        )
        self.status_dot.configure(fg=GREEN if ok else RED)

    def clear_inputs(self) -> None:
        """Clear input fields explicitly while keeping the last result visible."""
        self.file_path.set("")
        self.expected.set("")
        self.notes.set("")
        self.strip_pdf_meta_var.set(False)
        self.file_entry.focus_set()

    def refresh_catalog(self) -> None:
        if not hasattr(self, "tree"):
            return
        self.tree.delete(*self.tree.get_children())
        rows = self.store.recent(self.search.get())
        for row in rows:
            self.tree.insert(
                "",
                "end",
                iid=row["id"],
                values=(
                    row["sequence"],
                    row["cataloged_utc"].replace("T", " "),
                    row["file_name"],
                    row["algorithm"],
                    row["digest"][:24] + "…",
                    format_human_size(int(row["size_bytes"])),
                ),
            )
        self.catalog_count.configure(
            text=f"{len(rows)} registro(s) exibido(s) • dados locais"
        )
        total_row = self.store.db.execute("SELECT COUNT(*) FROM records").fetchone()
        total = int(total_row[0]) if total_row is not None else 0
        self.health_badge.configure(text=f"Catálogo: {total} registro(s)")

    def selected(self) -> sqlite3.Row | None:
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo(APP_NAME, "Selecione um registro no catálogo.")
            return None
        return self.store.get(selection[0])

    def show_details(self) -> None:
        row = self.selected()
        if row is not None:
            show_record_details_dialog(self, self.store, row)

    def export_selected(self, *, redact: bool = False) -> None:
        row = self.selected()
        if row is None:
            return
        suffix = "-redigido" if redact else ""
        destination = filedialog.asksaveasfilename(
            title="Exportar relatório redigido" if redact else "Exportar relatório",
            defaultextension=".json",
            initialfile=f"evidencia-{row['sequence']}-{Path(row['file_name']).stem}{suffix}.json",
            filetypes=(("Relatório JSON", "*.json"),),
        )
        if destination:
            try:
                export_report(self.store, row, destination, redact_private=redact)
                messagebox.showinfo(APP_NAME, "Relatório exportado com sucesso.")
            except (DpapiError, OSError, ValueError) as exc:
                messagebox.showerror(
                    APP_NAME, f"Não foi possível exportar.\n\n{exc}"
                )

    def check_catalog(self) -> None:
        audit = self.store.audit_catalog()
        self.health_badge.configure(
            text=f"Catálogo: {audit.valid_records}/{audit.total_records} íntegros",
            fg=GREEN if audit.ok else RED,
        )
        show_audit_dialog(self, audit)

    def create_certificate(self) -> None:
        if (
            self.current_record is None
            or self.current_request is None
            or not Path(self.current_path).is_file()
        ):
            messagebox.showinfo(
                APP_NAME, "Primeiro gere e catalogue o hash do arquivo."
            )
            return

        source = Path(self.current_path)
        cert_path = filedialog.asksaveasfilename(
            title="Salvar certificado de hash",
            defaultextension=".hash.json",
            initialfile=f"{source.name}.hash.json",
            filetypes=(
                ("Certificado de hash", "*.hash.json"),
                ("JSON", "*.json"),
            ),
        )
        if not cert_path:
            return

        try:
            page_rows = self.store.get_page_hashes(str(self.current_record["id"]))
            page_hashes = [str(p["digest"]) for p in page_rows]
            write_certificate(
                self.store,
                source,
                self.current_record,
                cert_path,
                owner=str(self.current_request["owner"]),
                notes=str(self.current_request["notes"]),
                page_hashes=page_hashes,
            )
        except (OSError, ValueError) as exc:
            messagebox.showerror(
                APP_NAME, f"Não foi possível salvar o certificado.\n\n{exc}"
            )
            return

        self.status.set("Certificado salvo com sucesso")
        self.status_dot.configure(fg=GREEN)
        messagebox.showinfo(APP_NAME, "Certificado criado com sucesso.")


def launch_gui() -> None:
    """Launch the Verificador Hash Tkinter GUI."""
    app = HashApp()
    if app.winfo_exists():
        app.mainloop()
