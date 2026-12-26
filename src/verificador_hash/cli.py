"""Command-line interface and GUI entry router for Verificador Hash."""

from __future__ import annotations

import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path

from .constants import APP_NAME, APP_VERSION
from .dpapi import DpapiError
from .hashing import UnsupportedAlgorithmError, compare_digests, compute_file_hash
from .pdf_tools import inspect_pdf
from .privacy_tools import inspect_file, strip_file_metadata
from .storage import EvidenceStore
from .validation import parse_expected_hash


def _usage() -> str:
    return (
        "Uso:\n"
        "  verificador-hash\n"
        "  verificador-hash --version\n"
        "  verificador-hash --sha256 <arquivo>\n"
        "  verificador-hash --algo <ALGORITMO> <arquivo> [--verify <hash>]\n"
        "  verificador-hash --check-catalog [--data-dir <pasta>]\n"
        "  verificador-hash --inspect-pdf <arquivo>\n"
        "  verificador-hash --inspect <arquivo>\n"
        "  verificador-hash --strip-metadata <origem> <destino>"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Route CLI flags or launch the Tkinter GUI."""
    args = list(sys.argv[1:] if argv is None else argv)

    if not args:
        from .ui import launch_gui

        launch_gui()
        return 0

    if len(args) == 1 and args[0] in ("--version", "-V"):
        print(f"{APP_NAME} {APP_VERSION}")
        return 0

    if len(args) == 2 and args[0] == "--sha256":
        try:
            digest = compute_file_hash(args[1], "SHA-256")
        except (FileNotFoundError, ValueError, OSError, UnsupportedAlgorithmError) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 1
        print(digest)
        return 0

    if args[0] == "--algo" and len(args) in (3, 5):
        algorithm = args[1]
        target = args[2]
        verify_value: str | None = None
        if len(args) == 5:
            if args[3] != "--verify":
                print(_usage(), file=sys.stderr)
                return 2
            verify_value = args[4]

        try:
            digest = compute_file_hash(target, algorithm)
        except (FileNotFoundError, ValueError, OSError, UnsupportedAlgorithmError) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 1

        if verify_value is None:
            print(digest)
            return 0

        try:
            expected, _note = parse_expected_hash(verify_value, len(digest))
        except ValueError as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 1

        matched = compare_digests(expected, digest)
        print(f"{digest} {'MATCH' if matched else 'MISMATCH'}")
        return 0 if matched else 1

    if args[0] == "--check-catalog" and len(args) in (1, 3):
        data_dir: Path | None = None
        if len(args) == 3:
            if args[1] != "--data-dir":
                print(_usage(), file=sys.stderr)
                return 2
            data_dir = Path(args[2])

        try:
            with EvidenceStore(data_dir=data_dir, read_only=True) as store:
                audit = store.audit_catalog()
        except (FileNotFoundError, DpapiError, OSError, sqlite3.Error) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 1

        print(f"STATUS={'OK' if audit.ok else 'FAIL'}")
        print(
            f"RECORDS={audit.valid_records}/{audit.total_records} "
            f"INVALID={list(audit.invalid_record_sequences)} "
            f"BROKEN_LINKS={list(audit.broken_link_sequences)}"
        )
        print(
            f"PAGE_HASHES={audit.valid_page_hashes}/{audit.total_page_hashes} "
            f"INVALID={len(audit.invalid_page_hash_ids)} "
            f"ORPHANS={len(audit.orphan_page_hash_ids)}"
        )
        print(audit.summary)
        return 0 if audit.ok else 1

    if len(args) == 2 and args[0] == "--inspect-pdf":
        try:
            result = inspect_pdf(args[1])
        except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 1

        print(f"FILE={result.path.name}")
        print(f"PAGES={result.page_count} ENCRYPTED={result.is_encrypted}")
        print(f"XMP_METADATA={result.has_xmp_metadata}")
        print(f"METADATA_KEYS={sorted(result.metadata.keys())}")
        if result.risk_flags:
            print("RISKS:")
            for flag in result.risk_flags:
                print(f"  - {flag}")
        else:
            print("RISKS=NONE")
        return 0

    if len(args) == 2 and args[0] == "--inspect":
        try:
            result = inspect_file(args[1])
        except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 1

        print(f"FILE={result.path.name} KIND={result.kind}")
        print(f"SUMMARY={result.summary_fields}")
        print(f"METADATA_KEYS={sorted(result.metadata.keys())}")
        if result.risk_flags:
            print("RISKS:")
            for flag in result.risk_flags:
                print(f"  - {flag}")
        else:
            print("RISKS=NONE")
        return 0

    if len(args) == 3 and args[0] == "--strip-metadata":
        try:
            clean_path = strip_file_metadata(args[1], args[2])
            digest = compute_file_hash(clean_path, "SHA-256")
        except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 1

        print(f"CLEAN_FILE={clean_path}")
        print(f"SHA256={digest}")
        return 0

    print(_usage(), file=sys.stderr)
    return 2
