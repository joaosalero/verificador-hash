"""SQLite WAL evidence catalog with HMAC-SHA-256 chain and DPAPI-protected fields."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from .constants import (
    APP_VERSION,
    DB_FILENAME,
    GENESIS_SIGNATURE,
    KEY_FILENAME,
    get_default_data_dir,
)
from .dpapi import DataProtector, WindowsDpapiProtector
from .hashing import HashResult
from .validation import validate_input_file


@dataclass(frozen=True)
class CatalogAuditResult:
    """Comprehensive non-short-circuiting integrity audit result for records and page_hashes."""

    ok: bool
    total_records: int
    valid_records: int
    invalid_record_sequences: tuple[int, ...]
    broken_link_sequences: tuple[int, ...]
    total_page_hashes: int
    valid_page_hashes: int
    invalid_page_hash_ids: tuple[str, ...]
    orphan_page_hash_ids: tuple[str, ...]
    summary: str

CANONICAL_FIELDS: tuple[str, ...] = (
    "id",
    "sequence",
    "cataloged_utc",
    "file_name",
    "extension",
    "size_bytes",
    "file_created_utc",
    "file_modified_utc",
    "algorithm",
    "digest",
    "private_path",
    "private_owner",
    "private_notes",
    "previous_signature",
    "app_version",
)

_CREATE_RECORDS_SQL = """
CREATE TABLE IF NOT EXISTS records (
    id TEXT PRIMARY KEY,
    sequence INTEGER UNIQUE NOT NULL,
    cataloged_utc TEXT NOT NULL,
    file_name TEXT NOT NULL,
    extension TEXT,
    size_bytes INTEGER NOT NULL,
    file_created_utc TEXT,
    file_modified_utc TEXT,
    algorithm TEXT NOT NULL,
    digest TEXT NOT NULL,
    private_path BLOB,
    private_owner BLOB,
    private_notes BLOB,
    previous_signature TEXT NOT NULL,
    signature TEXT NOT NULL,
    app_version TEXT NOT NULL
)
"""

_CREATE_PAGE_HASHES_SQL = """
CREATE TABLE IF NOT EXISTS page_hashes (
    id TEXT PRIMARY KEY,
    record_id TEXT NOT NULL,
    page_number INTEGER NOT NULL,
    algorithm TEXT NOT NULL,
    digest TEXT NOT NULL,
    signature TEXT NOT NULL,
    FOREIGN KEY(record_id) REFERENCES records(id)
)
"""

_INSERT_RECORD_SQL = """
INSERT INTO records (
    id,
    sequence,
    cataloged_utc,
    file_name,
    extension,
    size_bytes,
    file_created_utc,
    file_modified_utc,
    algorithm,
    digest,
    private_path,
    private_owner,
    private_notes,
    previous_signature,
    signature,
    app_version
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_PAGE_HASH_SQL = """
INSERT INTO page_hashes (
    id,
    record_id,
    page_number,
    algorithm,
    digest,
    signature
) VALUES (?, ?, ?, ?, ?, ?)
"""


class EvidenceStore:
    """Local evidence catalog backed by SQLite WAL and an HMAC-SHA-256 signature chain."""

    def __init__(
        self,
        data_dir: Path | None = None,
        protector: DataProtector | None = None,
        *,
        read_only: bool = False,
    ) -> None:
        self.data_dir: Path = (
            Path(data_dir).resolve(strict=False)
            if data_dir is not None
            else get_default_data_dir()
        )
        self.db_path: Path = self.data_dir / DB_FILENAME
        self.key_path: Path = self.data_dir / KEY_FILENAME
        self.protector: DataProtector = (
            protector if protector is not None else WindowsDpapiProtector()
        )
        self.read_only: bool = read_only

        if read_only:
            if not self.key_path.is_file():
                raise FileNotFoundError(
                    f"Chave de integridade não encontrada: {self.key_path}"
                )
            if not self.db_path.is_file():
                raise FileNotFoundError(
                    f"Banco de dados do catálogo não encontrado: {self.db_path}"
                )
            self.key: bytes = self._load_key(create_if_missing=False)
            uri = f"{self.db_path.resolve(strict=True).as_uri()}?mode=ro"
            self.db: sqlite3.Connection = sqlite3.connect(uri, uri=True)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA busy_timeout=5000")
        else:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            self.key = self._load_key(create_if_missing=True)
            self.db = sqlite3.connect(self.db_path, isolation_level=None)
            self.db.row_factory = sqlite3.Row
            self._initialize_schema()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Deterministically close the SQLite connection."""
        if getattr(self, "db", None) is not None:
            self.db.close()

    def _initialize_schema(self) -> None:
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(_CREATE_RECORDS_SQL)
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_digest ON records(digest)"
        )
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_name ON records(file_name)"
        )
        self.db.execute(_CREATE_PAGE_HASHES_SQL)

    def _load_key(self, *, create_if_missing: bool) -> bytes:
        if self.key_path.exists():
            return self.protector.unprotect(self.key_path.read_bytes())
        if not create_if_missing:
            raise FileNotFoundError(
                f"Chave de integridade não encontrada: {self.key_path}"
            )
        key = os.urandom(32)
        self.key_path.write_bytes(self.protector.protect(key))
        return key

    @staticmethod
    def utc(timestamp: float | None = None) -> str:
        """Format a UTC timestamp as ISO-8601 seconds with trailing Z."""
        dt = (
            datetime.now(UTC)
            if timestamp is None
            else datetime.fromtimestamp(timestamp, UTC)
        )
        return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    @staticmethod
    def canonical(record: Mapping[str, Any] | sqlite3.Row) -> bytes:
        """Serialize canonical record fields into deterministic UTF-8 JSON bytes."""
        values: dict[str, Any] = {}
        for name in CANONICAL_FIELDS:
            value = record[name]
            if isinstance(value, (bytes, bytearray)):
                values[name] = base64.b64encode(bytes(value)).decode("ascii")
            else:
                values[name] = value
        return json.dumps(
            values,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

    def _ensure_writable(self) -> None:
        if self.read_only:
            raise PermissionError("O catálogo foi aberto em modo somente leitura.")

    def add(
        self,
        path: str | Path,
        algorithm: str,
        digest: str,
        owner: str = "",
        notes: str = "",
        *,
        file_stat: os.stat_result | None = None,
        hash_result: HashResult | None = None,
    ) -> dict[str, Any]:
        """Catalog a hashed file and append it to the HMAC-SHA-256 integrity chain.

        Uses ``BEGIN IMMEDIATE`` to serialize sequence allocation across concurrent instances.
        """
        self._ensure_writable()
        if hash_result is not None:
            resolved = hash_result.path
            size_bytes = hash_result.size_bytes
            created_utc = self.utc(hash_result.created_timestamp)
            modified_utc = self.utc(hash_result.modified_timestamp)
            algorithm = hash_result.algorithm
            digest = hash_result.digest
        else:
            resolved = validate_input_file(path)
            stat = file_stat if file_stat is not None else resolved.stat()
            size_bytes = stat.st_size
            created_utc = self.utc(stat.st_ctime)
            modified_utc = self.utc(stat.st_mtime)

        private_path = self.protector.protect(str(resolved).encode("utf-8"))
        private_owner = self.protector.protect(owner.strip().encode("utf-8"))
        private_notes = self.protector.protect(notes.strip().encode("utf-8"))

        self.db.execute("BEGIN IMMEDIATE")
        try:
            last = self.db.execute(
                "SELECT sequence, signature FROM records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()

            record: dict[str, Any] = {
                "id": str(uuid.uuid4()),
                "sequence": 1 if last is None else int(last["sequence"]) + 1,
                "cataloged_utc": self.utc(),
                "file_name": resolved.name,
                "extension": resolved.suffix.lower(),
                "size_bytes": size_bytes,
                "file_created_utc": created_utc,
                "file_modified_utc": modified_utc,
                "algorithm": algorithm,
                "digest": digest.strip().upper(),
                "private_path": private_path,
                "private_owner": private_owner,
                "private_notes": private_notes,
                "previous_signature": (
                    GENESIS_SIGNATURE if last is None else str(last["signature"])
                ),
                "app_version": APP_VERSION,
            }
            record["signature"] = (
                hmac.new(self.key, self.canonical(record), hashlib.sha256)
                .hexdigest()
                .upper()
            )

            self.db.execute(
                _INSERT_RECORD_SQL,
                (
                    record["id"],
                    record["sequence"],
                    record["cataloged_utc"],
                    record["file_name"],
                    record["extension"],
                    record["size_bytes"],
                    record["file_created_utc"],
                    record["file_modified_utc"],
                    record["algorithm"],
                    record["digest"],
                    record["private_path"],
                    record["private_owner"],
                    record["private_notes"],
                    record["previous_signature"],
                    record["signature"],
                    record["app_version"],
                ),
            )
            self.db.execute("COMMIT")
            return record
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    @staticmethod
    def _escape_like(term: str) -> str:
        return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def recent(self, search: str = "", limit: int = 250) -> list[sqlite3.Row]:
        """Return recent catalog records filtered by file name, digest, or timestamp."""
        escaped = self._escape_like(search.strip())
        pattern = f"%{escaped}%"
        cursor = self.db.execute(
            "SELECT * FROM records "
            "WHERE file_name LIKE ? ESCAPE '\\' "
            "OR digest LIKE ? ESCAPE '\\' "
            "OR cataloged_utc LIKE ? ESCAPE '\\' "
            "ORDER BY sequence DESC LIMIT ?",
            (pattern, pattern, pattern, limit),
        )
        return cursor.fetchall()

    def get(self, record_id: str) -> sqlite3.Row | None:
        """Fetch a single catalog record by its UUID."""
        return self.db.execute(
            "SELECT * FROM records WHERE id = ?",
            (record_id,),
        ).fetchone()

    def reveal(self, encrypted: bytes | None) -> str:
        """Decrypt a protected UTF-8 field, returning an empty string if empty."""
        if not encrypted:
            return ""
        return self.protector.unprotect(encrypted).decode("utf-8")

    def add_page_hashes(
        self,
        record_id: str,
        digests: Sequence[str],
        algorithm: str = "SHA-256",
    ) -> None:
        """Store signed per-page digests linked to a PDF catalog record."""
        self._ensure_writable()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for number, digest in enumerate(digests, 1):
                item_id = str(uuid.uuid4())
                payload = f"{item_id}|{record_id}|{number}|{algorithm}|{digest}".encode()
                signature = hmac.new(self.key, payload, hashlib.sha256).hexdigest().upper()
                self.db.execute(
                    _INSERT_PAGE_HASH_SQL,
                    (item_id, record_id, number, algorithm, digest, signature),
                )
            self.db.execute("COMMIT")
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def get_page_hashes(self, record_id: str) -> list[sqlite3.Row]:
        """Return stored per-page hashes for a record ordered by page number."""
        return self.db.execute(
            "SELECT * FROM page_hashes WHERE record_id = ? ORDER BY page_number ASC",
            (record_id,),
        ).fetchall()

    def sign_certificate(self, certificate: Mapping[str, Any]) -> str:
        """Sign a certificate payload using HMAC-SHA-256 with the local catalog key."""
        payload = json.dumps(
            certificate,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self.key, payload, hashlib.sha256).hexdigest().upper()

    def audit_catalog(self) -> CatalogAuditResult:
        """Audit every record and page_hash in the catalog without short-circuiting."""
        previous = GENESIS_SIGNATURE
        total_records = 0
        valid_records = 0
        invalid_record_sequences: list[int] = []
        broken_link_sequences: list[int] = []
        known_record_ids: set[str] = set()

        for row in self.db.execute("SELECT * FROM records ORDER BY sequence"):
            total_records += 1
            known_record_ids.add(str(row["id"]))
            sequence = int(row["sequence"])
            link_ok = row["previous_signature"] == previous
            if not link_ok:
                broken_link_sequences.append(sequence)

            expected = (
                hmac.new(self.key, self.canonical(row), hashlib.sha256)
                .hexdigest()
                .upper()
            )
            sig_ok = hmac.compare_digest(expected, row["signature"])
            if not sig_ok:
                invalid_record_sequences.append(sequence)

            if link_ok and sig_ok:
                valid_records += 1
            previous = row["signature"]

        total_page_hashes = 0
        valid_page_hashes = 0
        invalid_page_hash_ids: list[str] = []
        orphan_page_hash_ids: list[str] = []

        for page_row in self.db.execute("SELECT * FROM page_hashes"):
            total_page_hashes += 1
            item_id = str(page_row["id"])
            record_id = str(page_row["record_id"])
            is_orphan = record_id not in known_record_ids
            if is_orphan:
                orphan_page_hash_ids.append(item_id)

            payload = (
                f"{item_id}|{record_id}|{page_row['page_number']}|"
                f"{page_row['algorithm']}|{page_row['digest']}"
            ).encode()
            expected_page_sig = (
                hmac.new(self.key, payload, hashlib.sha256).hexdigest().upper()
            )
            sig_ok = hmac.compare_digest(expected_page_sig, page_row["signature"])
            if not sig_ok:
                invalid_page_hash_ids.append(item_id)

            if not is_orphan and sig_ok:
                valid_page_hashes += 1

        ok = (
            not invalid_record_sequences
            and not broken_link_sequences
            and not invalid_page_hash_ids
            and not orphan_page_hash_ids
        )

        if ok:
            summary = "Catálogo íntegro"
        else:
            issues: list[str] = []
            if broken_link_sequences:
                seqs = ", ".join(f"#{s}" for s in broken_link_sequences)
                issues.append(f"encadeamento interrompido ({seqs})")
            if invalid_record_sequences:
                seqs = ", ".join(f"#{s}" for s in invalid_record_sequences)
                issues.append(f"assinatura inválida em registros ({seqs})")
            if invalid_page_hash_ids:
                issues.append(
                    f"{len(invalid_page_hash_ids)} hash(es) de página com assinatura inválida"
                )
            if orphan_page_hash_ids:
                issues.append(
                    f"{len(orphan_page_hash_ids)} hash(es) de página órfão(s)"
                )
            summary = "Divergências detectadas: " + "; ".join(issues)

        return CatalogAuditResult(
            ok=ok,
            total_records=total_records,
            valid_records=valid_records,
            invalid_record_sequences=tuple(invalid_record_sequences),
            broken_link_sequences=tuple(broken_link_sequences),
            total_page_hashes=total_page_hashes,
            valid_page_hashes=valid_page_hashes,
            invalid_page_hash_ids=tuple(invalid_page_hash_ids),
            orphan_page_hash_ids=tuple(orphan_page_hash_ids),
            summary=summary,
        )

    def verify_chain(self) -> tuple[bool, int, str]:
        """Verify the entire HMAC-SHA-256 chain (records and page_hashes)."""
        audit = self.audit_catalog()
        if audit.ok:
            return True, audit.total_records, "Catálogo íntegro"
        return False, audit.valid_records, audit.summary
