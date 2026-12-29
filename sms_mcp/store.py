"""SQLite persistence layer with versioned migrations, deduplication, and FTS5 search."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sms_mcp.redact import redact_auth_secrets
from sms_mcp.sanitize import normalize_sender, sanitize_sender, sanitize_text

_MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_FTS_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso_timestamp(raw: str, *, end_of_day: bool = False) -> str:
    """Parse an ISO-8601 date or timestamp into a normalized UTC ISO string."""
    value = raw.strip()
    if not value:
        raise ValueError("Timestamp cannot be empty")
    if _DATE_ONLY_RE.fullmatch(value):
        dt = datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        if end_of_day:
            dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
        return format_utc(dt)
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return format_utc(dt)


@dataclass(frozen=True)
class StoredMessage:
    id: int
    sender: str | None
    text: str
    redacted: bool
    received_at: str
    source: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "sender": self.sender,
            "text": self.text,
            "redacted": self.redacted,
            "received_at": self.received_at,
            "source": self.source,
        }


@dataclass(frozen=True)
class IngestResult:
    id: int
    received_at: str
    duplicate: bool
    redacted: bool


@dataclass(frozen=True)
class SenderSummary:
    sender: str | None
    message_count: int
    first_received_at: str
    last_received_at: str
    last_message_id: int

    def to_dict(self) -> dict[str, object]:
        return {
            "sender": self.sender,
            "message_count": self.message_count,
            "first_received_at": self.first_received_at,
            "last_received_at": self.last_received_at,
            "last_message_id": self.last_message_id,
        }


def _row_to_message(row: sqlite3.Row) -> StoredMessage:
    return StoredMessage(
        id=int(row["id"]),
        sender=row["sender"],
        text=row["text"],
        redacted=bool(row["redacted"]),
        received_at=row["received_at"],
        source=row["source"],
    )


def _fts_query(raw_query: str) -> str | None:
    tokens = _FTS_TOKEN_RE.findall(raw_query)
    if not tokens:
        return None
    return " AND ".join(f'"{token}"*' for token in tokens[:12])


class MessageStore:
    """Thread-safe SQLite store for incoming SMS/iMessage records."""

    def __init__(
        self,
        db_path: str,
        *,
        redact_secrets: bool = True,
        dedup_window_seconds: int = 120,
        max_message_chars: int = 4096,
    ) -> None:
        self.db_path = db_path
        self.redact_secrets = redact_secrets
        self.dedup_window_seconds = dedup_window_seconds
        self.max_message_chars = max_message_chars
        self._lock = threading.RLock()
        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._configure_connection()
        self.migrate()

    def _configure_connection(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ping(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1").fetchone()
            return bool(row and row[0] == 1)

    def migrate(self) -> list[int]:
        """Apply any pending SQL migrations from ``sms_mcp/migrations``."""
        applied_now: list[int] = []
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
            existing = {
                int(row["version"])
                for row in self._conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            files = sorted(_MIGRATIONS_DIR.glob("*.sql"))
            for path in files:
                prefix, _, _ = path.stem.partition("_")
                version = int(prefix)
                if version in existing:
                    continue
                sql = path.read_text(encoding="utf-8")
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    for statement in _split_sql_statements(sql):
                        self._conn.execute(statement)
                    self._conn.execute(
                        "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                        (version, path.name, format_utc(utc_now())),
                    )
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise
                applied_now.append(version)
        return applied_now

    def ingest(
        self,
        *,
        raw_text: str,
        raw_sender: str | None = None,
        idempotency_key: str | None = None,
        source: str = "webhook",
        received_at: datetime | None = None,
    ) -> IngestResult:
        """Persist an incoming message with idempotency and duplicate protection."""
        now = received_at or utc_now()
        received_iso = format_utc(now)
        sender_clean = sanitize_sender(raw_sender)
        sender_norm = normalize_sender(raw_sender)
        key = idempotency_key.strip()[:256] if idempotency_key and idempotency_key.strip() else None

        # Hash raw content before redaction so distinct OTP codes do not collide.
        hash_input = f"{sender_norm or ''}\x00{raw_text}".encode("utf-8")
        content_hash = hashlib.sha256(hash_input).hexdigest()

        sanitized_text = sanitize_text(raw_text, max_length=self.max_message_chars)
        if not sanitized_text:
            raise ValueError("Message text is empty after sanitization")

        if self.redact_secrets:
            stored_text, was_redacted = redact_auth_secrets(sanitized_text)
        else:
            stored_text, was_redacted = sanitized_text, False

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if key is not None:
                    row = self._conn.execute(
                        "SELECT id, received_at, redacted FROM messages WHERE idempotency_key = ?",
                        (key,),
                    ).fetchone()
                    if row is not None:
                        self._conn.execute("COMMIT")
                        return IngestResult(
                            id=int(row["id"]),
                            received_at=row["received_at"],
                            duplicate=True,
                            redacted=bool(row["redacted"]),
                        )
                elif self.dedup_window_seconds > 0:
                    cutoff = format_utc(now - timedelta(seconds=self.dedup_window_seconds))
                    row = self._conn.execute(
                        """
                        SELECT id, received_at, redacted
                        FROM messages
                        WHERE content_hash = ? AND received_at >= ?
                        ORDER BY id DESC
                        LIMIT 1
                        """,
                        (content_hash, cutoff),
                    ).fetchone()
                    if row is not None:
                        self._conn.execute("COMMIT")
                        return IngestResult(
                            id=int(row["id"]),
                            received_at=row["received_at"],
                            duplicate=True,
                            redacted=bool(row["redacted"]),
                        )

                cursor = self._conn.execute(
                    """
                    INSERT INTO messages (
                        idempotency_key,
                        content_hash,
                        sender,
                        sender_normalized,
                        text,
                        redacted,
                        received_at,
                        source
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        content_hash,
                        sender_clean,
                        sender_norm,
                        stored_text,
                        int(was_redacted),
                        received_iso,
                        source,
                    ),
                )
                row_id = int(cursor.lastrowid)
                self._conn.execute("COMMIT")
                return IngestResult(
                    id=row_id,
                    received_at=received_iso,
                    duplicate=False,
                    redacted=was_redacted,
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_message(self, message_id: int) -> StoredMessage | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, sender, text, redacted, received_at, source FROM messages WHERE id = ?",
                (message_id,),
            ).fetchone()
            return _row_to_message(row) if row is not None else None

    def list_messages(
        self,
        *,
        limit: int = 20,
        before_id: int | None = None,
        after_id: int | None = None,
        since: str | None = None,
        until: str | None = None,
        sender: str | None = None,
    ) -> tuple[list[StoredMessage], bool]:
        """Return newest-first messages with optional time, sender, and cursor filters."""
        clauses, params = self._build_filters(
            before_id=before_id,
            after_id=after_id,
            since=since,
            until=until,
            sender=sender,
        )
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT id, sender, text, redacted, received_at, source "
            f"FROM messages {where} ORDER BY id DESC LIMIT ?"
        )
        params.append(limit + 1)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        return [_row_to_message(row) for row in rows[:limit]], has_more

    def get_messages_after(
        self,
        *,
        cursor_id: int = 0,
        limit: int = 50,
        sender: str | None = None,
    ) -> tuple[list[StoredMessage], bool]:
        """Return chronological (oldest-first) messages strictly after ``cursor_id``."""
        clauses = ["id > ?"]
        params: list[object] = [cursor_id]
        if sender is not None and sender.strip():
            sender_clause, sender_params = self._sender_filter(sender)
            clauses.append(sender_clause)
            params.extend(sender_params)
        sql = (
            f"SELECT id, sender, text, redacted, received_at, source "
            f"FROM messages WHERE {' AND '.join(clauses)} ORDER BY id ASC LIMIT ?"
        )
        params.append(limit + 1)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        return [_row_to_message(row) for row in rows[:limit]], has_more

    def search_messages(
        self,
        *,
        query: str,
        limit: int = 20,
        before_id: int | None = None,
        since: str | None = None,
        until: str | None = None,
        sender: str | None = None,
    ) -> tuple[list[StoredMessage], bool]:
        """Search messages using FTS5 with a case-insensitive substring fallback."""
        cleaned = query.strip()
        if not cleaned:
            raise ValueError("Search query cannot be empty")

        clauses, params = self._build_filters(
            before_id=before_id,
            after_id=None,
            since=since,
            until=until,
            sender=sender,
            table_alias="m.",
        )

        fts_expr = _fts_query(cleaned)
        lowered = cleaned.casefold()
        if fts_expr is not None:
            clauses.append(
                "(m.id IN (SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?) "
                "OR INSTR(LOWER(m.text), ?) > 0 "
                "OR INSTR(LOWER(COALESCE(m.sender, '')), ?) > 0)"
            )
            params.extend([fts_expr, lowered, lowered])
        else:
            clauses.append(
                "(INSTR(LOWER(m.text), ?) > 0 OR INSTR(LOWER(COALESCE(m.sender, '')), ?) > 0)"
            )
            params.extend([lowered, lowered])

        sql = (
            "SELECT m.id, m.sender, m.text, m.redacted, m.received_at, m.source "
            f"FROM messages m WHERE {' AND '.join(clauses)} ORDER BY m.id DESC LIMIT ?"
        )
        params.append(limit + 1)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        return [_row_to_message(row) for row in rows[:limit]], has_more

    def list_senders(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        query: str | None = None,
    ) -> tuple[list[SenderSummary], bool]:
        """Return distinct senders ordered by most recent message."""
        clauses: list[str] = []
        params: list[object] = []
        if query is not None and query.strip():
            lowered = query.strip().casefold()
            clauses.append(
                "(INSTR(LOWER(COALESCE(sender, '')), ?) > 0 "
                "OR INSTR(COALESCE(sender_normalized, ''), ?) > 0)"
            )
            params.extend([lowered, lowered])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                (
                    SELECT m2.sender
                    FROM messages m2
                    WHERE COALESCE(m2.sender_normalized, '') = COALESCE(m.sender_normalized, '')
                    ORDER BY m2.id DESC
                    LIMIT 1
                ) AS sender,
                COUNT(*) AS message_count,
                MIN(m.received_at) AS first_received_at,
                MAX(m.received_at) AS last_received_at,
                MAX(m.id) AS last_message_id
            FROM messages m
            {where}
            GROUP BY COALESCE(m.sender_normalized, '')
            ORDER BY last_message_id DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit + 1, offset])
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        summaries = [
            SenderSummary(
                sender=row["sender"],
                message_count=int(row["message_count"]),
                first_received_at=row["first_received_at"],
                last_received_at=row["last_received_at"],
                last_message_id=int(row["last_message_id"]),
            )
            for row in rows[:limit]
        ]
        return summaries, has_more

    def _sender_filter(self, sender: str, *, table_alias: str = "") -> tuple[str, list[object]]:
        norm = normalize_sender(sender)
        if norm is None:
            return f"{table_alias}sender_normalized IS NULL", []
        return (
            f"({table_alias}sender_normalized = ? "
            f"OR LOWER(COALESCE({table_alias}sender, '')) = ?)",
            [norm, sender.strip().casefold()],
        )

    def _build_filters(
        self,
        *,
        before_id: int | None,
        after_id: int | None,
        since: str | None,
        until: str | None,
        sender: str | None,
        table_alias: str = "",
    ) -> tuple[list[str], list[object]]:
        clauses: list[str] = []
        params: list[object] = []

        if before_id is not None:
            clauses.append(f"{table_alias}id < ?")
            params.append(before_id)
        if after_id is not None:
            clauses.append(f"{table_alias}id > ?")
            params.append(after_id)
        if since is not None and since.strip():
            clauses.append(f"{table_alias}received_at >= ?")
            params.append(parse_iso_timestamp(since, end_of_day=False))
        if until is not None and until.strip():
            clauses.append(f"{table_alias}received_at <= ?")
            params.append(parse_iso_timestamp(until, end_of_day=True))
        if sender is not None and sender.strip():
            sender_clause, sender_params = self._sender_filter(sender, table_alias=table_alias)
            clauses.append(sender_clause)
            params.extend(sender_params)

        return clauses, params


def _split_sql_statements(sql: str) -> list[str]:
    """Split a migration file into complete SQL statements (handling triggers)."""
    statements: list[str] = []
    buffer: list[str] = []
    for line in sql.splitlines(keepends=True):
        buffer.append(line)
        chunk = "".join(buffer)
        if sqlite3.complete_statement(chunk):
            stripped = chunk.strip()
            if stripped:
                statements.append(stripped)
            buffer.clear()
    remainder = "".join(buffer).strip()
    if remainder:
        statements.append(remainder)
    return statements
