"""Local SQLite + FTS5 database for memories, drafts, staged items, triage, and security audit."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from imessage_hub.security import sha256_text


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS memories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    contact_handle TEXT NOT NULL DEFAULT '',
    contact_name TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'fact',
    title TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    provenance TEXT NOT NULL DEFAULT 'user_direct',
    trust_level TEXT NOT NULL DEFAULT 'verified_user',
    status TEXT NOT NULL DEFAULT 'active',
    source_chat_id INTEGER,
    source_message_rowid INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    contact_handle,
    contact_name,
    category,
    title,
    content,
    tags_json,
    content='memories',
    content_rowid='id',
    tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
    INSERT INTO memories_fts(rowid, contact_handle, contact_name, category, title, content, tags_json)
    VALUES (new.id, new.contact_handle, new.contact_name, new.category, new.title, new.content, new.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, contact_handle, contact_name, category, title, content, tags_json)
    VALUES ('delete', old.id, old.contact_handle, old.contact_name, old.category, old.title, old.content, old.tags_json);
END;

CREATE TRIGGER IF NOT EXISTS memories_au AFTER UPDATE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, contact_handle, contact_name, category, title, content, tags_json)
    VALUES ('delete', old.id, old.contact_handle, old.contact_name, old.category, old.title, old.content, old.tags_json);
    INSERT INTO memories_fts(rowid, contact_handle, contact_name, category, title, content, tags_json)
    VALUES (new.id, new.contact_handle, new.contact_name, new.category, new.title, new.content, new.tags_json);
END;

CREATE TABLE IF NOT EXISTS staged_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    start_iso TEXT,
    end_iso TEXT,
    due_iso TEXT,
    location TEXT NOT NULL DEFAULT '',
    destination TEXT NOT NULL DEFAULT 'apple_calendar',
    contact_handle TEXT NOT NULL DEFAULT '',
    contact_name TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL DEFAULT 'imessage_external',
    trust_level TEXT NOT NULL DEFAULT 'proposed_untrusted',
    status TEXT NOT NULL DEFAULT 'proposed',
    source_chat_id INTEGER,
    source_message_rowid INTEGER,
    external_id TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drafts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER,
    recipient_handle TEXT NOT NULL,
    recipient_name TEXT NOT NULL DEFAULT '',
    service TEXT NOT NULL DEFAULT 'auto',
    body TEXT NOT NULL,
    body_sha256 TEXT NOT NULL,
    attachment_path TEXT NOT NULL DEFAULT '',
    attachment_sha256 TEXT NOT NULL DEFAULT '',
    attachment_mime TEXT NOT NULL DEFAULT '',
    attachment_bytes INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'agent_interactive',
    status TEXT NOT NULL DEFAULT 'pending',
    approval_method TEXT NOT NULL DEFAULT '',
    approved_at TEXT,
    sent_at TEXT,
    error TEXT NOT NULL DEFAULT '',
    source_message_rowid INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS triage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_rowid INTEGER UNIQUE NOT NULL,
    chat_id INTEGER,
    sender_handle TEXT NOT NULL DEFAULT '',
    sender_name TEXT NOT NULL DEFAULT '',
    is_from_me INTEGER NOT NULL DEFAULT 0,
    received_at TEXT NOT NULL,
    sanitized_preview TEXT NOT NULL DEFAULT '',
    redacted_otp INTEGER NOT NULL DEFAULT 0,
    injection_score INTEGER NOT NULL DEFAULT 0,
    injection_flags_json TEXT NOT NULL DEFAULT '[]',
    urgency TEXT NOT NULL DEFAULT 'normal',
    needs_reply INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    llm_backend TEXT NOT NULL DEFAULT 'heuristic',
    status TEXT NOT NULL DEFAULT 'new',
    digest_notified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contact_policies (
    handle TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    alias TEXT NOT NULL DEFAULT '',
    relationship TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'normal',
    auto_extract INTEGER NOT NULL DEFAULT 1,
    auto_draft INTEGER NOT NULL DEFAULT 1,
    auto_send_allowed INTEGER NOT NULL DEFAULT 0,
    ignored INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    severity TEXT NOT NULL DEFAULT 'info',
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watcher_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memories_contact ON memories(contact_handle);
CREATE INDEX IF NOT EXISTS idx_memories_status ON memories(status);
CREATE INDEX IF NOT EXISTS idx_drafts_status ON drafts(status);
CREATE INDEX IF NOT EXISTS idx_staged_status ON staged_items(status);
CREATE INDEX IF NOT EXISTS idx_triage_status ON triage_events(status);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);
"""


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    for json_col, out_col in (
        ("tags_json", "tags"),
        ("payload_json", "payload"),
        ("injection_flags_json", "injection_flags"),
        ("details_json", "details"),
    ):
        if json_col in d:
            try:
                d[out_col] = json.loads(d[json_col])
            except Exception:
                d[out_col] = [] if json_col.endswith("tags_json") or "flags" in json_col else {}
    return d


class HubDB:
    """Thread-safe SQLite wrapper for imessage-hub local state."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 5000")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            # Safe live migrations for existing hub.db installations
            policy_cols = {row["name"] for row in conn.execute("PRAGMA table_info(contact_policies)").fetchall()}
            if "auto_send_allowed" not in policy_cols:
                conn.execute(
                    "ALTER TABLE contact_policies ADD COLUMN auto_send_allowed INTEGER NOT NULL DEFAULT 0"
                )
            draft_cols = {row["name"] for row in conn.execute("PRAGMA table_info(drafts)").fetchall()}
            if "attachment_path" not in draft_cols:
                conn.execute("ALTER TABLE drafts ADD COLUMN attachment_path TEXT NOT NULL DEFAULT ''")
            if "attachment_sha256" not in draft_cols:
                conn.execute("ALTER TABLE drafts ADD COLUMN attachment_sha256 TEXT NOT NULL DEFAULT ''")
            if "attachment_mime" not in draft_cols:
                conn.execute("ALTER TABLE drafts ADD COLUMN attachment_mime TEXT NOT NULL DEFAULT ''")
            if "attachment_bytes" not in draft_cols:
                conn.execute("ALTER TABLE drafts ADD COLUMN attachment_bytes INTEGER NOT NULL DEFAULT 0")
            triage_cols = {row["name"] for row in conn.execute("PRAGMA table_info(triage_events)").fetchall()}
            if "digest_notified" not in triage_cols:
                conn.execute("ALTER TABLE triage_events ADD COLUMN digest_notified INTEGER NOT NULL DEFAULT 0")

    # ------------------------------------------------------------------
    # Audit Log
    # ------------------------------------------------------------------
    def log_audit(
        self,
        event_type: str,
        summary: str,
        *,
        actor: str = "system",
        severity: str = "info",
        details: dict[str, Any] | None = None,
    ) -> int:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_log (event_type, actor, severity, summary, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_type, actor, severity, summary, json.dumps(details or {}), now),
            )
            return int(cur.lastrowid or 0)

    def list_audit_logs(self, limit: int = 50, severity: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if severity:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE severity = ? ORDER BY id DESC LIMIT ?",
                    (severity, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

    # ------------------------------------------------------------------
    # Watcher state
    # ------------------------------------------------------------------
    def get_state(self, key: str, default: str | None = None) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM watcher_state WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def set_state(self, key: str, value: str) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO watcher_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, now),
            )

    # ------------------------------------------------------------------
    # Memories
    # ------------------------------------------------------------------
    def add_memory(
        self,
        *,
        content: str,
        title: str = "",
        contact_handle: str = "",
        contact_name: str = "",
        category: str = "fact",
        tags: list[str] | None = None,
        provenance: str = "user_direct",
        trust_level: str = "verified_user",
        status: str = "active",
        source_chat_id: int | None = None,
        source_message_rowid: int | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO memories (
                    contact_handle, contact_name, category, title, content, tags_json,
                    provenance, trust_level, status, source_chat_id, source_message_rowid,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    contact_handle,
                    contact_name,
                    category,
                    title,
                    content,
                    json.dumps(tags or []),
                    provenance,
                    trust_level,
                    status,
                    source_chat_id,
                    source_message_rowid,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM memories WHERE id = ?", (cur.lastrowid,)).fetchone()
        return _row_to_dict(row) or {}

    def get_memory(self, memory_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
        return _row_to_dict(row)

    def update_memory_status(
        self,
        memory_id: int,
        *,
        status: str,
        trust_level: str | None = None,
        content: str | None = None,
        title: str | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            existing = conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
            if not existing:
                return None
            conn.execute(
                """
                UPDATE memories
                SET status = ?,
                    trust_level = COALESCE(?, trust_level),
                    content = COALESCE(?, content),
                    title = COALESCE(?, title),
                    updated_at = ?
                WHERE id = ?
                """,
                (status, trust_level, content, title, now, memory_id),
            )
            row = conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
        return _row_to_dict(row)

    def search_memories(
        self,
        *,
        query: str = "",
        contact_handle: str | None = None,
        category: str | None = None,
        status: str | None = None,
        trust_level: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if contact_handle:
            clauses.append("(m.contact_handle LIKE ? OR m.contact_name LIKE ?)")
            params.extend([f"%{contact_handle}%", f"%{contact_handle}%"])
        if category:
            clauses.append("m.category = ?")
            params.append(category)
        if status:
            clauses.append("m.status = ?")
            params.append(status)
        if trust_level:
            clauses.append("m.trust_level = ?")
            params.append(trust_level)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self.connect() as conn:
            if query.strip():
                # Escape FTS5 special operators cleanly by quoting tokens
                tokens = [t.replace('"', "") for t in query.strip().split() if t.strip()]
                fts_expr = " ".join(f'"{t}"*' for t in tokens) if tokens else ""
                if fts_expr:
                    sql = f"""
                        SELECT m.*, bm25(memories_fts) AS rank
                        FROM memories_fts
                        JOIN memories m ON m.id = memories_fts.rowid
                        WHERE memories_fts MATCH ?
                        {('AND ' + ' AND '.join(clauses)) if clauses else ''}
                        ORDER BY rank ASC, m.updated_at DESC
                        LIMIT ?
                    """
                    rows = conn.execute(sql, [fts_expr, *params, limit]).fetchall()
                    return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

            sql = f"SELECT m.* FROM memories m {where} ORDER BY m.updated_at DESC LIMIT ?"
            rows = conn.execute(sql, [*params, limit]).fetchall()
        return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

    # ------------------------------------------------------------------
    # Staged Items (Calendar Events, Reminders, Notes)
    # ------------------------------------------------------------------
    def add_staged_item(
        self,
        *,
        kind: str,
        title: str,
        description: str = "",
        start_iso: str | None = None,
        end_iso: str | None = None,
        due_iso: str | None = None,
        location: str = "",
        destination: str = "apple_calendar",
        contact_handle: str = "",
        contact_name: str = "",
        provenance: str = "imessage_external",
        trust_level: str = "proposed_untrusted",
        status: str = "proposed",
        source_chat_id: int | None = None,
        source_message_rowid: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO staged_items (
                    kind, title, description, start_iso, end_iso, due_iso, location,
                    destination, contact_handle, contact_name, provenance, trust_level,
                    status, source_chat_id, source_message_rowid, payload_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    kind,
                    title,
                    description,
                    start_iso,
                    end_iso,
                    due_iso,
                    location,
                    destination,
                    contact_handle,
                    contact_name,
                    provenance,
                    trust_level,
                    status,
                    source_chat_id,
                    source_message_rowid,
                    json.dumps(payload or {}),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM staged_items WHERE id = ?", (cur.lastrowid,)).fetchone()
        return _row_to_dict(row) or {}

    def get_staged_item(self, item_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM staged_items WHERE id = ?", (item_id,)).fetchone()
        return _row_to_dict(row)

    def list_staged_items(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM staged_items {where} ORDER BY id DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

    def update_staged_item(
        self,
        item_id: int,
        *,
        status: str | None = None,
        external_id: str | None = None,
        destination: str | None = None,
        trust_level: str | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            existing = conn.execute("SELECT * FROM staged_items WHERE id = ?", (item_id,)).fetchone()
            if not existing:
                return None
            conn.execute(
                """
                UPDATE staged_items
                SET status = COALESCE(?, status),
                    external_id = COALESCE(?, external_id),
                    destination = COALESCE(?, destination),
                    trust_level = COALESCE(?, trust_level),
                    updated_at = ?
                WHERE id = ?
                """,
                (status, external_id, destination, trust_level, now, item_id),
            )
            row = conn.execute("SELECT * FROM staged_items WHERE id = ?", (item_id,)).fetchone()
        return _row_to_dict(row)

    # ------------------------------------------------------------------
    # Draft Queue (Strict Integrity + Rate Limiting)
    # ------------------------------------------------------------------
    def create_draft(
        self,
        *,
        recipient_handle: str,
        body: str = "",
        recipient_name: str = "",
        chat_id: int | None = None,
        service: str = "auto",
        attachment_path: str = "",
        attachment_sha256: str = "",
        attachment_mime: str = "",
        attachment_bytes: int = 0,
        reason: str = "",
        source: str = "agent_interactive",
        source_message_rowid: int | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        digest = sha256_text(body)
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO drafts (
                    chat_id, recipient_handle, recipient_name, service, body, body_sha256,
                    attachment_path, attachment_sha256, attachment_mime, attachment_bytes,
                    reason, source, status, source_message_rowid, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
                """,
                (
                    chat_id,
                    recipient_handle,
                    recipient_name,
                    service,
                    body,
                    digest,
                    attachment_path,
                    attachment_sha256,
                    attachment_mime,
                    attachment_bytes,
                    reason,
                    source,
                    source_message_rowid,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM drafts WHERE id = ?", (cur.lastrowid,)).fetchone()
        return _row_to_dict(row) or {}

    def get_draft(self, draft_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM drafts WHERE id = ?", (draft_id,)).fetchone()
        return _row_to_dict(row)

    def list_drafts(self, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM drafts WHERE status = ? ORDER BY id DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM drafts ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

    def update_draft_body(
        self,
        draft_id: int,
        new_body: str,
        *,
        attachment_path: str | None = None,
        attachment_sha256: str | None = None,
        attachment_mime: str | None = None,
        attachment_bytes: int | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        digest = sha256_text(new_body)
        with self.connect() as conn:
            existing = conn.execute("SELECT * FROM drafts WHERE id = ?", (draft_id,)).fetchone()
            if not existing or existing["status"] != "pending":
                return None
            final_att_path = existing["attachment_path"] if attachment_path is None else attachment_path
            final_att_sha = existing["attachment_sha256"] if attachment_sha256 is None else attachment_sha256
            final_att_mime = existing["attachment_mime"] if attachment_mime is None else attachment_mime
            final_att_bytes = existing["attachment_bytes"] if attachment_bytes is None else attachment_bytes
            conn.execute(
                """
                UPDATE drafts
                SET body = ?,
                    body_sha256 = ?,
                    attachment_path = ?,
                    attachment_sha256 = ?,
                    attachment_mime = ?,
                    attachment_bytes = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    new_body,
                    digest,
                    final_att_path,
                    final_att_sha,
                    final_att_mime,
                    final_att_bytes,
                    now,
                    draft_id,
                ),
            )
            row = conn.execute("SELECT * FROM drafts WHERE id = ?", (draft_id,)).fetchone()
        return _row_to_dict(row)

    def mark_draft_status(
        self,
        draft_id: int,
        *,
        status: str,
        approval_method: str = "",
        error: str = "",
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        approved_at = now if status == "approved_sent" else None
        sent_at = now if status == "approved_sent" else None
        with self.connect() as conn:
            existing = conn.execute("SELECT * FROM drafts WHERE id = ?", (draft_id,)).fetchone()
            if not existing:
                return None
            conn.execute(
                """
                UPDATE drafts
                SET status = ?,
                    approval_method = CASE WHEN ? != '' THEN ? ELSE approval_method END,
                    approved_at = COALESCE(?, approved_at),
                    sent_at = COALESCE(?, sent_at),
                    error = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (status, approval_method, approval_method, approved_at, sent_at, error, now, draft_id),
            )
            row = conn.execute("SELECT * FROM drafts WHERE id = ?", (draft_id,)).fetchone()
        return _row_to_dict(row)

    def count_sent_last_hour(self) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(microsecond=0).isoformat()
        with self.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM drafts WHERE status = 'approved_sent' AND sent_at >= ?",
                (cutoff,),
            ).fetchone()
        return int(row["c"]) if row else 0

    # ------------------------------------------------------------------
    # Triage Events
    # ------------------------------------------------------------------
    def record_triage_event(
        self,
        *,
        message_rowid: int,
        chat_id: int | None,
        sender_handle: str,
        sender_name: str,
        is_from_me: bool,
        received_at: str,
        sanitized_preview: str,
        redacted_otp: bool,
        injection_score: int,
        injection_flags: list[str],
        urgency: str,
        needs_reply: bool,
        summary: str,
        llm_backend: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO triage_events (
                    message_rowid, chat_id, sender_handle, sender_name, is_from_me,
                    received_at, sanitized_preview, redacted_otp, injection_score,
                    injection_flags_json, urgency, needs_reply, summary, llm_backend,
                    status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)
                """,
                (
                    message_rowid,
                    chat_id,
                    sender_handle,
                    sender_name,
                    1 if is_from_me else 0,
                    received_at,
                    sanitized_preview[:400],
                    1 if redacted_otp else 0,
                    injection_score,
                    json.dumps(injection_flags),
                    urgency,
                    1 if needs_reply else 0,
                    summary,
                    llm_backend,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM triage_events WHERE message_rowid = ?", (message_rowid,)
            ).fetchone()
        return _row_to_dict(row) or {}

    def list_triage_events(
        self,
        *,
        status: str | None = None,
        only_injection_alerts: bool = False,
        only_needs_reply: bool = False,
        limit: int = 40,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if only_injection_alerts:
            clauses.append("injection_score >= 35")
        if only_needs_reply:
            clauses.append("needs_reply = 1")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM triage_events {where} ORDER BY message_rowid DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

    def update_triage_status(self, triage_id: int, status: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            conn.execute("UPDATE triage_events SET status = ? WHERE id = ?", (status, triage_id))
            row = conn.execute("SELECT * FROM triage_events WHERE id = ?", (triage_id,)).fetchone()
        return _row_to_dict(row)

    def list_actionable_triage_events(
        self,
        *,
        since_iso: str,
        only_unnotified: bool = False,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        """Return incoming messages that require action (needs_reply or high/urgent)."""
        clauses = [
            "is_from_me = 0",
            "status = 'new'",
            "redacted_otp = 0",
            "llm_backend != 'local_short_code_filter'",
            "(needs_reply = 1 OR urgency IN ('high', 'urgent'))",
            "created_at >= ?",
        ]
        params: list[Any] = [since_iso]
        if only_unnotified:
            clauses.append("digest_notified = 0")
        where = " AND ".join(clauses)
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM triage_events WHERE {where} ORDER BY message_rowid DESC LIMIT ?",
                [*params, limit],
            ).fetchall()
        return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

    def mark_triage_digest_notified(self, triage_ids: list[int]) -> int:
        if not triage_ids:
            return 0
        placeholders = ",".join("?" for _ in triage_ids)
        with self.connect() as conn:
            cur = conn.execute(
                f"UPDATE triage_events SET digest_notified = 1 WHERE id IN ({placeholders})",
                triage_ids,
            )
            return int(cur.rowcount or 0)

    # ------------------------------------------------------------------
    # Contact Policies
    # ------------------------------------------------------------------
    def get_contact_policy(self, handle: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM contact_policies WHERE handle = ?", (handle,)
            ).fetchone()
        return _row_to_dict(row)

    def list_contact_policies(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM contact_policies ORDER BY display_name, handle"
            ).fetchall()
        return [_row_to_dict(r) for r in rows if r is not None]  # type: ignore[misc]

    def upsert_contact_policy(
        self,
        handle: str,
        *,
        display_name: str | None = None,
        alias: str | None = None,
        relationship: str | None = None,
        notes: str | None = None,
        priority: str | None = None,
        auto_extract: bool | None = None,
        auto_draft: bool | None = None,
        auto_send_allowed: bool | None = None,
        ignored: bool | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        existing = self.get_contact_policy(handle) or {}
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO contact_policies (
                    handle, display_name, alias, relationship, notes, priority,
                    auto_extract, auto_draft, auto_send_allowed, ignored, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(handle) DO UPDATE SET
                    display_name = excluded.display_name,
                    alias = excluded.alias,
                    relationship = excluded.relationship,
                    notes = excluded.notes,
                    priority = excluded.priority,
                    auto_extract = excluded.auto_extract,
                    auto_draft = excluded.auto_draft,
                    auto_send_allowed = excluded.auto_send_allowed,
                    ignored = excluded.ignored,
                    updated_at = excluded.updated_at
                """,
                (
                    handle,
                    display_name if display_name is not None else existing.get("display_name", ""),
                    alias if alias is not None else existing.get("alias", ""),
                    relationship if relationship is not None else existing.get("relationship", ""),
                    notes if notes is not None else existing.get("notes", ""),
                    priority if priority is not None else existing.get("priority", "normal"),
                    int(auto_extract) if auto_extract is not None else int(existing.get("auto_extract", 1)),
                    int(auto_draft) if auto_draft is not None else int(existing.get("auto_draft", 1)),
                    int(auto_send_allowed)
                    if auto_send_allowed is not None
                    else int(existing.get("auto_send_allowed", 0)),
                    int(ignored) if ignored is not None else int(existing.get("ignored", 0)),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM contact_policies WHERE handle = ?", (handle,)).fetchone()
        return _row_to_dict(row) or {}

    def is_contact_auto_send_allowed(self, handle: str) -> bool:
        from imessage_hub.contacts import normalize_handle

        target = normalize_handle(handle)
        if not target:
            return False
        for pol in self.list_contact_policies():
            if pol.get("auto_send_allowed") and normalize_handle(pol["handle"]) == target:
                return True
        return False

    # ------------------------------------------------------------------
    # Summary Counts
    # ------------------------------------------------------------------
    def get_counts(self) -> dict[str, int]:
        with self.connect() as conn:
            return {
                "pending_drafts": int(
                    conn.execute("SELECT COUNT(*) FROM drafts WHERE status = 'pending'").fetchone()[0]
                ),
                "sent_drafts": int(
                    conn.execute("SELECT COUNT(*) FROM drafts WHERE status = 'approved_sent'").fetchone()[0]
                ),
                "active_memories": int(
                    conn.execute("SELECT COUNT(*) FROM memories WHERE status = 'active'").fetchone()[0]
                ),
                "proposed_memories": int(
                    conn.execute("SELECT COUNT(*) FROM memories WHERE status = 'proposed'").fetchone()[0]
                ),
                "proposed_staged_items": int(
                    conn.execute("SELECT COUNT(*) FROM staged_items WHERE status = 'proposed'").fetchone()[0]
                ),
                "synced_staged_items": int(
                    conn.execute("SELECT COUNT(*) FROM staged_items WHERE status = 'synced'").fetchone()[0]
                ),
                "new_triage_events": int(
                    conn.execute("SELECT COUNT(*) FROM triage_events WHERE status = 'new'").fetchone()[0]
                ),
                "injection_alerts": int(
                    conn.execute("SELECT COUNT(*) FROM triage_events WHERE injection_score >= 35").fetchone()[0]
                ),
            }
