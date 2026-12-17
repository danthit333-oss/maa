-- PostgreSQL public.events Schema:
Table "public.events"
      Column      |           Type           | Collation | Nullable | Default | Storage  | Compression | Stats target | Description 
------------------+--------------------------+-----------+----------+---------+----------+-------------+--------------+-------------
 id               | character varying(36)    |           | not null |         | extended |             |              | 
 sensor_id        | character varying(64)    |           | not null |         | extended |             |              | 
 source_event_id  | character varying(128)   |           | not null |         | extended |             |              | 
 observed_at      | timestamp with time zone |           | not null |         | plain    |             |              | 
 received_at      | timestamp with time zone |           | not null |         | plain    |             |              | 
 event_type       | character varying(32)    |           | not null |         | extended |             |              | 
 vulnerability    | character varying(64)    |           |          |         | extended |             |              | 
 severity         | character varying(16)    |           | not null |         | extended |             |              | 
 source_ip        | character varying(64)    |           | not null |         | extended |             |              | 
 forwarded_for    | character varying(500)   |           | not null |         | extended |             |              | 
 method           | character varying(16)    |           | not null |         | extended |             |              | 
 path             | character varying(2048)  |           | not null |         | extended |             |              | 
 status_code      | integer                  |           |          |         | plain    |             |              | 
 payload          | text                     |           | not null |         | extended |             |              | 
 signals          | json                     |           | not null |         | extended |             |              | 
 outcome          | character varying(256)   |           | not null |         | extended |             |              | 
 request_metadata | json                     |           | not null |         | extended |             |              | 
 event_sha256     | character varying(64)    |           | not null |         | extended |             |              | 
Indexes:
    "events_pkey" PRIMARY KEY, btree (id)
    "ix_events_observed_at" btree (observed_at)
    "ix_events_source_ip" btree (source_ip)
    "ix_events_vulnerability" btree (vulnerability)
    "uq_sensor_source_event" UNIQUE CONSTRAINT, btree (sensor_id, source_event_id)
Access method: heap

-- SQLite Web Honeypot Schema:
"""SQLite persistence for requests, attack events, comments, and uploads."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

from flask import Flask, current_app


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    vulnerability TEXT,
    severity TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    forwarded_for TEXT,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status_code INTEGER,
    payload TEXT,
    signals_json TEXT NOT NULL,
    outcome TEXT,
    request_meta_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_vulnerability ON events(vulnerability);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    password_sha256 TEXT NOT NULL,
    success INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_source_time
ON login_attempts(source_ip, created_at DESC);

CREATE TABLE IF NOT EXISTS comments (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS uploads (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    mime_type TEXT NOT NULL
);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    connection = sqlite3.connect(Path(current_app.config["DATABASE"]), timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def init_database(app: Flask) -> None:
    with sqlite3.connect(Path(app.config["DATABASE"])) as connection:
        connection.executescript(SCHEMA)


def insert_event(values: dict[str, Any]) -> None:
    with connect() as connection:
        connection.execute(
            """
            INSERT INTO events (
                id, created_at, event_type, vulnerability, severity, source_ip,
                forwarded_for, method, path, status_code, payload, signals_json,
                outcome, request_meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                values["id"],
                values.get("created_at", utc_now()),
                values["event_type"],
                values.get("vulnerability"),
                values.get("severity", "info"),
                values.get("source_ip", "unknown"),
                values.get("forwarded_for", ""),
                values.get("method", "GET"),
                values.get("path", "/"),
                values.get("status_code"),
                values.get("payload", "")[:4096],
                json.dumps(values.get("signals", []), ensure_ascii=False),
                values.get("outcome", "observed"),
                json.dumps(values.get("request_meta", {}), ensure_ascii=False),
            ),
        )


def insert_login_attempt(
    *, source_ip: str, username: str, password_sha256: str, success: bool
) -> int:
    with connect() as connection:
        connection.execute(
            """INSERT INTO login_attempts
            (created_at, source_ip, username, password_sha256, success)
            VALUES (?, ?, ?, ?, ?)""",
            (utc_now(), source_ip, username[:128], password_sha256, int(success)),
        )
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        row = connection.execute(
            """SELECT COUNT(*) AS count FROM login_attempts
            WHERE source_ip = ? AND created_at >= ?""",
            (source_ip, cutoff),
        ).fetchone()
    return int(row["count"])


def insert_comment(comment_id: str, author: str, body: str) -> None:
    with connect() as connection:
        connection.execute(
            "INSERT INTO comments (id, created_at, author, body) VALUES (?, ?, ?, ?)",
            (comment_id, utc_now(), author[:120], body[:10_000]),
        )


def get_comment(comment_id: str) -> sqlite3.Row | None:
    with connect() as connection:
        return connection.execute(
            "SELECT * FROM comments WHERE id = ?", (comment_id,)
        ).fetchone()


def list_comments(limit: int = 30) -> list[sqlite3.Row]:
    with connect() as connection:
        return connection.execute(
            "SELECT * FROM comments ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()


def insert_upload(values: dict[str, Any]) -> None:
    with connect() as connection:
        connection.execute(
            """INSERT INTO uploads
            (id, created_at, original_name, stored_name, sha256, size_bytes, mime_type)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                values["id"],
                utc_now(),
                values["original_name"][:255],
                values["stored_name"],
                values["sha256"],
                int(values["size_bytes"]),
                values["mime_type"][:255],
            ),
        )


def get_upload(upload_id: str) -> sqlite3.Row | None:
    with connect() as connection:
        return connection.execute(
            "SELECT * FROM uploads WHERE id = ?", (upload_id,)
        ).fetchone()


def list_events(limit: int = 200) -> list[sqlite3.Row]:
    with connect() as connection:
        return connection.execute(
            "SELECT * FROM events ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
