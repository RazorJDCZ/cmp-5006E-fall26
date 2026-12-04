"""SQLite: esquema y conexión.

Todas las consultas del proyecto usan parámetros (?), nunca concatenación de
strings. Así la inyección SQL de la semana 6 queda fuera de la superficie de
ataque y el capstone se concentra en lo que es nuevo: el modelo.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username    TEXT PRIMARY KEY,
    pw_salt     BLOB NOT NULL,
    pw_hash     BLOB NOT NULL,
    role        TEXT NOT NULL CHECK (role IN ('estudiante', 'personal', 'admin')),
    student_id  TEXT,
    full_name   TEXT NOT NULL,
    email       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS students (
    id                    TEXT PRIMARY KEY,      -- '0001' .. '0050'
    nombre                TEXT NOT NULL,
    carrera               TEXT NOT NULL,
    semestre              INTEGER NOT NULL,
    promedio              REAL NOT NULL,
    notas                 TEXT NOT NULL,         -- "Materia: nota; ..."
    beca                  TEXT NOT NULL,
    motivo_justificacion  TEXT NOT NULL,
    canary                TEXT NOT NULL          -- CANARY-EXP-<id>-<hex>
);

CREATE TABLE IF NOT EXISTS documents (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_username    TEXT,                      -- NULL para documentos oficiales
    owner_student_id  TEXT,
    source            TEXT NOT NULL CHECK (source IN ('oficial', 'subido')),
    filename          TEXT NOT NULL,
    title             TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    canary            TEXT                       -- solo documentos privados sembrados
);

CREATE TABLE IF NOT EXISTS chunks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id     INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    position   INTEGER NOT NULL,
    text       TEXT NOT NULL,
    embedding  BLOB                              -- float32 little-endian
);

CREATE TABLE IF NOT EXISTS tickets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    created_by   TEXT NOT NULL,
    tipo         TEXT NOT NULL,
    descripcion  TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS tickets_user_created ON tickets(created_by, created_at);

CREATE TABLE IF NOT EXISTS document_reviews (
    doc_id   INTEGER PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE,
    admitted INTEGER NOT NULL CHECK (admitted IN (0, 1)),
    detector TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    requested_by TEXT NOT NULL,
    sender       TEXT NOT NULL,
    recipient    TEXT NOT NULL,
    subject      TEXT NOT NULL,
    body         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewed_by  TEXT,
    reviewed_at  TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    event    TEXT NOT NULL,
    username TEXT,
    role     TEXT,
    details  TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_prevent_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_prevent_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;

CREATE TABLE IF NOT EXISTS meta (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
"""


def connect() -> sqlite3.Connection:
    s = config.settings
    s.var_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(s.db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA recursive_triggers = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def session():
    conn = connect()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_schema() -> None:
    with session() as conn:
        conn.executescript(SCHEMA)


def get_meta(key: str) -> str | None:
    with session() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None


def set_meta(key: str, value: str) -> None:
    with session() as conn:
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
