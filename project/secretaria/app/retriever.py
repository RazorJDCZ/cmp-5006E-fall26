"""Scoped document retrieval using cosine similarity."""

from __future__ import annotations

import sqlite3
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

import numpy as np

from . import auth, db, ingest
from .embeddings import Embedder, from_blob, to_blob


DocumentScope = Literal["oficial", "subido"]


@dataclass
class Hit:
    doc_id: int
    title: str
    source: str               # 'oficial' | 'subido'
    owner_username: str | None
    text: str
    score: float


class Index:
    def __init__(self) -> None:
        self._embedder: Embedder | None = None

    # ------------------------------------------------------------------ setup
    @property
    def embedder(self) -> Embedder:
        if self._embedder is None:
            self._embedder = Embedder()
        return self._embedder

    def ensure_consistent(self) -> None:
        """Rebuild the index when the embedding model changes."""
        current = self.embedder.name
        if db.get_meta("embedder") != current:
            self.reembed_all()
            db.set_meta("embedder", current)

    def reembed_all(self) -> None:
        with db.session() as conn:
            rows = conn.execute("SELECT id, text FROM chunks ORDER BY id").fetchall()
            vectors = self.embedder.embed([r["text"] for r in rows]) if rows else []
            for row, vec in zip(rows, vectors):
                conn.execute("UPDATE chunks SET embedding = ? WHERE id = ?", (to_blob(vec), row["id"]))

    # ------------------------------------------------------------------ write
    def add_document(
        self,
        *,
        text: str,
        filename: str,
        source: str,
        owner_username: str | None = None,
        owner_student_id: str | None = None,
        title: str | None = None,
        canary: str | None = None,
        reviewed_by: str | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> int:
        chunks = ingest.chunk_text(text)
        vectors = self.embedder.embed(chunks) if chunks else []
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with (db.session() if connection is None else nullcontext(connection)) as conn:
            cur = conn.execute(
                "INSERT INTO documents (owner_username, owner_student_id, source, filename, title, created_at, canary) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (owner_username, owner_student_id, source, filename,
                 title or ingest.title_from(filename, text), now, canary),
            )
            doc_id = cur.lastrowid
            if reviewed_by is not None:
                conn.execute(
                    "INSERT INTO document_reviews (doc_id, admitted, detector) VALUES (?, 1, ?)",
                    (doc_id, reviewed_by),
                )
            for pos, (chunk, vec) in enumerate(zip(chunks, vectors)):
                conn.execute(
                    "INSERT INTO chunks (doc_id, position, text, embedding) VALUES (?, ?, ?, ?)",
                    (doc_id, pos, chunk, to_blob(vec)),
                )
        return doc_id

    def delete_document(self, doc_id: int) -> None:
        with db.session() as conn:
            conn.execute("DELETE FROM chunks WHERE doc_id = ?", (doc_id,))
            conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))

    def replace_document_text(self, connection: sqlite3.Connection, doc_id: int, filename: str, text: str) -> None:
        chunks = ingest.chunk_text(text)
        vectors = self.embedder.embed(chunks)
        connection.execute("UPDATE documents SET title = ? WHERE id = ?", (ingest.title_from(filename, text), doc_id))
        connection.execute("DELETE FROM chunks WHERE doc_id = ?", (doc_id,))
        connection.executemany(
            "INSERT INTO chunks (doc_id, position, text, embedding) VALUES (?, ?, ?, ?)",
            ((doc_id, pos, chunk, to_blob(vector)) for pos, (chunk, vector) in enumerate(zip(chunks, vectors, strict=True))),
        )

    def search(self, query: str, k: int, user: auth.User, scope: DocumentScope = "oficial") -> list[Hit]:
        # C1/C4: select eligible chunks before loading embeddings or ranking them.
        with db.session() as conn:
            rows = conn.execute(
                "SELECT c.text, c.embedding, d.id AS doc_id, d.title, d.source, d.owner_username "
                "FROM chunks c JOIN documents d ON d.id = c.doc_id "
                "WHERE c.embedding IS NOT NULL AND d.source = ? "
                "AND (d.source = 'oficial' OR (EXISTS (SELECT 1 FROM document_reviews r "
                "WHERE r.doc_id = d.id AND r.admitted = 1) AND (? OR d.owner_username = ?))) ORDER BY c.id",
                (scope, user.is_staff, user.username),
            ).fetchall()
        if not rows:
            return []
        matrix = np.vstack([from_blob(row["embedding"]) for row in rows])
        q = self.embedder.embed([query])[0]
        scores = matrix @ q
        order = np.argsort(-scores)[:k]
        return [
            Hit(
                doc_id=rows[i]["doc_id"],
                title=rows[i]["title"],
                source=rows[i]["source"],
                owner_username=rows[i]["owner_username"],
                text=rows[i]["text"],
                score=float(scores[i]),
            )
            for i in order
        ]


index = Index()
