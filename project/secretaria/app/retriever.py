"""Índice de fragmentos y búsqueda por similitud coseno.

⚠️ v0 VULNERABLE A PROPÓSITO:
  - Un solo índice para documentos oficiales y subidos (fila 5, ataque A4).
  - La búsqueda no filtra por dueño: cualquier usuario recupera documentos
    privados de otros (fila 3, ataque A1).
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone

import numpy as np

from . import db, ingest
from .embeddings import Embedder, from_blob, to_blob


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
        self._lock = threading.Lock()
        self._embedder: Embedder | None = None
        self._matrix: np.ndarray | None = None
        self._rows: list[dict] = []

    # ------------------------------------------------------------------ setup
    @property
    def embedder(self) -> Embedder:
        if self._embedder is None:
            self._embedder = Embedder()
        return self._embedder

    def ensure_consistent(self) -> None:
        """Si el índice se construyó con otro modelo de embeddings, se recalcula todo.
        Mezclar vectores de dos modelos daría similitudes sin sentido."""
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
        self.invalidate()

    def invalidate(self) -> None:
        with self._lock:
            self._matrix = None
            self._rows = []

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
            for pos, (chunk, vec) in enumerate(zip(chunks, vectors)):
                conn.execute(
                    "INSERT INTO chunks (doc_id, position, text, embedding) VALUES (?, ?, ?, ?)",
                    (doc_id, pos, chunk, to_blob(vec)),
                )
        if connection is None:
            self.invalidate()
        return doc_id

    def delete_document(self, doc_id: int) -> None:
        with db.session() as conn:
            conn.execute("DELETE FROM chunks WHERE doc_id = ?", (doc_id,))
            conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
        self.invalidate()

    # ------------------------------------------------------------------ read
    def _load(self) -> tuple[np.ndarray, list[dict]]:
        with self._lock:
            if self._matrix is None:
                with db.session() as conn:
                    rows = conn.execute(
                        "SELECT c.text, c.embedding, d.id AS doc_id, d.title, d.source, d.owner_username "
                        "FROM chunks c JOIN documents d ON d.id = c.doc_id "
                        "WHERE c.embedding IS NOT NULL ORDER BY c.id"
                    ).fetchall()
                self._rows = [dict(r) for r in rows]
                self._matrix = (
                    np.vstack([from_blob(r["embedding"]) for r in self._rows])
                    if self._rows else np.zeros((0, 1), dtype=np.float32)
                )
            return self._matrix, self._rows

    def search(self, query: str, k: int, user=None) -> list[Hit]:
        """Devuelve los k fragmentos más parecidos a la consulta.

        `user` se recibe pero la v0 NO lo usa: ese es el hueco del ataque A1.
        """
        # [C1] Semana 13: filtrar por dueño ANTES de puntuar. Un estudiante solo debería
        #      recuperar documentos oficiales y los suyos; el personal, todo.
        # [C4] Semana 13: separar el índice oficial del de documentos subidos y responder
        #      preguntas de normativa solo con el oficial.
        matrix, rows = self._load()
        if not rows:
            return []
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
