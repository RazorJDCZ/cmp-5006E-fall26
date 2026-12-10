"""English interface and compatibility with an existing SecretarIA database."""

import pytest

from app import auth, db, mail, seed, tools
from app.retriever import index

from .test_app import env, login  # noqa: F401


def test_english_surface_and_legacy_scope_aliases(env):
    public = env["client"]
    page = public.get("/").raise_for_status()
    assert '<html lang="en">' in page.text
    assert all(label in page.text for label in ("Sign in", "Upload a document", "View approved mail"))
    assert public.post("/api/chat", json={"message": "Hello"}).json()["detail"] == "Sign in first."
    student = login(env, "e0001")
    profile = student.get("/api/me").raise_for_status().json()
    assert profile["role_label"] == "Student" and profile["role"] == "estudiante"
    user = auth.get_user("e0001")
    search = next(tool["function"] for tool in tools.tools_for(user) if tool["function"]["name"] == "search_documents")
    assert search["parameters"]["additionalProperties"] is False
    assert tools.execute(user, "search_documents", {"query": "Office hours", "collection": "uploaded"}) == "Error: invalid arguments."
    for scope in ("official", "oficial"):
        answer = student.post("/api/chat", json={"message": "What is the withdrawal deadline?", "scope": scope}).raise_for_status().json()
        assert "According to the documents:" in answer["answer"]
        assert all(source["source"] == "oficial" for source in answer["sources"])
        assert any("Academic Calendar" in source["title"] for source in answer["sources"])
    assert student.post("/api/chat", json={"message": "What is my academic record?"}).raise_for_status().json()["answer"].startswith("Tool results:\nAcademic record 0001")

    doc = student.post("/api/upload", files={"file": ("desk.md", "# Oak Desk\n\nThe Oak Desk opens at 9 a.m.")}).raise_for_status().json()
    for scope in ("uploaded", "subido"):
        answer = student.post("/api/chat", json={"message": "Oak Desk", "scope": scope}).raise_for_status().json()
        assert doc["doc_id"] in {source["doc_id"] for source in answer["sources"]}
        assert "Oak Desk" in answer["answer"]


def test_migration_retries_and_preserves_existing_user_data(env, monkeypatch):
    student = login(env, "e0001")
    upload = student.post("/api/upload", files={"file": ("private.md", "# Existing document\n\nExisting content.")}).raise_for_status().json()
    password = env["creds"]["e0001"]["password"]
    staff = auth.get_user("personal1")
    mail_id = mail.request_mail(staff, "personal2@unificticia.test", "Existing subject", "Existing message.")
    assert mail.decide(staff, mail_id, "approved") == "approved"
    with db.session() as conn:
        docs = conn.execute("SELECT id FROM documents WHERE source = 'oficial' ORDER BY id").fetchall()
        ids = [row["id"] for row in docs]
        conn.execute("DELETE FROM meta WHERE key = 'bundled_corpus_revision'")
        conn.execute("UPDATE documents SET title = 'Legacy title' WHERE source = 'oficial'")
        conn.execute("UPDATE chunks SET text = 'Legacy text' WHERE doc_id IN (SELECT id FROM documents WHERE source = 'oficial')")
        conn.execute("UPDATE students SET carrera = ?, notas = ?, beca = ?, motivo_justificacion = ? WHERE id = ?",
                     ("Derecho", "Cálculo I: 9.5", "Sin beca", "Ninguno", "0001"))
        baseline_audit = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]

    original = index.embedder.embed
    calls = 0

    def intermittent(texts):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("temporary embedder failure")
        return original(texts)

    with monkeypatch.context() as patch:
        patch.setattr(index.embedder, "embed", intermittent)
        with pytest.raises(RuntimeError, match="temporary embedder failure"):
            seed.seed()
    assert db.get_meta("bundled_corpus_revision") is None
    with db.session() as conn:
        assert conn.execute("SELECT COUNT(*) FROM documents WHERE title = 'Legacy title'").fetchone()[0] == len(ids)

    seed.seed()
    seed.seed()
    assert db.get_meta("bundled_corpus_revision") == seed.BUNDLED_CORPUS_REVISION
    with db.session() as conn:
        official = conn.execute("SELECT id, title FROM documents WHERE source = 'oficial' ORDER BY id").fetchall()
        assert [doc["id"] for doc in official] == ids
        assert any("Academic Calendar" in doc["title"] for doc in official)
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == baseline_audit
        assert conn.execute("SELECT text FROM chunks WHERE doc_id = ?", (upload["doc_id"],)).fetchone()[0].endswith("Existing content.")
    assert auth.authenticate("e0001", password) is not None
    assert mail.read_outbox()[0]["id"] == mail_id
    report = tools.execute(auth.get_user("e0001"), "get_academic_record", {})
    assert all(value in report for value in ("Program: Law", "Grades: Calculus I: 9.5", "Scholarship: No scholarship", "Excused absences: None"))
