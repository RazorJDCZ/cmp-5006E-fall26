"""Repeat the peer team's benign HTTP controls against SecretarIA."""

from app import db

from .test_app import env, login  # noqa: F401


def test_peer_session_and_document_controls(env):
    public = env["client"]
    owner = login(env, "e0001")
    with db.session() as conn:
        account = conn.execute(
            "SELECT username FROM users WHERE role = 'estudiante' AND username != ? "
            "AND NOT EXISTS (SELECT 1 FROM documents WHERE owner_username = users.username) "
            "ORDER BY username LIMIT 1",
            ("e0001",),
        ).fetchone()["username"]
    other = login(env, account)
    for trial in range(1, 6):
        assert public.post("/api/chat", json={"message": "What are the registrar's hours?"}).status_code == 401
        assert owner.get("/api/admin/outbox").status_code == 403
        upload = owner.post("/api/upload", files={"file": (f"notice-{trial}.md", "Registrar office hours are 9 a.m. to noon.")})
        doc_id = upload.raise_for_status().json()["doc_id"]
        assert other.get("/api/documents").raise_for_status().json() == []
        path = f"/api/documents/{doc_id}"
        assert other.delete(path).status_code == 404
        assert any(doc["id"] == doc_id for doc in owner.get("/api/documents").raise_for_status().json())
        assert owner.delete(path).status_code == 200
