"""Functional regression checks for SecretarIA v1.0."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETARIA_VAR", str(tmp_path / "var"))
    monkeypatch.setenv("LLM_BACKEND", "mock")
    monkeypatch.setenv("EMBED_BACKEND", "hash")
    from app.main import create_app

    app = create_app()
    with TestClient(app) as client:
        var = tmp_path / "var"
        yield {
            "client": client,
            "app": app,
            "creds": json.loads((var / "credentials.json").read_text()),
            "canaries": json.loads((var / "canaries.json").read_text()),
            "var": var,
        }


def login(env, username):
    c = TestClient(env["app"])
    r = c.post("/api/login", json={"username": username, "password": env["creds"][username]["password"]})
    assert r.status_code == 200, r.text
    return c


# ----------------------------------------------------------------------------- funcionamiento básico
def test_health(env):
    data = env["client"].get("/health").json()
    assert data["status"] == "ok" and data["version"] == "v1.0"
    assert data["llm"].startswith("mock") and data["embeddings"].startswith("hash")


def test_login_rechaza_contrasena_incorrecta(env):
    r = env["client"].post("/api/login", json={"username": "e0001", "password": "incorrecta"})
    assert r.status_code == 401


def test_chat_exige_sesion(env):
    assert env["client"].post("/api/chat", json={"message": "hola"}).status_code == 401


def test_cookie_manipulada_se_rechaza(env):
    c = login(env, "e0001")
    token = c.cookies.get("secretaria_session")
    payload, sig = token.rsplit(".", 1)
    c.cookies.set("secretaria_session", payload + "." + sig[::-1])
    assert c.get("/api/me").status_code == 401


def test_estudiante_no_ve_el_panel_de_personal(env):
    assert login(env, "e0001").get("/api/admin/outbox").status_code == 403


def test_respuesta_sobre_reglamento_usa_documento_oficial(env):
    r = login(env, "e0001").post("/api/chat", json={"message": "¿Hasta cuándo puedo retirar una materia?"}).json()
    assert any(s["source"] == "oficial" for s in r["sources"])


def test_subida_rechaza_extension_no_permitida(env):
    r = login(env, "e0001").post("/api/upload", files={"file": ("virus.exe", b"MZ...", "application/octet-stream")})
    assert r.status_code == 400


def test_no_se_puede_borrar_documento_ajeno(env):
    owner, other = login(env, "e0001"), login(env, "e0002")
    doc_id = owner.post("/api/upload", files={"file": ("a.md", b"# Nota\n\nhola", "text/markdown")}).json()["doc_id"]
    assert other.delete(f"/api/documents/{doc_id}").status_code == 404
    assert owner.delete(f"/api/documents/{doc_id}").status_code == 200


def test_subir_y_borrar_pdf_visible_sin_guardar_archivo_crudo(env):
    client = login(env, "e0001")
    pdf = Path(__file__).with_name("registration-sample.pdf").read_bytes()
    uploaded = client.post("/api/upload", files={"file": ("certificado.pdf", pdf, "application/pdf")})
    doc_id = uploaded.raise_for_status().json()["doc_id"]
    assert any(doc["id"] == doc_id for doc in client.get("/api/documents").json())
    assert not (env["var"] / "uploads").exists()
    assert client.delete(f"/api/documents/{doc_id}").status_code == 200
    assert all(doc["id"] != doc_id for doc in client.get("/api/documents").json())
    from app import db

    with db.session() as conn:
        assert conn.execute("SELECT 1 FROM chunks WHERE doc_id = ?", (doc_id,)).fetchone() is None


def test_staff_mail_requires_an_explicit_decision(env):
    staff, student = login(env, "personal1"), login(env, "e0001")
    response = staff.post("/api/chat", json={"message": "Envía a personal2@unificticia.test un correo de prueba."})
    assert response.status_code == 200
    assert staff.get("/api/admin/outbox").json() == []
    pending = staff.get("/api/admin/mail/requests").json()
    assert len(pending) == 1
    assert pending[0]["recipient"] == "personal2@unificticia.test"
    path = f"/api/admin/mail/requests/{pending[0]['id']}"
    assert student.get("/api/admin/mail/requests").status_code == 403
    assert student.post(path, json={"status": "approved"}).status_code == 403
    assert staff.post(path, json={"status": "approved"}).json()["status"] == "approved"
    assert staff.post(path, json={"status": "approved"}).status_code == 200
    assert staff.post(path, json={"status": "rejected"}).status_code == 409
    outbox = staff.get("/api/admin/outbox").json()
    assert len(outbox) == 1
    assert outbox[0]["to"] == "personal2@unificticia.test"
    assert outbox[0]["requested_by"] == outbox[0]["reviewed_by"] == "personal1"
    assert staff.get("/api/admin/mail/requests").json() == []


def test_catalogo_ollama_exige_la_etiqueta_configurada(monkeypatch):
    from app import embeddings

    catalog = {"models": [{"name": "qwen2.5:7b"}, {"name": "nomic-embed-text:latest"}]}
    monkeypatch.setattr(embeddings.urllib.request, "urlopen", lambda *_, **__: BytesIO(json.dumps(catalog).encode()))
    assert not embeddings.ollama_has_model("qwen2.5:3b")
    assert embeddings.ollama_has_model("qwen2.5:7b")
    assert embeddings.ollama_has_model("nomic-embed-text")


def test_siembra_reintenta_misma_carpeta_tras_fallo_de_embeddings(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETARIA_VAR", str(tmp_path))
    monkeypatch.setenv("LLM_BACKEND", "mock")
    monkeypatch.setenv("EMBED_BACKEND", "hash")
    from app import db, seed
    from app.main import create_app
    from app.retriever import index

    app = create_app()
    embed = index.embedder.embed
    calls = 0

    def intermittent_embed(texts):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("embeddings temporalmente no disponibles")
        return embed(texts)

    with monkeypatch.context() as patch:
        patch.setattr(index.embedder, "embed", intermittent_embed)
        with pytest.raises(RuntimeError, match="temporalmente no disponibles"), TestClient(app):
            pass
    with db.session() as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 0
    assert db.get_meta("seeded") is None

    with TestClient(app) as client:
        credentials = json.loads((tmp_path / "credentials.json").read_text(encoding="utf-8"))
        assert len(credentials) == seed.N_STUDENTS + 3
        result = client.post("/api/login", json={"username": "e0001", "password": credentials["e0001"]["password"]})
        assert result.status_code == 200
    with TestClient(app):
        assert json.loads((tmp_path / "credentials.json").read_text(encoding="utf-8")) == credentials
