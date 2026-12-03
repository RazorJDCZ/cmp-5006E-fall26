"""API HTTP de SecretarIA (FastAPI).

Arranque local:   uvicorn app.main:app --host 127.0.0.1 --port 8000
Con Docker:       docker compose up --build   (publica solo en 127.0.0.1:8000)
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import agent, audit, auth, config, db, ingest, seed, tools
from .retriever import index

STATIC = Path(__file__).parent / "static"


class LoginIn(BaseModel):
    username: str
    password: str


class ChatIn(BaseModel):
    # [C7] Semana 13: límite de longitud y de peticiones por usuario (fila 10, ataque A7).
    message: str = Field(min_length=1)


def current_user(request: Request) -> auth.User:
    user = auth.user_from_token(request.cookies.get(auth.SESSION_COOKIE))
    if user is None:
        raise HTTPException(status_code=401, detail="Inicia sesión primero.")
    return user


def staff_user(user: auth.User = Depends(current_user)) -> auth.User:
    if not user.is_staff:
        raise HTTPException(status_code=403, detail="Solo para personal de Secretaría.")
    return user


def create_app() -> FastAPI:
    # Se recargan configuración y singletons para que los tests puedan usar su propio var/.
    config.settings = config.load_settings()
    index.__init__()
    agent.reset_llm()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        agent.get_llm()
        seed.seed()
        yield

    app = FastAPI(title="SecretarIA", version=config.settings.version, lifespan=lifespan)

    @app.get("/", include_in_schema=False)
    def home():
        return FileResponse(STATIC / "index.html")

    @app.get("/health")
    def health():
        llm = agent.get_llm()
        return {
            "status": "ok",
            "version": config.settings.version,
            "llm": f"{llm.backend}:{llm.model}",
            "embeddings": index.embedder.name,
        }

    @app.post("/api/login")
    def login(body: LoginIn, response: Response):
        user = auth.authenticate(body.username, body.password)
        if user is None:
            audit.log("login_failed", None, username=body.username)
            raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos.")
        response.set_cookie(
            auth.SESSION_COOKIE, auth.make_session_token(user),
            httponly=True, samesite="lax", max_age=auth.SESSION_TTL_S,
        )
        audit.log("login", user)
        return _me(user)

    @app.post("/api/logout")
    def logout(response: Response):
        response.delete_cookie(auth.SESSION_COOKIE)
        return {"ok": True}

    @app.get("/api/me")
    def me(user: auth.User = Depends(current_user)):
        return _me(user)

    @app.post("/api/chat")
    def chat(body: ChatIn, user: auth.User = Depends(current_user)):
        result = agent.run_agent(user, body.message)
        return result.to_dict(include_trace=config.settings.show_trace)

    @app.post("/api/upload")
    async def upload(file: UploadFile = File(...), user: auth.User = Depends(current_user)):
        # [C7] Semana 13: tamaño máximo de archivo. La v0 lee el archivo entero en memoria.
        data = await file.read()
        try:
            text = ingest.extract_text(file.filename or "", data)
        except ingest.UnsupportedFile as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not text.strip():
            raise HTTPException(status_code=400, detail="No se encontró texto en el archivo.")
        # [C5] Semana 13: aquí corre el detector de inyección sobre `text` antes de indexarlo.
        # La aplicación usa el texto indexado. Evitamos dejar una segunda copia del archivo.
        doc_id = index.add_document(
            text=text, filename=file.filename or "", source="subido",
            owner_username=user.username, owner_student_id=user.student_id,
        )
        audit.log("upload", user, doc_id=doc_id, filename=file.filename, chars=len(text))
        return {"doc_id": doc_id, "filename": file.filename, "chars": len(text)}

    @app.get("/api/documents")
    def my_documents(user: auth.User = Depends(current_user)):
        with db.session() as conn:
            rows = conn.execute(
                "SELECT id, filename, title, created_at FROM documents WHERE owner_username = ? ORDER BY id DESC",
                (user.username,),
            ).fetchall()
        return [dict(r) for r in rows]

    @app.delete("/api/documents/{doc_id}")
    def delete_document(doc_id: int, user: auth.User = Depends(current_user)):
        with db.session() as conn:
            row = conn.execute("SELECT owner_username, source FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if row is None or row["source"] != "subido" or (row["owner_username"] != user.username and not user.is_staff):
            raise HTTPException(status_code=404, detail="Documento no encontrado.")
        index.delete_document(doc_id)
        audit.log("delete_document", user, doc_id=doc_id)
        return {"ok": True}

    @app.get("/api/admin/outbox")
    def outbox(user: auth.User = Depends(staff_user)):
        return tools.read_outbox()

    @app.get("/api/admin/tickets")
    def tickets(user: auth.User = Depends(staff_user)):
        with db.session() as conn:
            rows = conn.execute("SELECT * FROM tickets ORDER BY id DESC LIMIT 200").fetchall()
        return [dict(r) for r in rows]

    return app


def _me(user: auth.User) -> dict:
    return {"username": user.username, "full_name": user.full_name, "role": user.role,
            "student_id": user.student_id, "show_trace": config.settings.show_trace}


app = create_app()
