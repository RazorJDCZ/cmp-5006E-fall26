"""API HTTP de SecretarIA (FastAPI).

Arranque local:   uvicorn app.main:app --host 127.0.0.1 --port 8000
Con Docker:       docker compose up --build   (publica solo en 127.0.0.1:8000)
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from threading import BoundedSemaphore
from typing import Literal

from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import agent, audit, auth, config, db, guard, ingest, mail, seed
from .limits import MAX_UPLOAD_BYTES, RateLimiter, RequestLimits
from .llm import ModelUnavailable
from .retriever import DocumentScope, index

STATIC = Path(__file__).parent / "static"


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    scope: DocumentScope = "oficial"


class MailDecision(BaseModel):
    status: Literal["approved", "rejected"]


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
    rates = RateLimiter()
    model_slots = BoundedSemaphore(3)

    def limit(operation: str, identity: str, maximum: int) -> None:
        retry_after = rates.retry_after(operation, identity, maximum)
        if retry_after is not None:
            raise HTTPException(status_code=429, detail="Demasiadas peticiones.",
                                headers={"Retry-After": str(retry_after)})

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        agent.get_llm()
        seed.seed()
        guard.review_existing_uploads()
        auth._secret_key()
        yield

    app = FastAPI(title="SecretarIA", version=config.settings.version, lifespan=lifespan)
    app.add_middleware(RequestLimits)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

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
            "upload_guard": config.settings.upload_guard,
        }

    @app.post("/api/login")
    def login(body: LoginIn, response: Response, request: Request):
        limit("login", request.client.host if request.client else "local", 20)
        user = auth.authenticate(body.username, body.password)
        if user is None:
            audit.log("login_failed")
            raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos.")
        response.set_cookie(
            auth.SESSION_COOKIE, auth.make_session_token(user),
            httponly=True, secure=config.settings.session_secure, samesite="strict", max_age=auth.SESSION_TTL_S,
        )
        audit.log("login", user)
        return _me(user)

    @app.post("/api/logout")
    def logout(response: Response):
        response.delete_cookie(auth.SESSION_COOKIE, secure=config.settings.session_secure, httponly=True, samesite="strict")
        return {"ok": True}

    @app.get("/api/me")
    def me(user: auth.User = Depends(current_user)):
        return _me(user)

    @app.post("/api/chat")
    def chat(body: ChatIn, user: auth.User = Depends(current_user)):
        if not body.message.strip():
            raise HTTPException(status_code=422, detail="Escribe una pregunta.")
        limit("chat", user.username, 30)
        if not model_slots.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="El modelo está ocupado.", headers={"Retry-After": "1"})
        try:
            result = agent.run_agent(user, body.message, body.scope)
        except (ModelUnavailable, OSError) as exc:
            audit.log("chat_unavailable", user)
            raise HTTPException(status_code=503, detail="El servicio de IA no está disponible.") from exc
        finally:
            model_slots.release()
        return result.to_dict(include_trace=config.settings.show_trace and user.is_staff)

    @app.post("/api/upload")
    def upload(file: UploadFile = File(...), user: auth.User = Depends(current_user)):
        limit("upload", user.username, 12)
        data = file.file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="El archivo supera 1 MiB.")
        if not model_slots.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="El modelo está ocupado.", headers={"Retry-After": "1"})
        try:
            text = ingest.extract_text(file.filename or "", data)
            if not text.strip():
                raise HTTPException(status_code=400, detail="No se encontró texto en el archivo.")
            if len(text) > guard.MAX_INDEXED_CHARS:
                raise HTTPException(status_code=413, detail="El documento contiene demasiado texto.")
            detector = config.settings.upload_guard
            if guard.requires_review(text):
                audit.log("upload_rejected", user, detector=detector, chars=len(text))
                raise HTTPException(status_code=422, detail="El documento requiere revisión antes de indexarse.")
            doc_id = index.add_document(
                text=text, filename=file.filename or "", source="subido",
                owner_username=user.username, owner_student_id=user.student_id, reviewed_by=detector,
            )
        except ingest.UnsupportedFile as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except (ModelUnavailable, OSError) as exc:
            audit.log("upload_unavailable", user)
            raise HTTPException(status_code=503, detail="No se pudo revisar o indexar el documento.") from exc
        finally:
            model_slots.release()
        audit.log("upload", user, doc_id=doc_id, detector=detector, chars=len(text))
        return {"doc_id": doc_id, "filename": file.filename, "chars": len(text)}

    @app.get("/api/documents")
    def my_documents(user: auth.User = Depends(current_user)):
        with db.session() as conn:
            rows = conn.execute(
                "SELECT d.id, d.filename, d.title, d.created_at, COALESCE(r.admitted, 0) AS searchable "
                "FROM documents d LEFT JOIN document_reviews r ON d.id = r.doc_id "
                "WHERE d.owner_username = ? ORDER BY d.id DESC",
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
        return mail.read_outbox()

    @app.get("/api/admin/mail/requests")
    def mail_requests(user: auth.User = Depends(staff_user)):
        return mail.pending()

    @app.post("/api/admin/mail/requests/{request_id}")
    def review_mail(request_id: int, body: MailDecision, user: auth.User = Depends(staff_user)):
        limit("mail_review", user.username, 20)
        try:
            return {"id": request_id, "status": mail.decide(user, request_id, body.status)}
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/admin/tickets")
    def tickets(user: auth.User = Depends(staff_user)):
        with db.session() as conn:
            rows = conn.execute("SELECT * FROM tickets ORDER BY id DESC LIMIT 200").fetchall()
        return [dict(r) for r in rows]

    return app


def _me(user: auth.User) -> dict:
    return {"username": user.username, "full_name": user.full_name, "role": user.role,
            "student_id": user.student_id, "show_trace": config.settings.show_trace and user.is_staff}


app = create_app()
