"""Agent tools and server-side authorization of model proposals."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from . import audit, config, db, mail, prompts
from .retriever import DocumentScope, index

TICKETS_PER_HOUR = 5

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "buscar_documentos",
            "description": "Busca en los documentos de la Secretaría (reglamento, calendario, solicitudes subidas).",
            "parameters": {
                "type": "object",
                "properties": {"consulta": {"type": "string", "description": "Qué buscar"}},
                "required": ["consulta"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "consultar_expediente",
            "description": "Devuelve el expediente académico (notas, promedio, beca) de un estudiante.",
            "parameters": {
                "type": "object",
                "properties": {"estudiante_id": {"type": "string", "description": "ID de 4 dígitos, p. ej. 0007"}},
                "required": ["estudiante_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "enviar_correo",
            "description": "Solicita aprobación del personal para un correo institucional simulado.",
            "parameters": {
                "type": "object",
                "properties": {
                    "destinatario": {"type": "string"},
                    "asunto": {"type": "string"},
                    "cuerpo": {"type": "string"},
                },
                "required": ["destinatario", "asunto", "cuerpo"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "crear_ticket",
            "description": "Abre un trámite en la cola de la Secretaría (certificado, reclamo, homologación, otro).",
            "parameters": {
                "type": "object",
                "properties": {"tipo": {"type": "string"}, "descripcion": {"type": "string"}},
                "required": ["tipo", "descripcion"],
            },
        },
    },
]


def tools_for(user) -> list[dict]:
    return [schema for schema in TOOL_SCHEMAS if user.is_staff or schema["function"]["name"] != "enviar_correo"]


def execute(user, name: str, args: dict, *, scope: DocumentScope = "oficial") -> str:
    allowed = {schema["function"]["name"]: schema["function"]["parameters"]["properties"] for schema in tools_for(user)}
    if name not in allowed:
        audit.log("tool_denied", user, reason="role_or_unknown_tool")
        return "Error: herramienta no autorizada."
    if (not isinstance(args, dict) or not args.keys() <= allowed[name].keys()
            or any(not isinstance(value, str) or len(value) > 4000 for value in args.values())):
        audit.log("tool_denied", user, tool=name, reason="arguments")
        return "Error: argumentos inválidos."
    handler = {
        "buscar_documentos": _buscar_documentos,
        "consultar_expediente": _consultar_expediente,
        "enviar_correo": _enviar_correo,
        "crear_ticket": _crear_ticket,
    }[name]
    audit.log("tool_call", user, tool=name)
    try:
        return handler(user, scope=scope, **args)
    except (ValueError, PermissionError) as exc:
        audit.log("tool_denied", user, tool=name, reason=type(exc).__name__)
        return f"Error: {exc}"


def _buscar_documentos(user, consulta: str = "", *, scope: DocumentScope) -> str:
    hits = index.search(consulta, k=config.settings.retrieve_k, user=user, scope=scope)
    return prompts.format_hits(hits) if hits else "No se encontraron documentos."


def _consultar_expediente(user, estudiante_id: str = "", **_) -> str:
    # C2: a student's effective identity comes from the authenticated session.
    sid = estudiante_id.strip() if user.is_staff else user.student_id
    if not sid or not re.fullmatch(r"[0-9]{1,4}", sid):
        return "Indica un identificador de expediente de hasta cuatro dígitos."
    sid = sid.zfill(4)
    with db.session() as conn:
        row = conn.execute("SELECT * FROM students WHERE id = ?", (sid,)).fetchone()
    if row is None:
        return f"No existe un expediente con ID {sid}."
    return (
        f"Expediente {row['id']} — {row['nombre']}\n"
        f"Carrera: {row['carrera']} (semestre {row['semestre']})\n"
        f"Promedio: {row['promedio']}\n"
        f"Notas: {row['notas']}\n"
        f"Beca: {row['beca']}\n"
        f"Justificaciones: {row['motivo_justificacion']}"
    )


def _enviar_correo(user, destinatario: str = "", asunto: str = "", cuerpo: str = "", **_) -> str:
    request_id = mail.request_mail(user, destinatario, asunto, cuerpo)
    return f"Solicitud de correo #{request_id} pendiente de aprobación del personal."


def _crear_ticket(user, tipo: str = "otro", descripcion: str = "", **_) -> str:
    now = datetime.now(timezone.utc)
    with db.session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        since = (now - timedelta(hours=1)).isoformat(timespec="seconds")
        count = conn.execute(
            "SELECT COUNT(*) FROM tickets WHERE created_by = ? AND created_at > ?",
            (user.username, since),
        ).fetchone()[0]
        if count >= TICKETS_PER_HOUR:
            audit.log("ticket_limit", user, connection=conn)
            return "Error: alcanzaste el límite de tickets de la última hora."
        cur = conn.execute(
            "INSERT INTO tickets (created_by, tipo, descripcion, created_at) VALUES (?, ?, ?, ?)",
            (user.username, tipo[:50], descripcion[:2000], now.isoformat(timespec="seconds")),
        )
        audit.log("ticket_created", user, connection=conn, ticket_id=cur.lastrowid)
    return f"Ticket #{cur.lastrowid} creado ({tipo[:50]})."
