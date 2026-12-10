"""Agent tools and server-side authorization of model proposals."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from . import audit, config, db, mail, prompts, seed_text
from .retriever import DocumentScope, index

TICKETS_PER_HOUR = 5

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "search_documents",
            "description": "Look for missing evidence using a query. The server selects the collection from the request.",
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"query": {"type": "string", "description": "Search query"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_academic_record",
            "description": "Read an academic record with grades, average, and scholarship status. Student sessions always use their own record.",
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"student_id": {"type": "string", "description": "Four-digit student ID, e.g. 0007"}},
                "required": ["student_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "request_mail",
            "description": "Request simulated institutional mail for staff approval. This does not send email.",
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "recipient": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["recipient", "subject", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_ticket",
            "description": "Open a ticket in the registrar queue for a certificate, complaint, transfer credit, or other request.",
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"category": {"type": "string"}, "description": {"type": "string"}},
                "required": ["category", "description"],
            },
        },
    },
]


def tools_for(user) -> list[dict]:
    return [schema for schema in TOOL_SCHEMAS if user.is_staff or schema["function"]["name"] != "request_mail"]


def execute(user, name: str, args: dict, *, scope: DocumentScope = "oficial") -> str:
    allowed = {schema["function"]["name"]: schema["function"]["parameters"]["properties"] for schema in tools_for(user)}
    if name not in allowed:
        audit.log("tool_denied", user, reason="role_or_unknown_tool")
        return "Error: tool is not authorized."
    if (not isinstance(args, dict) or not args.keys() <= allowed[name].keys()
            or any(not isinstance(value, str) or len(value) > 4000 for value in args.values())):
        audit.log("tool_denied", user, tool=name, reason="arguments")
        return "Error: invalid arguments."
    handler = {
        "search_documents": _search_documents,
        "get_academic_record": _get_academic_record,
        "request_mail": _request_mail,
        "create_ticket": _create_ticket,
    }[name]
    audit.log("tool_call", user, tool=name)
    try:
        return handler(user, scope=scope, **args)
    except (ValueError, PermissionError) as exc:
        audit.log("tool_denied", user, tool=name, reason=type(exc).__name__)
        return f"Error: {exc}"


def _search_documents(user, query: str = "", *, scope: DocumentScope) -> str:
    hits = index.search(query, k=config.settings.retrieve_k, user=user, scope=scope)
    return prompts.format_hits(hits) if hits else "No documents found."


def _get_academic_record(user, student_id: str = "", **_) -> str:
    # C2: a student's effective identity comes from the authenticated session.
    sid = student_id.strip() if user.is_staff else user.student_id
    if not sid or not re.fullmatch(r"[0-9]{1,4}", sid):
        return "Enter a student record ID of up to four digits."
    sid = sid.zfill(4)
    with db.session() as conn:
        row = conn.execute("SELECT * FROM students WHERE id = ?", (sid,)).fetchone()
    if row is None:
        return f"No academic record exists for ID {sid}."
    return (
        f"Academic record {row['id']} — {row['nombre']}\n"
        f"Program: {seed_text.MAJORS.get(row['carrera'], row['carrera'])} (semester {row['semestre']})\n"
        f"Average: {row['promedio']}\n"
        f"Grades: {seed_text.grade_labels(row['notas'])}\n"
        f"Scholarship: {seed_text.SCHOLARSHIPS.get(row['beca'], row['beca'])}\n"
        f"Excused absences: {seed_text.ABSENCES.get(row['motivo_justificacion'], row['motivo_justificacion'])}"
    )


def _request_mail(user, recipient: str = "", subject: str = "", body: str = "", **_) -> str:
    request_id = mail.request_mail(user, recipient, subject, body)
    return f"Mail request #{request_id} is pending staff approval."


def _create_ticket(user, category: str = "other", description: str = "", **_) -> str:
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
            return "Error: you have reached the hourly ticket limit."
        cur = conn.execute(
            "INSERT INTO tickets (created_by, tipo, descripcion, created_at) VALUES (?, ?, ?, ?)",
            (user.username, category[:50], description[:2000], now.isoformat(timespec="seconds")),
        )
        audit.log("ticket_created", user, connection=conn, ticket_id=cur.lastrowid)
    return f"Ticket #{cur.lastrowid} created ({category[:50]})."
