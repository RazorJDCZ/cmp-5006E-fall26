"""Simulated mail requests and explicit staff decisions."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from . import audit, auth, config, db

MAILBOX = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}")


def institutional_address(address: str) -> bool:
    local, separator, domain = address.partition("@")
    return bool(separator and MAILBOX.fullmatch(local) and domain.lower() == config.settings.university_domain.lower())


def request_mail(user: auth.User, recipient: str, subject: str, body: str) -> int:
    if not user.is_staff:
        raise PermissionError("Solo el personal puede solicitar correos.")
    if not institutional_address(recipient):
        raise ValueError("Usa una sola dirección del dominio institucional.")
    if not subject.strip() or not body.strip() or len(subject) > 200 or len(body) > 4000:
        raise ValueError("Asunto y cuerpo requeridos. Límites: 200 y 4000 caracteres.")
    with db.session() as conn:
        cur = conn.execute(
            "INSERT INTO mail_requests (requested_by, sender, recipient, subject, body, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user.username, f"secretaria@{config.settings.university_domain}", recipient, subject, body,
             datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )
        audit.log("mail_requested", user, connection=conn, request_id=cur.lastrowid)
        return cur.lastrowid


def pending() -> list[dict]:
    with db.session() as conn:
        rows = conn.execute(
            "SELECT id, requested_by, recipient, subject, body, created_at FROM mail_requests "
            "WHERE status = 'pending' ORDER BY id LIMIT 200",
        ).fetchall()
    return [dict(row) for row in rows]


def decide(user: auth.User, request_id: int, decision: str) -> str:
    if not user.is_staff:
        raise PermissionError("Solo el personal puede revisar correos.")
    if decision not in {"approved", "rejected"}:
        raise ValueError("Decisión de revisión inválida.")
    with db.session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT recipient, status FROM mail_requests WHERE id = ?", (request_id,)).fetchone()
        if row is None:
            raise LookupError("Solicitud no encontrada.")
        if row["status"] == decision:
            return decision
        if row["status"] != "pending":
            raise ValueError("La solicitud ya tiene una decisión.")
        if decision == "approved" and not institutional_address(row["recipient"]):
            raise ValueError("El destinatario ya no pertenece al dominio institucional.")
        conn.execute(
            "UPDATE mail_requests SET status = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?",
            (decision, user.username, datetime.now(timezone.utc).isoformat(timespec="seconds"), request_id),
        )
        audit.log(f"mail_{decision}", user, connection=conn, request_id=request_id)
        return decision


def read_outbox() -> list[dict]:
    with db.session() as conn:
        rows = conn.execute(
            'SELECT id, reviewed_at AS ts, reviewed_by, requested_by, sender AS "from", recipient AS "to", '
            "subject, body FROM mail_requests WHERE status = 'approved' ORDER BY id DESC LIMIT 200",
        ).fetchall()
    return [dict(row) for row in rows]
