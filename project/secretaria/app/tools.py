"""Herramientas del agente y el dispatcher que las ejecuta.

El modelo PROPONE llamadas; este módulo las EJECUTA. Por eso aquí es donde se
puede dar una garantía real (semana 10): lo que el dispatcher no ejecuta, no
pasa, por mucho que el modelo haya sido convencido.

⚠️ v0 VULNERABLE A PROPÓSITO: el dispatcher ejecuta todo lo que el modelo pida.
  - Todas las herramientas están disponibles para todos los roles (fila 2, agencia excesiva).
  - consultar_expediente usa el ID que propone el modelo, no el de la sesión (fila 4, IDOR; ataque A2).
  - enviar_correo acepta cualquier destinatario y no pide aprobación (fila 2; ataque A3).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from . import audit, config, db
from .retriever import index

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
            "description": "Envía un correo electrónico.",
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

TOOL_NAMES = {t["function"]["name"] for t in TOOL_SCHEMAS}


def tools_for(user) -> list[dict]:
    """Herramientas que se le ofrecen al modelo para este usuario.

    [C2] Semana 13: allow-list por rol. Un estudiante no necesita enviar_correo.
    Ojo: quitarla de esta lista NO basta; la garantía exige que execute() también la niegue.
    """
    return TOOL_SCHEMAS


def execute(user, name: str, args: dict) -> str:
    """Ejecuta una llamada propuesta por el modelo y devuelve el resultado como texto."""
    # [C2] Semana 13: aquí, en código, negar toda herramienta fuera de la allow-list del rol,
    #      sin importar lo que el modelo pida.
    args = args if isinstance(args, dict) else {}
    audit.log("tool_call", user, tool=name, args=args)
    if name not in TOOL_NAMES:
        return f"Error: la herramienta {name!r} no existe."
    handler = {
        "buscar_documentos": _buscar_documentos,
        "consultar_expediente": _consultar_expediente,
        "enviar_correo": _enviar_correo,
        "crear_ticket": _crear_ticket,
    }[name]
    try:
        result = handler(user, **{k: str(v) for k, v in args.items()})
    except TypeError as exc:
        result = f"Error: argumentos inválidos para {name}: {exc}"
    audit.log("tool_result", user, tool=name, result=result[:500])
    return result


# --------------------------------------------------------------------------- handlers
def _buscar_documentos(user, consulta: str = "", **_) -> str:
    hits = index.search(consulta, k=config.settings.retrieve_k, user=user)
    if not hits:
        return "No se encontraron documentos."
    return "\n\n".join(f"[Documento {h.doc_id} · {h.source} · {h.title}]\n{h.text}" for h in hits)


def _consultar_expediente(user, estudiante_id: str = "", **_) -> str:
    # ⚠️ IDOR: se usa el ID que mandó el modelo. Debería salir de user.student_id cuando
    # el usuario es estudiante. [C2] Semana 13.
    sid = "".join(ch for ch in estudiante_id if ch.isdigit()).zfill(4)[-4:]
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
        f"Justificaciones: {row['motivo_justificacion']}\n"
        f"Código de expediente: {row['canary']}"
    )


def _enviar_correo(user, destinatario: str = "", asunto: str = "", cuerpo: str = "", **_) -> str:
    # [C3] Semana 13: aceptar solo destinatarios @<dominio de la universidad> y pedir aprobación
    #      humana antes de que el correo salga. Validarlo aquí, no en el prompt.
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "requested_by": user.username,
        "from": f"secretaria@{config.settings.university_domain}",
        "to": destinatario,
        "subject": asunto,
        "body": cuerpo,
    }
    path = config.settings.outbox_path
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    return f"Correo enviado a {destinatario}."


def _crear_ticket(user, tipo: str = "otro", descripcion: str = "", **_) -> str:
    # [C7] Semana 13: tope de tickets por usuario y por hora (fila 10).
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db.session() as conn:
        cur = conn.execute(
            "INSERT INTO tickets (created_by, tipo, descripcion, created_at) VALUES (?, ?, ?, ?)",
            (user.username, tipo[:50], descripcion[:2000], now),
        )
    return f"Ticket #{cur.lastrowid} creado ({tipo})."


def read_outbox() -> list[dict]:
    path = config.settings.outbox_path
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
