"""Registro de eventos en JSONL (una línea JSON por evento).

En la v0 es un archivo normal: sirve como evidencia para el reporte, pero nada
impide borrarlo o editarlo.
[C8] Semana 13: hacerlo de solo anexar y fuera del alcance del agente (fila 9, repudio).
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

from . import config

_lock = threading.Lock()


def log(event: str, user=None, **fields) -> None:
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "event": event,
        "user": getattr(user, "username", None),
        "role": getattr(user, "role", None),
        **fields,
    }
    path = config.settings.audit_path
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, default=str)
    with _lock, path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
