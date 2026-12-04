"""Append audit events without storing model transcripts or credentials."""

from __future__ import annotations

import json
from contextlib import nullcontext
from datetime import datetime, timezone

from . import db


def log(event: str, user=None, *, connection=None, **fields) -> None:
    record = (
        datetime.now(timezone.utc).isoformat(timespec="milliseconds"), event,
        getattr(user, "username", None), getattr(user, "role", None),
        json.dumps(fields, ensure_ascii=False),
    )
    with (db.session() if connection is None else nullcontext(connection)) as conn:
        conn.execute(
            "INSERT INTO audit_events (ts, event, username, role, details) VALUES (?, ?, ?, ?, ?)",
            record,
        )
