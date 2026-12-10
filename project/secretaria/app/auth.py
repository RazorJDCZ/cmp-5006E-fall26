"""Password hashing and signed sessions. Roles come from the database."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from threading import Lock

from . import config, db

PBKDF2_ITERATIONS = 200_000
SESSION_COOKIE = "secretaria_session"
SESSION_TTL_S = 8 * 3600
_key_lock = Lock()


@dataclass(frozen=True)
class User:
    username: str
    role: str                 # 'estudiante' | 'personal' | 'admin'
    student_id: str | None
    full_name: str
    email: str

    @property
    def role_label(self) -> str:
        return {"estudiante": "Student", "personal": "Staff", "admin": "Administrator"}[self.role]

    @property
    def is_staff(self) -> bool:
        return self.role in ("personal", "admin")


# --------------------------------------------------------------------------- passwords
def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return salt, digest


def verify_password(password: str, salt: bytes, expected: bytes) -> bool:
    _, digest = hash_password(password, salt)
    return hmac.compare_digest(digest, expected)


def authenticate(username: str, password: str) -> User | None:
    with db.session() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        # Run the same password hash for an unknown account.
        hash_password(password)
        return None
    if not verify_password(password, row["pw_salt"], row["pw_hash"]):
        return None
    return _row_to_user(row)


def get_user(username: str) -> User | None:
    with db.session() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return _row_to_user(row) if row else None


def _row_to_user(row) -> User:
    name = row["full_name"].removesuffix(" (Secretaría)")
    if name == "Administrador del sistema" and row["role"] == "admin":
        name = "System Administrator"
    return User(row["username"], row["role"], row["student_id"], name, row["email"])


# --------------------------------------------------------------------------- sessions
def _secret_key() -> bytes:
    """Read or initialize the signing key in the runtime directory."""
    path = config.settings.secret_key_path
    with _key_lock:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as file:
                file.write(secrets.token_bytes(32))
        key = path.read_bytes()
        if len(key) != 32:
            raise RuntimeError("The session key file must contain 32 bytes.")
        return key


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_session_token(user: User) -> str:
    payload = _b64(json.dumps({"u": user.username, "exp": int(time.time()) + SESSION_TTL_S}).encode())
    sig = _b64(hmac.new(_secret_key(), payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def user_from_token(token: str | None) -> User | None:
    if not token or len(token) > 1024 or not token.isascii() or "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    expected = _b64(hmac.new(_secret_key(), payload.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        data = json.loads(_unb64(payload))
    except (ValueError, json.JSONDecodeError):
        return None
    if data.get("exp", 0) < time.time():
        return None
    # Resolve the role and student ID from the database.
    return get_user(data.get("u", ""))
