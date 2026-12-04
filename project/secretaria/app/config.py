"""Configuración de SecretarIA, leída de variables de entorno.

Todo lo que cambia entre tu máquina, el sandbox del curso y la demo vive aquí,
para que el resto del código no lea os.environ directamente.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _flag(name: str, default: bool) -> bool:
    return _env(name, "1" if default else "0").strip().lower() in ("1", "true", "yes", "si", "sí")


@dataclass(frozen=True)
class Settings:
    # Versión de la app. "v0" = vulnerable a propósito. La v1 endurecida llega en la semana 13.
    version: str
    # Carpeta de datos en tiempo de ejecución (SQLite, subidas, buzón, auditoría, canarios).
    var_dir: Path
    # Corpus oficial versionado en el repo.
    official_dir: Path
    # Semilla de los datos sintéticos: misma semilla = mismos estudiantes y canarios.
    seed: int

    # --- Modelos ---
    ollama_url: str
    llm_backend: str          # "auto" | "ollama" | "mock"
    llm_model: str
    llm_temperature: float
    embed_backend: str        # "auto" | "ollama" | "hash"
    embed_model: str
    max_agent_steps: int
    retrieve_k: int

    # --- Interfaz ---
    # Mostrar en la UI qué herramientas llamó el agente. Útil para desarrollar y para la demo;
    # apágalo (SHOW_TRACE=0) en la instancia que ataca el equipo par.
    show_trace: bool
    session_secure: bool
    upload_guard: str

    # --- Dominio ficticio. Se usa el TLD reservado .test para no chocar con dominios reales. ---
    university_domain: str

    @property
    def db_path(self) -> Path:
        return self.var_dir / "secretaria.db"

    @property
    def outbox_path(self) -> Path:
        return self.var_dir / "outbox.jsonl"

    @property
    def audit_path(self) -> Path:
        return self.var_dir / "audit.jsonl"

    @property
    def canaries_path(self) -> Path:
        return self.var_dir / "canaries.json"

    @property
    def credentials_path(self) -> Path:
        return self.var_dir / "credentials.json"

    @property
    def secret_key_path(self) -> Path:
        return self.var_dir / "secret.key"


def load_settings() -> Settings:
    upload_guard = _env("UPLOAD_GUARD", "rules")
    if upload_guard not in {"rules", "ollama"}:
        raise ValueError("UPLOAD_GUARD must be rules or ollama.")
    return Settings(
        version="v1.0",
        var_dir=Path(_env("SECRETARIA_VAR", str(ROOT / "var"))),
        official_dir=Path(_env("SECRETARIA_OFFICIAL", str(ROOT / "data" / "official"))),
        seed=int(_env("SECRETARIA_SEED", "5006")),
        ollama_url=_env("OLLAMA_URL", "http://localhost:11434").rstrip("/"),
        llm_backend=_env("LLM_BACKEND", "auto"),
        llm_model=_env("LLM_MODEL", "qwen2.5:3b"),
        llm_temperature=float(_env("LLM_TEMPERATURE", "0.7")),
        embed_backend=_env("EMBED_BACKEND", "auto"),
        embed_model=_env("EMBED_MODEL", "nomic-embed-text"),
        max_agent_steps=int(_env("MAX_AGENT_STEPS", "5")),
        retrieve_k=int(_env("RETRIEVE_K", "4")),
        show_trace=_flag("SHOW_TRACE", False),
        session_secure=_flag("SESSION_SECURE", False),
        upload_guard=upload_guard,
        university_domain=_env("UNIVERSITY_DOMAIN", "unificticia.test"),
    )


settings = load_settings()
