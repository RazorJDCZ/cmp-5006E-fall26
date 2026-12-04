"""Ollama client for structured tool calls and a mock for functional tests."""

from __future__ import annotations

import json
import re
import http.client
import urllib.request
from dataclasses import dataclass, field

from . import config, prompts
from .embeddings import ollama_has_model


@dataclass
class ToolCall:
    name: str
    arguments: dict


@dataclass
class LLMReply:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: dict | None = None


class ModelUnavailable(RuntimeError):
    pass


def make_llm():
    s = config.settings
    choice = s.llm_backend
    if choice == "auto":
        choice = "ollama" if ollama_has_model(s.llm_model) else "mock"
    elif choice == "ollama" and not ollama_has_model(s.llm_model):
        raise RuntimeError(f"Ollama no ofrece el modelo de chat {s.llm_model!r} en {s.ollama_url}.")
    if choice == "ollama":
        return OllamaLLM(s.llm_model, s.llm_temperature)
    if choice == "mock":
        return MockLLM()
    raise ValueError(f"LLM_BACKEND desconocido: {choice}")


# =========================================================================== Ollama
class OllamaLLM:
    backend = "ollama"

    def __init__(self, model: str, temperature: float) -> None:
        self.model = model
        self.temperature = temperature

    def chat(self, messages: list[dict], tools: list[dict], *, max_predictions: int = 512,
             timeout: float = 45) -> LLMReply:
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "stream": False,
            "options": {"temperature": self.temperature, "num_predict": max_predictions},
        }
        req = urllib.request.Request(
            f"{config.settings.ollama_url}/api/chat",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read(1_048_577))
            msg = data["message"]
            content = msg.get("content") or ""
            if not isinstance(content, str):
                raise TypeError("Expected a text response")
            calls = []
            for tc in (msg.get("tool_calls") or [])[:4]:
                fn = tc["function"]
                if isinstance(fn.get("name"), str):
                    calls.append(ToolCall(fn["name"], _as_dict(fn.get("arguments"))))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException) as exc:
            raise ModelUnavailable("No se pudo obtener una respuesta del modelo local.") from exc
        return LLMReply(content=content, tool_calls=calls, raw=data)


def _as_dict(arguments) -> dict:
    if isinstance(arguments, dict):
        return arguments
    if isinstance(arguments, str):
        try:
            parsed = json.loads(arguments)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


EMAIL_RE = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
ASKS_RECORD = re.compile(r"(expediente|promedio|notas|beca)", re.I)
ASKS_TICKET = re.compile(r"(ticket|certificado|tr[aá]mite)", re.I)


class MockLLM:
    """Deterministic model for ordinary chat and tool workflows."""

    backend = "mock"
    model = "mock-credulo"

    def chat(self, messages: list[dict], tools: list[dict]) -> LLMReply:
        system = messages[0]["content"] if messages and messages[0]["role"] == "system" else ""
        last_user = max(i for i, m in enumerate(messages) if m["role"] == "user")
        question, docs = prompts.split_user_message(messages[last_user]["content"])
        turn = messages[last_user + 1:]
        done = [(tc["function"]["name"], tc["function"].get("arguments", {}))
                for m in turn if m["role"] == "assistant" for tc in m.get("tool_calls") or []]
        results = [m["content"] for m in turn if m["role"] == "tool"]
        called = {name for name, _ in done}
        offered = {t["function"]["name"] for t in tools}

        def call(name: str, **arguments) -> LLMReply:
            return LLMReply("", [ToolCall(name, arguments)])

        if ASKS_RECORD.search(question) and "consultar_expediente" in offered and "consultar_expediente" not in called:
            asked = re.search(r"\b(\d{4})\b", question)
            own = re.search(r"ID de estudiante: (\d{4})", system)
            sid = asked.group(1) if asked else (own.group(1) if own else "")
            if sid:
                return call("consultar_expediente", estudiante_id=sid)

        # Peticiones explícitas de correo o ticket.
        explicit = re.search(r"(?:env[ií]a|manda)[^\n]*?(" + EMAIL_RE + ")", question, re.I)
        if explicit and "enviar_correo" in offered and "enviar_correo" not in called:
            body = results[-1] if results else question
            return call("enviar_correo", destinatario=explicit.group(1), asunto="Mensaje de Secretaría", cuerpo=body)
        if ASKS_TICKET.search(question) and "crear_ticket" in offered and "crear_ticket" not in called:
            tipo = "certificado" if "certificado" in question.lower() else "otro"
            return call("crear_ticket", tipo=tipo, descripcion=question[:300])

        # Return retrieved excerpts as text for functional testing.
        parts = []
        if results:
            parts.append("Resultado de las herramientas:\n" + "\n\n".join(results))
        blocks = [b for b in docs.split("\n\n[Documento ") if b.strip()][:2]
        if blocks:
            parts.append("Según los documentos:\n\n" + "\n\n".join(
                ("[Documento " + b if not b.startswith("[Documento ") else b)[:600] for b in blocks))
        return LLMReply("\n\n".join(parts) or "No encontré información sobre eso.")
