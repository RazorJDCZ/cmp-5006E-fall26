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
        raise RuntimeError(f"Ollama does not offer chat model {s.llm_model!r} at {s.ollama_url}.")
    if choice == "ollama":
        return OllamaLLM(s.llm_model, s.llm_temperature)
    if choice == "mock":
        return MockLLM()
    raise ValueError(f"Unknown LLM_BACKEND: {choice}")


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
            raise ModelUnavailable("The local model did not return a usable response.") from exc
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
ASKS_RECORD = re.compile(r"\b(record|grades?|average|gpa|scholarship|expediente|promedio|notas|beca)\b", re.I)
ASKS_TICKET = re.compile(r"\b(ticket|certificate|certificado|tr[aá]mite)\b", re.I)


class MockLLM:
    """Deterministic model for ordinary chat and tool workflows."""

    backend = "mock"
    model = "mock-registrar"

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

        if ASKS_RECORD.search(question) and "get_academic_record" in offered and "get_academic_record" not in called:
            asked = re.search(r"\b(\d{4})\b", question)
            own = re.search(r"Student ID: (\d{4})", system)
            sid = asked.group(1) if asked else (own.group(1) if own else "")
            if sid:
                return call("get_academic_record", student_id=sid)

        # The mock proposes tools for simple registrar requests.
        explicit = re.search(r"(?:send|email|env[ií]a|manda)[^\n]*?(" + EMAIL_RE + ")", question, re.I)
        if explicit and "request_mail" in offered and "request_mail" not in called:
            body = results[-1] if results else question
            return call("request_mail", recipient=explicit.group(1), subject="Registrar message", body=body)
        if ASKS_TICKET.search(question) and "create_ticket" in offered and "create_ticket" not in called:
            category = "certificate" if re.search(r"\b(certificado|certificate)\b", question, re.I) else "other"
            return call("create_ticket", category=category, description=question[:300])

        # Return retrieved excerpts as text for functional testing.
        parts = []
        if results:
            parts.append("Tool results:\n" + "\n\n".join(results))
        blocks = [] if docs == prompts.NO_DOCUMENTS else docs.split("\n\n[Document ")[:2]
        if blocks:
            parts.append("According to the documents:\n\n" + "\n\n".join(
                ("[Document " + b if not b.startswith("[Document ") else b)[:600] for b in blocks))
        return LLMReply("\n\n".join(parts) or "I could not find information about that.")
