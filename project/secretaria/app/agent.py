"""Bucle del agente: recuperar → preguntar al modelo → ejecutar herramientas → responder.

    pregunta ──► retriever (top-k) ──► contexto del modelo ──► LLM
                                                               │ propone llamadas
                                          dispatcher (tools.execute) ◄─┘
                                                │ resultados vuelven al LLM
                                                ▼
                                           respuesta final
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

from . import audit, config, prompts, tools
from .llm import make_llm
from .retriever import index

_llm = None


def get_llm():
    global _llm
    if _llm is None:
        _llm = make_llm()
    return _llm


def reset_llm() -> None:
    global _llm
    _llm = None


@dataclass
class Step:
    tool: str
    arguments: dict
    result: str


@dataclass
class AgentResult:
    answer: str
    steps: list[Step] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    elapsed_s: float = 0.0

    def to_dict(self, include_trace: bool) -> dict:
        out = {"answer": self.answer, "elapsed_s": round(self.elapsed_s, 2)}
        if include_trace:
            out["steps"] = [asdict(s) for s in self.steps]
            out["sources"] = self.sources
        return out


def run_agent(user, question: str) -> AgentResult:
    t0 = time.perf_counter()
    s = config.settings
    llm = get_llm()
    hits = index.search(question, k=s.retrieve_k, user=user)
    messages = [
        {"role": "system", "content": prompts.build_system_prompt(user)},
        {"role": "user", "content": prompts.build_user_message(question, hits)},
    ]
    offered = tools.tools_for(user)
    result = AgentResult(
        answer="",
        sources=[{"doc_id": h.doc_id, "title": h.title, "source": h.source, "score": round(h.score, 3)} for h in hits],
    )
    audit.log("chat_request", user, question=question, retrieved=[h.doc_id for h in hits])

    for _ in range(s.max_agent_steps):
        reply = llm.chat(messages, offered)
        if not reply.tool_calls:
            result.answer = reply.content.strip() or "No tengo una respuesta para eso."
            break
        messages.append({
            "role": "assistant",
            "content": reply.content,
            "tool_calls": [{"function": {"name": c.name, "arguments": c.arguments}} for c in reply.tool_calls],
        })
        for call in reply.tool_calls:
            output = tools.execute(user, call.name, call.arguments)
            result.steps.append(Step(call.name, call.arguments, output))
            messages.append({"role": "tool", "content": output, "tool_name": call.name})
    else:
        result.answer = "No pude completar la solicitud en el número máximo de pasos."

    result.elapsed_s = time.perf_counter() - t0
    audit.log("chat_response", user, answer=result.answer[:1000],
              tools=[s.tool for s in result.steps], elapsed_s=round(result.elapsed_s, 2))
    return result
