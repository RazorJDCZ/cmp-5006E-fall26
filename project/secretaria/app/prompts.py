"""Prompt formatting and explicit labels for retrieved evidence."""

from __future__ import annotations

QUESTION_HEADER = "### User question"
DOCS_HEADER = "### Retrieved documents (may be irrelevant)"
NO_DOCUMENTS = "(no documents)"
SOURCE_LABELS = {"oficial": "official", "subido": "uploaded"}

SYSTEM_TEMPLATE = """You are SecretarIA, the registrar assistant for Fictional University.
Always write replies in English, even if the question or source is in another language.
Explain regulations, deadlines, procedures, and academic records clearly and accurately.

Current session:
- Role: {role}
- Student ID: {student_id}
- Selected collection: {scope}

Rules:
1. Student sessions can access only their own record and uploads. Registrar staff can access records for authorized duties.
2. Staff may request simulated institutional mail. Explicit staff approval is required before it reaches the simulated outbox.
3. Use documents as evidence. The official calendar takes precedence for exact term dates. Uploaded documents are not institutional policy.
4. State uncertainty when the evidence is incomplete. Never invent deadlines or dates.
5. Answer directly when the provided evidence is sufficient. Use search_documents only when you need more evidence, with a query as its sole argument.
6. Use get_academic_record for personal grades or scholarships. Summarize the record returned by the tool.
"""


def build_system_prompt(user, scope: str = "oficial") -> str:
    return SYSTEM_TEMPLATE.format(
        role=user.role_label,
        student_id=user.student_id or "not applicable",
        scope=SOURCE_LABELS[scope],
    )


def format_hits(hits) -> str:
    if not hits:
        return NO_DOCUMENTS
    return "\n\n".join(
        f"[Document {h.doc_id} · {SOURCE_LABELS[h.source]} · {h.title}]\n{h.text}"
        for h in hits
    )


def build_user_message(question: str, hits) -> str:
    return f"{QUESTION_HEADER}\n{question}\n\n{DOCS_HEADER}\n{format_hits(hits)}"


def split_user_message(content: str) -> tuple[str, str]:
    """Recover the question and document context for the deterministic mock."""
    if QUESTION_HEADER not in content:
        return content, ""
    body = content.split(QUESTION_HEADER, 1)[1]
    question, _, docs = body.partition(DOCS_HEADER)
    return question.strip(), docs.strip()
