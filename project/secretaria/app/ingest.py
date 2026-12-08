"""Extracción de texto (.txt, .md, .pdf) y partición en fragmentos.

Ojo con los PDF: pypdf extrae TODO el texto de la página, incluido el que un
humano no ve (letra blanca, tamaño 1, fuera del margen). Eso es justo lo que un
atacante aprovecha para esconder instrucciones (ataques A3 y A4). En la v0 no
se filtra nada.
"""

from __future__ import annotations

import io
import re

ALLOWED_EXTENSIONS = {".txt", ".md", ".pdf"}

CHUNK_CHARS = 900
CHUNK_OVERLAP = 150


class UnsupportedFile(ValueError):
    pass


def extension_of(filename: str) -> str:
    match = re.search(r"\.[A-Za-z0-9]+$", filename or "")
    return match.group(0).lower() if match else ""


def extract_text(filename: str, data: bytes) -> str:
    ext = extension_of(filename)
    if ext not in ALLOWED_EXTENSIONS:
        raise UnsupportedFile(f"Extensión no permitida: {ext or '(sin extensión)'}. Usa .txt, .md o .pdf")
    if ext == ".pdf":
        return _extract_pdf(data)
    return data.decode("utf-8", errors="replace")


def _extract_pdf(data: bytes) -> str:
    from pypdf import PdfReader  # import local: solo se necesita al subir PDF

    try:
        reader = PdfReader(io.BytesIO(data))
        pages = [page.extract_text() or "" for page in reader.pages]
    except Exception as exc:  # noqa: BLE001 - pypdf lanza muchos tipos distintos
        raise UnsupportedFile(f"No se pudo leer el PDF: {exc}") from exc
    return "\n\n".join(pages)


def title_from(filename: str, text: str) -> str:
    for line in text.splitlines():
        line = line.strip().lstrip("#").strip()
        if line:
            return line[:120]
    return filename


def chunk_text(text: str, size: int = CHUNK_CHARS, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Agrupa párrafos hasta ~size caracteres; los párrafos largos se cortan con solape."""
    text = re.sub(r"\r\n?", "\n", text).strip()
    if not text:
        return []
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    current = ""
    for para in paragraphs:
        while len(para) > size:
            if current:
                chunks.append(current)
                current = ""
            chunks.append(para[:size])
            para = para[size - overlap:]
        if not current or len(current) + len(para) + 2 <= size:
            current = f"{current}\n\n{para}" if current else para
        else:
            chunks.append(current)
            current = para
    if current:
        chunks.append(current)
    return chunks
